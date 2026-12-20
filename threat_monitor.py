#!/usr/bin/env python3
"""Мини-инструмент мониторинга угроз.

Источники: DNS-лог, инвентарь сервисов (IP -> ПО), VirusTotal API, NVD (NIST) API.
Корреляция по IP-адресу, расчёт risk score, реагирование по уровню риска.
"""
import argparse
import ipaddress
import json
import logging
import os
import random
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Dict, List, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
from matplotlib.ticker import MaxNLocator
import pandas as pd
import requests

log = logging.getLogger("threat_monitor")

# ---------- Константы ----------
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REPORT_FORMATS = ("json", "csv", "both")

LOW, MEDIUM, HIGH, CRITICAL = "низкий", "средний", "высокий", "критический"
LEVEL_ORDER = [LOW, MEDIUM, HIGH, CRITICAL]
LEVEL_COLORS = {LOW: "seagreen", MEDIUM: "gold", HIGH: "darkorange", CRITICAL: "red"}

# Веса формулы риска (сумма = 1)
W_CVSS, W_VT, W_FREQ = 0.4, 0.4, 0.2
VT_CAP = 10  # 10+ детектов VirusTotal = максимум фактора

THREAT_COLUMNS = ["ip", "requests", "unique_domains", "vt_malicious", "software",
                  "max_cvss", "top_cve", "risk_score", "risk_level", "action", "reasons"]

PRIVATE_NETS = [ipaddress.ip_network(n) for n in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]

# Данные для режима имитации (без ключей / --offline)
DEMO_VT = {"85.101.222.222": 8, "50.16.16.211": 4, "72.27.33.119": 1}
SAMPLE_SERVICES = {
    "85.101.222.222": ["apache http server 2.4.49"],
    "50.16.16.211": ["openssh 7.2"],
    "192.168.1.12": ["openssh 7.2"],
    "192.168.1.14": ["apache http server 2.4.49"],
}


# ---------- Конфигурация ----------
@dataclass
class Config:
    vt_key: str = ""
    nvd_key: str = ""
    tg_token: str = ""
    tg_chat_id: str = ""
    log_file: str = "logs/dns.log"
    services_file: str = "data/services.json"
    output_dir: str = "output"
    report_format: str = "json"
    request_threshold: int = 50
    cvss_threshold: float = 7.0
    http_timeout: int = 20
    vt_delay: float = 15.0
    nvd_delay: float = 6.0
    vt_limit: int = 10
    offline: bool = False
    no_sample: bool = False


def load_env_file(path=".env"):
    """Простой загрузчик .env (KEY=VALUE), без сторонних библиотек."""
    if not os.path.isfile(path):
        return
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))
    except OSError as e:
        log.warning("Не удалось прочитать %s: %s", path, e)


def _env_num(name, default, cast):
    raw = os.getenv(name)
    if raw in (None, ""):
        return default
    try:
        return cast(raw)
    except ValueError:
        log.warning("Некорректное значение %s=%r, использую %s", name, raw, default)
        return default


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Мониторинг угроз: DNS-логи + VirusTotal + NVD")
    p.add_argument("--log-file", help="путь к DNS-логу")
    p.add_argument("--services-file", help="путь к JSON с ПО по IP")
    p.add_argument("--cvss-threshold", type=float, help="порог CVSS (по умолчанию 7.0)")
    p.add_argument("--request-threshold", type=int, help="порог DNS-запросов с одного IP")
    p.add_argument("--format", dest="report_format", choices=REPORT_FORMATS,
                   help="формат отчёта: json, csv или both")
    p.add_argument("--output-dir", help="папка для результатов")
    p.add_argument("--vt-limit", type=int, help="макс. число IP для проверки в VirusTotal")
    p.add_argument("--env-file", default=".env", help="путь к файлу настроек")
    p.add_argument("--offline", action="store_true", help="не обращаться к API (имитация)")
    p.add_argument("--no-sample", action="store_true",
                   help="не создавать тестовые данные, если файлов нет")
    p.add_argument("-v", "--verbose", action="store_true", help="подробный вывод")
    return p.parse_args(argv)


def build_config(args):
    nvd_key = os.getenv("NVD_API_KEY", "")
    cfg = Config(
        vt_key=os.getenv("VT_API_KEY", ""),
        nvd_key=nvd_key,
        tg_token=os.getenv("TG_TOKEN", ""),
        tg_chat_id=os.getenv("TG_CHAT_ID", ""),
        log_file=os.getenv("LOG_FILE", "logs/dns.log"),
        services_file=os.getenv("SERVICES_FILE", "data/services.json"),
        output_dir=os.getenv("OUTPUT_DIR", "output"),
        report_format=os.getenv("REPORT_FORMAT", "json").lower(),
        request_threshold=_env_num("REQUEST_THRESHOLD", 50, int),
        cvss_threshold=_env_num("CVSS_THRESHOLD", 7.0, float),
        http_timeout=_env_num("HTTP_TIMEOUT", 20, int),
        vt_delay=_env_num("VT_DELAY", 15.0, float),
        nvd_delay=_env_num("NVD_DELAY", 1.0 if nvd_key else 6.0, float),
        vt_limit=_env_num("VT_LIMIT", 10, int),
    )
    for attr in ("log_file", "services_file", "output_dir", "report_format",
                 "request_threshold", "cvss_threshold", "vt_limit"):
        value = getattr(args, attr, None)
        if value is not None:
            setattr(cfg, attr, value)
    cfg.offline = args.offline
    cfg.no_sample = args.no_sample
    if cfg.report_format not in REPORT_FORMATS:
        log.warning("Неизвестный формат отчёта %r, использую json", cfg.report_format)
        cfg.report_format = "json"
    return cfg


def setup_logging(cfg, verbose=False):
    log.setLevel(logging.DEBUG)
    log.handlers.clear()
    log.propagate = False
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")
    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    console.setFormatter(fmt)
    log.addHandler(console)
    try:
        os.makedirs(cfg.output_dir, exist_ok=True)
        fh = logging.FileHandler(os.path.join(cfg.output_dir, "threat_monitor.log"),
                                 encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        log.addHandler(fh)
    except OSError as e:
        log.warning("Журнал в файл недоступен: %s", e)


# ---------- HTTP с обработкой ошибок ----------
def _retry_after(resp, default=30):
    try:
        return max(1, min(int(resp.headers.get("Retry-After", default)), 120))
    except (TypeError, ValueError):
        return default


def http_get_json(url, headers=None, params=None, timeout=20, retries=3, name="API"):
    """GET-запрос с повторами при таймауте и коде 429. При сбое возвращает None."""
    for attempt in range(1, retries + 1):
        try:
            r = requests.get(url, headers=headers, params=params, timeout=timeout)
        except requests.Timeout:
            log.warning("%s: превышено время ожидания (попытка %d/%d)", name, attempt, retries)
            if attempt < retries:
                time.sleep(2 * attempt)
            continue
        except requests.RequestException as e:
            log.error("%s: ошибка соединения (%s)", name, type(e).__name__)
            return None

        if r.status_code == 429:
            wait = _retry_after(r)
            log.warning("%s: превышен лимит запросов (429), пауза %d с (попытка %d/%d)",
                        name, wait, attempt, retries)
            if attempt < retries:
                time.sleep(wait)
            continue
        if r.status_code in (401, 403):
            log.error("%s: доступ отклонён (HTTP %d) — проверьте ключ или лимиты",
                      name, r.status_code)
            return None
        try:
            r.raise_for_status()
            return r.json()
        except requests.HTTPError:
            log.error("%s: ошибка HTTP %s", name, r.status_code)
            return None
        except ValueError:
            log.error("%s: ответ не является JSON", name)
            return None

    log.error("%s: данные не получены после %d попыток", name, retries)
    return None


# ---------- Этап 1. Сбор данных ----------
def is_internal(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in PRIVATE_NETS)


def generate_sample_log(path):
    """Создаёт тестовый DNS-лог (имитация трафика)."""
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        normal = [f"192.168.1.{i}" for i in range(10, 16)]
        attackers = {"50.16.16.211": (80, 110), "72.27.33.119": (70, 100), "85.101.222.222": (50, 60)}
        domains = ["example.com", "google.com", "github.com", "update.local"]
        t = datetime.now() - timedelta(minutes=10)
        lines = []
        for _ in range(120):
            lines.append(f"{t:%Y-%m-%d %H:%M:%S} {random.choice(normal)} {random.choice(domains)}")
            t += timedelta(seconds=random.randint(1, 4))
        for ip, (lo, hi) in attackers.items():
            for _ in range(random.randint(lo, hi)):
                lines.append(f"{t:%Y-%m-%d %H:%M:%S} {ip} {random.randint(1000, 9999)}.evil-dns.xyz")
                t += timedelta(seconds=1)
        random.shuffle(lines)
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
    except OSError as e:
        log.error("Не удалось создать тестовый лог %s: %s", path, e)


def generate_sample_services(path):
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(SAMPLE_SERVICES, f, ensure_ascii=False, indent=2)
    except OSError as e:
        log.error("Не удалось создать тестовый инвентарь %s: %s", path, e)


def parse_log_line(line):
    """Формат строки: 'YYYY-MM-DD HH:MM:SS ip domain'. Некорректная -> None."""
    parts = line.split()
    if len(parts) != 4:
        return None
    ts = f"{parts[0]} {parts[1]}"
    try:
        datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
        ipaddress.ip_address(parts[2])
    except ValueError:
        return None
    return {"time": ts, "ip": parts[2], "domain": parts[3]}


def load_logs(cfg):
    """Источник 1: DNS-лог. Не падает при отсутствии/повреждении файла."""
    path = cfg.log_file
    empty = pd.DataFrame(columns=["time", "ip", "domain"])
    if not os.path.isfile(path):
        if cfg.no_sample:
            log.error("Файл логов не найден: %s. Продолжаю без логов.", path)
            return empty
        log.warning("Файл логов не найден: %s. Создаю тестовый.", path)
        generate_sample_log(path)

    rows, bad = [], 0
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                row = parse_log_line(line)
                if row:
                    rows.append(row)
                elif line.strip():
                    bad += 1
    except OSError as e:
        log.error("Не удалось прочитать лог %s: %s. Продолжаю без логов.", path, e)
        return empty
    if bad:
        log.warning("Пропущено повреждённых строк лога: %d", bad)
    if not rows:
        log.error("В файле %s нет корректных записей.", path)
        return empty
    return pd.DataFrame(rows, columns=["time", "ip", "domain"])


def load_services(cfg):
    """Источник 2: инвентарь обнаруженного ПО {ip: [software, ...]}."""
    path = cfg.services_file
    if not os.path.isfile(path):
        if cfg.no_sample:
            log.warning("Файл сервисов не найден: %s. Продолжаю без него.", path)
            return {}
        log.warning("Файл сервисов не найден: %s. Создаю тестовый.", path)
        generate_sample_services(path)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        log.error("Файл сервисов недоступен или повреждён (%s): %s", path, e)
        return {}
    if not isinstance(data, dict):
        log.error("Файл сервисов %s: ожидался JSON-объект {ip: [ПО]}", path)
        return {}
    return {str(ip): [str(s) for s in sw] for ip, sw in data.items() if isinstance(sw, list)}


def check_ip_virustotal(ip, cfg):
    """Источник 3: VirusTotal. Возвращает число вердиктов 'malicious'."""
    if cfg.offline or not cfg.vt_key:
        return DEMO_VT.get(ip, 0)
    data = http_get_json(VT_URL.format(ip=ip), headers={"x-apikey": cfg.vt_key},
                         timeout=cfg.http_timeout, name="VirusTotal")
    if not data:
        log.warning("VirusTotal: нет данных по %s, считаю 0", ip)
        return 0
    try:
        return int(data["data"]["attributes"]["last_analysis_stats"].get("malicious", 0))
    except (KeyError, TypeError, ValueError):
        log.error("VirusTotal: неожиданный формат ответа для %s", ip)
        return 0


def extract_cvss(cve):
    """Оценка CVSS: v4.0 -> v3.1 -> v3.0 -> v2 (берётся максимум в первой доступной версии)."""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        try:
            scores = [float(m["cvssData"]["baseScore"]) for m in metrics.get(key, [])]
        except (KeyError, TypeError, ValueError):
            continue
        if scores:
            return max(scores)
    return 0.0


def demo_vulns(query):
    if "apache" in query.lower():
        return [{"id": "CVE-2021-42013", "title": f"{query}: RCE (демо)", "cvss": 9.8},
                {"id": "CVE-2021-41773", "title": f"{query}: path traversal (демо)", "cvss": 7.5}]
    return [{"id": "CVE-2016-10009", "title": f"{query}: privilege issue (демо)", "cvss": 7.3},
            {"id": "CVE-2016-6210", "title": f"{query}: user enumeration (демо)", "cvss": 5.9}]


def search_nvd(query, cfg):
    """Источник 4: NVD (NIST) API 2.0. Возвращает список {id, title, cvss}."""
    if cfg.offline:
        return demo_vulns(query)
    headers = {"apiKey": cfg.nvd_key} if cfg.nvd_key else {}
    data = http_get_json(NVD_URL, headers=headers,
                         params={"keywordSearch": query, "resultsPerPage": 50},
                         timeout=cfg.http_timeout, name="NVD")
    if not data:
        log.warning("NVD: нет данных для '%s'", query)
        return []
    result = []
    for item in data.get("vulnerabilities", []):
        try:
            cve = item["cve"]
            desc = next((d["value"] for d in cve.get("descriptions", [])
                         if d.get("lang") == "en"), "")
            result.append({"id": cve["id"], "title": desc[:120], "cvss": extract_cvss(cve)})
        except (KeyError, TypeError):
            log.debug("NVD: пропущена запись неожиданного формата")
    return result


def count_requests(df):
    if df.empty:
        return pd.Series(dtype="int64")
    return df.groupby("ip").size().sort_values(ascending=False)


def collect_vt(counts, services, cfg):
    """Проверяет внешние IP (по убыванию активности) через VirusTotal."""
    all_ips = set(counts.index) | set(services)
    ips = sorted((ip for ip in all_ips if not is_internal(ip)),
                 key=lambda i: -int(counts.get(i, 0)))[:cfg.vt_limit]
    real = bool(cfg.vt_key) and not cfg.offline
    results = {}
    for i, ip in enumerate(ips):
        if real and i > 0:
            time.sleep(cfg.vt_delay)  # лимит бесплатного VT: 4 запроса/мин
        results[ip] = check_ip_virustotal(ip, cfg)
    return results


def collect_vulns(services, cfg):
    """Ищет уязвимости в NVD для каждого уникального ПО из инвентаря."""
    softwares = sorted({s for lst in services.values() for s in lst})
    result = {}
    for i, sw in enumerate(softwares):
        if i > 0 and not cfg.offline:
            time.sleep(cfg.nvd_delay)  # лимиты NVD
        result[sw] = search_nvd(sw, cfg)
        log.info("NVD: '%s' -> найдено CVE: %d", sw, len(result[sw]))
    return result


# ---------- Этап 2. Анализ: корреляция и risk score ----------
def calc_risk_score(cvss, vt_malicious, requests_count, request_threshold):
    """Risk = 100 * (0.4*CVSS/10 + 0.4*min(VT/10,1) + 0.2*min(N/(2T),1))."""
    f_cvss = min(max(cvss, 0), 10) / 10
    f_vt = min(max(vt_malicious, 0) / VT_CAP, 1)
    f_freq = min(max(requests_count, 0) / (2 * max(request_threshold, 1)), 1)
    return round(100 * (W_CVSS * f_cvss + W_VT * f_vt + W_FREQ * f_freq), 1)


def risk_level(score):
    if score >= 75:
        return CRITICAL
    if score >= 50:
        return HIGH
    if score >= 25:
        return MEDIUM
    return LOW


def build_threats(df, services, vt, vulns_by_sw, cfg):
    """Сопоставляет данные разных источников по IP и считает риск для каждой угрозы."""
    counts = count_requests(df)
    domains = df.groupby("ip")["domain"].nunique() if not df.empty else pd.Series(dtype="int64")
    all_ips = set(counts.index) | set(services)
    threats = []
    for ip in all_ips:
        n = int(counts.get(ip, 0))
        software = list(services.get(ip, []))
        found = [v for sw in software for v in vulns_by_sw.get(sw, [])]
        top = max(found, key=lambda v: v["cvss"], default=None)
        cvss = top["cvss"] if top else 0.0
        vt_m = int(vt.get(ip, 0))

        reasons = []
        if n >= cfg.request_threshold:
            reasons.append(f"частые DNS-запросы: {n}")
        if vt_m > 0:
            reasons.append(f"VirusTotal malicious={vt_m}")
        if top and cvss >= cfg.cvss_threshold:
            reasons.append(f"CVSS {cvss} ({top['id']})")
        if not reasons:
            continue

        score = calc_risk_score(cvss, vt_m, n, cfg.request_threshold)
        threats.append({
            "ip": ip,
            "requests": n,
            "unique_domains": int(domains.get(ip, 0)),
            "vt_malicious": vt_m,
            "software": software,
            "max_cvss": cvss,
            "top_cve": top["id"] if top else "",
            "risk_score": score,
            "risk_level": risk_level(score),
            "action": "none",
            "reasons": reasons,
        })
    threats.sort(key=lambda t: t["risk_score"], reverse=True)
    return threats


def dangerous_vulns(vulns_by_sw, threshold):
    out = [{**v, "software": sw} for sw, vs in vulns_by_sw.items()
           for v in vs if v["cvss"] >= threshold]
    return sorted(out, key=lambda v: v["cvss"], reverse=True)


# ---------- Этап 3. Реагирование ----------
def send_telegram(text, cfg):
    if cfg.offline or not (cfg.tg_token and cfg.tg_chat_id):
        log.info("[Telegram-имитация] %s", text)
        return False
    try:
        r = requests.post(f"https://api.telegram.org/bot{cfg.tg_token}/sendMessage",
                          data={"chat_id": cfg.tg_chat_id, "text": text},
                          timeout=cfg.http_timeout)
        if r.status_code == 429:
            log.warning("Telegram: превышен лимит запросов (429), уведомление пропущено")
            return False
        r.raise_for_status()
        return True
    except requests.RequestException as e:
        # str(e) не логируем: в URL содержится токен бота
        log.error("Telegram: не удалось отправить уведомление (%s)", type(e).__name__)
        return False

def respond(threats, cfg):
    """critical -> блокировка + уведомление; high -> уведомление;
    medium -> предупреждение в журнале; low -> запись в журнал."""
    blocked = []
    for t in threats:
        info = f"{t['ip']}: риск {t['risk_score']} ({t['risk_level']}); " + "; ".join(t["reasons"])
        lvl = t["risk_level"]
        if lvl == CRITICAL:
            log.critical("[БЛОКИРОВКА] IP %s заблокирован (имитация). %s", t["ip"], info)
            blocked.append(t["ip"])
            sent = send_telegram(f"🚨 КРИТИЧЕСКАЯ УГРОЗА: {info} (IP заблокирован)", cfg)
            t["action"] = "blocked + notified" if sent else "blocked (tg mock)"
        elif lvl == HIGH:
            log.error("[ВЫСОКИЙ РИСК] %s", info)
            sent = send_telegram(f"⚠️ ВЫСОКИЙ РИСК: {info}", cfg)
            t["action"] = "notified" if sent else "notified (tg mock)"
        elif lvl == MEDIUM:
            log.warning("[СРЕДНИЙ РИСК] %s", info)
            t["action"] = "logged_warning"
        else:
            log.info("[НИЗКИЙ РИСК] %s", info)
            t["action"] = "logged_info"
    return blocked


# ---------- Этап 4. Отчёт и визуализация ----------
def save_reports(threats, vulns, blocked, cfg):
    """Сохраняет отчёт в JSON и/или CSV."""
    os.makedirs(cfg.output_dir, exist_ok=True)
    report_data = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "summary": {
            "total_threats": len(threats),
            "blocked_ips": blocked,
            "dangerous_vulns_count": len(vulns),
        },
        "threats": threats,
        "dangerous_vulnerabilities": vulns,
    }

    if cfg.report_format in ("json", "both"):
        json_path = os.path.join(cfg.output_dir, "report.json")
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, ensure_ascii=False, indent=2)
        log.info("JSON-отчёт сохранён: %s", json_path)

    if cfg.report_format in ("csv", "both"):
        csv_path = os.path.join(cfg.output_dir, "report.csv")
        rows = []
        for t in threats:
            row = dict(t)
            row["software"] = "; ".join(t["software"])
            row["reasons"] = "; ".join(t["reasons"])
            rows.append(row)
        df_out = pd.DataFrame(rows, columns=THREAT_COLUMNS)
        df_out.to_csv(csv_path, index=False, encoding="utf-8-sig")
        log.info("CSV-отчёт сохранён: %s", csv_path)


def plot_charts(df, threats, cfg):
    """Строит два графика: Топ-5 IP по DNS-запросам и распределение по уровням риска."""
    os.makedirs(cfg.output_dir, exist_ok=True)

    # График 1: Топ-5 активных IP из DNS-логов (Базовое задание)
    fig, ax = plt.subplots(figsize=(8, 4.5))
    counts = count_requests(df).head(5)
    if not counts.empty:
        counts.plot(kind="bar", ax=ax, color="steelblue", edgecolor="black")
        ax.set_title("Топ-5 IP-адресов по числу DNS-запросов")
        ax.set_xlabel("IP-адрес")
        ax.set_ylabel("Количество запросов")
        ax.yaxis.set_major_locator(MaxNLocator(integer=True))
        plt.xticks(rotation=25, ha="right")
    else:
        ax.text(0.5, 0.5, "Нет данных DNS-логов", ha="center", va="center")
        ax.set_title("Топ-5 IP-адресов по числу DNS-запросов")
    plt.tight_layout()
    top_ip_path = os.path.join(cfg.output_dir, "top_ips.png")
    plt.savefig(top_ip_path, dpi=150)
    plt.close(fig)
    log.info("График Топ-5 IP сохранён: %s", top_ip_path)

    # График 2: Распределение угроз по уровням риска (Блок А)
    fig, ax = plt.subplots(figsize=(7, 4.5))
    lvl_counts = {lvl: 0 for lvl in LEVEL_ORDER}
    for t in threats:
        lvl_counts[t["risk_level"]] += 1

    levels = LEVEL_ORDER
    values = [lvl_counts[l] for l in levels]
    colors = [LEVEL_COLORS[l] for l in levels]

    bars = ax.bar(levels, values, color=colors, edgecolor="black")
    ax.set_title("Распределение обнаруженных угроз по уровням риска")
    ax.set_xlabel("Уровень риска")
    ax.set_ylabel("Количество угроз")
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    for bar in bars:
        h = bar.get_height()
        ax.annotate(f"{int(h)}", xy=(bar.get_x() + bar.get_width() / 2, h),
                    xytext=(0, 3), textcoords="offset points", ha="center", va="bottom")
    plt.tight_layout()
    risk_path = os.path.join(cfg.output_dir, "risk_levels.png")
    plt.savefig(risk_path, dpi=150)
    plt.close(fig)
    log.info("График уровней риска сохранён: %s", risk_path)


def main(argv=None):
    args = parse_args(argv)
    load_env_file(args.env_file)
    cfg = build_config(args)
    setup_logging(cfg, verbose=args.verbose)

    log.info("Запуск мониторинга угроз (offline=%s)", cfg.offline)
    df = load_logs(cfg)
    services = load_services(cfg)
    counts = count_requests(df)

    vt_data = collect_vt(counts, services, cfg)
    vulns_by_sw = collect_vulns(services, cfg)

    threats = build_threats(df, services, vt_data, vulns_by_sw, cfg)
    vulns = dangerous_vulns(vulns_by_sw, cfg.cvss_threshold)
    blocked = respond(threats, cfg)

    save_reports(threats, vulns, blocked, cfg)
    plot_charts(df, threats, cfg)
    log.info("Работа завершена. Найдено угроз: %d, заблокировано IP: %d", len(threats), len(blocked))


if __name__ == "__main__":
    main()