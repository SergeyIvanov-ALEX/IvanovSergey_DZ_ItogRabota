import os
import sys
import unittest
import pandas as pd

# Добавляем корень проекта в sys.path, чтобы импорт threat_monitor работал из любой папки
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import threat_monitor as tm


class TestThreatMonitor(unittest.TestCase):
    def test_parse_log_line_valid_and_invalid(self):
        """Проверка парсинга корректных и повреждённых строк DNS-лога."""
        valid = tm.parse_log_line("2026-12-14 12:30:45 85.101.222.222 https://example.com")
        self.assertEqual(
            valid,
            {
                "time": "2026-12-14 12:30:45",
                "ip": "85.101.222.222",
                "domain": "https://example.com",
            },
        )
        # Некорректный IP, неверная дата и неполная строка должны возвращать None
        self.assertIsNone(tm.parse_log_line("2026-12-14 12:30:45 999.999.1.1 evil.com"))
        self.assertIsNone(tm.parse_log_line("invalid-date 12:30:45 8.8.8.8 google.com"))
        self.assertIsNone(tm.parse_log_line("2026-12-14 12:30:45 8.8.8.8"))

    def test_is_internal_ip(self):
        """Проверка определения внутренних и внешних IP-адресов."""
        self.assertTrue(tm.is_internal("192.168.1.12"))
        self.assertTrue(tm.is_internal("10.0.0.5"))
        self.assertTrue(tm.is_internal("172.16.5.10"))
        self.assertTrue(tm.is_internal("127.0.0.1"))
        self.assertFalse(tm.is_internal("85.101.222.222"))
        self.assertFalse(tm.is_internal("not-an-ip"))

    def test_calc_risk_score_formula_and_caps(self):
        """Проверка формулы расчёта risk_score и ограничений максимума (насыщения)."""
        # Максимальный риск: CVSS=10 (40), VT>=10 (40), requests>=2*50 (20) -> 100.0
        self.assertEqual(tm.calc_risk_score(10.0, 15, 120, 50), 100.0)
        # Нулевой риск
        self.assertEqual(tm.calc_risk_score(0.0, 0, 0, 50), 0.0)
        # Комбинированный случай: CVSS=9.8 (39.2) + VT=3 (12.0) + req=87/100 (17.4) = 68.6
        self.assertEqual(tm.calc_risk_score(9.8, 3, 87, 50), 68.6)

    def test_risk_level_boundaries(self):
        """Проверка пороговых значений для всех 4 уровней риска."""
        self.assertEqual(tm.risk_level(75.0), tm.CRITICAL)
        self.assertEqual(tm.risk_level(92.4), tm.CRITICAL)
        self.assertEqual(tm.risk_level(50.0), tm.HIGH)
        self.assertEqual(tm.risk_level(74.9), tm.HIGH)
        self.assertEqual(tm.risk_level(25.0), tm.MEDIUM)
        self.assertEqual(tm.risk_level(49.9), tm.MEDIUM)
        self.assertEqual(tm.risk_level(24.9), tm.LOW)
        self.assertEqual(tm.risk_level(0.0), tm.LOW)

    def test_extract_cvss_priority(self):
        """Проверка приоритета версий CVSS (v4.0 -> v3.1 -> v3.0 -> v2) и выбора максимума."""
        cve_v31 = {
            "metrics": {
                "cvssMetricV31": [
                    {"cvssData": {"baseScore": 7.5}},
                    {"cvssData": {"baseScore": 9.8}},
                ],
                "cvssMetricV2": [{"cvssData": {"baseScore": 10.0}}],
            }
        }
        # Должен взяться максимум из v3.1 (9.8), игнорируя v2
        self.assertEqual(tm.extract_cvss(cve_v31), 9.8)
        self.assertEqual(tm.extract_cvss({}), 0.0)

    def test_dangerous_vulns_filtering_and_sorting(self):
        """Проверка отбора уязвимостей по порогу CVSS и сортировки по убыванию."""
        vulns_by_sw = {
            "apache 2.4.49": [
                {"id": "CVE-1", "title": "low", "cvss": 5.3},
                {"id": "CVE-2", "title": "crit", "cvss": 9.8},
            ],
            "openssh 7.2": [
                {"id": "CVE-3", "title": "high", "cvss": 7.5},
            ],
        }
        res = tm.dangerous_vulns(vulns_by_sw, threshold=7.0)
        self.assertEqual(len(res), 2)
        self.assertEqual(res[0]["id"], "CVE-2")
        self.assertEqual(res[1]["id"], "CVE-3")

    def test_build_threats_correlation_and_respond(self):
        """Проверка корреляции всех источников по IP и логики реагирования."""
        rows = [
            {"time": "2026-12-14 10:00:00", "ip": "85.101.222.222", "domain": f"d{i}.evil.xyz"}
            for i in range(60)
        ] + [
            {"time": "2026-12-14 10:01:00", "ip": "192.168.1.10", "domain": "google.com"}
            for _ in range(5)
        ]
        df = pd.DataFrame(rows)
        services = {
            "85.101.222.222": ["apache http server 2.4.49"],
            "192.168.1.10": ["nginx 1.24"],
        }
        vt = {"85.101.222.222": 8}
        vulns_by_sw = {
            "apache http server 2.4.49": [
                {"id": "CVE-2021-42013", "title": "RCE", "cvss": 9.8}
            ],
            "nginx 1.24": [],
        }
        cfg = tm.Config(offline=True, request_threshold=50, cvss_threshold=7.0)

        threats = tm.build_threats(df, services, vt, vulns_by_sw, cfg)
        # Легитимный внутренний IP 192.168.1.10 не должен попасть в угрозы
        self.assertEqual(len(threats), 1)
        t = threats[0]
        self.assertEqual(t["ip"], "85.101.222.222")
        # 0.4*98 + 0.4*80 + 0.2*60 = 39.2 + 32.0 + 12.0 = 83.2 -> CRITICAL
        self.assertEqual(t["risk_score"], 83.2)
        self.assertEqual(t["risk_level"], tm.CRITICAL)

        blocked = tm.respond(threats, cfg)
        self.assertEqual(blocked, ["85.101.222.222"])
        self.assertEqual(t["action"], "blocked (tg mock)")


if __name__ == "__main__":
    unittest.main()
