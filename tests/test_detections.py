import unittest
from detections import detect_brute_force, detect_success_after_failures, detect_web_attacks, detect_port_scan

class DetectionTests(unittest.TestCase):
    def test_brute_force_detected(self):
        rows = [{"timestamp": f"2026-12-01 10:0{i}:00", "source_ip": "192.0.2.10",
                 "username": "analyst", "status": "failed"} for i in range(5)]
        self.assertEqual(len(detect_brute_force(rows)), 1)

    def test_success_after_failures_detected(self):
        rows = [{"timestamp": f"2026-12-01 10:0{i}:00", "source_ip": "192.0.2.11",
                 "username": "admin", "status": "failed"} for i in range(5)]
        rows.append({"timestamp": "2026-12-01 10:06:00", "source_ip": "192.0.2.11",
                     "username": "admin", "status": "success"})
        self.assertEqual(len(detect_success_after_failures(rows)), 1)

    def test_sql_injection_detected(self):
        rows = [{"timestamp": "2026-12-01 10:00:00", "source_ip": "192.0.2.12",
                 "request": "/login?q=' OR 1=1"}]
        self.assertTrue(any(a["rule"] == "Possible SQL Injection" for a in detect_web_attacks(rows)))

    def test_port_scan_detected(self):
        rows = [{"timestamp": f"2026-12-01 10:00:{i:02d}", "source_ip": "192.0.2.13",
                 "destination_port": str(20+i)} for i in range(10)]
        self.assertEqual(len(detect_port_scan(rows)), 1)

if __name__ == "__main__":
    unittest.main()
