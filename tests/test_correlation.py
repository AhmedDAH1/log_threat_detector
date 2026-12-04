import unittest
from datetime import datetime

from detection.base import Alert
from detection.correlation import correlate_alerts, CORRELATED_TYPES


def alert(alert_type, ip="203.0.113.7"):
    return Alert(alert_type, "HIGH", ip, "test", datetime(2026, 12, 10, 7, 0, 0), ["line"])


class TestCorrelation(unittest.TestCase):

    def test_two_vectors(self):
        result = correlate_alerts([alert("BRUTE_FORCE"), alert("PORT_SCAN")])
        self.assertEqual([a.alert_type for a in result], ["COORDINATED_ATTACK"])
        self.assertEqual(result[0].severity, "CRITICAL")

    def test_all_three_vectors_is_full_compromise(self):
        result = correlate_alerts([
            alert("BRUTE_FORCE"), alert("PORT_SCAN"), alert("SUSPICIOUS_USER_AGENT"),
        ])
        self.assertEqual([a.alert_type for a in result], ["FULL_COMPROMISE_ATTEMPT"])

    def test_different_ips_do_not_correlate(self):
        result = correlate_alerts([alert("BRUTE_FORCE", "1.1.1.1"), alert("PORT_SCAN", "2.2.2.2")])
        self.assertEqual(result, [])

    def test_evidence_is_merged(self):
        result = correlate_alerts([alert("PORT_SCAN"), alert("SUSPICIOUS_USER_AGENT")])
        self.assertEqual(result[0].alert_type, "RECONNAISSANCE")
        self.assertEqual(len(result[0].evidence), 2)

    def test_correlated_types_listed(self):
        self.assertIn("FULL_COMPROMISE_ATTEMPT", CORRELATED_TYPES)
        self.assertNotIn("BRUTE_FORCE", CORRELATED_TYPES)


if __name__ == "__main__":
    unittest.main()
