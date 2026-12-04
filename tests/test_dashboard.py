import os
import unittest
from datetime import datetime

from dashboard import server
from dashboard.simulator import Simulator, scenario_brute_force, scenario_kill_chain
from detection.base import Alert

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def alert(alert_type, ip="203.0.113.7", severity="HIGH"):
    return Alert(alert_type, severity, ip, "test alert", datetime(2026, 12, 10, 7, 0, 0), ["a log line"])


class TestDashboard(unittest.TestCase):

    def setUp(self):
        os.environ.pop("DASHBOARD_CONTROLS", None)
        self.client = server.app.test_client()
        self.assertEqual(self.client.post("/api/reset", json={}).status_code, 200)

    def state(self):
        return self.client.get("/api/state").get_json()

    def test_push_alert_ignores_duplicates(self):
        self.assertIsNotNone(server.push_alert(alert("BRUTE_FORCE")))
        self.assertIsNone(server.push_alert(alert("BRUTE_FORCE")))
        self.assertEqual(self.state()["totals"]["alerts"], 1)

    def test_correlation_escalates_as_alerts_arrive(self):
        server.push_alert(alert("PORT_SCAN"))
        server.push_alert(alert("SUSPICIOUS_USER_AGENT", severity="MEDIUM"))
        server.push_alert(alert("BRUTE_FORCE"))
        types = [a["alert_type"] for a in self.state()["alerts"]]
        self.assertIn("RECONNAISSANCE", types)
        self.assertIn("FULL_COMPROMISE_ATTEMPT", types)

    def test_state_only_sends_what_is_new(self):
        server.push_alert(alert("BRUTE_FORCE"))
        first = self.state()
        again = self.client.get(f"/api/state?epoch={first['epoch']}&alert={first['alerts'][-1]['id']}").get_json()
        self.assertFalse(again["fresh"])
        self.assertEqual(again["alerts"], [])

    def test_alert_carries_mitre_and_requirement(self):
        server.push_alert(alert("BRUTE_FORCE"))
        a = self.state()["alerts"][0]
        self.assertEqual(a["mitre"][0]["id"], "T1110")
        self.assertEqual(a["frs"], ["FR-02"])
        fr = {r["id"]: r["status"] for r in self.state()["requirements"]["functional"]}
        self.assertEqual(fr["FR-02"], "done")
        self.assertEqual(fr["FR-03"], "pending")

    def test_changes_need_a_json_body(self):
        r = self.client.post("/api/simulate", data="scenario=brute_force",
                             content_type="application/x-www-form-urlencoded")
        self.assertEqual(r.status_code, 400)

    def test_controls_can_be_turned_off(self):
        os.environ["DASHBOARD_CONTROLS"] = "off"
        try:
            self.assertEqual(self.client.post("/api/reset", json={}).status_code, 403)
            self.assertFalse(self.state()["controls"])
        finally:
            os.environ.pop("DASHBOARD_CONTROLS")

    def test_unknown_scenario_is_rejected(self):
        self.assertEqual(self.client.post("/api/simulate", json={"scenario": "nope"}).status_code, 400)

    def test_upload_runs_the_real_detectors(self):
        with open(os.path.join(ROOT, "logs", "apache.log"), encoding="utf-8") as f:
            r = self.client.post("/api/upload", json={"name": "apache.log", "content": f.read()})
        body = r.get_json()
        self.assertEqual(body["type"], "web server access log")
        self.assertGreater(body["found"], 0)
        self.assertIn("SUSPICIOUS_USER_AGENT", {a["alert_type"] for a in self.state()["alerts"]})

    def test_reset_starts_a_new_session(self):
        server.push_alert(alert("BRUTE_FORCE"))
        epoch = self.state()["epoch"]
        self.client.post("/api/reset", json={})
        s = self.state()
        self.assertNotEqual(s["epoch"], epoch)
        self.assertEqual(s["totals"]["alerts"], 0)


class TestSimulator(unittest.TestCase):
    """Feed scenario lines straight through (no delays) and check what the detectors raise."""

    def run_scenario(self, steps):
        raised = []
        sim = Simulator(on_line=lambda source, text: None,
                        on_alert=lambda a, ms, origin: raised.append(a))
        for source, line, _delay in steps:
            sim._feed(source, line)
        return raised

    def test_brute_force_scenario(self):
        raised = self.run_scenario(scenario_brute_force())
        brute = [a for a in raised if a.alert_type == "BRUTE_FORCE"]
        self.assertEqual(len(brute), 1)
        # The HTML username is in the evidence, so the UI shows it escaped (NFR-05)
        self.assertTrue(any("<script>" in line for line in brute[0].evidence))

    def test_kill_chain_hits_every_vector_from_one_ip(self):
        raised = self.run_scenario(scenario_kill_chain())
        types = {a.alert_type for a in raised}
        self.assertTrue({"PORT_SCAN", "SUSPICIOUS_USER_AGENT", "BRUTE_FORCE"} <= types)
        self.assertEqual(len({a.source_ip for a in raised}), 1)

    def test_benign_traffic_raises_nothing(self):
        from dashboard.simulator import benign
        self.assertEqual(self.run_scenario([(*benign(), 0) for _ in range(60)]), [])


if __name__ == "__main__":
    unittest.main()
