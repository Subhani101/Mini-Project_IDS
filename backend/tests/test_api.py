"""Integration and unit tests for the NIDS Flask backend."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

import pyotp

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("NIDS_SECRET_KEY", "test-secret-key-for-unit-tests-only-32bytes")

import config  # noqa: E402
import db  # noqa: E402
from app import create_app  # noqa: E402
from detection_engine import RuleDetectionEngine  # noqa: E402


class NidsBackendTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        config.DB_PATH = Path(self.tmp.name) / "test_nids.db"
        config.SECRET_KEY = "test-secret-key-for-unit-tests-only-32bytes"
        self.app = create_app()
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def _login(self, email: str, password: str) -> str:
        res = self.client.post("/api/v1/auth/login", json={"email": email, "password": password})
        self.assertEqual(res.status_code, 200)
        body = res.get_json()
        temp_tok = body["otpSessionToken"]
        conn = db.get_connection()
        try:
            row = db.get_user_by_email(conn, email)
            secret = row["mfa_secret"]
        finally:
            conn.close()
        otp_code = pyotp.TOTP(secret).now()
        otp_res = self.client.post(
            "/api/v1/auth/otp/verify",
            json={"otpSessionToken": temp_tok, "otp": otp_code},
        )
        self.assertEqual(otp_res.status_code, 200)
        return otp_res.get_json()["token"]

    def test_auth_and_rbac(self):
        # Unauthenticated request rejected
        res = self.client.get("/api/v1/monitor/status")
        self.assertEqual(res.status_code, 401)

        # Analyst cannot start monitoring or read monitor settings
        analyst_tok = self._login("analyst01@campus.edu", "nids2026")
        res = self.client.post(
            "/api/v1/monitor/start",
            headers={"Authorization": f"Bearer {analyst_tok}"},
            json={"mode": "simulation"},
        )
        self.assertEqual(res.status_code, 403)

        res = self.client.get(
            "/api/v1/monitor/settings",
            headers={"Authorization": f"Bearer {analyst_tok}"},
        )
        self.assertEqual(res.status_code, 403)

    def test_monitor_start_stop_and_coverage(self):
        admin_tok = self._login("admin@campus.edu", "admin2026")
        headers = {"Authorization": f"Bearer {admin_tok}"}

        res = self.client.post("/api/v1/monitor/start", headers=headers, json={"mode": "simulation", "interface": "Ethernet"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["state"], "monitoring")

        cov = self.client.get("/api/v1/monitor/coverage", headers=headers)
        self.assertEqual(cov.status_code, 200)
        self.assertTrue(cov.get_json()["service"]["database_ok"])

        stop_res = self.client.post("/api/v1/monitor/stop", headers=headers)
        self.assertEqual(stop_res.status_code, 200)
        self.assertEqual(stop_res.get_json()["state"], "stopped")

    def test_detection_engine_rules_and_monitor_exclusion(self):
        engine = RuleDetectionEngine()
        settings = config.DEFAULT_MONITOR_SETTINGS
        hosts = config.DEFAULT_KNOWN_HOSTS

        # Monitor's own IP (192.168.1.40) must NEVER be flagged as suspicious
        mon_res = engine.evaluate_flow(
            {
                "src_ip": "192.168.1.40",
                "dst_ip": "192.168.1.20",
                "dst_port": 80,
                "protocol": "TCP",
                "packets": 50,
                "bytes": 3000,
                "completed": False,
                "batch_connections": 40,
                "source": "simulation",
            },
            settings,
            hosts,
        )
        self.assertEqual(mon_res["flow"]["status"], "normal")
        self.assertIsNone(mon_res["alert"])

        # Normal user (System C) completed request -> normal, no alert
        norm_res = engine.evaluate_flow(
            {
                "src_ip": "192.168.1.30",
                "dst_ip": "192.168.1.20",
                "dst_port": 80,
                "protocol": "TCP",
                "packets": 10,
                "bytes": 2400,
                "completed": True,
                "source": "simulation",
            },
            settings,
            hosts,
        )
        self.assertEqual(norm_res["flow"]["status"], "normal")
        self.assertIsNone(norm_res["alert"])

        # Suspicious burst (System A) -> creates alert, repeated burst increments times_seen
        s1 = engine.evaluate_flow(
            {
                "src_ip": "192.168.1.10",
                "dst_ip": "192.168.1.20",
                "dst_port": 80,
                "protocol": "TCP",
                "packets": 42,
                "bytes": 2500,
                "completed": False,
                "batch_connections": 30,
                "source": "simulation",
            },
            settings,
            hosts,
            force_rule="burst_new_connections",
        )
        self.assertEqual(s1["alert_action"], "created")
        self.assertEqual(s1["alert"]["times_seen"], 1)

        s2 = engine.evaluate_flow(
            {
                "src_ip": "192.168.1.10",
                "dst_ip": "192.168.1.20",
                "dst_port": 80,
                "protocol": "TCP",
                "packets": 42,
                "bytes": 2500,
                "completed": False,
                "batch_connections": 30,
                "source": "simulation",
            },
            settings,
            hosts,
            force_rule="burst_new_connections",
        )
        self.assertEqual(s2["alert_action"], "updated")
        self.assertEqual(s2["alert"]["id"], s1["alert"]["id"])
        self.assertEqual(s2["alert"]["times_seen"], 2)

    def test_demo_scenarios_and_note_review(self):
        admin_tok = self._login("admin@campus.edu", "admin2026")
        headers = {"Authorization": f"Bearer {admin_tok}"}

        # Scenario 1: Normal traffic -> 0 alerts
        r1 = self.client.post("/api/v1/demo/scenarios/1/run", headers=headers)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(len(r1.get_json()["alerts"]), 0)

        # Scenario 2: Suspicious pattern -> 1 rule-based alert
        r2 = self.client.post("/api/v1/demo/scenarios/2/run", headers=headers)
        self.assertEqual(r2.status_code, 200)
        aid = r2.get_json()["alert_id"]
        self.assertIsNotNone(aid)

        # Saving a note only must NOT change review_status
        rev = self.client.post(f"/api/v1/alerts/{aid}/review", headers=headers, json={"note": "Investigating burst"})
        self.assertEqual(rev.status_code, 200)
        self.assertEqual(rev.get_json()["review_status"], "Unreviewed")
        self.assertEqual(rev.get_json()["analyst_note"], "Investigating burst")

        # Reset demo data clears demo alerts
        rst = self.client.post("/api/v1/demo/reset", headers=headers)
        self.assertEqual(rst.status_code, 200)
        self.assertGreaterEqual(rst.get_json()["cleared_demo_alerts"], 1)


if __name__ == "__main__":
    unittest.main()
