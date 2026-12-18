from io import BytesIO
import os
import secrets
import time
from unittest import TestCase
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pyotp
from pypdf import PdfReader
from support import storage
from app.services import access, grounding, learning, watch, operations
from app.services.storage import workspace
from app.services.summary_pdf import render
from app.main import orchestrator
from enroll_mfa import enroll


class WorkspaceTests(TestCase):
    def setUp(self):
        # Each test has a fresh rate limiter. The app's workspace and session code is shared.
        service = FastAPI()
        access.install(service, storage)
        operations.install(service, storage, orchestrator)
        learning.install(service, storage)
        self.client = TestClient(service)
        self.other = TestClient(service, headers={"X-Workspace": "qa-blue"})
        self.name = secrets.token_hex(8)
        self.password = secrets.token_hex(16)
        self.login = dict(name=self.name, password=self.password)
        for team in ("default", "qa-blue"):
            token = workspace.set(team)
            try:
                with storage._connect() as db:
                    db.execute("INSERT INTO users VALUES(?,?,?)",
                               (self.name, access.hasher.hash(self.password), "admin"))
            finally:
                workspace.reset(token)

    def sign_in(self, client, otp=""):
        result = client.post("/api/login", json={**self.login, "otp": otp}).raise_for_status().json()
        client.headers["Authorization"] = "Bearer " + result["token"]

    def test_same_name_separate_databases(self):
        self.sign_in(self.client)
        self.sign_in(self.other)
        self.other.post("/api/assets", json=dict(name=self.name, criticality=5, exposed=True)).raise_for_status()
        self.assertIn(self.name, self.other.get("/api/assets").text)
        self.assertNotIn(self.name, self.client.get("/api/assets").text)
        for team in ("qa-blue", "unknown"):
            response = self.client.get("/api/assets", headers={"X-Workspace": team})
            self.assertEqual(response.status_code, 401)
        self.assertEqual(self.other.get("/api/session").json()["workspace"], "qa-blue")
        self.assertEqual(self.client.get("/api/session").json()["workspace"], "default")

    def test_enrollment_revokes_and_prevents_replay(self):
        cipher = patch.dict(os.environ, SENTINEL_MFA_KEY=secrets.token_hex(32))
        cipher.start()
        self.addCleanup(cipher.stop)
        self.sign_in(self.client)
        seed = pyotp.random_base32()
        totp = pyotp.TOTP(seed)
        previous = int(time.time()) - 30
        with patch("time.time", return_value=previous):
            enroll(storage, self.name, self.password, seed, totp.at(previous))
            with storage._connect() as db:
                stored = db.execute("SELECT seed FROM factors WHERE name=?", (self.name,)).fetchone()
                self.assertNotIn(seed, stored["seed"])
            response = self.client.post("/api/login", json={**self.login, "otp": totp.at(previous)})
            self.assertEqual(response.status_code, 401)
        self.assertEqual(self.client.get("/api/session").status_code, 401)
        self.assertEqual(self.client.post("/api/login", json=self.login).status_code, 401)
        with patch("time.time", return_value=previous + 30):
            code = totp.at(previous + 30)
            self.sign_in(self.client, code)
            self.assertTrue(self.client.get("/api/session").json()["mfa"])
            self.assertEqual(self.client.post("/api/login", json={**self.login, "otp": code}).status_code, 401)

    def test_individual_revocation(self):
        self.sign_in(self.client)
        old = self.client.headers["Authorization"]
        self.sign_in(self.client)
        sessions = self.client.get("/api/session").json()["sessions"]
        self.assertEqual(len(sessions), 2)
        prior = next(x for x in sessions if not x["current"])
        self.client.delete("/api/session/" + prior["sid"]).raise_for_status()
        self.assertEqual(self.client.get("/api/assets", headers={"Authorization": old}).status_code, 401)
        self.client.delete("/api/session/current").raise_for_status()
        self.assertEqual(self.client.get("/api/session").status_code, 401)

    def test_training_gate(self):
        self.sign_in(self.other)
        self.assertFalse(self.other.get("/api/learning").json()["ready"])
        self.assertEqual(self.other.post("/api/learning/train").status_code, 409)

    def test_monitor_key_and_redaction(self):
        token = secrets.token_hex(32)
        self.sign_in(self.client)
        self.assertIn("counts", self.client.get("/api/watch").json())
        with patch.dict(os.environ, SENTINEL_METRICS_TOKEN=""):
            self.assertEqual(self.client.get("/metrics").status_code, 404)
        with patch.dict(os.environ, SENTINEL_METRICS_TOKEN=token):
            self.assertEqual(self.client.get("/metrics").status_code, 401)
            reply = self.client.get("/metrics", headers={"Authorization": "Bearer " + token})
            self.assertIn("sentinel_open_tasks ", reply.text)
            self.assertNotIn(self.name, reply.text)
            self.assertNotIn("owner", reply.text)

    def test_vi_fallback(self):
        self.sign_in(self.client)
        project = storage.create_project("Vietnamese QA")
        report = orchestrator.analyze("QA", "Review outdated dependency CVE-2024-12345", False)
        number = storage.save_analysis(project["id"], report)["id"]
        with patch("app.rag.hybrid.local_post", side_effect=ValueError("offline")):
            result = self.client.post("/api/copilot", json=dict(
                analysis_id=number, question="Giải thích rủi ro", local_ai=True)).raise_for_status().json()
        self.assertIn(f"{report.risk.score}/100", result["answer"])
        self.assertIn("rủi ro", result["answer"])


class OperationsTests(TestCase):
    def test_detector(self):
        self.assertEqual(grounding.unsupported("CVE-2021-9999", "", 40), "unsupported identifier")
        self.assertEqual(grounding.unsupported("95/100", "", 40), "score mismatch")
        self.assertIsNone(grounding.unsupported("CVE-2020-1234 40/100", "CVE-2020-1234", 40))

    def test_priority_evaluation(self):
        rows = [dict(recorded=str(n), urgent=n%2, cvss=n%10, epss=.1, kev=0, criticality=3,
                     exposed=1, patch_available=0, age_days=n) for n in range(60)]
        with self.assertRaises(ValueError):
            learning.train(rows[:49])
        model = learning.train(rows)
        self.assertEqual(model["split"], 48)
        self.assertEqual(set(model["weights"]), set(learning.FIELDS))
        self.assertFalse(learning.readiness([{**r, "urgent": 0} for r in rows])["ready"])
        self.assertFalse(learning.readiness([{**r, "recorded": "same"} for r in rows])["ready"])

    def test_alert_lifecycle(self):
        row = dict(id=5, state="Open", overdue=True, exposed=1, criticality=4,
                   name="QA", owner="tester", due="2020-01-01", score=70)
        self.assertEqual(watch.evaluate([row])["counts"]["escalations"], 1)
        row["state"] = "Fixed"
        self.assertFalse(watch.evaluate([row])["alerts"])

    def test_pdf_pagination(self):
        data = [dict(id=n, title="Long test " * 32, severity="High", score=80,
                     created_at="2026-12-18") for n in range(16)]
        pdf = PdfReader(BytesIO(render(data, watch.evaluate([])["counts"])))
        self.assertEqual(len(pdf.pages), 2)
        self.assertIn("2 / 2", pdf.pages[-1].extract_text())
