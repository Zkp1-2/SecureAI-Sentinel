from support import app, session
from fastapi.testclient import TestClient
from unittest import TestCase
from unittest.mock import patch
import secrets


class TestOps(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.viewer = session("viewer")
        cls.admin = session("admin")
        cls.analyst = session("analyst")

    def test_policy(self):
        self.assertEqual(TestClient(app).get("/api/assets").status_code, 401)
        self.assertEqual(self.viewer.get("/api/assets").status_code, 200)
        self.assertEqual(self.viewer.post("/api/assets", json={}).status_code, 403)
        self.assertEqual(self.analyst.get("/api/events").status_code, 403)
        self.assertEqual(self.analyst.get("/api/users").status_code, 403)
        self.assertEqual(self.admin.get("/api/events").status_code, 200)
        self.assertNotIn("digest", self.admin.get("/api/users").text)

    def test_workflow(self):
        c = self.analyst
        a = c.post(
            "/api/assets",
            json=dict(name=secrets.token_hex(), criticality=4, exposed=True),
        ).json()["id"]
        p = c.post("/api/projects", json={"name": "Operations"}).json()["id"]
        r = c.post(
            "/api/analyze",
            json={
                "text": "Stored XSS in a user profile page.",
                "use_llm": False,
                "title": "=unsafe",
            },
        ).json()
        n = c.post("/api/analyses", json=dict(analysis=r, project_id=p)).json()["id"]
        c.post(
            "/api/findings/status",
            json=dict(analysis_id=n, finding_index=0, status="Fixed"),
        ).raise_for_status()
        self.assertEqual(
            c.get(f"/api/analyses/{n}").json()["findings"][0]["status"], "Fixed"
        )
        task = c.post(
            "/api/tasks",
            json=dict(analysis_id=n, asset_id=a, owner="QA", due="2020-04-01"),
        ).json()
        url = f"/api/tasks/{task['id']}?state=Fixed"
        self.assertEqual(self.viewer.patch(url).status_code, 403)
        c.patch(url).raise_for_status()
        self.assertFalse(
            next(t for t in c.get("/api/tasks").json() if t["id"] == task["id"])[
                "overdue"
            ]
        )
        self.assertIn("'=unsafe", c.get("/api/reports/csv").text)
        self.assertTrue(c.get("/api/reports/pdf").content.startswith(b"%PDF"))
        self.assertTrue(
            c.post(
                "/api/copilot", json=dict(analysis_id=n, question="Explain risk")
            ).json()["answer"]
        )

    @patch("app.services.operations.requests.get")
    def test_nvd(self, get):
        get.return_value.json.return_value = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2020-1111",
                        "metrics": {
                            "cvssMetricV31": [
                                {"cvssData": {"version": "3.1", "baseScore": 8.2}}
                            ]
                        },
                    }
                }
            ]
        }
        self.assertEqual(
            self.analyst.post("/api/enrich?cve=CVE-2020-1111").json()["score"], 8.2
        )
