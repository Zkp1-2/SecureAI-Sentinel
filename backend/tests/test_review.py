from support import session
from unittest import TestCase
from unittest.mock import patch, Mock
from pathlib import Path
from app.main import orchestrator
from app.services import intelligence as intel

A, B = "CVE-2024-12345", "CVE-2024-67890"
TEXT = f"Dependency review for {A.lower()}, {A} and {B}."
client = session("analyst")


class ReviewTests(TestCase):
    def setUp(self):
        intel.catalog.cache_clear()
        self.addCleanup(intel.catalog.cache_clear)

    @patch.object(intel.requests, "get")
    def test_default_offline(self, get):
        response = client.post("/api/analyze", json={"text": TEXT, "use_llm": False})
        self.assertEqual(response.status_code, 200)
        get.assert_not_called()
        result = response.json()
        self.assertEqual(len(result["metadata"]["intelligence"]["rows"]), 2)
        self.assertIn("CVE review queue", result["final_report"])

    @patch.object(intel.requests, "get")
    def test_feed_order_and_privacy(self, get):
        get.side_effect = [
            Mock(json=lambda: {"dateReleased":"2026-01-01", "vulnerabilities":[{"cveID":B}]}),
            Mock(json=lambda: {"data":[{"cve":A, "epss":"0.9", "date":"2026-01-01"}]})]
        rows = intel.triage(TEXT, True)["rows"]
        self.assertEqual([r["review"] for r in rows], ["Urgent", "Elevated"])
        self.assertNotIn("Dependency", str(get.call_args_list))
        self.assertEqual(get.call_args.kwargs["params"]["cve"], A + "," + B)

    @patch.object(intel.requests, "get")
    def test_file_and_partial_failure(self, get):
        get.side_effect = [intel.requests.Timeout(), Mock(json=lambda: {
            "data":[{"cve":A, "epss":"0", "date":"2026-01-01"}]})]
        data = (Path(__file__).resolve().parents[2] / "samples/trivy_sample.json").read_bytes()
        response = client.post("/api/analyze-file?online_intel=true&use_llm=false",
                               files={"file":("trivy.json", data, "application/json")})
        row = response.json()["metadata"]["intelligence"]["rows"][0]
        self.assertEqual(row["epss"], 0)
        self.assertIsNone(row["kev"])
        self.assertEqual(row["review"], "Verify")

    @patch.object(intel.requests, "get")
    def test_no_ids(self, get):
        self.assertFalse(intel.triage("nothing here", True)["rows"])
        get.assert_not_called()

    def test_limit(self):
        data = intel.triage(" ".join(f"CVE-2024-{1000+i}" for i in range(52)))
        self.assertEqual(data["omitted"], 2)

    def test_retrieval(self):
        kb = orchestrator.knowledge_base
        self.assertIn("SQL Injection", kb.search("SQL injection")[0]["section"])
        self.assertEqual(kb.search("zzzzzzq"), [])

    def test_llm_preserves_risk(self):
        original = orchestrator.analyze("test", TEXT, False)
        result = orchestrator._merge_llm_output({"risk":{"score":0}, "defenses":["Review"]},
            original.findings, original.risk, [], [], [])
        self.assertEqual(result[1].score, original.risk.score)
        self.assertEqual(result[3], ["Review"])
