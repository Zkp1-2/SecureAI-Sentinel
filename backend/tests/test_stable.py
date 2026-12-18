"""Regression checks using only synthetic data and bundled sample reports."""

from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

from support import session
from app.main import orchestrator
from app.services.llm_client import LLMClient
from app.evaluation.benchmark import run_benchmark


class StableTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analyst = session("analyst")
        cls.viewer = session("viewer")

    def test_version_matches_health_schema_and_report(self):
        version = self.viewer.get("/health").raise_for_status().json()["version"]
        self.assertEqual(self.viewer.app.openapi()["info"]["version"], version)
        self.assertEqual(self.viewer.get("/").json()["version"], f"v{version}")
        result = orchestrator.analyze("QA", "Review outdated dependency CVE-2024-12345", False)
        self.assertEqual(result.metadata["version"], f"v{version}")

    def test_restricted_actions(self):
        for path in ("analyze", "projects", "tasks", "copilot", "findings/status"):
            with self.subTest(path=path):
                self.assertEqual(self.viewer.post("/api/" + path, json={}).status_code, 403)
        for client in (self.viewer, self.analyst):
            for path in ("knowledge/reload", "users"):
                self.assertEqual(client.post("/api/" + path, json={}).status_code, 403)
        self.assertEqual(self.viewer.get("/api/benchmark").status_code, 403)
        self.assertEqual(self.viewer.get("/api/reports/json").status_code, 200)

    def test_sample_uploads_offline(self):
        samples = Path(__file__).resolve().parents[2] / "samples"
        with patch("requests.sessions.Session.request") as network:
            for name, scanner in (
                ("generic_vulns.csv", "Generic CSV"), ("nmap_sample.xml", "Nmap"),
                ("semgrep_sample.json", "Semgrep"), ("trivy_sample.json", "Trivy"),
                ("zap_sample.json", "OWASP ZAP"),
            ):
                with self.subTest(name=name):
                    response = self.analyst.post(
                        "/api/analyze-file", files={"file": (name, (samples / name).read_bytes())}
                    )
                    response.raise_for_status()
                    source = response.json()["metadata"]["source"]
                    self.assertEqual(source["scanner"], scanner)
                    self.assertGreater(source["finding_count"], 0)
            network.assert_not_called()

    def test_incomplete_scanner_records(self):
        for content in (b'{"Results":[{"Vulnerabilities":[null]}]}',
                        b'{"results":[{"check_id":"qa","extra":null}]}',
                        b'{"site":[{"alerts":[null]}]}'):
            with self.subTest(content=content):
                response = self.analyst.post(
                    "/api/analyze-file", files={"file": ("sample.json", content)}
                )
                self.assertEqual(response.status_code, 400)

    def test_upload_limits(self):
        for name, data, status in (("short.txt", b"short", 400), ("test.bin", b"abc", 400),
                                   ("large.txt", b"x" * (10 * 1024 * 1024 + 1), 413)):
            with self.subTest(name=name):
                response = self.analyst.post("/api/analyze-file", files={"file": (name, data)})
                self.assertEqual(response.status_code, status)

    @patch("app.services.llm_client.requests.post")
    def test_ollama_bad_response_falls_back(self, post):
        text = "Review outdated dependency CVE-2024-12345"
        baseline = orchestrator.analyze("QA", text, False)
        llm = LLMClient()
        llm.provider = "ollama"
        with patch.object(orchestrator, "llm", llm):
            for content in ('["review"]', "not JSON", "{}", "null"):
                with self.subTest(content=content):
                    post.return_value.json.return_value = {"message": {"content": content}}
                    result = orchestrator.analyze("QA", text, True)
                    self.assertEqual(result.metadata["llm_mode"], "fallback_after_ollama_error")
                    self.assertEqual(result.risk, baseline.risk)
                    self.assertEqual(result.defenses, baseline.defenses)

    def test_fixture_baseline(self):
        report = run_benchmark(orchestrator, use_llm=False)
        self.assertGreaterEqual(report.total_cases, 8)
        for row in report.results:
            with self.subTest(case=row.case_id):
                self.assertCountEqual(row.expected_categories, row.detected_categories)
                self.assertTrue(row.severity_pass)

    @patch("app.evaluation.benchmark.load_cases")
    def test_benchmark_counts_extra_and_missing_labels(self, cases):
        cases.return_value = [Mock(id="qa", title="QA", text="Example",
                                   expected_categories=["A", "B"], expected_min_severity="Medium")]
        pipeline = Mock()
        result = pipeline.analyze.return_value
        result.findings = [Mock(category=c) for c in ("A", "A", "C", "D")]
        result.risk.severity, result.risk.score = "High", 75
        report = run_benchmark(pipeline)
        self.assertEqual(report.extra_categories, 2)
        self.assertEqual(report.missed_categories, 1)
        self.assertEqual(report.micro_category_precision, 0.3333)
        self.assertEqual(report.micro_category_recall, 0.5)
        self.assertEqual(report.micro_category_f1, 0.4)
        self.assertEqual(report.above_minimum_cases, 1)

    @patch("app.services.llm_client.requests.post")
    def test_ollama_narrative_only(self, post):
        llm = LLMClient()
        llm.provider = "ollama"
        post.return_value.json.return_value = {
            "message": {"content": '{"defenses":["Review"], "risk":{"score":0}}'}
        }
        result = llm.analyze_json("system", "sample", request_override=True)
        self.assertTrue(result.enabled)
        self.assertEqual(result.parsed_json, {"defenses": ["Review"]})
        self.assertEqual(post.call_args.args[0], llm.ollama_base_url.rstrip("/") + "/api/chat")
