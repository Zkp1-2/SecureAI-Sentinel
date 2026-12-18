"""Optional loopback integration test. Run from backend with the local models installed."""
import os
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

os.environ.update(LLM_PROVIDER="ollama", OLLAMA_BASE_URL="http://127.0.0.1:11434",
                  OLLAMA_MODEL="qwen2.5:3b", LLM_TIMEOUT_SECONDS="90")
os.environ.pop("TEST_DATABASE_URL", None)
from support import session
from app.main import orchestrator

client = session("analyst")
text = "Review outdated dependency CVE-2024-12345 in a test package."
baseline = orchestrator.analyze("Local QA", text, False)
enhanced = orchestrator.analyze("Local QA", text, True)
print("Analysis", enhanced.metadata["llm_mode"], enhanced.metadata["llm_error"], flush=True)
assert enhanced.risk == baseline.risk and enhanced.findings == baseline.findings
assert enhanced.metadata["llm_mode"] == "ollama:qwen2.5:3b"
project = client.post("/api/projects", json={"name": "Live QA"}).json()
report = client.post("/api/analyses", json={"project_id": project["id"], "analysis": baseline.model_dump()}).json()
for question in ("Explain the risk in two sentences", "How can the team fix this issue?",
                 "Giải thích rủi ro này bằng tiếng Việt.", "Làm cách nào để khắc phục?"):
    start = time.perf_counter()
    result = client.post("/api/copilot", json={
        "analysis_id": report["id"], "question": question, "local_ai": True
    }).raise_for_status().json()
    print(round(time.perf_counter() - start, 2), str(result).encode("ascii", "backslashreplace").decode(), flush=True)
    assert result["mode"] == "qwen2.5:3b" and result["sources"]
    if not question.isascii():
        assert not result["answer"].isascii()
    assert result["validation"] == "identifier and score checks passed"
    assert "ssrf" not in result["answer"].lower()
    assert "deserializ" not in result["answer"].lower()
    assert "server-side request forgery" not in result["answer"].lower()
    assert result["retrieval"] == ("pgvector" if os.getenv("VECTOR_DATABASE_URL") else "memory")
print("PASS local AI")
