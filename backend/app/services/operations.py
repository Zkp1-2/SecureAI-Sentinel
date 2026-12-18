import csv
import io

from datetime import date
from typing import Literal

import requests
from fastapi import HTTPException, Response, Query
from pydantic import BaseModel, Field
from app.services.summary_pdf import render

from app.services.access import Login, hasher
from app.services.intent_guard import inspect_intent
from app.rag import hybrid
from app.services import watch, grounding
from app.services.decisions import install_decisions


class Account(Login):
    role: Literal["viewer", "analyst", "admin"]


class Asset(BaseModel):
    name: str = Field(min_length=2, max_length=100, pattern=r".*\S.*")
    criticality: int = Field(ge=1, le=5)
    exposed: bool


class Task(BaseModel):
    asset_id: int
    analysis_id: int
    owner: str = Field(min_length=1, max_length=80)
    due: date


class Question(BaseModel):
    language: Literal["auto", "vi", "en"] = "auto"
    local_ai: bool = False
    analysis_id: int
    question: str = Field(min_length=2, max_length=400)


def install(app, storage, pipeline):
    def rows(sql, params=()):
        with storage._connect() as db:
            return [dict(r) for r in db.execute(sql, params)]

    def case(number):
        try:
            return storage.get_analysis_payload(number)
        except ValueError:
            raise HTTPException(404, "Unknown analysis")

    install_decisions(app, storage, case)

    @app.get("/api/users")
    def users():
        return rows("SELECT name,role FROM users ORDER BY name")

    @app.post("/api/users")
    def add_user(data: Account):
        if not rows(
            "INSERT INTO users(name,role,digest) VALUES(?,?,?) ON CONFLICT DO NOTHING RETURNING name",
            (data.name, data.role, hasher.hash(data.password.get_secret_value())),
        ):
            raise HTTPException(409, "Account exists")
        return {"name": data.name}

    @app.get("/api/events")
    def events():
        return rows("SELECT * FROM events ORDER BY id DESC LIMIT 100")

    @app.get("/api/assets")
    def assets():
        return rows("SELECT * FROM assets ORDER BY criticality DESC,name")

    @app.post("/api/assets")
    def add_asset(data: Asset):
        saved = rows(
            "INSERT INTO assets(name,criticality,exposed) VALUES(?,?,?) ON CONFLICT DO NOTHING RETURNING id",
            (data.name.strip(), data.criticality, int(data.exposed)),
        )
        if not saved:
            raise HTTPException(409, "Asset exists")
        return saved[0]

    @app.post("/api/tasks")
    def add_task(data: Task):
        case(data.analysis_id)
        if not rows("SELECT id FROM assets WHERE id=?", (data.asset_id,)):
            raise HTTPException(404, "Unknown asset")
        return rows(
            "INSERT INTO tasks(asset_id,analysis_id,owner,due,state) VALUES(?,?,?,?,?) RETURNING id",
            (data.asset_id, data.analysis_id, data.owner, data.due.isoformat(), "Open"),
        )[0]

    @app.patch("/api/tasks/{number}")
    def change(number: int, state: Literal["Open", "In progress", "Fixed"]):
        result = rows(
            "UPDATE tasks SET state=? WHERE id=? RETURNING id,state", (state, number)
        )
        if not result:
            raise HTTPException(404, "Unknown task")
        return result[0]

    @app.get("/api/tasks")
    def tasks():
        result = rows("""SELECT t.*,a.name,a.criticality,a.exposed,r.title,r.score FROM tasks t
                      JOIN assets a ON a.id=t.asset_id JOIN analyses r ON r.id=t.analysis_id
                      ORDER BY t.due,t.id""")
        for t in result:
            t["overdue"] = t["state"] != "Fixed" and t["due"] < date.today().isoformat()
        return result

    watch.install(app, tasks)

    @app.post("/api/copilot")
    def answer(data: Question):
        item = case(data.analysis_id)
        vi = data.language == "vi" or (data.language == "auto" and any(
            term in data.question.lower() for term in ("rủi ro", "khắc phục", "giải thích", "báo cáo")))
        guard = inspect_intent(data.question, question=True)
        if guard:
            return {"answer": "Chỉ hỗ trợ đọc báo cáo và tư vấn khắc phục." if vi else "Read-only review only. Ask about evidence, risk or mitigation.",
                    "sources": [], "mode": "blocked", "retrieval": "none", "intent_guard": guard}
        kb = pipeline.knowledge_base
        labels = [f["category"] for f in item["findings"][:5]]
        categories = " ".join(labels)
        query = data.question + " " + categories + " " + item["title"][:180]
        hits = kb.search(query, top_k=9)
        q = data.question.lower()
        wants_fix = any(word in q for word in ("fix", "action", "repair", "mitigat", "khắc phục"))
        wants_risk = any(word in q for word in ("risk", "score", "priority", "rủi ro"))
        if wants_fix:
            reply = " ".join(item["defenses"][:3])
        elif wants_risk:
            reply = item["risk"]["rationale"]
        else:
            reply = (
                hits[0]["content"]
                if hits
                else "Insufficient evidence. Review the saved report."
            )
        guard = inspect_intent(query) or inspect_intent(reply) or item.get("metadata", {}).get("intent_guard")
        if guard == "allow":
            guard = None
        mode, retrieval = "rules", "lexical"
        checked = "saved evidence"
        if data.local_ai and not guard:
            hits, retrieval = kb.hybrid.search(query, hits)
            hits = hybrid.focus(hits, labels)
            if not wants_fix and not wants_risk:
                reply = hits[0]["content"] if hits else "Insufficient evidence. Review the saved report."
            guard = inspect_intent(" ".join(h["content"] for h in hits))
            if not guard:
                try:
                    evidence = categories + ". " + reply + f' Score: {item["risk"]["score"]}/100.'
                    suggestion = hybrid.generate(data.question, evidence, hits, "vi" if vi else data.language)
                    guard = inspect_intent(suggestion)
                    issue = grounding.unsupported(suggestion, evidence, item["risk"]["score"])
                    checked = issue or "identifier and score checks passed"
                    if issue:
                        mode = "rules fallback"
                    elif not guard:
                        reply, mode = suggestion, hybrid.CHAT_MODEL
                except hybrid.ERRORS:
                    mode = "rules fallback"
        if vi and mode != hybrid.CHAT_MODEL:
            reply = grounding.vietnamese_summary(item, wants_fix)
        return {
            "validation": checked,
            "intent_guard": guard or "allow",
            "mode": mode,
            "retrieval": retrieval,
            "answer": reply,
            "sources": [h["source"] + " / " + h["section"] for h in hits[:3]],
        }

    @app.post("/api/enrich")
    def nvd(cve: str = Query(pattern=r"^CVE-[0-9]{4}-[0-9]{4,12}$")):
        try:
            response = requests.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"cveId": cve},
                timeout=(3, 6),
            )
            response.raise_for_status()
            found = response.json()["vulnerabilities"]
            if not found:
                raise HTTPException(404, "No NVD record")
            item = found[0]["cve"]
            if item["id"] != cve:
                raise ValueError
            metrics = item.get("metrics", {})
            for key in (
                "cvssMetricV40",
                "cvssMetricV31",
                "cvssMetricV30",
                "cvssMetricV2",
            ):
                if metrics.get(key):
                    metric = metrics[key][0]["cvssData"]
                    return {
                        "id": cve,
                        "version": metric["version"],
                        "score": metric["baseScore"],
                    }
            return {"id": cve, "score": None}
        except (requests.RequestException, ValueError, KeyError, IndexError, TypeError):
            raise HTTPException(503, "NVD unavailable")

    @app.get("/api/reports/{kind}")
    def report(kind: Literal["csv", "pdf", "json"]):
        data = storage.list_analyses()
        if kind == "json":
            return data
        headers = {"Content-Disposition": f'attachment; filename="analyses.{kind}"'}
        if kind == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["ID", "Title", "Severity", "Score", "Created"])
            for r in data:
                title = r["title"]
                if title.lstrip().startswith(("=", "+", "-", "@")):
                    title = "'" + title
                writer.writerow(
                    [r["id"], title, r["severity"], r["score"], r["created_at"]]
                )
            return Response(buf.getvalue(), media_type="text/csv", headers=headers)
        return Response(render(data, watch.evaluate(tasks())["counts"]), media_type="application/pdf", headers=headers)
