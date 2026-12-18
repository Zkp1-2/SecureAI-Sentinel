"""Read-only alert policy evaluated on demand and on each monitoring scrape."""
import os
import secrets
from collections import Counter

from fastapi import HTTPException, Request, Response


def evaluate(tasks):
    active = [t for t in tasks if t["state"] != "Fixed"]
    signals = []
    for t in active:
        reasons = []
        if t["overdue"]:
            reasons.append("Past due")
        if t["exposed"] and (t["criticality"] >= 4 or t["score"] >= 80):
            reasons.append("High-impact external asset")
        if reasons:
            signals.append({"id": t["id"], "asset": t["name"], "owner": t["owner"],
                            "due": t["due"], "reasons": reasons,
                            "priority": "Escalate" if len(reasons) == 2 else "Review"})
    signals.sort(key=lambda s: (-len(s["reasons"]), s["due"], s["id"]))
    counts = Counter(reason for s in signals for reason in s["reasons"])
    return {"alerts": signals, "counts": {
        "open_tasks": len(active), "overdue_tasks": counts["Past due"],
        "exposed_high_impact": counts["High-impact external asset"],
        "escalations": sum(s["priority"] == "Escalate" for s in signals),
    }}


def install(app, tasks):
    @app.get("/api/watch")
    def watch():
        return evaluate(tasks())

    @app.get("/metrics", include_in_schema=False)
    def scrape(request: Request):
        # Dedicated read-only key, default workspace, numeric aggregates only.
        token = os.getenv("SENTINEL_METRICS_TOKEN", "")
        if len(token) < 32:
            raise HTTPException(404, "Monitoring disabled")
        supplied = request.headers.get("authorization", "").encode()
        if not secrets.compare_digest(supplied, ("Bearer " + token).encode()):
            raise HTTPException(401, "Metrics authorization required")
        body = "".join(f"# TYPE sentinel_{k} gauge\nsentinel_{k} {v}\n"
                       for k, v in evaluate(tasks())["counts"].items())
        return Response(body, headers={"Content-Type": "text/plain; version=0.0.4; charset=utf-8",
                                       "Cache-Control": "no-store"})
