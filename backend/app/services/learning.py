"""Evaluate workspace labels locally without loading arbitrary model files."""
import json
from datetime import datetime, timezone

import numpy as np
from fastapi import HTTPException
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

FIELDS = ("cvss", "epss", "kev", "criticality", "exposed", "patch_available", "age_days")


def readiness(rows):
    split = int(len(rows) * .8)
    while 0 < split < len(rows) and rows[split - 1]["recorded"] == rows[split]["recorded"]:
        split -= 1
    ok = len(rows) >= 50 and all({r["urgent"] for r in part} == {0, 1}
                                 for part in (rows[:split], rows[split:]))
    return {"rows": len(rows), "urgent": sum(r["urgent"] for r in rows), "ready": ok, "split": split}


def train(rows):
    info = readiness(rows)
    if not info["ready"]:
        raise ValueError("Need 50 decisions and both labels in each chronological partition")
    n = info["split"]
    x = np.array([[row[k] for k in FIELDS] for row in rows], dtype=float)
    y = np.array([row["urgent"] for row in rows])
    scale = StandardScaler().fit(x[:n])
    model = LogisticRegression(solver="liblinear", random_state=42).fit(scale.transform(x[:n]), y[:n])
    score = model.predict_proba(scale.transform(x[n:]))[:, 1]
    pred = score >= .5
    w = model.coef_[0] / scale.scale_
    return {**info, "trained": datetime.now(timezone.utc).isoformat(),
            "weights": dict(zip(FIELDS, w.tolist())), "intercept": float(model.intercept_[0] - w @ scale.mean_),
            "metrics": {"precision": float(precision_score(y[n:], pred, zero_division=0)),
                        "recall": float(recall_score(y[n:], pred)), "f1": float(f1_score(y[n:], pred)),
                        "auroc": float(roc_auc_score(y[n:], score))}}


def install(app, storage):
    def records():
        with storage._connect() as db:
            return db.execute("SELECT * FROM decisions ORDER BY recorded,analysis_id").fetchall()

    @app.get("/api/learning")
    def status():
        with storage._connect() as db:
            last = db.execute("SELECT payload FROM priority_models ORDER BY id DESC LIMIT 1").fetchone()
        return {**readiness(records()), "model": json.loads(last["payload"]) if last else None}

    @app.post("/api/learning/train")
    def fit():
        try:
            result = train(records())
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        with storage._connect() as db:
            db.execute("INSERT INTO priority_models(payload) VALUES(?)", (json.dumps(result),))
        return result
