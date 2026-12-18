"""Rolling evaluation of short remediation windows using a local CISA KEV snapshot."""
import argparse
import hashlib
import json
from collections import defaultdict
from datetime import date
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler


def dataset(records):
    # Only past aggregate scheduling decisions are features. No CVE content is used.
    groups = defaultdict(list)
    seen = set()
    for record in records:
        key = record["cveID"]
        if key in seen:
            raise ValueError("Duplicate record")
        seen.add(key)
        added = date.fromisoformat(record["dateAdded"])
        window = (date.fromisoformat(record["dueDate"]) - added).days
        if window < 0:
            raise ValueError("Negative deadline")
        groups[added].append(int(window <= 14))
    history, rows = [], []
    for day, outcomes in sorted(groups.items()):
        if len(history) >= 100:
            features = [np.mean(history[-k:]) for k in (25, 100, 300)]
            rows.extend((day, features, y) for y in outcomes)
        # Tied publication dates have no within-day order.
        history.extend([np.mean(outcomes)] * len(outcomes))
    return rows


def evaluate(snapshot):
    rows = dataset(snapshot["vulnerabilities"])
    if len(rows) < 100:
        raise ValueError("Insufficient observations")
    # Hold out the latest calendar year including the transition in scheduling policy.
    cutoff = date(rows[-1][0].year, 1, 1)
    split = sum(day < cutoff for day, _, _ in rows)
    x = np.array([features for _, features, _ in rows])
    y = np.array([label for _, _, label in rows])
    if len(set(y[:split])) != 2:
        raise ValueError("Both classes required for training")
    model = make_pipeline(StandardScaler(), LogisticRegression(solver="liblinear"))
    model.fit(x[:split], y[:split])
    truth = y[split:]

    def metrics(score):
        pred = score >= .5
        return {k: round(float(v), 4) if v is not None else None for k, v in {
            "auroc": roc_auc_score(truth, score) if len(set(truth)) == 2 else None,
            "precision": precision_score(truth, pred, zero_division=0),
            "recall": recall_score(truth, pred, zero_division=0),
            "f1": f1_score(truth, pred, zero_division=0),
        }.items()}

    return dict(snapshot=snapshot["catalogVersion"], total=len(snapshot["vulnerabilities"]),
                target="Remediation window of 14 days or less",
                holdout_start=str(cutoff), train=split, test=len(truth),
                test_positive=int(truth.sum()), logistic=metrics(model.predict_proba(x[split:])[:, 1]),
                recent_100_baseline=metrics(x[split:, 1]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    raw = args.snapshot.read_bytes()
    result = evaluate(json.loads(raw))
    result["sha256"] = hashlib.sha256(raw).hexdigest()
    print(json.dumps(result, indent=2))
