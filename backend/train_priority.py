"""Offline experiment for analyst-labelled, chronologically ordered review decisions."""

import argparse
import csv
import json
from pathlib import Path
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

FEATURES = [
    "cvss",
    "epss",
    "kev",
    "criticality",
    "exposed",
    "patch_available",
    "age_days",
]


def compare(x, y):
    from xgboost import XGBClassifier, DMatrix

    if len(y) < 50 or not np.isin(y, [0, 1]).all() or not np.isfinite(x).all():
        raise ValueError("Require at least 50 finite rows and binary labels")
    if (
        (x < 0).any()
        or (x[:, :6] > [10, 1, 1, 5, 1, 1]).any()
        or (x[:, 3] < 1).any()
        or not np.isin(x[:, [2, 4, 5]], [0, 1]).all()
    ):
        raise ValueError("Check input ranges")
    split = int(0.8 * len(y))
    if min(len(set(y[:split])), len(set(y[split:]))) < 2:
        raise ValueError("Both classes required on each side of the time split")
    models = {
        "logistic": make_pipeline(StandardScaler(), LogisticRegression(max_iter=500, solver="liblinear")),
        "forest": RandomForestClassifier(n_estimators=100, random_state=42),
        "xgboost": XGBClassifier(
            n_estimators=60, max_depth=3, n_jobs=1, random_state=42
        ),
    }
    metrics = {}
    for name, model in models.items():
        model.fit(x[:split], y[:split])
        truth = y[split:]
        scores = model.predict_proba(x[split:])[:, 1]
        pred = scores >= 0.5
        tn, fp, _, _ = confusion_matrix(truth, pred).ravel()
        metrics[name] = dict(
            auroc=float(roc_auc_score(truth, scores)),
            f1=float(f1_score(truth, pred)),
            precision=float(precision_score(truth, pred, zero_division=0)),
            recall=float(recall_score(truth, pred)),
            fpr=float(fp / (fp + tn)),
        )
    shap = (
        models["xgboost"].get_booster().predict(DMatrix(x[split:]), pred_contribs=True)
    )
    return {
        "metrics": metrics,
        "test_rows": len(truth),
        "mean_abs_tree_shap_log_odds": dict(
            zip(FEATURES, np.abs(shap[:, :-1]).mean(axis=0).tolist())
        ),
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("csv_path", type=Path, nargs="?")
    p.add_argument("--smoke", action="store_true")
    args = p.parse_args()
    if args.smoke:
        rng = np.random.default_rng(42)
        x = rng.integers(0, 2, size=(100, 7)).astype(float)
        x[:, 3] += 1
        compare(x, rng.integers(0, 2, size=100))
        print("Synthetic pipeline check passed. No real-world metrics.")
    elif args.csv_path:
        with args.csv_path.open(encoding="utf-8-sig") as f:
            rows = list(csv.DictReader(f))
        print(
            json.dumps(
                compare(
                    np.array([[float(r[k]) for k in FEATURES] for r in rows]),
                    np.array([int(r["urgent"]) for r in rows]),
                ),
                indent=2,
            )
        )
    else:
        p.error("Supply a CSV or --smoke")
