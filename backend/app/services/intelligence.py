"""Optional case-level triage. Never transmit the input document to feed providers."""
import re
from datetime import date, datetime, timezone
from functools import lru_cache
from time import time

import requests

KEV = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"
CVE = re.compile(r"\bCVE-\d{4}-\d{4,12}\b", re.I | re.ASCII)
LIMIT = 50


@lru_cache(maxsize=1)
def catalog(hour):
    response = requests.get(KEV, timeout=(2, 5))
    response.raise_for_status()
    body = response.json()
    ids = {row["cveID"] for row in body["vulnerabilities"]}
    if not ids or not all(CVE.fullmatch(value) for value in ids):
        raise ValueError("Invalid KEV catalog")
    return ids, date.fromisoformat(body["dateReleased"][:10]).isoformat()


def probabilities(ids):
    response = requests.get(EPSS, params={"cve": ",".join(ids), "limit": LIMIT}, timeout=(2, 5))
    response.raise_for_status()
    data = response.json()["data"]
    if not isinstance(data, list):
        raise ValueError("Invalid EPSS response")
    scores = {}
    for entry in data:
        score = float(entry["epss"])
        if entry["cve"] in ids and 0 <= score <= 1:
            scores[entry["cve"]] = (score, date.fromisoformat(entry["date"]).isoformat())
    return scores


def triage(text, online=False):
    unique = list(dict.fromkeys(match[0].upper() for match in CVE.finditer(text)))
    ids = unique[:LIMIT]
    known, released, scores = None, None, {}
    status = "No IDs" if not ids else "Offline"
    feeds = {"CISA KEV": status, "FIRST EPSS": status}
    if online and ids:
        errors = (requests.RequestException, ValueError, TypeError, KeyError, IndexError)
        try:
            known, released = catalog(int(time() // 3600))
            feeds["CISA KEV"] = released
        except errors:
            feeds["CISA KEV"] = "Unavailable"
        try:
            scores = probabilities(ids)
            feeds["FIRST EPSS"] = f"{len(scores)}/{len(ids)} scored"
        except errors:
            feeds["FIRST EPSS"] = "Unavailable"

    rows = []
    for cve in ids:
        listed = cve in known if known is not None else None
        score, as_of = scores.get(cve, (None, None))
        if listed:
            tier, reason = 0, "Listed in KEV"
        elif score is not None and score >= 0.1:
            tier, reason = 1, "EPSS ≥ 10%"
        elif listed is None or score is None:
            tier, reason = 2, "Incomplete evidence"
        else:
            tier, reason = 3, "Unlisted and EPSS < 10%"
        rows.append(dict(cve=cve, kev=listed, epss=score, date=as_of, reason=reason,
                         review=["Urgent", "Elevated", "Verify", "Standard"][tier], tier=tier))
    rows.sort(key=lambda row: (row["tier"], -(row["epss"] or 0), row["cve"]))
    return dict(feeds=feeds, rows=rows, omitted=len(unique)-len(ids),
                checked=datetime.now(timezone.utc).isoformat(timespec="seconds"))


def markdown(info):
    if not info["rows"]:
        return ""
    lines = ["", "## CVE review queue", info["checked"],
             " · ".join(f"{key}: {value}" for key, value in info["feeds"].items()),
             "Mentions only. Confirm affected versions and exposure before acting.",
             "", "| CVE | Review | KEV | EPSS (30 days) | As of | Reason |", "|---|---|---|---|---|---|"]
    for row in info["rows"]:
        score = "Unknown" if row["epss"] is None else f'{row["epss"]:.3%}'
        kev = {None: "Unknown", True: "Yes", False: "No"}[row["kev"]]
        lines.append(f'| {row["cve"]} | {row["review"]} | {kev} | {score} | {row["date"] or "—"} | {row["reason"]} |')
    if info["omitted"]:
        lines.append(f'\nAdditional IDs outside review limit: {info["omitted"]}')
    return "\n".join(lines) + "\n"
