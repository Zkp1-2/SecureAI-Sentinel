# Sentinel 4.0.0-rc1

Local evaluation build for one trusted team. Keep services on loopback. Existing 3.x API clients need a bearer token. Back up your existing database before changing versions. The Compose profile uses a new named volume. Export old container data before recreating a 3.x container.

## Windows and Docker Desktop

Use Linux containers. Open PowerShell in the checkout. The first command runs isolated tests. Skip it if local script execution is disabled.

```powershell
.\Test-Sentinel.ps1
if (!(Test-Path .env)) { Copy-Item .env.example .env }
docker compose up -d --build
docker compose exec backend python create_user.py admin admin
```

Choose a unique password of 12–128 characters at the prompt. Visit http://127.0.0.1:5173 and sign in. Create the first account only once. Use docker compose down to stop. Keep the named volume.

## Quick check

1. Select Analyze, choose Trivy JSON and run the analysis offline. Create a project and save the report.
2. Add an asset. Link it to the saved analysis in Remediation and assign an owner and due date.
3. Reopen Overview, export a report or ask Copilot about the saved risk. Copilot is a read-only local retrieval tool with session history. Model augmentation is separately available under Analyze.
4. KEV and EPSS are optional. The lookup sends up to 50 CVE IDs to FIRST and retrieves the public KEV catalog. Intelligence sends a single CVE ID to NVD. Enabling an external LLM can transmit report excerpts and retrieved context. Review all suggestions before acting.

## Access and storage

- Admin manages users and reviews audit events. Analyst can run reviews and manage assets and tasks. Viewer can read shared team data and export summaries. No tenant isolation. Do not expose this prototype to the public.
- JWT sessions last one hour and reset when the API process restarts. Run one worker. Sign-out clears browser memory. Rate limits are per process and client IP. Logs store operation metadata. Database records can contain confidential reports.
- Native mode uses SQLite under backend/data by default. Set SENTINEL_DB to override it. Compose uses /state/sentinel.db. For PostgreSQL supply DATABASE_URL on the backend before starting it. A blank database gets the schema at startup. From backend, run python migrate_workspace.py PATH_TO_SNAPSHOT with DATABASE_URL set to an empty target to import a stopped v3 SQLite workspace. Accounts are separate. Retain your backup.
- POST /api/login with name and password. Send the token in Authorization as Bearer followed by a space and the token. Use /docs for route schemas. CSV, JSON and PDF summaries contain the latest 200 saved analyses. PDF uses a basic Latin font.

## Reproducible checks

From backend use Python 3.11 or 3.12. Install requirements-test.txt then run python -m unittest discover -s tests and python run_benchmark.py. Tests create disposable SQLite data. Only set TEST_DATABASE_URL for a disposable PostgreSQL database. For a browser check install Playwright and its Chromium browser, start the app on the default ports with a disposable tester admin, provide TEST_PASS in the process environment and run python e2e.py from the repository root.

## Offline ML experiment

Install requirements-ml.txt separately and run python train_priority.py --smoke. To compare models use python train_priority.py private/training.csv. Provide at least 50 analyst-labelled decisions in chronological order using these columns.

```csv
cvss,epss,kev,criticality,exposed,patch_available,age_days,urgent
```

Use only evidence available at decision time. CVSS is 0–10, EPSS is 0–1, criticality is 1–5, age is nonnegative and flags are binary. Deduplicate cases before splitting. Both labels must occur in each partition. Last 20% held out. Compares logistic regression, random forest and XGBoost with TreeSHAP contributions for XGBoost. No real labels or trained models ship with this release. Dashboard priorities remain rule-based.
