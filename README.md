# SecureAI Sentinel

[![Sentinel checks](https://github.com/Zkp1-2/SecureAI-Sentinel/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/Zkp1-2/SecureAI-Sentinel/actions/workflows/checks.yml)
![Version](https://img.shields.io/badge/version-6.0.0--dev-147d73)
![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-306998)

SecureAI Sentinel helps a security team turn scanner reports into assigned remediation work. An analyst can inspect the evidence behind a finding, save the review, link it to an asset, and track who owns the fix. The default workflow runs locally without an API key.

[Quick start](#quick-start) · [Walkthrough](#walkthrough) · [Architecture](#architecture) · [Evaluation](#evaluation) · [Windows and migration guide](START-HERE.md)

![Sentinel v4 overview showing five assets, eight saved analyses and one overdue task in a demo workspace](assets/screenshots/v4-overview.png)

**Operations preview for trusted local teams.** Keep the services on loopback. The earlier v4 screenshots use fictional assets. See the [v6 operations guide](docs/v6-operations.md) for measured results and limitations.

![Portfolio dashboard with synthetic test data](assets/screenshots/v6-portfolio.png)

## Operations preview

Use Watch for overdue and high-impact tasks, filter Portfolio by score, and review active sign-ins in Sessions. The [operations guide](docs/v6-operations.md) covers workspace provisioning, TOTP enrollment, local Prometheus alerts, Vietnamese Copilot and priority evaluation.

## Quick start

Start in the extracted preview folder or the checked-out preview branch. Back up any existing database. On Windows with Docker Desktop and the two Ollama models, use the [local AI instructions](START-HERE.md). The commands below start the base configuration without the vector service.


Create the local configuration once. In PowerShell, run `if (!(Test-Path .env)) { Copy-Item .env.example .env }`. In Bash, run `[ -f .env ] || cp .env.example .env`.

```sh
docker compose up -d --build
docker compose exec backend python create_user.py admin admin
```

The last command creates the first account. The first `admin` is the username and the second is the role. Choose a unique password of 12–128 characters at the prompt. On subsequent starts, skip account creation.

Open the [workspace](http://127.0.0.1:5173) and sign in. Check [API health](http://127.0.0.1:8000/health) or browse the [API schema](http://127.0.0.1:8000/docs). Run `docker compose down` to stop the services while retaining the named volume.

<details>
<summary>Run directly with Python and Node.js</summary>

Use Python 3.11 or 3.12 and Node.js 22.12+ or 24. From the repository root, create a backend environment with `python -m venv backend/.venv`. Activate it in your shell or run its Python executable directly. Set optional configuration in the backend process environment.

```sh
cd backend
python -m pip install -r requirements.txt
python create_user.py admin admin
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In a second terminal, start from the repository root.

```sh
cd frontend
npm ci
npx vite --host 127.0.0.1 --port 5173
```

Native and Compose installations have separate SQLite databases by default. Create the initial administrator once per database.

</details>

## Walkthrough

1. In **Analyze**, choose **Trivy JSON** and click **Run Multi-Agent Analysis**. Leave **Use LLM** and **Online CVE review** off for a reproducible local review.
2. Inspect the dependency finding and its evidence. A CVE with no online data appears as **Verify**. Check the affected version before assigning work.
3. Enter a project name, choose **Create Project**, then **Save**. Saving lets you update the finding status and revisit the review.
4. In **Assets**, add a system and record its criticality and exposure. In **Remediation**, select the saved analysis and asset, assign an owner and due date, then create the task.
5. Open **Overview** to see active and overdue tasks. Use **Reports** to export the latest 200 analysis summaries as CSV, JSON or PDF. Individual reviews also support Markdown and JSON downloads.

| Scanner reports | Other inputs |
| --- | --- |
| [Trivy JSON](samples/trivy_sample.json), [Semgrep JSON](samples/semgrep_sample.json), [OWASP ZAP JSON](samples/zap_sample.json), [Nmap XML](samples/nmap_sample.xml) | [Generic CSV](samples/generic_vulns.csv), pasted text, TXT, Markdown, logs and text-based PDFs |

The upload limit is 10 MiB per file. Sentinel reads existing reports. It does not run scanners or apply patches.

<details>
<summary>View the CVE queue and finding evidence</summary>

![A dependency finding with an offline CVE marked Verify and a source excerpt](assets/screenshots/v4-analysis.png)

</details>

<details>
<summary>View asset inventory and exposure</summary>

![Five fictional assets with criticality and exposure in the v4 inventory](assets/screenshots/v4-assets.png)

</details>

<details>
<summary>View a Copilot answer from a saved analysis</summary>

![Copilot retrieving remediation advice for a stored XSS example and displaying related references](assets/screenshots/v4-copilot.png)

</details>

## Architecture

```mermaid
flowchart TD
    UI[React workspace] --> API[FastAPI and role checks]
    API --> Input[Report parser]
    Input --> Rules[Evidence and risk rules]
    Input --> Search[Local TF-IDF and BM25 retrieval]
    Input --> Queue[CVE review queue]
    Rules --> Review[Analysis report]
    Search --> Review
    Queue --> Review
    Queue -. Optional lookup .-> Feeds[KEV and EPSS]
    Review --> Save[Save to project]
    Save --> DB[(SQLite or PostgreSQL)]
    API --> Work[Assets and remediation]
    Work --> DB
    API --> QA[Read-only Copilot]
    QA --> DB
    QA --> Search
    QA --> Guard[IntentGuard]
    Guard -->|Optional local inference| Local[Ollama embeddings and Qwen]
    Local --> Vectors[(pgvector or memory)]
```

### How to interpret priorities

The [risk rules](backend/app/agents/risk_scoring.py) assign a case score from 0 to 100 based on findings and context. This is a project-specific score. For the published CVSS score of one identifier, use **Intelligence** to query NVD.

The [CVE queue](backend/app/services/intelligence.py) ranks up to 50 distinct identifiers separately. The first matching rule wins.

| Review | Condition |
| --- | --- |
| Urgent | CISA lists the CVE in Known Exploited Vulnerabilities. |
| Elevated | EPSS is at least 10% and the first rule did not match. |
| Verify | One or both signals are missing and neither higher rule matched. |
| Standard | The CVE is absent from the retrieved KEV catalog and EPSS is below 10%. |

The 10% threshold is a project setting in code. A CVE mention alone cannot establish whether a deployed asset is affected. Asset criticality and exposure are available to reviewers and do not automatically change the case score.

### Data and access

| Role | Permissions |
| --- | --- |
| Viewer | Read shared records and export summaries. |
| Analyst | Viewer access plus report analysis, decisions, asset and task management, lookups and Copilot. |
| Admin | Analyst access plus account creation, audit history, labelled CSV export and knowledge reload. |

- **Authentication.** Argon2 protects passwords. After `POST /api/login`, send `Authorization: Bearer <token>` on protected requests. JWTs expire after one hour. The signing key and rate limits are process-local, so use one API worker. A restart invalidates sessions.
- **Storage.** Compose persists SQLite at `/state/sentinel.db`. For PostgreSQL, set `DATABASE_URL` before starting the backend. The [migration tool](backend/migrate_workspace.py) imports projects, analyses and finding statuses from a stopped v3 SQLite snapshot into an empty PostgreSQL workspace. See [migration instructions](START-HERE.md#access-and-storage).
- **Online review.** Opting in sends CVE identifiers to FIRST and retrieves the public CISA KEV catalog from GitHub. A separate NVD lookup sends the selected identifier to NIST. Missing feed data stays unknown.
- **AI assistance.** Copilot reads saved results and local reference material. It cannot modify records. Optional narrative generation in Analyze uses Ollama or OpenAI and can transmit report excerpts, preliminary findings and retrieved material to the configured provider. Review [the configuration](.env.example) before enabling it. The model cannot overwrite the rule-based findings or risk score.

## Evaluation

The following [local checks](docs/v6-operations.md) ran on Windows 11 with Docker Desktop and a separate Python 3.12 environment.

| Check | Observed result |
| --- | --- |
| [API and workflow tests](backend/tests) | 38/38 passed on SQLite and 38/38 on PostgreSQL 16 |
| [Rule benchmark](experiments/benchmark_results.json) | 8 cases, micro precision, recall and F1 of 1.00, minimum severity met in 8/8 |
| [Browser walkthrough](e2e.py) | Chrome passed sign-in, asset creation, analysis, CVE deduplication, save, task creation, Copilot, exports and sign-out |
| [Migration](backend/migrate_workspace.py) | Preserved a synthetic finding status, advanced the project sequence and refused a repeat import |

The [eight fixtures](experiments/evaluation_cases.json) exercise known cases. The benchmark counts unique categories per case and pools matches, extras and misses across cases for micro precision, recall and F1. The original mean recall weights cases equally. Two predictions exceeded their minimum severity. These thresholds cannot establish exact severity agreement. Estimating a real-world false-positive rate requires labelled negative examples.

From the repository root, activate the backend environment and run the checks.

```sh
cd backend
python -m pip install -r requirements-test.txt
python -m unittest discover -s tests -v
python run_benchmark.py
```

For PostgreSQL tests, point `TEST_DATABASE_URL` at a disposable database. The [Windows test script](Test-Sentinel.ps1) builds both Docker images and runs the backend suite, benchmark and frontend build. The [CI workflow](.github/workflows/checks.yml) also checks both service endpoints and runs the browser walkthrough. Separate local tests exercised Ollama and pgvector. Live feeds remain unverified.

### Offline priority research

[train_priority.py](backend/train_priority.py) compares logistic regression, random forest and XGBoost on analyst-labelled decisions. It holds out the last 20% of chronologically ordered rows and reports AUROC, F1, recall and false-positive rate. TreeSHAP summarizes feature contributions for XGBoost.

```sh
# From backend/
python -m pip install -r requirements-ml.txt
python train_priority.py --smoke
```

The smoke check uses synthetic inputs and verifies execution only. To evaluate your own data, follow the [CSV specification](START-HERE.md#offline-ml-experiment). The repository ships without a trained priority model. Dashboard decisions remain rule-based.

## Next steps

- Evaluate priority ranking against time-stamped analyst decisions and report precision alongside recall.
- Repeat Windows and browser checks before tagging a release.
- Evaluate role enforcement and data isolation before considering multi-team deployment.
