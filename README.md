# SecureAI Sentinel

[![Sentinel checks](https://github.com/Zkp1-2/SecureAI-Sentinel/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/Zkp1-2/SecureAI-Sentinel/actions/workflows/checks.yml)
![Version](https://img.shields.io/badge/version-6.0.0-147d73)
![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-306998)

**Turn scanner reports into assigned fixes.** Sentinel is a local security review workspace built with FastAPI and React. Import a report, inspect the evidence, assign a remediation task and track it through closure. The default workflow needs no API key or GPU.

[Quick start](#quick-start) · [Demo](#walkthrough) · [Architecture](#architecture) · [Test results](#evaluation) · [Windows setup](START-HERE.md) · [Changelog](CHANGELOG.md)

![Portfolio showing six active tasks, two overdue and three fixed](assets/screenshots/v6-portfolio.png)

*Chrome on Windows, using nine synthetic tasks. Two of the six open tasks are overdue.*

## Engineering decisions

| Problem | Implementation | Trade-off |
| --- | --- | --- |
| Reproduce a risk decision | [Rules](backend/app/agents/rule_engine.py) determine findings and scores before any optional model call. | Known patterns need maintenance. A reviewer checks the evidence. |
| Explain a finding offline | [Copilot](backend/app/services/operations.py) combines saved evidence and local references. Optional Qwen and Nomic models run through Ollama. | Generated answers can contain mistakes. The interface shows the retrieval mode and any fallback. |
| Separate team data | [Request checks](backend/app/services/access.py) bind sessions to a workspace. Named teams have separate SQLite files. | The process and reference library are shared. Use a trusted local machine. |

Keep services bound to loopback. See the [operations guide](docs/v6-operations.md) for MFA, session revocation, monitoring and deployment limits.

## Quick start

Open a terminal in the repository root. Back up any existing database. On Windows with Docker Desktop and the two Ollama models, use the [local AI instructions](START-HERE.md). The commands below start the base configuration without the vector service.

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

Use a bundled sample to follow one finding from report to owner.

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
<summary>See the overview and bilingual Copilot in action</summary>

![Overview with synthetic assets and remediation work](assets/screenshots/v6-overview.png)

![Copilot answering in Vietnamese with a local reference and declining a request to delete a report](assets/screenshots/v6-copilot.png)

The upper answer uses Qwen and pgvector. The middle request asks Copilot to delete a report. The intent check blocks it, and Copilot has no write tools. The last answer uses the saved evidence without model inference.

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
| [API and workflow tests](backend/tests) | 40/40 passed on SQLite and 40/40 on PostgreSQL 16 |
| [Rule benchmark](experiments/benchmark_results.json) | 8 cases, micro precision, recall and F1 of 1.00, minimum severity met in 8/8 |
| [Browser walkthrough](e2e.py) | Chrome passed sign-in, asset creation, long report re-analysis, CVE deduplication, save, task creation, Copilot, exports and sign-out |
| [Migration](backend/migrate_workspace.py) | Preserved a synthetic finding status, advanced the project sequence and refused a repeat import |

A [three-cycle recovery check](docs/v6-operations.md#restart-and-recovery-check) verified that saved work survived a backend restart and container recreation. Both operations invalidated old sessions.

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

### When a simple baseline is enough

A [separate experiment](backend/study_deadlines.py) asks whether a newly listed entry in a historical CISA KEV snapshot had a remediation window of 14 days or less. It uses only earlier publication dates to build features. On 366 held-out entries, logistic regression and a rolling 100-entry baseline both scored **0.9176 F1** at a 0.5 threshold. The model offered no F1 gain here. This experiment measures scheduling patterns. It cannot establish exploit likelihood or analyst priorities.

The [recorded results](experiments/deadline_metrics.json) include the snapshot hash, split and metrics. To reproduce them, run `python study_deadlines.py PATH_TO_MATCHING_KEV_JSON` from `backend` with the ML dependencies installed. A newer catalog will give different results.
