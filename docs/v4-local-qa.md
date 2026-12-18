# SecureAI Sentinel 4.0 RC1 — Windows verification

**17 December 2026** · Base commit `8a4c4220d456c16c3024a6f4af8a51673481d781` · Local branch `codex/v4-stable-qa`

The local offline workflow passed on Windows 11 Pro. Keep the release candidate label pending review and a hosted run of the updated workflow. No release was published.

## Test results

| Check | Result | Coverage |
| --- | --- | --- |
| Python 3.12.7 | Pass | Isolated environment, pip dependency check and 18/18 SQLite tests |
| PostgreSQL 16.16 | Pass | Same 18 tests against a temporary Linux container with a loopback port |
| Workspace migration | Pass | Synthetic SQLite project, analysis and finding status imported into a separate empty database. Status preserved, project ID advanced from 8 to 9 and repeat import refused. |
| Docker Desktop | Pass | WSL 2, Engine 29.10.2, Compose 5.8.1. Test-Sentinel.ps1 built both images, ran 18/18 tests on Python 3.11, generated the benchmark and built the UI. |
| Native frontend | Pass | Node 24.14.0, npm 11.9.0, lockfile install with lifecycle scripts disabled and Vite 8.0.16 production build |
| Browser | Pass | Playwright 1.66.0 and headless Chrome with disposable Compose services. Sign-in, asset, analysis, duplicate CVE handling, project, save, task, local Copilot, Markdown, JSON, CSV, PDF and sign-out. |
| ML smoke | Pass with warning | Synthetic data only. SciPy reported an unknown iprint option from the logistic regression solver. No accuracy claim or production model. |
| Ollama | Partial | Local API reachable with zero models. A missing-model response triggered fallback with unchanged risk and defenses. Valid and malformed narratives were tested with mocks. |

## Regressions and fixes

- The original Windows Docker test failed because the image omitted the Trivy fixture. The backend image copies five named fixtures. The tests now locate them relative to the test files.
- Null scanner records in Trivy, ZAP and Semgrep could interrupt analysis. The affected inputs now return HTTP 400. Tests also cover all five offline uploads, the file size limit and role restrictions.
- Invalid model responses could interrupt analysis or appear as disabled. The client accepts only non-empty lists of narrative strings from recognized fields and reports fallback for unusable responses. Findings and risk remain under rule control.
- The benchmark now counts extra and missing categories. A synthetic regression case with duplicate, missing and extra labels verifies the metric calculations.

## Benchmark interpretation

Eight bundled cases produced zero extra categories and zero missed categories. Micro precision, recall and F1 each reached 1.00. Six severities matched the minimum and two exceeded it. The two higher predictions were the path traversal and public debug dashboard fixtures. The test data contains minimum thresholds and does not supply exact severity labels or a representative negative population.

## Reproduction and limits

Follow START-HERE.md with fresh test databases. Run Test-Sentinel.ps1 from the repository root. Run the native suite from backend with TEST_DATABASE_URL unset for SQLite, then set it to a disposable PostgreSQL database and repeat. Run the benchmark and optional ML smoke check separately. For e2e.py, use a fresh workspace, a temporary tester account, TEST_PASS and either Playwright Chromium or CHROME_BIN pointing to Chrome.

The Compose test used an isolated project and the default offline settings. The test containers and their disposable storage were removed. No production data was migrated. Live CVE feeds, hosted CI for this branch, GPU throughput, multi-team isolation and successful inference with a downloaded model remain outside these results.
