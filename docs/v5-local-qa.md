# SecureAI Sentinel 5.0.0-dev | Local verification

18 December 2026 · Windows 11 Pro · RTX 3070 8 GiB · Python 3.12.7 · Node 24.14.0

This development preview builds on the local v4 QA commit 9d50070. It targets one trusted team on loopback. The v4 stable release and hosted CI for this branch remain separate release decisions.

## Verification

| Area | Local result |
| --- | --- |
| Backend | 28/28 on native SQLite, 28/28 on PostgreSQL 16.16 and 28/28 on Docker Python 3.11 with SQLite |
| Migration | Synthetic project and finding status survived SQLite to PostgreSQL import. The next ID advanced correctly and repeat import was rejected. |
| Regression fixtures | Eight bundled cases. Micro precision, recall and F1 reached 1.00 with two severities above the minimum. These are positive fixtures only. |
| ML | Synthetic smoke passed for logistic regression, random forest and XGBoost. A separate deadline experiment used the public data below. |
| UI | Vite production build passed. Headless Chrome tested login, asset creation, CVE deduplication, saving, assignment, Portfolio filters, Copilot, IntentGuard, CSV, PDF, JSON, Markdown, label entry, training export and logout. Body width was checked at 390 px. |
| Runtime | The PowerShell launcher started the three-service overlay. API health reported 5.0.0-dev, the UI returned HTTP 200 and Stop removed the containers. |
| Local AI | Ollama reported both Qwen2.5 3B and nomic-embed-text running fully on the GPU. Qwen used a 4096-token context. Total GPU use was about 4.7 GiB in a sample, including other applications. |
| Retrieval | The Compose test indexed 18 sections in pgvector and verified the displayed model and retrieval backend. Native tests also passed with in-memory vectors. |

## Offline AI and safeguards

Copilot starts with lexical search. The optional local path uses 768-dimensional embeddings and cosine similarity, combines lexical and semantic scores with weights of 0.65 and 0.35, and filters weak or unrelated references. The embedding store holds corpus fingerprints, positions and vectors. The database password is generated locally. The pgvector port is internal to Compose.

During testing, a broad retrieval result introduced unrelated example scenarios. The final two native dependency questions retrieved the OWASP A06 section only and returned grounded advice. This is a small regression check, not a general accuracy estimate. Inference can still be slow or incorrect. If pgvector fails, memory retrieval is available. If model calls fail, the UI identifies the fallback.

IntentGuard is an internal heuristic, independent of role enforcement. The tests cover selected English and Vietnamese instruction patterns, denied write requests, rule-only processing, remote Copilot URL rejection and model failure. It cannot guarantee prompt-injection prevention. No model output authorizes a database action. Keep external lookups disabled for an offline review. Live KEV, EPSS, NVD and OpenAI behavior was not part of this run.

## Real data experiment

[Source snapshot](https://github.com/cisagov/kev-data) · CISA KEV 2026.12.16 · 1,850 unique records. The [metrics file](../experiments/deadline_metrics.json) contains the SHA-256 of the input. Run `python backend/study_deadlines.py PATH_TO_SNAPSHOT.json` to recompute from a local snapshot.

The target was a remediation deadline within 14 days of catalogue entry. The study used rolling historical rates from previous publication dates only, with equal values assigned to rows published together. The initial 287 rows provided history. Training used 1,197 rows before 2026. The 2026 holdout contained 366 rows, including 322 short deadlines. The model stayed fixed while history advanced with each published group. The initial 80/20 split yielded a single-class holdout, so the calendar-year analysis is exploratory. A later snapshot may revise dates.

| Method | AUROC | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Logistic regression | 0.9828 | 1.0000 | 0.8478 | 0.9176 |
| Previous 100 records | 0.9823 | 1.0000 | 0.8478 | 0.9176 |

Both approaches had equal F1 at the chosen threshold. No deployment advantage was demonstrated. This measures historical administrative scheduling. The labels cannot establish analyst urgency or real-world detection accuracy.

## Collecting analyst labels

Decisions supports one entry per report. Only admins can export the chronologically ordered numeric CSV. The dataset omits titles, user names and identifiers. Keep it private. For priority research, collect at least 50 independent time-ordered decisions with both outcomes in each split and review near duplicates. From backend, run `python train_priority.py private/training.csv` with the ML dependencies. No private training data or fitted priority model ships with this preview. Risk scores remain deterministic.

## Repeatable checks

Run `Test-Sentinel.ps1` from the root. In backend, run `python -m unittest discover -s tests`, `python run_benchmark.py`, and optionally `python tests/live_local.py` with the two local models installed. Use a disposable database for TEST_DATABASE_URL. For the full browser check use the START-HERE.md disposable tester workflow and set TEST_LOCAL_AI=1 with the AI overlay active. Test databases, temporary accounts and personal configuration files are excluded from the archive.
