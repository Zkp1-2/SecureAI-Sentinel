# Operations | 6.0.0

Back up the database, named volumes and private configuration before upgrading. The launcher retains the previous project naming convention so an existing installation can find its volumes. The changes add tables without rewriting old records.

## Team workspaces and access

The default workspace retains SQLite or its configured PostgreSQL database. Additional team names come exclusively from SENTINEL_TEAMS. Each gets a separate SQLite file beside SENTINEL_DB. Use lowercase ASCII identifiers with 2 to 32 characters, starting with a letter and containing only letters, digits and hyphens. The backend validates the X-Workspace header against this allowlist before accessing storage and binds each session token to its selected workspace. Omit the header for default.

For example, set `SENTINEL_TEAMS=blue,green` in .env and restart the backend. Use the following commands from the Windows launcher directory to create a team administrator and optionally enroll that account in MFA.

```powershell
.\Start-Sentinel.ps1 Account -Team blue -AccountName lead
.\Start-Sentinel.ps1 Enroll -Team blue -AccountName lead
```

Run enrollment in a private interactive terminal. Enter the password and add the displayed key to an authenticator. Confirm a six-digit code. Enrollment revokes prior sessions. Wait for the next 30-second interval before signing in. The backend checks the current time step and consumes each code once. Keep clocks synchronized. Store a protected backup of the authenticator seed. There is no self-service recovery or reset.

The launcher generates the encryption key once. For other deployments set SENTINEL_MFA_KEY to 32 random bytes encoded as 64 hex digits in the backend and enrollment environments. A lost key prevents MFA login. Keep this key separate from database backups. Enrollment uses the same command inside the backend, for example `python enroll_mfa.py lead --team blue`. The key encrypts TOTP seeds with Fernet. See [PyOTP](https://pyauth.github.io/pyotp/) for authenticator behavior.

Sessions expire after one hour. Sign-out revokes the current session on the server. Sessions lists your own active sign-ins and lets you revoke another. Keep one worker because the signing key and throttling state are process-local. A restart ends existing sessions.

The process, trusted reference library, embedding cache, model host and infrastructure remain shared. Keep team-private reports out of the reference library. Use separate deployments for mutually untrusted organizations. No production isolation assessment has been performed.

## Operations and monitoring

Watch evaluates active tasks when opened and every 60 seconds while visible. Overdue work or an internet-facing asset with criticality of at least 4 or a report score of at least 80 enters review. A task meeting both conditions is escalated. Fixed tasks leave the queue. The policy never applies patches, changes ownership or sends messages.

To add the optional local Prometheus service on Windows, use a private PowerShell session. The following generates an ephemeral token for this stack. Keep it set for subsequent launcher commands in that session.

```powershell
$env:SENTINEL_METRICS_TOKEN = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
.\Start-Sentinel.ps1 Start
```

Open [Prometheus alerts](http://127.0.0.1:9090/alerts). The [overlay](../compose.monitor.yml) passes the bearer credential as a Docker secret to the collector. The backend exposes only default-workspace aggregate gauges at GET /metrics and disables this endpoint if the key has fewer than 32 characters. The [rules](../monitoring/alerts.yml) cover availability, overdue work and escalations. Do not expose the loopback dashboard publicly. See the [Prometheus text format](https://prometheus.io/docs/instrumenting/exposition_formats/).

## Evidence and learning

Copilot supports explicit English or Vietnamese responses and automatic language choice. The model receives saved findings and reference material. Checks reject unsupported CVE, CWE and technique identifiers or conflicting scores written as a fraction of 100. The response then uses local evidence. Other factual errors and poor translations can still pass. Always verify against the report. Without a model, Vietnamese summaries can include the original English recommendations.

The Decisions page lets administrators evaluate a workspace-specific logistic regression after 50 decisions. Each chronological partition must contain both labels. Equal timestamps stay in a single partition. Scaling is fitted only on training rows. Results store numeric coefficients, the intercept and holdout metrics in that workspace. No model is loaded from a binary file or used to overwrite operational risk scores. Repeated evaluation on one holdout is exploratory. Review duplicates before recording labels.

Portfolio includes an interactive score histogram. The PDF summarizes the latest 200 reports with separate all-project task counts. Long titles are clipped to fit. Docker uses DejaVu Sans and native Windows uses Arial where installed.

## Verification on 18 December 2026

- SQLite, PostgreSQL 16 and Docker SQLite each passed 40 tests. Migration retained status and sequence values and rejected repeated imports.
- The test suite covers cross-workspace token rejection, session revocation, encrypted factor enrollment and replay rejection. All accounts and authenticator keys used for verification were disposable.
- The eight existing rule fixtures passed. The synthetic ML check ran. No analyst-labelled dataset was used. The [separate KEV study](../experiments/deadline_metrics.json) reproduced the recorded metrics on the matching historical snapshot.
- The native Ollama test used Qwen and Nomic on a Windows host with an RTX 3070 (8 GB). Two English and two Vietnamese dependency questions passed the limited reference, identifier and score checks. This sample does not establish a general hallucination rate.
- Chrome exercised the AI overlay, pgvector, role-based pages, Vietnamese generation, chart filtering, Watch, label collection, exports and server sign-out. The local Prometheus collector fired SentinelPastDue for a synthetic overdue task.
- A two-page synthetic PDF with Vietnamese titles was rendered and inspected. The frontend production build and Windows launcher configuration check passed.
- Live external feeds, third-party alert delivery and production load have not been evaluated.

### Restart and recovery check

The first repeated run with automatic model placement failed the combined Qwen, pgvector and sources assertion while GPU memory was constrained. The check did not isolate the cause. A repeat with `SENTINEL_GPU_LAYERS=8` passed all three cycles on the same machine. The setting is optional. See [shared GPU memory](../START-HERE.md#when-gpu-memory-is-shared).

1. In a disposable Compose project with the AI and monitoring overlays, run the [browser scenario](../e2e.py) with `TEST_LOCAL_AI=1`. Sign back in and save the API responses for assets, tasks, projects, analyses, Watch and learning.
2. Issue 32 reads across assets, tasks, Watch and analyses with four workers. Compare each response with the initial snapshot. Repeat the offline dependency analysis five times and check that the score stays the same and the repeated CVE produces one row. Ask a Vietnamese risk question with local AI and verify the model, pgvector retrieval and references.
3. Restart the backend after the first cycle. Recreate the Compose containers with their existing volumes after the second. At both boundaries the old token returned HTTP 401. After signing in again, the saved report and workspace records matched the original snapshot.

Across 96 local reads the median was 15 ms and the 95th percentile was 31 ms. These timings exclude analysis and model inference. This small synthetic workload tests persistence and session behavior. It does not measure production capacity.
