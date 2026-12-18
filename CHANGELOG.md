# Changelog

## 6.0.0 — Pending release

### Review workflow

- Track assigned fixes by owner, exposure, deadline and risk score. Watch highlights overdue work.
- Keep the full pasted report in the editor after analysis. Previously, running the analysis again used only the first 800 characters.
- Export a PDF summary of the latest 200 saved reports with workspace task totals.

### Local operations

- Add named workspaces, authenticator enrollment, session revocation and optional local Prometheus alerts.
- Support Vietnamese Copilot answers with references and a visible fallback when local inference is unavailable.
- Allow per-request GPU layer selection for Ollama chat when other applications use VRAM.
- Evaluate saved decisions separately from operational risk scoring.

### Verification and upgrades

- Check the API version against the schema, reports and browser UI. Exercise a second analysis with a CVE beyond the preview limit.
- See the [test results](README.md#evaluation) and [operations guide](docs/v6-operations.md) for scope and limitations.
- Back up the database, named volumes and private configuration before upgrading. Keep the existing instance identifier. See [Windows setup](START-HERE.md).
