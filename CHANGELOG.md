# Changelog

All notable changes to Scan-SIP are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/) (pre-1.0: minor versions may include breaking changes).

## [0.3.0] - 2026-12-12

### Added
- **Finding triage**: mark a finding as *false positive* or *risk accepted* with a note
  (`PUT/DELETE /api/v1/scans/{id}/findings/{finding_id}/triage`, `?triage=open|triaged` filter, UI
  controls and badges). Decisions are stored per project and finding fingerprint, so they apply to every
  scan of the project; they are included in the JSON export and as SARIF `suppressions`. Needs the new
  migration `0002` (applied automatically at startup).
- **Accessibility audit and fixes** (axe-core in real Chrome, desktop and 375 px): primary-button
  contrast raised to AA, link names now contain their visible text, links in text are underlined, no
  horizontal overflow on any page, findings table shows file/line/tool under the rule on narrow
  screens. `npm run a11y` repeats the audit; axe also runs in the unit tests.
- **Database migrations (Alembic)**, applied automatically at startup. A database created by v0.1.x is
  stamped as the baseline revision in place (no data is touched); `tests/test_migrations.py` covers
  fresh installs, upgrading a v0.1.x database and model/migration drift.

## [0.2.0] - 2026-12-12

### Added
- **Cancel a running scan** (`POST /api/v1/scans/{id}/cancel`, "Cancel scan" button). The scanner
  process group is killed within ~0.2 s; findings of a cancelled scan are discarded and the scan ends
  as `cancelled`.
- **Export** a finished scan as SARIF 2.1.0 or JSON (`GET /api/v1/scans/{id}/export?format=`). SARIF
  output is validated against the official schema and works with GitHub code scanning. Findings
  without a severity (e.g. Gitleaks) are exported as `warning`, never `note`.
- **Scan comparison** (`GET /api/v1/scans/{id}/diff`) and a "Changes since the previous scan" panel:
  new / fixed / unchanged findings, with a warning when either scan was incomplete.
- **Docker Compose** (`Dockerfile.api`, `Dockerfile.web`, `docker-compose.yml`): API with Semgrep
  and Gitleaks (checksum-verified), web UI, workspace mounted read-only, non-root, read-only root
  filesystem, ports on 127.0.0.1 only.
- CI: an integration job runs the **real Semgrep and Gitleaks** on Ubuntu against the demo project
  (checks findings, that no secret value or host path appears in any response, and cancellation) and a
  job that builds the Docker images and smoke-tests the API.

### Changed
- New engine status `cancelled`. Engine callables now receive a `threading.Event` to honour cancel.

## [0.1.0] - 2026-12-11

First public release (early MVP).

### Added
- Local-first web dashboard (Next.js): overview, projects, project detail, scan detail with filters
  and a finding detail panel.
- FastAPI backend with project registration restricted to a configured workspace (rejects `..`,
  absolute paths and symlink escapes), background scans with persisted status, and SQLite history.
- Security engine: Semgrep and Gitleaks adapters with safe subprocess execution (argument arrays,
  timeouts, bounded output, minimal environment) and secret redaction.
- Engineering engine: repository inventory, TODO/FIXME markers, large files, skipped-file reasons.
- Normalized findings with stable IDs, severity mapping, redacted evidence and remediation text.
- Missing or failed scanners are reported as `unavailable`/`failed`; the scan finishes as
  `completed_with_errors` and the UI states that the result is not clean.
- `examples/vulnerable-demo`: an intentionally insecure project (fake values only) for trying the tool.
- Apache-2.0 license, Code of Conduct, security policy, contributing guide, issue/PR templates.

### Known limitations
- No authentication (loopback only); no scan cancellation; in-memory scheduling (interrupted scans
  are marked `failed`); no migrations (schema created at startup).
- Engineering metrics are an inventory, not a quality score; there is no aggregate security score.
- Tested on macOS; Linux expected; Windows unsupported. (Superseded in 0.3.0: Ubuntu 24.04 verified.)
- Semgrep's default ruleset is downloaded from the Semgrep registry (rules only).

[0.3.0]: https://github.com/ph-melo22/scan-sip/releases/tag/v0.3.0
[0.2.0]: https://github.com/ph-melo22/scan-sip/releases/tag/v0.2.0
[0.1.0]: https://github.com/ph-melo22/scan-sip/releases/tag/v0.1.0
