# Changelog

All notable changes to Scan-SIP are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/) (pre-1.0: minor versions may include breaking changes).

## [Unreleased]

### Added
- Scan comparison: `GET /api/v1/scans/{scan_id}/compare` and a "Compare with an earlier scan"
  section on the scan page diff two scans of the same project into new / fixed / unchanged findings.
  A finding whose line only shifted is reported as unchanged (moved) with its line shift, and
  findings from engines that did not complete in both scans are excluded rather than counted as
  new/fixed.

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
- Tested on macOS; Linux expected; Windows unsupported.
- Semgrep's default ruleset is downloaded from the Semgrep registry (rules only).

[0.1.0]: https://github.com/ph-melo22/scan-sip/releases/tag/v0.1.0
