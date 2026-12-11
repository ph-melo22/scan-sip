# Architecture overview (v0.1.0)

Scan-SIP is a **modular monolith**: one FastAPI process (with a background worker thread per scan), one
SQLite file, and a separate Next.js app. No queues, containers, or external services.

## Request / scan flow

1. `POST /api/v1/projects` — `workspace.resolve_project_path()` validates the *relative* path:
   rejects empty/absolute/`~`/`..`/NUL, resolves symlinks (`strict`), requires the result to remain
   inside the workspace, rejects the workspace root and the Scan-SIP repository itself. The canonical
   path is stored internally; API responses expose only the relative path.
2. `POST /api/v1/projects/{id}/scans` — `Orchestrator.create_scan` (guarded by a lock) refuses a
   second queued/running scan for the same project (409), persists `queued`, and starts a daemon
   thread.
3. The thread sets `running`, **re-validates** the path, then runs engines sequentially within the
   `SCAN_MAX_SCAN_SECONDS` budget:
   `security/semgrep` → `security/gitleaks` → `engineering`.
4. Results are normalized (`RawFinding`), assigned stable IDs, and persisted together with one
   `EngineRun` per engine. Final status:
   - every engine `completed` → `completed`
   - some engine not completed → `completed_with_errors`
   - no engine completed → `failed`
5. On startup, scans left `queued`/`running` by a previous process are marked `failed`
   ("Interrupted by service restart").

## Data model

`projects` · `scans` (status, timestamps, JSON `summary`) · `findings` · `engine_runs`. Created with
`Base.metadata.create_all` at startup; no migrations yet. Deleting a project cascades to its scans,
findings, and engine runs (never to files on disk). Raw scanner output is not stored.

Finding ID = `sha256(scan_id | fingerprint | occurrence)`, where
`fingerprint = sha256(tool | rule | relative path | line)` is stable across scans for the _same_
line, and is used by scan comparison (below).

## Scan comparison (`GET /api/v1/scans/{scan_id}/compare?baseline_id=…`)

Diffs an earlier baseline scan against `{scan_id}` (default baseline: the project's previous scan)
and classifies findings as **new** (current only), **fixed** (baseline only) or **unchanged**, with
`change`/`severity`/`engine`/`tool` filters and the usual pagination. Both scans must belong to the
same project, the baseline must not be newer, and both must be finished
(`completed`/`completed_with_errors`); violations are `422`/`409`, never an inverted or empty diff.

**How line shifts are handled (design note).** Because the fingerprint includes the line, inserting
lines above a finding changes its fingerprint, so matching on the fingerprint alone would report a
moved finding as fixed + new. Matching therefore runs in two passes
(`apps/api/scan_api/compare.py`): (1) exact fingerprint matches are unchanged; (2) remaining findings
are grouped by `(tool, rule, relative path)` and paired greedily by smallest absolute line distance
(deterministic tie-breaks). Pass-2 pairs are unchanged with `moved=true` and a `line_shift`
(current − baseline line), surfaced in the API/UI rather than hidden. The accepted limitation is
that pass 2 cannot distinguish "the finding moved" from "fixed, and the same rule fired again
elsewhere in the file" — nearest-line pairing minimises that risk. Duplicate fingerprints are
paired one-to-one.

**Incomplete engines.** Only engines that `completed` in _both_ scans are compared. Findings from
other engines are excluded and counted (`excluded_*_findings`, `comparison_complete=false`), never
reported as new/fixed — a scanner that was unavailable in one scan must not look clean or fixed.

## Engine contract

Engines return `EngineResult(engine, status, tool_version, duration_ms, message, findings, metrics)`.
`status ∈ {completed, failed, skipped, unavailable}`. Adapters must be strict about input, bounded
in time/output, and honest about failure.

## Process execution (`engines/security/scan_security/runner.py`)

Fixed executable names, argv lists, `shell=False`, own process group (killed on timeout), stdout and
stderr capped, minimal environment with `HOME`, XDG dirs and `TMPDIR` pointed at a temporary
directory, git config overrides (`core.fsmonitor=false`, `core.hooksPath=/dev/null`) so a scanned
repo's `.git/config` cannot run commands through git, Semgrep metrics off, `--no-git-ignore` to avoid
git invocation by Semgrep. This is hygiene, **not** a sandbox.

## API conventions

Prefix `/api/v1`; errors are `{"error": {"code", "message", "details?"}}`; pagination `limit` (1–200)
and `offset`; IDs are UUIDs; request bodies ≤ 16 KiB; CORS only in `development` and only for
`SCAN_CORS_ORIGINS`.
