# Architecture overview (v0.2.x)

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

`projects` · `scans` (status, timestamps, JSON `summary`) · `findings` · `engine_runs` · `triage`
(reviewer decision per project + finding fingerprint, so it carries over to later scans). Managed by Alembic
migrations (`apps/api/scan_api/migrations`), applied at startup; a database created by v0.1.x is stamped
as the baseline revision `0001` without touching its data. Deleting a project cascades to its scans,
findings, and engine runs (never to files on disk). Raw scanner output is not stored.

Finding ID = `sha256(scan_id | fingerprint | occurrence)`, where
`fingerprint = sha256(tool | rule | relative path | line)` is stable across scans (for future
deduplication/trend features).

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
