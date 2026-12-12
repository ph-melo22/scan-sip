<p align="center"><img src="docs/assets/logo.svg" width="88" alt="Scan-SIP logo"></p>

<h1 align="center">Scan-SIP — Software Intelligence Platform</h1>

**Understand. Secure. Improve.**

*Scan-SIP* = **S**oftware **I**ntelligence **P**latform.

Scan-SIP is a local-first, open-source tool that inspects a code repository on your machine and shows
its security and engineering health in a web dashboard. This is **v0.3.0**, an early release: it does a
small number of things well and is explicit about what it does not do.

> **Status:** early MVP. Not production-ready, not a security certification.
> A scan with no findings does **not** mean a project is secure.

## What v0.3.0 does

| Capability | Status |
|---|---|
| Register a local project (path inside a configured workspace) | Implemented |
| Run a scan in the background; status persisted (`queued` → `running` → final) | Implemented |
| **Semgrep** static analysis (if the `semgrep` executable is installed) | Implemented; tested against Semgrep 1.189 |
| **Gitleaks** secret detection (if the `gitleaks` executable is installed) | Implemented; tested against Gitleaks 8.30.1, and with fake executables and fixtures |
| Engineering inventory: file count, extensions, TODO/FIXME with locations, large files, skipped files | Implemented |
| Normalized findings (stable IDs, severity, rule, relative file, line, redacted evidence, remediation) | Implemented |
| Dashboard: overview, projects, project detail, scan detail with filters | Implemented |
| Scan history survives restarts (SQLite) | Implemented |
| Cancel a running scan (kills the scanner process group; partial findings are discarded) | Implemented |
| Export a scan as **SARIF 2.1.0** (GitHub code scanning) or JSON | Implemented; SARIF validated against the official schema |
| **Triage** findings as *false positive* or *risk accepted* with a note (per project, applies to every scan; filterable; exported as SARIF `suppressions`) | Implemented |
| Compare a scan with the previous one (new / fixed / unchanged) | Implemented; flagged when either scan was incomplete |
| One-command **Docker Compose** run (scanners included, workspace mounted read-only) | Implemented; verified end to end |
| CI runs the real Semgrep + Gitleaks on Ubuntu against the demo project | Implemented |
| Bugs/QA, architecture, design-system, DevOps, documentation, observability, AI, governance engines | **Roadmap only** — see [docs/roadmap](docs/roadmap/README.md) |

A missing scanner is reported as **`unavailable`**, never as a clean result. If any engine is
unavailable or failed, the scan finishes as `completed_with_errors` and the UI says so.

## Screenshots

Scan of the bundled [`examples/vulnerable-demo`](examples/vulnerable-demo) project with Semgrep 1.189 and
Gitleaks 8.30.1 installed (secret values are never shown). The panel on the right is the finding detail with
redacted evidence; findings can be triaged there:

![Scan detail with engines, severity counts and findings](docs/assets/scan-detail.png)

| Finding detail (evidence redacted) | Missing scanners are never reported as "clean" |
|---|---|
| ![Finding detail panel](docs/assets/finding-detail.png) | ![Analysis incomplete notice](docs/assets/scan-incomplete.png) |

![Overview with scan history](docs/assets/overview.png)

## Try it in two minutes

```bash
mkdir -p ~/scan-workspace && cp -R examples/vulnerable-demo ~/scan-workspace/
```

Then start the API and the web app (see [Quick start](#quick-start)), add the project
`vulnerable-demo`, and click **Start scan**. The demo is intentionally insecure and uses fake values only.

## Requirements

- macOS or Linux. Developed on macOS (arm64); the quick start, tests and a full scan with the real
  scanners are verified on Ubuntu 24.04 (a clean container, and CI). Windows is **not supported**
  (process-group handling in the scanner runner is POSIX-only).
- Python 3.12+ and [uv](https://docs.astral.sh/uv/)
- Node.js 22+ and npm
- Optional scanners (without them those engines show as `unavailable`):
  - [Semgrep](https://semgrep.dev/docs/getting-started/) — e.g. `uv tool install semgrep`
  - [Gitleaks](https://github.com/gitleaks/gitleaks) — e.g. `brew install gitleaks`

## Quick start

### Option A — Docker (nothing to install but Docker)

```bash
git clone https://github.com/ph-melo22/scan-sip.git && cd scan-sip
SCAN_WORKSPACE=~/code docker compose up --build     # folder with the projects to scan
```

Open **http://localhost:3000**. The image includes Semgrep and Gitleaks; your projects are mounted
**read-only**, the containers run as non-root with a read-only filesystem, and ports are published on
`127.0.0.1` only. Project paths in the UI are relative to the mounted folder (`my-app`, not `~/code/my-app`).
First build downloads Semgrep and takes a few minutes.

### Option B — from source

```bash
git clone https://github.com/ph-melo22/scan-sip.git && cd scan-sip

# 1. Backend
uv sync                              # creates .venv with pinned deps (uv.lock)
cp .env.example .env                 # optional; defaults are safe for local use
mkdir -p ~/scan-workspace            # the only place Scan-SIP is allowed to scan
uv run uvicorn scan_api.main:app_factory --factory --host 127.0.0.1 --port 8000

# 2. Frontend (new terminal)
cd apps/web
npm ci
npm run dev                          # http://localhost:3000
```

Open **http://localhost:3000** (use `localhost`, which is the CORS origin allowed by default; if you
prefer `127.0.0.1`, add it to `SCAN_CORS_ORIGINS`). API docs are at http://127.0.0.1:8000/docs.

### Run your first scan

1. Copy a project into the workspace: `cp -R ~/code/my-app ~/scan-workspace/my-app`.
2. In the UI go to **Projects → Add project**, enter a name and the path **relative to the
   workspace** (`my-app`).
3. Open the project and click **Start scan**. The scan page updates until it finishes.

Or with `curl`:

```bash
curl -X POST localhost:8000/api/v1/projects -H 'content-type: application/json' \
     -d '{"name":"My app","path":"my-app"}'
curl -X POST localhost:8000/api/v1/projects/<project_id>/scans
curl localhost:8000/api/v1/scans/<scan_id>
curl "localhost:8000/api/v1/scans/<scan_id>/findings?severity=high"
```

## Configuration

Environment variables (prefix `SCAN_`; see [.env.example](.env.example)). Settings are validated at
startup.

| Variable | Default | Meaning |
|---|---|---|
| `SCAN_ENV` | `development` | CORS is enabled only when `development` |
| `SCAN_API_HOST` / `SCAN_API_PORT` | `127.0.0.1` / `8000` | Informational; pass the same values to `uvicorn` (`--host/--port`). Keep the host on loopback. |
| `SCAN_DATABASE_URL` | `sqlite:///./scan.db` | SQLite file (git-ignored). Schema migrations (Alembic) run automatically at startup; a v0.1.x database is upgraded in place |
| `SCAN_WORKSPACE` | `~/scan-workspace` | Only directories inside this folder can be registered/scanned. Change it to scan elsewhere. |
| `SCAN_MAX_FILE_SIZE_BYTES` | `1048576` | Files above this are skipped (still reported as *large* if text) |
| `SCAN_MAX_FILES` | `20000` | Eligible-file cap for the inventory |
| `SCAN_MAX_SCAN_SECONDS` | `300` | Total time budget per scan |
| `SCAN_LARGE_FILE_BYTES` | `512000` | Threshold for the large-file finding |
| `SCAN_CORS_ORIGINS` | `http://localhost:3000` | Comma-separated allowed origins (development only) |
| `SCAN_SEMGREP_CONFIG` | `p/default` | Semgrep ruleset. `p/default` is **downloaded from the Semgrep registry** (rules only; metrics are off and no source is uploaded). Point it at a local rules file/dir for fully offline use. |

The frontend reads `NEXT_PUBLIC_SCAN_API_URL` (default `http://127.0.0.1:8000`) at build/start time.

## Architecture

A modular monolith: a Next.js app talks to a FastAPI app; engines are plain Python packages
called in-process; results go to SQLite.

```
Browser → Next.js (apps/web) → FastAPI (apps/api/scan_api)
                                 ├─ workspace.py   path boundary
                                 ├─ orchestrator   status transitions, background thread
                                 ├─ engines/security      semgrep + gitleaks adapters
                                 └─ engines/engineering   inventory, TODO/FIXME, large files
                               → SQLite (projects, scans, findings, engine_runs)
```

More detail: [docs/architecture/overview.md](docs/architecture/overview.md).

## Security model (read this before scanning anything)

- Scanned repositories are **untrusted input**. Scan-SIP never executes project code, build scripts,
  package lifecycle scripts or containers from them, and never modifies the scanned files.
- Scanning is restricted to the workspace; `..`, absolute paths, and symlinks that escape the
  workspace are rejected, and the path is re-validated at scan time.
- External scanners run with argument arrays (no shell), a timeout, bounded output, a minimal
  environment, and `HOME`/cache/temp redirected to a throw-away directory.
- Secret values are never returned: Gitleaks output is parsed without reading `Secret`/`Match`,
  and evidence from other tools is redacted on a best-effort basis.
- No source code or results are sent to any AI provider. (The only network use is Semgrep fetching
  rules when using the default registry ruleset.)
- The API has **no authentication** and is meant for `127.0.0.1` only. Do not expose it to a network.

**Limitations:** process isolation is hygiene, not a sandbox — scanners run as your user, and a
vulnerability in Semgrep or Gitleaks while parsing hostile files is not mitigated by Scan-SIP. Redaction
is heuristic and may miss unusual secret formats. See [SECURITY.md](SECURITY.md).

## Development

```bash
uv run pytest                        # backend + engines
uv run ruff check . && uv run ruff format --check .
cd apps/web && npm test && npm run typecheck && npm run build
```

Repo layout: `apps/api`, `apps/web`, `engines/security`, `engines/engineering`, `packages/schemas`,
`tests/`, `docs/`. Roadmap engines intentionally have no code yet.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Known limitations

- Single-process, in-memory scheduling: scans interrupted by a restart are marked `failed`.
- Scan comparison matches findings by `tool|rule|file|line`: moving code shows up as one fixed + one new.
- One active scan per project.
- Engineering metrics are an inventory, **not** a maintainability or technical-debt score.
- No severity score; severities come from tools via a documented mapping (`unknown` when absent —
  Gitleaks provides none).
- TODO/FIXME findings are capped at 500 per scan (totals are still counted).

## Roadmap

See [docs/roadmap/README.md](docs/roadmap/README.md) for the vision and
[docs/roadmap/TODO.md](docs/roadmap/TODO.md) for the detailed, prioritised list of what still needs to be done.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

Copyright 2026 Pedro Henrique Melo.
