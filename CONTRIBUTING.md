# Contributing to Scan-SIP

Thanks for helping! Please read the [Code of Conduct](CODE_OF_CONDUCT.md) first.

## Development setup

```bash
uv sync                               # Python 3.12 + pinned deps
cd apps/web && npm ci                 # frontend
```

Run the app as described in the [README](README.md#quick-start). Semgrep and Gitleaks are optional;
the test suite uses fake executables and does not need them.

## Checks to run before a pull request

```bash
uv run ruff format . && uv run ruff check .
uv run pytest
cd apps/web && npm run typecheck && npm test && npm run build
```

UI changes also need the real-browser accessibility audit (axe-core in Chrome at 1280 px and 375 px;
fails on any WCAG 2.x A/AA violation, colour contrast included, or horizontal overflow). With the API
and `npm run dev` running:

```bash
cd apps/web && npm run a11y -- '[{"name":"overview","url":"http://localhost:3000/"}]'
```

## Changing the database schema

Models live in `apps/api/scan_api/db.py`; the schema is managed by Alembic. After editing a model,
add a revision (never edit an existing one):

```bash
uv run python - <<'PY'
from sqlalchemy import create_engine
from alembic import command
from scan_api.db import _alembic_config
e = create_engine("sqlite:///:memory:")
with e.begin() as c:
    command.upgrade(_alembic_config(c), "head")                  # current schema
    command.revision(_alembic_config(c), autogenerate=True, message="describe the change")
PY
```

Review the generated file in `apps/api/scan_api/migrations/versions/` (use `sa.*` types, not app
classes). `tests/test_migrations.py` fails if models and migrations drift apart.

## Branches, commits, PRs

- Branch from `main`: `feat/<topic>`, `fix/<topic>`, `docs/<topic>`.
- Conventional-style commits: `feat(api): …`, `fix(security): …`, `test: …`, `docs: …`.
- Keep PRs small and focused. Describe what changed, why, and how you tested it.
- Add or update tests for any change to parsers, path/workspace handling, API validation, or scan
  behavior. Security-sensitive changes need a test that fails without the fix.
- Update the docs in the same PR. Do not document features that do not exist.

## Project rules that PRs must respect

- Scanned repositories are untrusted: never execute their code, never shell out with interpolated
  values, never write into them.
- Never return secret values or absolute host paths through the API.
- Tool failures are `failed`/`unavailable`, never "clean".
- No real secrets in fixtures — use clearly fake strings.

## Proposing a new engine or adapter

1. Open a *feature request* describing the tool, the findings it would produce, and its failure
   modes.
2. Implement it as an adapter that returns `EngineResult` / `RawFinding`
   (`packages/schemas`) — see `engines/security/scan_security/adapters/` for the pattern: availability
   check, safe runner, bounded output, strict parsing, fixture tests (valid, empty, malformed),
   severity mapping documented in code.
3. Mark anything unfinished `not_implemented`; do not present it as working.

## Issues

Do not paste secrets or proprietary source code into issues. For vulnerabilities see
[SECURITY.md](SECURITY.md).
