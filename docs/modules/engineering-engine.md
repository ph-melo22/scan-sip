# Engineering engine

Deterministic, local, read-only. Never executes repository code.

## Traversal rules (`scan_engineering/walker.py`)

- Skipped directories: `.git`, `node_modules`, `.venv`, `venv`, `env`, `dist`, `build`, `.next`,
  `.nuxt`, `coverage`, caches (`__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`,
  `.cache`, `.tox`), `target`, `.gradle`, `.idea`, `.terraform`, `.hg`, `.svn`.
- Skipped files: symlinks (never followed), non-regular files (FIFOs, sockets, devices — never opened), sensitive names (`.env*`, `id_rsa`-style keys, `*.pem`,
  `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`), lockfiles (listed in the summary only), binaries
  (NUL byte in the first 8 KiB), files above `SCAN_MAX_FILE_SIZE_BYTES`, unreadable files.
- Limits: `SCAN_MAX_FILES` eligible files and the scan time budget; hitting either marks the
  inventory as partial (`truncated`).

## Outputs

`file_count`, `extension_counts`, `language_counts` (extension-based approximation), `todo_count`,
`fixme_count`, `large_file_count`, `skipped` (by reason), `lockfiles`, `excluded_directories`,
`truncated`.

Findings (all `info`): `todo-marker`, `fixme-marker` (file + line; evidence is only the marker word,
never the source line; capped at 500 findings per scan, totals still exact) and `large-file`
(text files above `SCAN_LARGE_FILE_BYTES`; files above the max size are reported by size but never
read).

## Not measured

Maintainability, architecture quality, technical debt, test coverage, dependency health. These are
not claimed.
