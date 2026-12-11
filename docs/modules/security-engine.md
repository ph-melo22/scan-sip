# Security engine

| Tool | Executable | Invocation (abridged) | Notes |
|---|---|---|---|
| Semgrep | `semgrep` | `scan --json --quiet --metrics=off --disable-version-check --no-git-ignore --config <ruleset> --max-target-bytes N --timeout 30 --exclude … <root>` | exit 0 expected; anything else = `failed` |
| Gitleaks | `gitleaks` | `detect --no-git --source <root> --redact --report-format json --report-path <tmp> --exit-code 0 --no-banner` | no report file = `failed` |

If the executable is not on `PATH` the engine run is `unavailable` and the message states that no
analysis was performed.

## Severity mapping

| Tool value | Scan-SIP severity |
|---|---|
| Semgrep `ERROR` / `CRITICAL` / `HIGH` | `high` / `critical` / `high` |
| Semgrep `WARNING` / `MEDIUM` | `medium` |
| Semgrep `INFO` / `LOW` | `low` |
| Semgrep `INVENTORY`, `EXPERIMENT`, missing, anything else | `unknown` |
| Gitleaks (no severity concept) | `unknown` |

Values are never guessed. There is deliberately **no aggregate security score**.

## What results contain

Rule ID, title, message, project-relative path, line range, evidence, remediation, and a small
allow-list of metadata (confidence, category, CWE/OWASP, first reference).

- Evidence is the first line of the match, **redacted** (assignments to secret-like names, bearer
  tokens, well-known token prefixes, long random tokens, private-key headers) and capped at 200
  characters. Semgrep returns `"requires login"` instead of code without an account; in that case
  Scan-SIP reads the single flagged line from the project file (read-only, size-bounded, never through
  symlinks) and redacts it.
- Gitleaks `Secret`, `Match`, and `Line` fields are never read.
- Results whose path is outside the project are discarded and counted in the engine message.
- Rule IDs derived from a local rules path have that host path prefix stripped.

## Test status

Parsers: fixtures for valid, empty, malformed, and out-of-project output. Adapters: fake executables
for success, non-zero exit, timeout, malformed output, and missing tool. Both tools have also been run
for real through the full pipeline: Semgrep 1.189.0 and Gitleaks 8.30.1 against
`examples/vulnerable-demo` (secret values confirmed absent from results). These real-binary runs were
done by hand; CI does not install the scanners yet.
