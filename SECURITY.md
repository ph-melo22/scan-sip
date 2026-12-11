# Security Policy

## Supported versions

Scan-SIP is pre-1.0. Only the latest release (currently `0.1.x`) and the `main` branch receive security
fixes.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Use GitHub's private vulnerability reporting: repository **Security → Report a vulnerability**
(https://github.com/ph-melo22/scan-sip/security/advisories/new).

Include: affected version/commit, a description, reproduction steps, and the impact you expect.
**Never include real secrets, credentials, or sensitive/proprietary source code in a report** — use
minimal, synthetic examples.

## What to expect

This is a volunteer-run project; these are targets, not guarantees:

- acknowledgement within 7 days;
- an initial assessment within 14 days;
- a fix or mitigation plan communicated to you, and credit in the release notes if you want it.

Please allow a reasonable disclosure window before publishing details.

## Scope

In scope: path-boundary bypasses (workspace escape, symlink/`..` handling), command or argument
injection into scanner execution, leakage of secrets or absolute host paths through the API/UI,
SQL injection, and denial of service from crafted repositories that defeats the documented limits.

Known limitations (not vulnerabilities by themselves):

- The API has **no authentication** and is designed for `127.0.0.1` only. Exposing it to a network
  is unsupported.
- Process isolation is hygiene, not a sandbox: Semgrep/Gitleaks run as the current user. A bug in
  those tools triggered by a hostile repository is out of Scan-SIP's control. Report it upstream.
- The workspace path is validated at registration and again when a scan starts, but not continuously:
  a directory swapped for a symlink *during* a scan is a time-of-check/time-of-use gap in the external
  scanners (Scan-SIP's own traversal never follows symlinks and only opens regular files).
- Secret redaction in evidence is heuristic.
- The default Semgrep ruleset is fetched from the Semgrep registry over the network.
- Not a multi-tenant or hardened service.

## Handling of scanned code

Scan-SIP never executes scanned code, never uploads source or results to third parties (other than
Semgrep downloading rules), and does not store raw scanner output.
