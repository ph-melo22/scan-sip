# Scan-SIP — What needs to be done

Detailed, prioritised work list for **Scan-SIP** (Software Intelligence Platform). Sizes: **S** ≤ half a
day · **M** 1–2 days · **L** a week or more. Status reflects the repository at v0.1.0.

Legend: ✅ done · ⬜ open · ⛔ blocked on the maintainer

---

## 0. Decisions pending (maintainer)

| # | Decision | Why it matters |
|---|---|---|
| D1 | ⛔ **Rename the GitHub repository** from `scan` to `scan-sip`? | The repo URL is still `github.com/ph-melo22/scan`. GitHub redirects after a rename, but links in `SECURITY.md` and the README should be updated at the same time. Do it **before** announcing. |
| D2 | ⛔ **Check the name "Scan-SIP" for conflicts** (GitHub, PyPI, npm, domain, trademarks). | "SCAN" is generic; "Scan-SIP" is better but "SIP" also means *Session Initiation Protocol* in networking, which may confuse searches. Consider the tagline "Software Intelligence Platform" in every title. |
| D3 | ⛔ **Commit e-mail** — keep the personal address in public history, or switch to the GitHub `noreply` address? | Switching later requires rewriting history. Best decided before the first announcement. |
| D4 | ⛔ **Grant the `workflow` scope** (`gh auth refresh -h github.com -s workflow`) so the CI commit can be pushed. | CI exists locally (`.github/workflows`) but has never run on GitHub. |

---

## 1. Launch checklist (do before the first public announcement)

| Status | Item | Size | Done when |
|---|---|---|---|
| ⬜ | Push CI workflows and get both green | S | Python + Web workflows pass on `main`; fix anything Linux-specific that fails |
| ✅ | **Screenshots** in README (overview, scan detail with findings, "analysis incomplete" notice) | S | Images stored under `docs/assets/`, referenced from README, taken from a sample project (no personal paths/data) |
| ✅ | **Sample project** with intentional, fake vulnerabilities and fake secrets (`examples/vulnerable-demo/`) | S | A newcomer can copy it into the workspace and see real findings in < 2 minutes; fake secrets assembled so GitHub push protection does not flag them |
| ✅ | **Logo + favicon** (SVG; light/dark friendly) | S–M | `docs/assets/logo.svg`, `apps/web/app/icon.svg`, used in README header and the UI header |
| ⛔ | **Social preview image** (1280×640) | S | Image is at `docs/assets/social-preview.png`; GitHub has no API for it, so upload it manually in repo Settings → Social preview |
| ✅ | `CHANGELOG.md` + **tag and GitHub Release `v0.1.0`** | S | Release notes list capabilities *and* limitations, same wording as the README |
| ⬜ | Short **demo GIF/video** of the register → scan → findings flow | S | Linked from README |
| ✅ | Run **Gitleaks for real** | S | Done by hand against Gitleaks 8.30.1 (3 findings on the demo, values redacted). Still open: a CI job that installs Semgrep/Gitleaks so this is checked automatically |
| ⬜ | Verify the **quick start on a clean machine/container** | S | Following the README literally works on macOS and Ubuntu |
| ⬜ | Enable GitHub **Discussions** (optional) and add `good first issue` labels + 5–8 starter issues drawn from sections 2–4 | S | Issues created and labelled |
| ✅ | License (Apache-2.0), Code of Conduct, Security policy, Contributing guide, issue/PR templates | — | In the repo; private vulnerability reporting enabled |

---

## 2. Quality and validation backlog

| Item | Size | Notes / acceptance |
|---|---|---|
| Alembic migrations | M | Replace `create_all`; first migration = current schema; upgrade path tested with a v0.1.0 database |
| End-to-end browser tests (Playwright) | M | Register → scan → findings flow against the real API with fake scanner executables |
| Test on Linux in CI with and without Semgrep installed | S | Both paths green: real findings, and `unavailable` handling |
| Frontend accessibility audit (axe) | S | No serious violations; keyboard-only walkthrough of all four pages |
| Responsive/mobile review of the findings table | S | Usable at 375 px width |
| Load/limits test with a large repository | M | Confirms `SCAN_MAX_FILES`, size and time limits behave; memory stays bounded |
| Coverage report in CI (no badge until real) | S | Report published as an artifact |
| Dependabot / dependency update policy | S | Only enable with a correct config for `uv`/pip, npm and GitHub Actions |

---

## 3. Product features (suggested order)

### v0.2 — trust and usability
| Item | Size | Acceptance |
|---|---|---|
| **Cancel a running scan** | M | `POST /scans/{id}/cancel`; process group killed; status `cancelled` persisted; UI button; tests (the status already exists but is never set) |
| **Scan comparison** (new / fixed / unchanged) using the stable `fingerprint` | M | API + UI diff between two scans of a project |
| **Finding triage**: mark as false positive / accepted risk with a note | M | Persisted per project fingerprint; hidden by default but countable; audit trail |
| **Export** (JSON and SARIF 2.1.0) | M | Downloadable from the scan page; SARIF validated against the schema |
| Optional **API token** for non-loopback use | S–M | Off by default; documented; CORS and bind-address guidance |
| Scan queue with a concurrency limit | M | Multiple projects scanned without overloading the machine |

### v0.3 — more engines (each as an adapter with fixture tests; mark `not_implemented` until real)
| Engine | Size | First deliverable |
|---|---|---|
| Dependencies / supply chain | L | Parse lockfiles (npm, uv/pip, Cargo, Go), advisory lookup via an offline database first |
| Dockerfile / IaC misconfiguration | M | Adapter for an existing tool (e.g. Trivy/Checkov), opt-in |
| Licence inventory | M | List dependency licences, flag copyleft in permissive projects |
| Documentation health | S–M | README/CONTRIBUTING/LICENSE presence and freshness checks |
| Test & QA signals | M | Detect test frameworks, test/source ratio — **no** quality score |

### Later
Architecture graph, observability presence checks, governance/policy-as-code, GitHub App + PR comments, AI-assisted
explanations (only as an explicit opt-in design; no code leaves the machine by default).

---

## 4. Security hardening backlog

| Item | Size | Notes |
|---|---|---|
| Stronger scanner isolation (container or OS sandbox, read-only mount of the project) | L | Today isolation is hygiene only (minimal env, own process group, temp HOME) |
| Close the TOCTOU gap during a scan (snapshot or bind-mount) | M | Documented limitation in `SECURITY.md` |
| Rate limiting and request logging without sensitive data | S | Useful once an API token exists |
| Fuzz the parsers (Semgrep/Gitleaks JSON, path handling) | M | Hypothesis/atheris; found issues become regression tests |
| Secret redaction review with a larger corpus of secret formats | M | Measure misses; extend patterns; keep tests with fake values only |
| Supply-chain hygiene for the project itself | S | Pin GitHub Actions by SHA, enable secret scanning/push protection (already on), add `pip-audit`/`npm audit` jobs |
| Optional offline mode | S | `SCAN_SEMGREP_CONFIG` pointing to a bundled local ruleset; document no-network operation |

---

## 5. Open-source and community

| Item | Size |
|---|---|
| Roadmap kept in sync with issues/milestones (this file ↔ GitHub Projects) | S |
| `CODEOWNERS`, branch protection on `main` (require CI), squash-merge policy | S |
| Release process doc (versioning = SemVer, changelog, tag, release notes) | S |
| Contribution "first PR" walkthrough in `CONTRIBUTING.md` | S |
| Docs site (GitHub Pages / MkDocs) once content outgrows the README | M |
| Packaging: `pipx`/`uv tool` install for the API, static export or Docker Compose for the UI (only if verified end-to-end) | M–L |
| Announce: LinkedIn post, Reddit r/netsec-adjacent and r/selfhosted (follow each community's self-promotion rules), Hacker News "Show HN" once screenshots + demo exist | S |

---

## 6. Known limitations to keep visible

Single-process, in-memory scheduling · scans interrupted by a restart are marked `failed` · no
cancellation · no authentication (loopback only) · Gitleaks not yet validated against a real binary ·
engineering metrics are an inventory, not a quality score · TODO/FIXME findings capped at 500 per scan ·
macOS tested, Linux expected, Windows unsupported.
