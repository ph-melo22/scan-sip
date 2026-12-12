# Scan-SIP — What needs to be done

Detailed, prioritised work list for **Scan-SIP** (Software Intelligence Platform). Sizes: **S** ≤ half a
day · **M** 1–2 days · **L** a week or more. Status reflects the repository at v0.2.0.

Legend: ✅ done · ⬜ open · ⛔ blocked on the maintainer

---

## 0. Decisions pending (maintainer)

| # | Decision | Why it matters |
|---|---|---|
| D1 | ✅ **Repository renamed** to `scan-sip` (the old `scan` URL redirects). | Done. |
| D2 | ✅ **Name checked**: `scan-sip` is free on PyPI and npm and no GitHub project uses it (checked 2026-12-12). Still open for the maintainer: domain and trademark search. | "SIP" also means *Session Initiation Protocol* in networking, which may confuse searches. Keep the tagline "Software Intelligence Platform" in every title. |
| D3 | ✅ **Commit e-mail**: the GitHub `noreply` address; commits link to `ph-melo22`. | Done. |
| D4 | ✅ **`workflow` scope granted**; CI runs on every push. | Done. |

---

## 1. Launch checklist (do before the first public announcement)

| Status | Item | Size | Done when |
|---|---|---|---|
| ✅ | Push CI workflows and get them green | S | Python (unit, integration with the real scanners, Docker build) and Web pass on `main` |
| ✅ | **Screenshots** in README (overview, scan detail with findings, "analysis incomplete" notice) | S | Images stored under `docs/assets/`, referenced from README, taken from a sample project (no personal paths/data) |
| ✅ | **Sample project** with intentional, fake vulnerabilities and fake secrets (`examples/vulnerable-demo/`) | S | A newcomer can copy it into the workspace and see real findings in < 2 minutes; fake secrets assembled so GitHub push protection does not flag them |
| ✅ | **Logo + favicon** (SVG; light/dark friendly) | S–M | `docs/assets/logo.svg`, `apps/web/app/icon.svg`, used in README header and the UI header |
| ⛔ | **Social preview image** (1280×640) | S | Image is at `docs/assets/social-preview.png`; GitHub has no API for it, so upload it manually in repo Settings → Social preview |
| ✅ | `CHANGELOG.md` + **tag and GitHub Release `v0.1.0`** | S | Release notes list capabilities *and* limitations, same wording as the README |
| ⬜ | Short **demo GIF/video** of the register → scan → findings flow | S | Linked from README |
| ✅ | Run **Gitleaks and Semgrep for real** | S | Verified by hand and now automatically in CI (`tests/integration`) |
| ✅ | Verify the **from-source quick start on a clean Ubuntu machine** | S | Done 2026-12-12 on Ubuntu 24.04 (container): README steps work literally; without scanners the scan ends `completed_with_errors` as documented |
| ✅ | **Discussions** enabled; 8 starter issues created | S | Add `good first issue` labels where suitable |
| ✅ | License (Apache-2.0), Code of Conduct, Security policy, Contributing guide, issue/PR templates | — | In the repo; private vulnerability reporting enabled |

---

## 2. Quality and validation backlog

| Item | Size | Notes / acceptance |
|---|---|---|
| ✅ Alembic migrations | M | Done (unreleased): baseline `0001`, v0.1.x databases are stamped in place, drift test in CI |
| End-to-end browser tests (Playwright) | M | Register → scan → findings flow against the real API with fake scanner executables |
| ✅ Test on Linux in CI with and without Semgrep installed | S | Done: `test` job runs without the scanners (`unavailable` paths), `integration` job runs with both |
| ✅ Frontend accessibility audit (axe) | S | Done: 0 violations in real Chrome (WCAG 2.2 AA + best practices). Still open: a manual keyboard-only and screen-reader walkthrough |
| ✅ Responsive/mobile review of the findings table | S | Done: no horizontal overflow at 375 px; location shown under the rule |
| Load/limits test with a large repository | M | Confirms `SCAN_MAX_FILES`, size and time limits behave; memory stays bounded |
| Coverage report in CI (no badge until real) | S | Report published as an artifact |
| Dependabot / dependency update policy | S | Only enable with a correct config for `uv`/pip, npm and GitHub Actions |

---

## 3. Product features (suggested order)

### v0.2 — trust and usability
| Item | Size | Acceptance |
|---|---|---|
| ✅ **Cancel a running scan** | M | Done in v0.2.0 |
| ✅ **Scan comparison** (new / fixed / unchanged) using the stable `fingerprint` | M | Done in v0.2.0. Follow-up: pick the base scan in the UI; match moved code (today a moved finding is one fixed + one new) |
| ✅ **Finding triage**: mark as false positive / accepted risk with a note | M | Done (unreleased): persisted per project fingerprint, filter open/triaged, SARIF suppressions. Open: an audit trail (who/when history) and hiding triaged findings from the severity counts |
| ✅ **Export** (JSON and SARIF 2.1.0) | M | Done in v0.2.0. Follow-up: validate SARIF against the official schema inside CI (today verified by hand) |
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
| `CODEOWNERS`, squash-merge policy (branch protection with the required `test` check is on) | S |
| Release process doc (versioning = SemVer, changelog, tag, release notes) | S |
| Contribution "first PR" walkthrough in `CONTRIBUTING.md` | S |
| Docs site (GitHub Pages / MkDocs) once content outgrows the README | M |
| ✅ Docker Compose (done, verified end to end). Still open: publish images to GHCR; `pipx`/`uv tool` install for the API | M |
| Announce: LinkedIn post, Reddit r/netsec-adjacent and r/selfhosted (follow each community's self-promotion rules), Hacker News "Show HN" once screenshots + demo exist | S |

---

## 6. Known limitations to keep visible

Single-process, in-memory scheduling · scans interrupted by a restart are marked `failed` ·
no authentication (loopback only) ·
engineering metrics are an inventory, not a quality score · TODO/FIXME findings capped at 500 per scan ·
macOS and Ubuntu 24.04 tested, Windows unsupported.
