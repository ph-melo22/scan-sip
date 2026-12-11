# Roadmap

Nothing on this page is implemented in v0.1.0. The detailed, prioritised work list is in [TODO.md](TODO.md). No placeholder packages exist for these engines.

## Next milestones (suggested)

1. **Hardening & validation** — run against a real Gitleaks; Alembic migrations; optional API token;
   scan cancellation; Linux CI matrix; Windows support decision.
2. **Dependency & supply-chain engine** — lockfile parsing, advisory lookups (offline DB first).
3. **Trends** — diff between scans using the stable `fingerprint` (new / fixed / unchanged) is
   implemented; longer-term trend views are still future work.

## Candidate engines (status: `not_implemented`)

| Engine | Idea |
|---|---|
| Bugs / QA | test discovery, flaky-test signals, linters as adapters |
| Architecture | module graph, dependency cycles |
| Design system | token/component usage checks |
| DevOps | CI/Docker/IaC misconfiguration checks |
| Documentation | README/docs freshness and coverage |
| Observability | logging/metrics/tracing presence |
| AI intelligence | explanations and fix suggestions — only with an explicit local/opt-in design; no code leaves the machine by default |
| Governance | policy-as-code checks, license inventory |

## Out of scope for now

GitHub App/webhooks, PR comments and auto-fixes, DAST, cloud posture, multi-tenant SaaS/RBAC,
distributed workers, compliance claims.
