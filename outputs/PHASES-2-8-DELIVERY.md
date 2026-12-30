# SecureFlow DevSecOps — Phases 2–8 Delivery

**Status:** implemented as a runnable synthetic/local framework with explicit
security boundaries; not production-certified and not a claim of live vendor or
LLM integration.

This delivery extends the Phase 1 foundation without weakening its central
invariant: external scanner data, repository content, model output, and client
surfaces are untrusted. Authorization, policy decisions, audit records, and
approval gates remain server-side and deterministic.

## Delivered increments

| Phase | Delivered capability | Deliberate boundary |
|---|---|---|
| 2 — Connector framework | Registered offline mock connector, JSON/SARIF import boundaries, disabled vendor contracts, encrypted local evidence, cursors, jobs, backoff, quarantine, signed generic callbacks, and sync/webhook recovery workers | Fortify, Prisma Cloud, Prisma AIRS, and FOSSA contracts are disabled until approved vendor documentation, credentials, egress policy, and contract tests exist. |
| 3 — Correlation and risk | Deterministic correlation with source preservation, explainable risk, relational graph abstraction, bounded paths, separate attack vectors, declarative policy/SLA, and time-boxed exceptions | Correlation does not prove common root cause or exploitability; paths retain confidence, freshness, and assumption labels. |
| 4 — Agent orchestration | Default-deny provider-neutral LLM gateway, redaction, injection checks, strict structured outputs, durable agent runs, and source-context authorization | No model provider is configured. Sensitive/unknown context is blocked by default, and no model receives source files or secrets. |
| 5 — Attack paths and vectors | Evidence-backed graph traversal and distinct API/dashboard presentation for attack vectors and exploitability paths | No incomplete or hypothetical path is presented as confirmed. |
| 6 — IDE integration | Repository-bound VS Code diagnostics, hover/details, code action to view details, ephemeral in-memory token, safe response/path validation, and read-only proposal preview | The extension cannot apply a patch, execute commands, trigger a scan, store a token, or write to source control. |
| 7 — Fix and verification workflow | Guarded unified-diff proposals, independent approval, expiry, immutable audit/outbox events, validation-result records, and rescan permission boundary | No repository checkout, command runner, patch application, vendor rescan, auto-close, or commit/merge capability is bundled. |
| 8 — Production hardening starters | Kubernetes/Kustomize and Helm starters, secure Compose proxy/evidence volume, redacted structured logging, worker deployment, PDB/network-policy starter, restore verification, CI gates, operational runbooks, and a bounded local latency smoke script | These are reference starters. Production still requires platform-owned secrets/KMS, RLS, identity/BFF, transport/DLQ, observability, backups/DR, egress policy, and security review. |

## Significant security controls

- Webhooks require HMAC verification before encrypted payload retention; replayed
  IDs with a changed body are rejected. Transient callback failures receive
  bounded retry state, retain the inbound correlation ID, and can be resumed
  only from the verified encrypted body.
- Remediation diffs reject absolute/parent/protected paths, common literal
  secret additions, and common security-control suppression attempts. Proposals
  are data only and require an independent eligible reviewer.
- Agent LLM context classification is derived from persisted evidence rather
  than client input. Provider output is redacted, schema-validated, grounded in
  approved evidence references, and cannot authorize an action.
- Browser cookie sessions are disabled by default. An opt-in local-only bearer
  exchange uses an HttpOnly session cookie, SameSite protection, a readable
  CSRF double-submit cookie, and a same-site/loopback UI restriction. It is not
  a production login system.
- IDE detail reads are bound to both the repository path and server-side tenant/
  repository authorization; the client never infers repository identity from
  local source control or uploads workspace content.

## Verification completed locally

| Gate | Result |
|---|---|
| Unit tests | 48 passed |
| API tests | 22 passed |
| Security and contract tests | 15 passed |
| Python lint and formatting | Ruff passed across 89 files |
| Type checks | MyPy passed for 32 CI-targeted source files |
| Static security scan | Bandit found 0 issues across 9,387 lines |
| Migration lineage | Fresh SQLite upgrade and downgrade/upgrade round trip reached `20261201_06_webhook_traceability` |
| OpenAPI | Exported `docs/api/openapi.json` with 37 paths |
| Deployment manifests | Compose, Kubernetes, and CI YAML parsed successfully; CI includes Helm lint/template checks |
| Latency smoke | Local loopback `GET /healthz`: 8 requests at concurrency 2, median 22.7 ms, p95 65.9 ms (environment-specific signal, not a capacity claim) |

The Windows test environment needs a temporary-directory compatibility wrapper
for pytest because its filesystem ACL behavior rejects POSIX-mode temporary
directories. This did not affect application assertions or normal CI commands.

## Local operation notes

1. Apply migrations with `alembic -c apps/api/alembic.ini upgrade head`.
2. Use the offline mock connector and synthetic examples for demonstrations.
3. Keep `BROWSER_SESSION_ENABLED`, `LOCAL_BROWSER_TOKEN_EXCHANGE_ENABLED`, and
   `VITE_ENABLE_LOCAL_TOKEN_EXCHANGE` false unless deliberately exercising a
   disposable local browser session.
4. Run the documented Python gates and, in a dependency-capable environment,
   run the React and VS Code install/lint/typecheck/test/build gates.
5. Use `python scripts/performance_smoke.py` only against a loopback local API.

## Remaining authorization and production prerequisites

- Approved vendor API versions, credentials, egress allowlists, callback
  contracts, and isolated contract/integration environments.
- An approved OIDC/BFF browser sign-in flow, token lifecycle/revocation,
  PostgreSQL RLS, persisted grants, and service identities.
- Managed KMS/object evidence storage, retention enforcement, key rotation,
  immutable/signed audit export, backup/restore exercises, and centralized
  monitoring/SLOs.
- A durable outbox publisher, authenticated transport, delivery leases,
  dead-letter operations, and replay observability.
- An isolated source-context broker and validation runner before any reviewed
  patch-application workflow is considered.

Docker, Helm, Kubernetes, and browser/VS Code dependency builds could not run
in this restricted workspace: Docker/Helm/Kubernetes executables were absent,
and pnpm could not resolve the missing offline package metadata. Their manifests
and code are checked into CI, but a successful CI and environment-specific
runtime review are still required before release.
