# SecureFlow DevSecOps Framework — Phase 1 Delivery

**Status:** implemented foundation; not approved for production governance  
**Date:** 1 October 2026

## Outcome

The supplied workspace was a greenfield repository rather than an existing
application to assess or retrofit. Phase 1 is now an independently runnable,
evidence-first DevSecOps foundation with a tenant-scoped API, canonical finding
contract, deterministic risk scoring, controlled workflow transitions, audit and
outbox records, connector contracts, and minimal dashboard/IDE shells.

It intentionally does **not** represent operational Fortify, Prisma Cloud,
Prisma AIRS, FOSSA, LLM, graph, remediation, or IDE integrations. Those are
explicitly bounded extension points, not simulated production capabilities.

## Recommended architecture

```text
Authorized user / service identity
            │ signed token + resource scope
            ▼
FastAPI API ──► authentication + server-side RBAC/scope enforcement
            │
            ├──► application services ──► tenant-scoped SQL records
            │                                  ├── canonical findings + provenance
            │                                  ├── lifecycle transitions + risk.v1
            │                                  ├── evidence references
            │                                  └── audit hash chain + outbox
            │
            └──► typed connector SDK ──► offline mock/import validation today
                                      └── isolated live connector runtime later

Future boundaries: broker/worker, encrypted evidence store, PostgreSQL RLS,
correlation graph, attack-path service, LLM gateway, IDE diagnostics, and a
sandboxed remediation pipeline.
```

The main design choice is to establish trustworthy facts and authorization before
introducing automated action. Findings carry source provenance and evidence
references; derived risk is deterministic and explainable; proposed external or
autonomous behavior remains outside the Phase 1 execution path.

## Phase 1 security boundaries

| Boundary | Implemented control | Important remaining work |
|---|---|---|
| Caller → API | JWT issuer/audience/expiry validation, server-side RBAC, CORS allowlist, correlation IDs, error envelope, basic response headers and local rate limiting | OIDC tenant provisioning, token revocation, mTLS/service identities, gateway controls |
| Tenant and resource access | Tenant derives from the validated token; application, repository, and business-unit scopes are intersected rather than unioned | PostgreSQL RLS, persisted grant mapping, broader integration tests |
| Connector input | Strict typed canonical envelope, JSON/SARIF import boundaries, payload size/schema checks, SSRF-aware future URL validation | Live adapter sandboxing, DNS-rebinding-resistant egress, webhook verification, durable cursors/retries |
| Evidence | Only classified metadata/reference records are stored; a reference hash is clearly distinguished from a content hash; raw evidence is not exposed | Encrypted blob store, KMS, retention and access audit |
| Audit and events | Redacted per-tenant hash-linked audit records, PostgreSQL transaction advisory lock, transactional versioned outbox, durable ingestion replay keys | KMS/HMAC signing, immutable export/WORM storage, broker/consumer/replay service |
| AI/remediation | No source or evidence is sent to an LLM; no patch, command, repository, scanner write-back, or rescan action is active | Data classification/redaction, trusted context broker, sandbox, policy/approval and human review |

### Security invariants established now

- A request never selects its tenant from a client parameter; tenant identity is
  taken from the verified principal.
- Authorization is enforced by the API, not trusted to the dashboard or VS Code
  extension.
- A malformed resource-scope claim fails closed.
- Connector configuration references credentials rather than storing them.
- An idempotency key is durable per tenant and rejects reuse for a different
  source finding or connector.
- Audit metadata is redacted and hash-linked. This detects ordinary record
  tampering; it is not yet a substitute for immutable, independently signed
  audit storage.

## Delivered foundation

### Backend and domain

- FastAPI versioned API with health/readiness, authenticated session, tenant
  bootstrap, applications, finding ingestion/query/detail, evidence metadata,
  controlled transitions, connector configuration, audit log, and dashboard
  overview endpoints.
- Canonical Finding v1 data contract with source tool identity, source finding
  identity, scan/project context, repository/application context, location and
  package/runtime facts, severity/confidence, evidence references, risk inputs,
  attack-vector/path contract fields, and raw-payload reference metadata.
- Multi-tenant SQL schema and Alembic migrations, including durable ingestion
  replay records and evidence-reference-hash semantics.
- Deterministic `risk.v1` score and explanation. Inputs include severity, CVSS,
  confidence, exploit/reachability/runtime/internet exposure, exploit maturity,
  asset criticality, data sensitivity, blast radius, attack-path/multi-tool
  evidence, SLA, controls, and fix availability. Missing evidence is reported,
  not silently treated as proof of safety.
- Workflow state machine with permission checks, immutable transition history,
  redacted audit events, and transactional outbox records.
- Local-development JWT mode that is rejected outside development/test, plus an
  OIDC validation abstraction for a later identity-provider integration.

### Connector and future-boundary contracts

- Typed connector SDK with declared capabilities, normalized envelopes, mock
  connector, generic JSON/SARIF importer boundaries, and disabled vendor
  skeletons for Fortify, Prisma Cloud, Prisma AIRS, and FOSSA.
- Connector runtime and worker boundaries that isolate future external side
  effects. No vendor request, queue delivery, webhook, write-back, or secret
  provider is configured in this increment.
- Canonical attack-vector, exploitability, and attack-path fields exist as
  evidence contracts only. Phase 1 does not generate or validate attack paths.

### Developer surfaces and deployment starters

- Read-only React dashboard shell with defensive API URL handling and explicit
  Phase 1 limitations.
- VS Code extension shell that validates configuration and exposes no data path,
  token flow, diagnostics, or patch action.
- Docker Compose, Kubernetes/Helm starters, CI, synthetic cross-tool example
  data, OpenAPI export, threat model, ADRs, operations guidance, and an RBAC
  matrix.

## Repository layout

```text
apps/
  api/                 FastAPI application and Alembic migrations
  web/                 React dashboard shell
  vscode-extension/    VS Code extension shell
packages/
  domain/              canonical models and enums
  schemas/             wire/data schemas
  connectors/          connector SDK, mock/import and vendor contracts
  security/            authentication, RBAC, scope and URL protections
  observability/       audit/outbox contracts
  policy-engine/       policy extension boundary
  risk-engine/         deterministic risk.v1 calculation
  graph/               relationship/graph extension boundary
  agent-sdk/           future agent capability boundary
services/
  worker/              future outbox consumer boundary
  connector-runtime/   future isolated connector boundary
deploy/                Compose, Kubernetes, and Helm starters
docs/                  architecture, ADRs, threat model, operations guides
examples/              synthetic data
tests/                 unit, API, security, and contract tests
```

## Delivery plan

| Phase | Objective | Status |
|---|---|---|
| 1 — Foundation | Tenant-scoped canonical facts, secure API, workflow, risk, audit/outbox, connector contracts, developer shells | **Delivered** |
| 2 — Trusted integrations | Approved credentials/egress, live adapter contract tests, encrypted evidence store, webhook and synchronization controls, PostgreSQL RLS | Planned |
| 3 — Correlation and governance | Multi-tool deduplication, relationship graph, explainable attack paths, policy-as-code, exceptions/SLA governance, event consumers | Planned |
| 4 — Assisted remediation | Trusted repository context, LLM gateway with data controls, sandboxed patch/test workflow, approval gates, IDE diagnostics and rescan/write-back | Planned |
| 5 — Enterprise operation | HA deployment, observability, backups/DR, KMS/immutable audit, SBOM/artifact provenance, SSO/grant lifecycle, scale and incident exercises | Planned |

## Verification evidence

| Check | Result |
|---|---|
| Python formatting and linting | Ruff passed; 56 files already formatted |
| Type checking | MyPy passed for 24 source files |
| Python compilation | `compileall` passed |
| Fresh database migration | Both Alembic revisions applied successfully against a new SQLite database |
| Backend/unit/security/contract tests | **40 passed** |
| Static security analysis | Bandit found **0 issues** across 3,506 lines scanned |
| API contract artifact | OpenAPI document exported to `docs/api/openapi.json` |
| Frontend/extension manifests | All checked `package.json` files parse successfully |

The test run emitted one dependency deprecation warning from the installed
FastAPI/Starlette TestClient stack; it did not identify an application failure.
The local Windows runner required a test-temporary-directory workaround because
its filesystem ACL behavior rejects POSIX-style test directory modes. This is an
environment limitation, not application logic, and ordinary CI uses the normal
pytest invocation.

## Known validation limits and production blockers

- Docker was unavailable in the supplied environment, so Compose/Kubernetes
  startup was not exercised here.
- The environment could not retrieve npm package metadata and has no committed
  pnpm lockfiles. Consequently, React/extension dependency installation,
  TypeScript checks, browser tests, extension tests, and production bundle build
  remain unverified locally. CI intentionally uses a non-frozen install until a
  reviewed lockfile is committed; production use must switch to frozen installs.
- Local vulnerability audit could not reach the package index because of TLS
  certificate trust failure; local CycloneDX generation also could not be
  completed. CI contains both checks, but successful CI execution and artifact
  review remain required.
- This is not production-ready until the threat-model exit criteria are met:
  PostgreSQL RLS, operational OIDC/grant lifecycle, encrypted evidence,
  cryptographically signed/immutable audit, approved connector egress and
  secrets, broker reliability, observability, backup/DR, and supply-chain
  controls.

## Information required before enabling live connectors

For any Fortify, Prisma Cloud, Prisma AIRS, FOSSA, source-control, ticketing, or
LLM integration, obtain written authorization plus the official API/version
documentation, tenant endpoints, approved proxy/egress and DNS policy,
authentication method/scopes, credential-reference mechanism, data
classification/retention rules, webhook signing details, rate limits, and an
environment-specific test account. No live credential should be placed in this
repository or sent through scanner payloads.

## Recommended next action

Run Phase 2 as a security-reviewed integration increment: first commit reviewed
pnpm lockfiles and complete the frontend/extension build gates in a trusted CI
environment; then deploy PostgreSQL with RLS and a managed secret/evidence
design before implementing one live connector end-to-end.
