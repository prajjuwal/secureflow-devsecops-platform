# Architecture overview

## Purpose and operating boundary

SecureFlow is an evidence-first, tenant-scoped framework for bringing security
findings from untrusted scanner inputs to governed developer-facing records. The
implemented path is intentionally conservative: deterministic processing and
policy make decisions; models and client software may explain or present those
decisions but do not acquire authority to change source, policy, risk, or finding
state.

The runnable local path uses synthetic data and the offline MockConnector. Vendor
adapters are interfaces with disabled implementations until an approved,
vendor-specific adapter is built from official documentation and tested with
authorized credentials.

## Implemented and deliberately deferred

| Area | Implemented increment | Deliberate boundary |
|---|---|---|
| API and identity | Versioned FastAPI endpoints, correlation IDs, standard errors, local JWT/OIDC validation abstraction, role and resource scope checks | IdP provisioning, group/grant reconciliation, token revocation, production BFF/session design |
| Browser client | Server-backed filtering/pagination and read-only details; development-only bearer-to-HttpOnly-cookie exchange with CSRF checks when explicitly enabled | SSO sign-in UI, production cookie/session issuer, client-side authorization, write workflow |
| Findings and evidence | Canonical finding/provenance, lifecycle transitions, deterministic risk breakdown, encrypted local evidence option, metadata-only evidence API | Managed object/KMS store, raw-evidence retrieval, retention deletion/legal hold, database RLS |
| Connectors | SDK capability declarations, offline mock, JSON/SARIF boundaries, configuration validation, health checks, cursor/checkpoint jobs, quarantine, retries, signed generic webhook boundary, polling worker | Live vendor calls, vendor-specific signatures/fields, managed secret provider, dead-letter operations, enterprise scheduler/metrics |
| Correlation and graph | Conservative cross-source correlation, source preservation, relational asset edges, bounded evidence/freshness-aware path traversal, attack-vector read model | Dedicated graph database, automatic exploitability conclusion, full asset discovery |
| Governance | Declarative policy/SLA evaluation, exception requests/decisions/expiry, no self-approval | Enterprise policy rollout and persisted approval groups |
| Agents/remediation | Durable agent-run and remediation-proposal records, default-deny LLM gateway, structured response contracts, patch and validation guardrails, audit records | Bundled model provider, unrestricted repository context, sandbox runner, patch apply/commit/merge, automatic close/rescan write-back |
| IDE | Authorized repository finding list/detail APIs and a read-only VS Code client with ephemeral token, diagnostics, hover, details, and preview | OAuth/device flow, persistent credential store, patch apply, terminal/SCM actions, streaming |
| Operations | Compose and Kubernetes/Helm starters, health/readiness, structured log boundaries, sync worker, operational docs | Supported production platform, durable outbox transport, distributed limits, telemetry/SLOs, backup automation |

## Logical design

```mermaid
flowchart LR
  U[Developer / security user / service account]
  API[FastAPI API]
  AUTH[JWT or OIDC validation + RBAC]
  DB[(Tenant-scoped SQL records)]
  AUD[Audit chain + transactional outbox]
  CONN[Connector SDK + orchestration]
  EVID[Encrypted local evidence or references]
  WORKER[Connector sync polling worker]
  GRAPH[Correlation + graph + policy]
  AGENT[Bounded recommendation / proposal service]
  IDE[Dashboard + read-only VS Code client]
  VENDOR[Vendor APIs]
  LLM[Approved model provider]

  U --> API
  API --> AUTH
  API --> DB
  API --> AUD
  API --> CONN
  CONN --> EVID
  WORKER --> CONN
  DB --> GRAPH
  GRAPH --> AGENT
  API --> IDE
  CONN -. approved adapter only .-> VENDOR
  AGENT -. provider policy required .-> LLM

  classDef current fill:#d9f2e6,stroke:#26734d,color:#102a1d;
  classDef boundary fill:#fff2cc,stroke:#997a00,color:#3d3100;
  class U,API,AUTH,DB,AUD,CONN,EVID,WORKER,GRAPH,AGENT,IDE current;
  class VENDOR,LLM boundary;
```

## Core data and provenance

Every tenant-owned persisted record carries `tenant_id`. Relevant derived records
retain a finding/source/evidence reference and an actor, correlation ID, or policy
decision as appropriate.

```mermaid
erDiagram
  TENANT ||--o{ APPLICATION : owns
  TENANT ||--o{ REPOSITORY : owns
  TENANT ||--o{ CONNECTOR_CONFIGURATION : owns
  TENANT ||--o{ CONNECTOR_SYNC_JOB : schedules
  TENANT ||--o{ FINDING : owns
  TENANT ||--o{ CORRELATION_GROUP : owns
  TENANT ||--o{ ASSET_RELATIONSHIP : owns
  TENANT ||--o{ POLICY_DEFINITION : owns
  TENANT ||--o{ POLICY_EXCEPTION : owns
  TENANT ||--o{ AGENT_RUN : records
  TENANT ||--o{ REMEDIATION_PROPOSAL : owns
  TENANT ||--o{ AUDIT_EVENT : records
  EVIDENCE_BLOB ||--o{ SOURCE_FINDING : references
  SOURCE_FINDING ||--o{ FINDING_SOURCE_LINK : links
  FINDING ||--o{ FINDING_SOURCE_LINK : relates
  FINDING ||--o{ CORRELATION_MEMBERSHIP : groups
  FINDING ||--o{ REMEDIATION_PROPOSAL : receives
  FINDING ||--o{ AGENT_RUN : scopes
```

Raw connector payloads do not live in general finding rows. With
`EVIDENCE_STORE_MODE=local_encrypted`, the local backend encrypts payload bytes
outside SQL and stores only encrypted-storage metadata, content/reference hashes,
classification, retention metadata, and key version in SQL. API clients receive
metadata only. A managed evidence store and verified deletion workflow remain
production requirements.

## Finding-to-fix control flow

```mermaid
sequenceDiagram
  participant C as Connector/importer
  participant I as Ingestion + evidence
  participant G as Correlation/graph/policy
  participant A as Agent/proposal service
  participant H as Human reviewer
  participant V as Validation/rescan boundary
  participant L as Audit/outbox

  C->>I: Untrusted envelope or signed callback
  I->>I: Validate, normalize, encrypt/reference, quarantine if malformed
  I->>G: Persist tenant-scoped facts and deterministic score
  G->>A: Evidence references and bounded policy result
  A-->>H: Structured recommendation or guarded patch proposal
  H->>A: Explicit submit/decision/validation evidence
  A->>V: Record allowed validation/rescan intent; no source write authority
  I->>L: Ingestion/sync/audit events
  A->>L: Agent/proposal/decision events
```

See the more detailed [finding-to-fix workflow](finding-to-fix-workflow.md) and
[correlation and governance design](correlation-and-governance.md).

## Security boundaries

1. **Client to API:** bearer validation or an explicitly enabled local browser
   session, strict CORS allowlist, request size/rate guards, security headers,
   CSRF protection for cookie-authenticated writes, and API-side authorization.
2. **API to database:** tenant/resource predicates and scoped queries. This is
   not a substitute for PostgreSQL row-level security in production.
3. **Connector input:** scanner records, webhooks, and import files are
   untrusted. Typed envelopes, size limits, HMAC/timestamp verification for the
   generic callback boundary, idempotency, timeout/retry/quarantine handling,
   and SSRF-oriented configuration validation reduce exposure.
4. **Connector egress:** no vendor egress is enabled by default. A deployed
   adapter needs an isolated identity, approved proxy/allowlist, TLS/DNS policy,
   secret provider, and contract tests.
5. **Evidence and audit:** evidence is metadata-gated and audit metadata is
   redacted with per-tenant chaining. Neither local mechanism is an immutable
   archive or production KMS control.
6. **LLM and repository context:** model processing is default-deny, context is
   minimized/redacted, structured output is validated, and untrusted content
   never becomes instructions or authority.
7. **Remediation and IDE:** generated proposals are untrusted data. Guardrails
   forbid risky changes, and the API/extension cannot apply a patch, execute a
   command, commit, merge, or close a finding automatically.

## API surface

The runtime OpenAPI document is served at `/api/v1/openapi.json`; the checked-in
snapshot is [docs/api/openapi.json](../api/openapi.json). Major resource groups
cover authentication/session details, applications, findings/evidence/lifecycle,
connectors/syncs/webhooks, dashboard data, correlation/graph/attack vectors,
policies/exceptions, remediation proposals, agent runs, IDE read models, and
audit logs. All protected routes require API-side authorization; a client’s
visibility never grants access.

## Architectural decisions

- [ADR 0001: Versioned canonical finding and source provenance](adr/0001-canonical-finding-and-provenance.md)
- [ADR 0002: Default-deny tenant-scoped authorization](adr/0002-tenant-scoped-authorization.md)
- [ADR 0003: Evidence references, audit chain, and outbox](adr/0003-evidence-audit-and-outbox.md)
- [ADR 0004: Connector contracts before vendor implementations](adr/0004-connector-contracts.md)
- [ADR 0005: Explainable deterministic risk scoring](adr/0005-deterministic-risk-scoring.md)
