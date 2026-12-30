# SecureFlow threat model

## Scope and posture

This living threat model covers the implemented local framework through the Phase 1–8 increments: API/RBAC, connector sync and generic signed callbacks, local encrypted evidence, correlation/graph/governance, default-deny agent contracts, remediation proposals, dashboard, and the read-only VS Code client. It does not claim production hardening or a live vendor/model integration.

Scanner payloads, repository text, issue comments, retrieved documentation, model output, callback bodies, and proposal content are untrusted data. None may become executable instructions, policy, or source-control authority.

## Assets and trust boundaries

| Asset or boundary | Current control | Important limitation |
|---|---|---|
| Bearer/session credentials and claims | Issuer/audience/expiry/algorithm validation; local JWT restricted to development/test; optional local cookie session is HttpOnly/SameSite with CSRF checks | No production BFF, revocation, group reconciliation, mTLS, or formal session lifecycle |
| Findings and derived records | Tenant/resource predicate checks, validated contracts, generic errors, scope-aware routes | No PostgreSQL RLS or persisted grant mapping |
| Connector payloads/evidence | Size/schema validation, encrypted local evidence option, metadata-only API, quarantine, redacted audit metadata | Local evidence backend is not managed KMS/object storage/retention deletion |
| Connector configuration/egress | Secret references not values, endpoint/TLS/proxy validation boundary, disabled vendor adapters | No deployed isolated runtime, managed secret provider, DNS pinning, or vendor contract implementation |
| Generic webhooks | Fresh timestamp, constant-time HMAC, body hash/idempotency receipt, encrypted retained body, bounded retry worker | This is not a vendor contract; ingress/WAF/secret rotation/DLQ operations remain required |
| Graph/policy/exception records | Tenant scope, validated declarative policy, evidence/freshness labels, no self-approval | No RLS, enterprise approval groups, or external policy rollout |
| Model/recommendation boundary | Default-deny provider gateway, classification/redaction/bounds/injection checks, structured output validation | No bundled provider, model audit platform, or production egress/data-residency design |
| Remediation proposals | Protected-path/secret/security-control guardrails, explicit reviewer, validation evidence, audit records | No checkout, sandbox execution, repository write, merge, or automatic closure |
| IDE/dashboard | API-side authorization, escaped/plain presentation, endpoint validation, ephemeral VS Code token | No SSO/device flow, signed marketplace release, or patch workflow |
| Audit/outbox | Redacted per-tenant hash-linked audit events and idempotent transactional records | No immutable export, KMS signing, broker publisher, or append-only DB role |

## Threat scenarios

| Threat | Current mitigation | Residual risk / required production control |
|---|---|---|
| Malicious connector payload or poison record | Typed envelopes, size limits, normalization boundaries, quarantine, encrypted evidence, cursor advance, bounded retry | Parser isolation, vendor fixtures, dead-letter review, and operational alerts |
| Connector SSRF | URL/allowlist validation boundary and disabled vendor egress | Enforce every request after safe DNS resolution; isolated egress/proxy, redirect rejection, and network policy |
| Webhook spoofing/replay | HMAC/timestamp verification before parsing, immutable body hash receipt, duplicate/different-body rejection, bounded verified retry | Rotated secret provider, ingress rate/body controls, vendor-specific contracts, monitoring, and incident handling |
| Cross-tenant/resource access | Tenant lookup plus business-unit/application/repository authorization, correlation group visibility checks, IDE repository authorization | PostgreSQL RLS, persisted grants, IdP reconciliation, and production integration coverage |
| Forged/expired/wrong-audience token | Strict JWT claims and allowlisted algorithms; local authentication unavailable in production | Key rotation/revocation, audience separation, service identity and secure browser session design |
| Browser CSRF/token exposure | HttpOnly SameSite cookie, separate CSRF token, token exchange off by default and dev/test only | Production BFF/OIDC, secure HTTPS cookie policy, CSP/HSTS, and gateway defenses |
| Compromised IDE extension | In-memory token only, endpoint/repository validation, no workspace upload, escaped/plain rendering, no write/terminal actions | Signed/reviewed release pipeline, OAuth/device identity, telemetry policy, host compromise controls |
| Prompt injection in scanner/repository/model context | Inputs labelled untrusted; gateway redacts/bounds/blocks known injection markers; models have no tools/authority | Stronger classifier/evaluation, human review, provider isolation, and policy tests |
| Poisoned remediation guidance | Structured output/proposal contract, evidence references, deterministic policy separation, human reviewer | Provider quality review, compatibility metadata, sandbox validation, and secure code-review workflow |
| Unsafe generated patch or command | Diff/path/secret/security-disable guardrails; no command runner or source-control write exists | Isolated runner, strict command allowlist, exact diff review, rollback, protected branch enforcement |
| Agent privilege escalation | Narrow API permissions, default-deny gateway, durable audit, no autonomous side effects | Scoped service identities, tenant-specific policy, external action authorization, and operator kill switch |
| Event replay/worker failure | Idempotency keys, sync checkpoints, webhook receipts, retry schedule, stale-claim recovery | Durable broker/leases, DLQ, consumer auth/replay controls, distributed observability |
| Audit-log tampering | Redaction and hash chain | KMS/HMAC signing, immutable export, restricted DB roles, periodic integrity verification |
| Supply-chain compromise | CI/tooling boundaries and container starters | Committed lockfiles, SBOM, image/package scans, artifact signing/provenance, immutable action pinning |
| Oversized request/abuse | Request guard, local rate limiter, strict CORS, security headers, no-store responses | Gateway body limits, shared rate limits, TLS/HSTS/CSP, DDoS/WAF controls |

## Security invariants

1. The caller cannot select a tenant through a request parameter; the principal determines the tenant and scope checks constrain resources.
2. Connector configuration holds references, not credentials; vendor behavior stays behind typed adapters.
3. Missing evidence is uncertainty, not a rationale to suppress a finding, mark it safe, or claim an attack path.
4. Deterministic policy—not a scanner, model, dashboard, extension, or proposal—authorizes state changes.
5. A remediation proposal remains untrusted until an authorized human decision and recorded validation evidence; no current component applies it.
6. Authentication/authorization failures expose a stable error envelope, not internal record or secret details.

## Production exit criteria

Do not process production security data until, at minimum:

- PostgreSQL RLS, tenant-context tests, persisted scope/grant management, and approval separation are enabled.
- OIDC/BFF identity, token rotation/revocation, service identities, and secure browser/extension token lifecycle are operational.
- Evidence uses managed encryption, retention/deletion/legal hold, access audit, and tested recovery.
- Audit records are signed/exported to immutable storage and outbox/worker delivery has durable transport, leases, retries, and DLQ operations.
- Every vendor adapter has approved documentation, test tenancy, secret/egress controls, signature handling, and contract tests.
- Model/provider use has a data-classification agreement, redaction/evaluation, structured-output validation, kill switch, and no implicit source-data sharing.
- Remediation has isolated validation, exact diff review, developer confirmation, rollback, and protected-branch controls.
- TLS, CSP/HSTS, gateway limits, observability/SLOs, backups/DR, SBOM/image provenance, and incident response have been implemented and exercised.
