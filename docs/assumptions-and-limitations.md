# Assumptions and limitations

## Assumptions

- SecureFlow is a greenfield, multi-package Python/TypeScript project. Local
  development may use SQLite; PostgreSQL is the intended production database.
- Local users provide synthetic or otherwise authorized data only. Do not use a
  local `.env`, SQLite file, or encrypted-evidence directory for customer data
  without an approved operating design.
- Real vendor API documentation, product versions, tenancy semantics,
  credentials, endpoint allowlists, and callback contracts are deployment-owned
  inputs—not facts guessed by this repository.
- Deployments may restrict internet access. Any external connector or model
  provider needs explicitly approved egress, proxy, DNS, TLS, service identity,
  data-classification, and retention controls.

## Current capability and boundary

| Topic | Implemented now | Limitation / required production work |
|---|---|---|
| Tenant isolation | API-side tenant, business-unit, application, and repository checks on protected resource paths | PostgreSQL RLS, persisted grants, IdP group reconciliation, and multi-instance enforcement remain required |
| Authentication | Development/test local JWT and OIDC validation abstraction; optional local-only bearer-to-cookie browser bridge | No production browser sign-in/BFF, provisioning, revocation, or identity lifecycle |
| Evidence | Metadata/reference model and optional local Fernet-encrypted bytes; metadata-only API | No managed KMS/object store, raw-evidence download flow, legal hold, retention cleanup, key rotation, or access-log integration |
| Vendor tools | Offline MockConnector and generic JSON/SARIF boundaries; safe disabled vendor adapter contracts | No live Fortify, Prisma Cloud, Prisma AIRS, or FOSSA requests or write-back; each needs an approved contract implementation |
| Connector operations | Connector configuration, capability checks, health, cursor/checkpoint jobs, idempotency, bounded retries, quarantine, generic signed callbacks, and a polling worker | No managed secret provider, production queue/lease metrics, dead-letter operations, distributed rate limiting, or vendor rate-limit proof |
| Events | Versioned transactional outbox records plus a connector-sync polling worker | No outbox publisher, authenticated broker, consumer replay service, or dead-letter queue |
| Correlation and graph | Conservative deterministic correlation, source preservation, relational asset relationships, bounded freshness-aware paths, attack-vector read model | No graph database, full inventory discovery, or automatic proof of exploitability/complete attack paths |
| Policy and exceptions | Validated declarative policies, SLA evaluation, exception expiry, decision history, and no self-approval | No enterprise rollout, reviewer groups, external ticket workflow, or policy distribution service |
| Agents and LLM | Durable agent runs, structured contracts, redaction/prompt-injection guardrails, default-deny provider gateway, and safe unavailable results | No bundled provider, compatibility-data service, production model governance, or autonomous authorization |
| Remediation | Durable patch proposal, protected-path/secret/security-control guards, explicit reviewer decision, validation-result evidence | No source checkout/context broker, isolated runner, command execution, patch application, commit/merge, automatic rescan, or automatic closure |
| Dashboard and IDE | Server-filtered dashboard with evidence-labelled details; authorized read-only VS Code diagnostics/details/preview and ephemeral memory token | No SSO UX, write actions, patch confirmation/rollback, status updates, feedback/ticketing, or device/OAuth flow |
| Operations | Compose and Kubernetes/Helm starter manifests, health/readiness, local sync worker, redacted logging boundaries, runbooks | No supported production deployment, centralized telemetry, SLOs/alerts, backup automation, DR exercise, or formal capacity proof |

## Explicit non-claims

- A correlation group does not suppress a source finding, establish the same root
  cause, or prove exploitability.
- A graph route with hypothetical edges is not a confirmed attack path. Missing
  runtime/reachability evidence is uncertainty, not evidence of safety.
- A model response, scanner finding, repository comment, or proposal does not
  make a policy decision or authorize a state transition.
- A successful validation record does not by itself close a finding. Closure
  needs applicable policy, evidence, and a supported rescan/verification process.
- The generic webhook contract documents SecureFlow’s adapter boundary; it is not
  a vendor webhook specification.
- Local Compose, worker, encrypted evidence, and manifest files are reference
  facilities, not a supported production platform.

Use the [production hardening checklist](operations/production-hardening-checklist.md)
and the [vendor configuration checklist](connectors/vendor-api-configuration-checklist.md)
to plan any move beyond the offline mock demonstration.
