# Operations guide

## Operational boundary

SecureFlow currently provides a local API, SQL persistence, audit/outbox records, encrypted local evidence when configured, connector/retry workers, correlation/governance records, remediation proposal records, and read-only dashboard/IDE clients. It does not provide a live vendor connector, managed secret store, durable outbox publisher, centralized telemetry, backup automation, or a supported production deployment.

## Useful endpoints

| Endpoint group | Meaning | Limit |
|---|---|---|
| `/healthz`, `/readyz`, `/api/v1/health` | Process/version and basic database readiness | Do not prove connector, evidence, IdP, broker, or RLS health |
| `/api/v1/connectors/*` | Configuration, health, sync job, and generic signed callback boundary | Vendor adapters remain disabled until reviewed implementation |
| `/api/v1/findings`, `/dashboard/overview` | Authorized, paginated finding/read dashboard data | Metrics reflect stored data and limited current aggregate fields, not an enterprise analytics service |
| `/api/v1/correlations`, `/asset-relationships`, `/attack-paths`, `/policies`, `/exceptions` | Deterministic governance/graph operations | Graph results are evidence-labelled and bounded, not a complete attack proof |
| `/api/v1/remediation-proposals`, `/agent-runs` | Guarded proposals, decisions, validation evidence, and safe agent status | No source write, command execution, live rescan, or bundled model provider |
| `/api/v1/audit-logs` | Tenant-scoped audit records for `audit:read` principals | Local chain is not an immutable archive |

## Connector and callback operations

The MockConnector is offline and deterministic. A configured mock sync may run inline for local feedback, while the worker claims queued/due retry sync jobs and stale claims. Verified generic webhook receipts are encrypted before processing; transient callback failures are retained for a worker retry rather than discarded. Malformed records are quarantined with safe metadata/evidence references.

The generic HMAC callback contract is SecureFlow-specific and must not be copied as a vendor contract. Never debug a connector by disabling TLS verification, widening endpoint allowlists, logging payloads/secrets, or bypassing HMAC/replay checks. See [connector operations](../connectors/phase-2-operations.md) for the local contract.

Workers remain a reference implementation: polling and bounded stale-claim recovery are present, but broker/outbox delivery, production lease observability, dead-letter review, fleet coordination, rate-limit control, and vendor outage SLOs still need platform-specific implementation.

## Audit, policy, and remediation operations

Finding ingestion, connector events, policy/exceptions, agent runs, remediation proposal actions, and lifecycle changes append redacted audit metadata. Transactional outbox rows mean a change was recorded—not that an external message was delivered. Verify an audit chain against its preceding event for the same tenant, but do not treat a mutable local database chain as a tamper-proof archive.

Exception approval requires a different authorized actor from the requester. Remediation proposals are guarded structured data: inspect proposal state, expiry, reviewer, changed-file set, validation plan, policy decision, and artifact references. A validation result is not permission to close a finding or alter a repository.

## Local incident response

For local development only:

1. Stop API/worker access if a development secret or unapproved data is exposed.
2. Rotate `LOCAL_AUTH_SECRET`; local tokens signed with the old secret no longer validate.
3. Rotate the local evidence encryption key only with an approved migration/recovery plan; do not destroy required test evidence unintentionally.
4. Inspect tenant audit records and connector/retry metadata using an appropriately scoped principal.
5. Remove local development data only after confirming it has no required audit/test value.

Production incident response requires managed secret rotation, immutable audit export, evidence controls, notification/escalation procedures, and an exercised recovery plan.

## Capacity and reliability limits

- The rate limiter is process-local; a production deployment needs shared gateway/distributed limits.
- Request-size protection checks `Content-Length` or buffers a body; ingress must enforce hard transport limits.
- SQLite is local development only.
- Sync/webhook worker polling is bounded and supports retry/stale recovery but is not a high-volume scheduler or a substitute for durable event transport.
- No service-level objectives, alert thresholds, centralized trace/metric export, backup/restore automation, or formal capacity test is bundled.
