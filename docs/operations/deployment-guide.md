# Deployment readiness guide

## Important status

SecureFlow contains Docker Compose and Kubernetes/Helm **starter manifests**. They demonstrate local topology and selected container hardening, but do not constitute a supported production deployment. The offline MockConnector, local encrypted evidence backend, polling worker, and generic webhook boundary remain reference implementations.

## Required promotion path

1. Use only synthetic data in local development.
2. Run migrations, integration, security, worker-recovery, and cross-tenant tests against a non-production PostgreSQL environment.
3. Complete the production hardening checklist and threat-model exit criteria.
4. Conduct a security architecture review for identity, tenancy, connector egress, evidence, agents/remediation, audit, operational ownership, and incident response.
5. Produce reviewed manifests, migration/rollback plans, runbooks, and recovery exercises for the selected platform.

## Production configuration requirements

| Area | Required before deployment |
|---|---|
| Authentication | OIDC/BFF design with issuer/audience separation, key rotation, revocation, service identities, session protection, and group/grant reconciliation |
| Authorization | Persisted grants, explicit scope resolution, PostgreSQL RLS, approval separation, and cross-tenant/resource denial tests |
| Database | Managed PostgreSQL, TLS, least-privilege runtime/migration roles, backups, restore tests, a migration pipeline, and schema rollback policy |
| Evidence | Managed encrypted object/evidence storage, tenant KMS keys/rotation, classification, retention/deletion/legal hold, authorized access audit, and backup lifecycle |
| Secrets | Managed secret provider; values never committed, stored in connector configuration, logged, or baked into images |
| API/browser edge | TLS, CORS/CSP/HSTS, WAF/gateway body and rate limits, approved cookie/CSRF policy, and no development token exchange |
| Connector runtime | Separate identity and network segment, approved proxy/hostname allowlist/TLS/DNS policy, credential rotation, webhook ingress controls, vendor contract tests, and a real scheduler/lease/DLQ design |
| Events and workers | Authenticated durable transport, idempotent consumers, durable retries/leases, dead-letter review, replay controls, and operational metrics |
| Audit | Append-only permissions plus signing or immutable/WORM export, integrity verification, retention, monitoring, and recovery tests |
| LLM/remediation | Explicit data-classification and provider agreement, model allowlist/kill switch, redaction/output validation, isolated validation runners, human approval, and no implicit repository write authority |
| Supply chain | Locked dependencies, SBOM, dependency/image scans, artifact signing/provenance, CI policy gates, and reviewed vulnerability exceptions |
| Observability | Structured logs, OpenTelemetry-compatible metrics/traces, correlation propagation, redaction tests, SLOs, and security/availability alerts |

## Database migration policy

Do not rely on auto-create-schema in production. Run a reviewed migration step with a dedicated identity:

```powershell
$env:DATABASE_URL = "postgresql+psycopg://..."
alembic -c apps/api/alembic.ini upgrade head
```

The URL is a placeholder, not a template. Inject it from the approved secret manager with the required TLS configuration. Test backups, restores, migration failure, and rollback behavior in non-production before release.

## Health checks

- `/healthz` confirms process health and version.
- `/readyz` confirms a basic database `SELECT 1`.
- `/api/v1/health` is the versioned API health route.

These checks do not prove connector/provider/evidence/broker/IdP health, RLS, credential rotation, audit export, or policy correctness. Add dependency-specific readiness and external monitoring as those systems are deployed.

## Starter-manifest controls

The starter manifests include selected controls such as non-root/read-only containers, startup/readiness/liveness probes, a PodDisruptionBudget, internal Compose data networking, and a manual post-restore verification Job. They do not replace managed backup/restore, network segmentation, admission policy, secret injection, image provenance, runtime monitoring, or a recovery exercise.
