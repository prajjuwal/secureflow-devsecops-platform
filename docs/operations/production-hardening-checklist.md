# Production hardening checklist

Do not treat local Compose defaults or mock connectors as a production baseline.
Complete and evidence the following before onboarding production security data.

## Identity, tenancy, and access

- [ ] Deploy OIDC with issuer/audience separation, key rotation, service
  identities, group/grant reconciliation, and revocation handling.
- [ ] Enable PostgreSQL row-level security with tenant context tests.
- [ ] Enforce least-privilege database roles and separate application,
  migration, connector-runtime, and audit-export identities.
- [ ] Verify privileged approval separation and exception expiry/no-self-approval
  rules.

## Evidence, audit, and data lifecycle

- [ ] Use a managed encrypted evidence store with KMS keys, retention,
  legal-hold/deletion procedures, access audit, and raw-evidence authorization.
- [ ] Sign or export audit records to immutable/WORM storage; test tamper
  detection and recovery.
- [ ] Classify data before any model/provider call and enforce tenant-specific
  data-residency and retention rules.

## Connectors and agent safety

- [ ] Configure allowlisted egress, proxy, DNS/rebinding defense, TLS, secret
  rotation, webhook signature/replay controls, and vendor-approved test tenants.
- [ ] Run connector outage, cursor-resume, poison-message, rate-limit, and
  duplicate-delivery exercises.
- [ ] Approve model/provider contracts, redaction, structured output validation,
  prompt-injection tests, and operator kill switches.
- [ ] Isolate patch validation, apply allowlisted commands only, and require
  explicit time-bounded human approval for source changes.

## Platform reliability and supply chain

- [ ] Run PostgreSQL/queue/worker availability, backup restore, and disaster
  recovery exercises with documented RPO/RTO.
- [ ] Export OpenTelemetry traces, metrics, structured logs, SLO alerts, and
  security-event alerts without secrets or raw source content.
- [ ] Pin CI actions and dependencies, commit verified lockfiles, generate SBOMs,
  scan/sign images, produce provenance, and review vulnerability exceptions.
- [ ] Apply admission controls, network policies, resource limits, TLS/HSTS/CSP,
  distributed rate limits, and regular penetration/security testing.

