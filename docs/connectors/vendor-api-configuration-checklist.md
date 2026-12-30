# Vendor API configuration checklist

## Status

The Fortify, Prisma Cloud, Prisma AIRS, and FOSSA adapter classes are intentionally
disabled. They perform no live authentication, API request, webhook processing,
pagination, rescan, acknowledgment, or write-back. A configured connector record
does not mean that an integration is connected or approved.

The current adapter identifiers are fortify, prisma_cloud, prisma_airs, and fossa.
They return a contract-required message until an approved implementation exists.

## What Phase 2 can store and execute

Connector configuration is tenant-scoped and supports only:

| Field | Purpose | Credential safety |
|---|---|---|
| name | Tenant-local connector label | Non-secret |
| adapter_type | Registered adapter identifier | Non-secret |
| enabled | Intended administrative state | Does not enable a disabled vendor adapter |
| endpoint_allowlist | Permitted hostname list for future egress | Non-secret, must be reviewed |
| proxy_reference | Reference to approved proxy configuration | Reference only |
| tls_verify | Future TLS verification setting | Must remain true unless an approved exception exists |
| credential_reference | Reference to a secret in an external provider | Never the credential value |
| webhook_secret_reference | Reference to a local/managed callback signing secret | Never the signing secret value |
| non_secret_configuration | Vendor-specific non-secret values after contract review | Rejects secret-like keys |

The local resolver accepts only an explicitly allowlisted environment-name
reference for the generic mock callback. A production SecretProvider and live
connector runtime are still required; Phase 2 makes no vendor outbound calls.

Phase 2 includes durable tenant-scoped synchronization job/cursor/retry records,
encrypted local evidence storage, malformed-record quarantine, and generic signed
callback replay protection. See [Phase 2 connector operations](phase-2-operations.md)
for exact local behavior and production activation requirements.

## Mandatory approval packet before enabling any vendor

For each product, version, tenant, and deployment region, collect and approve:

1. Official vendor API/documentation URLs and exact product version.
2. Authorized base hostname(s), port(s), and proxy route(s).
3. Authentication flow, token lifetime/rotation, minimum API scopes, and service
   account ownership.
4. Read API response schemas, pagination behavior, rate limits, timeout/retry
   guidance, and incremental-sync/checkpoint semantics.
5. Webhook availability, signature algorithm, timestamp/replay rules, IP guidance,
   retry semantics, and payload schema, if webhooks are needed.
6. Supported write-back operations, including acknowledgement, status changes, and
   rescan semantics. Absence of documentation means the capability remains false.
7. Data classification for returned evidence, source links, repository metadata,
   account IDs, and personal data.
8. Retention, deletion, regional residency, and support/escalation requirements.
9. A tenant-specific test plan using synthetic/non-production records and adapter
   contract fixtures.
10. Security sign-off for least privilege, egress allowlist, TLS verification,
    secret-manager reference, audit events, and failure behavior.

Do not add endpoint paths, request fields, or authentication assumptions to source
code from memory or a generic example. Record them in a reviewed adapter design
document first.

## Per-vendor checklist

| Vendor | Current state | Required information before implementation |
|---|---|---|
| Fortify | Disabled contract only | Exact Fortify product/API edition and version, approved authentication method, findings/project/scan schemas, pagination, limits, webhook/write-back support |
| Prisma Cloud | Disabled contract only | Approved Prisma Cloud API version/region, authentication and scopes, asset/finding schemas, pagination, limits, webhook/write-back support |
| Prisma AIRS | Disabled contract only | Approved Prisma AIRS product/API contract, authentication, AI-security finding schema, tenant/region requirements, limits, webhook/write-back support |
| FOSSA | Disabled contract only | Approved FOSSA API contract/version, authentication, project/dependency/license finding schema, pagination, limits, webhook/write-back support |

## Implementation acceptance criteria

A vendor adapter can be enabled only after it:

- declares only verified capabilities;
- validates configuration without logging secrets;
- uses the approved hostname/port/TLS/proxy policy;
- handles pagination, timeout, retry/backoff, rate limits, and checkpointing as the
  official contract requires;
- preserves native source identifiers and evidence references;
- validates webhook signatures and replay controls where applicable;
- returns safe errors and emits redacted audit data;
- passes adapter contract, negative-security, and synthetic integration tests; and
- documents limitations, unsupported write-back, and required environment
  configuration.

Generic JSON and SARIF support are input-validation boundaries, not substitute
implementations of vendor APIs.
