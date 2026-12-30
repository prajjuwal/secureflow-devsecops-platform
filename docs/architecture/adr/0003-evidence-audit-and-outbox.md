# ADR 0003: Evidence references, audit chain, and outbox

- Status: Accepted
- Scope: Phase 1

## Context

Finding provenance, privileged actions, and event sequencing must be observable
without copying source code, raw scanner payloads, or secrets into logs.

## Decision

Keep evidence as metadata/references in SQL. Redact sensitive metadata before
writing audit or outbox records. Append audit events with the prior event hash for
the same tenant, and calculate an event hash over the normalized event payload.
The PostgreSQL path acquires a tenant-scoped transaction advisory lock before it
chooses the chain tail. Write audit, workflow, and outbox records in the request
transaction.

## Consequences

- The audit chain makes accidental or unsophisticated alteration detectable when
  verified.
- The PostgreSQL advisory lock serializes ordinary concurrent writers for a tenant.
  Local SQLite is development-only and does not offer an equivalent concurrency
  assurance.
- It is not tamper-proof: Phase 1 has no HMAC/KMS signing, WORM export, database
  trigger, or restricted append-only database role.
- An outbox record is durable transaction state but is not external delivery.
- Subsequent increments add optional local Fernet-encrypted evidence bytes and
  retry-safe connector/webhook records. Managed evidence encryption, retrieval,
  retention enforcement, and external immutable audit export remain required
  before production use.
