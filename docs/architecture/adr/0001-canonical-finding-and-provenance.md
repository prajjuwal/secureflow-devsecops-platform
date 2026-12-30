# ADR 0001: Versioned canonical finding and source provenance

- Status: Accepted
- Scope: Phase 1

## Context

Security tools describe similar issues with incompatible identifiers, schemas, and
evidence formats. A future correlation engine must preserve each source record
instead of replacing it with an unsupported inference.

## Decision

Use CanonicalFindingV1 as a strict, versioned domain contract. Persist a
SourceFinding record alongside a normalized Finding and link them through
FindingSourceLink. Store source tool, source finding ID, scan/project IDs,
idempotency information, a normalized snapshot, and an evidence reference.

Represent raw payloads through EvidenceBlob metadata and a raw payload reference;
do not store raw scanner payload bytes in the relational models.

## Consequences

- Normalized fields can support API filtering and deterministic scoring.
- Source provenance remains available for later correlation and investigation.
- New schema versions require explicit migration/translation work.
- At acceptance time, encryption and correlation were deferred. Subsequent
  increments added an optional local encrypted evidence backend and conservative
  correlation groups; raw payload bytes still remain outside relational finding
  models and managed evidence lifecycle remains a production requirement.
