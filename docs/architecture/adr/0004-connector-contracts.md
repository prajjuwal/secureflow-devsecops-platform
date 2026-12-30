# ADR 0004: Connector contracts before vendor implementations

- Status: Accepted
- Scope: Phase 1

## Context

Vendor APIs, authentication, endpoints, rate limits, and webhook semantics cannot
be safely guessed. A connector that appears configured but has no verified vendor
contract creates a dangerous false assurance.

## Decision

Define a Connector abstract interface, capability declaration, configuration model,
checkpoint envelope, finding envelope, and explicit registry. Provide a
deterministic offline MockConnector plus generic JSON/SARIF validation boundaries.
Fortify, Prisma Cloud, Prisma AIRS, and FOSSA adapters are registered disabled
contracts that return a clear contract-required error.

Store only non-secret configuration and a credential reference. Validate outbound
hostnames against an explicit allowlist before future connector egress.

## Consequences

- The system can exercise safe, offline ingestion behavior without vendor secrets.
- Capability-gated APIs prevent assuming write-back or rescan support.
- Subsequent increments add mock-only pagination/cursor, retry/quarantine, and a
  generic signed callback boundary. No real vendor connection, authentication,
  vendor webhook, or update behavior is enabled.
- Each vendor implementation must pass a documented contract review and adapter
  tests before it can be enabled.
