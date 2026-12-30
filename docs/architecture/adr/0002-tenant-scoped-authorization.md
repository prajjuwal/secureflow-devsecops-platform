# ADR 0002: Default-deny tenant-scoped authorization

- Status: Accepted
- Scope: Phase 1

## Context

Frontend filtering cannot enforce enterprise tenant, business-unit, application,
or repository boundaries. Security findings and evidence are sensitive resources.

## Decision

Authenticate bearer tokens, normalize them into a RequestPrincipal, and evaluate
permission plus tenant/resource scope at API boundaries. Permission names are
stable domain vocabulary. Roles grant permissions; requested resource attributes
must also be within the principal's tenant, business-unit, application, and
repository scope when those scopes are present.

Local JWT authentication is allowed only in development and test. OIDC validation
requires configured issuer, audience, and JWKS URL.

## Consequences

- API routes do not rely on frontend visibility for authorization.
- A platform administrator intentionally has no standing raw-evidence or
  source-context permission.
- In Phase 1, roles and resource scopes are token claims rather than persisted,
  reconciled enterprise grants.
- PostgreSQL RLS is not implemented; the application filter is therefore a
  necessary but not sufficient production isolation control.
- Subsequent increments apply this same route-level model to connector,
  correlation, policy, remediation, and IDE read paths. A development/test-only
  browser cookie bridge exists but does not replace a production OIDC/BFF design.
