# RBAC matrix

## Enforcement model

Authorization is evaluated by the API, not by the dashboard or IDE. Every
protected route builds a `RequestPrincipal` from a validated bearer token or,
when explicitly enabled for local development, a protected browser session. It
then evaluates the required permission and tenant/business-unit/application/
repository scope against the requested record.

Scope rules are deliberately default-deny:

1. The principal tenant must match the resource tenant, except the platform
   administrator’s explicit tenant-administration capability.
2. A non-empty business-unit, application, or repository scope claim must match
   the corresponding resource attribute.
3. An empty scope list means tenant-wide access for that dimension in the current
   application-level implementation.
4. Permissions from multiple token roles are combined; they never replace a
   scope check.

PostgreSQL RLS, persisted grants, IdP group mapping, and full separation-of-duties
administration remain production work. The current code nevertheless enforces
route-level scope checks and must not be bypassed by a client.

## Role permissions

| Role | Granted permission set | Intended scope |
|---|---|---|
| Platform Administrator | All defined permissions except `evidence:read` and `source_context:read` | Platform and tenant administration; no standing sensitive-evidence/source access |
| Security Administrator | All defined permissions except `tenant:admin` | Tenant security governance, connectors, policies, findings, agents, audit, and exceptions |
| Security Engineer | Finding/evidence/source-context read; recommendation/patch generation; exception request; assignment/status change; rescan; audit read | Assigned tenant/resource scope |
| Application Security Engineer | Finding/evidence/source-context read; recommendation/patch generation; exception request; assignment/status change; rescan | Assigned tenant/resource scope |
| Cloud Security Engineer | Finding/evidence read; recommendation generation; exception request; assignment/status change; rescan | Assigned tenant/resource scope |
| Developer | Finding/source-context read; recommendation/patch generation; patch apply permission; exception request | Assigned repository/application scope |
| Application Owner | Finding read; exception request; assignment change | Assigned application scope |
| Business Unit Owner | Finding read | Assigned business-unit scope |
| Auditor | Finding and audit-log read | Assigned tenant/resource scope |
| Read-Only Executive | Finding read | Assigned tenant/resource scope |
| Connector Service Account | `finding:ingest` | Bound connector and tenant; no human-facing read permissions |

The permission catalogue intentionally includes future integration operations.
For example, `patch:apply` is a permission but no API/extension code currently
writes a repository; permission existence is not a capability claim.

## Permission catalogue and routes

| Permission | Current API use |
|---|---|
| `finding:read` | Finding list/detail, dashboard data, attack-vector/IDE read paths, proposal/agent-run list, and exception visibility |
| `evidence:read` | Evidence metadata route only; there is no raw-byte download endpoint |
| `source_context:read` | Required to retrieve full remediation-proposal change/detail data; it does not provide arbitrary repository reads |
| `recommendation:generate` | Required for recommendation-agent run requests; an unavailable/default-deny provider produces a safe persisted status, not a fabricated recommendation |
| `patch:generate` | Required to create/submit guarded remediation proposals |
| `patch:apply` | Declared only; no repository write or patch apply API exists |
| `exception:request` | Required for policy-exception requests |
| `exception:approve` | Required for exception decisions and remediation-proposal decisions; service rules also forbid self-approval |
| `finding:assign` | Declared; no dedicated assignment endpoint exists |
| `finding:transition` | Required for controlled lifecycle transitions |
| `policy:manage` | Required for application administration, policies, correlations, graph relationships, and attack-path evaluation |
| `connector:manage` | Required for connector configuration and connectivity operations |
| `connector:sync` | Required to create connector synchronization jobs |
| `connector:rescan` | Required to record remediation validation evidence; no live vendor rescan is implied |
| `audit:read` | Required for audit-log retrieval |
| `export:read` | Declared only; no export route exists |
| `tenant:admin` | Required for development/test tenant bootstrap |
| `finding:ingest` | Required for canonical ingestion and connector service-account use |

## Approval and remediation controls

- Policy exceptions record requester, justification, evidence references,
  expiration, decision history, and audit metadata. The requester cannot approve
  the request.
- Patch proposals are created in a guarded draft state, submitted explicitly,
  then approved or rejected by a separately authorized reviewer. They expire and
  may carry validation-result evidence.
- The API rejects unsafe proposal paths, obvious secret additions, and obvious
  security-control disabling changes. It still does not apply a patch, run a
  shell command, merge, or close a finding automatically.
- A verification or validation record is evidence, not a bypass around policy,
  human approval, or a later rescan decision.

## Authentication notes

- Local HS256 JWTs are accepted only in development or test and require issuer,
  audience, expiry, subject, tenant ID, and roles.
- OIDC validation supports configured issuer, audience, JWKS URL, RS256, and
  ES256 verification. IdP provisioning and token lifecycle operations are out of
  scope.
- The optional browser-session bridge is restricted to development/test. It
  exchanges an already validated bearer for a short-lived HttpOnly, SameSite
  cookie and requires a CSRF token for cookie-authenticated writes. Production
  must use an approved OIDC/BFF flow instead.
- Never issue a local development token to browser storage, extension logs,
  tickets, or production services.
