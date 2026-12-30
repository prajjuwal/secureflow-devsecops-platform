# SecureFlow dashboard

This React/TypeScript client is a read-oriented dashboard for the SecureFlow API.
It renders only data that the API has already authenticated and authorized; it is
not an authorization boundary and makes no security decision locally.

## Current capability

- Loads session, dashboard overview, and paginated findings through the versioned
  API with server-evaluated severity/status/source filters.
- Displays escaped React text and selected returned finding detail, including
  separately labelled attack vectors, exploitability/path/correlation context,
  and remediation data only when the API supplies it.
- Uses API results as facts: missing evidence is shown as unavailable/unknown,
  not inferred by the browser.
- Sends `credentials: "include"`, disables caching, and rejects redirects.
- Supports the API’s optional *development-only* browser-session bridge. The
  UI exposes a password-style temporary-bearer field only when
  `VITE_ENABLE_LOCAL_TOKEN_EXCHANGE=true` was explicitly compiled into a local
  build. It exchanges the bearer immediately for an HttpOnly cookie, clears the
  field, and never persists the bearer in browser storage.

It has no client-side role/scope decisions, raw-evidence view, source-code upload,
vendor credential handling, patch apply, workflow update, approval, exception,
or rescan action.

## Local run

From the repository root:

```powershell
pnpm --dir apps/web install
pnpm --dir apps/web dev
```

The development server listens on `127.0.0.1:5173` and forwards `/api` to the
local API. Start the API separately. To exercise browser reads, establish an
approved API session first; a local bearer-to-cookie exchange is available only
when `BROWSER_SESSION_ENABLED=true` and
`LOCAL_BROWSER_TOKEN_EXCHANGE_ENABLED=true` in a development/test API
environment. The local UI control additionally requires a build with
`VITE_ENABLE_LOCAL_TOKEN_EXCHANGE=true`. This is not a production sign-in
method.

## Checks

```powershell
pnpm --dir apps/web lint
pnpm --dir apps/web typecheck
pnpm --dir apps/web test -- --run
pnpm --dir apps/web build
```

## Configuration and security

`VITE_API_BASE_URL` is optional and defaults to `/api/v1`. It may be a same-origin
`/api/...` path, an HTTPS API URL, or loopback HTTP for development. Query strings,
fragments, embedded credentials, insecure remote HTTP, and protocol-relative
values are rejected.

Values beginning with `VITE_` are compiled into the browser bundle. Never place
access tokens, API keys, or non-public tenant data there. Production deployments
should place the client behind an approved HTTPS identity/BFF/API gateway with
strict CORS, CSP, cookie, CSRF, rate-limit, and security-header controls.

For design, limitations, and API boundaries, see the repository
[architecture overview](../../docs/architecture/overview.md) and
[assumptions and limitations](../../docs/assumptions-and-limitations.md).
