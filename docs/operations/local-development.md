# Local development guide

## Safety boundary

This guide is for synthetic or otherwise authorized data on a developer machine. It exercises the offline MockConnector and local framework contracts, not live Fortify, Prisma Cloud, Prisma AIRS, FOSSA, or a production model provider. Do not place vendor credentials, customer evidence, private source code, or production access tokens into the local environment.

## Prerequisites

- Python 3.12 or 3.13, pip, and a virtual environment
- pnpm 11+ for the dashboard or VS Code extension
- Optional Docker and Docker Compose for the multi-container reference stack

## Configure and start the API

Copy the example environment and set a unique local secret:

```powershell
Copy-Item .env.example .env
```

Keep `ENVIRONMENT=development`; do not commit `.env`. At minimum set a long, local-only `LOCAL_AUTH_SECRET`. The important local settings are:

| Variable | Local purpose |
|---|---|
| `DATABASE_URL` | SQLite by default; Compose overrides it with local PostgreSQL |
| `LOCAL_AUTH_SECRET`, `LOCAL_AUTH_ISSUER`, `LOCAL_AUTH_AUDIENCE` | Development JWT validation only |
| `CORS_ALLOWED_ORIGINS` | Explicit UI origins; wildcards are rejected |
| `REQUEST_MAX_BYTES`, `RATE_LIMIT_PER_MINUTE` | Local API edge limits |
| `EVIDENCE_STORE_MODE`, `EVIDENCE_LOCAL_ROOT`, `EVIDENCE_ENCRYPTION_KEY` | Optional local encrypted mock-connector evidence storage |
| `CONNECTOR_WEBHOOK_MAX_AGE_SECONDS` | Generic signed-callback freshness window |

Install, migrate, and start:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
alembic -c apps/api/alembic.ini upgrade head
secureflow-api
```

OpenAPI is at `http://127.0.0.1:8000/docs`; health endpoints are `/healthz` and `/readyz`.

## Local authentication and tenant bootstrap

Protected routes require a bearer token. Local tokens work only in development or test. The following local-only sequence creates a platform-administrator token and a tenant:

```powershell
$env:LOCAL_AUTH_SECRET = "replace-with-the-same-local-secret-in-dotenv"
$tenantId = [guid]::NewGuid().ToString()
$token = python scripts/create_dev_token.py --subject local-admin --tenant-id $tenantId --role platform_administrator

$headers = @{ Authorization = "Bearer $token" }
$body = @{ tenant_id = $tenantId; name = "Local Sandbox" } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/tenants/bootstrap" -Headers $headers -ContentType "application/json" -Body $body
```

Bootstrap is intentionally unavailable outside development/test. It is not a tenant-provisioning mechanism.

## Dashboard session for local development

The dashboard never persistently stores a token. To make local browser reads work, you may explicitly enable a temporary-bearer exchange form in a disposable *development/test-only* build with the following settings in `.env`:

```dotenv
BROWSER_SESSION_ENABLED=true
LOCAL_BROWSER_TOKEN_EXCHANGE_ENABLED=true
VITE_ENABLE_LOCAL_TOKEN_EXCHANGE=true
```

After restarting the API and rebuilding/restarting the web client, the dashboard
shows a development-only temporary-bearer form. It exchanges an already
validated bearer for a short-lived HttpOnly session cookie, clears the form, and
does not persist the bearer. The API sets a separate CSRF cookie and requires the
matching `X-CSRF-Token` for cookie-authenticated writes. Do not enable the local
exchange in production; production needs an approved OIDC/BFF sign-in boundary.

Start the web client with:

```powershell
pnpm --dir apps/web install
pnpm --dir apps/web dev
```

The Vite server binds to `127.0.0.1:5173` and proxies `/api` to the local API.

## Optional Compose reference stack

After filling the local-only values in `.env`, run:

```powershell
docker compose -f deploy/docker/docker-compose.yml config --quiet
docker compose -f deploy/docker/docker-compose.yml up --build
```

The reference stack provides local PostgreSQL, Redis, API, dashboard, migrations, and a worker. It binds API to `127.0.0.1:8000` and the dashboard to `127.0.0.1:5173`; the dashboard reverse-proxies `/api` to the API on its internal network. Compose requires `EVIDENCE_ENCRYPTION_KEY`, enables `local_encrypted` evidence, and mounts a local named evidence volume. Generate a disposable Fernet-compatible key; do not reuse or commit it.

The worker polls eligible connector sync jobs and verified encrypted webhook receipts, including due retry records and stale claims. It has no durable outbox publisher, broker, or dead-letter operation.

## Mock connector demonstration

Use an enabled `mock` connector with synthetic records in `non_secret_configuration.findings`, configure encrypted evidence, and request `POST /api/v1/connectors/{connector_id}/syncs` with a unique `idempotency_key`. The mock is offline and makes no network call. See [connector operations](../connectors/phase-2-operations.md) for cursor, quarantine, callback, and retry details.

## Checks

```powershell
python -m ruff check apps/api/src packages services tests
python -m ruff format --check apps/api/src packages services tests
python -m mypy apps/api/src packages
python -m pytest -q tests
pnpm --dir apps/web lint
pnpm --dir apps/web typecheck
pnpm --dir apps/web test -- --run
pnpm --dir apps/web build
pnpm --dir apps/vscode-extension lint
pnpm --dir apps/vscode-extension typecheck
pnpm --dir apps/vscode-extension test
```

SQLite does not validate PostgreSQL RLS, concurrent worker, JSON, or production operational behavior. Run PostgreSQL-backed integration and security tests before relying on a deployed environment.

## Local data handling

- Use the MockConnector or synthetic JSON/SARIF inputs only.
- Generic import helpers limit input and validate a stable envelope shape; they do not make payload content trustworthy or executable.
- Evidence APIs expose metadata, not decrypted payloads.
- Delete local data only after confirming it has no required test or audit value; this guide deliberately does not prescribe destructive cleanup commands.
