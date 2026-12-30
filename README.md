# SecureFlow DevSecOps Framework

SecureFlow is an extensible, evidence-first DevSecOps framework for ingesting,
governing, correlating, and prioritizing security findings. It ships an offline,
synthetic-data path that can be exercised without vendor credentials, alongside
strict extension boundaries for Fortify, Prisma Cloud, Prisma AIRS, FOSSA, and
future scanners.

The implementation now spans the Phase 1–8 foundation: tenant-scoped API and
RBAC, connector orchestration, deterministic correlation and policy, a bounded
graph model, guarded remediation proposals, IDE-facing read APIs, and local
operational/deployment starters. It is not a claim that every enterprise
integration is production-ready; the limits below are intentional security
boundaries.

## What is implemented

- A FastAPI/SQLAlchemy service with versioned APIs, validated JWT/OIDC
  abstraction, resource-scoped RBAC, lifecycle controls, correlation IDs,
  redacted audit chain, and transactional outbox records.
- Canonical finding and provenance contracts with deterministic, explainable
  risk scoring; finding filtering and pagination are evaluated by the API.
- An offline MockConnector, JSON/SARIF import boundaries, capability declarations,
  generic signed callback boundary, cursor/checkpoint persistence, encrypted
  local evidence storage, quarantine, backoff, and a polling worker for sync
  retries.
- Deterministic conservative correlation, evidence-bearing asset relationships,
  bounded graph traversal, separately presented attack vectors, policy/SLA
  evaluation, and time-bounded exception decisions with no self-approval.
- Durable agent-run and remediation-proposal records. Patch proposals are
  guardrailed against unsafe paths, common secret additions, and obvious
  security-control disabling changes; approval and validation evidence are
  explicit, audited state changes.
- A provider-neutral LLM gateway that is default-deny. Without an approved
  provider and policy, it records a safe unavailable/blocked result rather than
  inventing advice or sending source data.
- A React dashboard with API-driven finding filters, pagination, and
  evidence-labelled detail views, plus a development-only browser-session
  bridge protected by SameSite cookies and CSRF checks.
- A read-only VS Code integration with an in-memory session token, repository
  authorization, diagnostics, hover/details, and proposal preview. It never
  applies patches or executes terminal commands.
- Docker Compose and Kubernetes/Helm starter manifests, structured logging
  boundaries, health/readiness checks, operational runbooks, synthetic examples,
  migration history, and security-focused tests.

## Important boundaries

- Fortify, Prisma Cloud, Prisma AIRS, and FOSSA adapters remain disabled
  contracts. SecureFlow does not fabricate their endpoints, request formats, or
  authentication. Enable an adapter only after approved vendor documentation,
  credentials, egress controls, and contract tests are in place.
- The local encrypted evidence backend, process-local rate limit, polling worker,
  Compose stack, and Kubernetes/Helm manifests are development/reference
  facilities—not a production operating environment.
- No bundled LLM provider is enabled. No source code, secrets, or complete
  vulnerable files are sent to a model by default.
- Remediation proposals are data and validation evidence only. The framework has
  no repository write, commit, merge, patch-application, or automatic closure
  capability.
- Production still requires an approved OIDC/BFF design, PostgreSQL RLS,
  managed evidence/KMS/retention, durable event transport and dead-letter
  operations, isolated validation runners, observability, backups, and a
  platform-specific security review.

Read [assumptions and limitations](docs/assumptions-and-limitations.md) and the
[production hardening checklist](docs/operations/production-hardening-checklist.md)
before using anything beyond synthetic local development.

## Quick start

Prerequisites: Python 3.12 or 3.13 and pnpm 11+. Docker is optional for local
Python/SQLite development.

1. Copy `.env.example` to `.env`; set unique, local-only secrets and keep
   `ENVIRONMENT=development`.
2. Create a virtual environment and install the backend:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -e ".[dev]"
   ```

3. Apply the schema (or use the development auto-create setting deliberately):

   ```powershell
   alembic -c apps/api/alembic.ini upgrade head
   ```

4. Start the API and visit `http://127.0.0.1:8000/docs`:

   ```powershell
   secureflow-api
   ```

5. For the dashboard, install and start the web client:

   ```powershell
   pnpm --dir apps/web install
   pnpm --dir apps/web dev
   ```

   The browser client uses an approved session. For local-only convenience, the
   API can exchange an already validated development bearer token for short-lived
   HttpOnly cookie state when both browser-session flags are explicitly enabled;
   it is not a production sign-in mechanism. See the
   [local development guide](docs/operations/local-development.md).

## Checks

Run the backend gates after installing the development extra:

```powershell
python -m ruff check apps/api/src packages services tests
python -m ruff format --check apps/api/src packages services tests
python -m mypy apps/api/src packages
python -m pytest -q tests
```

Run browser and extension checks in a dependency-capable environment:

```powershell
pnpm --dir apps/web lint
pnpm --dir apps/web typecheck
pnpm --dir apps/web test -- --run
pnpm --dir apps/web build
pnpm --dir apps/vscode-extension lint
pnpm --dir apps/vscode-extension typecheck
pnpm --dir apps/vscode-extension test
```

## Documentation

Start with the [architecture overview](docs/architecture/overview.md), then use
the [connector operations guide](docs/connectors/phase-2-operations.md),
[correlation and governance design](docs/architecture/correlation-and-governance.md),
[finding-to-fix workflow](docs/architecture/finding-to-fix-workflow.md),
[VS Code extension guide](docs/developer-guide/vscode-extension.md), and the
[operations documentation](docs/README.md).
