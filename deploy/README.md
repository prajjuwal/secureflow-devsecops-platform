# Deployment starters

These manifests are a reviewed starting point, not a supported production
deployment or a substitute for platform-specific architecture review.

`docker/docker-compose.yml` is for an isolated local stack. It uses local-only
credentials supplied through `.env`, a named encrypted-evidence volume, and a
same-origin web proxy. Do not reuse its passwords, Fernet key, or local auth
mode outside a disposable development environment.

`kubernetes/` contains a Kustomize resource list for the API, the connector-sync
worker, a service, disruption protection, and a manual post-restore verification
Job. It also includes a default-deny NetworkPolicy example, deliberately excluded
from the default Kustomization until its companion egress policies are ready.
Before applying it:

1. Build, scan, sign, and pin the API and worker image references.
2. Create `secureflow-api-runtime` in the target namespace with the approved
   database, OIDC, evidence-store, and connector secret references. Never add
   the secret values to a manifest or ConfigMap.
3. Run Alembic from a dedicated migration identity before starting application
   workloads.
4. Replace the placeholder CORS origin, configure TLS/gateway policy, and add
   exact egress rules for DNS, database, IdP, queue, evidence store, and each
   approved connector endpoint. The standalone default-deny NetworkPolicy allows
   DNS only and therefore intentionally needs extension before it can support
   the application.
5. Verify backup/restore, worker retries, alerting, log redaction, and incident
   procedures in a non-production environment.

`helm/secureflow` renders an API service and deployment plus an enabled
connector-sync worker by default. The Helm `networkPolicy.enabled` value remains
false until the required egress policies have been reviewed; enabling its empty
default-deny policy without those companion rules will make workloads
unavailable. Validate the chart with:

```powershell
helm lint deploy/helm/secureflow
helm template secureflow deploy/helm/secureflow
```

Neither starter creates databases, queues, ingress, TLS certificates, secrets,
external evidence storage, outbox transport, telemetry collectors, or an OIDC
BFF. Those are deployment-owned dependencies and must be supplied and tested
before processing non-synthetic security data.
