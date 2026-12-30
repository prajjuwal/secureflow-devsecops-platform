# SecureFlow documentation

These documents describe the implemented Phase 1–8 increments and, just as
importantly, their boundaries. A schema, adapter, deployment manifest, or client
contract is not evidence that a vendor connection, model provider, or production
workflow is operational.

## Start here

- [Architecture overview](architecture/overview.md)
- [Assumptions and limitations](assumptions-and-limitations.md)
- [Correlation, graph, and governance](architecture/correlation-and-governance.md)
- [Finding-to-fix workflow](architecture/finding-to-fix-workflow.md)
- [Risk-scoring model](architecture/risk-scoring.md)
- [Attack-path methodology](architecture/attack-path-methodology.md)
- [Agent responsibility matrix](agents/responsibility-matrix.md)
- [LLM gateway safety contract](agents/llm-gateway.md)

## Integration and developer guides

- [Connector development guide](connectors/development-guide.md)
- [Connector operations and mock callback contract](connectors/phase-2-operations.md)
- [Vendor API configuration checklist](connectors/vendor-api-configuration-checklist.md)
- [VS Code extension guide](developer-guide/vscode-extension.md)
- [RBAC matrix](security/rbac-matrix.md)
- [Threat model](threat-model/phase-1.md)

## Operations and deployment

- [Local development](operations/local-development.md)
- [Deployment guide](operations/deployment-guide.md)
- [Operations guide](operations/operations-guide.md)
- [Troubleshooting](operations/troubleshooting.md)
- [Backup and recovery](operations/backup-and-recovery.md)
- [Production hardening checklist](operations/production-hardening-checklist.md)
- [Performance smoke testing](operations/performance-testing.md)

## Scope statement

The repository provides a runnable local path for synthetic findings: an offline
mock connector, canonical normalization/provenance, encrypted local evidence
when configured, cursor-backed sync jobs, conservative correlation, policy and
exception governance, bounded graph paths, guarded remediation proposal records,
and authorized dashboard/IDE read models.

It does **not** provide live Fortify, Prisma Cloud, Prisma AIRS, or FOSSA access;
a bundled LLM provider; a production identity/BFF flow; repository writes or
patch application; raw-evidence download; a durable outbox publisher; or a
supported production deployment. Production activation requires the controls in
the hardening checklist and a reviewed integration for each external system.
