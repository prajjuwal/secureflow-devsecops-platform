# Backup and recovery boundary

## Current recovery control

No backup, restore, point-in-time recovery, or disaster-recovery workflow is
automated by this repository. The local SQLite database is development data only.
When the optional `local_encrypted` evidence backend is used, encrypted payload
bytes live outside SQL in a local evidence volume while `EvidenceBlob` records
store metadata/references. Neither storage location has a bundled backup or
retention/deletion workflow.

A **manual post-restore verification** job is included at
`deploy/kubernetes/post-restore-verification-job.yaml`. It uses the approved API
image and a restore-target `DATABASE_URL` from a managed Secret to perform only:

1. a database `SELECT 1`; and
2. a read-only Alembic revision lookup.

It does not take a backup, perform a restore, run migrations, inspect evidence,
or print a connection string. Apply it only after the database platform owner has
completed a restore into an isolated target and supplied a least-privilege,
TLS-protected connection reference. A passing job proves only connectivity and a
schema revision; it is not proof that tenant data, evidence, audit exports, or
connector checkpoints have been recovered correctly.

## Required future recovery design

A production design must define and test:

1. Database backups, encryption, retention, and point-in-time recovery.
2. A separate recovery plan for encrypted evidence objects and their KMS keys.
3. Immutable audit-export retention and verification after restore.
4. Connector checkpoints and event-delivery reconciliation.
5. Tenant-scoped restoration authorization and post-restore access validation.
6. Recovery time/recovery point objectives, ownership, communications, and regular
   restore exercises.

## Restore exercise minimum procedure

1. Obtain an approved, encrypted backup and restore it into a non-production,
   isolated target with the same supported PostgreSQL major version.
2. Use a temporary least-privilege runtime identity that can read the database but
   cannot change schema or application data.
3. Create the managed Secret reference for the restore target outside source
   control and run the post-restore verification Job.
4. Verify the selected tenant's access controls, audit-chain continuity, evidence
   metadata/references, connector checkpoints, and event reconciliation through
   separately authorized checks. Do not export raw data to a ticket or chat.
5. Record RTO/RPO observations, failed checks, and responsible follow-up owners;
   then destroy the isolated restore target under the organization's data-handling
   process.

Do not infer evidence recoverability or content integrity from a storage key or
reference hash in an EvidenceBlob row. The local evidence volume and its
encryption-key recovery plan must be tested separately.
