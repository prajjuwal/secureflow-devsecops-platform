# Phase 2 connector operations

Phase 2 adds an executable **offline mock** synchronization path and generic
security controls around connector operations. It does not enable Fortify,
Prisma Cloud, Prisma AIRS, or FOSSA. Those adapters remain disabled contracts
until an approved vendor-specific implementation is reviewed.

## Connector lifecycle

1. An administrator creates a connector configuration using a registered adapter
   identifier and non-secret configuration.
2. The API records a tenant-scoped synchronization job with an idempotency key
   and the current cursor checkpoint.
3. The adapter returns untrusted envelopes. Each raw payload is encrypted before
   normalization when encrypted evidence storage is configured.
4. A normalized finding is ingested with the original evidence reference. Bad
   records are quarantined as metadata plus encrypted evidence, rather than
   discarded or retried forever.
5. The cursor advances after each processed or quarantined record so a poison
   record cannot block progress. The final job records counts, status, and the
   next cursor.
6. Transient failures are retained as `retry_scheduled` with bounded
   exponential-backoff-plus-jitter timing. A worker may safely resume the job;
   finding and job idempotency keys make replay safe.

The Phase 2 API runs the mock job inline to keep local use deterministic. The
included restricted worker also polls/claims queued and due retry jobs, using
`FOR UPDATE SKIP LOCKED` where the database supports it, then executes the same
orchestration service. Verified callback bodies that fail transiently are retained
as encrypted evidence and claimed by the same worker pattern after their retry
time; a stale callback claim can recover without accepting an unverified new
payload. It is still a reference scheduler: durable lease ownership, dead-letter
review, distributed metrics, alerting, and workload-specific rate controls remain
production prerequisites.

## Encrypted local evidence

Raw connector payloads are never stored in SQL. The SQL evidence record contains
only tenant-scoped storage metadata, a reference hash, a content hash, content
length, classification, and key version. The local development backend stores
Fernet-encrypted bytes under a server-generated tenant directory. It is enabled
only when all of the following settings are supplied:

```dotenv
EVIDENCE_STORE_MODE=local_encrypted
EVIDENCE_LOCAL_ROOT=./secureflow-evidence
EVIDENCE_ENCRYPTION_KEY=<Fernet-compatible-key-from-a-secret-store>
EVIDENCE_ENCRYPTION_KEY_VERSION=local-v1
```

The API exposes evidence **metadata** only and does not provide an endpoint to
download decrypted content. Use a managed KMS-backed object store, access audit,
retention deletion, and key rotation before treating this backend as a production
evidence service.

## Generic signed callback contract

The mock callback endpoint is:

```text
POST /api/v1/connectors/{connector_id}/webhooks/{event_id}
X-SecureFlow-Timestamp: <unix seconds>
X-SecureFlow-Signature: sha256=<hex HMAC of "timestamp.raw-body">
```

This is SecureFlow's generic adapter boundary, not a claim about any vendor's
webhook contract. The connector configuration stores a reference such as
`env://SECUREFLOW_CONNECTOR_SECRET_EXAMPLE`; it never stores the signing secret.
Only environment names beginning with `SECUREFLOW_CONNECTOR_SECRET_` resolve in
the local provider. A callback must have a fresh timestamp, valid constant-time
HMAC comparison, an enabled connector, and a unique `(tenant, connector,
event_id)` receipt. Reusing an event ID with different bytes is rejected.
Transient processing failures preserve the verified body reference and are
scheduled for bounded retry; a duplicate delivery with the same bytes cannot
replace it.

Vendor adapters must translate their documented header/signing/payload contract
into this verified boundary rather than copying this example blindly.

## Local mock demonstration

Create an enabled `mock` connector with synthetic records in
`non_secret_configuration.findings`, then submit a sync request:

```json
POST /api/v1/connectors/{connector_id}/syncs
{
  "idempotency_key": "sync-<random-uuid>"
}
```

The mock adapter supports incremental cursor sync and signed callbacks. It makes
no network request. Configure local encrypted evidence first; synchronization
fails closed when raw payload storage is only reference-only.

## Production activation checklist

- Put connector credentials and webhook keys in a managed secret provider and
  replace the local environment resolver.
- Use tenant-scoped KMS encryption, object storage, retention deletion, and
  immutable access logging for evidence.
- Execute jobs in a dedicated worker with a queue lease, lock/claim protocol,
  retry scheduler, rate-limit handling, dead-letter review, and observability.
- Bind egress to an approved proxy, hostname allowlist, TLS policy, DNS
  validation, and service identity.
- Implement exactly one vendor adapter against its approved API contract and
  contract-test fixtures before declaring it enabled.
