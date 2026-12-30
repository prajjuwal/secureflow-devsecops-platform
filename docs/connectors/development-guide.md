# Connector development guide

## Scope and rule of evidence

A connector is a translation boundary, not a policy engine. It may retrieve or
receive a source finding, validate it, checkpoint it, and normalize supported
facts. It must preserve source identity and evidence references and must never
invent vendor semantics, write-back support, or endpoint shapes.

## Required contract behavior

An adapter declares its capabilities before any operation. Typical operations
include configuration validation, connection testing, paged/incremental fetch,
finding detail and asset metadata retrieval, webhook receipt, optional status
write-back, optional rescan, and health reporting. Unsupported operations must
be returned as unsupported; they must not be emulated with a guessed request.

Every implementation needs:

- bounded timeouts, exponential backoff with jitter, rate-limit handling, and
  safe error messages;
- a durable cursor/checkpoint and an idempotency key for every source record;
- tenant-specific endpoint allowlists, TLS verification enabled by default, and
  proxy configuration through a secret reference rather than a literal secret;
- payload size/schema validation and malformed-record quarantine;
- auditable connectivity tests that record metadata but no credentials;
- capability-specific contract tests using mocks or vendor-approved fixtures.

## Adding a live vendor adapter

1. Obtain the vendor's official versioned API documentation, supported
   authentication method, tenant endpoint, rate limits, webhook signature
   contract, and written approval for the intended scopes.
2. Add a capability declaration and typed adapter without embedding endpoint
   paths or request shapes that are not supported by the supplied documentation.
3. Store only a credential reference. Resolve credentials inside the isolated
   connector runtime through the configured secret provider.
4. Add contract fixtures that cover pagination, cursor resume, timeout,
   rate-limit, partial outage, malformed payload, duplicate delivery, and each
   supported write-back/rescan outcome.
5. Restrict runtime network egress to approved HTTPS hosts, resolve DNS safely,
   reject redirects and literal/private addresses, and audit each connectivity
   test and synchronization job.
6. Run the adapter against an approved non-production tenant before enabling it
   for production data.

## Webhooks

Verify the vendor signature before parsing the payload, require a bounded
timestamp tolerance and nonce/idempotency record, set a body-size limit, and
quarantine replayed or malformed deliveries. A webhook acknowledgement only
means the platform accepted the delivery; it is not evidence of normalized or
correlated processing.

