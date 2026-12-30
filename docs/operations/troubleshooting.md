# Troubleshooting guide

## Connector synchronization is not progressing

Check the connector capability declaration, configuration validation result,
health record, last cursor, retry schedule, and quarantined-record count. Do
not retry by disabling TLS verification or widening endpoint allowlists. Verify
the credential reference in the secret provider and use an approved vendor test
tenant before retrying a production connector.

## A webhook is rejected

Check only non-sensitive audit metadata: endpoint identity, timestamp window,
signature-verification outcome, nonce/idempotency result, receipt state, retry
schedule, and body-size/schema validation. Never log the full signed payload or
secret. A duplicate with a different body is rejected; an identical verified body
may be retained for the bounded transient-retry path rather than processed as a
new event.

## A finding is missing from the dashboard or IDE

Confirm the user's tenant, application/repository/business-unit scopes, finding
status, filters, and API correlation ID. Do not bypass authorization to debug an
absence. An auditor or platform administrator can inspect the corresponding
audit event under the appropriate approval process.

## A remediation proposal cannot be approved or validated

Inspect proposal state, expiry, approver role, policy decision, changed-file
allowlist, validation-command allowlist, and recorded evidence. A rejection or
expiry requires a new proposal or approval; it must not be overridden by editing
the stored state directly.

## A path or risk score appears incomplete

Inspect the score breakdown, source coverage, graph-edge freshness, supporting
and contradicting evidence, and missing-evidence list. Absence of runtime or
reachability data is uncertainty, not proof that the finding is safe.

