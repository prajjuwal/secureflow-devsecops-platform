# Agent responsibility matrix

SecureFlow uses small, bounded capabilities rather than a single autonomous
agent. All inputs from scanners, repositories, comments, tickets, retrieved
documentation, and models are untrusted data.

| Capability | May do | Must not do | Required evidence / control |
|---|---|---|---|
| Ingestion | Start approved syncs, validate envelopes, checkpoint progress, quarantine malformed records | Interpret source text as instructions, change source status | Connector identity, checkpoint, source identifier, idempotency key |
| Normalization | Map known fields, preserve native facts, record data-quality warnings | Invent missing facts or overwrite raw provenance | Mapping version, source evidence reference |
| Correlation | Score deterministic signals, create related-record links, surface conflicts | Delete a source finding or silently merge conflicting findings | Correlation reasons, evidence and confidence |
| Exploitability | Classify evidence as confirmed/likely/possible/unlikely/unknown and list missing facts | Mark not exploitable merely because evidence is absent | Supporting and contradicting evidence, assumptions |
| Attack path | Produce confirmed/probable/hypothetical/blocked/incomplete paths from graph facts | Claim a complete path without evidence for critical edges | Node/edge source, freshness, confidence, assumptions |
| Remediation | Produce structured explanation, suggested change, tests, compatibility caveats | Decide policy, auto-apply change, send full source by default | Context receipt, redaction record, uncertainty labels |
| Code fix | Create a local patch proposal and execute allowlisted local validation in an isolated workspace | Commit, merge, suppress a finding, use arbitrary network/shell commands | Explicit approval, diff, command allowlist, validation output |
| Verification | Evaluate test/security checks, record partial/failed results, request supported rescan | Close a finding without policy and evidence | Validation evidence, policy decision, rescan result |
| Notification | Group, throttle, and route authorized notices | Reveal data to an unauthorized recipient or flood channels | Recipient authorization, delivery outcome |

## Shared requirements

- Every agent run has a tenant, finding or aggregate scope, initiating actor,
  versioned contract, correlation ID, immutable audit event, and explicit status.
- Agent context is minimized, classified, redacted, and bounded in size before
  it reaches an optional model provider.
- Structured output is schema validated. Invalid output, provider outages, and
  suspected prompt injection result in a safe failure or review request, never
  a fallback action.
- Only deterministic policy can authorize an action. Human approval is required
  before a patch may change local files.

