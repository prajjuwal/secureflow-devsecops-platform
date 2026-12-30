# LLM gateway and remediation safety boundary

## Current capability

SecureFlow contains a provider-agnostic **LLM gateway contract** and durable
agent-run API records, not a live LLM integration. It has no bundled provider
SDK, API key, network client, model selection, or autonomous action path. The
safe default is provider-unavailable; the API records that safe status rather
than fabricating advice.

The gateway may prepare a request only after it:

1. receives an explicit data classification;
2. confirms that classification is allowed by the configured policy (public-only
   by default);
3. redacts common credential/token fields and values;
4. bounds the serialized context size; and
5. rejects known prompt-injection markers in scanner, repository, or other
   untrusted context.

A reviewed runtime may opt into an additional classification only through an
explicit policy, an approved provider adapter, an egress/credential design, and
a separate data-handling review. Restricted data is not eligible by default.

## Output contract

Provider output must exactly match `recommendation.v1`: a bounded summary,
rationale, one to ten text steps, a numeric confidence value, and evidence
references that are a subset of the request's approved references. Unknown
fields—including commands, patches, tool calls, or application directives—are
rejected. The output must state that human approval is required and is rejected
if it contains known injection markers.

The resulting recommendation is information for the proposal workflow. It cannot
apply a diff, execute a command, open a network connection, modify a repository,
trigger a rescan, or write back to a vendor.

## Remediation proposal boundary

`RemediationProposalService` models a tenant-bound, expiring proposal with a
bounded textual diff and evidence. It enforces:

- relative non-protected POSIX paths only;
- no binary/oversized diffs;
- author cannot approve their own proposal;
- a reviewer must hold an approved security role;
- validation requires an approved, pinned-image, read-only, network-disabled
  sandbox plan; and
- no auto-apply state or execution method exists.

The API persists tenant-bound proposal facts, authorizes actors, and audits each
transition. An external, separately reviewed service is still required to run an
isolated sandbox and any future repository write. The VS Code extension can only
preview a validated local proposal export; it does not apply it.
