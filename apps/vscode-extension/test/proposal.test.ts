import { strict as assert } from "node:assert";
import { test } from "node:test";
import { formatRemediationProposalPreview, parseRemediationProposalPreview } from "../src/proposal";

const validProposal = JSON.stringify({
  schema_version: "remediation.proposal.v1",
  id: "proposal-123",
  title: "Validate a session expiry check",
  state: "approved",
  rationale: "The finding has reviewed provenance and needs a developer-controlled change.",
  evidence_references: ["evidence://finding/123"],
  changes: [
    {
      path: "src/auth/session.py",
      unified_diff: "--- a/src/auth/session.py\n+++ b/src/auth/session.py\n@@ -1 +1 @@\n-old\n+new\n",
      rationale: "Validate the expiry before session use."
    }
  ]
});

test("parses a bounded proposal but does not render its patch body", () => {
  const parsed = parseRemediationProposalPreview(validProposal);

  assert.equal(parsed.valid, true);
  if (!parsed.valid) {
    return;
  }
  assert.deepEqual(parsed.proposal.changedPaths, ["src/auth/session.py"]);
  const preview = formatRemediationProposalPreview(parsed.proposal);
  assert.match(preview, /read-only preview/);
  assert.doesNotMatch(preview, /\+new/);
  assert.match(preview, /no network request, command execution, or workspace write/);
});

test("rejects unsafe paths and malformed diff content", () => {
  const unsafePath = validProposal.replace("src/auth/session.py", "../.env");
  assert.deepEqual(parseRemediationProposalPreview(unsafePath), {
    valid: false,
    reason: "Proposal includes an unsafe patch path."
  });

  const malformedDiff = validProposal.replace("--- a/src/auth/session.py", "not a diff");
  assert.deepEqual(parseRemediationProposalPreview(malformedDiff), {
    valid: false,
    reason: "Proposal patch metadata is invalid."
  });
});
