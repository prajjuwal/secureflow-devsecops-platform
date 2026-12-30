/** Read-only parsing and rendering support for remediation-proposal exports. */

export type ProposalPreview = Readonly<{
  readonly id: string;
  readonly title: string;
  readonly state: string;
  readonly rationale: string;
  readonly evidenceReferenceCount: number;
  readonly changedPaths: readonly string[];
}>;

export type ProposalPreviewParseResult =
  | Readonly<{ readonly valid: true; readonly proposal: ProposalPreview }>
  | Readonly<{ readonly valid: false; readonly reason: string }>;

const MAX_PROPOSAL_BYTES = 256 * 1024;
const MAX_CHANGES = 25;
const PROTECTED_PATH_PARTS = new Set([".git", ".env", "secrets", "credentials"]);
const PROPOSAL_STATES = new Set([
  "draft",
  "pending_approval",
  "approved",
  "rejected",
  "validated",
  "validation_failed",
  "expired"
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isSafeWorkspacePath(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > 1_024 || value.includes("\\")) {
    return false;
  }
  const parts = value.split("/");
  return !value.startsWith("/") && !parts.some((part) => part === "" || part === "." || part === ".." || PROTECTED_PATH_PARTS.has(part));
}

function isBoundedText(value: unknown, maximumLength: number): value is string {
  return typeof value === "string" && value.trim().length > 0 && value.length <= maximumLength;
}

/**
 * Parse a proposal export without trusting it as an instruction. The extension
 * never applies the parsed diff, runs a command, or contacts the configured API.
 */
export function parseRemediationProposalPreview(rawText: string): ProposalPreviewParseResult {
  if (rawText.length > MAX_PROPOSAL_BYTES) {
    return { valid: false, reason: "Proposal file exceeds the 256 KiB preview limit." };
  }

  let candidate: unknown;
  try {
    candidate = JSON.parse(rawText) as unknown;
  } catch {
    return { valid: false, reason: "Proposal file is not valid JSON." };
  }
  if (!isRecord(candidate)) {
    return { valid: false, reason: "Proposal must be a JSON object." };
  }
  if (candidate.schema_version !== "remediation.proposal.v1") {
    return { valid: false, reason: "Unsupported or missing proposal schema version." };
  }
  if (!isBoundedText(candidate.id, 128) || !isBoundedText(candidate.title, 300) || !isBoundedText(candidate.rationale, 4_000)) {
    return { valid: false, reason: "Proposal identity, title, or rationale is invalid." };
  }
  if (typeof candidate.state !== "string" || !PROPOSAL_STATES.has(candidate.state)) {
    return { valid: false, reason: "Proposal state is invalid." };
  }
  if (!Array.isArray(candidate.evidence_references) || candidate.evidence_references.length === 0 || candidate.evidence_references.length > 50 || !candidate.evidence_references.every((item) => isBoundedText(item, 2_048))) {
    return { valid: false, reason: "Proposal evidence references are invalid." };
  }
  if (!Array.isArray(candidate.changes) || candidate.changes.length === 0 || candidate.changes.length > MAX_CHANGES) {
    return { valid: false, reason: "Proposal changes are missing or exceed the safe preview limit." };
  }

  const changedPaths: string[] = [];
  for (const change of candidate.changes) {
    if (!isRecord(change) || !isSafeWorkspacePath(change.path)) {
      return { valid: false, reason: "Proposal includes an unsafe patch path." };
    }
    if (
      !isBoundedText(change.rationale, 2_000) ||
      !isBoundedText(change.unified_diff, 100_000) ||
      !change.unified_diff.startsWith("--- ") ||
      !change.unified_diff.includes("\n+++ ")
    ) {
      return { valid: false, reason: "Proposal patch metadata is invalid." };
    }
    changedPaths.push(change.path);
  }

  return {
    valid: true,
    proposal: {
      id: candidate.id,
      title: candidate.title,
      state: candidate.state,
      rationale: candidate.rationale,
      evidenceReferenceCount: candidate.evidence_references.length,
      changedPaths
    }
  };
}

/** Render a harmless textual summary; patch contents intentionally stay out of the editor preview. */
export function formatRemediationProposalPreview(proposal: ProposalPreview): string {
  const paths = proposal.changedPaths.map((path) => `- ${path}`).join("\n");
  return [
    "SecureFlow remediation proposal — read-only preview",
    "",
    `ID: ${proposal.id}`,
    `State: ${proposal.state}`,
    `Title: ${proposal.title}`,
    `Evidence references: ${proposal.evidenceReferenceCount}`,
    "",
    "Rationale:",
    proposal.rationale,
    "",
    "Changed paths (diffs are intentionally not rendered or applied):",
    paths,
    "",
    "This preview performs no network request, command execution, or workspace write. A separately reviewed workflow must validate and apply any change."
  ].join("\n");
}
