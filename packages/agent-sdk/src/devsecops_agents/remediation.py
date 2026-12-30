"""Proposal-only remediation workflow with explicit human approval gates.

This module intentionally has no repository, shell, network, or vendor client.
It models the information that a separately isolated remediation service may
produce and the controls it must satisfy before a human can act on it.  In
particular, a validated proposal is still only a proposal: this package contains
no function that applies a patch or executes a command.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import PurePosixPath
from uuid import UUID, uuid4


class RemediationGuardrailError(ValueError):
    """Raised when a proposal violates a non-bypassable safety invariant."""


class ProposalState(StrEnum):
    DRAFT = "draft"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    VALIDATED = "validated"
    VALIDATION_FAILED = "validation_failed"
    EXPIRED = "expired"


class ValidationCheck(StrEnum):
    STATIC_ANALYSIS = "static_analysis"
    UNIT_TESTS = "unit_tests"
    BUILD = "build"
    DEPENDENCY_AUDIT = "dependency_audit"


_REVIEWER_ROLES = frozenset(
    {
        "platform_administrator",
        "security_administrator",
        "security_engineer",
        "application_security_engineer",
    }
)
_PROTECTED_PATH_PARTS = frozenset(
    {".git", ".github", ".gitignore", ".env", "secrets", "credentials"}
)
_LITERAL_SECRET_ASSIGNMENT = re.compile(
    r"""(?ix)
    (?:api[_-]?key|access[_-]?token|token|authorization|password|passwd|secret|private[_-]?key)
    \s*[:=]\s*(?:["'][^"']{4,}["']|[a-z0-9_+/=-]{16,})
    | \bbearer\s+[a-z0-9._~+/-]{16,}
    """
)
_SECURITY_DISABLE_MARKER = re.compile(
    r"""(?ix)
    (?:
        \#\s*(?:nosec|noqa:\s*(?:S|B)\d*)\b
        | pytest\b.*(?:--ignore(?:=|\s+)tests/security|--deselect(?:=|\s+)\S*security
          |-m\s+["']?not\s+security)
        | (?:security|sast|secret[_-]?scan)\w*\s*[:=]\s*(?:false|off|disabled|skip)
    )
    """
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _validate_workspace_path(path: str) -> str:
    candidate = PurePosixPath(path)
    if not path or candidate.is_absolute() or "\\" in path:
        raise RemediationGuardrailError("patch paths must be non-empty relative POSIX paths")
    if ".." in candidate.parts or any(
        part.casefold() in _PROTECTED_PATH_PARTS for part in candidate.parts
    ):
        raise RemediationGuardrailError("patch paths must not target protected or parent paths")
    if len(candidate.parts) >= 2 and tuple(part.casefold() for part in candidate.parts[:2]) == (
        "tests",
        "security",
    ):
        raise RemediationGuardrailError("patch paths must not alter security test controls")
    if candidate.name in {"", "."}:
        raise RemediationGuardrailError("patch paths must identify a file")
    return candidate.as_posix()


def _parse_diff_header_path(header: str, *, expected_prefix: str) -> str:
    """Parse one unambiguous git-style unified-diff header path."""
    if not header.startswith(expected_prefix):
        raise RemediationGuardrailError("patch diff has invalid unified-diff headers")
    raw_path = header[len(expected_prefix) :]
    if not raw_path or raw_path != raw_path.strip() or "\t" in raw_path:
        raise RemediationGuardrailError("patch diff headers must contain an unambiguous path")
    required_path_prefix = "a/" if expected_prefix == "--- " else "b/"
    if not raw_path.startswith(required_path_prefix):
        raise RemediationGuardrailError("patch diff headers must use safe git-style paths")
    return _validate_workspace_path(raw_path[2:])


def _parse_git_diff_header(header: str) -> tuple[str, str]:
    """Accept one unquoted git file pair only when both paths are independently safe."""
    prefix = "diff --git "
    if not header.startswith(prefix):
        raise RemediationGuardrailError("patch diff has invalid git file headers")
    parts = header[len(prefix) :].split(" ")
    if len(parts) != 2:
        raise RemediationGuardrailError("patch diff headers must contain one unambiguous file pair")
    source_raw, target_raw = parts
    if not source_raw.startswith("a/") or not target_raw.startswith("b/"):
        raise RemediationGuardrailError("patch diff headers must use safe git-style paths")
    return _validate_workspace_path(source_raw[2:]), _validate_workspace_path(target_raw[2:])


def _assert_safe_diff_content(diff_lines: list[str]) -> None:
    """Reject obvious attempts to add secrets or disable security verification."""
    for line in diff_lines:
        if not line.startswith("+") or line.startswith("+++ "):
            continue
        added_content = line[1:]
        if _LITERAL_SECRET_ASSIGNMENT.search(added_content):
            raise RemediationGuardrailError("patch diff appears to add a literal secret")
        if _SECURITY_DISABLE_MARKER.search(added_content):
            raise RemediationGuardrailError("patch diff appears to disable a security control")


@dataclass(frozen=True, slots=True)
class PatchChange:
    """An untrusted textual diff; it is never applied by this package."""

    path: str
    unified_diff: str
    rationale: str

    def __post_init__(self) -> None:
        normalized_path = _validate_workspace_path(self.path)
        if len(self.unified_diff) > 100_000 or "\x00" in self.unified_diff:
            raise RemediationGuardrailError("patch diff is oversized or contains binary data")
        diff_lines = self.unified_diff.splitlines()
        if len(diff_lines) < 3:
            raise RemediationGuardrailError("patch diff must contain exactly one unified file pair")
        header_offset = 0
        git_source_path: str | None = None
        git_target_path: str | None = None
        if diff_lines[0].startswith("diff --git "):
            if len(diff_lines) < 4:
                raise RemediationGuardrailError(
                    "patch diff must contain exactly one unified file pair"
                )
            git_source_path, git_target_path = _parse_git_diff_header(diff_lines[0])
            header_offset = 1
        body_lines = diff_lines[header_offset + 2 :]
        source_path = _parse_diff_header_path(diff_lines[header_offset], expected_prefix="--- ")
        target_path = _parse_diff_header_path(diff_lines[header_offset + 1], expected_prefix="+++ ")
        additional_headers = sum(
            line.startswith("--- ") or line.startswith("+++ ") or line.startswith("diff --git ")
            for line in body_lines
        )
        if additional_headers or not any(line.startswith("@@ ") for line in body_lines):
            raise RemediationGuardrailError("patch diff must contain exactly one unified file pair")
        if source_path != normalized_path or target_path != normalized_path:
            raise RemediationGuardrailError("patch diff headers must match the declared safe path")
        if (git_source_path, git_target_path) not in {
            (None, None),
            (normalized_path, normalized_path),
        }:
            raise RemediationGuardrailError("git patch headers must match the declared safe path")
        _assert_safe_diff_content(diff_lines)
        if not self.rationale.strip() or len(self.rationale) > 2_000:
            raise RemediationGuardrailError("patch rationale must be present and bounded")
        object.__setattr__(self, "path", normalized_path)


@dataclass(frozen=True, slots=True)
class ValidationPlan:
    """A non-executable validation request for an isolated sandbox service."""

    repository_snapshot_reference: str
    checks: frozenset[ValidationCheck]
    sandbox_image_digest: str
    network_access: bool = False
    write_access: bool = False

    def __post_init__(self) -> None:
        if not self.repository_snapshot_reference.strip():
            raise RemediationGuardrailError("a repository snapshot reference is required")
        if not self.checks:
            raise RemediationGuardrailError("at least one validation check is required")
        if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", self.sandbox_image_digest):
            raise RemediationGuardrailError("sandbox image must be pinned by a sha256 digest")
        if self.network_access or self.write_access:
            raise RemediationGuardrailError(
                "validation plans must be network-disabled and read-only"
            )


@dataclass(frozen=True, slots=True)
class ValidationResult:
    plan: ValidationPlan
    passed: bool
    summary: str
    artifact_references: tuple[str, ...]
    completed_at: datetime

    def __post_init__(self) -> None:
        if not self.summary.strip() or len(self.summary) > 4_000:
            raise RemediationGuardrailError("validation summary must be present and bounded")
        if len(self.artifact_references) > 20:
            raise RemediationGuardrailError("validation result has too many artifact references")
        if any(not reference.strip() for reference in self.artifact_references):
            raise RemediationGuardrailError("artifact references must be non-empty")


@dataclass(frozen=True, slots=True)
class ApprovalRecord:
    reviewer_subject: str
    reviewer_roles: frozenset[str]
    decision: ProposalState
    reason: str
    decided_at: datetime

    def __post_init__(self) -> None:
        if self.decision not in {ProposalState.APPROVED, ProposalState.REJECTED}:
            raise RemediationGuardrailError(
                "approval records require an approve or reject decision"
            )
        if not self.reviewer_subject.strip() or not self.reason.strip():
            raise RemediationGuardrailError("approvals require a reviewer and reason")
        if not self.reviewer_roles.intersection(_REVIEWER_ROLES):
            raise RemediationGuardrailError("reviewer lacks an approved remediation-review role")


@dataclass(frozen=True, slots=True)
class RemediationProposal:
    """A time-limited, tenant-bound patch recommendation.

    ``state`` can reach ``VALIDATED`` but deliberately has no auto-apply state.
    A user must copy or apply a reviewed diff through an independently audited
    workflow outside this SDK.
    """

    id: UUID
    tenant_id: UUID
    finding_id: UUID
    author_subject: str
    title: str
    rationale: str
    evidence_references: tuple[str, ...]
    changes: tuple[PatchChange, ...]
    validation_plan: ValidationPlan
    state: ProposalState
    created_at: datetime
    expires_at: datetime
    approval: ApprovalRecord | None = None
    validation: ValidationResult | None = None

    def __post_init__(self) -> None:
        if not self.author_subject.strip() or not self.title.strip() or not self.rationale.strip():
            raise RemediationGuardrailError("proposal identity, title, and rationale are required")
        if len(self.title) > 300 or len(self.rationale) > 4_000:
            raise RemediationGuardrailError("proposal text exceeds safety bounds")
        if not self.evidence_references or len(self.evidence_references) > 50:
            raise RemediationGuardrailError("proposals require bounded evidence references")
        if any(not reference.strip() for reference in self.evidence_references):
            raise RemediationGuardrailError("proposal evidence references must be non-empty")
        if not self.changes or len(self.changes) > 25:
            raise RemediationGuardrailError("proposals require between one and twenty-five changes")
        if self.expires_at <= self.created_at:
            raise RemediationGuardrailError("proposal expiration must be after creation")
        if self.approval is not None:
            approved_states = {
                ProposalState.APPROVED,
                ProposalState.VALIDATED,
                ProposalState.VALIDATION_FAILED,
            }
            if (
                self.approval.decision is ProposalState.REJECTED
                and self.state is not ProposalState.REJECTED
            ):
                raise RemediationGuardrailError(
                    "rejected proposals cannot transition to another state"
                )
            if (
                self.approval.decision is ProposalState.APPROVED
                and self.state not in approved_states
            ):
                raise RemediationGuardrailError("approved proposals have an invalid workflow state")
        if self.validation is not None and self.state not in {
            ProposalState.VALIDATED,
            ProposalState.VALIDATION_FAILED,
        }:
            raise RemediationGuardrailError(
                "validation results require a terminal validation state"
            )


class RemediationProposalService:
    """State transitions for a proposal-only remediation workflow."""

    def create_draft(
        self,
        *,
        tenant_id: UUID,
        finding_id: UUID,
        author_subject: str,
        title: str,
        rationale: str,
        evidence_references: tuple[str, ...],
        changes: tuple[PatchChange, ...],
        validation_plan: ValidationPlan,
        now: datetime | None = None,
        expires_after: timedelta = timedelta(days=7),
    ) -> RemediationProposal:
        created_at = now or _utc_now()
        if expires_after <= timedelta() or expires_after > timedelta(days=30):
            raise RemediationGuardrailError("proposal expiry must be between zero and thirty days")
        return RemediationProposal(
            id=uuid4(),
            tenant_id=tenant_id,
            finding_id=finding_id,
            author_subject=author_subject,
            title=title,
            rationale=rationale,
            evidence_references=evidence_references,
            changes=changes,
            validation_plan=validation_plan,
            state=ProposalState.DRAFT,
            created_at=created_at,
            expires_at=created_at + expires_after,
        )

    def submit(
        self, proposal: RemediationProposal, *, actor_subject: str, now: datetime | None = None
    ) -> RemediationProposal:
        self._assert_not_expired(proposal, now)
        if proposal.state is not ProposalState.DRAFT or actor_subject != proposal.author_subject:
            raise RemediationGuardrailError("only the author can submit a current draft")
        return replace(proposal, state=ProposalState.PENDING_APPROVAL)

    def decide(
        self,
        proposal: RemediationProposal,
        *,
        reviewer_subject: str,
        reviewer_roles: frozenset[str],
        approved: bool,
        reason: str,
        now: datetime | None = None,
    ) -> RemediationProposal:
        decision_time = now or _utc_now()
        self._assert_not_expired(proposal, decision_time)
        if proposal.state is not ProposalState.PENDING_APPROVAL:
            raise RemediationGuardrailError("only pending proposals can be reviewed")
        if reviewer_subject == proposal.author_subject:
            raise RemediationGuardrailError("proposal authors cannot approve their own proposals")
        decision = ProposalState.APPROVED if approved else ProposalState.REJECTED
        approval = ApprovalRecord(
            reviewer_subject=reviewer_subject,
            reviewer_roles=reviewer_roles,
            decision=decision,
            reason=reason,
            decided_at=decision_time,
        )
        return replace(proposal, state=decision, approval=approval)

    def record_validation(
        self,
        proposal: RemediationProposal,
        *,
        validation: ValidationResult,
        now: datetime | None = None,
    ) -> RemediationProposal:
        self._assert_not_expired(proposal, now)
        if proposal.state is not ProposalState.APPROVED:
            raise RemediationGuardrailError("only approved proposals can enter validation")
        if validation.plan != proposal.validation_plan:
            raise RemediationGuardrailError(
                "validation result does not match the approved validation plan"
            )
        target_state = (
            ProposalState.VALIDATED if validation.passed else ProposalState.VALIDATION_FAILED
        )
        return replace(proposal, state=target_state, validation=validation)

    @staticmethod
    def expire(
        proposal: RemediationProposal, *, now: datetime | None = None
    ) -> RemediationProposal:
        current_time = now or _utc_now()
        if current_time < proposal.expires_at:
            raise RemediationGuardrailError("proposal has not expired")
        if proposal.state in {
            ProposalState.VALIDATED,
            ProposalState.VALIDATION_FAILED,
            ProposalState.REJECTED,
        }:
            raise RemediationGuardrailError("terminal proposal states cannot be expired")
        return replace(proposal, state=ProposalState.EXPIRED)

    @staticmethod
    def _assert_not_expired(proposal: RemediationProposal, now: datetime | None) -> None:
        current_time = now or _utc_now()
        if proposal.state is ProposalState.EXPIRED or current_time >= proposal.expires_at:
            raise RemediationGuardrailError("proposal has expired")
