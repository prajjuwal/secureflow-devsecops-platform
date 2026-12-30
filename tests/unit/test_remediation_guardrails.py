"""Proposal-only remediation guardrail tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from devsecops_agents.remediation import (
    PatchChange,
    ProposalState,
    RemediationGuardrailError,
    RemediationProposal,
    RemediationProposalService,
    ValidationCheck,
    ValidationPlan,
    ValidationResult,
)


def _plan() -> ValidationPlan:
    return ValidationPlan(
        repository_snapshot_reference="repo://payments-api@4b825dc",
        checks=frozenset({ValidationCheck.STATIC_ANALYSIS, ValidationCheck.UNIT_TESTS}),
        sandbox_image_digest=f"sha256:{'a' * 64}",
    )


def _change() -> PatchChange:
    return PatchChange(
        path="src/auth/session.py",
        unified_diff=(
            """
--- a/src/auth/session.py
+++ b/src/auth/session.py
@@ -1 +1 @@
-old
+new
""".lstrip()
        ),
        rationale="Reject expired session claims before using a session.",
    )


def _draft(now: datetime) -> tuple[RemediationProposalService, RemediationProposal]:
    service = RemediationProposalService()
    return (
        service,
        service.create_draft(
            tenant_id=uuid4(),
            finding_id=uuid4(),
            author_subject="developer-1",
            title="Validate session expiry",
            rationale="The finding evidence shows session claims can outlive their intended TTL.",
            evidence_references=("evidence://finding/123",),
            changes=(_change(),),
            validation_plan=_plan(),
            now=now,
        ),
    )


def test_proposal_requires_independent_approval_and_nonexecuting_validation() -> None:
    now = datetime(2026, 12, 1, tzinfo=UTC)
    service, draft = _draft(now)

    submitted = service.submit(draft, actor_subject="developer-1", now=now)
    assert submitted.state is ProposalState.PENDING_APPROVAL

    with pytest.raises(RemediationGuardrailError, match="cannot approve their own"):
        service.decide(
            submitted,
            reviewer_subject="developer-1",
            reviewer_roles=frozenset({"security_engineer"}),
            approved=True,
            reason="looks good",
            now=now,
        )

    approved = service.decide(
        submitted,
        reviewer_subject="security-reviewer",
        reviewer_roles=frozenset({"security_engineer"}),
        approved=True,
        reason="Evidence and proposed diff were independently reviewed.",
        now=now,
    )
    assert approved.state is ProposalState.APPROVED

    validation = ValidationResult(
        plan=_plan(),
        passed=True,
        summary="Static checks and unit tests passed in an isolated read-only sandbox.",
        artifact_references=("artifact://validation/123",),
        completed_at=now + timedelta(minutes=5),
    )
    validated = service.record_validation(
        approved, validation=validation, now=now + timedelta(minutes=5)
    )

    assert validated.state is ProposalState.VALIDATED
    assert validated.validation is validation
    assert not hasattr(service, "apply")


@pytest.mark.security
def test_proposal_rejects_unsafe_paths_networked_sandbox_and_expired_review() -> None:
    with pytest.raises(RemediationGuardrailError, match="protected or parent"):
        PatchChange(
            path="../.env",
            unified_diff="--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-old\n+new\n",
            rationale="unsafe",
        )
    with pytest.raises(RemediationGuardrailError, match="protected or parent"):
        PatchChange(
            path="Secrets/production.env",
            unified_diff=(
                """
--- a/Secrets/production.env
+++ b/Secrets/production.env
@@ -1 +1 @@
-old
+new
""".lstrip()
            ),
            rationale="Windows-like case variations must not bypass protected paths.",
        )
    with pytest.raises(RemediationGuardrailError, match="protected or parent"):
        PatchChange(
            path=".GitHub/workflows/ci.yml",
            unified_diff=(
                """
--- a/.GitHub/workflows/ci.yml
+++ b/.GitHub/workflows/ci.yml
@@ -1 +1 @@
-old
+new
""".lstrip()
            ),
            rationale="Proposal diffs cannot alter CI or workflow definitions.",
        )
    with pytest.raises(RemediationGuardrailError, match="security test controls"):
        PatchChange(
            path="tests/Security/test_authentication.py",
            unified_diff=(
                """
--- a/tests/Security/test_authentication.py
+++ b/tests/Security/test_authentication.py
@@ -1 +1 @@
-old
+new
""".lstrip()
            ),
            rationale="Proposal diffs cannot disable or weaken security tests.",
        )
    with pytest.raises(RemediationGuardrailError, match="network-disabled"):
        ValidationPlan(
            repository_snapshot_reference="repo://payments-api@4b825dc",
            checks=frozenset({ValidationCheck.UNIT_TESTS}),
            sandbox_image_digest=f"sha256:{'b' * 64}",
            network_access=True,
        )

    with pytest.raises(RemediationGuardrailError, match="protected"):
        PatchChange(
            path="src/auth/session.py",
            unified_diff=(
                """
--- a/src/auth/session.py
+++ b/.env
@@ -1 +1 @@
-old
+new
""".lstrip()
            ),
            rationale="This must not target a protected file through the diff header.",
        )
    with pytest.raises(RemediationGuardrailError, match="match the declared"):
        PatchChange(
            path="src/auth/session.py",
            unified_diff=(
                """
--- a/src/auth/session.py
+++ b/src/auth/other.py
@@ -1 +1 @@
-old
+new
""".lstrip()
            ),
            rationale="The declared path must match both diff headers exactly.",
        )
    git_style_change = PatchChange(
        path="src/auth/session.py",
        unified_diff=(
            """
diff --git a/src/auth/session.py b/src/auth/session.py
--- a/src/auth/session.py
+++ b/src/auth/session.py
@@ -1 +1 @@
-old
+new
""".lstrip()
        ),
        rationale="One exact git-style file pair is safe to parse.",
    )
    assert git_style_change.path == "src/auth/session.py"
    with pytest.raises(RemediationGuardrailError, match="exactly one unified"):
        PatchChange(
            path="src/auth/session.py",
            unified_diff=(
                """
--- a/src/auth/session.py
+++ b/src/auth/session.py
@@ -1 +1 @@
-old
+new
--- a/src/second.py
+++ b/src/second.py
@@ -1 +1 @@
-old
+new
""".lstrip()
            ),
            rationale="Multiple file pairs require independent review proposals.",
        )
    with pytest.raises(RemediationGuardrailError, match="exactly one unified"):
        PatchChange(
            path="src/auth/session.py",
            unified_diff=(
                """
diff --git a/src/auth/session.py b/src/auth/session.py
--- a/src/auth/session.py
+++ b/src/auth/session.py
@@ -1 +1 @@
-old
+new
diff --git a/src/second.py b/src/second.py
--- a/src/second.py
+++ b/src/second.py
@@ -1 +1 @@
-old
+new
""".lstrip()
            ),
            rationale="Multiple git file pairs require independent review proposals.",
        )

    now = datetime(2026, 12, 1, tzinfo=UTC)
    service, draft = _draft(now)
    expired = service.expire(draft, now=now + timedelta(days=8))
    assert expired.state is ProposalState.EXPIRED
    with pytest.raises(RemediationGuardrailError, match="expired"):
        service.submit(expired, actor_subject="developer-1", now=now + timedelta(days=8))


@pytest.mark.security
@pytest.mark.parametrize(
    ("added_line", "message"),
    [
        ('API_KEY = "literal-secret-value"', "literal secret"),
        ('token = "literal-secret-value"', "literal secret"),
        ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz", "literal secret"),
        ("# nosec B101", "disable a security control"),
        ("pytest -m 'not security'", "disable a security control"),
    ],
)
def test_proposal_rejects_obviously_unsafe_added_diff_content(
    added_line: str, message: str
) -> None:
    with pytest.raises(RemediationGuardrailError, match=message):
        PatchChange(
            path="src/auth/session.py",
            unified_diff=(
                "--- a/src/auth/session.py\n"
                "+++ b/src/auth/session.py\n"
                "@@ -1 +1 @@\n"
                "-old\n"
                f"+{added_line}\n"
            ),
            rationale="Unsafe changes must be rejected before a proposal is created.",
        )


def test_validation_result_must_match_the_approved_plan() -> None:
    now = datetime(2026, 12, 1, tzinfo=UTC)
    service, draft = _draft(now)
    submitted = service.submit(draft, actor_subject="developer-1", now=now)
    approved = service.decide(
        submitted,
        reviewer_subject="security-reviewer",
        reviewer_roles=frozenset({"security_administrator"}),
        approved=True,
        reason="Approved with a read-only validation plan.",
        now=now,
    )
    different_plan = ValidationPlan(
        repository_snapshot_reference="repo://payments-api@different",
        checks=frozenset({ValidationCheck.BUILD}),
        sandbox_image_digest=f"sha256:{'c' * 64}",
    )
    result = ValidationResult(
        plan=different_plan,
        passed=True,
        summary="This must not attach to the approved proposal.",
        artifact_references=(),
        completed_at=now,
    )

    with pytest.raises(RemediationGuardrailError, match="does not match"):
        service.record_validation(approved, validation=result, now=now)


@pytest.mark.security
def test_validation_plan_rejects_non_hex_sandbox_digest() -> None:
    with pytest.raises(RemediationGuardrailError, match="sha256 digest"):
        ValidationPlan(
            repository_snapshot_reference="repo://payments-api@4b825dc",
            checks=frozenset({ValidationCheck.UNIT_TESTS}),
            sandbox_image_digest=f"sha256:{'z' * 64}",
        )
