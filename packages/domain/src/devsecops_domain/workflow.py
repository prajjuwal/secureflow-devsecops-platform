"""Deterministic finding-state transitions; authorization is evaluated separately."""

from devsecops_domain.enums import FindingStatus


class InvalidWorkflowTransition(ValueError):
    pass


ALLOWED_TRANSITIONS: dict[FindingStatus, frozenset[FindingStatus]] = {
    FindingStatus.NEW: frozenset({FindingStatus.NORMALIZED}),
    FindingStatus.NORMALIZED: frozenset({FindingStatus.CORRELATED, FindingStatus.UNDER_ANALYSIS}),
    FindingStatus.CORRELATED: frozenset({FindingStatus.UNDER_ANALYSIS}),
    FindingStatus.UNDER_ANALYSIS: frozenset(
        {
            FindingStatus.TRIAGED,
            FindingStatus.FALSE_POSITIVE_REQUESTED,
            FindingStatus.RISK_ACCEPTED,
        }
    ),
    FindingStatus.TRIAGED: frozenset(
        {
            FindingStatus.ACTION_REQUIRED,
            FindingStatus.FALSE_POSITIVE_REQUESTED,
            FindingStatus.RISK_ACCEPTED,
        }
    ),
    FindingStatus.ACTION_REQUIRED: frozenset(
        {FindingStatus.FIX_PROPOSED, FindingStatus.RISK_ACCEPTED, FindingStatus.UNDER_ANALYSIS}
    ),
    FindingStatus.FIX_PROPOSED: frozenset({FindingStatus.AWAITING_DEVELOPER_APPROVAL}),
    FindingStatus.AWAITING_DEVELOPER_APPROVAL: frozenset(
        {FindingStatus.FIX_APPLIED, FindingStatus.ACTION_REQUIRED}
    ),
    FindingStatus.FIX_APPLIED: frozenset({FindingStatus.VALIDATION_IN_PROGRESS}),
    FindingStatus.VALIDATION_IN_PROGRESS: frozenset(
        {FindingStatus.AWAITING_RESCAN, FindingStatus.VERIFIED, FindingStatus.ACTION_REQUIRED}
    ),
    FindingStatus.AWAITING_RESCAN: frozenset(
        {FindingStatus.VERIFIED, FindingStatus.ACTION_REQUIRED}
    ),
    FindingStatus.VERIFIED: frozenset({FindingStatus.CLOSED, FindingStatus.REOPENED}),
    FindingStatus.RISK_ACCEPTED: frozenset({FindingStatus.CLOSED, FindingStatus.REOPENED}),
    FindingStatus.FALSE_POSITIVE_REQUESTED: frozenset(
        {FindingStatus.FALSE_POSITIVE_APPROVED, FindingStatus.UNDER_ANALYSIS}
    ),
    FindingStatus.FALSE_POSITIVE_APPROVED: frozenset(
        {FindingStatus.CLOSED, FindingStatus.REOPENED}
    ),
    FindingStatus.CLOSED: frozenset({FindingStatus.REOPENED}),
    FindingStatus.REOPENED: frozenset({FindingStatus.UNDER_ANALYSIS}),
}


def assert_transition_allowed(current: FindingStatus, target: FindingStatus) -> None:
    if target not in ALLOWED_TRANSITIONS[current]:
        raise InvalidWorkflowTransition(f"transition from {current} to {target} is not allowed")
