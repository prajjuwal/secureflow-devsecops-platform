"""Canonical-contract and workflow state-machine tests."""

from __future__ import annotations

from uuid import uuid4

import pytest
from devsecops_domain.canonical import CanonicalFindingV1, EvidenceReference
from devsecops_domain.enums import FindingStatus, Severity
from devsecops_domain.workflow import InvalidWorkflowTransition, assert_transition_allowed
from pydantic import ValidationError


def _finding_payload() -> dict[str, object]:
    return {
        "tenant_id": uuid4(),
        "source_tool": "mock",
        "source_finding_id": "finding-123",
        "finding_type": "dependency",
        "finding_category": "software_composition",
        "title": "Synthetic finding",
        "description": "Synthetic test-only description.",
        "severity_normalized": Severity.HIGH,
        "start_line": 12,
        "end_line": 12,
        "evidence": [
            EvidenceReference(
                reference="mock://finding-123",
                source_tool="mock",
                description="Synthetic source evidence.",
            )
        ],
    }


def test_canonical_finding_preserves_provenance_without_raw_payload() -> None:
    finding = CanonicalFindingV1.model_validate(_finding_payload())

    serialized = finding.model_dump(mode="json")

    assert serialized["schema_version"] == "finding.v1"
    assert serialized["source_tool"] == "mock"
    assert serialized["source_finding_id"] == "finding-123"
    assert serialized["evidence"][0]["reference"] == "mock://finding-123"
    assert "raw_payload" not in serialized


def test_canonical_finding_rejects_embedded_raw_payload_and_invalid_code_range() -> None:
    with_raw_payload = _finding_payload() | {"raw_payload": {"token": "should-not-be-accepted"}}
    with pytest.raises(ValidationError):
        CanonicalFindingV1.model_validate(with_raw_payload)

    invalid_range = _finding_payload() | {"start_line": 20, "end_line": 19}
    with pytest.raises(ValidationError, match="end_line must be greater"):
        CanonicalFindingV1.model_validate(invalid_range)


def test_workflow_allows_only_explicit_lifecycle_edges() -> None:
    assert_transition_allowed(FindingStatus.NEW, FindingStatus.NORMALIZED)
    assert_transition_allowed(FindingStatus.VALIDATION_IN_PROGRESS, FindingStatus.VERIFIED)
    assert_transition_allowed(FindingStatus.CLOSED, FindingStatus.REOPENED)

    with pytest.raises(InvalidWorkflowTransition):
        assert_transition_allowed(FindingStatus.NEW, FindingStatus.CLOSED)
    with pytest.raises(InvalidWorkflowTransition):
        assert_transition_allowed(FindingStatus.FIX_PROPOSED, FindingStatus.FIX_APPLIED)
