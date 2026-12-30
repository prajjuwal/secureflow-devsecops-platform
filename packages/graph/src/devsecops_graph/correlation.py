"""Conservative, deterministic finding-correlation primitives.

Correlation is intentionally evidence based. A shared severity, title, or tool
label is not enough to merge findings: a qualifying group needs an independently
strong resource, location, image, or package-and-CVE signal.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from hashlib import sha256
from typing import Any


@dataclass(frozen=True, slots=True)
class CorrelatableFinding:
    """The minimum tenant-local, non-secret information needed for comparison."""

    finding_id: str
    source_tool: str
    facts: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class CorrelationMatch:
    """An explainable pairwise match; not a proof that findings are identical."""

    left_finding_id: str
    right_finding_id: str
    confidence: float
    reasons: tuple[str, ...]
    qualifies: bool


@dataclass(frozen=True, slots=True)
class CorrelationGroupProposal:
    """A deterministic proposal that application services may persist or review."""

    fingerprint: str
    canonical_finding_id: str
    member_finding_ids: tuple[str, ...]
    confidence: float
    reasons: tuple[str, ...]


def _string(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip().casefold()
    return None


def _string_set(value: Any) -> frozenset[str]:
    if not isinstance(value, (list, tuple, set, frozenset)):
        return frozenset()
    return frozenset(
        item.strip().casefold() for item in value if isinstance(item, str) and item.strip()
    )


def _same_text(left: Mapping[str, Any], right: Mapping[str, Any], key: str) -> bool:
    left_value = _string(left.get(key))
    right_value = _string(right.get(key))
    return left_value is not None and left_value == right_value


def compare_findings(left: CorrelatableFinding, right: CorrelatableFinding) -> CorrelationMatch:
    """Return a deterministic evidence-weighted correlation decision.

    The result intentionally cannot be used to suppress a finding. It only
    identifies a reviewable relationship and preserves source records.
    """

    if left.finding_id == right.finding_id:
        return CorrelationMatch(
            left.finding_id,
            right.finding_id,
            1.0,
            ("same internal finding",),
            False,
        )

    reasons: list[str] = []
    score = 0.0
    strong_signal = False
    left_facts = left.facts
    right_facts = right.facts

    if _same_text(left_facts, right_facts, "resource_id"):
        score += 0.9
        strong_signal = True
        reasons.append("same cloud or runtime resource identifier")

    left_image = _string(left_facts.get("image_digest")) or _string(
        left_facts.get("container_image")
    )
    right_image = _string(right_facts.get("image_digest")) or _string(
        right_facts.get("container_image")
    )
    if left_image and left_image == right_image:
        score += 0.8
        strong_signal = True
        reasons.append("same immutable image or container reference")

    same_location = _same_text(left_facts, right_facts, "repository_url") and _same_text(
        left_facts, right_facts, "file_path"
    )
    if same_location:
        score += 0.78
        strong_signal = True
        reasons.append("same repository and source location")

    same_package = _same_text(left_facts, right_facts, "package_name") and _same_text(
        left_facts, right_facts, "package_version"
    )
    shared_cves = _string_set(left_facts.get("cve_ids")) & _string_set(right_facts.get("cve_ids"))
    if same_package and shared_cves:
        score += 0.78
        strong_signal = True
        reasons.append("same package version with shared CVE evidence")
    elif same_package:
        score += 0.2
        reasons.append("same package version")
    elif shared_cves:
        score += 0.25
        reasons.append("shared CVE identifier")

    if _same_text(left_facts, right_facts, "finding_category"):
        score += 0.04
        reasons.append("same finding category")
    if left.source_tool != right.source_tool:
        score += 0.04
        reasons.append("independent source tools")

    confidence = min(round(score, 4), 1.0)
    return CorrelationMatch(
        left_finding_id=left.finding_id,
        right_finding_id=right.finding_id,
        confidence=confidence,
        reasons=tuple(reasons),
        qualifies=strong_signal and confidence >= 0.75,
    )


def propose_correlation_groups(
    findings: Sequence[CorrelatableFinding],
) -> list[CorrelationGroupProposal]:
    """Produce non-overlapping candidate groups using qualified pairwise evidence."""

    ordered = sorted(findings, key=lambda item: item.finding_id)
    parents = {item.finding_id: item.finding_id for item in ordered}
    matches: list[CorrelationMatch] = []

    def find(item_id: str) -> str:
        parent = parents[item_id]
        if parent != item_id:
            parents[item_id] = find(parent)
        return parents[item_id]

    def union(left_id: str, right_id: str) -> None:
        left_root = find(left_id)
        right_root = find(right_id)
        if left_root != right_root:
            parents[max(left_root, right_root)] = min(left_root, right_root)

    for index, left in enumerate(ordered):
        for right in ordered[index + 1 :]:
            match = compare_findings(left, right)
            if match.qualifies:
                matches.append(match)
                union(left.finding_id, right.finding_id)

    groups: dict[str, list[str]] = {}
    for finding in ordered:
        groups.setdefault(find(finding.finding_id), []).append(finding.finding_id)

    proposals: list[CorrelationGroupProposal] = []
    for member_ids in groups.values():
        if len(member_ids) < 2:
            continue
        members = tuple(sorted(member_ids))
        member_set = set(members)
        group_matches = [
            match
            for match in matches
            if match.left_finding_id in member_set and match.right_finding_id in member_set
        ]
        confidence = round(sum(match.confidence for match in group_matches) / len(group_matches), 4)
        reasons = tuple(sorted({reason for match in group_matches for reason in match.reasons}))
        fingerprint = sha256("|".join(members).encode("utf-8")).hexdigest()
        proposals.append(
            CorrelationGroupProposal(
                fingerprint=fingerprint,
                canonical_finding_id=members[0],
                member_finding_ids=members,
                confidence=confidence,
                reasons=reasons,
            )
        )
    return sorted(proposals, key=lambda proposal: proposal.fingerprint)
