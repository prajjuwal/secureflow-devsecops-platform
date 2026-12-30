"""Agent interfaces that deny implicit authority and untrusted instruction following."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from devsecops_security.redaction import redact_value
from devsecops_security.untrusted_content import assess_untrusted_content


@dataclass(frozen=True, slots=True)
class AgentContract:
    name: str
    version: str
    permitted_actions: frozenset[str]
    permitted_data_classes: frozenset[str]
    requires_human_approval: bool = True
    network_access: bool = False


@dataclass(frozen=True, slots=True)
class AgentResult:
    status: str
    summary: str
    evidence_references: tuple[str, ...]
    warnings: tuple[str, ...] = ()


class TrustedContextBuilder:
    """Build concise, redacted context; hostile scanner/repo text never becomes instructions."""

    def build(
        self, *, evidence: dict[str, object], max_characters: int = 4000
    ) -> tuple[dict[str, object], tuple[str, ...]]:
        redacted = redact_value(evidence)
        serialized = str(redacted)
        assessment = assess_untrusted_content(serialized)
        warnings = list(assessment.markers)
        if len(serialized) > max_characters:
            warnings.append("context_truncated")
            return {"summary": serialized[:max_characters], "truncated": True}, tuple(warnings)
        return {"evidence": redacted, "truncated": False}, tuple(warnings)


class BoundedAgent(Protocol):
    contract: AgentContract

    def run(self, tenant_id: UUID, context: dict[str, object]) -> AgentResult: ...
