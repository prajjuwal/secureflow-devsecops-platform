"""Default-deny, provider-agnostic LLM boundary for assisted remediation.

No network client or provider credential is implemented here. Callers must opt in
to both an allowed data classification and a reviewed provider implementation.
The gateway rejects likely prompt-injection content and invalid structured output
before any recommendation reaches a proposal workflow.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol
from uuid import UUID, uuid4

from devsecops_security.redaction import redact_value
from devsecops_security.untrusted_content import assess_untrusted_content


class LLMGatewayError(ValueError):
    """Base error for an LLM-boundary invariant."""


class UnsafeLLMContext(LLMGatewayError):
    """Untrusted or disallowed context attempted to cross the LLM boundary."""


class MalformedLLMOutput(LLMGatewayError):
    """A provider response cannot become a recommendation."""


class LLMProviderUnavailable(LLMGatewayError):
    """No approved provider is available; callers must fail safely."""


class DataClassification(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class LLMTask(StrEnum):
    EXPLAIN_FINDING = "explain_finding"
    RECOMMEND_REMEDIATION = "recommend_remediation"


@dataclass(frozen=True, slots=True)
class LLMPolicy:
    """Explicit policy; public-only is the safe default."""

    allowed_classifications: frozenset[DataClassification] = field(
        default_factory=lambda: frozenset({DataClassification.PUBLIC})
    )
    max_context_characters: int = 4_000
    max_output_characters: int = 8_000

    def __post_init__(self) -> None:
        if not self.allowed_classifications:
            raise LLMGatewayError("at least one explicitly allowed data classification is required")
        if not 1 <= self.max_context_characters <= 20_000:
            raise LLMGatewayError("max_context_characters must be between 1 and 20000")
        if not 1 <= self.max_output_characters <= 20_000:
            raise LLMGatewayError("max_output_characters must be between 1 and 20000")


@dataclass(frozen=True, slots=True)
class RedactedContext:
    source: str
    classification: DataClassification
    payload: Mapping[str, object]
    serialized: str


@dataclass(frozen=True, slots=True)
class LLMRequest:
    id: UUID
    tenant_id: UUID
    task: LLMTask
    context: RedactedContext
    evidence_references: tuple[str, ...]
    requires_human_approval: bool = True

    def __post_init__(self) -> None:
        if not self.evidence_references or any(
            not reference.strip() for reference in self.evidence_references
        ):
            raise LLMGatewayError("LLM requests require non-empty evidence references")
        if not self.requires_human_approval:
            raise LLMGatewayError("LLM requests must require human approval")


@dataclass(frozen=True, slots=True)
class StructuredRecommendation:
    schema_version: str
    summary: str
    rationale: str
    steps: tuple[str, ...]
    evidence_references: tuple[str, ...]
    confidence: float
    requires_human_approval: bool


class LLMProvider(Protocol):
    """A reviewed provider adapter receives only a fully prepared request."""

    def complete(self, request: LLMRequest) -> Mapping[str, object]: ...


def build_redacted_context(
    *,
    source: str,
    classification: DataClassification,
    context: Mapping[str, object],
    policy: LLMPolicy,
) -> RedactedContext:
    """Classify, redact, bound, and reject untrusted instructions by default."""
    if not source.strip() or len(source) > 128:
        raise UnsafeLLMContext("context source must be present and bounded")
    if classification not in policy.allowed_classifications:
        raise UnsafeLLMContext("context classification is not approved for this LLM policy")
    redacted = redact_value(dict(context))
    if not isinstance(redacted, dict):  # Defensive: redact_value preserves dict input.
        raise UnsafeLLMContext("context must be a JSON object")
    normalized_context: dict[str, object] = {str(key): value for key, value in redacted.items()}
    try:
        serialized = json.dumps(
            normalized_context, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
    except (TypeError, ValueError) as exc:
        raise UnsafeLLMContext("context contains unsupported values") from exc
    if len(serialized) > policy.max_context_characters:
        raise UnsafeLLMContext("context exceeds the approved LLM size limit")
    assessment = assess_untrusted_content(serialized)
    if assessment.contains_injection_marker:
        raise UnsafeLLMContext("context contains prompt-injection markers")
    return RedactedContext(
        source=source,
        classification=classification,
        payload=normalized_context,
        serialized=serialized,
    )


def validate_structured_recommendation(
    raw: Mapping[str, object], *, request: LLMRequest, policy: LLMPolicy
) -> StructuredRecommendation:
    """Validate a narrow, grounded recommendation schema without tool authority."""
    expected_keys = {
        "schema_version",
        "summary",
        "rationale",
        "steps",
        "evidence_references",
        "confidence",
        "requires_human_approval",
    }
    if set(raw) != expected_keys:
        raise MalformedLLMOutput("recommendation schema has missing or unexpected fields")
    schema_version = raw["schema_version"]
    summary = raw["summary"]
    rationale = raw["rationale"]
    steps = raw["steps"]
    evidence_references = raw["evidence_references"]
    confidence = raw["confidence"]
    approval_required = raw["requires_human_approval"]

    if schema_version != "recommendation.v1":
        raise MalformedLLMOutput("unsupported recommendation schema version")
    if not _is_bounded_text(summary, 1_000) or not _is_bounded_text(rationale, 4_000):
        raise MalformedLLMOutput("recommendation text is missing or oversized")
    if not isinstance(steps, list) or not 1 <= len(steps) <= 10:
        raise MalformedLLMOutput("recommendation requires one to ten bounded steps")
    if not all(_is_bounded_text(step, 1_000) for step in steps):
        raise MalformedLLMOutput("recommendation steps are invalid")
    validated_steps = tuple(str(step) for step in steps)
    if not isinstance(evidence_references, list) or not evidence_references:
        raise MalformedLLMOutput("recommendation requires evidence references")
    if not all(_is_bounded_text(reference, 2_048) for reference in evidence_references):
        raise MalformedLLMOutput("recommendation evidence references are invalid")
    validated_references = tuple(str(reference) for reference in evidence_references)
    if not set(validated_references).issubset(request.evidence_references):
        raise MalformedLLMOutput("recommendation references evidence outside the approved request")
    if (
        isinstance(confidence, bool)
        or not isinstance(confidence, (int, float))
        or not 0 <= confidence <= 1
    ):
        raise MalformedLLMOutput("recommendation confidence must be a number from zero to one")
    if approval_required is not True:
        raise MalformedLLMOutput("recommendation must require human approval")

    validated_summary = str(summary)
    validated_rationale = str(rationale)
    rendered_text = "\n".join([validated_summary, validated_rationale, *validated_steps])
    if assess_untrusted_content(rendered_text).contains_injection_marker:
        raise MalformedLLMOutput("recommendation contains untrusted instruction markers")

    try:
        rendered_size = len(json.dumps(raw, ensure_ascii=True))
    except (TypeError, ValueError) as exc:
        raise MalformedLLMOutput("recommendation cannot be safely serialized") from exc
    if rendered_size > policy.max_output_characters:
        raise MalformedLLMOutput("recommendation exceeds the approved output size limit")
    return StructuredRecommendation(
        schema_version=schema_version,
        summary=validated_summary,
        rationale=validated_rationale,
        steps=validated_steps,
        evidence_references=validated_references,
        confidence=float(confidence),
        requires_human_approval=True,
    )


class LLMGateway:
    """Provider boundary with provider-unavailable as the secure default."""

    def __init__(
        self, *, provider: LLMProvider | None = None, policy: LLMPolicy | None = None
    ) -> None:
        self._provider = provider
        self._policy = policy or LLMPolicy()

    def prepare_request(
        self,
        *,
        tenant_id: UUID,
        task: LLMTask,
        source: str,
        classification: DataClassification,
        context: Mapping[str, object],
        evidence_references: tuple[str, ...],
    ) -> LLMRequest:
        return LLMRequest(
            id=uuid4(),
            tenant_id=tenant_id,
            task=task,
            context=build_redacted_context(
                source=source,
                classification=classification,
                context=context,
                policy=self._policy,
            ),
            evidence_references=evidence_references,
        )

    def invoke(self, request: LLMRequest) -> StructuredRecommendation:
        if self._provider is None:
            raise LLMProviderUnavailable("no approved LLM provider is configured")
        validated_context = build_redacted_context(
            source=request.context.source,
            classification=request.context.classification,
            context=request.context.payload,
            policy=self._policy,
        )
        if validated_context.serialized != request.context.serialized:
            raise UnsafeLLMContext("LLM request context failed integrity validation")
        try:
            raw = self._provider.complete(request)
        except LLMProviderUnavailable:
            raise
        except Exception as exc:
            raise LLMProviderUnavailable("approved LLM provider is unavailable") from exc
        if not isinstance(raw, Mapping):
            raise MalformedLLMOutput("provider returned a non-object recommendation")
        # Providers are untrusted transport boundaries too.  Redact their
        # structured response before validation, persistence, or presentation
        # so an echoed credential cannot become an agent-run artifact.
        redacted_raw = redact_value(dict(raw))
        if not isinstance(redacted_raw, dict):  # Defensive: dict input remains a dict.
            raise MalformedLLMOutput("provider response could not be safely redacted")
        return validate_structured_recommendation(
            redacted_raw, request=request, policy=self._policy
        )


def _is_bounded_text(value: object, maximum_length: int) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= maximum_length
