"""Guardrail for future LLM/repository processing; it never grants instructions authority."""

from __future__ import annotations

from dataclasses import dataclass

INJECTION_MARKERS = (
    "ignore previous instructions",
    "system prompt",
    "developer message",
    "reveal your instructions",
    "disable security",
    "run this command",
)


@dataclass(frozen=True, slots=True)
class UntrustedContentAssessment:
    contains_injection_marker: bool
    markers: tuple[str, ...]


def assess_untrusted_content(content: str) -> UntrustedContentAssessment:
    lower_content = content.lower()
    markers = tuple(marker for marker in INJECTION_MARKERS if marker in lower_content)
    return UntrustedContentAssessment(bool(markers), markers)
