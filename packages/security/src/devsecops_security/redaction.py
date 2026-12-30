"""Central structured log/audit redaction. Keep this upstream of every log sink."""

from __future__ import annotations

import re
from typing import Any

SENSITIVE_KEY = re.compile(
    r"(?:authorization|cookie|credential|password|secret|token|api[_-]?key|private[_-]?key|raw[_-]?payload)",
    re.IGNORECASE,
)
BEARER_VALUE = re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+\-/]+=*")
ASSIGNMENT_SECRET = re.compile(r"(?i)\b(api[_-]?key|password|secret|token)\s*[:=]\s*[^\s,;]+")


def redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): "[REDACTED]" if SENSITIVE_KEY.search(str(key)) else redact_value(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_value(item) for item in value)
    if isinstance(value, str):
        return ASSIGNMENT_SECRET.sub(r"\1=[REDACTED]", BEARER_VALUE.sub("Bearer [REDACTED]", value))
    return value
