"""Strict boundaries for offline file imports; raw input remains untrusted."""

from __future__ import annotations

import hashlib
import json
from typing import Any
from uuid import UUID

from devsecops_connectors.base import FindingEnvelope


class ImportValidationError(ValueError):
    pass


def import_generic_json(
    body: bytes, *, tenant_id: UUID, connector_id: UUID, source_tool: str = "generic_json"
) -> list[FindingEnvelope]:
    if len(body) > 1_048_576:
        raise ImportValidationError("import body exceeds 1 MiB limit")
    try:
        records: Any = json.loads(body)
    except json.JSONDecodeError as exc:
        raise ImportValidationError("input is not valid JSON") from exc
    if not isinstance(records, list):
        raise ImportValidationError("generic JSON input must be an array")
    envelopes: list[FindingEnvelope] = []
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("source_finding_id"), str):
            raise ImportValidationError("every record requires string source_finding_id")
        digest = hashlib.sha256(
            f"{tenant_id}:{connector_id}:{record['source_finding_id']}".encode()
        ).hexdigest()
        envelopes.append(
            FindingEnvelope(
                tenant_id=tenant_id,
                connector_id=connector_id,
                source_tool=source_tool,
                source_finding_id=record["source_finding_id"],
                source_scan_id=record.get("source_scan_id"),
                payload=record,
                idempotency_key=digest,
            )
        )
    return envelopes


def validate_sarif_document(body: bytes) -> dict[str, Any]:
    """Validate only stable SARIF envelope shape; mapping is connector-specific later."""

    if len(body) > 1_048_576:
        raise ImportValidationError("SARIF body exceeds 1 MiB limit")
    try:
        document: Any = json.loads(body)
    except json.JSONDecodeError as exc:
        raise ImportValidationError("input is not valid JSON") from exc
    if not isinstance(document, dict) or not isinstance(document.get("runs"), list):
        raise ImportValidationError("SARIF document must contain a runs array")
    return document
