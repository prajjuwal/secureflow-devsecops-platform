"""Deterministic offline connector used for development, tests, and demos."""

from __future__ import annotations

import hashlib
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from devsecops_domain.canonical import CanonicalFindingV1, EvidenceReference
from devsecops_domain.enums import Severity

from devsecops_connectors.base import (
    Connector,
    ConnectorCapabilities,
    ConnectorConfiguration,
    ConnectorHealth,
    ConnectorValidationResult,
    FindingEnvelope,
    SyncCheckpoint,
)


class MockConnector(Connector):
    adapter_type = "mock"
    capabilities = ConnectorCapabilities(
        supports_incremental_sync=True,
        supports_webhooks=True,
        supports_finding_details=True,
        supports_asset_metadata=True,
    )

    def __init__(self, findings_file: Path | None = None) -> None:
        self._findings_file = findings_file

    async def validate_configuration(
        self, config: ConnectorConfiguration
    ) -> ConnectorValidationResult:
        if config.adapter_type != self.adapter_type:
            return ConnectorValidationResult(valid=False, messages=["adapter type must be mock"])
        return ConnectorValidationResult(
            valid=True, messages=["offline mock connector is configured"]
        )

    async def test_connection(self, config: ConnectorConfiguration) -> ConnectorHealth:
        result = await self.validate_configuration(config)
        return ConnectorHealth(
            healthy=result.valid,
            status="ready" if result.valid else "misconfigured",
            detail="No network connection is made by the mock connector.",
        )

    def _records(self, config: ConnectorConfiguration) -> list[dict[str, Any]]:
        configured_records = config.non_secret_configuration.get("findings")
        if configured_records is not None:
            content = configured_records
        elif self._findings_file is not None:
            with self._findings_file.open("r", encoding="utf-8") as file_handle:
                content = json.load(file_handle)
        else:
            content = []
        if not isinstance(content, list):
            raise ValueError("mock findings file must contain a JSON array")
        if not all(isinstance(record, dict) for record in content):
            raise ValueError("mock findings must be JSON objects")
        return list(content)

    @staticmethod
    def _idempotency_key(config: ConnectorConfiguration, record: dict[str, Any]) -> str:
        source_id = str(record["source_finding_id"])
        normalized_record = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
        material = (
            f"{config.tenant_id}:{config.connector_id}:{source_id}:{normalized_record}"
        ).encode()
        return hashlib.sha256(material).hexdigest()

    def _envelope(self, config: ConnectorConfiguration, record: dict[str, Any]) -> FindingEnvelope:
        source_id = str(record["source_finding_id"])
        return FindingEnvelope(
            tenant_id=config.tenant_id,
            connector_id=config.connector_id,
            source_tool="mock",
            source_finding_id=source_id,
            source_scan_id=record.get("source_scan_id"),
            source_cursor=source_id,
            payload=record,
            idempotency_key=self._idempotency_key(config, record),
        )

    async def fetch_findings(
        self, config: ConnectorConfiguration, checkpoint: SyncCheckpoint | None
    ) -> AsyncIterator[FindingEnvelope]:
        cursor = checkpoint.cursor if checkpoint else None
        for record in self._records(config):
            source_id = str(record["source_finding_id"])
            if cursor and source_id <= cursor:
                continue
            yield self._envelope(config, record)

    async def normalize_finding(self, envelope: FindingEnvelope) -> CanonicalFindingV1:
        payload = envelope.payload
        return CanonicalFindingV1(
            tenant_id=envelope.tenant_id,
            source_tool=envelope.source_tool,
            source_finding_id=envelope.source_finding_id,
            source_scan_id=envelope.source_scan_id,
            source_project_id=payload.get("source_project_id"),
            finding_type=payload.get("finding_type", "unknown"),
            finding_category=payload.get("finding_category", "unknown"),
            title=payload.get("title", "Untitled mock finding"),
            description=payload.get("description", "No description supplied"),
            severity_original=payload.get("severity", "unknown"),
            severity_normalized=Severity(payload.get("severity", "unknown")),
            confidence=float(payload.get("confidence", 0.0)),
            cve_ids=payload.get("cve_ids", []),
            cwe_ids=payload.get("cwe_ids", []),
            evidence=[
                EvidenceReference(
                    reference=f"mock://{envelope.source_finding_id}",
                    source_tool="mock",
                    description="Synthetic mock evidence; not a vendor record.",
                )
            ],
            raw_payload_reference=f"evidence://mock/{envelope.idempotency_key}",
        )

    async def receive_webhook(
        self, config: ConnectorConfiguration, verified_body: bytes, signature: str | None
    ) -> AsyncIterator[FindingEnvelope]:
        del signature
        try:
            decoded = json.loads(verified_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("mock webhook body must be UTF-8 JSON") from exc
        records = decoded.get("findings") if isinstance(decoded, dict) else decoded
        if not isinstance(records, list) or not all(isinstance(record, dict) for record in records):
            raise ValueError("mock webhook must contain a findings array")
        for record in records:
            yield self._envelope(config, record)
