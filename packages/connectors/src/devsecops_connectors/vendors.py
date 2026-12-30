"""Disabled vendor adapters; populate only from an approved official API contract."""

from __future__ import annotations

from collections.abc import AsyncIterator

from devsecops_domain.canonical import CanonicalFindingV1

from devsecops_connectors.base import (
    Connector,
    ConnectorCapabilities,
    ConnectorConfiguration,
    ConnectorHealth,
    ConnectorValidationResult,
    FindingEnvelope,
    SyncCheckpoint,
)


class VendorContractRequired(RuntimeError):
    pass


class DisabledVendorConnector(Connector):
    """A deliberately unusable adapter so configuration cannot imply live support."""

    capabilities = ConnectorCapabilities()
    vendor_integration_todo: str = ""

    async def validate_configuration(
        self, config: ConnectorConfiguration
    ) -> ConnectorValidationResult:
        return ConnectorValidationResult(valid=False, messages=[self.vendor_integration_todo])

    async def test_connection(self, config: ConnectorConfiguration) -> ConnectorHealth:
        return ConnectorHealth(
            healthy=False, status="disabled", detail=self.vendor_integration_todo
        )

    async def fetch_findings(
        self, config: ConnectorConfiguration, checkpoint: SyncCheckpoint | None
    ) -> AsyncIterator[FindingEnvelope]:
        if False:
            yield FindingEnvelope.model_construct()
        raise VendorContractRequired(self.vendor_integration_todo)

    async def normalize_finding(self, envelope: FindingEnvelope) -> CanonicalFindingV1:
        raise VendorContractRequired(self.vendor_integration_todo)


class FortifyConnector(DisabledVendorConnector):
    adapter_type = "fortify"
    vendor_integration_todo = (
        "TODO: implement only after recording the approved Fortify product/version API contract, "
        "authentication method, response schemas, rate limits, and webhook "
        "verification requirements."
    )


class PrismaCloudConnector(DisabledVendorConnector):
    adapter_type = "prisma_cloud"
    vendor_integration_todo = (
        "TODO: implement only after recording the approved Prisma Cloud API contract, "
        "authentication method, response schemas, rate limits, and webhook "
        "verification requirements."
    )


class PrismaAirsConnector(DisabledVendorConnector):
    adapter_type = "prisma_airs"
    vendor_integration_todo = (
        "TODO: implement only after recording the approved Prisma AIRS API contract, "
        "authentication method, response schemas, rate limits, and webhook "
        "verification requirements."
    )


class FossaConnector(DisabledVendorConnector):
    adapter_type = "fossa"
    vendor_integration_todo = (
        "TODO: implement only after recording the approved FOSSA API contract, "
        "authentication method, response schemas, rate limits, and webhook "
        "verification requirements."
    )
