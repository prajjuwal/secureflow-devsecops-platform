"""Connector contracts and safe offline adapters."""

from devsecops_connectors.base import (
    Connector,
    ConnectorCapabilities,
    ConnectorConfiguration,
    FindingEnvelope,
    UnsupportedConnectorCapability,
)
from devsecops_connectors.evidence import (
    EncryptedFileEvidenceStore,
    EvidenceStoreError,
    StoredEvidence,
)
from devsecops_connectors.mock import MockConnector
from devsecops_connectors.registry import ConnectorRegistry
from devsecops_connectors.retry import (
    ConnectorRateLimitError,
    ConnectorTransientError,
    retry_delay_seconds,
    retry_transient_operation,
)

__all__ = [
    "Connector",
    "ConnectorCapabilities",
    "ConnectorConfiguration",
    "ConnectorRateLimitError",
    "ConnectorTransientError",
    "ConnectorRegistry",
    "EncryptedFileEvidenceStore",
    "EvidenceStoreError",
    "FindingEnvelope",
    "MockConnector",
    "StoredEvidence",
    "UnsupportedConnectorCapability",
    "retry_delay_seconds",
    "retry_transient_operation",
]
