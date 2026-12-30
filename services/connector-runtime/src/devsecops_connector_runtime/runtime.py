"""Secret and connector configuration interfaces for the isolated runtime."""

from __future__ import annotations

from typing import Protocol

from devsecops_connectors.base import ConnectorConfiguration


class SecretProvider(Protocol):
    """Enterprise adapters resolve references at runtime and must not return values to the API."""

    def resolve(self, reference: str) -> str: ...


class ConnectorRuntime:
    def __init__(self, secret_provider: SecretProvider) -> None:
        self._secret_provider = secret_provider

    def resolve_credential(self, configuration: ConnectorConfiguration) -> str:
        if not configuration.credential_reference:
            raise ValueError("connector configuration has no credential reference")
        return self._secret_provider.resolve(configuration.credential_reference)
