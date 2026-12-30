"""Explicit connector registration prevents arbitrary adapter loading."""

from collections.abc import Callable

from devsecops_connectors.base import Connector


class ConnectorRegistry:
    def __init__(self) -> None:
        self._factories: dict[str, Callable[[], Connector]] = {}

    def register(self, adapter_type: str, factory: Callable[[], Connector]) -> None:
        if not adapter_type or adapter_type in self._factories:
            raise ValueError("connector adapter type must be unique and non-empty")
        self._factories[adapter_type] = factory

    def create(self, adapter_type: str) -> Connector:
        try:
            return self._factories[adapter_type]()
        except KeyError as exc:
            raise KeyError(f"connector adapter {adapter_type!r} is not registered") from exc

    @property
    def adapter_types(self) -> tuple[str, ...]:
        return tuple(sorted(self._factories))
