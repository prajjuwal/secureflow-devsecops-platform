"""Tenant-isolated in-memory graph adapter for local analysis and tests."""

from __future__ import annotations

from threading import RLock
from uuid import UUID

from devsecops_graph.contracts import GraphEdge, GraphNode


class InMemoryGraphStore:
    """A deterministic GraphStore implementation with defensive model copies.

    Production persistence is supplied by the API's relational relationship
    records. This adapter makes graph behavior usable in local tooling without
    introducing a graph-database dependency or cross-tenant global state.
    """

    def __init__(self) -> None:
        self._nodes: dict[UUID, dict[str, GraphNode]] = {}
        self._edges: dict[UUID, dict[tuple[str, str, str, str], GraphEdge]] = {}
        self._lock = RLock()

    def upsert_node(self, node: GraphNode) -> None:
        with self._lock:
            self._nodes.setdefault(node.tenant_id, {})[node.node_id] = node.model_copy(deep=True)

    def upsert_edge(self, edge: GraphEdge) -> None:
        edge_key = (edge.edge_type, edge.source, edge.destination, edge.evidence_reference)
        with self._lock:
            self._edges.setdefault(edge.tenant_id, {})[edge_key] = edge.model_copy(deep=True)

    def neighbors(self, tenant_id: UUID, node_id: str) -> list[GraphEdge]:
        with self._lock:
            result = [
                edge.model_copy(deep=True)
                for edge in self._edges.get(tenant_id, {}).values()
                if edge.source == node_id
            ]
        return sorted(
            result,
            key=lambda edge: (edge.destination, edge.edge_type, edge.evidence_reference),
        )

    def edges(self, tenant_id: UUID) -> list[GraphEdge]:
        """Return a snapshot for a bounded local traversal."""

        with self._lock:
            result = [
                edge.model_copy(deep=True) for edge in self._edges.get(tenant_id, {}).values()
            ]
        return sorted(
            result,
            key=lambda edge: (
                edge.source,
                edge.destination,
                edge.edge_type,
                edge.evidence_reference,
            ),
        )
