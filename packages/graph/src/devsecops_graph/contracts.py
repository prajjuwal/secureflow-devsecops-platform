"""Graph abstraction used by future correlation and attack-path agents."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class GraphNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: UUID
    node_id: str = Field(min_length=1, max_length=512)
    node_type: str = Field(min_length=1, max_length=100)
    attributes: dict[str, str] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: UUID
    edge_type: str = Field(min_length=1, max_length=100)
    source: str = Field(min_length=1, max_length=512)
    destination: str = Field(min_length=1, max_length=512)
    evidence_reference: str = Field(min_length=1, max_length=512)
    source_tool: str = Field(min_length=1, max_length=100)
    confidence: float = Field(ge=0, le=1)
    observed_at: datetime
    fresh_until: datetime | None = None


class GraphStore(Protocol):
    def upsert_node(self, node: GraphNode) -> None: ...

    def upsert_edge(self, edge: GraphEdge) -> None: ...

    def neighbors(self, tenant_id: UUID, node_id: str) -> list[GraphEdge]: ...
