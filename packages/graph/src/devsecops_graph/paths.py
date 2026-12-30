"""Bounded traversal that explains observed asset relationships without overclaiming."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from devsecops_graph.contracts import GraphEdge

PathOutcome = Literal[
    "observed_relationship_path",
    "hypothetical_relationship_path",
    "no_observed_path",
    "truncated",
]


@dataclass(frozen=True, slots=True)
class RelationshipPath:
    """A graph route plus explicit evidence and uncertainty metadata.

    This object never states that a vulnerability is exploitable. It only says
    whether a path is supported by the supplied, time-bounded relationships.
    """

    outcome: PathOutcome
    node_ids: tuple[str, ...]
    edges: tuple[GraphEdge, ...]
    confidence: float
    evidence_references: tuple[str, ...]
    limitations: tuple[str, ...]


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def derive_relationship_paths(
    edges: Sequence[GraphEdge],
    *,
    source_ref: str,
    destination_ref: str,
    now: datetime | None = None,
    max_depth: int = 5,
    max_paths: int = 10,
) -> list[RelationshipPath]:
    """Breadth-first traversal over fresh relationship evidence.

    Expired relationships are excluded. If no route is found, that outcome is
    intentionally inconclusive instead of a claim that no attack path exists.
    """

    if not source_ref or not destination_ref:
        raise ValueError("source_ref and destination_ref are required")
    if not 1 <= max_depth <= 8:
        raise ValueError("max_depth must be between 1 and 8")
    if not 1 <= max_paths <= 25:
        raise ValueError("max_paths must be between 1 and 25")
    if source_ref == destination_ref:
        return [
            RelationshipPath(
                outcome="hypothetical_relationship_path",
                node_ids=(source_ref,),
                edges=(),
                confidence=0.0,
                evidence_references=(),
                limitations=("Source and destination are identical; no traversal was performed.",),
            )
        ]

    evaluated_at = _utc(now or datetime.now(UTC))
    adjacency: dict[str, list[GraphEdge]] = {}
    for edge in edges:
        if edge.fresh_until is not None and _utc(edge.fresh_until) < evaluated_at:
            continue
        adjacency.setdefault(edge.source, []).append(edge)
    for candidates in adjacency.values():
        candidates.sort(
            key=lambda edge: (edge.destination, edge.edge_type, edge.evidence_reference)
        )

    queue: deque[tuple[tuple[str, ...], tuple[GraphEdge, ...]]] = deque([((source_ref,), ())])
    paths: list[RelationshipPath] = []
    truncated = False
    while queue:
        nodes, traversed = queue.popleft()
        current = nodes[-1]
        if len(traversed) >= max_depth:
            if adjacency.get(current):
                truncated = True
            continue
        for edge in adjacency.get(current, []):
            if edge.destination in nodes:
                continue
            next_nodes = (*nodes, edge.destination)
            next_edges = (*traversed, edge)
            if edge.destination == destination_ref:
                confidence = round(sum(item.confidence for item in next_edges) / len(next_edges), 4)
                outcome: PathOutcome = (
                    "observed_relationship_path"
                    if min(item.confidence for item in next_edges) >= 0.75
                    else "hypothetical_relationship_path"
                )
                paths.append(
                    RelationshipPath(
                        outcome=outcome,
                        node_ids=next_nodes,
                        edges=next_edges,
                        confidence=confidence,
                        evidence_references=tuple(item.evidence_reference for item in next_edges),
                        limitations=(
                            "Relationship evidence does not establish "
                            "vulnerability exploitability.",
                        ),
                    )
                )
                if len(paths) >= max_paths:
                    truncated = bool(queue)
                    break
            else:
                queue.append((next_nodes, next_edges))
        if len(paths) >= max_paths:
            break

    if paths:
        return paths
    if truncated:
        return [
            RelationshipPath(
                outcome="truncated",
                node_ids=(source_ref,),
                edges=(),
                confidence=0.0,
                evidence_references=(),
                limitations=("Traversal reached its configured depth or path limit.",),
            )
        ]
    return [
        RelationshipPath(
            outcome="no_observed_path",
            node_ids=(source_ref, destination_ref),
            edges=(),
            confidence=0.0,
            evidence_references=(),
            limitations=(
                "No fresh relationship path was found; absence of graph evidence "
                "is not proof of safety.",
            ),
        )
    ]
