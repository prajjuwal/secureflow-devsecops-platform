"""Phase 3 unit tests for conservative correlation, paths, and policy documents."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from devsecops_domain.enums import Role, Severity
from devsecops_graph import (
    CorrelatableFinding,
    GraphEdge,
    InMemoryGraphStore,
    compare_findings,
    derive_relationship_paths,
    propose_correlation_groups,
)
from devsecops_policy import PolicyDocument, PolicyEngine, PolicyInput
from devsecops_security.rbac import RequestPrincipal


def _principal() -> RequestPrincipal:
    return RequestPrincipal(
        subject="security-engineer",
        tenant_id=uuid4(),
        roles=frozenset({Role.SECURITY_ENGINEER}),
    )


def test_correlation_needs_strong_evidence_not_only_a_shared_cve() -> None:
    left = CorrelatableFinding(
        finding_id="finding-a",
        source_tool="scanner-a",
        facts={"cve_ids": ["CVE-2026-0001"], "finding_category": "dependency"},
    )
    right = CorrelatableFinding(
        finding_id="finding-b",
        source_tool="scanner-b",
        facts={"cve_ids": ["CVE-2026-0001"], "finding_category": "dependency"},
    )

    match = compare_findings(left, right)

    assert not match.qualifies
    assert "shared CVE identifier" in match.reasons
    assert propose_correlation_groups([left, right]) == []


def test_correlation_groups_package_and_cve_evidence_with_provenance() -> None:
    findings = [
        CorrelatableFinding(
            finding_id="finding-b",
            source_tool="scanner-b",
            facts={
                "package_name": "Example-Lib",
                "package_version": "2.0.0",
                "cve_ids": ["CVE-2026-0001"],
            },
        ),
        CorrelatableFinding(
            finding_id="finding-a",
            source_tool="scanner-a",
            facts={
                "package_name": "example-lib",
                "package_version": "2.0.0",
                "cve_ids": ["cve-2026-0001"],
            },
        ),
    ]

    proposal = propose_correlation_groups(findings)[0]

    assert proposal.canonical_finding_id == "finding-a"
    assert proposal.member_finding_ids == ("finding-a", "finding-b")
    assert proposal.confidence >= 0.75
    assert "same package version with shared CVE evidence" in proposal.reasons


def test_graph_path_excludes_stale_evidence_and_never_claims_exploitability() -> None:
    tenant_id = uuid4()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    edges = [
        GraphEdge(
            tenant_id=tenant_id,
            edge_type="routes_to",
            source="internet",
            destination="api",
            evidence_reference="evidence://edge/1",
            source_tool="cloud",
            confidence=0.9,
            observed_at=now,
        ),
        GraphEdge(
            tenant_id=tenant_id,
            edge_type="uses",
            source="api",
            destination="database",
            evidence_reference="evidence://edge/2",
            source_tool="inventory",
            confidence=0.8,
            observed_at=now,
        ),
        GraphEdge(
            tenant_id=tenant_id,
            edge_type="stale",
            source="internet",
            destination="database",
            evidence_reference="evidence://edge/stale",
            source_tool="old-inventory",
            confidence=1.0,
            observed_at=now - timedelta(days=5),
            fresh_until=now - timedelta(days=1),
        ),
    ]

    path = derive_relationship_paths(
        edges, source_ref="internet", destination_ref="database", now=now
    )[0]

    assert path.outcome == "observed_relationship_path"
    assert path.node_ids == ("internet", "api", "database")
    assert path.evidence_references == ("evidence://edge/1", "evidence://edge/2")
    assert "exploitability" in path.limitations[0]


def test_in_memory_graph_store_is_tenant_isolated_and_returns_defensive_edges() -> None:
    tenant_a = uuid4()
    tenant_b = uuid4()
    now = datetime(2026, 12, 1, tzinfo=UTC)
    edge_a = GraphEdge(
        tenant_id=tenant_a,
        edge_type="routes_to",
        source="internet",
        destination="api-a",
        evidence_reference="evidence://tenant-a/edge",
        source_tool="cloud",
        confidence=0.9,
        observed_at=now,
    )
    edge_b = edge_a.model_copy(
        update={"tenant_id": tenant_b, "destination": "api-b", "evidence_reference": "evidence://b"}
    )
    store = InMemoryGraphStore()
    store.upsert_edge(edge_a)
    store.upsert_edge(edge_b)

    neighbors = store.neighbors(tenant_a, "internet")

    assert [edge.destination for edge in neighbors] == ["api-a"]
    assert [edge.destination for edge in store.neighbors(tenant_b, "internet")] == ["api-b"]
    assert store.edges(tenant_a)[0] is not edge_a


def test_policy_document_denial_outranks_allow_and_sla_is_explainable() -> None:
    document = PolicyDocument.model_validate(
        {
            "key": "production-change",
            "version": "2026.12.1",
            "name": "Production change policy",
            "rules": [
                {
                    "rule_id": "allow-approved",
                    "action": "finding.transition",
                    "effect": "allow",
                    "reason": "Normal transitions are permitted.",
                },
                {
                    "rule_id": "deny-critical-production",
                    "action": "finding.transition",
                    "effect": "deny",
                    "reason": "Critical production findings require a dedicated workflow.",
                    "conditions": {"severity_at_least": "critical", "production_exposed": True},
                },
            ],
            "sla_rules": [
                {"rule_id": "critical-24h", "severity_at_least": "critical", "target_hours": 24}
            ],
        }
    )
    engine = PolicyEngine()

    decision = engine.evaluate_document(
        _principal(),
        PolicyInput(
            action="finding.transition",
            severity=Severity.CRITICAL,
            production_exposed=True,
        ),
        document,
    )
    sla = engine.evaluate_sla(
        document,
        severity=Severity.CRITICAL,
        first_seen=datetime(2026, 11, 29, tzinfo=UTC),
        now=datetime(2026, 12, 1, tzinfo=UTC),
    )

    assert not decision.allowed
    assert decision.policy_version == "2026.12.1"
    assert decision.reasons == (
        "deny-critical-production: Critical production findings require a dedicated workflow.",
    )
    assert sla.rule_id == "critical-24h"
    assert sla.breached is True
