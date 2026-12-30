"""Tests for deterministic, explainable Phase 1 risk calculation."""

from __future__ import annotations

from devsecops_domain.enums import ExploitabilityState, RiskPriority, Severity
from devsecops_risk.engine import RiskInput, calculate_risk


def test_high_risk_input_has_explainable_breakdown_and_reductions() -> None:
    result = calculate_risk(
        RiskInput(
            severity=Severity.CRITICAL,
            cvss_score=9.8,
            scanner_confidence=0.95,
            exploitability=ExploitabilityState.CONFIRMED,
            reachable=True,
            runtime_observed=True,
            internet_exposed=True,
            exploit_maturity="active",
            asset_criticality="critical",
            data_sensitivity=1.0,
            blast_radius=1.0,
            attack_path_completeness=1.0,
            source_count=4,
            sla_breached=True,
            control_effectiveness=0.2,
            fix_available=True,
        )
    )

    assert result.risk_score == 95
    assert result.priority is RiskPriority.CRITICAL
    assert result.score_version == "risk.v1"
    assert result.score_breakdown["internet_exposure"] == 10.0
    assert result.score_breakdown["control_effectiveness_reduction"] == -1.4
    assert result.score_breakdown["fix_availability_reduction"] == -3.0
    assert "finding is reachable" in result.reasons_increasing_risk
    assert "validated compensating controls reduce risk" in result.reasons_reducing_risk
    assert result.missing_evidence == ()


def test_unknown_evidence_retains_a_small_uncertainty_baseline() -> None:
    result = calculate_risk(RiskInput(severity=Severity.UNKNOWN))

    assert result.risk_score == 9
    assert result.priority is RiskPriority.INFORMATIONAL
    assert "cvss_score" in result.missing_evidence
    assert "reachable" in result.missing_evidence
    assert "fix_available" in result.missing_evidence
    assert "exploitability is unknown" in result.reasons_increasing_risk
