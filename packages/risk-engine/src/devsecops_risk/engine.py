"""A conservative, explainable weighted risk calculation.

The model intentionally reports missing evidence rather than treating absence as a
risk reduction. Tenant policy may override the calculated priority later.
"""

from __future__ import annotations

from dataclasses import dataclass

from devsecops_domain.enums import ExploitabilityState, RiskPriority, Severity

SEVERITY_VALUES: dict[Severity, float] = {
    Severity.CRITICAL: 1.0,
    Severity.HIGH: 0.75,
    Severity.MEDIUM: 0.5,
    Severity.LOW: 0.25,
    Severity.INFORMATIONAL: 0.05,
    Severity.UNKNOWN: 0.2,
}
EXPLOITABILITY_VALUES: dict[ExploitabilityState, float] = {
    ExploitabilityState.CONFIRMED: 1.0,
    ExploitabilityState.LIKELY: 0.8,
    ExploitabilityState.POSSIBLE: 0.55,
    ExploitabilityState.UNLIKELY: 0.25,
    ExploitabilityState.NOT_EXPLOITABLE: 0.05,
    ExploitabilityState.UNKNOWN: 0.4,
}
CRITICALITY_VALUES = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25}
EXPLOIT_MATURITY_VALUES = {"active": 1.0, "proof_of_concept": 0.7, "known": 0.55, "unknown": 0.35}


@dataclass(frozen=True, slots=True)
class RiskWeights:
    version: str = "risk.v1"
    severity: float = 0.20
    cvss: float = 0.10
    scanner_confidence: float = 0.06
    exploitability: float = 0.12
    reachability: float = 0.09
    runtime_presence: float = 0.08
    internet_exposure: float = 0.10
    exploit_maturity: float = 0.06
    asset_criticality: float = 0.05
    data_sensitivity: float = 0.02
    blast_radius: float = 0.02
    attack_path_completeness: float = 0.04
    multi_tool_corroboration: float = 0.03
    finding_age_sla: float = 0.03
    control_effectiveness_reduction: float = 0.07
    fix_availability_reduction: float = 0.03


@dataclass(frozen=True, slots=True)
class RiskInput:
    severity: Severity
    cvss_score: float | None = None
    scanner_confidence: float | None = None
    exploitability: ExploitabilityState = ExploitabilityState.UNKNOWN
    reachable: bool | None = None
    runtime_observed: bool | None = None
    internet_exposed: bool | None = None
    exploit_maturity: str | None = None
    asset_criticality: str | None = None
    attack_path_completeness: float | None = None
    source_count: int = 1
    sla_breached: bool | None = None
    control_effectiveness: float | None = None
    fix_available: bool | None = None
    data_sensitivity: float | None = None
    blast_radius: float | None = None


DEFAULT_RISK_WEIGHTS = RiskWeights()


@dataclass(frozen=True, slots=True)
class RiskResult:
    risk_score: int
    priority: RiskPriority
    score_version: str
    score_breakdown: dict[str, float]
    reasons_increasing_risk: tuple[str, ...]
    reasons_reducing_risk: tuple[str, ...]
    missing_evidence: tuple[str, ...]
    policy_overrides: tuple[str, ...] = ()


def _bool_factor(
    name: str,
    value: bool | None,
    weight: float,
    positive_description: str,
    missing: list[str],
    increases: list[str],
) -> float:
    if value is None:
        missing.append(name)
        return 0.0
    if value:
        increases.append(positive_description)
        return weight
    return 0.0


def _priority(score: int) -> RiskPriority:
    if score >= 85:
        return RiskPriority.CRITICAL
    if score >= 65:
        return RiskPriority.HIGH
    if score >= 40:
        return RiskPriority.MEDIUM
    if score >= 15:
        return RiskPriority.LOW
    return RiskPriority.INFORMATIONAL


def calculate_risk(
    input_value: RiskInput, weights: RiskWeights = DEFAULT_RISK_WEIGHTS
) -> RiskResult:
    """Return a traceable score. No generated narrative participates in the math."""

    missing: list[str] = []
    increases: list[str] = []
    reductions: list[str] = []
    breakdown: dict[str, float] = {}

    def add(name: str, normalized: float, weight: float, explanation: str) -> None:
        contribution = max(0.0, min(1.0, normalized)) * weight * 100
        breakdown[name] = round(contribution, 2)
        if contribution > 0:
            increases.append(explanation)

    add(
        "severity",
        SEVERITY_VALUES[input_value.severity],
        weights.severity,
        f"severity is {input_value.severity}",
    )
    if input_value.cvss_score is None:
        missing.append("cvss_score")
    else:
        add("cvss", input_value.cvss_score / 10, weights.cvss, "CVSS contributes to impact")
    if input_value.scanner_confidence is None:
        missing.append("scanner_confidence")
    else:
        add(
            "scanner_confidence",
            input_value.scanner_confidence,
            weights.scanner_confidence,
            "scanner confidence is available",
        )
    add(
        "exploitability",
        EXPLOITABILITY_VALUES[input_value.exploitability],
        weights.exploitability,
        f"exploitability is {input_value.exploitability}",
    )
    breakdown["reachability"] = round(
        _bool_factor(
            "reachable",
            input_value.reachable,
            weights.reachability,
            "finding is reachable",
            missing,
            increases,
        )
        * 100,
        2,
    )
    breakdown["runtime_presence"] = round(
        _bool_factor(
            "runtime_observed",
            input_value.runtime_observed,
            weights.runtime_presence,
            "component is observed at runtime",
            missing,
            increases,
        )
        * 100,
        2,
    )
    breakdown["internet_exposure"] = round(
        _bool_factor(
            "internet_exposed",
            input_value.internet_exposed,
            weights.internet_exposure,
            "asset is internet exposed",
            missing,
            increases,
        )
        * 100,
        2,
    )
    if input_value.exploit_maturity is None:
        missing.append("exploit_maturity")
    else:
        add(
            "exploit_maturity",
            EXPLOIT_MATURITY_VALUES.get(input_value.exploit_maturity.lower(), 0.35),
            weights.exploit_maturity,
            "exploit maturity evidence is available",
        )
    if input_value.asset_criticality is None:
        missing.append("asset_criticality")
    else:
        add(
            "asset_criticality",
            CRITICALITY_VALUES.get(input_value.asset_criticality.lower(), 0.5),
            weights.asset_criticality,
            f"asset criticality is {input_value.asset_criticality}",
        )
    if input_value.data_sensitivity is None:
        missing.append("data_sensitivity")
    else:
        add(
            "data_sensitivity",
            input_value.data_sensitivity,
            weights.data_sensitivity,
            "data sensitivity increases impact",
        )
    if input_value.blast_radius is None:
        missing.append("blast_radius")
    else:
        add(
            "blast_radius",
            input_value.blast_radius,
            weights.blast_radius,
            "blast radius increases impact",
        )
    if input_value.attack_path_completeness is None:
        missing.append("attack_path_completeness")
    else:
        add(
            "attack_path_completeness",
            input_value.attack_path_completeness,
            weights.attack_path_completeness,
            "attack-path evidence is available",
        )
    corroboration = min(max(input_value.source_count - 1, 0), 3) / 3
    add(
        "multi_tool_corroboration",
        corroboration,
        weights.multi_tool_corroboration,
        "multiple tools corroborate the finding",
    )
    if input_value.sla_breached is None:
        missing.append("sla_breached")
    elif input_value.sla_breached:
        add("finding_age_sla", 1, weights.finding_age_sla, "finding breaches its SLA")
    else:
        breakdown["finding_age_sla"] = 0.0

    reduction_total = 0.0
    if input_value.control_effectiveness is None:
        missing.append("control_effectiveness")
    else:
        control_reduction = (
            input_value.control_effectiveness * weights.control_effectiveness_reduction * 100
        )
        reduction_total += control_reduction
        breakdown["control_effectiveness_reduction"] = -round(control_reduction, 2)
        if control_reduction:
            reductions.append("validated compensating controls reduce risk")
    if input_value.fix_available is None:
        missing.append("fix_available")
    elif input_value.fix_available:
        fix_reduction = weights.fix_availability_reduction * 100
        reduction_total += fix_reduction
        breakdown["fix_availability_reduction"] = -round(fix_reduction, 2)
        reductions.append("a fix is available")
    else:
        breakdown["fix_availability_reduction"] = 0.0

    raw_score = sum(value for value in breakdown.values() if value > 0) - reduction_total
    score = max(0, min(100, round(raw_score)))
    return RiskResult(
        risk_score=score,
        priority=_priority(score),
        score_version=weights.version,
        score_breakdown=breakdown,
        reasons_increasing_risk=tuple(dict.fromkeys(increases)),
        reasons_reducing_risk=tuple(dict.fromkeys(reductions)),
        missing_evidence=tuple(dict.fromkeys(missing)),
    )
