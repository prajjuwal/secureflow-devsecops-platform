"""Small deterministic policy core. LLMs are never policy decision makers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from devsecops_domain.enums import FindingStatus, Permission, Severity
from devsecops_security.rbac import RequestPrincipal

from devsecops_policy.documents import PolicyConditions, PolicyDocument

SEVERITY_RANK: dict[Severity, int] = {
    Severity.UNKNOWN: 0,
    Severity.INFORMATIONAL: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}


@dataclass(frozen=True, slots=True)
class PolicyInput:
    action: str
    severity: Severity | None = None
    production_exposed: bool | None = None
    asset_criticality: str | None = None
    risk_score: int | None = None
    finding_status: FindingStatus | None = None
    tags: frozenset[str] = field(default_factory=frozenset)
    has_human_approval: bool = False
    llm_data_classification: str | None = None


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    policy_version: str
    reasons: tuple[str, ...]
    required_permissions: tuple[Permission, ...] = ()
    required_human_approval: bool = False


@dataclass(frozen=True, slots=True)
class SlaEvaluation:
    """An explainable time target; absence of an SLA rule is intentionally explicit."""

    policy_version: str
    rule_id: str | None
    deadline: datetime | None
    breached: bool | None
    reason: str


@dataclass(frozen=True, slots=True)
class PolicyEngine:
    """Phase 1 policy keeps high-impact actions closed until explicit future rules exist."""

    version: str = "policy.v1"
    llm_enabled_classifications: frozenset[str] = field(default_factory=frozenset)

    def evaluate(self, principal: RequestPrincipal, input_value: PolicyInput) -> PolicyDecision:
        if input_value.action in {
            "patch.apply",
            "finding.close",
            "severity.change",
            "finding.suppress",
        }:
            return PolicyDecision(
                allowed=False,
                policy_version=self.version,
                reasons=("This action is not autonomous in Phase 1.",),
                required_human_approval=True,
            )
        if input_value.action == "llm.invoke":
            classification = input_value.llm_data_classification or "unknown"
            if classification not in self.llm_enabled_classifications:
                return PolicyDecision(
                    allowed=False,
                    policy_version=self.version,
                    reasons=("LLM processing is disabled for this data classification.",),
                )
        if input_value.action == "exception.approve":
            required = Permission.APPROVE_EXCEPTION
            if not principal.has_permission(required):
                return PolicyDecision(
                    allowed=False,
                    policy_version=self.version,
                    reasons=("Exception approval permission is required.",),
                    required_permissions=(required,),
                    required_human_approval=True,
                )
        return PolicyDecision(
            allowed=True,
            policy_version=self.version,
            reasons=("Deterministic policy allows the action.",),
        )

    @staticmethod
    def _conditions_match(input_value: PolicyInput, conditions: PolicyConditions) -> bool:
        if conditions.severity_at_least is not None:
            if input_value.severity is None or (
                SEVERITY_RANK[input_value.severity] < SEVERITY_RANK[conditions.severity_at_least]
            ):
                return False
        if (
            conditions.production_exposed is not None
            and input_value.production_exposed != conditions.production_exposed
        ):
            return False
        if conditions.minimum_risk_score is not None and (
            input_value.risk_score is None or input_value.risk_score < conditions.minimum_risk_score
        ):
            return False
        if conditions.asset_criticality is not None and (
            input_value.asset_criticality is None
            or input_value.asset_criticality.casefold() != conditions.asset_criticality.casefold()
        ):
            return False
        normalized_tags = frozenset(tag.casefold() for tag in input_value.tags)
        return set(conditions.required_tags).issubset(normalized_tags)

    def evaluate_document(
        self,
        principal: RequestPrincipal,
        input_value: PolicyInput,
        document: PolicyDocument,
    ) -> PolicyDecision:
        """Evaluate a safe declarative policy with deny and approval precedence.

        A document cannot grant a permission the principal lacks; its "allow"
        rule only permits an action that the built-in baseline also permits.
        """

        if not document.enabled:
            return self.evaluate(principal, input_value)
        matching = [
            rule
            for rule in document.rules
            if rule.action == input_value.action
            and self._conditions_match(input_value, rule.conditions)
        ]
        deny_rules = [rule for rule in matching if rule.effect == "deny"]
        if deny_rules:
            return PolicyDecision(
                allowed=False,
                policy_version=document.version,
                reasons=tuple(f"{rule.rule_id}: {rule.reason}" for rule in deny_rules),
            )
        approval_rules = [rule for rule in matching if rule.effect == "require_approval"]
        if approval_rules and not input_value.has_human_approval:
            return PolicyDecision(
                allowed=False,
                policy_version=document.version,
                reasons=tuple(f"{rule.rule_id}: {rule.reason}" for rule in approval_rules),
                required_human_approval=True,
            )
        baseline = self.evaluate(principal, input_value)
        if not baseline.allowed:
            return baseline
        allow_rules = [rule for rule in matching if rule.effect == "allow"]
        if allow_rules:
            return PolicyDecision(
                allowed=True,
                policy_version=document.version,
                reasons=tuple(f"{rule.rule_id}: {rule.reason}" for rule in allow_rules),
            )
        return PolicyDecision(
            allowed=baseline.allowed,
            policy_version=document.version,
            reasons=baseline.reasons,
            required_permissions=baseline.required_permissions,
            required_human_approval=baseline.required_human_approval,
        )

    def evaluate_sla(
        self,
        document: PolicyDocument,
        *,
        severity: Severity,
        first_seen: datetime,
        now: datetime | None = None,
    ) -> SlaEvaluation:
        """Select the strictest matching SLA rule and report a reproducible deadline."""

        matches = [
            rule
            for rule in document.sla_rules
            if SEVERITY_RANK[severity] >= SEVERITY_RANK[rule.severity_at_least]
        ]
        if not matches:
            return SlaEvaluation(
                policy_version=document.version,
                rule_id=None,
                deadline=None,
                breached=None,
                reason="No SLA rule applies to this severity.",
            )
        selected = min(matches, key=lambda rule: rule.target_hours)
        started = (
            first_seen.replace(tzinfo=UTC)
            if first_seen.tzinfo is None
            else first_seen.astimezone(UTC)
        )
        evaluated_at = now or datetime.now(UTC)
        evaluated_at = (
            evaluated_at.replace(tzinfo=UTC)
            if evaluated_at.tzinfo is None
            else evaluated_at.astimezone(UTC)
        )
        deadline = started + timedelta(hours=selected.target_hours)
        return SlaEvaluation(
            policy_version=document.version,
            rule_id=selected.rule_id,
            deadline=deadline,
            breached=evaluated_at > deadline,
            reason=f"SLA target is {selected.target_hours} hour(s) from first observed time.",
        )
