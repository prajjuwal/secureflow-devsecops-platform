"""Validated declarative policy documents; dynamic code evaluation is forbidden."""

from __future__ import annotations

from typing import Literal

from devsecops_domain.enums import Severity
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class PolicyConditions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    severity_at_least: Severity | None = None
    production_exposed: bool | None = None
    minimum_risk_score: int | None = Field(default=None, ge=0, le=100)
    asset_criticality: str | None = Field(default=None, min_length=1, max_length=100)
    required_tags: list[str] = Field(default_factory=list, max_length=25)

    @field_validator("required_tags")
    @classmethod
    def normalize_tags(cls, values: list[str]) -> list[str]:
        normalized = [value.strip().casefold() for value in values if value.strip()]
        if len(normalized) != len(values) or len(set(normalized)) != len(normalized):
            raise ValueError("required_tags must be non-empty and unique")
        return normalized


class PolicyRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=128, pattern=r"^[a-z0-9][a-z0-9._-]*$")
    action: str = Field(min_length=1, max_length=128, pattern=r"^[a-z0-9][a-z0-9._-]*$")
    effect: Literal["allow", "deny", "require_approval"]
    reason: str = Field(min_length=3, max_length=1000)
    conditions: PolicyConditions = Field(default_factory=PolicyConditions)


class SlaRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=128, pattern=r"^[a-z0-9][a-z0-9._-]*$")
    severity_at_least: Severity
    target_hours: int = Field(ge=1, le=8760)


class PolicyDocument(BaseModel):
    """A versioned JSON/YAML-friendly document with a deliberately small DSL."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["policy.v1"] = "policy.v1"
    key: str = Field(min_length=1, max_length=128, pattern=r"^[a-z0-9][a-z0-9._-]*$")
    version: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9._-]*$")
    name: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=2000)
    enabled: bool = True
    rules: list[PolicyRule] = Field(default_factory=list, max_length=100)
    sla_rules: list[SlaRule] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def rule_identifiers_must_be_unique(self) -> PolicyDocument:
        identifiers = [rule.rule_id for rule in self.rules] + [
            rule.rule_id for rule in self.sla_rules
        ]
        if len(identifiers) != len(set(identifiers)):
            raise ValueError("rule_id values must be unique within a policy document")
        return self
