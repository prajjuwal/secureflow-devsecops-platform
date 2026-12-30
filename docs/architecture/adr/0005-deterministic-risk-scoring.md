# ADR 0005: Explainable deterministic risk scoring

- Status: Accepted
- Scope: Phase 1

## Context

Risk prioritization affects remediation attention and must be reproducible,
inspectable, and independent of generated narrative.

## Decision

Calculate risk with a deterministic weighted function, persist its version,
numeric breakdown, increase/reduction reasons, and missing evidence. Generated
text does not participate in the calculation. A future policy layer may apply
audited overrides but no policy override engine is active now.

## Consequences

- Identical inputs and weights produce the same score.
- Missing evidence is reported rather than silently labelled safe.
- The current model is a starter calibration, not a validated enterprise risk
  model. Optional canonical context—including data sensitivity, blast radius,
  SLA status, control effectiveness, and fix availability—contributes only when
  supplied; the current framework does not independently derive or validate
  those inputs.
