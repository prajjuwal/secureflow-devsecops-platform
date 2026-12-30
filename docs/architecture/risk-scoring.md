# Risk-scoring model

## Scope

SecureFlow implements `risk.v1` as a deterministic weighted calculation. It is
not a machine-learning model and no LLM output contributes to the score. The
result contains a score from 0 to 100, priority, score version, numeric
breakdown, reasons increasing or reducing risk, and a list of missing evidence.

The API calculates this result when it ingests a canonical finding and persists the
breakdown with that finding.

## Formula

For each available positive factor:

    contribution = clamp(normalized factor, 0, 1) x weight x 100

The score is the sum of positive contributions minus implemented reductions,
clamped to 0 through 100 and rounded to an integer.

| Factor | Weight | Normalization / behavior |
|---|---:|---|
| Normalized severity | 20% | critical 1.00, high .75, medium .50, low .25, informational .05, unknown .20 |
| CVSS | 10% | CVSS / 10 |
| Scanner confidence | 6% | supplied value from 0 through 1 |
| Exploitability | 12% | confirmed 1.00, likely .80, possible .55, unlikely .25, not exploitable .05, unknown .40 |
| Reachability | 9% | 1 when true |
| Runtime presence | 8% | 1 when true |
| Internet exposure | 10% | 1 when true |
| Exploit maturity | 6% | active 1.00, proof of concept .70, known .55, unknown/unrecognized .35 |
| Asset criticality | 5% | critical 1.00, high .75, medium .50, low .25; unrecognized .50 |
| Data sensitivity | 2% | normalized supplied value from 0 through 1 |
| Blast radius | 2% | normalized supplied value from 0 through 1 |
| Confirmed attack-path completeness | 4% | supplied completeness; current ingestion supplies 1 only if a supplied path is marked confirmed |
| Multi-tool corroboration | 3% | grows from 0 for one source to 3 points at four or more sources |
| SLA breach | 3% | 1 when true |
| Effective compensating controls | -7% | supplied value from 0 through 1 reduces risk |
| Fix available | -3% | a supplied available fix reduces risk |

Priority thresholds are:

| Score | Priority |
|---:|---|
| 85-100 | critical |
| 65-84 | high |
| 40-64 | medium |
| 15-39 | low |
| 0-14 | informational |

## Missing evidence

Missing CVSS, scanner confidence, reachability, runtime presence, internet
exposure, exploit maturity, asset criticality, data sensitivity, blast radius,
attack-path completeness, SLA status, control effectiveness, or fix availability is recorded in
missing_evidence. Missing information contributes no positive or negative amount;
it must not be interpreted as proof that a finding is safe.

## Current limits

- The fixed `risk.v1` weights are not yet tenant-managed or dynamically loaded
  by the API.
- Declarative policy/SLA evaluation exists as a separate governance mechanism.
  `policy_overrides` remains a result-contract extension point; policy does not
  silently rewrite the deterministic score.
- Data sensitivity, blast radius, SLA status, control effectiveness, and fix
  availability are optional canonical inputs. When supplied by an approved
  connector or authorized importer, they influence the persisted calculation;
  The current framework does not independently derive or validate them.
- Correlation and bounded graph traversal now provide additional evidence paths,
  but the risk engine does not treat a hypothetical route as confirmed
  exploitation. Inputs must retain their provenance and uncertainty.
- A known fixed version is not compatibility-validated; the framework does not
  autonomously generate or apply dependency upgrade advice.

Risk scores are prioritization aids, not authorization decisions. State changes,
exceptions, and future remediation actions remain subject to deterministic policy
and human authorization.
