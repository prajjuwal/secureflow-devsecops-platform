# Finding-to-fix workflow

This workflow separates facts, deterministic decisions, suggested work, and
human-authorized state changes. A model, connector, or scanner never receives
authority simply because it supplied data.

```mermaid
sequenceDiagram
  participant C as Connector or importer
  participant I as Ingestion and normalization
  participant E as Evidence store
  participant G as Correlation / graph
  participant P as Deterministic policy
  participant A as Bounded agents
  participant D as Developer / approver
  participant V as Validation / rescan
  participant L as Audit and outbox

  C->>I: Untrusted source finding + source identifier
  I->>E: Store encrypted or reference-only evidence
  I->>G: Normalize, correlate, and link relationships
  G->>P: Risk, SLA, exception and eligibility inputs
  P-->>A: Allowed analysis scope (not write authority)
  A-->>D: Evidence-backed recommendation or patch proposal
  D->>P: Explicit approval request
  P-->>A: Permit bounded local validation / patch application
  A->>V: Allowlisted validation commands and optional rescan request
  V-->>D: Verified, partial, failed, or awaiting-rescan result
  I->>L: Ingestion / correlation records
  A->>L: Agent run and proposal records
  D->>L: Approval / decision record
  V->>L: Validation and closure evidence
```

## Assurance rules

1. Source-native identifiers and evidence references are immutable provenance
   inputs; derived records point back to them.
2. Correlation preserves every source record. It assigns a relationship and
   confidence rather than deleting a duplicate.
3. Risk and policy evaluation are deterministic, versioned, and explainable.
   Any AI narrative is presentation-only and cannot override them.
4. Attack vectors and paths show evidence, confidence, freshness, and
   assumptions independently. A partial graph is not a confirmed exploit path.
5. A remediation proposal is inert until the authorized developer or approver
   explicitly approves it. Approval has a bounded scope and expiry.
6. Validation is an evidence-producing action. A successful command does not
   close a finding until the applicable deterministic policy and rescan rules
   allow it.

## State progression

`new → normalized → correlated → under_analysis → action_required →
fix_proposed → awaiting_developer_approval → fix_applied →
validation_in_progress → awaiting_rescan → verified → closed`

Exceptions and false-positive requests follow separate, policy-governed paths.
They cannot be used as a shortcut around approval, evidence, or audit records.

