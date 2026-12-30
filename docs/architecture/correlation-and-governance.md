# Correlation, graph, and governance design

## Purpose

Phase 3 turns tenant-local scanner facts into reviewable relationships without
silently discarding any source finding. It uses deterministic rules, carries
evidence references forward, and keeps policy decisions separate from AI or
free-form expressions.

## Correlation model

The correlation engine evaluates pairs within one tenant only. A pair qualifies
only when it has at least one strong signal and a confidence score of at least
0.75. Strong signals are:

- the same cloud/runtime resource identifier;
- the same immutable image or container reference;
- the same repository and source location; or
- the same package version with a shared CVE identifier.

Shared severity, category, title, tool label, or CVE alone is deliberately
insufficient. Correlation creates a group proposal with the contributing reasons
and leaves every source finding accessible. A correlation group is not a
suppression, closure, severity change, or exploitability finding.

## Relationship paths

Graph traversal operates on tenant-scoped, evidence-bearing asset relationships.
It is bounded by depth and path count and excludes records whose `fresh_until`
time has passed. Its outcomes are:

- `observed_relationship_path`: every relationship meets the configured
  evidence-confidence threshold;
- `hypothetical_relationship_path`: a route exists, but one or more edges have
  weaker evidence;
- `no_observed_path`: the supplied graph has no fresh route; this is not proof
  that an attack path cannot exist; and
- `truncated`: the query reached a safety limit before it could conclude.

No graph route alone changes the finding's exploitability state. A reviewer needs
separate vulnerability and reachability evidence before making that assessment.

## Policy-as-code

Policies use a small validated `policy.v1` document rather than executable
scripts. A policy document contains versioned action rules with an explicit
`allow`, `deny`, or `require_approval` effect. Conditions are limited to severity,
production exposure, risk score, asset criticality, and tags. Unknown fields,
duplicate rule IDs, and malformed values are rejected.

Evaluation is restrictive by construction:

1. matching `deny` rules win;
2. matching `require_approval` rules deny until a human approval is recorded;
3. an `allow` rule cannot bypass the built-in baseline safety policy or RBAC; and
4. no policy document executes code or makes an LLM a policy decision maker.

SLA rules compute an explainable deadline from first-observed time. Missing SLA
coverage remains explicit rather than being treated as compliant.

## Exception governance

Exception requests preserve the targeted finding, policy key, requester,
justification, evidence references, expiration, and decision history. Approval
must be made by a separately authorized principal who is not the requester.
Expired exceptions are never treated as a permanent risk acceptance. All request,
approval, rejection, expiration, and revocation decisions are auditable events.

## Limits

Phase 3 uses the relational store as its graph persistence layer. It does not
claim a distributed graph database, automatic attack-path validation, automated
suppression, or enterprise policy rollout. PostgreSQL RLS remains a required
production control.
