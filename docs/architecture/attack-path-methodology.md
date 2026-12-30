# Attack-path and attack-vector methodology

## Current implementation boundary

SecureFlow keeps attack vectors and exploitability paths separate. A vector describes an opportunity/category; a path is an ordered, evidence-linked route. Neither one alone proves that a vulnerability is exploitable.

The current implementation provides:

- typed canonical contracts for vectors, exploitability assessments, path nodes, and path edges;
- tenant-scoped `AssetRelationship` records with edge type, source/destination, evidence reference, source tool, confidence, observed time, and freshness;
- bounded relational graph traversal through the attack-path evaluation API; and
- separate finding attack-vector read output and dashboard/IDE-compatible presentation contracts.

Traversal classifies results as `observed_relationship_path`, `hypothetical_relationship_path`, `no_observed_path`, or `truncated`. It excludes expired edges and limits depth/path count. It does not autonomously change a finding’s exploitability state, close a finding, or claim a complete attacker route.

Attack vectors currently come from validated canonical facts; SecureFlow does not yet derive a vector taxonomy from raw scanner text or runtime telemetry.

## Vocabulary

An attack vector describes a category and technique opportunity, for example: network, web application, API, supply chain, open-source dependency, container, Kubernetes, cloud control plane, identity, secret, CI/CD, source code, misconfiguration, data exposure, AI security, or privileged misuse.

An attack path is an ordered chain from an entry point through an initial weakness and preconditions toward an affected asset and potential impact. Each node/edge should disclose the evidence source, confidence, assumption status, and observed/freshness time. A vector is not a path, and a plausible graph route is not proof of exploitation.

## Evidence classification

1. **Observed relationship path:** every traversed edge meets the configured evidence-confidence threshold and is fresh. This proves only the recorded relationships, not exploit execution.
2. **Hypothetical relationship path:** the route exists but contains lower-confidence or explicitly assumed links. It must remain visibly uncertain.
3. **No observed path:** the supplied, fresh graph did not contain a route. It is not proof that one cannot exist.
4. **Truncated:** a configured safety bound stopped the evaluation. The result is incomplete, not negative evidence.

No UI, policy, or agent may silently re-label these outcomes as confirmed exploitation.

## Exploitability assessment boundary

An exploitability assessment should separately evaluate component presence, affected version, invocation/reachability, deployment/runtime observation, exposure, authentication, required privileges, exploit maturity, compensating controls, and contradictory evidence. Its contract carries supporting evidence, contradicting evidence, missing evidence, assumptions, confidence, and validation steps.

The current framework preserves/returns such supplied assessment facts but does not yet run an autonomous exploitability agent or independently validate runtime/reachability. Missing runtime evidence is uncertainty, never proof that an issue is safe.

## Method requirements for future expansion

Any graph or exploitability extension must:

- retain tenant scope and source/evidence provenance for every relationship;
- bound traversal, data volume, and query cost;
- distinguish facts from assumptions in storage and presentation;
- reject expired evidence from a current-path conclusion;
- leave deterministic policy and human review responsible for authorization; and
- include tests for cross-tenant visibility, stale edges, missing evidence, and false certainty.
