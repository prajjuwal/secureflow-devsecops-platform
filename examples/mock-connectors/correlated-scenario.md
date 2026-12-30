# Synthetic correlated scenario

This scenario is deliberately synthetic and is suitable for an offline demo only.

| Step | Evidence status | Event |
| --- | --- | --- |
| 1 | Confirmed in synthetic data | FOSSA-style record identifies `example-deserialization-lib` 1.4.0 and `CVE-2025-00001`. |
| 2 | Confirmed in synthetic data | Fortify-style record identifies a related deserialization call. |
| 3 | Confirmed in synthetic data | Prisma Cloud-style record places the component in a synthetic image. |
| 4 | Assumption | The image's service is externally reachable; no live exposure data is included. |
| 5 | Assumption | Runtime activity increases exploitability confidence; no runtime feed is included. |
| 6 | Implemented, evidence-limited | The graph adapter can emit a bounded path and separate attack vectors. The two missing signals keep this sample path probable/hypothetical rather than confirmed. |
| 7 | Implemented, proposal-only | A guarded remediation proposal can be persisted, independently approved, and associated with validation evidence. No bundled LLM provider or compatibility source generates a patch for this sample. |
| 8 | Implemented, read-only | The VS Code extension displays authorized repository-scoped diagnostics/details and previews an existing proposal; it does not apply one. |
| 9 | Intentionally unavailable | This repository has no source write, commit, merge, or patch-application capability. |
| 10 | Implemented record, runner deferred | Validation results can be recorded against an approved proposal; an isolated command runner is not bundled. |
| 11 | Intentionally unavailable | No live vendor adapter or vendor rescan request is implemented. |
| 12 | Implemented | Ingest, correlation, policy decisions, agent runs, and proposal transitions create redacted audit/outbox records. |

The offline example records remain source-specific and must be ingested through
the mock/generic connector path. SecureFlow’s deterministic correlation can link
them from their configured shared signals, but no sample claim is made about a
live Fortify, Prisma, or FOSSA integration.
