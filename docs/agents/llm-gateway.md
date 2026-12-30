# LLM gateway safety contract

An LLM is optional assistance, never a source of authorization or security fact.
The gateway remains disabled unless an environment explicitly enables an
approved provider for the requested data classification.

## Request controls

Before a request is eligible for a provider:

1. The caller supplies an authorized tenant/finding scope and a declared data
   classification.
2. Deterministic policy allows model processing for that classification.
3. The context builder removes secret-like values, raw credential material, and
   unnecessary source content, bounds the size, and labels scanner/repository
   text as untrusted data.
4. Prompt-injection markers, tool instructions, or attempts to change policy
   produce warnings and may block the request. They are never promoted into
   system or tool instructions.
5. The request carries a fixed operation, response schema, model/provider
   identity, and correlation ID. It cannot grant network, shell, repository, or
   write access to a model.

## Response controls

The response must validate against the structured recommendation schema before
it is persisted or displayed. Invalid JSON/schema, unbounded text, unsupported
patch metadata, or a provider outage produces a safe unavailable/error result.
No response can transition a finding, alter risk, approve an exception, or
apply a patch.

## Provenance

Persist the model/provider identifier, gateway version, prompt-template version,
context/evidence references (not full sensitive source by default), response
schema version, warnings, policy decision, and operator/tenant scope. The audit
record must make it possible to explain what was requested without storing
duplicated proprietary source material.

