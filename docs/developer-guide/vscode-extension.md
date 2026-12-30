# VS Code extension guide

## Security model

The extension is an API client and presentation layer; it never substitutes for
backend authorization. It requests only user-authorized findings for the explicitly
configured repository context and holds a manually entered access token in memory
for the current extension session only. It does not persist tokens in settings,
SecretStorage, telemetry, output channels, diagnostics, or errors.

The extension must not execute scanner output, model content, repository text,
or remote commands. All markdown and links are rendered as plain/sanitized
content, and only HTTPS or local-development endpoints that pass the endpoint
validator are accepted.

## Current user journey

1. Configure a permitted SecureFlow API endpoint and explicit repository UUID.
2. Enter an ephemeral token through the password input; never put a token in
   workspace configuration.
3. Fetch backend-authorized repository findings from
   `GET /api/v1/ide/repositories/{repository_id}/findings` and render diagnostics
   and hover summaries without raw evidence.
4. Open a bounded, plain-text detail only through
   `GET /api/v1/ide/repositories/{repository_id}/findings/{finding_id}`. The
   repository ID remains part of the backend authorization decision.
5. Optionally preview a local remediation-proposal JSON export. The extension
   shows a bounded summary only; it does not render or apply a diff.

The extension currently has no sidebar, proposal/exception request UI, patch
confirmation, rollback snapshot, validation trigger, terminal command, rescan, or
write-back workflow.

## JetBrains extension point

The API contracts are editor-neutral: repository context and read-only finding
detail use stable resource identifiers. A JetBrains adapter should implement the
same identity, authorization, endpoint validation, response validation, and
sanitization requirements rather than reusing VS Code storage or command APIs.

## Release checklist

- Sign and publish the extension through an approved marketplace pipeline.
- Keep extension dependencies pinned and scan the packaged VSIX.
- Test cross-tenant and repository-scope denial, unsafe endpoint rejection,
  sanitized external content, no-token logging, malformed API response, and an
  offline/API-outage path.
- Treat patch confirmation, rollback, proposal decision, and validation tests as
  future requirements only after those workflows exist.

