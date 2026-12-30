# SecureFlow VS Code extension

This extension provides a deliberately constrained, **read-only** SecureFlow IDE
experience. It can request findings only after the developer configures an
approved endpoint and repository UUID, then explicitly enters a token for the
current VS Code session. It also previews a local remediation-proposal export.

## Available commands

- **SecureFlow: Set Ephemeral Access Token** accepts a token in a password input
  and holds it in memory only. It is cleared when the extension unloads and is
  never written to settings, SecretStorage, disk, logs, an Output panel, or a
  workspace file.
- **SecureFlow: Refresh Repository Findings (Read-only)** calls
  `GET /ide/repositories/{repository_id}/findings`, validates the response, and
  shows repository-relative diagnostics only in the open workspace.
- Hover and a **View Finding Details (Read-only)** code action use the cached
  finding or `GET /ide/repositories/{repository_id}/findings/{finding_id}` to
  show escaped/plain-text details. The repository remains part of the server-side
  authorization decision.
- **SecureFlow: Preview Remediation Proposal (Read-only)** validates a bounded
  JSON proposal from the open workspace and displays a text-only summary. It
  never renders or applies the diff.
- **SecureFlow: Clear Ephemeral Access Token** removes the in-memory token.

## Backend contract

The extension accepts only these response contracts, after the backend has
independently authenticated the token and authorized the repository:

```json
{
  "schema_version": "ide.finding-list.v1",
  "repository_id": "<configured repository UUID>",
  "items": [{
    "id": "<finding id>",
    "title": "...",
    "message": "...",
    "severity": "critical|high|medium|low|informational|unknown",
    "status": "...",
    "risk_score": 0,
    "location": {"path": "relative/posix/path", "start_line": 1, "end_line": 1}
  }]
}
```

Finding detail is requested through the same repository-bound path and has the
same fields plus bounded `description` and `evidence_references`. The extension
rejects response paths outside the workspace, malformed records, oversized
responses, unexpected content types, redirect responses, and repository-ID
mismatches.

## Security boundaries

- `secureflow.apiBaseUrl` accepts HTTPS or loopback HTTP for development only;
  it rejects remote HTTP, embedded credentials, query strings, and fragments.
- The client sends an `Authorization` header only to the validated configured
  origin, uses GET/no-store/redirect-error semantics, and never logs a token,
  response body, endpoint URL, or server error body.
- The extension does not infer a repository from Git data or upload workspace
  content. `secureflow.repositoryId` is an explicit window-scoped UUID, and the
  backend remains the authorization authority for tenant/repository scope.
- Findings and proposal content are untrusted. Hover uses untrusted Markdown,
  detail/proposal views are plain text, and neither feature executes a command,
  opens a link, or writes a file.
- `src/secretStore.ts` remains unused. A future identity design may use it only
  after review; this extension deliberately uses no persistent token store.

## Explicitly not implemented

This extension does **not** implement OAuth/device/PKCE login, token refresh,
repository upload, real-time streaming, patch generation, patch application,
shell/terminal execution, source-control writes, scanner triggers, rescan,
finding status write-back, or vendor API access. The code action opens details;
it is not a fix action.

## Development

From the repository root:

```powershell
pnpm --dir apps/vscode-extension install
pnpm --dir apps/vscode-extension lint
pnpm --dir apps/vscode-extension typecheck
pnpm --dir apps/vscode-extension test
```

To debug in VS Code, open `apps/vscode-extension` and run the extension host using the compiled `out/src/extension.js` entry point. Packaging and publishing require a separately reviewed identity/release process.

## Future reviewed work

The backend now exposes repository-scoped, server-authorized IDE read contracts;
that does not make this extension production-ready. Before deploying it, complete
an approved identity design, endpoint allowlist, token lifecycle policy, threat
model, and cross-tenant/repository-denial test evidence. Patch workflows require
a separate design review, explicit developer confirmation, exact changed-file
previews, rollback behavior, isolated validation, and server-side audit records.
