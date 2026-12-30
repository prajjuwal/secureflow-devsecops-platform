import * as vscode from "vscode";
import { isIdeFindingId, SecureFlowApiClient } from "./apiClient";
import { validateApiBaseUrl } from "./endpoint";
import { ReadOnlyIdeController } from "./ideController";
import { formatRemediationProposalPreview, parseRemediationProposalPreview } from "./proposal";
import { EphemeralAccessToken } from "./session";

const extensionStatus =
  "SecureFlow read-only IDE and proposal-preview safety layers are active. Patch generation, patch application, scans, and write-back are not implemented.";

function endpointStatusMessage(): string {
  const configuredValue = vscode.workspace.getConfiguration("secureflow").get<string>("apiBaseUrl", "");
  const validation = validateApiBaseUrl(configuredValue);

  if (!validation.valid) {
    return "SecureFlow endpoint configuration is unsafe or invalid. No network connection was attempted.";
  }
  if (!validation.configured) {
    return "No SecureFlow endpoint is configured. No network connection was attempted.";
  }
  return "A SecureFlow endpoint is configured. This status command does not connect to it.";
}

export function activate(context: vscode.ExtensionContext): void {
  const output = vscode.window.createOutputChannel("SecureFlow", { log: false });
  const session = new EphemeralAccessToken();
  const apiBaseUrl = (): string =>
    vscode.workspace.getConfiguration("secureflow").get<string>("apiBaseUrl", "");
  const repositoryId = (): string =>
    vscode.workspace.getConfiguration("secureflow").get<string>("repositoryId", "");
  const ideController = new ReadOnlyIdeController(
    new SecureFlowApiClient(),
    session,
    output,
    apiBaseUrl,
    repositoryId
  );
  context.subscriptions.push(output);
  context.subscriptions.push(ideController, new vscode.Disposable(() => session.clear()));
  output.appendLine(extensionStatus);

  const showStatus = vscode.commands.registerCommand("secureflow.showStatus", async () => {
    const message = endpointStatusMessage();
    const tokenStatus = session.get() === undefined ? "No in-memory token is set." : "An in-memory token is set.";
    output.appendLine("Integration status requested. No network connection was attempted.");
    await vscode.window.showInformationMessage(`${message} ${tokenStatus} ${extensionStatus}`);
  });

  const setEphemeralToken = vscode.commands.registerCommand(
    "secureflow.setEphemeralAccessToken",
    async () => {
      const value = await vscode.window.showInputBox({
        title: "Set SecureFlow Access Token",
        prompt: "Used only in memory for this VS Code session; it is never written to settings or logs.",
        password: true,
        ignoreFocusOut: true
      });
      if (value === undefined) {
        return;
      }
      try {
        session.set(value);
        await vscode.window.showInformationMessage(
          "SecureFlow access token is available in memory for this session only."
        );
      } catch {
        await vscode.window.showErrorMessage("The SecureFlow access token is invalid.");
      }
    }
  );

  const clearEphemeralToken = vscode.commands.registerCommand(
    "secureflow.clearEphemeralAccessToken",
    async () => {
      session.clear();
      await vscode.window.showInformationMessage("SecureFlow in-memory access token cleared.");
    }
  );

  const refreshFindings = vscode.commands.registerCommand("secureflow.refreshFindings", async () => {
    await ideController.refresh();
  });

  const openFindingDetails = vscode.commands.registerCommand(
    "secureflow.openFindingDetails",
    async (findingId: unknown) => {
      if (typeof findingId !== "string" || !isIdeFindingId(findingId)) {
        await vscode.window.showErrorMessage("SecureFlow finding identifier is invalid.");
        return;
      }
      await ideController.openFindingDetails(findingId);
    }
  );

  const previewProposal = vscode.commands.registerCommand("secureflow.previewRemediationProposal", async () => {
    const selectedFiles = await vscode.window.showOpenDialog({
      canSelectFiles: true,
      canSelectFolders: false,
      canSelectMany: false,
      filters: { "SecureFlow remediation proposal": ["json"] },
      title: "Preview a SecureFlow remediation proposal (read-only)"
    });
    const selectedFile = selectedFiles?.[0];
    if (selectedFile === undefined) {
      return;
    }
    if (vscode.workspace.getWorkspaceFolder(selectedFile) === undefined) {
      await vscode.window.showErrorMessage("For safety, proposals must be selected from an open workspace.");
      return;
    }
    try {
      const metadata = await vscode.workspace.fs.stat(selectedFile);
      if (metadata.size > 256 * 1024) {
        await vscode.window.showErrorMessage("Proposal exceeds the 256 KiB read-only preview limit.");
        return;
      }
      const bytes = await vscode.workspace.fs.readFile(selectedFile);
      const source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      const parsed = parseRemediationProposalPreview(source);
      if (!parsed.valid) {
        await vscode.window.showErrorMessage(`Proposal was not previewed: ${parsed.reason}`);
        return;
      }
      const preview = await vscode.workspace.openTextDocument({
        content: formatRemediationProposalPreview(parsed.proposal),
        language: "plaintext"
      });
      await vscode.window.showTextDocument(preview, { preview: true });
      output.appendLine("Displayed a local, read-only remediation proposal preview. No network or write action occurred.");
    } catch {
      await vscode.window.showErrorMessage("Proposal could not be read as UTF-8 from the current workspace.");
    }
  });

  const hoverProvider = vscode.languages.registerHoverProvider({ scheme: "file" }, ideController);
  const codeActionProvider = vscode.languages.registerCodeActionsProvider(
    { scheme: "file" },
    ideController,
    { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
  );

  context.subscriptions.push(
    showStatus,
    setEphemeralToken,
    clearEphemeralToken,
    refreshFindings,
    openFindingDetails,
    previewProposal,
    hoverProvider,
    codeActionProvider
  );
}

export function deactivate(): void {
  // Tokens are cleared through subscriptions; no patch, scan, or write action is created by this extension.
}
