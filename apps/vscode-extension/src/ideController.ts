import * as vscode from "vscode";
import {
  isIdeRepositoryId,
  type IdeFindingDetail,
  type IdeFindingSummary,
  SecureFlowApiClient,
  SecureFlowApiError
} from "./apiClient";
import { EphemeralAccessToken } from "./session";

function diagnosticSeverity(severity: IdeFindingSummary["severity"]): vscode.DiagnosticSeverity {
  switch (severity) {
    case "critical":
    case "high":
      return vscode.DiagnosticSeverity.Error;
    case "medium":
      return vscode.DiagnosticSeverity.Warning;
    case "low":
      return vscode.DiagnosticSeverity.Information;
    case "informational":
    case "unknown":
      return vscode.DiagnosticSeverity.Hint;
  }
}

function findingRange(finding: IdeFindingSummary): vscode.Range {
  return new vscode.Range(
    new vscode.Position(finding.location.startLine - 1, 0),
    new vscode.Position(finding.location.endLine - 1, 10_000)
  );
}

function plainTextDetail(detail: IdeFindingDetail): string {
  return [
    "SecureFlow finding detail — read-only",
    "",
    `ID: ${detail.id}`,
    `Repository: ${detail.repositoryId}`,
    `Severity: ${detail.severity}`,
    `Risk score: ${detail.riskScore}`,
    `Status: ${detail.status}`,
    `Location: ${detail.location.path}:${detail.location.startLine}-${detail.location.endLine}`,
    "",
    "Title:",
    detail.title,
    "",
    "Description:",
    detail.description,
    "",
    "Evidence references:",
    ...detail.evidenceReferences.map((reference) => `- ${reference}`),
    "",
    "This extension did not apply a patch, run a command, trigger a scan, or change finding status."
  ].join("\n");
}

export class ReadOnlyIdeController
  implements vscode.Disposable, vscode.HoverProvider, vscode.CodeActionProvider
{
  private readonly diagnostics = vscode.languages.createDiagnosticCollection("secureflow");
  private readonly findingsByUri = new Map<string, readonly IdeFindingSummary[]>();

  public constructor(
    private readonly client: SecureFlowApiClient,
    private readonly session: EphemeralAccessToken,
    private readonly output: vscode.OutputChannel,
    private readonly apiBaseUrl: () => string,
    private readonly repositoryId: () => string
  ) {}

  public dispose(): void {
    this.diagnostics.dispose();
    this.findingsByUri.clear();
  }

  public async refresh(): Promise<void> {
    const token = this.session.get();
    const repositoryId = this.repositoryId().trim();
    if (token === undefined) {
      await vscode.window.showWarningMessage(
        "Set an ephemeral SecureFlow access token before refreshing read-only findings."
      );
      return;
    }
    if (!isIdeRepositoryId(repositoryId)) {
      await vscode.window.showWarningMessage(
        "Configure a valid SecureFlow repository ID before refreshing findings."
      );
      return;
    }
    if (vscode.workspace.workspaceFolders === undefined || vscode.workspace.workspaceFolders.length === 0) {
      await vscode.window.showWarningMessage(
        "Open the target repository workspace before refreshing SecureFlow findings."
      );
      return;
    }

    try {
      const findings = await this.client.listRepositoryFindings(
        this.apiBaseUrl(),
        token,
        repositoryId
      );
      this.replaceDiagnostics(findings);
      this.output.appendLine("Refreshed read-only SecureFlow diagnostics for the configured repository.");
      await vscode.window.showInformationMessage(
        `SecureFlow refreshed ${findings.length} read-only finding diagnostics.`
      );
    } catch (error: unknown) {
      this.diagnostics.clear();
      this.findingsByUri.clear();
      this.output.appendLine("SecureFlow read-only refresh failed without logging token or response content.");
      const message =
        error instanceof SecureFlowApiError
          ? error.message
          : "SecureFlow refresh failed without changing local files.";
      await vscode.window.showErrorMessage(message);
    }
  }

  public provideHover(document: vscode.TextDocument, position: vscode.Position): vscode.Hover | undefined {
    const finding = this.findingAt(document.uri, position);
    if (finding === undefined) {
      return undefined;
    }
    const markdown = new vscode.MarkdownString();
    markdown.isTrusted = false;
    markdown.supportHtml = false;
    markdown.appendText(
      `${finding.title}\nSeverity: ${finding.severity}\nRisk score: ${finding.riskScore}\nStatus: ${finding.status}\n\nUse “SecureFlow: View Finding Details” for a read-only detail view.`
    );
    return new vscode.Hover(markdown, findingRange(finding));
  }

  public provideCodeActions(
    document: vscode.TextDocument,
    range: vscode.Range | vscode.Selection
  ): vscode.CodeAction[] {
    const finding = this.findingAt(document.uri, range.start);
    if (finding === undefined) {
      return [];
    }
    const action = new vscode.CodeAction(
      "SecureFlow: View Finding Details (Read-only)",
      vscode.CodeActionKind.QuickFix
    );
    action.command = {
      command: "secureflow.openFindingDetails",
      title: "View SecureFlow Finding Details",
      arguments: [finding.id]
    };
    action.isPreferred = false;
    return [action];
  }

  public async openFindingDetails(findingId: string): Promise<void> {
    const token = this.session.get();
    const repositoryId = this.repositoryId().trim();
    if (token === undefined || !isIdeRepositoryId(repositoryId)) {
      await vscode.window.showWarningMessage(
        "An ephemeral token and valid repository ID are required for a read-only finding detail request."
      );
      return;
    }
    try {
      const detail = await this.client.getFindingDetail(
        this.apiBaseUrl(),
        token,
        repositoryId,
        findingId
      );
      const document = await vscode.workspace.openTextDocument({
        content: plainTextDetail(detail),
        language: "plaintext"
      });
      await vscode.window.showTextDocument(document, { preview: true });
      this.output.appendLine("Displayed a read-only SecureFlow finding detail view.");
    } catch (error: unknown) {
      this.output.appendLine("SecureFlow detail request failed without logging token or response content.");
      const message =
        error instanceof SecureFlowApiError
          ? error.message
          : "SecureFlow detail request failed without changing local files.";
      await vscode.window.showErrorMessage(message);
    }
  }

  private replaceDiagnostics(findings: readonly IdeFindingSummary[]): void {
    this.diagnostics.clear();
    this.findingsByUri.clear();
    const groupedDiagnostics = new Map<string, { uri: vscode.Uri; values: vscode.Diagnostic[] }>();
    const groupedFindings = new Map<string, { uri: vscode.Uri; values: IdeFindingSummary[] }>();
    for (const finding of findings) {
      const uri = this.workspaceUri(finding);
      if (uri === undefined) {
        continue;
      }
      const key = uri.toString();
      const diagnostic = new vscode.Diagnostic(
        findingRange(finding),
        finding.message,
        diagnosticSeverity(finding.severity)
      );
      diagnostic.source = "SecureFlow";
      diagnostic.code = finding.id;
      const diagnostics = groupedDiagnostics.get(key) ?? { uri, values: [] };
      diagnostics.values.push(diagnostic);
      groupedDiagnostics.set(key, diagnostics);
      const cachedFindings = groupedFindings.get(key) ?? { uri, values: [] };
      cachedFindings.values.push(finding);
      groupedFindings.set(key, cachedFindings);
    }
    for (const { uri, values } of groupedDiagnostics.values()) {
      this.diagnostics.set(uri, values);
    }
    for (const [key, { values }] of groupedFindings) {
      this.findingsByUri.set(key, values);
    }
  }

  private workspaceUri(finding: IdeFindingSummary): vscode.Uri | undefined {
    const workspace = vscode.workspace.workspaceFolders?.[0];
    if (workspace === undefined) {
      return undefined;
    }
    const uri = vscode.Uri.joinPath(workspace.uri, ...finding.location.path.split("/"));
    const owningWorkspace = vscode.workspace.getWorkspaceFolder(uri);
    if (owningWorkspace?.uri.toString() !== workspace.uri.toString()) {
      return undefined;
    }
    return uri;
  }

  private findingAt(uri: vscode.Uri, position: vscode.Position): IdeFindingSummary | undefined {
    return this.findingsByUri
      .get(uri.toString())
      ?.find(
        (finding) =>
          position.line >= finding.location.startLine - 1 && position.line <= finding.location.endLine - 1
      );
  }
}
