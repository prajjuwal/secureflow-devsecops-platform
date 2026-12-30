import type * as vscode from "vscode";

const ACCESS_TOKEN_KEY = "secureflow.session.access-token.v1";

/**
 * A future-facing boundary around VS Code SecretStorage. The current extension
 * deliberately uses ephemeral in-memory tokens instead and never invokes this
 * store; persistent token storage needs a separately reviewed identity design.
 */
export class SecureFlowSecretStore {
  public constructor(private readonly secrets: vscode.SecretStorage) {}

  public async readAccessToken(): Promise<string | undefined> {
    return this.secrets.get(ACCESS_TOKEN_KEY);
  }

  public async saveAccessToken(accessToken: string): Promise<void> {
    const normalizedToken = accessToken.trim();
    if (!normalizedToken) {
      throw new Error("An empty access token cannot be stored.");
    }
    await this.secrets.store(ACCESS_TOKEN_KEY, normalizedToken);
  }

  public async clearAccessToken(): Promise<void> {
    await this.secrets.delete(ACCESS_TOKEN_KEY);
  }
}
