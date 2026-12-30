/** Ephemeral token holder. Tokens are deliberately never persisted or logged. */

export class EphemeralAccessToken {
  private value: string | undefined;

  public set(rawToken: string): void {
    const normalized = rawToken.trim();
    if (!normalized || normalized.length > 8_192 || /[\r\n]/.test(normalized)) {
      throw new Error("The access token is invalid.");
    }
    this.value = normalized;
  }

  public get(): string | undefined {
    return this.value;
  }

  public clear(): void {
    this.value = undefined;
  }
}
