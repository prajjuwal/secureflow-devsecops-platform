import { validateApiBaseUrl } from "./endpoint";

export type IdeSeverity = "critical" | "high" | "medium" | "low" | "informational" | "unknown";

export type IdeLocation = Readonly<{
  readonly path: string;
  readonly startLine: number;
  readonly endLine: number;
}>;

export type IdeFindingSummary = Readonly<{
  readonly id: string;
  readonly repositoryId: string;
  readonly title: string;
  readonly message: string;
  readonly severity: IdeSeverity;
  readonly status: string;
  readonly riskScore: number;
  readonly location: IdeLocation;
}>;

export type IdeFindingDetail = IdeFindingSummary &
  Readonly<{
    readonly description: string;
    readonly evidenceReferences: readonly string[];
  }>;

export type HttpResponse = Readonly<{
  readonly ok: boolean;
  readonly status: number;
  readonly contentType: string | null;
  readonly contentLength: string | null;
  text(): Promise<string>;
}>;

export type HttpTransport = (
  url: string,
  options: Readonly<{
    readonly method: "GET";
    readonly headers: Readonly<Record<string, string>>;
    readonly redirect: "error";
    readonly cache: "no-store";
    readonly credentials: "omit";
  }>
) => Promise<HttpResponse>;

const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SEVERITIES = new Set<IdeSeverity>(["critical", "high", "medium", "low", "informational", "unknown"]);

export class SecureFlowApiError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "SecureFlowApiError";
  }
}

export function isIdeRepositoryId(value: string): boolean {
  return UUID_PATTERN.test(value);
}

export function isIdeFindingId(value: string): boolean {
  return UUID_PATTERN.test(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isBoundedText(value: unknown, maximum: number): value is string {
  return typeof value === "string" && value.trim().length > 0 && value.length <= maximum;
}

function isSafeRepositoryPath(value: unknown): value is string {
  if (!isBoundedText(value, 4_096) || value.includes("\\") || value.startsWith("/")) {
    return false;
  }
  return !value.split("/").some((part) => part === "" || part === "." || part === "..");
}

function parseLocation(value: unknown): IdeLocation | undefined {
  if (!isRecord(value) || !isSafeRepositoryPath(value.path)) {
    return undefined;
  }
  if (
    typeof value.start_line !== "number" ||
    typeof value.end_line !== "number" ||
    !Number.isInteger(value.start_line) ||
    !Number.isInteger(value.end_line)
  ) {
    return undefined;
  }
  if (value.start_line < 1 || value.end_line < value.start_line || value.end_line > 10_000_000) {
    return undefined;
  }
  return { path: value.path, startLine: value.start_line, endLine: value.end_line };
}

function parseFinding(value: unknown, repositoryId: string): IdeFindingSummary | undefined {
  if (!isRecord(value) || !UUID_PATTERN.test(repositoryId)) {
    return undefined;
  }
  if (!isBoundedText(value.id, 128) || !isBoundedText(value.title, 500) || !isBoundedText(value.message, 2_000)) {
    return undefined;
  }
  if (typeof value.severity !== "string" || !SEVERITIES.has(value.severity as IdeSeverity)) {
    return undefined;
  }
  if (
    !isBoundedText(value.status, 128) ||
    typeof value.risk_score !== "number" ||
    !Number.isInteger(value.risk_score) ||
    value.risk_score < 0 ||
    value.risk_score > 100
  ) {
    return undefined;
  }
  const location = parseLocation(value.location);
  if (location === undefined) {
    return undefined;
  }
  return {
    id: value.id,
    repositoryId,
    title: value.title,
    message: value.message,
    severity: value.severity as IdeSeverity,
    status: value.status,
    riskScore: value.risk_score,
    location
  };
}

export function parseRepositoryFindingList(payload: unknown, repositoryId: string): readonly IdeFindingSummary[] {
  if (!UUID_PATTERN.test(repositoryId) || !isRecord(payload) || payload.schema_version !== "ide.finding-list.v1") {
    throw new SecureFlowApiError("SecureFlow returned an invalid repository findings response.");
  }
  if (payload.repository_id !== repositoryId || !Array.isArray(payload.items) || payload.items.length > 10_000) {
    throw new SecureFlowApiError("SecureFlow returned findings outside the requested repository scope.");
  }
  const findings = payload.items.map((item) => parseFinding(item, repositoryId));
  if (findings.some((finding) => finding === undefined)) {
    throw new SecureFlowApiError("SecureFlow returned a malformed finding record.");
  }
  return findings.filter((finding): finding is IdeFindingSummary => finding !== undefined);
}

export function parseFindingDetail(payload: unknown, repositoryId: string, findingId: string): IdeFindingDetail {
  const summary = parseFinding(payload, repositoryId);
  if (summary === undefined || summary.id !== findingId || !isRecord(payload)) {
    throw new SecureFlowApiError("SecureFlow returned an invalid finding detail response.");
  }
  if (!isBoundedText(payload.description, 8_000) || !Array.isArray(payload.evidence_references)) {
    throw new SecureFlowApiError("SecureFlow returned an incomplete finding detail response.");
  }
  if (
    payload.evidence_references.length > 50 ||
    !payload.evidence_references.every((reference) => isBoundedText(reference, 2_048))
  ) {
    throw new SecureFlowApiError("SecureFlow returned invalid finding evidence references.");
  }
  const evidenceReferences = payload.evidence_references.filter(
    (reference): reference is string => typeof reference === "string"
  );
  return { ...summary, description: payload.description, evidenceReferences };
}

async function defaultTransport(
  url: string,
  options: Parameters<HttpTransport>[1]
): Promise<HttpResponse> {
  const response = await globalThis.fetch(url, {
    method: options.method,
    headers: { ...options.headers },
    redirect: options.redirect,
    cache: options.cache,
    credentials: options.credentials
  });
  return {
    ok: response.ok,
    status: response.status,
    contentType: response.headers.get("content-type"),
    contentLength: response.headers.get("content-length"),
    text: () => response.text()
  };
}

function safeHttpError(status: number): SecureFlowApiError {
  if (status === 401) {
    return new SecureFlowApiError("SecureFlow authentication failed or the in-memory token expired.");
  }
  if (status === 403) {
    return new SecureFlowApiError("You are not authorized to view this repository's SecureFlow findings.");
  }
  if (status === 404) {
    return new SecureFlowApiError("The requested SecureFlow resource was not found.");
  }
  return new SecureFlowApiError("SecureFlow could not complete the read-only request.");
}

export class SecureFlowApiClient {
  public constructor(private readonly transport: HttpTransport = defaultTransport) {}

  public async listRepositoryFindings(
    apiBaseUrl: string,
    accessToken: string,
    repositoryId: string
  ): Promise<readonly IdeFindingSummary[]> {
    if (!isIdeRepositoryId(repositoryId)) {
      throw new SecureFlowApiError("SecureFlow repository identifier is invalid.");
    }
    const payload = await this.request(apiBaseUrl, accessToken, `ide/repositories/${encodeURIComponent(repositoryId)}/findings`);
    return parseRepositoryFindingList(payload, repositoryId);
  }

  public async getFindingDetail(
    apiBaseUrl: string,
    accessToken: string,
    repositoryId: string,
    findingId: string
  ): Promise<IdeFindingDetail> {
    if (!isIdeRepositoryId(repositoryId) || !isIdeFindingId(findingId)) {
      throw new SecureFlowApiError("SecureFlow resource identifier is invalid.");
    }
    const payload = await this.request(
      apiBaseUrl,
      accessToken,
      `ide/repositories/${encodeURIComponent(repositoryId)}/findings/${encodeURIComponent(findingId)}`
    );
    return parseFindingDetail(payload, repositoryId, findingId);
  }

  private async request(apiBaseUrl: string, accessToken: string, relativePath: string): Promise<unknown> {
    const endpoint = validateApiBaseUrl(apiBaseUrl);
    if (!endpoint.valid || !endpoint.configured) {
      throw new SecureFlowApiError("Configure a valid HTTPS SecureFlow endpoint before refreshing findings.");
    }
    const token = accessToken.trim();
    if (!token || token.length > 8_192 || /[\r\n]/.test(token)) {
      throw new SecureFlowApiError("An in-memory SecureFlow access token is required.");
    }
    const base = new URL(`${endpoint.baseUrl}/`);
    const target = new URL(relativePath, base);
    if (target.origin !== base.origin) {
      throw new SecureFlowApiError("SecureFlow endpoint validation failed.");
    }
    let response: HttpResponse;
    try {
      response = await this.transport(target.toString(), {
        method: "GET",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${token}`
        },
        redirect: "error",
        cache: "no-store",
        credentials: "omit"
      });
    } catch {
      throw new SecureFlowApiError("SecureFlow is unavailable; no finding data was changed locally.");
    }
    const contentLength = Number(response.contentLength);
    if (Number.isFinite(contentLength) && contentLength > MAX_RESPONSE_BYTES) {
      throw new SecureFlowApiError("SecureFlow response exceeds the extension's safe size limit.");
    }
    if (!response.ok) {
      throw safeHttpError(response.status);
    }
    if (!response.contentType?.toLowerCase().includes("application/json")) {
      throw new SecureFlowApiError("SecureFlow returned an unexpected response type.");
    }
    const body = await response.text();
    if (body.length > MAX_RESPONSE_BYTES) {
      throw new SecureFlowApiError("SecureFlow response exceeds the extension's safe size limit.");
    }
    try {
      return JSON.parse(body) as unknown;
    } catch {
      throw new SecureFlowApiError("SecureFlow returned invalid JSON.");
    }
  }
}
