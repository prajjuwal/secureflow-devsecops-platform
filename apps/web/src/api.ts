export interface SessionDetails {
  readonly subject: string;
  readonly tenantId: string;
  readonly roles: readonly string[];
  readonly permissions: readonly string[];
  readonly authenticationMethod: string;
}

export interface DashboardOverview {
  readonly totalOpenFindings: number;
  readonly criticalHighFindings: number;
  readonly exploitableFindings: number;
  readonly internetExposedFindings: number;
  readonly confirmedAttackPathFindings: number;
  readonly findingsBreachingSla: number;
  readonly riskBySourceTool: Readonly<Record<string, number>>;
}

export interface FindingSummary {
  readonly id: string;
  readonly title: string;
  readonly sourceTool: string;
  readonly severity: string;
  readonly status: string;
  readonly riskScore: number;
  readonly riskPriority: string;
}

export interface FindingDetail extends FindingSummary {
  readonly description: string;
  readonly riskDetails: Readonly<Record<string, unknown>>;
  /** The API has already removed raw-payload references; render facts defensively. */
  readonly facts: Readonly<Record<string, unknown>>;
  readonly correlationGroupId: string | null;
}

export interface DashboardSnapshot {
  readonly session: SessionDetails;
  readonly overview: DashboardOverview;
  readonly findings: readonly FindingSummary[];
  readonly findingsTotal: number;
  readonly findingsOffset: number;
  readonly findingsLimit: number;
}

export interface FindingQuery {
  readonly limit?: number;
  readonly offset?: number;
  readonly severity?: string;
  readonly status?: string;
  readonly sourceTool?: string;
  readonly applicationId?: string;
  readonly businessUnit?: string;
}

export interface FindingPage {
  readonly items: readonly FindingSummary[];
  readonly total: number;
  readonly offset: number;
  readonly limit: number;
}

export interface BrowserSessionExchange {
  readonly subject: string;
  readonly expiresInSeconds: number;
}

type ApiErrorKind = "authentication" | "network" | "response" | "server" | "configuration";

export class ApiClientError extends Error {
  public constructor(public readonly kind: ApiErrorKind) {
    super("The dashboard could not load data.");
    this.name = "ApiClientError";
  }
}

type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isString(value: unknown): value is string {
  return typeof value === "string";
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(isString);
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

function readBrowserCookie(name: string): string | undefined {
  if (typeof document === "undefined") {
    return undefined;
  }
  const prefix = `${encodeURIComponent(name)}=`;
  for (const item of document.cookie.split(";")) {
    const candidate = item.trim();
    if (!candidate.startsWith(prefix)) continue;
    try {
      return decodeURIComponent(candidate.slice(prefix.length));
    } catch {
      return undefined;
    }
  }
  return undefined;
}

/**
 * Accept a same-origin API path or an explicitly configured trusted API URL.
 * Browser environment variables are public, so credentials are never accepted
 * in this value.
 */
export function resolveApiBaseUrl(configuredValue: string | undefined): string {
  const candidate = configuredValue?.trim() || "/api/v1";

  if (candidate.startsWith("/")) {
    if (candidate.startsWith("//") || !candidate.startsWith("/api/")) {
      throw new ApiClientError("configuration");
    }
    return candidate.replace(/\/+$/, "");
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new ApiClientError("configuration");
  }

  if (
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopbackHost(parsed.hostname)))
  ) {
    throw new ApiClientError("configuration");
  }

  return parsed.toString().replace(/\/+$/, "");
}

function parseSession(payload: unknown): SessionDetails | null {
  if (!isRecord(payload)) {
    return null;
  }
  const { subject, tenant_id: tenantId, roles, permissions, authentication_method: authenticationMethod } = payload;
  if (!isString(subject) || !isString(tenantId) || !isStringArray(roles) || !isStringArray(permissions) || !isString(authenticationMethod)) {
    return null;
  }
  return { subject, tenantId, roles, permissions, authenticationMethod };
}

function parseOverview(payload: unknown): DashboardOverview | null {
  if (!isRecord(payload) || !isRecord(payload.risk_by_source_tool)) {
    return null;
  }
  const keys = [
    "total_open_findings",
    "critical_high_findings",
    "exploitable_findings",
    "internet_exposed_findings",
    "confirmed_attack_path_findings",
    "findings_breaching_sla"
  ] as const;
  if (!keys.every((key) => isFiniteNumber(payload[key]))) {
    return null;
  }
  const riskBySourceTool = Object.fromEntries(
    Object.entries(payload.risk_by_source_tool).filter((entry): entry is [string, number] => isFiniteNumber(entry[1]))
  );
  return {
    totalOpenFindings: payload.total_open_findings as number,
    criticalHighFindings: payload.critical_high_findings as number,
    exploitableFindings: payload.exploitable_findings as number,
    internetExposedFindings: payload.internet_exposed_findings as number,
    confirmedAttackPathFindings: payload.confirmed_attack_path_findings as number,
    findingsBreachingSla: payload.findings_breaching_sla as number,
    riskBySourceTool
  };
}

function parseFinding(payload: unknown): FindingSummary | null {
  if (!isRecord(payload)) {
    return null;
  }
  const { id, title, source_tool: sourceTool, severity_normalized: severity, status, risk_score: riskScore, risk_priority: riskPriority } = payload;
  if (
    !isString(id) ||
    !isString(title) ||
    !isString(sourceTool) ||
    !isString(severity) ||
    !isString(status) ||
    !isFiniteNumber(riskScore) ||
    !isString(riskPriority)
  ) {
    return null;
  }
  return { id, title, sourceTool, severity, status, riskScore, riskPriority };
}

function parseFindingDetail(payload: unknown): FindingDetail | null {
  const summary = parseFinding(payload);
  if (!summary || !isRecord(payload)) {
    return null;
  }
  const {
    description,
    risk_details: riskDetails,
    facts,
    correlation_group_id: correlationGroupId
  } = payload;
  if (
    !isString(description) ||
    !isRecord(riskDetails) ||
    !isRecord(facts) ||
    (correlationGroupId !== null && !isString(correlationGroupId))
  ) {
    return null;
  }
  return { ...summary, description, riskDetails, facts, correlationGroupId };
}

function parseFindingPage(payload: unknown): FindingPage | null {
  if (!isRecord(payload) || !Array.isArray(payload.items)) {
    return null;
  }
  const parsed = payload.items.map(parseFinding);
  if (
    !parsed.every((finding): finding is FindingSummary => finding !== null) ||
    !isFiniteNumber(payload.total) ||
    !isFiniteNumber(payload.offset) ||
    !isFiniteNumber(payload.limit) ||
    payload.total < 0 ||
    payload.offset < 0 ||
    payload.limit < 1
  ) {
    return null;
  }
  return { items: parsed, total: payload.total, offset: payload.offset, limit: payload.limit };
}

function parseBrowserSessionExchange(payload: unknown): BrowserSessionExchange | null {
  if (!isRecord(payload)) return null;
  const { subject, expires_in_seconds: expiresInSeconds } = payload;
  if (!isString(subject) || !isFiniteNumber(expiresInSeconds) || expiresInSeconds < 60) {
    return null;
  }
  return { subject, expiresInSeconds };
}

export class SecureFlowApiClient {
  private readonly apiBaseUrl: string;

  public constructor(baseUrl: string | undefined) {
    this.apiBaseUrl = resolveApiBaseUrl(baseUrl);
  }

  public async getSession(): Promise<SessionDetails> {
    return this.request("/session", parseSession);
  }

  public async getOverview(): Promise<DashboardOverview> {
    return this.request("/dashboard/overview", parseOverview);
  }

  public async getFindingPage(query: FindingQuery = {}): Promise<FindingPage> {
    const parameters = new URLSearchParams();
    parameters.set("limit", String(query.limit ?? 10));
    parameters.set("offset", String(query.offset ?? 0));
    if (query.severity) parameters.set("severity", query.severity);
    if (query.status) parameters.set("status", query.status);
    if (query.sourceTool) parameters.set("source_tool", query.sourceTool);
    if (query.applicationId) parameters.set("application_id", query.applicationId);
    if (query.businessUnit) parameters.set("business_unit", query.businessUnit);
    return this.request(`/findings?${parameters.toString()}`, parseFindingPage);
  }

  public async getFindings(query: FindingQuery = {}): Promise<readonly FindingSummary[]> {
    return (await this.getFindingPage(query)).items;
  }

  public async getFindingDetail(findingId: string): Promise<FindingDetail> {
    if (!/^[0-9a-f-]{36}$/i.test(findingId)) {
      throw new ApiClientError("response");
    }
    return this.request(`/findings/${encodeURIComponent(findingId)}`, parseFindingDetail);
  }

  /**
   * Development-only convenience boundary. This accepts a bearer only for a
   * same-origin or loopback API, exchanges it immediately for an HttpOnly
   * cookie, and never persists the bearer in browser storage.
   */
  public async startLocalBrowserSession(accessToken: string): Promise<BrowserSessionExchange> {
    if (!this.isLocalSessionExchangeOrigin()) {
      throw new ApiClientError("configuration");
    }
    const token = accessToken.trim();
    if (!token || token.length > 8_192 || /[\r\n]/.test(token)) {
      throw new ApiClientError("authentication");
    }
    return this.requestWithOptions(
      "/auth/browser-session",
      {
        method: "POST",
        headers: { Accept: "application/json", Authorization: `Bearer ${token}` }
      },
      parseBrowserSessionExchange
    );
  }

  public async clearBrowserSession(): Promise<void> {
    const csrfToken = readBrowserCookie("secureflow_csrf");
    if (!csrfToken) {
      throw new ApiClientError("authentication");
    }
    let response: Response;
    try {
      response = await fetch(`${this.apiBaseUrl}/auth/browser-session/logout`, {
        method: "POST",
        headers: { Accept: "application/json", "X-CSRF-Token": csrfToken },
        credentials: "include",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "same-origin"
      });
    } catch {
      throw new ApiClientError("network");
    }
    if (response.status === 401 || response.status === 403) throw new ApiClientError("authentication");
    if (!response.ok) throw new ApiClientError("server");
  }

  private async request<T>(path: string, parser: (payload: unknown) => T | null): Promise<T> {
    return this.requestWithOptions(path, { method: "GET", headers: { Accept: "application/json" } }, parser);
  }

  private isLocalSessionExchangeOrigin(): boolean {
    if (this.apiBaseUrl.startsWith("/")) return true;
    try {
      const target = new URL(this.apiBaseUrl);
      return target.protocol === "http:" && isLoopbackHost(target.hostname);
    } catch {
      return false;
    }
  }

  private async requestWithOptions<T>(
    path: string,
    options: Readonly<{ method: "GET" | "POST"; headers: Readonly<Record<string, string>> }>,
    parser: (payload: unknown) => T | null
  ): Promise<T> {
    let response: Response;
    try {
      response = await fetch(`${this.apiBaseUrl}${path}`, {
        method: options.method,
        headers: { ...options.headers },
        credentials: "include",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "same-origin"
      });
    } catch {
      throw new ApiClientError("network");
    }

    if (response.status === 401 || response.status === 403) {
      throw new ApiClientError("authentication");
    }
    if (!response.ok) {
      throw new ApiClientError("server");
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      throw new ApiClientError("response");
    }

    const parsed = parser(payload);
    if (parsed === null) {
      throw new ApiClientError("response");
    }
    return parsed;
  }
}

export async function loadDashboardData(
  query: FindingQuery = {},
  client = new SecureFlowApiClient(import.meta.env.VITE_API_BASE_URL)
): Promise<DashboardSnapshot> {
  const [session, overview, page] = await Promise.all([client.getSession(), client.getOverview(), client.getFindingPage(query)]);
  return {
    session,
    overview,
    findings: page.items,
    findingsTotal: page.total,
    findingsOffset: page.offset,
    findingsLimit: page.limit
  };
}

export async function loadFindingDetail(
  findingId: string,
  client = new SecureFlowApiClient(import.meta.env.VITE_API_BASE_URL)
): Promise<FindingDetail> {
  return client.getFindingDetail(findingId);
}

export async function startLocalBrowserSession(
  accessToken: string,
  client = new SecureFlowApiClient(import.meta.env.VITE_API_BASE_URL)
): Promise<BrowserSessionExchange> {
  return client.startLocalBrowserSession(accessToken);
}
