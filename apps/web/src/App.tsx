import { type FormEvent, useMemo, useState } from "react";
import type { DashboardSnapshot, FindingDetail, FindingQuery, FindingSummary } from "./api";
import { ApiClientError, loadDashboardData, loadFindingDetail, startLocalBrowserSession } from "./api";
import "./styles.css";

type LoadDashboard = (query?: FindingQuery) => Promise<DashboardSnapshot>;
type LoadFindingDetail = (findingId: string) => Promise<FindingDetail>;
type StartLocalBrowserSession = (accessToken: string) => Promise<unknown>;
type LoadState = "idle" | "loading" | "ready" | "error";

interface AppProps {
  readonly loadDashboard?: LoadDashboard;
  readonly loadFindingDetail?: LoadFindingDetail;
  readonly startLocalBrowserSession?: StartLocalBrowserSession;
}

function metric(value: number): string {
  return new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 }).format(value);
}

function errorMessage(error: unknown): string {
  if (error instanceof ApiClientError && error.kind === "authentication") {
    return "Sign in through your approved identity provider, then refresh this dashboard.";
  }
  if (error instanceof ApiClientError && error.kind === "configuration") {
    return "The dashboard API address is not approved. Check the public, non-secret VITE_API_BASE_URL setting.";
  }
  return "SecureFlow could not load dashboard data. No server response details are displayed here.";
}

function displayPercent(value: unknown): string {
  return typeof value === "number" && Number.isFinite(value)
    ? `${Math.round(value * 100)}%`
    : "Not supplied";
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asRecords(value: unknown): readonly Record<string, unknown>[] {
  return Array.isArray(value)
    ? value.map(asRecord).filter((item): item is Record<string, unknown> => item !== null)
    : [];
}

function asStrings(value: unknown): readonly string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

const FINDING_STATUSES = [
  "new", "normalized", "correlated", "under_analysis", "triaged", "action_required",
  "fix_proposed", "awaiting_developer_approval", "fix_applied", "validation_in_progress",
  "awaiting_rescan", "verified", "risk_accepted", "false_positive_requested",
  "false_positive_approved", "closed", "reopened"
];

function queueQuery(
  severity: string,
  status: string,
  sourceTool: string,
  offset: number
): FindingQuery {
  return {
    limit: 10,
    offset,
    severity: severity === "all" ? undefined : severity,
    status: status === "all" ? undefined : status,
    sourceTool: sourceTool.trim() || undefined
  };
}

function FindingTable({
  findings,
  onInspect
}: {
  readonly findings: readonly FindingSummary[];
  readonly onInspect: (finding: FindingSummary) => void;
}): JSX.Element {
  if (findings.length === 0) {
    return <p className="empty-state">No authorized findings match the selected filters.</p>;
  }

  return (
    <div className="table-scroll" role="region" aria-label="Authorized finding queue" tabIndex={0}>
      <table>
        <thead>
          <tr>
            <th scope="col">Finding</th>
            <th scope="col">Source</th>
            <th scope="col">Severity</th>
            <th scope="col">Risk</th>
            <th scope="col">Status</th>
            <th scope="col"><span className="visually-hidden">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          {findings.map((finding) => (
            <tr key={finding.id}>
              <td>{finding.title}</td>
              <td>{finding.sourceTool}</td>
              <td>
                <span className={`severity severity-${finding.severity.toLowerCase()}`}>{finding.severity}</span>
              </td>
              <td>{finding.riskScore}</td>
              <td>{finding.status}</td>
              <td>
                <button type="button" className="table-action" onClick={() => onInspect(finding)}>
                  Inspect
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function FindingAnalysis({ detail }: { readonly detail: FindingDetail }): JSX.Element {
  const facts = detail.facts;
  const vectors = asRecords(facts.attack_vectors);
  const paths = asRecords(facts.exploitability_path);
  const exploitability = asRecord(facts.exploitability_assessment);
  const remediation = asRecord(facts.remediation);
  const correlationReasons = asStrings(facts.correlation_reasons);
  const missingEvidence = asStrings(exploitability?.missing_evidence);

  return (
    <section className="detail-panel content-card" aria-labelledby="finding-detail-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Authorized finding detail</p>
          <h2 id="finding-detail-heading">{detail.title}</h2>
        </div>
        <span className="status-pill">{detail.riskPriority} risk · {detail.riskScore}/100</span>
      </div>
      <p className="detail-description">{detail.description}</p>
      <dl className="detail-grid">
        <div><dt>Source</dt><dd>{detail.sourceTool}</dd></div>
        <div><dt>Correlation group</dt><dd>{detail.correlationGroupId ?? "Not correlated"}</dd></div>
        <div><dt>Exploitability</dt><dd>{typeof exploitability?.state === "string" ? exploitability.state : "Unknown"}</dd></div>
        <div><dt>Assessment confidence</dt><dd>{displayPercent(exploitability?.confidence)}</dd></div>
      </dl>

      <div className="analysis-grid">
        <article className="analysis-card">
          <p className="eyebrow">Attack vectors</p>
          <h3>Entry and impact context</h3>
          {vectors.length ? (
            <ul className="analysis-list">
              {vectors.map((vector, index) => (
                <li key={`${String(vector.vector_category)}-${index}`}>
                  <strong>{typeof vector.vector_category === "string" ? vector.vector_category : "Unclassified vector"}</strong>
                  <span>{typeof vector.technique_description === "string" ? vector.technique_description : "No technique description supplied."}</span>
                  <small>Confidence: {displayPercent(vector.confidence)} · Evidence: {asRecords(vector.evidence).length}</small>
                </li>
              ))}
            </ul>
          ) : <p className="empty-state">No evidence-backed attack vector has been supplied for this finding.</p>}
        </article>
        <article className="analysis-card">
          <p className="eyebrow">Exploitability paths</p>
          <h3>Evidence and uncertainty</h3>
          {paths.length ? (
            <ul className="analysis-list">
              {paths.map((path, index) => (
                <li key={`${String(path.path_kind)}-${index}`}>
                  <strong>{typeof path.path_kind === "string" ? path.path_kind : "Unclassified path"}</strong>
                  <span>{typeof path.summary === "string" ? path.summary : "No path summary supplied."}</span>
                  <small>Nodes: {asRecords(path.nodes).length} · Edges: {asRecords(path.edges).length}</small>
                </li>
              ))}
            </ul>
          ) : <p className="empty-state">No attack path is asserted without supporting evidence.</p>}
        </article>
      </div>

      <div className="analysis-grid">
        <article className="analysis-card">
          <p className="eyebrow">Correlation</p>
          <h3>Why records are related</h3>
          {correlationReasons.length ? (
            <ul className="compact-list">{correlationReasons.map((reason) => <li key={reason}>{reason}</li>)}</ul>
          ) : <p className="empty-state">No correlation rationale is available.</p>}
        </article>
        <article className="analysis-card">
          <p className="eyebrow">Remediation guidance</p>
          <h3>Human-approved only</h3>
          {typeof remediation?.recommended_fix === "string" ? (
            <p>{remediation.recommended_fix}</p>
          ) : <p className="empty-state">No proposed fix is available. The dashboard never applies a patch.</p>}
          {missingEvidence.length ? <p className="uncertainty">Still needed: {missingEvidence.join(", ")}</p> : null}
        </article>
      </div>
    </section>
  );
}

export function App({
  loadDashboard = loadDashboardData,
  loadFindingDetail: loadDetail = loadFindingDetail,
  startLocalBrowserSession: startLocalSession = startLocalBrowserSession
}: AppProps): JSX.Element {
  const [state, setState] = useState<LoadState>("idle");
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [pageOffset, setPageOffset] = useState(0);
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [detailMessage, setDetailMessage] = useState<string | null>(null);
  const [detailState, setDetailState] = useState<LoadState>("idle");
  const [localAccessToken, setLocalAccessToken] = useState("");
  const [localSessionState, setLocalSessionState] = useState<LoadState>("idle");
  const localTokenExchangeEnabled = import.meta.env.VITE_ENABLE_LOCAL_TOKEN_EXCHANGE === "true";

  async function requestDashboard(query: FindingQuery): Promise<void> {
    setState("loading");
    setMessage(null);
    try {
      const nextSnapshot = await loadDashboard(query);
      setSnapshot(nextSnapshot);
      setDetail(null);
      setDetailMessage(null);
      setState("ready");
    } catch (error: unknown) {
      setSnapshot(null);
      setMessage(errorMessage(error));
      setState("error");
    }
  }

  function refresh(): void {
    void requestDashboard(queueQuery(severityFilter, statusFilter, sourceFilter, pageOffset));
  }

  function updateSeverity(value: string): void {
    setSeverityFilter(value);
    setPageOffset(0);
    if (snapshot) void requestDashboard(queueQuery(value, statusFilter, sourceFilter, 0));
  }

  function updateStatus(value: string): void {
    setStatusFilter(value);
    setPageOffset(0);
    if (snapshot) void requestDashboard(queueQuery(severityFilter, value, sourceFilter, 0));
  }

  function updateSource(value: string): void {
    setSourceFilter(value);
    setPageOffset(0);
    if (snapshot) void requestDashboard(queueQuery(severityFilter, statusFilter, value, 0));
  }

  function goToOffset(offset: number): void {
    const safeOffset = Math.max(0, offset);
    setPageOffset(safeOffset);
    void requestDashboard(queueQuery(severityFilter, statusFilter, sourceFilter, safeOffset));
  }

  async function submitLocalBrowserSession(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setLocalSessionState("loading");
    setMessage(null);
    try {
      await startLocalSession(localAccessToken);
      setLocalAccessToken("");
      setLocalSessionState("ready");
      await requestDashboard(queueQuery(severityFilter, statusFilter, sourceFilter, pageOffset));
    } catch (error: unknown) {
      setLocalSessionState("error");
      setMessage(
        error instanceof ApiClientError && error.kind === "configuration"
          ? "Local development sign-in is allowed only through the same-site or loopback API."
          : "Local development sign-in could not be completed. The token was not stored."
      );
    }
  }

  async function inspectFinding(finding: FindingSummary): Promise<void> {
    setDetailState("loading");
    setDetailMessage(null);
    try {
      const nextDetail = await loadDetail(finding.id);
      setDetail(nextDetail);
      setDetailState("ready");
    } catch {
      setDetail(null);
      setDetailState("error");
      setDetailMessage("SecureFlow could not load the authorized finding detail. No server response details are displayed here.");
    }
  }

  const overview = snapshot?.overview;
  const cards = [
    ["Open findings", overview?.totalOpenFindings],
    ["Critical or high", overview?.criticalHighFindings],
    ["Likely exploitable", overview?.exploitableFindings],
    ["Internet exposed", overview?.internetExposedFindings],
    ["Confirmed paths", overview?.confirmedAttackPathFindings],
    ["Breaching SLA", overview?.findingsBreachingSla]
  ] as const;
  const sources = useMemo(
    () => [...new Set(snapshot?.findings.map((finding) => finding.sourceTool) ?? [])].sort(),
    [snapshot]
  );
  const visibleFindings = snapshot?.findings ?? [];
  const pageFirst = snapshot && snapshot.findings.length ? snapshot.findingsOffset + 1 : 0;
  const pageLast = snapshot ? snapshot.findingsOffset + snapshot.findings.length : 0;
  const hasPrevious = Boolean(snapshot && snapshot.findingsOffset > 0);
  const hasNext = Boolean(snapshot && pageLast < snapshot.findingsTotal);

  return (
    <main className="page-shell">
      <header className="page-header">
        <div>
          <p className="eyebrow">Security operations workspace</p>
          <h1>SecureFlow</h1>
          <p className="subtitle">Tenant-scoped risk, evidence, correlation, and human-governed remediation.</p>
        </div>
        <button type="button" className="primary-action" onClick={refresh} disabled={state === "loading"}>
          {state === "loading" ? "Refreshing…" : "Refresh authorized data"}
        </button>
      </header>

      {message ? <p className="notice" role="alert">{message}</p> : null}

      {snapshot ? (
        <section className="session-strip" aria-label="Current session">
          <span>Signed in as {snapshot.session.subject}</span>
          <span>Tenant {snapshot.session.tenantId}</span>
          <span>{snapshot.session.roles.join(", ") || "No roles"}</span>
        </section>
      ) : (
        <>
          <p className="notice">Refresh to load only the findings authorized by the server.</p>
          {localTokenExchangeEnabled ? (
            <section className="local-session content-card" aria-labelledby="local-session-heading">
              <div className="section-heading">
                <div>
                  <p className="eyebrow">Development only</p>
                  <h2 id="local-session-heading">Start local browser session</h2>
                </div>
                <span className="status-pill">Never stored</span>
              </div>
              <p className="local-session-copy">
                Exchange a temporary development bearer for an HttpOnly browser session. This control is
                compiled only when explicitly enabled and is unavailable in production.
              </p>
              <form className="local-session-form" onSubmit={(event) => void submitLocalBrowserSession(event)}>
                <label htmlFor="local-access-token">Temporary development bearer</label>
                <input
                  id="local-access-token"
                  type="password"
                  value={localAccessToken}
                  onChange={(event) => setLocalAccessToken(event.target.value)}
                  autoComplete="off"
                  spellCheck={false}
                  disabled={localSessionState === "loading"}
                  required
                />
                <button type="submit" className="table-action" disabled={localSessionState === "loading"}>
                  {localSessionState === "loading" ? "Starting…" : "Start local session"}
                </button>
              </form>
            </section>
          ) : null}
        </>
      )}

      <section className="metric-grid" aria-label="Finding summary">
        {cards.map(([label, value]) => (
          <article className="metric-card" key={label}>
            <p>{label}</p>
            <strong>{value === undefined ? "—" : metric(value)}</strong>
          </article>
        ))}
      </section>

      <section className="content-card filters" aria-labelledby="filters-heading">
        <div className="section-heading">
          <div>
            <p className="eyebrow">Narrow the authorized queue</p>
            <h2 id="filters-heading">Filters</h2>
          </div>
          <span className="status-pill">{snapshot ? `${pageFirst}–${pageLast} of ${snapshot.findingsTotal}` : "No queue loaded"}</span>
        </div>
        <div className="filter-row">
          <label>Severity<select value={severityFilter} onChange={(event) => updateSeverity(event.target.value)}><option value="all">All severities</option>{["critical", "high", "medium", "low", "informational", "unknown"].map((value) => <option key={value} value={value}>{value}</option>)}</select></label>
          <label>Status<select value={statusFilter} onChange={(event) => updateStatus(event.target.value)}><option value="all">All statuses</option>{FINDING_STATUSES.map((value) => <option key={value} value={value}>{value}</option>)}</select></label>
          <label>Source tool<input value={sourceFilter === "all" ? "" : sourceFilter} onChange={(event) => updateSource(event.target.value)} list="source-tools" placeholder="All sources" aria-label="Source tool" /><datalist id="source-tools">{sources.map((value) => <option key={value} value={value} />)}</datalist></label>
        </div>
      </section>

      <section className="content-card" aria-labelledby="finding-queue-heading">
        <div className="section-heading">
          <div>
            <p className="eyebrow">Authorized data only</p>
            <h2 id="finding-queue-heading">Finding queue</h2>
          </div>
          <span className="status-pill">Server-authorized data</span>
        </div>
        {snapshot ? <><FindingTable findings={visibleFindings} onInspect={inspectFinding} /><nav className="queue-pagination" aria-label="Finding queue pages"><span>Server-filtered queue</span><div><button type="button" className="table-action" disabled={!hasPrevious || state === "loading"} onClick={() => goToOffset(Math.max(0, (snapshot.findingsOffset ?? 0) - snapshot.findingsLimit))}>Previous</button><button type="button" className="table-action" disabled={!hasNext || state === "loading"} onClick={() => goToOffset((snapshot.findingsOffset ?? 0) + snapshot.findingsLimit)}>Next</button></div></nav></> : <p className="empty-state">No findings are loaded yet.</p>}
      </section>

      {detailState === "loading" ? <p className="notice">Loading authorized finding analysis…</p> : null}
      {detailMessage ? <p className="notice" role="alert">{detailMessage}</p> : null}
      {detail ? <FindingAnalysis detail={detail} /> : null}
    </main>
  );
}
