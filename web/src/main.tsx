import React, { useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";

type Page = "Overview" | "Coverage" | "Permissions" | "Tasks" | "Approvals" | "Data flow" | "Security Lab";
type Route = { name: string; state: string; reason: string };
type Permission = { tool: string; risk: string; scope_count: number; expires_at: string };
type Task = { id: string; revision: number; expires_at: string | null; state: string; tools: string[] };
type Approval = { id: string; created_at: string | null; expires_at: string | null; state: string };
type Flow = {
  event_id: string; session: string; tool: string; decision: string; reason: string;
  outcome: string; task_id: string | null; task_revision: number | null; exposure: string | null;
};
type Section<T> = { configured: boolean; available: boolean; items: T[] };
type Snapshot = {
  gateway: { server: string; state: string; exposure_enabled: boolean;
    limits: { in_flight: number; per_minute: number; per_session: number } };
  permissions: Permission[];
  tasks: Section<Task>;
  approvals: Section<Approval>;
  coverage: { configured: boolean; available: boolean; routes: Route[] };
  audit: { available: boolean; window_limited?: boolean; events: Flow[] };
};
type LabResult = { passed: boolean; scenarios: {
  name: string; passed: boolean; observed_reason: string; dispatches: number; error: boolean
}[] };

const pages: Page[] = ["Overview", "Coverage", "Permissions", "Tasks", "Approvals", "Data flow", "Security Lab"];
const icons: Record<Page, string> = {
  Overview: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  Coverage: "M12 2l8 3v6c0 5-3.5 8.5-8 11-4.5-2.5-8-6-8-11V5z M8 12l3 3 5-6",
  Permissions: "M7 11V7a5 5 0 0 1 10 0v4 M5 11h14v10H5z M12 15v3",
  Tasks: "M8 4h13v17H4V4h2 M8 2h9v4H8z M8 11h9 M8 15h9",
  Approvals: "M5 12l5 5L20 6 M3 20h18",
  "Data flow": "M3 4h6v6H3z M15 14h6v6h-6z M6 10v7h9 M9 7h9v7",
  "Security Lab": "M9 3h6 M10 3v7l-6 9q-1 2 2 2h12q3 0 2-2l-6-9V3 M7 16h10",
};
function Icon({ page }: { page: Page }) {
  return <svg className="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d={icons[page]} /></svg>;
}
function Shield() {
  return <svg className="shield" viewBox="0 0 40 44" fill="none" aria-hidden="true">
    <path d="M20 3 35 9v12c0 9-6 15-15 20C11 36 5 30 5 21V9z" stroke="currentColor" strokeWidth="3"/>
    <path d="m12 21 6 6 11-14" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"/>
  </svg>;
}
function getToken(): string {
  const fragment = new URLSearchParams(window.location.hash.slice(1)).get("token");
  if (fragment) {
    sessionStorage.setItem("myshield-token", fragment);
    history.replaceState(null, "", window.location.pathname);
  }
  return fragment || sessionStorage.getItem("myshield-token") || "";
}
const token = getToken();
async function request<T>(path: string, method = "GET"): Promise<T> {
  const response = await fetch(path, {
    method, headers: { Authorization: "Bearer " + token }, cache: "no-store",
    credentials: "omit", redirect: "error",
  });
  if (!response.ok) throw new Error(response.status === 401 ? "Access token expired. Open the URL from the terminal." : "Local service unavailable.");
  return await response.json() as T;
}
function pretty(value: string) { return value.replaceAll("_", " "); }
function date(value: string | null) {
  if (!value) return "—";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? "—" : parsed.toLocaleString();
}
function Badge({ value }: { value: string }) {
  const tone = ["allow", "active", "available", "completed", "mediated", "pass"].includes(value) ? "good"
    : ["deny", "revoked", "response_rejected", "known_unmediated", "fail"].includes(value) ? "bad" : "neutral";
  return <span className={"badge " + tone}><span className="dot" />{pretty(value)}</span>;
}
function Empty({ children }: { children: React.ReactNode }) { return <div className="empty">{children}</div>; }
function Panel({ title, subtitle, children, action }: {
  title: string; subtitle?: string; children: React.ReactNode; action?: React.ReactNode
}) {
  return <section className="panel"><div className="panel-head"><div><h2>{title}</h2>
    {subtitle && <p>{subtitle}</p>}</div>{action}</div>{children}</section>;
}
function Table({ headers, rows }: { headers: string[]; rows: React.ReactNode[][] }) {
  return rows.length ? <div className="table-wrap"><table><thead><tr>
    {headers.map(h => <th key={h}>{h}</th>)}</tr></thead><tbody>
    {rows.map((row, i) => <tr key={i}>{row.map((cell, j) => <td key={j}>{cell}</td>)}</tr>)}
  </tbody></table></div> : <Empty>No records to display.</Empty>;
}
function FlowRow({ event }: { event: Flow }) {
  const response = event.outcome === "not_dispatched" ? "Not dispatched"
    : event.outcome === "response_rejected" ? "Response blocked"
    : ["completed", "upstream_error"].includes(event.outcome) ? "Response checked" : "Outcome uncertain";
  return <div className="flow-card"><div className="flow-top"><strong>{event.tool}</strong><Badge value={event.decision}/></div>
    <div className="flow-steps"><span>Client</span><i>→</i><span>Gateway</span><i>→</i><span>{response}</span></div>
    <p>{pretty(event.reason)} · Session {event.session.slice(0, 8)}
      {event.task_revision && " · Task revision " + event.task_revision}
      {event.exposure && " · Inferred " + pretty(event.exposure)}</p></div>;
}
function AuditBrowser({ audit }: { audit: Snapshot["audit"] }) {
  const [query, setQuery] = useState("");
  const [decision, setDecision] = useState("all");
  const decisions = Array.from(new Set(audit.events.map(e => e.decision))).sort();
  const selectedDecision = decisions.includes(decision) ? decision : "all";
  const needle = query.trim().toLowerCase();
  const matches = audit.events.slice().reverse().filter(e =>
    (selectedDecision === "all" || e.decision === selectedDecision) &&
    [e.tool, e.reason, e.outcome, e.session, e.event_id, e.task_id || ""]
      .some(value => value.toLowerCase().includes(needle))
  );
  if (!audit.available) return <Empty>Audit file unavailable or invalid.</Empty>;
  return <>
    {audit.window_limited && <div className="window-note">Showing a bounded recent window. Older events may be omitted.</div>}
    <div className="audit-filters">
      <label>Search events<input type="search" value={query} onChange={e => setQuery(e.target.value)}
        placeholder="Tool, reason, session or task" /></label>
      <label>Decision<select value={selectedDecision} onChange={e => setDecision(e.target.value)}>
        <option value="all">All decisions</option>
        {decisions.map(d => <option key={d} value={d}>{pretty(d)}</option>)}
      </select></label>
      <button className="secondary" onClick={() => { setQuery(""); setDecision("all"); }}>Clear filters</button>
    </div>
    <p className="result-count" aria-live="polite">{matches.length} of {audit.events.length} recent events</p>
    {matches.length ? <div className="flow-list">{matches.map(e =>
      <FlowRow key={e.session + e.event_id} event={e}/>)}</div>
      : <Empty>{audit.events.length ? "No events match these filters." : "No recent audit events."}</Empty>}
  </>;
}
function App() {
  const [page, setPage] = useState<Page>("Overview");
  const [data, setData] = useState<Snapshot | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [updated, setUpdated] = useState("");
  const [lab, setLab] = useState<LabResult | null>(null);
  const [running, setRunning] = useState(false);
  const refresh = useCallback(async () => {
    if (!token) { setError("Open the private dashboard URL printed in your terminal."); return; }
    setLoading(true); setError("");
    try { setData(await request<Snapshot>("/api/snapshot")); setUpdated(new Date().toLocaleTimeString()); }
    catch (e) { setError(e instanceof Error ? e.message : "Local service unavailable."); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);
  async function runLab() {
    setRunning(true); setError("");
    try { setLab(await request<LabResult>("/api/lab", "POST")); }
    catch (e) { setError(e instanceof Error ? e.message : "Lab unavailable."); }
    finally { setRunning(false); }
  }
  const descriptions: Record<Page, string> = {
    Overview: "Your local security workspace at a glance.",
    Coverage: "Inspect declared MCP routes and their visibility limits.",
    Permissions: "Review configured tool grants and their scope.",
    Tasks: "Inspect versioned task contracts from local storage.",
    Approvals: "Review the state of single-use approvals.",
    "Data flow": "Trace recent gateway decisions using audit metadata.",
    "Security Lab": "Run isolated synthetic gateway checks locally.",
  };
  return <div className="shell">
    <aside className="sidebar"><div className="brand"><Shield/><div><strong>MyShield</strong><small>CONTROL CENTER</small></div></div>
      <div className="nav-label">WORKSPACE</div>
      <nav aria-label="Dashboard navigation">{pages.map(p => <button key={p}
        className={page === p ? "nav active" : "nav"} onClick={() => setPage(p)}
        aria-current={page === p ? "page" : undefined}><Icon page={p}/>{p}</button>)}</nav>
      <div className="sidebar-footer"><span className="live-dot"/> Local workspace<small>Loopback connection</small></div>
    </aside>
    <main><header className="topbar"><div className="crumb">Workspace <span>/</span> <b>{page}</b></div>
      <span className="local-pill"><span className="live-dot"/> Local only</span></header>
      <div className="content"><div className="title-row"><div><div className="eyebrow">MYSHIELD WORKSPACE</div>
        <h1>{page}</h1><p className="subtitle">{descriptions[page]}</p></div>
        <button className="secondary" onClick={() => void refresh()} disabled={loading}>{loading ? "Refreshing…" : "↻  Refresh"}</button></div>
        {error && <div className="alert" role="alert">{error}</div>}
        {!data && !error && <Empty>Loading local workspace…</Empty>}
        {data && <>
          {page === "Overview" && <>
            <div className="hero"><div><div className="hero-tag"><span className="live-dot"/> CONFIGURATION LOADED</div>
              <h2>Gateway workspace</h2><p>Server <b>{data.gateway.server}</b> · Local configuration snapshot</p>
              <div className="hero-note">Live mediation requires separate runtime evidence.</div></div>
              <div className="hero-shield"><Shield/></div></div>
            <div className="metrics">
              {[["Tool grants", data.permissions.length, "Configured permissions"],
                ["Audit events", data.audit.available ? data.audit.events.length : "—", "Recent correlated calls"],
                ["Tasks", data.tasks.available ? data.tasks.items.length : "—", "Recent contracts"],
                ["Routes", data.coverage.available ? data.coverage.routes.length : "—", "Declared connections"]
              ].map(([label, value, caption]) => <div className="metric" key={label}><span>{label}</span>
                <strong>{value}</strong><small>{caption}</small></div>)}
            </div>
            <Panel title="Gateway controls" subtitle="Limits from the supplied configuration.">
              <div className="control-grid"><div><small>Concurrent calls</small><b>{data.gateway.limits.in_flight}</b></div>
                <div><small>Calls per minute</small><b>{data.gateway.limits.per_minute}</b></div>
                <div><small>Session budget</small><b>{data.gateway.limits.per_session}</b></div>
                <div><small>Exposure policy</small><Badge value={data.gateway.exposure_enabled ? "active" : "unconfigured"}/></div></div>
            </Panel>
            <Panel title="Recent activity" subtitle="Latest correlated audit events." action={<button className="text-button" onClick={() => setPage("Data flow")}>View flow →</button>}>
              {data.audit.available ? <Table headers={["Tool", "Decision", "Outcome"]} rows={data.audit.events.slice(-5).reverse().map(e => [e.tool, <Badge value={e.decision}/>, pretty(e.outcome)])}/>
                : <Empty>Audit file is unavailable or exceeds the report limit.</Empty>}
            </Panel>
          </>}
          {page === "Coverage" && <Panel title="Declared routes" subtitle="One supplied Codex configuration file. Runtime mediation remains unverified.">
            {data.coverage.available ? <Table headers={["Server", "State", "Evidence"]} rows={data.coverage.routes.map(r => [r.name, <Badge value={r.state}/>, pretty(r.reason)])}/>
              : <Empty>Start the dashboard with --client-config and --gateway-executable to inspect routes.</Empty>}
          </Panel>}
          {page === "Permissions" && <Panel title="Configured grants" subtitle="Review and change permissions through the trusted CLI.">
            <Table headers={["Tool", "Risk", "Scope count", "Expires"]} rows={data.permissions.map(p => [p.tool, <Badge value={p.risk}/>, p.scope_count, date(p.expires_at)])}/>
          </Panel>}
          {page === "Tasks" && <Panel title="Task contracts" subtitle="Read-only view of the latest 100 contracts.">
            {data.tasks.available ? <Table headers={["Task", "Revision", "State", "Tools", "Expires"]} rows={data.tasks.items.map(t => [t.id, t.revision, <Badge value={t.state}/>, t.tools.join(", "), date(t.expires_at)])}/>
              : <Empty>{data.tasks.configured ? "Task storage is unavailable." : "Task storage is not configured."}</Empty>}
          </Panel>}
          {page === "Approvals" && <Panel title="Approval history" subtitle="Use the trusted CLI for approval and revocation.">
            {data.approvals.available ? <Table headers={["Approval", "State", "Created", "Expires"]} rows={data.approvals.items.map(a => [a.id, <Badge value={a.state}/>, date(a.created_at), date(a.expires_at)])}/>
              : <Empty>{data.approvals.configured ? "Approval storage is unavailable." : "Approval storage is not configured."}</Empty>}
          </Panel>}
          {page === "Data flow" && <Panel title="Recent interactions" subtitle="Audit evidence can be incomplete. Exposure labels are inferred.">
            <AuditBrowser audit={data.audit}/>
          </Panel>}
          {page === "Security Lab" && <Panel title="Synthetic regression suite" subtitle="Runs in process with mock tools and no external targets."
            action={<button className="primary" onClick={() => void runLab()} disabled={running}>{running ? "Running…" : "Run lab"}</button>}>
            {lab ? <><div className="lab-result"><Badge value={lab.passed ? "pass" : "fail"}/> {lab.scenarios.length} scenarios evaluated</div>
              <Table headers={["Scenario", "Result", "Reason", "Dispatches"]} rows={lab.scenarios.map(s => [pretty(s.name), <Badge value={s.passed ? "pass" : "fail"}/>, pretty(s.observed_reason), s.dispatches])}/></>
              : <Empty>Run the suite to view security evidence.</Empty>}
          </Panel>}
        </>}
        <footer>MyShield · Local security workspace · Read-only administration</footer>
      </div>
    </main>
  </div>;
}
createRoot(document.getElementById("root")!).render(<App/>);
