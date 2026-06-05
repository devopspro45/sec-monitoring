import { useState, useEffect, useRef, useCallback } from "react";
import {
  RadarChart, Radar, PolarGrid, PolarAngleAxis,
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell
} from "recharts";
import "./App.css";

const API_BASE = process.env.REACT_APP_API_URL || "http://localhost:3001/api";
const WS_BASE = process.env.REACT_APP_WS_URL || "ws://localhost:3001";

// ── Severity helpers ─────────────────────────────────────────────────────────
const SEVERITY_CONFIG = {
  critical: { label: "Critical", color: "#e11d48", bg: "#fff1f2", text: "#9f1239" },
  high:     { label: "High",     color: "#ea580c", bg: "#fff7ed", text: "#9a3412" },
  medium:   { label: "Medium",   color: "#d97706", bg: "#fffbeb", text: "#92400e" },
  low:      { label: "Low",      color: "#16a34a", bg: "#f0fdf4", text: "#14532d" },
  info:     { label: "Info",     color: "#0284c7", bg: "#f0f9ff", text: "#0c4a6e" },
};
const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function SeverityBadge({ severity }) {
  const c = SEVERITY_CONFIG[severity] || SEVERITY_CONFIG.info;
  return (
    <span className="severity-badge" style={{ background: c.bg, color: c.text, border: `1px solid ${c.color}30` }}>
      {c.label}
    </span>
  );
}

function StatusDot({ status }) {
  const colors = { complete: "#16a34a", running: "#0284c7", error: "#e11d48", pending: "#9ca3af", cancelled: "#9ca3af" };
  return <span className="status-dot" style={{ background: colors[status] || "#9ca3af" }} />;
}

// ── Main App ─────────────────────────────────────────────────────────────────
export default function App() {
  const [view, setView] = useState("dashboard");
  const [scans, setScans] = useState([]);
  const [activeScan, setActiveScan] = useState(null);
  const [activeTab, setActiveTab] = useState("overview");
  const [scanLog, setScanLog] = useState([]);
  const wsRef = useRef(null);

  // Fetch scan list on mount and periodically
  const fetchScans = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/scan`);
      const data = await res.json();
      setScans(data);
    } catch (_) {}
  }, []);

  const fetchActiveScanDetails = useCallback(async (scanId) => {
    try {
      const res = await fetch(`${API_BASE}/scan/${scanId}`);
      const scan = await res.json();
      setActiveScan(scan);
    } catch (_) {}
  }, []);

  useEffect(() => {
    fetchScans();
  }, [fetchScans]);

  useEffect(() => {
    if (activeScan && activeScan.id) {
      fetchActiveScanDetails(activeScan.id);
    }
  }, [activeScan?.id]);

  useEffect(() => {
    const interval = setInterval(() => {
      fetchScans();
      if (activeScan && activeScan.id && activeScan.status === "running") {
        fetchActiveScanDetails(activeScan.id);
      }
    }, 5000);
    return () => clearInterval(interval);
  }, [fetchScans, activeScan?.id, activeScan?.status, fetchActiveScanDetails]);

  const openScan = useCallback(async (scanId) => {
    try {
      const res = await fetch(`${API_BASE}/scan/${scanId}`);
      const scan = await res.json();
      setActiveScan(scan);
      setScanLog([]);
      setActiveTab("overview");
      setView("scan");

      // WebSocket for live progress
      if (wsRef.current) wsRef.current.close();
      const ws = new WebSocket(`${WS_BASE}?scanId=${scanId}`);
      ws.onmessage = (e) => {
        const msg = JSON.parse(e.data);
        setScanLog(prev => [...prev, { time: new Date().toLocaleTimeString(), ...msg }]);
        if (msg.event === "scan_complete" || msg.event === "module_complete" || msg.event === "module_start") {
          fetchScans();
          fetchActiveScanDetails(scanId);
        }
      };
      wsRef.current = ws;
    } catch (_) {}
  }, [fetchScans, fetchActiveScanDetails]);

  return (
    <div className="app">
      <Sidebar view={view} setView={setView} scans={scans} onSelectScan={openScan} />
      <main className="main-content">
        {view === "dashboard" && (
          <DashboardView scans={scans} onStartScan={(scan) => { setScans(p => [scan, ...p]); openScan(scan.scanId || scan.id); }} onSelectScan={openScan} />
        )}
        {view === "scan" && activeScan && (
          <ScanView scan={activeScan} activeTab={activeTab} setActiveTab={setActiveTab} scanLog={scanLog} />
        )}
        {view === "history" && (
          <HistoryView scans={scans} onSelectScan={openScan} />
        )}
      </main>
    </div>
  );
}

// ── Sidebar ───────────────────────────────────────────────────────────────────
function Sidebar({ view, setView, scans, onSelectScan }) {
  const running = scans.filter(s => s.status === "running");
  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <span className="brand-icon">⬡</span>
        <span className="brand-name">ReconScan</span>
      </div>
      <nav className="sidebar-nav">
        <button className={`nav-item ${view === "dashboard" ? "active" : ""}`} onClick={() => setView("dashboard")}>
          <span className="nav-icon">◈</span> Dashboard
        </button>
        <button className={`nav-item ${view === "history" ? "active" : ""}`} onClick={() => setView("history")}>
          <span className="nav-icon">◷</span> Scan History
        </button>
      </nav>
      {running.length > 0 && (
        <div className="sidebar-section">
          <div className="section-label">Active Scans</div>
          {running.map(s => (
            <button key={s.id} className="scan-item running" onClick={() => onSelectScan(s.id)}>
              <StatusDot status="running" />
              <span className="scan-domain">{s.domain}</span>
              <span className="scan-progress">{s.progress}%</span>
            </button>
          ))}
        </div>
      )}
      <div className="sidebar-section">
        <div className="section-label">Recent Scans</div>
        {scans.filter(s => s.status !== "running").slice(0, 5).map(s => (
          <button key={s.id} className="scan-item" onClick={() => onSelectScan(s.id)}>
            <StatusDot status={s.status} />
            <span className="scan-domain">{s.domain}</span>
            {s.riskScore && <RiskGrade grade={s.riskScore.grade} small />}
          </button>
        ))}
      </div>
    </aside>
  );
}

// ── Dashboard ─────────────────────────────────────────────────────────────────
function DashboardView({ scans, onStartScan, onSelectScan }) {
  const [domain, setDomain] = useState("");
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState("");

  const handleScan = async () => {
    const d = domain.trim().replace(/^https?:\/\//, "");
    if (!d) return;
    setScanning(true);
    setError("");
    try {
      const res = await fetch(`${API_BASE}/scan/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: d }),
      });
      const data = await res.json();
      if (!res.ok) { setError(data.error || "Failed to start scan"); return; }
      onStartScan({ ...data, id: data.scanId, domain: d, status: "running", progress: 0 });
      setDomain("");
    } catch (e) {
      setError("Could not connect to API. Is the backend running?");
    } finally {
      setScanning(false);
    }
  };

  const totalScans = scans.length;
  const criticalScans = scans.filter(s => s.riskScore?.grade === "F" || s.riskScore?.grade === "E").length;
  const completedScans = scans.filter(s => s.status === "complete").length;

  return (
    <div className="view-content">
      <div className="page-header">
        <h1>Security Assessment Platform</h1>
        <p className="page-sub">Agentless external reconnaissance & attack surface analysis</p>
      </div>

      {/* New Scan Box */}
      <div className="scan-box">
        <div className="scan-box-inner">
          <label className="scan-label">Target Domain</label>
          <div className="scan-input-row">
            <input
              className="scan-input"
              value={domain}
              onChange={e => setDomain(e.target.value)}
              onKeyDown={e => e.key === "Enter" && handleScan()}
              placeholder="e.g. example.com"
              disabled={scanning}
            />
            <button className="scan-btn" onClick={handleScan} disabled={scanning || !domain.trim()}>
              {scanning ? <span className="spinner" /> : null}
              {scanning ? "Starting..." : "Start Scan"}
            </button>
          </div>
          {error && <div className="scan-error">{error}</div>}
          <div className="scan-hint">
            Modules: Asset Discovery · DNS & Email · Port Scan · Service Fingerprint · Web Tech
          </div>
        </div>
      </div>

      {/* Stats */}
      <div className="stats-row">
        <StatCard label="Total Scans" value={totalScans} />
        <StatCard label="Completed" value={completedScans} />
        <StatCard label="High Risk" value={criticalScans} accent="danger" />
        <StatCard label="Running" value={scans.filter(s => s.status === "running").length} accent="info" />
      </div>

      {/* Recent scans table */}
      {scans.length > 0 && (
        <div className="card">
          <div className="card-header">Recent Scans</div>
          <table className="data-table">
            <thead>
              <tr>
                <th>Domain</th>
                <th>Status</th>
                <th>Risk</th>
                <th>Findings</th>
                <th>Started</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {scans.slice(0, 10).map(s => (
                <tr key={s.id} className="table-row" onClick={() => onSelectScan(s.id)}>
                  <td className="domain-cell">{s.domain}</td>
                  <td>
                    <span className={`status-pill ${s.status}`}>
                      <StatusDot status={s.status} />
                      {s.status === "running" ? `${s.progress}%` : s.status}
                    </span>
                  </td>
                  <td>{s.riskScore ? <RiskGrade grade={s.riskScore.grade} score={s.riskScore.score} /> : "—"}</td>
                  <td>{s.riskScore ? (
                    <span className="findings-count">
                      {s.riskScore.breakdown?.critical > 0 && <span className="fc critical">{s.riskScore.breakdown.critical}C</span>}
                      {s.riskScore.breakdown?.high > 0 && <span className="fc high">{s.riskScore.breakdown.high}H</span>}
                      {s.riskScore.breakdown?.medium > 0 && <span className="fc medium">{s.riskScore.breakdown.medium}M</span>}
                    </span>
                  ) : "—"}</td>
                  <td className="time-cell">{new Date(s.startedAt).toLocaleString()}</td>
                  <td className="arrow-cell">›</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// ── Scan View ─────────────────────────────────────────────────────────────────
function ScanView({ scan, activeTab, setActiveTab, scanLog }) {
  const tabs = [
    { id: "overview", label: "Overview" },
    { id: "assets", label: "Assets" },
    { id: "dns", label: "DNS & Email" },
    { id: "ports", label: "Ports" },
    { id: "services", label: "Services" },
    { id: "webtech", label: "Web Tech" },
    { id: "findings", label: `Findings ${scan.findings?.length ? `(${scan.findings.length})` : ""}` },
    { id: "log", label: "Live Log" },
  ];

  return (
    <div className="view-content">
      <div className="page-header">
        <div className="scan-header-top">
          <div>
            <h1>{scan.domain}</h1>
            <div className="scan-meta">
              <StatusDot status={scan.status} />
              <span className={`status-text ${scan.status}`}>{scan.status}</span>
              {scan.status === "running" && (
                <div className="progress-bar-inline">
                  <div className="progress-fill" style={{ width: `${scan.progress}%` }} />
                </div>
              )}
              <span className="scan-time">{new Date(scan.startedAt).toLocaleString()}</span>
            </div>
          </div>
          {scan.riskScore && <RiskScoreCard riskScore={scan.riskScore} />}
        </div>
      </div>

      {/* Module pipeline status */}
      <ModulePipeline modules={scan.modules} />

      {/* Tabs */}
      <div className="tabs">
        {tabs.map(t => (
          <button key={t.id} className={`tab ${activeTab === t.id ? "active" : ""}`} onClick={() => setActiveTab(t.id)}>
            {t.label}
          </button>
        ))}
      </div>

      <div className="tab-content">
        {activeTab === "overview" && <OverviewTab scan={scan} />}
        {activeTab === "assets" && <AssetsTab data={scan.modules?.assetDiscovery?.data} />}
        {activeTab === "dns" && <DNSTab data={scan.modules?.dnsAssessment?.data} />}
        {activeTab === "ports" && <PortsTab data={scan.modules?.portScan?.data} />}
        {activeTab === "services" && <ServicesTab data={scan.modules?.serviceFingerprint?.data} />}
        {activeTab === "webtech" && <WebTechTab data={scan.modules?.webTechFingerprint?.data} />}
        {activeTab === "findings" && <FindingsTab findings={scan.findings} />}
        {activeTab === "log" && <LiveLogTab logs={scanLog} />}
      </div>
    </div>
  );
}

// ── Module Pipeline ───────────────────────────────────────────────────────────
function ModulePipeline({ modules }) {
  const MODULES = [
    { key: "assetDiscovery", label: "Asset Discovery" },
    { key: "dnsAssessment", label: "DNS & Email" },
    { key: "portScan", label: "Port Scan" },
    { key: "serviceFingerprint", label: "Services" },
    { key: "webTechFingerprint", label: "Web Tech" },
  ];
  return (
    <div className="module-pipeline">
      {MODULES.map((m, i) => {
        const mod = modules?.[m.key];
        const status = mod?.status || "pending";
        return (
          <div key={m.key} className="pipeline-step">
            <div className={`pipeline-node ${status}`}>
              {status === "running" ? <span className="spinner-sm" /> : status === "complete" ? "✓" : status === "error" ? "✗" : i + 1}
            </div>
            <div className="pipeline-label">{m.label}</div>
            {i < MODULES.length - 1 && <div className={`pipeline-connector ${status === "complete" ? "done" : ""}`} />}
          </div>
        );
      })}
    </div>
  );
}

// ── Overview Tab ──────────────────────────────────────────────────────────────
function OverviewTab({ scan }) {
  const { summary, findings, riskScore } = scan;
  if (!summary && !findings?.length) {
    return <div className="empty-state">Scan in progress — results will appear here.</div>;
  }

  const topFindings = (findings || [])
    .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])
    .slice(0, 5);

  const radarData = riskScore ? [
    { subject: "DNS", A: riskScore.breakdown?.medium || 0 },
    { subject: "Ports", A: riskScore.breakdown?.high || 0 },
    { subject: "Services", A: riskScore.breakdown?.low || 0 },
    { subject: "Web", A: riskScore.breakdown?.critical || 0 },
    { subject: "Assets", A: Math.min(summary?.totalAssets / 10 || 0, 10) },
  ] : [];

  const barData = riskScore?.breakdown ? [
    { name: "Critical", count: riskScore.breakdown.critical, fill: "#e11d48" },
    { name: "High", count: riskScore.breakdown.high, fill: "#ea580c" },
    { name: "Medium", count: riskScore.breakdown.medium, fill: "#d97706" },
    { name: "Low", count: riskScore.breakdown.low, fill: "#16a34a" },
  ] : [];

  return (
    <div className="overview-grid">
      {summary && (
        <div className="card summary-stats">
          <div className="card-header">Scan Summary</div>
          <div className="summary-grid">
            <SummaryItem label="Subdomains" value={summary.totalAssets} />
            <SummaryItem label="Live Hosts" value={summary.liveHosts} />
            <SummaryItem label="Open Ports" value={summary.openPorts} />
            <SummaryItem label="Services" value={summary.exposedServices} />
            <SummaryItem label="Technologies" value={summary.technologies} />
            <SummaryItem label="DNS Issues" value={summary.dnsIssues} accent={summary.dnsIssues > 0} />
          </div>
        </div>
      )}

      {barData.length > 0 && (
        <div className="card">
          <div className="card-header">Finding Distribution</div>
          <ResponsiveContainer width="100%" height={180}>
            <BarChart data={barData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <XAxis dataKey="name" tick={{ fontSize: 12 }} />
              <YAxis tick={{ fontSize: 12 }} />
              <Tooltip />
              <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                {barData.map((entry, i) => <Cell key={i} fill={entry.fill} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {topFindings.length > 0 && (
        <div className="card findings-preview">
          <div className="card-header">Top Findings</div>
          {topFindings.map(f => (
            <div key={f.id} className="finding-row">
              <SeverityBadge severity={f.severity} />
              <div className="finding-text">
                <div className="finding-title">{f.title}</div>
                <div className="finding-module">{f.module}</div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// ── Assets Tab ────────────────────────────────────────────────────────────────
function AssetsTab({ data }) {
  if (!data) return <div className="empty-state">Asset discovery module pending.</div>;
  return (
    <div className="tab-sections">
      <div className="card">
        <div className="card-header">Subdomains ({data.subdomains?.length || 0})</div>
        <div className="scrollable-list">
          {(data.subdomains || []).map(s => (
            <div key={s} className="list-item">
              <span className="list-dot" />
              {s}
            </div>
          ))}
        </div>
      </div>
      <div className="card">
        <div className="card-header">Live Hosts ({data.liveHosts?.length || 0})</div>
        <div className="scrollable-list">
          {(data.liveHosts || []).map((h, i) => (
            <div key={i} className="list-item host-item">
              <span className={`http-status s${Math.floor((h.status||200)/100)}xx`}>{h.status || "200"}</span>
              <a href={h.url} target="_blank" rel="noreferrer">{h.url}</a>
            </div>
          ))}
        </div>
      </div>
      {data.wafDetected?.length > 0 && (
        <div className="card">
          <div className="card-header">WAF / CDN Detected</div>
          {data.wafDetected.map((w, i) => (
            <div key={i} className="list-item"><span className="tag waf">{w.waf}</span> {w.host}</div>
          ))}
          {data.cdnProviders?.map((c, i) => (
            <div key={i} className="list-item"><span className="tag cdn">{c.provider}</span> {c.host}</div>
          ))}
        </div>
      )}
    </div>
  );
}

// ── DNS Tab ───────────────────────────────────────────────────────────────────
function DNSTab({ data }) {
  if (!data) return <div className="empty-state">DNS assessment pending.</div>;
  const checks = [
    { label: "SPF", pass: data.spf?.present, detail: data.spf?.record || "Not configured" },
    { label: "DMARC", pass: data.dmarc?.present, detail: data.dmarc?.policy ? `p=${data.dmarc.policy}` : "Not configured" },
    { label: "DKIM", pass: data.dkim?.configured, detail: data.dkim?.selectors?.map(s => s.selector).join(", ") || "Not found" },
    { label: "DNSSEC", pass: data.dnssec?.enabled, detail: data.dnssec?.enabled ? "Enabled" : "Not enabled" },
    { label: "Zone Transfer", pass: !data.zoneTransfer?.vulnerable, detail: data.zoneTransfer?.vulnerable ? "VULNERABLE" : "Protected" },
  ];

  return (
    <div className="tab-sections">
      <div className="card">
        <div className="card-header">Email Security Checks</div>
        <div className="dns-checks">
          {checks.map(c => (
            <div key={c.label} className="dns-check">
              <span className={`check-icon ${c.pass ? "pass" : "fail"}`}>{c.pass ? "✓" : "✗"}</span>
              <span className="check-label">{c.label}</span>
              <span className="check-detail">{c.detail}</span>
            </div>
          ))}
        </div>
      </div>
      <div className="card">
        <div className="card-header">DNS Records</div>
        {["a", "aaaa", "mx", "txt"].map(type => data.records?.[type]?.length > 0 && (
          <div key={type} className="dns-record-group">
            <div className="record-type">{type.toUpperCase()}</div>
            {data.records[type].map((r, i) => (
              <div key={i} className="record-value">
                {typeof r === "object" ? `${r.priority} ${r.exchange}` : r}
              </div>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Ports Tab ─────────────────────────────────────────────────────────────────
function PortsTab({ data }) {
  if (!data) return <div className="empty-state">Port scan pending.</div>;
  const dangerous = data.exposedDangerousPorts || [];
  const other = (data.openPorts || []).filter(p => !dangerous.find(d => d.port === p.port));

  return (
    <div className="tab-sections">
      {dangerous.length > 0 && (
        <div className="card">
          <div className="card-header danger">⚠ Dangerous Exposures ({dangerous.length})</div>
          <table className="data-table">
            <thead><tr><th>Port</th><th>Service</th><th>Risk</th><th>Severity</th></tr></thead>
            <tbody>
              {dangerous.map(p => (
                <tr key={p.port}>
                  <td><code>{p.port}/{p.protocol}</code></td>
                  <td>{p.service}</td>
                  <td className="reason-cell">{p.reason}</td>
                  <td><SeverityBadge severity={p.severity} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="card">
        <div className="card-header">All Open Ports ({data.openPorts?.length || 0})</div>
        <table className="data-table">
          <thead><tr><th>Port</th><th>Protocol</th><th>Service</th><th>Banner</th></tr></thead>
          <tbody>
            {(data.openPorts || []).map(p => (
              <tr key={p.port}>
                <td><code>{p.port}</code></td>
                <td>{p.protocol}</td>
                <td>{p.service}</td>
                <td className="banner-cell">{p.banner || p.product || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// ── Services Tab ──────────────────────────────────────────────────────────────
function ServicesTab({ data }) {
  if (!data) return <div className="empty-state">Service fingerprinting pending.</div>;
  return (
    <div className="tab-sections">
      <div className="card">
        <div className="card-header">Identified Services</div>
        <table className="data-table">
          <thead><tr><th>Port</th><th>Service</th><th>Product</th><th>Version</th><th>Status</th></tr></thead>
          <tbody>
            {(data.softwareVersions || data.services || []).map((s, i) => (
              <tr key={i}>
                <td><code>{s.port}</code></td>
                <td>{s.service || "—"}</td>
                <td>{s.product || s.serverHeader || "—"}</td>
                <td>{s.version || "—"}</td>
                <td>{s.vulnerable ? <SeverityBadge severity={s.vulnSeverity || "high"} /> : <span className="ok-badge">OK</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {data.services?.find(s => s.headers) && (
        <div className="card">
          <div className="card-header">HTTP Security Headers</div>
          {(() => {
            const svc = data.services.find(s => s.headers);
            const hdrs = svc?.headers || {};
            return Object.entries(hdrs).map(([k, v]) => (
              <div key={k} className="header-row">
                <span className={`header-status ${v ? "present" : "missing"}`}>{v ? "✓" : "✗"}</span>
                <span className="header-name">{k}</span>
                <span className="header-value">{v || "Not set"}</span>
              </div>
            ));
          })()}
        </div>
      )}
    </div>
  );
}

// ── Web Tech Tab ──────────────────────────────────────────────────────────────
function WebTechTab({ data }) {
  if (!data) return <div className="empty-state">Web technology fingerprinting pending.</div>;

  const byCategory = {};
  (data.technologies || []).forEach(t => {
    if (!byCategory[t.category]) byCategory[t.category] = [];
    byCategory[t.category].push(t);
  });

  return (
    <div className="tab-sections">
      <div className="tech-grid">
        {Object.entries(byCategory).map(([cat, techs]) => (
          <div key={cat} className="card tech-category">
            <div className="card-header">{cat}</div>
            {techs.map(t => (
              <div key={t.name} className="tech-item">
                <span className="tech-name">{t.name}</span>
                <span className={`confidence ${t.confidence}`}>{t.confidence}</span>
                {t.evidence && <span className="tech-evidence">{t.evidence.substring(0, 50)}</span>}
              </div>
            ))}
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Findings Tab ──────────────────────────────────────────────────────────────
function FindingsTab({ findings }) {
  const [filter, setFilter] = useState("all");
  const [expanded, setExpanded] = useState(null);

  if (!findings?.length) return <div className="empty-state">No findings yet.</div>;

  const sorted = [...findings].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  const filtered = filter === "all" ? sorted : sorted.filter(f => f.severity === filter);

  return (
    <div>
      <div className="filter-row">
        {["all", "critical", "high", "medium", "low"].map(s => (
          <button key={s} className={`filter-btn ${filter === s ? "active" : ""} ${s}`} onClick={() => setFilter(s)}>
            {s === "all" ? `All (${findings.length})` : `${s} (${findings.filter(f => f.severity === s).length})`}
          </button>
        ))}
      </div>
      <div className="findings-list">
        {filtered.map(f => (
          <div key={f.id} className={`finding-card ${f.severity} ${expanded === f.id ? "expanded" : ""}`}
            onClick={() => setExpanded(expanded === f.id ? null : f.id)}>
            <div className="finding-card-header">
              <SeverityBadge severity={f.severity} />
              <span className="finding-card-title">{f.title}</span>
              <span className="finding-module-tag">{f.module}</span>
              <span className="expand-icon">{expanded === f.id ? "▲" : "▼"}</span>
            </div>
            {expanded === f.id && (
              <div className="finding-card-body">
                <div className="finding-section">
                  <div className="finding-section-label">Description</div>
                  <div>{f.description}</div>
                </div>
                {f.affected && (
                  <div className="finding-section">
                    <div className="finding-section-label">Affected</div>
                    <code>{f.affected}</code>
                  </div>
                )}
                {f.remediation && (
                  <div className="finding-section remediation">
                    <div className="finding-section-label">Remediation</div>
                    <div>{f.remediation}</div>
                  </div>
                )}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Live Log Tab ──────────────────────────────────────────────────────────────
function LiveLogTab({ logs }) {
  const endRef = useRef(null);
  useEffect(() => { endRef.current?.scrollIntoView({ behavior: "smooth" }); }, [logs]);

  return (
    <div className="log-container">
      {logs.length === 0 && <div className="log-empty">Waiting for scan activity...</div>}
      {logs.map((log, i) => (
        <div key={i} className={`log-line ${log.event || ""}`}>
          <span className="log-time">{log.time}</span>
          <span className="log-event">{log.event}</span>
          <span className="log-message">{log.message || log.label || log.error || JSON.stringify(log)}</span>
        </div>
      ))}
      <div ref={endRef} />
    </div>
  );
}

// ── History View ──────────────────────────────────────────────────────────────
function HistoryView({ scans, onSelectScan }) {
  return (
    <div className="view-content">
      <div className="page-header">
        <h1>Scan History</h1>
      </div>
      <div className="card">
        <table className="data-table">
          <thead>
            <tr><th>Domain</th><th>Status</th><th>Risk Score</th><th>Findings</th><th>Duration</th><th>Date</th></tr>
          </thead>
          <tbody>
            {scans.map(s => {
              const duration = s.completedAt
                ? Math.round((new Date(s.completedAt) - new Date(s.startedAt)) / 1000)
                : null;
              return (
                <tr key={s.id} className="table-row" onClick={() => onSelectScan(s.id)}>
                  <td className="domain-cell">{s.domain}</td>
                  <td><span className={`status-pill ${s.status}`}>{s.status}</span></td>
                  <td>{s.riskScore ? <RiskGrade grade={s.riskScore.grade} score={s.riskScore.score} /> : "—"}</td>
                  <td>
                    {s.riskScore?.breakdown && (
                      <span className="findings-count">
                        {Object.entries(s.riskScore.breakdown).map(([sev, count]) =>
                          count > 0 ? <span key={sev} className={`fc ${sev}`}>{count}{sev[0].toUpperCase()}</span> : null
                        )}
                      </span>
                    )}
                  </td>
                  <td>{duration ? `${duration}s` : "—"}</td>
                  <td className="time-cell">{new Date(s.startedAt).toLocaleDateString()}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// ── Reusable Components ───────────────────────────────────────────────────────
function RiskGrade({ grade, score, small }) {
  const color = grade === "A+" || grade === "A" ? "#16a34a" :
    grade === "B" ? "#65a30d" : grade === "C" ? "#d97706" :
    grade === "D" ? "#ea580c" : grade === "E" ? "#dc2626" : "#9f1239";
  return (
    <span className={`risk-grade ${small ? "small" : ""}`} style={{ color, borderColor: color + "30" }}>
      {grade} {score !== undefined && !small ? <span className="grade-score">({score})</span> : null}
    </span>
  );
}

function RiskScoreCard({ riskScore }) {
  return (
    <div className="risk-score-card" style={{ borderColor: riskScore.color + "40" }}>
      <div className="risk-score-num" style={{ color: riskScore.color }}>{riskScore.score}</div>
      <div className="risk-score-label">{riskScore.label}</div>
      <div className="risk-grade-big" style={{ color: riskScore.color }}>{riskScore.grade}</div>
    </div>
  );
}

function StatCard({ label, value, accent }) {
  return (
    <div className={`stat-card ${accent || ""}`}>
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
    </div>
  );
}

function SummaryItem({ label, value, accent }) {
  return (
    <div className={`summary-item ${accent ? "accent" : ""}`}>
      <span className="summary-num">{value}</span>
      <span className="summary-label">{label}</span>
    </div>
  );
}
