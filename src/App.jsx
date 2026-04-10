import { useState } from "react";
import "./App.css";
import { analyzeUrl } from "./utils/analyzer";
import { PieChart, Pie, Cell, ResponsiveContainer, Legend, Tooltip } from 'recharts';

const API = "http://localhost:4000";

export default function App() {
  const [url, setUrl]           = useState("");
  const [batchInput, setBatch]  = useState("");
  const [error, setError]       = useState("");
  const [loading, setLoading]   = useState(false);
  const [batchLoading, setBL]   = useState(false);
  const [result, setResult]     = useState(null);
  const [history, setHistory]   = useState([]);
  const [tab, setTab]           = useState("single"); // "single" | "batch"
  const [batchResults, setBR]   = useState([]);

  const safeCount = history.filter(h => h.status === 'Safe').length;
  const suspiciousCount = history.filter(h => h.status === 'Suspicious').length;
  const maliciousCount = history.filter(h => h.status === 'Malicious').length;

  const chartData = [
    { name: 'Safe', value: safeCount, color: '#2ecc71' },
    { name: 'Suspicious', value: suspiciousCount, color: '#e8a838' },
    { name: 'Malicious', value: maliciousCount, color: '#e24b4a' }
  ];

  const normalizedConfidence = result ? Math.min(100, Math.max(0, result.confidence || 0)) : 0;

  const currentChartData = result
    ? result.status === 'Safe'
      ? [
          { name: 'Safe', value: 100, color: '#2ecc71' }
        ]
      : result.status === 'Suspicious'
      ? [
          { name: 'Suspicious', value: normalizedConfidence, color: '#e8a838' },
          { name: 'Safe', value: 100 - normalizedConfidence, color: '#2ecc71' }
        ]
      : [
          { name: 'Malicious', value: normalizedConfidence, color: '#e24b4a' },
          { name: 'Safe', value: 100 - normalizedConfidence, color: '#2ecc71' }
        ]
    : chartData;

  const activeChartData = currentChartData.filter((entry) => entry.value > 0);
  const renderLabel = ({ name, percent, value }) =>
    value > 0 ? `${name} ${(percent * 100).toFixed(0)}%` : null;

  const statusClass = (s) =>
    s === "Safe" ? "safe" : s === "Suspicious" ? "sus" : "mal";

  const runLocalScan = (input) => {
    try {
      return { ok: true, result: analyzeUrl(input) };
    } catch {
      return { ok: false, error: "Invalid URL. Enter a website like google.com or https://google.com" };
    }
  };

  const runServerScan = async (input) => {
    const res = await fetch(`${API}/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: input }),
    });

    const data = await res.json();
    if (!res.ok || data.error) {
      throw new Error(data.error || "Server analysis failed");
    }

    return data;
  };

  const runServerBatch = async (urls) => {
    const res = await fetch(`${API}/analyze-batch`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ urls }),
    });

    const data = await res.json();
    if (!res.ok || data.error) {
      throw new Error(data.error || "Batch analysis failed");
    }

    return data;
  };

  // ── Single scan ──
  const handleScan = async () => {
    if (!url.trim()) { setError("Please enter a URL."); return; }

    const scanned = runLocalScan(url);
    if (!scanned.ok) { setError(scanned.error); return; }

    setError("");
    setLoading(true);
    setResult(null);

    try {
      let analysis;

      try {
        analysis = await runServerScan(url);
      } catch {
        const fallback = scanned.result;
        analysis = {
          ...fallback,
          explanation: `${fallback.explanation} Server probe was unavailable, so this result uses local heuristics only.`,
          signals: [
            ...fallback.signals,
            { level: "amber", name: "Server probe unavailable", desc: "DNS and live-site checks could not be reached, so only local URL heuristics were used.", category: "general", weight: 0 },
          ],
          detail: fallback.detail
            ? { ...fallback.detail, summary: `${fallback.detail.summary} Server probe was unavailable.` }
            : { summary: fallback.explanation, findings: [], verdict: "Server probe unavailable — result uses local heuristics only." },
        };
      }

      const r = {
        ...analysis,
        time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
      };
      setResult(r);
      setHistory((prev) => [r, ...prev]);
    } catch {
      setError("Analysis failed.");
    } finally {
      setLoading(false);
    }
  };

  // ── Batch scan ──
  const handleBatch = async () => {
    const lines = batchInput
      .split("\n")
      .map((u) => u.trim())
      .filter((u) => u.length > 0);

    if (lines.length === 0) { setError("Enter at least one URL."); return; }
    if (lines.length > 10)  { setError("Max 10 URLs at once."); return; }

    const invalid = lines.find((line) => !runLocalScan(line).ok);
    if (invalid) {
      setError(`Invalid URL in batch: ${invalid}`);
      return;
    }

    setError("");
    setBL(true);
    setBR([]);

    try {
      let data;

      try {
        data = await runServerBatch(lines);
      } catch {
        data = lines.map((line) => {
          const a = analyzeUrl(line);
          return {
            ...a,
            explanation: `${a.explanation} Server probe was unavailable.`,
            signals: [
              ...a.signals,
              { level: "amber", name: "Server probe unavailable", desc: "DNS and live-site checks could not be reached.", category: "general", weight: 0 },
            ],
            detail: a.detail
              ? { ...a.detail, summary: `${a.detail.summary} Server probe was unavailable.` }
              : { summary: a.explanation, findings: [], verdict: "Server probe unavailable." },
            time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
          };
        });
      }

      setBR(data);
      setHistory((prev) => [...data, ...prev]);
    } catch {
      setError("Batch analysis failed.");
    } finally {
      setBL(false);
    }
  };

  // ── Export history as JSON ──
  const exportResults = () => {
    const blob = new Blob([JSON.stringify(history, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "threatscan-report.json";
    a.click();
  };

  const clearHistory = () => {
    if (window.confirm("Are you sure you want to delete all scan history?")) {
      setHistory([]);
      setBR([]);
      setResult(null);
    }
  };

  return (
    <div className="app">

      {/* ── Topbar ── */}
      <div className="topbar">
        <div className="topbar-logo">
          <svg width="20" height="20" viewBox="0 0 20 20" fill="none">
            <path d="M10 2L3 5.5V10c0 4 3.2 7.3 7 8 3.8-.7 7-4 7-8V5.5L10 2z"
              stroke="#00ff95" strokeWidth="1.4" strokeLinejoin="round"/>
            <path d="M7 10l2.2 2.2L13 8" stroke="#00eeff"
              strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round"/>
          </svg>
        </div>
        <div>
          <div className="topbar-name">THREATSCAN</div>
          <div className="topbar-sub">AI-POWERED URL THREAT ANALYSIS</div>
        </div>
        <div className="topbar-status">
          <div className="status-dot" />
          <span className="status-label">SYSTEM ACTIVE</span>
        </div>
      </div>

      <div className={`app-body ${loading || batchLoading ? 'scanning' : ''}`}>

        {/* ── Stat cards ── */}
        <div className="stats-row">
          <div className="stat-card">
            <div className="stat-label">TOTAL SCANNED</div>
            <div className="stat-value">{history.length}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">THREATS FOUND</div>
            <div className="stat-value red">
              {history.filter((h) => h.status === "Malicious").length}
            </div>
          </div>
          <div className="stat-card">
            <div className="stat-label">SAFE URLS</div>
            <div className="stat-value green">
              {history.filter((h) => h.status === "Safe").length}
            </div>
          </div>
        </div>

        {/* ── Tab switcher ── */}
        <div className="tab-row">
          <button
            className={`tab-btn ${tab === "single" ? "active" : ""}`}
            onClick={() => { setTab("single"); setError(""); }}
          >
            [ SINGLE SCAN ]
          </button>
          <button
            className={`tab-btn ${tab === "batch" ? "active" : ""}`}
            onClick={() => { setTab("batch"); setError(""); }}
          >
            [ BATCH SCAN ]
          </button>
        </div>

        {/* ── Single scan panel ── */}
        {tab === "single" && (
          <div className="section-card">
            <div className="section-header">
              <span className="section-title">// SCAN TARGET URL</span>
            </div>
            <div className="section-body">
              <div className="input-row">
                <input
                  className="url-input"
                  type="text"
                  placeholder="google.com or https://example.com"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && handleScan()}
                />
                <button className="scan-btn" onClick={handleScan} disabled={loading}>
                  {loading ? "[ SCANNING... ]" : "[ ANALYZE ]"}
                </button>
              </div>
              {error && <p className="input-error">&gt; ERROR: {error}</p>}
            </div>
          </div>
        )}

        {/* ── Batch scan panel ── */}
        {tab === "batch" && (
          <div className="section-card">
            <div className="section-header">
              <span className="section-title">// BATCH SCAN — MAX 10 URLS</span>
            </div>
            <div className="section-body">
              <textarea
                className="batch-input"
                placeholder={"google.com\npaypal-login-alert.com\nhttp://secure.verify-account.tk"}
                value={batchInput}
                onChange={(e) => setBatch(e.target.value)}
                rows={5}
              />
              <button
                className="scan-btn"
                style={{ width: "100%", marginTop: 10 }}
                onClick={handleBatch}
                disabled={batchLoading}
              >
                {batchLoading ? "[ ANALYZING ALL... ]" : "[ RUN BATCH SCAN ]"}
              </button>
              {error && <p className="input-error">&gt; ERROR: {error}</p>}
            </div>
          </div>
        )}

        {/* ── Threat Distribution Chart ── */}
        {(result || history.length > 0) && (
          <div className="chart-section">
            <div className="section-card">
              <div className="section-header">
                <span className="section-title">// THREAT DISTRIBUTION</span>
              </div>
              <div className="chart-container">
                <ResponsiveContainer width="100%" height={300}>
                  <PieChart>
                    <Pie
                      data={activeChartData}
                      cx="50%"
                      cy="50%"
                      labelLine={false}
                      label={renderLabel}
                      outerRadius={80}
                      fill="#8884d8"
                      dataKey="value"
                      animationBegin={0}
                      animationDuration={1000}
                    >
                      {activeChartData.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip />
                    <Legend />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        )}

        {/* ── Loading bar ── */}
        {(loading || batchLoading) && (
          <div className="loading-bar">
            <div className="loading-bar-fill" />
          </div>
        )}

        {/* ── Single result ── */}
        {result && !loading && tab === "single" && (
          <div className="result-section">
            <div className="section-card">
            <div className={`result-topbar ${statusClass(result.status)}`}>
              <span className={`status-badge badge-${statusClass(result.status)}`}>
                {result.status.toUpperCase()}
              </span>
              <span className="threat-type-pill">{result.type.toUpperCase()}</span>
              <div className="confidence-display">
                <div className={`conf-number ${statusClass(result.status)}`}>
                  {result.confidence}%
                </div>
                <div className="conf-label">CONFIDENCE</div>
              </div>
            </div>
            <div className="result-body">
              <div className="url-mono">{result.url}</div>
              <div className="threat-bar-label">
                <span>THREAT LEVEL</span>
                <span>{result.confidence} / 100</span>
              </div>
              <div className="threat-bar-track">
                <div
                  className={`threat-bar-fill fill-${statusClass(result.status)}`}
                  style={{ width: result.confidence + "%" }}
                />
              </div>
              <div className="signals-grid">
                {result.signals.map((s, i) => (
                  <div className="signal-item" key={i} style={{ animationDelay: `${i * 0.1}s` }}>
                    <div className={`signal-dot dot-${s.level}`} />
                    <div>
                      <div className="signal-name">{s.name.toUpperCase()}</div>
                      <div className="signal-desc">{s.desc}</div>
                    </div>
                  </div>
                ))}
              </div>
              {/* ── Detailed analysis panel ── */}
              {result.detail && (
                <div className={`explanation-box ${statusClass(result.status)}`}>
                  <div className={`exp-label ${statusClass(result.status)}`}>
                    // HEURISTIC ANALYSIS OUTPUT
                  </div>
                  <div className="exp-text exp-summary">{result.detail.summary}</div>

                  {result.detail.findings && result.detail.findings.length > 0 && (
                    <div className="detail-findings">
                      {result.detail.findings.map((group, gi) => (
                        <div className="finding-group" key={gi}>
                          <div className="finding-category">{group.category}</div>
                          {group.signals.map((sig, si) => (
                            <div className="finding-item" key={si}>
                              <div className="finding-name">{sig.name}</div>
                              <div className="finding-desc">{sig.desc}</div>
                            </div>
                          ))}
                        </div>
                      ))}
                    </div>
                  )}

                  {result.detail.verdict && (
                    <div className={`verdict-box verdict-${statusClass(result.status)}`}>
                      <span className="verdict-label">// RECOMMENDATION</span>
                      <div className="verdict-text">{result.detail.verdict}</div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
          </div>
        )}

        {/* ── Batch results ── */}
        {batchResults.length > 0 && !batchLoading && tab === "batch" && (
          <div className="section-card">
            <div className="section-header">
              <span className="section-title">// BATCH RESULTS</span>
              <span className="hist-count">{batchResults.length} URLS SCANNED</span>
            </div>
            <div className="table-container">
              <table>
                <thead>
                  <tr>
                    <th>TARGET URL</th>
                    <th>STATUS</th>
                    <th>TYPE</th>
                    <th>CONF</th>
                  </tr>
                </thead>
                <tbody>
                  {batchResults.map((r, i) => (
                    <tr key={i}>
                      <td className="td-url">{r.url}</td>
                      <td>
                        <span className={`pill pill-${statusClass(r.status)}`}>
                          {r.status.toUpperCase()}
                        </span>
                      </td>
                      <td className="td-time">{r.type}</td>
                      <td className="td-conf">{r.confidence}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* ── History ── */}
        {history.length > 0 && (
          <div className="section-card">
            <div className="section-header">
              <span className="section-title">// SCAN HISTORY</span>
              <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
                <span className="hist-count">{history.length} ENTRIES</span>
                <button className="export-btn" onClick={clearHistory} style={{ borderColor: "#ff4444", color: "#ff4444" }}>
                  [ DELETE ]
                </button>
                <button className="export-btn" onClick={exportResults}>
                  [ EXPORT ]
                </button>
              </div>
            </div>
            <div className="table-container">
              <table>
                <thead>
                  <tr>
                    <th>TARGET URL</th>
                    <th>STATUS</th>
                    <th>CONF</th>
                    <th>TIME</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((h, i) => (
                    <tr key={i}>
                      <td className="td-url">{h.url}</td>
                      <td>
                        <span className={`pill pill-${statusClass(h.status)}`}>
                          {h.status.toUpperCase()}
                        </span>
                      </td>
                      <td className="td-conf">{h.confidence}%</td>
                      <td className="td-time">{h.time}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

      </div>
    </div>
  );
}
