"use client";

import { useEffect, useMemo, useState } from "react";

type Chain = "ETH" | "BSC" | "POLY";
type ScoreTier = "high" | "medium" | "low";
type ThreatLevel = "critical" | "warning";

type Audit = {
  id: string;
  chain: Chain;
  name: string;
  address: string;
  score: number;
  findings: number;
};

type Threat = {
  id: string;
  level: ThreatLevel;
  title: string;
  description: string;
  address: string;
  time: string;
  status: "open" | "acknowledged";
};

type DashboardData = {
  metrics: {
    contractsScanned: number;
    vulnerabilitiesFound: number;
    activeThreats: number;
    tvlProtected: number;
    scanDelta: number;
    tvlDelta: number;
  };
  audits: Audit[];
  threats: Threat[];
};

const seedData: DashboardData = {
  metrics: {
    contractsScanned: 2847,
    vulnerabilitiesFound: 342,
    activeThreats: 5,
    tvlProtected: 847,
    scanDelta: 156,
    tvlDelta: 23,
  },
  audits: [
    { id: "a1", chain: "ETH", name: "UniswapV3Pool", address: "0x8ad5...3f2a", score: 92, findings: 2 },
    { id: "a2", chain: "BSC", name: "PancakeRouter", address: "0x10ed...8c41", score: 88, findings: 4 },
    { id: "a3", chain: "POLY", name: "AavePoolV3", address: "0x794a...e621", score: 95, findings: 1 },
    { id: "a4", chain: "ETH", name: "Unknown Token", address: "0xdead...beef", score: 23, findings: 12 },
    { id: "a5", chain: "BSC", name: "YieldFarm", address: "0x5c69...1aa2", score: 67, findings: 6 },
  ],
  threats: [
    {
      id: "t1",
      level: "critical",
      title: "Liquidity Removed: 98%",
      description: "$2.4M liquidity drained from BSC token pool",
      address: "0x7a25...f892",
      time: "2m ago",
      status: "open",
    },
    {
      id: "t2",
      level: "critical",
      title: "Oracle Manipulation Attack",
      description: "$890K profit extracted via price manipulation",
      address: "0x3f8c...2a11",
      time: "18m ago",
      status: "open",
    },
    {
      id: "t3",
      level: "warning",
      title: "Whale Movement Detected",
      description: "Large transfer to known mixer contract",
      address: "0x1f9d...8e44",
      time: "45m ago",
      status: "open",
    },
    {
      id: "t4",
      level: "warning",
      title: "Sandwich Attack",
      description: "User lost $12K to frontrunning bot",
      address: "0xbeef...cafe",
      time: "1h ago",
      status: "open",
    },
  ],
};

const storageKey = "chainguard-data-v1";

const safeId = () => {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) {
    return crypto.randomUUID();
  }
  return `id_${Date.now()}_${Math.random().toString(16).slice(2)}`;
};

const loadData = (): DashboardData => {
  if (typeof window === "undefined") {
    return seedData;
  }
  const stored = window.localStorage.getItem(storageKey);
  if (!stored) {
    return seedData;
  }
  try {
    return JSON.parse(stored) as DashboardData;
  } catch {
    return seedData;
  }
};

const saveData = (data: DashboardData) => {
  if (typeof window === "undefined") {
    return;
  }
  window.localStorage.setItem(storageKey, JSON.stringify(data));
};

const scoreTier = (score: number): ScoreTier => {
  if (score >= 85) return "high";
  if (score >= 60) return "medium";
  return "low";
};

export default function Home() {
  const [data, setData] = useState<DashboardData>(seedData);
  const [isReady, setIsReady] = useState(false);
  const [search, setSearch] = useState("");
  const [showAuditModal, setShowAuditModal] = useState(false);
  const [auditDraft, setAuditDraft] = useState({
    chain: "ETH" as Chain,
    name: "",
    address: "",
  });

  useEffect(() => {
    setData(loadData());
    setIsReady(true);
  }, []);

  useEffect(() => {
    if (isReady) {
      saveData(data);
    }
  }, [data, isReady]);

  const filteredAudits = useMemo(() => {
    const term = search.trim().toLowerCase();
    if (!term) {
      return data.audits;
    }
    return data.audits.filter(
      (audit) =>
        audit.name.toLowerCase().includes(term) ||
        audit.address.toLowerCase().includes(term)
    );
  }, [data.audits, search]);

  const openThreats = data.threats.filter((threat) => threat.status === "open");

  const addAudit = () => {
    if (!auditDraft.name.trim() || !auditDraft.address.trim()) {
      return;
    }
    setData((prev) => ({
      ...prev,
      audits: [
        {
          id: safeId(),
          chain: auditDraft.chain,
          name: auditDraft.name.trim(),
          address: auditDraft.address.trim(),
          score: 80,
          findings: 0,
        },
        ...prev.audits,
      ],
      metrics: {
        ...prev.metrics,
        contractsScanned: prev.metrics.contractsScanned + 1,
      },
    }));
    setAuditDraft({ chain: "ETH", name: "", address: "" });
    setShowAuditModal(false);
  };

  const acknowledgeThreat = (id: string) => {
    setData((prev) => ({
      ...prev,
      threats: prev.threats.map((threat) =>
        threat.id === id ? { ...threat, status: "acknowledged" } : threat
      ),
    }));
  };

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="logo">
          <div className="logo-icon">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              <path d="M9 12l2 2 4-4" />
            </svg>
          </div>
          <span className="logo-text">ChainGuard</span>
        </div>

        <nav className="nav-section">
          <div className="nav-label">Monitor</div>
          <a href="#" className="nav-item active">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <rect x="3" y="3" width="7" height="7" />
              <rect x="14" y="3" width="7" height="7" />
              <rect x="14" y="14" width="7" height="7" />
              <rect x="3" y="14" width="7" height="7" />
            </svg>
            Dashboard
          </a>
          <a href="#" className="nav-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
            </svg>
            Threat Feed
            <span className="nav-badge">{openThreats.length}</span>
          </a>
          <a href="#" className="nav-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M22 12h-4l-3 9L9 3l-3 9H2" />
            </svg>
            Live Monitor
            <span className="chain-badge">
              <span className="chain-dot eth" />
              <span className="chain-dot bsc" />
              <span className="chain-dot poly" />
            </span>
          </a>
        </nav>

        <nav className="nav-section">
          <div className="nav-label">Audit</div>
          <a href="#" className="nav-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
              <polyline points="14 2 14 8 20 8" />
            </svg>
            Contracts
          </a>
          <a href="#" className="nav-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="11" cy="11" r="8" />
              <path d="m21 21-4.35-4.35" />
            </svg>
            Scan Contract
          </a>
          <a href="#" className="nav-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 20h9" />
              <path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z" />
            </svg>
            Findings
          </a>
        </nav>

        <nav className="nav-section">
          <div className="nav-label">Reports</div>
          <a href="#" className="nav-item">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
              <polyline points="7 10 12 15 17 10" />
              <line x1="12" y1="15" x2="12" y2="3" />
            </svg>
            Export Report
          </a>
        </nav>
      </aside>

      <main className="main">
        <header className="header">
          <div>
            <h1>Security Dashboard</h1>
            <p className="header-subtitle">Real-time Web3 threat monitoring across chains</p>
          </div>
          <div className="header-actions">
            <div className="search-wrapper">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <circle cx="11" cy="11" r="8" />
                <path d="m21 21-4.35-4.35" />
              </svg>
              <input
                type="text"
                className="search-input"
                placeholder="Search contract address..."
                value={search}
                onChange={(event) => setSearch(event.target.value)}
              />
            </div>
            <button className="btn btn-primary" onClick={() => setShowAuditModal(true)}>
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <line x1="12" y1="5" x2="12" y2="19" />
                <line x1="5" y1="12" x2="19" y2="12" />
              </svg>
              New Audit
            </button>
          </div>
        </header>

        <div className="stats-row">
          <div className="stat-card">
            <div className="stat-label">Contracts Scanned</div>
            <div className="stat-value">{data.metrics.contractsScanned.toLocaleString()}</div>
            <div className="stat-meta up">↑ {data.metrics.scanDelta} this week</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Vulnerabilities Found</div>
            <div className="stat-value">{data.metrics.vulnerabilitiesFound}</div>
            <div className="stat-meta">18 critical, 89 high</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Active Threats</div>
            <div className="stat-value">{openThreats.length}</div>
            <div className="stat-meta down">↓ 3 vs yesterday</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">TVL Protected</div>
            <div className="stat-value">${data.metrics.tvlProtected}M</div>
            <div className="stat-meta up">↑ ${data.metrics.tvlDelta}M this week</div>
          </div>
        </div>

        <div className="content-grid">
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Recent Audits</h3>
              <a href="#" className="panel-action">
                View all →
              </a>
            </div>
            <div className="contract-list">
              {filteredAudits.length === 0 ? (
                <div className="empty-state">No audits match your search.</div>
              ) : (
                filteredAudits.map((audit) => (
                  <div className="contract-item" key={audit.id}>
                    <div className={`contract-chain ${audit.chain.toLowerCase()}`}>
                      {audit.chain}
                    </div>
                    <div className="contract-info">
                      <h4>{audit.name}</h4>
                      <p>{audit.address}</p>
                    </div>
                    <span className={`score-badge ${scoreTier(audit.score)}`}>
                      {audit.score}
                    </span>
                    <div className="finding-count">
                      <strong>{audit.findings}</strong> findings
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Threat Feed</h3>
              <div className="live-indicator">
                <span className="live-dot" />
                Live
              </div>
            </div>
            <div className="threat-feed">
              {openThreats.length === 0 ? (
                <div className="empty-state">No active threat signals.</div>
              ) : (
                openThreats.map((threat) => (
                  <div className="threat-item" key={threat.id}>
                    <div className="threat-header">
                      <span className={`threat-type ${threat.level}`}>
                        {threat.level === "critical" ? "Critical" : "Suspicious"}
                      </span>
                      <span className="threat-time">{threat.time}</span>
                    </div>
                    <div className="threat-content">
                      <h4>{threat.title}</h4>
                      <p>{threat.description}</p>
                      <span className="threat-address">{threat.address}</span>
                      <div className="threat-actions">
                        <button onClick={() => acknowledgeThreat(threat.id)}>
                          Acknowledge
                        </button>
                        <button>Watchlist</button>
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </main>

      {showAuditModal && (
        <div className="modal-backdrop" onClick={() => setShowAuditModal(false)}>
          <div className="modal" onClick={(event) => event.stopPropagation()}>
            <h3>Start New Audit</h3>
            <div className="form-grid">
              <div className="form-field">
                <label htmlFor="auditName">Project name</label>
                <input
                  id="auditName"
                  placeholder="Protocol name"
                  value={auditDraft.name}
                  onChange={(event) =>
                    setAuditDraft((prev) => ({ ...prev, name: event.target.value }))
                  }
                />
              </div>
              <div className="form-field">
                <label htmlFor="auditAddress">Contract address</label>
                <input
                  id="auditAddress"
                  placeholder="0x..."
                  value={auditDraft.address}
                  onChange={(event) =>
                    setAuditDraft((prev) => ({ ...prev, address: event.target.value }))
                  }
                />
              </div>
              <div className="form-field">
                <label htmlFor="auditChain">Chain</label>
                <select
                  id="auditChain"
                  value={auditDraft.chain}
                  onChange={(event) =>
                    setAuditDraft((prev) => ({ ...prev, chain: event.target.value as Chain }))
                  }
                >
                  <option value="ETH">Ethereum</option>
                  <option value="BSC">BSC</option>
                  <option value="POLY">Polygon</option>
                </select>
              </div>
            </div>
            <div className="modal-actions">
              <button className="btn btn-secondary" onClick={() => setShowAuditModal(false)}>
                Cancel
              </button>
              <button className="btn btn-primary" onClick={addAudit}>
                Create audit
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
