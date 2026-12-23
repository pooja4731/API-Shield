import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  ADMIN_ONLY_PAGES,
  PAGE_ROUTES,
  canAccessPage,
  getPageViewState,
  resolvePage,
  runConfirmedAction,
} from './dashboardModel.mjs';
import {
  buildGatewayRequest,
  getEventAction,
  getRequestOutcome,
  getThreatCategory,
} from './requestTester.mjs';
import './styles.css';

// ══════════════════════════════════════════════════════════════════════════════
// INLINE SVG ICONS — no CDN icon font; always render regardless of network
// ══════════════════════════════════════════════════════════════════════════════

const IconShield = () => (
  <svg viewBox="0 0 24 24" fill="currentColor" width="18" height="18" aria-hidden="true">
    <path d="M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4Z"/>
  </svg>
);

const IconLogout = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"
       strokeLinecap="round" strokeLinejoin="round" width="16" height="16" aria-hidden="true">
    <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/>
    <polyline points="16 17 21 12 16 7"/>
    <line x1="21" y1="12" x2="9" y2="12"/>
  </svg>
);

const IconAlert = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"
       strokeLinecap="round" strokeLinejoin="round" width="18" height="18" aria-hidden="true">
    <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z"/>
    <line x1="12" y1="9" x2="12" y2="13"/>
    <line x1="12" y1="17" x2="12.01" y2="17"/>
  </svg>
);

// ══════════════════════════════════════════════════════════════════════════════
// HELPERS
// ══════════════════════════════════════════════════════════════════════════════

/** Build optional API-key/JWT headers; dashboard sessions use the HttpOnly cookie. */
function makeHeaders(key, token) {
  const h = { Accept: 'application/json' };
  if (key)   h['x-api-key']     = key;
  if (token) h['Authorization'] = `Bearer ${token}`;
  return h;
}

/** Safely coerce a value to string — React's JSX escapes by default.
 *  This guard only prevents null/undefined from rendering as "null". */
const str = (v) => (v == null ? '' : String(v));

async function getDashboardData(url, headers, includeMeta = false) {
  const response = await fetch(url, {
    headers,
    credentials: 'same-origin',
  });
  const body = await response.json().catch(() => null);
  if (!response.ok || body?.success === false) {
    const message = body?.message || body?.error?.message || `Request failed (${response.status}).`;
    throw new Error(message);
  }
  if (body && Object.hasOwn(body, 'data')) {
    return includeMeta ? { data: body.data, meta: body.meta } : body.data;
  }
  return body;
}

function ConfirmDialog({ action, onCancel, onConfirm }) {
  if (!action) return null;
  return (
    <div className="ap-modal-backdrop" role="presentation">
      <section className="ap-confirm-modal" role="alertdialog" aria-modal="true" aria-labelledby="confirm-title">
        <h2 id="confirm-title">{action.title}</h2>
        <p>{action.message}</p>
        <div className="ap-confirm-actions">
          <button type="button" className="ap-retry" onClick={onCancel}>Cancel</button>
          <button type="button" className="ap-confirm-danger" onClick={onConfirm}>{action.confirmLabel}</button>
        </div>
      </section>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════════════════════
// STATUS CONFIG
// ══════════════════════════════════════════════════════════════════════════════

const STATUS_CFG = {
  connecting:   { dot: 'var(--throttle)', label: 'Connecting' },
  live:         { dot: 'var(--allow)', label: 'Live' },
  disconnected: { dot: 'var(--block)', label: 'Disconnected' },
};

// ══════════════════════════════════════════════════════════════════════════════
// SVG MINI-CHART  — derived from /shield/api/events, no external chart library
// Buckets the last 12 one-minute windows; counts ALLOW vs BLOCK+THROTTLE.
// ══════════════════════════════════════════════════════════════════════════════

function MiniChart({ events }) {
  const W = 580, H = 150, PL = 28, PR = 8, PT = 8, PB = 24;
  const now = Date.now();

  const buckets = Array.from({ length: 12 }, (_, i) => {
    const end = now - (11 - i) * 60_000;
    return {
      label: new Date(end).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      end,
      allowed: 0,
      blocked: 0,
    };
  });

  for (const e of events) {
    const t = Date.parse(e.timestamp);
    for (let i = 0; i < buckets.length; i++) {
      const start = buckets[i].end - 60_000;
      if (t >= start && t < buckets[i].end) {
        const act = str(e.action).toUpperCase();
        if (act === 'ALLOW')                        buckets[i].allowed++;
        else if (act === 'BLOCK' || act === 'THROTTLE') buckets[i].blocked++;
        break;
      }
    }
  }

  const max = Math.max(...buckets.flatMap(b => [b.allowed, b.blocked]), 1);
  const xOf  = (i) => PL + (i / (buckets.length - 1)) * (W - PL - PR);
  const yOf  = (v) => PT + (1 - v / max) * (H - PT - PB);
  const pts  = (key) => buckets.map((b, i) => `${xOf(i)},${yOf(b[key])}`).join(' ');
  const area = (key) => `${xOf(0)},${H - PB} ${pts(key)} ${xOf(11)},${H - PB}`;

  return (
    <svg viewBox={`0 0 ${W} ${H}`} width="100%" height={H}
         role="img" aria-label="Requests per minute — last 12 one-minute windows">
      <defs>
        <linearGradient id="gA" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%"   stopColor="var(--allow)" stopOpacity=".18"/>
          <stop offset="100%" stopColor="var(--allow)" stopOpacity=".02"/>
        </linearGradient>
        <linearGradient id="gB" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%"   stopColor="var(--block)" stopOpacity=".14"/>
          <stop offset="100%" stopColor="var(--block)" stopOpacity=".02"/>
        </linearGradient>
      </defs>

      {/* Y-axis grid lines */}
      {[0.25, 0.5, 0.75, 1].map(f => (
        <line key={f}
              x1={PL} y1={yOf(max * f)} x2={W - PR} y2={yOf(max * f)}
              stroke="var(--border)" strokeWidth="0.5" strokeDasharray="4 2"/>
      ))}

      {/* Area fills */}
      <polygon points={area('allowed')} fill="url(#gA)"/>
      <polygon points={area('blocked')} fill="url(#gB)"/>

      {/* Lines */}
      <polyline points={pts('allowed')} fill="none" stroke="var(--allow)" strokeWidth="2"/>
      <polyline points={pts('blocked')} fill="none" stroke="var(--block)" strokeWidth="2"
                strokeDasharray="5 4"/>

      {/* X-axis labels — every 3rd bucket to avoid overlap */}
      {buckets.map((b, i) => i % 3 === 0 && (
        <text key={i} x={xOf(i)} y={H - 4}
              textAnchor="middle" fontSize="10" fill="var(--muted)">{b.label}</text>
      ))}
    </svg>
  );
}

// ══════════════════════════════════════════════════════════════════════════════
// SHIELD ILLUSTRATION  (login page — extracted from UI_HTML reference)
// ══════════════════════════════════════════════════════════════════════════════

const ShieldArt = () => (
  <svg width="190" height="170" viewBox="0 0 190 170" style={{ marginTop: 14 }}
       role="img" aria-label="Shield with padlock and API key">
    <path d="M95 8 L158 26 V84 C158 120 130 146 95 160 C60 146 32 120 32 84 V26 Z"
          fill="var(--primary-soft)" stroke="var(--primary)" strokeWidth="2"/>
    <path d="M95 8 V160 C60 146 32 120 32 84 V26 Z" fill="var(--surface)"/>
    <g stroke="var(--primary)" strokeWidth="2" strokeLinecap="round">
      <line x1="46" y1="50" x2="74" y2="50"/>
      <line x1="46" y1="58" x2="68" y2="58"/>
      <line x1="46" y1="66" x2="72" y2="66"/>
      <line x1="112" y1="112" x2="142" y2="112"/>
      <line x1="112" y1="120" x2="136" y2="120"/>
    </g>
    <path d="M80 78 V68 A15 15 0 0 1 110 68 V78"
          fill="none" stroke="var(--primary)" strokeWidth="6" strokeLinecap="round"/>
    <rect x="72" y="76" width="46" height="38" rx="8" fill="var(--primary)"/>
    <circle cx="95" cy="91" r="5" fill="var(--surface)"/>
    <rect x="93" y="93" width="4" height="12" rx="2" fill="var(--surface)"/>
    <rect x="124" y="54" width="44" height="22" rx="4" fill="var(--allow-bg)"
          stroke="var(--primary)" strokeWidth="1.5"/>
    <text x="146" y="69" textAnchor="middle" fontSize="11"
          fontFamily="JetBrains Mono, monospace" fill="var(--text)">API {'{}'}</text>
    <circle cx="146" cy="95" r="5" fill="var(--primary)"/>
    <rect x="144" y="98" width="4" height="16" rx="2" fill="var(--primary)"/>
    <circle cx="28" cy="112" r="4" fill="var(--primary)"/>
    <circle cx="52" cy="140" r="4" fill="var(--primary)"/>
    <circle cx="52" cy="112" r="3" fill="var(--primary)"/>
    <g stroke="var(--primary)" strokeWidth="1.5">
      <line x1="28" y1="112" x2="52" y2="112"/>
      <line x1="52" y1="112" x2="52" y2="140"/>
      <line x1="28" y1="112" x2="52" y2="140"/>
    </g>
  </svg>
);


// ══════════════════════════════════════════════════════════════════════════════
// Route-backed dashboard navigation.
// ══════════════════════════════════════════════════════════════════════════════

const TABS = [
  { id: 'overview', label: 'Overview', enabled: true, group: 'MONITOR' },
  { id: 'live', label: 'Live Traffic', enabled: true, group: 'MONITOR' },
  { id: 'threats', label: 'Threats', enabled: true, group: 'MONITOR' },
  { id: 'rules', label: 'Rules', enabled: true, group: 'PROTECT' },
  { id: 'limits', label: 'Policies and Limits', enabled: true, group: 'PROTECT' },
  { id: 'iplists', label: 'IP Lists', enabled: true, group: 'PROTECT' },
  { id: 'services', label: 'Services', enabled: true, group: 'MANAGE' },
  { id: 'users', label: 'Team', enabled: true, group: 'MANAGE' },
  { id: 'audit', label: 'Audit Log', enabled: true, group: 'MANAGE' },
  { id: 'scans', label: 'API Scans', enabled: true, group: 'MANAGE' },
  { id: 'requestTester', label: 'API Request Tester', enabled: true, group: 'MANAGE' },
  { id: 'admin', label: 'Admin Panel', enabled: true, group: 'MANAGE' },
];

// ══════════════════════════════════════════════════════════════════════════════
// SHARED HEADER + TAB ROW
// ══════════════════════════════════════════════════════════════════════════════

function AppHeader({
  status,
  activeTab,
  onTab,
  liveEnabled,
  onLiveChange,
  alertCount,
  search,
  onSearch,
  eventFilter,
  onEventFilterChange,
  onMenu,
  role,
}) {
  const cfg = STATUS_CFG[status] || STATUS_CFG.connecting;
  return (
    <header className="top">
      <button type="button" className="menu-toggle" onClick={onMenu} aria-label="Open navigation">☰</button>
      <div className="brand"><i/>API Shield</div>
      <input
        className="search"
        type="search"
        placeholder="Search IP, path, request ID"
        aria-label="Search IP, path, or request ID"
        value={search}
        onChange={(event) => onSearch(event.target.value)}
      />
      <div className="ctl">
        {['admin', 'owner'].includes(role) && <button
          type="button"
          aria-label="All Services"
          className={`header-nav${activeTab === 'services' ? ' is-active' : ''}`}
          aria-current={activeTab === 'services' ? 'page' : undefined}
          onClick={() => onTab('services')}
        >All Services</button>}
        <select
          aria-label="Available Events"
          className={activeTab === 'live' || eventFilter !== 'all' ? 'is-active' : ''}
          value={eventFilter}
          onClick={() => onTab('live')}
          onChange={(event) => onEventFilterChange(event.target.value)}
        >
          <option value="all">Available Events</option>
          <option value="block">Blocked Events</option>
          <option value="throttle">Throttled Events</option>
          <option value="allow">Allowed Events</option>
        </select>
        <button
          type="button"
          className={`live${liveEnabled ? ' is-on' : ' is-off'}`}
          aria-pressed={liveEnabled}
          aria-label={`Live updates ${liveEnabled ? 'on' : 'off'}`}
          title={`Gateway connection: ${cfg.label}`}
          onClick={() => onLiveChange(!liveEnabled)}
        >Live <small>{liveEnabled ? 'ON' : 'OFF'}</small></button>
        <button
          type="button"
          className={activeTab === 'threats' ? 'is-active' : ''}
          aria-label={`Alerts, ${alertCount} total`}
          aria-current={activeTab === 'threats' ? 'page' : undefined}
          onClick={() => onTab('threats')}
        >
          Alerts <span className="tag" style={{ background: 'var(--block-bg)', color: 'var(--block)' }}>{alertCount}</span>
        </button>
        {['admin', 'owner'].includes(role) && <button
          type="button"
          className={activeTab === 'admin' ? 'is-active' : ''}
          aria-label="Admin Panel"
          aria-current={activeTab === 'admin' ? 'page' : undefined}
          onClick={() => onTab('admin')}
        >Admin</button>}
      </div>
    </header>
  );
}

function SidebarNav({ activeTab, onTab, onLogout, role, open, onClose }) {
  const visibleTabs = TABS.filter((tab) => !ADMIN_ONLY_PAGES.has(tab.id) || ['admin', 'owner'].includes(role));
  return (
    <>
      {open && <button type="button" className="side-backdrop" onClick={onClose} aria-label="Close navigation"/>}
      <nav className={`side${open ? ' is-open' : ''}`} aria-label="Main">
      {['MONITOR', 'PROTECT', 'MANAGE'].map((group) => (
        <div key={group}>
          <h4>{group}</h4>
          {visibleTabs.filter((tab) => tab.group === group).map((tab) => (
            <a
              key={tab.id}
              href={PAGE_ROUTES[tab.id]}
              className={activeTab === tab.id ? 'on' : ''}
              aria-current={activeTab === tab.id ? 'page' : undefined}
              onClick={(event) => {
                event.preventDefault();
                onTab(tab.id);
              }}
            >
              {tab.label}
            </a>
          ))}
        </div>
      ))}
      <button type="button" className="lo" onClick={onLogout}>Sign out</button>
      </nav>
    </>
  );
}

// ══════════════════════════════════════════════════════════════════════════════
// OVERVIEW TAB
// KPI cards + chart + blocked IPs + rules triggered.
// Rules use recent events; blocked IP counts come from the dashboard metrics API.
// ══════════════════════════════════════════════════════════════════════════════

function OverviewTab({ metrics, events, loading, error, onRetry }) {
  const ruleCounts = useMemo(() => {
    const map = new Map();
    for (const e of events) {
      const r = str(e.ruleId);
      if (r) map.set(r, (map.get(r) || 0) + 1);
    }
    return [...map.entries()]
      .map(([rule, count]) => ({ rule, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);
  }, [events]);

  const maxRuleHits = useMemo(
    () => Math.max(...ruleCounts.map(r => r.count), 1),
    [ruleCounts]
  );

  if (loading && !metrics) {
    return <div className="ap-skeleton" aria-label="Loading overview" role="status">{[1, 2, 3, 4].map((row) => <i key={row}/>)}</div>;
  }
  if (error && !metrics) {
    return <div className="ap-error-state" role="alert"><p>{error}</p><button type="button" className="ap-retry" onClick={onRetry}>Retry</button></div>;
  }

  const fmt = (v) => {
    const value = Number(v);
    return v == null || !Number.isFinite(value) ? '—' : value.toLocaleString();
  };
  const latency = Number(metrics?.avgLatencyMs);

  return (
    <div className="overview-layout">
      <div className="kpis">
        <div className="card kpi"><small>Requests</small><b>{fmt(metrics?.total)}</b></div>
        <div className="card kpi"><small>Allowed</small><b>{fmt(metrics?.allowed)}</b></div>
        <div className="card kpi"><small>Blocked</small><b>{fmt(metrics?.blocked)}</b></div>
        <div className="card kpi"><small>Throttled</small><b>{fmt(metrics?.throttled)}</b></div>
        <div className="card kpi"><small>Latency</small><b>
          {Number(metrics?.total) === 0 || !Number.isFinite(latency) ? '—' : `${Math.round(latency)} ms`}
        </b></div>
      </div>

      <div className="g1">
        <div className="card">
          <h3>Traffic over time</h3>
          {events.length === 0 ? <p className="ap-empty">No traffic events received yet.</p> : <MiniChart events={events}/>}
        </div>
        <div className="card">
          <h3>Action split</h3>
          {(() => {
            const allowed = Number(metrics?.allowed) || 0;
            const blocked = Number(metrics?.blocked) || 0;
            const throttled = Number(metrics?.throttled) || 0;
            const total = allowed + blocked + throttled;
            const pct = (value) => total ? (value / total * 100).toFixed(1) : '0.0';
            return (
              <div className="donutw">
                <div
                  className="ap-donut"
                  style={{ '--allowed': pct(allowed), '--blocked': pct(blocked), '--throttled': pct(throttled) }}
                  aria-label={`Allowed ${pct(allowed)}%, blocked ${pct(blocked)}%, throttled ${pct(throttled)}%`}
                />
                <div className="lg">
                  <div><i style={{ background: 'var(--allow)' }}/>Allowed {pct(allowed)}%</div>
                  <div><i style={{ background: 'var(--block)' }}/>Blocked {pct(blocked)}%</div>
                  <div><i style={{ background: 'var(--throttle)' }}/>Throttled {pct(throttled)}%</div>
                </div>
              </div>
            );
          })()}
        </div>
      </div>

      <div className="g2">
        <div className="card">
          <h3>Top attack types</h3>
          {ruleCounts.length === 0 ? <p className="ap-empty">No attack rules triggered in recent events.</p> :
            ruleCounts.map((rule) => (
              <div className="bar" key={rule.rule}>
                <span>{rule.rule.replace(/_/g, ' ')}</span>
                <div><i style={{ width: `${Math.round(rule.count / maxRuleHits * 100)}%` }}/></div>
                <span>{rule.count}</span>
              </div>
            ))
          }
          <h3 className="ap-subheading">Top blocked IPs</h3>
          {(Array.isArray(metrics?.topBlockedIps) ? metrics.topBlockedIps : []).length === 0
            ? <p className="ap-empty">No blocked IPs in the reporting window.</p>
            : metrics.topBlockedIps.slice(0, 5).map((entry) => (
              <div className="bar" key={entry.ip}>
                <span className="mono">{str(entry.ip)}</span>
                <div><i style={{ width: `${Math.min(100, Number(entry.count) / Math.max(1, Number(metrics?.topBlockedIps?.[0]?.count)) * 100)}%` }}/></div>
                <span>{fmt(entry.count)}</span>
              </div>
            ))}
        </div>
        <div className="card">
          <h3>Recent threats</h3>
          <div className="scroll">
            <table>
              <thead><tr><th>Type</th><th>Source IP</th><th>Path</th><th>Severity</th><th>Time</th></tr></thead>
              <tbody>
                {events.filter((event) => ['BLOCK','THROTTLE'].includes(str(event.action).toUpperCase())).slice(0,5).map((event, index) => (
                  <tr key={str(event.requestId) || index}>
                    <td>{str(event.ruleId) || 'Security policy'}</td>
                    <td>{str(event.ip) || '—'}</td>
                    <td className="mono">{str(event.route)}</td>
                    <td><span className={`tag ${str(event.action).toUpperCase() === 'BLOCK' ? 'tag-bad' : 'tag-warn'}`}>{str(event.action).toUpperCase() === 'BLOCK' ? 'High' : 'Medium'}</span></td>
                    <td>{new Date(event.timestamp).toLocaleTimeString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {events.filter((event) => ['BLOCK','THROTTLE'].includes(str(event.action).toUpperCase())).length === 0 &&
              <p className="ap-empty">No threats in recent events.</p>}
          </div>
        </div>
      </div>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════════════════════
// EVENTS LOG TAB
// All event data from /shield/api/events. Filtering is client-side.
// Attacker-controlled strings render as escaped React text nodes.
// ══════════════════════════════════════════════════════════════════════════════

function EventsTab({ events, loading }) {
  const [filter, setFilter] = useState('all');
  const [search, setSearch] = useState('');

  useEffect(() => {
    const handleSearch = (event) => setSearch(String(event.detail || '').trim());
    window.addEventListener('api-shield-search', handleSearch);
    return () => window.removeEventListener('api-shield-search', handleSearch);
  }, []);

  const filtered = useMemo(() => events.filter(e => {
    const act = str(e.action).toUpperCase();
    if (filter === 'b' && act !== 'BLOCK')    return false;
    if (filter === 't' && act !== 'THROTTLE') return false;
    if (filter === 'a' && act !== 'ALLOW')    return false;
    if (search) {
      const q = search.toLowerCase();
      return str(e.ip).toLowerCase().includes(q) ||
             str(e.ruleId).toLowerCase().includes(q) ||
             str(e.route).toLowerCase().includes(q) ||
             str(e.requestId).toLowerCase().includes(q);
    }
    return true;
  }), [events, filter, search]);

  const chips = [
    { id: 'all', label: 'All' },
    { id: 'b',   label: 'Blocked' },
    { id: 't',   label: 'Throttled' },
    { id: 'a',   label: 'Allowed' },
  ];

  return (
    <div className="ap-card">
      <div className="ap-evhdr">
        <h3 style={{ margin: 0 }}>Security events</h3>
        <div className="ap-evhdr-controls">
          {chips.map(c => (
            <button key={c.id}
                    className={`ap-chip${filter === c.id ? ' on' : ''}`}
                    onClick={() => setFilter(c.id)}>
              {c.label}
            </button>
          ))}
          <input className="ap-search"
                 value={search}
                 onChange={e => setSearch(e.target.value)}
                 placeholder="Search IP or rule"
                 aria-label="Filter events by IP or rule"/>
        </div>
      </div>

      {loading && events.length === 0 ? (
        <p className="ap-empty">Loading events…</p>
      ) : filtered.length === 0 ? (
        <p className="ap-empty">No events match the current filter.</p>
      ) : (
        <table>
          <colgroup>
            <col style={{ width: '12%' }}/>
            <col style={{ width: '18%' }}/>
            <col style={{ width: '22%' }}/>
            <col style={{ width: '24%' }}/>
            <col style={{ width: '24%' }}/>
          </colgroup>
          <tbody>
            <tr>
              <th>Time</th><th>IP</th><th>Route</th><th>Rule</th><th>Action</th>
            </tr>
          </tbody>
          <tbody>
            {filtered.map((e, i) => {
              const act = str(e.action).toUpperCase();
              const badgeCls =
                act === 'BLOCK'    ? 'ap-b ap-bb' :
                act === 'THROTTLE' ? 'ap-b ap-bt' :
                act === 'MONITOR'  ? 'ap-b ap-bm' :
                                     'ap-b ap-ba';
              const badgeLbl =
                act === 'BLOCK'    ? `Blocked ${str(e.httpStatus) || '403'}` :
                act === 'THROTTLE' ? `Throttled ${str(e.httpStatus) || '429'}` :
                                     `Allowed ${str(e.httpStatus) || '200'}`;
              return (
                <tr key={str(e.requestId) || i}>
                  <td>{new Date(e.timestamp).toLocaleTimeString()}</td>
                  <td className="mono">{str(e.ip)}</td>
                  <td className="mono">{str(e.route)}</td>
                  <td className="mono">{str(e.ruleId) || '—'}</td>
                  <td><span className={badgeCls}>{badgeLbl}</span></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </div>
  );
}

function EventDetailsDrawer({ event, onClose }) {
  if (!event) return null;
  const details = [
    ['Time', event.timestamp ? new Date(event.timestamp).toLocaleString() : '—'],
    ['Client IP', str(event.ip) || '—'],
    ['Method', str(event.method) || '—'],
    ['Route', str(event.route) || '—'],
    ['Rule ID', str(event.ruleId) || '—'],
    ['Action', str(event.action) || '—'],
    ['HTTP status', str(event.httpStatus) || '—'],
    ['Risk score', str(event.threatScore) || '—'],
  ];
  const reasons = Array.isArray(event.reasons)
    ? event.reasons.map((reason) => typeof reason === 'string' ? reason : JSON.stringify(reason))
    : [];
  return (
    <div className="ap-modal-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <section className="ap-confirm-modal ap-event-drawer" role="dialog" aria-modal="true" aria-labelledby="event-details-title">
        <div className="ap-card-hdr">
          <h2 id="event-details-title">Request details</h2>
          <button type="button" className="ap-retry" onClick={onClose}>Close</button>
        </div>
        <dl className="ap-event-details">
          {details.map(([label, value]) => (
            <React.Fragment key={label}>
              <dt>{label}</dt><dd className={['Client IP', 'Route', 'Rule ID'].includes(label) ? 'mono' : undefined}>{value}</dd>
            </React.Fragment>
          ))}
        </dl>
        <h3>Detection reasons</h3>
        {reasons.length
          ? <ul>{reasons.map((reason, index) => <li key={index}>{reason}</li>)}</ul>
          : <p className="ap-empty">No detection evidence was provided by the event API.</p>}
        <h3>Captured request content</h3>
        <p className="ap-empty">The event API does not provide captured request evidence.</p>
      </section>
    </div>
  );
}

function LiveTrafficTab({ events, loading, error, onRetry, availableEventCount, meta, filters, onFiltersChange }) {
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [draftFilters, setDraftFilters] = useState(filters);
  useEffect(() => setDraftFilters(filters), [filters]);
  return (
    <>
      <div className="ap-card">
        <div className="ap-card-hdr">
          <h3 style={{ margin: 0 }}>Live traffic</h3>
          <span className="ap-derived">Showing {events.length} of {availableEventCount} stored API events</span>
        </div>
        <form className="ap-event-filters" onSubmit={(event) => {
          event.preventDefault();
          onFiltersChange({ ...draftFilters, page: 1 });
        }}>
          <label>From <input type="date" value={draftFilters.from || ''} onChange={(event) => setDraftFilters((current) => ({ ...current, from: event.target.value }))}/></label>
          <label>To <input type="date" value={draftFilters.to || ''} onChange={(event) => setDraftFilters((current) => ({ ...current, to: event.target.value }))}/></label>
          <label>Endpoint <input type="text" value={draftFilters.endpoint || ''} placeholder="/api/v1/orders" onChange={(event) => setDraftFilters((current) => ({ ...current, endpoint: event.target.value }))}/></label>
          <button type="submit" className="ap-retry">Apply filters</button>
          <button type="button" className="ap-retry" onClick={() => {
            const cleared = { ...draftFilters, from: '', to: '', endpoint: '', page: 1 };
            setDraftFilters(cleared);
            onFiltersChange(cleared);
          }}>Clear</button>
        </form>
        {loading && events.length === 0 ? (
          <div className="ap-skeleton" aria-label="Loading live traffic" role="status">{[1, 2, 3, 4].map((row) => <i key={row}/>)}</div>
        ) : error && events.length === 0 ? (
          <div className="ap-error-state" role="alert"><p>{error}</p><button type="button" className="ap-retry" onClick={onRetry}>Retry</button></div>
        ) : events.length === 0 ? (
          <p className="ap-empty">No traffic events received yet.</p>
        ) : (
          <div className="ap-table-wrap">
            <table>
              <thead>
                <tr><th>Time</th><th>Method</th><th>Route</th><th>IP</th><th>Status</th><th>Risk</th><th>Action</th><th>Details</th></tr>
              </thead>
              <tbody>
                {events.map((event, index) => {
                  const action = str(event.action).toUpperCase();
                  const badge = action === 'BLOCK' ? 'ap-b ap-bb' : action === 'THROTTLE' ? 'ap-b ap-bt' : action === 'MONITOR' ? 'ap-b ap-bm' : 'ap-b ap-ba';
                  return (
                    <tr key={str(event.requestId) || index}>
                      <td>{event.timestamp ? new Date(event.timestamp).toLocaleTimeString() : '—'}</td>
                      <td className="mono">{str(event.method)}</td>
                      <td className="mono">{str(event.route)}</td>
                      <td className="mono">{str(event.ip)}</td>
                      <td>{str(event.httpStatus) || '—'}</td>
                      <td>{str(event.threatScore) || '—'}</td>
                      <td><span className={badge}>{action}</span></td>
                      <td><button type="button" className="ap-details-link" onClick={() => setSelectedEvent(event)}>View</button></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        <DataPagination meta={meta} onPageChange={(page) => onFiltersChange({ ...filters, page })}/>
      </div>
      <EventDetailsDrawer event={selectedEvent} onClose={() => setSelectedEvent(null)}/>
    </>
  );
}

function ThreatsTab({ events, loading, error, onRetry }) {
  const [selectedEvent, setSelectedEvent] = useState(null);
  const threats = events.filter((event) => ['BLOCK', 'THROTTLE'].includes(str(event.action).toUpperCase()));
  return (
    <>
      <div className="ap-card">
        <div className="ap-card-hdr">
          <h3 style={{ margin: 0 }}>Security threats</h3>
          <span className="ap-derived">Blocked and throttled events</span>
        </div>
        <p className="ap-readonly-note">
          Threat review, false-positive, and IP block/unblock actions require backend endpoints that are not currently available.
        </p>
        {loading && threats.length === 0 ? (
          <div className="ap-skeleton" aria-label="Loading threats" role="status">{[1, 2, 3, 4].map((row) => <i key={row}/>)}</div>
        ) : error && threats.length === 0 ? (
          <div className="ap-error-state" role="alert"><p>{error}</p><button type="button" className="ap-retry" onClick={onRetry}>Retry</button></div>
        ) : threats.length === 0 ? (
          <p className="ap-empty">No threats in recent events.</p>
        ) : (
          <div className="ap-table-wrap">
            <table>
              <thead>
                <tr><th>Time</th><th>Type / Rule</th><th>Source IP</th><th>Route</th><th>Action</th><th>Details</th></tr>
              </thead>
              <tbody>
                {[...threats].reverse().map((event, index) => {
                  const action = str(event.action).toUpperCase();
                  return (
                    <tr key={str(event.requestId) || index}>
                      <td>{event.timestamp ? new Date(event.timestamp).toLocaleTimeString() : '—'}</td>
                      <td className="mono">{str(event.ruleId) || 'Security policy'}</td>
                      <td className="mono">{str(event.ip) || '—'}</td>
                      <td className="mono">{str(event.route)}</td>
                      <td><span className={action === 'BLOCK' ? 'ap-b ap-bb' : 'ap-b ap-bt'}>{action}</span></td>
                      <td><button type="button" className="ap-details-link" onClick={() => setSelectedEvent(event)}>View</button></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <EventDetailsDrawer event={selectedEvent} onClose={() => setSelectedEvent(null)}/>
    </>
  );
}

function RequestTesterTab({ onRequestComplete }) {
  const [method, setMethod] = useState('GET');
  const [endpoint, setEndpoint] = useState('');
  const [query, setQuery] = useState('');
  const [headersText, setHeadersText] = useState('{}');
  const [bodyText, setBodyText] = useState('');
  const [includeDashboardSession, setIncludeDashboardSession] = useState(true);
  const [sending, setSending] = useState(false);
  const [formError, setFormError] = useState('');
  const [result, setResult] = useState(null);

  const clear = () => {
    setMethod('GET');
    setEndpoint('');
    setQuery('');
    setHeadersText('{}');
    setBodyText('');
    setIncludeDashboardSession(true);
    setFormError('');
    setResult(null);
  };

  const sendRequest = async (event) => {
    event.preventDefault();
    setFormError('');
    setResult(null);

    let gatewayRequest;
    try {
      gatewayRequest = buildGatewayRequest({
        method,
        endpoint,
        query,
        headersText,
        bodyText,
        includeDashboardSession,
        origin: window.location.origin,
      });
    } catch (error) {
      setFormError(error.message);
      return;
    }

    const startedAt = performance.now();
    setSending(true);
    let response;
    let responseText;
    try {
      response = await fetch(gatewayRequest.url, gatewayRequest.options);
      responseText = await response.text();
    } catch (error) {
      setResult({
        method,
        url: gatewayRequest.url,
        responseTimeMs: Number((performance.now() - startedAt).toFixed(2)),
        outcome: 'Gateway Error',
        error: error.message,
      });
      setSending(false);
      return;
    }
    const responseTimeMs = Number((performance.now() - startedAt).toFixed(2));

    let responseBody;
    try {
      responseBody = JSON.parse(responseText);
    } catch {
      responseBody = null;
    }
    const requestId = response.headers.get('x-shield-request-id')
      || (typeof responseBody?.requestId === 'string' ? responseBody.requestId : null);
    let securityEvent = null;
    let eventLookupError = '';

    if (!requestId) {
      eventLookupError = 'The gateway response did not include a request identifier.';
    } else {
      for (let attempt = 0; attempt < 8 && !securityEvent; attempt++) {
        try {
          const eventsResponse = await fetch(`/shield/api/events/${encodeURIComponent(requestId)}`, {
            headers: { Accept: 'application/json' },
            credentials: 'same-origin',
          });
          if (!eventsResponse.ok) {
            if (eventsResponse.status === 404 && attempt < 7) {
              await new Promise((resolve) => setTimeout(resolve, 125));
              continue;
            }
            eventLookupError = `Event lookup returned HTTP ${eventsResponse.status}.`;
            break;
          }
          const eventData = await eventsResponse.json();
          if (!eventData || typeof eventData !== 'object' || eventData.requestId !== requestId) {
            eventLookupError = 'The event API returned an unexpected response.';
            break;
          }
          securityEvent = eventData;
        } catch (error) {
          eventLookupError = `Event lookup failed: ${error.message}`;
          break;
        }
      }
      if (!securityEvent && !eventLookupError) {
        eventLookupError = 'No matching security event was returned.';
      }
    }

    setResult({
      method,
      url: gatewayRequest.url,
      status: response.status,
      responseTimeMs,
      responseBody: responseText,
      requestId,
      event: securityEvent,
      eventLookupError,
    });
    try {
      await onRequestComplete();
    } finally {
      setSending(false);
    }
  };

  const outcome = result?.outcome || (result ? getRequestOutcome(result.status, result.event) : '');
  const outcomeClass = outcome === 'Threat Detected' || outcome === 'Authentication Failed'
    || outcome === 'Endpoint Not Found' || outcome === 'Gateway Error'
    ? 'ap-tester-outcome ap-bb'
    : outcome === 'Threat Not Detected'
      ? 'ap-tester-outcome ap-ba'
      : 'ap-tester-outcome ap-bm';
  const threatCategory = getThreatCategory(result?.event);
  const eventThreatScore = result?.event?.threatScore;
  const hasRiskScore = eventThreatScore !== null
    && eventThreatScore !== undefined
    && eventThreatScore !== ''
    && Number.isFinite(Number(eventThreatScore));

  return (
    <div className={`ap-tester${result ? ' has-result' : ''}`}>
      <section className="ap-card">
        <div className="ap-card-hdr">
          <div>
            <h2 className="ap-tester-title">API Request Tester</h2>
            <p className="ap-derived">Requests are sent to this API Shield Gateway through its existing security pipeline.</p>
          </div>
        </div>
        <form onSubmit={sendRequest}>
          <div className="ap-tester-grid">
            <label className="ap-tester-field">
              <span>HTTP Method</span>
              <select value={method} onChange={(event) => setMethod(event.target.value)}>
                {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((value) => (
                  <option key={value} value={value}>{value}</option>
                ))}
              </select>
            </label>
            <label className="ap-tester-field ap-tester-wide">
              <span>Request URL / Endpoint</span>
              <input
                value={endpoint}
                onChange={(event) => setEndpoint(event.target.value)}
                placeholder="Enter a same-origin /api/v1 endpoint"
                required
              />
            </label>
            <label className="ap-tester-field">
              <span>Query Parameters</span>
              <textarea
                rows="3"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="name=value&other=value"
              />
            </label>
            <label className="ap-tester-field">
              <span>Headers (JSON)</span>
              <textarea
                rows="3"
                value={headersText}
                onChange={(event) => setHeadersText(event.target.value)}
                spellCheck="false"
              />
            </label>
            <label className="ap-tester-field ap-tester-wide">
              <span>Request Body (JSON)</span>
              <textarea
                rows="5"
                value={bodyText}
                onChange={(event) => setBodyText(event.target.value)}
                placeholder={'{"key":"value"}'}
                spellCheck="false"
              />
            </label>
          </div>
          <label className="ap-tester-session">
            <input
              type="checkbox"
              checked={includeDashboardSession}
              onChange={(event) => setIncludeDashboardSession(event.target.checked)}
            />
            <span>Include the signed-in dashboard session with this request</span>
          </label>
          {formError && <p className="ap-tester-error" role="alert">{formError}</p>}
          <div className="ap-tester-actions">
            <button type="submit" className="ap-tester-send" disabled={sending}>
              {sending ? 'Sending…' : 'Send Request'}
            </button>
            <button type="button" className="ap-retry" onClick={clear} disabled={sending}>Clear</button>
          </div>
        </form>
      </section>

      {result && (
        <section className="ap-card ap-tester-result" aria-live="polite">
          <div className="ap-card-hdr">
            <h2 className="ap-tester-title">Real API Request Result</h2>
            <span className={outcomeClass}>{outcome}</span>
          </div>
          <dl className="ap-tester-details">
            <dt>HTTP Status Code</dt><dd>{result.status ?? 'No response'}</dd>
            <dt>Response Time</dt><dd>{result.responseTimeMs} ms</dd>
            <dt>Request</dt><dd className="mono">{result.method} {result.url}</dd>
            <dt>Detection Result</dt><dd>{outcome}</dd>
            <dt>Threat Category</dt><dd>{threatCategory || '—'}</dd>
            {hasRiskScore && <><dt>Risk Score</dt><dd>{Number(eventThreatScore)}</dd></>}
            <dt>Action</dt><dd>{getEventAction(result.event)}</dd>
            <dt>Event ID</dt><dd className="mono">{result.event?.requestId || 'Unavailable'}</dd>
            <dt>Request ID</dt><dd className="mono">{result.requestId || 'Unavailable'}</dd>
          </dl>
          {result.eventLookupError && <p className="ap-readonly-note" role="status">{result.eventLookupError}</p>}
          {result.error && <p className="ap-tester-error" role="alert">{result.error}</p>}
          <h3>Response Body</h3>
          <pre className="ap-tester-response">{result.responseBody || '(empty response)'}</pre>
        </section>
      )}
    </div>
  );
}

function DataPageState({ state = {}, emptyMessage, onRetry, children }) {
  const viewState = getPageViewState(state);
  if (viewState === 'loading') {
    return (
      <div className="ap-skeleton" aria-label="Loading page data" role="status">
        {[1, 2, 3, 4].map((row) => <i key={row}/>)}
      </div>
    );
  }
  if (viewState === 'error') {
    return (
      <div className="ap-error-state" role="alert">
        <p>{state.error}</p>
        <button type="button" className="ap-retry" onClick={onRetry}>Retry</button>
      </div>
    );
  }
  if (viewState === 'empty') return <p className="ap-empty">{emptyMessage || 'No data is available.'}</p>;
  return children;
}

function DataPagination({ meta, onPageChange }) {
  const page = meta?.page || 1;
  const limit = meta?.limit || 25;
  const total = meta?.total || 0;
  const pageCount = Math.max(1, Math.ceil(total / limit));
  if (total <= limit) return null;
  return (
    <div className="ap-pagination" aria-label="Table pagination">
      <span>Showing {(page - 1) * limit + 1}–{Math.min(page * limit, total)} of {total}</span>
      <div>
        <button type="button" className="ap-retry" disabled={page <= 1} onClick={() => onPageChange(page - 1)}>Previous</button>
        <span>Page {page} of {pageCount}</span>
        <button type="button" className="ap-retry" disabled={page >= pageCount} onClick={() => onPageChange(page + 1)}>Next</button>
      </div>
    </div>
  );
}

function DataTable({ columns, rows, rowKey, meta, onPageChange }) {
  return (
    <div>
      <div className="ap-table-wrap">
        <table>
          <thead><tr>{columns.map((column) => <th key={column.key}>{column.label}</th>)}</tr></thead>
          <tbody>
            {rows.map((row, index) => (
              <tr key={str(row[rowKey]) || index}>
                {columns.map((column) => (
                  <td key={column.key} className={column.mono ? 'mono' : undefined}>
                    {column.render ? column.render(row) : str(row[column.key]) || '—'}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
        <DataPagination meta={meta || { total: rows.length, page: 1, limit: 25 }} onPageChange={onPageChange}/>
    </div>
  );
}

const PAGE_TITLES = {
  rules: 'Security rules',
  limits: 'Policies and limits',
  iplists: 'IP lists',
  services: 'Upstream services',
  users: 'Team access',
  audit: 'Audit log',
};

function GenericTab({ id, state, onRetry, role, onAllowEmail, onRemoveEmail }) {
  const [listFilter, setListFilter] = useState('all');
  const pageState = state || { loading: true, data: null, error: '' };
  const rows = Array.isArray(pageState.data) ? pageState.data : [];
  const visibleRows = id === 'iplists' && listFilter !== 'all'
    ? rows.filter((row) => str(row.list_type || row.type || row.list).toLowerCase() === listFilter)
    : rows;
  const readOnlyNotice = id === 'users' && role === 'owner' ? (
    <p className="ap-readonly-note">Only email-verified administrators can access API Shield. The first verified account is the protected owner.</p>
  ) : id === 'users' ? (
    <p className="ap-readonly-note">Administrator invitations must be accepted and verified by email.</p>
  ) : (
    <p className="ap-readonly-note">
      Read-only: this backend does not expose the documented mutation endpoints for this page.
      No changes can be submitted from the dashboard.
    </p>
  );
  let columns = [];
  let emptyMessage = 'The backend returned no records.';

  if (id === 'rules') {
    emptyMessage = 'No rules were returned by GET /api/v1/rules.';
    columns = [
      { key: 'name', label: 'Rule', mono: true },
      { key: 'category', label: 'Category' },
      { key: 'severity', label: 'Severity' },
      { key: 'points', label: 'Risk points' },
      { key: 'target', label: 'Inspected data' },
      { key: 'is_enabled', label: 'Enabled', render: (row) => row.is_enabled ? 'Yes' : 'No' },
    ];
  } else if (id === 'services') {
    emptyMessage = 'No services were returned by GET /api/v1/services.';
    columns = [
      { key: 'name', label: 'Service' },
      { key: 'slug', label: 'Slug', mono: true },
      { key: 'upstream_url', label: 'Upstream URL', mono: true },
      { key: 'mode', label: 'Mode' },
      { key: 'is_active', label: 'Status', render: (row) => row.is_active ? 'Active' : 'Inactive' },
    ];
  } else if (id === 'iplists') {
    emptyMessage = 'The backend returned no IP-list entries. Blocked traffic events are not persistent IP-list records.';
    columns = [
      { key: 'ip', label: 'IP / CIDR', mono: true },
      { key: 'list_type', label: 'List' },
      { key: 'reason', label: 'Reason' },
      { key: 'expires_at', label: 'Expiry' },
    ];
  } else if (id === 'audit') {
    emptyMessage = 'No audit records were returned by GET /api/v1/audit-logs.';
    columns = [
      { key: 'timestamp', label: 'Time', render: (row) => row.timestamp ? new Date(row.timestamp).toLocaleString() : '—' },
      { key: 'subject', label: 'User / subject' },
      { key: 'action', label: 'Action' },
      { key: 'route', label: 'Target', mono: true },
      { key: 'httpStatus', label: 'Status' },
    ];
  } else if (id === 'users') {
    emptyMessage = 'No administrator accounts have been created.';
    columns = [
      { key: 'email', label: 'Email' },
      { key: 'role', label: 'Role' },
      { key: 'name', label: 'Name' },
      { key: 'verified', label: 'Email status', render: (row) => row.verified ? 'Verified' : 'Pending verification' },
      { key: 'active', label: 'Status', render: (row) => row.active ? 'Active' : 'Inactive' },
      { key: 'actions', label: 'Access', render: (row) => row.role === 'owner'
        ? 'Owner'
        : role === 'owner'
          ? <button type="button" className="ap-retry" onClick={() => onRemoveEmail(row)}>Revoke</button>
          : '—' },
    ];
  } else if (id === 'limits') {
    emptyMessage = 'No policies were returned for registered services.';
    columns = [
      { key: 'serviceName', label: 'Service' },
      { key: 'monitor_min', label: 'Monitor threshold' },
      { key: 'throttle_min', label: 'Throttle threshold' },
      { key: 'block_min', label: 'Block threshold' },
      { key: 'rate_limit', label: 'Requests / window' },
      { key: 'mode', label: 'Mode' },
    ];
  }

  return (
    <section className="card" aria-labelledby={`${id}-title`}>
      <div className="ap-card-hdr">
        <h2 id={`${id}-title`}>{PAGE_TITLES[id]}</h2>
        {id !== 'audit' && <span className="ap-derived">Live data from the configured API</span>}
      </div>
      {readOnlyNotice}
      {id === 'users' && role === 'owner' && (
        <form className="ap-invite-form" onSubmit={onAllowEmail}>
          <label htmlFor="team-allow-email">Invite administrator</label>
          <input id="team-allow-email" type="email" inputMode="email" spellCheck={false} name="email" placeholder="colleague@company.com" pattern={EMAIL_HTML_PATTERN} title="Enter a valid email address, like name@example.com." required />
          <button type="submit" className="ap-retry">Send invitation</button>
        </form>
      )}
      {id === 'iplists' && (
        <div className="ap-evhdr-controls" role="group" aria-label="Filter IP lists">
          {['all', 'allow', 'block'].map((filter) => (
            <button
              key={filter}
              type="button"
              className={`ap-chip${listFilter === filter ? ' on' : ''}`}
              aria-pressed={listFilter === filter}
              onClick={() => setListFilter(filter)}
            >
              {filter === 'all' ? 'All' : filter === 'allow' ? 'Allow list' : 'Block list'}
            </button>
          ))}
        </div>
      )}
      <DataPageState
        state={pageState}
        emptyMessage={emptyMessage}
        onRetry={onRetry}
      >
        {id === 'services' ? (
          <div className="ap-service-grid">
            {rows.map((service) => (
              <article className="ap-service-card" key={str(service.id) || str(service.slug)}>
                <div className="ap-card-hdr">
                  <h3>{str(service.name) || str(service.slug) || 'Unnamed service'}</h3>
                  <span className={`tag ${service.is_active ? 'tag-ok' : 'tag-warn'}`}>{service.is_active ? 'Active' : 'Inactive'}</span>
                </div>
                <dl>
                  <dt>Upstream URL</dt><dd className="mono">{str(service.upstream_url) || 'Not provided by API'}</dd>
                  <dt>Proxy URL</dt><dd>Not exposed by this backend</dd>
                  <dt>Mode</dt><dd>{str(service.mode) || 'Not provided by API'}</dd>
                </dl>
              </article>
            ))}
            <DataPagination meta={pageState.meta} onPageChange={(page) => onRetry(page)}/>
          </div>
        ) : id === 'iplists' && visibleRows.length === 0 && rows.length > 0 ? (
          <p className="ap-empty">No entries match the selected IP list.</p>
        ) : (
          <DataTable
            columns={columns}
            rows={visibleRows}
            rowKey="id"
            meta={pageState.meta}
            onPageChange={(page) => onRetry(page)}
          />
        )}
      </DataPageState>
    </section>
  );
}

function AdminPanel({ status, liveEnabled, onLiveChange, onLogout, user }) {
  const connection = STATUS_CFG[status] || STATUS_CFG.connecting;
  const [passwordMessage, setPasswordMessage] = useState('');
  const [passwordError, setPasswordError] = useState('');
  const [savingPassword, setSavingPassword] = useState(false);
  const changePassword = async (event) => {
    event.preventDefault();
    setPasswordMessage('');
    setPasswordError('');
    setSavingPassword(true);
    const form = new FormData(event.currentTarget);
    try {
      const response = await fetch('/shield/api/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({
          currentPassword: form.get('currentPassword'),
          password: form.get('password'),
          confirmPassword: form.get('confirmPassword'),
        }),
      });
      const body = await response.json().catch(() => null);
      if (!response.ok) throw new Error(body?.message || `Password change failed (${response.status}).`);
      setPasswordMessage(body?.message || 'Your password was changed.');
      event.currentTarget.reset();
    } catch (error) {
      setPasswordError(error.message);
    } finally {
      setSavingPassword(false);
    }
  };
  return (
    <section className="card admin-panel" aria-labelledby="admin-panel-title">
      <div className="ap-card-hdr">
        <div>
          <h2 id="admin-panel-title">Admin Panel</h2>
          <p className="ap-derived">Manage this authenticated dashboard session.</p>
        </div>
      </div>
      <div className="admin-panel-grid">
        <div className="admin-panel-item">
          <span className="ap-derived">Session</span>
          <strong>Authenticated</strong>
          <span className="ap-derived">Email and password authentication</span>
        </div>
        <div className="admin-panel-item">
          <span className="ap-derived">Gateway connection</span>
          <strong className="admin-status">
            <i style={{ backgroundColor: connection.dot }} />
            {connection.label}
          </strong>
          <span className="ap-derived">Status reflects the latest API request.</span>
        </div>
        <div className="admin-panel-item">
          <span className="ap-derived">Live updates</span>
          <strong>{liveEnabled ? 'Enabled' : 'Paused'}</strong>
          <button type="button" className="admin-action" aria-pressed={liveEnabled} onClick={() => onLiveChange(!liveEnabled)}>
            {liveEnabled ? 'Pause live updates' : 'Resume live updates'}
          </button>
        </div>
        <div className="admin-panel-item">
          <span className="ap-derived">Account</span>
          <strong>{str(user?.name) || str(user?.email) || 'Dashboard administrator'}</strong>
          {user?.email && <span className="ap-derived">{str(user.email)}</span>}
          <button type="button" className="admin-action admin-logout" onClick={onLogout}>Sign out</button>
        </div>
      </div>
      <form className="ap-password-form" onSubmit={changePassword}>
        <h3>Change password</h3>
        <label>Current password<PasswordInput name="currentPassword" autoComplete="current-password" /></label>
        <label>New password<PasswordInput name="password" autoComplete="new-password" minLength={8} /></label>
        <label>Confirm new password<PasswordInput name="confirmPassword" autoComplete="new-password" minLength={8} /></label>
        {passwordError && <p className="ap-login-err" role="alert">{passwordError}</p>}
        {passwordMessage && <p className="ap-success-note" role="status">{passwordMessage}</p>}
        <button type="submit" className="ap-retry" disabled={savingPassword}>{savingPassword ? 'Saving…' : 'Update password'}</button>
      </form>
    </section>
  );
}

// Names accept letters only (any language); words may be joined by a single
// space, hyphen, or apostrophe, e.g. "John Smith", "Mary-Jane", "O'Brien".
const NAME_PATTERN = /^[\p{L}]+(?:[ '\-][\p{L}]+)*$/u;
const NAME_MESSAGE = 'Name can only contain letters (spaces, hyphens and apostrophes are allowed).';

function lettersOnlyName(event) {
  const input = event.currentTarget;
  input.value = input.value.replace(/[^\p{L} '\-]/gu, '');
}

// Mail-ID format only, mirroring the server rules in src/services/emailValidation.js:
// local part of dot-separated chunks, "@", domain labels, and a 2+ letter ending,
// e.g. "first.last+tag@sub.example.com" — no spaces, no missing parts, no "a@b".
const EMAIL_PATTERN = /^[A-Za-z0-9!#$%&'*+\/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+\/=?^_`{|}~-]+)*@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,}$/;
const EMAIL_MESSAGE = 'Enter a valid email address, like name@example.com.';
const EMAIL_HTML_PATTERN = "[A-Za-z0-9._%+\\-']+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}";

// Password field with a show/hide eye toggle button.
function PasswordInput({ name, autoComplete, minLength }) {
  const [visible, setVisible] = useState(false);
  const inputRef = useRef(null);
  const toggle = () => {
    setVisible((value) => !value);
    inputRef.current?.focus();
  };
  return (
    <span className="ap-password-wrap">
      <input
        ref={inputRef}
        name={name}
        type={visible ? 'text' : 'password'}
        autoComplete={autoComplete}
        minLength={minLength}
        required
      />
      <button
        type="button"
        className="ap-password-toggle"
        aria-label={visible ? 'Hide password' : 'Show password'}
        aria-pressed={visible}
        title={visible ? 'Hide password' : 'Show password'}
        onClick={toggle}
      >
        {visible ? (
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/>
            <line x1="1" y1="1" x2="23" y2="23"/>
          </svg>
        ) : (
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
            <circle cx="12" cy="12" r="3"/>
          </svg>
        )}
      </button>
    </span>
  );
}

function AuthPanel({ initialError, onSuccess }) {
  const query = new URLSearchParams(window.location.search);
  const [mode, setMode] = useState(() => {
    if (window.location.pathname === '/signup') return 'signup';
    return ['verify', 'forgot', 'reset'].includes(query.get('mode')) ? query.get('mode') : 'login';
  });
  const [email, setEmail] = useState(query.get('email') || '');
  const [invited, setInvited] = useState(query.get('invite') === '1');
  const [message, setMessage] = useState('');
  const [error, setError] = useState(initialError || '');
  const [busy, setBusy] = useState(false);

  useEffect(() => setError(initialError || ''), [initialError]);

  const switchMode = (next) => {
    setMode(next);
    setError('');
    const path = next === 'signup' ? '/signup' : `/login${next === 'login' ? '' : `?mode=${next}${email ? `&email=${encodeURIComponent(email)}` : ''}${invited ? '&invite=1' : ''}`}`;
    window.history.replaceState({}, '', path);
  };

  const send = async (endpoint, payload) => {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify(payload),
    });
    const body = await response.json().catch(() => null);
    if (!response.ok) {
      if (body?.error === 'email_unverified') {
        setEmail(body.email || payload.email || '');
        setInvited(body.invited === true);
        setMode('verify');
      }
      if (body?.error === 'email_in_use' && body.invited === true) {
        setEmail(payload.email || '');
        setInvited(true);
        setMode('verify');
      }
      if (body?.error === 'resend_limit' && body.pending === true) {
        setEmail(body.email || payload.email || '');
        setInvited(false);
        setMode('verify');
      }
      throw new Error(body?.message || `Request failed (${response.status}).`);
    }
    return body || {};
  };

  const submit = async (event) => {
    event.preventDefault();
    setError('');
    setMessage('');
    setBusy(true);
    const form = new FormData(event.currentTarget);
    const values = Object.fromEntries(form.entries());
    if ('name' in values) {
      values.name = values.name.trim();
      if (!NAME_PATTERN.test(values.name)) {
        setError(NAME_MESSAGE);
        setBusy(false);
        return;
      }
    }
    if ('email' in values) {
      values.email = values.email.trim();
      setEmail(values.email);
      if (values.email.length > 254 || !EMAIL_PATTERN.test(values.email)) {
        setError(EMAIL_MESSAGE);
        setBusy(false);
        return;
      }
    }
    try {
      if (mode === 'login') {
        const body = await send('/shield/api/login', values);
        onSuccess(body.user);
      } else if (mode === 'signup') {
        const body = await send('/shield/api/signup', values);
        setEmail(body.email || values.email);
        setInvited(false);
        setMessage(body.message || 'Check your email for a verification code.');
        switchMode('verify');
      } else if (mode === 'verify') {
        const body = await send('/shield/api/verify-email', values);
        onSuccess(body.user);
      } else if (mode === 'forgot') {
        const body = await send('/shield/api/forgot-password', values);
        setEmail(values.email);
        setMessage(body.message || 'If an active account uses that email, a password reset code has been sent.');
        switchMode('reset');
      } else if (mode === 'reset') {
        const body = await send('/shield/api/reset-password', values);
        setMessage(body.message || 'Your password was changed. You can now sign in.');
        switchMode('login');
      }
    } catch (submitError) {
      setError(submitError.message);
    } finally {
      setBusy(false);
    }
  };

  const resend = async () => {
    setError('');
    setMessage('');
    setBusy(true);
    try {
      const body = await send('/shield/api/resend-verification', { email });
      setMessage(body.message || 'A new verification code was sent.');
    } catch (sendError) {
      setError(sendError.message);
    } finally {
      setBusy(false);
    }
  };

  const headings = {
    login: ['Sign in to API Shield', 'Use your verified workspace account.'],
    signup: ['Create your workspace', 'Verify your email address to activate the account.'],
    verify: [invited ? 'Accept team invitation' : 'Verify your email', 'Enter the six-digit code sent to your email.'],
    forgot: ['Reset your password', 'We will email a one-time reset code if the account exists.'],
    reset: ['Choose a new password', 'Enter the one-time code and your new password.'],
  };
  const [title, subtitle] = headings[mode];

  return (
    <div className="ap-page ap-login-page">
      <section className="ap-login-reference" aria-label="API Shield authentication">
        <div className="ap-login-visual">
          <div className="ap-login-brand">
            <svg className="ap-login-shield" viewBox="0 0 100 120" aria-hidden="true">
              <path d="M50 4 94 22v31c0 31-20 53-44 64C26 106 6 84 6 53V22z" fill="var(--surface)"/>
              <path d="m41 42-15 18 15 18m18-36 15 18-15 18m11-42L43 79" fill="none" stroke="var(--primary)" strokeWidth="7" strokeLinecap="round" strokeLinejoin="round"/>
            </svg>
            <h1>API Shield</h1>
          </div>
          <div className="ap-login-tagline">Every request, verified.</div>
        </div>
        <div className="ap-login-form-side">
          <div className="ap-auth-brand" aria-label="API Shield">
            <svg viewBox="0 0 32 36" aria-hidden="true">
              <path d="M16 2 29 7v11c0 8-5.7 13.8-13 16C8.7 31.8 3 26 3 18V7z" fill="var(--primary)"/>
              <path d="m11 18 4 4 7-9" fill="none" stroke="var(--surface)" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"/>
            </svg>
            <span>API Shield</span>
          </div>
          <main className="ap-login-card" aria-label={title}>
            <h2>{title}</h2>
            <p>{subtitle}</p>
            {error && <p className="ap-login-err" role="alert">{error}</p>}
            {message && <p className="ap-success-note" role="status">{message}</p>}
            <form className="ap-auth-form" onSubmit={submit}>
              {mode === 'signup' && (
                <label>Name<input name="name" type="text" autoComplete="name" maxLength="200" pattern="[\p{L}]+(?:[ '\-][\p{L}]+)*" title="Letters only — spaces, hyphens and apostrophes are allowed." onInput={lettersOnlyName} required/></label>
              )}
              {(mode === 'login' || mode === 'signup' || mode === 'forgot' || mode === 'verify' || mode === 'reset') && (
                <label>Email<input name="email" type="email" inputMode="email" spellCheck={false} placeholder="name@example.com" autoComplete="email" pattern={EMAIL_HTML_PATTERN} title="Enter a valid email address, like name@example.com." value={email} onChange={(event) => setEmail(event.target.value.replace(/\s/g, ''))} required/></label>
              )}
              {mode === 'login' && <label>Password<PasswordInput name="password" autoComplete="current-password" /></label>}
              {mode === 'signup' && <>
                <label>Password<PasswordInput name="password" autoComplete="new-password" minLength={8} /></label>
                <label>Confirm password<PasswordInput name="confirmPassword" autoComplete="new-password" minLength={8} /></label>
              </>}
              {(mode === 'verify' || mode === 'reset') && <label>Six-digit code<input name="code" type="text" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength="6" required/></label>}
              {mode === 'verify' && invited && <>
                <label>Name<input name="name" type="text" autoComplete="name" maxLength="200" pattern="[\p{L}]+(?:[ '\-][\p{L}]+)*" title="Letters only — spaces, hyphens and apostrophes are allowed." onInput={lettersOnlyName} required/></label>
                <label>Choose password<PasswordInput name="password" autoComplete="new-password" minLength={8} /></label>
              </>}
              {mode === 'reset' && <>
                <label>New password<PasswordInput name="password" autoComplete="new-password" minLength={8} /></label>
                <label>Confirm new password<PasswordInput name="confirmPassword" autoComplete="new-password" minLength={8} /></label>
              </>}
              <button type="submit" className="ap-auth-submit" disabled={busy}>
                {busy ? 'Please wait…' : mode === 'login' ? 'Sign in'
                  : mode === 'signup' ? 'Create account'
                    : mode === 'verify' ? 'Verify email'
                      : mode === 'forgot' ? 'Send reset code' : 'Reset password'}
              </button>
            </form>
            {mode === 'verify' && <button type="button" className="ap-text-button" onClick={resend} disabled={busy}>Resend verification code</button>}
            <nav className="ap-auth-links" aria-label="Authentication options">
              {mode !== 'login' && <button type="button" onClick={() => switchMode('login')}>Back to sign in</button>}
              {mode === 'login' && <>
                <button type="button" onClick={() => switchMode('forgot')}>Forgot password?</button>
                <button type="button" onClick={() => switchMode('signup')}>Create an account</button>
                <button type="button" onClick={() => { setInvited(true); switchMode('verify'); }}>Verify an invitation</button>
              </>}
              {mode === 'signup' && <button type="button" onClick={() => switchMode('verify')}>Already have a verification code?</button>}
            </nav>
            {mode === 'signup' && <p className="ap-login-note">Each verified account owns a separate API Shield workspace.</p>}
          </main>
        </div>
      </section>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════════════════════
// User-scoped API assessment workflows.
// ══════════════════════════════════════════════════════════════════════════════

function ScanCenter() {
  const [summary, setSummary] = useState(null);
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [permissionConfirmed, setPermissionConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [selectedId, setSelectedId] = useState(() => new URLSearchParams(window.location.search).get('scanId'));
  const [selectedScan, setSelectedScan] = useState(null);

  const api = useCallback(async (url, options = {}) => {
    const response = await fetch(url, { credentials: 'same-origin', ...options });
    const body = await response.json().catch(() => null);
    if (!response.ok) throw new Error(body?.message || `Request failed (${response.status}).`);
    return body?.data ?? body;
  }, []);

  const loadOverview = useCallback(async () => {
    setError('');
    try {
      const [nextSummary, history] = await Promise.all([
        api('/shield/api/scans/summary'),
        api('/shield/api/scans?page=1&limit=50'),
      ]);
      setSummary(nextSummary);
      setScans(Array.isArray(history) ? history : []);
    } catch (loadError) {
      setError(loadError.message);
    } finally {
      setLoading(false);
    }
  }, [api]);

  const loadDetail = useCallback(async (id) => {
    try {
      const scan = await api(`/shield/api/scans/${encodeURIComponent(id)}`);
      setSelectedScan(scan);
      if (['queued', 'running'].includes(scan.status)) {
        return true;
      }
      await loadOverview();
      return false;
    } catch (loadError) {
      setSelectedScan(null);
      setError(loadError.message);
      return false;
    }
  }, [api, loadOverview]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  useEffect(() => {
    if (!selectedId) {
      setSelectedScan(null);
      return undefined;
    }
    let cancelled = false;
    let timer;
    const poll = async () => {
      const active = await loadDetail(selectedId);
      if (!cancelled && active) timer = setTimeout(poll, 1200);
    };
    poll();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [selectedId, loadDetail]);

  const openScan = (id) => {
    window.history.pushState({}, '', `/scans?scanId=${encodeURIComponent(id)}`);
    setSelectedId(id);
  };

  const returnToHistory = () => {
    window.history.pushState({}, '', '/scans');
    setSelectedId(null);
  };

  const startScan = async (event) => {
    event.preventDefault();
    setError('');
    setBusy(true);
    try {
      const scan = await api('/shield/api/scans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ targetUrl, permissionConfirmed }),
      });
      setSelectedScan(scan);
      setSelectedId(scan.id);
      window.history.pushState({}, '', `/scans?scanId=${encodeURIComponent(scan.id)}`);
      await loadOverview();
    } catch (scanError) {
      setError(scanError.message);
    } finally {
      setBusy(false);
    }
  };

  const activeScan = scans.some((scan) => ['queued', 'running'].includes(scan.status));
  const statusClass = (value) => {
    if (value === 'Passed') return 'ap-b ap-b-pass';
    if (value === 'Vulnerability Detected' || value === 'Failed' || value === 'Error') return 'ap-b ap-b-fail';
    return 'ap-b ap-b-notrun';
  };

  if (selectedId && selectedScan) {
    return (
      <>
        <button type="button" className="ap-retry" onClick={returnToHistory}>← Scan history</button>
        <div className="ap-evhdr" style={{ margin: '14px 0' }}>
          <div>
            <h2 style={{ margin: 0 }}>Scan report</h2>
            <p className="ap-derived" style={{ overflowWrap: 'anywhere' }}>{selectedScan.targetUrl}</p>
            <p className="ap-derived">Started {selectedScan.createdAt ? new Date(selectedScan.createdAt).toLocaleString() : '—'}</p>
          </div>
          <span className="ap-b ap-b-notrun">{str(selectedScan.status).toUpperCase()}</span>
        </div>
        {selectedScan.score != null && (
          <div className="ap-kpi-row">
            <div className="ap-kpi"><p className="ap-lbl">Security Score</p><p className="ap-num">{selectedScan.score}/100</p></div>
            <div className="ap-kpi"><p className="ap-lbl">Findings</p><p className="ap-num ap-num-fail">{selectedScan.findings?.length || 0}</p></div>
            <div className="ap-kpi"><p className="ap-lbl">Status</p><p className="ap-num">{str(selectedScan.status)}</p></div>
            <div className="ap-kpi"><p className="ap-lbl">Completed</p><p className="ap-num" style={{ fontSize: 14 }}>{selectedScan.completedAt ? new Date(selectedScan.completedAt).toLocaleString() : '—'}</p></div>
          </div>
        )}
        {selectedScan.error && <div className="ap-err-banner" role="alert">{selectedScan.error}</div>}
        <section className="ap-card">
          <h3>Test case status</h3>
          {(selectedScan.testResults || []).length === 0
            ? <p className="ap-empty">Results will appear after the scan starts.</p>
            : <div className="ap-table-wrap">
              <table className="ap-test-table">
                <thead><tr><th>Test case</th><th>Status</th><th>Severity</th><th>Observed result</th></tr></thead>
                <tbody>{selectedScan.testResults.map((result) => (
                  <tr key={result.caseId}>
                    <td>{str(result.name)}</td>
                    <td><span className={statusClass(result.status)}>{str(result.status)}</span></td>
                    <td>{str(result.severity) || '—'}</td>
                    <td>{str(result.summary)}</td>
                  </tr>
                ))}</tbody>
              </table>
            </div>}
        </section>
        <section className="ap-card">
          <h3>Detected findings</h3>
          {!selectedScan.findings?.length
            ? <p className="ap-empty">{selectedScan.status === 'completed' ? 'No configured security indicators were detected.' : 'Findings will appear when checks complete.'}</p>
            : <ul>{selectedScan.findings.map((finding) => (
              <li key={finding.caseId}><strong>{str(finding.severity)} · {str(finding.name)}</strong> — {str(finding.summary)}</li>
            ))}</ul>}
        </section>
      </>
    );
  }

  return (
    <>
      <div className="ap-kpi-row">
        <div className="ap-kpi"><p className="ap-lbl">Total Scans</p><p className="ap-num">{Number(summary?.totalScans) || 0}</p></div>
        <div className="ap-kpi"><p className="ap-lbl">Secure APIs</p><p className="ap-num ap-num-pass">{Number(summary?.secureApis) || 0}</p></div>
        <div className="ap-kpi"><p className="ap-lbl">Threats Detected</p><p className="ap-num ap-num-fail">{Number(summary?.threatsDetected) || 0}</p></div>
        <div className="ap-kpi"><p className="ap-lbl">Average Security Score</p><p className="ap-num">{summary?.totalScans ? `${summary.securityScore}/100` : '—'}</p></div>
      </div>
      <section className="ap-card">
        <h2>Start an API security scan</h2>
        <p className="ap-derived">No assessment runs until you submit a target and confirm authorization.</p>
        <form className="ap-auth-form" onSubmit={startScan}>
          <label>API URL
            <input type="url" name="targetUrl" maxLength="2048" placeholder="https://example.com/api" required
              value={targetUrl} onChange={(event) => setTargetUrl(event.target.value)}/>
          </label>
          <label className="ap-scan-permission">
            <input type="checkbox" checked={permissionConfirmed}
              onChange={(event) => setPermissionConfirmed(event.target.checked)} required/>
            <span>I own this API or have permission to test it.</span>
          </label>
          {error && <p className="ap-login-err" role="alert">{error}</p>}
          <button type="submit" className="ap-retry" disabled={busy || activeScan}>
            {busy ? 'Starting…' : activeScan ? 'A scan is already running' : 'Start Scan'}
          </button>
        </form>
      </section>
      <section className="ap-card">
        <div className="ap-evhdr"><h2 style={{ margin: 0 }}>Recent scans</h2>
          <button type="button" className="ap-retry" onClick={loadOverview}>Refresh</button></div>
        {loading ? <p className="ap-empty">Loading your scan history…</p>
          : scans.length === 0 ? <p className="ap-empty">No scans yet. Enter an API URL above and choose Start Scan to create your first assessment.</p>
            : <div className="ap-table-wrap"><table className="ap-test-table">
              <thead><tr><th>Target</th><th>Date</th><th>Status</th><th>Score</th><th>Findings</th><th></th></tr></thead>
              <tbody>{scans.map((scan) => (
                <tr key={scan.id}>
                  <td className="mono" style={{ overflowWrap: 'anywhere' }}>{str(scan.targetUrl)}</td>
                  <td>{scan.createdAt ? new Date(scan.createdAt).toLocaleString() : '—'}</td>
                  <td>{str(scan.status)}</td>
                  <td>{scan.score == null ? '—' : `${scan.score}/100`}</td>
                  <td>{Number(scan.threatCount) || 0}</td>
                  <td><button type="button" className="ap-retry" onClick={() => openScan(scan.id)}>View</button></td>
                </tr>
              ))}</tbody>
            </table></div>}
      </section>
    </>
  );
}

// ══════════════════════════════════════════════════════════════════════════════
// ROOT APP
// ══════════════════════════════════════════════════════════════════════════════

function App() {
  // ── The dashboard session is held by the server's HttpOnly cookie. ───────
  const [creds,      setCreds]      = useState(null);
  const [role, setRole] = useState(null);
  const [user, setUser] = useState(null);
  const [sessionReady, setSessionReady] = useState(false);
  const [loginErr,   setLoginErr]   = useState(() => {
    return '';
  });

  const initialPage = resolvePage(window.location.pathname);
  const [activeTab, setActiveTab] = useState(initialPage && initialPage !== 'login' ? initialPage : 'overview');
  const [metrics,   setMetrics]   = useState(null);
  const [events,    setEvents]    = useState([]);
  const [eventsMeta, setEventsMeta] = useState({ page: 1, limit: 100, total: 0 });
  const loadInFlight = useRef(false);
  const loadController = useRef(null);
  const [status,    setStatus]    = useState('connecting');
  const [fetchErr,  setFetchErr]  = useState('');
  const [loading,   setLoading]   = useState(false);
  const [pageData, setPageData] = useState({});
  const [accessError, setAccessError] = useState('');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [confirmAction, setConfirmAction] = useState(null);
  const [liveEnabled, setLiveEnabled] = useState(true);
  const [search, setSearch] = useState('');
  const [eventFilter, setEventFilter] = useState('all');
  const [eventFilters, setEventFilters] = useState({ from: '', to: '', endpoint: '', page: 1 });

  const navigateToPage = useCallback((page, replace = false) => {
    let targetPage = page;
    if (targetPage !== 'login' && !canAccessPage(role, targetPage)) {
      setAccessError('Your analyst role cannot access this management page.');
      targetPage = 'overview';
      replace = true;
    }
    const targetPath = targetPage === 'login' ? '/login' : PAGE_ROUTES[targetPage];
    if (!targetPath) {
      targetPage = 'overview';
      replace = true;
    }
    const path = targetPage === 'overview' ? PAGE_ROUTES.overview : (targetPage === 'login' ? '/login' : PAGE_ROUTES[targetPage]);
    if (window.location.pathname !== path) {
      window.history[replace ? 'replaceState' : 'pushState']({}, '', path);
    }
    setActiveTab(targetPage === 'login' ? 'overview' : targetPage);
    setSidebarOpen(false);
  }, [role]);

  useEffect(() => {
    let cancelled = false;
    const restoreSession = async () => {
      try {
        const response = await fetch('/shield/api/me', { credentials: 'same-origin' });
        const body = await response.json().catch(() => null);
        if (cancelled) return;
        if (response.ok && body?.user?.role) {
          setRole(body.user.role);
          setUser(body.user);
          setCreds({ key: null, token: null });
        } else {
          setRole(null);
          setUser(null);
          setCreds(null);
        }
      } catch {
        if (!cancelled) {
          setRole(null);
          setUser(null);
          setCreds(null);
        }
      } finally {
        if (!cancelled) setSessionReady(true);
      }
    };
    restoreSession();
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    if (!sessionReady) return;
    if (!creds || !role) {
      if (!['/login', '/signup'].includes(window.location.pathname)) {
        window.history.replaceState({}, '', '/login');
      }
      return;
    }
    const requestedPage = resolvePage(window.location.pathname);
    if (!requestedPage || requestedPage === 'login') {
      navigateToPage('overview', true);
      return;
    }
    if (!canAccessPage(role, requestedPage)) {
      setAccessError('Your analyst role cannot access this management page. You were returned to Overview.');
      navigateToPage('overview', true);
      return;
    }
    setActiveTab(requestedPage);
  }, [sessionReady, creds, role, navigateToPage]);

  useEffect(() => {
    const onPopState = () => {
      const page = resolvePage(window.location.pathname);
      if (!creds || !role) {
        if (window.location.pathname !== '/signup') navigateToPage('login', true);
        return;
      }
      if (!page || page === 'login') {
        navigateToPage('overview', true);
        return;
      }
      if (!canAccessPage(role, page)) {
        setAccessError('Your analyst role cannot access this management page. You were returned to Overview.');
        navigateToPage('overview', true);
        return;
      }
      setActiveTab(page);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, [creds, role, navigateToPage]);

  const ruleSummary = useMemo(() => {
    const map = new Map();
    for (const event of events) {
      const rule = str(event.ruleId);
      if (!rule) continue;
      const action = str(event.action).toUpperCase();
      const current = map.get(rule);
      map.set(rule, {
        rule,
        count: current ? current.count + 1 : 1,
        latestAction: action,
      });
    }
    return [...map.values()].sort((a, b) => b.count - a.count);
  }, [events]);

  const visibleEvents = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return events;
    return events.filter((event) =>
      [event.ip, event.route, event.requestId, event.ruleId, event.method]
        .some((value) => str(value).toLowerCase().includes(query))
    );
  }, [events, search]);

  const availableEvents = useMemo(() => {
    if (eventFilter === 'all') return visibleEvents;
    return visibleEvents.filter((event) => str(event.action).toLowerCase() === eventFilter);
  }, [eventFilter, visibleEvents]);

  const metricAlertCount = Number(metrics?.blocked) + Number(metrics?.throttled);
  const alertCount = Number.isFinite(metricAlertCount)
    ? metricAlertCount
    : events.filter((event) => ['BLOCK', 'THROTTLE'].includes(str(event.action).toUpperCase())).length;

  const changeEventFilter = (filter) => {
    setEventFilter(filter);
    setEventFilters((current) => ({ ...current, page: 1 }));
    navigateToPage('live');
  };

  const loadPageData = useCallback(async (page, key, token, pageNumber = 1) => {
    const routes = {
      rules: '/api/v1/rules',
      iplists: '/api/v1/ip-lists',
      services: '/api/v1/services',
      users: '/api/v1/users',
      audit: '/api/v1/audit-logs',
    };
    if (!routes[page] && page !== 'limits') return;
    setPageData((current) => ({ ...current, [page]: { ...current[page], loading: true, error: '' } }));
    try {
      const headers = makeHeaders(key, token);
      let data;
      let meta;
      if (page === 'limits') {
        const services = await getDashboardData('/api/v1/services?page=1&limit=100', headers);
        data = await Promise.all((Array.isArray(services) ? services : []).map(async (service) => {
          const policy = await getDashboardData(
            `/api/v1/services/${encodeURIComponent(service.id)}/policy`,
            headers,
          );
          return { ...policy, serviceName: service.name || service.slug, id: service.id };
        }));
        meta = { page: 1, limit: 100, total: data.length };
      } else {
        const result = await getDashboardData(
          `${routes[page]}?page=${pageNumber}&limit=25`,
          headers,
          true,
        );
        data = Array.isArray(result?.data) ? result.data : [];
        meta = result?.meta;
      }
      setPageData((current) => ({
        ...current,
        [page]: { loading: false, error: '', data: Array.isArray(data) ? data : [], meta },
      }));
    } catch (error) {
      setPageData((current) => ({
        ...current,
        [page]: { ...current[page], loading: false, error: error.message },
      }));
    }
  }, []);

  // ── Polling loader — takes key/token as params so it carries no closure
  //    state from an earlier render. ───────────────────────────────────────
  const load = useCallback(async (key, token) => {
    if (loadInFlight.current) return;
    loadInFlight.current = true;
    const controller = new AbortController();
    loadController.current = controller;
    const h = makeHeaders(key, token);
    try {
      const mr = await fetch('/shield/api/metrics', {
        headers: h,
        credentials: 'same-origin',
        signal: controller.signal,
      });
      if (!mr.ok) {
        setMetrics(null);
        setStatus('disconnected');
        setFetchErr(mr.status === 403
          ? 'Credentials rejected — sign out and re-enter them.'
          : `Server error (${mr.status})`);
        return;
      }
      const m = await mr.json();
      setMetrics(m);

      const eventQuery = new URLSearchParams({ page: String(eventFilters.page), limit: '100' });
      if (eventFilter !== 'all') eventQuery.set('status', eventFilter);
      if (eventFilters.from) eventQuery.set('from', eventFilters.from);
      if (eventFilters.to) eventQuery.set('to', eventFilters.to);
      if (eventFilters.endpoint) eventQuery.set('endpoint', eventFilters.endpoint);
      const er = await fetch(`/shield/api/events?${eventQuery}`, {
        headers: h,
        credentials: 'same-origin',
        signal: controller.signal,
      });
      if (!er.ok) {
        setStatus('disconnected');
        setFetchErr(er.status === 403
          ? 'Credentials rejected — sign out and re-enter them.'
          : `Server error (${er.status})`);
        return;
      }
      const ev = await er.json();
      setEvents(Array.isArray(ev?.data) ? ev.data : Array.isArray(ev) ? ev : []);
      setEventsMeta(ev?.meta || { page: 1, limit: 100, total: Array.isArray(ev?.data) ? ev.data.length : 0 });
      setStatus('live');
      setFetchErr('');
    } catch (err) {
      if (controller.signal.aborted) return;
      setStatus('disconnected');
      setFetchErr(`Network error: ${err.message}`);
    } finally {
      if (loadController.current === controller) loadController.current = null;
      loadInFlight.current = false;
    }
  }, [eventFilter, eventFilters]); // stable setters; filters select persisted event records

  const refreshAfterRequest = useCallback(async () => {
    if (!creds) return;
    while (loadInFlight.current) {
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    await load(creds.key, creds.token);
  }, [creds, load]);

  useEffect(() => {
    if (!creds) return;
    if (!liveEnabled) return;
    let cancelled = false;
    let timer;
    setStatus('connecting');
    setLoading(true);
    const poll = async () => {
      await load(creds.key, creds.token);
      if (cancelled) return;
      setLoading(false);
      timer = setTimeout(poll, 5000);
    };
    poll();
    return () => {
      cancelled = true;
      clearTimeout(timer);
      loadController.current?.abort();
    };
  }, [creds, role, load, liveEnabled]);

  useEffect(() => {
    if (!creds || !['admin', 'owner'].includes(role)) return;
    loadPageData(activeTab, creds.key, creds.token);
  }, [activeTab, creds, role, loadPageData]);

  const allowTeamEmail = async (event) => {
    event.preventDefault();
    const formElement = event.currentTarget;
    const form = new FormData(formElement);
    try {
      const response = await fetch('/api/v1/users', {
        method: 'POST',
        headers: { ...makeHeaders(creds?.key, creds?.token), 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ email: form.get('email') }),
      });
      const body = await response.json().catch(() => null);
      if (!response.ok) throw new Error(body?.message || `Could not update the Team allowlist (${response.status}).`);
      setPageData((current) => ({ ...current, users: { ...current.users, loading: false, error: '' } }));
      await loadPageData('users', creds.key, creds.token);
      formElement.reset();
    } catch (error) {
      setPageData((current) => ({ ...current, users: { ...current.users, loading: false, error: error.message } }));
    }
  };

  const removeTeamEmail = (entry) => setConfirmAction({
    title: 'Revoke administrator access?',
    message: `${entry.email} will no longer be able to sign in to API Shield.`,
    confirmLabel: 'Remove access',
    onConfirm: async () => {
      try {
        const response = await fetch(`/api/v1/users/${encodeURIComponent(entry.id)}`, {
          method: 'DELETE',
          headers: makeHeaders(creds?.key, creds?.token),
          credentials: 'same-origin',
        });
        const body = await response.json().catch(() => null);
        if (!response.ok) throw new Error(body?.message || `Could not remove access (${response.status}).`);
        await loadPageData('users', creds.key, creds.token);
      } catch (error) {
        setPageData((current) => ({ ...current, users: { ...current.users, loading: false, error: error.message } }));
      }
    },
  });

  // ── Logout ───────────────────────────────────────────────────────────────
  const logout = async () => {
    let logoutError = '';
    try {
      const response = await fetch('/shield/api/logout', { method: 'POST', credentials: 'same-origin' });
      if (!response.ok) logoutError = `Logout failed (${response.status}).`;
    } catch {
      logoutError = 'Unable to clear the server session. Please try again.';
    }
    setCreds(null);
    setRole(null);
    setUser(null);
    setMetrics(null);
    setEvents([]);
    setStatus('connecting');
    setFetchErr('');
    setLoginErr('');
    setPageData({});
    setActiveTab('overview');
    setAccessError('');
    setConfirmAction(null);
    window.history.replaceState({}, '', '/login');
    if (logoutError) setLoginErr(logoutError);
  };

  const requestLogout = () => setConfirmAction({
    title: 'Sign out of API Shield?',
    message: 'Your authenticated dashboard session will be cleared.',
    confirmLabel: 'Sign out',
    onConfirm: logout,
  });

  const confirmPendingAction = () => {
    if (!confirmAction) return;
    runConfirmedAction(true, confirmAction.onConfirm);
    setConfirmAction(null);
  };

  if (!sessionReady) {
    return <main className="ap-session-check" role="status">Checking API Shield session…</main>;
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // LOGIN PAGE
  // ═══════════════════════════════════════════════════════════════════════════
  if (!creds) {
    return (
      <AuthPanel
        initialError={loginErr}
        onSuccess={(authenticatedUser) => {
          setRole(authenticatedUser.role);
          setUser(authenticatedUser);
          setCreds({ key: null, token: null });
          setLoginErr('');
          window.history.replaceState({}, '', '/');
        }}
      />
    );
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // DASHBOARD
  // ═══════════════════════════════════════════════════════════════════════════
  return (
    <div className="app">
      <AppHeader
        status={status}
        activeTab={activeTab}
        onTab={navigateToPage}
        liveEnabled={liveEnabled}
        onLiveChange={setLiveEnabled}
        alertCount={alertCount}
        search={search}
        onSearch={setSearch}
        eventFilter={eventFilter}
        onEventFilterChange={changeEventFilter}
        onMenu={() => setSidebarOpen((open) => !open)}
        role={role}
      />
      <div className={`shell page-${activeTab.toLowerCase()}`}>
        <SidebarNav
          activeTab={activeTab}
          onTab={navigateToPage}
          onLogout={requestLogout}
          role={role}
          open={sidebarOpen}
          onClose={() => setSidebarOpen(false)}
        />
        <main>
          {fetchErr && <div className="ap-err-banner" role="alert">{fetchErr}</div>}
          {accessError && <div className="ap-err-banner" role="alert">{accessError}</div>}
          {activeTab === 'overview' && (
            <OverviewTab
              metrics={metrics}
              events={visibleEvents}
              loading={loading}
              error={fetchErr}
              onRetry={() => creds && load(creds.key, creds.token)}
            />
          )}
          {activeTab === 'live' && (
            <LiveTrafficTab
              events={availableEvents}
              loading={loading}
              error={fetchErr}
              onRetry={() => creds && load(creds.key, creds.token)}
              availableEventCount={eventsMeta.total}
              meta={eventsMeta}
              filters={{ ...eventFilters, status: eventFilter }}
              onFiltersChange={(next) => {
                if (next.status && next.status !== eventFilter) setEventFilter(next.status);
                setEventFilters((current) => ({
                  ...current,
                  from: next.from ?? current.from,
                  to: next.to ?? current.to,
                  endpoint: next.endpoint ?? current.endpoint,
                  page: next.page ?? 1,
                }));
              }}
            />
          )}
          {activeTab === 'threats' && (
            <ThreatsTab
              events={visibleEvents}
              loading={loading}
              error={fetchErr}
              onRetry={() => creds && load(creds.key, creds.token)}
            />
          )}
          {ADMIN_ONLY_PAGES.has(activeTab) && ['rules', 'limits', 'iplists', 'services', 'users', 'audit'].includes(activeTab) && (
            <GenericTab
              id={activeTab}
              state={pageData[activeTab]}
              role={role}
              onAllowEmail={allowTeamEmail}
              onRemoveEmail={removeTeamEmail}
              onRetry={(page) => creds && loadPageData(
                activeTab,
                creds.key,
                creds.token,
                page || pageData[activeTab]?.meta?.page || 1,
              )}
            />
          )}
          {activeTab === 'scans' && <ScanCenter/>}
          {activeTab === 'requestTester' && (
            <RequestTesterTab onRequestComplete={refreshAfterRequest}/>
          )}
          {activeTab === 'admin' && (
            <AdminPanel
              status={status}
              liveEnabled={liveEnabled}
              onLiveChange={setLiveEnabled}
              onLogout={requestLogout}
              user={user}
            />
          )}
        </main>
      </div>
      <ConfirmDialog
        action={confirmAction}
        onCancel={() => setConfirmAction(null)}
        onConfirm={confirmPendingAction}
      />
    </div>
  );
}

const rootElement = document.getElementById('root');
const appRoot = rootElement.__apiShieldRoot || (rootElement.__apiShieldRoot = createRoot(rootElement));
appRoot.render(<App/>);
