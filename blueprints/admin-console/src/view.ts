/**
 * Zero-CDN server-rendered HTML operator dashboard, CSS, and safe DOM script.
 *
 * Security invariants:
 * - Zero external scripts, fonts, or CDN dependencies.
 * - All interpolated SSR strings are escaped via `escapeHtml`.
 * - Client script uses strict DOM creation (`createElement`, `textContent`, `replaceChildren`)
 *   and never writes raw HTML strings.
 */

import { MCP_PROTOCOL_VERSION, type McpToolDefinition } from "./mcp.js";
import type {
  AdminOverview,
  AuditEventRecord,
  SavedQueryRecord,
  WaitlistLeadLike,
  WaitlistStatsLike,
} from "./types.js";

export function escapeHtml(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;")
    .replaceAll("`", "&#96;");
}

function formatUtc(ms: number): string {
  if (!Number.isFinite(ms)) return "Invalid timestamp";
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "Invalid timestamp";
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export interface DashboardRenderData {
  readonly origin: string;
  readonly operatorEmail: string;
  readonly overview: AdminOverview;
  readonly auditEvents: readonly AuditEventRecord[];
  readonly savedQueries: readonly SavedQueryRecord[];
  readonly waitlistStats: WaitlistStatsLike | null;
  readonly waitlistLeads: readonly WaitlistLeadLike[];
  readonly mcpTools: readonly McpToolDefinition[];
}

export function renderAdminDashboardHtml(data: DashboardRenderData): string {
  const { overview, waitlistStats, waitlistLeads, savedQueries, auditEvents, mcpTools } = data;
  const mcpUrl = `${data.origin}/mcp`;
  const mcpSnippet = JSON.stringify(
    {
      mcpServers: {
        "admin-console": {
          url: mcpUrl,
          transport: "streamable-http",
        },
      },
    },
    null,
    2,
  );

  const unitRows =
    overview.units.length === 0
      ? '<tr><td colspan="5" class="muted">No custom units registered yet. Use POST /admin/api/units or RPC registerUnit().</td></tr>'
      : overview.units
          .map(
            (u) =>
              `<tr><td><code>${escapeHtml(u.slug)}</code></td><td>${escapeHtml(u.name)}</td><td>${escapeHtml(u.category)}</td><td><code>${escapeHtml(u.bindingName ?? "—")}</code></td><td>${escapeHtml(u.summary || "—")}</td></tr>`,
          )
          .join("");

  const waitlistSection =
    waitlistStats !== null
      ? `<section id="waitlist" class="panel">
  <h2>Waitlist Control</h2>
  <div class="stats">
    <div class="stat"><span>Admitted</span><strong id="wl-admitted">${escapeHtml(String(waitlistStats.totalAdmitted))}</strong></div>
    <div class="stat"><span>Waitlisted</span><strong id="wl-waitlisted">${escapeHtml(String(waitlistStats.totalWaitlisted))}</strong></div>
    <div class="stat"><span>This hour (${escapeHtml(waitlistStats.currentHourBucket)})</span><strong id="wl-hour">${escapeHtml(String(waitlistStats.currentHourAdmitted))}</strong></div>
    <div class="stat"><span>Signups</span><strong id="wl-enabled">${waitlistStats.policy.signupsEnabled ? "Open" : "Paused"}</strong><small>Total cap: ${escapeHtml(String(waitlistStats.policy.totalCap))} · Hourly cap: ${escapeHtml(String(waitlistStats.policy.hourlyCap))}</small></div>
  </div>
  <div class="actions-grid">
    <form id="wl-promote-form" class="inline-form">
      <label for="wl-promote-count">Promote oldest FIFO</label>
      <input id="wl-promote-count" name="count" type="number" min="1" max="1000" value="5" required>
      <button type="submit" class="primary">Promote</button>
    </form>
    <form id="wl-admit-form" class="inline-form">
      <label for="wl-admit-emails">Admit emails</label>
      <input id="wl-admit-emails" name="emails" type="text" placeholder="alice@example.com, bob@example.com" required>
      <button type="submit">Admit</button>
    </form>
  </div>
  <p id="wl-status" class="status" role="status" aria-live="polite"></p>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Email</th><th>Status</th><th>Source</th><th>Attempts</th><th>Created</th></tr></thead>
      <tbody id="wl-leads-body">${
        waitlistLeads.length === 0
          ? '<tr><td colspan="5" class="muted">No leads yet.</td></tr>'
          : waitlistLeads
              .map(
                (l) =>
                  `<tr><td>${escapeHtml(l.email)}</td><td><span class="badge">${escapeHtml(l.status)}</span></td><td>${escapeHtml(l.source)}</td><td>${escapeHtml(String(l.attempts))}</td><td><code>${escapeHtml(formatUtc(l.createdAt))}</code></td></tr>`,
              )
              .join("")
      }</tbody>
    </table>
  </div>
</section>`
      : "";

  const savedQueryRows =
    savedQueries.length === 0
      ? '<tr><td colspan="4" class="muted">No saved read-only queries yet.</td></tr>'
      : savedQueries
          .map(
            (q) =>
              `<tr data-query-id="${escapeHtml(q.id)}"><td>${escapeHtml(q.name)}</td><td><code>${escapeHtml(q.sql)}</code></td><td>${escapeHtml(q.createdBy)}</td><td><button type="button" class="load-query" data-sql="${escapeHtml(q.sql)}">Load</button> <button type="button" class="delete-query" data-id="${escapeHtml(q.id)}">Delete</button></td></tr>`,
          )
          .join("");

  const auditRows =
    auditEvents.length === 0
      ? '<tr><td colspan="5" class="muted">No audit events recorded yet.</td></tr>'
      : auditEvents
          .map(
            (e) =>
              `<tr><td><code>${escapeHtml(formatUtc(e.createdAt))}</code></td><td>${escapeHtml(e.actorEmail)}</td><td><code>${escapeHtml(e.action)}</code></td><td><code>${escapeHtml(e.target)}</code></td><td><span class="badge">${escapeHtml(e.result)}</span></td></tr>`,
          )
          .join("");

  const toolItems = mcpTools
    .map(
      (t) =>
        `<li><code>${escapeHtml(t.name)}</code> — ${escapeHtml(t.description)}</li>`,
    )
    .join("");

  const navWaitlist = waitlistStats !== null ? '<a href="#waitlist">Waitlist</a>' : "";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>Admin Console</title>
  <link rel="stylesheet" href="/console.css">
  <script src="/console.js" defer></script>
</head>
<body>
  <aside class="sidebar">
    <div class="brand">
      <strong>Admin Console</strong>
      <small>${escapeHtml(data.operatorEmail)}</small>
    </div>
    <nav aria-label="Console sections">
      <a href="#overview" aria-current="page">Overview</a>
      ${navWaitlist}
      <a href="#sql">SQL Explorer</a>
      <a href="#audit">Audit Log</a>
      <a href="#mcp">MCP Server</a>
    </nav>
  </aside>
  <main>
    <section id="overview" class="panel">
      <h1>Operations Overview</h1>
      <div class="stats">
        <div class="stat"><span>Audit Events</span><strong id="stat-audit">${escapeHtml(String(overview.auditCount))}</strong><small>Append-only</small></div>
        <div class="stat"><span>Saved Queries</span><strong id="stat-queries">${escapeHtml(String(overview.savedQueryCount))}</strong><small>Read-only SELECT</small></div>
        <div class="stat"><span>Registered Units</span><strong id="stat-units">${escapeHtml(String(overview.registeredUnitCount))}</strong><small>KeystoneDB</small></div>
        <div class="stat"><span>Waitlist RPC</span><strong>${overview.capabilities.waitlistBound ? "Bound" : "Not bound"}</strong><small>WAITLIST binding</small></div>
        <div class="stat"><span>Analytics SQL</span><strong>${overview.capabilities.analyticsBound ? "Bound" : "Not bound"}</strong><small>ANALYTICS_SQL</small></div>${
          overview.keystone !== undefined
            ? `<div class="stat"><span>KeystoneDB Shards</span><strong>${escapeHtml(String(overview.keystone.shardCount))}</strong><small>${escapeHtml(String(overview.keystone.totalRows))} rows</small></div>`
            : ""
        }
      </div>
      <h2>Connected Units</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Slug</th><th>Name</th><th>Category</th><th>Binding</th><th>Summary</th></tr></thead>
          <tbody>${unitRows}</tbody>
        </table>
      </div>
    </section>

    ${waitlistSection}

    <section id="sql" class="panel">
      <h2>Read-Only SQL Explorer</h2>
      <p class="muted">Strictly read-only <code>SELECT</code> queries only. Write, DDL, PRAGMA, ATTACH, comment, and multi-statement queries are rejected.</p>
      <form id="sql-form" class="stack-form">
        <label for="sql-input">SQL Query</label>
        <textarea id="sql-input" name="sql" rows="4" placeholder="SELECT timestamp, blob1 AS event, SUM(double1) AS total FROM events GROUP BY timestamp, blob1 LIMIT 50"></textarea>
        <div class="row-actions">
          <button type="submit" class="primary" ${overview.capabilities.analyticsBound ? "" : "disabled"}>Run Read-Only SQL</button>
          <input id="save-query-name" type="text" placeholder="Saved query name">
          <button type="button" id="save-query-btn">Save Query</button>
        </div>
      </form>
      <p id="sql-status" class="status" role="status" aria-live="polite"></p>
      <div id="sql-results-wrap" class="table-wrap" hidden>
        <table>
          <thead id="sql-results-head"></thead>
          <tbody id="sql-results-body"></tbody>
        </table>
      </div>
      <h3>Saved Queries</h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Name</th><th>SQL</th><th>Author</th><th>Actions</th></tr></thead>
          <tbody id="saved-queries-body">${savedQueryRows}</tbody>
        </table>
      </div>
    </section>

    <section id="audit" class="panel">
      <div class="panel-head">
        <h2>Append-Only Audit Log</h2>
        <button type="button" id="refresh-audit-btn">Refresh</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Target</th><th>Result</th></tr></thead>
          <tbody id="audit-body">${auditRows}</tbody>
        </table>
      </div>
    </section>

    <section id="mcp" class="panel">
      <h2>MCP Connection Info</h2>
      <p>Endpoint: <code>${escapeHtml(mcpUrl)}</code> (Protocol <code>${escapeHtml(MCP_PROTOCOL_VERSION)}</code>, Cloudflare Access protected)</p>
      <pre><code>${escapeHtml(mcpSnippet)}</code></pre>
      <h3>Exposed Tools (${mcpTools.length})</h3>
      <ul class="tool-list">${toolItems}</ul>
    </section>
  </main>
</body>
</html>`;
}

export const CONSOLE_CSS = `
:root {
  color-scheme: light dark;
  --bg: #ffffff;
  --ink: #111111;
  --muted: #52525b;
  --line: #e4e4e7;
  --fill: #f4f4f5;
  --accent: #18181b;
  --accent-ink: #fafafa;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0c0c0e;
    --ink: #f4f4f5;
    --muted: #a1a1aa;
    --line: #27272a;
    --fill: #18181b;
    --accent: #f4f4f5;
    --accent-ink: #09090b;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  display: grid;
  grid-template-columns: 220px minmax(0, 1fr);
  min-height: 100svh;
  background: var(--bg);
  color: var(--ink);
  font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
.sidebar {
  border-right: 1px solid var(--line);
  padding: 20px 12px;
  position: sticky;
  top: 0;
  height: 100svh;
}
.brand { padding: 0 8px 18px; border-bottom: 1px solid var(--line); margin-bottom: 14px; }
.brand strong { display: block; font-size: 15px; letter-spacing: -0.02em; }
.brand small { color: var(--muted); word-break: break-all; }
nav { display: grid; gap: 4px; }
nav a {
  display: block;
  padding: 8px 10px;
  border-radius: 6px;
  text-decoration: none;
  color: inherit;
  font-weight: 500;
}
nav a:hover { background: var(--fill); }
nav a[aria-current="page"] { background: var(--accent); color: var(--accent-ink); }
main { min-width: 0; padding: 24px; max-width: 1120px; }
.panel { padding-bottom: 28px; margin-bottom: 28px; border-bottom: 1px solid var(--line); }
.panel:last-child { border-bottom: 0; }
.panel-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 10px; }
h1 { font-size: 22px; margin: 0 0 14px; letter-spacing: -0.02em; }
h2 { font-size: 17px; margin: 0 0 10px; letter-spacing: -0.015em; }
h3 { font-size: 14px; margin: 16px 0 8px; }
.muted { color: var(--muted); }
.stats {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(160px, 1fr));
  gap: 12px;
  margin: 10px 0 18px;
}
.stat { border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; background: var(--fill); }
.stat span { display: block; font-size: 12px; color: var(--muted); }
.stat strong { display: block; font-size: 20px; margin: 2px 0; }
.stat small { color: var(--muted); font-size: 12px; }
.table-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 8px; }
table { width: 100%; border-collapse: collapse; text-align: left; }
th, td { padding: 8px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
tr:last-child td { border-bottom: 0; }
th { background: var(--fill); font-size: 12px; text-transform: uppercase; letter-spacing: 0.03em; color: var(--muted); white-space: nowrap; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
pre { background: var(--fill); border: 1px solid var(--line); border-radius: 8px; padding: 12px; overflow-x: auto; }
.badge { display: inline-block; padding: 2px 7px; border-radius: 999px; background: var(--fill); border: 1px solid var(--line); font-size: 12px; }
.stack-form { display: grid; gap: 10px; margin-bottom: 12px; }
.inline-form { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.actions-grid { display: grid; gap: 10px; margin: 12px 0; }
.row-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
input, textarea, button {
  font: inherit;
  color: inherit;
  background: var(--bg);
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 6px 10px;
}
textarea { width: 100%; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
button { cursor: pointer; }
button.primary { background: var(--accent); color: var(--accent-ink); border-color: var(--accent); }
button:disabled { opacity: 0.5; cursor: not-allowed; }
.status { min-height: 1.4em; color: var(--muted); margin: 8px 0; }
.tool-list { padding-left: 18px; display: grid; gap: 6px; }
[hidden] { display: none !important; }
@media (max-width: 720px) {
  body { grid-template-columns: 1fr; }
  .sidebar { position: static; height: auto; border-right: 0; border-bottom: 1px solid var(--line); }
  nav { grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); }
}
`;

export const CONSOLE_JS = `
(function () {
  const qs = (sel) => document.querySelector(sel);

  async function api(path, options) {
    const res = await fetch(path, {
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      ...options,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || "Request failed (" + res.status + ")");
    }
    return data;
  }

  function appendCell(tr, text, asCode) {
    const td = document.createElement("td");
    if (asCode) {
      const code = document.createElement("code");
      code.textContent = String(text ?? "");
      td.appendChild(code);
    } else {
      td.textContent = String(text ?? "");
    }
    tr.appendChild(td);
  }

  async function refreshAudit() {
    const tbody = qs("#audit-body");
    if (!tbody) return;
    const data = await api("/admin/api/audit?limit=50&order=desc", { method: "GET" });
    const rows = [];
    for (const ev of data.events || []) {
      const tr = document.createElement("tr");
      const ts = new Date(ev.createdAt);
      const formattedTs = Number.isNaN(ts.getTime())
        ? "Invalid timestamp"
        : ts.toISOString().replace("T", " ").slice(0, 19) + " UTC";
      appendCell(tr, formattedTs, true);
      appendCell(tr, ev.actorEmail, false);
      appendCell(tr, ev.action, true);
      appendCell(tr, ev.target, true);
      appendCell(tr, ev.result, false);
      rows.push(tr);
    }
    tbody.replaceChildren(...rows);
    const statAudit = qs("#stat-audit");
    if (statAudit && typeof data.count === "number") {
      statAudit.textContent = String(data.count);
    }
  }

  const sqlForm = qs("#sql-form");
  const sqlInput = qs("#sql-input");
  const sqlStatus = qs("#sql-status");
  if (sqlForm && sqlInput) {
    sqlForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (sqlStatus) sqlStatus.textContent = "Running query...";
      try {
        const res = await api("/admin/api/sql", {
          method: "POST",
          body: JSON.stringify({ sql: sqlInput.value }),
        });
        const head = qs("#sql-results-head");
        const body = qs("#sql-results-body");
        const wrap = qs("#sql-results-wrap");
        if (head && body && wrap) {
          const headRow = document.createElement("tr");
          for (const col of res.columns || []) {
            const th = document.createElement("th");
            th.textContent = col;
            headRow.appendChild(th);
          }
          head.replaceChildren(headRow);
          const bodyRows = [];
          for (const row of res.rows || []) {
            const tr = document.createElement("tr");
            for (const col of res.columns || []) {
              appendCell(tr, row[col], false);
            }
            bodyRows.push(tr);
          }
          body.replaceChildren(...bodyRows);
          wrap.hidden = false;
        }
        if (sqlStatus) {
          sqlStatus.textContent = "Returned " + res.rowCount + " rows in " + res.durationMs + " ms.";
        }
      } catch (err) {
        if (sqlStatus) sqlStatus.textContent = err instanceof Error ? err.message : String(err);
      }
    });
  }

  const saveQueryBtn = qs("#save-query-btn");
  const saveQueryName = qs("#save-query-name");
  if (saveQueryBtn && saveQueryName && sqlInput) {
    saveQueryBtn.addEventListener("click", async () => {
      if (sqlStatus) sqlStatus.textContent = "Saving query...";
      try {
        await api("/admin/api/queries", {
          method: "POST",
          body: JSON.stringify({ name: saveQueryName.value, sql: sqlInput.value }),
        });
        if (sqlStatus) sqlStatus.textContent = "Query saved.";
        location.reload();
      } catch (err) {
        if (sqlStatus) sqlStatus.textContent = err instanceof Error ? err.message : String(err);
      }
    });
  }

  document.addEventListener("click", async (event) => {
    const target = event.target;
    if (!(target instanceof HTMLElement)) return;
    if (target.classList.contains("load-query") && sqlInput) {
      sqlInput.value = target.dataset.sql || "";
    }
    if (target.classList.contains("delete-query")) {
      const id = target.dataset.id;
      if (!id) return;
      try {
        await api("/admin/api/queries/" + encodeURIComponent(id), { method: "DELETE" });
        location.reload();
      } catch (err) {
        if (sqlStatus) sqlStatus.textContent = err instanceof Error ? err.message : String(err);
      }
    }
  });

  const promoteForm = qs("#wl-promote-form");
  const wlStatus = qs("#wl-status");
  if (promoteForm) {
    promoteForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = qs("#wl-promote-count");
      const count = input ? Number(input.value) : 1;
      try {
        const res = await api("/admin/api/waitlist/promote", {
          method: "POST",
          body: JSON.stringify({ count }),
        });
        if (wlStatus) wlStatus.textContent = "Promoted " + res.promotedCount + " leads.";
        await refreshAudit();
      } catch (err) {
        if (wlStatus) wlStatus.textContent = err instanceof Error ? err.message : String(err);
      }
    });
  }

  const admitForm = qs("#wl-admit-form");
  if (admitForm) {
    admitForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = qs("#wl-admit-emails");
      const emails = (input ? input.value : "")
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      try {
        const res = await api("/admin/api/waitlist/admit", {
          method: "POST",
          body: JSON.stringify({ emails }),
        });
        if (wlStatus) wlStatus.textContent = "Admitted " + res.admittedCount + " emails.";
        await refreshAudit();
      } catch (err) {
        if (wlStatus) wlStatus.textContent = err instanceof Error ? err.message : String(err);
      }
    });
  }

  const refreshAuditBtn = qs("#refresh-audit-btn");
  if (refreshAuditBtn) {
    refreshAuditBtn.addEventListener("click", () => {
      void refreshAudit();
    });
  }
})();
`;
