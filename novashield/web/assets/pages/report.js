// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
import { html, get, post, dt, num, toast, gradeBadge, sevBadge, KIND_LABEL, flag, countryName } from "../lib.js";
import { state, reload } from "../app.js";

const delta = (v) => (v === null || v === undefined || v === 0 ? "" : html` <span class="${v > 0 ? "st-pass" : "st-fail"}">(${v > 0 ? "+" : ""}${v})</span>`);

export default {
  title: "Security report",
  async load(params) {
    const days = Number(params[0]) || 7;
    return { r: await get(`/report?days=${days}`), days };
  },
  view({ r, days }) {
    const f = r.fleet;
    const a = r.attacks;
    return html`
    <div class="pagehead"><div><h1>Security report</h1><div class="sub">${dt(r.period.start)} – ${dt(r.period.end)}</div></div>
      <div class="row no-print"><div class="seg">${[[7, "7 days"], [30, "30 days"]].map(([d, l]) => html`<button class="${days === d ? "on" : ""}" data-action="days" data-d="${d}">${l}</button>`)}</div>
        <button class="btn" data-action="print">Print / PDF</button>
        ${state.me.role === "admin" ? html`<button class="btn primary" data-action="send">Send now</button>` : ""}</div></div>
    <div class="kpis" style="margin-bottom:16px">
      <div class="card kpi"><div class="label">Fleet score</div><div class="value">${f.score ?? "–"}${delta(f.delta)}</div><div class="hint">${f.systems} systems</div></div>
      <div class="card kpi"><div class="label">Open risks</div><div class="value">${f.critical_open + f.high_open}</div><div class="hint">${f.critical_open} critical · ${f.high_open} high</div></div>
      <div class="card kpi"><div class="label">Changes</div><div class="value">${f.fixed_findings} fixed</div><div class="hint">${f.new_findings} new high/critical</div></div>
      <div class="card kpi"><div class="label">Attacks</div><div class="value">${num(a.events)}</div><div class="hint">${num(a.ips)} IPs · ${num(a.blocked)} blocked</div></div>
    </div>
    <div class="card" style="margin-bottom:16px"><h3>Systems</h3>${r.hosts.length ? html`<div class="table-wrap"><table><thead><tr><th>System</th><th>Score</th><th>Critical</th><th>High</th><th>New this period</th><th>Fixed</th><th>Changed on the system</th></tr></thead><tbody>
      ${r.hosts.map((h) => html`<tr><td><a href="#/hosts/${h.id}"><b>${h.name}</b></a></td><td>${gradeBadge(h.grade)} ${h.score ?? ""}${delta(h.delta)}</td>
        <td>${h.critical || html`<span class="faint">0</span>`}</td><td>${h.high || html`<span class="faint">0</span>`}</td>
        <td class="small">${h.new.length ? h.new.map((x) => html`<div>${sevBadge(x.severity)} ${x.title}</div>`) : html`<span class="faint">–</span>`}</td>
        <td class="small">${h.fixed_count ? html`<span class="st-pass">${h.fixed_count}</span> ${h.fixed.slice(0, 3).map((x) => x.title).join(", ")}` : html`<span class="faint">–</span>`}</td>
        <td class="small" style="overflow-wrap:anywhere">${h.changes.length ? h.changes.map((c) => html`<div>${c.at.slice(0, 10)} ${c.title}: <span class="mono">${c.what}</span>${c.open ? html` <span class="pill warn">not confirmed</span>` : ""}</div>`) : html`<span class="faint">–</span>`}
          ${h.changes_count > h.changes.length ? html`<div class="muted">and ${h.changes_count - h.changes.length} more</div>` : ""}</td></tr>`)}</tbody></table></div>`
      : html`<div class="empty">No scanned systems.</div>`}</div>
    <div class="grid g2" style="margin-bottom:16px">
      <div class="card"><h3>Attacks</h3><div class="kv"><div>Events</div><div>${num(a.events)} from ${num(a.ips)} addresses</div><div>Attackers blocked</div><div>${num(a.blocked)}</div>
        <div>Honeypot sessions</div><div>${num(a.honeypot_sessions)}</div>
        <div>By type</div><div class="small">${a.by_kind.map(([k, v]) => `${KIND_LABEL[k] || k} ${num(v)}`).join(" · ") || "–"}</div>
        <div>Top origins</div><div class="small">${a.countries.map(([c, v]) => `${flag(c)} ${countryName(c)} ${v}`).join(" · ") || "–"}</div></div></div>
      <div class="card"><h3>Maintenance</h3><div class="kv"><div>Security updates pending</div><div>${num(f.security_updates)}</div><div>Critical CVEs</div><div>${num(f.critical_cves)}</div>
        <div>Automation jobs</div><div>${Object.values(r.jobs).reduce((x, y) => x + y, 0)} (${r.jobs.success || 0} ok, ${r.jobs.failed || 0} failed)</div>
        <div>AI incidents</div><div>${r.ai_incidents}</div>
        <div>Certificates < 30 days</div><div class="small">${r.certs.length ? r.certs.map((c) => `${c.name || c.host} (${c.days_left} d)`).join(", ") : "none"}</div></div></div>
    </div>
    ${r.monitors.length ? html`<div class="card"><h3>Uptime</h3><table><thead><tr><th>Monitor</th><th>Status</th><th>Uptime</th><th>Outages</th></tr></thead><tbody>
      ${r.monitors.map((m) => html`<tr><td>${m.name}</td><td><span class="pill ${m.status === "up" ? "ok" : m.status === "down" ? "bad" : ""}">${m.status}</span></td>
        <td>${m.uptime === null ? "–" : `${m.uptime.toFixed(2)}%`}</td><td>${m.incidents}</td></tr>`)}</tbody></table></div>` : ""}`;
  },
  actions: {
    days(el) { location.hash = `#/report/${el.dataset.d}`; },
    print() { window.print(); },
    async send() { const r = await post("/report/send"); toast(`Report sent to channels subscribed to "Weekly security report": ${r.summary}`, "ok"); },
  },
};
