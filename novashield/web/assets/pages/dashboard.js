// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
import { html, get, post, gauge, barChart, gradeBadge, sevBadge, healthPill, statusDot, scoreBar, ago, num, KIND_LABEL, toast } from "../lib.js";

export default {
  title: "Dashboard",
  refresh: 15000,
  async load() {
    const [d, s] = await Promise.all([get("/dashboard"), get("/shield/overview")]);
    return { d, s };
  },
  view({ d, s }) {
    const attacksBy = Object.entries(d.attacks.by_kind || {}).sort((a, b) => b[1] - a[1]);
    const hours = Array.from({ length: 24 }, (_, i) => (i === 23 ? "now" : `${23 - i}h ago`));
    const modeCls = d.shield_mode === "protect" ? "ok" : d.shield_mode === "monitor" ? "warn" : "bad";
    return html`
    <div class="pagehead">
      <div><h1>Security command center</h1><div class="sub">${d.hosts.total} systems · ${d.hosts.online} online · Active Shield
        <span class="pill ${modeCls}">${d.shield_mode}</span></div></div>
      <div class="row"><button class="btn" data-action="scanAll">⟳ Scan all</button><a class="btn primary" href="#/hosts/new">＋ Add system</a></div>
    </div>
    ${d.hosts.total === 0 ? html`<div class="card glow" style="margin-bottom:16px"><h2>Welcome to NovaShield ✦</h2>
      <p class="muted">Add your first system: a Linux server (VPS, root server, Raspberry Pi, NAS ...) over SSH for the full audit,
      hardening and live protection, or any device / website for network checks. Use <a href="#/discovery">Discovery</a> to find devices on your local network.</p>
      <a class="btn primary" href="#/hosts/new">＋ Add your first system</a></div>` : ""}
    ${(d.self || []).map((p) => html`<div class="notice ${p.core ? "bad" : "warn"}">⚠ <b>${p.text}</b>${p.minutes ? ` for ${p.minutes} minutes` : ""}${p.error ? html`: <span class="mono small">${p.error}</span>` : ""}.${p.core ? " Your systems are not monitored while this lasts." : ""} The container's log says more.</div>`)}
    ${d.hosts.hostkey_mismatch ? html`<div class="notice bad">⚠ ${d.hosts.hostkey_mismatch} system(s) presented a <b>changed SSH host key</b>. NovaShield stopped connecting to them. Check the <a href="#/hosts">systems list</a>.</div>` : ""}
    <div class="grid" style="grid-template-columns: 320px 1fr; margin-bottom:16px">
      <div class="card glow"><h4>Fleet security</h4>
        <div class="hero-score">${gauge(d.fleet_score, d.fleet_score === null ? null : gradeOf(d.fleet_score))}
          <div><div class="muted small">Grades</div>${Object.keys(d.grades).length ? Object.entries(d.grades).sort().map(([g, n]) => html`<div class="row" style="gap:6px;margin:4px 0">${gradeBadge(g, "sm")}<span>${n}</span></div>`) : html`<div class="faint">no scans yet</div>`}</div>
        </div>
      </div>
      <div class="kpis">
        ${kpi("Systems online", `${d.hosts.online}/${d.hosts.total}`, d.hosts.offline ? `${d.hosts.offline} offline` : "all reachable")}
        ${kpi("Fleet health", d.fleet_health ?? "–", `${d.health.healthy} healthy · ${d.health.degraded} degraded · ${d.health.critical} critical`)}
        ${kpi("Attacks (24h)", num(d.attacks.total_24h), `${d.attacks.unique_ips_24h} source IPs`)}
        ${kpi("Blocked attackers", num(d.attacks.blocked_now), `${d.hosts.shielded} systems shielded`)}
        ${kpi("Security updates", num(d.updates.security), `${num(d.updates.total)} updates pending`)}
        ${kpi("Fixable CVEs", num(d.updates.critical_cves + d.updates.high_cves), `${d.updates.critical_cves} critical · ${d.updates.high_cves} high`)}
        ${kpi("Open critical/high", num((d.severity_counts.critical || 0) + (d.severity_counts.high || 0)), `${d.severity_counts.medium || 0} medium findings`)}
        ${kpi("Jobs running", d.jobs_running, d.new_devices ? `${d.new_devices} new network devices` : "automation idle")}
      </div>
    </div>
    <div class="grid g2" style="margin-bottom:16px">
      <div class="card"><div class="head"><h3>Attacks · last 24 hours</h3><a href="#/shield" class="small">Active Shield →</a></div>
        ${barChart(d.attacks.timeline, { labels: hours, color: "#7c5cff" })}
        <div class="legend" style="margin-top:8px">${attacksBy.length ? attacksBy.slice(0, 8).map(([k, v]) => html`<span><b>${num(v)}</b> ${KIND_LABEL[k] || k}</span>`) : html`<span>No attacks recorded</span>`}</div>
      </div>
      <div class="card"><div class="head"><h3>Top risks across the fleet</h3></div>
        ${d.top_risks.length ? html`<table><tbody>${d.top_risks.slice(0, 7).map((r) => html`<tr><td>${sevBadge(r.severity)}</td><td>${r.title}</td><td class="muted nowrap">${r.hosts} system${r.hosts > 1 ? "s" : ""}</td></tr>`)}</tbody></table>`
          : html`<div class="empty">No open risks 🎉</div>`}
      </div>
    </div>
    <div class="card" style="margin-bottom:16px"><div class="head"><h3>Ranking · weakest first</h3><a href="#/hosts" class="small">All systems →</a></div>
      ${d.ranking.length ? html`<div class="table-wrap"><table><thead><tr><th></th><th>System</th><th>Grade</th><th style="width:22%">Security</th><th>Health</th><th>Critical</th><th>High</th><th>OS</th></tr></thead><tbody>
        ${d.ranking.map((h) => html`<tr class="click" data-action="go" data-href="/hosts/${h.id}"><td>${statusDot(h.status)}</td><td><b>${h.name}</b></td>
          <td>${gradeBadge(h.grade, "sm")}</td><td><div class="row" style="gap:8px"><div class="grow">${scoreBar(h.score)}</div><span class="small">${h.score ?? "–"}</span></div></td>
          <td>${healthPill(h.health_status)}</td><td>${h.critical ? html`<span class="badge sev-critical">${h.critical}</span>` : html`<span class="faint">0</span>`}</td>
          <td>${h.high ? html`<span class="badge sev-high">${h.high}</span>` : html`<span class="faint">0</span>`}</td><td class="muted small">${h.os || (h.kind === "endpoint" ? "network device" : "")}</td></tr>`)}
      </tbody></table></div>` : html`<div class="empty">No systems yet</div>`}
    </div>
    <div class="grid g3">
      <div class="card"><h3>Live attack feed</h3><div class="feed">${d.recent_attacks.length ? d.recent_attacks.map((e) => html`<div class="item"><span class="t">${ago(e.ts)}</span>
        <span><b class="mono">${e.ip}</b> · ${KIND_LABEL[e.kind] || e.kind} ×${e.count} <span class="faint">→ ${e.host}</span></span></div>`) : html`<div class="empty">Quiet so far</div>`}</div></div>
      <div class="card">${(d.alarms || []).length ? html`<h3>Active alarms</h3><div class="feed" style="margin-bottom:14px">${d.alarms.map((a) => html`<div class="item">
          <span class="t"><span class="pill ${a.level === "crit" ? "bad" : "warn"}">${a.level === "crit" ? "critical" : "warning"}</span></span>
          <span><a href="#/hosts/${a.host_id}">${a.host}</a> · ${a.title} <b>${a.value === null || a.value === undefined ? "" : `${a.value}${a.unit || ""}`}</b>
            <div class="small faint">since ${ago(a.since)}</div>${a.detail ? html`<details class="small" data-key="${a.host_id} ${a.title}"><summary>Details and suggested rule</summary><pre class="small" style="white-space:pre-wrap;margin:4px 0 0">${a.detail}</pre></details>` : ""}</span></div>`)}</div>` : ""}
        ${(d.internet_exposure || []).length ? html`<h3>Visible from the internet</h3><div class="feed" style="margin-bottom:14px">${d.internet_exposure.map((x) => html`<div class="item">
          <span class="t">${x.vulns ? html`<span class="pill bad">${x.vulns} CVE</span>` : html`<span class="pill">${x.ports.length} ports</span>`}</span>
          <span><a href="#/hosts/${x.host_id}/network">${x.host}</a> <span class="mono small faint">${x.ip}</span><div class="small muted mono">${x.ports.join(", ")}${x.tags.length ? " · " + x.tags.join(", ") : ""}</div></span></div>`)}</div>` : ""}
        <h3>Expiring certificates</h3>${d.certs_expiring.length ? html`<div class="feed">${d.certs_expiring.map((c) => html`<div class="item"><span class="t ${c.days_left < 7 ? "st-fail" : "st-warn"}">${c.days_left}d</span><a href="#/hosts/${c.host_id}">${c.host}</a></div>`)}</div>` : html`<div class="empty">All certificates valid for 30+ days</div>`}
        <h3 style="margin-top:16px">Protected systems</h3><div class="feed">${s.hosts.length ? s.hosts.map((h) => html`<div class="item"><span class="t">${h.shield_enabled ? html`<span class="pill ok">shield</span>` : html`<span class="pill">off</span>`}</span>
          <span><a href="#/hosts/${h.id}">${h.name}</a> ${h.realtime && h.realtime.connected ? html`<span class="pill cyan">● realtime</span>` : ""}</span></div>`) : html`<div class="empty">No Linux systems</div>`}</div></div>
      <div class="card"><h3>Recent activity</h3><div class="feed">${d.recent.map((a) => html`<div class="item"><span class="t">${ago(a.ts)}</span><span><b>${a.actor}</b> <span class="muted">${a.action}</span> ${a.target}</span></div>`)}</div></div>
    </div>`;
  },
  actions: {
    async scanAll() { const r = await post("/scan-all"); toast(`Scanning ${r.started} systems`, "ok"); },
  },
};

function kpi(label, value, hint) {
  return html`<div class="card kpi"><div class="label">${label}</div><div class="value">${value}</div><div class="hint">${hint}</div></div>`;
}
function gradeOf(s) { return s >= 95 ? "A+" : s >= 90 ? "A" : s >= 80 ? "B" : s >= 70 ? "C" : s >= 60 ? "D" : s >= 50 ? "E" : "F"; }
