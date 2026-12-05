// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
import { html, get, post, put, del, ago, dt, num, toast, formData, confirmDialog, csv, KIND_LABEL } from "../lib.js";
import { state, reload } from "../app.js";

const MODES = [
  ["off", "Off", "No detection decisions. Logs are still collected."],
  ["monitor", "Monitor", "Detect and alert, recommend blocks - nothing is blocked automatically."],
  ["protect", "Protect", "Automatically block attackers on every shielded system (escalating bans)."],
];

export default {
  title: "Active Shield",
  refresh: 10000,
  async load(params) {
    if (params[0] === "ip" && params[1]) return { ipView: await get(`/shield/ips/${encodeURIComponent(params[1])}`), ip: params[1] };
    const [o, s] = await Promise.all([get("/shield/overview"), get("/settings")]);
    return { o, s: s.values };
  },
  view(d) {
    if (d.ipView) return ipDetail(d);
    const { o, s } = d;
    const kinds = Object.entries(o.counts.by_kind).sort((a, b) => b[1] - a[1]);
    return html`
    <div class="pagehead"><div><h1>Active Shield</h1><div class="sub">Fleet-wide intrusion prevention: an attacker seen on one system is blocked on all of them.</div></div>
      <button class="btn" data-action="sync">⟳ Sync all systems</button></div>
    <div class="grid" style="grid-template-columns: 1.3fr 1fr; margin-bottom:16px">
      <div class="card glow"><h4>Protection mode</h4><div class="seg" style="margin:6px 0 10px">${MODES.map(([k, l]) => html`<button class="${o.mode === k ? "on" : ""}" data-action="mode" data-v="${k}">${l}</button>`)}</div>
        <p class="muted">${(MODES.find((m) => m[0] === o.mode) || MODES[1])[2]}</p>
        <div class="kv"><div>Block threshold</div><div>score ≥ ${o.threshold}</div><div>Ban durations</div><div>${(s.shield_ban_hours || []).map((h) => (h >= 24 ? `${h / 24}d` : `${h}h`)).join(" → ")} (repeat offenders)</div>
        <div>AI crawlers</div><div>${s.shield_block_ai_crawlers ? "blocked" : "allowed (reported only)"}</div><div>Realtime log streaming</div><div>${s.realtime_enabled ? "on" : "off"}</div>
        <div>Never blocked</div><div class="small">private ranges${s.shield_protect_private ? "" : " (disabled!)"}, Cloudflare edge, your systems, admin login IPs${(s.shield_allowlist || []).length ? ", " + s.shield_allowlist.join(", ") : ""}</div></div></div>
      <div class="kpis" style="grid-template-columns: 1fr 1fr">
        <div class="card kpi"><div class="label">Blocked now</div><div class="value">${num(o.counts.blocked)}</div><div class="hint">fleet-wide</div></div>
        <div class="card kpi"><div class="label">Watched IPs</div><div class="value">${num(o.counts.observed)}</div><div class="hint">below threshold</div></div>
        <div class="card kpi"><div class="label">Events (24h)</div><div class="value">${num(o.counts.events_24h)}</div><div class="hint">${kinds.slice(0, 2).map(([k, v]) => `${KIND_LABEL[k] || k}: ${v}`).join(" · ")}</div></div>
        <div class="card kpi"><div class="label">Honeypot ports</div><div class="value">${o.honeypot_ports.length || "–"}</div><div class="hint">${o.honeypot_ports.join(", ") || "configure in settings"}</div></div>
      </div>
    </div>
    <div class="grid g2" style="margin-bottom:16px">
      <div class="card"><h3>Block / allow manually</h3>
        <form data-form="block" class="row" style="align-items:end"><div class="field grow"><label>IP address</label><input name="ip" required placeholder="203.0.113.7"></div>
          <div class="field" style="width:110px"><label>Hours</label><input name="hours" type="number" value="24"></div>
          <div class="field grow"><label>Note</label><input name="note" placeholder="optional"></div><div class="field"><button class="btn danger">Block</button></div></form>
        <form data-form="allow" class="row" style="align-items:end"><div class="field grow"><label>Never block this IP / CIDR</label><input name="cidr" required placeholder="198.51.100.0/24 (your office)"></div>
          <div class="field"><button class="btn">Add to allowlist</button></div></form></div>
      <div class="card"><h3>Shielded systems</h3><table><thead><tr><th>System</th><th>Shield</th><th>Realtime</th><th>Last sync</th></tr></thead><tbody>
        ${o.hosts.map((h) => html`<tr class="click" data-action="go" data-href="/hosts/${h.id}/network"><td>${h.name}</td>
          <td>${h.shield_enabled ? html`<span class="pill ${String(h.shield_status).startsWith("error") ? "bad" : "ok"}" title="${h.shield_status}">${String(h.shield_status || "pending").slice(0, 24)}</span>` : html`<span class="pill">off</span>`}</td>
          <td>${h.realtime ? (h.realtime.connected ? html`<span class="pill cyan">● live · ${num(h.realtime.lines)} lines</span>` : html`<span class="pill warn" title="${h.realtime.error}">reconnecting</span>`) : html`<span class="pill">off</span>`}</td>
          <td class="small muted">${ago(h.shield_last_sync)}</td></tr>`)}</tbody></table></div>
    </div>
    <div class="card" style="margin-bottom:16px"><div class="head"><h3>Attacker database</h3><span class="small muted">sorted by current (decaying) threat score</span></div>
      ${o.top.length ? html`<div class="table-wrap" data-keep-scroll style="max-height:620px;overflow:auto"><table><thead><tr><th>IP</th><th>Score</th><th>Status</th><th>Attack types</th><th>Systems</th><th>Events</th><th>Last seen</th><th></th></tr></thead><tbody>
      ${o.top.map((t) => html`<tr><td><a class="mono" href="#/shield/ip/${t.ip}">${t.ip}</a></td><td><b>${t.current_score}</b></td>
        <td>${t.status === "blocked" ? html`<span class="pill bad">blocked ${t.blocked_until ? "· " + ago(t.blocked_until).replace("in ", "") + " left" : ""}</span>` : t.protected ? html`<span class="pill violet">protected</span>` : html`<span class="pill">watching</span>`}</td>
        <td class="small">${Object.entries(t.kinds || {}).map(([k, v]) => `${KIND_LABEL[k] || k} ×${v}`).join(", ")}</td><td>${(t.host_ids || []).length}</td><td>${num(t.events_total)}</td>
        <td class="small muted">${ago(t.last_seen)}</td>
        <td class="nowrap">${t.status === "blocked" ? html`<button class="btn sm" data-action="unblock" data-ip="${t.ip}">Unblock</button>` : t.protected ? "" : html`<button class="btn sm danger" data-action="quickBlock" data-ip="${t.ip}">Block</button>`}</td></tr>`)}
      </tbody></table></div>` : html`<div class="empty">No attackers recorded yet. Enable the shield on your systems - attacks show up here within seconds.</div>`}
    </div>
    <div class="card"><div class="head"><h3>Blocklist feeds</h3><span class="small muted">public IP reputation lists, refreshed every 12h; private ranges are always filtered out</span></div>
      ${o.feeds.length ? html`<table><thead><tr><th>Name</th><th>URL</th><th>Entries</th><th>Last fetch</th><th></th></tr></thead><tbody>${o.feeds.map((f) => html`<tr><td>${f.name}</td><td class="small mono">${f.url}</td>
        <td>${num(f.entries)}</td><td class="small ${f.last_error ? "st-fail" : "muted"}">${f.last_error || ago(f.last_fetch)}</td><td><button class="btn sm ghost" data-action="delFeed" data-id="${f.id}">remove</button></td></tr>`)}</tbody></table>` : html`<p class="muted small">No feeds. Example: Spamhaus DROP (hijacked netblocks) or your own list in plain text (one IP/CIDR per line).</p>`}
      <form data-form="feed" class="row" style="align-items:end;margin-top:8px"><div class="field" style="width:200px"><label>Name</label><input name="name" required placeholder="Spamhaus DROP"></div>
        <div class="field grow"><label>HTTPS URL (plain text, one IP/CIDR per line)</label><input name="url" required placeholder="https://..."></div><div class="field"><button class="btn">Add feed</button></div></form>
    </div>`;
  },
  actions: {
    async mode(el) {
      const v = el.dataset.v;
      if (v === "protect" && !(await confirmDialog("Enable automatic blocking?", "Attackers that cross the threshold are blocked on every system with the shield enabled. Your own systems, admin login IPs, private ranges and the allowlist are never blocked.", { ok: "Enable Protect" }))) return;
      await put("/settings", { shield_mode: v }); toast(`Shield mode: ${v}`, "ok"); reload();
    },
    async sync() { const r = await post("/shield/sync"); toast(r.note, "ok"); },
    async unblock(el) { await post("/shield/unblock", { ip: el.dataset.ip }); toast(`${el.dataset.ip} unblocked`, "ok"); reload(); },
    async quickBlock(el) { await post("/shield/block", { ip: el.dataset.ip, hours: 24, note: "manual" }); toast(`${el.dataset.ip} blocked for 24h`, "ok"); reload(); },
    async delFeed(el) { await del(`/shield/feeds/${el.dataset.id}`); reload(); },
  },
  forms: {
    async block(form) { const d = formData(form); await post("/shield/block", { ip: d.ip.trim(), hours: Number(d.hours) || 24, note: d.note }); toast(`${d.ip} blocked`, "ok"); reload(); },
    async allow(form) { const d = formData(form); await post("/shield/allow", { cidr: d.cidr.trim() }); toast("Added to allowlist", "ok"); reload(); },
    async feed(form) { const d = formData(form); await post("/shield/feeds", { name: d.name, url: d.url.trim() }); toast("Feed added - downloading", "ok"); reload(); },
  },
};

function ipDetail({ ipView, ip }) {
  const t = ipView.ip;
  return html`<div class="pagehead"><div><h1 class="mono">${ip}</h1><div class="sub"><a href="#/shield">← Active Shield</a></div></div>
    <div class="row">${t && t.status === "blocked" ? html`<button class="btn" data-action="unblock" data-ip="${ip}">Unblock</button>` : html`<button class="btn danger" data-action="quickBlock" data-ip="${ip}">Block 24h</button>`}</div></div>
    ${t ? html`<div class="grid g4" style="margin-bottom:16px">
      <div class="card kpi"><div class="label">Status</div><div class="value">${t.status}</div><div class="hint">${t.blocked_until ? "until " + dt(t.blocked_until) : t.note}</div></div>
      <div class="card kpi"><div class="label">Score</div><div class="value">${Math.round(t.score)}</div><div class="hint">bans so far: ${t.block_count}</div></div>
      <div class="card kpi"><div class="label">Events</div><div class="value">${num(t.events_total)}</div><div class="hint">first seen ${ago(t.first_seen)}</div></div>
      <div class="card kpi"><div class="label">Systems hit</div><div class="value">${(t.host_ids || []).length}</div><div class="hint">last seen ${ago(t.last_seen)}</div></div></div>` : html`<div class="notice">NovaShield has no record of this address.</div>`}
    <div class="card"><h3>Events</h3><div class="feed">${ipView.events.map((e) => html`<div class="item"><span class="t">${ago(e.ts)}</span><span>${KIND_LABEL[e.kind] || e.kind} ×${e.count} on <b>${e.host}</b>
      <div class="small faint mono">${e.sample}</div></span></div>`)}</div></div>`;
}
