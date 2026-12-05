// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
import { html, get, post, put, patch, del, ago, num, toast, formData, modal, closeModal, confirmDialog, lineChart } from "../lib.js";
import { state, reload } from "../app.js";

const pct = (v) => (v === null || v === undefined ? "–" : `${v >= 99.995 ? "100" : v.toFixed(2)}%`);
const dot = (s) => html`<span class="dot ${s === "up" ? "online" : s === "down" ? "offline" : "unknown"}" title="${s}"></span>`;
function bars(values, n = values.length) {
  return html`<div class="ut-bars">${values.map((v, i) => {
    const day = new Date(Date.now() - (n - 1 - i) * 86400000).toISOString().slice(0, 10);
    return html`<i class="${v === null ? "none" : v >= 99.9 ? "ok" : v >= 98 ? "warn" : "bad"}" title="${day}: ${v === null ? "no data" : v.toFixed(2) + "%"}"></i>`;
  })}</div>`;
}

function monitorForm(m, prefill = {}) {
  m = m || { kind: "http", name: prefill.name || "", target: prefill.target || "", interval_s: 60, timeout_s: 10, expect_status: "200-399",
             expect_text: "", verify_tls: true, enabled: true, public: false, host_id: prefill.host_id || null };
  return html`<h2>${m.id ? `Edit ${m.name}` : "Add monitor"}</h2>
  <form data-form="monitor" data-id="${m.id || ""}">
    <div class="grid g2">
      <div class="field"><label>Name</label><input name="name" required value="${m.name}" placeholder="Shop website"></div>
      <div class="field"><label>Type</label><select name="kind" ${m.id ? "disabled" : ""}><option value="http" ${m.kind === "http" ? "selected" : ""}>HTTP(S) - website / API</option>
        <option value="tcp" ${m.kind === "tcp" ? "selected" : ""}>TCP port - game server, database, mail ...</option></select></div>
    </div>
    <div class="field"><label>URL or host:port</label><input name="target" required value="${m.target}" placeholder="https://shop.example.com/health  or  play.example.com:25565"></div>
    <div class="grid g3">
      <div class="field"><label>Check every (seconds)</label><input name="interval_s" type="number" min="30" value="${m.interval_s}"></div>
      <div class="field"><label>Timeout (seconds)</label><input name="timeout_s" type="number" min="1" max="60" value="${m.timeout_s}"></div>
      <div class="field"><label>Expected HTTP status</label><input name="expect_status" value="${m.expect_status}"></div>
    </div>
    <div class="field"><label>Must contain text (optional, HTTP)</label><input name="expect_text" value="${m.expect_text}" placeholder="e.g. Add to cart"></div>
    <label class="check"><input type="checkbox" name="verify_tls" ${m.verify_tls ? "checked" : ""}> Verify the TLS certificate (and alert 14 days before it expires)</label>
    <label class="check"><input type="checkbox" name="public" ${m.public ? "checked" : ""}> Show on the public status page (name and uptime only)</label>
    <label class="check"><input type="checkbox" name="enabled" ${m.enabled ? "checked" : ""}> Enabled</label>
    <div class="foot"><button type="button" class="btn" data-action="close">Cancel</button><button class="btn primary">${m.id ? "Save" : "Add & check"}</button></div>
  </form>`;
}

export default {
  title: "Uptime",
  refresh: 20000,
  async load(params) {
    if (params[0]) return { detail: await get(`/monitors/${params[0]}`) };
    return { list: await get("/monitors") };
  },
  view(d) {
    if (d.detail) return detailView(d.detail);
    const { monitors, suggestions, status_page: sp } = d.list;
    const up = monitors.filter((m) => m.status === "up").length;
    const down = monitors.filter((m) => m.status === "down");
    const ups = monitors.map((m) => m.uptime_24h).filter((v) => v !== null);
    return html`
    <div class="pagehead"><div><h1>Uptime</h1><div class="sub">Websites, APIs and ports checked from NovaShield every minute - alerts after two failed checks, certificate expiry included.</div></div>
      <div class="row">${sp.enabled ? html`<a class="btn" href="/status" target="_blank" rel="noopener">Public status page ↗</a>` : ""}<button class="btn primary" data-action="add">＋ Add monitor</button></div></div>
    ${down.length ? html`<div class="notice bad"><b>Down:</b> ${down.map((m) => m.name).join(", ")}</div>` : ""}
    <div class="kpis" style="margin-bottom:16px">
      <div class="card kpi"><div class="label">Monitors</div><div class="value">${monitors.length}</div><div class="hint">${up} up · ${down.length} down</div></div>
      <div class="card kpi"><div class="label">Uptime 24h</div><div class="value">${ups.length ? pct(ups.reduce((a, b) => a + b, 0) / ups.length) : "–"}</div><div class="hint">average</div></div>
      <div class="card kpi"><div class="label">Slowest</div><div class="value">${monitors.length ? num(Math.max(...monitors.map((m) => m.last_latency_ms || 0))) + " ms" : "–"}</div><div class="hint">last check</div></div>
      <div class="card kpi"><div class="label">Certificates</div><div class="value">${monitors.filter((m) => m.cert_days_left !== null && m.cert_days_left < 14).length}</div><div class="hint">expiring within 14 days</div></div>
    </div>
    <div class="card" style="margin-bottom:16px">${monitors.length ? html`<div class="table-wrap"><table><thead><tr><th></th><th>Monitor</th><th>Last 30 days</th><th>24 h</th><th>30 days</th><th>Response</th><th>Certificate</th><th></th></tr></thead><tbody>
      ${monitors.map((m) => html`<tr><td>${dot(m.status)}</td>
        <td><a href="#/monitors/${m.id}"><b>${m.name}</b></a> ${m.public ? html`<span class="pill violet">public</span>` : ""} ${m.enabled ? "" : html`<span class="pill warn">paused</span>`}
          <div class="small muted mono">${m.target}</div>${m.status === "down" && m.last_error ? html`<div class="small st-fail">${m.last_error}</div>` : ""}</td>
        <td style="min-width:220px">${bars(m.bars)}</td><td>${pct(m.uptime_24h)}</td><td>${pct(m.uptime_30d)}</td>
        <td class="small">${m.last_latency_ms === null ? "–" : `${num(m.last_latency_ms)} ms`}<div class="faint">${ago(m.last_check)}</div></td>
        <td class="small ${m.cert_days_left !== null && m.cert_days_left < 14 ? "st-fail" : ""}">${m.cert_days_left === null ? "–" : `${m.cert_days_left} days`}</td>
        <td class="nowrap"><button class="btn sm" data-action="check" data-id="${m.id}">Check</button> <button class="btn sm ghost" data-action="edit" data-id="${m.id}">Edit</button>
          <button class="btn sm ghost" data-action="remove" data-id="${m.id}" data-name="${m.name}">✕</button></td></tr>`)}</tbody></table></div>`
      : html`<div class="empty">No monitors yet. Add your websites, APIs, game servers or databases.</div>`}</div>
    <div class="grid g2">
      <div class="card"><h3>Suggestions</h3>${suggestions.length ? html`<div class="feed">${suggestions.map((s) => html`<div class="item"><span class="t"><button class="btn sm" data-action="addSuggested"
          data-name="${s.name}" data-target="${s.target}" data-host="${s.host_id}">Add</button></span><span><b>${s.name}</b> <span class="small muted mono">${s.target}</span><div class="small faint">found on ${s.host}</div></span></div>`)}</div>`
        : html`<div class="empty small">Websites found on your systems appear here.</div>`}</div>
      <div class="card"><h3>Public status page</h3>
        <form data-form="statusPage"><label class="check"><input type="checkbox" name="status_page_enabled" ${sp.enabled ? "checked" : ""}> Publish a status page at <span class="mono">/status</span> (no login)</label>
          <div class="field"><label>Title</label><input name="status_page_title" value="${sp.title}" placeholder="Example Corp status"></div>
          <p class="small muted">Shows only the names and uptime of monitors marked "public" - never URLs, addresses or error details.</p>
          <button class="btn" ${state.me.role === "admin" ? "" : "disabled"}>Save</button></form></div>
    </div>`;
  },
  actions: {
    add() { modal(monitorForm(null)); },
    addSuggested(el) { modal(monitorForm(null, { name: el.dataset.name, target: el.dataset.target, host_id: Number(el.dataset.host) || null })); },
    edit(el) { modal(monitorForm(state.data.list.monitors.find((m) => m.id === Number(el.dataset.id)))); },
    editDetail() { modal(monitorForm(state.data.detail)); },
    async check(el) {
      el.disabled = true;
      try { const r = await post(`/monitors/${el.dataset.id}/check`); toast(r.ok ? `Up - ${r.latency_ms} ms` : `Failed: ${r.error}`, r.ok ? "ok" : "err"); reload(); }
      catch (e) { toast(e.message, "err"); el.disabled = false; }
    },
    async remove(el) {
      if (await confirmDialog(`Delete ${el.dataset.name}?`, "Its uptime history is deleted too.", { danger: true, ok: "Delete" })) {
        await del(`/monitors/${el.dataset.id}`); toast("Deleted", "ok");
        if (state.data.detail) location.hash = "#/monitors"; else reload();
      }
    },
  },
  forms: {
    async monitor(form) {
      const d = formData(form);
      const body = { name: d.name.trim(), target: d.target.trim(), interval_s: Number(d.interval_s) || 60, timeout_s: Number(d.timeout_s) || 10,
        expect_status: d.expect_status.trim() || "200-399", expect_text: d.expect_text, verify_tls: d.verify_tls, public: d.public, enabled: d.enabled };
      if (form.dataset.id) await patch(`/monitors/${form.dataset.id}`, body);
      else await post("/monitors", { ...body, kind: d.kind });
      closeModal(); toast("Saved", "ok"); reload();
    },
    async statusPage(form) {
      const d = formData(form);
      await put("/settings", { status_page_enabled: d.status_page_enabled, status_page_title: d.status_page_title.trim() });
      toast(d.status_page_enabled ? "Status page published at /status" : "Status page disabled", "ok"); reload();
    },
  },
};

function detailView(m) {
  const lat = m.latency.filter((p) => p[1] !== null);
  const max = Math.max(100, ...lat.map((p) => p[1])) * 1.15;
  return html`
  <div class="pagehead"><div><h1>${dot(m.status)} ${m.name}</h1><div class="sub"><a href="#/monitors">← Uptime</a> · <span class="mono">${m.target}</span> · every ${m.interval_s}s</div></div>
    <div class="row"><button class="btn" data-action="check" data-id="${m.id}">Check now</button><button class="btn" data-action="editDetail">Edit</button>
      <button class="btn danger" data-action="remove" data-id="${m.id}" data-name="${m.name}">Delete</button></div></div>
  <div class="kpis" style="margin-bottom:16px">
    <div class="card kpi"><div class="label">Status</div><div class="value">${m.status}</div><div class="hint">since ${ago(m.last_change)}</div></div>
    <div class="card kpi"><div class="label">24 h / 7 d</div><div class="value">${pct(m.uptime_24h)}</div><div class="hint">${pct(m.uptime_7d)} over 7 days</div></div>
    <div class="card kpi"><div class="label">30 days</div><div class="value">${pct(m.uptime_30d)}</div><div class="hint">${m.incidents.length} outage(s) this week</div></div>
    <div class="card kpi"><div class="label">Certificate</div><div class="value">${m.cert_days_left === null ? "–" : `${m.cert_days_left} d`}</div><div class="hint">until expiry</div></div>
  </div>
  <div class="card" style="margin-bottom:16px"><h3>Last 90 days</h3>${bars(m.bars90)}<div class="row small muted" style="justify-content:space-between"><span>90 days ago</span><span>today</span></div></div>
  <div class="grid g2">
    <div class="card"><h3>Response time · 24 h</h3>${lat.length ? lineChart([{ name: "ms", color: "#22d3ee", points: lat.map((p) => [Date.parse(p[0]), p[1]]) }], { max, unit: " ms" }) : html`<div class="empty">No data yet</div>`}</div>
    <div class="card"><h3>Outages (7 days)</h3>${m.incidents.length ? html`<div class="feed">${m.incidents.map((i) => html`<div class="item"><span class="t">${ago(i.start)}</span>
      <span>${i.end ? `${i.minutes} min` : html`<b class="st-fail">ongoing (${i.minutes} min)</b>`}<div class="small faint">${i.error}</div></span></div>`)}</div>` : html`<div class="empty">No outages 🎉</div>`}</div>
  </div>`;
}
