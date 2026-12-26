// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
// Fleet state: how NovaShield reaches every server and what needs attention - one table.
import { html, get, post, ago, toast, confirmDialog } from "../lib.js";
import { state, reload } from "../app.js";

const SEV = { critical: "bad", high: "bad", medium: "warn", low: "" };
// NovaShield can update the gate itself: a signed release the server checks, or the 'manage' tier
const canUpdate = (r) => r.mode === "gate" && !r.gate_current && r.status === "online" && (r.signed_update || r.tier === "manage");
const MODE = { gate: "gate", agent: "push agent", legacy: "legacy (full root)", ssh: "SSH (Windows)" };

function accessCell(r) {
  if (r.kind === "windows") return html`<span class="pill warn">admin over SSH</span>`;
  const cls = r.mode === "legacy" ? "bad" : r.mode === "agent" ? "ok" : "";
  return html`<span class="pill ${cls}">${MODE[r.mode] || r.mode}</span>${r.tier ? html` <b>${r.tier}</b>` : ""}
    ${r.mode === "gate" ? html`<div class="small muted">${r.user || "?"} · ${r.from ? html`from <span class="mono">${r.from}</span>` : html`<span style="color:var(--medium)">from any address</span>`}</div>` : ""}`;
}

function gateCell(r, d) {
  if (!["gate", "agent"].includes(r.mode)) return html`<span class="muted">-</span>`;
  const st = r.gate_state === "modified" ? html`<span class="pill bad">modified</span>` : r.gate_state === "broken" ? html`<span class="pill bad">broken</span>`
    : r.gate_current ? html`<span class="pill ok">current</span>` : html`<span class="pill warn">update</span>`;
  const key = !d.release_key ? "" : r.release_ok ? html`<div class="small muted" title="updates are signature-checked by the server">🔏 key ${r.release_key.slice(0, 8)} · seq ${r.release_seq}${r.updates === "off" ? " · updates off" : r.updates === "nocheck" ? " · cannot check signatures" : ""}</div>`
    : r.release_key ? html`<div class="small"><span class="pill bad">other key</span></div>` : html`<div class="small muted">no release key</div>`;
  return html`${st} <span class="mono small">${r.gate_version || "?"}</span>${key}`;
}

function shieldCell(r) {
  if (!r.shield_enabled) return r.shield_status ? html`<span class="pill warn" title="${r.shield_status}">off - rules still loaded</span>` : html`<span class="muted">off</span>`;
  const err = r.shield_status.startsWith("error");
  return html`<span class="pill ${err ? "bad" : r.shield_observe ? "warn" : "ok"}">${err ? "error" : r.shield_observe ? "observe" : r.shield_status || "pending"}</span>
    ${r.ruleset_current ? "" : html` <span class="pill warn" title="loaded rules come from gate ${r.ruleset_gate}">old rules</span>`}
    <div class="small muted">sync ${ago(r.shield_last_sync) || "never"}</div>`;
}

function liveCell(r) {
  if (r.mode === "agent") return r.agent_alive ? html`<span class="pill ok">reporting</span>` : html`<span class="pill bad">silent</span>`;
  if (r.kind !== "linux") return html`<span class="muted">-</span>`;
  return r.live ? html`<span class="pill ok">live</span><div class="small muted">since ${ago(new Date(r.live_since * 1000).toISOString())}</div>`
    : html`<span class="pill">off</span>${r.live_error ? html`<div class="small muted" title="${r.live_error}">${r.live_error.slice(0, 40)}</div>` : ""}`;
}

export default {
  title: "Fleet state",
  refresh: 15000,
  async load() { return { fleet: await get("/fleet") }; },
  view({ fleet: d }) {
    const rows = d.rows;
    const admin = state.me && state.me.role === "admin";
    const updatable = rows.filter(canUpdate);
    return html`<div class="pagehead"><div><h1>Fleet state</h1><div class="sub">How NovaShield reaches each server, the gate it runs, its firewall rules and live data - and what needs attention.</div></div>
      ${admin && updatable.length ? html`<button class="btn primary" data-action="updateAll">⟳ Update ${updatable.length} gate${updatable.length > 1 ? "s" : ""}</button>` : ""}</div>
      <div class="kpis" style="margin-bottom:14px">
        <div class="card kpi"><div class="label">Servers</div><div class="value">${rows.length}</div><div class="hint">${Object.entries(d.modes).map(([k, v]) => `${v} ${MODE[k] || k}`).join(" · ")}</div></div>
        <div class="card kpi"><div class="label">Need attention</div><div class="value" style="${d.attention ? "color:var(--medium)" : ""}">${d.attention}</div><div class="hint">servers with open points</div></div>
        <div class="card kpi"><div class="label">Gates to update</div><div class="value">${d.outdated}</div><div class="hint">current gate <span class="mono">${d.gate_version}</span></div></div>
        <div class="card kpi"><div class="label">Release key</div><div class="value mono" style="font-size:20px">${d.release_key ? d.release_key.slice(0, 8) : "unsigned"}</div>
          <div class="hint">${d.release_key ? `seq ${d.release_seq} - servers check every update` : "this build carries no signed gate release"}</div></div>
      </div>
      <div class="card"><div class="table-wrap"><table><thead><tr><th>System</th><th>Access</th><th>Gate</th><th>Active Shield</th><th>Live</th><th>Attention</th></tr></thead><tbody>
      ${rows.map((r) => html`<tr>
        <td><a href="#/hosts/${r.id}"><b>${r.name}</b></a><div class="small muted">${r.address} · ${r.status}</div></td>
        <td>${accessCell(r)}</td><td>${gateCell(r, d)}</td><td>${shieldCell(r)}</td><td>${liveCell(r)}</td>
        <td>${r.issues.length ? html`<ul class="small" style="margin:0;padding-left:16px">${r.issues.map((i) => html`<li><span class="pill ${SEV[i.severity]}">${i.severity}</span> ${i.text}</li>`)}</ul>`
          : html`<span class="pill ok">ok</span>`}</td></tr>`)}
      </tbody></table></div>${rows.length ? "" : html`<div class="empty">No servers yet</div>`}</div>`;
  },
  actions: {
    async updateAll(el) {
      const rows = state.data.fleet.rows.filter(canUpdate);
      if (!(await confirmDialog(`Update the gate on ${rows.length} server(s)?`,
        "One after the other. Servers with a pinned release key check the signature themselves; the firewall rules are rebuilt right after each update.", { ok: "Update" }))) return;
      el.disabled = true;
      let ok = 0;
      const failed = [];
      for (const r of rows) {
        el.textContent = `Updating ${r.name} (${ok + failed.length + 1}/${rows.length}) ...`;
        try { await post(`/hosts/${r.id}/gate-update`); ok++; } catch (e) { failed.push(`${r.name}: ${e.message}`); }
      }
      toast(`${ok} gate(s) updated${failed.length ? ` - ${failed.length} failed: ${failed.join("; ")}` : ""}`, failed.length ? "err" : "ok");
      reload();
    },
  },
};
