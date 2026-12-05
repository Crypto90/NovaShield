// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
import { html, get, post, patch, del, ago, toast, formData, csv } from "../lib.js";
import { reload } from "../app.js";

export default {
  title: "Discovery",
  refresh: (d) => (d && d.running ? 3000 : 20000),
  async load() { return get("/discovery"); },
  view(d) {
    const nets = d.configured_networks.length ? d.configured_networks : d.local_networks;
    const groups = { new: [], managed: [], known: [], ignored: [] };
    for (const x of d.devices) (groups[x.status] || groups.known).push(x);
    return html`<div class="pagehead"><div><h1>Network discovery</h1><div class="sub">Find every device on your network and bring it under protection.</div></div></div>
      <div class="card" style="margin-bottom:16px"><form data-form="scan" class="row" style="align-items:end">
        <div class="field grow"><label>Networks to scan (CIDR, comma separated - empty = auto-detect)</label><input name="networks" value="${nets.join(", ")}" placeholder="192.168.1.0/24"></div>
        <div class="field">${d.running ? html`<span class="pill cyan"><span class="spinner"></span> scanning ...</span>` : html`<button class="btn primary">◎ Scan network</button>`}</div></form>
        <p class="small faint">Auto-detected: ${d.local_networks.join(", ") || "none - NovaShield needs host networking (docker compose profile 'home') to see your LAN, or enter a network above"}.
        Each address gets a quick TCP probe; with host networking the ARP table also reveals silent devices and their vendors. Enable periodic scans with new-device alerts in Settings.</p></div>
      ${["new", "known", "managed", "ignored"].map((k) => groups[k].length ? html`<div class="card" style="margin-bottom:16px"><h3>${{ new: "New devices", known: "Known devices", managed: "Managed by NovaShield", ignored: "Ignored" }[k]} · ${groups[k].length}</h3>
        <div class="table-wrap"><table><thead><tr><th></th><th>IP</th><th>Name</th><th>Type (guess)</th><th>Vendor / MAC</th><th>Open ports</th><th>Services</th><th>Seen</th><th></th></tr></thead><tbody>
        ${groups[k].map((x) => html`<tr><td><span class="dot ${x.online ? "online" : "unknown"}"></span></td><td class="mono">${x.ip}</td><td>${x.hostname || html`<span class="faint">–</span>`}</td>
          <td>${x.guess}</td><td class="small">${x.vendor || ""}<div class="mono faint">${x.mac}</div></td><td class="mono small">${(x.open_ports || []).join(", ")}</td>
          <td class="small muted">${Object.entries(x.services || {}).map(([p, s]) => `${p}: ${s}`).join(" · ").slice(0, 160)}</td><td class="small muted">${ago(x.last_seen)}</td>
          <td class="nowrap">${x.status === "managed" ? html`<a class="btn sm" href="#/hosts/${x.host_id}">Open</a>` : html`
            <a class="btn sm primary" href="#/hosts/new?ip=${encodeURIComponent(x.ip)}&kind=${x.suggested_kind}&name=${encodeURIComponent(x.hostname ? x.hostname.split(".")[0] : x.ip)}">Protect</a>
            ${x.status !== "known" ? html`<button class="btn sm" data-action="mark" data-id="${x.id}" data-s="known">Known</button>` : ""}
            ${x.status !== "ignored" ? html`<button class="btn sm ghost" data-action="mark" data-id="${x.id}" data-s="ignored">Ignore</button>` : ""}`}</td></tr>`)}</tbody></table></div></div>` : "")}
      ${!d.devices.length ? html`<div class="card empty">No devices discovered yet.</div>` : ""}`;
  },
  actions: {
    async mark(el) { await patch(`/discovery/${el.dataset.id}`, { status: el.dataset.s }); reload(); },
  },
  forms: {
    async scan(form) { const d = formData(form); const r = await post("/discovery/scan", { networks: csv(d.networks) }); toast(`Scanning ${(r.networks || []).join(", ") || "local networks"}`, "ok"); reload(); },
  },
};
