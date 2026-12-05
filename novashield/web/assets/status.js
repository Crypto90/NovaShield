// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
// Public status page: availability of monitors marked "public". Shows names and uptime only.
import { html } from "./lib.js";

const LABEL = { up: "Operational", down: "Outage", unknown: "No data yet" };
const OVERALL = { up: ["All systems operational", "ok"], degraded: ["Partial outage", "warn"], down: ["Major outage", "bad"] };

function bar(v, i, n) {
  const day = new Date(Date.now() - (n - 1 - i) * 86400000).toISOString().slice(0, 10);
  const cls = v === null ? "none" : v >= 99.9 ? "ok" : v >= 98 ? "warn" : "bad";
  return html`<i class="${cls}" title="${day}: ${v === null ? "no data" : v.toFixed(2) + "% uptime"}"></i>`;
}

async function render() {
  const root = document.getElementById("status");
  let d;
  try {
    const r = await fetch("/api/public/status", { headers: { Accept: "application/json" } });
    if (!r.ok) throw new Error(r.status === 404 ? "This status page is not enabled." : `HTTP ${r.status}`);
    d = await r.json();
  } catch (e) {
    root.innerHTML = html`<div class="sp-wrap"><div class="card empty">${e.message}</div></div>`.toString();
    return;
  }
  document.title = d.title;
  const [txt, cls] = OVERALL[d.overall] || OVERALL.up;
  root.innerHTML = html`<div class="sp-wrap">
    <header class="sp-head"><img src="/favicon.svg" alt="" width="34" height="34"><h1>${d.title}</h1></header>
    <div class="card sp-overall ${cls}">${txt}</div>
    ${d.monitors.length ? d.monitors.map((m) => html`<div class="card sp-mon">
      <div class="row" style="justify-content:space-between"><b>${m.name}</b><span class="pill ${m.status === "up" ? "ok" : m.status === "down" ? "bad" : ""}">${LABEL[m.status] || m.status}</span></div>
      <div class="sp-bars">${m.bars.map((v, i) => bar(v, i, m.bars.length))}</div>
      <div class="row small muted" style="justify-content:space-between"><span>90 days ago</span>
        <span>${m.uptime_90d === null ? "" : `${m.uptime_90d.toFixed(2)}% uptime`}</span><span>today</span></div></div>`)
      : html`<div class="card empty">No public monitors.</div>`}
    <footer class="small faint">Updated ${new Date(d.updated).toLocaleString()} · Powered by NovaShield</footer></div>`.toString();
}

render();
setInterval(render, 60000);
