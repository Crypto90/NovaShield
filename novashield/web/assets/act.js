// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
// Confirmation page for action links in notifications. Opening it never executes anything.
import { html } from "./lib.js";

const token = location.pathname.split("/").filter(Boolean).pop();
const root = document.getElementById("act");
const RISK = { low: "ok", medium: "warn", high: "bad" };

function page(inner) {
  root.innerHTML = html`<div class="sp-wrap" style="max-width:560px"><header class="sp-head"><img src="/favicon.svg" alt="" width="34" height="34"><h1>NovaShield</h1></header>${inner}</div>`.toString();
}

async function load() {
  let d;
  try {
    const r = await fetch(`/api/act/${encodeURIComponent(token)}`, { credentials: "same-origin" });
    d = await r.json();
    if (!r.ok) throw new Error(d.detail || `HTTP ${r.status}`);
  } catch (e) {
    page(html`<div class="card"><h3>Link not valid</h3><p class="muted">${e.message}</p></div>`);
    return;
  }
  const pr = d.proposal;
  const blocked = d.state !== "open" || (pr && pr.changed);
  const needLogin = (d.requires_login && !d.signed_in_as) || (d.requires_role === "admin" && d.role !== "admin");
  page(html`<div class="card"><div class="small muted">${d.title}</div>
    <h2 style="margin:8px 0">${d.label}</h2><p class="muted">${d.description}</p>
    <div class="kv">${Object.entries(d.params).map(([k, v]) => html`<div>${k}</div><div class="mono">${v}</div>`)}
      <div>Risk</div><div><span class="pill ${RISK[d.risk] || ""}">${d.risk}</span></div>
      <div>Valid until</div><div>${new Date(d.expires_at).toLocaleString()}</div>
      ${d.signed_in_as ? html`<div>Signed in as</div><div>${d.signed_in_as}</div>` : ""}</div>
    ${pr ? html`<h3 style="margin-top:14px">What the AI proposed</h3><div class="kv">
      <div>Action</div><div class="mono">${pr.action}${pr.params && pr.params.playbook ? ` → ${pr.params.playbook}` : ""}</div>
      ${pr.host ? html`<div>Server</div><div>${pr.host}</div>` : ""}
      <div>Parameters</div><div><pre class="small" style="white-space:pre-wrap;margin:0">${JSON.stringify(pr.params, null, 2)}</pre></div>
      <div>Reason given</div><div class="small">${pr.reason || "-"}</div></div>
      <p class="small muted">The AI's reason may be based on attacker-controlled log data. Approve only what you would do yourself.</p>
      ${pr.changed ? html`<div class="notice bad">The proposal changed after this link was sent - decide in NovaShield instead.</div>` : ""}` : ""}
    <div id="out" style="margin-top:14px">${blocked ? html`<div class="notice">${d.state === "used" ? `Already done: ${d.result} (${d.used_by})` : "This link has expired."}</div>` : ""}
      ${needLogin && !blocked ? html`<div class="notice warn">This action needs a signed-in ${d.requires_role || "operator"}. <a href="/?next=${encodeURIComponent(location.pathname)}">Sign in</a>, then come back to this link.</div>` : ""}</div>
    ${blocked || needLogin ? "" : html`<div class="foot"><a class="btn" href="/">Cancel</a><button class="btn ${d.risk === "high" ? "danger" : "primary"}" id="go">${d.label}</button></div>`}
  </div>`);
  const go = document.getElementById("go");
  if (go) go.onclick = async () => {
    go.disabled = true; go.textContent = "Working ...";
    const out = document.getElementById("out");
    try {
      const r = await fetch(`/api/act/${encodeURIComponent(token)}`, { method: "POST", credentials: "same-origin", headers: { "X-NovaShield": "1" } });
      const res = await r.json();
      if (!r.ok) throw new Error(res.detail || `HTTP ${r.status}`);
      out.innerHTML = html`<div class="notice ${res.ok ? "ok" : "bad"}">${res.result}</div>`.toString();
      go.remove();
    } catch (e) {
      out.innerHTML = html`<div class="notice bad">${e.message}</div>`.toString();
      go.disabled = false; go.textContent = "Retry";
    }
  };
}
load();
