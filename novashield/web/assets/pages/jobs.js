// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
import { html, get, ago, dt } from "../lib.js";
import { jobCls } from "./host.js";

export default {
  title: "Jobs",
  refresh: (d) => (d && d.job ? (["queued", "running"].includes(d.job.status) ? 1500 : 0) : 8000),
  async load(params) {
    if (params[0]) return { job: await get(`/jobs/${params[0]}`) };
    return { jobs: await get("/jobs") };
  },
  view(d) {
    if (d.job) {
      const j = d.job;
      return html`<div class="pagehead"><div><h1>${j.title}</h1><div class="sub"><a href="#/hosts/${j.host_id}">${j.host_name}</a> · job #${j.id} · by ${j.triggered_by} · ${dt(j.started_at)}</div></div>
        <span class="pill ${jobCls(j.status)}" style="font-size:14px">${["queued", "running"].includes(j.status) ? html`<span class="spinner"></span> ` : ""}${j.status}${j.exit_code !== null && j.exit_code !== undefined ? ` (exit ${j.exit_code})` : ""}</span></div>
        ${j.status === "rolled_back" ? html`<div class="notice bad">NovaShield could not confirm this change, so the server puts the earlier state back by itself within a few minutes.</div>` : ""}
        ${Object.keys(j.params || {}).length ? html`<div class="card" style="margin-bottom:12px"><span class="small muted">Parameters</span> <span class="mono small">${JSON.stringify(j.params)}</span></div>` : ""}
        <div class="card"><pre id="joblog" data-keep-scroll style="max-height:70vh">${j.output || "waiting for output ..."}</pre></div>`;
    }
    return html`<div class="pagehead"><div><h1>Jobs</h1><div class="sub">Remediation, hardening and automation runs</div></div></div>
      <div class="card">${d.jobs.length ? html`<table><thead><tr><th>#</th><th>System</th><th>Playbook</th><th>Status</th><th>Triggered by</th><th>Started</th></tr></thead><tbody>
      ${d.jobs.map((j) => html`<tr class="click" data-action="go" data-href="/jobs/${j.id}"><td>${j.id}</td><td>${j.host_name}</td><td>${j.title}</td>
        <td><span class="pill ${jobCls(j.status)}">${j.status}</span></td><td>${j.triggered_by}</td><td class="small muted">${ago(j.started_at)}</td></tr>`)}</tbody></table>` : html`<div class="empty">No jobs yet. Use "Fix" on a finding or "Run playbook" on a system.</div>`}</div>`;
  },
  mount(root) { const pre = root.querySelector("#joblog"); if (pre) pre.scrollTop = pre.scrollHeight; },
};
