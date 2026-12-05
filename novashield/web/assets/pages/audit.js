// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
import { html, get, dt } from "../lib.js";

export default {
  title: "Audit log",
  refresh: 20000,
  async load() { return { rows: await get("/audit?limit=1000") }; },
  view({ rows }) {
    return html`<div class="pagehead"><div><h1>Audit log</h1><div class="sub">Every security-relevant action by people, automation and the AI</div></div></div>
      <div class="card"><div class="table-wrap"><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Details</th><th>IP</th></tr></thead><tbody>
      ${rows.map((a) => html`<tr><td class="small nowrap">${dt(a.ts)}</td><td><b>${a.actor}</b></td><td class="mono small">${a.action}</td><td>${a.target}</td>
        <td class="small muted">${(a.detail || "").slice(0, 220)}</td><td class="mono small">${a.ip}</td></tr>`)}</tbody></table></div></div>`;
  },
};
