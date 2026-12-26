// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
import { html, get, post, put, del, ago, dt, toast, formData, confirmDialog, sevBadge } from "../lib.js";
import { state, reload } from "../app.js";

const TABS = [["chat", "Assistant"], ["incidents", "Autopilot incidents"], ["approvals", "Approvals"], ["settings", "AI settings"]];

export default {
  title: "AI Autopilot",
  refresh: (d) => (d && (d.tab === "incidents" || d.tab === "approvals") ? 8000 : 0),
  async load(params) {
    const tab = params[0] || "chat";
    const cfg = await get("/ai/config");
    const out = { tab, cfg };
    if (tab === "chat") {
      out.convs = await get("/ai/conversations");
      const id = Number(params[1] || 0);
      out.conv = id ? await get(`/ai/conversations/${id}`).catch(() => null) : null;
    }
    if (tab === "incidents") {
      out.incidents = await get("/ai/incidents");
      if (params[1]) out.incident = await get(`/ai/incidents/${params[1]}`);
    }
    if (tab === "approvals") out.actions = await get("/ai/actions?status=all");
    if (tab === "settings") out.hosts = await get("/hosts");
    return out;
  },
  view(d) {
    const c = d.cfg.config;
    return html`<div class="pagehead"><div><h1><span class="ns-glow-text">✦ NovaShield AI</span></h1>
      <div class="sub">${c.enabled ? html`${c.provider === "anthropic" ? "Claude" : "Self-hosted model"} <span class="mono">${c.model}</span> · Autopilot
        <span class="pill ${c.autopilot === "act" ? "ok" : c.autopilot === "advise" ? "warn" : ""}">${c.autopilot}</span>` : "AI is not configured yet"}</div></div></div>
      <div class="tabs">${TABS.map(([k, l]) => html`<a href="#/ai/${k}" class="${d.tab === k ? "active" : ""}">${l}${k === "approvals" && state.badges.ai ? html` <span class="pill bad">${state.badges.ai}</span>` : ""}</a>`)}</div>
      ${!c.enabled && d.tab !== "settings" ? html`<div class="notice">Connect a model in <a href="#/ai/settings">AI settings</a>: Claude via API, or a self-hosted model (Ollama, vLLM, LM Studio ...) so no data leaves your network.</div>` : ""}
      ${VIEWS[d.tab](d)}`;
  },
  actions: {
    suggest(el) { const ta = document.querySelector("form[data-form=chat] textarea"); if (ta) { ta.value = el.dataset.text; ta.focus(); } },
    async newChat() { location.hash = "#/ai/chat"; },
    async delConv(el) { await del(`/ai/conversations/${el.dataset.id}`); location.hash = "#/ai/chat"; },
    async approve(el) {
      const r = await post(`/ai/actions/${el.dataset.id}/approve`);
      toast(`${r.status}: ${r.result}`, r.status === "executed" ? "ok" : "err"); reload();
    },
    async reject(el) { await post(`/ai/actions/${el.dataset.id}/reject`); toast("Rejected", "ok"); reload(); },
    async testAi() {
      toast("Testing the AI connection ...");
      const r = await post("/ai/test");
      toast(r.ok ? `AI online ✓ ${r.model} answered in ${r.seconds}s` : `AI test failed: ${r.error}`, r.ok ? "ok" : "err");
    },
    async drill() {
      if (!(await confirmDialog("Run an Autopilot drill?", "The AI investigates a simulated incident on your first system and writes a report. In 'act' mode it may execute allowed actions if it finds a real threat.", { ok: "Run drill" }))) return;
      toast("Autopilot drill running ...");
      const r = await post("/ai/incidents/test", {});
      location.hash = `#/ai/incidents/${r.incident_id}`;
    },
    async preset(el) {
      const f = el.closest("form");
      const p = state.data.cfg.providers[el.dataset.v];
      f.elements.provider.value = el.dataset.v;
      f.elements.model.value = p.default_model;
      f.elements.base_url.value = p.base_url;
      f.querySelectorAll("[data-action=preset]").forEach((b) => b.classList.toggle("on", b === el));
      f.querySelector("#effort-field").hidden = el.dataset.v !== "anthropic";
    },
  },
  forms: {
    async chat(form) {
      const d = formData(form);
      if (!d.message.trim()) return;
      const box = document.querySelector(".msgs");
      if (box) {
        box.insertAdjacentHTML("beforeend", html`<div class="msg user">${d.message}</div><div class="msg assistant" id="thinking"><span class="spinner"></span> analyzing your fleet ...</div>`.s);
        box.scrollTop = box.scrollHeight;
      }
      form.elements.message.value = "";
      try {
        const r = await post("/ai/chat", { message: d.message, conversation_id: Number(form.dataset.conv) || null });
        if (location.hash !== `#/ai/chat/${r.conversation_id}`) location.hash = `#/ai/chat/${r.conversation_id}`; else reload();
      } catch (e) { const t = document.getElementById("thinking"); if (t) t.textContent = "⚠ " + e.message; }
    },
    async aiConfig(form) {
      const d = formData(form);
      const actions = [...form.querySelectorAll("input[name^=act_]")].filter((x) => x.checked).map((x) => x.name.slice(4));
      const body = { enabled: d.enabled, provider: d.provider, model: d.model.trim(), base_url: d.base_url.trim(), effort: d.effort,
        autopilot: d.autopilot, autopilot_min_severity: d.autopilot_min_severity, allowed_actions: actions,
        max_actions_per_hour: Number(d.max_actions_per_hour) || 0, max_incidents_per_hour: Number(d.max_incidents_per_hour) || 1,
        max_tokens_per_day: Number(d.max_tokens_per_day) || 0, max_incidents_per_day: Number(d.max_incidents_per_day) || 100,
        daily_briefing: d.daily_briefing };
      if (d.api_key) body.api_key = d.api_key;
      if (d.clear_key) body.api_key = "";
      await put("/ai/config", body);
      toast("AI settings saved", "ok"); reload();
    },
  },
};

const SUGGESTIONS = ["What are the 5 most important things to fix in my fleet right now?", "Who attacked us in the last 24 hours and is anything still getting through?",
  "Which systems are not patched and what do the missing updates fix?", "Summarize the health of all systems and anything that looks like it will fail soon."];

const VIEWS = {
  chat(d) {
    const t = d.conv ? d.conv.transcript : [];
    return html`<div class="chat">
      <div class="card list"><button class="btn sm primary" data-action="newChat" style="width:100%;justify-content:center;margin-bottom:10px">＋ New conversation</button>
        ${d.convs.map((c) => html`<a href="#/ai/chat/${c.id}" class="${d.conv && d.conv.id === c.id ? "active" : ""}" title="${c.title}">${c.title}</a>`)}</div>
      <div class="card" style="display:flex;flex-direction:column;gap:12px">
        <div class="msgs" data-keep-scroll>${t.length ? t.map((m) => html`<div class="msg ${m.role}">${m.text}
          ${(m.tools || []).length ? html`<div class="tools">⚙ ${m.tools.map((x) => x.name + (x.error ? " ✕" : "")).join(" · ")}</div>` : ""}
          ${(m.proposed || []).length ? html`<div class="tools">⏳ proposed actions ${m.proposed.map((i) => "#" + i).join(", ")} → <a href="#/ai/approvals">review & approve</a></div>` : ""}</div>`)
          : html`<div class="empty"><div style="font-size:30px">✦</div><p>Ask anything about your systems, attacks, vulnerabilities or health.<br>The AI looks up live NovaShield data; any action it suggests waits for your approval.</p>
            <div class="row" style="justify-content:center">${SUGGESTIONS.map((s) => html`<button class="btn sm" data-action="suggest" data-text="${s}">${s}</button>`)}</div></div>`}</div>
        <form data-form="chat" data-conv="${d.conv ? d.conv.id : ""}" class="row" style="align-items:flex-end">
          <textarea name="message" class="grow" placeholder="Ask NovaShield AI ..." style="min-height:52px;font-family:var(--sans);font-size:14px"></textarea>
          <button class="btn primary">Send</button></form>
        ${d.conv ? html`<div class="row"><span class="grow"></span><button class="btn sm ghost" data-action="delConv" data-id="${d.conv.id}">Delete conversation</button></div>` : ""}
      </div></div>`;
  },
  incidents(d) {
    if (d.incident) {
      const i = d.incident;
      return html`<div class="row" style="margin-bottom:12px"><a href="#/ai/incidents">← all incidents</a></div>
        <div class="grid" style="grid-template-columns: 2fr 1fr"><div class="card glow"><div class="head"><h3>${i.title}</h3>${sevBadge(i.severity)}</div>
          ${i.status === "investigating" ? html`<div class="notice"><span class="spinner"></span> The AI is investigating ...</div>` : html`<pre style="font-family:var(--sans);font-size:14px">${i.report}</pre>`}
          ${(i.actions || []).length ? html`<h4 style="margin-top:12px">Executed by Autopilot</h4>${i.actions.map((a) => html`<div class="small mono">✓ ${a}</div>`)}` : ""}
          ${(i.proposed || []).length ? html`<h4 style="margin-top:12px">Waiting for approval</h4><a href="#/ai/approvals">${i.proposed.map((p) => "#" + p).join(", ")} → review</a>` : ""}</div>
        <div class="card"><h3>Trigger</h3><div class="kv"><div>Event</div><div>${i.event}</div><div>Mode</div><div>${i.mode}</div><div>Started</div><div>${dt(i.created_at)}</div>
          <div>Finished</div><div>${dt(i.finished_at)}</div></div><pre style="margin-top:10px" class="small">${i.message}</pre>
          <h4 style="margin-top:12px">Investigation steps</h4>${(i.trace || []).filter((t) => t.type === "tool").map((t) => html`<div class="small mono ${t.error ? "st-fail" : ""}">⚙ ${t.name} ${JSON.stringify(t.input)}</div>`)}
          <div class="small faint" style="margin-top:8px">${(i.trace || []).filter((t) => t.type === "usage").reduce((a, t) => a + (t.input || 0) + (t.output || 0), 0)} tokens</div></div></div>`;
    }
    return html`<div class="card"><div class="head"><h3>Incidents handled by the AI</h3>${d.cfg.config.enabled ? html`<button class="btn sm" data-action="drill">Run Autopilot drill</button>` : ""}</div>
      ${d.incidents.length ? html`<table><thead><tr><th>#</th><th>When</th><th>Severity</th><th>Incident</th><th>System</th><th>Verdict</th><th>Actions</th></tr></thead><tbody>
      ${d.incidents.map((i) => html`<tr class="click" data-action="go" data-href="/ai/incidents/${i.id}"><td>${i.id}</td><td class="small muted">${ago(i.created_at)}</td><td>${sevBadge(i.severity)}</td>
        <td>${i.title}</td><td>${i.host_name}</td><td class="small">${i.status === "investigating" ? html`<span class="spinner"></span>` : ((i.report || "").split("\n").find((l) => l.toUpperCase().startsWith("VERDICT")) || i.status).replace(/^VERDICT:\s*/i, "")}</td>
        <td>${(i.actions || []).length ? html`<span class="pill ok">${i.actions.length} executed</span>` : ""}${(i.proposed || []).length ? html`<span class="pill warn">${i.proposed.length} proposed</span>` : ""}</td></tr>`)}</tbody></table>`
        : html`<div class="empty">No incidents yet. With Autopilot enabled, every ${d.cfg.config.autopilot_min_severity}+ event (attacks, suspicious logins, new accounts, malware, health failures) is triaged here automatically.</div>`}</div>`;
  },
  approvals(d) {
    const pending = d.actions.filter((a) => a.status === "pending");
    const done = d.actions.filter((a) => a.status !== "pending");
    return html`<div class="card" style="margin-bottom:16px"><h3>Waiting for your decision</h3>${pending.length ? pending.map((a) => html`
      <div class="card" style="margin-bottom:10px;background:rgba(8,12,32,.6)"><div class="row"><b class="grow">${a.title}${a.host_name ? ` on ${a.host_name}` : ""}</b>${sevBadge(a.risk === "high" ? "high" : a.risk === "medium" ? "medium" : "low")}
        <span class="small muted">${a.source} · ${ago(a.created_at)}</span></div>
        <div class="small" style="margin:6px 0">${a.reason}</div><div class="small mono faint">${JSON.stringify(a.params)}</div>
        <div class="row" style="margin-top:8px"><button class="btn sm primary" data-action="approve" data-id="${a.id}">✓ Approve & run</button><button class="btn sm" data-action="reject" data-id="${a.id}">Reject</button>
        ${a.incident_id ? html`<a class="small" href="#/ai/incidents/${a.incident_id}">incident #${a.incident_id}</a>` : a.conversation_id ? html`<a class="small" href="#/ai/chat/${a.conversation_id}">conversation</a>` : ""}</div></div>`)
      : html`<div class="empty">Nothing waiting. Actions the AI proposes (blocking IPs, running playbooks) appear here.</div>`}</div>
      <div class="card"><h3>History</h3>${done.length ? html`<table><thead><tr><th>#</th><th>Action</th><th>Status</th><th>Decided by</th><th>Result</th></tr></thead><tbody>${done.map((a) => html`<tr><td>${a.id}</td><td>${a.title}</td>
        <td><span class="pill ${a.status === "executed" ? "ok" : a.status === "rejected" ? "" : "bad"}">${a.status}</span></td><td class="small">${a.decided_by} ${ago(a.decided_at)}</td><td class="small muted">${a.result}</td></tr>`)}</tbody></table>` : html`<div class="empty">No decisions yet</div>`}</div>`;
  },
  settings(d) {
    const c = d.cfg.config, P = d.cfg.providers;
    return html`<form data-form="aiConfig" class="grid g2">
      <div class="card"><h3>Model provider</h3>
        <label class="check"><input type="checkbox" name="enabled" ${c.enabled ? "checked" : ""}> Enable NovaShield AI</label>
        <div class="seg" style="margin:10px 0">${Object.entries(P).map(([k, p]) => html`<button type="button" class="${c.provider === k ? "on" : ""}" data-action="preset" data-v="${k}">${k === "anthropic" ? "Claude API" : "Self-hosted / OpenAI-compatible"}</button>`)}</div>
        <input type="hidden" name="provider" value="${c.provider}">
        <div class="notice small">${P[c.provider].note}</div>
        <div class="field"><label>Model</label><input name="model" value="${c.model}" list="models"><datalist id="models">${P.anthropic.models.map((m) => html`<option value="${m}">`)}</datalist></div>
        <div class="field"><label>Base URL ${c.provider === "anthropic" ? "(optional, for gateways)" : ""}</label><input name="base_url" value="${c.base_url}" placeholder="${c.provider === "anthropic" ? "https://api.anthropic.com" : "http://ollama:11434/v1"}"></div>
        <div class="field"><label>API key ${c.api_key_set ? html`<span class="pill ok">stored encrypted</span>` : ""}</label><input name="api_key" type="password" autocomplete="off" placeholder="${c.api_key_set ? "•••••• (unchanged)" : c.provider === "anthropic" ? "sk-ant-..." : "optional for local models"}">
          ${c.api_key_set ? html`<label class="check small"><input type="checkbox" name="clear_key"> remove stored key</label>` : ""}</div>
        <div class="field" id="effort-field" ${c.provider === "anthropic" ? "" : "hidden"}><label>Reasoning effort (Claude)</label><select name="effort">${["low", "medium", "high", "xhigh", "max"].map((e) => html`<option ${c.effort === e ? "selected" : ""}>${e}</option>`)}</select>
          <div class="help">Higher effort = deeper investigation, more tokens. "high" is a good default for security triage.</div></div>
        <div class="row"><button class="btn primary">Save</button><button type="button" class="btn" data-action="testAi">Test connection</button></div>
        <p class="small faint" style="margin-top:12px">Privacy: with a cloud model, finding details, host names and attack data are sent to the provider when the AI works. Choose a self-hosted model to keep everything on your network.</p></div>
      <div class="card"><h3>Autopilot shield</h3><p class="muted small">When something serious happens and nobody is watching, the AI investigates, contains the threat within your policy and sends you an incident report.</p>
        <div class="field"><label>Mode</label><select name="autopilot">${[["off", "Off"], ["advise", "Advise - investigate & report, propose actions for approval"], ["act", "Act - investigate, contain within the policy, report"]].map(([v, l]) => html`<option value="${v}" ${c.autopilot === v ? "selected" : ""}>${l}</option>`)}</select></div>
        <div class="field"><label>Triage events from severity</label><select name="autopilot_min_severity">${["medium", "high", "critical"].map((s) => html`<option ${c.autopilot_min_severity === s ? "selected" : ""}>${s}</option>`)}</select></div>
        <h4>Allowed autonomous actions (mode "act")</h4>
        ${Object.entries(d.cfg.actions).map(([k, l]) => html`<label class="check"><input type="checkbox" name="act_${k}" ${(c.allowed_actions || []).includes(k) ? "checked" : ""}> ${l}${k === "isolate_host" ? html` <span class="pill warn">needs hard compromise evidence</span>` : ""}</label>`)}
        <div class="help small">Low-risk playbooks: ${d.cfg.autopilot_playbooks.join(", ")}. The AI can never unblock IPs, change settings, touch allowlisted/private addresses or run custom commands - enforced by NovaShield, not by the prompt.</div>
        <div class="grid g2" style="margin-top:10px"><div class="field"><label>Max actions / hour</label><input name="max_actions_per_hour" type="number" value="${c.max_actions_per_hour}"></div>
          <div class="field"><label>Max incidents / hour</label><input name="max_incidents_per_hour" type="number" value="${c.max_incidents_per_hour}"></div></div>
        <div class="grid g2"><div class="field"><label>Max tokens / day (all AI use, 0 = no limit)</label><input name="max_tokens_per_day" type="number" value="${c.max_tokens_per_day}">
            <div class="help">Today: ${((c.usage_today || {}).tokens || 0).toLocaleString()} tokens. What the provider reads again from its cache counts a tenth, as in the price. When reached, the AI pauses until midnight UTC - alerts and the Active Shield go on.</div></div>
          <div class="field"><label>Max Autopilot investigations / day</label><input name="max_incidents_per_day" type="number" value="${c.max_incidents_per_day}">
            <div class="help">Today: ${(c.usage_today || {}).incidents || 0}. IPv6 attackers count per /64, so one rotating attacker is one incident.</div></div></div>
        <label class="check"><input type="checkbox" name="daily_briefing" ${c.daily_briefing ? "checked" : ""}> Daily AI security briefing to your phone (07:00)</label>
        <div class="row" style="margin-top:10px"><button class="btn primary">Save</button>${c.enabled ? html`<button type="button" class="btn" data-action="drill">Run Autopilot drill</button>` : ""}</div></div>
    </form>`;
  },
};

