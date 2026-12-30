// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
import { html, raw, get, post, put, patch, del, gauge, lineChart, gradeBadge, sevBadge, statusIcon, healthPill, statusDot, scoreBar,
  ago, dt, dur, num, pct, bytesMB, toast, modal, closeModal, confirmDialog, formData, csv, KIND_LABEL, CAT_ICON } from "../lib.js";
import { state, reload, goAndShow } from "../app.js";
import { hostFormView, hostFormActions, hostFormChanges, saveHostForm, openEditHost, showAgentSetup, showAnswers, HOST_KIND_LABEL } from "./hosts.js";

const TABS = [["overview", "Overview"], ["inventory", "Inventory"], ["findings", "Findings"], ["vulns", "Updates & CVEs"], ["network", "Network & Port Guard"],
  ["containers", "Containers"], ["attacks", "Attacks"], ["jobs", "Jobs"], ["history", "History"]];
const API_KINDS = ["fritzbox", "portainer", "opnsense", "mikrotik", "aws"];
const KIND_TABS = {
  linux: ["overview", "findings", "vulns", "network", "containers", "attacks", "jobs", "history"],
  windows: ["overview", "inventory", "findings", "network", "attacks", "history"],
  endpoint: ["overview", "findings", "network", "attacks", "history"],
  portainer: ["overview", "inventory", "findings", "containers", "history"],
};
const updatesUnknown = (d) => (d.findings || []).some((x) => x.check_id === "UPD-001" && x.status === "na");
const tabsFor = (h) => KIND_TABS[h.kind] || ["overview", "inventory", "findings", "network", "history"];
const RISKY_PORTS = new Set([21, 23, 135, 139, 161, 445, 1433, 1521, 1883, 2375, 3306, 3389, 5000, 5432, 5900, 5984, 6379, 8086, 9000, 9200, 10250, 11211, 27017]);
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const ST_ORDER = { fail: 0, warn: 1, info: 2, pass: 3, na: 4 };

function parsePrefill(p) {
  const q = (p || "").split("?")[1] || "";
  return Object.fromEntries(new URLSearchParams(q));
}

export default {
  title: (d) => (d && d.host ? d.host.name : "Add system"),
  refresh: (d) => (d && d.host && (d.host.scanning || d.jobsRunning) ? 4000 : d && d.host ? 15000 : 0),
  async load(params) {
    if ((params[0] || "").startsWith("new")) return { isNew: true, form: await hostFormView(null, parsePrefill(params[0])) };
    const id = Number(params[0]);
    const tab = params[1] || "overview";
    const host = await get(`/hosts/${id}`);
    const out = { host, tab };
    const f = await get(`/hosts/${id}/findings`);
    out.findings = f.findings; out.scan = f.scan;
    if (tab === "overview") out.health = await get(`/hosts/${id}/health?hours=24`);
    if (tab === "overview" && ["linux", "windows"].includes(host.kind)) out.disks = await get(`/hosts/${id}/disks`).catch(() => null);
    if (tab === "overview" && host.kind === "linux" && host.realtime && host.realtime.live_metrics) out.live = await get(`/hosts/${id}/live`).catch(() => null);
    if (tab === "vulns") out.vulns = await get(`/hosts/${id}/vulns`);
    if (["network", "containers", "overview", "inventory"].includes(tab) && f.scan) out.facts = (await get(`/scans/${f.scan.id}`)).facts;
    if (tab === "network") out.pg = await get(`/hosts/${id}/portguard`);
    if (tab === "attacks") out.threats = await get(`/hosts/${id}/threats`);
    if (tab === "jobs" || tab === "overview") { out.jobs = await get(`/jobs?host_id=${id}`); out.jobsRunning = out.jobs.some((j) => ["queued", "running"].includes(j.status)); }
    if (tab === "history") { out.scans = await get(`/hosts/${id}/scans`); out.health = await get(`/hosts/${id}/health?hours=168`); }
    return out;
  },
  view(d) {
    if (d.isNew) return html`<div class="pagehead"><div><h1>Add system</h1><div class="sub">Linux servers get the full audit, hardening and live protection. Windows, routers, firewalls and Portainer are audited through their management interfaces. Any other device or website gets network checks.</div></div></div>
      <div class="card" style="max-width:980px">${d.form}</div>`;
    const h = d.host;
    const f = h.facts || {};
    return html`
    <div class="pagehead">
      <div class="row" style="gap:16px">${gradeBadge(h.grade, "lg")}
        <div><h1 style="margin:0">${h.name} ${statusDot(h.status)}</h1>
          <div class="sub">${h.address}${h.kind !== "endpoint" ? `:${h.port}` : ""} · ${h.os_name || HOST_KIND_LABEL[h.kind] || h.kind}
          ${h.kernel ? ` · kernel ${h.kernel}` : ""}${f.uptime_s ? ` · up ${dur(f.uptime_s)}` : ""} · scanned ${ago(h.last_scan_at)}</div>
          <div class="row" style="gap:6px;margin-top:6px">${h.enabled === false ? html`<span class="pill warn">monitoring paused</span>` : ""}${healthPill(h.health_status)}
            ${f.rebooting_since ? html`<span class="pill cyan"><span class="spinner"></span> rebooting</span>` : f.reboot_required ? html`<span class="pill warn" title="Installed updates (e.g. a new kernel) only take effect after a restart">⟳ reboot required</span>` : ""}
            ${f.release_upgrade ? html`<a class="pill violet" href="#/hosts/${h.id}/findings" title="A newer OS release is available">⬆ ${f.release_upgrade} available</a>` : ""}
            ${h.kind !== "linux" ? "" : h.shield_enabled ? html`<span class="pill ok">⛨ shield ${h.shield_status || ""}</span>` : h.shield_status ? html`<span class="pill warn">shield off - rules still loaded</span>` : html`<span class="pill">shield off</span>`}
            ${h.realtime && h.realtime.connected ? html`<span class="pill cyan">● realtime protection</span>` : ""}
            ${h.kind !== "linux" ? "" : accessPill(h)}
            ${(h.tags || []).map((t) => html`<span class="pill violet">${t}</span>`)}</div></div></div>
      <div class="row">
        ${h.scanning ? html`<span class="pill cyan"><span class="spinner"></span> scanning</span>` : html`<button class="btn primary" data-action="scan">⟳ Scan now</button>`}
        ${h.kind === "linux" && accessOf(h).mode !== "agent" ? html`<button class="btn" data-action="runPlaybook">▶ Run playbook</button>` : ""}
        ${["linux", "windows"].includes(h.kind) && !f.rebooting_since && accessOf(h).mode !== "agent" ? html`<button class="btn ${f.reboot_required ? "primary" : ""}" data-action="reboot">⟳ Reboot</button>` : ""}
        ${h.kind !== "endpoint" ? html`<button class="btn" data-action="test">Test connection</button>` : ""}
        <button class="btn" data-action="aiAnalyze">✦ AI analysis</button>
        <button class="btn" data-action="edit">Edit</button><button class="btn danger" data-action="remove">Delete</button>
      </div>
    </div>
    ${h.status === "hostkey_mismatch" ? html`<div class="notice bad"><b>SSH host key changed.</b> ${h.status_detail}
      <div style="margin-top:8px">Only if you reinstalled or re-keyed this server: <button class="btn sm danger" data-action="resetKey">Trust the new key</button></div></div>` : ""}
    ${h.status === "offline" && h.status_detail ? html`<div class="notice warn">Unreachable: ${h.status_detail}</div>` : ""}
    ${h.kind === "linux" && h.status === "online" && !["gate", "agent"].includes(accessOf(h).mode) ? html`<div class="notice warn row" style="justify-content:space-between">
      <span>NovaShield has <b>unrestricted root access</b> on this server${h.username === "root" ? " (it logs in as root)" : " (sudo for everything)"}.
        Switch to the <b>NovaShield gate</b>: the server then decides what NovaShield may do, and NovaShield cannot raise it.</span>
      <span class="row">${h.username === "root" ? html`<button class="btn sm" data-action="switchUser">Dedicated user only</button>` : ""}
      <button class="btn sm primary" data-action="restrict">Restrict access</button></span></div>` : ""}
    ${h.status === "online" && h.status_detail ? html`<div class="notice warn">${h.status_detail}</div>` : ""}
    ${h.last_scan && h.last_scan.status === "failed" ? html`<div class="notice bad">Last scan failed: ${h.last_scan.error}</div>` : ""}
    <div class="tabs">${TABS.filter(([k]) => tabsFor(h).includes(k)).map(([k, l]) => html`<a href="#/hosts/${h.id}/${k}" class="${d.tab === k ? "active" : ""}">${l}</a>`)}</div>
    ${TAB_VIEWS[d.tab] ? TAB_VIEWS[d.tab](d) : ""}`;
  },
  actions: {
    ...hostFormActions,
    async scan() { await post(`/hosts/${state.data.host.id}/scan`); toast("Scan started", "ok"); reload(); },
    async test() {
      const r = await post(`/hosts/${state.data.host.id}/test`);
      if (r.ok && API_KINDS.includes(state.data.host.kind)) toast(`Connected ✓ ${r.uname || ""}`, "ok");
      else if (r.ok) toast(`Connected ✓ ${r.root ? (state.data.host.kind === "windows" ? "as administrator" : "with root privileges") : "WITHOUT " + (state.data.host.kind === "windows" ? "administrator rights" : "root") + ": " + (r.privilege_error || "")}. Host key ${r.host_key_fp}`, r.root ? "ok" : "err");
      else toast(`Connection failed: ${r.error}`, "err");
    },
    async edit() { await openEditHost(state.data.host); },
    async reboot() {
      const h = state.data.host;
      const f = h.facts || {};
      const ok = await confirmDialog(`Reboot ${h.name}?`, (f.reboot_required ? "Installed updates need a restart to take effect. " : "No reboot is pending right now. ") +
        "Services on this system are unavailable for a minute or two. NovaShield watches the restart and tells you when it is back.", { danger: true, ok: "Reboot now" });
      if (!ok) return;
      const r = await post(`/hosts/${h.id}/reboot`, { only_if_required: false });
      toast(r.message, "ok");
      if (r.job_id) location.hash = `#/jobs/${r.job_id}`; else setTimeout(reload, 1500);
    },
    async restrict() { restrictModal(state.data.host); },
    async agentToken() {
      const h = state.data.host;
      if (!(await confirmDialog("New agent token?", "The current token stops working at once. Run the new setup command on the server afterwards.", { ok: "Create new token" }))) return;
      const r = await post(`/hosts/${h.id}/agent-token`);
      showAgentSetup(h.name, r.agent_setup);
    },
    async gateUpdate() {
      const h = state.data.host;
      try {
        const r = await post(`/hosts/${h.id}/gate-update`);
        toast(`Gate ${r.version} installed${r.signed ? " (signed release, checked by the server)" : ""}${r.shield ? ` - shield ${r.shield}` : ""}`, "ok"); reload();
      } catch (e) {
        if (e.status === 409 || /needs (the 'manage' tier|a signed release)|push agent/.test(e.message)) {
          const info = await get("/gate/info");
          const a = accessOf(h);
          // a server that cannot check the signature (or failed to) gets the installer, which needs no signature check
          const signed = info.signed && a.release && a.updates !== "nocheck" && !a.update_error;
          const cmd = signed ? info.self_update_command : info.update_command;
          modal(html`<h2>Update the gate on ${h.name}</h2><p class="muted">${signed
            ? html`Run this as root on the server. The installed gate downloads NovaShield's release and installs it only if it is signed with the release key pinned on the server (${a.release}) - NovaShield cannot slip in code of its own.`
            : html`At the '${a.tier}' tier NovaShield cannot update files on this server - that is the point of the tier. Run this as root on the server (it verifies the installer's SHA-256 and keeps the tier and keys${info.signed ? "; it also pins NovaShield's release key, so later updates are signature-checked" : ""}):`}</p>
            <pre class="copy" data-action="copy" data-text="${cmd}">${cmd}</pre>
            <div class="foot"><button class="btn" data-action="close">Close</button></div>`);
        } else toast(e.message, "err");
      }
    },
    async shieldObserve() {
      const h = state.data.host;
      const observe = !(h.options || {}).shield_observe;
      await patch(`/hosts/${h.id}`, { options: { shield_observe: observe } });
      toast(observe ? "Observe mode: the shield counts what it would drop - nothing is blocked" : "The shield enforces again", "ok"); reload();
    },
    async switchUser() {
      const h = state.data.host;
      const m = modal(html`<h2>Switch ${h.name} to a dedicated user</h2>
        <p class="muted">NovaShield will, over its current root connection:</p>
        <ol class="small" style="margin:0 0 12px 18px;padding:0;line-height:1.7"><li>create the user below (password locked, key login only) with sudo without password</li>
          <li>install the NovaShield key for that user</li><li>log in as that user and confirm sudo gives root</li>
          <li>switch this system over - and only then remove the NovaShield key from root's authorized_keys</li></ol>
        <p class="small muted">If any step before 4 fails, nothing changes for NovaShield's access.</p>
        <div class="field"><label>User name</label><input id="sw-user" value="novashield"></div>
        <label class="check"><input type="checkbox" id="sw-rk" checked> Remove the NovaShield key from root afterwards</label>
        <div id="sw-out"></div>
        <div class="foot"><button class="btn" data-action="close">Cancel</button><button class="btn primary" id="sw-go">Switch</button></div>`);
      m.querySelector("#sw-go").onclick = async () => {
        const go = m.querySelector("#sw-go");
        go.disabled = true; go.textContent = "Working ...";
        try {
          const r = await post(`/hosts/${h.id}/switch-user`, { user: m.querySelector("#sw-user").value.trim(), remove_root_key: m.querySelector("#sw-rk").checked });
          m.querySelector("#sw-out").innerHTML = html`<div class="notice ok">Done - NovaShield now connects as <b>${r.user}</b>. Root key: ${r.root_key}.
            ${r.host_keys.length ? html`<div class="small" style="margin-top:6px">Host keys of the server:</div><pre>${r.host_keys.join("\n")}</pre>` : ""}</div>`.toString();
          go.hidden = true; toast(`${h.name} now uses ${r.user}`, "ok"); reload();
        } catch (e) { m.querySelector("#sw-out").innerHTML = html`<div class="notice bad">${e.message}</div>`.toString(); go.disabled = false; go.textContent = "Retry"; }
      };
    },
    async remove() {
      const h = state.data.host;
      const m = modal(html`<h2>Delete ${h.name}?</h2><p class="muted">All scans, findings and history of this system are removed from NovaShield.
        Hardening changes made by playbooks stay on the server.</p>
        ${h.kind !== "linux" ? "" : accessOf(h).mode === "agent" ? html`<div class="notice small">NovaShield has no access to this server (push agent). To remove the agent and the gate files, run as root on the server:
            <pre class="copy" data-action="copy" data-text="sudo novashield-gate uninstall">sudo novashield-gate uninstall</pre></div>` : html`
          <label class="check"><input type="radio" name="del-mode" value="none"> Only delete it from NovaShield - leave the server as it is</label>
          <label class="check"><input type="radio" name="del-mode" value="cleanup" ${h.shield_enabled || h.shield_status ? "" : "checked"}> Also remove NovaShield's firewall rules (nftables table, boot service, isolation)</label>
          <label class="check"><input type="radio" name="del-mode" value="uninstall" ${h.shield_enabled || h.shield_status ? "checked" : ""}> <span><b>Remove NovaShield completely</b> - firewall rules, the gate, NovaShield's key and its sudo rule.
            The account stays (without access); a full-sudo rule is only removed if the account was NovaShield's alone.</span></label>`}
        <div class="foot"><button class="btn" data-action="close">Cancel</button><button class="btn danger" id="del-go">Delete</button></div>`);
      m.querySelector("#del-go").onclick = async () => {
        const mode = (m.querySelector('input[name="del-mode"]:checked') || {}).value || "none";
        m.querySelector("#del-go").disabled = true;
        try {
          const r = await del(`/hosts/${h.id}?cleanup=${mode !== "none"}&uninstall=${mode === "uninstall"}`);
          closeModal();
          goAndShow("#/hosts", () => showAnswers(`Deleted ${h.name}`, { [h.id]: r.cleanup }, [h]));
        } catch (e) { toast(e.message, "err"); m.querySelector("#del-go").disabled = false; }
      };
    },
    async resetKey() {
      if (await confirmDialog("Trust a new host key?", "Only do this if you know the server was reinstalled or its SSH keys were regenerated. Otherwise someone may be intercepting the connection.", { danger: true, ok: "Trust new key" })) {
        await post(`/hosts/${state.data.host.id}/reset-hostkey`); toast("Pinned key removed - the next connection pins the new key", "ok"); reload();
      }
    },
    async diskRule(el) {
      const { mount, mode, warn, crit } = el.dataset;
      const m = modal(html`<h2>Alarm for ${mount}</h2>
        <div class="field"><label>Alarm</label><select id="dk-mode">${Object.entries(DISK_MODE).map(([v, l]) => html`<option value="${v}" ${v === mode ? "selected" : ""}>${l}</option>`)}</select></div>
        <div class="grid g2" id="dk-own"><div class="field"><label>Warning at (% used)</label><input id="dk-warn" type="number" min="1" max="100" step="0.1" value="${warn || 97}"></div>
          <div class="field"><label>Critical at (% used)</label><input id="dk-crit" type="number" min="1" max="100" step="0.1" value="${crit || 99.5}"></div></div>
        <p class="small muted">"No alarm": the drive stays in the list but never alerts, and an alarm that is on now ends without a message.</p>
        <div id="dk-out"></div>
        <div class="foot"><button class="btn" data-action="close">Cancel</button><button class="btn primary" id="dk-go">Save</button></div>`);
      const own = m.querySelector("#dk-own"), sel = m.querySelector("#dk-mode");
      const show = () => { own.style.display = sel.value === "custom" ? "" : "none"; };
      sel.onchange = show; show();
      m.querySelector("#dk-go").onclick = async () => {
        try {
          const body = { mount, mode: sel.value };
          if (sel.value === "custom") { body.warn = Number(m.querySelector("#dk-warn").value); body.crit = Number(m.querySelector("#dk-crit").value); }
          await put(`/hosts/${state.data.host.id}/disks`, body);
          m.remove(); toast(`${mount}: ${DISK_MODE[sel.value].toLowerCase()}`, "ok"); reload();
        } catch (e) { m.querySelector("#dk-out").innerHTML = html`<div class="notice bad">${e.message}</div>`.toString(); }
      };
    },
    async runPlaybook(el) { await openPlaybookDialog(state.data.host, el.dataset.pb || ""); },
    async fix(el) { await openPlaybookDialog(state.data.host, el.dataset.pb); },
    async confirmChange(el) {
      try { await post(`/findings/${el.dataset.id}/confirm`); toast("Confirmed - not listed any more from the next scan on", "ok"); }
      finally { reload(); }
    },
    async accept(el) {
      const x = state.data.findings.find((f) => f.id === Number(el.dataset.id));
      const named = (x.items || []).filter((i) => i !== "*");
      const m = modal(html`<h2>Accept risk</h2><p class="muted">${x.title} (${x.check_id}) will no longer lower the score, and no messages are sent about it. It stays visible and is logged.</p>
        ${named.length ? html`<p class="small">This accepts: <span class="mono">${named.slice(0, 12).join(", ")}${named.length > 12 ? ` and ${named.length - 12} more` : ""}</span></p>` : ""}
        <p class="small muted">${named.length ? "Anything else this check finds later" : "The same finding with a higher severity"} counts and is reported as usual.${x.check_id === "VUL-001" ? " Every new critical vulnerability with a fix is still told." : ""}</p>
        <form data-form="accept" data-check="${x.check_id}" data-id="${x.id}">
          <div class="field"><label>Reason (required)</label><input name="reason" required placeholder="e.g. port 3306 is only reachable through the VPN"></div>
          <div class="grid g2"><div class="field"><label>Scope</label><select name="scope"><option value="host">This system</option><option value="all">All systems</option></select></div>
          <div class="field"><label>Expires after (days, empty = never)</label><input name="days" type="number" min="1"></div></div>
          <div class="foot"><button type="button" class="btn" data-action="close">Cancel</button><button class="btn primary">Accept risk</button></div></form>`);
    },
    async aiAnalyze() {
      toast("AI is analyzing this system ...");
      try {
        const r = await post(`/ai/analyze/host/${state.data.host.id}`);
        location.hash = `#/ai/chat/${r.conversation_id}`;
      } catch (e) { toast(e.message, "err"); }
    },
    async pgSuggest() {
      const pg = state.data.pg;
      const rules = [...pg.rules];
      for (const s of pg.suggested) if (!rules.some((r) => r.proto === s.proto && r.ports === s.ports)) rules.push(s);
      await patch(`/hosts/${state.data.host.id}`, { port_guard: rules });
      toast(`Port Guard: ${rules.length} rule(s) saved${state.data.host.shield_enabled ? " - syncing" : " - enable Active Shield on this host to enforce"}`, "ok");
      reload();
    },
    async pgRemove(el) {
      const rules = state.data.pg.rules.filter((_, i) => i !== Number(el.dataset.i));
      await patch(`/hosts/${state.data.host.id}`, { port_guard: rules }); reload();
    },
    async shieldToggle() {
      const h = state.data.host;
      await patch(`/hosts/${h.id}`, { shield_enabled: !h.shield_enabled });
      toast(h.shield_enabled ? "Active Shield disabled for this host" : "Active Shield enabled - syncing ruleset", "ok"); reload();
    },
    async intAction(el) {
      const h = state.data.host;
      if (el.dataset.confirm && !(await confirmDialog(el.dataset.label, el.dataset.confirm, { ok: el.dataset.label }))) return;
      el.disabled = true;
      try {
        const r = await post(`/hosts/${h.id}/integration-action`, { action: el.dataset.a, params: JSON.parse(el.dataset.p || "{}") });
        toast(r.message || "Done", "ok");
        setTimeout(reload, 1500);
      } catch (e) { toast(e.message, "err"); el.disabled = false; }
    },
    preview: previewPlaybook,
    pbChange: () => {},
  },
  changes: {
    ...hostFormChanges,
    pbSelect(el) { const h = state.data.host; openPlaybookDialog(h, el.value); },
  },
  forms: {
    async saveHost(form) { await saveHostForm(form); if (form.dataset.id) reload(); },
    async accept(form) {
      const d = formData(form);
      await post("/acceptances", { check_id: form.dataset.check, finding_id: Number(form.dataset.id), host_id: d.scope === "all" ? null : state.data.host.id, reason: d.reason, days: d.days || null });
      closeModal(); toast("Risk accepted", "ok"); reload();
    },
    async playbook(form) {
      const body = playbookBody(form);
      const pb = state.playbooks.find((p) => p.id === body.playbook);
      if (pb && pb.risk === "high" && !(await confirmDialog(`Run "${pb.title}"?`, pb.confirm_reconnect
        ? "This is a high-risk change. It is undone automatically only if NovaShield itself cannot sign in afterwards - it does not notice who or what else loses access. Review the parameters and the notes first."
        : "This is a high-risk change and is not undone automatically. Review the parameters first.", { ok: "Run now", danger: true }))) return;
      const r = await post("/jobs", body);
      closeModal(); toast("Job started", "ok"); location.hash = `#/jobs/${r.id}`;
    },
    async pgAdd(form) {
      const d = formData(form);
      const rule = { proto: d.proto, ports: d.ports, profile: d.profile, label: d.label };
      if (d.proto === "tcp") { rule.new_per_sec = d.new_per_sec; rule.max_conns = d.max_conns; } else rule.pps = d.pps;
      await patch(`/hosts/${state.data.host.id}`, { port_guard: [...state.data.pg.rules, rule] });
      toast("Port Guard rule added", "ok"); reload();
    },
  },
};

// ------------------------------------------------------------------ tabs

function cell(v) {
  if (v === true || v === "yes") return html`<span class="pill ok">yes</span>`;
  if (v === false || v === "no") return html`<span class="pill">no</span>`;
  return v === "" || v === null || v === undefined ? "–" : String(v);
}

// Generic renderer for facts.inventory (integrations and Windows): kv cards and tables with optional row actions.
function inventoryCards(d, limit) {
  const sections = (((d.facts || {}).inventory) || {}).sections || [];
  if (limit) {
    const kv = sections.filter((s) => s.type === "kv").slice(0, limit);
    if (!kv.length) return "";
    return html`<div class="grid g${Math.min(3, Math.max(2, kv.length))}">${kv.map((s) => html`<div class="card"><h3>${s.title}</h3><div class="kv">
      ${s.items.map(([k, v]) => html`<div>${k}</div><div>${cell(v)}</div>`)}</div></div>`)}</div>
      ${sections.some((s) => s.type === "table") ? html`<div class="small muted" style="margin-top:10px"><a href="#/hosts/${d.host.id}/inventory">Full inventory →</a></div>` : ""}`;
  }
  return sections.map((s) => s.type === "kv"
    ? html`<div class="card" style="margin-bottom:16px"><h3>${s.title}</h3><div class="kv">${s.items.map(([k, v]) => html`<div>${k}</div><div>${cell(v)}</div>`)}</div></div>`
    : html`<div class="card" style="margin-bottom:16px"><div class="head"><h3>${s.title} <span class="faint small">${s.rows.length}</span></h3></div>
      ${s.note ? html`<div class="small muted" style="margin-bottom:8px">${s.note}</div>` : ""}
      ${s.rows.length ? html`<div class="table-wrap"><table><thead><tr>${s.columns.map((c) => html`<th>${c}</th>`)}${s.actions.length ? html`<th></th>` : ""}</tr></thead><tbody>
      ${s.rows.map((r) => html`<tr>${s.columns.map((_, i) => html`<td class="small">${cell(r[i])}</td>`)}
        ${s.actions.length ? html`<td style="white-space:nowrap">${s.actions.map((a) => html`<button class="btn sm" data-action="intAction" data-a="${a.action}" data-label="${a.label}"
          data-confirm="${a.confirm || ""}" data-p="${JSON.stringify(Object.fromEntries(Object.entries(a.params || {}).map(([k, i]) => [k, r[i]])))}">${a.label}</button>`)}</td>` : ""}</tr>`)}
      </tbody></table></div>` : html`<div class="empty">None</div>`}</div>`);
}

function accessOf(h) { return (h.options || {}).access || { mode: "legacy" }; }
function canRun(h) { const a = accessOf(h); return a.mode === "legacy" || (a.mode === "gate" && a.tier === "manage"); }

function accessPill(h) {
  const a = accessOf(h);
  if (a.mode === "agent") return html`<span class="pill ok" title="The server reports to NovaShield; NovaShield has no access to it">📡 agent · ${a.tier}</span>`;
  if (a.mode === "gate") {
    const cls = a.state === "modified" || a.state === "broken" ? "bad" : a.tier === "manage" ? "warn" : "ok";
    return html`<span class="pill ${cls}" title="NovaShield's key can only start the gate; the server allows '${a.tier}'">🔒 gate · ${a.tier}</span>`;
  }
  return html`<span class="pill warn" title="NovaShield's key may run anything as root">⚠ full root access</span>`;
}

const TIER_ORDER = ["monitor", "protect", "manage"];
const CAN = [["Security audit & health", "monitor"], ["Realtime log stream & live metrics", "monitor"], ["Active Shield (firewall blocklist)", "protect"], ["Playbooks, autopilot, reboot (scripts as root)", "manage"]];

function accessCard(h) {
  const a = accessOf(h);
  if (a.mode === "agent") {
    const live = h.realtime && h.realtime.connected;
    return html`<div class="card" style="margin-bottom:16px"><div class="head"><h3>📡 NovaShield's access to this server</h3>
      <span class="row">${a.state === "outdated" ? html`<button class="btn sm primary" data-action="gateUpdate">Update gate</button>` : ""}
        <button class="btn sm" data-action="agentToken">New agent token</button></span></div>
      <div class="grid g2"><div class="kv">
        <div>Mode</div><div><b>Push agent</b> - NovaShield has <b>no access</b>; the server reports and pulls data</div>
        <div>Accepts</div><div>tier <b>${a.tier}</b> ${a.tier === "monitor" ? "(reports only)" : "(reports + loads the blocklist)"}</div>
        <div>Agent</div><div>${live ? html`<span class="pill cyan">● reporting</span>` : a.state === "waiting" ? html`<span class="pill warn">waiting for the first report</span>` : html`<span class="pill bad">not reporting</span>`}
          <span class="mono small">${a.version || ""}</span> ${a.state === "outdated" ? html`<span class="pill warn">update available</span>` : a.state === "modified" ? html`<span class="pill bad">MODIFIED on the server</span>` : ""}</div>
        ${a.update_error ? html`<div>Gate update</div><div><span class="pill bad">failed</span> <span class="small">${a.update_error}</span>
          <div class="small muted">${ago(a.update_error_at)} - the agent tries again every hour. "Update gate" shows how to update it by hand.</div></div>` : ""}
        ${a.updates === "nocheck" ? html`<div>Signed updates</div><div class="small st-warn">this server cannot check signatures (OpenSSL older than 3.0 and no python3) - install python3, or update with the installer</div>` : ""}
        <div>Checked</div><div class="small muted">${a.checked ? ago(a.checked) : "-"}</div></div>
      <div class="small muted">The agent (<span class="mono">novashield-agent.service</span>, runs <span class="mono">novashield-gate agent</span>) sends log lines every 3 s, health every 10 s
        and the read-only collector output every probe/scan interval. It accepts only data - never commands. Tier on the server:
        <span class="mono">novashield-gate set-tier monitor|protect</span>. Remove it: <span class="mono">novashield-gate uninstall</span>.</div></div></div>`;
  }
  const gated = a.mode === "gate";
  const rank = gated ? TIER_ORDER.indexOf(a.tier) : 3;
  const stateTxt = { current: html`<span class="pill ok">current</span>`, outdated: html`<span class="pill warn">update available</span>`,
    modified: html`<span class="pill bad">MODIFIED on the server</span>`, broken: html`<span class="pill bad">sudo to the gate fails</span>` }[a.state] || "";
  return html`<div class="card" style="margin-bottom:16px"><div class="head"><h3>🔒 NovaShield's access to this server</h3>
    <span class="row">${gated && a.tier === "manage" ? html`<button class="btn sm" data-action="restrict">Lower access</button>` : ""}
      ${gated && a.state === "outdated" ? html`<button class="btn sm primary" data-action="gateUpdate">Update gate</button>` : ""}
      ${!gated && h.status === "online" ? html`<button class="btn sm primary" data-action="restrict">Restrict access</button>` : ""}</span></div>
    <div class="grid g2"><div class="kv">
      <div>Mode</div><div>${gated ? html`<b>NovaShield gate</b> · tier <b>${a.tier}</b>` : html`<span class="st-warn">unrestricted (${h.username === "root" ? "root login" : "sudo for everything"})</span>`}</div>
      ${gated ? html`<div>Account</div><div class="mono">${a.user || h.username}</div>
        <div>Key accepted from</div><div>${a.from ? html`<span class="mono">${a.from}</span>${h.from_advice && !h.from_advice.value && h.from_advice.warning ? html`<div class="small st-warn">This address may change: NovaShield would then be locked out until root removes from= in the account's authorized_keys file (${h.from_advice.warning})</div>` : ""}`
          : html`<span class="st-warn">any address</span>`}</div>
        <div>Gate</div><div class="mono small">${a.version || "?"} ${stateTxt}</div>` : ""}
      <div>Checked</div><div class="small muted">${a.checked ? ago(a.checked) : "at the next scan"}</div></div>
      <div>${CAN.map(([label, need]) => html`<div class="row" style="gap:8px;padding:3px 0">${rank >= TIER_ORDER.indexOf(need) ? html`<span class="st-pass">✓</span>` : html`<span class="faint">✗</span>`}<span class="${rank >= TIER_ORDER.indexOf(need) ? "" : "faint"}">${label}</span></div>`)}
        <div class="small muted" style="margin-top:6px">${gated ? html`The server decides: <span class="mono">novashield-gate set-tier monitor|protect|manage</span> (as root). NovaShield can lower its access, never raise it. Every script is logged in the server's syslog (tag <span class="mono">novashield-gate</span>).`
          : "Whoever controls NovaShield controls this server. With the gate, the key can only start one root-owned program that accepts fixed commands."}</div></div></div></div>`;
}

const DISK_MODE = { default: "Global thresholds", custom: "Own thresholds", off: "No alarm" };

function disksCard(d) {
  const rows = (d.disks && d.disks.disks) || [];
  if (!rows.length) return "";
  const rule = (r) => (r.rule.mode === "custom" ? `${r.rule.warn}% / ${r.rule.crit}%` : r.rule.mode === "off" ? "never alerts" : "");
  return html`<div class="card" style="margin-bottom:16px"><div class="head"><h3>Disks</h3><span class="small muted">${d.disks.source === "live" ? "live" : "from the last scan"}</span></div>
    <div class="table-wrap"><table><thead><tr><th>Mount</th><th>Used</th><th>Alarm</th><th></th></tr></thead><tbody>
    ${rows.map((r) => html`<tr><td class="mono small" style="overflow-wrap:anywhere">${r.mount}${r.missing ? html` <span class="pill">not seen</span>` : ""}</td>
      <td class="nowrap">${r.pct == null ? "–" : html`<span class="${r.alarm === "crit" ? "st-fail" : r.alarm === "warn" ? "st-warn" : ""}">${r.pct}%</span>`}</td>
      <td class="small">${r.rule.mode === "off" ? html`<span class="pill">no alarm</span>` : DISK_MODE[r.rule.mode]} <span class="muted">${rule(r)}</span></td>
      <td class="nowrap"><button class="btn sm" data-action="diskRule" data-mount="${r.mount}" data-mode="${r.rule.mode}" data-warn="${r.rule.warn || ""}" data-crit="${r.rule.crit || ""}">Change</button></td></tr>`)}
    </tbody></table></div>
    <p class="small faint">Drives that are full by design, such as cold storage, can get their own thresholds or no alarm. A drive without alarm is left out of "fullest disk" and the forecast.</p></div>`;
}

function liveHealth(d) {
  const lv = d.live;
  if (!lv || !(lv.points || []).length) return "";
  const last = lv.points[lv.points.length - 1];
  const pts = (k) => lv.points.map((p) => [Date.parse(p.t), p[k]]);
  return html`<div class="head"><h3>Live <span class="pill cyan small">every 10 s</span></h3><span class="small muted">CPU ${pct(last.cpu)} · memory ${pct(last.mem)} · swap ${pct(last.swap)} · load ${last.load} · fullest disk ${pct(last.disk)}${last.conntrack == null ? "" : ` · connection table ${pct(last.conntrack)}`}</span></div>
    ${lineChart([{ name: "CPU %", color: "#7c5cff", points: pts("cpu") }, { name: "Memory %", color: "#22d3ee", points: pts("mem") }, { name: "Swap %", color: "#fbbf24", points: pts("swap") }], { height: 120 })}`;
}

function restrictModal(h) {
  const a = accessOf(h);
  const max = a.mode === "gate" ? TIER_ORDER.indexOf(a.tier) : 2;
  const tiers = [["monitor", "Monitor - read-only: audit, health, log stream"], ["protect", "Protect - monitor + Active Shield (recommended)"], ["manage", "Manage - protect + playbooks (scripts as root)"]]
    .filter(([t]) => TIER_ORDER.indexOf(t) <= max);
  const m = modal(html`<h2>${a.mode === "gate" ? "Lower" : "Restrict"} NovaShield's access to ${h.name}</h2>
    ${a.mode === "gate" ? html`<p class="muted">The gate is installed. NovaShield can lower its own tier; raising it again is only possible on the server. At tier monitor the Active Shield's rules are removed there.</p>` : html`
    <p class="muted">Over its current connection NovaShield will:</p>
    <ol class="small" style="margin:0 0 12px 18px;padding:0;line-height:1.7"><li>ask the server whose account <span class="mono">${h.username || "root"}</span> is: root's and any account that somebody uses stay as they are, and NovaShield gets a new one of its own</li>
      <li>install the gate (root-owned, <span class="mono">/usr/local/lib/novashield</span>) and limit the sudo rights of NovaShield's account to it</li>
      <li>bind NovaShield's key to the gate: no shell, no forwarding, no pty${" "}- optionally only from the address below</li>
      <li>log in again through the gate and check the tier and root access</li>
      <li>if anything fails: put back everything it has changed (a root shell stays open the whole time)</li></ol>`}
    <div class="field"><label>Access NovaShield keeps</label><select id="rs-tier">${tiers.map(([v, l]) => html`<option value="${v}" ${v === (a.mode === "gate" ? a.tier : "protect") ? "selected" : ""}>${l}</option>`)}</select></div>
    ${a.mode === "gate" ? "" : html`<div class="field"><label>Only accept the key from</label><input id="rs-from" value="${h.from_advice ? h.from_advice.value : h.observed_source_ip || ""}" placeholder="empty = any address">
      <div class="help">NovaShield's address as this server sees it${h.observed_source_ip ? ` (seen: ${h.observed_source_ip})` : ""}. Leave empty if it changes (dynamic IP).</div>
      ${h.from_advice && h.from_advice.warning ? html`<div class="help" style="color:var(--medium)">⚠ ${h.from_advice.warning}</div>` : ""}</div>`}
    <p class="small muted">To give NovaShield more access later, run on the server as root: <span class="mono">novashield-gate set-tier manage</span></p>
    <div id="rs-out"></div>
    <div class="foot"><button class="btn" data-action="close">Cancel</button><button class="btn primary" id="rs-go">${a.mode === "gate" ? "Lower access" : "Restrict access"}</button></div>`);
  m.querySelector("#rs-go").onclick = async () => {
    const go = m.querySelector("#rs-go");
    go.disabled = true; go.textContent = "Working ...";
    try {
      const fromEl = m.querySelector("#rs-from");
      const r = await post(`/hosts/${h.id}/restrict`, { tier: m.querySelector("#rs-tier").value, from: fromEl ? fromEl.value.trim() : "" });
      m.querySelector("#rs-out").innerHTML = html`<div class="notice ok">Done - NovaShield now works through the gate with tier <b>${r.tier}</b> as <b>${r.user}</b>${r.from ? ` (key only from ${r.from})` : ""}.
        ${(r.notes || []).map((n) => html`<div style="margin-top:6px">${n}</div>`)}
        ${(r.host_keys || []).length ? html`<div class="small" style="margin-top:6px">Host keys of the server:</div><pre>${r.host_keys.join("\n")}</pre>` : ""}</div>`.toString();
      go.hidden = true; toast(`${h.name}: access restricted to '${r.tier}'`, "ok"); reload();
    } catch (e) { m.querySelector("#rs-out").innerHTML = html`<div class="notice bad">${e.message}</div>`.toString(); go.disabled = false; go.textContent = "Retry"; }
  };
}

const TAB_VIEWS = {
  overview(d) {
    const h = d.host, f = h.facts || {}, cats = (d.scan && d.scan.summary && d.scan.summary.categories) || {};
    const hn = f.health_now || {};
    const series = [
      { name: "CPU %", color: "#7c5cff", points: d.health.filter((s) => s.online).map((s) => [Date.parse(s.ts), s.cpu_pct]) },
      { name: "Memory %", color: "#22d3ee", points: d.health.filter((s) => s.online).map((s) => [Date.parse(s.ts), s.mem_pct]) },
      { name: "Disk %", color: "#f472b6", points: d.health.filter((s) => s.online).map((s) => [Date.parse(s.ts), s.disk_pct]) },
    ];
    const failing = d.findings.filter((x) => x.status === "fail" && !x.accepted && x.category !== "health")
      .sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]).slice(0, 6);
    const changed = d.findings.filter((x) => x.check_id.startsWith("CHG-") && x.status === "warn" && !x.accepted);
    return html`
    <div class="grid" style="grid-template-columns: 300px 1fr; margin-bottom:16px">
      <div class="card glow"><h4>Security score</h4>${gauge(h.score, h.grade)}
        <div class="small muted" style="margin-top:8px">Health ${h.health_score ?? "–"} · ${d.scan ? `${(d.scan.summary.counts || {}).critical || 0} critical, ${(d.scan.summary.counts || {}).high || 0} high open` : "not scanned yet"}</div></div>
      <div class="card"><h4>Category scores</h4>${Object.keys(cats).length ? html`<div class="grid g2" style="gap:10px 24px">${Object.entries(cats).sort((a, b) => a[1].score - b[1].score).map(([c, v]) => html`
        <a href="#/hosts/${h.id}/findings" style="color:inherit;text-decoration:none"><div class="row" style="gap:8px"><span style="width:22px">${CAT_ICON[c] || "•"}</span><span class="grow">${(h.categories || {})[c] || c}</span>
        <span class="small ${v.fail ? "st-fail" : v.warn ? "st-warn" : "st-pass"}">${v.fail ? `${v.fail} open` : v.warn ? `${v.warn} warn` : "ok"}</span></div>${scoreBar(v.score)}</a>`)}</div>` : html`<div class="empty">${d.scan ? "Nothing was checked" : "Waiting for the first scan"}</div>`}</div>
    </div>
    <div class="grid ${["linux", "windows"].includes(h.kind) ? "g2" : ""}" style="margin-bottom:16px">
      <div class="card"><div class="head"><h3>Fix first</h3><a class="small" href="#/hosts/${h.id}/findings">All findings →</a></div>
        ${failing.length ? failing.map((x) => html`<div class="row" style="padding:7px 0;border-bottom:1px solid rgba(150,165,255,.07)">${sevBadge(x.severity)}<span class="grow">${x.title}</span>
          ${x.playbook && h.kind === "linux" ? html`<button class="btn sm primary" data-action="fix" data-pb="${x.playbook}">Fix</button>` : ""}</div>`) : changed.length ? "" : html`<div class="empty">Nothing urgent 🎉</div>`}
        ${changed.length ? html`<h4 style="margin-top:12px">Changes nobody has confirmed</h4>${changed.map((x) => html`<div class="row" style="padding:7px 0;flex-wrap:nowrap">${sevBadge(x.severity)}<span class="grow" style="min-width:0;overflow-wrap:anywhere">${titleOf(x)}<div class="small muted">${x.evidence.slice(0, 160)}</div></span>
          <a class="btn sm" href="#/hosts/${h.id}/findings">Look</a></div>`)}` : ""}</div>
      ${!["linux", "windows"].includes(h.kind) ? "" : html`<div class="card">${liveHealth(d)}<h3>Health · 24h</h3>${lineChart(series)}
        <div class="kv" style="margin-top:10px"><div>Load</div><div>${hn.load1 ?? "–"} / ${hn.load5 ?? "–"} / ${hn.load15 ?? "–"} (${hn.nproc || f.nproc || "?"} cores)</div>
        <div>Memory</div><div>${pct(hn.mem_pct)} of ${f.mem_total_mb ? bytesMB(f.mem_total_mb) : "?"}</div>
        ${(f.failing_health || []).length ? html`<div>Problems</div><div>${f.failing_health.map((x) => html`<div>${sevBadge(x.severity)} ${x.title}: <span class="muted">${x.evidence || x.detail}</span></div>`)}</div>` : ""}</div></div>`}
    </div>
    ${disksCard(d)}
    ${h.kind === "linux" ? accessCard(h) : ""}
    ${h.kind !== "linux" ? inventoryCards(d, 3) : html`<div class="grid g3">
      <div class="card"><h3>System</h3><div class="kv">
        <div>OS</div><div>${f.os_pretty || h.os_name || "–"}</div><div>Kernel</div><div>${h.kernel || "–"}</div><div>CPU</div><div>${f.cpu_model || "–"}</div>
        <div>Virtualization</div><div>${f.virt || "bare metal / unknown"}</div><div>SSH</div><div class="small">${f.ssh_version || "–"}</div>
        <div>Host key</div><div class="mono small">${h.host_key_fp || "not pinned yet"}</div><div>Packages</div><div>${num(f.package_count)} (${f.pm || "?"})</div>
        <div>Updates</div><div>${!f.pending_updates && updatesUnknown(d) ? "unknown" : html`${num(f.pending_updates)} pending, <b>${num(f.security_updates)}</b> security`}</div></div></div>
      <div class="card"><h3>Services</h3><div class="kv">
        <div>Firewall</div><div>${f.firewall_active ? html`<span class="pill ok">active</span>` : html`<span class="pill bad">inactive</span>`} ${(f.firewall || []).join(", ")}</div>
        <div>Containers</div><div>${(f.container_runtimes || []).length ? `${f.containers_running} running / ${f.containers_total} (${f.container_runtimes.join(", ")})` : "none"}</div>
        <div>Web servers</div><div>${(f.web_servers || []).map((s) => s.split("|")[0]).join(", ") || "none"}</div>
        <div>Websites</div><div>${(f.websites || []).slice(0, 8).join(", ") || "none detected"}</div>
        <div>Open ports</div><div class="mono small">${((d.scan && d.scan.summary.open_ports) || []).join(", ") || "–"}</div></div></div>
      <div class="card"><h3>Automation</h3><div class="kv">
        <div>Auto security updates</div><div>${onoff(h.auto_security_updates)}</div><div>Auto hardening</div><div>${onoff(h.auto_harden)}</div>
        <div>Auto reboot</div><div>${onoff(h.auto_reboot)}</div><div>Active Shield</div><div>${onoff(h.shield_enabled)} ${h.shield_last_sync ? html`<span class="faint small">synced ${ago(h.shield_last_sync)}</span>` : ""}</div>
        <div>Realtime</div><div>${h.realtime && h.realtime.connected ? html`<span class="pill cyan">streaming logs</span>` : html`<span class="pill">${h.realtime && h.realtime.error ? "reconnecting" : "off"}</span>`}</div></div>
        <div class="row" style="margin-top:10px"><button class="btn sm" data-action="edit">Change</button></div>
        ${(d.jobs || []).length ? html`<h4 style="margin-top:14px">Recent jobs</h4>${d.jobs.slice(0, 4).map((j) => html`<div class="small"><a href="#/jobs/${j.id}">${j.title}</a> <span class="pill ${jobCls(j.status)}">${j.status}</span> <span class="faint">${ago(j.started_at)}</span></div>`)}` : ""}</div>
    </div>`}`;
  },

  inventory(d) {
    const sections = (((d.facts || {}).inventory) || {}).sections || [];
    if (!sections.length) return html`<div class="card empty">${d.scan ? "This system reported no inventory." : "Waiting for the first scan."}</div>`;
    return inventoryCards(d, 0);
  },

  findings(d) {
    if (!d.scan) return html`<div class="card empty">No completed scan yet.</div>`;
    const h = d.host;
    const groups = {};
    for (const x of d.findings) (groups[x.category] = groups[x.category] || []).push(x);
    const catOrder = Object.keys(groups).sort((a, b) => worst(groups[a]) - worst(groups[b]));
    return html`<div class="row" style="margin-bottom:12px"><span class="muted small">Scan finished ${ago(d.scan.finished_at)} · click a finding for evidence and remediation</span>
      <span class="grow"></span><span class="legend"><span class="st-fail">✕ fail</span><span class="st-warn">! warning</span><span class="st-pass">✓ pass</span><span>– n/a</span></span></div>
      ${catOrder.map((c) => html`<div class="card" style="margin-bottom:14px"><div class="head"><h3>${CAT_ICON[c] || ""} ${(h.categories || {})[c] || c}</h3>
        <span class="small muted">${groups[c].filter((x) => x.status === "fail").length} failing · ${groups[c].filter((x) => x.status === "pass").length} passing</span></div>
        ${groups[c].sort((a, b) => ST_ORDER[a.status] - ST_ORDER[b.status] || SEV_ORDER[a.severity] - SEV_ORDER[b.severity]).map((x) => findingRow(x, h))}</div>`)}`;
  },

  vulns(d) {
    const osv = (d.scan && d.scan.summary && d.scan.summary.osv_status) || "";
    const dsm = ((d.facts || {}).os || {}).id === "synology-dsm";
    const cves = d.vulns.filter((v) => v.source === "osv" || v.source === "synology").sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || (b.cvss || 0) - (a.cvss || 0));
    const pend = d.vulns.filter((v) => v.source === "pkgmgr").sort((a, b) => Number(b.security_update) - Number(a.security_update));
    return html`<div class="grid g2" style="margin-bottom:16px">
      <div class="card kpi"><div class="label">Pending updates</div><div class="value">${pend.length}</div><div class="hint">${pend.filter((p) => p.security_update).length} security updates</div>
        ${dsm ? html`<div class="small muted" style="margin-top:10px">DSM: Control Panel → Update &amp; Restore</div>` : html`<div class="row" style="margin-top:10px"><button class="btn sm primary" data-action="fix" data-pb="security_updates">Install security updates</button><button class="btn sm" data-action="fix" data-pb="all_updates">Install all</button></div>`}</div>
      <div class="card kpi"><div class="label">${dsm ? "Synology security advisories" : "Known CVEs (OSV.dev)"}</div><div class="value">${cves.length}</div><div class="hint">${osv === "ok" ? `${cves.filter((c) => c.fixed_version).length} with fixes available` : osv || "not checked"}</div></div></div>
      ${cves.length ? html`<div class="card" style="margin-bottom:16px"><h3>Vulnerabilities</h3><div class="table-wrap" data-keep-scroll><table><thead><tr><th>Severity</th><th>CVE / advisory</th><th>Package</th><th>Installed</th><th>Fixed in</th><th>CVSS</th><th>Summary</th></tr></thead><tbody>
        ${cves.slice(0, 500).map((v) => html`<tr><td>${sevBadge(v.severity)}</td><td class="mono small nowrap" title="${(v.aliases || []).join(", ")}">${v.vuln_id}${v.source === "synology" && (v.aliases || []).length ? html`<div class="faint">${v.aliases.slice(0, 3).join(", ")}${v.aliases.length > 3 ? ` +${v.aliases.length - 3}` : ""}</div>` : ""}</td><td>${v.package}</td><td class="mono small">${v.installed_version}</td>
        <td class="mono small">${v.fixed_version || html`<span class="faint">no fix yet</span>`}</td><td>${v.cvss ?? "–"}</td><td class="small muted">${(v.summary || "").slice(0, 140)}</td></tr>`)}</tbody></table></div></div>` : ""}
      <div class="card"><h3>Pending package updates</h3>${pend.length ? html`<div class="table-wrap"><table><thead><tr><th>Package</th><th>Installed</th><th>Available</th><th>Type</th><th>Advisory</th></tr></thead><tbody>
        ${pend.map((v) => html`<tr><td>${v.package}</td><td class="mono small">${v.installed_version}</td><td class="mono small">${v.fixed_version}</td>
        <td>${v.security_update ? sevBadge(v.severity === "low" ? "high" : v.severity) : html`<span class="pill">regular</span>`}</td><td class="mono small">${v.vuln_id}</td></tr>`)}</tbody></table></div>` : html`<div class="empty">${updatesUnknown(d) ? "Unknown - the server could not say which updates are pending" : "Up to date ✓"}</div>`}</div>`;
  },

  network(d) {
    const fx = d.facts || {}, ext = fx.external || {}, h = d.host, pg = d.pg;
    const listening = fx.listening || [];
    const iv = fx.internet_view || [];
    return html`${iv.length ? html`<div class="card" style="margin-bottom:16px"><div class="head"><h3>Internet view</h3><span class="small muted">what internet-wide scanners (Shodan InternetDB) know - attackers see the same</span></div>
      ${iv.map((v) => v.error ? html`<div class="notice warn">${v.ip}: ${v.error}</div>` : html`<div class="kv" style="margin-bottom:10px">
        <div>Address</div><div class="mono">${v.ip} ${v.known ? "" : html`<span class="pill ok">not listed</span>`}</div>
        ${v.known ? html`<div>Open ports</div><div>${v.ports.map((p) => html`<span class="pill ${RISKY_PORTS.has(p) ? "bad" : ""}" style="margin:1px">${p}</span>`)}</div>
        ${v.hostnames.length ? html`<div>Hostnames</div><div class="small">${v.hostnames.join(", ")}</div>` : ""}
        ${v.tags.length ? html`<div>Tags</div><div>${v.tags.map((t) => html`<span class="pill ${["compromised", "malware", "c2", "botnet"].includes(t) ? "bad" : t.startsWith("eol") ? "warn" : ""}" style="margin:1px">${t}</span>`)}</div>` : ""}
        ${v.vulns.length ? html`<div>Inferred CVEs</div><div class="small mono">${v.vulns.slice(0, 16).join(", ")}${v.vulns.length > 16 ? ` (+${v.vulns.length - 16})` : ""}</div>` : ""}
        ${v.cpes.length ? html`<div>Detected software</div><div class="small mono">${v.cpes.slice(0, 8).join(", ")}</div>` : ""}` : ""}
        <div>Checked</div><div class="small muted">${ago(v.checked)}</div></div>`)}</div>` : ""}
    ${h.kind !== "linux" ? "" : html`<div class="grid g2" style="margin-bottom:16px">
      <div class="card"><div class="head"><h3>Active Shield on this host</h3><button class="btn sm ${h.shield_enabled ? "danger" : "primary"}" data-action="shieldToggle">${h.shield_enabled ? "Disable" : "Enable"}</button></div>
        <p class="muted small">Drops blocked attackers before your firewall and Docker see them, rate-limits SSH and enforces Port Guard. Rules live in a separate nftables table (<code>inet novashield</code>) and survive reboots.</p>
        <div class="kv"><div>Status</div><div>${h.shield_enabled ? html`<span class="pill ${String(h.shield_status || "").startsWith("error") ? "bad" : "ok"}">${h.shield_status || "pending sync"}</span>` : h.shield_status ? html`<span class="pill warn">off - its rules may still be loaded</span>
          <div class="small muted">NovaShield removes them as soon as it reaches the server.${h.shield_status === "active" ? "" : ` Last answer: ${h.shield_status}`}</div>` : html`<span class="pill">off</span>`}</div>
        <div>Mode</div><div>${(h.options || {}).shield_observe ? html`<span class="pill warn">observe - counts, drops nothing</span>` : html`<span class="pill ok">enforce</span>`}
          <button class="btn sm" data-action="shieldObserve">${(h.options || {}).shield_observe ? "Start enforcing" : "Observe only"}</button></div>
        <div>Safety</div><div class="small muted">Rules are rendered and validated on the server; NovaShield's own address is always allowed; every change must be confirmed over a new connection within 90 s or the server restores the previous rules. Emergency on the server: <span class="mono">novashield-gate shield-off</span>.</div>
        <div>Last sync</div><div>${ago(h.shield_last_sync)}</div><div>nftables</div><div>${(h.facts || {}).nft ? "available" : html`<span class="st-warn">not found - install nftables</span>`}</div></div>
        ${(pg.counters || []).length ? html`<h4 style="margin-top:12px">Drop counters</h4><pre>${pg.counters.join("\n")}</pre>` : ""}</div>
      <div class="card"><div class="head"><h3>Port Guard · flood & DDoS limits</h3>${pg.suggested.length ? html`<button class="btn sm primary" data-action="pgSuggest">Add suggested rules</button>` : ""}</div>
        ${pg.games.length ? html`<div class="notice">🎮 Game / voice servers detected: ${pg.games.join(", ")}</div>` : ""}
        ${pg.rules.length ? html`<table><thead><tr><th>Ports</th><th>Profile</th><th>Limit per source IP</th><th></th></tr></thead><tbody>${pg.rules.map((r, i) => html`<tr>
          <td class="mono">${r.proto}/${r.ports}</td><td>${r.label || (pg.profiles[r.profile] || {}).label || r.profile}</td>
          <td class="small">${r.proto === "tcp" ? `${r.new_per_sec} new conn/s${r.max_conns ? `, max ${r.max_conns} concurrent` : ""}` : `${r.pps} packets/s`}</td>
          <td><button class="btn sm ghost" data-action="pgRemove" data-i="${i}">remove</button></td></tr>`)}</tbody></table>` : html`<p class="muted small">No rules. ${pg.suggested.length ? `Suggested for this host: ${pg.suggested.map((s) => `${s.label || s.profile} ${s.proto}/${s.ports}`).join(", ")}` : ""}</p>`}
        <p class="small faint">Connections to this server count, per source address - not what it forwards for its containers. All visitors behind a CDN or proxy have its address: put its networks on the allowlist before you limit web ports.</p>
        <form data-form="pgAdd" class="grid g4" style="margin-top:10px;align-items:end">
          <div class="field"><label>Proto</label><select name="proto"><option>tcp</option><option>udp</option></select></div>
          <div class="field"><label>Ports</label><input name="ports" required placeholder="25565 or 27015-27020"></div>
          <div class="field"><label>Profile</label><select name="profile">${Object.entries(pg.profiles).map(([k, v]) => html`<option value="${k}">${v.label}</option>`)}</select></div>
          <div class="field"><label>Label</label><input name="label" placeholder="Minecraft"></div>
          <div class="field"><label>TCP new conn/s</label><input name="new_per_sec" type="number" value="20"></div>
          <div class="field"><label>TCP max concurrent</label><input name="max_conns" type="number" value="100"></div>
          <div class="field"><label>UDP packets/s</label><input name="pps" type="number" value="400"></div>
          <div class="field"><button class="btn primary">Add rule</button></div></form></div></div>`}
    <div class="grid g2" style="margin-bottom:16px">
      <div class="card"><h3>Listening services (on the host)</h3>${listening.length ? html`<table><thead><tr><th>Proto</th><th>Port</th><th>Bound to</th><th>Process</th><th>Exposure</th></tr></thead><tbody>
        ${listening.map((l) => html`<tr><td>${l.proto}</td><td class="mono">${l.port}</td><td class="mono small">${l.addr}</td><td>${l.process || "–"}</td>
        <td>${l.exposed ? (ext.open_ports || []).includes(l.port) ? html`<span class="pill bad">reachable</span>` : html`<span class="pill warn">all interfaces</span>` : html`<span class="pill ok">local only</span>`}</td></tr>`)}</tbody></table>` : html`<div class="empty">${h.kind === "linux" ? "No data" : "Not available for network devices"}</div>`}</div>
      <div class="card"><h3>Seen from NovaShield (external)</h3><div class="kv"><div>Open TCP ports</div><div class="mono">${(ext.open_ports || []).join(", ") || "none"}</div>
        ${(ext.expected_ports || []).length ? html`<div>Expected</div><div class="mono">${ext.expected_ports.join(", ")}</div>` : ""}</div>
        ${(ext.tls || []).map((t) => html`<div class="card" style="margin-top:10px;padding:10px 12px"><b>TLS ${t.host}:${t.port}${t.starttls ? ` (${t.starttls.toUpperCase()} STARTTLS)` : ""}</b> ${t.valid ? html`<span class="pill ok">valid</span>` : html`<span class="pill bad">${t.verify_error || t.error || "invalid"}</span>`}
          <div class="small muted">${t.protocol || ""} · expires ${t.not_after || "?"} (${t.days_left ?? "?"} days) · ${t.key ? `${t.key} ${t.key_bits} · ${t.sig_hash} · ` : ""}${t.issuer || ""}</div>
          ${(t.sans || []).length ? html`<div class="small faint">names: ${t.sans.slice(0, 8).join(", ")}</div>` : ""}</div>`)}
        ${(ext.http || []).filter((x) => !x.error).map((x) => html`<div class="small" style="margin-top:6px"><span class="mono">${x.url}</span> → ${x.status} ${x.headers && x.headers.server ? html`<span class="faint">(${x.headers.server})</span>` : ""}</div>`)}
        ${(ext.sensitive_files || []).length ? html`<div class="notice bad" style="margin-top:10px">Exposed files: ${ext.sensitive_files.map((s) => s.url).join(", ")}</div>` : ""}</div></div>
    ${((fx.certs || {}).certs || []).length ? html`<div class="card" style="margin-bottom:16px"><div class="head"><h3>Certificates on this server</h3>
      <span class="small muted">${fx.certs.letsencrypt ? (fx.certs.renew.length ? `Let's Encrypt renewal: ${fx.certs.renew.join(", ")}` : html`<span class="st-fail">Let's Encrypt without automatic renewal</span>`) : "used by nginx / apache"}</span></div>
      <table><thead><tr><th>File</th><th>Subject</th><th>Expires</th></tr></thead><tbody>${fx.certs.certs.map((c) => html`<tr><td class="mono small">${c.path}</td><td class="small">${c.subject}</td>
        <td class="${c.days_left !== null && c.days_left < 14 ? "st-fail" : c.days_left !== null && c.days_left < 30 ? "st-warn" : ""}">${c.days_left === null ? c.not_after : c.days_left < 0 ? `expired ${-c.days_left} days ago` : `in ${c.days_left} days`}</td></tr>`)}</tbody></table></div>` : ""}
    ${fx.firewall_raw ? html`<div class="card"><div class="head"><h3>Firewall rules</h3><span class="row">${h.kind === "linux" ? html`<button class="btn sm primary" data-action="fix" data-pb="firewall_policy">Apply firewall policy</button>` : ""}</span></div><pre>${fx.firewall_raw}</pre></div>` : ""}`;
  },

  containers(d) {
    const c = (d.facts || {}).containers || {};
    const list = c.containers || [];
    if (!Object.keys(c.runtimes || {}).length) return html`<div class="card empty">No Docker or Podman found on this host.</div>`;
    return html`<div class="card"><div class="head"><h3>Containers · ${Object.entries(c.runtimes).map(([k, v]) => `${k} ${v}`).join(", ")}</h3>
      ${d.host.kind === "linux" ? html`<button class="btn sm" data-action="fix" data-pb="docker_hardening">Harden Docker daemon</button>` : ""}</div>
      ${(c.unread || []).length ? html`<p class="small muted">Not all containers could be read: ${c.unread.join(", ")} did not answer or ended with an error.</p>` : ""}
      <div class="table-wrap"><table><thead><tr><th>Name</th><th>Image</th><th>State</th><th>Ports</th><th>Risk flags</th><th>Image age</th></tr></thead><tbody>
      ${list.map((x) => {
        const flags = [];
        if (x.privileged) flags.push(["privileged", "bad"]);
        if (x.pid === "host") flags.push(["pid=host", "bad"]);
        if (x.network === "host") flags.push(["host network", "warn"]);
        if ((x.mounts || []).some((m) => /docker\.sock|podman\.sock/.test(m.src))) flags.push(["docker.sock", "bad"]);
        if ((x.cap_add || []).length) flags.push([`caps: ${x.cap_add.join(",")}`, "warn"]);
        if (["", "0", "root"].includes(x.user)) flags.push(["root", ""]);
        if ((x.ports || []).some((p) => /^(0\.0\.0\.0|::|\[::\])?:/.test(p) || p.startsWith(":"))) flags.push(["public ports", "warn"]);
        const age = x.image_created ? Math.round((Date.now() - Date.parse(x.image_created)) / 86400000) : null;
        return html`<tr><td><b>${x.name}</b></td><td class="small mono">${x.image}</td>
          <td>${x.state === "running" ? html`<span class="pill ${x.health === "unhealthy" ? "bad" : "ok"}">${x.health || "running"}</span>` : html`<span class="pill ${x.exit_code ? "bad" : ""}">${x.state}${x.exit_code ? ` (${x.exit_code})` : ""}</span>`}
            ${x.restarts ? html`<span class="small st-warn"> ${x.restarts} restarts</span>` : ""}</td>
          <td class="mono small">${(x.ports || []).join(", ") || "–"}</td><td>${flags.map(([t, c2]) => html`<span class="pill ${c2}" style="margin:1px">${t}</span>`)}</td>
          <td class="${age > 180 ? "st-warn" : ""}">${age === null ? "–" : `${age} days`}</td></tr>`;
      })}</tbody></table></div></div>`;
  },

  attacks(d) {
    const byIp = {};
    for (const e of d.threats) { const k = e.ip; byIp[k] = byIp[k] || { ip: k, count: 0, kinds: new Set(), last: e.ts }; byIp[k].count += e.count; byIp[k].kinds.add(e.kind); }
    const top = Object.values(byIp).sort((a, b) => b.count - a.count).slice(0, 15);
    return html`<div class="grid g2"><div class="card"><h3>Top attackers · 7 days</h3>${top.length ? html`<table><thead><tr><th>IP</th><th>Events</th><th>Kinds</th></tr></thead><tbody>
      ${top.map((t) => html`<tr class="click" data-action="go" data-href="/shield/ip/${t.ip}"><td class="mono">${t.ip}</td><td>${t.count}</td><td class="small">${[...t.kinds].map((k) => KIND_LABEL[k] || k).join(", ")}</td></tr>`)}</tbody></table>` : html`<div class="empty">No attacks seen</div>`}</div>
      <div class="card"><h3>Event log</h3><div class="feed" style="max-height:560px;overflow:auto" data-keep-scroll>${d.threats.slice(0, 300).map((e) => html`<div class="item"><span class="t">${ago(e.ts)}</span>
        <span><b class="mono">${e.ip}</b> ${KIND_LABEL[e.kind] || e.kind} ×${e.count}<div class="small faint mono">${e.sample}</div></span></div>`)}</div></div></div>`;
  },

  jobs(d) {
    return html`<div class="card"><div class="head"><h3>Jobs</h3><button class="btn sm primary" data-action="runPlaybook">▶ Run playbook</button></div>
      ${d.jobs.length ? html`<table><thead><tr><th>#</th><th>Playbook</th><th>Status</th><th>By</th><th>Started</th></tr></thead><tbody>${d.jobs.map((j) => html`<tr class="click" data-action="go" data-href="/jobs/${j.id}">
      <td>${j.id}</td><td>${j.title}</td><td><span class="pill ${jobCls(j.status)}">${j.status}</span></td><td>${j.triggered_by}</td><td class="small muted">${dt(j.started_at)}</td></tr>`)}</tbody></table>` : html`<div class="empty">No jobs yet</div>`}</div>`;
  },

  history(d) {
    const done = d.scans.filter((s) => s.status === "done").reverse();
    const series = [{ name: "Security score", color: "#7c5cff", points: done.map((s) => [Date.parse(s.finished_at), s.score]) },
      { name: "Health score", color: "#2ee59d", points: done.map((s) => [Date.parse(s.finished_at), s.health_score]) }];
    const avail = d.health.length ? Math.round((d.health.filter((s) => s.online).length / d.health.length) * 1000) / 10 : null;
    return html`<div class="grid g2" style="margin-bottom:16px"><div class="card"><h3>Score trend</h3>${lineChart(series, { unit: "" })}</div>
      <div class="card"><h3>Availability · 7 days</h3><div class="kpi"><div class="value">${avail === null ? "–" : avail + "%"}</div><div class="hint">${d.health.length} health probes</div></div>
      ${lineChart([{ name: "Attacks per probe", color: "#ff8a3d", points: d.health.map((s) => [Date.parse(s.ts), s.attacks || 0]) }], { max: 0, unit: "" })}</div></div>
      <div class="card"><h3>Scans</h3><table><thead><tr><th>#</th><th>Started</th><th>Trigger</th><th>Status</th><th>Grade</th><th>Score</th><th>Health</th></tr></thead><tbody>
      ${d.scans.map((s) => html`<tr><td>${s.id}</td><td class="small">${dt(s.started_at)}</td><td class="small muted">${s.trigger}</td>
      <td>${s.status === "failed" ? html`<span class="pill bad" title="${s.error}">failed</span>` : html`<span class="pill ${s.status === "done" ? "ok" : "cyan"}">${s.status}</span>`}</td>
      <td>${gradeBadge(s.grade, "sm")}</td><td>${s.score ?? "–"}</td><td>${s.health_score ?? "–"}</td></tr>`)}</tbody></table></div>`;
  },
};

// what nobody has confirmed stays listed: found by this scan or by one before it
const titleOf = (x) => (x.check_id.startsWith("CHG-") && x.status === "warn" ? x.title.replace(" since last scan", "") : x.title);

function findingRow(x, h) {
  const open = x.status === "fail" || x.status === "warn";
  return html`<details class="finding ${x.accepted ? "accepted" : ""}" data-key="${x.check_id} ${x.title}">
    <summary>${statusIcon(x.status)}${sevBadge(x.severity)}<span>${titleOf(x)}${x.accepted ? html` <span class="pill">${x.check_id.startsWith("CHG-") ? "confirmed" : "accepted risk"}</span>` : ""}
      ${x.detail && open ? html`<div class="small muted">${x.detail.slice(0, 160)}</div>` : ""}</span>
      <span class="row" style="gap:6px">${open && x.playbook && h.kind === "linux" ? html`<button class="btn sm primary" data-action="fix" data-pb="${x.playbook}">Fix</button>` : ""}<span class="faint small mono">${x.check_id}</span></span></summary>
    <div class="body">${x.detail ? html`<div class="kv"><div>Details</div><div>${x.detail}</div></div>` : ""}
      ${x.evidence ? html`<div class="kv"><div>Evidence</div><div class="mono small" style="overflow-wrap:anywhere">${x.evidence}</div></div>` : ""}
      ${x.remediation ? html`<div class="kv"><div>Remediation</div><div>${x.remediation}</div></div>` : ""}
      ${open && !x.accepted ? html`<div class="row" style="margin-top:8px">${x.check_id.startsWith("CHG-") ? html`<button class="btn sm primary" data-action="confirmChange" data-id="${x.id}">Confirm: this was me</button>
        <span class="small muted">Until then it stays listed, and in the weekly report.</span>` : ""}<button class="btn sm" data-action="accept" data-id="${x.id}">Accept risk ...</button></div>` : ""}
    </div></details>`;
}

const worst = (items) => Math.min(...items.map((x) => (x.status === "fail" ? SEV_ORDER[x.severity] : x.status === "warn" ? 5 + SEV_ORDER[x.severity] : 20)));
const onoff = (v) => (v ? html`<span class="pill ok">on</span>` : html`<span class="pill">off</span>`);
export const jobCls = (s) => ({ success: "ok", failed: "bad", rolled_back: "bad", refused: "bad", running: "cyan", queued: "cyan", not_applicable: "warn" }[s] || "");

// ------------------------------------------------------------------ playbook dialog

export async function openPlaybookDialog(h, pbId) {
  state.playbooks = await get(`/playbooks?host_id=${h.id}`);
  const pb = state.playbooks.find((p) => p.id === pbId) || state.playbooks[0];
  const allowed = canRun(h);
  const a = accessOf(h);
  modal(html`<h2>${allowed ? "Run playbook on" : "Playbook for"} ${h.name}</h2>
    ${allowed ? "" : html`<div class="notice">${a.mode === "agent" ? "This server uses the push agent - NovaShield has no access to it." : html`This server grants NovaShield the <b>${a.tier}</b> tier - NovaShield cannot run scripts there.`}
      Render the script below and run it yourself as root on the server${a.mode === "gate" ? html` - or allow playbooks there with <span class="mono">novashield-gate set-tier manage</span>` : ""}.</div>`}
    <form data-form="playbook" data-host="${h.id}">
      <div class="field"><label>Playbook</label><select name="playbook" data-change="pbSelect">${state.playbooks.map((p) => html`<option value="${p.id}" ${p.id === pb.id ? "selected" : ""}>${p.title} · ${p.risk} risk</option>`)}</select></div>
      <div class="notice ${pb.risk === "high" ? "warn" : ""}">${pb.description}
        ${!pb.confirm_reconnect || (!allowed && pb.id === "isolate_host") ? "" : html`<div class="small" style="margin-top:6px">🛟 ${allowed ? "Safety net: the earlier state comes back within a few minutes if NovaShield cannot reconnect afterwards."
          : "Run by hand, the script says at its end when a change has to be confirmed and how - without that it is undone after a few minutes."}</div>`}</div>
      <div id="pb-notes">${notesList(pb.notes)}</div>
      ${pb.params.map((p) => paramField(p))}
      <details style="margin:10px 0" ${allowed ? "" : "open"}><summary class="small muted" style="cursor:pointer">Show the script that will run</summary><pre id="pb-preview" class="small">Click "Preview" to render it with your parameters.</pre>
        <button type="button" class="btn sm" data-action="preview" style="margin-top:6px">Preview</button></details>
      <div class="foot"><button type="button" class="btn" data-action="close">${allowed ? "Cancel" : "Close"}</button>${allowed ? html`<button class="btn primary">▶ Run</button>` : ""}</div>
    </form>`, { wide: true });
}

const notesList = (notes) => (notes || []).length ? html`<div class="notice warn small"><ul style="margin:0;padding-left:18px">${notes.map((n) => html`<li>${n}</li>`)}</ul></div>` : "";

function paramField(p) {
  const id = `pb-${p.name}`;
  if (p.type === "bool") return html`<label class="check"><input type="checkbox" name="p_${p.name}" ${p.default ? "checked" : ""}> ${p.label}</label>${p.help ? html`<div class="help small faint">${p.help}</div>` : ""}`;
  if (p.type === "choice") return html`<div class="field"><label for="${id}">${p.label}</label><select id="${id}" name="p_${p.name}">${p.choices.map((c) => html`<option ${c === p.default ? "selected" : ""}>${c}</option>`)}</select>${p.help ? html`<div class="help">${p.help}</div>` : ""}</div>`;
  if (p.type === "text") return html`<div class="field"><label>${p.label}</label><textarea name="p_${p.name}">${p.default || ""}</textarea></div>`;
  return html`<div class="field"><label for="${id}">${p.label}</label><input id="${id}" name="p_${p.name}" ${p.type === "int" ? raw('type="number"') : ""} value="${p.default ?? ""}">${p.help ? html`<div class="help">${p.help}</div>` : ""}</div>`;
}

function playbookBody(form) {
  const d = formData(form);
  const params = {};
  for (const [k, v] of Object.entries(d)) if (k.startsWith("p_")) params[k.slice(2)] = v;
  return { host_id: Number(form.dataset.host), playbook: d.playbook, params };
}

async function previewPlaybook(el) {
  const form = el.closest("form");
  try {
    const r = await post("/playbooks/preview", playbookBody(form));
    form.querySelector("#pb-preview").textContent = r.script;
    form.querySelector("#pb-notes").innerHTML = String(notesList(r.notes));
  } catch (e) { form.querySelector("#pb-preview").textContent = "Refused: " + e.message; }
}
