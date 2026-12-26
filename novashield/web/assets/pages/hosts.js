// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
import { html, get, post, patch, gradeBadge, healthPill, statusDot, scoreBar, ago, dur, toast, copyText, csv, formData, modal, closeModal, confirmDialog } from "../lib.js";
import { state, reload, goAndShow } from "../app.js";

export default {
  title: "Systems",
  refresh: 15000,
  async load() { return { hosts: await get("/hosts") }; },
  view({ hosts }) {
    const q = (state.hostFilter || "").toLowerCase();
    const list = hosts.filter((h) => !q || [h.name, h.address, h.os_name, ...(h.tags || [])].join(" ").toLowerCase().includes(q));
    state.sel = new Set([...(state.sel || [])].filter((id) => hosts.some((h) => h.id === id)));
    const sel = state.sel;
    const admin = state.me.role === "admin";
    return html`
    <div class="pagehead"><div><h1>Systems</h1><div class="sub">Servers, devices and websites under NovaShield protection</div></div>
      <div class="row"><div class="seg"><button type="button" class="${state.hostView === "resources" ? "" : "on"}" data-action="view" data-v="overview">Overview</button><button type="button" class="${state.hostView === "resources" ? "on" : ""}" data-action="view" data-v="resources">Resources</button></div>
      <input placeholder="Filter by name, address, tag, OS ..." value="${state.hostFilter || ""}" data-change="filter" style="width:280px">
      <button class="btn" data-action="scanAll">⟳ Scan all</button><a class="btn primary" href="#/hosts/new">＋ Add system</a></div></div>
    ${sel.size ? html`<div class="card glow row" style="margin-bottom:12px;padding:10px 14px"><b>${sel.size} selected</b><span class="grow"></span>
      <button class="btn sm" data-action="bulk" data-op="scan">⟳ Scan</button>
      <button class="btn sm" data-action="bulk" data-op="shield_on">⛨ Shield on</button><button class="btn sm" data-action="bulk" data-op="shield_off">Shield off</button>
      <button class="btn sm" data-action="bulk" data-op="auto_patch_on">Auto-patch on</button><button class="btn sm" data-action="bulk" data-op="auto_patch_off">Auto-patch off</button>
      <button class="btn sm" data-action="bulk" data-op="pause">Pause</button><button class="btn sm" data-action="bulk" data-op="resume">Resume</button>
      ${admin ? html`<button class="btn sm danger" data-action="bulkDelete">Delete</button>` : ""}<button class="btn sm ghost" data-action="clearSel">✕</button></div>` : ""}
    ${state.hostView === "resources" ? resourcesView(list, hosts) : html`<div class="card">${list.length ? html`<div class="table-wrap"><table><thead><tr><th><input type="checkbox" data-change="selAll" ${list.length && list.every((h) => sel.has(h.id)) ? "checked" : ""} title="select all"></th><th></th><th>System</th><th>Address</th><th>Grade</th><th style="width:16%">Security</th>
      <th>Health</th><th>Protection</th><th>Attacks 24h</th><th>Last scan</th></tr></thead><tbody>
      ${list.map((h) => html`<tr class="click" data-action="go" data-href="/hosts/${h.id}">
        <td><input type="checkbox" data-change="sel" data-id="${h.id}" ${sel.has(h.id) ? "checked" : ""}></td>
        <td>${statusDot(h.status)}</td>
        <td><b>${h.name}</b>${h.enabled === false ? html` <span class="pill warn">paused</span>` : ""}${(h.facts || {}).rebooting_since ? html` <span class="pill cyan">rebooting</span>` : (h.facts || {}).reboot_required ? html` <span class="pill warn">reboot required</span>` : ""}${(h.facts || {}).release_upgrade ? html` <span class="pill violet">⬆ ${(h.facts || {}).release_upgrade}</span>` : ""}<div class="small muted">${h.os_name || HOST_KIND_LABEL[h.kind] || h.kind}${(h.tags || []).map((t) => html` <span class="pill violet">${t}</span>`)}</div></td>
        <td class="mono small">${h.address}${h.kind !== "endpoint" ? `:${h.port}` : ""}</td>
        <td>${h.scanning ? html`<span class="spinner"></span>` : gradeBadge(h.grade, "sm")}</td>
        <td><div class="row" style="gap:8px"><div class="grow">${scoreBar(h.score)}</div><span class="small">${h.score ?? "–"}</span></div></td>
        <td>${healthPill(h.health_status)}</td>
        <td>${h.shield_enabled ? html`<span class="pill ok">⛨ shield</span>` : html`<span class="pill">no shield</span>`}
            ${h.realtime && h.realtime.connected ? html`<span class="pill cyan">● live</span>` : ""}
            ${h.auto_security_updates ? html`<span class="pill violet">auto-patch</span>` : ""}</td>
        <td>${h.attacks_24h ? html`<b>${h.attacks_24h}</b>` : html`<span class="faint">0</span>`}</td>
        <td class="small muted">${h.status === "hostkey_mismatch" ? html`<span class="st-fail">host key changed!</span>` : ago(h.last_scan_at)}</td>
      </tr>`)}</tbody></table></div>` : html`<div class="empty">${hosts.length ? "No match" : html`No systems yet. <a href="#/hosts/new">Add one</a> or run <a href="#/discovery">network discovery</a>.`}</div>`}
    </div>`}`;
  },
  changes: {
    filter(el) { state.hostFilter = el.value; rerender(); },
    sel(el) { const id = Number(el.dataset.id); if (el.checked) state.sel.add(id); else state.sel.delete(id); rerender(); },
    selAll(el) {
      const q = (state.hostFilter || "").toLowerCase();
      for (const h of state.data.hosts) if (!q || [h.name, h.address, h.os_name, ...(h.tags || [])].join(" ").toLowerCase().includes(q)) {
        if (el.checked) state.sel.add(h.id); else state.sel.delete(h.id);
      }
      rerender();
    },
  },
  actions: {
    async scanAll() { const r = await post("/scan-all"); toast(`Scanning ${r.started} systems`, "ok"); },
    clearSel() { state.sel = new Set(); rerender(); },
    view(el) { state.hostView = el.dataset.v; rerender(); },
    sort(el) { const k = el.dataset.k; state.hostSort = state.hostSort === k ? "-" + k : k; rerender(); },
    async bulk(el) {
      const hosts = state.data.hosts;
      const r = await post("/hosts/bulk", { ids: [...state.sel], action: el.dataset.op });
      showAnswers(`${el.textContent.trim()}: ${r.count} system(s)`, r.results, hosts); reload();
    },
    async bulkDelete() {
      const hosts = state.data.hosts;
      const m = modal(html`<h2>Delete ${state.sel.size} system(s)?</h2><p class="muted">Their scans, findings and history are removed from NovaShield.</p>
        <label class="check"><input type="radio" name="bulk-mode" value="none"> Only delete them from NovaShield</label>
        <label class="check"><input type="radio" name="bulk-mode" value="cleanup" checked> Also remove NovaShield's firewall rules (nftables table, boot service, isolation) from the servers</label>
        <label class="check"><input type="radio" name="bulk-mode" value="uninstall"> <span><b>Remove NovaShield completely</b> from the servers - firewall rules, gate, NovaShield's key and its sudo rule (accounts stay)</span></label>
        <div class="foot"><button class="btn" data-action="close">Cancel</button><button class="btn danger" id="bulk-del">Delete</button></div>`);
      m.querySelector("#bulk-del").onclick = async () => {
        const mode = (m.querySelector('input[name="bulk-mode"]:checked') || {}).value || "none";
        m.querySelector("#bulk-del").disabled = true;
        try {
          const r = await post("/hosts/bulk", { ids: [...state.sel], action: "delete", cleanup: mode !== "none", uninstall: mode === "uninstall" });
          closeModal(); state.sel = new Set(); showAnswers(`Deleted ${r.count} system(s)`, r.results, hosts); reload();
        } catch (e) { toast(e.message, "err"); m.querySelector("#bulk-del").disabled = false; }
      };
    },
  },
};

// What was done, and what it left on the servers or why one was skipped (host id -> text)
export function showAnswers(title, answers, hosts) {
  const told = hosts.filter((h) => answers[h.id]);
  if (!told.length) return toast(title, "ok");
  modal(html`<h2>${title}</h2><p class="muted">On the server${told.length > 1 ? "s" : ""}:</p><div class="kv">${told.map((h) => html`<div>${h.name}</div>
    <div class="mono small">${answers[h.id].split("; ").map((x) => html`<div>${x}</div>`)}</div>`)}</div>
    <div class="foot"><button class="btn primary" data-action="close">OK</button></div>`);
}

// ------------------------------------------------------------------ resources of many servers at a glance

const LV = { ok: 0, warn: 1, crit: 2 };
const RES_COLS = [["cpu", "CPU"], ["mem", "Memory"], ["disk", "Disk"], ["swap", "Swap"], ["load", "Load / core"], ["uptime", "Uptime"]];

function resValue(h, k) {
  const r = h.resources;
  if (!r) return -1;
  if (k === "load") return r.load_per_core ?? -1;
  if (k === "uptime") return r.uptime_s ?? -1;
  if (k === "worst") return LV[r.worst] * 1000 + Math.max(r.cpu || 0, r.mem || 0, r.disk || 0, r.swap || 0);
  return r[k] ?? -1;
}

function meter(v, level, unit = "%", max = 100, sub = "") {
  if (v === null || v === undefined) return html`<span class="faint">–</span>`;
  const cls = level === "crit" ? "bad" : level === "warn" ? "warn" : "";
  return html`<div class="row" style="gap:8px;min-width:120px"><div class="bar ${cls} grow"><span data-w="${Math.min(100, (v / max) * 100)}"></span></div>
    <span class="small mono ${level === "crit" ? "st-fail" : ""}" style="min-width:44px;text-align:right">${Math.round(v * 10) / 10}${unit}</span></div>${sub ? html`<div class="small faint">${sub}</div>` : ""}`;
}

function gb(mb) { return mb ? (mb >= 1024 ? `${(mb / 1024).toFixed(mb >= 10240 ? 0 : 1)} GB` : `${mb} MB`) : ""; }

function resourcesView(list, hosts) {
  const measured = list.filter((h) => h.resources);
  const key = (state.hostSort || "worst").replace(/^-/, "");
  const asc = (state.hostSort || "").startsWith("-");
  const servers = list.filter((h) => h.kind === "linux" || h.kind === "windows");
  const rank = (h) => (h.resources ? 0 : servers.includes(h) ? 1 : 2);  // unmeasured servers, then devices: always last
  const rows = [...list].sort((a, b) => rank(a) - rank(b) || (asc ? 1 : -1) * (resValue(a, key) - resValue(b, key)) || a.name.localeCompare(b.name));
  const count = (lv) => measured.filter((h) => h.resources.worst === lv).length;
  const avg = (k) => measured.length ? Math.round(measured.reduce((s, h) => s + (h.resources[k] || 0), 0) / measured.length) : null;
  const head = (k, label) => html`<th class="click" data-action="sort" data-k="${k}" title="sort">${label}${key === k ? (asc ? " ▴" : " ▾") : ""}</th>`;
  const kpi = (label, value, hint) => html`<div class="card kpi"><div class="label">${label}</div><div class="value">${value}</div><div class="hint">${hint}</div></div>`;
  const worst = (k) => measured.reduce((m, h) => ((h.resources[k] ?? -1) > (m ? m.resources[k] ?? -1 : -1) ? h : m), null);
  const top = (k) => { const h = worst(k); return h && h.resources[k] !== null && h.resources[k] !== undefined ? `highest: ${h.name} ${Math.round(h.resources[k])}%` : ""; };
  return html`<div class="kpis" style="margin-bottom:14px">
      ${kpi("Need attention", html`<span class="${count("crit") ? "st-fail" : ""}">${count("crit")}</span> / ${count("warn")}`, "critical / warning by the health thresholds")}
      ${kpi("Average CPU", avg("cpu") === null ? "–" : `${avg("cpu")}%`, top("cpu"))}
      ${kpi("Average memory", avg("mem") === null ? "–" : `${avg("mem")}%`, top("mem"))}
      ${kpi("Fullest disk", worst("disk") ? `${Math.round(worst("disk").resources.disk)}%` : "–", worst("disk") ? `${worst("disk").name} ${worst("disk").resources.disk_mount || ""}` : "")}
      ${kpi("Not measured / stale", `${servers.length - measured.length} / ${measured.filter((h) => h.resources.stale).length}`, `${measured.filter((h) => h.resources.source === "live").length} of ${servers.length} servers streaming live`)}</div>
    <div class="card">${list.length ? html`<div class="table-wrap"><table><thead><tr><th></th>${head("worst", "System")}
      ${RES_COLS.map(([k, l]) => head(k, l))}<th>Measured</th></tr></thead><tbody>
      ${rows.map((h) => { const r = h.resources; return html`<tr class="click" data-action="go" data-href="/hosts/${h.id}">
        <td>${statusDot(h.status)}</td>
        <td><b>${h.name}</b>${r && r.worst !== "ok" ? html` <span class="pill ${r.worst === "crit" ? "bad" : "warn"}">${r.worst === "crit" ? "critical" : "warning"}</span>` : ""}
          <div class="small muted">${h.os_name || HOST_KIND_LABEL[h.kind] || h.kind}</div></td>
        ${r ? html`<td>${meter(r.cpu, r.levels.cpu, "%", 100, r.cpus ? `${r.cpus} core${r.cpus > 1 ? "s" : ""}` : "")}</td>
          <td>${meter(r.mem, r.levels.mem, "%", 100, r.mem_total_mb ? `of ${gb(r.mem_total_mb)}` : "")}</td>
          <td>${meter(r.disk, r.levels.disk, "%", 100, r.disk_mount ? `fullest: ${r.disk_mount}` : "")}</td>
          <td>${meter(r.swap, r.levels.swap)}</td>
          <td>${meter(r.load_per_core, r.levels.load, "", 4, r.load !== null && r.load !== undefined ? `load ${r.load}` : "")}</td>
          <td class="small">${r.uptime_s ? dur(r.uptime_s) : html`<span class="faint">–</span>`}</td>
          <td class="small ${r.stale ? "st-fail" : "muted"}">${r.source === "live" ? html`<span class="pill cyan">● live</span>` : ago(r.ts)}</td>`
        : html`<td colspan="7" class="small faint">${h.kind === "linux" || h.kind === "windows" ? "no measurements yet - scan or connect the agent" : "not a server (no resource metrics)"}</td>`}
      </tr>`; })}</tbody></table></div>` : html`<div class="empty">${hosts.length ? "No match" : "No systems yet."}</div>`}</div>`;
}

function rerender() { document.getElementById("main").innerHTML = state.page.view(state.data).s; import("../lib.js").then((l) => l.applyBars(document.getElementById("main"))); }

// ------------------------------------------------------------------ shared host form

export const KINDS = [
  ["linux", "Linux / Unix server", "SSH gate or push agent · full audit, live protection"],
  ["windows", "Windows", "OpenSSH · Defender, updates, firewall, RDP"],
  ["endpoint", "Network device / website", "Ports, TLS, headers, leaked files, uptime"],
  ["fritzbox", "FRITZ!Box", "Port forwardings, UPnP, firmware, Wi-Fi, devices"],
  ["portainer", "Portainer", "All Docker environments, stacks, containers"],
  ["opnsense", "OPNsense", "Firewall firmware updates and services"],
  ["mikrotik", "MikroTik", "RouterOS hardening and updates"],
  ["aws", "AWS (EC2 & Beanstalk)", "Security groups, IMDSv2, snapshots, Beanstalk platforms"],
];
export const HOST_KIND_LABEL = Object.fromEntries(KINDS.map(([k, l]) => [k, l]));
const SSH_KINDS = ["linux", "windows"];
const API_KINDS = ["fritzbox", "portainer", "opnsense", "mikrotik", "aws"];

export async function hostFormView(h, prefill = {}) {
  const [creds, meta] = await Promise.all([get("/credentials").catch(() => []), get("/integrations").catch(() => ({}))]);
  const managed = creds.find((c) => c.managed && c.name === "NovaShield key");
  const isNew = !h;
  h = h || { kind: prefill.kind || "linux", name: prefill.name || "", address: prefill.ip || "", port: 22,
             username: (prefill.kind || "linux") === "linux" ? "novashield" : "root",
             sudo_mode: "nopasswd", tags: [], notes: "", expected_ports: [], web_urls: [], credential_id: managed && managed.id, options: {} };
  const kind = h.kind;
  const credOpts = creds.map((c) => html`<option value="${c.id}" ${h.credential_id === c.id ? "selected" : ""}>${c.name} (${c.kind === "ssh_key" ? "SSH key" : "password"})</option>`);
  const install = managed ? await get(`/credentials/${managed.id}/install`).catch(() => null) : null;
  const winCmd = managed ? `Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0; Start-Service sshd; Set-Service sshd -StartupType Automatic; ` +
    `Add-Content -Path "$env:ProgramData\\ssh\\administrators_authorized_keys" -Value '${managed.public_key}'; ` +
    `icacls "$env:ProgramData\\ssh\\administrators_authorized_keys" /inheritance:r /grant "Administrators:F" /grant "SYSTEM:F"` : "";
  const m = meta[kind] || {};
  const apiPort = h.id && API_KINDS.includes(kind) ? h.port : (m.defaults || {}).port || 443;
  const verify = (h.options || {}).verify_tls ?? (m.defaults || {}).verify_tls ?? true;
  const show = (kinds) => (kinds.includes(kind) ? "" : "hidden");
  return html`
  <form data-form="saveHost" data-id="${h.id || ""}" data-credential="${(h.id && h.credential_id) || ""}" data-meta="${JSON.stringify(meta)}">
    <input type="hidden" name="kind" value="${kind}">
    <div class="field"><label>Type</label><div class="kindgrid">${KINDS.map(([k, l, d]) => html`<button type="button" class="kindcard ${k === kind ? "on" : ""}" data-action="pickKind" data-v="${k}" ${h.id && k !== kind ? "disabled" : ""}>
      <b>${l}</b><span>${d}</span></button>`)}</div></div>
    <div class="grid g2">
      <div class="field"><label>Name</label><input name="name" value="${h.name}" required placeholder="web-01, FRITZ!Box, shop.example.com"></div>
      <div class="field"><label>Address (IP or hostname)</label><input name="address" value="${h.address || (isNew && m.defaults && m.defaults.address) || ""}" required placeholder="203.0.113.10"></div>
    </div>
    ${isNew ? html`<div class="field" data-kinds="linux" ${show(["linux"])}><label>How NovaShield reaches this server</label>
      <select name="connection" data-change="connMode">
        <option value="ssh">NovaShield connects over SSH - through the NovaShield gate (you choose what it may do)</option>
        <option value="agent">The server reports to NovaShield - push agent, no inbound access at all</option></select>
      <div class="help">With the agent NovaShield never logs in: the server sends its audit data, logs and health every few seconds and pulls the blocklist as data. Playbooks are then not available.</div></div>
      <div data-agent hidden class="notice">
        <div class="field"><label>What the agent accepts from NovaShield</label><select name="agent_tier">
          <option value="monitor">Monitor - only reports, accepts nothing</option>
          <option value="protect" selected>Protect - also loads the blocklist (validated and rendered on the server)</option></select></div>
        <div class="small muted">After saving you get one command to paste into a root shell on the server. It contains the server's own token - shown once.
          Needs <span class="mono">curl</span> and outbound HTTPS from the server to NovaShield.</div></div>` : ""}
    <div data-kinds="linux windows" data-ssh-block ${show(SSH_KINDS)}>
      <div class="grid g3">
        <div class="field"><label>SSH port</label><input name="ssh_port" type="number" value="${SSH_KINDS.includes(kind) ? h.port || 22 : 22}"></div>
        <div class="field"><label>SSH user</label><input name="ssh_user" data-change="sshUser" value="${SSH_KINDS.includes(kind) ? h.username || (isNew ? (kind === "windows" ? "Administrator" : "novashield") : "root") : "novashield"}"></div>
        <div class="field" data-kinds="linux" ${show(["linux"])}><label>Privileges (non-root users)</label><select name="sudo_mode">
          ${[["nopasswd", "sudo without password"], ["password", "sudo with password"], ["none", "no sudo (limited checks)"]].map(([v, l]) => html`<option value="${v}" ${h.sudo_mode === v ? "selected" : ""}>${l}</option>`)}</select></div>
      </div>
      <div class="grid g2">
        <div class="field"><label>Authentication</label><select name="credential_id" data-change="authSel">
          ${isNew || creds.some((c) => c.id === h.credential_id) ? "" : html`<option value="" selected>${h.credential_id ? "Stays as it is" : "None"}</option>`}${credOpts}<option value="password">New password ...</option></select>
          <div class="help">Recommended: the NovaShield key (Ed25519), or a post-quantum ML-DSA key generated under Settings for servers with OpenSSH 10.6+. Passwords are stored encrypted.</div></div>
        <div class="field" data-show-auth="password" hidden><label>SSH password</label><input name="password" type="password" autocomplete="new-password"></div>
        <div class="field" data-kinds="linux" ${show(["linux"])}><label>Sudo password (only for "sudo with password")</label><input name="sudo_password" type="password" autocomplete="new-password" placeholder="${h.has_sudo_password ? "•••••• (unchanged)" : ""}"></div>
      </div>
      ${install ? html`<div class="notice" data-kinds="linux" ${show(["linux"])} data-cred="${managed.id}">
        <div id="setup-dedicated" ${(h.username || "root") === "root" ? "hidden" : ""}><b>Prepare the server</b> - paste once into a <b>root</b> shell on the server. It installs the
          <b>NovaShield gate</b>: NovaShield's key can then start only the gate, sudo allows only the gate, and <b>the server decides what NovaShield may do</b>.
          <div class="grid g2" style="margin-top:8px">
            <div class="field"><label>Access NovaShield gets</label><select name="gate_tier" data-change="gateSetup">
              ${[["monitor", "Monitor - read-only"], ["protect", "Protect - monitor + Active Shield (recommended)"], ["manage", "Manage - protect + playbooks (scripts as root)"]]
                .map(([v, l]) => html`<option value="${v}" ${v === "protect" ? "selected" : ""}>${l}</option>`)}</select>
              <div class="help" id="gate-tier-help">${install.tiers.protect}</div></div>
            <div class="field"><label>Only accept the key from (NovaShield's address as the server sees it)</label>
              <input name="gate_from" data-change="gateSetup" value="${install.from}" placeholder="e.g. 192.168.1.10 - empty = any address">
              <div class="help">A stolen key is then useless anywhere else. ${install.from_source === "observed" && install.from ? "Taken from what your other servers see." : install.from ? "A guess from how you reach NovaShield - check it (behind NAT it is the router's address)." : html`<b>Empty: the key works from any address</b> - leave empty only if NovaShield's address changes.`}</div>
              ${install.from_warning ? html`<div class="help" style="color:var(--medium)">⚠ ${install.from_warning}</div>` : ""}</div>
          </div>
          <ul class="small" style="margin:6px 0 8px 18px;padding:0"><li>creates the user <b class="mono" id="setup-user">${h.username && h.username !== "root" ? h.username : "novashield"}</b> (no password, no shell) and binds the NovaShield key to the gate - an existing account that somebody uses is refused, not changed</li>
          <li>downloads the installer from NovaShield and <b>checks its SHA-256</b> before running it; removes the NovaShield key from root</li>
          <li>prints the server's host key fingerprints - paste them below. Raise or lower the access later on the server: <span class="mono">novashield-gate set-tier &lt;tier&gt;</span></li></ul>
          <pre class="copy" id="setup-cmd" data-action="copy" data-text="${install.gate_setup}" title="click to copy">${install.gate_setup}</pre>
          <div class="small muted">The server cannot reach NovaShield? <a href="#" data-action="gateDownload" data-cred="${managed.id}">Download the installer</a>, copy it over and run <span class="mono">sh novashield-gate-install.sh</span> as root.</div>
          <details class="small" style="margin-top:6px"><summary>Classic setup without the gate (full sudo - not recommended)</summary>
            <pre class="copy" id="setup-classic" data-action="copy" data-text="${install.setup}" title="click to copy">${install.setup}</pre></details></div>
        ${isNew ? html`<label class="check" style="margin-top:8px"><input type="checkbox" name="auto_gate" checked> If the server still gives NovaShield root or full sudo (classic setup): switch it to the gate right after the first connection, with the access chosen above - and only from the address the server sees, if that one is fixed. An account that somebody uses stays as it is: NovaShield gets one of its own</label>` : ""}
        <div id="setup-root" ${(h.username || "root") === "root" ? "" : "hidden"}><b>Install the NovaShield key</b> for root - paste this once on the server:
          <pre class="copy" data-action="copy" data-text="${install.command}" title="click to copy">${install.command}</pre>
          <div class="small muted">Better: use a dedicated user (type e.g. <span class="mono">novashield</span> as SSH user above) - NovaShield then works through the gate with the access you choose instead of as root.</div></div>
        <div class="small muted" style="margin-top:6px">NovaShield key ${managed.fingerprint} · gate ${install.gate_version}. Click a command to copy it.</div></div>` : ""}
      <div class="field" data-kinds="linux windows" ${show(SSH_KINDS)}><label>Server host key fingerprint (optional, recommended)</label>
        <textarea name="host_key_fps" rows="2" placeholder="256 SHA256:AbC...xyz root@server (ED25519)">${((h.options || {}).host_key_fps || []).join("\n")}</textarea>
        <div class="help">Output of <span class="mono">ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</span> on the server (any of its host keys works, also <span class="mono">ssh_host_mldsa44_ed25519_key.pub</span>). NovaShield then refuses to connect
          if a different machine answers, instead of trusting the first key it sees${h.host_key_fp ? html` (pinned now: <span class="mono">${h.host_key_fp}</span>)` : ""}.</div></div>
      ${winCmd ? html`<div class="notice" data-kinds="windows" ${show(["windows"])}><b>Enable OpenSSH and install the NovaShield key</b> - run once in an <b>administrator</b> PowerShell
        (connect with an administrator account):<pre class="copy" data-action="copy" data-text="${winCmd}" title="click to copy">${winCmd}</pre></div>` : ""}
    </div>
    <div data-kinds="fritzbox portainer opnsense mikrotik aws" ${show(API_KINDS)}>
      <div class="notice small" id="api-help">${(m.fields || {}).help || ""}</div>
      <div class="grid g3">
        <div class="field"><label>API port</label><input name="api_port" type="number" value="${apiPort}"></div>
        <div class="field" id="api-user-field" ${(m.fields || {}).username === "" ? "hidden" : ""}><label id="api-user-label">${(m.fields || {}).username || "User"}</label><input name="api_user" value="${API_KINDS.includes(kind) ? h.username || "" : ""}" autocomplete="off"></div>
        <div class="field"><label id="api-secret-label">${(m.fields || {}).secret || "Password / token"}</label><input name="api_secret" type="password" autocomplete="new-password" placeholder="${h.id ? "•••••• (unchanged)" : ""}"></div>
      </div>
      <label class="check"><input type="checkbox" name="verify_tls" ${verify ? "checked" : ""}> Verify the TLS certificate against public CAs (off: for devices with their own certificate - NovaShield then pins the certificate it sees first and refuses any other)</label>
      ${(h.options || {}).tls_pin ? html`<div class="small muted">Pinned certificate: <span class="mono">${h.options.tls_pin}</span>
        <label class="check"><input type="checkbox" name="tls_repin"> The device has a new certificate - trust the one it presents next</label></div>` : ""}
    </div>
    <div class="grid g2" style="margin-top:8px">
      <div class="field"><label>Tags</label><input name="tags" value="${(h.tags || []).join(", ")}" placeholder="production, web, home"></div>
      <div class="field"><label>Expected open ports (optional)</label><input name="expected_ports" value="${(h.expected_ports || []).join(", ")}" placeholder="22, 80, 443">
        <div class="help">Anything else reachable is reported as unexpected.</div></div>
    </div>
    <div class="field"><label>Websites to check (optional, one per line)</label><textarea name="web_urls" placeholder="https://shop.example.com">${(h.web_urls || []).join("\n")}</textarea>
      <div class="help">Linux servers: domains configured in nginx/apache are discovered automatically when they point to this server. Sites behind a CDN or at another address: enter them here - then only the websites in this list are checked.</div></div>
    <div data-kinds="linux" ${show(["linux"])}>
      <div class="grid g2">
        <div class="card"><h4>Automation (maintenance window)</h4>
          <label class="check"><input type="checkbox" name="auto_security_updates" ${h.auto_security_updates ? "checked" : ""}> Auto-install security updates</label>
          <label class="check"><input type="checkbox" name="auto_harden" ${h.auto_harden ? "checked" : ""}> Auto-apply low-risk hardening</label>
          <label class="check"><input type="checkbox" name="auto_reboot" ${h.auto_reboot ? "checked" : ""}> Auto-reboot when required</label></div>
        <div class="card"><h4>Active Shield</h4>
          <label class="check"><input type="checkbox" name="shield_enabled" ${h.shield_enabled ? "checked" : ""}> Enforce fleet blocklist (nftables)</label>
          <label class="check"><input type="checkbox" name="shield_ssh_ratelimit" ${h.shield_ssh_ratelimit !== false ? "checked" : ""}> Rate-limit new SSH connections</label>
          <label class="check"><input type="checkbox" name="shield_drop_invalid" ${h.shield_drop_invalid !== false ? "checked" : ""}> Drop invalid packets</label></div>
      </div>
    </div>
    <div class="field" style="margin-top:12px"><label>Notes</label><input name="notes" value="${h.notes || ""}"></div>
    <label class="check"><input type="checkbox" name="enabled" ${h.enabled !== false ? "checked" : ""}> Monitoring enabled (uncheck to pause scans, probes and realtime protection for this system)</label>
    <div class="foot">${isNew ? html`<a class="btn" href="#/hosts">Cancel</a>` : html`<button type="button" class="btn" data-action="close">Cancel</button>`}
      <button class="btn primary">${isNew ? "Add & scan" : "Save"}</button></div>
  </form>`;
}

export const hostFormActions = {
  pickKind(el) {
    const form = el.closest("form");
    const kind = el.dataset.v;
    const meta = JSON.parse(form.dataset.meta || "{}")[kind] || {};
    form.querySelectorAll(".kindcard").forEach((b) => b.classList.toggle("on", b === el));
    form.elements.kind.value = kind;
    form.querySelectorAll("[data-kinds]").forEach((d) => { d.hidden = !d.dataset.kinds.split(" ").includes(kind); });
    if (form.elements.connection) hostFormChanges.connMode(form.elements.connection);
    const u = form.elements.ssh_user;
    if (!form.dataset.id && kind === "windows" && u.value === "novashield") u.value = "Administrator";
    if (!form.dataset.id && kind === "linux" && u.value === "Administrator") u.value = "novashield";
    if (API_KINDS.includes(kind)) {
      const f = meta.fields || {};
      form.querySelector("#api-help").textContent = f.help || "";
      form.querySelector("#api-user-label").textContent = f.username || "User";
      form.querySelector("#api-user-field").hidden = f.username === "";
      form.querySelector("#api-secret-label").textContent = f.secret || "Password / token";
      form.elements.api_port.value = (meta.defaults || {}).port || 443;
      form.elements.verify_tls.checked = (meta.defaults || {}).verify_tls !== false;
      if (!form.elements.address.value && (meta.defaults || {}).address) form.elements.address.value = meta.defaults.address;
    }
  },
  copy(el) { copyText(el.dataset.text); },
  async gateDownload(el) {
    const form = el.closest("form");
    const user = form.elements.ssh_user.value.trim() || "novashield";
    const q = `user=${encodeURIComponent(user)}&tier=${form.elements.gate_tier.value}&from_=${encodeURIComponent(form.elements.gate_from.value.trim())}`;
    const r = await fetch(`/api/credentials/${el.dataset.cred}/gate-installer?${q}`, { credentials: "same-origin", headers: { "X-NovaShield": "1" } });
    if (!r.ok) { toast((await r.json().catch(() => ({}))).detail || `HTTP ${r.status}`, "err"); return; }
    const a = document.createElement("a");
    a.href = URL.createObjectURL(await r.blob()); a.download = "novashield-gate-install.sh";
    document.body.appendChild(a); a.click(); a.remove();
  },
};
export const hostFormChanges = {
  connMode(el) {
    const form = el.closest("form");
    const linux = form.elements.kind.value === "linux";
    const agent = linux && el.value === "agent";
    form.querySelector("[data-agent]").hidden = !agent;
    form.querySelector("[data-ssh-block]").hidden = agent || !SSH_KINDS.includes(form.elements.kind.value);
  },
  async sshUser(el) {
    const form = el.closest("form");
    const box = form.querySelector("[data-cred]");
    if (!box || form.elements.kind.value !== "linux") return;
    const user = el.value.trim();
    const dedicated = user && user !== "root";
    box.querySelector("#setup-dedicated").hidden = !dedicated;
    box.querySelector("#setup-root").hidden = dedicated;
    if (dedicated) {
      if (form.elements.sudo_mode) form.elements.sudo_mode.value = "nopasswd";
      await hostFormChanges.gateSetup(el);
    }
  },
  async gateSetup(el) {
    const form = el.closest("form");
    const box = form.querySelector("[data-cred]");
    if (!box) return;
    const user = form.elements.ssh_user.value.trim() || "novashield";
    const tier = form.elements.gate_tier.value, from = form.elements.gate_from.value.trim();
    try {
      const r = await get(`/credentials/${box.dataset.cred}/install?user=${encodeURIComponent(user)}&tier=${tier}&from_=${encodeURIComponent(from)}`);
      for (const [id, text] of [["#setup-cmd", r.gate_setup], ["#setup-classic", r.setup]]) {
        const pre = box.querySelector(id);
        pre.textContent = text; pre.dataset.text = text;
      }
      box.querySelector("#setup-user").textContent = user;
      box.querySelector("#gate-tier-help").textContent = r.tiers[tier];
    } catch (e) { toast(e.message, "err"); }
  },
  authSel(el) {
    const form = el.closest("form");
    form.querySelector('[data-show-auth="password"]').hidden = el.value !== "password";
  },
};

export async function saveHostForm(form) {
  const d = formData(form);
  const kind = d.kind;
  const body = {
    name: d.name.trim(), kind, address: d.address.trim(), tags: csv(d.tags), notes: d.notes,
    expected_ports: csv(d.expected_ports).map(Number).filter((n) => n > 0), enabled: d.enabled,
    web_urls: String(d.web_urls || "").split("\n").map((s) => s.trim()).filter(Boolean),
  };
  const agent = kind === "linux" && d.connection === "agent" && !form.dataset.id;
  if (agent) Object.assign(body, { connection: "agent", agent_tier: d.agent_tier, port: 22 });
  else if (SSH_KINDS.includes(kind)) {
    Object.assign(body, { port: Number(d.ssh_port) || 22, username: d.ssh_user.trim() || "root", options: { host_key_fps: d.host_key_fps || "" } });
    if (d.credential_id === "password") { if (!d.password) throw new Error("Enter the SSH password"); body.password = d.password; }
    else if (d.credential_id && d.credential_id !== form.dataset.credential) body.credential_id = Number(d.credential_id);  // only a login that was changed
  }
  if (kind === "linux") {
    Object.assign(body, { sudo_mode: agent ? "none" : d.sudo_mode, auto_security_updates: d.auto_security_updates, auto_harden: d.auto_harden,
      auto_reboot: d.auto_reboot, shield_enabled: d.shield_enabled, shield_ssh_ratelimit: d.shield_ssh_ratelimit, shield_drop_invalid: d.shield_drop_invalid });
    if (d.sudo_password && !agent) body.sudo_password = d.sudo_password;
    if (!agent && !form.dataset.id && d.auto_gate) body.auto_gate = d.gate_tier || "protect";
  }
  if (kind === "windows") body.sudo_mode = "none";
  if (API_KINDS.includes(kind)) {
    Object.assign(body, { port: Number(d.api_port) || 443, username: (d.api_user || "").trim(),
      options: { verify_tls: d.verify_tls, scheme: "https", ...(d.tls_repin ? { tls_pin: "" } : {}) } });
    if (d.api_secret) body.password = d.api_secret;
    else if (!form.dataset.id) throw new Error("Enter the password / token for the API");
  }
  const id = form.dataset.id;
  if (id) {
    await patch(`/hosts/${id}`, body);
    closeModal();
    toast("Saved", "ok");
    return Number(id);
  }
  const h = await post("/hosts", body);
  goAndShow(`#/hosts/${h.id}`, () => (h.agent_setup ? showAgentSetup(h.name, h.agent_setup) : toast(`${h.name} added - first scan running`, "ok")));
  return h.id;
}

export function showAgentSetup(name, cmd) {
  modal(html`<h2>Install the NovaShield agent on ${name}</h2>
    <p class="muted">Paste this once into a <b>root</b> shell on the server. It downloads the installer from NovaShield, <b>checks its SHA-256</b>,
      installs the gate files and starts <span class="mono">novashield-agent</span>. NovaShield gets no account and no key on the server.</p>
    <pre class="copy" data-action="copy" data-text="${cmd}" title="click to copy">${cmd}</pre>
    <p class="small muted">The command contains this server's own token - it is shown only now. Lost it? Host page → Access → New agent token.
      The server appears online within seconds after the agent starts.</p>
    <div class="foot"><button class="btn primary" data-action="close">Done</button></div>`);
}

export async function openEditHost(h) {
  const view = await hostFormView(h);
  modal(html`<h2>Edit ${h.name}</h2>${view}`, { wide: true });
}
