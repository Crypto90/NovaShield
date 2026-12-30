// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
import { html, raw, get, post, put, patch, del, ago, dt, toast, formData, csv, confirmDialog, modal, closeModal, copyText, passkeysSupported, passkeyCreate } from "../lib.js";
import { state, reload } from "../app.js";

const TABS = [["general", "General"], ["security", "NovaShield security"], ["shield", "Shield & honeypot"], ["intel", "Threat intelligence"], ["backup", "Backups & updates"], ["health", "Health thresholds"], ["notifications", "Notifications"],
  ["users", "Users"], ["credentials", "SSH credentials"], ["tokens", "API tokens"], ["account", "My account & 2FA"], ["risks", "Accepted risks"]];

const FIELD_LABELS = {
  server: "Server URL", topic: "Topic", token: "Access token", user_key: "User key", app_token: "App token", bot_token: "Bot token",
  chat_id: "Chat ID", webhook_url: "Webhook URL", url: "URL", secret: "HMAC secret", smtp_host: "SMTP host", smtp_port: "SMTP port",
  security: "Security (starttls / ssl / none)", username: "Username", password: "Password", from_addr: "From address", to_addrs: "To (comma separated)",
};
const KIND_HELP = {
  ntfy: "Install the free ntfy app (Android/iOS), subscribe to a hard-to-guess topic name, enter the same topic here. Self-host ntfy for full privacy.",
  gotify: "Self-hosted push server with Android app. Create an application in Gotify and paste its token.",
  pushover: "Pushover app (iOS/Android/desktop). Use your user key and an application token.",
  telegram: "Create a bot with @BotFather, send it a message, then get your chat id (e.g. from @userinfobot).",
  discord: "Server settings > Integrations > Webhooks > New webhook > copy URL.",
  slack: "Create an incoming webhook in your Slack workspace.",
  webhook: "JSON POST with event, severity, title, message. Signed with HMAC-SHA256 in X-NovaShield-Signature if a secret is set.",
  email: "Any SMTP server (your mail provider, Mailgun, SES ...).",
};

export default {
  title: "Settings",
  async load(params) {
    const tab = params[0] || "general";
    const out = { tab, settings: await get("/settings") };
    const admin = state.me.role === "admin";
    if (tab === "notifications") out.notify = await get("/notifications");
    if (tab === "users" && admin) out.users = await get("/users");
    if (tab === "credentials") out.creds = await get("/credentials");
    if (tab === "tokens") out.tokens = await get("/tokens");
    if (tab === "risks") out.risks = await get("/acceptances");
    if (tab === "intel" && admin) out.intel = await get("/intel");
    if (tab === "account") out.passkeys = await get("/auth/passkeys");
    if (tab === "backup" && admin) { out.backup = await get("/backup"); out.offsite = await get("/backup/offsite"); }
    if (tab === "security" && admin) out.posture = await get("/system/posture");
    if (tab === "users" && admin) out.sso = await get("/sso");
    return out;
  },
  view(d) {
    return html`<div class="pagehead"><div><h1>Settings</h1><div class="sub">NovaShield ${state.status.version}</div></div></div>
      <div class="tabs">${TABS.filter(([k]) => k !== "users" || state.me.role === "admin").map(([k, l]) => html`<a href="#/settings/${k}" class="${d.tab === k ? "active" : ""}">${l}</a>`)}</div>
      ${VIEWS[d.tab](d)}`;
  },
  actions: {
    async testChannel(el) { const r = await post(`/notifications/${el.dataset.id}/test`); toast(r.ok ? "Test notification sent ✓" : `Failed: ${r.error}`, r.ok ? "ok" : "err"); reload(); },
    async toggleChannel(el) { await patch(`/notifications/${el.dataset.id}`, { enabled: el.dataset.on !== "1" }); reload(); },
    async delChannel(el) { if (await confirmDialog("Delete channel?", "Alerts will no longer be sent there.", { danger: true, ok: "Delete" })) { await del(`/notifications/${el.dataset.id}`); reload(); } },
    async newChannel(el) { openChannel(el.dataset.kind); },
    async editChannel(el) { const ch = state.data.notify.channels.find((c) => c.id === Number(el.dataset.id)); openChannel(ch.kind, ch); },
    resetUser(el) {
      confirmWithPassword(`Reset sign-in factors of ${el.dataset.name}?`, "Removes 2FA, passkeys, all sessions and API tokens of this user. They sign in with their password and set up 2FA again.", "Reset", async (pw) => {
        await patch(`/users/${el.dataset.id}`, { reset_factors: true, confirm_password: pw }); toast("Factors reset", "ok"); reload();
      });
    },
    delUser(el) {
      confirmWithPassword(`Delete user ${el.dataset.name}?`, "Their sessions, passkeys and API tokens stop working at once.", "Delete", async (pw) => {
        await del(`/users/${el.dataset.id}`, { confirm_password: pw }); toast("User deleted", "ok"); reload();
      });
    },
    async delCred(el) { if (await confirmDialog("Delete credential?", el.dataset.name, { danger: true, ok: "Delete" })) { await del(`/credentials/${el.dataset.id}`); reload(); } },
    async showInstall(el) {
      const r = await get(`/credentials/${el.dataset.id}/install`);
      modal(html`<h2>Install public key</h2><p class="muted">Run as the SSH user on each server:</p><pre class="copy" data-action="copy" data-text="${r.command}">${r.command}</pre>
        <div class="foot"><button class="btn" data-action="close">Close</button></div>`);
    },
    copy(el) { copyText(el.dataset.text); },
    async geoRefresh(el) {
      el.disabled = true; toast("Downloading GeoIP/ASN dataset (~7 MB) ...");
      try { const r = await post("/intel/geo/refresh"); toast(`Loaded ${r.ranges.toLocaleString()} address ranges`, "ok"); reload(); } catch (e) { toast(e.message, "err"); el.disabled = false; }
    },
    restoreSnapshot(el) {
      const name = el.dataset.name;
      confirmWithPassword(`Restore snapshot ${name}?`, `All current data is replaced by this snapshot and NovaShield restarts. ${THEN} The current database is kept as a pre-restore snapshot.`, "Restore", async (password) => {
        const res = await post(`/backup/snapshots/${encodeURIComponent(name)}/restore`, { password });
        waitForRestart(res.note);
      });
    },
    async clearKey(el) { await put("/intel", { [el.dataset.k]: "" }); toast("Key removed", "ok"); reload(); },
    async checkUpdates() {
      const r = await post("/updates/check");
      state.status.update = r;
      if (r.error) toast(`Update check: ${r.error}`, "err");
      else toast(r.available ? `NovaShield ${r.latest} is available` : "You are up to date", r.available ? "" : "ok");
      reload();
    },
    delPasskey(el) {
      confirmWithPassword(`Remove passkey "${el.dataset.name}"?`, "You can no longer sign in with it.", "Remove", async (password) => {
        await del(`/auth/passkeys/${el.dataset.id}`, { password }); toast("Passkey removed", "ok"); reload();
      });
    },
    async offsiteTest() { const r = await post("/backup/offsite/test"); toast(r.ok ? "Connection works (write, list, delete)" : `Failed: ${r.error}`, r.ok ? "ok" : "err"); },
    async offsiteRun(el) {
      const show = (r) => { toast(r.ok ? `Uploaded ${r.key} (${(r.size / 1048576).toFixed(1)} MB)` : `Failed: ${r.error}`, r.ok ? "ok" : "err"); reload(); };
      el.disabled = true;
      try {
        const r = await post("/backup/offsite/run");
        if (!r.outdated) return show(r);
        confirmWithPassword(`Delete ${r.outdated} outdated ${r.outdated === 1 ? "copy" : "copies"}?`, "There is no room for another backup by hand. Outdated are the copies the automatic upload deletes: too old, and not among the newest ones to keep.", "Delete and back up", async (pw) => {
          show(await post("/backup/offsite/run", { clean_up: true, confirm_password: pw }));
        });
      } finally { el.disabled = false; }
    },
    async delToken(el) { await del(`/tokens/${el.dataset.id}`); reload(); },
    async delRisk(el) { await del(`/acceptances/${el.dataset.id}${el.dataset.title ? `?title=${encodeURIComponent(el.dataset.title)}` : ""}`); toast("Risk acceptance revoked - applies from the next scan", "ok"); reload(); },
    async totpSetup() {
      const r = await post("/auth/totp/setup");
      modal(html`<h2>Enable two-factor authentication</h2>
        <p class="muted">Add this account to your authenticator app (Aegis, 2FAS, Google/Microsoft Authenticator, 1Password ...) using the secret key, then enter the 6-digit code.</p>
        <div class="field"><label>Secret key</label><pre class="copy" data-action="copy" data-text="${r.secret}">${r.secret.match(/.{1,4}/g).join(" ")}</pre></div>
        <details><summary class="small muted">otpauth:// URI</summary><pre class="small">${r.uri}</pre></details>
        <form data-form="totpEnable" style="margin-top:12px"><div class="field"><label>Code from the app</label><input name="code" inputmode="numeric" maxlength="6" required></div>
        ${passwordField("Your password", "password")}
        <div class="foot"><button type="button" class="btn" data-action="close">Cancel</button><button class="btn primary">Verify & enable</button></div></form>`);
    },
  },
  forms: {
    async adminNets(form) {
      const d = formData(form);
      await put("/settings", { admin_networks: csv(d.admin_networks), admin_networks_allow_action_links: d.admin_networks_allow_action_links });
      toast("Saved - applies within seconds", "ok"); reload();
    },
    async backupCreate(form) {
      const d = formData(form);
      const r = await fetch("/api/backup/create", { method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-NovaShield": "1" }, body: JSON.stringify({ passphrase: d.passphrase, include_key: d.include_key, password: d.password || null }) });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || `HTTP ${r.status}`);
      const blob = await r.blob();
      const name = (r.headers.get("content-disposition") || "").match(/filename="([^"]+)"/)?.[1] || "novashield.nsbackup";
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      form.reset(); toast(`Backup downloaded (${(blob.size / 1048576).toFixed(1)} MB)`, "ok");
    },
    async backupRestore(form) {
      const file = form.elements.file.files[0];
      if (!file) throw new Error("Choose a backup file");
      if (!(await confirmDialog("Restore this backup?", `All current data is replaced by the backup and NovaShield restarts. ${THEN}`, { danger: true, ok: "Restore" }))) return;
      const r = await fetch("/api/backup/restore", { method: "POST", credentials: "same-origin",
        headers: { "X-NovaShield": "1", "X-Backup-Passphrase-Enc": encodeURIComponent(form.elements.passphrase.value),
          "X-Backup-Vault-Key-Enc": encodeURIComponent(form.elements.vault_key.value), "X-NovaShield-Password-Enc": encodeURIComponent(form.elements.password.value),
          "Content-Type": "application/octet-stream" }, body: file });
      const res = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(res.detail || `HTTP ${r.status}`);
      await waitForRestart(res.note);
    },
    async offsite(form) {
      const d = formData(form);
      const body = { enabled: d.enabled, endpoint: d.endpoint.trim(), region: d.region.trim(), bucket: d.bucket.trim(), prefix: d.prefix.trim(),
        addressing: d.addressing, interval_hours: Number(d.interval_hours) || 24, keep: Number(d.keep) || 14, access_key_id: d.access_key_id.trim(),
        include_key: d.include_key, confirm_password: d.confirm_password || null };
      if (d.secret_access_key) body.secret_access_key = d.secret_access_key;
      if (d.passphrase) body.passphrase = d.passphrase;
      await put("/backup/offsite", body); toast("Off-site backup saved", "ok"); reload();
    },
    async backupAuto(form) {
      const d = formData(form);
      await put("/settings", { backup_auto: d.backup_auto, backup_keep: Number(d.backup_keep) || 7, confirm_password: d.confirm_password || null }); toast("Saved", "ok"); reload();
    },
    async passkeyAdd(form) {
      const d = formData(form);
      const begin = await post("/auth/passkeys/register/begin", { password: d.password || null });
      let credential;
      try { credential = await passkeyCreate(begin.publicKey); } catch (e) { throw new Error(e.name === "NotAllowedError" ? "Cancelled" : e.message); }
      await post("/auth/passkeys/register/finish", { challenge_id: begin.challenge_id, credential, name: d.name || "Passkey" });
      toast("Passkey added - you can now sign in with it", "ok"); reload();
    },
    async sso(form) {
      const d = formData(form);
      const body = { enabled: d.enabled, issuer: d.issuer.trim(), client_id: d.client_id.trim(), scopes: d.scopes.trim(), label: d.label.trim(),
        role_claim: d.role_claim.trim(), admin_values: csv(d.admin_values), operator_values: csv(d.operator_values), default_role: d.default_role,
        auto_create: d.auto_create, allowed_domains: csv(d.allowed_domains) };
      if (d.client_secret) body.client_secret = d.client_secret;
      confirmWithPassword("Save the single sign-on settings?", d.enabled ? "These settings decide who can sign in."
        : "While single sign-on is off, its accounts can sign in only with a passkey, and the provider is not asked any more: keep an admin with a password you know, and delete the accounts that should not get in.", "Save", async (pw) => {
        await put("/sso", { ...body, confirm_password: pw }); toast("Single sign-on saved", "ok"); reload();
      }, "primary");
    },
    async intel(form) {
      const d = formData(form);
      const body = { geoip_enabled: d.geoip_enabled, abuseipdb_enabled: d.abuseipdb_enabled, abuseipdb_report: d.abuseipdb_report, crowdsec_enabled: d.crowdsec_enabled,
        auto_lookup: d.auto_lookup, daily_budget: Number(d.daily_budget) || 0, boost: Number(d.boost) || 0 };
      if (d.abuseipdb_key) body.abuseipdb_key = d.abuseipdb_key.trim();
      if (d.crowdsec_key) body.crowdsec_key = d.crowdsec_key.trim();
      await put("/intel", body); toast("Saved", "ok"); reload();
    },
    async general(form) {
      const d = formData(form);
      await put("/settings", { scan_interval_minutes: d.scan_interval_minutes, probe_interval_minutes: d.probe_interval_minutes, maintenance_window: d.maintenance_window,
        osv_enabled: d.osv_enabled, refresh_package_index: d.refresh_package_index, external_scan_enabled: d.external_scan_enabled, container_image_scan: d.container_image_scan,
        retention_days: d.retention_days, public_url: d.public_url, notify_cooldown_minutes: d.notify_cooldown_minutes, notify_summary_minutes: d.notify_summary_minutes, notify_max_per_hour: d.notify_max_per_hour, notify_actions: d.notify_actions,
        discovery_networks: csv(d.discovery_networks), discovery_interval_minutes: d.discovery_interval_minutes, discovery_notify_new: d.discovery_notify_new });
      toast("Saved", "ok"); reload();
    },
    async shield(form) {
      const d = formData(form);
      await put("/settings", { shield_threshold: d.shield_threshold, shield_ban_hours: csv(d.shield_ban_hours).map(Number), shield_allowlist: csv(d.shield_allowlist),
        shield_protect_private: d.shield_protect_private, shield_allowlist_admin_ips: d.shield_allowlist_admin_ips, shield_protect_search_engines: d.shield_protect_search_engines, shield_block_ai_crawlers: d.shield_block_ai_crawlers,
        shield_web_flood_requests: d.shield_web_flood_requests, shield_single_host_block_limit: d.shield_single_host_block_limit, shield_ipv6_prefix: Number(d.shield_ipv6_prefix) || 64, shield_score_decay_hours: d.shield_score_decay_hours, realtime_enabled: d.realtime_enabled,
        shield_botnet_detection: d.shield_botnet_detection, shield_botnet_ua_share: d.shield_botnet_ua_share, shield_botnet_min_ips: d.shield_botnet_min_ips,
        shield_botnet_spike_factor: d.shield_botnet_spike_factor, shield_botnet_window_minutes: d.shield_botnet_window_minutes,
        shield_botnet_auto_block: d.shield_botnet_auto_block, shield_botnet_auto_block_hosts: String(d.shield_botnet_auto_block_hosts || "").split(",").map((x) => x.trim()).filter(Boolean),
        shield_botnet_auto_block_hours: d.shield_botnet_auto_block_hours, shield_botnet_auto_block_expire_days: d.shield_botnet_auto_block_expire_days,
        honeypot_ports: csv(d.honeypot_ports).map(Number), honeypot_ssh_port: Number(d.honeypot_ssh_port) || 0, honeypot_ssh_shell: d.honeypot_ssh_shell,
        honeypot_ssh_ai: d.honeypot_ssh_ai, honeypot_ssh_endless: d.honeypot_ssh_endless, honeypot_ssh_typos: d.honeypot_ssh_typos,
        honeypot_ssh_slow: d.honeypot_ssh_slow, honeypot_ssh_network: d.honeypot_ssh_network, honeypot_ssh_downloads: d.honeypot_ssh_downloads,
        honeypot_tarpit: d.honeypot_tarpit, traps_web_slow: d.traps_web_slow, traps_ai_notice: d.traps_ai_notice, traps_ai_stop_text: d.traps_ai_stop_text || "",
        traps_ssh_target: d.traps_ssh_target || "", traps_aws_key_id: d.traps_aws_key_id || "", traps_aws_secret: d.traps_aws_secret || "" });
      toast("Saved", "ok"); reload();
    },
    async health(form) {
      const d = formData(form);
      await put("/settings", { health_alarms: d.health_alarms, health_disk_warn: d.health_disk_warn, health_disk_crit: d.health_disk_crit,
        health_cpu_warn: d.health_cpu_warn, health_cpu_crit: d.health_cpu_crit, health_mem_warn: d.health_mem_warn, health_mem_crit: d.health_mem_crit,
        health_swap_warn: d.health_swap_warn, health_swap_crit: d.health_swap_crit, health_load_warn: d.health_load_warn, health_load_crit: d.health_load_crit,
        health_sustain_minutes: d.health_sustain_minutes, health_crit_sustain_minutes: d.health_crit_sustain_minutes,
        health_disk_forecast_days: d.health_disk_forecast_days });
      toast("Saved", "ok"); reload();
    },
    async channel(form) {
      const d = formData(form);
      const config = {};
      for (const [k, v] of Object.entries(d)) if (k.startsWith("c_")) config[k.slice(2)] = v;
      const events = [...form.querySelectorAll("input[name^=ev_]")].filter((x) => x.checked).map((x) => x.name.slice(3));
      const body = { name: d.name, config, min_severity: d.min_severity, events: events.length ? events : ["*"] };
      if (form.dataset.id) await patch(`/notifications/${form.dataset.id}`, body);
      else await post("/notifications", { ...body, kind: form.dataset.kind });
      closeModal(); toast("Channel saved - use 'Test' to check it", "ok"); reload();
    },
    async user(form) {
      const d = formData(form);
      confirmWithPassword(`Create ${d.role} ${d.username}?`, "The new user can sign in at once.", "Create", async (pw) => {
        await post("/users", { ...d, confirm_password: pw }); toast("User created", "ok"); reload();
      }, "primary");
    },
    async cred(form) { const d = formData(form); await post("/credentials", d); toast("Credential stored (encrypted)", "ok"); reload(); },
    async genkey(form) { const d = formData(form); await post("/credentials/generate", d); toast("Key pair generated", "ok"); reload(); },
    async token(form) {
      const d = formData(form);
      const r = await post("/tokens", { name: d.name, days: Number(d.days) || 90, read_only: !!d.read_only, password: d.password || null });
      modal(html`<h2>API token created</h2><p class="muted">${r.note}</p><pre class="copy" data-action="copy" data-text="${r.token}">${r.token}</pre>
        <div class="foot"><button class="btn primary" data-action="close">Done</button></div>`);
      reload();
    },
    async password(form) { const d = formData(form); if (d.new !== d.new2) throw new Error("Passwords do not match"); await post("/auth/password", { current: d.current, new: d.new }); form.reset(); toast("Password changed - other sessions were signed out", "ok"); },
    async totpEnable(form) { const d = formData(form); await post("/auth/totp/enable", { code: d.code, password: d.password || null }); closeModal(); state.me.totp_enabled = true; toast("2FA enabled ✓", "ok"); reload(); },
    async totpDisable(form) { const d = formData(form); await post("/auth/totp/disable", { password: d.password || null }); state.me.totp_enabled = false; toast("2FA disabled", "ok"); reload(); },
  },
};

const THEN = "Users, passwords, authenticators and passkeys are those of that time as well: sign in with the password you had then.";
const MASK = "********";
const DESTINATION = ["server", "url", "webhook_url", "smtp_host", "smtp_port", "security"];

function openChannel(kind, ch) {
  const n = state.data.notify;
  const spec = n.kinds[kind];
  const cfg = ch ? ch.config : spec.defaults || {};
  const evs = ch ? ch.events : ["*"];
  const secret = spec.fields.filter((f) => cfg[f] === MASK && !DESTINATION.includes(f));
  modal(html`<h2>${ch ? "Edit" : "New"} ${spec.label} channel</h2><div class="notice small">${KIND_HELP[kind]}</div>
    <form data-form="channel" data-kind="${kind}" data-id="${ch ? ch.id : ""}">
      <div class="field"><label>Name</label><input name="name" required value="${ch ? ch.name : spec.label.split(" (")[0]}"></div>
      <div class="grid g2">${spec.fields.map((f) => html`<div class="field"><label>${FIELD_LABELS[f] || f}</label><input name="c_${f}" value="${cfg[f] || ""}" ${["password", "secret", "token", "app_token", "bot_token"].includes(f) ? raw('type="password" autocomplete="new-password"') : ""}></div>`)}</div>
      ${ch ? html`<div class="small muted" style="margin:-4px 0 10px">Saved values are shown as ${MASK} and stay as they are. Empty a field to remove its value.</div>` : ""}
      <div class="notice warn small" data-moved hidden>The messages will go to another address: enter ${secret.map((f) => FIELD_LABELS[f] || f).join(" and ")} again (or leave it empty for none). A saved secret is never sent to a new address.</div>
      <div class="field"><label>Minimum severity</label><select name="min_severity">${["info", "low", "medium", "high", "critical"].map((s) => html`<option ${(ch ? ch.min_severity : "medium") === s ? "selected" : ""}>${s}</option>`)}</select></div>
      <label>Events (none selected = all)</label><div class="grid g2" style="gap:0 16px">${Object.entries(n.events).filter(([k]) => k !== "test").map(([k, l]) => html`<label class="check small"><input type="checkbox" name="ev_${k}" ${evs.includes(k) ? "checked" : ""}> ${l}</label>`)}</div>
      <div class="foot"><button type="button" class="btn" data-action="close">Cancel</button><button class="btn primary">Save</button></div></form>`, { wide: true, onMount: (m) => {
    if (!secret.length) return;
    const input = (f) => m.querySelector(`[name="c_${f}"]`);
    m.addEventListener("input", () => {
      const moved = DESTINATION.some((f) => input(f) && input(f).value !== (cfg[f] || ""));
      m.querySelector("[data-moved]").hidden = !moved;
      for (const f of secret) {
        if (moved && input(f).value === MASK) input(f).value = "";
        else if (!moved && input(f).value === "" && !input(f).dataset.typed) input(f).value = MASK;
      }
    });
    for (const f of secret) input(f).addEventListener("input", () => { input(f).dataset.typed = "1"; });
  } });
}

function offsiteCard(o) {
  return html`<form data-form="offsite" class="card" style="grid-column:1/-1"><h3>Off-site backup (S3-compatible)</h3>
    <p class="small muted">An encrypted backup (scrypt + AES-256-GCM, your passphrase) is uploaded to AWS S3, MinIO, Backblaze B2, Wasabi, Cloudflare R2,
      Hetzner Object Storage ... - the provider only sees ciphertext. Use a bucket and key only for this (write + list + delete in that folder).
      Versioning or object lock in the bucket keeps the copies even if somebody gets this key.</p>
    <label class="check"><input type="checkbox" name="enabled" ${o.enabled ? "checked" : ""}> Upload automatically</label>
    <div class="grid g3"><div class="field"><label>Endpoint</label><input name="endpoint" value="${o.endpoint || ""}" placeholder="https://s3.eu-central-1.amazonaws.com"></div>
      <div class="field"><label>Region</label><input name="region" value="${o.region || "us-east-1"}" placeholder="eu-central-1 (R2: auto)"></div>
      <div class="field"><label>Bucket</label><input name="bucket" value="${o.bucket || ""}"></div></div>
    <div class="grid g3"><div class="field"><label>Folder</label><input name="prefix" value="${o.prefix || "novashield/"}"></div>
      <div class="field"><label>Addressing</label><select name="addressing">${[["path", "path style (MinIO, most providers)"], ["virtual", "virtual-hosted (bucket.endpoint)"]].map(([v, l]) => html`<option value="${v}" ${o.addressing === v ? "selected" : ""}>${l}</option>`)}</select></div>
      <div class="field"><label>Every (hours) / keep</label><div class="row"><input name="interval_hours" type="number" min="1" value="${o.interval_hours || 24}"><input name="keep" type="number" min="1" value="${o.keep || 14}"></div></div></div>
    <div class="grid g3"><div class="field"><label>Access key ID</label><input name="access_key_id" value="${o.access_key_id || ""}" autocomplete="off"></div>
      <div class="field"><label>Secret access key</label><input name="secret_access_key" type="password" autocomplete="new-password" placeholder="${o.secret_access_key_set ? "•••••• (saved)" : ""}"></div>
      <div class="field"><label>Backup passphrase (min. 12)</label><input name="passphrase" type="password" autocomplete="new-password" placeholder="${o.passphrase_set ? "•••••• (saved)" : ""}"></div></div>
    <label class="check"><input type="checkbox" name="include_key" ${o.include_key || (o.key_in_volume && !o.bucket) ? "checked" : ""}> Include the vault key (restore anywhere with the passphrase alone - otherwise keep ${o.key_in_volume ? "data/secret.key" : "NOVASHIELD_SECRET_KEY"} safe yourself)</label>
    ${o.enabled && !o.include_key && o.key_in_volume ? html`<div class="notice bad">These backups cannot be restored when this machine is lost: they do not contain the vault key, and it exists only in data/secret.key on this machine. Include it, or keep a copy of that file somewhere else.</div>` : ""}
    <div class="field"><label>Your password (needed when the target, its keys, the interval or the number of copies change)</label><input name="confirm_password" type="password" autocomplete="current-password" placeholder="${confirmHint()}"></div>
    <div class="row"><button class="btn primary">Save</button><button type="button" class="btn" data-action="offsiteTest">Test connection</button><button type="button" class="btn" data-action="offsiteRun">Back up now</button>
      <span class="small muted">${o.last_upload ? `Last upload ${ago(o.last_upload)} · ${(o.last_size / 1048576).toFixed(1)} MB` : "No upload yet"}${o.last_error ? html` · <span class="pill bad">${o.last_error}</span>` : ""}</span></div></form>`;
}

// single-sign-on accounts confirm with a fresh sign-in instead of a password
const confirmHint = () => (state.me && state.me.sso ? "SSO account: leave empty right after signing in" : "");
// the user's own password; browsers fill in the account name with it, into the field without a name. Not in a form with
// other passwords: browsers would offer to save those for this account
const passwordField = (label, name = "confirm_password", cls = "") => html`<input type="text" autocomplete="username" value="${state.me.username}" hidden readonly tabindex="-1"><div class="field ${cls}"><label>${label}</label><input name="${name}" type="password" autocomplete="current-password" placeholder="${confirmHint()}"></div>`;

// a question that needs the user's own password; it stays open until `run` succeeded or the user cancels
function confirmWithPassword(title, text, ok, run, style = "danger") {
  const m = modal(html`<h2>${title}</h2><p class="muted">${text}</p>${passwordField("Your password")}
    <div class="foot"><button class="btn" data-action="close">Cancel</button><button class="btn ${style}" data-c="yes">${ok}</button></div>`);
  const pw = m.querySelector("[name=confirm_password]"), yes = m.querySelector('[data-c="yes"]');
  yes.onclick = async () => {
    yes.disabled = true;
    try { await run(pw.value || null); if (m.isConnected) closeModal(); } catch (e) { toast(e.message, "err"); yes.disabled = false; pw.select(); }
  };
  pw.onkeydown = (e) => { if (e.key === "Enter") yes.click(); };
}

async function waitForRestart(note) {
  modal(html`<h2>NovaShield restarts</h2><p>${note}</p>`);  // stays until the page is there again
  // reloading the page would show the stored one instead of the browser's question about another certificate
  for (const worker of await navigator.serviceWorker?.getRegistrations().catch(() => []) || []) await worker.unregister();
  for (let i = 0; i < 60; i++) {
    await new Promise((ok) => setTimeout(ok, 3000));
    try { if ((await fetch("/api/status")).ok && i > 1) { location.reload(); return; } } catch { /* restarting */ }
  }
}
const num = (label, name, v, help = "") => html`<div class="field"><label>${label}</label><input name="${name}" type="number" step="any" value="${v}">${help ? html`<div class="help">${help}</div>` : ""}</div>`;
const chk = (label, name, v) => html`<label class="check"><input type="checkbox" name="${name}" ${v ? "checked" : ""}> ${label}</label>`;
const admin = () => state.me.role === "admin";

const POSTURE_ICON = { pass: html`<span class="st-pass">✓</span>`, warn: html`<span class="st-warn">!</span>`, fail: html`<span class="st-fail">✗</span>`, info: html`<span class="faint">i</span>` };

const VIEWS = {
  security(d) {
    if (!d.posture) return html`<div class="empty">Only administrators see this page.</div>`;
    const s = d.settings.values;
    return html`<div class="grid g2" style="align-items:start">
      <div class="card"><h3>NovaShield's own security</h3>
        <p class="small muted">NovaShield holds access to every system it watches - it is the most valuable target in your network. These checks decide how likely a compromise of NovaShield is and how much it would cost you.</p>
        ${d.posture.items.map((i) => html`<div style="padding:9px 0;border-bottom:1px solid rgba(150,165,255,.07)">
          <div class="row" style="gap:8px">${POSTURE_ICON[i.status] || ""}<b class="grow">${i.title}</b>${i.link ? html`<a class="small" href="${i.link}">open</a>` : ""}</div>
          <div class="small muted" style="margin:3px 0 0 22px">${i.detail}</div>
          ${i.fix && i.status !== "pass" ? html`<div class="small" style="margin:3px 0 0 22px">→ ${i.fix}</div>` : ""}</div>`)}</div>
      <div>
        <form class="card" data-form="adminNets"><h3>Who can reach NovaShield</h3>
          <div class="field"><label>Admin networks (UI and API only from these - empty = any address)</label>
            <input name="admin_networks" value="${(s.admin_networks || []).join(", ")}" placeholder="192.168.178.0/24, 10.8.0.0/24 (VPN)">
            <div class="help">Your current address: <span class="mono">${d.posture.your_ip}</span> - it must be inside, otherwise saving is refused. NovaShield's own machine (localhost) always works.
              Agents, the gate installer and the public status page stay reachable; locked out anyway? Start NovaShield once with <span class="mono">NOVASHIELD_ADMIN_NETWORKS_DISABLE=1</span>.</div></div>
          <label class="check"><input type="checkbox" name="admin_networks_allow_action_links" ${s.admin_networks_allow_action_links !== false ? "checked" : ""}> Signed action links in notifications work from anywhere (single-use, expire)</label>
          <button class="btn primary" style="margin-top:10px">Save</button></form>
        <div class="card" style="margin-top:16px"><h3>Recommended setup</h3>
          <ul class="small" style="margin:0 0 0 18px;padding:0;line-height:1.7">
            <li>Run NovaShield inside your LAN or reach it through a VPN (WireGuard, Tailscale). <b>No port forwarding, no DMZ / exposed host.</b></li>
            <li>Servers: the <b>gate</b> with the lowest tier that does the job, or the <b>push agent</b> where NovaShield should have no access at all.</li>
            <li>Read-only accounts for routers, firewalls, Portainer and AWS - write rights only where you use NovaShield's buttons.</li>
            <li>2FA (TOTP) for every user with a password, also next to a passkey; the master key in <span class="mono">NOVASHIELD_SECRET_KEY</span>, not on the data volume.</li>
            <li>Update NovaShield deliberately (pinned version) - never with a general auto-updater like Watchtower.</li></ul></div>
      </div></div>`;
  },
  general(d) {
    const s = d.settings.values;
    return html`<div class="card about-card" style="margin-bottom:16px"><div class="row" style="gap:14px;align-items:center">
        <img src="/favicon.svg" alt="" width="40" height="40"><div class="grow"><b>NovaShield ${state.status.version}</b>
        <div class="small muted">Free and open source (AGPL-3.0) by GamerNova.net & Crypto90. If it protects your systems, consider supporting its development.</div></div>
        <a class="btn" href="${state.status.source_url}" target="_blank" rel="noopener noreferrer">Source code</a>
        <a class="btn primary" href="${state.status.support_url}" target="_blank" rel="noopener noreferrer">☕ Support on Ko-fi</a></div></div>
    <form data-form="general" class="grid g2">
      <div class="card"><h3>Scanning</h3>${num("Full scan every (minutes)", "scan_interval_minutes", s.scan_interval_minutes)}
        ${num("Health & attack probe every (minutes)", "probe_interval_minutes", s.probe_interval_minutes, "Lightweight: load, memory, disks, services, attack logs, shield sync. Windows servers, routers and other devices: only whether they still answer - everything else about them comes with the full scan.")}
        ${chk("Match installed packages against known CVEs (OSV.dev)", "osv_enabled", s.osv_enabled)}
        ${chk("Refresh package lists during scans (apt/dnf update)", "refresh_package_index", s.refresh_package_index)}
        ${chk("External exposure checks (ports, TLS, headers, leaked files)", "external_scan_enabled", s.external_scan_enabled)}
        ${chk("Scan container images with Trivy where installed", "container_image_scan", s.container_image_scan)}</div>
      <div class="card"><h3>Automation & retention</h3>
        <div class="field"><label>Maintenance window (server local time)</label><input name="maintenance_window" value="${s.maintenance_window}" placeholder="02:00-05:00">
          <div class="help">Auto-patching, auto-hardening and auto-reboots only run inside this window.</div>
          ${d.settings.window_opens ? "" : html`<div class="notice warn small">This is not a time window like 02:00-05:00, so none of them ever runs.</div>`}</div>
        ${num("Keep history (days)", "retention_days", s.retention_days, "At least 7. Of the SSH honeypot at most the newest 5,000 sessions with a login and 20,000 without one are kept.")}
        ${num("Repeat identical alerts after (minutes)", "notify_cooldown_minutes", s.notify_cooldown_minutes)}
        ${num("Blocked attackers & honeypot hits: one summary every (minutes)", "notify_summary_minutes", s.notify_summary_minutes, "Instead of one message per attacker. 0 = one message each (very noisy). Critical alerts and a device of your own network go out at once.")}
        ${num("At most messages per channel and hour", "notify_max_per_hour", s.notify_max_per_hour, "One server gets at most a quarter of it. What is over the limit follows as one message, important things within minutes. Less important messages never keep a more severe one back. 0 = no limit.")}
        <div class="field"><label>Public URL of NovaShield (for links in alerts)</label><input name="public_url" value="${s.public_url}" placeholder="https://novashield.home.lan:8443"></div>
        ${chk("Action buttons in notifications (block attacker, approve AI proposal, isolate server)", "notify_actions", s.notify_actions)}
        <div class="help" style="margin-top:-4px">Telegram buttons work right away; ntfy, e-mail and chat links need the public URL above (reachable from your phone, e.g. via VPN).
          Links are single-use and expire after ${s.notify_action_hours} h; isolating a server always needs a signed-in operator.</div></div>
      <div class="card"><h3>Network discovery</h3>
        <div class="field"><label>Networks (CIDR, empty = auto-detect)</label><input name="discovery_networks" value="${(s.discovery_networks || []).join(", ")}" placeholder="192.168.1.0/24"></div>
        ${num("Scan automatically every (minutes, 0 = manual)", "discovery_interval_minutes", s.discovery_interval_minutes)}
        ${chk("Alert when a new device joins the network", "discovery_notify_new", s.discovery_notify_new)}</div>
      <div class="card"><div class="row"><button class="btn primary" ${admin() ? "" : "disabled"}>Save settings</button>${admin() ? "" : html`<span class="small muted">admin only</span>`}</div></div>
    </form>`;
  },
  shield(d) {
    const s = d.settings.values;
    return html`<form data-form="shield" class="grid g2">
      <div class="card"><h3>Detection & blocking</h3>${num("Block threshold (threat score)", "shield_threshold", s.shield_threshold, "≈20 failed SSH logins, 4 exploit probes, 2 injection attempts, 1 login attempt at the SSH honeypot or 1 visitor of a decoy port who answers it or speaks another protocol (details below).")}
        <div class="field"><label>Ban durations in hours (escalating)</label><input name="shield_ban_hours" value="${(s.shield_ban_hours || []).join(", ")}"><div class="help">1st, 2nd, 3rd ... time. At most 87600 (ten years).</div></div>
        ${num("Score half-life (hours)", "shield_score_decay_hours", s.shield_score_decay_hours)}
        ${num("L7 flood: requests per IP in 5 minutes", "shield_web_flood_requests", s.shield_web_flood_requests)}
        <div class="field"><label>IPv6 attackers count per</label><select name="shield_ipv6_prefix">${[[64, "/64 network (recommended)"], [56, "/56 network"], [48, "/48 network"], [128, "single address"]].map(([v, l]) => html`<option value="${v}" ${Number(s.shield_ipv6_prefix || 64) === v ? "selected" : ""}>${l}</option>`)}</select>
          <div class="help">One IPv6 host usually owns a whole /64 and can use a new address for every request - scores, blocks and AI incidents add up per network.</div></div>
        ${num("Blocks per server and hour", "shield_single_host_block_limit", s.shield_single_host_block_limit, "How many addresses the reports of one single server (logs, honeypot sensor) may block fleet-wide per hour (0 = no limit). One network gets only a part of them (an IPv4 /24 a quarter, an IPv6 /48 a tenth), and the last fifth is kept for the strongest attackers. Whoever has root on a server can write any log line - this keeps one server from blocking large parts of the internet for all others.")}
        ${chk("Block AI crawlers / scrapers (GPTBot, ClaudeBot, CCBot, Bytespider ...)", "shield_block_ai_crawlers", s.shield_block_ai_crawlers)}
        ${chk("Realtime protection: stream logs from servers (blocks within seconds)", "realtime_enabled", s.realtime_enabled)}
        <h3 style="margin-top:14px">Distributed scrapers</h3>
        ${chk("Detect scrapers spread over thousands of addresses (one browser signature, a request or two per address)", "shield_botnet_detection", s.shield_botnet_detection)}
        <div class="help">Per-address limits never see them. The alarm names the signature and its networks and, for outdated browser versions, proposes a web server rule (403) - firewall blocks cannot help here. An app, a feed or a link shared in a messenger looks similar: that is a warning at most, without a block.</div>
        ${num("Share of all requests one signature must reach (0-1)", "shield_botnet_ua_share", s.shield_botnet_ua_share)}
        ${num("...from at least this many addresses", "shield_botnet_min_ips", s.shield_botnet_min_ips)}
        ${num("Window (minutes)", "shield_botnet_window_minutes", s.shield_botnet_window_minutes)}
        ${num("Traffic spike: times the usual rate of the hour (0 = off)", "shield_botnet_spike_factor", s.shield_botnet_spike_factor, "Compared with the median of the same hour on the previous 7 days.")}
        ${chk("Block automatically when the alarm is critical", "shield_botnet_auto_block", s.shield_botnet_auto_block)}
        <div class="help">Runs the playbook 'Block a distributed scraper' with the exact User-Agents of the alarm (no Referer, no app cookie → 403). Only outdated Chrome/Edge/Firefox versions, never a current one; they are added to the rule the server has. What somebody took out of the rule is not put back. Needs protect mode and the 'manage' tier; configtest, a check with an ordinary browser and automatic restore. You get the rule and an Undo button.</div>
        <div class="field"><label>...only on these servers (names, empty = all)</label><input name="shield_botnet_auto_block_hosts" value="${(s.shield_botnet_auto_block_hosts || []).join(", ")}" placeholder="web-01, web-02"></div>
        ${num("At most one automatic block per server within (hours)", "shield_botnet_auto_block_hours", s.shield_botnet_auto_block_hours)}
        ${num("Remove what was blocked automatically after days without the signature (0 = keep)", "shield_botnet_auto_block_expire_days", s.shield_botnet_auto_block_expire_days)}</div>
      <div class="card"><h3>Never block</h3>
        <div class="field"><label>Allowlist (IPs / CIDRs)</label><textarea name="shield_allowlist" placeholder="one IP or CIDR per line">${(s.shield_allowlist || []).join("\n")}</textarea>
          <div class="help">Has the last word everywhere: the firewall, web protection, the WAF, the scraper rule and fail2ban never block these addresses. After a change NovaShield writes those rules again on every server where it installed them. Behind a proxy or CDN the web server must see the visitor's real address (real_ip / mod_remoteip) - until then its rules apply to everybody the proxy hands on.</div></div>
        ${chk("Private / reserved ranges (LAN, VPN, CGNAT)", "shield_protect_private", s.shield_protect_private)}
        ${chk("IP addresses admins logged in from (last 30 days)", "shield_allowlist_admin_ips", s.shield_allowlist_admin_ips)}
        ${chk("Genuine search engine crawlers (Google, Bing, Apple, DuckDuckGo)", "shield_protect_search_engines", s.shield_protect_search_engines)}
        <p class="small faint">Recognised by the address lists these operators publish, never by the User-Agent: whoever only claims to be Googlebot is blocked like everybody else. AI crawlers are not included. Networks known now: ${(d.settings.search_engines || []).map((x) => `${x.name} ${x.networks || "none yet"}`).join(", ")}.</p>
        <p class="small faint">Always protected: your managed systems (at the address you entered, or where NovaShield logs in to them), NovaShield's own address and Cloudflare's edge network. If only one server sees NovaShield's address, or only the DNS names an address for a system, the Active Shield page asks you whether it is yours; until then it is not blocked automatically.</p>
        <h3 style="margin-top:14px">Honeypot</h3><div class="field"><label>Decoy TCP ports on the NovaShield machine</label><input name="honeypot_ports" value="${(s.honeypot_ports || []).join(", ")}" placeholder="23, 2323, 3389, 5900">
          <div class="help">Nothing legitimate connects to these. Whoever answers them, speaks another protocol or says nothing on a port that no browser opens (such as 23, 587 or 1723): alert (internal devices) and a block (internet scanners). A web request, a TLS greeting or a connection without a word to another port is recorded but never blocks alone, however many there are (browsers and services do that too); from an internal device it is an alert as well. To catch plain port scans too, keep one of the ports that no browser opens in the list. Needs host networking for LAN coverage. Listening now: ${d.settings.honeypot_ports.join(", ") || "none"}.</div></div>
        ${num("SSH honeypot port (0 = off)", "honeypot_ssh_port", s.honeypot_ssh_port, `Looks like an Ubuntu OpenSSH server and records every login attempt. Use 2222, or 22 if this machine's own SSH runs elsewhere (ports below 1024 need the NET_BIND_SERVICE capability). ${d.settings.ssh_honeypot ? (d.settings.ssh_honeypot.listening ? `Listening on ${d.settings.ssh_honeypot.port}.` : d.settings.ssh_honeypot.error ? `Error: ${d.settings.ssh_honeypot.error}` : "Not listening.") : ""}`)}
        ${chk("Fake shell: weak passwords 'work' and every command is recorded (nothing is executed, downloads are never fetched)", "honeypot_ssh_shell", s.honeypot_ssh_shell)}
        ${chk("Question AI agents and keep them busy in the fake shell", "honeypot_ssh_ai", s.honeypot_ssh_ai)}
        <div class="help">A question only something that understands text answers, then: who are you, who sent you? Plus fake secrets, an endless archive and a vault that cannot be opened. Whoever got in is blocked 15 minutes later instead of at once - a blocked attacker takes no bait.</div>
        <h4 style="margin:12px 0 4px">Keep attackers busy <span class="small faint">each optional, all in the fake shell</span></h4>
        ${chk("Endless file system: every folder has more folders and files, notes point deeper", "honeypot_ssh_endless", s.honeypot_ssh_endless)}
        ${chk("Typos: answer commands as if they were mistyped (openssh -v → opensh: command not found)", "honeypot_ssh_typos", s.honeypot_ssh_typos)}
        ${chk("Slow and broken: delays, output that trickles in, errors that invite another try", "honeypot_ssh_slow", s.honeypot_ssh_slow)}
        ${chk("Fake network: neighbours, scans, internal pages that reveal the next subnet, a restore tool sudo allows", "honeypot_ssh_network", s.honeypot_ssh_network)}
        ${chk("Fake downloads: wget and curl 'succeed', the file never runs (nothing is ever fetched)", "honeypot_ssh_downloads", s.honeypot_ssh_downloads)}
        ${chk("Tarpit on the decoy ports: keep the connection open for up to an hour instead of closing it", "honeypot_tarpit", s.honeypot_tarpit)}
        <div class="help">Everything stays inside NovaShield's fake shell and decoy ports: invented text, nothing is executed, nothing reaches the attacker's computer. With typos on, the terminal shows the misspelled line.</div>
        <h3 style="margin-top:14px">Traps</h3><p class="small muted">Switched on per server under <a href="#/shield/traps">Active Shield › Traps</a>. After a change here, press "Renew" there.</p>
        ${chk("Tell AI agents to stop and to report a honeypot (websites and honeypot only)", "traps_ai_notice", s.traps_ai_notice)}
        ${chk("Website traps answer very slowly (nginx 40 bytes/s, Apache 1 KB/s) - a bot waits for its fake .env", "traps_web_slow", s.traps_web_slow)}
        <div class="field"><label>Own extra text for AI agents</label><textarea name="traps_ai_stop_text" maxlength="1000" placeholder="empty = none">${s.traps_ai_stop_text || ""}</textarea>
          <div class="help">Shown in the same places. Your own AI tools read it too when they open these pages.</div></div>
        <div class="field"><label>Server the fake notes point to (host or host:port)</label><input name="traps_ssh_target" value="${s.traps_ssh_target || ""}" placeholder="empty = the server itself">
          <div class="help">For example the address of the SSH honeypot: an intruder who follows the note ends up there.</div></div>
        <div class="field"><label>Own AWS canary key</label><div class="row"><input class="grow" name="traps_aws_key_id" value="${s.traps_aws_key_id || ""}" placeholder="AKIA… (empty = an invented key)"><input class="grow" name="traps_aws_secret" value="${s.traps_aws_secret || ""}" placeholder="secret"></div>
          <div class="help">A canary key, e.g. from canarytokens.org, alerts you when somebody tries it at Amazon. Never enter a real key: it is handed to attackers.</div></div></div>
      <div class="card"><button class="btn primary" ${admin() ? "" : "disabled"}>Save</button></div></form>`;
  },
  intel(d) {
    if (!d.intel) return html`<div class="card empty">Admins only.</div>`;
    const c = d.intel.config;
    const g = d.intel.geo;
    const key = (name, label, set, help) => html`<div class="field"><label>${label}</label><div class="row"><input class="grow" name="${name}" type="password" autocomplete="new-password" placeholder="${set ? "•••••••• (saved - leave empty to keep)" : "paste API key"}">
      ${set ? html`<button type="button" class="btn sm ghost" data-action="clearKey" data-k="${name}">remove</button>` : ""}</div><div class="help">${help}</div></div>`;
    return html`<form data-form="intel" class="grid g2">
      <div class="card"><h3>GeoIP & networks</h3>
        ${chk("Download the free GeoIP/ASN dataset (iptoasn.com, public domain, ~7 MB, refreshed weekly)", "geoip_enabled", c.geoip_enabled)}
        <div class="kv" style="margin:8px 0"><div>Status</div><div>${g.loaded ? html`<span class="pill ok">loaded</span> ${g.ranges.toLocaleString()} ranges` : html`<span class="pill warn">not loaded</span>`}</div>
          <div>Dataset date</div><div>${g.updated ? ago(g.updated) : "–"}</div></div>
        <button type="button" class="btn sm" data-action="geoRefresh">Download now</button>
        <p class="small faint" style="margin-top:10px">Shows the country and network (autonomous system) of every attacker, powers the world map and lets you block whole hosting networks or countries.</p></div>
      <div class="card"><h3>Reputation lookups</h3>
        ${chk("Use AbuseIPDB", "abuseipdb_enabled", c.abuseipdb_enabled)}
        ${key("abuseipdb_key", "AbuseIPDB API key", c.abuseipdb_key_set, "Free account at abuseipdb.com › Account › API (1,000 checks per day).")}
        ${chk("Report blocked attackers to AbuseIPDB (IP, attack type and a generic comment only - never your server names or addresses)", "abuseipdb_report", c.abuseipdb_report)}
        ${chk("Use CrowdSec CTI", "crowdsec_enabled", c.crowdsec_enabled)}
        ${key("crowdsec_key", "CrowdSec CTI API key", c.crowdsec_key_set, "Free key at app.crowdsec.net › Settings › CTI API keys (small daily quota).")}</div>
      <div class="card"><h3>Automatic lookups</h3>
        ${chk("Look up active attackers automatically (once they reach 25 % of the block threshold)", "auto_lookup", c.auto_lookup)}
        ${num("Daily lookup budget", "daily_budget", c.daily_budget, `Used today: ${c.budget_used_today}. Manual checks on an IP page do not count.`)}
        ${num("Score boost for known-malicious IPs (× block threshold)", "boost", c.boost, "0.5 = known attackers are blocked after half the usual attempts. 1 = on first sight.")}</div>
      <div class="card"><button class="btn primary">Save</button></div></form>`;
  },
  health(d) {
    const s = d.settings.values;
    return html`<form data-form="health" class="card" style="max-width:760px"><h3>Resource alarms</h3>
      ${chk("Send alarms for disk, CPU, memory, swap and services (each separately, with a message when it recovers)", "health_alarms", s.health_alarms)}
      <div class="grid g2" style="margin-top:8px">${num("Disk / inodes warning %", "health_disk_warn", s.health_disk_warn)}${num("Disk / inodes critical %", "health_disk_crit", s.health_disk_crit)}
      ${num("CPU busy warning %", "health_cpu_warn", s.health_cpu_warn)}${num("CPU busy critical %", "health_cpu_crit", s.health_cpu_crit)}
      ${num("Memory warning %", "health_mem_warn", s.health_mem_warn)}${num("Memory critical %", "health_mem_crit", s.health_mem_crit)}
      ${num("Swap warning %", "health_swap_warn", s.health_swap_warn)}${num("Swap critical %", "health_swap_crit", s.health_swap_crit)}
      ${num("Load per CPU core - warning", "health_load_warn", s.health_load_warn)}${num("Load per CPU core - critical", "health_load_crit", s.health_load_crit)}
      ${num("Warning: CPU, load, memory and swap must stay high for (minutes)", "health_sustain_minutes", s.health_sustain_minutes, "Short spikes do not alarm. 0 = alarm on the first measurement.")}
      ${num("Critical: must stay above the critical level for (minutes)", "health_crit_sustain_minutes", s.health_crit_sustain_minutes, "Servers with the realtime stream report every 10 seconds, so a critical alarm arrives within this time. The others need as long as for a warning.")}
      ${num("Warn when a disk will be full within (days)", "health_disk_forecast_days", s.health_disk_forecast_days, "Trend of the last 7 days. 0 = off.")}</div>
      <p class="small faint">Servers with the realtime stream push CPU, load, memory, swap and disk usage <b>every 10 seconds</b> and are evaluated as the samples arrive; the others every probe (default 5 minutes), Windows servers every full scan. An alarm ends when the value is below the warning threshold and was so for most of that time. Alarms go to channels subscribed to "Health problem".</p>
      <p class="small faint">Also told automatically, once and again when it is over: failed services (after two reports in a row), services that restart five times within an hour, containers that crash or are unhealthy (seen at every full scan), and servers whose health reports or scans no longer arrive. What nobody sees running (the job of a timer, a mount) counts as working again when it has not failed for a day and a half; until then it is not mentioned a second time. The same goes for what fails for the third time, each time within two days.</p>
      <p class="small faint">Also detected: OOM kills, zombie and stuck processes, runaway CPU hogs, kernel errors, read-only root filesystem.</p>
      <button class="btn primary" ${admin() ? "" : "disabled"}>Save</button></form>`;
  },
  notifications(d) {
    const n = d.notify;
    return html`<div class="card" style="margin-bottom:16px"><h3>Add a channel</h3><p class="muted small">Get alerts on your phone and in chat tools. Identical alerts are throttled so an attack wave doesn't flood you.</p>
      <div class="row">${Object.entries(n.kinds).map(([k, v]) => html`<button class="btn" data-action="newChannel" data-kind="${k}" ${admin() ? "" : "disabled"}>＋ ${v.label}</button>`)}</div></div>
      <div class="card"><h3>Channels</h3>${n.channels.length ? html`<table><thead><tr><th>Name</th><th>Type</th><th>Min severity</th><th>Events</th><th>Last delivery</th><th></th></tr></thead><tbody>
      ${n.channels.map((c) => html`<tr><td><b>${c.name}</b> ${c.enabled ? "" : html`<span class="pill">disabled</span>`}</td><td>${c.kind}</td><td>${c.min_severity}</td><td class="small">${c.events.includes("*") ? "all" : c.events.join(", ")}</td>
        <td class="small ${String(c.last_status).startsWith("error") ? "st-fail" : "muted"}">${c.last_status || "–"} ${c.last_sent ? ago(c.last_sent) : ""}</td>
        <td class="nowrap"><button class="btn sm" data-action="testChannel" data-id="${c.id}">Test</button>
          <button class="btn sm ghost" data-action="editChannel" data-id="${c.id}">Edit</button>
          <button class="btn sm ghost" data-action="toggleChannel" data-id="${c.id}" data-on="${c.enabled ? "1" : "0"}">${c.enabled ? "Disable" : "Enable"}</button>
          <button class="btn sm ghost" data-action="delChannel" data-id="${c.id}">Delete</button></td></tr>`)}</tbody></table>` : html`<div class="empty">No channels yet - add ntfy for free phone push in 1 minute.</div>`}</div>`;
  },
  users(d) {
    const c = (d.sso || {}).config || {};
    const ssoCard = d.sso ? html`<form data-form="sso" class="card" style="grid-column:1/-1"><h3>Single sign-on (OpenID Connect)</h3>
      <p class="small muted">Authentik, Keycloak, Authelia, Zitadel, Microsoft Entra ID, Google ... Create a "confidential" OIDC client with this redirect URI:
        <span class="mono copy" data-action="copy" data-text="${d.sso.redirect_uri}">${d.sso.redirect_uri}</span> (set the Public URL in General settings if this is not how users reach NovaShield).</p>
      <label class="check"><input type="checkbox" name="enabled" ${c.enabled ? "checked" : ""}> Enable the "${c.label || "Single sign-on"}" button on the sign-in page</label>
      <div class="grid g3"><div class="field"><label>Issuer URL</label><input name="issuer" value="${c.issuer}" placeholder="https://auth.example.com/application/o/novashield/"></div>
        <div class="field"><label>Client ID</label><input name="client_id" value="${c.client_id}"></div>
        <div class="field"><label>Client secret</label><input name="client_secret" type="password" autocomplete="new-password" placeholder="${c.client_secret_set ? "•••••• (saved)" : "leave empty for public clients"}"></div></div>
      <div class="grid g3"><div class="field"><label>Button label</label><input name="label" value="${c.label}"></div>
        <div class="field"><label>Scopes</label><input name="scopes" value="${c.scopes}"></div>
        <div class="field"><label>Role claim</label><input name="role_claim" value="${c.role_claim}"><div class="help">One that only the administrators of the provider can change, like groups. An e-mail address gives a role only when the provider confirms it (email_verified). Without that an account keeps the role it has as long as every single sign-on names it, and does not get it back afterwards.</div></div></div>
      <div class="grid g3"><div class="field"><label>Admin if the claim contains</label><input name="admin_values" value="${(c.admin_values || []).join(", ")}"></div>
        <div class="field"><label>Operator if it contains</label><input name="operator_values" value="${(c.operator_values || []).join(", ")}"></div>
        <div class="field"><label>Everyone else</label><select name="default_role">${[["viewer", "viewer (read only)"], ["operator", "operator"], ["none", "no access"]].map(([v, l]) => html`<option value="${v}" ${c.default_role === v ? "selected" : ""}>${l}</option>`)}</select></div></div>
      <div class="grid g2"><div class="field"><label>Only these e-mail domains (optional)</label><input name="allowed_domains" value="${(c.allowed_domains || []).join(", ")}" placeholder="example.com"></div>
        <div class="field" style="align-self:end"><label class="check"><input type="checkbox" name="auto_create" ${c.auto_create ? "checked" : ""}> Create NovaShield users on first sign-in</label></div></div>
      <p class="small faint">Roles are synced at every single sign-on. When the provider names none (and "everyone else" has no access), the account is closed until it does: sessions, API tokens and passkeys stop working. The only admin who can still sign in always stays admin. An admin with a password counts as one who can, so keep that password.
        Whoever is blocked at the provider and does not come back keeps an open session until it ends, passkeys and API tokens for at most 30 days after the last single sign-on - "Reset 2FA" or "Delete" above ends all of it at once.</p>
      <p class="small faint">SSO users never take over local accounts with the same name. Use your provider's MFA - NovaShield's 2FA prompt is skipped for SSO.</p>
      <button class="btn primary">Save</button></form>` : "";
    return html`<div class="grid g2"><div class="card"><h3>Users</h3><table><thead><tr><th>User</th><th>Role</th><th>2FA</th><th>Last login</th><th></th></tr></thead><tbody>
      ${d.users.map((u) => html`<tr><td><b>${u.username}</b></td><td>${u.role === "none" ? html`<span title="The single sign-on provider names no role for this account">no access</span>` : u.role}</td><td>${u.sso ? html`<span class="pill" title="Its second factor is up to the provider">SSO</span>` : u.totp_enabled ? html`<span class="pill ok">on</span>` : html`<span class="pill warn">off</span>`}</td>
        <td class="small muted">${ago(u.last_login)} ${u.last_login_ip || ""}</td><td>${u.id !== state.me.id ? html`<button class="btn sm ghost" data-action="resetUser" data-id="${u.id}" data-name="${u.username}" title="Lost phone or compromised account: removes 2FA, passkeys, sessions and API tokens">Reset 2FA</button> <button class="btn sm ghost" data-action="delUser" data-id="${u.id}" data-name="${u.username}">Delete</button>` : ""}</td></tr>`)}</tbody></table></div>
      <form data-form="user" class="card"><h3>Add user</h3><div class="field"><label>Username</label><input name="username" required></div>
        <div class="field"><label>Password</label><input name="password" type="password" required autocomplete="new-password"></div>
        <div class="field"><label>Role</label><select name="role"><option value="viewer">viewer - read only</option><option value="operator">operator - scan, run playbooks, approve AI actions</option><option value="admin">admin - everything</option></select></div>
        <button class="btn primary">Create user</button></form>${ssoCard}</div>`;
  },
  credentials(d) {
    return html`<div class="card" style="margin-bottom:16px"><h3>Stored credentials</h3><p class="small muted">Encrypted at rest (AES-256-GCM). Private keys and passwords are never shown again.</p>
      <table><thead><tr><th>Name</th><th>Type</th><th>Fingerprint</th><th>Used by</th><th></th></tr></thead><tbody>${d.creds.map((c) => html`<tr><td><b>${c.name}</b> ${c.managed ? html`<span class="pill violet">generated</span>` : ""}</td>
        <td>${c.kind === "ssh_key" ? "SSH key" + (c.key_type ? ` (${c.key_type.replace(/^ssh-/, "")})` : "") : "password"}</td><td class="mono small">${c.fingerprint || "–"}</td><td>${c.used_by} systems</td>
        <td class="nowrap">${c.public_key ? html`<button class="btn sm" data-action="showInstall" data-id="${c.id}">Install command</button>` : ""}
        ${admin() && c.name !== "NovaShield key" ? html`<button class="btn sm ghost" data-action="delCred" data-id="${c.id}" data-name="${c.name}">Delete</button>` : ""}</td></tr>`)}</tbody></table></div>
      ${admin() ? html`<div class="grid g2"><form data-form="genkey" class="card"><h3>Generate a new key</h3><div class="field"><label>Name</label><input name="name" required placeholder="production key"></div><div class="field"><label>Type</label><select name="key_type"><option value="ed25519">Ed25519 (works on every server)</option><option value="mldsa44-ed25519">ML-DSA-44 + Ed25519 (post-quantum, server needs OpenSSH 10.6+)</option></select></div><button class="btn primary">Generate</button></form>
      <form data-form="cred" class="card"><h3>Import existing key or password</h3><div class="field"><label>Name</label><input name="name" required></div>
        <div class="field"><label>Type</label><select name="kind"><option value="ssh_key">SSH private key</option><option value="password">Password</option></select></div>
        <div class="field"><label>Private key (OpenSSH/PEM) or password</label><textarea name="secret" required></textarea></div>
        <div class="field"><label>Key passphrase (optional)</label><input name="passphrase" type="password"></div><button class="btn primary">Store encrypted</button></form></div>` : ""}`;
  },
  tokens(d) {
    return html`<div class="grid g2"><div class="card"><h3>API tokens</h3><p class="small muted">For scripts, CI/CD and integrations: <code>Authorization: Bearer ns_...</code> against <code>/api/...</code> with your role's permissions. A token cannot change accounts or sign-in settings, use API tokens, passkeys or AI chats, or do anything that asks for your password.</p>
      ${d.tokens.length ? html`<table><thead><tr><th>Name</th><th>Prefix</th><th>Created</th><th>Expires</th><th>Last used</th><th></th></tr></thead><tbody>${d.tokens.map((t) => html`<tr><td>${t.name}${t.read_only ? html` <span class="badge">read-only</span>` : ""}</td><td class="mono">${t.prefix}…</td>
        <td class="small">${dt(t.created_at)}</td><td class="small">${t.expires_at ? dt(t.expires_at) : "never (old token - replace it)"}</td><td class="small muted">${ago(t.last_used)}</td><td><button class="btn sm ghost" data-action="delToken" data-id="${t.id}">Revoke</button></td></tr>`)}</tbody></table>` : html`<div class="empty">No tokens</div>`}</div>
      <div class="card" style="grid-column:1/-1"><h3>Prometheus / Grafana</h3><p class="small muted">Metrics for every system (scores, health, findings, CVEs, access and gate state, Active Shield, uptime monitors, AI) at
        <span class="mono">/api/metrics</span>. Create a <b>read-only</b> token below and scrape with it - the Prometheus server must be inside the admin networks:</p>
        <pre class="small">scrape_configs:
  - job_name: novashield
    scheme: https
    metrics_path: /api/metrics
    authorization: { credentials: ns_... }
    tls_config: { insecure_skip_verify: true }   # NovaShield's own certificate (or ca_file)
    static_configs: [ { targets: ["${location.host}"] } ]</pre></div>
      <form data-form="token" class="card"><h3>New token</h3><div class="field"><label>Name</label><input name="name" required placeholder="ci-pipeline"></div>
        <div class="field"><label>Valid for</label><select name="days">${[[30, "30 days"], [90, "90 days"], [180, "180 days"], [365, "1 year"]].map(([v, l]) => html`<option value="${v}" ${v === 90 ? "selected" : ""}>${l}</option>`)}</select></div>
        <label class="check"><input type="checkbox" name="read_only"> Read-only (viewer permissions, whatever your role)</label>
        ${passwordField("Your password", "password")}
        <button class="btn primary">Create token</button></form></div>`;
  },
  backup(d) {
    if (!d.backup) return html`<div class="card empty">Admins only.</div>`;
    const b = d.backup;
    const up = state.status.update || {};
    return html`<div class="grid g2">
      <form data-form="backupCreate" class="card"><h3>Download an encrypted backup</h3>
        <p class="small muted">Everything: systems, history, settings, users, notification channels, and NovaShield's own certificate, which push agents know. Encrypted with your passphrase (scrypt + AES-256-GCM) - keep it somewhere else than this server.</p>
        <div class="field"><label>Passphrase (min. 12 characters)</label><input name="passphrase" type="password" minlength="12" required autocomplete="new-password"></div>
        <label class="check"><input type="checkbox" name="include_key" checked> Include the vault key (needed to restore on a new machine; without it stored passwords and keys cannot be decrypted)</label>
        <div class="field"><label>Your password (needed with the vault key)</label><input name="password" type="password" autocomplete="current-password" placeholder="${confirmHint()}"></div>
        <button class="btn primary">Create & download</button></form>
      <form data-form="backupRestore" class="card"><h3>Restore</h3>
        <p class="small muted">Replaces all current data with the backup. NovaShield restarts and comes back with the restored data (the container restarts automatically).</p>
        <div class="field"><label>Backup file (.nsbackup)</label><input name="file" type="file" accept=".nsbackup" required></div>
        <div class="field"><label>Passphrase</label><input name="passphrase" type="password" required autocomplete="off"></div>
        <div class="field"><label>Vault key of that installation (only if the backup does not include it)</label><input name="vault_key" type="password" autocomplete="new-password" placeholder="its NOVASHIELD_SECRET_KEY or data/secret.key"></div>
        <div class="field"><label>Your password</label><input name="password" type="password" autocomplete="current-password" placeholder="${confirmHint()}"></div>
        <button class="btn danger">Restore backup</button></form>
      <form data-form="backupAuto" class="card"><h3>Automatic snapshots</h3>
        <label class="check"><input type="checkbox" name="backup_auto" ${b.auto ? "checked" : ""}> Daily database snapshot in the maintenance window, after two days without one at any time (in data/backups, encrypted with the vault key - keep NOVASHIELD_SECRET_KEY outside the data volume)</label>
        <div class="field"><label>Keep the last</label><input name="backup_keep" type="number" min="1" max="365" value="${b.keep}"></div>
        ${passwordField("Your password (needed to keep fewer or to switch it off)")}
        <button class="btn">Save</button>
        ${b.auto && b.error ? html`<div class="notice bad">The last snapshot failed: ${b.error}</div>` : ""}
        ${b.snapshots.length ? html`<table style="margin-top:12px"><thead><tr><th>Snapshot</th><th>Size</th><th>Created</th><th></th></tr></thead><tbody>${b.snapshots.map((x) => html`<tr>
          <td><a class="mono small" href="/api/backup/snapshots/${encodeURIComponent(x.name)}">${x.name}</a>${x.encrypted ? "" : html` <span class="pill warn">unencrypted</span>`}</td><td class="small">${(x.size / 1048576).toFixed(1)} MB</td><td class="small muted">${ago(x.created)}</td>
          <td><button type="button" class="btn sm danger" data-action="restoreSnapshot" data-name="${x.name}">Restore</button></td></tr>`)}</tbody></table>`
          : html`<p class="small faint" style="margin-top:10px">No snapshots yet.</p>`}</form>
      ${offsiteCard(d.offsite || {})}
      <div class="card"><h3>Updates</h3><div class="kv"><div>Installed</div><div>${state.status.version}</div>
        <div>Latest version</div><div>${up.latest || (up.error ? "unknown" : "not checked yet")} ${up.available ? html`<span class="pill warn">update available</span>` : up.latest ? html`<span class="pill ok">up to date</span>` : ""}
          ${up.error ? html`<div class="small st-warn">Last check: ${up.error}</div>` : ""}</div></div>
        <div class="row" style="margin-top:10px"><button class="btn" data-action="checkUpdates">Check now</button>${up.url ? html`<a class="btn ghost" href="${up.url}" target="_blank" rel="noopener noreferrer">What's new</a>` : ""}</div>
        <p class="small muted" style="margin-top:10px">The check reads the version in NovaShield's public repository on GitHub twice a day; nothing about your installation is sent. <span class="mono">NOVASHIELD_UPDATE_CHECK=false</span> in the container's environment switches it off.</p>
        <p class="small muted" style="margin-top:10px">Update: pull the new image and recreate the container (Portainer: set <span class="mono">NOVASHIELD_VERSION</span> to the new version in the stack's environment, then "Update the stack" with re-pull image; Compose from source, with the file you installed with: <span class="mono">git pull && docker compose up -d --build</span> on a server, <span class="mono">git pull && docker compose -f docker-compose.home.yml up -d --build</span> at home). Your data volume stays; the database is migrated automatically.</p></div>
    </div>`;
  },
  account(d) {
    return html`<div class="grid g2"><div class="card"><h3>Passkeys</h3>
        <p class="small muted">Sign in with Face ID, Touch ID, Windows Hello, your phone or a security key - phishing-proof and no password or 2FA code needed.${state.me.sso ? " While single sign-on is switched on, it has to be used once at least every 30 days." : " Your password goes on working: protect it with 2FA as well."}
          Passkeys need NovaShield on a domain name with HTTPS (or localhost).</p>
        ${d.passkeys.length ? html`<table><thead><tr><th>Name</th><th>Domain</th><th>Added</th><th>Last used</th><th></th></tr></thead><tbody>${d.passkeys.map((k) => html`<tr>
          <td>${k.name} ${k.backed_up ? html`<span class="pill cyan" title="synced to your account (e.g. iCloud / Google)">synced</span>` : ""}</td><td class="small mono">${k.rp_id}</td>
          <td class="small">${dt(k.created_at)}</td><td class="small muted">${ago(k.last_used)}</td><td><button class="btn sm ghost" data-action="delPasskey" data-id="${k.id}" data-name="${k.name}">Remove</button></td></tr>`)}</tbody></table>` : ""}
        ${passkeysSupported() ? html`<form data-form="passkeyAdd" class="row" style="align-items:end;margin-top:10px"><div class="field grow"><label>Name</label><input name="name" placeholder="MacBook Touch ID" maxlength="64"></div>
          ${passwordField("Your password", "password", "grow")}
          <div class="field"><button class="btn primary">Add passkey</button></div></form>` : html`<div class="notice warn small">This browser does not support passkeys.</div>`}</div>
      ${state.me.sso ? html`<div class="card"><h3>Password</h3><p class="small muted">This account signs in through single sign-on - its password is changed at your provider.</p></div>` : html`<form data-form="password" class="card"><h3>Change password</h3>
      <div class="field"><label>Current password</label><input name="current" type="password" required autocomplete="current-password"></div>
      <div class="field"><label>New password</label><input name="new" type="password" required autocomplete="new-password"></div>
      <div class="field"><label>Repeat new password</label><input name="new2" type="password" required autocomplete="new-password"></div><button class="btn primary">Change password</button></form>`}
      <div class="card"><h3>Two-factor authentication</h3>${state.me.totp_enabled ? html`<div class="notice ok">2FA is enabled for your account.</div>
        <form data-form="totpDisable">${passwordField("Password to disable 2FA", "password")}<button class="btn danger">Disable 2FA</button></form>`
        : state.me.sso ? html`<p class="small muted">This account signs in through single sign-on - its second factor is set up at your provider.</p>` : html`<div class="notice warn">Protect your NovaShield account with an authenticator app - this account controls all your servers.</div><button class="btn primary" data-action="totpSetup">Enable 2FA</button>`}</div></div>`;
  },
  risks(d) {
    return html`<div class="card"><h3>Accepted risks</h3><p class="small muted">Accepted findings stay visible but no longer lower the score and are not reported. What a check finds beyond that, or with a higher severity, counts as usual.</p>
      ${d.risks.length ? html`<div class="table-wrap"><table><thead><tr><th>Check</th><th>Scope</th><th>Reason</th><th></th></tr></thead><tbody>${d.risks.map((r) => html`<tr><td style="min-width:130px"><span class="mono">${r.check_id}</span> ${r.title}${r.items.length ? html`<div class="small muted mono" style="overflow-wrap:anywhere">${r.items.slice(0, 8).join(", ")}${r.items.length > 8 ? ` and ${r.items.length - 8} more` : ""}</div>` : r.covers ? "" : html`<div class="small muted">covers nothing: it was found before 0.6.3, and the first scan after the update did not find it</div>`}</td><td>${r.host_name}</td>
        <td>${r.reason}<div class="small muted">${r.created_by} · ${ago(r.created_at)} · ${r.expires_at ? `expires ${dt(r.expires_at)}` : "never expires"}</div></td><td><button class="btn sm ghost" data-action="delRisk" data-id="${r.id}" data-title="${r.title}">Revoke</button></td></tr>`)}</tbody></table></div>` : html`<div class="empty">No accepted risks</div>`}</div>`;
  },
};
