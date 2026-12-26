// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
// NovaShield single-page app: routing, layout, auth and event delegation.
import { html, raw, api, get, post, applyBars, toast, toastErr, closeModal, formData, passkeysSupported, passkeyGet } from "./lib.js";
import dashboard from "./pages/dashboard.js";
import hosts from "./pages/hosts.js";
import host from "./pages/host.js";
import shieldPage from "./pages/shield.js";
import aiPage from "./pages/ai.js";
import discovery from "./pages/discovery.js";
import jobs from "./pages/jobs.js";
import settings from "./pages/settings.js";
import audit from "./pages/audit.js";
import monitorsPage from "./pages/monitors.js";
import reportPage from "./pages/report.js";
import fleetPage from "./pages/fleet.js";

export const state = { me: null, status: null, page: null, params: [], data: null, timer: null, badges: {} };

const ROUTES = {
  "": dashboard, dashboard, hosts, host, shield: shieldPage, ai: aiPage, discovery, jobs, settings, audit,
  monitors: monitorsPage, report: reportPage, fleet: fleetPage,
};
const NAV = [
  ["dashboard", "◈", "Dashboard"], ["hosts", "▣", "Systems"], ["fleet", "▦", "Fleet state"], ["shield", "⛨", "Active Shield"], ["monitors", "◷", "Uptime"],
  ["ai", "✦", "AI Autopilot"], ["discovery", "◎", "Discovery"], ["jobs", "▶", "Jobs"], ["report", "▤", "Report"],
  ["settings", "⚙", "Settings"], ["audit", "☰", "Audit log"],
];

function parseHash() {
  const h = (location.hash || "#/").replace(/^#\/?/, "");
  const parts = h.split("/").filter(Boolean).map(decodeURIComponent);
  let key = parts[0] || "";
  if (key === "hosts" && parts[1]) return { page: ROUTES.host, key: "hosts", params: parts.slice(1) };
  return { page: ROUTES[key] || dashboard, key: key || "dashboard", params: parts.slice(1) };
}

const root = () => document.getElementById("app");

// ------------------------------------------------------------------ auth screens
function authShell(inner) {
  return html`<div class="auth-wrap"><div class="auth card glow">
    <div class="logo"><img src="/assets/logo.svg" alt=""><div class="name">NovaShield</div>
    <div class="muted small">Security command center</div></div>${inner}
    <div class="legal" style="text-align:center;margin-top:14px">${state.status ? html`<a href="${state.status.source_url}" target="_blank" rel="noopener noreferrer">Source code</a> · AGPL-3.0
      · <a href="${state.status.support_url}" target="_blank" rel="noopener noreferrer">♥ Support NovaShield</a>` : ""}</div></div></div>`;
}

function showSetup() {
  root().innerHTML = authShell(html`
    <div class="notice">First start: create the administrator account. The one-time <b>setup token</b> is in the file
    <code>setup-token.txt</code> of NovaShield's data folder: <code>docker exec novashield cat /data/setup-token.txt</code></div>
    <form data-form="setup">
      <div class="field"><label>Setup token</label><input name="token" required autocomplete="off"></div>
      <div class="field"><label>Admin username</label><input name="username" value="admin" required></div>
      <div class="field"><label>Password</label><input name="password" type="password" required autocomplete="new-password">
        <div class="help">At least 12 characters with 3 character classes (or 20+ characters).</div></div>
      <button class="btn primary" style="width:100%;justify-content:center">Create admin & sign in</button>
    </form>`).s;
}

// fixed messages only: the URL can be crafted by anyone, the login page must not show their text
const SSO_ERRORS = {
  start: "the identity provider could not be reached - try again or ask an admin to check the SSO settings.",
  provider: "the identity provider refused the sign-in.",
  verify: "the answer of the identity provider could not be verified - try again.",
  no_role: "your account has no NovaShield role - ask an admin.",
  not_linked: "no NovaShield account is linked to you - ask an admin.",
};
function ssoError() {
  const code = new URLSearchParams(location.search).get("sso_error");
  if (!code || !(state.status && state.status.sso && state.status.sso.enabled)) return "";
  return SSO_ERRORS[code] || "please try again.";
}

function showLogin(needTotp = false, prefill = {}) {
  root().innerHTML = authShell(html`
    <form data-form="login">
      <div class="field"><label>Username</label><input name="username" value="${prefill.username || ""}" required autocomplete="username"></div>
      <div class="field"><label>Password</label><input name="password" type="password" value="${prefill.password || ""}" required autocomplete="current-password"></div>
      ${needTotp ? html`<div class="field"><label>2FA code</label><input name="totp" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required autofocus></div>` : ""}
      <button class="btn primary" style="width:100%;justify-content:center">Sign in</button>
    </form>
    ${needTotp ? "" : html`<div class="login-alt">
      ${passkeysSupported() ? html`<button type="button" class="btn" data-action="passkeyLogin">🔑 Sign in with a passkey</button>` : ""}
      ${state.status && state.status.sso && state.status.sso.enabled ? html`<a class="btn" href="/api/auth/oidc/start">⇥ ${state.status.sso.label}</a>` : ""}</div>`}
    ${ssoError() ? html`<div class="notice bad small" style="margin-top:12px">Single sign-on failed: ${ssoError()}</div>` : ""}`).s;
  const f = root().querySelector(needTotp ? "input[name=totp]" : "input[name=username]");
  if (f) f.focus();
}

async function afterLogin() {
  const next = new URLSearchParams(location.search).get("next") || "";
  if (/^\/act\/[A-Za-z0-9_-]+$/.test(next)) { location.href = next; return; }  // back to the action link
  if (location.search) history.replaceState(null, "", "/" + location.hash);
  await boot();
}

const authForms = {
  async setup(form) {
    const d = formData(form);
    await post("/setup", d);
    await boot();
  },
  async login(form) {
    const d = formData(form);
    try {
      await api("/auth/login", { method: "POST", body: d, allow401: true });
      await afterLogin();
    } catch (e) {
      if (e.status === 401 && e.message === "totp_required") return showLogin(true, d);
      throw e;
    }
  },
};

// ------------------------------------------------------------------ layout
function layout() {
  const cur = parseHash().key;
  const b = state.badges;
  return html`<div class="shell">
    <aside class="sidebar">
      <a class="brand" href="#/"><img src="/assets/logo.svg" alt=""><div><div class="name">NovaShield</div><div class="tag">Security command center</div></div></a>
      <nav class="nav">${NAV.map(([k, ico, label]) => html`<a href="#/${k}" class="${cur === k || (cur === "dashboard" && k === "dashboard") ? "active" : ""}">
        <span class="ico">${ico}</span>${label}${b[k] ? html`<span class="count">${b[k]}</span>` : ""}</a>`)}</nav>
      <div class="spacer"></div>
      <div class="me"><span>${state.me.username} · ${state.me.role}</span><button class="btn ghost sm" data-action="logout">Sign out</button></div>
      <div class="legal">NovaShield ${state.status.version} · <a href="${state.status.source_url}" target="_blank" rel="noopener noreferrer">Source code</a> · AGPL-3.0
        <a class="support-link" href="${state.status.support_url}" target="_blank" rel="noopener noreferrer" title="NovaShield is free and open source - support its development on Ko-fi">♥ Support the project</a></div>
    </aside>
    <main class="main">${state.status.demo ? html`<div class="notice warn">Demo mode - sample data. Scans, playbooks and SSH connections are disabled.</div>` : ""}
      ${state.me.role === "admin" && state.status.admin_networks_set === false && !localStorage.getItem("ns-nets-ok") ? html`<div class="notice warn row no-print" style="justify-content:space-between">
        <span>NovaShield accepts sign-ins from any network. It holds access to all your systems - limit it to your LAN / VPN.</span>
        <span class="row"><a class="btn sm" href="#/settings/security">Admin networks</a><button class="btn sm ghost" data-action="netsOk">Only reachable via VPN anyway</button></span></div>` : ""}
      ${state.status.update && state.status.update.available && state.me.role === "admin" ? html`<div class="notice row no-print" style="justify-content:space-between">
        <span>✦ <b>NovaShield ${state.status.update.latest}</b> is available (you run ${state.status.version}).</span>
        <span class="row">${state.status.update.url ? html`<a class="btn sm ghost" href="${state.status.update.url}" target="_blank" rel="noopener noreferrer">What's new</a>` : ""}
          <a class="btn sm" href="#/settings/backup">How to update</a></span></div>` : ""}
      <div id="main"><div class="empty"><span class="spinner"></span></div></div></main>
  </div>`;
}

async function refreshBadges() {
  try {
    const [acts, dash] = await Promise.all([get("/ai/actions?status=pending").catch(() => []), get("/dashboard")]);
    state.badges = { ai: acts.length || 0, discovery: dash.new_devices || 0 };
  } catch { /* ignore */ }
}

let turn = 0, opening = false, drawn = "";  // opening: the page that was called up is not on the screen yet; drawn: its forms as they were filled
const entered = (main) => JSON.stringify([...main.querySelectorAll("form")].map(formData));
const boxes = (main) => [...main.querySelectorAll(".card, .table-wrap, [data-keep-scroll]")];

// Nobody would lose what is typed, chosen or shown in a dialog when the page is drawn again
function untouched(main) {
  const el = document.activeElement;
  const typing = el && ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName) && main.contains(el);
  return !document.querySelector(".modal-bg") && !typing && !document.hidden && entered(main) === drawn;
}

function draw(main, page, data, params) {
  const scroll = opening ? [] : boxes(main).map((e) => [e.scrollLeft, e.scrollTop]);
  const unfolded = opening ? [] : [...main.querySelectorAll("details[data-key][open]")].map((e) => e.dataset.key);
  state.data = data;
  main.innerHTML = page.view(data, params, state).s;
  applyBars(main);
  if (page.mount) page.mount(main, data, params, state);
  main.querySelectorAll("details[data-key]").forEach((e) => { e.open = unfolded.includes(e.dataset.key); });
  boxes(main).forEach((e, i) => { if (scroll[i]) [e.scrollLeft, e.scrollTop] = scroll[i]; });
  document.title = `${page.title ? (typeof page.title === "function" ? page.title(data) : page.title) + " · " : ""}NovaShield`;
  drawn = entered(main);
}

// silent: the page is there already; timed: nobody asked for it, it is only drawn while that disturbs nobody
export async function renderPage(silent = false, timed = false) {
  const { page, key, params } = parseHash();
  const main = document.getElementById("main");
  clearInterval(state.timer);
  if (!main) return;
  const mine = ++turn;  // an answer that comes after the next call belongs to a page nobody looks at any more
  if (!silent) {
    opening = true; state.page = page; state.params = params;
    document.querySelectorAll(".nav a").forEach((a) => a.classList.toggle("active", a.getAttribute("href") === `#/${key}` || (key === "dashboard" && a.getAttribute("href") === "#/dashboard")));
  }
  try {
    const data = await page.load(params, state);
    if (mine !== turn) return;
    if (!timed || opening || untouched(main)) draw(main, page, data, params);
  } catch (e) {
    if (mine !== turn || e.status === 401) return;
    if (opening) { main.innerHTML = html`<div class="card"><h2>Could not load this page</h2><p class="muted">${e.message}</p></div>`.s; drawn = entered(main); }
  }
  opening = false;
  const every = typeof page.refresh === "function" ? page.refresh(state.data) : page.refresh;
  if (every) state.timer = setInterval(() => { if (untouched(main)) renderPage(true, true); }, every);
}
export const reload = () => renderPage(true);

// Go to a page and show something there: a change of page closes the dialogs that are open.
export function goAndShow(hash, show) {
  if (location.hash === hash) return show();
  window.addEventListener("hashchange", show, { once: true });
  location.hash = hash;
}

async function boot() {
  try {
    state.status = await get("/status");
  } catch (e) {
    root().innerHTML = html`<div class="auth-wrap"><div class="card">NovaShield API unreachable: ${e.message}</div></div>`.s;
    return;
  }
  if (state.status.setup_required) return showSetup();
  try {
    state.me = await api("/auth/me", { allow401: true });
  } catch {
    return showLogin();
  }
  await refreshBadges();
  root().innerHTML = layout().s;
  await renderPage();
  if ("serviceWorker" in navigator && window.isSecureContext) navigator.serviceWorker.register("/sw.js").catch(() => {});
}

// ------------------------------------------------------------------ events
document.addEventListener("click", async (ev) => {
  const el = ev.target.closest("[data-action]");
  if (!el) return;
  const ctrl = ev.target.closest("input, select, textarea, label");
  if (ctrl && el.contains(ctrl) && ctrl !== el) return; // clicking a checkbox inside a clickable row
  const name = el.dataset.action;
  ev.preventDefault();
  const page = state.page;
  const handler = (page && page.actions && page.actions[name]) || globalActions[name];
  if (!handler) return;
  const wasDisabled = el.disabled;
  if (el.tagName === "BUTTON") el.disabled = true;
  try { await handler(el, ev, state); } catch (e) { toastErr(e); } finally { if (el.tagName === "BUTTON") el.disabled = wasDisabled; }
});

document.addEventListener("submit", async (ev) => {
  const form = ev.target.closest("form[data-form]");
  if (!form) return;
  ev.preventDefault();
  const name = form.dataset.form;
  const handler = authForms[name] || (state.page && state.page.forms && state.page.forms[name]) || globalForms[name];
  if (!handler) return;
  const btn = form.querySelector("button[type=submit], button:not([type])");
  if (btn) btn.disabled = true;
  try { await handler(form, state); } catch (e) { toastErr(e); } finally { if (btn) btn.disabled = false; }
});

document.addEventListener("change", (ev) => {
  const el = ev.target.closest("[data-change]");
  if (!el) return;
  const page = state.page;
  const handler = page && page.changes && page.changes[el.dataset.change];
  if (handler) Promise.resolve(handler(el, ev, state)).catch(toastErr);
});

export const globalActions = {
  async logout() { await post("/auth/logout"); state.me = null; showLogin(); },
  netsOk() { localStorage.setItem("ns-nets-ok", "1"); root().innerHTML = layout().s; renderPage(); },
  async passkeyLogin() {
    const begin = await post("/auth/passkey/login/begin");
    let credential;
    try { credential = await passkeyGet(begin.publicKey); } catch (e) { throw new Error(e.name === "NotAllowedError" ? "Passkey sign-in was cancelled" : e.message); }
    await post("/auth/passkey/login/finish", { challenge_id: begin.challenge_id, credential });
    await afterLogin();
  },
  close() { closeModal(); },
  go(el) { location.hash = el.dataset.href; },
};
export const globalForms = {};

window.addEventListener("hashchange", () => { closeModal(); if (state.me) renderPage(); });
window.addEventListener("ns:unauthorized", () => { if (state.me) { state.me = null; toast("Session expired - please sign in again", "err"); showLogin(); } });
setInterval(() => { if (state.me) refreshBadges().then(() => {
  document.querySelectorAll(".nav a").forEach((a) => {
    const k = a.getAttribute("href").slice(2);
    let c = a.querySelector(".count");
    const n = state.badges[k];
    if (n && !c) { c = document.createElement("span"); c.className = "count"; a.appendChild(c); }
    if (c) { if (n) c.textContent = n; else c.remove(); }
  });
}); }, 30000);

boot();
export { raw };
