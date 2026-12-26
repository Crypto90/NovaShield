// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
// NovaShield UI core: escaping templates, API client, formatting, charts, modals, toasts.
// No third-party code: every value is escaped unless explicitly wrapped with raw().

export class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
export const raw = (s) => new Raw(String(s));
const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ESC[c]);

function render(v) {
  if (v === null || v === undefined || v === false) return "";
  if (v instanceof Raw) return v.s;
  if (Array.isArray(v)) return v.map(render).join("");
  return esc(String(v));
}
export function html(strings, ...vals) {
  let out = strings[0];
  for (let i = 0; i < vals.length; i++) out += render(vals[i]) + strings[i + 1];
  return new Raw(out);
}

// ------------------------------------------------------------------ API
export class ApiError extends Error {
  constructor(status, detail) { super(detail); this.status = status; }
}
export async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: { "X-NovaShield": "1" }, credentials: "same-origin" };
  if (opts.body !== undefined) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(opts.body); }
  const r = await fetch("/api" + path, init);
  let data = null;
  const text = await r.text();
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!r.ok) {
    let detail = data && data.detail !== undefined ? data.detail : r.statusText;
    if (Array.isArray(detail)) detail = detail.map((d) => `${(d.loc || []).slice(1).join(".")}: ${d.msg}`).join("; ");
    if (r.status === 401 && !opts.allow401) window.dispatchEvent(new CustomEvent("ns:unauthorized"));
    throw new ApiError(r.status, String(detail));
  }
  return data;
}
export const get = (p) => api(p);
export const post = (p, body = {}) => api(p, { method: "POST", body });
export const put = (p, body = {}) => api(p, { method: "PUT", body });
export const patch = (p, body = {}) => api(p, { method: "PATCH", body });
export const del = (p, body) => api(p, { method: "DELETE", body });

// ------------------------------------------------------------------ formatting
export function ago(iso) {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 0) return "in " + dur(-s);
  if (s < 45) return "just now";
  return dur(s) + " ago";
}
export function dur(s) {
  s = Math.abs(s);
  if (s < 90) return Math.round(s) + "s";
  if (s < 5400) return Math.round(s / 60) + "m";
  if (s < 129600) return Math.round(s / 3600) + "h";
  return Math.round(s / 86400) + "d";
}
export const dt = (iso) => (iso ? new Date(iso).toLocaleString() : "—");
export const num = (n) => (n === null || n === undefined ? "—" : Number(n).toLocaleString());
export const pct = (n) => (n === null || n === undefined ? "—" : `${Math.round(n)}%`);
export function bytesMB(mb) { return mb >= 1024 ? (mb / 1024).toFixed(1) + " GB" : mb + " MB"; }

export function gradeClass(g) { return !g ? "g-none" : g === "A+" ? "g-Ap" : "g-" + g; }
export const gradeBadge = (g, size = "") => html`<span class="grade ${size} ${gradeClass(g)}">${g || "–"}</span>`;
export const sevBadge = (s) => html`<span class="badge sev-${s || "info"}">${s || "info"}</span>`;
export const statusIcon = (s) => {
  const m = { pass: "✓", fail: "✕", warn: "!", info: "i", na: "–" };
  return html`<span class="icon-status st-${s}" title="${s}">${m[s] || "?"}</span>`;
};
export function healthPill(h) {
  if (!h) return html`<span class="pill">no data</span>`;
  const cls = h === "healthy" ? "ok" : h === "degraded" ? "warn" : "bad";
  return html`<span class="pill ${cls}">${h}</span>`;
}
export function statusDot(s) { return html`<span class="dot ${s || "unknown"}" title="${s || "unknown"}"></span>`; }
export function scoreBar(v) {
  if (v === null || v === undefined) return html`<div class="bar"><span></span></div>`;
  const cls = v >= 80 ? "" : v >= 60 ? "warn" : "bad";
  return html`<div class="bar ${cls}"><span data-w="${v}"></span></div>`;
}
// widths are applied via CSSOM after render (CSP friendly)
export function applyBars(root) {
  root.querySelectorAll("[data-w]").forEach((el) => { el.style.width = Math.max(0, Math.min(100, Number(el.dataset.w))) + "%"; });
}

// ------------------------------------------------------------------ charts (SVG)
export function gauge(score, grade, label = "Security score") {
  const r = 54, c = 2 * Math.PI * r, v = score === null || score === undefined ? 0 : score;
  const off = c * (1 - v / 100);
  const color = v >= 90 ? "#2ee59d" : v >= 70 ? "#22d3ee" : v >= 50 ? "#ffc53d" : "#ff4d6d";
  return html`<svg class="ring" viewBox="0 0 140 140" width="140" height="140" role="img" aria-label="${label} ${v}">
    <defs><linearGradient id="gg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#a78bfa"/><stop offset="1" stop-color="${color}"/></linearGradient></defs>
    <circle cx="70" cy="70" r="${r}" fill="none" stroke="rgba(143,151,189,.15)" stroke-width="11"/>
    <circle cx="70" cy="70" r="${r}" fill="none" stroke="url(#gg)" stroke-width="11" stroke-linecap="round"
      stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}" transform="rotate(-90 70 70)"/>
    <text x="70" y="70" text-anchor="middle" font-size="34" fill="#fff">${score === null || score === undefined ? "–" : score}</text>
    <text x="70" y="94" text-anchor="middle" font-size="13" fill="#8f97bd">${grade ? "grade " + grade : label}</text>
  </svg>`;
}

export function barChart(values, { height = 120, color = "#7c5cff", labels = [] } = {}) {
  const w = 600, h = height, pad = 18, n = Math.max(values.length, 1);
  const max = Math.max(1, ...values);
  const bw = (w - pad) / n;
  const bars = values.map((v, i) => {
    const bh = (v / max) * (h - pad - 6);
    return `<rect x="${(pad + i * bw + 1).toFixed(1)}" y="${(h - pad - bh).toFixed(1)}" width="${Math.max(1, bw - 3).toFixed(1)}" height="${bh.toFixed(1)}" rx="2" fill="${color}" opacity="${v ? 0.9 : 0.2}"><title>${esc(labels[i] || "")}: ${v}</title></rect>`;
  }).join("");
  const axis = labels.length ? labels.map((l, i) => (i % Math.ceil(n / 6) === 0 ? `<text x="${(pad + i * bw).toFixed(1)}" y="${h - 4}">${esc(l)}</text>` : "")).join("") : "";
  return raw(`<svg class="chart" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><text x="0" y="10">${max}</text>${bars}${axis}</svg>`);
}

export function lineChart(series, { height = 160, max = 100, unit = "%" } = {}) {
  // series: [{name, color, points: [[t(ms), value], ...]}]
  const w = 640, h = height, pl = 30, pb = 18, pt = 8;
  const all = series.flatMap((s) => s.points.map((p) => p[0]));
  if (!all.length) return html`<div class="empty">No data yet</div>`;
  const t0 = Math.min(...all), t1 = Math.max(...all, t0 + 1);
  const vmax = max || Math.max(1, ...series.flatMap((s) => s.points.map((p) => p[1] || 0)));
  const x = (t) => pl + ((t - t0) / (t1 - t0)) * (w - pl - 6);
  const y = (v) => pt + (1 - Math.min(v, vmax) / vmax) * (h - pt - pb);
  let grid = "";
  for (const g of [0, 0.5, 1]) grid += `<line x1="${pl}" x2="${w}" y1="${y(vmax * g)}" y2="${y(vmax * g)}" stroke="rgba(143,151,189,.12)"/><text x="0" y="${y(vmax * g) + 3}">${Math.round(vmax * g)}${unit}</text>`;
  const lines = series.map((s) => {
    const pts = s.points.filter((p) => p[1] !== null && p[1] !== undefined);
    if (!pts.length) return "";
    const d = pts.map((p, i) => `${i ? "L" : "M"}${x(p[0]).toFixed(1)},${y(p[1]).toFixed(1)}`).join("");
    return `<path d="${d}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linejoin="round"/>`;
  }).join("");
  const tl = `<text x="${pl}" y="${h - 3}">${esc(new Date(t0).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }))}</text><text x="${w - 40}" y="${h - 3}">${esc(new Date(t1).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }))}</text>`;
  const legend = series.map((s) => `<span><i style="background:${s.color}"></i>${esc(s.name)}</span>`).join("");
  return raw(`<svg class="chart" viewBox="0 0 ${w} ${h}">${grid}${lines}${tl}</svg><div class="legend">${legend}</div>`);
}

// ------------------------------------------------------------------ UI helpers
export function toast(msg, kind = "") {
  let wrap = document.querySelector(".toast-wrap");
  if (!wrap) { wrap = document.createElement("div"); wrap.className = "toast-wrap"; document.body.appendChild(wrap); }
  const el = document.createElement("div");
  el.className = "toast " + kind;
  el.textContent = msg;
  wrap.appendChild(el);
  setTimeout(() => el.remove(), kind === "err" ? 8000 : 4000);
}
export const toastErr = (e) => toast(e && e.message ? e.message : String(e), "err");

let modalCleanup = null;
export function modal(content, { wide = false, onMount } = {}) {
  closeModal();
  const bg = document.createElement("div");
  bg.className = "modal-bg";
  bg.innerHTML = `<div class="modal ${wide ? "wide" : ""}" role="dialog" aria-modal="true">${render(content)}</div>`;
  bg.addEventListener("mousedown", (e) => { if (e.target === bg) closeModal(); });
  const onKey = (e) => { if (e.key === "Escape") closeModal(); };
  document.addEventListener("keydown", onKey);
  document.body.appendChild(bg);
  modalCleanup = () => { document.removeEventListener("keydown", onKey); bg.remove(); };
  const m = bg.querySelector(".modal");
  applyBars(m);
  if (onMount) onMount(m);
  const first = m.querySelector("input:not([type=hidden],[hidden]),select,textarea");
  if (first) first.focus();
  return m;
}
export function closeModal() { if (modalCleanup) { modalCleanup(); modalCleanup = null; } }

export async function confirmDialog(title, text, { danger = false, ok = "Confirm" } = {}) {
  return new Promise((resolve) => {
    const m = modal(html`<h2>${title}</h2><p class="muted">${text}</p>
      <div class="foot"><button class="btn" data-c="no">Cancel</button><button class="btn ${danger ? "danger" : "primary"}" data-c="yes">${ok}</button></div>`);
    m.querySelector('[data-c="no"]').onclick = () => { closeModal(); resolve(false); };
    m.querySelector('[data-c="yes"]').onclick = () => { closeModal(); resolve(true); };
  });
}

export function formData(form) {
  const out = {};
  for (const el of form.elements) {
    if (!el.name) continue;
    if (el.type === "checkbox") out[el.name] = el.checked;
    else if (el.type === "number") out[el.name] = el.value === "" ? null : Number(el.value);
    else out[el.name] = el.value;
  }
  return out;
}
export const csv = (s) => String(s || "").split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);

export function copyText(text) {
  navigator.clipboard.writeText(text).then(() => toast("Copied to clipboard", "ok"), () => toast("Copy failed", "err"));
}

export const KIND_LABEL = {
  ssh_failed: "SSH password guessing", ssh_invalid_user: "SSH invalid users", ssh_preauth: "SSH pre-auth drops",
  ssh_probe: "SSH probing", web_exploit: "Exploit probes", web_injection: "Injection attempts", web_scanner: "Vuln scanners",
  web_ai_crawler: "AI crawlers", web_404: "404 floods", web_flood: "L7 floods", web_bruteforce: "Web login brute force",
  honeypot: "Honeypot hits", win_logon_failed: "Windows logon failures", ssh_honeypot: "SSH honeypot logins",
  bad_reputation: "Known malicious (reputation)", web_probe: "Protocol / proxy probing", web_auth_fail: "Web login failures",
  web_errors: "Error bursts (400/403/405)", waf_block: "Blocked by the WAF", waf_alert: "WAF alerts (detection mode)", waf_body: "Request bodies the WAF cannot read",
  waf_protocol: "Methods and protocol details (WAF, detection mode)",
  mail_auth: "Mail login failures", proxmox_auth: "Proxmox login failures", nextcloud_auth: "Nextcloud login failures",
  vaultwarden_auth: "Vaultwarden login failures", homeassistant_auth: "Home Assistant login failures",
  ssh_own: "Refused passwords for NovaShield's own account",
  trap_fetch: "Fetched a fake secret", trap_crawl: "Crawled a forbidden trap path", trap_use: "Used a fake login",
};
// Countries: ISO 3166 alpha-2 -> flag emoji / English name (no data files needed)
let regionNames = null;
export function countryName(cc) {
  if (!cc || cc === "??") return "Unknown";
  try { regionNames = regionNames || new Intl.DisplayNames(["en"], { type: "region" }); return regionNames.of(cc) || cc; } catch { return cc; }
}
export function flag(cc) {
  if (!cc) return "";
  if (!/^[A-Z]{2}$/.test(cc)) return "🏳";
  return String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0)));
}
export function repPill(v) {
  if (!v) return "";
  const cls = { malicious: "bad", suspicious: "warn", clean: "ok", unknown: "" }[v] || "";
  return html`<span class="pill ${cls}" title="reputation services">${v}</span>`;
}
export const CAT_ICON = {
  ssh: "🔑", network: "🌐", protection: "🛡", updates: "⬆", vulns: "🐞", accounts: "👤", kernel: "🧬", hardening: "⚙",
  logging: "🕒", filesystem: "📁", containers: "📦", integrity: "🔍", exposure: "📡", access: "🔒", health: "❤",
};

// ---- passkeys (WebAuthn) ----
const b64uToBuf = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0)).buffer;
const bufToB64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
export const passkeysSupported = () => !!(window.PublicKeyCredential && navigator.credentials);

export async function passkeyCreate(pk) {
  const opts = { ...pk, challenge: b64uToBuf(pk.challenge), user: { ...pk.user, id: b64uToBuf(pk.user.id) },
    excludeCredentials: (pk.excludeCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) })) };
  const cred = await navigator.credentials.create({ publicKey: opts });
  return { id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
    response: { clientDataJSON: bufToB64u(cred.response.clientDataJSON), attestationObject: bufToB64u(cred.response.attestationObject) } };
}

export async function passkeyGet(pk) {
  const cred = await navigator.credentials.get({ publicKey: { ...pk, challenge: b64uToBuf(pk.challenge),
    allowCredentials: (pk.allowCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) })) } });
  return { id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
    response: { clientDataJSON: bufToB64u(cred.response.clientDataJSON), authenticatorData: bufToB64u(cred.response.authenticatorData),
      signature: bufToB64u(cred.response.signature), userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null } };
}
