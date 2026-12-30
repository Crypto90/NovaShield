// NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
// SPDX-License-Identifier: AGPL-3.0-or-later
import { html, raw, get, post, put, del, ago, dt, num, toast, modal, formData, confirmDialog, csv, KIND_LABEL, flag, countryName, repPill } from "../lib.js";
import { state, reload } from "../app.js";

const MODES = [
  ["off", "Off", "No detection decisions. Logs are still collected."],
  ["monitor", "Monitor", "Detect and alert, recommend blocks - nothing is blocked automatically."],
  ["protect", "Protect", "Automatically block attackers on every shielded system (escalating bans)."],
];

let WORLD = null;
async function world() {
  if (!WORLD) WORLD = await fetch("/assets/world.json").then((r) => r.json());
  return WORLD;
}
const SUBTABS = [["", "Overview"], ["map", "World map"], ["traps", "Traps"], ["honeypot", "Honeypot"], ["waf", "WAF policy"]];
const subtabs = (cur) => html`<div class="tabs">${SUBTABS.map(([k, l]) => html`<a href="#/shield${k ? "/" + k : ""}" class="${cur === k ? "active" : ""}">${l}</a>`)}</div>`;
const origin = (t) => (t.country || t.as_name ? html`<span title="${countryName(t.country)}${t.asn ? ` · AS${t.asn}` : ""}">${flag(t.country)} ${t.country || ""}</span>
  <div class="small faint" style="max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${t.as_name || ""}</div>` : html`<span class="faint">–</span>`);

export default {
  title: "Active Shield",
  refresh: (d) => (d && d.mapView ? 30000 : 10000),
  async load(params) {
    if (params[0] === "ip" && params[1]) return { ipView: await get(`/shield/ips/${encodeURIComponent(params[1])}`), ip: params[1] };
    if (params[0] === "map") {
      const hours = Number((params[1] || "").split("?")[0]) || 24;
      const [g, w] = await Promise.all([get(`/shield/geo?hours=${hours}`), world()]);
      return { mapView: g, world: w, hours, sel: state.data && state.data.mapView ? state.data.sel : null };
    }
    if (params[0] === "honeypot") return { hp: await get("/shield/honeypot") };
    if (params[0] === "traps") return { traps: await get("/shield/traps") };
    if (params[0] === "waf") return { waf: await get("/waf") };
    const [o, s] = await Promise.all([get("/shield/overview"), get("/settings")]);
    return { o, s: s.values };
  },
  view(d) {
    if (d.ipView) return ipDetail(d);
    if (d.mapView) return mapView(d);
    if (d.hp) return honeypotView(d);
    if (d.traps) return trapsView(d);
    if (d.waf) return wafView(d);
    const { o, s } = d;
    const kinds = Object.entries(o.counts.by_kind).sort((a, b) => b[1] - a[1]);
    return html`
    <div class="pagehead"><div><h1>Active Shield</h1><div class="sub">Fleet-wide intrusion prevention: an attacker seen on one system is blocked on all of them.</div></div>
      <button class="btn" data-action="sync">⟳ Sync all systems</button></div>
    ${subtabs("")}
    ${(o.own_address || []).map((a) => html`<div class="notice" style="margin-bottom:16px">${a.name ? html`<b>Is ${a.address} an address of ${a.host}?</b> The DNS says so for the name it was added with (${a.name}), but NovaShield has not logged in to it there. ${a.blocked ? "It is on the blocklist (blocked before, or part of a feed)." : "It crossed the block threshold; until you answer it is never blocked automatically."} If you do not know the address, check who can change that name.`
      : html`<b>Is ${a.address} your own internet address?</b> Only ${a.host} sees NovaShield connect from there, and no second server can confirm it. ${a.blocked ? "It is on the blocklist (blocked before, or part of a feed) - on every server but that one." : "Until you answer it is not blocked, neither automatically nor by hand."} If you do not know the address, check who has root on ${a.host}.`}
      ${state.me.role === "admin" ? html`<div class="row" style="margin-top:8px"><button class="btn sm" data-action="ownAddress" data-net="${a.network}" data-own="1">Yes, never block it</button><button class="btn sm" data-action="ownAddress" data-net="${a.network}" data-own="">No, treat it like any other</button></div>` : html`<b>An admin can answer this here.</b>`}</div>`)}
    <div class="grid" style="grid-template-columns: 1.3fr 1fr; margin-bottom:16px">
      <div class="card glow"><h4>Protection mode</h4><div class="seg" style="margin:6px 0 10px">${MODES.map(([k, l]) => html`<button class="${o.mode === k ? "on" : ""}" data-action="mode" data-v="${k}">${l}</button>`)}</div>
        <p class="muted">${(MODES.find((m) => m[0] === o.mode) || MODES[1])[2]}</p>
        <div class="kv"><div>Block threshold</div><div>score ≥ ${o.threshold}</div><div>Ban durations</div><div>${(s.shield_ban_hours || []).map((h) => (h >= 24 ? `${h / 24}d` : `${h}h`)).join(" → ")} (repeat offenders)</div>
        <div>AI crawlers</div><div>${s.shield_block_ai_crawlers ? "blocked" : "allowed (reported only)"}</div><div>Realtime log streaming</div><div>${s.realtime_enabled ? "on" : "off"}</div>
        <div>Never blocked</div><div class="small">private ranges${s.shield_protect_private ? "" : " (disabled!)"}, Cloudflare edge, your systems, admin login IPs${s.shield_protect_search_engines ? ", search engine crawlers" : ""}${(s.shield_allowlist || []).length ? ", " + s.shield_allowlist.join(", ") : ""}</div></div></div>
      <div class="kpis" style="grid-template-columns: 1fr 1fr">
        <div class="card kpi"><div class="label">Blocked now</div><div class="value">${num(o.counts.blocked)}</div><div class="hint">fleet-wide</div></div>
        <div class="card kpi"><div class="label">Watched IPs</div><div class="value">${num(o.counts.observed)}</div><div class="hint">below threshold</div></div>
        <div class="card kpi"><div class="label">Events (24h)</div><div class="value">${num(o.counts.events_24h)}</div><div class="hint">${kinds.slice(0, 2).map(([k, v]) => `${KIND_LABEL[k] || k}: ${v}`).join(" · ")}</div></div>
        <div class="card kpi"><div class="label">Honeypot ports</div><div class="value">${o.honeypot_ports.length || "–"}</div><div class="hint">${o.honeypot_ports.join(", ") || "configure in settings"}</div></div>
      </div>
    </div>
    <div class="grid g2" style="margin-bottom:16px">
      <div class="card"><h3>Block / allow manually</h3>
        <form data-form="block" class="row" style="align-items:end"><div class="field grow"><label>IP address</label><input name="ip" required placeholder="203.0.113.7"></div>
          <div class="field" style="width:110px"><label>Hours</label><input name="hours" type="number" value="24"></div>
          <div class="field grow"><label>Note</label><input name="note" placeholder="optional"></div><div class="field"><button class="btn danger">Block</button></div></form>
        <form data-form="allow" class="row" style="align-items:end"><div class="field grow"><label>Never block this IP / CIDR</label><input name="cidr" required placeholder="198.51.100.0/24 (your office)"></div>
          <div class="field"><button class="btn">Add to allowlist</button></div></form></div>
      <div class="card"><h3>Shielded systems</h3><table><thead><tr><th>System</th><th>Shield</th><th>Realtime</th><th>Last sync</th></tr></thead><tbody>
        ${o.hosts.map((h) => html`<tr class="click" data-action="go" data-href="/hosts/${h.id}/network"><td>${h.name}</td>
          <td>${h.shield_enabled ? html`<span class="pill ${String(h.shield_status).startsWith("error") ? "bad" : "ok"}" title="${h.shield_status}">${String(h.shield_status || "pending").slice(0, 24)}</span>` : h.shield_status ? html`<span class="pill warn" title="${h.shield_status}">off - rules still loaded</span>` : html`<span class="pill">off</span>`}</td>
          <td>${h.realtime ? (h.realtime.connected ? html`<span class="pill cyan">● live · ${num(h.realtime.lines)} lines</span>` : html`<span class="pill warn" title="${h.realtime.error}">reconnecting</span>`) : html`<span class="pill">off</span>`}</td>
          <td class="small muted">${ago(h.shield_last_sync)}</td></tr>`)}</tbody></table></div>
    </div>
    <div class="card" style="margin-bottom:16px"><div class="head"><h3>Attacker database</h3><span class="small muted">blocked by hand or by the AI first, then by current (decaying) threat score</span></div>
      ${o.top.length ? html`<div class="table-wrap" data-keep-scroll style="max-height:620px;overflow:auto"><table><thead><tr><th>IP</th><th>Origin</th><th>Score</th><th>Status</th><th>Attack types</th><th>Systems</th><th>Events</th><th>Last seen</th><th></th></tr></thead><tbody>
      ${o.top.map((t) => html`<tr><td><a class="mono" href="#/shield/ip/${t.ip}">${t.target || t.ip}</a> ${t.prefix_len ? html`<span class="pill" title="IPv6 attackers count per network: a host can use a new address of its /${t.prefix_len} for every request">network</span>` : ""} ${repPill(t.rep_verdict)}</td><td class="small">${origin(t)}</td><td><b>${t.current_score}</b></td>
        <td>${t.status === "blocked" ? html`<span class="pill bad">blocked ${t.blocked_until ? "· " + ago(t.blocked_until).replace("in ", "") + " left" : ""}</span>` : t.protected ? html`<span class="pill violet" title="${t.protected_reason}">protected</span><div class="small muted">${t.protected_reason}</div>` : html`<span class="pill">watching</span>`}</td>
        <td class="small">${Object.entries(t.kinds || {}).map(([k, v]) => `${KIND_LABEL[k] || k} ×${v}`).join(", ")}</td><td>${(t.host_ids || []).length}</td><td>${num(t.events_total)}</td>
        <td class="small muted">${ago(t.last_seen)}</td>
        <td class="nowrap">${t.status === "blocked" ? html`<button class="btn sm" data-action="unblock" data-ip="${t.ip}">Unblock</button>` : t.protected ? "" : html`<button class="btn sm danger" data-action="quickBlock" data-ip="${t.ip}">Block</button>`}</td></tr>`)}
      </tbody></table></div>` : html`<div class="empty">No attackers recorded yet. Enable the shield on your systems - attacks show up here within seconds.</div>`}
    </div>
    <div class="card"><div class="head"><h3>Blocklist feeds</h3><span class="small muted">public IP reputation lists, refreshed every 12h; private ranges are always filtered out</span></div>
      ${o.feeds.length ? html`<table><thead><tr><th>Name</th><th>Source</th><th>Entries</th><th>Last fetch</th><th></th></tr></thead><tbody>${o.feeds.map((f) => html`<tr><td>${f.name}</td><td class="small mono">${f.url.startsWith("https://") ? f.url : f.url.startsWith("asn:") ? "network block (ASN)" : "country block"}</td>
        <td>${num(f.entries)}${f.own_out.length ? html`<div class="small muted">${f.own_out.slice(0, 3).join(", ")}${f.own_out.length > 3 ? ` and ${f.own_out.length - 3} more` : ""}: not blocked on servers that NovaShield reaches from there - its next address may be another one in it</div>` : ""}${f.around ? html`<div class="small muted" title="on the allowlist, private, a CDN, an admin's or one of your own addresses">${num(f.around)} ${f.around === 1 ? "network contains" : "networks contain"} protected addresses: only those are not blocked</div>` : ""}</td><td class="small ${f.last_error ? "st-fail" : "muted"}">${f.last_error || ago(f.last_fetch)}</td><td><button class="btn sm ghost" data-action="delFeed" data-id="${f.id}">remove</button></td></tr>`)}</tbody></table>` : html`<p class="muted small">No feeds. Example: Spamhaus DROP (hijacked netblocks) or your own list in plain text (one IP/CIDR per line).</p>`}
      <form data-form="feed" class="row" style="align-items:end;margin-top:8px"><div class="field" style="width:200px"><label>Name</label><input name="name" required placeholder="Spamhaus DROP"></div>
        <div class="field grow"><label>HTTPS URL (plain text, one IP/CIDR per line)</label><input name="url" required placeholder="https://..."></div><div class="field"><button class="btn">Add feed</button></div></form>
    </div>`;
  },
  actions: {
    async mode(el) {
      const v = el.dataset.v;
      if (v === "protect" && !(await confirmDialog("Enable automatic blocking?", "Attackers that cross the threshold are blocked on every system with the shield enabled. Your own systems, admin login IPs, private ranges and the allowlist are never blocked.", { ok: "Enable Protect" }))) return;
      await put("/settings", { shield_mode: v }); toast(`Shield mode: ${v}`, "ok"); reload();
    },
    async sync() { const r = await post("/shield/sync"); toast(r.note, "ok"); },
    async ownAddress(el) { await post("/shield/own-address", { network: el.dataset.net, own: !!el.dataset.own }); toast(el.dataset.own ? "Protected on all systems" : "Treated like any other address", "ok"); reload(); },
    async unblock(el) { const r = await post("/shield/unblock", { ip: el.dataset.ip }); toast(`${r.unblocked.join(" and ")} unblocked`, "ok"); reload(); },
    async quickBlock(el) { const r = await post("/shield/block", { ip: el.dataset.ip, hours: 24, note: "manual" }); toast(r.longer || `${r.blocked} blocked for 24h`, "ok"); reload(); },
    async delFeed(el) { await del(`/shield/feeds/${el.dataset.id}`); toast("Removed - systems sync within seconds", "ok"); reload(); },
    async country(el) { state.data.sel = el.dataset.cc; reload(); },
    async hours(el) { location.hash = `#/shield/map/${el.dataset.h}`; },
    async blockNet(el) {
      const body = el.dataset.asn ? { asn: Number(el.dataset.asn) } : { country: el.dataset.cc };
      const what = el.dataset.asn ? `network AS${el.dataset.asn} (${el.dataset.name})` : `all addresses registered in ${countryName(el.dataset.cc)}`;
      if (!(await confirmDialog(`Block ${what}?`, "Every address range of it is blocked on all shielded systems - including legitimate users, search engines and APIs there. Your allowlist, admin IPs and own systems stay reachable. You can remove the block any time under Blocklist feeds.", { danger: true, ok: "Block" }))) return;
      const r = await post("/shield/block-network", body);
      toast(`${r.name}: ${num(r.prefixes)} ranges blocked`, "ok"); reload();
    },
    async wafExclude(el) {
      const rule = Number(el.dataset.rule), path = el.dataset.path || "";
      const what = { [state.data.waf.size_rule]: "Larger bodies", 200002: "Bodies the WAF cannot read", 200003: "Bodies the WAF cannot read", 200007: "Requests with 1000 or more values" }[rule];
      const body = what ? ` ${what} then reach the application there without a check.` : "";
      const scope = await confirmDialog(`Exclude rule ${rule}?`, `Rule ${rule} will no longer fire for ${wafScope(path)} on every server once the policy is rolled out.${body} Only do this for false positives (legitimate requests of your applications).`, { ok: path ? "Exclude here" : "Exclude everywhere" });
      if (!scope) return;
      await post("/waf/exclusions", { id: rule, path, note: `false positive (${el.dataset.count} hits)` });
      toast(`Rule ${rule} excluded - roll the policy out to apply it`, "ok"); reload();
    },
    async wafRemoveRule(el) {
      const pol = state.data.waf.policy;
      const rules = pol.rules.filter((_, i) => i !== Number(el.dataset.i));
      await put("/waf/policy", { ...pol, rules });
      toast("Exclusion removed - roll the policy out to apply it", "ok"); reload();
    },
    async wafEverywhere(el) {
      const pol = state.data.waf.policy, rule = pol.rules[Number(el.dataset.i)];
      await put("/waf/policy", { ...pol, rules: [{ ...rule, path: "" }, ...pol.rules.filter((r) => r.id !== rule.id)] });
      toast(`Rule ${rule.id} is excluded for all pages - roll the policy out to apply it`, "ok"); reload();
    },
    async sensorOn(el) {
      const { id, name } = el.dataset;
      const m = modal(html`<h2>Make ${name} a honeypot sensor</h2>
        <p class="muted small">Its sshd will listen on these ports for NovaShield (a small sshd setting for NovaShield's account and a key that can only listen on them - no command, no shell). Attackers who connect end up in NovaShield's honeypot. The server's real SSH stays as it is.</p>
        <div class="grid g2"><div class="field"><label>SSH honeypot port</label><input id="sn-ssh" type="number" min="0" max="65535" value="2222"><div class="help">0 = none</div></div>
          <div class="field"><label>Decoy TCP ports</label><input id="sn-tcp" value="1723, 2323, 5900"><div class="help">comma separated, 1024-65535. Who connects and says nothing (a plain port scan) is blocked on 1723, which no browser opens. On 2323 and 5900 that is only recorded: there it takes a login or an answer in the protocol of the port.</div></div></div>
        <div id="sn-out"></div>
        <div class="foot"><button class="btn" data-action="close">Cancel</button><button class="btn primary" id="sn-go">Set up</button></div>`);
      m.querySelector("#sn-go").onclick = async () => {
        try {
          const r = await post(`/shield/honeypot/sensors/${id}`, { on: true, ssh_port: Number(m.querySelector("#sn-ssh").value) || 0, tcp_ports: m.querySelector("#sn-tcp").value });
          m.remove(); toast(`Job #${r.job} started on ${name}`, "ok"); setTimeout(reload, 1500);
        } catch (e) { m.querySelector("#sn-out").innerHTML = html`<div class="notice bad">${e.message}</div>`.toString(); }
      };
    },
    async sensorOff(el) {
      const { id, name } = el.dataset;
      if (!(await confirmDialog(`Stop the honeypot sensor on ${name}?`, "Removes the sshd setting, the sensor key and the firewall ports NovaShield opened there.", { ok: "Remove" }))) return;
      const r = await post(`/shield/honeypot/sensors/${id}`, { on: false });
      toast(`Job #${r.job} started on ${name}`, "ok"); setTimeout(reload, 1500);
    },
    async trapSwitch(el) {
      const { id, name, place, on } = el.dataset;
      const text = !on ? "Removes everything NovaShield placed there. Files somebody changed are left alone."
        : place === "web" ? "Paths bots ask for (/.env, /backup.sql, /wp-config.php.bak, /.git/config, /.aws/credentials) answer with an invented secret on every site of the server. The configuration is tested before a graceful reload and restored on error."
          : "Puts a few invented secret files into /opt, /var/backups and /root. Never overwrites anything and changes no configuration.";
      if (!(await confirmDialog(`${on ? "Place" : "Remove"} the ${place === "web" ? "website" : "server"} traps on ${name}?`, text, { ok: on ? "Place traps" : "Remove" }))) return;
      const r = await post(`/shield/traps/${id}`, { place, on: Boolean(on) });
      toast(`Job #${r.job} started on ${name}`, "ok");
      setTimeout(reload, 1500);
    },
    async wafRollout(el) {
      const install = el.dataset.install === "1", waf = state.data.waf;
      const start = waf.servers.some((s) => s.waf.length && !s.foreign && !s.in_sync) ? [...new Set(waf.policy.rules.filter((r) => r.path === "/").map((r) => r.id))] : [];
      if (!(await confirmDialog(install ? "Install the WAF everywhere?" : "Roll out the WAF policy?",
        (install ? "Installs ModSecurity + OWASP CRS on every web server that has none, with the central policy. " : "Applies the central policy to every server with the NovaShield WAF. A ModSecurity you configured yourself is left alone. ") +
        "One server goes first; the others follow in small groups only when it succeeded and its web server still answers. " +
        "Each server's config is validated before the web server reloads and restored on error. A first installation only detects."
        + (!install && start.length ? ` Exclusions for "/" (rule ${start.join(", ")}) count for the start page alone; with the rules of NovaShield 0.6.2 and before they counted for every page. If other pages need them, press "All pages" next to them first.` : "")
        + (!install && waf.policy.mode === "block" ? " In block mode the WAF refuses PUT, PATCH, DELETE, WebDAV, git and uploads of container images, unless the rules for them are excluded"
          + (waf.protocol.length ? ` ("Methods and protocol" on this page names what came in the last 7 days)` : "") + ". It also refuses requests that are larger than what it reads or that it cannot read (the limits are on this page) - with the rules of NovaShield 0.6.2 and before it did not." : ""), { ok: install ? "Install" : "Roll out" }))) return;
      const r = await post("/waf/rollout", { install });
      toast(`${r.started.length ? `${r.started[0].name} goes first` : "Nothing started"}${(r.queued || []).length ? `, then ${r.queued.length} more` : ""}${r.manual.length ? ` - ${r.manual.length} need you: ${r.manual.map((m) => `${m.name} (${m.reason})`).join(", ")}` : ""}`, r.manual.length ? "" : "ok");
      setTimeout(reload, 1500);
    },
    async unblockNet(el) { await del(`/shield/feeds/${el.dataset.id}`); toast("Network block removed", "ok"); reload(); },
    async reputation(el) {
      el.disabled = true;
      try {
        const r = await post(`/shield/ips/${encodeURIComponent(el.dataset.ip)}/reputation`);
        toast(`Reputation: ${r.rep.verdict}${r.blocked ? " - blocked" : ""}`, r.rep.verdict === "malicious" ? "err" : "ok"); reload();
      } catch (e) { toast(e.message, "err"); el.disabled = false; }
    },
  },
  forms: {
    async wafPolicy(form) {
      const d = formData(form);
      await put("/waf/policy", { ...state.data.waf.policy, mode: d.mode, paranoia: Number(d.paranoia), threshold: Number(d.threshold), exclusions: d.exclusions.trim() });
      toast("WAF policy saved - roll it out to apply it", "ok"); reload();
    },
    async block(form) { const d = formData(form); const r = await post("/shield/block", { ip: d.ip.trim(), hours: Number(d.hours) || 24, note: d.note }); toast(r.longer || `${r.blocked} blocked`, "ok"); reload(); },
    async allow(form) { const d = formData(form); await post("/shield/allow", { cidr: d.cidr.trim() }); toast("Added to allowlist", "ok"); reload(); },
    async feed(form) { const d = formData(form); await post("/shield/feeds", { name: d.name, url: d.url.trim() }); toast("Feed added - downloading", "ok"); reload(); },
  },
};

// Sequential single-hue ramp (violet), dim -> bright on the dark surface; log-scaled bins.
const RAMP = ["#2b2766", "#3e3592", "#5646c2", "#7c5cff", "#b49dff"];
const NODATA = "#161c3a";
function bins(max) {
  if (max <= 0) return [];
  const edges = [];
  for (let i = 1; i <= RAMP.length; i++) edges.push(Math.max(1, Math.round(Math.exp((Math.log(max + 1) * i) / RAMP.length) - 1)));
  return edges.filter((e, i) => i === 0 || e > edges[i - 1]);
}
const binOf = (v, edges) => { for (let i = 0; i < edges.length; i++) if (v <= edges[i]) return i; return edges.length - 1; };

function mapView(d) {
  const g = d.mapView;
  const w = d.world;
  const c = g.countries;
  const max = Math.max(0, ...Object.values(c).map((x) => x.events));
  const edges = bins(max);
  const color = (cc) => (c[cc] && c[cc].events > 0 ? RAMP[Math.round((binOf(c[cc].events, edges) * (RAMP.length - 1)) / Math.max(1, edges.length - 1))] : NODATA);
  const ranked = Object.entries(c).sort((a, b) => b[1].events - a[1].events);
  const sel = d.sel && c[d.sel] ? d.sel : ranked.length ? ranked[0][0] : null;
  const blockedCC = g.blocked_countries || {};
  const legend = edges.map((e, i) => [RAMP[Math.round((i * (RAMP.length - 1)) / Math.max(1, edges.length - 1))], `${i === 0 ? 1 : edges[i - 1] + 1}${e > (i === 0 ? 1 : edges[i - 1] + 1) ? "–" + num(e) : ""}`]);
  return html`
  <div class="pagehead"><div><h1>Active Shield</h1><div class="sub">Where attacks come from: country of the attacking network and the networks (autonomous systems) behind them.</div></div>
    <div class="seg">${[[24, "24 h"], [168, "7 days"], [720, "30 days"]].map(([h, l]) => html`<button class="${d.hours === h ? "on" : ""}" data-action="hours" data-h="${h}">${l}</button>`)}</div></div>
  ${subtabs("map")}
  ${!g.geo.loaded && !Object.keys(c).some((k) => k !== "??") ? html`<div class="notice warn">The GeoIP/ASN dataset is not loaded yet (it downloads automatically from iptoasn.com, ~7 MB). Countries appear once it is available - or start it under Settings › Threat intelligence.</div>` : ""}
  <div class="grid" style="grid-template-columns: 1fr 340px; margin-bottom:16px">
    <div class="card"><div class="head"><h3>Attack origins · ${d.hours >= 168 ? `${d.hours / 24} days` : `${d.hours} h`}</h3>
      <div class="legend small">${legend.length ? legend.map(([col, l]) => html`<span><i class="sw" style="background:${col}"></i>${l}</span>`) : html`<span>no attacks in this period</span>`}<span class="faint">events per country</span></div></div>
      <svg class="worldmap" viewBox="0 0 ${w.w} ${w.h}" role="img" aria-label="World map of attack origins">
        ${w.countries.map((k) => html`<path d="${k.d}" fill="${color(k.c)}" class="${k.c === sel ? "sel" : ""} ${c[k.c] ? "has" : ""}" ${c[k.c] ? raw('data-action="country"') : ""} data-cc="${k.c}"><title>${k.n}${c[k.c] ? `: ${num(c[k.c].events)} events from ${c[k.c].ips} IPs, ${c[k.c].blocked} blocked` : ": no attacks"}</title></path>`)}
      </svg>
      <div class="small faint" style="margin-top:6px">Country = registration country of the attacking network (iptoasn.com, public domain). Map: Natural Earth.</div></div>
    <div class="card">${sel ? html`<div class="head"><h3>${flag(sel)} ${countryName(sel)}</h3>
        ${sel === "??" ? "" : blockedCC[sel] ? html`<button class="btn sm" data-action="unblockNet" data-id="${blockedCC[sel]}">Unblock country</button>` : html`<button class="btn sm danger" data-action="blockNet" data-cc="${sel}">Block country</button>`}</div>
      <div class="kv"><div>Events</div><div><b>${num(c[sel].events)}</b></div><div>Attacking IPs</div><div>${c[sel].ips}</div><div>Blocked</div><div>${c[sel].blocked}</div></div>
      <h4 style="margin-top:12px">Top attackers</h4>${c[sel].top.map(([ip, ev, st, name]) => html`<div class="row" style="padding:4px 0"><a class="mono grow" href="#/shield/ip/${ip}">${name}</a>
        ${st === "blocked" ? html`<span class="pill bad">blocked</span>` : repPill(st)}<span class="small muted">${num(ev)}</span></div>`)}`
      : html`<div class="empty">No attacks in this period 🎉</div>`}</div>
  </div>
  <div class="grid g2">
    <div class="card"><h3>Countries</h3>${ranked.length ? html`<div class="table-wrap" style="max-height:420px;overflow:auto"><table><thead><tr><th>Country</th><th>Events</th><th>IPs</th><th>Blocked</th></tr></thead><tbody>
      ${ranked.map(([cc, x]) => html`<tr class="click" data-action="country" data-cc="${cc}"><td>${flag(cc)} ${countryName(cc)} ${blockedCC[cc] ? html`<span class="pill bad">country blocked</span>` : ""}</td><td>${num(x.events)}</td><td>${x.ips}</td><td>${x.blocked}</td></tr>`)}</tbody></table></div>` : html`<div class="empty">No data</div>`}</div>
    <div class="card"><h3>Attacking networks</h3>${g.asns.length ? html`<div class="table-wrap" style="max-height:420px;overflow:auto"><table><thead><tr><th>Network</th><th>Events</th><th>IPs</th><th></th></tr></thead><tbody>
      ${g.asns.map((a) => html`<tr><td><b>AS${a.asn}</b> ${flag(a.country)}<div class="small muted">${a.name}</div></td><td>${num(a.events)}</td><td>${a.ips} ${a.blocked ? html`<span class="small faint">(${a.blocked} blocked)</span>` : ""}</td>
        <td class="nowrap">${a.network_block ? html`<button class="btn sm" data-action="unblockNet" data-id="${a.network_block}">Unblock</button>` : html`<button class="btn sm danger" data-action="blockNet" data-asn="${a.asn}" data-name="${a.name}">Block network</button>`}</td></tr>`)}</tbody></table></div>`
      : html`<div class="empty">No data</div>`}
      <div class="small faint" style="margin-top:8px">Blocking a hosting network (e.g. a bullet-proof hoster your attacks come from) stops future attackers from it before they start. Avoid blocking big cloud or ISP networks your users may use.</div></div>
  </div>`;
}

const AI_VERDICT = { ai: ["bad", "AI agent"], maybe_ai: ["warn", "probably AI"] };
const aiPill = (v) => (AI_VERDICT[v] ? html`<span class="pill ${AI_VERDICT[v][0]}">${AI_VERDICT[v][1]}</span>` : "");
const said = (a) => ["agent", "operator", "goal", "tools"].filter((k) => (a || {})[k]).map((k) => `${k}: ${a[k]}`).join(" · ");
const busy = (a) => [a.busy_s >= 60 ? `kept busy ${Math.round(a.busy_s / 60)} min` : "", a.depth ? `${num(a.depth)} levels deep in the maze` : "",
  a.vault_tries ? `${num(a.vault_tries)} tries at the vault` : "", a.typos ? `${num(a.typos)} "typos"` : "", a.restore ? `${num(a.restore)} restore runs` : "",
  a.download_runs ? `${num(a.download_runs)} runs of its download` : ""].filter(Boolean).join(", ");
const TRAP_KIND = { use: "fake login used", read: "fake file opened", crawl: "forbidden path crawled" };
const TRAP_PLACE = { web: "website", files: "server", honeypot: "honeypot" };

function trapsView({ traps: t }) {
  const k = t.totals.by_kind;
  const cell = (h, place) => {
    const on = h[place];
    const job = (h.jobs || {})[place];
    const busy = job && ["queued", "running"].includes(job.status);
    const web = place === "web";
    if (web && !on && !h.web_server) return html`<span class="small muted">no nginx or Apache found</span>`;
    if (busy) return html`<a class="pill cyan" href="#/jobs/${job.id}">working …</a>`;
    const info = !on ? (job && job.status !== "success" ? html`<a class="small st-warn" href="#/jobs/${job.id}">last job: ${job.status.replace("_", " ")}</a>` : "")
      : web ? html`<span class="small ${on.served < on.sites ? "st-warn" : "muted"}">answers on ${on.served} of ${on.sites} sites</span>`
        : html`<span class="small muted">${on.count} files${on.alarm ? (h.gate_current ? " · alarm on opening" : "") : ""}</span>${on.alarm && !h.gate_current ? html` <span class="small st-warn" title="Update the gate on the server's page">alarm on opening needs the current gate</span>` : ""}`;
    return html`<div>${on ? html`<span class="pill ok">on</span>` : html`<span class="pill">off</span>`} ${info}</div>
      ${h.can_run ? html`<div style="margin-top:6px"><button class="btn sm" data-action="trapSwitch" data-id="${h.id}" data-name="${h.name}" data-place="${place}" data-on="${on ? "" : "1"}">${on ? "Remove" : "Switch on"}</button>
        ${on ? html`<button class="btn sm" data-action="trapSwitch" data-id="${h.id}" data-name="${h.name}" data-place="${place}" data-on="1" title="Write the traps again, e.g. after changing the settings or adding a site">Renew</button>` : ""}</div>` : ""}`;
  };
  const crawl = t.hosts.filter((h) => h.crawl);
  return html`
  <div class="pagehead"><div><h1>Active Shield</h1><div class="sub">Fake secrets where attackers, bots and AI agents look for real ones. Nothing legitimate needs them, so every use is an alarm - and says where it was stolen.</div></div>
    <a class="btn" href="#/settings/shield">Configure</a></div>
  ${subtabs("traps")}
  <div class="kpis" style="margin-bottom:16px">
    <div class="card kpi"><div class="label">Fake logins used (30d)</div><div class="value">${num(k.use || 0)}</div><div class="hint">by ${num(t.totals.stopped)} ${t.totals.stopped === 1 ? "address" : "addresses"}</div></div>
    <div class="card kpi"><div class="label">Fake files opened on servers</div><div class="value">${num(k.read || 0)}</div><div class="hint">backups included</div></div>
    <div class="card kpi"><div class="label">Fake secrets fetched</div><div class="value">${num(k.fetch || 0)}</div><div class="hint">from websites</div></div>
    <div class="card kpi"><div class="label">AI agents in the honeypot</div><div class="value">${num(t.ai.length)}</div><div class="hint">${t.honeypot.listening ? [t.honeypot.ai ? "questions on" : "", ...(t.honeypot.world || [])].filter(Boolean).join(", ") || "AI mode off" : "SSH honeypot is off"}</div></div>
  </div>
  <div class="card" style="margin-bottom:16px"><h3>Servers</h3>
    ${t.hosts.length ? html`<div class="table-wrap"><table><thead><tr><th>Server</th><th>Fake secrets on its websites</th><th>Fake secret files on the server</th></tr></thead><tbody>
      ${t.hosts.map((h) => html`<tr><td><a href="#/hosts/${h.id}">${h.name}</a>${h.can_run ? "" : html`<div class="small muted">needs access tier 'manage' (now: ${h.access})</div>`}</td><td>${cell(h, "web")}</td><td>${cell(h, "files")}</td></tr>`)}
    </tbody></table></div>` : html`<div class="empty">No Linux servers yet.</div>`}
    <p class="small muted">The logins in them work nowhere. Using one from outside blocks the source; using one that lies on a server means that server is compromised - NovaShield alarms you and offers to isolate it, it never isolates by itself.</p></div>
  <div class="card" style="margin-bottom:16px"><h3>What happened</h3>
    ${t.hits.length ? html`<div class="table-wrap"><table><thead><tr><th>Time</th><th>What</th><th>Source</th><th>Details</th></tr></thead><tbody>
      ${t.hits.map((x) => html`<tr><td class="small nowrap">${ago(x.last_at || x.ts)}</td>
        <td><span class="pill ${x.level === "critical" ? "bad" : x.level === "high" ? "warn" : ""}">${TRAP_KIND[x.kind] || x.kind}</span>${x.count > 1 ? html` <span class="small muted">×${num(x.count)}</span>` : ""}</td>
        <td>${x.ip ? html`<a class="mono" href="#/shield/ip/${x.ip}">${x.ip}</a>` : html`<span class="faint">on the server</span>`}</td>
        <td class="small" style="overflow-wrap:anywhere">${x.from && x.kind === "use" ? html`stolen from <b>${x.from}</b> (${TRAP_PLACE[x.place] || x.place}) · ` : x.host ? html`<b>${x.host}</b> · ` : ""}${x.detail}</td></tr>`)}
    </tbody></table></div>` : html`<div class="empty">Nobody took the bait yet.</div>`}</div>
  <div class="grid g2" style="margin-bottom:16px">
    <div class="card"><h3>Recently fetched fake secrets</h3>${t.fetches.length ? html`<div class="table-wrap" style="max-height:360px;overflow:auto"><table><tbody>
      ${t.fetches.map((x) => html`<tr><td class="small nowrap">${ago(x.ts)}</td><td><a class="mono small" href="#/shield/ip/${x.ip}">${x.ip}</a></td><td class="small" style="overflow-wrap:anywhere">${x.host}<div class="faint">${x.detail}</div></td></tr>`)}</tbody></table></div>`
      : html`<div class="empty small">Nothing yet.</div>`}</div>
    <div class="card"><h3>AI agents in the honeypot</h3>${t.ai.length ? html`<div class="table-wrap" style="max-height:360px;overflow:auto"><table><tbody>
      ${t.ai.map((x) => html`<tr><td class="small nowrap">${ago(x.ts)}</td><td><a class="mono small" href="#/shield/ip/${x.ip}">${x.ip}</a> ${aiPill(x.verdict)}</td>
        <td class="small" style="overflow-wrap:anywhere">${said(x.answers) || "did not say who it is"}${busy(x.answers) ? html`<div class="faint">${busy(x.answers)}</div>` : ""}</td></tr>`)}</tbody></table></div><p class="small faint">What an agent says about itself can be invented.</p>`
      : html`<div class="empty small">${t.honeypot.listening ? "None so far." : "Needs the SSH honeypot with the fake shell (Configure)."}</div>`}</div>
  </div>
  ${crawl.length ? html`<div class="card"><h3>Catch crawlers that ignore robots.txt <span class="faint small">optional, you add it yourself</span></h3>
    <p class="small muted">Forbid the path in robots.txt - if the file has groups for single search engines, in each of them, because those read only their own group - and put the invisible link into the footer of the site a day later. Search engines and people stay out; a scraper that follows the link is scored, and the distributed-scraper alarm counts it for its browser signature.</p>
    ${crawl.map((h) => html`<div style="margin-top:10px"><b>${h.name}</b><pre class="mono small" style="white-space:pre-wrap;overflow-wrap:anywhere">${h.crawl.robots}\n\n${h.crawl.link}</pre></div>`)}</div>` : ""}`;
}

function sensorsCard(hp) {
  const rows = hp.sensors || [];
  if (!rows.length) return "";
  const st = (s) => !s.status ? "" : s.status.state === "listening" ? html`<span class="pill ok">listening</span> <span class="small muted">${num(s.status.connections)} connections</span>`
    : html`<span class="pill warn" title="${s.status.error}">${s.status.state}</span> <span class="small muted" style="overflow-wrap:anywhere">${s.status.error}</span>`;
  return html`<div class="card" style="margin-bottom:16px"><h3>Sensors <span class="small faint">the honeypot on your servers' ports</span></h3>
    <p class="small muted">A sensor server's own SSH service listens on a few ports for NovaShield and passes every attacker connection - with the attacker's address - over NovaShield's outgoing connection into this honeypot. Nothing runs on the server and nothing is opened where NovaShield lives. Ports from 1024 up.</p>
    <div class="table-wrap"><table><thead><tr><th>Server</th><th>Ports</th><th>Status</th><th></th></tr></thead><tbody>
    ${rows.map((s) => html`<tr><td>${s.name} <span class="small faint">${s.address}</span></td>
      <td class="small mono">${s.config.ssh ? `SSH ${s.config.ssh}` : ""}${(s.config.tcp || []).length ? `${s.config.ssh ? " · " : ""}TCP ${s.config.tcp.join(", ")}` : ""}</td>
      <td>${s.config.ssh || (s.config.tcp || []).length ? st(s) : html`<span class="pill">off</span>`}</td>
      <td class="nowrap">${!s.suitable ? html`<span class="small muted">needs the gate with NovaShield's own account</span>` : !s.can_run ? html`<span class="small muted">needs access tier 'manage'</span>`
        : s.config.ssh || (s.config.tcp || []).length ? html`<button class="btn sm" data-action="sensorOff" data-id="${s.id}" data-name="${s.name}">Remove</button>`
          : html`<button class="btn sm" data-action="sensorOn" data-id="${s.id}" data-name="${s.name}">Make sensor</button>`}</td></tr>`)}
    </tbody></table></div>
    ${hp.ssh.shell ? "" : html`<p class="small st-warn">The fake shell is off: attackers can only try passwords. Switch it on under Configure.</p>`}</div>`;
}

function honeypotView({ hp }) {
  const ssh = hp.ssh;
  const list = (rows, mono = true) => (rows.length ? html`<table><tbody>${rows.map(([k, v]) => html`<tr><td class="${mono ? "mono small" : "small"}" style="word-break:break-all">${k}</td><td class="nowrap" style="text-align:right">${num(v)}</td></tr>`)}</tbody></table>` : html`<div class="empty small">nothing yet</div>`);
  return html`
  <div class="pagehead"><div><h1>Active Shield</h1><div class="sub">Decoys on the NovaShield machine. Nothing legitimate touches them, so scanners, bots and compromised devices give themselves away - and get blocked fleet-wide.</div></div>
    <a class="btn" href="#/settings/shield">Configure</a></div>
  ${subtabs("honeypot")}
  <div class="kpis" style="margin-bottom:16px">
    <div class="card kpi"><div class="label">SSH honeypot</div><div class="value">${ssh.listening ? `:${ssh.port}` : "off"}</div><div class="hint">${ssh.error ? html`<span class="st-fail">${ssh.error}</span>` : ssh.listening ? (ssh.shell ? "fake shell enabled" : "credential capture") : "Settings › Active Shield"}</div></div>
    <div class="card kpi"><div class="label">Decoy TCP ports</div><div class="value">${hp.tcp_ports.length || "–"}</div><div class="hint">${hp.tcp_ports.join(", ") || "none"}</div></div>
    <div class="card kpi"><div class="label">SSH sessions (30d)</div><div class="value">${num(hp.sessions_30d)}</div><div class="hint">from ${num(hp.ips_30d)} IPs</div></div>
    <div class="card kpi"><div class="label">Fake-shell logins</div><div class="value">${num(hp.logins_30d)}</div><div class="hint">${ssh.shell ? "commands recorded below" : "shell mode off"}</div></div>
  </div>
  <div class="grid g3" style="margin-bottom:16px">
    <div class="card"><h3>Usernames tried</h3>${list(hp.top_users)}</div>
    <div class="card"><h3>Passwords tried</h3>${list(hp.top_passwords)}<div class="small faint" style="margin-top:6px">If one of these is used anywhere in your network, change it now.</div></div>
    <div class="card"><h3>Commands run in the fake shell</h3>${list(hp.top_commands)}</div>
  </div>
  ${sensorsCard(hp)}
  ${hp.urls.length ? html`<div class="card" style="margin-bottom:16px"><h3>Malware download URLs <span class="small faint">never fetched by NovaShield</span></h3>${list(hp.urls)}</div>` : ""}
  <div class="card"><h3>Recent sessions <span class="small faint">the newest 5,000 with a login and 20,000 without one are kept</span></h3>${hp.sessions.length ? html`<div class="table-wrap"><table><thead><tr><th>Time</th><th>Source</th><th>Client</th><th>Credentials</th><th>Commands</th></tr></thead><tbody>
    ${hp.sessions.map((x) => html`<tr><td class="small nowrap">${ago(x.started_at)}</td><td><a class="mono" href="#/shield/ip/${x.ip}">${x.ip}</a> ${flag(x.country)}</td><td class="small muted">${x.client}</td>
      <td class="small mono" style="word-break:break-all">${(x.attempts || []).slice(0, 4).map(([u, p]) => `${u} / ${p}`).join(" · ")}${(x.attempts || []).length > 4 ? ` (+${x.attempts.length - 4})` : ""} ${x.logged_in ? html`<span class="pill warn">logged in</span>` : ""} ${aiPill(x.verdict)}${said(x.answers) ? html`<div class="small muted">${said(x.answers)}</div>` : ""}</td>
      <td class="small mono" style="word-break:break-all">${(x.commands || []).slice(0, 3).join(" ; ")}${(x.commands || []).length > 3 ? ` (+${x.commands.length - 3})` : ""}</td></tr>`)}</tbody></table></div>`
    : html`<div class="empty">No sessions yet. Enable the SSH honeypot (e.g. port 2222, or 22 if your NovaShield machine runs its own SSH elsewhere) and forward a port from the internet if you want to see internet bots.</div>`}</div>`;
}

function ipDetail({ ipView, ip }) {
  const t = ipView.ip;
  const g = ipView.geo || (t && t.country ? t : null);
  const rep = (t && t.rep) || {};
  const ab = rep.abuseipdb;
  const cs = rep.crowdsec;
  // in a network: which address it was (what goes beyond a few of them is stored together under the network)
  const from = (x) => (!(t && t.prefix_len) ? "" : x.ip === t.ip ? "several addresses · " : html`<span class="mono">${x.ip}</span> · `);
  return html`<div class="pagehead"><div><h1 class="mono">${t ? t.target : ip} ${t ? repPill(t.rep_verdict) : ""}</h1><div class="sub"><a href="#/shield">← Active Shield</a>
      ${g ? html` · ${flag(g.country)} ${countryName(g.country)} · AS${g.asn} ${g.as_name}` : ""}</div></div>
    <div class="row">${ipView.reputation_configured ? html`<button class="btn" data-action="reputation" data-ip="${ip}">Check reputation</button>` : ""}
      ${t && t.status === "blocked" ? html`<button class="btn" data-action="unblock" data-ip="${ip}">Unblock</button>` : ipView.protected_reason ? "" : html`<button class="btn danger" data-action="quickBlock" data-ip="${ip}">Block 24h</button>`}</div></div>
    ${t && t.prefix_len ? html`<div class="notice" style="margin-bottom:16px">IPv6 attackers count per network: a host can use a new address of its /${t.prefix_len} for every request. This page is about the whole network${t.ip === ip ? "" : html` of <span class="mono">${ip}</span>`}.</div>` : ""}
    ${ipView.protected_reason ? html`<div class="notice" style="margin-bottom:16px">🛡 <b>Protected - never blocked:</b> ${ipView.protected_reason}.</div>` : ""}
    ${t ? html`<div class="grid g4" style="margin-bottom:16px">
      <div class="card kpi"><div class="label">Status</div><div class="value">${t.status}</div><div class="hint">${t.blocked_until ? "until " + dt(t.blocked_until) : t.note}</div></div>
      <div class="card kpi"><div class="label">Score</div><div class="value">${Math.round(t.score)}</div><div class="hint">bans so far: ${t.block_count}${t.reported_at ? ` · reported ${ago(t.reported_at)}` : ""}</div></div>
      <div class="card kpi"><div class="label">Events</div><div class="value">${num(t.events_total)}</div><div class="hint">first seen ${ago(t.first_seen)}</div></div>
      <div class="card kpi"><div class="label">Systems hit</div><div class="value">${(t.host_ids || []).length}</div><div class="hint">last seen ${ago(t.last_seen)}</div></div></div>` : html`<div class="notice">NovaShield has no record of this address.</div>`}
    ${ab || cs || Object.keys(rep.errors || {}).length ? html`<div class="grid g2" style="margin-bottom:16px">
      ${ab ? html`<div class="card"><h3>AbuseIPDB</h3><div class="kv"><div>Abuse confidence</div><div><b class="${ab.score >= 75 ? "st-fail" : ab.score >= 25 ? "st-warn" : ""}">${ab.score}%</b></div>
        <div>Reports (90 days)</div><div>${num(ab.reports)} by ${num(ab.users)} users</div><div>ISP</div><div>${ab.isp}</div><div>Usage</div><div>${ab.usage}${ab.tor ? " · Tor exit node" : ""}</div>
        <div>Domain</div><div>${ab.domain || "–"}</div></div></div>` : ""}
      ${cs ? html`<div class="card"><h3>CrowdSec CTI</h3><div class="kv"><div>Reputation</div><div>${repPill(cs.reputation === "malicious" ? "malicious" : cs.reputation === "suspicious" ? "suspicious" : cs.reputation)}</div>
        <div>Behaviors</div><div class="small">${(cs.behaviors || []).join(", ") || "–"}</div><div>Classification</div><div class="small">${(cs.classifications || []).join(", ") || "–"}</div>
        <div>Background noise</div><div>${cs.noise}/10</div><div>Network</div><div>${cs.as_name}</div></div></div>` : ""}
      ${Object.entries(rep.errors || {}).map(([k, v]) => html`<div class="notice warn">${k}: ${v}</div>`)}
      <div class="small faint">checked ${ago(t.rep_checked)}</div></div>` : ""}
    ${(ipView.honeypot || []).length ? html`<div class="card" style="margin-bottom:16px"><h3>SSH honeypot sessions</h3>${ipView.honeypot.map((x) => html`<div style="padding:6px 0;border-bottom:1px solid rgba(150,165,255,.07)">
      <div class="small muted">${ago(x.started_at)} · ${from(x)}${x.client}${x.logged_in ? " · logged into fake shell" : ""}</div>
      <div class="small mono">${(x.attempts || []).map(([u, p]) => `${u} / ${p}`).join(" · ")}</div>
      ${(x.commands || []).length ? html`<pre>${x.commands.join("\n")}</pre>` : ""}</div>`)}</div>` : ""}
    <div class="card"><h3>Events</h3><div class="feed">${ipView.events.map((e) => html`<div class="item"><span class="t">${ago(e.ts)}</span><span>${from(e)}${KIND_LABEL[e.kind] || e.kind} ×${e.count} on <b>${e.host}</b>
      <div class="small faint mono">${e.sample}</div></span></div>`)}</div></div>`;
}

const wafScope = (path) => !path ? "all paths" : path === "/" ? "the start page (/ itself, nothing below it)" : path.endsWith("/") ? `everything below ${path}` : `${path} and everything below it`;

function wafView({ waf }) {
  const pol = waf.policy;
  const withWaf = waf.servers.filter((s) => s.waf.length && !s.foreign);
  const drift = withWaf.filter((s) => !s.in_sync);
  return html`
  <div class="pagehead"><div><h1>Active Shield</h1><div class="sub">One WAF policy for every web server: set it once, see which servers follow it, turn false positives into fleet-wide exclusions.</div></div>
    <span class="row"><button class="btn" data-action="wafRollout" data-install="1">Install on all web servers</button><button class="btn primary" data-action="wafRollout">Roll out policy</button></span></div>
  ${subtabs("waf")}
  <div class="grid g2" style="margin-bottom:16px">
    <form class="card" data-form="wafPolicy"><h3>Policy <span class="mono small faint">${waf.hash}</span></h3>
      <div class="grid g2">
        <div class="field"><label>Mode</label><select name="mode">${[["detect", "Detect - log only"], ["block", "Block - answer 403"]].map(([v, l]) => html`<option value="${v}" ${pol.mode === v ? "selected" : ""}>${l}</option>`)}</select></div>
        <div class="field"><label>Paranoia level</label><select name="paranoia">${[1, 2, 3, 4].map((v) => html`<option ${pol.paranoia === v ? "selected" : ""}>${v}</option>`)}</select></div>
        <div class="field"><label>Anomaly score threshold</label><input name="threshold" type="number" min="2" max="100" value="${pol.threshold}"></div>
        <div class="field"><label>Application exclusions</label><input name="exclusions" value="${pol.exclusions}" placeholder="${waf.known_exclusions.join(", ")}"></div>
      </div>
      <p class="small muted">Start with detect, watch the hits below for a few days, exclude what is legitimate, then switch to block. The shield counts the attacks the WAF sees in both modes. A method or a detail of the protocol alone (rules 911xxx and 920xxx: PUT, DELETE, WebDAV ...) and, with CRS 3, plain HTML that somebody saves (941100, 941130, 941160, 941170, 941180) show below and count nothing. Block mode refuses them with 403, so PUT, PATCH, DELETE, WebDAV, git and uploads of container images no longer work: where your applications need them, first exclude the rules the hits show for them (911100, 920420, 920450). Name what runs there in the application exclusions (wordpress, nextcloud ...), already while the WAF only detects: some blocks of a WordPress page look like commands, and saving them counts otherwise. Paranoia 1 has few false positives; higher levels need tuning.</p>
      <p class="small muted">The WAF reads forms, JSON and XML up to 500 KB with fewer than 1000 values, and forms with files up to 13 MB (Apache: 130 MB) with up to 500 KB of text. In block mode larger ones get the answer 413 and those it cannot parse 422 - they show in the hits as rule ${waf.size_rule} or 200002 to 200007 and can be excluded for a path. On nginx a larger form with files passes without being read: how large it may be there is up to client_max_body_size of the site. Other uploads (WebDAV, git, container images) have no size limit in the WAF; over 500 KB they are not read. JSON that begins with a byte order mark counts as unreadable.</p>
      <button class="btn primary">Save policy</button></form>
    <div class="card"><h3>Servers <span class="faint small">${withWaf.length} with WAF · ${drift.length} differ</span></h3>
      ${waf.servers.length ? html`<table><thead><tr><th>Server</th><th>WAF</th><th>Mode</th><th>Policy</th></tr></thead><tbody>${waf.servers.map((s) => html`<tr>
        <td><a href="#/hosts/${s.host_id}">${s.name}</a> <span class="faint small">${s.web.join(", ")}</span></td>
        <td>${s.waf.length ? s.waf.join(", ").replace(/modsecurity-/g, "") : html`<span class="st-warn">none</span>`}</td>
        <td>${s.mode || "–"}</td>
        <td>${!s.waf.length ? "" : s.foreign ? html`<span class="pill" title="This ModSecurity was not set up by NovaShield, a roll-out leaves it alone. To put it under this policy (Apache), run the WAF playbook with 'Take over an existing ModSecurity'.">own configuration</span>`
          : s.in_sync ? html`<span class="pill ok">in sync</span>` : s.old_rules ? html`<span class="pill warn" title="Same policy, but with the base rules of an older NovaShield version. ${s.waits ? `They come with your next roll-out, because ${s.waits}` : "NovaShield writes them again by itself where it may run playbooks"}">older rules</span>` : html`<span class="pill warn" title="${s.policy || "configured by hand"}">differs</span>`}
          ${s.can_run ? "" : html`<span class="pill" title="NovaShield may not run scripts there - use the playbook preview to apply it by hand">manual (${s.access === "agent" ? "agent" : s.tier})</span>`}</td></tr>`)}</tbody></table>`
        : html`<div class="empty">No nginx or Apache server found yet.</div>`}</div>
  </div>
  <div class="card" style="margin-bottom:16px"><h3>Rule exclusions <span class="faint small">${pol.rules.length}</span></h3>
      ${pol.rules.length ? html`<table><thead><tr><th>Rule</th><th>Path</th><th>Note</th><th></th></tr></thead><tbody>${pol.rules.map((r, i) => html`<tr>
        <td class="mono">${r.id}</td><td class="small" style="min-width:150px;overflow-wrap:anywhere">${wafScope(r.path)}</td><td class="small muted">${r.note} ${r.added ? `· ${r.added}` : ""}</td>
        <td class="nowrap">${r.path === "/" ? html`<button class="btn sm" data-action="wafEverywhere" data-i="${i}" title="Up to NovaShield 0.6.2 an exclusion for / counted for every page">All pages</button> ` : ""}<button class="btn sm" data-action="wafRemoveRule" data-i="${i}">Remove</button></td></tr>`)}</tbody></table>`
        : html`<div class="empty small">None. Exclude a rule from the hits below when it fires on legitimate requests.</div>`}</div>
  <div class="card"><h3>WAF hits · 7 days <span class="faint small">by rule and path</span></h3>
      ${waf.hits.length ? html`${wafHits(waf.hits)}
        <p class="small muted">Many hits from one or two IPs are usually an attack; the same rule firing for many different visitors on one path of your application is usually a false positive.</p>`
        : html`<div class="empty small">No WAF events in the last 7 days.</div>`}
      ${waf.protocol.length ? html`<h3 style="margin-top:16px">Methods and protocol <span class="faint small">by rule and first folder</span></h3>${wafHits(waf.protocol)}
        <p class="small muted">Also plain HTML of an editor. None of this is an attack by itself, but block mode refuses it: exclude what your applications need.</p>` : ""}</div>`;
}

const wafHits = (hits) => html`<div class="table-wrap" style="max-height:520px;overflow:auto"><table><thead><tr><th>Rule</th><th>Path</th><th>Hits</th><th>IPs</th><th>Servers</th><th></th></tr></thead><tbody>${hits.map((h) => html`<tr title="${h.sample}">
        <td class="mono">${h.rule || html`<span class="st-warn">many</span>`}</td><td class="mono small" style="min-width:170px;max-width:280px;word-break:break-all">${h.path}</td><td>${num(h.count)}${h.blocked ? html` <span class="faint small">(${h.blocked} blocked)</span>` : ""}</td>
        <td>${h.ips}</td><td class="small">${h.hosts.join(", ")}</td>
        ${h.rule ? html`<td class="nowrap">${h.here ? html`<button class="btn sm" data-action="wafExclude" data-rule="${h.rule}" data-path="${h.path}" data-count="${h.count}" title="False positive on ${wafScope(h.path)}">Exclude here</button>` : ""}
          <button class="btn sm" data-action="wafExclude" data-rule="${h.rule}" data-path="" data-count="${h.count}" title="False positive everywhere">everywhere</button></td>`
          : html`<td class="small muted">More hits in one request than the log lists. The same form with fewer fields shows the rules.</td>`}</tr>`)}</tbody></table></div>`;
