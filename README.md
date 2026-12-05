<p align="center">
  <img src="docs/assets/banner.svg" alt="NovaShield - self-hosted security command center" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-7c5cff?style=for-the-badge"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-22d3ee?style=for-the-badge&logo=python&logoColor=white">
  <img alt="Docker" src="https://img.shields.io/badge/docker-ready-22d3ee?style=for-the-badge&logo=docker&logoColor=white">
  <img alt="Agentless" src="https://img.shields.io/badge/agentless-SSH-a78bfa?style=for-the-badge">
  <img alt="Self-hosted" src="https://img.shields.io/badge/self--hosted-100%25-a78bfa?style=for-the-badge">
  <img alt="Tests" src="https://img.shields.io/badge/tests-126%20passing-2ee59d?style=for-the-badge">
  <a href="https://ko-fi.com/crypto90"><img alt="Support on Ko-fi" src="https://img.shields.io/badge/support-Ko--fi-ff5e5b?style=for-the-badge&logo=ko-fi&logoColor=white"></a>
</p>

<p align="center">
  <b>Audit · harden · patch · monitor · actively protect</b><br>
  servers, websites, containers, game servers, routers, Windows and AWS - every system you run -<br>
  from one self-hosted dashboard with a real WAF, realtime attack blocking, phone alerts and an AI Autopilot.
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-screenshots">Screenshots</a> ·
  <a href="#-features">Features</a> ·
  <a href="#-try-the-demo">Live demo</a> ·
  <a href="#-how-it-works">How it works</a> ·
  <a href="#-ai-autopilot">AI Autopilot</a> ·
  <a href="#-security">Security</a> ·
  <a href="#-support-novashield">Support ♥</a>
</p>

<p align="center">
  <img src="docs/screenshots/dashboard.jpg" alt="NovaShield dashboard" width="94%">
</p>

---

## ✦ Why NovaShield

New vulnerabilities appear every day - found faster than ever with AI - and bots sweep the entire internet for them within minutes. Keeping a handful of VPS, root servers, a home lab and a few websites patched and hardened quickly becomes a mess. NovaShield brings it all into one place:

<table>
<tr>
<td width="50%" valign="top">

**🎯 Rate everything**<br>
140+ checks turn each system into a security score and grade (A+ … F) plus a health score. Weakest systems first, biggest risks across the fleet at a glance.

</td>
<td width="50%" valign="top">

**🛠 Fix with one click**<br>
19 vetted playbooks - from patching and OS release upgrades to a full ModSecurity WAF - with safety nets: you see the exact script first, configs are validated, and firewall/SSH changes roll back automatically if NovaShield loses access.

</td>
</tr>
<tr>
<td valign="top">

**🛡 Block attackers everywhere - in seconds**<br>
Brute force, credential stuffing, exploit probes, injections, scanners, AI crawlers and floods are detected in realtime - from logs and from the WAF. An attacker seen on one system is blocked on all of them, in front of ufw and Docker.

</td>
<td valign="top">

**✦ Stay protected while you sleep**<br>
Uptime monitors, file integrity, change detection and phone alerts with one-tap actions - plus an optional AI Autopilot that investigates incidents, contains them within strict guardrails and sends you a report.

</td>
</tr>
</table>

**Agentless** - Linux and Windows over SSH; FRITZ!Box, Portainer, OPNsense, MikroTik and AWS through their APIs; everything else (NAS, cameras, websites) over the network. **One Docker container** - at home or on a server, installable as an app on your phone.

## 📸 Screenshots

<table>
<tr>
<td width="50%"><img src="docs/screenshots/host-overview.jpg" alt="System overview"><p align="center"><sub><b>System overview</b> - score, category breakdown, fix-first list, health</sub></p></td>
<td width="50%"><img src="docs/screenshots/host-findings.jpg" alt="Findings"><p align="center"><sub><b>Findings</b> - evidence, remediation and one-click fixes</sub></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/active-shield.jpg" alt="Active Shield"><p align="center"><sub><b>Active Shield</b> - fleet-wide attacker database and automatic blocking</sub></p></td>
<td><img src="docs/screenshots/world-map.jpg" alt="Attack origins"><p align="center"><sub><b>Attack origins</b> - countries and networks, block a whole hosting network</sub></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/honeypot.jpg" alt="SSH honeypot"><p align="center"><sub><b>SSH honeypot</b> - credentials, commands and malware URLs bots try</sub></p></td>
<td><img src="docs/screenshots/ai-incident.jpg" alt="AI Autopilot incident"><p align="center"><sub><b>AI Autopilot</b> - investigates, contains and reports incidents</sub></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/uptime.jpg" alt="Uptime monitors"><p align="center"><sub><b>Uptime</b> - websites, APIs and ports with 90-day history</sub></p></td>
<td><img src="docs/screenshots/status-page.jpg" alt="Public status page"><p align="center"><sub><b>Public status page</b> - optional, names and uptime only</sub></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/add-system.jpg" alt="Add system"><p align="center"><sub><b>Add system</b> - Linux, Windows, routers, Portainer, AWS ...; one script prepares a server</sub></p></td>
<td><img src="docs/screenshots/report.jpg" alt="Security report"><p align="center"><sub><b>Weekly report</b> - printable and e-mailed: what changed, what was blocked</sub></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/port-guard.jpg" alt="Port Guard"><p align="center"><sub><b>Port Guard</b> - flood limits for web and game servers, auto-detected</sub></p></td>
<td><img src="docs/screenshots/containers.jpg" alt="Containers"><p align="center"><sub><b>Containers</b> - Docker & Podman risks (docker.sock, exposed admin UIs …)</sub></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/discovery.jpg" alt="Network discovery"><p align="center"><sub><b>Discovery</b> - every device on your LAN, one click to protect</sub></p></td>
<td align="center"><img src="docs/screenshots/mobile.jpg" alt="NovaShield on a phone" width="46%"><p align="center"><sub><b>On your phone</b> - installable app, one-tap actions from alerts</sub></p></td>
</tr>
</table>

## 🧩 Features

<table>
<tr><td width="190" valign="top"><b>🔍 Security audit</b></td><td>SSH configuration & crypto · firewall state · exposed databases and admin services · brute-force protection · pending security updates · automatic updates · reboot required (badge + one-click reboot, watched until the system is back) · OS end-of-life (live data from endoflife.date) · <b>new OS releases</b> · UID-0 backdoors, empty passwords, sudo rules · kernel/sysctl hardening (SYN-flood, spoofing) · AppArmor/SELinux · time sync · auditd · file permissions · malware & cryptominer processes</td></tr>
<tr><td valign="top"><b>🧾 File integrity</b></td><td>Core programs and libraries verified against their packages (<code>dpkg --verify</code>, <code>rpm -V</code>, <code>apk audit</code>) · <code>/etc/ld.so.preload</code> rootkits · hashes of critical files (passwd, shadow, sudoers, PAM, sshd, shell profiles) and binaries compared scan to scan</td></tr>
<tr><td valign="top"><b>🔁 Change detection</b></td><td>New SSH keys, login accounts, listening ports, cron jobs / autostart services, SUID binaries, containers, changed critical files and replaced binaries - the classic signs of a backdoor</td></tr>
<tr><td valign="top"><b>🐞 Vulnerabilities</b></td><td>Installed packages matched against <a href="https://osv.dev">OSV.dev</a> (Debian, Ubuntu, Alpine, Rocky, Alma) with CVSS / distro severity and fixed versions</td></tr>
<tr><td valign="top"><b>🧬 Kernel</b></td><td>Running vs. installed kernel · CPU vulnerabilities (Spectre/Meltdown family) · taint flags (oops, MCE, lockups) · live patching · lockdown · kernel errors</td></tr>
<tr><td valign="top"><b>📦 Containers</b></td><td>Docker & Podman auto-detected on every host (and in every Portainer environment): privileged / host-PID containers · mounted <code>docker.sock</code> · admin UIs published to the internet · dangerous capabilities · writable host mounts · outdated & <code>:latest</code> images · unhealthy / crash-looping containers · daemon hardening · Docker bypassing UFW · optional Trivy image scans</td></tr>
<tr><td valign="top"><b>🌐 Websites & TLS</b></td><td>Domains auto-discovered from nginx/Apache · certificates on <b>every</b> TLS port incl. SMTP/IMAP/POP3 STARTTLS, LDAPS and admin UIs: trust, expiry, key size, SHA-1, legacy TLS · certificates on disk (origin certs behind Cloudflare) and Let's Encrypt auto-renewal · security headers · cookie flags · HTTP→HTTPS · version disclosure · <b>leaked files</b> (<code>.env</code>, <code>.git</code>, backups …)</td></tr>
<tr><td valign="top"><b>🧱 Web application firewall</b></td><td><b>ModSecurity + OWASP Core Rule Set</b> installed and managed per server (nginx, Apache): inspects bodies, cookies and headers and blocks SQLi, XSS, RCE, LFI and scanners before they reach your apps · detection → blocking mode, paranoia level, app exclusions (WordPress, Nextcloud …) · blocked requests feed the fleet-wide shield · plus a lightweight WAF-lite with rate and connection limits</td></tr>
<tr><td valign="top"><b>🛡 Active Shield</b></td><td>SSH brute force, invalid users, credential stuffing on any web login, exploit probes, injections (SQLi, XSS, XXE, NoSQL, traversal, Log4Shell, SSRF, command injection), scanners, protocol & open-proxy probing, AI crawlers, 404/error bursts and L7 floods from SSH, nginx, Apache, Caddy and WAF logs · fleet-wide threat scores with decay · escalating bans · allowlists · blocklist feeds · enforced via its own nftables table <b>before</b> ufw, firewalld and Docker</td></tr>
<tr><td valign="top"><b>🗺 Threat intelligence</b></td><td>Country and network (ASN) of every attacker (free iptoasn.com data) · world map · block a whole hosting network or country · reputation from <b>AbuseIPDB</b> and <b>CrowdSec</b> (known attackers are blocked sooner) · optional reporting of blocked attackers to AbuseIPDB</td></tr>
<tr><td valign="top"><b>🍯 Honeypots</b></td><td>SSH honeypot that looks like Ubuntu and records every password and key tried - optional fake shell records commands and malware URLs (nothing is executed or fetched) · decoy TCP ports · every touch blocks the source fleet-wide</td></tr>
<tr><td valign="top"><b>📡 Internet view</b></td><td>What scanners know about your public IPs (Shodan InternetDB, free): open ports, banner CVEs, "compromised" / end-of-life tags - per system and on the dashboard</td></tr>
<tr><td valign="top"><b>⚡ Realtime</b></td><td>Persistent SSH log streams (no agent): attackers blocked within ~2 seconds on every protected system · instant alerts for logins (critical after brute force), new users and sudo grants, OOM kills, disk errors and SYN floods</td></tr>
<tr><td valign="top"><b>🎮 Port Guard</b></td><td>Per-IP flood/DDoS limits for any TCP or UDP port - web, game servers (Minecraft, CS2/Source, Rust, ARK, Valheim, FiveM, TeamSpeak, Palworld …) and custom services, including Docker-published ports</td></tr>
<tr><td valign="top"><b>🔌 More system types</b></td><td><b>Windows</b> (OpenSSH + PowerShell: Defender, firewall, updates, RDP/NLA, SMBv1, BitLocker, failed logons) · <b>FRITZ!Box</b> (port forwardings, UPnP, remote access, firmware, Wi-Fi, devices) · <b>Portainer</b> (all environments, stacks - one-click "pull & redeploy") · <b>OPNsense</b> · <b>MikroTik</b> · <b>Proxmox VE</b> · <b>AWS</b> (EC2 security groups, IMDSv2, public snapshots/AMIs, encryption; Elastic Beanstalk health, retired platforms, managed updates)</td></tr>
<tr><td valign="top"><b>❤ Health & alarms</b></td><td>Disk space and inodes per mount, CPU, load, memory and swap every 5 minutes with <b>warning and critical alarms</b> per metric (CPU, load, memory and swap only when sustained, e.g. 10 min) and recovery messages · "disk full in N days" forecast · failed services & restart loops · OOM kills · zombie and stuck processes · runaway CPU hogs · read-only root filesystem · kernel errors - with charts, history and an active-alarms overview</td></tr>
<tr><td valign="top"><b>⏱ Uptime & status page</b></td><td>HTTP(S) and TCP monitors every minute (status codes, keywords, response time, certificate expiry) · alerts after two failed checks · 90-day history · optional public <code>/status</code> page</td></tr>
<tr><td valign="top"><b>🛠 Playbooks</b></td><td>Security / all updates · <b>OS release upgrade</b> (Ubuntu, Debian - pre-flight checks, runs detached) · automatic updates · fail2ban · firewall policy · SSH hardening (keys only, modern + post-quantum crypto) · kernel hardening · auditd · time sync · Docker hardening · <b>ModSecurity WAF</b> · nginx / Apache protection · reboot · <b>isolate host</b> · kill process · optional custom scripts</td></tr>
<tr><td valign="top"><b>🤖 Automation</b></td><td>Scheduled scans and health probes · auto security updates, auto low-risk hardening and auto reboots inside your maintenance window · daily backups</td></tr>
<tr><td valign="top"><b>📡 Discovery</b></td><td>Sweeps your LAN · MAC vendor, hostname, open ports, banners · device type (router, NAS, camera, printer, Proxmox, Home Assistant …) · devices from your FRITZ!Box and EC2 instances from AWS · one-click "protect" · new-device alerts</td></tr>
<tr><td valign="top"><b>📱 Notifications</b></td><td>ntfy · Gotify · Pushover · Telegram · Discord · Slack · e-mail · signed webhooks · <b>action buttons</b> (block an attacker, approve an AI proposal, isolate a server - single-use, expiring) · weekly security report</td></tr>
<tr><td valign="top"><b>✦ AI</b></td><td>Analyst chat with live data · one-click host analysis · <b>Autopilot</b> incident triage and containment · daily briefing · Claude (Anthropic API) or any self-hosted OpenAI-compatible model (Ollama, vLLM, LM Studio …)</td></tr>
<tr><td valign="top"><b>👥 Platform</b></td><td>Full system management in the web UI · users & roles · <b>passkeys</b> · TOTP 2FA · <b>single sign-on</b> (OpenID Connect: Authentik, Keycloak, Entra ID …) · API tokens · audit log · accepted risks · encrypted backups & restore · update check · installable app (PWA) · REST API</td></tr>
</table>

## 🚀 Quick start

**On a server / VPS**

```bash
git clone https://github.com/Crypto90/NovaShield.git && cd NovaShield
cp .env.example .env            # set NOVASHIELD_SECRET_KEY (openssl rand -base64 48) and TZ
docker compose up -d
docker compose logs novashield  # shows the one-time setup token
```

Open `https://<server>:8443`, enter the setup token and create your admin account. The certificate is self-signed - add your hostname/IP via `NOVASHIELD_TLS_HOSTNAMES`, or run NovaShield behind your reverse proxy with `NOVASHIELD_TLS=off`.

> [!IMPORTANT]
> NovaShield holds the keys to your servers. Do not expose port 8443 to the whole internet - restrict it to your IP or VPN, and enable 2FA.

**With Portainer** - *Stacks → Add stack → Web editor*, paste [`deploy/portainer-stack.yml`](deploy/portainer-stack.yml) (prebuilt multi-arch image `ghcr.io/crypto90/novashield:latest`, amd64 + arm64) and set `NOVASHIELD_SECRET_KEY` and `TZ`.

**At home** (LAN discovery, honeypot ports, local servers)

```bash
docker compose -f docker-compose.home.yml up -d
```

Uses host networking so NovaShield sees every device on your network (Linux hosts). An optional fully local AI model (Ollama) is included as a commented example.

**Updating** - your data lives in the volume; the database is migrated automatically on start. Download an encrypted backup first (*Settings → Backups & updates*), then:

```bash
git pull && docker compose up -d --build         # docker-compose.yml / docker-compose.home.yml build from source
```

Prebuilt image in Portainer: open the stack → *Editor* → *Update the stack* with **Re-pull image and redeploy** enabled (`ghcr.io/crypto90/novashield:latest` is rebuilt on every push to the main branch).

## 🎬 Try the demo

Explore NovaShield with realistic sample data - no servers needed:

```bash
docker compose build
docker compose run --rm --service-ports novashield python -m novashield.demo
```

Open `https://localhost:8443` and sign in with **`demo` / `NovaShield-Demo-2026!`**. The demo lives in a temporary database; scans, playbooks and SSH connections are disabled.

## ➕ Adding systems

**Linux / Unix servers** (VPS, root servers, Raspberry Pi, NAS …) get the full audit, hardening and live protection. *Systems → Add system* shows one script to paste into a **root** shell on the server. It:

* creates a dedicated user `novashield` (password locked, key login only) with passwordless sudo,
* installs NovaShield's own Ed25519 key for it - and removes that key from `root` if it was there,
* checks that sudo works and prints the server's **host key fingerprints**.

Paste the fingerprint into the form and NovaShield refuses to connect if a different machine ever answers (otherwise the key is pinned on first contact). Servers you already added as `root` get a **Switch to a dedicated user** button: NovaShield sets the user up over its current connection, verifies the new login, and only then removes its key from root. Passwords and sudo-with-password work too (encrypted at rest, never placed on a command line).

**Other system types:**

| Type | How | What you get |
|---|---|---|
| Windows | OpenSSH + PowerShell (the form shows the one-time setup command) | Defender, firewall, updates, RDP/NLA, SMBv1, UAC, BitLocker, accounts, failed logons → shield |
| FRITZ!Box | TR-064 with a FRITZ!Box user | port forwardings, UPnP, remote access, firmware, Wi-Fi, connected devices |
| Portainer | access token | every environment's containers and stacks, stack updates |
| OPNsense · MikroTik | API key / REST user | firmware, services, exposed management, users, firewall |
| AWS | read-only access key, one system per region | EC2 + Elastic Beanstalk checks, instances into Discovery |
| Network device / website | address or URL | ports, TLS, headers, leaked files, uptime |

Everything is managed in the web interface: edit any setting, pause monitoring, run bulk actions (scan, shield on/off, auto-patch, pause, delete) and delete systems - optionally removing NovaShield's firewall rules from the server.

## 🧭 How it works

```mermaid
flowchart LR
    subgraph NS["NovaShield · one Docker container"]
        UI["Web UI · REST API"]
        CORE["Scanner · 140+ checks · scoring · CVEs"]
        SHIELD["Active Shield · fleet IP intelligence"]
        AUTO["Scheduler · playbooks · jobs"]
        AI["AI analyst · Autopilot"]
        UI --- CORE --- AUTO
        CORE --- SHIELD --- AI
    end
    NS -- "SSH · pinned host keys" --> L["Linux servers · VPS · Pi · NAS"]
    L -- "realtime auth & web logs" --> SHIELD
    SHIELD -- "nftables blocklist · Port Guard" --> L
    NS -- "ports · TLS · HTTP · uptime" --> D["Routers · cameras · websites · IoT"]
    NS -- "APIs" --> API["FRITZ!Box · Portainer · OPNsense · MikroTik · AWS"]
    W["WAF · ModSecurity + CRS"] -- "blocked requests" --> SHIELD
    NS -- "alerts" --> P["Phone · chat · e-mail"]
```

* **Scan** (every 6 h by default): a read-only POSIX shell collector gathers facts; NovaShield evaluates 140+ checks, matches CVEs, tests exposure from the outside and scores the result. An open critical issue always caps the grade at F.
* **Probe** (every 5 min): health metrics, attack logs and shield sync.
* **Realtime**: one SSH session per server follows `journalctl` / auth and web logs. An IP crossing the threshold (≈ 20 failed SSH logins, 4 exploit probes, 2 injection attempts, 1 honeypot hit …) is blocked on every protected system. Your own systems, admin login IPs, private ranges, Cloudflare's edge and your allowlist are never blocked.
* **Playbooks** show the exact script before running. Firewall and SSH changes arm a *dead-man's switch*: unless NovaShield can open a **new** SSH connection afterwards and confirm, the host rolls the change back after 2 minutes. nginx, Apache, sshd and Docker changes are validated (`nginx -t`, `apachectl configtest`, `sshd -t`, `dockerd --validate`) and restored on failure.

> [!TIP]
> Start the shield in **monitor** mode, review the attacker list for a day, then switch to **protect**.

## ✦ AI Autopilot

*AI Autopilot → AI settings*: use **Claude** via the Anthropic API (default model `claude-opus-5-5`) or a **self-hosted** OpenAI-compatible model (Ollama, vLLM, LM Studio, llama.cpp …) so no data leaves your network.

| | |
|---|---|
| **Assistant** | Ask anything about your fleet; the model looks up live data through read-only tools. Actions it suggests (block an IP, run a playbook) become approval requests you confirm with one click. |
| **Autopilot – advise** | For events at or above your chosen severity, the AI investigates and writes an incident report (`VERDICT · SUMMARY · ACTIONS · NEXT STEPS`) to your phone; actions wait for approval. |
| **Autopilot – act** | The AI may execute the action types you enable: block attackers, run low-risk playbooks (patching, kernel hardening, fail2ban …), optionally isolate a host - only with hard compromise evidence. |

**Guardrails are enforced by NovaShield, not by the prompt:** the AI can never unblock, change settings, touch protected or private addresses or run custom commands; hourly budgets limit actions and incidents; everything is audited. Log data is attacker-controlled, so it is fenced as untrusted input - and the guardrails make prompt injection unable to weaken your defences.

## 📱 Notifications

Fastest path: install the free **ntfy** app, subscribe to a long random topic, then *Settings → Notifications → ntfy* with the same topic → *Test*. Gotify, Pushover, Telegram, Discord, Slack, e-mail and signed webhooks work the same way. Every channel has its own minimum severity and event filter; repeated alerts are throttled.

Alerts carry **action buttons**: *Block 24h* for an attacker in monitor mode, *Unblock* for a false alarm, *Approve / Reject* for AI proposals, *Isolate server* when compromise indicators appear. Telegram buttons work out of the box; ntfy and links need the *Public URL* (e.g. reachable via VPN). Links are single-use and expire, opening one never executes anything (a confirmation page does), and isolating a server always requires a signed-in operator.

## 🔐 Security

NovaShield is built to be trusted with the keys to your infrastructure:

* Credentials (SSH keys, passwords, sudo passwords, AI and notification tokens) encrypted with **AES-256-GCM**, bound to their purpose; master key from `NOVASHIELD_SECRET_KEY`.
* **Passkeys** (WebAuthn, user verification required) · **single sign-on** via OpenID Connect (PKCE, signature-verified ID tokens, role mapping) · **scrypt** password hashing · login throttling · **TOTP 2FA** · server-side sessions (`HttpOnly`, `SameSite=Strict`, `Secure`) · CSRF protection · roles (admin / operator / viewer) · scoped API tokens · full audit log.
* Strict Content-Security-Policy, **no third-party JavaScript**, no frontend build chain, only 7 pinned Python dependencies.
* Container runs as non-root with a read-only root filesystem, all capabilities dropped and `no-new-privileges`.
* SSH host-key pinning or admin-verified fingerprints · dedicated sudo user instead of root · one-time setup token · secrets never shown again after saving · encrypted backups (scrypt + AES-256-GCM).

Found a vulnerability? Please report it privately to the maintainers instead of opening a public issue.

## ⚙️ Configuration & API

Environment variables are documented in [`.env.example`](.env.example); everything else lives in *Settings*. The REST API is described at `/api/openapi.json` - create a token under *Settings → API tokens* and send `Authorization: Bearer ns_…`.

## 🧪 Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt pytest
python -m pytest                                                     # 126 tests
NOVASHIELD_TLS=off NOVASHIELD_DATA_DIR=./data python -m novashield   # http://localhost:8443
```

| Path | Contents |
|---|---|
| `novashield/scanner/` | collector, parser, checks, scoring, CVE matching, external scan, internet view, Windows |
| `novashield/integrations/` | FRITZ!Box, Portainer, OPNsense, MikroTik, AWS |
| `novashield/shield.py` · `portguard.py` · `realtime.py` · `honeypot.py` · `ssh_honeypot.py` · `geo.py` · `intel.py` | Active Shield and threat intelligence |
| `novashield/monitors.py` · `report.py` · `actions.py` · `telegram_bot.py` | uptime, reports, notification actions |
| `novashield/webauthn.py` · `oidc.py` | passkeys and single sign-on |
| `novashield/remediation/` | playbooks and job runner |
| `novashield/ai.py` | AI assistant and Autopilot |
| `novashield/api/` · `novashield/web/` | REST API and web UI |

## ⚠️ Limitations

* Host-based protection cannot absorb volumetric DDoS that saturates your uplink - use your provider's or CDN's DDoS protection for that. NovaShield handles connection floods, L7 floods and abusive sources.
* Enforcement needs nftables on the host (standard on Debian 10+, Ubuntu 20.04+, RHEL 8+); older systems still get audits, alerts and fail2ban.
* The ModSecurity WAF playbook supports nginx on Debian/Ubuntu and Apache on Debian/Ubuntu/RHEL; Caddy, Traefik and others are covered by log detection, network blocking and Port Guard.
* Passkeys need NovaShield on a domain name with HTTPS (browsers refuse IP addresses).
* CVE matching (api.osv.dev), GeoIP data (iptoasn.com), the internet view (internetdb.shodan.io) and reputation lookups need outbound HTTPS from NovaShield.

## 🗺 Roadmap

macOS audits · pfSense and UniFi integrations · Azure, Google Cloud and Hetzner Cloud · Kubernetes · optional push agent for hosts behind NAT · container image auto-updates · CIS benchmark mappings · Web Push notifications · multi-instance federation

## ☕ Support NovaShield

NovaShield is free, open source and built in our spare time. If it keeps your servers safe, you can support its development - it pays for test servers and keeps new features coming:

<p align="center"><a href="https://ko-fi.com/crypto90"><img src="https://ko-fi.com/img/githubbutton_sm.svg" alt="Support NovaShield on Ko-fi"></a></p>

Other ways to help: star the repository, report bugs and false positives, and tell others about it.

## 📄 License

**NovaShield** - Copyright © 2026 **GamerNova.net** and **Crypto90**.

Licensed under the [GNU Affero General Public License v3.0 or later](LICENSE). In plain words: you may use, self-host, study, modify and share NovaShield freely. If you distribute it - or offer a modified version to others over a network - you must make your source code available under the same license. The web interface links to the source code as the license requires; set `NOVASHIELD_SOURCE_URL` to your fork if you run a modified version.

<p align="center"><img src="novashield/web/assets/logo.svg" width="42" alt=""><br><sub>Built with ✦ by GamerNova.net & Crypto90 · <a href="https://ko-fi.com/crypto90">Support on Ko-fi</a></sub></p>
