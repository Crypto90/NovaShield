<p align="center">
  <img src="docs/assets/banner.svg" alt="NovaShield - self-hosted security command center" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-7c5cff?style=for-the-badge"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-22d3ee?style=for-the-badge&logo=python&logoColor=white">
  <img alt="Docker" src="https://img.shields.io/badge/docker-ready-22d3ee?style=for-the-badge&logo=docker&logoColor=white">
  <img alt="Agentless" src="https://img.shields.io/badge/agentless-SSH-a78bfa?style=for-the-badge">
  <img alt="Self-hosted" src="https://img.shields.io/badge/self--hosted-100%25-a78bfa?style=for-the-badge">
  <img alt="Tests" src="https://img.shields.io/badge/tests-71%20passing-2ee59d?style=for-the-badge">
  <a href="https://ko-fi.com/crypto90"><img alt="Support on Ko-fi" src="https://img.shields.io/badge/support-Ko--fi-ff5e5b?style=for-the-badge&logo=ko-fi&logoColor=white"></a>
</p>

<p align="center">
  <b>Audit · harden · patch · monitor · actively protect</b><br>
  servers, websites, containers, game servers and every device on your network -<br>
  from one self-hosted dashboard with realtime attack blocking, phone alerts and an AI Autopilot.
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
85 checks turn each system into a security score and grade (A+ … F) plus a health score. Weakest systems first, biggest risks across the fleet at a glance.

</td>
<td width="50%" valign="top">

**🛠 Fix with one click**<br>
17 vetted playbooks with safety nets: you see the exact script first, configs are validated, and firewall/SSH changes roll back automatically if NovaShield loses access.

</td>
</tr>
<tr>
<td valign="top">

**🛡 Block attackers everywhere - in seconds**<br>
Brute force, exploit probes, injections, scanners, AI crawlers and floods are detected from your logs in realtime. An attacker seen on one system is blocked on all of them, in front of ufw and Docker.

</td>
<td valign="top">

**✦ Stay protected while you sleep**<br>
Health monitoring, change detection and phone notifications - plus an optional AI Autopilot that investigates incidents, contains them within strict guardrails and sends you a report.

</td>
</tr>
</table>

**Agentless** - Linux systems are managed over SSH, everything else (routers, NAS, cameras, websites) over the network. **One Docker container** - at home or on a server.

## 📸 Screenshots

<table>
<tr>
<td width="50%"><img src="docs/screenshots/host-overview.jpg" alt="System overview"><p align="center"><sub><b>System overview</b> - score, category breakdown, fix-first list, health</sub></p></td>
<td width="50%"><img src="docs/screenshots/host-findings.jpg" alt="Findings"><p align="center"><sub><b>Findings</b> - evidence, remediation and one-click fixes</sub></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/active-shield.jpg" alt="Active Shield"><p align="center"><sub><b>Active Shield</b> - fleet-wide attacker database and automatic blocking</sub></p></td>
<td><img src="docs/screenshots/ai-incident.jpg" alt="AI Autopilot incident"><p align="center"><sub><b>AI Autopilot</b> - investigates, contains and reports incidents</sub></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/port-guard.jpg" alt="Port Guard"><p align="center"><sub><b>Port Guard</b> - flood limits for web and game servers, auto-detected</sub></p></td>
<td><img src="docs/screenshots/containers.jpg" alt="Containers"><p align="center"><sub><b>Containers</b> - Docker & Podman risks (docker.sock, exposed admin UIs …)</sub></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/discovery.jpg" alt="Network discovery"><p align="center"><sub><b>Discovery</b> - every device on your LAN, one click to protect</sub></p></td>
<td><img src="docs/screenshots/systems.jpg" alt="Systems"><p align="center"><sub><b>Systems</b> - add, edit, pause, bulk actions</sub></p></td>
</tr>
</table>

## 🧩 Features

<table>
<tr><td width="190" valign="top"><b>🔍 Security audit</b></td><td>SSH configuration & crypto · firewall state · exposed databases and admin services · brute-force protection · pending security updates · automatic updates · reboot required · OS end-of-life · UID-0 backdoors, empty passwords, sudo rules · kernel/sysctl hardening (SYN-flood, spoofing) · AppArmor/SELinux · time sync · auditd · file permissions · malware & cryptominer processes</td></tr>
<tr><td valign="top"><b>🐞 Vulnerabilities</b></td><td>Installed packages matched against <a href="https://osv.dev">OSV.dev</a> (Debian, Ubuntu, Alpine, Rocky, Alma) with CVSS / distro severity and fixed versions</td></tr>
<tr><td valign="top"><b>🧬 Kernel</b></td><td>Running vs. installed kernel · CPU vulnerabilities (Spectre/Meltdown family) · taint flags (oops, MCE, lockups) · live patching · lockdown · kernel errors</td></tr>
<tr><td valign="top"><b>📦 Containers</b></td><td>Docker & Podman auto-detected on every host: privileged / host-PID containers · mounted <code>docker.sock</code> (Portainer, Traefik …) · admin UIs published to the internet · dangerous capabilities · writable host mounts · outdated & <code>:latest</code> images · unhealthy / crash-looping containers · log rotation · daemon hardening · Docker bypassing UFW · optional Trivy image scans</td></tr>
<tr><td valign="top"><b>🌐 Websites</b></td><td>Domains auto-discovered from nginx/Apache · TLS expiry, trust and legacy protocols · security headers · cookie flags · HTTP→HTTPS · version disclosure · <b>leaked files</b> (<code>.env</code>, <code>.git</code>, backups, <code>phpinfo</code> …)</td></tr>
<tr><td valign="top"><b>❤ Health</b></td><td>Load, CPU, memory, swap, disks & inodes · failed services & restart loops · OOM kills · zombie and stuck processes · runaway CPU hogs · read-only root filesystem · kernel errors - with charts and history</td></tr>
<tr><td valign="top"><b>🔁 Change detection</b></td><td>Alerts on new SSH keys, new login accounts, new listening ports, new cron jobs / autostart services, new SUID binaries and new containers - the classic signs of a backdoor</td></tr>
<tr><td valign="top"><b>🛡 Active Shield</b></td><td>Detects SSH brute force, invalid users, exploit-path probes, SQLi/XSS/traversal/Log4Shell/command injection, vulnerability scanners, AI crawlers, 404 and L7 floods from SSH, nginx, Apache and Caddy logs · fleet-wide IP threat scores with decay · escalating bans (1d → 7d → 30d) · allowlists · blocklist feeds · honeypot ports · enforced via its own nftables table <b>before</b> ufw, firewalld and Docker, persistent across reboots</td></tr>
<tr><td valign="top"><b>⚡ Realtime</b></td><td>Persistent SSH log streams (no agent): attackers blocked within ~2 seconds on every protected system · instant alerts for logins (critical after brute force), new users and sudo grants, OOM kills, disk errors and SYN floods</td></tr>
<tr><td valign="top"><b>🎮 Port Guard</b></td><td>Per-IP flood/DDoS limits for any TCP or UDP port - web, game servers (Minecraft, CS2/Source, Rust, ARK, Valheim, FiveM, TeamSpeak, Palworld …) and custom services, including Docker-published ports</td></tr>
<tr><td valign="top"><b>🧱 Web protection</b></td><td>WAF-lite playbooks for <b>nginx</b> and <b>Apache</b>: block scanners, AI crawlers, exploit paths and injection patterns · per-IP rate & connection limits · security headers · hidden versions · validated and auto-restored on error</td></tr>
<tr><td valign="top"><b>🛠 Playbooks</b></td><td>Security / all updates · automatic updates · fail2ban · firewall policy (ufw/firewalld) · SSH hardening (keys only, modern + post-quantum crypto) · kernel hardening · auditd · time sync · Docker hardening · nginx / Apache protection · reboot · <b>isolate host</b> · kill process · optional custom scripts</td></tr>
<tr><td valign="top"><b>🤖 Automation</b></td><td>Scheduled scans and health probes · auto security updates, auto low-risk hardening and auto reboots inside your maintenance window</td></tr>
<tr><td valign="top"><b>📡 Discovery</b></td><td>Sweeps your LAN · MAC vendor, hostname, open ports, banners · device type (router, NAS, camera, printer, Proxmox, Home Assistant …) · one-click "protect" · new-device alerts</td></tr>
<tr><td valign="top"><b>📱 Notifications</b></td><td>ntfy · Gotify · Pushover · Telegram · Discord · Slack · e-mail · signed webhooks - per-channel severity and event filters, flood suppression</td></tr>
<tr><td valign="top"><b>✦ AI</b></td><td>Analyst chat with live data · one-click host analysis · <b>Autopilot</b> incident triage and containment · daily briefing · Claude (Anthropic API) or any self-hosted OpenAI-compatible model (Ollama, vLLM, LM Studio …)</td></tr>
<tr><td valign="top"><b>👥 Platform</b></td><td>Full system management in the web UI (add, edit, pause, bulk actions, delete with server cleanup) · users & roles · TOTP 2FA · API tokens · audit log · accepted risks · REST API</td></tr>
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

**At home** (LAN discovery, honeypot ports, local servers)

```bash
docker compose -f docker-compose.home.yml up -d
```

Uses host networking so NovaShield sees every device on your network (Linux hosts). An optional fully local AI model (Ollama) is included as a commented example.

## 🎬 Try the demo

Explore NovaShield with realistic sample data - no servers needed:

```bash
docker compose build
docker compose run --rm --service-ports novashield python -m novashield.demo
```

Open `https://localhost:8443` and sign in with **`demo` / `NovaShield-Demo-2026!`**. The demo lives in a temporary database; scans, playbooks and SSH connections are disabled.

## ➕ Adding systems

**Linux / Unix servers** (VPS, root servers, Raspberry Pi, NAS …) get the full audit, hardening and live protection. *Systems → Add system*: NovaShield generates its own Ed25519 key - paste the shown one-liner on the server:

```bash
mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo 'ssh-ed25519 AAAA… novashield' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
```

Connect as `root`, or (recommended) as a dedicated sudo user:

```bash
useradd -m -s /bin/bash novashield && echo 'novashield ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/novashield && chmod 440 /etc/sudoers.d/novashield
```

The SSH host key is pinned on first contact; if it ever changes, NovaShield refuses to connect and alerts you instead of sending credentials. Passwords and sudo-with-password work too (encrypted at rest, never placed on a command line).

**Network devices & websites** (routers, cameras, IoT, Windows machines, any URL): add them as *Network device / website* for port exposure, TLS, header and leaked-file checks plus up/down monitoring - or find them via **Discovery** and click *Protect*.

Everything is managed in the web interface: edit any setting, pause monitoring, run bulk actions (scan, shield on/off, auto-patch, pause, delete) and delete systems - optionally removing NovaShield's firewall rules from the server.

## 🧭 How it works

```mermaid
flowchart LR
    subgraph NS["NovaShield · one Docker container"]
        UI["Web UI · REST API"]
        CORE["Scanner · 85 checks · scoring · CVEs"]
        SHIELD["Active Shield · fleet IP intelligence"]
        AUTO["Scheduler · playbooks · jobs"]
        AI["AI analyst · Autopilot"]
        UI --- CORE --- AUTO
        CORE --- SHIELD --- AI
    end
    NS -- "SSH · pinned host keys" --> L["Linux servers · VPS · Pi · NAS"]
    L -- "realtime auth & web logs" --> SHIELD
    SHIELD -- "nftables blocklist · Port Guard" --> L
    NS -- "ports · TLS · HTTP" --> D["Routers · cameras · websites · IoT"]
    NS -- "alerts" --> P["Phone · chat · e-mail"]
```

* **Scan** (every 6 h by default): a read-only POSIX shell collector gathers facts; NovaShield evaluates 85 checks, matches CVEs, tests exposure from the outside and scores the result. An open critical issue always caps the grade at F.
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

## 🔐 Security

NovaShield is built to be trusted with the keys to your infrastructure:

* Credentials (SSH keys, passwords, sudo passwords, AI and notification tokens) encrypted with **AES-256-GCM**, bound to their purpose; master key from `NOVASHIELD_SECRET_KEY`.
* **scrypt** password hashing · login throttling · **TOTP 2FA** · server-side sessions (`HttpOnly`, `SameSite=Strict`, `Secure`) · CSRF protection · roles (admin / operator / viewer) · scoped API tokens · full audit log.
* Strict Content-Security-Policy, **no third-party JavaScript**, no frontend build chain, only 7 pinned Python dependencies.
* Container runs as non-root with a read-only root filesystem, all capabilities dropped and `no-new-privileges`.
* SSH host-key pinning · one-time setup token · secrets never shown again after saving.

Found a vulnerability? Please report it privately to the maintainers instead of opening a public issue.

## ⚙️ Configuration & API

Environment variables are documented in [`.env.example`](.env.example); everything else lives in *Settings*. The REST API is described at `/api/openapi.json` - create a token under *Settings → API tokens* and send `Authorization: Bearer ns_…`.

## 🧪 Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt pytest
python -m pytest                                                     # 71 tests
NOVASHIELD_TLS=off NOVASHIELD_DATA_DIR=./data python -m novashield   # http://localhost:8443
```

| Path | Contents |
|---|---|
| `novashield/scanner/` | collector, parser, checks, scoring, CVE matching, external scan |
| `novashield/shield.py` · `portguard.py` · `realtime.py` · `honeypot.py` | Active Shield |
| `novashield/remediation/` | playbooks and job runner |
| `novashield/ai.py` | AI assistant and Autopilot |
| `novashield/api/` · `novashield/web/` | REST API and web UI |

## ⚠️ Limitations

* Host-based protection cannot absorb volumetric DDoS that saturates your uplink - use your provider's or CDN's DDoS protection for that. NovaShield handles connection floods, L7 floods and abusive sources.
* Enforcement needs nftables on the host (standard on Debian 10+, Ubuntu 20.04+, RHEL 8+); older systems still get audits, alerts and fail2ban.
* Native web protection playbooks exist for nginx and Apache; Caddy, Traefik and others are covered by log detection, network blocking and Port Guard.
* CVE matching needs outbound access to api.osv.dev. Windows hosts are checked over the network only (for now).

## 🗺 Roadmap

Windows (WinRM / OpenSSH) and macOS audits · router & firewall integrations (OPNsense, pfSense, MikroTik, UniFi) · Kubernetes · optional push agent for hosts behind NAT · container image auto-updates · CrowdSec / AbuseIPDB integration · GeoIP / ASN enrichment · CIS mappings · PDF reports · multi-instance federation

## ☕ Support NovaShield

NovaShield is free, open source and built in our spare time. If it keeps your servers safe, you can support its development - it pays for test servers and keeps new features coming:

<p align="center"><a href="https://ko-fi.com/crypto90"><img src="https://ko-fi.com/img/githubbutton_sm.svg" alt="Support NovaShield on Ko-fi"></a></p>

Other ways to help: star the repository, report bugs and false positives, and tell others about it.

## 📄 License

**NovaShield** - Copyright © 2026 **GamerNova.net** and **Crypto90**.

Licensed under the [GNU Affero General Public License v3.0 or later](LICENSE). In plain words: you may use, self-host, study, modify and share NovaShield freely. If you distribute it - or offer a modified version to others over a network - you must make your source code available under the same license. The web interface links to the source code as the license requires; set `NOVASHIELD_SOURCE_URL` to your fork if you run a modified version.

<p align="center"><img src="novashield/web/assets/logo.svg" width="42" alt=""><br><sub>Built with ✦ by GamerNova.net & Crypto90 · <a href="https://ko-fi.com/crypto90">Support on Ko-fi</a></sub></p>
