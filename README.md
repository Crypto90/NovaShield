<p align="center">
  <img src="docs/assets/banner.svg" alt="NovaShield - self-hosted security command center" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-7c5cff?style=for-the-badge"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-22d3ee?style=for-the-badge&logo=python&logoColor=white">
  <img alt="Docker" src="https://img.shields.io/badge/docker-ready-22d3ee?style=for-the-badge&logo=docker&logoColor=white">
  <img alt="Least privilege" src="https://img.shields.io/badge/access-gate%20%7C%20push%20agent-a78bfa?style=for-the-badge">
  <img alt="Self-hosted" src="https://img.shields.io/badge/self--hosted-100%25-a78bfa?style=for-the-badge">
  <img alt="Tests" src="https://img.shields.io/badge/tests-3936%20passing-2ee59d?style=for-the-badge">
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
150+ checks turn each system into a security score and grade (A+ … F) plus a health score. Weakest systems first, biggest risks across the fleet at a glance.

</td>
<td width="50%" valign="top">

**🛠 Fix with one click**<br>
24 vetted playbooks - from patching and OS release upgrades to a full ModSecurity WAF - with safety nets: you see the script first, configs are validated, and firewall/SSH changes roll back automatically if NovaShield loses access.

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

**Least privilege by design** - on Linux servers NovaShield's key can only start the **NovaShield gate**, a small root-owned program that accepts fixed commands; **the server decides** whether NovaShield may only look (*monitor*), also block attackers (*protect*) or also run playbooks (*manage*) - NovaShield can lower that, never raise it. Or skip inbound access entirely with the **push agent**: the server reports to NovaShield every few seconds. Windows over SSH; FRITZ!Box, Portainer, OPNsense, MikroTik and AWS through API accounts with the fewest rights each device allows; everything else (NAS, cameras, websites) over the network. **One Docker container** - at home or on a server, installable as an app on your phone. → [Security model](docs/SECURITY.md)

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
<tr><td valign="top"><b>🧾 File integrity</b></td><td>Core programs and libraries verified against their packages (<code>dpkg --verify</code>, <code>rpm -V</code>, <code>apk audit</code>) · <code>/etc/ld.so.preload</code> rootkits · hashes of critical files (passwd, shadow, sudoers, PAM, sshd, shell profiles) and binaries compared scan to scan - a replaced program is explained only by a new version of its verified package · what NovaShield's own SSH playbooks wrote is no alarm, as long as nobody changes it afterwards</td></tr>
<tr><td valign="top"><b>🔁 Change detection</b></td><td>New SSH keys, login accounts, listening ports, SUID binaries, containers, changed critical files and replaced binaries - the classic signs of a backdoor · <b>files that start programs</b>: cron (also <code>cron.daily</code> and jobs of <code>at</code>), services with their content and drop-ins, init and login scripts, PAM, udev rules, hooks of apt, kernel modules - when they are not as a package brought them, so an update is no news · a change is told once and <b>stays listed until you confirm it</b>, also in the weekly report</td></tr>
<tr><td valign="top"><b>🐞 Vulnerabilities</b></td><td>Installed packages matched against <a href="https://osv.dev">OSV.dev</a> (Debian, Ubuntu, Alpine, Rocky, Alma) with CVSS / distro severity and fixed versions · <b>Synology DSM</b>: DSM version, build and update plus the installed DSM packages matched against <a href="https://www.synology.com/en-global/security/advisory">Synology's security advisories</a> (advisory ID, CVEs, fixed release; critical ones are notified), pending DSM updates, DSM's automatic-update setting and end of life (Synology's life-cycle policy and product status)</td></tr>
<tr><td valign="top"><b>🧬 Kernel</b></td><td>Running vs. installed kernel · CPU vulnerabilities (Spectre/Meltdown family) · taint flags (oops, MCE, lockups) · live patching · lockdown · kernel errors</td></tr>
<tr><td valign="top"><b>📦 Containers</b></td><td>Docker & Podman auto-detected on every host (and in every Portainer environment): <b>runtime drift</b> (binaries, libraries, account files or SSH keys changed inside a running container - a compromise indicator) · <b>auto-updaters</b> like Watchtower flagged · containers that suddenly run a different image · privileged / host-PID containers · mounted <code>docker.sock</code> · admin UIs published to the internet · dangerous capabilities · writable host mounts · outdated & <code>:latest</code> images · unhealthy / crash-looping containers · daemon hardening · Docker bypassing UFW · optional Trivy image scans</td></tr>
<tr><td valign="top"><b>🌐 Websites & TLS</b></td><td>Domains auto-discovered from nginx/Apache (checked when they point to that server; sites behind a CDN are entered by hand) · certificates on <b>every</b> TLS port incl. SMTP/IMAP/POP3 STARTTLS, LDAPS and admin UIs: trust, expiry, key size, SHA-1, legacy TLS · certificates on disk (origin certs behind Cloudflare) and Let's Encrypt auto-renewal · security headers · cookie flags · HTTP→HTTPS · version disclosure · <b>leaked files</b> (<code>.env</code>, <code>.git</code>, backups …)</td></tr>
<tr><td valign="top"><b>🧱 Web application firewall</b></td><td><b>ModSecurity + OWASP Core Rule Set</b> on nginx and Apache: inspects bodies, cookies and headers and blocks SQLi, XSS, RCE, LFI and scanners before they reach your apps · <b>one central policy</b> for all servers (mode, paranoia, threshold, app and rule exclusions) with drift detection and one-click roll-out · WAF hits grouped by rule and path - a false positive becomes a fleet-wide exclusion with one click · a ModSecurity you configured yourself is left alone · blocked requests feed the fleet-wide shield · plus a lightweight WAF-lite with rate and connection limits</td></tr>
<tr><td valign="top"><b>🛡 Active Shield</b></td><td>SSH brute force, invalid users, credential stuffing on any web login, exploit probes, injections (SQLi, XSS, XXE, NoSQL, traversal, Log4Shell, SSRF, command injection), scanners, protocol & open-proxy probing, AI crawlers, 404/error bursts and L7 floods from SSH, nginx, Apache, Caddy and WAF logs · <b>distributed scrapers</b>: one browser signature from thousands of addresses with a request or two each (no Referer, pages only, session ID in the URL, outdated browser version, traffic far above the usual for the hour) - alarm with the top networks and the reason uptime monitors fail, plus a one-click web server rule for outdated browser versions (User-Agent + no Referer + no app cookie → 403, configtest, graceful reload, automatic restore; it adds to the rule the server has), applied automatically on critical alarms (in protect mode on servers of the manage tier; can be switched off; at most once per server and hour; Undo button; what was blocked automatically is removed after days without the signature). Apps, feeds and links shared in messengers look similar: they are a warning at most, and a browser version that is current is never offered for a block · failed logins of self-hosted services: mail (Postfix, Dovecot), Proxmox VE / Backup Server, Nextcloud, Vaultwarden and Home Assistant (also in Docker) · fleet-wide threat scores with decay (IPv6 attackers counted per /64) · escalating bans · allowlists · blocklist feeds · enforced via its own nftables table <b>before</b> ufw, firewalld and Docker - rendered and validated <b>on the server</b> from data, NovaShield's own address always allowed, automatic rollback unless confirmed over a new connection, observe-only mode, local kill switch</td></tr>
<tr><td valign="top"><b>🗺 Threat intelligence</b></td><td>Country and network (ASN) of every attacker (free iptoasn.com data) · world map · block a whole hosting network or country · reputation from <b>AbuseIPDB</b> and <b>CrowdSec</b> (known attackers are blocked sooner) · optional reporting of blocked attackers to AbuseIPDB</td></tr>
<tr><td valign="top"><b>🔎 Search engines</b></td><td>The crawlers of <b>Google, Bing, Apple and DuckDuckGo</b> are never blocked, also not by a country or network block or a feed - however many 404 or requests they cause, your websites stay in the search results. They are recognised by the address lists the operators publish (downloaded twice a day), never by the User-Agent: a fake Googlebot is blocked like everybody else. AI crawlers are not included; can be switched off</td></tr>
<tr><td valign="top"><b>🍯 Honeypots</b></td><td>SSH honeypot that looks like Ubuntu and records every password and key tried - optional fake shell records commands and malware URLs (nothing is executed or fetched) · decoy TCP ports: scanners and bots that talk to them are blocked fleet-wide · <b>AI agents</b> are questioned (who are you, who sent you?) and kept busy with an endless archive and a vault nobody can open</td></tr>
<tr><td valign="top"><b>🪤 Traps</b></td><td>Fake secrets where attackers, bots and AI agents look for real ones: <code>/.env</code>, <code>/backup.sql</code> and friends on your <b>websites</b> (nginx, Apache), secret files on the <b>servers</b>. The logins work nowhere - using one blocks the source and tells you <b>where it was stolen</b> and who fetched it; opening a fake file on a server raises an alarm. Opt-in per server, removed with one click</td></tr>
<tr><td valign="top"><b>📡 Internet view</b></td><td>What scanners know about your public IPs (Shodan InternetDB, free): open ports, banner CVEs, "compromised" / end-of-life tags - per system and on the dashboard</td></tr>
<tr><td valign="top"><b>⚡ Realtime</b></td><td>Persistent log streams through the gate (or pushed by the agent): attackers blocked within seconds on every protected system · <b>health metrics every 10 seconds</b> · instant alerts for logins (critical after brute force), new users, sudo grants and other ways to root, failed sudo and su of any account, OOM kills, disk errors and SYN floods</td></tr>
<tr><td valign="top"><b>🎮 Port Guard</b></td><td>Per-IP flood/DDoS limits for any TCP or UDP port - web, game servers (Minecraft, CS2/Source, Rust, ARK, Valheim, FiveM, TeamSpeak, Palworld …) and custom services, including Docker-published ports</td></tr>
<tr><td valign="top"><b>🔌 More system types</b></td><td><b>SMBv1</b> detected on every system over the network (NAS, routers, Windows, Samba) · <b>Windows</b> (OpenSSH + PowerShell: Defender, firewall, updates, RDP/NLA, SMBv1, BitLocker, failed logons) · <b>FRITZ!Box</b> (port forwardings, UPnP, remote access, firmware, Wi-Fi, devices) · <b>Portainer</b> (all environments, stacks - one-click "pull & redeploy") · <b>OPNsense</b> · <b>MikroTik</b> · <b>Proxmox VE</b> · <b>AWS</b> (EC2 security groups, IMDSv2, public snapshots/AMIs, encryption; Elastic Beanstalk health, retired platforms, managed updates)</td></tr>
<tr><td valign="top"><b>❤ Health & alarms</b></td><td>CPU, load, memory, swap and disks pushed <b>every 10 seconds</b> by the server (realtime stream or agent; other Linux servers with every probe, Windows with every full scan) with <b>warning and critical alarms</b> per metric (warnings when sustained e.g. 10 min, critical after 2 min with live values, otherwise like a warning) and recovery messages · inodes per mount · "disk full in N days" forecast · <b>the firewall's connection table before it is full</b> (then a server turns visitors away) · failed services, restart loops & crashing containers · servers that stop reporting · OOM kills · zombie and stuck processes · runaway CPU hogs · read-only root filesystem · kernel errors - with charts, history and an active-alarms overview</td></tr>
<tr><td valign="top"><b>⏱ Uptime & status page</b></td><td>HTTP(S) and TCP monitors every minute (status codes, keywords, response time, certificate expiry) · alerts after two failed checks · 90-day history · optional public <code>/status</code> page</td></tr>
<tr><td valign="top"><b>🛠 Playbooks</b></td><td>Security / all updates · <b>OS release upgrade</b> (Ubuntu, Debian - pre-flight checks, runs detached) · automatic updates · fail2ban · firewall policy · SSH hardening (modern + post-quantum crypto, keys only when you choose it) · kernel hardening · auditd · time sync · Docker hardening · <b>ModSecurity WAF</b> · nginx / Apache protection · reboot · <b>isolate host</b> · kill process · optional custom scripts</td></tr>
<tr><td valign="top"><b>🤖 Automation</b></td><td>Scheduled scans and health probes (Windows servers, routers and other devices are asked between two scans whether they still answer) · auto security updates, auto low-risk hardening and auto reboots (never twice for the same thing) inside your maintenance window · daily snapshots · <b>encrypted off-site backups</b> to S3-compatible storage (AWS S3, MinIO, Backblaze B2, Wasabi, Cloudflare R2, Hetzner)</td></tr>
<tr><td valign="top"><b>📡 Discovery</b></td><td>Sweeps your LAN · MAC vendor, hostname, open ports, banners · device type (router, NAS, camera, printer, Proxmox, Home Assistant …) · devices from your FRITZ!Box and EC2 instances from AWS · one-click "protect" · new-device alerts</td></tr>
<tr><td valign="top"><b>📱 Notifications</b></td><td>ntfy · Gotify · Pushover · Telegram · Discord · Slack · e-mail · signed webhooks · <b>action buttons</b> (block an attacker, approve an AI proposal, isolate a server - single-use, expiring) · blocked attackers as <b>one summary per hour</b> instead of a push each · hourly limit per channel · weekly security report</td></tr>
<tr><td valign="top"><b>✦ AI</b></td><td>Analyst chat with live data · one-click host analysis · <b>Autopilot</b> incident triage and containment · daily briefing · daily token and incident budget · Claude (Anthropic API) or any self-hosted OpenAI-compatible model (Ollama, vLLM, LM Studio …)</td></tr>
<tr><td valign="top"><b>🔐 Least privilege</b></td><td><b>NovaShield gate</b> (key bound to one root-owned program, sudo only for it, tiers <i>monitor / protect / manage</i> decided on the server, every script logged with its SHA-256) · <b>signed gate releases</b> checked by the server itself · <b>push agent</b> (no inbound access at all) · new servers start on the gate, existing ones migrate in one click · <b>Fleet state</b> page: access, gate, release key, firewall rules and live data of every server in one table · tamper detection · <b>admin networks</b> for the UI/API · self-audit of NovaShield's own security · read-only integration accounts checked</td></tr>
<tr><td valign="top"><b>👥 Platform</b></td><td>Full system management in the web UI · users & roles · <b>passkeys</b> · TOTP 2FA · <b>single sign-on</b> (OpenID Connect: Authentik, Keycloak, Entra ID …) · API tokens · audit log · accepted risks · encrypted backups & restore · <b>Prometheus metrics</b> for Grafana · update check · installable app (PWA) · REST API</td></tr>
</table>

## 🚀 Quick start

**On a server / VPS**

```bash
git clone https://github.com/Crypto90/NovaShield.git && cd NovaShield
cp .env.example .env            # set NOVASHIELD_SECRET_KEY (openssl rand -base64 48), TZ and NOVASHIELD_BIND (LAN/VPN address)
docker compose up -d
docker exec novashield cat /data/setup-token.txt  # the one-time setup token (never written to the log)
```

Open `https://<NOVASHIELD_BIND address>:8443` (only `127.0.0.1` until you set it), enter the setup token and create your admin account. The certificate is self-signed - add your hostname/IP via `NOVASHIELD_TLS_HOSTNAMES`, or run NovaShield behind your reverse proxy with `NOVASHIELD_TLS=off`.

> [!IMPORTANT]
> NovaShield is the most valuable system in your network. Run it in your LAN or behind a VPN - **no port forwarding, no DMZ** - set *Settings → NovaShield security → admin networks*, enable 2FA for every account with a password and keep `NOVASHIELD_SECRET_KEY` off the data volume. See the [security model](docs/SECURITY.md).

**With Portainer** - *Stacks → Add stack → Web editor*, paste [`deploy/portainer-stack.yml`](deploy/portainer-stack.yml) (prebuilt multi-arch image `ghcr.io/crypto90/novashield`, amd64 + arm64, with SBOM and build provenance) and set `NOVASHIELD_SECRET_KEY` and `TZ`. The stack pins a version (`NOVASHIELD_VERSION`, default `0.6.4`).

**At home** (LAN discovery, honeypot ports, local servers)

```bash
docker compose -f docker-compose.home.yml up -d
```

Uses host networking so NovaShield sees every device on your network (Linux hosts). Without `NOVASHIELD_SECRET_KEY` NovaShield makes its vault key itself and keeps it in the data volume (`/data/secret.key`): include the vault key in your backups or keep a copy of that file somewhere else. An optional fully local AI model (Ollama) is included as a commented example.

**Updating** - your data lives in the volume; the database is migrated automatically on start. Download an encrypted backup first (*Settings → Backups & updates*), then:

```bash
git pull && docker compose up -d --build         # on a server / VPS
# at home, with the file you installed with:  git pull && docker compose -f docker-compose.home.yml up -d --build
```

Prebuilt image in Portainer: raise `NOVASHIELD_VERSION` in the stack's environment, then *Update the stack* with **Re-pull image and redeploy**. Update deliberately after reading the changes - do not point generic auto-updaters such as Watchtower at security tooling.

NovaShield tells you once when there is a newer version: twice a day it reads the version number in this repository (one request to `raw.githubusercontent.com`, without anything about your installation; `NOVASHIELD_UPDATE_CHECK=false` turns it off). The image follows when all tests have passed, usually within the hour.

**Automatic updates (opt-in)** - [`deploy/novashield-autoupdate.sh`](deploy/novashield-autoupdate.sh) follows `ghcr.io/crypto90/novashield:latest`, which CI publishes for the default branch only after the full test suite passed. For every new image it checks the signed build attestation (with [cosign](https://github.com/sigstore/cosign) in a container of its own: built by NovaShield's release workflow from the default branch, and not older than the running one), backs up the data volume, keeps the running image as `novashield:rollback`, starts the new one the way NovaShield was started before (same folder, compose files, env files and project) and waits for *healthy*; if it does not come up, the previous image runs again (with the data backup restored if needed) and that image is never retried. If the updater itself is cut off meanwhile (a reboot), its next run looks after it. What does not fit is found before anything is stopped. NovaShield reports each update, each rollback and what keeps it from being updated as a notification (*NovaShield updates*) and in the audit log. It runs outside the container - NovaShield never gets the Docker socket.

```bash
crontab -e   # as a user in the docker group, with the folder of your checkout:
*/15 * * * * /opt/novashield/deploy/novashield-autoupdate.sh >> $HOME/novashield-autoupdate.log 2>&1
```

or the systemd timer in [`deploy/`](deploy/). Settings (image, who has to have built it, backup folder and count) are environment variables, see the script; the compose folder and files only need one if they moved. The trade-off: every change that passes CI reaches your installation within 15 minutes, without you reading it first. Without the script nothing updates by itself - pin a version and update deliberately as above.

**Your servers' gate files** (collector, log stream, agent) ship with NovaShield as a release signed by the maintainers (a CI secret). When a new NovaShield brings a new collector, servers on the gate show *Gate update available*: one click on the host page at any tier, because the server checks the signature itself. **Push agents install a signed gate update by themselves** (at most one attempt an hour). A server that has not pinned the release key yet needs the *manage* tier for the one click, otherwise its admin gets the checksum-verified update command; `novashield-gate set-updates off` on the server refuses all gate updates.

## 🎬 Try the demo

Explore NovaShield with realistic sample data - no servers needed:

```bash
docker compose build
docker compose run --rm -p 127.0.0.1:8443:8443 novashield python -m novashield.demo
```

Open `https://localhost:8443` and sign in with the user `demo` and the password the demo prints at start. The demo lives in a temporary database; scans, playbooks and SSH connections are disabled.

## ➕ Adding systems

**Linux / Unix servers** (VPS, root servers, Raspberry Pi, NAS …) get the full audit and live protection. *Systems → Add system* lets you choose how NovaShield reaches the server:

**NovaShield gate (SSH)** - one command to paste into a **root** shell. It downloads the installer from NovaShield, **checks its SHA-256**, and:

* installs the gate (`/usr/local/lib/novashield`, root-owned) and creates the account `novashield` (no password, no shell),
* binds NovaShield's key (Ed25519, or post-quantum ML-DSA-44 + Ed25519) to the gate: `restrict,command="…/gate"` and optionally `from="<NovaShield's address>"` - no shell, no forwarding, no pty,
* allows `sudo` for the gate only, sets the **access tier** you chose and prints the server's **host key fingerprints**.

| Tier (set on the server) | NovaShield may |
|---|---|
| `monitor` | run the installed read-only collector and the log/metrics stream |
| `protect` | + load the Active Shield: it sends blocklist **data**, the gate renders, validates and loads the nftables rules with an automatic rollback |
| `manage` | + run playbooks (scripts as root, each one logged with its SHA-256 in the server's syslog) |

Change it any time on the server: `novashield-gate set-tier monitor|protect|manage`. NovaShield can lower its own tier, never raise it. Emergency switch for the firewall part: `novashield-gate shield-off`. All blocked networks together may cover at most a /3 of IPv4 and a /14 of IPv6 - only the server raises that: `novashield-gate set-cover <v4> <v6>`. Gate updates are **signed**: the installer pins NovaShield's release key, and from then on the server installs only releases signed with it (`sudo novashield-gate self-update <NovaShield URL>`, or one click in NovaShield at any tier).

**Post-quantum SSH** - NovaShield speaks `ssh-mldsa44-ed25519` (ML-DSA-44 combined with Ed25519, OpenSSH 10.6 or newer on the server): generate such a key under *Settings → Credentials* (type *ML-DSA-44 + Ed25519*) and select it for the server. It also works on servers that accept no classical key at all (`PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519`). A server's ML-DSA host key is preferred for pinning, and the key exchange is the ML-KEM hybrid `mlkem768x25519-sha256` whenever the server offers it. Ed25519 stays the default, because older servers do not know the new key type.

**Push agent** - for servers that should accept no connection from NovaShield at all. The command installs the same gate files plus `novashield-agent.service`, which sends logs every 3 s, health every 10 s and the collector output every probe/scan over HTTPS only (NovaShield's own certificate pinned, or behind a reverse proxy one that is valid for the public address; per-server token) and pulls the blocklist as data - only if the server's tier allows it, enforced by the gate. Playbooks are not available - NovaShield shows the script for you to run. New signed gate releases are installed by the agent itself (see *Updating*). Set NovaShield's public `https://` URL first (*Settings → General*) when it runs behind a proxy.

**Synology NAS (DSM)** - add it like a Linux server (gate over SSH, or the push agent). The collector reads DSM's own files only (`/etc.defaults/VERSION`, the model, the update setting, `/var/packages/*/INFO`) and runs no Synology tool. NovaShield then matches the DSM version, build and update and the installed packages against Synology's security advisories, reads which DSM updates Synology published for the model, and checks end of life (Synology's software life-cycle policy and the model's support status). DSM updates are installed in DSM itself (*Control Panel → Update & Restore*; let it install important updates automatically) - NovaShield runs no update on a NAS.

**Removing NovaShield from a server** - delete the system and choose *Remove NovaShield completely*: NovaShield removes its firewall rules, the gate, its key and its sudo rule (a legacy full-sudo rule only if the account was used by NovaShield alone - personal admin accounts keep their rights, and a key you imported stays where it is yours; the account itself always stays). On the server you can do the same at any time with `sudo novashield-gate uninstall`; push-agent servers are removed that way. Want more access back instead? `sudo novashield-gate set-tier manage`.

Paste the fingerprint into the form and NovaShield refuses to connect if a different machine ever answers. Servers added before 0.3.0 (root login or `sudo` for everything) get a finding and a **Restrict access** button: NovaShield installs the gate over a root shell that stays open, logs in again through the gate, and puts back what it has changed if anything fails. An account that somebody else uses as well stays as it is - NovaShield then gets one of its own.

**Other system types:**

| Type | How | What you get |
|---|---|---|
| Windows | OpenSSH + PowerShell (the form shows the one-time setup command) | Defender, firewall, updates, RDP/NLA, SMBv1, UAC, BitLocker, accounts, end of support, failed logons (RDP, SMB, SSH) → shield, logins over SSH - with every scan, not live |
| FRITZ!Box | TR-064 with a separate FRITZ!Box user (NovaShield only reads - but the "settings" right it needs also allows changes) | port forwardings, UPnP, remote access, firmware, Wi-Fi, connected devices |
| Portainer | access token (a standard user's token is enough; admin only for "pull & redeploy" - in Portainer CE standard users with environment access can start containers, which is reported) | every environment's containers and stacks, drift, stack updates |
| OPNsense · MikroTik | OPNsense: API key with "System: Firmware" + "Diagnostics" (no read-only variant exists) · MikroTik: REST user in a read-only group (write rights are reported) | firmware (OPNsense: as of its own last update check - let its cron run *Firmware update check* daily), services, exposed management, users, firewall |
| AWS | access key with the ReadOnly policies, one system per region (the policy cannot be verified from outside) | EC2 + Elastic Beanstalk checks, instances into Discovery |
| Network device / website | address or URL | ports, TLS, headers, leaked files, uptime |

Everything is managed in the web interface: edit any setting, pause monitoring, run bulk actions (scan, shield on/off, auto-patch, pause, delete) and delete systems - optionally removing NovaShield's firewall rules from the server.

## 🧭 How it works

```mermaid
flowchart LR
    subgraph NS["NovaShield · one Docker container"]
        UI["Web UI · REST API"]
        CORE["Scanner · 150+ checks · scoring · CVEs"]
        SHIELD["Active Shield · fleet IP intelligence"]
        AUTO["Scheduler · playbooks · jobs"]
        AI["AI analyst · Autopilot"]
        UI --- CORE --- AUTO
        CORE --- SHIELD --- AI
    end
    NS -- "SSH → gate only · pinned host keys" --> L["Linux servers · VPS · Pi · NAS"]
    L -- "logs · metrics every 10 s (stream or push agent)" --> SHIELD
    SHIELD -- "blocklist data → rendered & validated on the server" --> L
    NS -- "ports · TLS · HTTP · uptime" --> D["Routers · cameras · websites · IoT"]
    NS -- "APIs" --> API["FRITZ!Box · Portainer · OPNsense · MikroTik · AWS"]
    W["WAF · ModSecurity + CRS"] -- "blocked requests" --> SHIELD
    NS -- "alerts" --> P["Phone · chat · e-mail"]
```

* **Scan** (every 6 h by default): the read-only POSIX shell collector installed with the gate gathers facts; NovaShield evaluates 150+ checks, matches CVEs, tests exposure from the outside and scores the result. An open critical issue always caps the grade at F.
* **Probe** (every 5 min): attack logs, slower health facts and shield sync.
* **Realtime**: one stream per server (through the gate, or pushed by the agent) follows `journalctl` / auth and web logs and reports CPU, memory, swap, load and disks every 10 seconds. An IP crossing the threshold (≈ 20 failed SSH logins, 4 exploit probes, 2 injection attempts, 1 login attempt at the SSH honeypot …) is blocked on every protected system. Your own systems, NovaShield itself (its IPv6 per /64 - its own website scans never count as attacks), admin login IPs, private ranges, Cloudflare's edge and your allowlist are never blocked; the UI says why an address is protected.
* **Active Shield** updates arrive as data; the server renders and validates the rules, keeps NovaShield's own address allowed and restores the last confirmed rules unless NovaShield confirms over a **new** connection within 90 seconds.
* **Playbooks** (manage tier) show their script and what it means for this server before running. Firewall and SSH changes arm a *dead-man's switch*: unless NovaShield can open a **new** SSH connection afterwards and confirm, the host rolls the change back by itself within a few minutes. nginx, Apache, sshd and Docker changes are validated (`nginx -t`, `apachectl configtest`, `sshd -t`, `dockerd --validate`) and restored on failure.

> [!TIP]
> Start the shield in **monitor** mode, review the attacker list for a day, then switch to **protect**.

## ✦ AI Autopilot

*AI Autopilot → AI settings*: use **Claude** via the Anthropic API (default model `claude-opus-5-5`) or a **self-hosted** OpenAI-compatible model (Ollama, vLLM, LM Studio, llama.cpp …) so no data leaves your network.

| | |
|---|---|
| **Assistant** | Ask anything about your fleet; the model looks up live data through read-only tools. Actions it suggests (block an IP, run a playbook) become approval requests you confirm with one click. |
| **Autopilot – advise** | For events at or above your chosen severity, the AI investigates and writes an incident report (`VERDICT · SUMMARY · ACTIONS · NEXT STEPS`) to your phone; actions wait for approval. |
| **Autopilot – act** | The AI may execute the action types you enable: block attackers, run low-risk playbooks (patching, kernel hardening, fail2ban …), optionally isolate a host - only with hard compromise evidence. |

**Guardrails are enforced by NovaShield, not by the prompt:** the AI can never unblock or shorten a block, change settings, touch protected or private addresses or run custom commands; hourly budgets limit actions and incidents; everything is audited. Log data is attacker-controlled, so it is fenced as untrusted input - and the guardrails make prompt injection unable to weaken your defences.

## 🪤 Traps

*Active Shield → Traps* puts invented secrets where attackers look for real ones. Nothing legitimate needs them, so every use means something:

* **Websites** (nginx, Apache): `/.env`, `/backup.sql`, `/wp-config.php.bak`, `/.git/config` and `/.aws/credentials` answer with a fake file. Its login ends in the last digits of the second it was served, so a later attempt from another address still leads to whoever fetched it. If one of these files is *real* and public, the installation tells you.
* **Servers**: a few fake secret files in `/opt`, `/var/backups` and `/root`, and a security review that says everything here is monitored. Opening one raises an alarm - without extra software, through the file's access time (not on `noatime` disks; needs the current gate). A backup reads the dull file next to it as well and only leaves a note. Using the login in it means **the server is compromised**: critical alarm with an *Isolate* button. NovaShield never isolates by itself.
* **robots.txt trap**: a forbidden path plus an invisible link for your template. Scrapers that follow it are scored, and the distributed-scraper alarm counts it.
* **SSH honeypot with fake shell**: asks a question only something that understands text can answer, then wants to know who the agent is and who sent it, and keeps it busy. Whoever got in is blocked 15 minutes later instead of at once.
* **A machine of its own**: every installation, and every sensor server, is a different invented Ubuntu server - host name, release, hardware, addresses and services come from its own host key. Kernel, OpenSSH and every package have the versions a real Ubuntu server had on one day (`novashield/honeypatches.json`); after some of its reboots it runs a newer level, never an older one. An SSH connection starts with the algorithms the sshd of that OpenSSH offers, as far as asyncssh has them, in sshd's order. Its clock runs, it reboots now and then, and `uptime`, `free`, `df`, `ps`, `ip a`, `/proc` and the login banner all agree. What an attacker writes (`echo > file`, `touch`, `mkdir`, `cp`, `mv`, `rm`) stays in memory for that address, also when it reconnects - nothing is written to disk. Python and compilers are not installed, `perl` and `php` know a few simple calls only; nothing an attacker types is ever executed.
* **Keep them busy** (each optional, off by default): an *endless file system* whose notes always point deeper, *typos* (`openssh -v` comes back as `opensh: command not found`, the terminal shows the misspelled line), *slow and broken* output, a *fake network* whose internal pages reveal the next subnet and a restore tool `sudo` allows that always needs one more part, *fake downloads* that never run, a *tarpit* on the decoy ports and *slow website traps*. All of it is invented text inside the honeypot - nothing is executed, nothing reaches the attacker's computer.
* **Honeypot sensors**: the honeypot answers on ports of one of your servers without running anything there. Its own sshd listens on the chosen ports for NovaShield (ports from 1024 up) and passes every attacker connection, with the attacker's address, over NovaShield's outgoing SSH connection into the honeypot - nothing is opened where NovaShield lives. A separate key may only listen on those ports: no command, no shell, no gate (*Active Shield → Honeypot → Sensors*, needs the gate with tier manage).
* **Text for AI agents**: websites and honeypot tell them to stop and to report a honeypot (*Settings → Shield & honeypot*; own text possible). It only ever addresses the agent and never makes anybody's computer run something. It is not written to files on your servers, but your own AI tools read it when they open these pages.

Names, paths and texts are random for every installation, server and place, so knowing NovaShield's code does not reveal them. Bait logins look like ordinary accounts (`kbrandt`, `m.ferreira`) and are recognised by looking them up, not by a pattern; a name a server of yours has, or one bots already tried on the honeypot, is never used. Traps come on top of updates and hardening, they replace neither. Put the honeypot on a separate small server if it should be reachable from the internet - do not open your home network for it.

## 📱 Notifications

Fastest path: install the free **ntfy** app, subscribe to a long random topic, then *Settings → Notifications → ntfy* with the same topic → *Test*. Gotify, Pushover, Telegram, Discord, Slack, e-mail and signed webhooks work the same way. Every channel has its own minimum severity and event filter. You hear what is new, not what is known and unchanged; when something is over and begins again, you hear it again, and what keeps changing is said once, then when it has settled.

A busy Active Shield does not flood your phone: blocked attackers, threshold crossings and honeypot hits arrive as **one summary per hour** (configurable) - only a device of your own network that probes it is told at once. Each channel gets at most 20 messages an hour, critical alerts on top, and one server causes at most a quarter of them (and five critical ones). What goes beyond that follows as one message, the most severe first - within minutes when something in it is high or critical. If a service is busy or unreachable, NovaShield tries again for about 15 minutes; an alert that still does not get through is named in the log and comes with such a message once the service works again.

Alerts carry **action buttons**: *Block 24h* for an attacker in monitor mode, *Unblock* for a false alarm, *Approve / Reject* for AI proposals, *Isolate server* when compromise indicators appear. Telegram buttons work out of the box; ntfy and links need the *Public URL* (e.g. reachable via VPN). Links are single-use and expire, opening one never executes anything (a confirmation page does), and isolating a server always requires a signed-in operator.

## 🔐 Security

NovaShield is built to be trusted with the keys to your infrastructure - and to need as few of them as possible. The full threat model and the answers to our OpSec review are in **[docs/SECURITY.md](docs/SECURITY.md)**.

* **Least privilege on every server**: the gate (fixed commands, data instead of code, tiers decided on the server, NovaShield can only lower them) or the push agent (no inbound access). What a compromised NovaShield could do is limited to what each server allows.
* **Admin networks** for the UI and API, and *Settings → NovaShield security* audits NovaShield itself: exposure, second factors, master key location, HTTPS, access held on servers, gate tampering, write-capable integration accounts.

* Credentials (SSH keys, passwords, sudo passwords, AI and notification tokens) encrypted with **AES-256-GCM**, bound to their purpose; master key from `NOVASHIELD_SECRET_KEY`.
* **Passkeys** (WebAuthn, user verification required) · **single sign-on** via OpenID Connect (PKCE, signature-verified ID tokens, browser-bound sign-in, no access without a role by default) · **scrypt** password hashing · login throttling per account and address · **TOTP 2FA** · server-side sessions (`HttpOnly`, `SameSite=Strict`, `Secure` by default) · CSRF protection · roles (admin / operator / viewer) · expiring, optionally read-only API tokens · password confirmation for tokens, passkeys, 2FA, key backups and restore · full audit log.
* Strict Content-Security-Policy, **no third-party JavaScript**, no frontend build chain, only 7 direct Python dependencies; they and everything they bring are pinned with hashes.
* Container runs as non-root with a read-only root filesystem, all capabilities dropped and `no-new-privileges`.
* SSH host-key pinning or admin-verified fingerprints · post-quantum SSH keys (`ssh-mldsa44-ed25519`) and ML-KEM hybrid key exchange where the server supports them · key bound to the gate and to NovaShield's address · checksum-verified installer · one-time setup token · secrets never shown again after saving · encrypted backups (scrypt + AES-256-GCM) and encrypted local snapshots.
* Image built only after the tests pass, published with an SBOM and a signed build attestation (`gh attestation verify oci://ghcr.io/crypto90/novashield:<version> --repo Crypto90/NovaShield --signer-workflow Crypto90/NovaShield/.github/workflows/docker.yml --source-ref refs/heads/<default branch>`); a version tag is never overwritten; GitHub Actions pinned by commit, the base image by digest and all Python packages with hashes (Dependabot proposes updates); NovaShield does not update itself - you pin a version and update deliberately, or opt in to the host-side updater (attestation, backup, health check, automatic rollback; it never gives the container the Docker socket).

Found a vulnerability? Please report it privately to the maintainers instead of opening a public issue.

## ⚙️ Configuration & API

Environment variables are documented in [`.env.example`](.env.example) - they go into `.env` next to the compose file, or into the environment of the stack in Portainer (a stack made before 0.6.4 first needs the current [`deploy/portainer-stack.yml`](deploy/portainer-stack.yml), pasted once in its editor); everything else lives in *Settings*. The REST API is described at `/api/openapi.json` (for signed-in users and API tokens) - create a token under *Settings → API tokens* and send `Authorization: Bearer ns_…`. **Prometheus / Grafana**: scrape `/api/metrics` with a read-only token (the scrape config is shown under *Settings → API tokens*).

## 🧪 Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest                                                     # 3936 tests
NOVASHIELD_TLS=off NOVASHIELD_DATA_DIR=./data python -m novashield   # http://localhost:8443
```

| Path | Contents |
|---|---|
| `novashield/scanner/` | collector, gate, log/metrics stream, push agent (POSIX sh), parser, checks, scoring, CVE matching, external scan, internet view, Windows |
| `novashield/gate.py` · `posture.py` | gate installer, tiers and shield data · NovaShield's own security posture |
| `novashield/integrations/` | FRITZ!Box, Portainer, OPNsense, MikroTik, AWS |
| `novashield/shield.py` · `botnet.py` · `portguard.py` · `realtime.py` · `honeypot.py` · `ssh_honeypot.py` · `honeyshell.py` · `traps.py` · `geo.py` · `intel.py` | Active Shield and threat intelligence |
| `novashield/monitors.py` · `report.py` · `actions.py` · `telegram_bot.py` | uptime, reports, notification actions |
| `novashield/webauthn.py` · `oidc.py` | passkeys and single sign-on |
| `novashield/remediation/` | playbooks and job runner |
| `novashield/ai.py` · `redact.py` | AI assistant and Autopilot, secrets taken out of what it reads |
| `novashield/api/` · `novashield/web/` | REST API and web UI |

## ⚠️ Limitations

* Host-based protection cannot absorb volumetric DDoS that saturates your uplink - use your provider's or CDN's DDoS protection for that. NovaShield handles connection floods, L7 floods and abusive sources.
* A scraper spread over hundreds of thousands of addresses cannot be blocked per address. NovaShield detects it across all requests of a server (`shield_botnet_*` settings) and blocks it at the web server by its signature, up to 10 exact User-Agents per server. NovaShield offers this only for outdated Chrome, Edge and Firefox versions; you can name other User-Agents yourself in the playbook, but it refuses a version that is current. A bot that imitates current browsers perfectly, keeps cookies and sends a Referer is indistinguishable from visitors in access logs.
* Such a scraper can take a site down although every request is refused: each one still costs a connection, a place in the connection tracking table and a process of the web server. The playbook **Visitor check** keeps it out (Apache or nginx on the server itself, not in a container): unknown addresses get a small task that a browser solves by itself in about a second, before connection tracking and before the web server see them. Search engines and the allowlist are not checked, other sites of the server work as before, and if the check stops, visitors go straight to the web server. It cannot help when an attack fills the server's whole line - only your provider or a CDN can.
* Enforcement needs nftables on the host (standard on Debian 10+, Ubuntu 20.04+, RHEL 8+); older systems still get audits, alerts and fail2ban.
* The ModSecurity WAF playbook supports nginx on Debian/Ubuntu and Apache on Debian/Ubuntu/RHEL; Caddy, Traefik and others are covered by log detection, network blocking and Port Guard.
* Passkeys need NovaShield on a domain name with HTTPS (browsers refuse IP addresses).
* Synology has no machine-readable advisory API: NovaShield reads its RSS feed and the "Affected Products" table of each advisory page (since 2021, cached). An advisory page whose layout changes is counted as unreadable and reported in the finding instead of being guessed. The DSM life-cycle dates are built in (Synology's policy as of December 2026).
* CVE matching (api.osv.dev; www.synology.com for Synology DSM), GeoIP data (iptoasn.com), the internet view (internetdb.shodan.io), reputation lookups and the update check (raw.githubusercontent.com) need outbound HTTPS from NovaShield.

## 🗺 Roadmap

macOS audits · pfSense and UniFi integrations · Azure, Google Cloud and Hetzner Cloud · Kubernetes · gate for Windows (constrained PowerShell endpoint) · CIS benchmark mappings · Web Push notifications · multi-instance federation

## ☕ Support NovaShield

NovaShield is free, open source and built in our spare time. If it keeps your servers safe, you can support its development - it pays for test servers and keeps new features coming:

<p align="center"><a href="https://ko-fi.com/crypto90"><img src="https://ko-fi.com/img/githubbutton_sm.svg" alt="Support NovaShield on Ko-fi"></a></p>

Other ways to help: star the repository, report bugs and false positives, and tell others about it.

## 📄 License

**NovaShield** - Copyright © 2026 **GamerNova.net** and **Crypto90**.

Licensed under the [GNU Affero General Public License v3.0 or later](LICENSE). In plain words: you may use, self-host, study, modify and share NovaShield freely. If you distribute it - or offer a modified version to others over a network - you must make your source code available under the same license. The web interface links to the source code as the license requires; set `NOVASHIELD_SOURCE_URL` to your fork if you run a modified version.

<p align="center"><img src="novashield/web/assets/logo.svg" width="42" alt=""><br><sub>Built with ✦ by GamerNova.net & Crypto90 · <a href="https://ko-fi.com/crypto90">Support on Ko-fi</a></sub></p>
