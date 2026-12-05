<p align="center"><img src="novashield/web/assets/logo.svg" width="96" alt="NovaShield"></p>

<h1 align="center">NovaShield</h1>
<p align="center"><b>Self-hosted security command center for all your systems</b><br>
Audit · harden · patch · monitor · actively protect - servers, websites, containers, game servers and every device on your network.</p>

---

New vulnerabilities are found daily (faster than ever with AI), bots scan the whole internet within minutes,
and keeping a handful of servers patched and hardened is a mess. NovaShield gives you **one place** that:

1. **Rates** every system with a security score and grade (A+ … F) from 85 checks, plus a health score.
2. **Fixes** problems with vetted one-click playbooks that have built-in safety nets (validation + automatic rollback).
3. **Protects** in real time: attacks are detected from logs within seconds and blocked on **all** your systems at once.
4. **Watches** health, changes, logins and new devices and **notifies your phone**.
5. **Thinks along**: an optional AI analyst (Claude or a self-hosted model) explains, prioritizes and - as *Autopilot* - responds to incidents when you are not available.

It is **agentless**: Linux systems are managed over SSH, other devices and websites are checked over the network.
Runs as a single Docker container at home or on a server.

## Features

| Area | What NovaShield does |
|---|---|
| **Security audit** | SSH config & crypto, firewall state, exposed databases/admin services, brute-force protection, pending security updates, automatic updates, reboot-required, OS end-of-life, UID-0 backdoors, empty passwords, sudo rules, kernel/sysctl hardening (SYN-flood, spoofing), AppArmor/SELinux, time sync, auditd, file permissions, world-writable files, malware/cryptominer processes, executables in /tmp |
| **CVEs** | Installed packages matched against [OSV.dev](https://osv.dev) (Debian, Ubuntu, Alpine, Rocky, Alma) with CVSS/distro severity and fixed versions |
| **Kernel** | Running vs. installed kernel, CPU vulnerabilities (Spectre/Meltdown family), taint flags (oops, MCE, lockups), live patching, lockdown, kernel errors |
| **Containers** | Auto-detects Docker & Podman: privileged / host-PID containers, mounted `docker.sock` (Portainer, Traefik …), management UIs published to the internet, dangerous capabilities, writable host mounts, outdated images, `:latest`, unhealthy/crash-looping containers, log rotation, daemon hardening, Docker-bypasses-UFW, optional Trivy image scans |
| **Websites** | Auto-discovers domains from nginx/apache, checks TLS certificates (expiry, trust, legacy TLS), security headers, cookie flags, HTTP→HTTPS, version disclosure and **leaked files** (`.env`, `.git`, backups, `phpinfo` …) |
| **Health** | Load, CPU, memory, swap, disks & inodes, failed services, restart loops, OOM kills, zombie & D-state processes, runaway CPU hogs, read-only root fs, kernel errors - with history charts and a health score |
| **Change detection** | Alerts on new SSH keys, new login accounts, new listening ports, new cron jobs/autostart services, new SUID binaries, new containers |
| **Active Shield** | Parses SSH, nginx/apache/Caddy logs: brute force, invalid users, exploit-path probes, SQLi/XSS/traversal/Log4Shell/command injection, vulnerability scanners, AI crawlers, 404 and L7 floods. Fleet-wide IP threat scores with decay, escalating bans (1d → 7d → 30d), allowlists, blocklist feeds, honeypot ports. Enforced with a separate nftables table **before** ufw/firewalld/Docker, persisted across reboots |
| **Realtime** | Persistent SSH log streams (no agent): attackers blocked within ~2 s and pushed to every protected system; instant alerts for logins (critical after brute force), new users/sudo grants, OOM kills, disk errors, SYN floods |
| **Port Guard** | Per-IP flood/DDoS limits for any port - web, game servers (Minecraft, CS2/Source, Rust, ARK, Valheim, FiveM, TeamSpeak, Palworld …) and custom - TCP connection rate & concurrency, UDP packet rate. Applies to Docker-published ports too |
| **Web protection** | WAF-lite playbooks for **nginx** and **Apache**: block scanners, AI crawlers, exploit paths and injection patterns, per-IP rate & connection limits, security headers, hide versions - validated and auto-restored on error |
| **Playbooks** | Security/all updates, automatic updates, fail2ban, firewall policy (ufw/firewalld), SSH hardening (keys only, modern + post-quantum crypto), sysctl hardening, auditd, time sync, Docker daemon hardening, nginx/Apache protection, reboot, **isolate host**, kill process, optional custom scripts |
| **Automation** | Scheduled scans and health probes, auto security updates, auto low-risk hardening and auto reboots inside a maintenance window |
| **Discovery** | Sweeps your LAN, identifies devices (MAC vendor, hostname, open ports, banners, type guess: router, NAS, camera, printer, Proxmox, Home Assistant …), one-click "protect", new-device alerts |
| **Notifications** | ntfy, Gotify, Pushover, Telegram, Discord, Slack, e-mail, signed webhooks - per channel severity & event filters, flood suppression |
| **AI** | Analyst chat with live tool access, host analysis, **Autopilot** incident triage & containment, daily briefing. Claude (Anthropic API) or any OpenAI-compatible endpoint (Ollama, vLLM, LM Studio …) |
| **Platform** | Users & roles (admin/operator/viewer), TOTP 2FA, API tokens, audit log, accepted risks, REST API |

## Quick start

### On a server / VPS

```bash
git clone https://github.com/Crypto90/NovaShield.git && cd NovaShield
cp .env.example .env          # set NOVASHIELD_SECRET_KEY (openssl rand -base64 48) and TZ
docker compose up -d
docker compose logs novashield # shows the one-time setup token
```

Open `https://<server>:8443`, enter the setup token and create the admin account.
The certificate is self-signed (add your hostname/IP via `NOVASHIELD_TLS_HOSTNAMES`, or put NovaShield behind your reverse proxy and set `NOVASHIELD_TLS=off`).

> NovaShield holds the keys to your servers. **Do not expose port 8443 to the whole internet** - restrict it to your IP/VPN, and enable 2FA.

### At home (LAN discovery, honeypot)

```bash
docker compose -f docker-compose.home.yml up -d
```

Uses host networking so NovaShield sees every device on your network (Linux hosts; Docker Desktop on macOS/Windows has no host networking). An optional local AI model (Ollama) is included as a commented example.

## Adding systems

**Linux / Unix servers (full audit, hardening, live protection)** - *Systems → Add system*. NovaShield generates its own Ed25519 key; paste the shown one-liner on the server to authorize it:

```bash
mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo 'ssh-ed25519 AAAA... novashield' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
```

Connect as `root`, or (recommended) as a dedicated user with sudo:

```bash
useradd -m -s /bin/bash novashield && echo 'novashield ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/novashield && chmod 440 /etc/sudoers.d/novashield
```

The SSH host key is pinned on first contact. If it ever changes, NovaShield refuses to connect and alerts you (possible man-in-the-middle) instead of sending credentials.
Password authentication and sudo-with-password are supported too (secrets are encrypted at rest; the sudo password is passed on stdin, never on a command line).

**Network devices & websites** (routers, NAS, cameras, IoT, Windows machines, any URL) - add them as *Network device / website* to get port exposure, TLS, header and leaked-file checks plus up/down monitoring.

**Discovery** - *Discovery → Scan network* lists every device; click *Protect* to add it.

## How protection works

```
                         ┌────────────────────── NovaShield (Docker) ───────────────────────┐
  you (browser, phone) ──▶ Web UI · REST API · notifications · AI analyst / Autopilot        │
                         │ scanner ─ checks ─ scoring      Active Shield (fleet IP scores)   │
                         │ scheduler ─ playbooks ─ jobs    realtime log streams ─ honeypot   │
                         └─────────┬───────────────────────────────┬────────────────────────┘
                     SSH (pinned host key)                 network checks (ports, TLS, HTTP)
               ┌───────────────────┴───────────────┐         ┌──────────┴──────────┐
               │ Linux servers / VPS / Pi / NAS     │         │ routers, cameras,   │
               │  collector (read-only sh)          │         │ websites, IoT, …    │
               │  nftables table "inet novashield"  │         └─────────────────────┘
               │  (blocklist, SSH rate limit,       │
               │   Port Guard) – before ufw/Docker  │
               └────────────────────────────────────┘
```

* **Scan** (default every 6 h): a read-only POSIX shell collector gathers facts; NovaShield evaluates 85 checks, matches CVEs, scans exposure from the outside and computes scores. Any open critical issue caps the grade at F.
* **Probe** (every 5 min): health metrics, attack logs, shield sync.
* **Realtime**: one SSH session per server follows `journalctl`/auth and web logs; attacks are scored instantly. An IP crossing the threshold (≈20 failed SSH logins, 4 exploit probes, 2 injection attempts, 1 honeypot hit …) is blocked on every shielded system. Your systems, admin login IPs, private ranges, Cloudflare's edge and your allowlist are never blocked.
* **Playbooks** show the exact script before running. Firewall and SSH changes arm a *dead-man's switch*: unless NovaShield can open a **new** SSH connection afterwards and confirm, the host rolls the change back automatically after 2 minutes. nginx/Apache/sshd/Docker changes are validated (`nginx -t`, `apachectl configtest`, `sshd -t`, `dockerd --validate`) and restored on failure.

Start the shield in **monitor** mode (alerts only), check the attacker list, then switch to **protect**.

## NovaShield AI and the Autopilot shield

*AI Autopilot → AI settings*: choose **Claude** (Anthropic API key; default model `claude-opus-5-5`) or a **self-hosted** OpenAI-compatible model (Ollama, vLLM, LM Studio, llama.cpp …) so no data leaves your network.

* **Assistant** - ask about your fleet; the model looks up live data through read-only tools. Actions it suggests (block an IP, run a playbook) become **approval requests** you confirm with one click.
* **Autopilot** - for events at or above a chosen severity the AI investigates, decides whether it is a real threat, contains it and sends you a report (`VERDICT / SUMMARY / ACTIONS / NEXT STEPS`).
  * `advise`: investigates and proposes, executes nothing.
  * `act`: may execute the action types you enable - block IPs, run low-risk playbooks (patching, sysctl, fail2ban, auto-updates, auditd, time sync), optionally isolate a host (only with hard compromise evidence).
* **Guardrails are enforced by NovaShield, not by the prompt**: the AI can never unblock, change settings, touch protected/private addresses or run custom commands; hourly action and incident budgets; everything audited. Log data is attacker-controlled - it is fenced as untrusted data, and the guardrails make prompt injection unable to weaken your defences.
* Claude requests use adaptive thinking with a configurable effort, prompt caching and server-side refusal fallbacks (security content can trigger safety classifiers).

## Notifications to your phone

Fastest path: install the free **ntfy** app, subscribe to a long random topic name, then *Settings → Notifications → ntfy* with the same topic → *Test*. Gotify, Pushover, Telegram, Discord, Slack, e-mail and signed webhooks work the same way. Each channel has a minimum severity and event filter; identical alerts are throttled.

## Security of NovaShield itself

* Credentials (SSH keys, passwords, sudo passwords, AI and notification tokens) encrypted with AES-256-GCM, bound to their purpose; master key from `NOVASHIELD_SECRET_KEY` (or a generated key in the data volume).
* scrypt password hashing, login throttling, TOTP 2FA, server-side sessions (`HttpOnly`, `SameSite=Strict`, `Secure`), CSRF header check, roles, scoped API tokens, full audit log.
* Strict Content-Security-Policy, no third-party JavaScript, no build toolchain, 7 pinned Python dependencies.
* Container runs as non-root with a read-only root filesystem, all capabilities dropped and `no-new-privileges`.
* SSH host-key pinning; one-time setup token on first start.

## Configuration

Environment variables are documented in [`.env.example`](.env.example); everything else is in *Settings*. The REST API is described at `/api/openapi.json` - create a token under *Settings → API tokens* and send `Authorization: Bearer ns_...`.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt pytest
python -m pytest              # 70 tests: checks, shield, playbook shell syntax, API security, AI guardrails …
NOVASHIELD_TLS=off NOVASHIELD_DATA_DIR=./data python -m novashield   # http://localhost:8443
```

Layout: `novashield/scanner` (collector, parser, checks, scoring, CVEs, external scan), `shield.py` / `portguard.py` / `realtime.py` / `honeypot.py` (protection), `remediation/` (playbooks, job runner), `ai.py`, `discovery.py`, `scheduler.py`, `api/`, `web/` (UI).

## Limitations (honest notes)

* Host-based protection cannot stop volumetric DDoS that saturates your uplink - use your provider's/CDN's DDoS protection for that; NovaShield handles connection floods, L7 floods and abusive sources.
* nftables is required on hosts for enforcement (standard on Debian 10+, Ubuntu 20.04+, RHEL 8+). Older systems still get audits, alerts and fail2ban.
* Native web protection playbooks exist for nginx and Apache; Caddy/Traefik/others are covered by log detection, network blocking and Port Guard.
* CVE matching needs outbound access to api.osv.dev; Windows hosts are network-checked only (for now).

## Roadmap

Windows (WinRM/OpenSSH) and macOS audits · router/firewall integrations (OPNsense, pfSense, MikroTik, UniFi) · Kubernetes · optional push agent for hosts behind NAT · container image auto-updates · CrowdSec / AbuseIPDB integration · GeoIP/ASN enrichment · compliance mappings (CIS) · PDF reports · multi-instance federation.

## License

No license has been chosen yet - all rights reserved by the repository owner until one is added.
