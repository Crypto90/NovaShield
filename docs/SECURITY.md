# NovaShield security model and audit

NovaShield watches and protects other systems, so it holds access to them. That makes it the most
valuable target in the network it protects. This document describes how NovaShield limits that
access, what an attacker who takes over NovaShield could and could not do, and how the design
answers the operational-security review it went through for version 0.3.0.

## Threat model

| Asset | Threat | Main controls |
|---|---|---|
| NovaShield itself (UI, API, database) | takeover from the network, stolen sessions, stolen backups | admin networks, second factor (TOTP/passkeys), HTTPS, master key outside the data volume, audit log |
| Access to the servers | a compromised NovaShield misused as a "master key" | gate with server-side tiers, push agent (no inbound access), `from=` restriction, per-server agent tokens |
| Firewalls of the servers | a bad rule set locks everyone out or opens everything | data instead of rules, server-side validation, own table with `policy accept`, dead-man rollback, kill switch |
| Containers | poisoned images deployed automatically, evidence destroyed | no auto-updates, drift detection, redeploy guard, pinned and attested images |
| Routers, firewalls, cloud accounts | write access misused | read-only accounts, findings when an account has write rights |

What an attacker who fully controls NovaShield can do depends on the access you grant per server:

| Server mode | What a compromised NovaShield can do there |
|---|---|
| Push agent, tier `monitor` | nothing - it cannot connect; the agent only sends reports |
| Push agent, tier `protect` | serve blocklist data; the server validates it (no broad networks, never NovaShield's own address) and keeps it only if NovaShield stays reachable |
| Gate, tier `monitor` | run the installed read-only collector and log stream |
| Gate, tier `protect` | the above plus blocklist data (same validation, dead-man rollback) |
| Gate, tier `manage` | run scripts as root - each one logged with its SHA-256 in the server's syslog |
| Legacy (pre-0.3 setup) | anything (sudo for everything) - reported as finding NSA-001 with a one-click migration |

The tier is set **on the server** (`/etc/novashield/gate.conf`, `novashield-gate set-tier`). NovaShield
can lower its own tier at any time (`novashield-gate lower <tier>`), but never raise it.

## Review findings and how they were addressed

### 1. "One central point with global SSH access is a no-go"

*Assessment: valid for the original design.* Before 0.3.0 every server gave NovaShield's key a login
with `sudo` for everything, so NovaShield was a single key to the whole fleet.

*Now:*
* **Gate** (`/usr/local/lib/novashield/gate`, root-owned POSIX sh). NovaShield's key is bound to it with
  `restrict,command="…",from="<NovaShield address>"` - no shell, no port/agent/X11 forwarding, no pty,
  no sftp. `sudo` allows nothing but the gate. The account's home, `.ssh` and `authorized_keys` belong
  to root, so the account cannot lift its own restrictions.
* **Server-side tiers** (`monitor` / `protect` / `manage`) as described above.
* **Push agent**: servers that should not accept any login from NovaShield report to it over HTTPS
  (per-server token stored only as a hash, certificate key pinned) and pull the blocklist as data.
  There is no API that sends commands to an agent.
* `from=` binds the key to NovaShield's address; a copied key is useless elsewhere (finding NSA-002).
* One-click migration of existing servers: NovaShield opens a root shell that stays open, installs
  the gate, logs in again through it and checks the tier - and restores the previous access if
  anything fails.
* Tamper detection: the gate reports the hash of its installed files (finding NSA-003, critical).

### 2. "SSH can hardly be restricted to specific commands"

*Assessment: valid for plain `authorized_keys` setups* - that is exactly why the gate exists. With
`command=` sshd ignores what the client asks for and always starts the gate; the requested command
arrives only as `SSH_ORIGINAL_COMMAND`, which the gate splits into words **without a shell** and
validates word by word (fixed verbs, numbers, IP addresses, tokens). Code is never accepted from
NovaShield below the `manage` tier: the collector, the log stream and the firewall renderer are
installed files. Updating them needs root on the server (checksum-verified installer) or the
`manage` tier.

Verified against a real sshd: shell commands, injected `;`, pty requests, port forwarding, sftp and
`run` below `manage` are all refused (`tests/test_gate.py` covers the validation).

### 3. "Letting a tool edit nftables is critical - the firewall can break quickly"

*Assessment: a real risk; mitigated in depth.*
* NovaShield never touches ufw, firewalld or Docker's rules. It uses its own table `inet novashield`
  with `policy accept`: it can only **drop listed sources**, never open anything.
* NovaShield sends **data** (addresses, networks, port limits), not rules. The gate renders the
  ruleset itself and refuses the whole update on any invalid line, any network broader than /8
  (IPv4) or /16 (IPv6), or anything that is not data.
* NovaShield's own address and the server's protected networks (`PROTECT=` in gate.conf) are
  always in the allow set, evaluated before any drop.
* `nft -c` validates, the load is atomic, and a **dead-man timer** restores the last confirmed
  ruleset after 90 s unless NovaShield confirms over a **new** connection. Only confirmed rulesets
  are persisted for the next boot.
* **Observe mode** per server: the rules count what they would drop, nothing is dropped.
* **Kill switch** on the server: `novashield-gate shield-off` removes the table and blocks NovaShield
  from loading it again until `shield-on`.

### 4. "A WAF on every web server creates massive administrative overhead"

*Assessment: valid if every server is tuned by hand.*
* One **central WAF policy** (mode, paranoia level, threshold, application and rule exclusions) in
  *Active Shield → WAF policy*, rolled out to all servers in one step.
* Each server reports the fingerprint of the policy it runs; deviating servers are listed and get
  finding WAF-002.
* False positives are handled once: WAF hits are grouped by rule and path, and one click turns a
  hit into an exclusion for that path (or everywhere) on every server.
* Where a central reverse proxy exists, install the WAF only there - NovaShield does not require a
  WAF per server; the log-based detection and the fleet-wide shield work without it.

### 5. "Auto-updating Docker prevents detecting compromised containers - you may pull malware"

*Assessment: agreed.* NovaShield does **not** auto-update containers (the roadmap item was dropped).
* **Runtime drift** (`docker diff` / Portainer changes API): new or changed binaries, libraries,
  account files, root's SSH keys, cron entries or hidden files in /tmp inside a running container are
  reported as a compromise indicator (CTR-015) with instructions to preserve evidence first.
* **Auto-updaters** (Watchtower, Ouroboros, …) are reported (CTR-016).
* **Unexpected image changes** between scans are reported (CTR-017); pinning by digest is recommended.
* Portainer "pull & redeploy" **refuses** while a container of the stack shows drift.
* NovaShield's own image is published with a version tag, an SBOM and a build provenance
  attestation; the Portainer stack pins a version instead of `:latest`.

### 6. "Health must be pushed by the device - polling every 5 minutes is far too slow to react"

*Assessment: valid.*
* Every server with the realtime stream (gate or legacy) or the push agent now sends CPU, memory,
  swap, load and disk usage **every 10 seconds**; alarms are evaluated as samples arrive. Critical
  levels alarm after 2 minutes (configurable), warnings after the sustain window (default 10).
* With the push agent the data originates on the device; NovaShield never polls it.
* Kernel events (OOM kills, disk/filesystem errors, hardware errors, hung tasks, SYN floods) were
  already streamed in realtime.

### 7. "Controlling routers / remotely exposed / DMZ is an absolute no-go"

*Assessment: agreed on exposure; NovaShield does not control routers.* The FRITZ!Box, OPNsense and
MikroTik integrations are **read-only** (there are no write actions for them).
* Integration forms explain the read-only account to create; MikroTik accounts with write policies
  (MKT-011) and Portainer admin tokens (PTN-004) are reported.
* **Admin networks**: the UI and API answer only from trusted networks; *Settings → NovaShield
  security* audits NovaShield itself (exposure, second factors, master key, HTTPS, access held on
  servers, tampering) and states the recommended setup: LAN or VPN only - **no port forwarding, no
  DMZ or exposed host** for NovaShield or the management interfaces of routers.
* Router findings flag the opposite on your devices: remote management from the internet, risky
  port forwardings, UPnP.

### 8. "SMBv1 is insecure by design"

*Assessment: agreed.* NovaShield never uses SMB; it reports it.
* Network probe of port 445 on every system (servers, NAS, routers, Windows): accepting the SMB1
  dialect is a **critical** finding (EXP-011).
* Samba's minimum protocol (SMB-001, critical) and Windows' SMBv1 setting (WIN-005, now critical).

## Removing NovaShield from a server

Giving up access is always allowed, at every tier. *Delete system → Remove NovaShield completely* (or
`sudo novashield-gate uninstall` on the server) removes the Active Shield table and its boot service,
an isolation, the gate and the push agent, NovaShield's key from every account, and NovaShield's sudo
rule. A legacy full-sudo rule is removed only if the account was NovaShield's alone (NovaShield's key
was there, no other key is left and the account has no password); personal admin accounts keep their
sudo rights. Accounts are never deleted. Gates installed before 0.3.2 cannot remove themselves remotely:
NovaShield removes the firewall rules and shows the command to finish on the server.

## Residual risks

* **`manage` tier and legacy setups** give NovaShield root. Use them only where you need playbooks,
  and prefer short periods (raise the tier on the server, run the playbook, lower it again).
* **Windows** systems are still managed over OpenSSH with an administrator account; the gate is a
  POSIX design. Use a dedicated local administrator for NovaShield and restrict its key with `from=`.
* The **collector runs as root** in every tier (it must read logs and system configuration). It is
  read-only by design and installed on the server, but a bug in it would run as root.
* **Gate updates** at `monitor`/`protect` need an administrator on the server - deliberate, but it
  means new checks arrive later on those servers (finding NSA-004 reports outdated gates).
* NovaShield's own host remains critical: if an attacker controls it they see all findings, logs and
  integration secrets (encrypted with the master key, which the running process holds).

## Recommended deployment

1. NovaShield in the LAN or behind a VPN; set *admin networks*; never forward its port.
2. Master key in `NOVASHIELD_SECRET_KEY` (or a Docker secret), not on the data volume; encrypted
   backups.
3. Passkeys or TOTP for every user; personal accounts, no shared admin.
4. Servers: push agent where NovaShield needs no access; otherwise the gate with `monitor` or
   `protect` and `from=`; `manage` only where playbooks are used.
5. Read-only accounts for routers, firewalls, Portainer and AWS.
6. Start the Active Shield in observe mode on new servers; switch to enforce when the counters look
   right.
7. Pin NovaShield's image version and update deliberately after reading the release notes.

## Reporting a vulnerability

Please report security problems privately to the maintainers (GitHub: Security tab → *Report a
vulnerability*) instead of opening a public issue.
