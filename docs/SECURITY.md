# NovaShield security model and audit

NovaShield watches and protects other systems, so it holds access to them. That makes it the most
valuable target in the network it protects. This document describes how NovaShield limits that
access, what an attacker who takes over NovaShield could and could not do, and how the design
answers the operational-security review it went through for version 0.3.0 and the external security
review of 0.3.0, whose findings are fixed in 0.4.0 (summary below).

## Threat model

| Asset | Threat | Main controls |
|---|---|---|
| NovaShield itself (UI, API, database) | takeover from the network, stolen sessions, stolen backups | admin networks, second factor (TOTP/passkeys), HTTPS, master key outside the data volume, audit log |
| Access to the servers | a compromised NovaShield misused as a "master key" | gate with server-side tiers, push agent (no inbound access), `from=` restriction, per-server agent tokens |
| Firewalls of the servers | a bad rule set locks everyone out or opens everything | data instead of rules, server-side validation, own table with `policy accept`, dead-man rollback, kill switch |
| Containers | poisoned images deployed automatically, evidence destroyed | no auto-updates, drift detection, fail-closed redeploy guard, pinned images with a signed build attestation |
| Routers, firewalls, cloud accounts | write access misused | the least rights each device allows (FRITZ!Box and OPNsense have no read-only variant), findings when an account can write or its rights cannot be checked, TLS certificate pinned on first contact |
| Monitored servers | a compromised server lies to NovaShield (logs, facts, reports) | what a server reports affects the others only within limits: a number of blocks per hour that its reports alone can justify, and its word about NovaShield's address protects nothing elsewhere - it only holds back automatic blocks of that one address until an admin answers; root-only journal fields, framed collector output |

What an attacker who fully controls NovaShield can do depends on the access you grant per server:

| Server mode | What a compromised NovaShield can do there |
|---|---|
| Push agent, tier `monitor` | nothing - it cannot connect; the agent only sends reports (the gate applies the tier to the agent as well, so no firewall data is loaded) |
| Push agent, tier `protect` | serve blocklist data; the server validates it (no single network broader than /8 or /16, all blocked networks together at most a /3 of IPv4 and a /14 of IPv6, never NovaShield's own address) and Port Guard limits, and keeps it only if NovaShield stays reachable |
| Gate, tier `monitor` | run the installed read-only collector and log stream |
| Gate, tier `protect` | the above plus blocklist data and Port Guard limits (same validation, dead-man rollback). A Port Guard limit applies to every address, so it has a lower end on the server: 2 new TCP connections/s, 10 open TCP connections, 100 UDP packets/s per address |
| Gate, tier `manage` | run scripts as root - each one logged with its SHA-256 in the server's syslog. At this tier the gate is no boundary: a script can change the gate and the log. |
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
  no sftp. `sudo` allows nothing but the gate - the installer refuses an account that still has full
  `sudo` through another rule (sudo/wheel group), and the gate reports it (NSA-001). When NovaShield's
  key is the account's only key, its home, `.ssh` and `authorized_keys` belong to root, so the account
  cannot lift its own restrictions. Key files are never written by root through paths the account
  controls (links are refused, the account edits its own files with its own rights).
* **Server-side tiers** (`monitor` / `protect` / `manage`) as described above.
* **Post-quantum SSH**: besides Ed25519, NovaShield can use `ssh-mldsa44-ed25519` keys (OpenSSH 10.6+) - every
  signature is an ML-DSA-44 and an Ed25519 signature over the same data, so the key holds as long as one of the
  two algorithms does. Such host keys are preferred for pinning; the key exchange is the ML-KEM hybrid
  `mlkem768x25519-sha256` whenever the server offers it. Ed25519 stays the default for servers with an older
  OpenSSH. The algorithm is implemented in `novashield/connectors/ssh_mldsa.py` on top of the `cryptography`
  library (ML-DSA, Ed25519) and checked against OpenSSH test vectors.
* **Push agent**: servers that should not accept any login from NovaShield report to it over HTTPS only
  (NovaShield's public https address, or NovaShield's own certificate pinned; per-server token stored
  only as a hash) and pull the blocklist as data. There is no API that sends commands to an agent, the
  agent can only use the gate commands it needs, and the access tier applies to it like to SSH.
* `from=` binds the key to NovaShield's address; a copied key is useless elsewhere (finding NSA-002).
* One-click migration of existing servers: NovaShield opens a root shell that stays open, installs
  the gate, logs in again through it and checks the tier - and restores the previous access if
  anything fails.
* Tamper detection: the gate reports the hash of its installed files (finding NSA-003, critical).
* **Signed gate releases**: the first installation pins NovaShield's release key on the server
  (`/etc/novashield/release.pub`). From then on the installed gate accepts new gate files only as a release
  signed with that key - it checks the signature, every file hash and that the release is newer before it
  replaces anything. NovaShield can deliver such an update at every tier (`novashield-gate update`, or
  `sudo novashield-gate self-update <url>` on the server; push agents install it themselves), but a
  compromised NovaShield cannot slip in code of its own: the release key lives with the maintainers (a CI
  secret), never in an image. `novashield-gate set-updates off` refuses signed updates too. Servers without
  a pinned key are reported (NSA-007).
* New Linux servers use the dedicated gate account by default; one added with root or full sudo is switched
  to the gate after its first connection (key bound to the address the server saw NovaShield at).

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
  with `policy accept`: it drops **listed sources** and, where Port Guard or the login limit is used, what a
  single address sends above that limit. It never opens anything.
* NovaShield sends **data** (addresses, networks, port limits), not rules. The gate renders the
  ruleset itself and refuses the whole update on any invalid line, any network broader than /8
  (IPv4) or /16 (IPv6), blocked networks that together cover more than a /3 of IPv4 or a /14 of IPv6
  (configurable only on the server: `novashield-gate set-cover`), or anything that is not data. Port Guard
  limits below the server's minimum are raised to it (only root there changes it: `novashield-gate
  set-pg-min`), and the login limit only applies to ports the server's sshd uses. Every
  address NovaShield handles is rebuilt from its bytes first (no IPv6 scope IDs, no text survives).
* Blocks apply after connection tracking: answers to connections the server opened itself (DNS,
  updates, certificates) always pass. Instant blocks between syncs go through the gate as data too.
* NovaShield's own address and the server's protected networks (`PROTECT=` in gate.conf) are
  always in the allow set, evaluated before any drop.
* `nft -c` validates, the load is atomic, and a **dead-man timer** restores the last confirmed
  ruleset after 90 s unless NovaShield confirms over a **new** connection. Only confirmed rulesets
  are persisted for the next boot, in a file only root can read.
* **Observe mode** per server: the rules count what they would drop, nothing is dropped.
* **Kill switch** on the server: `novashield-gate shield-off` removes the table and blocks NovaShield
  from loading it again until `shield-on`. It counts for sessions that are open already, like `set-tier`
  and `uninstall`: the gate reads its settings again when a session has sent its data.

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

*Assessment: agreed.* NovaShield never updates the containers it monitors by itself (Portainer "pull & redeploy"
is a button an operator presses), and it does not update itself
unless the admin opts in.
* **NovaShield's own updates are opt-in and host-side**: `deploy/novashield-autoupdate.sh` (cron or systemd
  timer, outside the container - NovaShield never gets the Docker socket) follows the image CI publishes for
  the default branch after the full test suite passed. Every update starts with a backup of the data volume;
  an image that does not become healthy is rolled back and never retried; each update and rollback is
  notified and audit-logged. The trade-off is explicit in the README: a change that passes CI arrives
  without anyone reading it first. Without the script, deployments pin a version and update deliberately.
* **Runtime drift** (`docker diff` / Portainer changes API): new or changed binaries, libraries,
  account files, root's SSH keys, cron entries or hidden files in /tmp inside a running container are
  reported as a compromise indicator (CTR-015) with instructions to preserve evidence first.
* **Auto-updaters** (Watchtower, Ouroboros, …) are reported (CTR-016).
* **Unexpected image changes** between scans are reported (CTR-017); pinning by digest is recommended.
* Portainer "pull & redeploy" **refuses** while a container of the stack shows drift.
* NovaShield's own image is built only after the test suite passed and published with an SBOM,
  BuildKit provenance and a **signed GitHub build attestation**
  (`gh attestation verify oci://ghcr.io/crypto90/novashield:<version> --owner Crypto90`). A version tag
  is published once and never overwritten; the Portainer stack pins a version instead of `:latest`
  (pin the digest for full immutability).

### 6. "Health must be pushed by the device - polling every 5 minutes is far too slow to react"

*Assessment: valid.*
* Every server with the realtime stream (gate or legacy) or the push agent now sends CPU, memory,
  swap, load and disk usage **every 10 seconds**; alarms are evaluated as samples arrive. Critical
  levels alarm after 2 minutes (configurable), warnings after the sustain window (default 10).
* With the push agent the data originates on the device; NovaShield never polls it.
* Kernel events (OOM kills, disk/filesystem errors, hardware errors, hung tasks, SYN floods) were
  already streamed in realtime.

### 7. "Controlling routers / remotely exposed / DMZ is an absolute no-go"

*Assessment: agreed on exposure; NovaShield does not control routers.* NovaShield has no write
actions for the FRITZ!Box, OPNsense or MikroTik - but not every device can grant read-only access:
the FRITZ!Box "settings" right and OPNsense's "System: Firmware" privilege also allow changes, and an
AWS policy cannot be read back. The self-audit (NS-07) lists these instead of calling them read-only.
* Integration forms explain the account to create; MikroTik accounts with write policies (MKT-011),
  Portainer admin tokens and CE standard users with environment access (PTN-004), and tokens whose
  rights cannot be determined are reported. OPNsense's update refresh (a POST) is opt-in.
* Devices with their own certificate are pinned on first contact (like SSH host keys); any other
  certificate is refused until an admin confirms the new one.
* **Admin networks**: once set (they are empty by default, and admins see a hint until they set them)
  the UI and API answer only from those networks; loopback counts only for direct local connections,
  and proxy headers only from `NOVASHIELD_TRUSTED_PROXIES`. Action links stay reachable unless you turn
  that off. *Settings → NovaShield security* audits NovaShield itself (exposure, second factors, master
  key, HTTPS, access held on servers, tampering, NovaShield running on a server it manages) and states
  the recommended setup: LAN or VPN only - **no port forwarding, no DMZ or exposed host** for
  NovaShield or the management interfaces of routers. `docker-compose.yml` publishes the port only on
  `NOVASHIELD_BIND` (default `127.0.0.1`) - Docker's port publishing bypasses ufw/firewalld.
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
an isolation, the honeypot sensor (its key, sshd settings and open ports), the gate and the push agent,
NovaShield's key from every account, and NovaShield's sudo rule - other rules in the same file stay. Called
over SSH the gate takes nothing from the request: the account is the one that called, the keys are the lines
bound to the gate. A key file is replaced only by a complete new one; if that is not possible (full disk) it
stays and the output names it. A legacy full-sudo rule is removed only if the account was NovaShield's alone
(NovaShield's key was there, no other key is left and the account has no password); personal admin accounts keep their
sudo rights. Accounts are never deleted. Gates installed before 0.3.2 cannot remove themselves remotely:
NovaShield removes the firewall rules and shows the command to finish on the server.

## External security review of 0.3.0 (fixed in 0.4.0)

An external review of 0.3.0 found, among others, ways from attacker-controlled log lines and
server-reported values into fleet-wide firewall data, operators redirecting stored credentials, and
gaps between documentation and code. 0.4.0 fixes them at the root:

* **Input handling** - every address from logs, servers, feeds, users or the AI is canonicalised
  (`netutil`); instant blocks on servers without the gate are data for a temporary gate copy, never a
  command line; SSH events take the address sshd wrote; collector output sections carry a random tag
  per run; alerts and SSH events come only from journal entries written by root programs or the kernel.
* **What servers report stays on that server** - no fleet-wide allow entries from host data, only
  admin sign-in addresses are protected, one server's logs may justify only a limited number of blocks
  per hour, block feeds are bounded in prefix, size and growth. (What servers say about NovaShield's own
  address counts for more since 0.6.2, see [below](#novashields-own-traffic).)
* **Credentials** - operators cannot attach stored secrets or move a system that has secrets; typed
  passwords belong to their system; NovaShield's SSH key is never used as an API secret.
* **Gate and agent** - tier enforced for the agent, link-safe uninstall/installer/rollback, coverage
  limit, blocks after conntrack, leftover full sudo refused, sandboxed agent unit.
* **Control plane** - trusted proxies, local-only loopback exception, secure cookies by default,
  pairwise and atomic sign-in throttle, bounded request bodies, expiring and optionally read-only API
  tokens revoked with password changes, password confirmation for tokens/passkeys/2FA/backups with the
  key/restore, OIDC without default access and bound to the browser, version and API description only
  for signed-in users, setup token not logged.
* **Supply chain, WAF, containers** - test gate and immutable version tags, signed attestation, staged
  WAF roll-outs with health check and first-install detection mode, normalised path exclusions,
  scoring rules not excludable, content-hashed WAF config, fail-closed redeploy guard, web-shell drift.
* **AI and notifications** - action links that weaken protection need a sign-in and show the whole
  proposal they are bound to; Autopilot blocks only recently seen attackers for at most 24 h and runs
  playbooks only on the incident's server with default parameters; attacker text is sealed and secrets
  are redacted; notification channels cannot ping or disguise links; masked channel identifiers.
* **Robustness** - linear-time log patterns, bounded per-address state, parsing off the event loop,
  restore that checks every secret, egress guard against cloud metadata addresses.

## Residual risks

* **`manage` tier and legacy setups** give NovaShield root. Use them only where you need playbooks,
  and prefer short periods (raise the tier on the server, run the playbook, lower it again). In the
  `manage` tier the gate is no security boundary and its SHA-256 log is written by the server itself.
* **What a server reports about itself** (gate version and tier, facts, logs) is self-reported. A
  server whose root is compromised can lie about itself; NovaShield limits what such lies affect (see
  above) but cannot detect all of them.
* The **push agent runs as root** (it must read logs and load firewall rules) with basic systemd
  sandboxing.
* **TLS pinning of devices is trust on first use**: the first contact must not be intercepted.
* **Automatic database snapshots** are encrypted with a key derived from the vault key
  (`NOVASHIELD_SECRET_KEY`): they protect against a copied data volume only if that key is kept outside it
  (environment variable or Docker secret, not the generated `secret.key` in the data directory).
* The Content-Security-Policy still allows inline styles (no inline scripts).
* With the AI enabled, host facts, findings and job output (with secret-looking values redacted) go
  to the configured AI provider.
* **Windows** systems are still managed over OpenSSH with an administrator account; the gate is a
  POSIX design. Use a dedicated local administrator for NovaShield and restrict its key with `from=`.
* The **collector runs as root** in every tier (it must read logs and system configuration). It is
  read-only by design and installed on the server, but a bug in it would run as root.
* **Gate updates** at `monitor`/`protect` need an administrator on the server - deliberate, but it
  means new checks arrive later on those servers (finding NSA-004 reports outdated gates).
* NovaShield's own host remains critical: if an attacker controls it they see all findings, logs and
  integration secrets (encrypted with the master key, which the running process holds).

## Off-site backups, metrics, signing key

* **Off-site backups** upload the same encrypted file as a manual backup (scrypt + AES-256-GCM with the off-site
  passphrase); the vault key is included only if you choose so. Changing the target, its keys, the interval or the
  number of copies and switching the upload off need the admin's password and are notified - an attacker with a stolen
  session cannot redirect or thin out your backups. The automatic upload deletes copies older than `keep` x interval,
  but never the newest `keep` (copies made within one interval count as one). "Back up now" deletes nothing and stops
  at twice as many copies as are kept (at least 10 more); then it offers to delete the outdated ones, with the
  password. The storage key itself can still delete: versioning or object lock in the bucket protects against that.
* **Local snapshots**: keeping fewer and switching them off need the password as well; after two days without a snapshot
  the next one does not wait for the maintenance window.
* **`/api/metrics`** is behind the admin networks like the rest of the API; use a read-only token. Read-only tokens
  can only read (GET). Passkeys, API tokens and AI chats (to read them, to ask something, *AI analysis* of a system) need
  a sign-in in the web interface; the audit log says that somebody used a chat, not what was asked. Changing users, passwords,
  second factors or single sign-on also needs the account's own password there.
* **Sign-in limits** count failures per account and address (an IPv6 /64 is one address), per address and per account.
  A browser that signed in before has a counter of its own, whatever its address is today: it keeps an encrypted cookie
  (`ns_device_...`, one year) that opens nothing. So have an open session and a registered passkey - other devices in
  your network cannot use up your tries.
* **Release key**: maintainers create it once (`openssl genpkey -algorithm ed25519 -out release.pem`), store it as
  the repository secret `NOVASHIELD_RELEASE_KEY` and publish its fingerprint (`python -m novashield.release show`
  in a signed image). Builds without the secret carry no signed release; servers then keep updating with the
  installer as before.
* **Checking the signature on the server**: the gate checks the Ed25519 signature with OpenSSL 3. OpenSSL 1.1.1
  (Ubuntu 20.04, Debian 11, RHEL 8, Synology DSM 7) has no command for it; there the gate checks it with python3
  (RFC 8032 verification built into the gate, no modules). A server with neither reports `updates=nocheck`, installs
  nothing, and NovaShield offers the installer instead. A push agent whose update fails reports the reason; the
  server's page and the fleet view show it, and you are notified once per reason.

## Hardening in 0.4.7

* **Supply chain**: every GitHub Action is pinned by commit SHA (on current Node 24 releases) and the base image
  by digest; Dependabot proposes updates for actions, the base image and the Python dependencies as pull requests -
  nothing is updated automatically.
* **Local snapshots** (daily, and the copy kept before a restore) are encrypted (AES-256-GCM, key derived from the
  vault key); plain snapshots of older versions are encrypted at the next start. Settings -> Backups restores a
  snapshot (password required); `python -m novashield.backup decrypt-snapshot FILE OUT.db` decrypts one by hand
  with the instance's `NOVASHIELD_SECRET_KEY`.
* **API tokens** always expire: tokens from before 0.4 without an expiry date get 30 days (audited and notified),
  and every token's owner is reminded a week before it expires.

## Access logs the Active Shield reads

* Caddy's JSON log, and access logs of nginx and Apache in the *combined* format: `<address> - <user> [<time>]
  "<request>" <status> <bytes> "<referer>" "<user agent>"`. A server name may stand in front (`vhost_combined`, or
  `$host $remote_addr - $remote_user ...` in nginx), and the time, server and program of a syslog line in front of
  that; more fields may follow at the end.
* For the server name use `$host` or `$server_name` (nginx) and `%v` (Apache), not `$http_host` or `%{Host}i`: those
  are the text the client sent, not a checked name, and the client's address cannot be told from it reliably.
* The client's address is the word in front of the first `-`; everything behind it is the user name. A format that
  writes `$host - $remote_addr - ...` is therefore not read (called by its address, the server itself would be taken
  for the client): leave out the first dash.
* A format that begins with the `X-Forwarded-For` header is not suitable: what stands first is then what the client
  sent. Behind a proxy let the web server find the client's address (`real_ip` module in nginx, `mod_remoteip` in
  Apache) and log that (`$remote_addr`, `%a`).
* The limits for five minutes (floods, 404, 400/403/405, rejected logins) go by the time in the log line, also when the
  lines of hours arrive at once after an outage. Requests whose time NovaShield cannot read count in the live stream
  only, by the time they arrive, not at the probe.

## Logins of self-hosted services (0.4.8)

* The Active Shield also counts failed logins of mail (Postfix SASL, Dovecot), Proxmox VE / Backup Server,
  Nextcloud, Vaultwarden and Home Assistant - about ten failures from one source within hours lead to a block.
* Sources, read-only: the journal of the service's own unit (journald sets the unit from the process' cgroup - a
  local user cannot log into another service's unit), the JSON log files of Docker containers whose image is one of
  these apps, and Nextcloud's own log. Lines are filtered on the server; only failed logins leave it.
* Where a log line contains text the attacker chooses (a user name), the address is taken from the field the
  service writes itself (Nextcloud's `remoteAddr`, the last `rip=` of Dovecot, the first `IP:` of Vaultwarden).
  An app that sees only its reverse proxy's address (no trusted-proxy setup) reports a private address, which is
  never blocked - configure the app's trusted proxies so it logs the real client.
* Home Assistant writes the reverse name of the client's address in front of the address, the way the owner of that
  address has set it. NovaShield takes the first address in brackets, so for this service the address is only as
  reliable as reverse names are: count on it for detection, not as proof of who it was. Home Assistant's own ban
  (`ip_ban_enabled` and `login_attempts_threshold` under `http:`) works with the address itself - switch it on if
  Home Assistant can be reached from the internet. The protected addresses and the allowlist apply here as everywhere.
* Docker writes a message of more than 16 KB as several entries, journald one of more than 48 KB. Only the first one
  counts. Servers with gate 0.6.2 or later sort out the rest; of a beginning that is no failed login only the time is
  sent. With an older gate a container message of that length does not count: update the gates.
* An entry of a container that ends with a quotation mark is taken for the end of an access log line and does not count
  (Nextcloud's JSON messages and its own log file are not affected).
* As with web logs, whoever controls an app on a server can write its log; the per-server block budget limits
  what such a server can block for the fleet.
* **The block budget:** what one server alone reports may block 200 addresses per hour for the fleet (adjustable). One network
  gets only a part of them - an IPv4 /24 a quarter, an IPv6 /48 a tenth -, and the last fifth is kept for sources with five
  times the threshold. The other sources wait, the strongest first. A block counts as seen by two servers, and is not limited,
  when another server's own log lines or NovaShield's own decoys gave the source at least a quarter of the threshold within
  24 hours; the 10 extra points for a source that appears on a second server are part of its score, but not of that share.
* What one server delivers is limited: lines and sources per report, new sources and event entries per hour (web requests
  and logins separately), scans that nobody asked for and that come before the interval has passed (6 in 24 hours), characters
  per value. The newest lines and the strongest sources come first, sources that reach the block threshold have places of their
  own, and what was left out is named on the server's page.
* A push agent sends up to 8 MB of lines at once and keeps up to 4 MB while NovaShield does not answer, also when the agent is
  started again. Of more lines the oldest web requests are left out first: logins, account changes and opened traps have half of
  that room for themselves.
* **SSH honeypot sessions:** at most the newest 5,000 with a login and 20,000 without one are kept, also when *Keep history
  (days)* reaches further back. The honeypot page, the page of an address and the number in the weekly report go by what is
  kept; scores, blocks and attack events do not depend on it.
* **When the live log connection starts** - after a start of NovaShield, or when a connection was lost - its lines wait until
  NovaShield has read a report about what was logged before (usually some seconds, at most a minute). Then they are read, except
  for what that report has counted already.

## NovaShield's own traffic

* **What the external scan contacts:** the address of the system, the websites an admin entered, and the domains a
  Linux server reports - these only when they point to an address NovaShield knows for the server (or to the public
  address of its own home connection; for a server in NovaShield's own network also to an address in its IPv6 /64
  there), and only at that address. Other domains are listed in finding EXP-012 and get no request. Reports of a push
  agent start an external scan at most once per hour.
* Answers of servers, websites, devices and feeds are read up to a fixed size and for a limited time. Of very long logs in
  a server's report the newest part is read (64 MB of web logs, 8 MB of every other log, shared between the files so that
  no log pushes another one out). Of any other list longer than 1 MB or 20,000 lines - SSH keys, listening sockets,
  firewall rules ... - the beginning and the end are read, and finding INT-005 names it. So nothing a single account or visitor can write
  decides whether the rest of a report counts. A report with more than 10 MB besides its logs or more than 100 sections,
  or a device answer beyond its limit, is not evaluated. The system's page says so; the server stays online and gets its
  firewall rules all the same.
* NovaShield's **external scan** probes the servers' websites for leaked files - on the server that looks like an
  attacker. NovaShield never blocks itself: the global addresses of its machine, the source address it uses for
  outbound traffic and the source addresses of its scans are protected, **IPv6 per /64** (privacy addresses rotate
  inside it). With the IPv6 grouping a block of that /64 would otherwise hit every device of a home network.
  Requests with the scanner's user agent count for nothing only when they come from such an address, or when they
  carry the random tag of a scan that runs at that time (a few minutes at most), ask for exactly one of the pages this
  scan looks for (a proxy may put a few ordinary folders in front) and are not more than its requests explain (up to six
  lines each: a proxy, the web server behind it and a WAF all log the same request); the user agent alone is never
  trusted. Blocks of NovaShield's own addresses from older versions are lifted automatically, and its own AbuseIPDB
  reports of them are taken back.
* **Behind NAT** NovaShield learns its public address from the servers it logs in to. One server's word counts for that
  server only: its own logs about the address are not scored and its own blocklist never contains it. For the whole
  fleet the address is protected when two independent servers name it, when it is the internet address of a managed
  Fritz!Box, or when an admin confirms it on the Active Shield page; a push agent is not asked. An address that only
  one server names (a single SSH server, or only one that is reached over IPv4) lifts no block and stays in block
  feeds, but it is **not blocked automatically either**: when it reaches the threshold NovaShield asks an admin once
  whether it is its own. Nobody blocks it by hand either before that question is answered (web interface, action links, AI).
  The price: one address per server can stay unblocked until then - but not once NovaShield's address of the same IP version is
  known from two others (what servers in the same LAN or VPN see says nothing about the public address). When the line gets another address - a new one, or one it had before - the other
  servers have 15 minutes to confirm it, counted from the moment the first server names it. A connection to a live log begins
  with a report, so each server says where it sees NovaShield now before NovaShield judges a line of its live log or loads its
  next blocklist. Until the old connections have been given up (a minute or two) nobody knows the new address; if a push agent reports
  attacks from it in that time, the block is lifted as soon as two servers name the address. Logins with NovaShield's
  account are not reported as logins from a new address when they come from its own addresses (IPv6: the same /64).
* **Managed systems** are never blocked at the address they were added with. A server added by DNS name is protected where
  NovaShield logged in to it with the verified host key. What else its name stands for, and for a push agent everything the
  DNS says, is only **not blocked automatically** (up to 4 addresses; by hand only an admin can do it): it lifts no block, takes
  nothing out of a feed, and the Active Shield page asks an admin when it would matter - many servers update their name themselves.
* Trade-off: other devices in NovaShield's own IPv6 /64 (in a home network: all of them) are never blocked either,
  as private IPv4 ranges are not.
* **Binding NovaShield's key to an address** (`from=`) is suggested only for addresses that stay: an IPv6 address
  is replaced by its /64, and a public IPv4 that changed recently or whose reverse DNS looks like a dynamic home
  connection (pool names, the address itself in the name - zero-padded or reversed) is not used, nor is any
  address when the servers see NovaShield at different addresses (the key would lock NovaShield out after the next
  change) - the dialog says why.

## Recommended deployment

1. NovaShield in the LAN or behind a VPN; set *admin networks*; never forward its port. Behind a
   reverse proxy set `NOVASHIELD_TRUSTED_PROXIES`. Push agents on internet servers reach NovaShield
   through a VPN (e.g. WireGuard) or through a reverse proxy that exposes only `/api/agent/v1/` over
   HTTPS - not the whole UI.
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
