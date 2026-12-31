# NovaShield security model and audit

NovaShield watches and protects other systems, so it holds access to them. That makes it the most
valuable target in the network it protects. This document describes how NovaShield limits that
access, what an attacker who takes over NovaShield could and could not do, and how the design
answers the operational-security review it went through for version 0.3.0 and the external security
review of 0.3.0, whose findings are fixed in 0.4.0 (summary below).

## Threat model

| Asset | Threat | Main controls |
|---|---|---|
| NovaShield itself (UI, API, database) | takeover from the network, stolen sessions, stolen backups | admin networks, second factor (TOTP), passkeys, HTTPS, master key outside the data volume, audit log |
| Access to the servers | a compromised NovaShield misused as a "master key" | gate with server-side tiers, push agent (no inbound access), `from=` restriction, per-server agent tokens |
| Firewalls of the servers | a bad rule set locks everyone out or opens everything | data instead of rules, server-side validation, own table with `policy accept`, dead-man rollback, kill switch |
| Containers | poisoned images deployed automatically, evidence destroyed | no auto-updates, drift detection, fail-closed redeploy guard, pinned images with a signed build attestation |
| Routers, firewalls, cloud accounts | write access misused | the least rights each device allows (FRITZ!Box and OPNsense have no read-only variant), findings when an account can write or its rights cannot be checked, TLS certificate pinned on first contact |
| Monitored servers | a compromised server lies to NovaShield (logs, facts, reports) | what a server reports affects the others only within limits: a number of blocks per hour that its reports alone can justify, a quarter of the hourly messages of a notification channel, and its word about NovaShield's address protects nothing elsewhere - it only holds back automatic blocks of that one address until an admin answers; root-only journal fields, framed collector output |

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
can lower its own tier at any time (`novashield-gate lower <tier>`), but never raise it. Below `protect` no
firewall rules of NovaShield stay behind: both commands remove them, and NovaShield may take back its own rules at
every tier. With a gate from before 0.6.3 it does so before it lowers the tier, or says how to remove them on the server.

## Review findings and how they were addressed

### 1. "One central point with global SSH access is a no-go"

*Assessment: valid for the original design.* Before 0.3.0 every server gave NovaShield's key a login
with `sudo` for everything, so NovaShield was a single key to the whole fleet.

*Now:*
* **Gate** (`/usr/local/lib/novashield/gate`, root-owned POSIX sh). NovaShield's key is bound to it with
  `restrict,command="…",from="<NovaShield address>"` - no shell, no port/agent/X11 forwarding, no pty,
  no sftp. `sudo` allows nothing but the gate - the installer refuses an account that still has full
  `sudo` through another rule (sudo/wheel group), and the gate reports it (NSA-001). The account's home, `.ssh`
  and `authorized_keys` belong to root, so it cannot lift its own restrictions. Key files are never written by root
  through paths the account controls (links are refused, the account edits its own files with its own rights).
* **The account is NovaShield's own.** Before anything is changed the server itself looks whose an account is: with a
  password, another SSH key, an administrator group, sudo rules of its own or files in its home it is somebody's. Such
  an account is never locked, limited or given to root - NovaShield gets a new one (`novashield`, or `novashield-gate`
  when that name is taken). Only NovaShield's key leaves the old account (not an imported key: its owner may log in with
  it) and a sudo rule that NovaShield wrote next to the account's own; a full sudo rule that may be the account's only one
  is named. An account that an earlier version has changed is named with what to do (NSA-010), not changed again.
* **Server-side tiers** (`monitor` / `protect` / `manage`) as described above.
* **Post-quantum SSH**: besides Ed25519, NovaShield can use `ssh-mldsa44-ed25519` keys (OpenSSH 10.6+) - every
  signature is an ML-DSA-44 and an Ed25519 signature over the same data, so the key holds as long as one of the
  two algorithms does. Such host keys are preferred for pinning; the key exchange is the ML-KEM hybrid
  `mlkem768x25519-sha256` whenever the server offers it. Ed25519 stays the default for servers with an older
  OpenSSH. The algorithm is implemented in `novashield/connectors/ssh_mldsa.py` on top of the `cryptography`
  library (ML-DSA, Ed25519) and checked against OpenSSH test vectors.
* **Push agent**: servers that should not accept any login from NovaShield report to it over HTTPS only
  (NovaShield's own certificate pinned; behind a reverse proxy a certificate that is valid for the public address;
  per-server token stored only as a hash) and pull the blocklist as data. There is no API that sends commands to an agent, the
  agent can only use the gate commands it needs, and the access tier applies to it like to SSH.
* `from=` binds the key to NovaShield's address; a copied key is useless elsewhere (finding NSA-002).
* One-click migration of existing servers: NovaShield opens a root shell that stays open, installs
  the gate, logs in again through it and checks the tier. If anything fails, everything that was changed is put
  back - sudo rule, keys, shell, owners and modes, a new account is removed - and what could not be put back is said.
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
  to the gate after its first connection (key bound to the address the server saw NovaShield at, if that one is known
  to be fixed).

### 2. "SSH can hardly be restricted to specific commands"

*Assessment: valid for plain `authorized_keys` setups* - that is exactly why the gate exists. With
`command=` sshd ignores what the client asks for and always starts the gate; the requested command
arrives only as `SSH_ORIGINAL_COMMAND`, which the gate splits into words **without a shell** and
validates word by word (fixed verbs, numbers, IP addresses, tokens). Code is never accepted from
NovaShield below the `manage` tier: the collector, the log stream and the firewall renderer are
installed files. Updating them takes a release signed with the key the server has pinned, root on the
server (checksum-verified installer) or the `manage` tier.

Verified against a real sshd: shell commands, injected `;`, pty requests, port forwarding, sftp and
`run` below `manage` are all refused (`tests/test_gate.py` covers the validation).

### 3. "Letting a tool edit nftables is critical - the firewall can break quickly"

*Assessment: a real risk; mitigated in depth.*
* NovaShield never touches ufw, firewalld or Docker's rules. It uses its own table `inet novashield`
  with `policy accept`: it drops **listed sources** and, where Port Guard or the login limit is used, what a
  single address sends above that limit. It never opens anything. Port Guard counts connections to the server's own
  addresses, published container ports included - not what it forwards: connections its containers open, traffic between
  networks, and containers or virtual machines with a public address of their own (kernels without `fib` count all).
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
  are persisted for the next boot, in a file only root can read. NovaShield changes the rules of a server
  one after the other, so each change is confirmed before the next one is loaded.
* **Observe mode** per server: the rules count what they would drop, nothing is dropped.
* **Kill switch** on the server: `novashield-gate shield-off` removes the table and blocks NovaShield
  from loading it again until `shield-on`. It counts for sessions that are open already, like `set-tier`
  and `uninstall`: the gate reads its settings again when a session has sent its data.
* **Switched off in NovaShield**, the rules are removed from the server as well. While it cannot be reached its page says
  that they may still be loaded, and NovaShield tries again.

### 4. "A WAF on every web server creates massive administrative overhead"

*Assessment: valid if every server is tuned by hand.*
* One **central WAF policy** (mode, paranoia level, threshold, application and rule exclusions) in
  *Active Shield → WAF policy*, rolled out to all servers in one step.
* Each server reports the fingerprint of the policy it runs; deviating servers are listed and get
  finding WAF-002.
* False positives are handled once: WAF hits are grouped by rule and path, and one click turns a
  hit into an exclusion for that path and what is below it (or everywhere) on every server. An
  exclusion for `/` counts for the start page alone.
* The shield counts a request when a rule against attacks took part, whether the WAF blocks or only detects. The method or a detail
  of the protocol alone (rules 911xxx and 920xxx: PUT, DELETE, WebDAV, unusual headers) shows in a list of its own below the hits and
  counts nothing, neither for the visitor nor in the numbers of attacks. So does plain HTML that somebody saves: the tags, comments and
  pasted pictures of an editor (941100, 941130, 941160, 941170, 941180). It counts when the entry in the log says that one of these rules
  matched something else (an entity declaration, `data:text/html`, `data:text/plain`, `data:;`, `data://`, `formaction`,
  `document.cookie`), and scripts and event handlers hit other rules as well. That goes for CRS 3; with CRS 4 such HTML counts, because
  its rules for event handlers belong to a higher paranoia level.
  Block mode refuses PUT, PATCH, DELETE, WebDAV, git and uploads of container images with 403, and such HTML too: where
  applications need them, exclude the rules the hits show for them first (911100, 920420, 920450), or name the application in the
  policy (`wordpress`, `nextcloud` ...) - a program whose POST requests are refused again and again (git, saved HTML) still counts as
  an error burst, by the 403 in the access log. Name it already while the WAF only detects: some blocks of a WordPress page look like
  commands to other rules, and saving them counts.
* The WAF reads forms, JSON and XML up to 500 KB with fewer than 1000 values, and forms with files up to 13 MB (Apache: 130
  MB) with up to 500 KB of text. In block mode larger ones and those it cannot parse are refused (413 or 422), never cut; in
  detection mode they show in the hits. On Apache some exceptions apply to detection mode: XML that does not say its length is
  not read, and from version 2.9.12 on (Ubuntu 26.04) the module itself refuses more than 13 MB of text (413) and JSON, XML or
  a form with files that ends in the middle (500). Two kinds are neither read nor refused for their size: a form with files over 13 MB on
  nginx, where a site takes it only if somebody raised its `client_max_body_size`, and other uploads over 500 KB (WebDAV, git,
  container images). A file that is sent to a WebDAV share or to Matrix is a file, also when it is JSON or XML. Apache's
  module cannot read a form in which a file has its name a second time as `filename*=` (browsers do not send that): exclude
  rule 200002 for the path if a program does. A very long text in a large form is not read by the few CRS rules that would
  need seconds for it. They read everything else of such a request, also what an application exclusion names, and all other rules read
  that text, too. JSON that begins with a byte order mark counts as unreadable (RFC 8259 forbids sending it): the WAF cannot see what an
  application that takes it would read.
* nginx: a request with many hits is refused with one short entry in the log, before the CRS rules
  run that would take long for it. The work of a rule on one text has an upper limit, as in Apache's module; older versions of
  libmodsecurity ignore it. In detection mode a form with files that has more than 500 KB of text is named in the log without the hits
  in it.
* The WAF's log belongs to root, the web server's account cannot replace it. A small service (cron
  where there is no systemd) looks at its size every two seconds: when it has more than 50 MB, its
  last 10 MB are kept once and it starts again. In a flood it can grow past that for a moment. Apache's module would write
  every hit into Apache's error log as well, which has no such limit: NovaShield switches that copy off, also for sites with a
  `LogLevel` of their own. A program that looks for ModSecurity there (fail2ban's jail `apache-modsecurity`) finds nothing any more.
* Changing the allowlist changes only the allowlist on the servers, one server first: a policy that
  waits for its roll-out stays where it is, and a detection phase goes on.
* A ModSecurity somebody configured on the server is left alone. Taking it over is a step of its own.
* Where a central reverse proxy exists, install the WAF only there - NovaShield does not require a
  WAF per server; the log-based detection and the fleet-wide shield work without it.

### 5. "Auto-updating Docker prevents detecting compromised containers - you may pull malware"

*Assessment: agreed.* NovaShield never updates the containers it monitors by itself (Portainer "pull & redeploy"
is a button an operator presses), and it does not update itself
unless the admin opts in.
* **NovaShield's own updates are opt-in and host-side**: `deploy/novashield-autoupdate.sh` (cron or systemd
  timer, outside the container - NovaShield never gets the Docker socket) follows the image CI publishes for
  the default branch after the full test suite passed. It installs only an image whose signed build attestation
  names NovaShield's release workflow on the default branch (checked with cosign, pinned by digest; for an image of
  your own it checks the repository you name), and none that is older than the running one. Every update starts with
  a backup of the data volume, readable by its owner only; an image that does not become healthy is rolled back and
  never retried; each update, each rollback and what keeps it from updating is notified and audit-logged. The
  trade-off is explicit in the README: a change that passes CI arrives without anyone reading it first. Without the
  script, deployments pin a version and update deliberately.
  NovaShield only says that there is a newer version: twice a day it reads the version number in its public repository
  (raw.githubusercontent.com, no token, nothing about the installation; `NOVASHIELD_UPDATE_CHECK=false`: never).
* **Runtime drift** (`docker diff` / Portainer changes API): new or changed binaries, libraries,
  account files, root's SSH keys, cron entries or hidden files in /tmp inside a running container are
  reported as a compromise indicator (CTR-015) with instructions to preserve evidence first.
* **Auto-updaters** (Watchtower, Ouroboros, …) are reported (CTR-016).
* **Unexpected image changes** between scans are reported (CTR-017); pinning by digest is recommended.
* Portainer "pull & redeploy" **refuses** while a container of the stack shows drift.
* NovaShield's own image is built only after the test suite passed and published with an SBOM,
  BuildKit provenance and a **signed GitHub build attestation**
  (`gh attestation verify oci://ghcr.io/crypto90/novashield:<version> --repo Crypto90/NovaShield
  --signer-workflow Crypto90/NovaShield/.github/workflows/docker.yml --source-ref refs/heads/<default branch>`).
  Only the default branch publishes; other branches and pull requests are tested and built, nothing more. A version tag
  is published once and never overwritten; the Portainer stack pins a version instead of `:latest`
  (pin the digest for full immutability).

### 6. "Health must be pushed by the device - polling every 5 minutes is far too slow to react"

*Assessment: valid.*
* Every server with the realtime stream (gate or legacy) or the push agent now sends CPU, memory,
  swap, load and disk usage **every 10 seconds**; alarms are evaluated as samples arrive. Critical
  levels alarm after 2 minutes (configurable), warnings after the sustain window (default 10). The forecast
  that a disk will be full warns once; it is over when the trend has clearly turned for a whole day.
  The connection tracking table of the kernel warns at once from 75 % on (critical: 90 %), because a wave
  of connections fills it within minutes; a full one makes the server turn new connections away.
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
* A question a device refuses or does not answer is never taken for a good answer: the checks that depend on it are
  shown as n/a, and one finding (FRB-008, MKT-012, PTN-005, AWS-007) names what could not be read. OPNsense counts as up to
  date only when it has looked for updates itself within the last 14 days. RouterOS may refuse the search for updates to a
  read-only account; NovaShield then does not know whether it is up to date, and more rights are not worth it.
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
(NovaShield's key was there, no other key is left, the account has no password and nothing else shows that a person uses it);
personal admin accounts keep their sudo rights. A key that was imported into NovaShield may be your own (the one of a cloud image,
for example): only its line that is bound to the gate goes, any other stays, and the result says so. Accounts are never deleted. For every person's account that an earlier version
has locked for the gate, the output says how to give it back. Gates installed before 0.3.2 cannot remove themselves remotely:
NovaShield removes the firewall rules and shows the command to finish on the server. The same command is shown when a server with
the gate does not answer. The result for each server is shown after deleting, also of several at once, and is kept in the audit log.

## External security review of 0.3.0 (fixed in 0.4.0)

An external review of 0.3.0 found, among others, ways from attacker-controlled log lines and
server-reported values into fleet-wide firewall data, operators redirecting stored credentials, and
gaps between documentation and code. 0.4.0 fixes them at the root:

* **Input handling** - every address from logs, servers, feeds, users or the AI is canonicalised
  (`netutil`); instant blocks on servers without the gate are data for a temporary gate copy, never a
  command line; SSH events take the address sshd wrote; collector output sections carry a random tag
  per run; SSH events and alerts come only from journal entries written by root programs or the kernel. (One exception:
  `sudo`, `su` and `passwd` log under the account that starts them, and any account can write such a line. They are read
  apart from the others, only for "failed" and "password changed" - at worst somebody on the server causes a false alert of
  medium severity.)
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
  playbooks only on the incident's server with default parameters; attacker text is sealed and what
  looks like a secret is redacted; notification channels cannot ping or disguise links; masked channel identifiers.
* **Robustness** - linear-time log patterns, bounded per-address state, parsing off the event loop,
  restore that checks every secret, egress guard against cloud metadata addresses.

## Residual risks

* **`manage` tier and legacy setups** give NovaShield root. Use them only where you need playbooks,
  and prefer short periods (raise the tier on the server, run the playbook, lower it again). In the
  `manage` tier the gate is no security boundary and its SHA-256 log is written by the server itself.
* **Playbooks that change the firewall, SSH or kernel settings** save the earlier state and undo themselves when
  NovaShield cannot sign in afterwards - and only then: whether other people or services lose access is not tested.
  Before the run the dialog names the services that will be closed, the SSH keys of each account and the accounts without one,
  as far as the last scan knows them; the job names what is closed from the server itself. A run that would switch passwords off only
  because they were off at the last scan stops when somebody has allowed them since. The dialog never proposes to
  switch passwords off or to change the root login: a key looks the same whether a person holds it, a backup, or the server
  itself (Proxmox VE makes one for root). A root login that was changed there comes back with the choice *server*: what the
  server's own configuration says counts again. NovaShield's keys do not count, nor do keys that only start one
  command (the collector of 0.6.3 marks them), nor those of root where it may not sign in. Accounts that only upload files
  with a password (SFTP) are not listed.
  An isolated server talks to NovaShield and the addresses you add; besides that only IPv6 neighbour discovery and
  address assignment (DHCP) pass.
  A person who runs that script over SSH stays connected from the address of the session, and it does not start when that
  is unknown - in `screen` or `tmux` it always is. Nothing takes the isolation back by itself then.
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
* With the AI enabled, host facts, findings, log samples and job output go to the configured AI provider.
  Passwords, tokens and keys are taken out before, as far as NovaShield recognises them: by the name in
  front (`DB_PASSWORD=`, `"client_secret":`, `Authorization:`), by their place (`scheme://user:password@host`,
  `mysql -p...`) or by the documented form of the key. A secret that looks like an ordinary word is not
  recognised. What you type into the chat yourself is sent as it is.
* **Windows** systems are still managed over OpenSSH with an administrator account; the gate is a
  POSIX design. Use a dedicated local administrator for NovaShield and restrict its key with `from=`.
* The **collector runs as root** in every tier (it must read logs and system configuration). It is
  read-only by design and installed on the server, but a bug in it would run as root.
* **Gate updates** wait for somebody who starts them in NovaShield (finding NSA-004 reports outdated gates); only push
  agents install signed ones by themselves. A server that has not pinned the release key needs the `manage` tier or an
  administrator on the server for them.
* NovaShield's own host remains critical: if an attacker controls it they see all findings, logs and
  integration secrets (encrypted with the master key, which the running process holds).

## Off-site backups, metrics, signing key

* **Off-site backups** upload the same encrypted file as a manual backup (scrypt + AES-256-GCM with the off-site
  passphrase); the vault key is included only if you choose so. Without it a restore on another machine asks for that key. If it
  exists only as `secret.key` in the data volume, it is lost together with the machine: you are told once, and the page and
  *NovaShield security* go on saying so until the key is included. Changing the target, its keys, the interval or the
  number of copies and switching the upload off need the admin's password and are notified - an attacker with a stolen
  session cannot redirect or thin out your backups. The automatic upload deletes copies older than `keep` x interval,
  but never the newest `keep` (copies made within one interval count as one). "Back up now" deletes nothing and stops
  at twice as many copies as are kept (at least 10 more); then it offers to delete the outdated ones, with the
  password. The storage key itself can still delete: versioning or object lock in the bucket protects against that. When
  outdated copies cannot be deleted, the page says so; the backup counts all the same.
* **Backup files** also hold NovaShield's own certificate, because push agents check its key: after a restore on a new machine
  they go on reporting to the same address, and your browser asks once more about the certificate. The key of the certificate
  is encrypted with the vault key. An installation that has push agents already keeps the certificate it has. Local snapshots do
  not contain it, nor do backups of earlier versions: for these keep a copy of `tls.key` and `tls.crt` from the data directory.
  Making a backup needs free space in the data directory for a copy of the database and for the backup itself.
* **A restore** is prepared next to the running database and checked (complete, every secret opens) before it counts; if that
  fails or is cut off, NovaShield goes on with the data it had. The database it replaces is kept as `pre-restore-...`.
  A defect in the restored database that keeps nobody from signing in is no reason to refuse it; the message names it.
  Users, passwords, authenticators and passkeys are those of the backup, also of accounts deleted since. Sessions and
  links in messages do not come back, and neither do API tokens that were revoked in the same installation. A message and the
  audit log (`backup.restored`) name the accounts that differ from before - check them after an incident.
* **The vault key**: an empty key file counts as no key; backups and snapshots made with an empty key can still be restored. At
  every start NovaShield tries whether the stored secrets open; if they do not (another `NOVASHIELD_SECRET_KEY` than before),
  the log and *NovaShield security* say which ones and which key is needed. To change the key: download a backup that includes
  the vault key, start with the new key and restore the backup in the browser that is still signed in (codes of an
  authenticator cannot be checked before that) - this encrypts everything with the new one. Local snapshots from before then
  need the old key.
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
* **Behind a reverse proxy** the client is the last address in `X-Forwarded-For` that is not one of
  `NOVASHIELD_TRUSTED_PROXIES`, whether the proxy appends to the client's header or adds one of its own (HAProxy).
* **Resetting an account** (new password, second factors) also stops what is just being checked with the old password: no
  session, API token, passkey or account comes out of a request that began before.
* **Single sign-on**: the provider names the role at every single sign-on. When it names none and "everyone else" has no
  access, the account is closed until it does: its sessions, API tokens and passkeys stop working. NovaShield does not
  learn of a person who is blocked at the provider and does not come back: an open session lasts up to
  `NOVASHIELD_SESSION_HOURS` (12), passkeys and API tokens end 30 days after the last single sign-on. *Reset 2FA* or
  *Delete* under *Settings → Users* ends all of it at once. An admin keeps the role and the passkeys while no other admin
  could sign in (with a password, or through the provider within 30 days). An admin with a password counts even when
  nobody knows it any more, so keep it.
  While single sign-on is switched off, its accounts can sign in only with a passkey, without the 30 days, and the
  provider is not asked any more: delete the accounts that should not get in.
* **The claim that gives the role** should be one only the provider's administrators can change (groups). An e-mail address
  counts only with `email_verified`. Without it an account keeps the role it has as long as every single sign-on names
  it. After one that names a lower role or none (the claim is missing, a typo in the lists) the old role does not come
  back by itself: that takes `email_verified` or a claim like groups.
* **Release key**: maintainers create it once (`openssl genpkey -algorithm ed25519 -out release.pem`), store it as
  the secret `NOVASHIELD_RELEASE_KEY` of the GitHub environment `release` - to be limited to the default branch, and
  that branch to be protected - and publish its fingerprint (`python -m novashield.release show` in a signed image).
  The workflow signs in a job of its own, which installs nothing and can publish nothing; only OpenSSL gets the key.
  Without the secret NovaShield's own repository publishes no image. The builds of a fork carry no signed release then;
  servers keep updating with the installer as before.
* **Checking the signature on the server**: the gate checks the Ed25519 signature with OpenSSL 3. OpenSSL 1.1.1
  (Ubuntu 20.04, Debian 11, RHEL 8, Synology DSM 7) has no command for it; there the gate checks it with python3
  (RFC 8032 verification built into the gate, no modules). A server with neither reports `updates=nocheck`, installs
  nothing, and NovaShield offers the installer instead. A push agent whose update fails reports the reason; the
  server's page and the fleet view show it, and you are notified once per reason.

## Hardening in 0.4.7

* **Supply chain**: every GitHub Action is pinned by commit SHA (on current Node 24 releases) and the base image
  by digest; Dependabot proposes updates for actions, the base image and the Python dependencies as pull requests -
  nothing is updated automatically. The Python packages, those the direct dependencies bring included, are pinned with
  hashes in `requirements.txt`, which the image and the tests install from.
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
* The log of NovaShield's WAF is always read. Of the access logs in `/var/log/nginx`, `apache2`, `httpd` and `caddy` a report has the
  40 that were written to last - when there is something new in others, it says so - and the live connection follows the 200 that were
  written to last when it started.
* 404, 400, 403 and 405 count for no limit when a program gets them for PUT, PATCH, DELETE or a method of WebDAV.
* The limits for five minutes (floods, 404, 400/403/405, rejected logins) go by the time in the log line, also when the
  lines of hours arrive at once after an outage. Requests whose time NovaShield cannot read count in the live stream
  only, by the time they arrive, not at the probe.

## Web rules, reverse proxies and website traps (0.6.3)

* **Visitor check** (playbook `visitor_check`, off until you run it). A table of its own (`inet novashield_visitors`) hands connections
  to port 443 of unknown addresses to a program on `127.0.0.1:8444` (TPROXY, without connection tracking). It runs as a user without
  rights but two: changing the firewall and reading the certificates of the checked sites. It answers for those sites itself and passes every
  other connection on, still encrypted, with the visitor's address. Apache is told that address (PROXY protocol) and believes it only from
  `127.78.0.0/16`, which nobody outside can use; every visitor has an address of his own there, so that a limit of connections per address
  in the server's firewall counts visitors one by one. nginx gets the connection from the visitor's address itself, at `127.78.83.2` or `::1`; a
  routing rule (number 7883) keeps its answers on this machine. nginx has to listen on all addresses for that (`listen 443 ssl;`) or on
  `127.78.83.2:443` as well. With HTTP/3, addresses that are not known yet are sent to TCP. A checked site is not handed out over a
  connection that was opened for another name (421: a browser then opens a new one).
  The task keeps out programs without a real browser and makes the others expensive; it does not prove that somebody is a person. Stored
  are the addresses that passed (in the firewall, for a day by default) and which addresses used the same cookie (in memory, for a day;
  40 at most, so that a cookie cannot be handed around). The cookie `ns_visitor` holds a random number, its end and a signature.
  In a wave of more connections than the server can answer (300 in a second), those come first that come back after they were turned
  away, the more often the sooner: browsers do, by themselves or when the page is loaded again. A scraper that hides may look exactly
  like a browser until then, but it uses an address once or a few times. An address that comes all the time and never solves the task
  comes last. When the program stops, the web server gets every connection itself:
  `systemctl stop novashield-visitors` switches the check off at once.
* **Whose address counts.** Web protection, the scraper rule and the WAF look at the visitor's address as the web server
  knows it. Behind a reverse proxy, tunnel or CDN it has to be told (`set_real_ip_from` and `real_ip_header` in nginx,
  `mod_remoteip` in Apache). Until then a request that carries `X-Forwarded-For` is never taken for an allowlisted one,
  because the address is the proxy's. nginx sets no limit per address for private networks, Cloudflare and allowlisted
  addresses: many visitors can stand behind one of them. Visitors behind any other proxy or CDN share one limit until the web
  server knows it: from outside it looks like a single client that asks for a lot. The output of the job names the addresses in the
  access log that can be a proxy (most of the requests, or a tenth of them with three or more browsers; NovaShield's own monitors and
  scans do not count). A proxy has to send
  `X-Forwarded-For`; one that does not looks like an ordinary client from its address. The WAF takes the address for the
  visitor's if it is the last one in `X-Forwarded-For` or there is none: on nginx behind two proxies in a row it filters allowlisted
  visitors like everybody else.
* **What is refused.** The rules for paths and patterns are made for attacks, not for words: searches, page titles, WebDAV
  shares, CalDAV and the web view and editor of Git servers pass, whatever a file there is called - judged by the path the web
  server looks up, not by the way it was written. The rules are a filter in front of applications, not a replacement for the WAF or
  for keeping secrets out of the web directory. The log detection uses the same patterns (`novashield/webpatterns.py`).
* **Headers.** NovaShield adds its response headers next to those of a site and only where the answer has none of that
  name; one that the server's own configuration sets for all sites is left to it. Move all `add_header` lines of a server
  block elsewhere, and the include of `headers-novashield-protect.conf` in it has to go as well - running the playbook again
  does that.
* **Website traps** open nothing: on Apache the paths are allowed for the fake files only. Before and after a change the
  playbook asks every site for every path; if one that was refused or had a fake file answers with anything else than the
  fake file, the traps are taken out again and the failed job names it. Real files found that way are reported once as an alarm.
  An include somebody added by hand stays until the playbook runs with `action=remove`.
* **After an update of NovaShield** the web rules and traps an earlier version wrote are written again by NovaShield itself,
  with the same parameters. *Jobs* shows it: one job per server every five minutes, so that a firewall that limits new SSH
  connections lets them in. These jobs send no messages. One that could not connect is started again soon; if one still fails a
  day later, one message names all servers, playbooks and reasons, and NovaShield leaves it at that. The scripts replace only
  what they find: what somebody took out by hand stays out, also an include that was removed from a single server block of nginx
  or commented out. The scan reports which of these files lie on a server and of which version (with the collector of 0.6.3), so a
  server that went back to an older state gets the present files again. Where nginx does not run, they apply at its next start.
  Where NovaShield may not run playbooks, one message asks for the website traps on Apache.
* **The WAF** gets the base rules of the new version in the same way where it follows the central policy, nobody edited its
  file and it only detects - it goes on doing so. A WAF that blocks keeps its rules, because new ones can refuse more (those since 0.6.3
  do, see the limits above). So does one with rules of 0.6.2 or before and an exclusion for `/`, which counted for every path then. Only the
  folder of its log is put right there and the log gets its size limit (on Apache the hits also stay out of the error log);
  one message says that the rules wait for *Roll out*, and why. On Apache in detection mode nothing over 128 KB and nothing
  without a length is read until then, because newer versions of its module would refuse it. On Apache in block mode the rules of 0.6.2
  handed on only the first 128 KB of a request and no upload over 13 MB. These limits change at once: until the roll-out
  anything larger than 128 KB reaches the application whole, without being read, except for forms with files, which are read
  up to 130 MB. What the module cannot hand on whole is refused (413): more than 128 KB of text in a form with files, or in a
  request that does not say its length.
* **Fake files on a server** lie only where no program looks by itself, and never in a directory that existed before.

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
* **Notifications:** of the messages a channel gets in an hour one server can cause at most a quarter, and of its critical
  alerts five go out one by one. The rest follows as one message - within minutes when something in it is high or critical -
  that names the most severe first and says what is over by now; its title is about something that still goes on, if there is
  any. A less severe message never keeps a more severe one back. What waits is kept in memory: it goes out when NovaShield is
  stopped, but is lost in a crash (servers, findings and events are stored, of course).
* **Accepted risks** cover what a check found when it was accepted - these processes, ports, files or containers, at this
  severity - and not what it finds later. A failed service or container accepted this way is no alarm either. (Of a container
  with more than six changed files a report names any six: it is accepted as a whole.) Risks accepted before 0.6.3 cover what
  the first scan after the update finds (of a website: the first one it answers), unless it is more severe than it was when it
  was accepted or this server had never had such a finding. What comes later is told once, also when that scan found nothing
  (a job that fails now and then), and can be accepted by name then. New critical vulnerabilities with a fix are told whatever
  is accepted.
* A push agent sends up to 8 MB of lines at once and keeps up to 4 MB while NovaShield does not answer, also when the agent is
  started again. Of more lines the oldest web requests are left out first: logins, account changes and opened traps have half of
  that room for themselves.
* **SSH honeypot sessions:** at most the newest 5,000 with a login and 20,000 without one are kept, also when *Keep history
  (days)* reaches further back. The honeypot page, the page of an address and the number in the weekly report go by what is
  kept; scores, blocks and attack events do not depend on it.
* **When the live log connection starts** - after a start of NovaShield, or when a connection was lost - its lines wait until
  NovaShield has read a report about what was logged before (usually some seconds, at most a minute). Then they are read, except
  for what that report has counted already. When that report fails or takes longer, the lines are read all the same, and the next
  report that gets through is still read from where the log was read last - without the lines the live connection has delivered.
  Changes of accounts and kernel messages come with the live connection only: what happens while there is none is not in a report.

## When a check says "unknown"

A question the server could not answer is shown as "unknown" (n/a). It counts neither as passed nor as failed and sends no message.
A system of which nothing could be checked - a device whose scan from outside ended with an error - has no score and no grade.

* **Pending updates:** when the package lists could not be refreshed or read - a repository does not answer, none is enabled, a
  subscription has ended - nothing is said about missing updates, unless the lists from the last time show some.
* **Containers:** when Docker or Podman does not answer or ends with an error, "nothing found" says nothing. What was found stays, and
  the containers that could be read go on raising alarms.
* **Known vulnerabilities:** a scan asks OSV.dev for up to 1,500 records it does not have yet, the newest of every package first. As long
  as some are missing the finding says how many, and the next scans go on with them. Of a package that is installed in several versions
  (kernels) the newest counts.
* **Reboot required:** when something was installed since the server started - a kernel, or what the distribution or its package manager
  names. A second kind of kernel, or one the boot loader is set to pass over, asks for no reboot: the finding only says that it is there.
  The gate has to be updated for that; the collector of an older one compares the names of the kernels.
* **Automatic reboot:** when the server has started again and still says that a reboot is required, NovaShield tells it once and does not
  restart it for that any more, until a scan has found none pending.
* **Firewall:** IPv4 and IPv6 have rules of their own. With "deny" for IPv4 only, a server with a public IPv6 address gets a finding.
  A chain of your own nftables rules for IPv6 with the policy "accept" may still end with a rule that drops everything: NovaShield does
  not see that and says nothing about IPv6 then.

## Changes on a server

* **What is compared from scan to scan:** SSH keys, login accounts, open ports, SUID programs, the settings of accounts, sudo
  and SSH, core programs, containers, and these files that start programs: cron (`/etc/cron.*`, crontabs, jobs of `at`),
  services (their content, drop-ins, generators, those of accounts), init scripts, login scripts (`profile.d`, `.bashrc` and
  the like of every account that can sign in, `.ssh/rc`), PAM, udev rules, hooks of apt, kernel modules, library paths and
  `update-motd.d`.
* **Packages:** of what starts programs a server lists only files that no package vouches for: own ones, and files of a package
  with another content. It compares checksums with the database of dpkg, rpm or apk. An update is no news. A new package is
  told once when it brings a service that starts by itself, a SUID program or an account.
  Where there is no such database (Synology DSM) all of these files in `/etc` are in the list, and an update of the system may
  show up as one message.
* **Open ports:** a port is new when none of the programs that hold it now held it at the last scan. A mail server's `smtpd` that
  comes and goes next to its `master` is no news, another program on the port is.
* A **replaced core program** (`sudo`, `ssh`, `ps`, `sh` ...) is explained by an update only when its package was verified and
  has another version than at the last scan. A program without a package is never explained - also when a link leads to it now,
  or when it comes first in the `PATH`. Without the database of dpkg, rpm or apk (Synology DSM, Arch Linux)
  NovaShield cannot say it: the finding then names an update of the system as the usual cause.
* **What is known:** the first scan that could read the list of files that start programs completely takes everything in it as
  known. The check CHG-004 says so in that scan and names the files. Until then it says that these files are not compared, and
  compares crontabs, `/etc/cron.d` and the names of services.
* **A change is told once.** It stays in its finding, and in the weekly report, until somebody confirms it (*Confirm: this was
  me*, at least the role operator, in the audit log) or it is gone again. The finding names all of what is confirmed (it
  stores up to 500 names). The score counts it only in the scan that found it. "Accept risk" is something else: whatever is
  named there may change again without a message.
* NovaShield knows its own things: the key of its honeypot sensors by its fingerprint and account, the ports of a sensor as long
  as sshd holds them, its services by their content, and what its SSH playbooks wrote by the checksums before and after in the
  output of the job. Whatever somebody changes afterwards is reported. The ports of a sensor are not named as dangerous services
  either; the findings say that they are NovaShield's decoys.
* **Limits:** other places than these are not read, for example the scripts for network interfaces, logrotate or new kernels.
  The programs that such files start are not compared (a script of your own behind a cron job, a program in `/opt`), nor are the
  times in the timers of snaps: snapd draws them anew at every start. Who is root on the server can also change the package
  database or the collector, see "What a server reports about itself".

## What "online" means

* **Servers:** a server that answers but sends no complete health report for an hour (four probe intervals, if that is longer), or that
  has had no complete scan for three scan intervals, is told once. Missing health reports are an active alarm until they arrive again,
  and no health status is shown meanwhile. A report of a push agent that ends in the middle is not evaluated: findings, alarms and the
  comparison with the last scan stay as they are. Shorter intervals in the settings count from the moment they are saved, and the time
  in which NovaShield did not run, was paused or could not write to its own database does not count. A server NovaShield cannot log in
  to is reported as unreachable after a second attempt, about half a minute after the first one, and not while its live stream delivers.
* **Windows servers, routers and other devices:** between two full scans NovaShield only opens a TCP connection to a port that it knows
  to be open, at the interval of the probes. It sends nothing and does not sign in. After two attempts without an answer (half a minute
  apart) the system is reported as unreachable. A service behind the port that no longer works, a full disk, failed Windows logons or a
  login over SSH to a Windows server are noticed at the next full scan. Windows' security log has no address for logons over SSH; these
  come from the log of OpenSSH (`OpenSSH/Operational`), of which only entries of the system account count, because every account of
  the server may write there. A system whose last scan failed - a password that is no longer right - is scanned as soon as it answers
  again after an outage, and counts as online when that scan gets through. AWS accounts are only looked at by the scans.
* **NovaShield itself:** background work reports whether it gets done, and once a minute NovaShield writes to its database. When that
  has not worked for ten minutes (an hour for less important parts), the dashboard and one message say so. `/healthz` answers 503 after
  15 minutes in which the scheduler could not go through the systems or nothing could be written; it says no more, because it needs no sign-in. Docker shows
  such a container as unhealthy, it does not restart it. If the machine or the container stops, nothing is left that could send a
  message: watch `/healthz` from another machine if that matters. When NovaShield is told to stop, open requests get three seconds and
  messages that wait up to five to go out: Docker ends the process after ten.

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
  account are not reported as logins from a new address when they come from its own addresses (IPv6: the same /64). One with
  NovaShield's own key (sshd logs its fingerprint) from any other address waits for further reports of that server: either they name
  this address as NovaShield's new one, or - after 15 minutes, and more than one probe - one message of high severity says that the key
  was used from somewhere else. When that server sends no more reports, the message comes after an hour, unless two others have named
  the address by then. The address does not count as known until then. Password logins and servers with the push agent have no such
  key: a login from a new address is reported at once.
* **Managed systems** are never blocked at the address they were added with. A server added by DNS name is protected where
  NovaShield logged in to it with the verified host key. What else its name stands for, and for a push agent everything the
  DNS says, is only **not blocked automatically** (up to 4 addresses; by hand only an admin can do it): it lifts no block, takes
  nothing out of a feed, and the Active Shield page asks an admin when it would matter - many servers update their name themselves.
* Trade-off: other devices in NovaShield's own IPv6 /64 (in a home network: all of them) are never blocked either,
  as private IPv4 ranges are not.
* **Others behind NovaShield's address** (the same router, a VPN exit): it is never blocked, but what happens there is not
  hidden. The attack events are listed without points, and when somebody logs in with a password after five or more failed
  attempts from there, NovaShield reports it like from anywhere else. NovaShield's own logins (its account, the way it logs in)
  and its own refused ones do not count. Where it logs in with a password, refused passwords for its account are listed as a kind of
  their own: nobody can tell there whether it was NovaShield or its neighbour.
* **A block by hand**, with a button in a message or by the AI covers the network an IPv6 attacker is counted in, or the address
  alone when something that is never blocked lies in that network. One that lasts longer already stays as it is. *Unblock*
  lifts the block of the address and those of its IPv6 networks; blocklists and blocked countries stay.
* **A protected address inside a blocked network** (an admin's sign-in in a blocked country, for example) takes only itself out
  of it: the network is split around it. The exception is NovaShield's own address, as long as it is not known to be fixed (see the
  next point): its next one may be any other address of the same network, so that network is not blocked at all. The list of feeds
  names such a network and says how many networks were split.
* **Binding NovaShield's key to an address** (`from=`) is suggested only for an address that is known to be fixed: one in a LAN
  or VPN, or one whose reverse DNS name says `static`, as long as the servers saw NovaShield nowhere else. An IPv6 address is
  replaced by its /64. What nobody can tell - no name, no answer, any other name - counts as not fixed: the field stays
  empty (the key would lock NovaShield out after the next change), and the dialog says why. The same goes for permanent rules
  of playbooks: SSH is restricted to given sources only if they contain an address that may change, the honeypot sensor's key
  is then not bound to it, and isolating a server says what happens after a change.
* **ufw and a new address:** the firewall playbook limits new connections to SSH (6 of one address within 30 seconds) and lets
  NovaShield's address past that limit. When a server sees NovaShield at another address, NovaShield moves this one rule along and writes
  it to the audit log (`firewall.address`) - where that playbook has run, NovaShield may run playbooks (`manage` or full sudo) and
  everybody else may use SSH there as well. Where SSH is restricted to given networks nothing is changed: the address NovaShield came
  from is let in already, and it may be back at the old one.

## Recommended deployment

1. NovaShield in the LAN or behind a VPN; set *admin networks*; never forward its port. Behind a
   reverse proxy set `NOVASHIELD_TRUSTED_PROXIES`. Push agents on internet servers reach NovaShield
   through a VPN (e.g. WireGuard) or through a reverse proxy that exposes only `/api/agent/v1/` over
   HTTPS - not the whole UI.
2. Master key in `NOVASHIELD_SECRET_KEY` (or a Docker secret), not on the data volume; encrypted
   backups.
3. TOTP for every user with a password, also next to a passkey (the password still opens the account); personal
   accounts, no shared admin.
4. Servers: push agent where NovaShield needs no access; otherwise the gate with `monitor` or
   `protect` and `from=`; `manage` only where playbooks are used.
5. Read-only accounts for routers, firewalls, Portainer and AWS.
6. Start the Active Shield in observe mode on new servers; switch to enforce when the counters look
   right.
7. Pin NovaShield's image version and update deliberately after reading the release notes.

## Reporting a vulnerability

Please report security problems privately to the maintainers (GitHub: Security tab → *Report a
vulnerability*) instead of opening a public issue.
