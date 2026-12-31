# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Security and health checks. Each check turns collected facts into findings."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import date
from typing import Any, Callable, Collection

from .eol import eol_date
from .parse import bare

CATEGORIES: dict[str, str] = {
    "ssh": "SSH access",
    "network": "Network & firewall",
    "protection": "Attack protection",
    "updates": "Patching & updates",
    "vulns": "Known vulnerabilities (CVE)",
    "accounts": "Accounts & privileges",
    "kernel": "Kernel",
    "hardening": "System hardening",
    "logging": "Logging & time",
    "filesystem": "Filesystem",
    "containers": "Containers",
    "integrity": "Compromise indicators",
    "exposure": "External exposure",
    "access": "NovaShield's own access",
    "health": "Health & stability",
}
SECURITY_CATEGORIES = [c for c in CATEGORIES if c != "health"]


@dataclass
class Result:
    check_id: str
    category: str
    title: str
    severity: str  # critical | high | medium | low | info
    status: str  # pass | fail | warn | info | na
    detail: str = ""
    evidence: str = ""
    remediation: str = ""
    playbook: str | None = None
    # What it found, when that can be several things (processes, files, ports, containers ...): names that stay the same from scan
    # to scan, without dates, sizes and numbers. A new one is news and not covered by an accepted risk (findings.py).
    items: list[str] | None = None

    def dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Context:
    kind: str
    facts: dict[str, Any]
    settings: dict[str, Any] = field(default_factory=dict)
    threat_stats: dict[str, Any] = field(default_factory=dict)
    vulns: list[dict[str, Any]] = field(default_factory=list)
    vulns_unread: int = 0  # records about installed packages that could not be read yet
    osv_status: str = "disabled"
    external: dict[str, Any] | None = None
    shield_enabled: bool = False
    connect_user: str = "root"
    sensor_key: str = ""  # fingerprint of the key NovaShield's honeypot sensors sign in with
    sensor_ports: set[int] = field(default_factory=set)  # where the server's sshd listens for them, as NovaShield set it up
    previous: dict[str, Any] | None = None  # facts of the previous successful scan (drift detection)
    today: date = field(default_factory=date.today)

    @property
    def in_container(self) -> bool:
        m = self.facts.get("meta", {})
        return bool(m.get("container")) or m.get("virt") in ("docker", "lxc", "podman", "container-other", "wsl")


Check = Callable[[Context], list[Result]]
_REGISTRY: list[tuple[tuple[str, ...], Check]] = []  # (kinds, fn); "any" matches every system type


def check(kind: str | tuple[str, ...] = "linux"):
    kinds = (kind,) if isinstance(kind, str) else tuple(kind)

    def deco(fn: Check) -> Check:
        _REGISTRY.append((kinds, fn))
        return fn

    return deco


def run_checks(ctx: Context) -> list[Result]:
    from . import checks_integrations  # noqa: F401  (registers checks for API-based system types)

    results: list[Result] = []
    for kinds, fn in _REGISTRY:
        if "any" not in kinds and ctx.kind not in kinds:
            continue
        if ctx.kind == "linux" and "linux" in kinds and "sshd" not in ctx.facts and fn.__name__ not in _HEALTH_FNS:
            continue
        try:
            results.extend(fn(ctx))
        except Exception as exc:  # a broken check must never break the scan
            results.append(Result(f"ERR-{fn.__name__}"[:32], "integrity", f"Check error: {fn.__name__}", "info", "na",
                                  detail=f"{type(exc).__name__}: {exc}"))
    return results


def _pass(cid, cat, title, sev, detail="", **kw) -> Result:
    return Result(cid, cat, title, sev, "pass", detail, **kw)


def unread(out: list[Result], errors: dict[str, str], needs: dict[str, tuple[str, ...]]) -> list[Result]:
    """``errors``: what could not be read, and why; ``needs``: the checks that take their result from it. What was found counts, but
    without an answer nothing is known to be fine: a pass becomes n/a, a mere number as well."""
    why = {cid: errors[what] for what, cids in needs.items() if errors.get(what) for cid in cids}
    for r in out:
        if r.status in ("pass", "info") and r.check_id in why:
            r.status, r.detail, r.evidence, r.remediation = "na", f"Could not be read: {why[r.check_id]}", "", ""
    return out


def _all(names: list[str], sep: str = "; ") -> str:
    """The evidence of a change names all of it: somebody is asked to confirm it. (More than 500 are not stored: findings.MAX_ITEMS.)"""
    return sep.join(names[:500]) + (f" and {len(names) - 500} more" if len(names) > 500 else "")


def _holders(l: dict[str, Any]) -> list[str]:
    """The programs that hold an open port, the one that has it longest first."""
    return l.get("processes") or [l.get("process") or ""]


def _port(l: dict[str, Any], program: str) -> str:
    return f"{l['proto']}/{l['port']}" + (f" ({program})" if program else "")


def _decoys(ctx: Context) -> set[int]:
    """The TCP ports where sshd listens for NovaShield's honeypot sensor. One that another program holds, or sshd by its own settings, is none."""
    if not ctx.sensor_ports:
        return set()
    others = {l["port"] for l in ctx.facts.get("listening", []) if l["proto"] == "tcp" and l.get("exposed")
              and not all(p.startswith("sshd") for p in _holders(l) if p)}
    return ctx.sensor_ports - others - {int(p) for p in _sshd(ctx)[0].get("port", [])}


def _with_decoys(evidence: str, decoys: Collection[int]) -> str:
    """The evidence of a check that left out these ports."""
    note = "NovaShield's own decoys (honeypot sensor): " + ", ".join(f"{p}/tcp" for p in sorted(decoys)) if decoys else ""
    return ". ".join(filter(None, (evidence, note)))


# =========================================================================== NovaShield's own access (the gate)


@check()
def novashield_access(ctx: Context) -> list[Result]:
    a = ctx.facts.get("access")
    if not a:
        return []
    from .. import gate

    whose = []
    if a.get("account"):
        u = a.get("user") or ctx.connect_user
        whose.append(Result("NSA-010", "access", "NovaShield's account on the server may be somebody's", "medium", "warn",
                            f"{u}: {a['account']}. An earlier NovaShield version may have changed it: password locked, shell set to /bin/sh - and on "
                            "the gate its home given to root and its sudo rights limited to the gate.",
                            evidence=f"account {u}",
                            remediation=f"If a person uses {u}, as root on the server: passwd -u {u}; usermod -s /bin/bash {u}; chown {u}: ~{u} ~{u}/.ssh "
                                        f"~{u}/.ssh/authorized_keys; chmod 700 ~{u}/.ssh - and look at its sudo rule (/etc/sudoers.d/{u}). Then give "
                                        "NovaShield an account of its own: edit the system here, enter another SSH user and run the setup command shown "
                                        "there as root. If only NovaShield uses the account, accept this finding."))
    if a.get("mode") not in ("gate", "agent"):
        root = ctx.connect_user == "root"
        return whose + [Result("NSA-001", "access", "NovaShield has unrestricted root access", "medium", "fail",
                       ("NovaShield logs in as root" if root else f"NovaShield's key ({ctx.connect_user}) may run any command with sudo")
                       + ". Anyone who takes over NovaShield (or its database together with the master key) would own this "
                       "server too, and nothing on the server limits what NovaShield runs.",
                       evidence="legacy access" + (" - gate files present but the key is not bound to them" if a.get("gate_installed") else ""),
                       remediation="Switch this server to the NovaShield gate (host page -> Access -> Restrict access): the key can "
                                   "then only start the gate, sudo only allows the gate, and the server decides the tier "
                                   "(monitor / protect / manage). NovaShield can lower its access but never raise it.")]
    tier, out = a.get("tier", "monitor"), whose
    if a.get("mode") == "agent":
        out.append(_pass("NSA-001", "access", "NovaShield has no access to this server (push agent)", "medium",
                         f"The server reports to NovaShield and pulls the blocklist as data; NovaShield never logs in. "
                         f"Tier '{tier}' applies to what the agent accepts.", evidence=f"gate {a.get('version', '?')}"))
    elif a.get("sudo_full"):
        out.append(Result("NSA-001", "access", "NovaShield's gate account still has full sudo", "high", "fail",
                          f"The key can only start the gate, but another sudo rule gives the account {a.get('user', '?')} full "
                          "root. The tier on the server limits nothing while that rule exists.",
                          evidence="sudo -l of the gate account lists (ALL) ALL",
                          remediation=f"On the server: sudo -l -U {a.get('user', '<account>')} shows the rule - remove it (or take the "
                                      "account out of the sudo/wheel group). The account needs nothing but the gate rule."))
    else:
        out.append(_pass("NSA-001", "access", "NovaShield access is restricted by the gate", "medium",
                         f"Tier '{tier}': {gate.TIER_TEXT.get(tier, '')}", evidence=f"gate {a.get('version', '?')}, account {a.get('user', '?')}"))
    if a.get("mode") == "agent":
        pass
    elif not a.get("from"):
        out.append(Result("NSA-002", "access", "NovaShield's key is accepted from any address", "low", "warn",
                          "A stolen NovaShield key would work from anywhere. Binding it to NovaShield's address (from=) "
                          "makes it useless elsewhere.",
                          remediation='If NovaShield has a fixed address: add from="<that address>" to the options of its key line in the '
                                      "account's authorized_keys file on the server, as root. With an address that changes, accept this finding."))
    else:
        out.append(_pass("NSA-002", "access", "NovaShield's key only works from NovaShield's address", "low", evidence=f"from={a['from']}"))
    state = a.get("state")
    if state == "modified":
        out.append(Result("NSA-003", "access", "NovaShield gate was modified on the server", "critical", "fail",
                          "The installed gate files differ from the files of this NovaShield version although the version "
                          "number matches. Someone with root on the server changed them.",
                          remediation="Find out who changed /usr/local/lib/novashield, then reinstall the gate."))
    elif state == "broken":
        out.append(Result("NSA-003", "access", "Gate cannot reach root (sudo rule missing)", "high", "fail",
                          "The account may not run the gate with sudo, so NovaShield only sees what an unprivileged user sees.",
                          remediation="Run the gate installer again on the server."))
    elif state in ("current", "outdated"):
        out.append(_pass("NSA-003", "access", "NovaShield gate on the server", "critical", "The gate reaches root through its sudo rule" +
                         (" and its files are those of this NovaShield version." if state == "current" else ".")))
    if state == "outdated":
        out.append(Result("NSA-004", "access", "Gate update available", "low", "warn",
                          f"The server runs gate {a.get('version')}, NovaShield ships {gate.version()}. New checks may need "
                          "the newer collector.",
                          remediation="Host page -> Access -> Update gate: one click at any tier when the server has pinned "
                                      "NovaShield's release key (push agents install it themselves within an hour); "
                                      "without the key one click needs the 'manage' tier, otherwise the page shows the "
                                      "update command for the server's admin."))
    from .. import release as release_mod

    rel = release_mod.load()
    if rel and a.get("mode") in ("gate", "agent") and a.get("updates") != "" and not a.get("release"):
        out.append(Result("NSA-007", "access", "Gate updates are not signature-checked on this server", "low", "warn",
                          "This server has not pinned NovaShield's release key yet, so a gate update relies on the installer "
                          "NovaShield serves. With the key pinned, the server installs only releases signed by the NovaShield "
                          "maintainers - even a compromised NovaShield could not slip in code of its own.",
                          remediation="Update the gate once with the installer (Host page -> Access -> Update gate, or the "
                                      "command shown there as root). The installer pins the release key; later updates are "
                                      "checked by the server."))
    elif rel and a.get("release") and a.get("release") != rel["key_id"]:
        out.append(Result("NSA-007", "access", "Server pins a different release key", "medium", "warn",
                          f"The server pins release key {a.get('release')}, this NovaShield ships releases signed with "
                          f"{rel['key_id']}. Signed updates are refused until this is resolved.",
                          remediation="If the release key was changed on purpose, replace /etc/novashield/release.pub on the "
                                      "server (as root) with the new public key; otherwise find out where the other key came from."))
    elif a.get("release") and a.get("updates") == "off":
        out.append(Result("NSA-007", "access", "Signed gate updates are switched off on this server", "info", "info",
                          "The server's admin switched signed updates off (novashield-gate set-updates off). Gate updates "
                          "need the installer as root."))
    if ctx.shield_enabled and gate.stale_ruleset(a):
        sg = a.get("shield_gate")
        out.append(Result("NSA-006", "access", "Active Shield rules come from an older gate", "medium", "warn",
                          ("The firewall rules loaded on this server were rendered by an older gate" +
                           (f" ({sg})" if sg != "old" else "") + f" than the one installed now ({a.get('version', '?')}). "
                           "Improvements of the new gate (e.g. answers to the server's own connections always pass) are not "
                           "active until the rules are rebuilt."),
                          evidence=f"loaded rules: gate {sg}, installed gate: {a.get('version', '?')}",
                          remediation="NovaShield rebuilds the rules at the next sync when the tier allows the Active Shield "
                                      "('protect' or 'manage'). Otherwise: Active Shield -> Sync all systems."))
    notes = gate.port_guard_notes(ctx.settings.get("_port_guard"), a) if ctx.shield_enabled else []
    if notes:
        out.append(Result("NSA-008", "access", "Port Guard rules are not applied as written", "low", "warn",
                          "Some Port Guard rules of this server were left out or raised to its lowest allowed limit.",
                          evidence="; ".join(notes[:8]),
                          remediation="Change the rules under Network -> Port Guard. A gate that does not know port ranges: update it "
                                      "(Access -> Update gate). The lowest limits are set on the server as root: novashield-gate "
                                      "set-pg-min <new TCP connections/s> <open TCP connections> <UDP packets/s>."))
    if tier == "manage" and a.get("mode") == "gate":
        out.append(Result("NSA-005", "access", "NovaShield may run scripts as root here (manage tier)", "info", "info",
                          "Needed for playbooks. Every script is logged with its SHA-256 in the server's syslog "
                          "(tag novashield-gate). Lower the tier when you do not use playbooks on this server."))
    return out


@check()
def scan_notes(ctx: Context) -> list[Result]:
    """What this scan could not read completely - it stays on the server's page until the next scan."""
    notes = ctx.facts.get("notes") or []
    return [Result("NSA-009", "access", "Parts of this scan are missing", "low", "warn",
                   "Something on the server did not answer in time or was longer than one report holds. The checks saw only the rest.",
                   evidence="; ".join(notes),
                   remediation="Look at the files, services and network mounts named here. The next scan reads them again.")] if notes else []


# =========================================================================== SSH


def _sshd(ctx: Context) -> tuple[dict[str, Any], str]:
    s = ctx.facts.get("sshd", {})
    return s.get("config", {}), s.get("mode", "file")


@check()
def ssh_root_login(ctx: Context) -> list[Result]:
    cfg, _ = _sshd(ctx)
    val = cfg.get("permitrootlogin", "prohibit-password").lower()
    title = "Root login over SSH"
    if val == "yes":
        return [Result("SSH-001", "ssh", title, "high", "fail",
                       "Root may log in with a password. Attackers target the root account first.",
                       evidence=f"PermitRootLogin {val}",
                       remediation="Set 'PermitRootLogin prohibit-password' (keys only) or 'no' and use a sudo user.",
                       playbook="ssh_hardening")]
    return [_pass("SSH-001", "ssh", title, "high", f"PermitRootLogin {val}")]


@check()
def ssh_password_auth(ctx: Context) -> list[Result]:
    cfg, _ = _sshd(ctx)
    pw = cfg.get("passwordauthentication", "yes").lower() == "yes"
    kbd = cfg.get("kbdinteractiveauthentication", cfg.get("challengeresponseauthentication", "no")).lower() == "yes"
    pam = cfg.get("usepam", "no").lower() == "yes"
    title = "SSH password authentication"
    if pw or (kbd and pam):
        attempts = ctx.threat_stats.get("ssh_failures_24h", 0)
        sev = "critical" if attempts >= 200 else "high"
        detail = "Passwords can be brute-forced. Use SSH keys only."
        if attempts:
            detail += f" {attempts} failed SSH logins were seen in the last 24h - this server is actively attacked."
        return [Result("SSH-002", "ssh", title, sev, "fail", detail,
                       evidence=f"PasswordAuthentication {'yes' if pw else 'no'}, KbdInteractiveAuthentication {'yes' if kbd else 'no'}, UsePAM {'yes' if pam else 'no'}",
                       remediation="Install SSH keys for all users, then set 'PasswordAuthentication no' and 'KbdInteractiveAuthentication no'.",
                       playbook="ssh_hardening")]
    return [_pass("SSH-002", "ssh", title, "high", "Only key-based authentication is accepted.")]


@check()
def ssh_empty_passwords(ctx: Context) -> list[Result]:
    cfg, _ = _sshd(ctx)
    if cfg.get("permitemptypasswords", "no").lower() == "yes":
        return [Result("SSH-003", "ssh", "SSH permits empty passwords", "critical", "fail",
                       "Accounts without password can log in over SSH.", evidence="PermitEmptyPasswords yes",
                       remediation="Set 'PermitEmptyPasswords no'.", playbook="ssh_hardening")]
    return [_pass("SSH-003", "ssh", "SSH permits empty passwords", "critical")]


@check()
def ssh_misc(ctx: Context) -> list[Result]:
    cfg, _ = _sshd(ctx)
    out = []
    tries = int(re.sub(r"\D", "", cfg.get("maxauthtries", "6")) or 6)
    out.append(Result("SSH-004", "ssh", "SSH MaxAuthTries", "low", "fail" if tries > 4 else "pass",
                      "Limits password/key guesses per connection." if tries > 4 else f"MaxAuthTries {tries}",
                      evidence=f"MaxAuthTries {tries}", remediation="Set 'MaxAuthTries 3'.",
                      playbook="ssh_hardening" if tries > 4 else None))
    x11 = cfg.get("x11forwarding", "no").lower() == "yes"
    out.append(Result("SSH-005", "ssh", "SSH X11 forwarding", "low", "fail" if x11 else "pass",
                      "X11 forwarding widens the attack surface and is rarely needed on servers." if x11 else "",
                      evidence=f"X11Forwarding {'yes' if x11 else 'no'}", remediation="Set 'X11Forwarding no'.",
                      playbook="ssh_hardening" if x11 else None))
    grace = cfg.get("logingracetime", "120")
    try:
        g = int(re.sub(r"[^0-9]", "", grace) or 120) * (60 if grace.endswith("m") else 1)
    except ValueError:
        g = 120
    out.append(Result("SSH-006", "ssh", "SSH LoginGraceTime", "low", "fail" if g > 60 or g == 0 else "pass",
                      "Long grace times let attackers hold many unauthenticated connections (connection exhaustion)."
                      if g > 60 or g == 0 else "", evidence=f"LoginGraceTime {g}s",
                      remediation="Set 'LoginGraceTime 30'.", playbook="ssh_hardening" if g > 60 or g == 0 else None))
    return out


WEAK_SSH = {
    "ciphers": ["3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "arcfour", "arcfour128", "arcfour256",
                "blowfish-cbc", "cast128-cbc", "rijndael-cbc@lysator.liu.se"],
    "macs": ["hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96", "umac-64@openssh.com",
             "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com", "hmac-sha1-etm@openssh.com",
             "hmac-sha1-96-etm@openssh.com", "umac-64-etm@openssh.com"],
    "kexalgorithms": ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
                      "diffie-hellman-group-exchange-sha1", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
                      "ecdh-sha2-nistp521"],
}


@check()
def ssh_crypto(ctx: Context) -> list[Result]:
    cfg, mode = _sshd(ctx)
    title = "SSH cryptographic algorithms"
    if mode != "effective":
        return [Result("SSH-007", "ssh", title, "medium", "na", "Needs root to read the effective sshd configuration.")]
    weak = []
    for key, bad in WEAK_SSH.items():
        enabled = [a.strip() for a in cfg.get(key, "").split(",") if a.strip()]
        weak += [f"{key}: {a}" for a in enabled if a in bad]
    if weak:
        sev = "medium" if any("cbc" in w or "md5" in w or "group1-" in w or "arcfour" in w for w in weak) else "low"
        return [Result("SSH-007", "ssh", title, sev, "fail",
                       "Legacy algorithms are enabled. Modern clients do not need them.",
                       evidence=", ".join(weak[:12]),
                       remediation="Restrict Ciphers/MACs/KexAlgorithms to modern AEAD/ETM and curve25519/post-quantum hybrids.",
                       playbook="ssh_hardening")]
    return [_pass("SSH-007", "ssh", title, "medium", "Only modern algorithms are enabled.")]


# =========================================================================== network

RISKY_SERVICES: dict[int, tuple[str, str]] = {
    21: ("FTP", "medium"), 23: ("Telnet", "critical"), 111: ("rpcbind", "medium"), 135: ("MS-RPC", "high"),
    139: ("NetBIOS", "high"), 445: ("SMB", "high"), 873: ("rsync", "medium"), 1433: ("MS SQL", "high"),
    1521: ("Oracle DB", "high"), 2049: ("NFS", "high"), 2375: ("Docker API (no TLS)", "critical"),
    2379: ("etcd", "critical"), 2380: ("etcd peer", "high"), 3306: ("MySQL/MariaDB", "high"),
    3389: ("RDP", "high"), 4369: ("Erlang EPMD", "medium"), 5432: ("PostgreSQL", "high"),
    5601: ("Kibana", "medium"), 5672: ("AMQP/RabbitMQ", "medium"), 5900: ("VNC", "high"),
    5984: ("CouchDB", "high"), 6379: ("Redis", "high"), 7001: ("WebLogic", "high"), 8086: ("InfluxDB", "high"),
    8500: ("Consul", "high"), 9042: ("Cassandra", "high"), 9090: ("Prometheus", "medium"),
    9100: ("node_exporter", "low"), 9200: ("Elasticsearch", "high"), 9300: ("Elasticsearch transport", "high"),
    10250: ("Kubelet API", "critical"), 11211: ("Memcached (DDoS amplifier)", "high"),
    15672: ("RabbitMQ management", "medium"), 27017: ("MongoDB", "high"), 27018: ("MongoDB", "high"),
    28017: ("MongoDB HTTP", "high"), 50070: ("Hadoop NameNode", "high"),
}
RISKY_PROCESSES = {"redis-server": "Redis", "mongod": "MongoDB", "mysqld": "MySQL", "mariadbd": "MariaDB",
                   "postgres": "PostgreSQL", "memcached": "Memcached", "telnetd": "Telnet", "vsftpd": "FTP",
                   "proftpd": "FTP", "smbd": "SMB", "rpcbind": "rpcbind", "x11vnc": "VNC", "Xvnc": "VNC"}


@check()
def firewall(ctx: Context) -> list[Result]:
    fw = ctx.facts.get("firewall", {})
    title = "Host firewall active"
    if ctx.in_container:
        return [Result("NET-001", "network", title, "high", "na", "Running inside a container - firewall is managed by the host.")]
    if not fw.get("active"):
        return [Result("NET-001", "network", title, "high", "fail",
                       "No active packet filter found. Every listening service is reachable from the network.",
                       evidence=f"backends found: {', '.join(fw.get('backends', [])) or 'none'}",
                       remediation="Enable a default-deny firewall that only allows required ports (SSH, web ...).",
                       playbook="firewall_policy")]
    out = [_pass("NET-001", "network", title, "high", f"Active ({', '.join(fw.get('backends', []))})")]
    if not fw.get("default_deny"):
        own = not (fw.get("details", {}).get("ufw") == "active" or fw.get("details", {}).get("firewalld") == "running")
        out.append(Result("NET-002", "network", "Firewall default policy", "medium", "fail",
                          "Firewall is active but incoming traffic is not denied by default.",
                          remediation="These are your own iptables/nftables rules: let them end with one that drops everything else." if own
                          else "Use a default deny policy for inbound traffic.", playbook=None if own else "firewall_policy"))
    elif fw.get("ipv6_open"):
        out.append(Result("NET-002", "network", "Firewall default policy", "medium", "fail",
                          "Incoming traffic is denied by default for IPv4 only. This server has a public IPv6 address, and over IPv6 every service is "
                          "reachable unless something in front of the server filters it.",
                          remediation="IPv6 has rules of its own: give ip6tables (or the nftables table for ip6) the same ones and the same policy."))
    else:
        out.append(_pass("NET-002", "network", "Firewall default policy", "medium", "Inbound default: deny"))
    return out


@check()
def exposed_services(ctx: Context) -> list[Result]:
    listening = ctx.facts.get("listening", [])
    fw = ctx.facts.get("firewall", {})
    protected = fw.get("active") and fw.get("default_deny")
    exposed = [l for l in listening if l.get("exposed")]
    out = []
    risky = []
    decoys = _decoys(ctx) & RISKY_SERVICES.keys() & {l["port"] for l in exposed}
    for l in exposed:
        svc = RISKY_SERVICES.get(l["port"])
        name = svc[0] if svc else next((RISKY_PROCESSES[p] for p in _holders(l) if p in RISKY_PROCESSES), None)
        if name and l["port"] not in (22, 80, 443) and not (l["proto"] == "tcp" and l["port"] in decoys):
            sev = svc[1] if svc else "high"
            risky.append((l, name, sev))
    docker_api = [l for l in exposed if l["port"] in (2375,) and l["proto"] == "tcp" and l["port"] not in decoys]
    if docker_api:
        out.append(Result("NET-004", "network", "Docker API exposed without TLS", "critical", "fail",
                          "Anyone reaching this port gets root on the host.",
                          evidence=", ".join(f"{l['addr']}:{l['port']}" for l in docker_api), items=[l["addr"] for l in docker_api],
                          remediation="Remove '-H tcp://0.0.0.0:2375' from the Docker daemon; use the unix socket or TLS (2376) + firewall."))
    else:
        out.append(_pass("NET-004", "network", "Docker API exposed without TLS", "critical", "Port 2375 does not listen on public interfaces."))
    if protected and fw.get("ipv6_open") and (six := [r for r in risky if "." not in r[0]["addr"]]):
        risky, protected = six, False  # (what listens on an IPv4 address only is behind the firewall)
    if risky:
        order = ["critical", "high", "medium", "low"]
        worst = min((r[2] for r in risky), key=order.index)
        if protected:
            worst = "low"
        out.append(Result(
            "NET-003", "network", "Sensitive services listening on public interfaces", worst, "fail" if not protected else "warn",
            ("Databases/caches/admin services bind to all interfaces. " +
             ("The firewall currently filters them, but they should bind to 127.0.0.1 or a private interface (defence in depth)."
              if protected else "The firewall filters IPv4 only: over IPv6 they are reachable from the internet unless something in front of the server filters it." if fw.get("ipv6_open")
              else "Without a firewall they are reachable from the internet - a top cause of breaches and ransom attacks.")),
            evidence=_with_decoys(", ".join(f"{name} {l['proto']}/{l['port']} on {l['addr']}" for l, name, _ in risky[:15]), decoys),
            items=[f"{name} {l['proto']}/{l['port']}" for l, name, _ in risky],
            remediation="Bind these services to 127.0.0.1/private IPs (e.g. redis 'bind 127.0.0.1', mysql 'bind-address') and firewall the ports.",
            playbook=None if protected or fw.get("ipv6_open") else "firewall_policy"))
    else:
        out.append(_pass("NET-003", "network", "Sensitive services listening on public interfaces", "high",
                         "No databases or admin services listen on public interfaces.", evidence=_with_decoys("", decoys)))
    ports = sorted({_port(l, l.get("process", "")) for l in exposed})
    out.append(Result("NET-005", "network", "Exposed listening services", "info", "info",
                      f"{len(ports)} sockets listen on non-loopback addresses.", evidence=", ".join(ports[:40])))
    return out


@check()
def game_servers(ctx: Context) -> list[Result]:
    from ..portguard import GAME_PORTS, detect_games, covered

    games = detect_games(ctx.facts)
    if not games:
        return []
    rules = ctx.settings.get("_port_guard") or []
    exposed = [l for l in ctx.facts.get("listening", []) if l.get("exposed") and l["port"] in GAME_PORTS]
    unguarded = [f"{l['proto']}/{l['port']}" for l in exposed if not (ctx.shield_enabled and covered(rules, l["proto"], l["port"]))]
    if unguarded:
        return [Result("NET-006", "network", "Game / voice servers without flood protection", "medium", "fail",
                       "Game servers are prime targets for UDP floods, query amplification and connection spam. "
                       "Enable Active Shield with Port Guard rules for these ports.",
                       evidence=f"detected: {', '.join(games)}; unprotected ports: {', '.join(unguarded)}",
                       remediation="Host > Network > Port Guard > 'Add suggested rules' (per-IP packet/connection limits).")]
    return [_pass("NET-006", "network", "Game / voice servers without flood protection", "medium",
                  f"Port Guard protects: {', '.join(games)}")]


# =========================================================================== protection


@check()
def bruteforce_protection(ctx: Context) -> list[Result]:
    intr = ctx.facts.get("intrusion", {})
    active = [k for k, v in intr.items() if v == "active"]
    if ctx.shield_enabled:
        active.append("NovaShield Active Shield")
    title = "Brute-force / intrusion prevention"
    if active:
        return [_pass("IPS-001", "protection", title, "medium", "Active: " + ", ".join(active))]
    attacks = ctx.threat_stats.get("ssh_failures_24h", 0)
    return [Result("IPS-001", "protection", title, "high" if attacks > 100 else "medium", "fail",
                   "Nothing blocks repeated failed logins. "
                   + (f"{attacks} failed SSH logins in the last 24h." if attacks else ""),
                   remediation="Enable NovaShield Active Shield for this host and/or install fail2ban/CrowdSec.",
                   playbook="fail2ban")]


@check(kind="any")
def attack_activity(ctx: Context) -> list[Result]:
    st = ctx.threat_stats
    if not st:
        return []
    out = []
    fails, ips = st.get("ssh_failures_24h", 0), st.get("ssh_attacker_ips_24h", 0)
    if fails:
        out.append(Result("IPS-002", "protection", "SSH brute-force activity (24h)", "low", "warn" if fails >= 20 else "info",
                          f"{fails} failed SSH logins from {ips} addresses in the last 24 hours.",
                          evidence=", ".join(st.get("top_ssh_ips", [])[:10])))
    web, wips = st.get("web_attacks_24h", 0), st.get("web_attacker_ips_24h", 0)
    if web:
        out.append(Result("IPS-004", "protection", "Web exploit scanning (24h)", "low", "warn" if web >= 20 else "info",
                          f"{web} exploit probes / scanner requests from {wips} addresses (e.g. /.env, /.git, wp-login, Log4Shell).",
                          evidence=", ".join(st.get("top_web_ips", [])[:10])))
    sus = st.get("suspicious_logins", [])
    if sus:
        out.append(Result("IPS-003", "protection", "Successful login after brute-force attempts", "high", "warn",
                          "An address that failed to log in many times later logged in successfully. "
                          "Verify this was a legitimate user - otherwise treat the host as compromised.",
                          evidence="; ".join(sus[:10]), items=[x.split(" logged in")[0] for x in sus],
                          remediation="Check 'last', running processes and authorized_keys; rotate credentials if in doubt."))
    return out


# =========================================================================== updates


def _dsm(ctx: Context) -> dict[str, Any] | None:
    """Synology DSM facts (collector + what NovaShield read from synology.com) - None on any other system."""
    if (ctx.facts.get("os") or {}).get("id") != "synology-dsm":
        return None
    syno = ctx.facts.get("synology") or {}
    return {"os": ctx.facts["os"], "model": syno.get("model", ""), "online": syno.get("online") or {},
            "releases": (syno.get("online") or {}).get("releases") or {}, "autoupdate": syno.get("autoupdate") or {}}


DSM_UPDATE_HOWTO = ("DSM: Control Panel > Update & Restore > DSM Update - install the update there (DSM restarts by itself "
                    "if the update needs it). Under Update Settings, let DSM install important (security) updates automatically.")


def _dsm_updates(ctx: Context, d: dict[str, Any]) -> list[Result]:
    from . import synology

    rel, os_ = d["releases"], d["os"]
    inst = synology.installed(os_) or ()
    # advisories an update of the installed DSM build fixes (a fix in a newer DSM version is UPD-005/UPD-006's business)
    fixable = [v for v in ctx.vulns if v.get("source") == "synology" and v.get("package") == "DSM" and v.get("fixed_version")
               and (synology.vtuple(v["fixed_version"]) or ())[:4] == inst[:4]]
    title = "Pending security updates"
    out: list[Result] = []
    if rel.get("update") and rel.get("update_security") or fixable:
        sev = "critical" if any(v.get("severity") == "critical" for v in fixable) else "high"
        if rel.get("update"):
            detail = (f"{os_.get('pretty')} is {rel.get('updates_behind', 1)} update(s) behind: DSM {rel['update']} "
                      f"({rel.get('update_date', '')}) is available" + (" - Synology marks it as a security release." if rel.get("update_security") else "."))
        else:
            detail = f"{os_.get('pretty')} misses security fixes that newer DSM releases contain."
        if fixable:
            detail += f" It fixes {len(fixable)} Synology security advisories ({', '.join(sorted(v['vuln_id'] for v in fixable)[:6])})."
        out.append(Result("UPD-001", "updates", title, sev, "fail", detail,
                          evidence=", ".join(f"{v['vuln_id']} fixed in {v['fixed_version']}" for v in fixable[:12]),
                          remediation=DSM_UPDATE_HOWTO))
    elif rel:
        out.append(_pass("UPD-001", "updates", title, "high", f"{os_.get('pretty')} has every security update Synology published for it."))
    else:
        why = d["online"].get("releases_error") or ("the model could not be read" if not d["model"] else "not checked yet")
        out.append(Result("UPD-001", "updates", title, "high", "info",
                          f"Synology's release list for this NAS could not be read ({why}) - pending DSM updates unknown.",
                          remediation=DSM_UPDATE_HOWTO))
    if rel.get("update") and not rel.get("update_security") and not out[0].status == "fail":
        out.append(Result("UPD-002", "updates", "Pending package updates", "low", "warn",
                          f"DSM {rel['update']} ({rel.get('update_date', '')}) is available (bug fixes, no security release).",
                          remediation=DSM_UPDATE_HOWTO))
    elif rel:
        out.append(_pass("UPD-002", "updates", "Pending package updates", "low", "DSM is up to date."))
    return out


@check()
def pending_updates(ctx: Context) -> list[Result]:
    d = _dsm(ctx)
    if d:
        return _dsm_updates(ctx, d)
    up = ctx.facts.get("updates", {})
    if not up.get("pm"):
        return [Result("UPD-001", "updates", "Pending security updates", "high", "na", "No supported package manager found.")]
    pending = up.get("pending", [])
    sec = [p for p in pending if p.get("security")]
    stale = "unknown: the package lists on the server could not be brought up to date or read." if up.get("refresh_failed") else ""
    out = []
    if sec:
        crit = [p["name"] for p in sec if re.match(r"^(linux-image|kernel|openssl|libssl|openssh|sudo|glibc|libc6|systemd|curl|libcurl|xz)", p["name"])]
        out.append(Result("UPD-001", "updates", "Pending security updates", "high", "fail",
                          f"{len(sec)} security updates are not installed." + (f" Includes core components: {', '.join(sorted(set(crit))[:8])}." if crit else ""),
                          evidence=", ".join(f"{p['name']} {p.get('new', '')}".strip() for p in sec[:25]),
                          remediation="Install security updates now and enable automatic security updates.",
                          playbook="security_updates"))
    elif up.get("pm") in ("apk", "pacman") and pending:
        out.append(Result("UPD-001", "updates", "Pending security updates", "medium", "warn",
                          f"{up.get('pm')} does not flag security updates; {len(pending)} updates pending - some may be security fixes.",
                          evidence=", ".join(p["name"] for p in pending[:25]), playbook="all_updates"))
    elif stale:
        out.append(Result("UPD-001", "updates", "Pending security updates", "high", "na", f"Whether security updates are pending is {stale}"))
    else:
        out.append(_pass("UPD-001", "updates", "Pending security updates", "high", "All security updates installed."))
    other = len(pending) - len(sec)
    if other > 0:
        out.append(Result("UPD-002", "updates", "Pending package updates", "medium" if other > 50 else "low", "warn",
                          f"{other} non-security updates pending (bug fixes, stability).",
                          evidence=", ".join(p["name"] for p in pending if not p.get("security"))[:600],
                          playbook="all_updates"))
    elif stale:
        out.append(Result("UPD-002", "updates", "Pending package updates", "low", "na", f"Whether updates are pending is {stale}"))
    else:
        out.append(_pass("UPD-002", "updates", "Pending package updates", "low", "System is up to date."))
    if stale:
        out.append(Result("UPD-006", "updates", "Package index refresh failed", "low", "warn",
                          "Could not refresh or read the package lists - update information may be stale. Check repositories/DNS "
                          "(and the subscription, where the distribution needs one)."))
    return out


@check()
def auto_updates(ctx: Context) -> list[Result]:
    au = ctx.facts.get("autoupdates", {})
    pm = ctx.facts.get("updates", {}).get("pm", "")
    title = "Automatic security updates"
    d = _dsm(ctx)
    if d:
        a = d["autoupdate"]
        how = ("DSM: Control Panel > Update & Restore > DSM Update > Update Settings - choose to install important updates "
               "(security fixes) automatically. Package Center > Settings > Auto-updates does the same for packages.")
        if a.get("state") == "on":
            return [_pass("UPD-003", "updates", title, "medium", "DSM installs important (security) updates automatically.",
                          evidence=f"autoupdate_type={a.get('type')}")]
        if a.get("state") == "off":
            return [Result("UPD-003", "updates", title, "medium", "fail",
                           "DSM only notifies about updates - security fixes wait until someone installs them.",
                           evidence=f"autoupdate_type={a.get('type')}", remediation=how)]
        return [Result("UPD-003", "updates", title, "low", "warn",
                       "DSM's update setting could not be read" + (f" ({a.get('type')})" if a.get("type") else "") + ".",
                       remediation=how)]
    enabled = False
    evidence = ""
    if pm == "apt":
        lines = au.get("_lines", [])
        uu = any('Unattended-Upgrade "1"' in l or "Unattended-Upgrade \"1\"" in l for l in lines)
        enabled = bool(au.get("unattended_installed")) and uu
        evidence = "; ".join(lines) or "unattended-upgrades not configured"
    elif pm in ("dnf", "yum"):
        timers = [k for k, v in au.items() if k.startswith("unit:") and v == "enabled" and "apt" not in k]
        apply = au.get("apply_updates", "").strip().lower() in ("yes", "true", "1")
        enabled = bool(timers) and (apply or any("install" in t for t in timers))
        evidence = ", ".join(timers) or "dnf-automatic not enabled"
    elif pm:
        return [Result("UPD-003", "updates", title, "medium", "na",
                       f"Automatic updates for {pm} are not assessed. Use NovaShield auto-patching for this host.")]
    if enabled:
        return [_pass("UPD-003", "updates", title, "medium", "Security updates install automatically.", evidence=evidence)]
    return [Result("UPD-003", "updates", title, "medium", "fail",
                   "New vulnerabilities are published daily. Without automatic security updates, fixes wait for a human.",
                   evidence=evidence, remediation="Enable unattended-upgrades / dnf-automatic (or NovaShield auto-patching).",
                   playbook="auto_updates")]


@check()
def reboot_required(ctx: Context) -> list[Result]:
    rb = ctx.facts.get("reboot", {})
    says = (rb.get("needs_restarting") or ["0"])[0]
    required = bool(rb.get("required_file")) or says == "1"
    # kernels installed since the start (collectors before 0.6.4: the last one by its name, also when it was there before)
    running, kernels = (rb.get("running") or [""])[0], rb.get("newest_module") or []
    dsm = _dsm(ctx) is not None  # DSM has no per-kernel module directories (older collectors read a file name)
    waiting = [] if ctx.in_container or dsm or not running else [k for k in kernels if k != running]
    if required or waiting:
        pkgs = rb.get("pkg", [])
        return [Result("UPD-004", "updates", "Reboot required", "medium", "fail",
                       "Updates (often the kernel) are installed but only become effective after a reboot.",
                       evidence=(f"running kernel {running}, newest installed {', '.join(waiting)}. " if waiting else "") +
                                (f"packages: {', '.join(pkgs[:10])}" if pkgs else ""),
                       remediation="Reboot during a maintenance window (or enable auto-reboot in NovaShield).",
                       playbook="reboot")]
    if says not in ("0", ""):
        return [Result("UPD-004", "updates", "Reboot required", "medium", "na", "The server could not say whether an update waits for a reboot "
                       "(needs-restarting -r ended with an error).")]
    last = (ctx.facts.get("kernel", {}).get("installed") or [running])[-1]
    other = "" if ctx.in_container or dsm or not running or last == running else (
        f" The kernel {last} is installed as well and was not started: another kind of kernel, an older one, or the boot loader is set to {running}.")
    return [_pass("UPD-004", "updates", "Reboot required", "medium",
                  "No pending reboot." + (" DSM restarts by itself when an installed update needs it." if dsm else other))]


@check()
def os_eol(ctx: Context) -> list[Result]:
    from .. import releases

    os_ = releases.system(ctx.facts)
    title = "Operating system support status"
    d = _dsm(ctx)
    if d:
        return _dsm_eol(ctx, d, title)
    eol = releases.eol(os_.get("id", ""), os_.get("version_id", "")) or eol_date(os_.get("id", ""), os_.get("version_id", ""), os_.get("name", ""))
    if eol is None and releases.no_end_yet(os_.get("id", ""), os_.get("version_id", "")):
        return [_pass("UPD-005", "updates", title, "high", f"{os_.get('pretty')} is supported; an end date is not published yet.")]
    if eol is None:
        return [Result("UPD-005", "updates", title, "high", "info", f"{os_.get('pretty', 'Unknown OS')}: support end date unknown.")]
    days = (eol - ctx.today).days
    if days < 0:
        extra = " Ubuntu Pro (ESM) can extend LTS coverage." if os_.get("id") == "ubuntu" else ""
        return [Result("UPD-005", "updates", title, "critical", "fail",
                       f"{os_.get('pretty')} reached end of life on {eol.isoformat()}. It no longer receives security fixes.{extra}",
                       remediation="Upgrade to a supported release or migrate to a new server.")]
    if days < 120:
        return [Result("UPD-005", "updates", title, "medium", "warn",
                       f"{os_.get('pretty')} reaches end of life on {eol.isoformat()} ({days} days). Plan the upgrade.")]
    return [_pass("UPD-005", "updates", title, "high", f"{os_.get('pretty')} supported until {eol.isoformat()}.")]


def _dsm_eol(ctx: Context, d: dict[str, Any], title: str) -> list[Result]:
    from . import synology

    os_, model, rel = d["os"], d["model"], d["releases"]
    support = d["online"].get("model_support", "")
    eol, phase = synology.lifecycle_end(os_.get("version_id", ""), model)
    last = rel.get("series_last", "")
    series = ".".join(os_.get("version_id", "").split(".")[:2])
    try:
        still = bool(last) and (ctx.today - date.fromisoformat(last)).days <= 200
    except ValueError:
        still = False
    newest = f" DSM {rel['newest']} is available for this model." if rel.get("newest") else ""
    upgrade = ("Upgrade DSM (Control Panel > Update & Restore) to a supported version." + newest) if rel.get("newest") else \
        "This model gets no newer DSM: plan to replace it, and keep it off the internet (no port forwarding, QuickConnect off)."
    mname = model or "this NAS"
    if support == "suspended":
        if still:
            return [Result("UPD-005", "updates", title, "high", "warn",
                           f"Synology lists {mname} as end of life (no more DSM updates), but still published a fix for DSM {series} "
                           f"on {last}. Further fixes are not guaranteed.", remediation=upgrade)]
        return [Result("UPD-005", "updates", title, "critical", "fail",
                       f"Synology no longer provides DSM or security updates for {mname} (end of life on Synology's product "
                       f"status page). {os_.get('pretty')} stays vulnerable to every new flaw.", remediation=upgrade)]
    if eol is None:
        return [Result("UPD-005", "updates", title, "high", "info", f"{os_.get('pretty') or 'Synology DSM'}: support end date unknown.")]
    days = (eol - ctx.today).days
    if days < 0:
        if still:
            return [Result("UPD-005", "updates", title, "medium", "warn",
                           f"DSM {series} is past the end of its {phase} phase ({eol:%b %Y}) in Synology's life-cycle policy, "
                           f"but Synology still published a fix for it on {last}. Plan the move to a supported DSM version.",
                           remediation=upgrade)]
        return [Result("UPD-005", "updates", title, "critical", "fail",
                       f"DSM {series} reached end of life ({phase} phase ended {eol:%b %Y}). It no longer receives security fixes.",
                       remediation=upgrade)]
    if days < 120:
        return [Result("UPD-005", "updates", title, "medium", "warn",
                       f"DSM {series} reaches the end of its {phase} phase in {eol:%b %Y} ({days} days). Plan the upgrade.",
                       remediation=upgrade)]
    extra = " The model gets security updates only (limited support)." if support == "limited" else ""
    return [_pass("UPD-005", "updates", title, "high", f"{os_.get('pretty')} supported until about {eol:%b %Y} ({phase} phase).{extra}")]


UPGRADE_HOWTO = {
    "ubuntu": "Run the 'OS release upgrade' playbook (do-release-upgrade, non-interactive) - or 'sudo do-release-upgrade' in a screen session.",
    "debian": "Run the 'OS release upgrade' playbook (switches the Debian sources to the next release and runs a full upgrade).",
    "rhel": "Major RHEL upgrades use Leapp: https://docs.redhat.com/ (in-place upgrade guide) - or reinstall and migrate.",
    "rocky": "Rocky Linux has no supported in-place major upgrade - reinstall (or use ELevate) and migrate.",
    "almalinux": "AlmaLinux supports in-place major upgrades with ELevate (Leapp) - test on a copy first.",
    "alpine": "Point /etc/apk/repositories to the new branch, then 'apk upgrade --available' and reboot.",
    "proxmox-ve": "Follow Proxmox's own guide for this step (https://pve.proxmox.com/wiki/Category:Upgrade). Its checker, pve8to9 for "
                  "8 to 9, lists what has to be done first - Debian's upgrade alone would break the hypervisor.",
}


@check()
def os_release_upgrade(ctx: Context) -> list[Result]:
    """A newer distribution release exists (the current one may still be supported)."""
    from datetime import date as _date

    from .. import releases

    os_ = releases.system(ctx.facts)
    os_id, ver = os_.get("id", ""), os_.get("version_id", "")
    if not os_id or not ver:
        return []
    d = _dsm(ctx)
    if d:
        rel = d["releases"]
        if not rel:
            return []
        if not rel.get("newest") or rel.get("newest") == rel.get("update"):
            return [_pass("UPD-006", "updates", "Newer OS release", "low", f"{os_.get('pretty')} is the newest DSM for this model.")]
        from . import synology

        eol, _ = synology.lifecycle_end(ver, d["model"])
        soon = eol is not None and (eol - ctx.today).days < 365
        return [Result("UPD-006", "updates", "Newer OS release available", "medium" if soon else "low", "warn",
                       f"DSM {rel['newest']} is available for {d['model'] or 'this NAS'} (installed: {os_.get('pretty')})."
                       + (f" DSM {'.'.join(ver.split('.')[:2])} {'lost' if eol < ctx.today else 'loses'} support around {eol:%b %Y}." if eol else ""),
                       remediation="Control Panel > Update & Restore > DSM Update. Check package compatibility in Synology's "
                                   "release notes first; a major upgrade cannot be rolled back.")]
    live = (ctx.facts.get("release") or {}).get("new", "")
    target = releases.newer_release(os_id, ver, live, ctx.today if isinstance(ctx.today, _date) else None)
    if not target:
        return [_pass("UPD-006", "updates", "Newer OS release", "low", f"{os_.get('pretty')} is the newest release.")] if os_id in releases.PRODUCTS else []
    eol = releases.eol(os_id, ver) or eol_date(os_id, ver, os_.get("name", ""))
    soon = eol is not None and (eol - ctx.today).days < 365
    return [Result("UPD-006", "updates", "Newer OS release available", "medium" if soon else "low", "warn",
                   f"{os_.get('pretty')} can be upgraded to {os_.get('name', os_id).split(' ')[0]} {target}."
                   + (f" The current release {'lost' if eol < ctx.today else 'loses'} security support on {eol.isoformat()}." if eol else ""),
                   remediation=UPGRADE_HOWTO.get(os_id, "Follow the distribution's upgrade guide."),
                   playbook="release_upgrade" if os_id in ("ubuntu", "debian") else None)]


# =========================================================================== vulnerabilities


@check()
def known_vulns(ctx: Context) -> list[Result]:
    if ctx.osv_status != "ok":
        return [Result("VUL-001", "vulns", "Known vulnerabilities in installed packages", "high", "na",
                       {"disabled": "CVE matching (OSV.dev) is disabled in settings.",
                        "unsupported": "CVE matching is not available for this distribution yet."}.get(
                           ctx.osv_status, f"CVE lookup unavailable: {ctx.osv_status}"))]
    if _dsm(ctx):
        return _dsm_vulns(ctx, _dsm(ctx))
    fixable = [v for v in ctx.vulns if v.get("fixed_version")]
    unfixed = [v for v in ctx.vulns if not v.get("fixed_version")]
    order = ["critical", "high", "medium", "low", "unknown"]
    out = []
    later = f" {ctx.vulns_unread} more entries of OSV.dev about installed packages could not be read yet - the next scans go on with them." if ctx.vulns_unread else ""
    if fixable:
        worst = min((v.get("severity", "unknown") for v in fixable), key=lambda s: order.index(s) if s in order else 4)
        sev = worst if worst in ("critical", "high", "medium", "low") else "medium"
        counts = {s: sum(1 for v in fixable if v.get("severity") == s) for s in order}
        top = sorted(fixable, key=lambda v: (order.index(v.get("severity", "unknown")) if v.get("severity") in order else 4, -(v.get("cvss") or 0)))
        out.append(Result("VUL-001", "vulns", "Known vulnerabilities with available fixes", sev, "fail",
                          f"{len(fixable)} CVEs affect installed packages and have fixes: "
                          + ", ".join(f"{n} {s}" for s, n in counts.items() if n) + (f".{later}" if later else ""),
                          evidence=", ".join(f"{v['vuln_id']} ({v['package']})" for v in top[:15]),
                          remediation="Apply updates - the fixed versions are already published.",
                          playbook="security_updates"))
    elif later:
        out.append(Result("VUL-001", "vulns", "Known vulnerabilities with available fixes", "high", "na", f"None found so far.{later}"))
    else:
        out.append(_pass("VUL-001", "vulns", "Known vulnerabilities with available fixes", "high",
                         "No known fixable vulnerabilities in installed packages."))
    if unfixed:
        out.append(Result("VUL-002", "vulns", "Known vulnerabilities without fix yet", "info", "info",
                          f"{len(unfixed)} published CVEs have no fixed package yet (tracked; re-checked every scan).",
                          evidence=", ".join(v["vuln_id"] for v in unfixed[:15])))
    return out


def _dsm_vulns(ctx: Context, d: dict[str, Any]) -> list[Result]:
    on = d["online"]
    title = "Known vulnerabilities with available fixes"
    if on.get("version_unknown"):
        return [Result("VUL-001", "vulns", "Known vulnerabilities in installed packages", "high", "warn",
                       "The DSM version/build could not be read from /etc.defaults/VERSION - Synology's advisories were not matched.")]
    order = ["critical", "high", "medium", "low", "unknown"]
    fixable = [v for v in ctx.vulns if v.get("fixed_version")]
    unfixed = [v for v in ctx.vulns if not v.get("fixed_version")]
    read, failed = on.get("advisories") or 0, on.get("unreadable") or 0
    note = f" ({failed} advisory pages could not be read.)" if failed else ""
    out = []
    if not fixable and (not read or failed > read // 4):  # a few pages may be missing, most of them not
        out.append(Result("VUL-001", "vulns", title, "high", "na",
                          f"Only {read} of Synology's {read + failed} security advisories could be read from synology.com - too few to say "
                          "that none affects this NAS." if read or failed else "Synology's list of security advisories was empty."))
    elif fixable:
        worst = min((v.get("severity", "unknown") for v in fixable), key=lambda s: order.index(s) if s in order else 4)
        cves = sorted({c for v in fixable for c in v.get("aliases") or []})
        top = sorted(fixable, key=lambda v: (order.index(v.get("severity")) if v.get("severity") in order else 4, v["vuln_id"]))
        pkgs = sorted({v["package"] for v in fixable if v["package"] != "DSM"})
        out.append(Result("VUL-001", "vulns", title, worst if worst in order[:4] else "medium", "fail",
                          f"{len(fixable)} Synology security advisories affect this NAS and have fixes ({len(cves)} CVEs): "
                          + ", ".join(f"{n} {s}" for s, n in ((s, sum(1 for v in fixable if v.get("severity") == s)) for s in order) if n)
                          + "." + note,
                          evidence="; ".join(f"{v['vuln_id']} [{v['severity']}] {v['package']} {v['installed_version']} -> "
                                             f"{v['fixed_version']}: {', '.join((v.get('aliases') or [])[:4])}" for v in top[:12]),
                          remediation=DSM_UPDATE_HOWTO + (f" Update these packages in Package Center: {', '.join(pkgs)}." if pkgs else "")))
    else:
        out.append(_pass("VUL-001", "vulns", title, "high",
                         f"None of Synology's {read} security advisories checked affects this DSM version"
                         " or its packages." + note))
    if unfixed:
        out.append(Result("VUL-002", "vulns", "Known vulnerabilities without fix yet", "info", "info",
                          f"{len(unfixed)} Synology advisories affect this NAS and have no fix yet (status 'Ongoing').",
                          evidence=", ".join(f"{v['vuln_id']} ({v['package']})" for v in unfixed[:15]),
                          remediation="Follow the advisory's mitigation (often: do not expose the service to the internet)."))
    return out


# =========================================================================== accounts


@check()
def accounts(ctx: Context) -> list[Result]:
    a = ctx.facts.get("accounts", {})
    out = []
    extra_uid0 = [u for u in a.get("uid0", []) if u != "root"]
    out.append(Result("ACC-001", "accounts", "Additional accounts with UID 0", "critical", "fail" if extra_uid0 else "pass",
                      "Accounts other than root have root privileges - a classic backdoor." if extra_uid0 else "",
                      evidence=", ".join(extra_uid0), items=extra_uid0, remediation="Remove or re-number these accounts after investigation."))
    if a.get("shadow_readable"):
        empty = a.get("empty_password", [])
        out.append(Result("ACC-002", "accounts", "Accounts with empty password", "critical", "fail" if empty else "pass",
                          "These accounts can log in without a password." if empty else "",
                          evidence=", ".join(empty), items=empty, remediation="Lock them: 'passwd -l <user>' or set a password."))
    else:
        out.append(Result("ACC-002", "accounts", "Accounts with empty password", "critical", "na", "Needs root to read /etc/shadow."))
    nop = [n for n in a.get("nopasswd", []) if n.strip()]
    out.append(Result("ACC-003", "accounts", "Password-less sudo rules", "low", "warn" if nop else "pass",
                      "Users can become root without re-entering a password. Acceptable for automation accounts, "
                      "but a stolen key then equals root." if nop else "", evidence="; ".join(nop[:8]), items=nop))
    users = a.get("shell_users", [])
    out.append(Result("ACC-004", "accounts", "Accounts with login shell", "info", "info",
                      f"{len(users)} accounts can log in interactively.", evidence=", ".join(users[:30])))
    return out


# =========================================================================== hardening

NET_SYSCTL = {
    "net.ipv4.tcp_syncookies": ("1|2", "SYN flood (DDoS) protection"),
    "net.ipv4.conf.all.rp_filter": ("1|2", "anti-spoofing"),
    "net.ipv4.conf.default.rp_filter": ("1|2", "anti-spoofing"),
    "net.ipv4.conf.all.accept_redirects": ("0", "ICMP redirect (MITM)"),
    "net.ipv4.conf.default.accept_redirects": ("0", "ICMP redirect (MITM)"),
    "net.ipv6.conf.all.accept_redirects": ("0", "ICMPv6 redirect (MITM)"),
    "net.ipv4.conf.all.secure_redirects": ("0", "ICMP redirect"),
    "net.ipv4.conf.all.accept_source_route": ("0", "source routing"),
    "net.ipv6.conf.all.accept_source_route": ("0", "source routing"),
    "net.ipv4.icmp_echo_ignore_broadcasts": ("1", "smurf amplification"),
    "net.ipv4.icmp_ignore_bogus_error_responses": ("1", "log noise"),
    "net.ipv4.tcp_rfc1337": ("1", "TIME-WAIT assassination"),
}
KERNEL_SYSCTL = {
    "kernel.kptr_restrict": ("1|2", "kernel pointer leaks"),
    "kernel.dmesg_restrict": ("1", "kernel log access"),
    "kernel.yama.ptrace_scope": ("1|2|3", "process memory snooping"),
    "kernel.unprivileged_bpf_disabled": ("1|2", "eBPF exploits"),
    "fs.protected_hardlinks": ("1", "link attacks"),
    "fs.protected_symlinks": ("1", "link attacks"),
    "fs.suid_dumpable": ("0", "core dumps of setuid programs"),
}

# How many connections the firewall should be able to remember: (from so many MB of memory on, connections). An entry takes about 400
# bytes, so even a full table needs no more than about 5 % of the memory. Linux itself takes 262,144 from 4 GB on, 65,536
# from 1 GB on and less below: a server with much memory is fine as it is, a small one is full after a minute of a wave. (The playbook sysctl_hardening uses the same table.)
CONNTRACK_SIZES = ((0, 16384), (225, 32768), (450, 65536), (900, 131072), (1800, 262144))


def conntrack_size(mem_mb: int) -> int:
    return max(size for least, size in CONNTRACK_SIZES if mem_mb >= least)


def _sysctl_deviations(sysctl: dict[str, str], wanted: dict[str, tuple[str, str]]) -> list[str]:
    bad = []
    for k, (ok, why) in wanted.items():
        if k in sysctl and sysctl[k].strip() not in ok.split("|"):
            bad.append(f"{k}={sysctl[k]} (want {ok.replace('|', ' or ')}: {why})")
    return bad


@check()
def sysctl_hardening(ctx: Context) -> list[Result]:
    sc = ctx.facts.get("sysctl", {})
    out = []
    if not sc:
        return [Result("KRN-001", "hardening", "Network stack hardening (sysctl)", "medium", "na", "sysctl values not readable.")]
    net_bad = _sysctl_deviations(sc, NET_SYSCTL)
    syn = sc.get("net.ipv4.tcp_syncookies", "1") not in ("1", "2")
    out.append(Result("KRN-001", "hardening", "Network stack hardening (sysctl)", "high" if syn else "medium",
                      "fail" if net_bad else "pass",
                      "Kernel network settings allow spoofing/redirect tricks" + (" and SYN-flood DDoS (syncookies off)" if syn else "") + "."
                      if net_bad else "SYN-flood protection, anti-spoofing and redirect protection are active.",
                      evidence="; ".join(net_bad), remediation="Apply the NovaShield sysctl hardening profile.",
                      playbook="sysctl_hardening" if net_bad else None))
    aslr = sc.get("kernel.randomize_va_space")
    if aslr is not None:
        out.append(Result("KRN-002", "hardening", "Address space layout randomization (ASLR)", "high",
                          "pass" if aslr == "2" else "fail", "" if aslr == "2" else "ASLR is weakened, making memory exploits easier.",
                          evidence=f"kernel.randomize_va_space={aslr}", playbook=None if aslr == "2" else "sysctl_hardening"))
    k_bad = _sysctl_deviations(sc, KERNEL_SYSCTL)
    out.append(Result("KRN-003", "hardening", "Kernel exploit mitigations", "low", "fail" if k_bad else "pass",
                      "Some kernel self-protection settings are relaxed." if k_bad else "",
                      evidence="; ".join(k_bad), playbook="sysctl_hardening" if k_bad else None))
    h = ctx.facts.get("health") or {}
    table, mem = h.get("conntrack"), h.get("mem_total_mb")
    if table and mem and not ctx.in_container:  # (a container has the size from its host)
        want = conntrack_size(mem)
        small = table["max"] < want
        out.append(Result("KRN-006", "hardening", "Connection tracking table", "low", "warn" if small else "pass",
                          "The firewall can remember only a few connections at a time. A wave of requests fills this table within minutes, and then "
                          "the server turns new connections away, those of real visitors too." if small else "",
                          evidence=f"nf_conntrack_max={table['max']}" + (f" (want at least {want} with {mem} MB of memory)" if small else "")
                          + f", {table['count']} in use",
                          remediation="Apply the NovaShield sysctl hardening profile: a larger table, and dead connections are let go of sooner." if small else "",
                          playbook="sysctl_hardening" if small else None))
    fwd = sc.get("net.ipv4.ip_forward")
    if fwd == "1":
        out.append(Result("KRN-005", "hardening", "IP forwarding enabled", "info", "info",
                          "Expected on Docker/Kubernetes hosts and routers; otherwise disable it."))
    return out


@check()
def mac(ctx: Context) -> list[Result]:
    m = ctx.facts.get("mac", {})
    title = "Mandatory access control (AppArmor / SELinux)"
    if ctx.in_container:
        return [Result("KRN-004", "hardening", title, "medium", "na", "Inside a container.")]
    if m.get("apparmor", "").upper().startswith("Y") or m.get("selinux", "").lower() == "enforcing":
        return [_pass("KRN-004", "hardening", title, "medium",
                      "AppArmor enabled" if m.get("apparmor", "").upper().startswith("Y") else "SELinux enforcing")]
    if m.get("selinux", "").lower() == "permissive":
        return [Result("KRN-004", "hardening", title, "medium", "fail", "SELinux is only permissive (logs, does not block).",
                       remediation="Set SELINUX=enforcing after reviewing denials (ausearch -m avc).")]
    return [Result("KRN-004", "hardening", title, "medium", "fail",
                   "No MAC framework confines services - a compromised daemon has full user rights.",
                   remediation="Enable AppArmor (Debian/Ubuntu) or SELinux (RHEL family).")]


# =========================================================================== logging


@check()
def time_sync(ctx: Context) -> list[Result]:
    s = ctx.facts.get("services", {})
    title = "Time synchronization"
    if ctx.in_container:
        return [Result("LOG-001", "logging", title, "medium", "na", "Inside a container - uses host clock.")]
    synced = s.get("ntp_synced", "").lower() == "yes"
    running = [k for k in ("systemd-timesyncd", "chronyd", "chrony", "ntpd", "ntp") if s.get(k) == "active"]
    if synced or running:
        return [_pass("LOG-001", "logging", title, "medium", "Clock synchronized" + (f" ({', '.join(running)})" if running else ""))]
    return [Result("LOG-001", "logging", title, "medium", "fail",
                   "Unsynchronized clocks break TLS, 2FA codes and log correlation during incident response.",
                   remediation="Enable systemd-timesyncd or chrony.", playbook="time_sync")]


@check()
def auditd(ctx: Context) -> list[Result]:
    s = ctx.facts.get("services", {})
    if ctx.in_container:
        return []
    if s.get("auditd") == "active":
        return [_pass("LOG-002", "logging", "Audit daemon (auditd)", "low", "auditd running")]
    return [Result("LOG-002", "logging", "Audit daemon (auditd)", "low", "fail",
                   "No kernel audit trail of privileged actions for forensics.", playbook="auditd")]


# =========================================================================== filesystem


@check()
def filesystem(ctx: Context) -> list[Result]:
    f = ctx.facts.get("files", {})
    out = []
    ww = f.get("world_writable", [])
    out.append(Result("FS-001", "filesystem", "World-writable system files", "high", "fail" if ww else "pass",
                      "Any local user can modify these system files (privilege escalation)." if ww else "",
                      evidence=", ".join(ww[:15]), items=ww, remediation="chmod o-w <file> and investigate how it happened."))
    perms = f.get("perms", {})
    bad = []
    for path, limit in (("/etc/shadow", 0o640), ("/etc/gshadow", 0o640), ("/etc/passwd", 0o644),
                        ("/etc/ssh/sshd_config", 0o644), ("/etc/sudoers", 0o440)):
        p = perms.get(path)
        if not p:
            continue
        try:
            mode = int(p["mode"], 8)
        except ValueError:
            continue
        if mode & ~limit & 0o777:
            bad.append(f"{path} {p['mode']}")
    out.append(Result("FS-002", "filesystem", "Permissions of sensitive files", "high", "fail" if bad else "pass",
                      "Sensitive files are more permissive than necessary." if bad else "", evidence=", ".join(bad), items=bad,
                      remediation="chmod 640 /etc/shadow /etc/gshadow; chmod 644 /etc/passwd; chmod 440 /etc/sudoers"))
    return out


# =========================================================================== containers


MGMT_UI_IMAGES = re.compile(
    r"(portainer|traefik|adminer|phpmyadmin|pgadmin|rancher|cadvisor|netdata|kibana|jenkins|code-server|"
    r"filebrowser|yacht|dockge|webmin|cockpit|nginx-proxy-manager|jc21/nginx-proxy-manager|grafana|prometheus|"
    r"minio|mongo-express|redis-commander|rabbitmq:.*management|homeassistant|n8n|uptime-kuma)", re.I)
DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO", "ALL", "CAP_SYS_ADMIN"}
SENSITIVE_MOUNTS = ("/", "/etc", "/root", "/proc", "/sys", "/dev", "/home", "/boot", "/var/lib/docker", "/usr")
RUNTIME_SOCKETS = ("docker.sock", "podman.sock", "containerd.sock", "crio.sock")


def _software(c: dict[str, Any]) -> str:
    """The image of a container without its version: the same after an update, and for every container a build runner starts."""
    repo = str(c.get("image") or "").split("@")[0]
    repo = repo.rsplit(":", 1)[0] if ":" in repo.rpartition("/")[2] else repo
    return c["name"] if not repo or repo == "sha256" or re.fullmatch(r"[0-9a-f]{12,64}", repo) else repo


DRIFT_SAMPLE = 6  # so many changed files of a container are named in a report


def _places(c: dict[str, Any]) -> list[str]:
    """Where in a container files changed. Of more than a report names it has any six, others each time: then it is the container
    as a whole. Swarm and build runners put a random part into the name."""
    name, drift = re.sub(r"\b(?:[0-9a-f]{8,64}|[a-z0-9]{25})\b", "#", c["name"]), c["drift"]
    if drift["suspicious"] > DRIFT_SAMPLE or not drift["sample"]:
        return [f"{name}: more than {DRIFT_SAMPLE} files"]
    paths = [p.split(" ", 1)[-1] for p in drift["sample"]]
    return [f"{name}: " + (p if p.startswith("/etc/") else "/".join(p.split("/")[:-1][:3]) or "/") for p in paths]


def _public_ports(c: dict[str, Any]) -> list[str]:
    """Published on every address: 0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, :::8080->80/tcp, :8080->80/tcp."""
    return [p for p in c.get("ports", []) if "->" in p and p.partition("->")[0].rpartition(":")[0].strip("[]") in ("0.0.0.0", "", "::")]


def _age_days(ts: str, today: date) -> int | None:
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", ts or "")
    if not m:
        return None
    try:
        return (today - date(int(m.group(1)), int(m.group(2)), int(m.group(3)))).days
    except ValueError:
        return None


@check(kind=("linux", "portainer"))
def containers(ctx: Context) -> list[Result]:
    d = ctx.facts.get("containers", {})
    if not d.get("runtimes"):
        return []
    out: list[Result] = []
    ctrs = d.get("containers", [])
    running = [c for c in ctrs if c.get("state") == "running"]
    sock = d.get("sock", "")
    mode = sock.split()[0] if sock else ""
    if mode:
        ww = mode[-1] in "2367"
        out.append(Result("CTR-001", "containers", "Docker socket permissions", "high", "fail" if ww else "pass",
                          "The Docker socket is world-writable: every local user is effectively root." if ww else sock,
                          remediation="chmod 660 /var/run/docker.sock (owner root:docker)."))
    priv = [c["name"] for c in running if c.get("privileged") or c.get("pid") == "host"]
    out.append(Result("CTR-002", "containers", "Privileged containers", "high", "fail" if priv else "pass",
                      "Privileged / host-PID containers can trivially escape to the host." if priv else "No privileged containers.",
                      evidence=", ".join(priv), items=[_software(c) for c in running if c["name"] in priv], remediation="Drop --privileged/--pid=host; grant only required capabilities/devices."))
    sock_ctrs = [c for c in running if any(any(s in (m.get("src") or "") for s in RUNTIME_SOCKETS) for m in c.get("mounts", []))]
    if sock_ctrs:
        exposed = [c for c in sock_ctrs if _public_ports(c)]
        out.append(Result("CTR-004", "containers", "Containers controlling the container runtime", "high",
                          "fail" if exposed else "warn",
                          "These containers mount the runtime socket (typical for Portainer, Traefik, Watchtower) and therefore "
                          "control the host as root. " + ("Some of them publish ports on all interfaces - a compromise of that web UI "
                          "is a full host takeover." if exposed else "Keep them patched and never expose them publicly."),
                          evidence=", ".join(f"{c['name']} ({c['image']})" + (f" ports {', '.join(_public_ports(c))}" if _public_ports(c) else "") for c in sock_ctrs),
                          items=[_software(c) + (" with public ports" if _public_ports(c) else "") for c in sock_ctrs],
                          remediation="Put management UIs behind VPN/IP allowlist + SSO, use a read-only socket proxy (e.g. tecnativa/docker-socket-proxy), keep images current."))
    else:
        out.append(_pass("CTR-004", "containers", "Containers controlling the container runtime", "high", "No container mounts the runtime socket."))
    mgmt = [c for c in running if MGMT_UI_IMAGES.search(c.get("image", "")) and _public_ports(c)]
    out.append(Result("CTR-005", "containers", "Management UIs published on all interfaces", "high", "fail" if mgmt else "pass",
                      "Admin interfaces are bots' favourite targets (default credentials, auth bypass CVEs)." if mgmt else "",
                      evidence=", ".join(f"{c['name']} ({c['image']}) {', '.join(_public_ports(c))}" for c in mgmt), items=[_software(c) for c in mgmt],
                      remediation="Bind to 127.0.0.1 and reach it via SSH tunnel/VPN, or put it behind an authenticating reverse proxy with IP allowlist.",
                      playbook=None))
    caps = [f"{c['name']}: {', '.join(x for x in c.get('cap_add', []) if x.upper().replace('CAP_', '') in {y.replace('CAP_', '') for y in DANGEROUS_CAPS})}"
            for c in running if any(x.upper().replace("CAP_", "") in {y.replace("CAP_", "") for y in DANGEROUS_CAPS} for x in c.get("cap_add", []))]
    out.append(Result("CTR-007", "containers", "Dangerous container capabilities", "medium", "fail" if caps else "pass",
                      "Capabilities like SYS_ADMIN/NET_ADMIN/SYS_PTRACE weaken container isolation." if caps else "",
                      evidence="; ".join(caps), items=[f"{_software(c)}: {', '.join(sorted(c['cap_add']))}" for c in running if any(x.startswith(f"{c['name']}: ") for x in caps)]))
    mounts, whole = [], False
    for c in running:
        for m in c.get("mounts", []):
            src = str(m.get("src") or "")
            src = src.rstrip("/") or src[:1]  # (a mount without a source, like a tmpfs, is not "/")
            if m.get("rw") and src in SENSITIVE_MOUNTS:
                mounts.append(f"{c['name']}: {m['src']} -> {m['dst']} (rw)")
                whole = whole or src == "/"
    out.append(Result("CTR-009", "containers", "Sensitive host paths mounted writable", "high" if whole else "medium", "fail" if mounts else "pass",
                      ("Containers can modify the whole host - this equals root on it." if whole else "Containers can modify critical host directories.") if mounts else "",
                      evidence="; ".join(mounts[:10]), items=mounts))
    old = []
    for c in running:
        age = _age_days(c.get("image_created", ""), ctx.today)
        if age is not None and age > 180:
            old.append(f"{c['name']} ({c['image']}, {age} days)")
    latest = [c["name"] for c in running if c.get("image", "").endswith(":latest") or ":" not in c.get("image", "").split("/")[-1]]
    out.append(Result("CTR-010", "containers", "Outdated container images", "medium" if len(old) > 3 else "low", "fail" if old else "pass",
                      "Images older than 6 months almost always contain known vulnerabilities - rebuild/pull them regularly." if old
                      else "All running images are less than 6 months old.",
                      evidence="; ".join(old[:12]) + (f". Unpinned ':latest' images: {', '.join(latest[:10])}" if latest else ""),
                      remediation="docker compose pull && docker compose up -d; pin versions and update them deliberately."))
    if d.get("runtimes", {}).get("docker", "unreachable") != "unreachable":  # its configuration is only read when it answers
        daemon = d.get("daemon") or {}
        log_ok = bool((daemon.get("log-opts") or {}).get("max-size")) or daemon.get("log-driver") in ("journald", "local", "syslog", "none")
        out.append(Result("CTR-011", "containers", "Container log rotation", "medium", "pass" if log_ok else "fail",
                          "" if log_ok else "Docker's default json-file logs grow forever and eventually fill the disk.",
                          evidence=f"log-driver={daemon.get('log-driver', 'json-file (default)')}, log-opts={daemon.get('log-opts', {})}",
                          remediation='Set {"log-driver":"local"} or {"log-opts":{"max-size":"20m","max-file":"5"}} in /etc/docker/daemon.json.',
                          playbook=None if log_ok else "docker_hardening"))
        swarm = d.get("swarm") not in (None, "", "inactive")  # live-restore cannot be used on a Docker Swarm
        missing = [k for k in ("no-new-privileges", "live-restore") if daemon.get(k) is not True and not (swarm and k == "live-restore")]
        out.append(Result("CTR-012", "containers", "Docker daemon hardening", "low", "fail" if missing else "pass",
                          ("Recommended daemon options missing: " + ", ".join(missing)) if missing else "Daemon hardening options set.",
                          playbook="docker_hardening" if missing else None))
    fw = ctx.facts.get("firewall", {})
    published = [f"{c['name']}: {', '.join(_public_ports(c))}" for c in running if _public_ports(c)]
    if published and fw.get("details", {}).get("ufw") == "active":
        out.append(Result("CTR-003", "containers", "Docker published ports bypass UFW", "medium", "warn",
                          "Docker inserts its own iptables rules - ports published on 0.0.0.0 are reachable even if UFW denies them.",
                          evidence="; ".join(published[:10]),
                          remediation="Publish on 127.0.0.1 behind a reverse proxy, or filter in the DOCKER-USER chain. "
                                      "NovaShield Active Shield drops blocked attackers before Docker's rules."))
    trivy = d.get("trivy") or {}
    if trivy:
        crit = sum(1 for v in sum(trivy.values(), []) if v["severity"] == "critical")
        high = sum(1 for v in sum(trivy.values(), []) if v["severity"] == "high")
        out.append(Result("CTR-013", "containers", "Vulnerabilities in container images (Trivy)",
                          "critical" if crit else "high", "fail" if crit or high else "pass",
                          f"{crit} critical and {high} high CVEs in running images." if crit or high else "No high/critical CVEs.",
                          evidence="; ".join(f"{img}: {len(v)}" for img, v in trivy.items() if v),
                          items=[_software({"image": img, "name": img}) for img, v in trivy.items() if any(x["severity"] in ("critical", "high") for x in v)]))
    out += _container_integrity(ctx, ctrs, running)
    root = [c["name"] for c in running if c.get("user") in ("", "0", "root")]
    out.append(Result("CTR-014", "containers", "Containers running as root", "info", "info",
                      f"{len(root)} of {len(running)} running containers run as root (common, but non-root images limit impact).",
                      evidence=", ".join(root[:20])))
    errors = dict((ctx.facts.get("portainer") or {}).get("errors") or {})
    if d.get("unread"):
        errors["containers"] = f"{', '.join(d['unread'])} did not answer or ended with an error, so not all containers are known."
    return unread(out, errors, {"containers": ("CTR-002", "CTR-004", "CTR-005", "CTR-007", "CTR-009", "CTR-010", "CTR-013", "CTR-014", "CTR-015"),
                                "container details": ("CTR-002", "CTR-007"), "images": ("CTR-010",)})


AUTO_UPDATERS = re.compile(r"(^|/)(watchtower|ouroboros|containrrr/[a-z-]+|wud|whats-up-docker|shepherd)(:|@|$)", re.I)


def _container_integrity(ctx: Context, ctrs: list[dict], running: list[dict]) -> list[Result]:
    """Compromise indicators and supply-chain risks: runtime drift, unattended image updates, images that changed."""
    out: list[Result] = []
    measured = [c for c in running if c.get("drift") is not None]
    bad = [c for c in measured if (c["drift"] or {}).get("suspicious")]
    if bad:
        out.append(Result("CTR-015", "containers", "Container files changed at runtime (possible compromise)", "high", "fail",
                          "Binaries, libraries, account files or new scripts in web/app folders inside running containers "
                          "differ from their image. Images are immutable - this happens when an attacker drops tools or a web "
                          "shell into a container, or when someone installs packages into a running container.",
                          evidence="; ".join(f"{c['name']}: {', '.join(c['drift']['sample'][:4])}" for c in bad[:8]),
                          items=[p for c in bad for p in _places(c)],
                          remediation="Keep the evidence BEFORE restarting or updating: docker diff <name>; docker export <name> > "
                                      "<name>-evidence.tar; docker logs <name>. Then find the entry point, rebuild from a trusted "
                                      "image and rotate the secrets the container held. Do not just pull & redeploy - that "
                                      "replaces the container and destroys the evidence."))
    elif measured:
        out.append(_pass("CTR-015", "containers", "Container files changed at runtime (possible compromise)", "high",
                         f"No binaries, libraries, account files or new web scripts changed in {len(measured)} running containers. "
                         "Not covered: files in volumes and bind mounts (docker diff does not see them) and containers "
                         "beyond the first 40."))
    upd = sorted({c["name"] for c in ctrs if AUTO_UPDATERS.search(c.get("image", "").split("@")[0].rsplit(":", 1)[0] + ":")})
    if upd:
        out.append(Result("CTR-016", "containers", "Containers are updated automatically (Watchtower & co.)", "medium", "warn",
                          "Unattended pull-and-restart deploys whatever the registry serves: a hijacked or poisoned upstream "
                          "image is rolled out without review, and a compromised container is replaced before anyone can "
                          "inspect it - the evidence is gone and the cause stays.",
                          evidence=", ".join(upd),
                          remediation="Use notifications instead (NovaShield reports outdated images, or diun in notify-only mode), "
                                      "pin images by version or digest, and update deliberately after checking the changelog."))
    prev = {c.get("name"): c for c in ((ctx.previous or {}).get("containers") or {}).get("containers", [])}
    changed = [f"{c['name']}: {c.get('image', '')} {str(prev[c['name']].get('image_id', ''))[7:19]} -> {str(c.get('image_id', ''))[7:19]}"
               for c in running if c.get("name") in prev and c.get("image_id") and prev[c["name"]].get("image_id")
               and c["image_id"] != prev[c["name"]]["image_id"]]
    if changed:
        out.append(Result("CTR-017", "containers", "Containers run a different image than at the last scan", "low", "warn",
                          "Expected after a deliberate update. If nobody updated these containers, find out who did - an "
                          "auto-updater, a CI job or someone with access to Docker - and whether the new image is trusted.",
                          evidence="; ".join(changed[:10]),
                          remediation="Pin images by digest (image@sha256:...) so a moved tag cannot change what runs."))
    return out


# =========================================================================== kernel

TAINT_BAD = {16: "machine check exception", 32: "bad page", 128: "kernel oops/died", 512: "kernel warning",
             16384: "soft lockup"}


@check()
def kernel(ctx: Context) -> list[Result]:
    k = ctx.facts.get("kernel", {})
    if not k or not k.get("running"):
        return []
    out: list[Result] = []
    vulns = {n: st for n, st in (k.get("cpu_vulns") or {}).items() if st.lower().startswith("vulnerable")}
    if k.get("cpu_vulns"):
        out.append(Result("KER-001", "kernel", "CPU vulnerabilities (Spectre/Meltdown family)", "medium",
                          "fail" if vulns else "pass",
                          "The kernel reports unmitigated CPU side-channel vulnerabilities." if vulns else "All known CPU vulnerabilities mitigated or not applicable.",
                          evidence="; ".join(f"{n}: {st}" for n, st in vulns.items()),
                          remediation="Install the latest kernel and CPU microcode (intel-microcode/amd64-microcode), then reboot."))
    t = k.get("tainted") or 0
    bad = [why for bit, why in TAINT_BAD.items() if t & bit]
    out.append(Result("KER-003", "kernel", "Kernel integrity (taint flags)", "medium", "warn" if bad else "pass",
                      ("The kernel recorded: " + ", ".join(bad) + " since boot - check 'journalctl -k'.") if bad
                      else (f"Tainted={t} (third-party/unsigned modules)" if t else "Kernel not tainted."),
                      evidence=f"/proc/sys/kernel/tainted={t}"))
    lp = k.get("livepatch") or ""
    kp = k.get("kpatch") or ""
    out.append(Result("KER-002", "kernel", "Kernel live patching", "info", "info",
                      ("Livepatch: " + lp) if lp else (f"kpatch: {kp} patches enabled" if kp else
                      "No live patching - kernel fixes need a reboot (NovaShield can reboot in the maintenance window).")))
    installed = k.get("installed") or []
    out.append(Result("KER-005", "kernel", "Running kernel", "info", "info",
                      f"{k['running']} ({k.get('version', '')[:60]}). Installed: {', '.join(installed[-4:])}"
                      + (f". Lockdown: {k['lockdown']}" if k.get("lockdown") else "")))
    return out


# =========================================================================== change detection (drift)

# What NovaShield itself puts where programs are started from, by its checksum: the check of the size of the WAF's log, the
# Active Shield at boot and the module that the sysctl settings need by then (cksum, MD5, SHA-1, SHA-256 - whatever this server's list has).
OWN_STARTS = {f"{path}|{h}" for path, sums in {
    "/etc/cron.d/novashield-waf-log": ("3821986651", "75a910841645313a0bbeb4e71206cd1f", "1db81e815bf79d5f0c35be4361b58362d175012a",
                                           "125465294db04d305fac3e5075d1a4076c2a034c3aa792fccebd8e088f3cc608"),
    "/etc/systemd/system/novashield-waf-log.service": ("159820be1e130096877275a16d54cd8e", "aa5ecc1ee2002eb950c4e5808b6acacaa38f4869b7bc6344c70da3b613c8f7f0"),
    "/etc/systemd/system/novashield-shield.service": ("3b3667e3b5fc8e21a52dc8b3fc682754", "867dfd3ecab316f6c24311eb8d0af14c17bce608171b6f5b81a21c36b093b795"),
    "/etc/modules-load.d/90-novashield.conf": ("65a23fdacaecc29912d86ebbd1256077", "606849a6268225b5bf3072abcacc4a6efe88be89",
                                               "9173c5c4cc83e34687e47395a277a850fc2a484925b542a81a16db7eef53c5c9"),
    "/etc/systemd/system/novashield-visitors.service": ("4724e45517b33ec8bd81c6adefccb096", "ebf54fa91214831e170925ba5dadde43b18b08fe1410d52136273f35f06eb233"),
}.items() for h in sums}


def _open_ports(facts: dict[str, Any]) -> set[str]:
    """Each open port with each program that holds it."""
    return {_port(l, p) for l in facts.get("listening", []) if l.get("exposed") for p in _holders(l)}


def _new_ports(now: dict[str, Any], before: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The open ports that none of the programs held at the last scan that hold them now. (A mail server's master is always there, its
    smtpd comes and goes.) An earlier version stored any one program of a port: another one that was running then may have held it as well."""
    old, ran = _open_ports(before), set(before.get("process_names", []))
    unsure = {(l["proto"], l["port"]) for l in before.get("listening", []) if l.get("exposed") and l.get("process") and "all_programs" not in before}
    return {_port(l, _holders(l)[0]): l for l in now.get("listening", []) if l.get("exposed") and old.isdisjoint(_port(l, p) for p in _holders(l))
            and not ((l["proto"], l["port"]) in unsure and ran & set(_holders(l)))}


def _units(persistence: dict[str, Any]) -> set[str]:
    """The services that start by themselves. That of a snap has the number of its revision in its name, another one after every update."""
    return {re.sub(r"^(snap-.+)-x?\d+\.mount$", r"\1.mount", u) for u in persistence.get("enabled_units", [])}


def there(facts: dict[str, Any]) -> dict[str, set[str]]:
    """What the server has now of the things that the checks below find new (Result.items)."""
    p = facts.get("persistence", {})
    files = [*p.get("starts", []), *(p.get("cron", []) if "starts" not in p or "starts" in (facts.get("incomplete") or {}).get("persistence", []) else [])]
    return {"CHG-001": {f"{k['user']}: {k['fingerprint']}" for k in facts.get("ssh_keys", [])},
            "CHG-002": set(facts.get("accounts", {}).get("shell_users", [])), "CHG-003": _open_ports(facts),
            "CHG-004": _units(p) | {x.rpartition("|")[0] for x in files}, "CHG-005": set(p.get("suid", []))}


def _autostart(now: dict[str, Any], before: dict[str, Any], unknown: list[str], elsewhere: set[str], unread: bool) -> Result:
    """Services that start by themselves, and files that start programs. ``elsewhere``: files another check compares, ``unread``: no scan
    has seen all of these files yet."""
    both = "starts" in now and "starts" in before and "starts" not in unknown
    files, old = (set(p.get("starts" if both else "cron", [])) for p in (now, before))
    changed = sorted({x.rpartition("|")[0] for x in files - old - OWN_STARTS} - elsewhere)
    own = {x.rpartition("|")[0].rpartition("/")[2] for x in OWN_STARTS & set(now["starts"])} if "starts" in now else {"novashield-waf-log.service"}
    units = [] if "enabled_units" in unknown else sorted(_units(now) - _units(before) - own)
    detail, evidence = "", [*changed, *(f"service {u}" for u in units)]
    if changed or units:
        detail = ("New or changed is something that starts programs: at set times, at boot, at a login or together with another program. "
                  "Attackers use this to stay. Make sure that it was you, or a program you installed.")
    elif "starts" not in now:
        detail = ("Compared are the crontabs, /etc/cron.d and the names of the services that start by themselves. With a newer gate on this server "
                  "(Fleet state) also cron.daily and the like, the content of services, login scripts, PAM, udev rules and more.")
    elif unread:
        detail = ("No scan so far could read all files that start programs: only the crontabs, /etc/cron.d and the names of the services that start "
                  "by themselves are compared.")
    elif not both:
        evidence = [x.rpartition("|")[0] for x in now["starts"]]
        detail = ("From now on NovaShield compares files that start programs - cron, services, login scripts, PAM, udev rules and more - when they are "
                  f"not as a package brought them ({len(now['starts'])} here). What is there now is taken as known - have a look at it once.")
    return Result("CHG-004", "integrity", "New/changed cron jobs or autostart services", "medium", "warn" if changed or units else "pass", detail,
                  evidence=_all(evidence), items=changed + units)


def _unexplained(path: str, now: dict[str, Any], before: dict[str, Any]) -> str:
    """Why no update of its package explains that this program has changed ("": one does)."""
    if not (now.get("verify_tool") and now.get("verify_done")):
        return "the packages could not be verified" if now.get("verify_tool") else "no package database NovaShield reads"
    if bare(path) in {bare(m["path"]) for m in now.get("modified", []) if m.get("content") and not m.get("config")}:
        return "not as its package brought it"
    if "owners" not in now:
        return ""
    owner = now["owners"].get(bare(path))
    if not owner:
        return "it belongs to no package"
    return f"{owner} is the version it was before" if (before.get("owners") or {}).get(bare(path)) == owner else ""


@check()
def drift(ctx: Context) -> list[Result]:
    prev = ctx.previous
    if not prev or "sshd" not in prev:
        return []
    out: list[Result] = []
    cur_keys = {(k["user"], k["fingerprint"]): k for k in ctx.facts.get("ssh_keys", [])
                if not (ctx.sensor_key and (k["user"], k["fingerprint"]) == (ctx.connect_user, ctx.sensor_key))}
    old_keys = {(k["user"], k["fingerprint"]) for k in prev.get("ssh_keys", [])}
    unknown = prev.get("incomplete") or {}  # lists the previous scan could not read completely: nothing to compare with
    new_keys = [cur_keys[k] for k in cur_keys if k not in old_keys and k[0] not in unknown.get("ssh_keys", [])]
    out.append(Result("CHG-001", "integrity", "New SSH keys since last scan", "high", "warn" if new_keys else "pass",
                      "New authorized_keys entries appeared. Attackers add keys for persistent access - confirm each one." if new_keys else "",
                      evidence=_all([f"{k['user']}: {k['fingerprint']} {k.get('comment', '')}" for k in new_keys]),
                      items=[f"{k['user']}: {k['fingerprint']}" for k in new_keys]))
    new_users = sorted(set(ctx.facts.get("accounts", {}).get("shell_users", [])) - set(prev.get("accounts", {}).get("shell_users", [])))
    out.append(Result("CHG-002", "integrity", "New login accounts since last scan", "medium", "warn" if new_users else "pass",
                      "New accounts with a login shell were created." if new_users else "", evidence=", ".join(new_users), items=new_users))
    found, decoys = {p: l for p, l in _new_ports(ctx.facts, prev).items() if l["proto"] not in unknown.get("listening", [])}, _decoys(ctx)
    own = {p for p, l in found.items() if l["proto"] == "tcp" and l["port"] in decoys}
    new_ports = sorted(found.keys() - own)
    out.append(Result("CHG-003", "integrity", "New listening ports since last scan", "medium", "warn" if new_ports else "pass",
                      "New services are listening on the network (could be a new deployment or a backdoor)." if new_ports else "",
                      evidence=_with_decoys(", ".join(_port(found[p], ", ".join(_holders(found[p]))) for p in new_ports), {found[p]["port"] for p in own}), items=new_ports))
    cp, pp = ctx.facts.get("persistence", {}), prev.get("persistence", {})
    ci, pi = ctx.facts.get("integrity") or {}, prev.get("integrity") or {}
    out.append(_autostart(cp, pp, unknown.get("persistence", []), set(ci.get("files") or ()) if pi.get("files") else set(),
                          "starts" in (ctx.facts.get("incomplete") or {}).get("persistence", [])))
    new_suid = [] if "suid" in unknown.get("persistence", []) else sorted(set(cp.get("suid", [])) - set(pp.get("suid", [])))
    out.append(Result("CHG-005", "integrity", "New SUID binaries since last scan", "high", "warn" if new_suid else "pass",
                      "New setuid-root programs appeared - a common privilege-escalation backdoor." if new_suid else "",
                      evidence=_all(new_suid, ", "), items=new_suid))
    if ci.get("files") and pi.get("files"):
        own = ctx.settings.get("_own_changes") or set()  # what NovaShield's playbooks wrote is no news (runner.own_changes)
        changed = sorted(p for p, h in ci["files"].items() if p in pi["files"] and pi["files"][p] != h and p not in own)
        added = sorted(p for p in ci["files"] if p not in pi["files"] and p not in own)
        removed = sorted(p for p in pi["files"] if p not in ci["files"] and p not in own)
        touched = changed + added + removed
        sensitive = [p for p in touched if p.startswith(("/etc/sudoers", "/etc/pam.d/", "/etc/ld.so.preload", "/etc/ssh/"))]
        out.append(Result("CHG-007", "integrity", "Critical system files changed since last scan", "high" if sensitive else "medium",
                          "warn" if touched else "pass",
                          "Security-relevant configuration changed (accounts, sudo, PAM, SSH, shell startup files). Make sure every "
                          "change was made by you or a NovaShield playbook." if touched else
                          f"Changed by a NovaShield playbook, and by nobody since: {', '.join(sorted(own))}" if own else "",
                          evidence=_all([f"changed {p}" for p in changed] + [f"new {p}" for p in added] + [f"removed {p}" for p in removed]),
                          items=touched))
    if ci.get("bins") and pi.get("bins"):
        # Not there before: its package was just installed - or it is another file now, through a link or as the first one in the PATH
        changed_bins = sorted(p for p, h in ci["bins"].items() if (pi["bins"][p] != h if p in pi["bins"] else "owners" in ci and bare(p) not in ci["owners"]))
        why = {p: w for p in changed_bins if (w := _unexplained(p, ci, pi))}
        if changed_bins:
            out.append(Result("CHG-008", "integrity", "System binaries changed since last scan", "high" if why else "info",
                              "warn" if why else "info",
                              "Core programs (sudo, ssh, ps, ls ...) changed or are another file now. NovaShield cannot check them here: it reads the "
                              f"package databases of dpkg, rpm and apk. The usual cause is an update of {'DSM' if _dsm(ctx) else 'the system'}. If there was "
                              "none, assume that somebody replaced them." if why and not ci.get("verify_tool") else
                              "Core programs (sudo, ssh, ps, ls ...) changed or are another file now, and not through an update of their packages. "
                              "Replaced binaries are a classic rootkit technique." if why else
                              "Core programs were replaced by package updates (verified against the package database)." if "owners" in ci else
                              "Core programs changed. The packages that were verified are unmodified - the gate on this server is older and does not say "
                              "whether these programs are among them. Update it (Fleet state).",
                              evidence=_all([f"{p} ({w})" for p, w in why.items()] or changed_bins, ", "), items=list(why) or changed_bins))
    names = lambda f: {c["name"] for c in f.get("containers", {}).get("containers", [])}  # noqa: E731
    new_ctrs = sorted(names(ctx.facts) - names(prev))
    if new_ctrs:
        out.append(Result("CHG-006", "integrity", "New containers since last scan", "info", "info", evidence=", ".join(new_ctrs[:20])))
    return out


# =========================================================================== integrity

MALWARE_PROCS = {"xmrig", "xmr-stak", "kinsing", "kdevtmpfsi", "kthreaddk", "minerd", "cpuminer", "watchbog",
                 "kerberods", "dbused", "sysrv", "xmrigdaemon", "cryptonight", "nanominer", "t-rex",
                 "lolminer", "phoenixminer", "kworkerds", "networkservice", "sysupdate", "tsm64", "c3pool_miner"}


@check(kind="linux")
def integrity(ctx: Context) -> list[Result]:
    names = {n.strip().lower() for n in ctx.facts.get("process_names", [])}
    hits = sorted(names & MALWARE_PROCS)
    out = [Result("INT-001", "integrity", "Known malware / cryptominer processes", "critical", "fail" if hits else "pass",
                  "Processes with names of known cryptominers/botnets are running. Assume compromise." if hits else
                  "No known malicious process names.", evidence=", ".join(hits), items=hits,
                  remediation="Isolate the host, investigate persistence (cron, systemd, authorized_keys), rebuild from a clean image.")]
    tmpx = ctx.facts.get("files", {}).get("tmp_executables", [])
    if "files" in ctx.facts:
        out.append(Result("INT-002", "integrity", "Executable files in temp directories", "medium", "warn" if tmpx else "pass",
                          "Malware droppers often place binaries in /tmp, /var/tmp or /dev/shm." if tmpx else "",
                          evidence=", ".join(tmpx[:10]), items=[next((d for d in ("/dev/shm", "/var/tmp") if f.startswith(d)), "/tmp") for f in tmpx]))
    integ = ctx.facts.get("integrity")
    if integ is not None:
        sysdirs = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/lib/", "/lib64/", "/usr/lib64/", "/usr/libexec/")
        bad = [m["path"] for m in integ.get("modified", []) if m.get("content") and not m.get("config") and m["path"].startswith(sysdirs)]
        if integ.get("verify_tool") and (bad or integ.get("verify_done")):  # (one that was not finished: what it found counts)
            out.append(Result("INT-003", "integrity", "System programs match their packages", "critical", "fail" if bad else "pass",
                              (f"{len(bad)} program/library file(s) of core packages (ssh, sudo, coreutils, PAM, libc ...) differ from what "
                               f"the package installed ({integ['verify_tool']} verification). Unless you patched them yourself, assume a rootkit."
                               if bad else f"Core packages verified with {integ['verify_tool']}: no modified programs or libraries"
                               + (f" ({', '.join(integ['verified'][:60])})." if integ.get("verified") else ".")),
                              evidence=", ".join(bad[:15]), items=bad,
                              remediation="Isolate the host. Compare with a known-good system, reinstall the affected packages from "
                                          "trusted media and investigate how the attacker got in - or rebuild the server."))
        else:
            out.append(Result("INT-003", "integrity", "System programs match their packages", "medium", "na",
                              "No package verification available (dpkg, rpm or apk) or it did not finish."))
        pre = integ.get("preload") or []
        out.append(Result("INT-004", "integrity", "Libraries force-loaded into every process (/etc/ld.so.preload)", "high",
                          "fail" if pre else "pass",
                          "Every program loads these libraries first. Userland rootkits use this to hide processes, files and "
                          "network connections." if pre else "No global preload libraries.", evidence=", ".join(pre), items=pre,
                          remediation="Unless you installed this yourself (rare), treat the host as compromised: inspect the library, "
                                      "remove the entry from a rescue system and rebuild."))
    long = ctx.facts.get("too_long")
    if long:
        out.append(Result("INT-005", "integrity", "Some lists of this server are too long to be read completely", "low", "warn",
                          "NovaShield reads only a part of them (up to 1 MB and 20,000 lines). What was left out is in no other finding.",
                          evidence=", ".join(long),
                          remediation="See on the server what fills them - for example the authorized_keys files of the accounts (ssh keys), "
                                      "'ss -tulpn' (listening), 'ufw status' (firewall), 'df' (disks, inodes) or 'fail2ban-client status'."))
    return out


# =========================================================================== web application firewall


@check(kind="linux")
def waf(ctx: Context) -> list[Result]:
    w = ctx.facts.get("websites") or {}
    servers = [x.split("|")[0] for x in w.get("servers", []) if x.split("|")[0] in ("nginx", "apache2", "httpd")]
    if not servers:
        return []
    mode = (w.get("waf_mode") or "").lower()
    own = w.get("waf_own") or w.get("waf_policy")  # NovaShield's WAF - or a ModSecurity somebody configured on the server
    if not w.get("waf"):
        return [Result("WAF-001", "exposure", "Web application firewall", "medium", "fail",
                       f"{', '.join(servers)} serves {len(w.get('domains', [])) or 'your'} site(s) without a WAF. Attacks hidden in POST "
                       "bodies, cookies or headers (SQL injection, XSS, RCE) reach your applications unchecked.",
                       remediation="Run the 'Web application firewall (ModSecurity + OWASP CRS)' playbook in detection mode, review "
                                   "the alerts in Active Shield, then switch it to blocking.", playbook="waf_modsecurity")]
    if mode == "detectiononly":
        return [Result("WAF-001", "exposure", "Web application firewall", "low", "warn",
                       "ModSecurity runs in detection mode - attacks are logged but not blocked.",
                       remediation="When the alerts look right (no false positives for your apps), switch the WAF policy to "
                                   "blocking (Active Shield → WAF policy) and roll it out." if own else
                                   "This ModSecurity was configured on the server: set 'SecRuleEngine On' there when its alerts look right.",
                       playbook="waf_modsecurity")] + _waf_policy_drift(ctx, w)
    if mode == "off":
        return [Result("WAF-001", "exposure", "Web application firewall", "medium", "fail", "ModSecurity is installed but its rule engine is off.",
                       playbook="waf_modsecurity")]
    return [_pass("WAF-001", "exposure", "Web application firewall", "medium", f"ModSecurity blocking ({', '.join(w['waf'])}).")] \
        + _waf_policy_drift(ctx, w)


def _waf_policy_drift(ctx: Context, w: dict[str, Any]) -> list[Result]:
    from ..remediation.playbooks import PlaybookError, waf_policy_hash, waf_rules_of, waf_waits

    try:
        want = waf_policy_hash(ctx.settings.get("waf_policy") or {})
    except PlaybookError:
        return []
    have = w.get("waf_policy") or ""
    if not (have or w.get("waf_own")):
        return [Result("WAF-002", "exposure", "ModSecurity with its own configuration", "info", "info",
                       "This ModSecurity was not set up by NovaShield. The central WAF policy and its roll-out leave it alone, and its hits do not show "
                       "in Active Shield.", remediation="To put it under the central policy (Apache), run the WAF playbook with 'Take over an existing ModSecurity'.")]
    have = "" if have == "none" else have
    if have == want and w.get("waf_edited"):
        return [Result("WAF-002", "exposure", "WAF settings were changed on the server", "medium", "warn",
                       "NovaShield's ModSecurity file names the central policy, but its content was edited by hand on the "
                       "server (rule exclusions or engine settings may differ).",
                       remediation="Check who changed it, then roll the policy out again (Active Shield → WAF policy).",
                       playbook="waf_modsecurity")]
    if have == want and w.get("waf_first"):
        return [Result("WAF-002", "exposure", "WAF installed in detection mode (first installation)", "low", "warn",
                       "The first installation only detects, so a rule set that does not suit the apps cannot take the sites "
                       "down. The policy says block.",
                       remediation="Review the WAF hits (Active Shield), add exclusions for false positives, then roll out again.",
                       playbook="waf_modsecurity")]
    if have == want:
        return [_pass("WAF-002", "exposure", "WAF follows the central policy", "low", f"policy {want}")]
    if old := waf_rules_of(ctx.settings.get("waf_policy") or {}, have):
        why = waf_waits(ctx.settings.get("waf_policy") or {}, w.get("waf_mode") or "", old)
        return [Result("WAF-002", "exposure", "WAF has older base rules", "low", "warn",
                       "The settings are those of the central policy, but NovaShield's base rules on this server are from an older version"
                       + (": limits for large requests and checks for bodies that cannot be read are missing." if old < 2 else
                          ". The present ones need less time and less room in the log for large requests on nginx."),
                       remediation=(f"They come with your next roll-out, because {why}: " if why else
                                    "NovaShield writes them again by itself where it may run playbooks (see Jobs). Otherwise: ") + "Active Shield → WAF policy → Roll out.",
                       playbook="waf_modsecurity")]
    return [Result("WAF-002", "exposure", "WAF differs from the central policy", "low", "warn",
                   "This server's ModSecurity settings or rule exclusions are not the ones in Active Shield → WAF policy "
                   + ("(it was configured by hand or with per-server values)." if not have else f"(server: {have}, policy: {want})."),
                   remediation="Active Shield → WAF policy → Roll out, or run the WAF playbook with 'Use the central WAF policy'.",
                   playbook="waf_modsecurity")]


@check(kind="linux")
def samba_smb1(ctx: Context) -> list[Result]:
    w = ctx.facts.get("websites") or {}
    ver = w.get("samba") or ""
    if not ver:
        return []
    mp = (w.get("samba_min_protocol") or "").split("=")[-1].strip().upper()
    m = re.search(r"(\d{1,9})\.(\d{1,9})", ver)
    old_default = bool(m) and (int(m.group(1)), int(m.group(2))) < (4, 11)
    smb1 = mp in ("NT1", "CORE", "COREPLUS", "LANMAN1", "LANMAN2") or (not mp and old_default)
    if smb1:
        return [Result("SMB-001", "network", "Samba allows SMBv1", "critical", "fail",
                       "SMBv1 is insecure by design (no encryption, weak signing, the protocol of EternalBlue-class attacks). "
                       + ("Samba before 4.11 allows it by default." if not mp else f"smb.conf sets the minimum to {mp}."),
                       evidence=f"{ver.strip()}; server min protocol = {mp or 'default'}",
                       remediation="In /etc/samba/smb.conf [global]: server min protocol = SMB2_10 (or SMB3), then restart smbd. "
                                   "Update Samba if it is older than 4.11.")]
    return [_pass("SMB-001", "network", "Samba allows SMBv1", "critical", f"{ver.strip()}: minimum protocol {mp or 'SMB2 (default)'}.")]


# =========================================================================== certificates on the server


@check(kind="linux")
def server_certs(ctx: Context) -> list[Result]:
    c = ctx.facts.get("certs")
    if not c:
        return []
    out: list[Result] = []
    certs = c.get("certs") or []
    if certs:
        expired = [x for x in certs if x["days_left"] is not None and x["days_left"] < 0]
        soon = [x for x in certs if x["days_left"] is not None and 0 <= x["days_left"] < 14]
        later = [x for x in certs if x["days_left"] is not None and 14 <= x["days_left"] < 30]
        if expired:
            sev, st, msg = "critical", "fail", f"{len(expired)} certificate(s) used by the web server have EXPIRED."
        elif soon:
            sev, st, msg = "high", "fail", f"{len(soon)} certificate(s) expire within 14 days."
        elif later:
            sev, st, msg = "medium", "warn", f"{len(later)} certificate(s) expire within 30 days."
        else:
            sev, st = "high", "pass"
            msg = f"{len(certs)} certificate(s) on disk, the next expires in {min(x['days_left'] for x in certs if x['days_left'] is not None)} days." \
                if any(x["days_left"] is not None for x in certs) else f"{len(certs)} certificate(s) on disk."
        bad = expired + soon + later
        out.append(Result("CRT-001", "exposure", "Certificates used by the web server", sev, st, msg,
                          evidence="; ".join(f"{x['path']} ({x['days_left']} days, {x['subject']})" for x in (bad or certs)[:8]),
                          items=[f"{x['path']} {what}" for what, group in (("expired", expired), ("expires within 14 days", soon), ("expires within 30 days", later))
                                 for x in group],
                          remediation="Renew them (certbot renew / your ACME client) and reload the web server. Certificates "
                                      "behind a CDN like Cloudflare are only visible here, not from the internet."))
    if c.get("letsencrypt"):
        renew = c.get("renew") or []
        out.append(Result("CRT-002", "exposure", "Let's Encrypt automatic renewal", "high", "pass" if renew else "fail",
                          f"Renewal runs via {', '.join(renew)}." if renew else
                          "Let's Encrypt certificates are installed but no certbot timer or cron job renews them - they expire after 90 days.",
                          remediation="systemctl enable --now certbot.timer (or add 'certbot renew -q' to cron) and test with certbot renew --dry-run."))
    return out


# =========================================================================== internet view (Shodan InternetDB)


@check(kind="any")
def internet_view(ctx: Context) -> list[Result]:
    from .internetdb import BAD_TAGS, EOL_TAGS, RISKY_PORTS

    views = [v for v in ctx.facts.get("internet_view") or [] if not v.get("error")]
    if not views:
        return []
    out: list[Result] = []
    seen = [(v["ip"], p) for v in views for p in v.get("ports", [])]
    decoys = _decoys(ctx) & RISKY_PORTS.keys() & {p for _, p in seen}
    risky = [(ip, p) for ip, p in seen if p in RISKY_PORTS and p not in decoys]
    out.append(Result("EXP-101", "exposure", "Ports internet scanners know about", "high" if risky else "info",
                      "fail" if risky else "info",
                      ("Internet-wide scanners (Shodan) list services on this address that should never face the internet: "
                       + ", ".join(f"{p} {RISKY_PORTS[p]}" for _, p in risky[:8]) + ". Attackers query the same databases."
                       if risky else ("Visible to internet scanners: " + ", ".join(f"{ip}:{p}" for ip, p in seen[:20]) if seen else
                                      "Internet scanners list no open ports for this address.")),
                      evidence=_with_decoys(", ".join(f"{ip}:{p}" for ip, p in seen[:30]), decoys), items=[f"port {p}" for _, p in risky],  # the address may change every day
                      remediation="Close these ports in the firewall / router (port forwarding) or restrict them to a VPN."))
    vulns = sorted({c for v in views for c in v.get("vulns", [])})
    out.append(Result("EXP-102", "exposure", "Known vulnerabilities visible from the internet", "high", "warn" if vulns else "pass",
                      (f"Shodan matches {len(vulns)} CVE(s) to the software versions your public services announce. "
                       "It guesses from banners, so some may already be patched - but attackers see the same list."
                       if vulns else "No CVEs inferred from your public service banners."),
                      evidence=", ".join(vulns[:25]), items=vulns,
                      remediation="Update the exposed services and hide version banners (server_tokens off, ServerTokens Prod)."))
    tags = sorted({t for v in views for t in v.get("tags", [])})
    bad = [t for t in tags if t in BAD_TAGS]
    eol = [t for t in tags if t in EOL_TAGS]
    if bad:
        out.append(Result("EXP-103", "exposure", "Address flagged as compromised or malicious", "critical", "fail",
                          f"Internet scanners tag this address as {', '.join(bad)}. It may be infected or have been abused before.",
                          evidence=", ".join(tags), items=bad, remediation="Investigate the system immediately (processes, persistence, outgoing connections)."))
    else:
        out.append(_pass("EXP-103", "exposure", "Address flagged as compromised or malicious", "critical", "No internet scanner reports this address."))
    if eol:
        out.append(Result("EXP-104", "exposure", "End-of-life software visible from the internet", "medium", "warn",
                          "Scanners detect unsupported software versions on this address - they no longer get security fixes.",
                          evidence=", ".join(eol + [c for v in views for c in v.get("cpes", [])][:10])))
    return out


# =========================================================================== exposure (external, any host kind)


@check(kind="any")
def exposure(ctx: Context) -> list[Result]:
    ext = ctx.external
    if not ext:
        return []
    if ext.get("failed"):
        return [Result("EXP-012", "exposure", "Not checked from outside", "info", "na", "The scan from outside ended with an error - ports, certificates "
                       "and public files were not checked.", evidence=str(ext["failed"]))]
    out = []
    fw = ctx.facts.get("firewall") or {}
    open_ports: list[int] = ext.get("open_ports", [])
    own = _decoys(ctx) & set(open_ports)
    decoys = own & RISKY_SERVICES.keys()
    risky = [(p, RISKY_SERVICES[p]) for p in open_ports if p in RISKY_SERVICES and p not in decoys]
    if risky:
        order = ["critical", "high", "medium", "low"]
        worst = min((r[1][1] for r in risky), key=order.index)
        out.append(Result("EXP-001", "exposure", "Dangerous services reachable from the network", worst, "fail",
                          "These ports answered a TCP connection from NovaShield. If NovaShield sits outside your private network, "
                          "the internet can reach them too.",
                          evidence=_with_decoys(", ".join(f"{p}/tcp {name}" for p, (name, _) in risky), decoys), items=[f"{p}/tcp {name}" for p, (name, _) in risky],
                          remediation="Close or firewall these ports; bind services to localhost/VPN. A port that Docker publishes passes the "
                                      "firewall: publish it on 127.0.0.1 instead.",
                          playbook=None if fw.get("active") and fw.get("default_deny") else "firewall_policy"))
    else:
        out.append(_pass("EXP-001", "exposure", "Dangerous services reachable from the network", "high",
                         f"Reachable ports: {', '.join(map(str, open_ports)) or 'none'}", evidence=_with_decoys("", decoys)))
    if ext.get("smb1") is True:
        out.append(Result("EXP-011", "exposure", "SMBv1 enabled", "critical", "fail",
                          "This system accepts the SMBv1 protocol - insecure by design: no encryption, weak integrity protection, "
                          "and the protocol behind EternalBlue, WannaCry and NotPetya. Nothing current needs it.",
                          evidence=f"{ext.get('address')}:445 accepted the SMB1 dialect 'NT LM 0.12'",
                          remediation="Windows: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol. Samba: "
                                      "'server min protocol = SMB2_10' in smb.conf. NAS/routers (e.g. FRITZ!Box: Home Network → "
                                      "USB/Storage → disable 'SMB1'): switch SMBv1 off in the device settings."))
    elif ext.get("smb1") is False or 445 not in open_ports:
        out.append(_pass("EXP-011", "exposure", "SMBv1 enabled", "critical", "Port 445 refuses the SMB1 dialect." if 445 in open_ports else "Port 445 does not answer."))
    expected = set(ext.get("expected_ports") or [])
    if expected:
        unexpected = sorted(set(open_ports) - expected - own)
        out.append(Result("EXP-007", "exposure", "Unexpected open ports", "medium", "fail" if unexpected else "pass",
                          "Ports are reachable that are not in this host's expected list." if unexpected else "Only expected ports are reachable.",
                          evidence=_with_decoys(", ".join(map(str, unexpected)), own - expected), items=[f"port {p}" for p in unexpected]))
    for t in ext.get("tls", []):
        label = f"{t['host']}:{t['port']}" + (f" {t['starttls'].upper()} STARTTLS" if t.get("starttls") else "")
        if t.get("error") and not t.get("not_after"):
            out.append(Result("EXP-002", "exposure", f"TLS certificate ({label})", "medium", "warn", f"TLS handshake failed: {t['error']}"))
            continue
        days = t.get("days_left")
        if days is not None and days < 0:
            sev, st, msg = "critical", "fail", f"Certificate EXPIRED {-days} days ago."
        elif days is not None and days < 14:
            sev, st, msg = "high", "fail", f"Certificate expires in {days} days."
        elif days is not None and days < 30:
            sev, st, msg = "medium", "warn", f"Certificate expires in {days} days."
        elif not t.get("valid"):
            sev, st, msg = "medium", "fail", f"Certificate not trusted: {t.get('verify_error', 'invalid')}"
        else:
            sev, st, msg = "high", "pass", f"Valid, expires in {days} days ({t.get('issuer', '')})."
        if st == "pass" and not t.get("hostname_checked", True):
            msg += " Chain trusted; the name could not be checked (address only)."
        out.append(Result("EXP-002", "exposure", f"TLS certificate ({label})", sev, st, msg,
                          evidence=f"subject={t.get('subject', '')} not_after={t.get('not_after', '')} protocol={t.get('protocol', '')}"
                                   + (f" names={','.join(t['sans'][:6])}" if t.get("sans") else ""),
                          remediation="Renew automatically (e.g. certbot/ACME) and monitor expiry."))
        weak = []
        if t.get("key") == "RSA" and t.get("key_bits") and t["key_bits"] < 2048:
            weak.append(f"RSA {t['key_bits']}-bit key")
        if t.get("key") == "DSA":
            weak.append("DSA key")
        if (t.get("sig_hash") or "").lower() in ("sha1", "md5"):
            weak.append(f"{t['sig_hash'].upper()} signature")
        if weak:
            out.append(Result("EXP-010", "exposure", f"Weak certificate ({label})", "medium", "fail",
                              f"The certificate uses {', '.join(weak)} - browsers and clients reject or distrust these.",
                              remediation="Issue a new certificate with an RSA 2048+/ECDSA key and SHA-256 signature (any ACME client does this)."))
        if t.get("legacy_tls"):
            out.append(Result("EXP-003", "exposure", f"Legacy TLS versions ({label})", "medium", "fail",
                              f"Server accepts {', '.join(t['legacy_tls'])}.", remediation="Allow TLS 1.2+ only."))
    for h in ext.get("http", []):
        url = h["url"]
        if h.get("error"):
            continue
        headers = {k.lower(): v for k, v in (h.get("headers") or {}).items()}
        if url.startswith("http://"):
            redirects = h.get("status") in (301, 302, 307, 308) and headers.get("location", "").startswith("https://")
            if not redirects and 443 in open_ports:
                out.append(Result("EXP-005", "exposure", f"HTTP to HTTPS redirect ({url})", "low", "fail",
                                  "Plain HTTP is served instead of redirecting to HTTPS.",
                                  remediation="Redirect all HTTP requests to HTTPS."))
            continue
        missing = [n for n, k in (("HSTS", "strict-transport-security"), ("X-Content-Type-Options", "x-content-type-options"))
                   if k not in headers]
        if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
            missing.append("X-Frame-Options/CSP frame-ancestors")
        out.append(Result("EXP-004", "exposure", f"HTTP security headers ({url})", "low", "fail" if missing else "pass",
                          ("Missing: " + ", ".join(missing)) if missing else "Core security headers present.",
                          remediation="Add Strict-Transport-Security, X-Content-Type-Options: nosniff and frame protection in your web server/proxy."))
        leak = [f"{k}: {headers[k]}" for k in ("server", "x-powered-by", "x-aspnet-version") if k in headers and re.search(r"\d", headers[k])]
        if leak:
            out.append(Result("EXP-006", "exposure", f"Software version disclosure ({url})", "low", "fail",
                              "Version banners help attackers pick matching exploits.", evidence="; ".join(leak),
                              remediation="nginx: server_tokens off; Apache: ServerTokens Prod; PHP: expose_php Off.",
                              playbook="nginx_protection"))
        cookies = h.get("cookies") or []
        weak = [c["name"] for c in cookies if not (c.get("secure") and c.get("httponly"))]
        if weak:
            out.append(Result("EXP-009", "exposure", f"Cookie security flags ({url})", "low", "fail",
                              "Cookies without Secure/HttpOnly can be stolen via XSS or plain-HTTP downgrade.",
                              evidence=", ".join(weak[:10]), remediation="Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies."))
    leaks = ext.get("sensitive_files") or []
    probed = ext.get("sensitive_probed", 0)
    if leaks:
        out.append(Result("EXP-008", "exposure", "Sensitive files publicly downloadable", "critical", "fail",
                          "Secrets, source code or backups are downloadable. Bots scan for these continuously and exploit them within minutes.",
                          evidence=", ".join(f"{l['url']} ({l['status']}, {l['size']} bytes)" for l in leaks[:10]), items=[l["url"] for l in leaks],
                          remediation="Remove the files from the web root, rotate every secret they contain, and deny dotfiles in the web server. "
                                      "The NovaShield nginx protection blocks these paths.",
                          playbook="nginx_protection"))
    elif probed:
        out.append(_pass("EXP-008", "exposure", "Sensitive files publicly downloadable", "critical",
                         f"Checked {probed} well-known leak paths (.env, .git, backups ...) - none exposed."))
    left = ext.get("not_checked") or []
    if left or ext.get("incomplete"):
        why = [f"The scan {ext['incomplete']}."] if ext.get("incomplete") else []
        if left:
            why.append("NovaShield checks the domains set up in the web server that point to an address it knows for this server, "
                       "up to 10. These got no request - a name that points elsewhere may belong to somebody else.")
        out.append(Result("EXP-012", "exposure", "Not checked from outside", "info", "info", " ".join(why),
                          evidence=", ".join(f"{d['name']} ({d['why']})" for d in left[:15]) + (f" and {len(left) - 15} more" if len(left) > 15 else ""),
                          remediation="Your own sites behind a CDN or at another address: enter them under Edit -> Websites to check "
                                      "(only the websites entered there are checked then)." if left else ""))
    return out


# =========================================================================== health


@check(kind=("linux", "windows"))
def health(ctx: Context) -> list[Result]:
    return health_results(ctx.facts, ctx.settings)


_HEALTH_FNS = {"health", "integrity", "attack_activity"}


def health_results(facts: dict[str, Any], settings: dict[str, Any]) -> list[Result]:
    h = facts.get("health", {})
    if not h:
        return []
    s = settings or {}
    dw, dc = s.get("health_disk_warn", 85), s.get("health_disk_crit", 95)
    out: list[Result] = []

    rules = s.get("_disk_alarms") or {}  # per drive (Host.options["disk_alarms"]): own thresholds or no alarm

    def limits(mount: str, space: bool) -> tuple[float, float] | None:
        r = rules.get(mount) or {}
        if r.get("mode") == "off":
            return None
        if space and r.get("mode") == "custom":
            try:
                return float(r["warn"]), float(r["crit"])
            except (KeyError, TypeError, ValueError):
                pass
        return float(dw), float(dc)

    def disk_check(cid: str, title: str, rows: list[dict]) -> None:
        rows = [(d, lim) for d in rows for lim in [limits(str(d.get("mount", "")), cid == "HLT-001")] if lim is not None]
        crit = [d for d, (w, c) in rows if d["pct"] >= c]
        warn = [d for d, (w, c) in rows if w <= d["pct"] < c]
        rows = [d for d, _ in rows]
        if crit or warn:
            out.append(Result(cid, "health", title, "high" if crit else "medium", "fail",
                              "Full filesystems crash databases, block logins and stop logging.",
                              evidence=", ".join(f"{d['mount']} {d['pct']}%" for d in crit + warn), items=[str(d["mount"]) for d in crit + warn],
                              remediation="Free space (journalctl --vacuum-size, docker system prune, old logs/backups) or grow the volume."))
        elif rows:
            out.append(_pass(cid, "health", title, "medium", ", ".join(f"{d['mount']} {d['pct']}%" for d in rows[:6])))

    disk_check("HLT-001", "Disk space", facts.get("disks", []))
    disk_check("HLT-002", "Inode usage", [d for d in facts.get("inodes", []) if d.get("size")])

    if "mem_pct" in h:
        bad = h["mem_pct"] >= s.get("health_mem_warn", 90)
        out.append(Result("HLT-003", "health", "Memory pressure", "medium", "fail" if bad else "pass",
                          f"{h['mem_pct']}% of {h.get('mem_total_mb', '?')} MB RAM in use.",
                          remediation="Find the consumer (top processes below), add RAM or limit services." if bad else ""))
    if h.get("swap_total_mb"):
        bad = h.get("swap_pct", 0) >= s.get("health_swap_warn", 50)
        out.append(Result("HLT-004", "health", "Swap usage", "low", "warn" if bad else "pass", f"{h.get('swap_pct')}% swap used."))
    if h.get("load1") is not None:
        per_core = h["load1"] / max(1, h.get("nproc", 1))
        bad = per_core >= s.get("health_load_warn", 2.0)
        out.append(Result("HLT-005", "health", "CPU load", "medium", "fail" if bad else "pass",
                          f"Load {h['load1']:.2f} on {h.get('nproc')} cores ({per_core:.2f}/core), CPU {h.get('cpu_pct', '?')}% busy."))
    if "failed_units" in h:
        fu = h["failed_units"]
        out.append(Result("HLT-006", "health", "Failed system services", "medium", "fail" if fu else "pass",
                          f"{len(fu)} systemd units failed." if fu else "All services running.", evidence=", ".join(fu[:20]), items=fu,
                          remediation="systemctl status <unit>; journalctl -u <unit> -b"))
    loops = [r for r in facts.get("restarts", []) if (r.get("restarts") or 0) >= 5]
    if facts.get("restarts") is not None and "restarts" in facts:
        out.append(Result("HLT-007", "health", "Services in restart loops", "medium", "fail" if loops else "pass",
                          "These services crashed and were restarted repeatedly." if loops else "",
                          evidence=", ".join(f"{r['unit']} ({r['restarts']}x)" for r in loops[:15]), items=[r["unit"] for r in loops]))
    if h.get("zombies") is not None:
        z = h["zombies"]
        out.append(Result("HLT-008", "health", "Zombie processes", "low", "warn" if z >= 5 else "pass", f"{z} zombie processes."))
    if h.get("dstate") is not None:
        d = h["dstate"]
        out.append(Result("HLT-009", "health", "Processes blocked on I/O (D state)", "medium", "fail" if d >= 3 else "pass",
                          f"{d} processes in uninterruptible sleep" + (" - often failing disks or hung NFS." if d >= 3 else ".")))
    if h.get("oom_24h") is not None:
        o = h["oom_24h"]
        out.append(Result("HLT-010", "health", "Out-of-memory kills (24h)", "high", "fail" if o else "pass",
                          f"The kernel killed processes {o} times because RAM ran out." if o else "No OOM kills.",
                          remediation="Add memory/swap or set memory limits for the offending service."))
    if h.get("kernel_err_24h") is not None:
        k = h["kernel_err_24h"]
        out.append(Result("HLT-011", "health", "Kernel errors (24h)", "low", "warn" if k >= 10 else "pass",
                          f"{k} kernel error messages" + (" - check 'journalctl -k -p err' (hardware, disk, driver issues)." if k >= 10 else ".")))
    if h.get("rootfs_ro"):
        out.append(Result("HLT-012", "health", "Root filesystem read-only", "critical", "fail",
                          "The root filesystem is mounted read-only, usually after disk errors.",
                          remediation="Check dmesg for I/O errors, run fsck, check the disk."))
    elif "rootfs_ro" in h:
        out.append(_pass("HLT-012", "health", "Root filesystem read-only", "critical", "The root filesystem is writable."))
    ctrs = facts.get("containers", {}).get("containers", [])
    if ctrs:
        sick = [c for c in ctrs if c.get("health") == "unhealthy" or c.get("state") == "restarting"
                or (c.get("restarts") or 0) >= 5
                or (c.get("state") == "exited" and c.get("exit_code") not in (0, None) and c.get("restart_policy") not in ("", "no"))]
        out.append(Result("HLT-014", "health", "Unhealthy or crashing containers", "medium", "fail" if sick else "pass",
                          "Containers are unhealthy, crash-looping or died with an error." if sick else
                          f"{sum(1 for c in ctrs if c.get('state') == 'running')} containers running, none unhealthy.",
                          evidence=", ".join(f"{c['name']} ({c.get('health') or c.get('state')}, restarts {c.get('restarts')}, exit {c.get('exit_code')})" for c in sick[:12]),
                          items=[c["name"] for c in sick],
                          remediation="docker logs <name> --tail 100; docker inspect <name> --format '{{json .State}}'"))
    runaway = [p for p in facts.get("processes", {}).get("top_cpu", [])
               if (p.get("cpu") or 0) >= 90 and (p.get("etimes") or 0) >= 3600 and p.get("comm") not in ("ps",)]
    if facts.get("processes", {}).get("top_cpu"):
        out.append(Result("HLT-013", "health", "Runaway processes", "medium", "warn" if runaway else "pass",
                          "Processes burn a full CPU core for over an hour (hung loop, misconfiguration or cryptominer)."
                          if runaway else "No runaway processes.",
                          evidence=", ".join(f"{p['comm']} (pid {p['pid']}, {p['cpu']}% CPU, user {p['user']})" for p in runaway[:8])))
    return out
