# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Remediation playbooks: vetted, idempotent shell scripts with safety nets.

Every script runs as root on the target. Risky changes (firewall, SSH) arm a
dead-man's switch: unless NovaShield can open a *new* SSH connection afterwards
and confirm, the change is rolled back automatically after 120 seconds.
"""
from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Callable


class PlaybookError(ValueError):
    """Raised when a playbook must not run with the given parameters (safety refusal)."""


@dataclass
class Param:
    name: str
    label: str
    type: str  # bool | int | str | choice
    default: Any = None
    choices: list[str] = field(default_factory=list)
    help: str = ""


@dataclass
class Playbook:
    id: str
    title: str
    description: str
    risk: str  # low | medium | high
    category: str
    build: Callable[[dict[str, Any], dict[str, Any]], str]
    params: list[Param] = field(default_factory=list)
    defaults: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    confirm_reconnect: bool = False
    auto_safe: bool = False  # may run unattended via "auto-harden"
    fixes: list[str] = field(default_factory=list)
    admin_only: bool = False
    timeout: int = 1800

    def meta(self, info: dict[str, Any] | None = None) -> dict[str, Any]:
        params = [p.__dict__.copy() for p in self.params]
        if info is not None and self.defaults:
            d = self.defaults(info)
            for p in params:
                if p["name"] in d:
                    p["default"] = d[p["name"]]
        return {"id": self.id, "title": self.title, "description": self.description, "risk": self.risk,
                "category": self.category, "params": params, "confirm_reconnect": self.confirm_reconnect,
                "auto_safe": self.auto_safe, "fixes": self.fixes, "admin_only": self.admin_only}


PRELUDE = r"""set -u
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH
has() { command -v "$1" >/dev/null 2>&1; }
log() { echo "[novashield] $*"; }
if has apt-get; then PM=apt; elif has dnf; then PM=dnf; elif has yum; then PM=yum; elif has zypper; then PM=zypper; elif has apk; then PM=apk; elif has pacman; then PM=pacman; else PM=none; fi
APT_UPDATED=0
pkg_install() {
  case $PM in
    apt) [ $APT_UPDATED = 1 ] || { apt-get update -q >/dev/null 2>&1; APT_UPDATED=1; }; apt-get install -y -q "$@" ;;
    dnf) dnf install -y -q "$@" ;;
    yum) yum install -y -q "$@" ;;
    zypper) zypper -n -q install "$@" ;;
    apk) apk add -q "$@" ;;
    pacman) pacman -S --noconfirm --needed "$@" ;;
    *) log "no supported package manager"; return 1 ;;
  esac
}
svc_enable() { if [ -d /run/systemd/system ]; then systemctl enable --now "$1"; elif has rc-update; then rc-update add "$1" default; rc-service "$1" restart; else service "$1" restart; fi; }
svc_restart() { if [ -d /run/systemd/system ]; then systemctl restart "$1"; elif has rc-service; then rc-service "$1" restart; else service "$1" restart; fi; }
mkdir -p /var/backups/novashield && chmod 700 /var/backups/novashield
arm_rollback() {
  RB=/run/novashield-rollback-$NS_TOKEN.sh
  { echo 'sleep 120'
    echo "if [ -f /run/novashield-confirm-$NS_TOKEN ]; then rm -f /run/novashield-confirm-$NS_TOKEN \"\$0\"; exit 0; fi"
    cat
    echo 'echo "[novashield] automatic rollback executed"; rm -f "$0"'
  } > "$RB"
  chmod 700 "$RB"
  if has systemd-run && [ -d /run/systemd/system ] && systemd-run --quiet --unit "novashield-rollback-$NS_TOKEN" /bin/sh "$RB" >/dev/null 2>&1; then
    log "dead-man's switch armed (systemd, 120s)"
  elif has setsid; then
    setsid nohup /bin/sh "$RB" >>/var/log/novashield-rollback.log 2>&1 </dev/null &
    log "dead-man's switch armed (120s)"
  else
    nohup /bin/sh "$RB" >>/var/log/novashield-rollback.log 2>&1 </dev/null &
    log "dead-man's switch armed (120s)"
  fi
}
"""


def q(v: Any) -> str:
    return shlex.quote(str(v))


def _ports(value: Any) -> list[int]:
    if isinstance(value, list):
        items = value
    else:
        items = re.split(r"[\s,;]+", str(value or ""))
    out = []
    for it in items:
        it = str(it).strip()
        if not it:
            continue
        if not it.isdigit() or not 0 < int(it) < 65536:
            raise PlaybookError(f"invalid port: {it!r}")
        out.append(int(it))
    return sorted(set(out))


def _cidrs(value: Any, min_prefix4: int = 8, min_prefix6: int = 16) -> list[str]:
    """Networks for scripts: canonical form only (no scope IDs), nothing broader than /8 or /16."""
    from ..netutil import clean_net

    out = []
    for it in re.split(r"[\s,;]+", str(value or "")):
        if not it:
            continue
        net = clean_net(it, min_prefix4, min_prefix6)
        if net is None:
            raise PlaybookError(f"invalid or too broad network: {it[:60]!r}")
        out.append(net)
    return out


def _allow(info: dict[str, Any]) -> list[str]:
    """The Active Shield allowlist: it has the last word in every rule NovaShield writes, not only in the firewall."""
    return _cidrs(" ".join(info.get("allowlist") or []), 8, 16)[:2000]


def _nginx_allow(var: str, nets: list[str]) -> list[str]:
    """`geo` on the client address (after real_ip, where the site sets it up): 1 = allowlisted."""
    return [f"geo ${var} {{", "    default 0;"] + [f"    {n} 1;" for n in nets] + ["}"]


def _apache_allow(env: str, nets: list[str]) -> list[str]:
    """Lines that clear `env` again for allowlisted clients - they come after the lines that set it."""
    if not nets:
        return []
    expr = " || ".join(f"-R '{n}'" for n in nets)
    return ["# the Active Shield allowlist has the last word", "<IfModule mod_setenvif.c>", f'    SetEnvIfExpr "{expr}" ns_allow=1',
            f"    SetEnvIf ns_allow ^1$ !{env}", "</IfModule>"]


def _b(v: Any) -> bool:
    return v in (True, 1, "1", "true", "yes", "on")


# =========================================================================== updates


def build_security_updates(info, p) -> str:
    return PRELUDE + r"""
case $PM in
  apt)
    apt-get update -q
    has unattended-upgrade || pkg_install unattended-upgrades
    log "installing security updates (unattended-upgrade, security origins only)"
    unattended-upgrade -v 2>&1 | tail -n 150
    log "remaining security updates: $(apt-get -s dist-upgrade 2>/dev/null | grep '^Inst' | grep -ci -- '-security')"
    ;;
  dnf) dnf -y upgrade --security ;;
  yum) yum -y update --security ;;
  zypper) zypper -n patch --category security ;;
  apk) apk upgrade -U ;;
  pacman) pacman -Syu --noconfirm ;;
  *) log "unsupported system"; exit 10 ;;
esac
[ -f /var/run/reboot-required ] && log "a reboot is required to finish the update"
exit 0
"""


def build_all_updates(info, p) -> str:
    autoremove = "apt-get -y autoremove --purge" if _b(p.get("autoremove")) else "true"
    return PRELUDE + rf"""
case $PM in
  apt) apt-get update -q && apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade --with-new-pkgs && {autoremove} ;;
  dnf) dnf -y upgrade ;;
  yum) yum -y update ;;
  zypper) zypper -n update ;;
  apk) apk upgrade -U ;;
  pacman) pacman -Syu --noconfirm ;;
  *) log "unsupported system"; exit 10 ;;
esac
rc=$?
[ -f /var/run/reboot-required ] && log "a reboot is required to finish the update"
exit $rc
"""


DEBIAN_NEXT = {"10": ("buster", "bullseye"), "11": ("bullseye", "bookworm"), "12": ("bookworm", "trixie"), "13": ("trixie", "forky")}


def build_release_upgrade(info, p) -> str:
    """In-place upgrade to the next distribution release (Ubuntu, Debian). Runs detached from the SSH session."""
    if str(p.get("confirm") or "").strip() != "UPGRADE":
        raise PlaybookError("type UPGRADE in the confirmation field - a release upgrade cannot be rolled back, take a snapshot or backup first")
    os_ = info.get("os") or {}
    os_id, ver = os_.get("id", ""), os_.get("version_id", "")
    if (info.get("facts") or {}).get("proxmox"):
        raise PlaybookError("Proxmox VE has its own upgrade procedure (pveXtoY checklist) - follow the Proxmox upgrade guide")
    reboot = "1" if _b(p.get("reboot")) else "0"
    if os_id == "ubuntu":
        upgrade = r"""
grep -qE '^Prompt=never' /etc/update-manager/release-upgrades 2>/dev/null && { log "release upgrades are disabled (Prompt=never in /etc/update-manager/release-upgrades)"; exit 10; }
do-release-upgrade -c >/dev/null 2>&1 || { log "the release upgrader offers no new release for this system"; exit 10; }
UPG='do-release-upgrade -f DistUpgradeViewNonInteractive'
"""
    elif os_id == "debian":
        major = ver.split(".")[0]
        if major not in DEBIAN_NEXT:
            raise PlaybookError(f"no upgrade path known for Debian {ver}")
        cur, nxt = DEBIAN_NEXT[major]
        upgrade = rf"""
CUR={cur}; NEXT={nxt}
B=/var/backups/novashield/release-$NS_TOKEN; mkdir -p $B; cp -a /etc/apt/sources.list /etc/apt/sources.list.d $B/ 2>/dev/null
# only Debian's own sources move to the next release; third-party repositories keep theirs
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
  [ -f "$f" ] && sed -i -E "/(deb\.debian\.org|security\.debian\.org|ftp\.[a-z.]*debian\.org|debian-security)/ s/\b$CUR(-updates|-security|-backports|-proposed-updates)?\b/$NEXT\1/g" "$f"
done
for f in /etc/apt/sources.list.d/*.sources; do
  [ -f "$f" ] && grep -qE 'debian\.org' "$f" && sed -i -E "/^Suites:/ s/\b$CUR(-updates|-security|-backports)?\b/$NEXT\1/g" "$f"
done
if ! apt-get update -q; then
  log "apt-get update failed for $NEXT - restoring the previous sources"; cp -a $B/sources.list /etc/apt/ 2>/dev/null; cp -a $B/sources.list.d/. /etc/apt/sources.list.d/ 2>/dev/null; apt-get update -q; exit 1
fi
UPG="apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade --without-new-pkgs && apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade && apt-get -y autoremove"
"""
    else:
        raise PlaybookError(f"automatic release upgrades support Ubuntu and Debian; for {os_.get('pretty') or os_id} follow the vendor's upgrade guide")
    return PRELUDE + r"""
[ "$PM" = apt ] || { log "not an apt-based system"; exit 10; }
log "pre-flight checks ..."
apt-get update -q >/dev/null 2>&1
if [ -n "$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep '^Inst ')" ]; then
  log "the current release still has pending updates - install them first (playbook 'All updates'), reboot, then upgrade"; exit 1
fi
dpkg --audit 2>/dev/null | grep -q . && { log "dpkg reports broken packages (dpkg --audit) - fix them first"; exit 1; }
FREE=$(df -Pm / | awk 'NR==2{print $4}'); [ "${FREE:-0}" -ge 5000 ] || { log "at least 5 GB free space on / is needed (free: ${FREE} MB)"; exit 1; }
if mountpoint -q /boot 2>/dev/null; then BF=$(df -Pm /boot | awk 'NR==2{print $4}'); [ "${BF:-0}" -ge 200 ] || { log "/boot needs 200 MB free (free: ${BF} MB)"; exit 1; }; fi
HELD=$(apt-mark showhold 2>/dev/null | tr '\n' ' '); [ -n "$HELD" ] && log "note: held packages stay on their version: $HELD"
""" + upgrade + rf"""
LOG=/var/log/novashield-release-upgrade.log
cat > /run/novashield-upgrade-$NS_TOKEN.sh <<NSUPG
#!/bin/sh
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
echo "[novashield] release upgrade started \$(date)"
if sh -c "$UPG"; then echo "[novashield] RELEASE-UPGRADE-OK"; [ {reboot} = 1 ] && {{ echo "[novashield] rebooting"; sleep 5; systemctl reboot 2>/dev/null || reboot; }}
else echo "[novashield] RELEASE-UPGRADE-FAILED"; fi
NSUPG
chmod 700 /run/novashield-upgrade-$NS_TOKEN.sh
: > $LOG
# detached: a dropped SSH connection must never interrupt a release upgrade halfway
if has systemd-run && [ -d /run/systemd/system ]; then
  systemd-run --quiet --unit novashield-release-upgrade-$NS_TOKEN /bin/sh -c "/run/novashield-upgrade-$NS_TOKEN.sh >>$LOG 2>&1"
else
  setsid nohup /run/novashield-upgrade-$NS_TOKEN.sh >>$LOG 2>&1 </dev/null &
fi
log "upgrade running detached (log: $LOG) - this takes 15-60 minutes"
n=0
while [ $n -lt 1300 ]; do
  sleep 5; n=$((n+1))
  [ $((n % 12)) = 0 ] && tail -n 3 $LOG
  grep -q "RELEASE-UPGRADE-OK" $LOG && {{ tail -n 20 $LOG; log "release upgrade finished"; [ -f /var/run/reboot-required ] && log "a reboot is required to finish the update"; exit 0; }}
  grep -q "RELEASE-UPGRADE-FAILED" $LOG && {{ tail -n 40 $LOG; log "the release upgrade FAILED - see $LOG on the server"; exit 1; }}
done
log "still running after 108 minutes - check $LOG on the server"; exit 1
"""


def build_auto_updates(info, p) -> str:
    ar = "true" if _b(p.get("auto_reboot")) else "false"
    rt = str(p.get("reboot_time") or "03:30")
    if not re.match(r"^\d{2}:\d{2}$", rt):
        raise PlaybookError("reboot_time must be HH:MM")
    return PRELUDE + rf"""
case $PM in
  apt)
    pkg_install unattended-upgrades || exit 1
    cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
    cat > /etc/apt/apt.conf.d/52novashield-unattended <<'EOF'
// Managed by NovaShield
Unattended-Upgrade::Automatic-Reboot "{ar}";
Unattended-Upgrade::Automatic-Reboot-Time "{rt}";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
EOF
    [ -d /run/systemd/system ] && systemctl enable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1
    unattended-upgrade --dry-run >/dev/null 2>&1 && log "unattended-upgrades configured and working"
    ;;
  dnf)
    pkg_install dnf-automatic 2>/dev/null || pkg_install dnf5-plugin-automatic || exit 1
    F=/etc/dnf/automatic.conf
    [ -f $F ] || printf '[commands]\nupgrade_type = security\napply_updates = yes\n' > $F
    sed -i 's/^\s*apply_updates\s*=.*/apply_updates = yes/; s/^\s*upgrade_type\s*=.*/upgrade_type = security/' $F
    grep -q '^\s*reboot\s*=' $F && sed -i 's/^\s*reboot\s*=.*/reboot = {'when-needed' if ar == 'true' else 'never'}/' $F
    systemctl enable --now dnf-automatic.timer 2>/dev/null || systemctl enable --now dnf5-automatic.timer || exit 1
    log "dnf-automatic enabled (security updates)"
    ;;
  yum)
    pkg_install yum-cron || exit 1
    sed -i 's/^update_cmd.*/update_cmd = security/; s/^apply_updates.*/apply_updates = yes/' /etc/yum/yum-cron.conf
    svc_enable yum-cron
    ;;
  *) log "automatic updates for $PM are not supported - enable NovaShield auto-patching for this host instead"; exit 10 ;;
esac
"""


# =========================================================================== protection


def build_fail2ban(info, p) -> str:
    ports = ",".join(str(x) for x in (info.get("ssh_ports") or [22]))
    # canonical networks only, nothing broader than /16 (IPv4) or /48 (IPv6) - an allow-everything list is refused
    ignore = " ".join(dict.fromkeys(_cidrs(" ".join(filter(None, [info.get("ns_ip", ""), p.get("ignore_ips", "")])), 16, 48)
                                    + _allow(info)))  # + the Active Shield allowlist
    try:
        maxretry = int(p.get("maxretry") or 5)
    except (TypeError, ValueError) as exc:
        raise PlaybookError("maxretry must be a number") from exc
    if not 1 <= maxretry <= 20:
        raise PlaybookError("maxretry must be between 1 and 20")
    return PRELUDE + rf"""
if ! has fail2ban-client; then
  case $PM in
    dnf|yum) pkg_install epel-release >/dev/null 2>&1; pkg_install fail2ban || exit 1 ;;
    *) pkg_install fail2ban || exit 1 ;;
  esac
fi
BACKEND=auto
if [ ! -f /var/log/auth.log ] && [ ! -f /var/log/secure ] && has journalctl; then
  BACKEND=systemd
  [ "$PM" = apt ] && pkg_install python3-systemd >/dev/null 2>&1
fi
mkdir -p /etc/fail2ban/jail.d
cat > /etc/fail2ban/jail.d/novashield.local <<'EOF'
# Managed by NovaShield
[DEFAULT]
bantime = 1h
bantime.increment = true
bantime.maxtime = 1w
findtime = 10m
maxretry = {maxretry}
ignoreip = 127.0.0.1/8 ::1 {ignore}

[sshd]
enabled = true
port = {ports}
backend = NS_BACKEND
EOF
sed -i "s/^backend = NS_BACKEND$/backend = $BACKEND/" /etc/fail2ban/jail.d/novashield.local
svc_enable fail2ban >/dev/null 2>&1
svc_restart fail2ban
sleep 3
fail2ban-client status sshd || {{ log "fail2ban did not start"; journalctl -u fail2ban -n 20 --no-pager 2>/dev/null; exit 1; }}
"""


def _defaults_firewall(info: dict[str, Any]) -> dict[str, Any]:
    from ..scanner.checks import RISKY_SERVICES

    facts = info.get("facts") or {}
    ssh = set(info.get("ssh_ports") or [22])
    tcp = sorted({l["port"] for l in facts.get("listening", []) if l.get("exposed") and l["proto"] == "tcp"
                  and l["port"] not in RISKY_SERVICES and l["port"] not in ssh})
    udp = sorted({l["port"] for l in facts.get("listening", []) if l.get("exposed") and l["proto"] == "udp"
                  and l["port"] in (51820, 1194, 443, 41641)})  # common VPN/QUIC ports only
    return {"allow_tcp": ",".join(map(str, tcp)), "allow_udp": ",".join(map(str, udp))}


def build_firewall(info, p) -> str:
    ssh_ports = info.get("ssh_ports") or [22]
    allow_tcp = [x for x in _ports(p.get("allow_tcp")) if x not in ssh_ports]
    allow_udp = _ports(p.get("allow_udp"))
    sources = _cidrs(p.get("ssh_sources"))
    ns_ip = info.get("ns_ip") or ""
    if sources and not ns_ip:
        raise PlaybookError("NovaShield's own address is unknown yet - run a scan first before restricting SSH sources")
    v = lambda xs: " ".join(map(str, xs))  # noqa: E731
    return PRELUDE + rf"""
SSH_PORTS={q(v(ssh_ports))}; ALLOW_TCP={q(v(allow_tcp))}; ALLOW_UDP={q(v(allow_udp))}
SSH_SOURCES={q(" ".join(sources))}; NS_IP={q(ns_ip)}; RESET={1 if _b(p.get("reset_existing")) else 0}
BACKEND=""
if has ufw; then BACKEND=ufw
elif has firewall-cmd; then BACKEND=firewalld
elif [ "$PM" = apt ]; then pkg_install ufw && BACKEND=ufw
elif [ "$PM" = dnf ] || [ "$PM" = yum ]; then pkg_install firewalld && BACKEND=firewalld
fi
[ -n "$BACKEND" ] || {{ log "no supported firewall (ufw/firewalld) available"; exit 10; }}
log "backend: $BACKEND"
if [ "$BACKEND" = ufw ]; then
  WAS=inactive; ufw status 2>/dev/null | grep -q '^Status: active' && WAS=active
  tar czf /var/backups/novashield/ufw-$NS_TOKEN.tgz -C /etc ufw
  if [ "$WAS" = active ]; then
    arm_rollback <<RB
tar xzf /var/backups/novashield/ufw-$NS_TOKEN.tgz -C /etc && ufw reload
RB
  else
    arm_rollback <<RB
ufw --force disable; tar xzf /var/backups/novashield/ufw-$NS_TOKEN.tgz -C /etc
RB
  fi
  [ "$RESET" = 1 ] && ufw --force reset >/dev/null
  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  for p in $SSH_PORTS; do
    ufw delete limit $p/tcp >/dev/null 2>&1; ufw delete allow $p/tcp >/dev/null 2>&1
    [ -n "$NS_IP" ] && ufw allow proto tcp from "$NS_IP" to any port $p comment 'NovaShield management' >/dev/null
    if [ -n "$SSH_SOURCES" ]; then
      for s in $SSH_SOURCES; do ufw allow proto tcp from "$s" to any port $p comment 'SSH allowed source' >/dev/null; done
    else
      ufw limit $p/tcp comment 'SSH (rate limited)' >/dev/null
    fi
  done
  for p in $ALLOW_TCP; do ufw allow $p/tcp >/dev/null; done
  for p in $ALLOW_UDP; do ufw allow $p/udp >/dev/null; done
  ufw --force enable
  ufw status verbose
else
  WAS=$(systemctl is-active firewalld 2>/dev/null)
  tar czf /var/backups/novashield/firewalld-$NS_TOKEN.tgz -C /etc firewalld
  if [ "$WAS" = active ]; then
    arm_rollback <<RB
tar xzf /var/backups/novashield/firewalld-$NS_TOKEN.tgz -C /etc && firewall-cmd --reload
RB
  else
    arm_rollback <<RB
systemctl disable --now firewalld; tar xzf /var/backups/novashield/firewalld-$NS_TOKEN.tgz -C /etc
RB
  fi
  systemctl enable --now firewalld || exit 1
  Z=$(firewall-cmd --get-default-zone)
  for p in $SSH_PORTS; do
    if [ -n "$NS_IP" ]; then
      fam=ipv4; case "$NS_IP" in *:*) fam=ipv6;; esac
      firewall-cmd --permanent --zone="$Z" --add-rich-rule="rule family=$fam source address=$NS_IP port port=$p protocol=tcp accept" >/dev/null
    fi
    if [ -n "$SSH_SOURCES" ]; then
      firewall-cmd --permanent --zone="$Z" --remove-service=ssh >/dev/null 2>&1
      for s in $SSH_SOURCES; do
        fam=ipv4; case "$s" in *:*) fam=ipv6;; esac
        firewall-cmd --permanent --zone="$Z" --add-rich-rule="rule family=$fam source address=$s port port=$p protocol=tcp accept" >/dev/null
      done
    else
      firewall-cmd --permanent --zone="$Z" --add-port=$p/tcp >/dev/null
    fi
  done
  for p in $ALLOW_TCP; do firewall-cmd --permanent --zone="$Z" --add-port=$p/tcp >/dev/null; done
  for p in $ALLOW_UDP; do firewall-cmd --permanent --zone="$Z" --add-port=$p/udp >/dev/null; done
  firewall-cmd --reload
  firewall-cmd --list-all
fi
"""


def _defaults_ssh(info: dict[str, Any]) -> dict[str, Any]:
    key_auth = info.get("cred_kind") == "ssh_key"
    return {"disable_password_auth": key_auth,
            "root_login": "prohibit-password" if info.get("user") == "root" else "no"}


def build_ssh_hardening(info, p) -> str:
    disable_pw = _b(p.get("disable_password_auth"))
    root = str(p.get("root_login") or "prohibit-password")
    if root not in ("prohibit-password", "no", "keep"):
        raise PlaybookError("root_login must be prohibit-password, no or keep")
    if disable_pw and info.get("cred_kind") != "ssh_key":
        raise PlaybookError("NovaShield logs in with a password - disabling password authentication would lock it out. "
                            "Switch this host to an SSH key first.")
    if root == "no" and info.get("user") == "root":
        raise PlaybookError("NovaShield logs in as root - 'PermitRootLogin no' would lock it out. Use a sudo user first.")
    mat = int(p.get("max_auth_tries") or 3)
    lines = ["# >>> NovaShield (managed) - remove this block/file to revert"]
    if root != "keep":
        lines.append(f"PermitRootLogin {root}")
    if disable_pw:
        lines += ["PasswordAuthentication no", "KbdInteractiveAuthentication no"]
    lines += ["PermitEmptyPasswords no", f"MaxAuthTries {mat}", "LoginGraceTime 30",
              "ClientAliveInterval 300", "ClientAliveCountMax 2"]
    if _b(p.get("disable_x11", True)):
        lines.append("X11Forwarding no")
    static = "\n".join(lines)
    strong = 1 if _b(p.get("strong_crypto", True)) else 0
    return PRELUDE + rf"""
MAIN=/etc/ssh/sshd_config
DROPIN_DIR=/etc/ssh/sshd_config.d
DROPIN=$DROPIN_DIR/00-novashield.conf
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
cp -a $MAIN /var/backups/novashield/sshd_config.$NS_TOKEN
TMPC=$(mktemp)
cat > "$TMPC" <<'EOF'
{static}
EOF
if [ {strong} = 1 ] && has ssh; then
  pick() {{ out=""; for a in $2; do ssh -Q "$1" 2>/dev/null | grep -qx "$a" && out="$out,$a"; done; echo "${{out#,}}"; }}
  K=$(pick kex "mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com curve25519-sha256 curve25519-sha256@libssh.org diffie-hellman-group16-sha512 diffie-hellman-group18-sha512 diffie-hellman-group-exchange-sha256")
  C=$(pick cipher "chacha20-poly1305@openssh.com aes256-gcm@openssh.com aes128-gcm@openssh.com aes256-ctr aes192-ctr aes128-ctr")
  M=$(pick mac "hmac-sha2-512-etm@openssh.com hmac-sha2-256-etm@openssh.com umac-128-etm@openssh.com")
  [ -n "$K" ] && echo "KexAlgorithms $K" >> "$TMPC"
  [ -n "$C" ] && echo "Ciphers $C" >> "$TMPC"
  [ -n "$M" ] && echo "MACs $M" >> "$TMPC"
fi
echo "# <<< NovaShield" >> "$TMPC"
if grep -qiE '^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf' $MAIN && [ -d $DROPIN_DIR ]; then
  MODE=dropin
  [ -f $DROPIN ] && cp -a $DROPIN /var/backups/novashield/00-novashield.conf.$NS_TOKEN
  install -m 600 "$TMPC" $DROPIN
else
  MODE=main
  sed '/^# >>> NovaShield/,/^# <<< NovaShield/d' $MAIN > $MAIN.ns-tmp
  cat "$TMPC" $MAIN.ns-tmp > $MAIN.ns-new && rm -f $MAIN.ns-tmp
  chmod 600 $MAIN.ns-new && mv -f $MAIN.ns-new $MAIN
fi
rm -f "$TMPC"
log "mode: $MODE"
restore() {{
  if [ $MODE = dropin ]; then
    if [ -f /var/backups/novashield/00-novashield.conf.$NS_TOKEN ]; then cp -a /var/backups/novashield/00-novashield.conf.$NS_TOKEN $DROPIN; else rm -f $DROPIN; fi
  else cp -a /var/backups/novashield/sshd_config.$NS_TOKEN $MAIN; fi
}}
mkdir -p /run/sshd 2>/dev/null
if ! $SSHD -t; then log "sshd -t rejected the new configuration - restored"; restore; exit 1; fi
RELOAD='systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || rc-service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || kill -HUP $(cat /run/sshd.pid /var/run/sshd.pid 2>/dev/null | head -1)'
if [ $MODE = dropin ]; then
  arm_rollback <<RB
if [ -f /var/backups/novashield/00-novashield.conf.$NS_TOKEN ]; then cp -a /var/backups/novashield/00-novashield.conf.$NS_TOKEN $DROPIN; else rm -f $DROPIN; fi
$RELOAD
RB
else
  arm_rollback <<RB
cp -a /var/backups/novashield/sshd_config.$NS_TOKEN $MAIN
$RELOAD
RB
fi
eval "$RELOAD"
log "sshd reloaded with hardened configuration:"
$SSHD -T 2>/dev/null | grep -iE '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|maxauthtries|x11forwarding|kexalgorithms|ciphers|macs) '
"""


SYSCTL_PROFILE = [
    "net.ipv4.tcp_syncookies=1", "net.ipv4.tcp_max_syn_backlog=4096", "net.ipv4.tcp_synack_retries=2",
    "net.ipv4.tcp_rfc1337=1", "net.ipv4.conf.all.rp_filter=1", "net.ipv4.conf.default.rp_filter=1",
    "net.ipv4.conf.all.accept_redirects=0", "net.ipv4.conf.default.accept_redirects=0",
    "net.ipv6.conf.all.accept_redirects=0", "net.ipv6.conf.default.accept_redirects=0",
    "net.ipv4.conf.all.secure_redirects=0", "net.ipv4.conf.default.secure_redirects=0",
    "net.ipv4.conf.all.send_redirects=0", "net.ipv4.conf.default.send_redirects=0",
    "net.ipv4.conf.all.accept_source_route=0", "net.ipv4.conf.default.accept_source_route=0",
    "net.ipv6.conf.all.accept_source_route=0", "net.ipv6.conf.default.accept_source_route=0",
    "net.ipv4.icmp_echo_ignore_broadcasts=1", "net.ipv4.icmp_ignore_bogus_error_responses=1",
    "net.ipv4.conf.all.log_martians=1", "net.ipv4.conf.default.log_martians=1",
    "kernel.randomize_va_space=2", "kernel.kptr_restrict=1", "kernel.dmesg_restrict=1",
    "kernel.yama.ptrace_scope=1", "kernel.unprivileged_bpf_disabled=2", "fs.protected_hardlinks=1",
    "fs.protected_symlinks=1", "fs.suid_dumpable=0",
]


def build_sysctl(info, p) -> str:
    return PRELUDE + rf"""
F=/etc/sysctl.d/90-novashield.conf
mkdir -p /etc/sysctl.d
{{ echo "# Managed by NovaShield: network (SYN flood, spoofing, redirects) and kernel hardening"
for kv in {" ".join(SYSCTL_PROFILE)}; do
  k=${{kv%%=*}}; v=${{kv#*=}}
  [ -e "/proc/sys/$(echo "$k" | tr . /)" ] && echo "$k = $v"
done; }} > $F.tmp && mv -f $F.tmp $F
chmod 644 $F
ok=0; fail=0
while IFS= read -r line; do
  case "$line" in \#*|"") continue;; esac
  k=$(echo "$line" | cut -d= -f1 | tr -d ' '); v=$(echo "$line" | cut -d= -f2 | tr -d ' ')
  if sysctl -w "$k=$v" >/dev/null 2>&1 || echo "$v" > "/proc/sys/$(echo "$k" | tr . /)" 2>/dev/null; then ok=$((ok+1)); else fail=$((fail+1)); log "could not set $k (read-only in containers?)"; fi
done < $F
log "applied $ok settings, $fail failed; persisted in $F"
[ $ok -gt 0 ] || exit 1
"""


def build_auditd(info, p) -> str:
    return PRELUDE + r"""
case $PM in
  apt) pkg_install auditd || exit 1 ;;
  *) pkg_install audit || exit 1 ;;
esac
mkdir -p /etc/audit/rules.d
cat > /etc/audit/rules.d/50-novashield.rules <<'EOF'
## NovaShield baseline: watch identity, privilege, SSH and persistence changes
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k privilege
-w /etc/sudoers.d/ -p wa -k privilege
-w /etc/ssh/sshd_config -p wa -k sshd
-w /root/.ssh/ -p wa -k root_ssh
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-w /etc/systemd/system/ -p wa -k systemd
EOF
svc_enable auditd >/dev/null 2>&1
augenrules --load >/dev/null 2>&1 || service auditd restart >/dev/null 2>&1
auditctl -s 2>/dev/null | head -3
auditctl -l 2>/dev/null | grep -c novashield >/dev/null; log "auditd active with $(auditctl -l 2>/dev/null | wc -l) rules"
"""


def build_time_sync(info, p) -> str:
    return PRELUDE + r"""
active() { for s in systemd-timesyncd chronyd chrony ntpd ntp; do [ "$(systemctl is-active $s 2>/dev/null)" = active ] && return 0; done; return 1; }
has timedatectl && timedatectl set-ntp true 2>/dev/null
sleep 1
if ! active; then
  case $PM in
    apt) pkg_install systemd-timesyncd 2>/dev/null && systemctl enable --now systemd-timesyncd || { pkg_install chrony && systemctl enable --now chrony; } ;;
    *) pkg_install chrony && { systemctl enable --now chronyd 2>/dev/null || svc_enable chronyd; } ;;
  esac
  has timedatectl && timedatectl set-ntp true 2>/dev/null
fi
active && log "time synchronization active" || { log "could not enable time synchronization"; exit 1; }
timedatectl 2>/dev/null | grep -iE 'synchronized|NTP service'
"""


def build_reboot(info, p) -> str:
    only = 1 if _b(p.get("only_if_required", True)) else 0
    return PRELUDE + rf"""
need=0
[ -f /var/run/reboot-required ] && need=1
if has needs-restarting; then needs-restarting -r >/dev/null 2>&1 || need=1; fi
[ "$(uname -r)" != "$(ls -1 /lib/modules 2>/dev/null | sort -V | tail -1)" ] && [ -n "$(ls /lib/modules 2>/dev/null)" ] && need=1
if [ {only} = 1 ] && [ $need = 0 ]; then log "no reboot required - nothing to do"; exit 0; fi
log "rebooting in 5 seconds"
if has systemd-run && [ -d /run/systemd/system ]; then systemd-run --quiet --on-active=5 systemctl reboot
else (sleep 5; reboot) >/dev/null 2>&1 </dev/null & fi
exit 0
"""


def build_docker_hardening(info, p) -> str:
    facts = info.get("facts") or {}
    daemon = dict((facts.get("containers") or {}).get("daemon") or {})
    if daemon.get("_unparsable"):
        raise PlaybookError("/etc/docker/daemon.json is not valid JSON - fix it manually first")
    log_opts = dict(daemon.get("log-opts") or {})
    if daemon.get("log-driver") in (None, "json-file", "local"):
        log_opts["max-size"] = str(p.get("log_max_size") or "20m")
        log_opts["max-file"] = str(int(p.get("log_max_file") or 5))
        daemon["log-opts"] = log_opts
    if _b(p.get("live_restore", True)):
        daemon["live-restore"] = True
    if _b(p.get("no_new_privileges", False)):
        daemon["no-new-privileges"] = True
    content = json.dumps(daemon, indent=2)
    restart = 1 if _b(p.get("restart_daemon", False)) else 0
    return PRELUDE + rf"""
has dockerd || {{ log "docker is not installed"; exit 10; }}
mkdir -p /etc/docker
[ -f /etc/docker/daemon.json ] && cp -a /etc/docker/daemon.json /var/backups/novashield/daemon.json.$NS_TOKEN
cat > /etc/docker/daemon.json.ns-new <<'EOF'
{content}
EOF
if dockerd --help 2>/dev/null | grep -q -- '--validate'; then
  dockerd --validate --config-file /etc/docker/daemon.json.ns-new || {{ log "docker rejected the configuration"; rm -f /etc/docker/daemon.json.ns-new; exit 1; }}
fi
mv -f /etc/docker/daemon.json.ns-new /etc/docker/daemon.json
log "new /etc/docker/daemon.json:"; cat /etc/docker/daemon.json
systemctl reload docker 2>/dev/null || kill -HUP $(pidof dockerd) 2>/dev/null
if [ {restart} = 1 ]; then
  log "restarting docker daemon (live-restore keeps containers running)"
  sleep 2; systemctl restart docker || exit 1
else
  log "log rotation / no-new-privileges apply to containers created from now on; restart dockerd + recreate containers to apply everywhere"
fi
"""


# --------------------------------------------------------------------------- nginx web protection

NGINX_SCANNER_UA = (r"sqlmap|nikto|nuclei|masscan|zgrab|zmap|nmap|wpscan|dirbuster|gobuster|feroxbuster|ffuf|wfuzz|"
                    r"acunetix|nessus|openvas|netsparker|whatweb|jaeles|arachni|skipfish|w3af|commix|xsstrike|dalfox|"
                    r"joomscan|droopescan|CensysInspect|internet-measurement|l9explore|l9tcpid|projectdiscovery|hydra")
NGINX_AI_UA = (r"GPTBot|ChatGPT-User|OAI-SearchBot|ClaudeBot|Claude-Web|Claude-User|Claude-SearchBot|anthropic-ai|CCBot|"
               r"PerplexityBot|Perplexity-User|Bytespider|Amazonbot|cohere-ai|cohere-training-data-crawler|Diffbot|"
               r"ImagesiftBot|Omgilibot|FacebookBot|meta-externalagent|meta-externalfetcher|YouBot|Timpibot|AI2Bot|"
               r"Ai2Bot-Dolma|Scrapy|img2dataset|Kangaroo Bot|PanguBot|Google-CloudVertexBot|MistralAI-User|"
               r"iaskspider|PetalBot|webzio-extended|TikTokSpider")
NGINX_BAD_PATHS = [
    r"(^|/)\.(env|git|svn|hg|aws|ssh|htpasswd|DS_Store|vscode|idea|bash_history|npmrc|docker)(/|$|\.)",
    r"wp-config\.php(\.(bak|old|save|orig|swp|txt)|~)$",
    r"/(vendor/phpunit|phpunit/src/Util/PHP/eval-stdin\.php)",
    r"/(boaform|HNAP1|GponForm|setup\.cgi)",
    r"/(backup|dump|database|db|site|www)\.(sql|zip|tar\.gz|tgz|7z|rar|bak)$",
    r"/actuator/(env|heapdump|gateway)",
    r"/(_ignition/execute-solution|telescope/requests)",
    r"/(phpinfo|php_info)\.php$",
]
NGINX_INJECTION = [
    r"union(\s|\+|%20|/\*.*\*/)+(all(\s|\+|%20)+)?select(\s|\+|%20)",
    r"(%27|')(\s|\+|%20)*or(\s|\+|%20)+(%27|')?\d+(%27|')?(\s|\+|%20)*=(\s|\+|%20)*(%27|')?\d",
    r"(sleep|benchmark)(\s|%20)*(\(|%28)(\s|%20)*\d",
    r"information_schema",
    r"(<|%3C)(\s|%20)*script",
    r"(javascript|vbscript)(:|%3A)",
    r"(\$|%24)(\{|%7B)(jndi|env|lower|upper|::-)",
    r"(\.\.|%2e%2e)(/|%2f|%5c)(\.\.|%2e%2e)",
    r"(/|%2f)etc(/|%2f)(passwd|shadow)",
    r"(php|expect)(:|%3A)(//|%2f%2f)",
    r"169\.254\.169\.254|metadata\.google\.internal",
    r"class\.module\.classloader",
    r"(base64_decode|shell_exec|passthru)(\(|%28)",
    r"(;|%3B|\||%7C|`|%60)(\s|%20|\+)*(wget|curl|bash|nc)(\s|%20|\+)",
]


def _nginx_q(rx: str) -> str:
    return '"~*' + rx.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _nginx_exact(text: str) -> str:
    """A map key that matches exactly this string (case-sensitive), as a regex - never hashed."""
    return '"~^' + re.escape(text).replace("\\", "\\\\").replace('"', '\\"') + '$"'


def build_nginx(info, p) -> str:
    if str(p.get("action") or "install") == "remove":
        return PRELUDE + r"""
has nginx || { log "nginx not installed"; exit 10; }
for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
  [ -f "$f" ] || continue
  grep -q novashield-protect "$f" || continue
  t=$(readlink -f "$f"); sed '/novashield-protect\.conf;/d' "$t" > "$t.ns" && cat "$t.ns" > "$t" && rm -f "$t.ns"
done
rm -f /etc/nginx/conf.d/novashield-protect.conf /etc/nginx/snippets/novashield-protect.conf
nginx -t && (systemctl reload nginx 2>/dev/null || nginx -s reload) && log "NovaShield web protection removed"
"""
    rate = int(p.get("rate_limit_rps") or 30)
    burst = int(p.get("rate_limit_burst") or 80)
    conns = int(p.get("conn_limit") or 64)
    ua = [NGINX_SCANNER_UA] if _b(p.get("block_scanners", True)) else []
    if _b(p.get("block_ai_crawlers", True)):
        ua.append(NGINX_AI_UA)
    http_conf = ["# Managed by NovaShield - re-run the playbook to change, or run it with action=remove",
                 *_nginx_allow("ns_allow_p", _allow(info)),
                 "map $http_user_agent $ns_bad_ua_r {", "    default 0;"]
    for rx in ua:
        http_conf.append(f"    {_nginx_q('(' + rx + ')')} 1;")
    if _b(p.get("block_empty_ua", False)):
        http_conf.append('    "" 1;')
    http_conf += ["}", "map $uri $ns_bad_path_r {", "    default 0;"]
    if _b(p.get("block_exploit_paths", True)):
        http_conf += [f"    {_nginx_q(rx)} 1;" for rx in NGINX_BAD_PATHS]
    http_conf += ["}", "map $request_uri $ns_inject_r {", "    default 0;"]
    if _b(p.get("block_injections", True)):
        http_conf += [f"    {_nginx_q(rx)} 1;" for rx in NGINX_INJECTION]
    http_conf += ["}"]
    for v in ("ns_bad_ua", "ns_bad_path", "ns_inject"):  # allowlisted clients are never refused ...
        http_conf += [f'map "$ns_allow_p${v}_r" ${v} {{', "    default 0;", '    "01" 1;', "}"]
    http_conf += ["map $ns_allow_p $ns_limit_key {", "    default $binary_remote_addr;", '    1 "";', "}",  # ... nor rate limited
                  f"limit_req_zone $ns_limit_key zone=ns_req:20m rate={rate}r/s;",
                  "limit_conn_zone $ns_limit_key zone=ns_conn:20m;"]
    snippet = ["# Managed by NovaShield (server context)",
               "if ($ns_bad_ua) { return 444; }",
               "if ($ns_bad_path) { return 444; }",
               "if ($ns_inject) { return 403; }",
               f"limit_req zone=ns_req burst={burst} nodelay;",
               "limit_req_status 429;",
               f"limit_conn ns_conn {conns};",
               "limit_conn_status 429;"]
    if _b(p.get("security_headers", True)):
        snippet += ['add_header X-Content-Type-Options "nosniff" always;',
                    'add_header X-Frame-Options "SAMEORIGIN" always;',
                    'add_header Referrer-Policy "strict-origin-when-cross-origin" always;']
    hide = 1 if _b(p.get("hide_version", True)) else 0
    auto = 1 if _b(p.get("auto_include", True)) else 0
    return PRELUDE + rf"""
has nginx || {{ log "nginx is not installed on this host"; exit 10; }}
B=/var/backups/novashield/nginx-$NS_TOKEN; mkdir -p $B
CONF=/etc/nginx/conf.d/novashield-protect.conf
SNIP=/etc/nginx/snippets/novashield-protect.conf
mkdir -p /etc/nginx/conf.d /etc/nginx/snippets
[ -f $CONF ] && cp -a $CONF $B/conf; [ -f $SNIP ] && cp -a $SNIP $B/snip
: > $B/edited
cat > $CONF <<'NSEOF'
{chr(10).join(http_conf)}
NSEOF
if [ {hide} = 1 ] && ! nginx -T 2>/dev/null | grep -qE '^\s*server_tokens\s'; then echo "server_tokens off;" >> $CONF; fi
cat > $SNIP <<'NSEOF'
{chr(10).join(snippet)}
NSEOF
n=0
if [ {auto} = 1 ]; then
  for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
    [ -f "$f" ] || continue
    t=$(readlink -f "$f")
    [ "$t" = "$CONF" ] && continue
    grep -q 'novashield-protect' "$t" && continue
    grep -qE '^[[:space:]]*server_name[[:space:]].*;' "$t" || continue
    cp -a "$t" "$B/$(echo "$t" | tr / _)"; echo "$t" >> $B/edited
    awk '{{print}} /^[ \t]*server_name[ \t].*;[ \t]*(#.*)?$/ {{match($0,/^[ \t]*/); print substr($0,1,RLENGTH) "include /etc/nginx/snippets/novashield-protect.conf;"}}' "$t" > "$t.ns" && cat "$t.ns" > "$t" && rm -f "$t.ns"
    n=$((n+1))
  done
fi
restore() {{
  while IFS= read -r t; do [ -n "$t" ] && cp -a "$B/$(echo "$t" | tr / _)" "$t"; done < $B/edited
  if [ -f $B/conf ]; then cp -a $B/conf $CONF; else rm -f $CONF; fi
  if [ -f $B/snip ]; then cp -a $B/snip $SNIP; else rm -f $SNIP; fi
}}
if ! nginx -t; then log "nginx -t failed - all changes restored"; restore; nginx -t; exit 1; fi
systemctl reload nginx 2>/dev/null || nginx -s reload || {{ restore; exit 1; }}
log "web protection active; snippet added to $n config file(s)"
log "server blocks without the include can opt in with: include /etc/nginx/snippets/novashield-protect.conf;"
"""


def _apache_re(rx: str) -> str:
    return rx.replace('"', '\\"')


def build_apache(info, p) -> str:
    if str(p.get("action") or "install") == "remove":
        return PRELUDE + r"""
if has a2disconf; then a2disconf -q zz-novashield-protect >/dev/null 2>&1; rm -f /etc/apache2/conf-available/zz-novashield-protect.conf; fi
rm -f /etc/httpd/conf.d/zz-novashield-protect.conf
APCTL=$(command -v apache2ctl || command -v apachectl)
$APCTL configtest && ($APCTL graceful || systemctl reload apache2 || systemctl reload httpd) && log "NovaShield Apache protection removed"
"""
    ua = []
    if _b(p.get("block_scanners", True)):
        ua.append(NGINX_SCANNER_UA)
    if _b(p.get("block_ai_crawlers", True)):
        ua.append(NGINX_AI_UA)
    lines = ["# Managed by NovaShield - re-run the playbook to change, or run it with action=remove",
             "<IfModule mod_setenvif.c>"]
    for rx in ua:
        lines.append(f'    SetEnvIfNoCase User-Agent "({_apache_re(rx)})" ns_block')
    if _b(p.get("block_exploit_paths", True)):
        for rx in NGINX_BAD_PATHS:
            lines.append(f'    SetEnvIfNoCase Request_URI "{_apache_re(rx)}" ns_block')
    lines.append("</IfModule>")
    if _b(p.get("block_injections", True)):
        lines.append("<IfModule mod_setenvif.c>")
        for rx in NGINX_INJECTION:
            lines.append(f'    SetEnvIfExpr "%{{THE_REQUEST}} =~ m#{_apache_re(rx).replace("#", "")}#i" ns_block')
        lines.append("</IfModule>")
    lines += _apache_allow("ns_block", _allow(info))
    lines += [
        "# AuthMerging And: only ever ADDS a restriction - existing Require rules of your sites keep applying.",
        '<Location "/">',
        "    AuthMerging And",
        "    <RequireAll>",
        "        Require all granted",
        "        Require not env ns_block",
        "    </RequireAll>",
        "</Location>",
    ]
    if _b(p.get("hide_version", True)):
        lines += ["ServerTokens Prod", "ServerSignature Off"]
    lines.append("TraceEnable Off")
    if _b(p.get("security_headers", True)):
        lines += ["<IfModule mod_headers.c>",
                  '    Header always setifempty X-Content-Type-Options "nosniff"',
                  '    Header always setifempty X-Frame-Options "SAMEORIGIN"',
                  '    Header always setifempty Referrer-Policy "strict-origin-when-cross-origin"',
                  "</IfModule>"]
    lines += ["<IfModule mod_reqtimeout.c>", "    RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500", "</IfModule>"]
    conf = "\n".join(lines)
    return PRELUDE + rf"""
APCTL=$(command -v apache2ctl || command -v apachectl)
[ -n "$APCTL" ] || {{ log "Apache is not installed on this host"; exit 10; }}
if [ -d /etc/apache2/conf-available ]; then
  CONF=/etc/apache2/conf-available/zz-novashield-protect.conf; DEB=1  # zz: loads after security.conf
  a2enmod -q setenvif headers reqtimeout authz_core >/dev/null 2>&1
else
  CONF=/etc/httpd/conf.d/zz-novashield-protect.conf; DEB=0
fi
B=/var/backups/novashield/apache-$NS_TOKEN; mkdir -p $B
[ -f "$CONF" ] && cp -a "$CONF" $B/conf
cat > "$CONF" <<'NSEOF'
{conf}
NSEOF
[ $DEB = 1 ] && a2enconf -q zz-novashield-protect >/dev/null
if ! $APCTL configtest; then
  log "apache configtest failed - restoring"
  if [ -f $B/conf ]; then cp -a $B/conf "$CONF"; else rm -f "$CONF"; [ $DEB = 1 ] && a2disconf -q zz-novashield-protect >/dev/null 2>&1; fi
  $APCTL configtest; exit 1
fi
$APCTL graceful 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd
log "Apache web protection active ($CONF)"
"""


# --------------------------------------------------------------------------- real WAF (ModSecurity + OWASP CRS)

WAF_EXCLUSIONS = ["wordpress", "nextcloud", "drupal", "dokuwiki", "phpmyadmin", "phpbb", "xenforo", "cpanel"]
WAF_LOG_DIR = "/var/log/novashield-waf"


WAF_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/%@+-]{0,200}$")
# CRS initialisation (900-901) and the anomaly score evaluation / reporting (949, 959, 980): never excludable
WAF_CORE_RULES = ((900000, 901999), (949000, 949999), (959000, 959999), (980000, 980999))


def _waf_path_rx(path: str) -> str:
    """A path exclusion matches the path and what lies below it - /api is not /apix."""
    esc = "".join(c if c.isalnum() or c in "/_" else "\\" + c for c in path)
    return f"^{esc}" if path.endswith("/") else f"^{esc}(?:/|$)"


def waf_policy_clean(policy: dict[str, Any]) -> dict[str, Any]:
    """Validate the central WAF policy (raises PlaybookError)."""
    p = dict(policy or {})
    mode = "block" if str(p.get("mode") or "detect") == "block" else "detect"
    _, pl, threshold, excl = _waf_settings({**p, "mode": mode})
    rules = []
    for r in p.get("rules") or []:
        try:
            rid = int(r.get("id"))
        except (TypeError, ValueError, AttributeError) as exc:
            raise PlaybookError("rule exclusion: the rule id must be a number") from exc
        if not 1 <= rid <= 99_999_999 or 109000 <= rid <= 109999:
            raise PlaybookError(f"rule exclusion: invalid rule id {rid}")
        if any(lo <= rid <= hi for lo, hi in WAF_CORE_RULES):
            raise PlaybookError(f"rule {rid} sets up or evaluates the anomaly score - excluding it would switch off blocking "
                                "for every request. Exclude the rules that matched (the ids in the WAF hits) instead.")
        path = str(r.get("path") or "").strip()
        if path and not WAF_PATH_RE.match(path):
            raise PlaybookError(f"rule exclusion: invalid path {path!r} (must start with /, no spaces or quotes)")
        rules.append({"id": rid, "path": path, "note": str(r.get("note") or "")[:200], "added": str(r.get("added") or "")[:40]})
    if len(rules) > 90:
        raise PlaybookError("at most 90 rule exclusions")
    return {"mode": mode, "paranoia": pl, "threshold": threshold, "exclusions": ",".join(excl), "rules": rules}


def waf_policy_hash(policy: dict[str, Any]) -> str:
    import hashlib
    import json

    p = waf_policy_clean(policy)
    p["rules"] = [{"id": r["id"], "path": r["path"]} for r in p["rules"]]
    return hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()[:12]


def _waf_settings(p: dict[str, Any]) -> tuple[str, int, int, list[str]]:
    mode = "On" if str(p.get("mode") or "detect") == "block" else "DetectionOnly"
    try:
        pl = min(4, max(1, int(p.get("paranoia") or 1)))
        threshold = min(100, max(2, int(p.get("threshold") or 5)))
    except (TypeError, ValueError) as exc:
        raise PlaybookError("paranoia and threshold must be numbers") from exc
    excl = [x.strip().lower() for x in str(p.get("exclusions") or "").replace(";", ",").split(",") if x.strip()]
    bad = [x for x in excl if x not in WAF_EXCLUSIONS]
    if bad:
        raise PlaybookError(f"unknown application exclusions: {', '.join(bad)} (known: {', '.join(WAF_EXCLUSIONS)})")
    return mode, pl, threshold, excl


def _waf_base(mode: str, pl: int, threshold: int, excl: list[str], rules: list[dict] | None = None,
              policy_hash: str = "", first: bool = False, allow: list[str] | None = None) -> str:
    """Engine settings + CRS tuning + rule exclusions. Rule ids 109000-109999 are NovaShield's.

    The header names the policy and the SHA-256 of everything below it, so the collector can tell a hand edit
    on the server from the policy. `first`: the variant for a first installation (detection only)."""
    setvars = [f"setvar:tx.paranoia_level={pl}", f"setvar:tx.blocking_paranoia_level={pl}",
               f"setvar:tx.inbound_anomaly_score_threshold={threshold}", "setvar:tx.outbound_anomaly_score_threshold=4"]
    setvars += [f"setvar:tx.crs_exclusions_{x}=1" for x in excl]
    excl_lines = []
    for i, r in enumerate(rules or []):
        rid = 109100 + i
        if r.get("path"):  # normalised (no ./ or //, no dot-segments) and bounded at a path separator
            excl_lines.append(f'SecRule REQUEST_FILENAME "@rx {_waf_path_rx(r["path"])}" '
                              f'"id:{rid},phase:1,pass,nolog,t:none,t:normalizePath,ctl:ruleRemoveById={int(r["id"])}"')
        else:
            excl_lines.append(f'SecAction "id:{rid},phase:1,pass,nolog,t:none,ctl:ruleRemoveById={int(r["id"])}"')
    import hashlib

    body = "\n".join([
        f"SecRuleEngine {'DetectionOnly' if first else mode}",
        "SecRequestBodyAccess On",
        "SecRequestBodyLimit 13107200",
        "SecRequestBodyNoFilesLimit 131072",
        "SecRequestBodyLimitAction ProcessPartial",
        'SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\\+|/)|text/)xml" '
        '"id:109001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"',
        'SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:109002,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"',
        "SecResponseBodyAccess Off",
        "SecTmpDir /tmp/",
        "SecDataDir /tmp/",
        "SecAuditEngine RelevantOnly",
        'SecAuditLogRelevantStatus "^(?:5|4(?!04))"',
        "SecAuditLogParts ABHZ",
        "SecAuditLogType Serial",
        "SecAuditLogFormat JSON",
        f"SecAuditLog {WAF_LOG_DIR}/audit.log",
        "SecArgumentSeparator &",
        "SecCookieFormat 0",
        "SecStatusEngine Off",
        f'SecAction "id:109000,phase:1,nolog,pass,t:none,{",".join(setvars)}"',
        # the Active Shield allowlist has the last word: no WAF rule runs for these clients
        *([f'SecRule REMOTE_ADDR "@ipMatch {",".join(allow)}" "id:109003,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off"'] if allow else []),
        *excl_lines,
    ]) + "\n"
    head = ["# Managed by NovaShield (playbook waf_modsecurity) - re-run the playbook to change it"]
    if first:
        head.append("# NovaShield first installation: detection only until the next roll-out")
    head.append(f"# NovaShield WAF policy {policy_hash or 'none'} {hashlib.sha256(body.encode()).hexdigest()[:16]}")
    return "\n".join(head) + "\n" + body.rstrip("\n")


def build_waf(info, p) -> str:
    server = str(p.get("server") or "auto")
    if str(p.get("action") or "install") == "remove":
        return PRELUDE + r"""
removed=0
if [ -f /etc/nginx/conf.d/zz-novashield-waf.conf ]; then
  rm -f /etc/nginx/conf.d/zz-novashield-waf.conf; rm -rf /etc/nginx/novashield-waf
  nginx -t && (systemctl reload nginx 2>/dev/null || nginx -s reload) && removed=1
fi
for f in /etc/modsecurity/novashield-waf.conf /etc/httpd/modsecurity.d/novashield-waf.conf; do
  [ -f "$f" ] && rm -f "$f" && removed=1
done
if [ -f /etc/modsecurity/.novashield-enabled-module ] && has a2dismod; then a2dismod -q security2 >/dev/null 2>&1; rm -f /etc/modsecurity/.novashield-enabled-module; fi
APCTL=$(command -v apache2ctl || command -v apachectl)
if [ -n "$APCTL" ] && [ $removed = 1 ]; then $APCTL configtest && ($APCTL graceful 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd); fi
log "NovaShield WAF removed (packages stay installed)"
"""
    rules, phash = [], ""
    if p.get("use_policy", True) and info.get("waf_policy") is not None:
        pol = waf_policy_clean(info["waf_policy"])
        p = {**p, "mode": pol["mode"], "paranoia": pol["paranoia"], "threshold": pol["threshold"], "exclusions": pol["exclusions"]}
        rules, phash = pol["rules"], waf_policy_hash(pol)
    mode, pl, threshold, excl = _waf_settings(p)
    base = _waf_base(mode, pl, threshold, excl, rules, phash, allow=_allow(info))
    # the very first installation only detects (a rule set that blocks the apps must not take every site down);
    # blocking follows with the next roll-out, after the hits were reviewed
    first = _waf_base(mode, pl, threshold, excl, rules, phash, first=True, allow=_allow(info)) if mode == "On" else base
    probe = r"""
probe() {  # does the web server still answer (any HTTP status)?
  for u in http://127.0.0.1/ https://127.0.0.1/; do
    if has curl; then c=$(curl -sk -o /dev/null -m 5 -w '%{http_code}' "$u" 2>/dev/null); [ "${c:-000}" != 000 ] && { echo "$u"; return 0; }; fi
  done
  return 1
}
"""
    nginx = PRELUDE + rf"""
has nginx || {{ log "nginx is not installed"; exit 10; }}
[ "$PM" = apt ] || {{ log "ModSecurity for nginx is installed from Debian/Ubuntu packages - on this system use Apache or a reverse proxy with a WAF"; exit 10; }}
log "installing libnginx-mod-http-modsecurity + OWASP Core Rule Set ..."
pkg_install libnginx-mod-http-modsecurity modsecurity-crs >/dev/null || {{ log "package installation failed"; exit 1; }}
SETUP=$(ls /etc/modsecurity/crs/crs-setup.conf /usr/share/modsecurity-crs/crs-setup.conf 2>/dev/null | head -1)
RULES=$(ls -d /usr/share/modsecurity-crs/rules 2>/dev/null | head -1)
[ -n "$SETUP" ] && [ -n "$RULES" ] || {{ log "OWASP CRS files not found after installation"; exit 1; }}
U=$(ps -o user= -C nginx 2>/dev/null | grep -v '^root' | head -1); [ -n "$U" ] || U=www-data
mkdir -p {WAF_LOG_DIR} /etc/nginx/novashield-waf && chown "$U" {WAF_LOG_DIR} && chmod 750 {WAF_LOG_DIR}
B=/var/backups/novashield/waf-$NS_TOKEN; mkdir -p $B
{probe}
FIRST=1; [ -f /etc/nginx/conf.d/zz-novashield-waf.conf ] && FIRST=0
[ -f /etc/nginx/conf.d/zz-novashield-waf.conf ] && cp -a /etc/nginx/conf.d/zz-novashield-waf.conf /etc/nginx/novashield-waf/main.conf $B/ 2>/dev/null
UP=$(probe || true)
if [ $FIRST = 1 ]; then
cat > /etc/nginx/novashield-waf/main.conf <<'NSEOF'
{first}
NSEOF
else
cat > /etc/nginx/novashield-waf/main.conf <<'NSEOF'
{base}
NSEOF
fi
{{ echo "Include $SETUP"
  for f in /etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf; do [ -f "$f" ] && echo "Include $f"; done
  echo "Include $RULES/*.conf"
  for f in /etc/modsecurity/crs/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf; do [ -f "$f" ] && echo "Include $f"; done
}} >> /etc/nginx/novashield-waf/main.conf
cat > /etc/nginx/conf.d/zz-novashield-waf.conf <<'NSEOF'
# Managed by NovaShield: ModSecurity + OWASP CRS for every site. Turn it off for one site with "modsecurity off;" in its server block.
modsecurity on;
modsecurity_rules_file /etc/nginx/novashield-waf/main.conf;
NSEOF
if ! nginx -t; then
  log "nginx -t failed - restoring the previous state"
  rm -f /etc/nginx/conf.d/zz-novashield-waf.conf
  [ -f $B/zz-novashield-waf.conf ] && cp -a $B/zz-novashield-waf.conf /etc/nginx/conf.d/ && cp -a $B/main.conf /etc/nginx/novashield-waf/
  nginx -t; exit 1
fi
systemctl reload nginx 2>/dev/null || nginx -s reload
sleep 2
if [ -n "$UP" ] && ! probe >/dev/null; then
  log "nginx no longer answers after the change - restoring the previous state"
  rm -f /etc/nginx/conf.d/zz-novashield-waf.conf
  [ -f $B/zz-novashield-waf.conf ] && cp -a $B/zz-novashield-waf.conf /etc/nginx/conf.d/ && cp -a $B/main.conf /etc/nginx/novashield-waf/
  nginx -t && (systemctl reload nginx 2>/dev/null || nginx -s reload); exit 1
fi
[ $FIRST = 1 ] && [ "{mode}" = On ] && log "first installation: detection only - review the WAF hits, then roll out again to block"
log "ModSecurity + OWASP CRS active on nginx: mode {mode}, paranoia {pl}, anomaly threshold {threshold}"
"""
    apache = PRELUDE + rf"""
APCTL=$(command -v apache2ctl || command -v apachectl)
[ -n "$APCTL" ] || {{ log "Apache is not installed"; exit 10; }}
mkdir -p {WAF_LOG_DIR} && chmod 750 {WAF_LOG_DIR}
if [ -d /etc/apache2 ]; then
  log "installing libapache2-mod-security2 + OWASP Core Rule Set ..."
  pkg_install libapache2-mod-security2 modsecurity-crs >/dev/null || {{ log "package installation failed"; exit 1; }}
  $APCTL -M 2>/dev/null | grep -q security2_module || {{ a2enmod -q security2 >/dev/null && touch /etc/modsecurity/.novashield-enabled-module; }}
  CONF=/etc/modsecurity/novashield-waf.conf
else
  log "installing mod_security + CRS ..."
  pkg_install mod_security mod_security_crs >/dev/null || {{ log "package installation failed"; exit 1; }}
  mkdir -p /etc/httpd/modsecurity.d; CONF=/etc/httpd/modsecurity.d/novashield-waf.conf
fi
B=/var/backups/novashield/waf-$NS_TOKEN; mkdir -p $B
{probe}
FIRST=1; [ -f "$CONF" ] && FIRST=0
[ -f "$CONF" ] && cp -a "$CONF" $B/conf
UP=$(probe || true)
if [ $FIRST = 1 ]; then
cat > "$CONF" <<'NSEOF'
{first}
NSEOF
else
cat > "$CONF" <<'NSEOF'
{base}
NSEOF
fi
if ! $APCTL configtest; then
  log "apache configtest failed - restoring the previous state"
  if [ -f $B/conf ]; then cp -a $B/conf "$CONF"; else rm -f "$CONF"; fi
  if [ -f /etc/modsecurity/.novashield-enabled-module ]; then a2dismod -q security2 >/dev/null 2>&1; rm -f /etc/modsecurity/.novashield-enabled-module; fi
  $APCTL configtest; exit 1
fi
$APCTL graceful 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd
sleep 2
if [ -n "$UP" ] && ! probe >/dev/null; then
  log "Apache no longer answers after the change - restoring the previous state"
  if [ -f $B/conf ]; then cp -a $B/conf "$CONF"; else rm -f "$CONF"; fi
  $APCTL configtest && ($APCTL graceful 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd); exit 1
fi
[ $FIRST = 1 ] && [ "{mode}" = On ] && log "first installation: detection only - review the WAF hits, then roll out again to block"
log "ModSecurity + OWASP CRS active on Apache: mode {mode}, paranoia {pl}, anomaly threshold {threshold}"
"""
    if server == "nginx":
        return nginx
    if server == "apache":
        return apache
    # auto: nginx if present, otherwise Apache
    return PRELUDE + "\nif command -v nginx >/dev/null 2>&1; then\n" + \
        "cat > /run/novashield-waf-$NS_TOKEN.sh <<'NSWAF'\n" + nginx + "\nNSWAF\nelse\n" + \
        "cat > /run/novashield-waf-$NS_TOKEN.sh <<'NSWAF'\n" + apache + "\nNSWAF\nfi\n" + \
        "NS_TOKEN=$NS_TOKEN sh /run/novashield-waf-$NS_TOKEN.sh; rc=$?; rm -f /run/novashield-waf-$NS_TOKEN.sh; exit $rc\n"


# --------------------------------------------------------------------------- distributed scrapers

# what a browser User-Agent consists of; anything else (quotes, $, %, backslash, braces) could break out of the rule
SCRAPER_UA_RE = re.compile(r"^[A-Za-z0-9 ._;:,()/+\-]{20,400}$")
SCRAPER_COOKIE_RE = re.compile(r"^[A-Za-z0-9_\-]{0,64}$")


def scraper_params(p: dict[str, Any]) -> tuple[list[str], bool, str]:
    """Validated (user agents, require no Referer, cookie name part) - raises PlaybookError."""
    raw = p.get("user_agents") or ""
    items = raw if isinstance(raw, list) else str(raw).splitlines()
    uas = []
    for it in items:
        ua = str(it).strip()
        if not ua:
            continue
        if not SCRAPER_UA_RE.match(ua):
            raise PlaybookError(f"not a plain browser User-Agent (20-400 characters, no quotes, $, % or backslashes): {ua[:80]!r}")
        if ua not in uas:
            uas.append(ua)
    if not uas:
        raise PlaybookError("give the exact User-Agent of the scraper (one per line)")
    if len(uas) > 10:
        raise PlaybookError("at most 10 User-Agents")
    cookie = str(p.get("cookie") or "").strip()
    if not SCRAPER_COOKIE_RE.match(cookie):
        raise PlaybookError("cookie: letters, digits, _ and - only (a part of the application's cookie name, e.g. phpbb3_)")
    return uas, _b(p.get("require_no_referer", True)), cookie


SCRAPER_PROBE = r"""
probe() {  # does the web server still answer (any HTTP status)?
  for u in http://127.0.0.1/ https://127.0.0.1/; do
    if has curl; then c=$(curl -sk -o /dev/null -m 5 -w '%{http_code}' "$u" 2>/dev/null); [ "${c:-000}" != 000 ] && { echo "$u"; return 0; }; fi
  done
  return 1
}
normal() {  # HTTP status for an ordinary current browser without Referer or cookie (what the rule must never block)
  has curl || { echo skip; return; }
  u=$(probe) || { echo 000; return; }
  curl -sk -o /dev/null -m 5 -A "$NS_NORMAL_UA" -w '%{http_code}' "$u" 2>/dev/null || true
}
normal_broken() {  # $1 before, $2 after: the change made the site refuse or fail ordinary visitors
  [ "$1" = skip ] && return 1
  [ "$2" = 403 ] && [ "$1" != 403 ] && return 0
  case "$1" in 2??|3??) case "$2" in 2??|3??) return 1 ;; *) return 0 ;; esac ;; esac
  return 1
}
"""


def normal_ua(today: Any = None) -> str:
    """A current desktop Chrome User-Agent (the version estimated from Chrome's release cadence)."""
    from datetime import date

    from ..botnet import expected_major

    major = expected_major("Chrome", today or date.today())
    return f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"


def _defaults_scraper(info: dict[str, Any]) -> dict[str, Any]:
    """Pre-filled from the distributed-scraper alarm of the server, if one is on."""
    s = info.get("scraper") or {}
    if not s.get("user_agents"):
        return {}
    return {"user_agents": "\n".join(s["user_agents"]), "cookie": s.get("cookie") or ""}


def build_scraper(info, p) -> str:
    server = str(p.get("server") or "auto")
    if str(p.get("action") or "install") == "remove":
        return PRELUDE + r"""
removed=0
if [ -f /etc/nginx/conf.d/novashield-scraper.conf ] && has nginx; then
  for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
    [ -f "$f" ] || continue
    grep -q novashield-scraper "$f" || continue
    t=$(readlink -f "$f"); sed '/novashield-scraper\.conf;/d' "$t" > "$t.ns" && cat "$t.ns" > "$t" && rm -f "$t.ns"
  done
  rm -f /etc/nginx/conf.d/novashield-scraper.conf /etc/nginx/snippets/novashield-scraper.conf
  nginx -t && (systemctl reload nginx 2>/dev/null || nginx -s reload) && removed=1
fi
if has a2disconf && [ -f /etc/apache2/conf-available/zz-novashield-scraper.conf ]; then a2disconf -q zz-novashield-scraper >/dev/null 2>&1; rm -f /etc/apache2/conf-available/zz-novashield-scraper.conf; removed=1; fi
[ -f /etc/httpd/conf.d/zz-novashield-scraper.conf ] && rm -f /etc/httpd/conf.d/zz-novashield-scraper.conf && removed=1
APCTL=$(command -v apache2ctl || command -v apachectl)
if [ -n "$APCTL" ] && [ $removed = 1 ]; then $APCTL configtest && ($APCTL graceful 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd); fi
log "NovaShield scraper block removed"
"""
    uas, no_ref, cookie = scraper_params(p)
    what = "User-Agent " + ("+ no Referer " if no_ref else "") + (f"+ no cookie matching '{cookie}' " if cookie else "") + "-> 403"
    # Apache: one expression, evaluated before authorization (the application - and its session table - is never reached)
    cond = "%{HTTP_USER_AGENT} in { " + ", ".join(f"'{ua}'" for ua in uas) + " }"
    if no_ref:
        cond += " && -z %{HTTP_REFERER}"
    if cookie:
        cond += f" && %{{HTTP_COOKIE}} !~ /{cookie}/"
    apache_conf = "\n".join([
        f"# Managed by NovaShield: distributed scraper block ({what}). Lift it: playbook web_scraper_block, action=remove",
        "<IfModule mod_setenvif.c>",
        f'    SetEnvIfExpr "{cond}" ns_scraper',
        "</IfModule>", *_apache_allow("ns_scraper", _allow(info)),
        "# AuthMerging And: only ever ADDS a restriction - existing Require rules of your sites keep applying.",
        '<Location "/">', "    AuthMerging And", "    <RequireAll>", "        Require all granted",
        "        Require not env ns_scraper", "    </RequireAll>", "</Location>"])
    # nginx: maps in the http context, one "if" per server block
    maps = [f"# Managed by NovaShield: distributed scraper block ({what}). Lift it: playbook web_scraper_block, action=remove",
            # anchored regex keys: exact keys are hashed, and a whole User-Agent is longer than nginx's default
            # map_hash_bucket_size (64) - the configtest refused the rule on every nginx
            "map $http_user_agent $ns_scr_ua {", "    default 0;"] + [f"    {_nginx_exact(ua)} 1;" for ua in uas] + ["}"]
    last = "$ns_scr_ua"
    if no_ref:
        maps += ['map "$ns_scr_ua:$http_referer" $ns_scr_noref {', "    default 0;", '    "1:" 1;', "}"]
        last = "$ns_scr_noref"
    if cookie:
        maps += ["map $http_cookie $ns_scr_cookie {", "    default 0;", f'    "~{cookie}" 1;', "}",
                 f'map "{last}$ns_scr_cookie" $ns_scraper_r {{', "    default 0;", '    "10" 1;', "}"]
    else:
        maps += [f"map {last} $ns_scraper_r {{", "    default 0;", '    "1" 1;', "}"]
    maps += _nginx_allow("ns_allow_s", _allow(info)) + ['map "$ns_allow_s$ns_scraper_r" $ns_scraper {', "    default 0;", '    "01" 1;', "}"]
    normal_env = f"NS_NORMAL_UA='{normal_ua()}'\n"
    nginx = PRELUDE + normal_env + SCRAPER_PROBE + rf"""
has nginx || {{ log "nginx is not installed on this host"; exit 10; }}
B=/var/backups/novashield/scraper-$NS_TOKEN; mkdir -p $B
CONF=/etc/nginx/conf.d/novashield-scraper.conf
SNIP=/etc/nginx/snippets/novashield-scraper.conf
mkdir -p /etc/nginx/conf.d /etc/nginx/snippets
[ -f $CONF ] && cp -a $CONF $B/conf; [ -f $SNIP ] && cp -a $SNIP $B/snip
: > $B/edited
UP=$(probe || true)
NB=$(normal)
cat > $CONF <<'NSEOF'
{chr(10).join(maps)}
NSEOF
cat > $SNIP <<'NSEOF'
# Managed by NovaShield (server context): distributed scraper block
if ($ns_scraper) {{ return 403; }}
NSEOF
n=0
for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
  [ -f "$f" ] || continue
  t=$(readlink -f "$f")
  [ "$t" = "$CONF" ] && continue
  grep -q 'novashield-scraper' "$t" && continue
  grep -qE '^[[:space:]]*server_name[[:space:]].*;' "$t" || continue
  cp -a "$t" "$B/$(echo "$t" | tr / _)"; echo "$t" >> $B/edited
  awk '{{print}} /^[ \t]*server_name[ \t].*;[ \t]*(#.*)?$/ {{match($0,/^[ \t]*/); print substr($0,1,RLENGTH) "include /etc/nginx/snippets/novashield-scraper.conf;"}}' "$t" > "$t.ns" && cat "$t.ns" > "$t" && rm -f "$t.ns"
  n=$((n+1))
done
restore() {{
  while IFS= read -r t; do [ -n "$t" ] && cp -a "$B/$(echo "$t" | tr / _)" "$t"; done < $B/edited
  if [ -f $B/conf ]; then cp -a $B/conf $CONF; else rm -f $CONF; fi
  if [ -f $B/snip ]; then cp -a $B/snip $SNIP; else rm -f $SNIP; fi
}}
if ! nginx -t; then log "nginx -t failed - all changes restored"; restore; nginx -t; exit 1; fi
systemctl reload nginx 2>/dev/null || nginx -s reload || {{ restore; exit 1; }}
sleep 2
if [ -n "$UP" ] && ! probe >/dev/null; then
  log "nginx no longer answers after the change - restoring the previous state"
  restore; nginx -t && (systemctl reload nginx 2>/dev/null || nginx -s reload); exit 1
fi
NA=$(normal)
if normal_broken "$NB" "$NA"; then
  log "an ordinary browser got HTTP $NA after the change (before: $NB) - restoring the previous state"
  restore; nginx -t && (systemctl reload nginx 2>/dev/null || nginx -s reload); exit 1
fi
[ "$NA" = skip ] || log "ordinary browser check: HTTP $NB before, $NA after"
log "scraper block active on nginx ({what}); added to $n config file(s)"
log "server blocks without it can opt in with: include /etc/nginx/snippets/novashield-scraper.conf;"
"""
    apache = PRELUDE + normal_env + SCRAPER_PROBE + rf"""
APCTL=$(command -v apache2ctl || command -v apachectl)
[ -n "$APCTL" ] || {{ log "Apache is not installed on this host"; exit 10; }}
if [ -d /etc/apache2/conf-available ]; then
  CONF=/etc/apache2/conf-available/zz-novashield-scraper.conf; DEB=1
  a2enmod -q setenvif authz_core >/dev/null 2>&1
else
  CONF=/etc/httpd/conf.d/zz-novashield-scraper.conf; DEB=0
fi
B=/var/backups/novashield/scraper-$NS_TOKEN; mkdir -p $B
[ -f "$CONF" ] && cp -a "$CONF" $B/conf
UP=$(probe || true)
NB=$(normal)
cat > "$CONF" <<'NSEOF'
{apache_conf}
NSEOF
[ $DEB = 1 ] && a2enconf -q zz-novashield-scraper >/dev/null
restore() {{
  if [ -f $B/conf ]; then cp -a $B/conf "$CONF"; else rm -f "$CONF"; [ $DEB = 1 ] && a2disconf -q zz-novashield-scraper >/dev/null 2>&1; fi
}}
if ! $APCTL configtest; then
  log "apache configtest failed - restoring the previous state"
  restore; $APCTL configtest; exit 1
fi
$APCTL graceful 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd
sleep 2
if [ -n "$UP" ] && ! probe >/dev/null; then
  log "Apache no longer answers after the change - restoring the previous state"
  restore; $APCTL configtest && ($APCTL graceful 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd); exit 1
fi
NA=$(normal)
if normal_broken "$NB" "$NA"; then
  log "an ordinary browser got HTTP $NA after the change (before: $NB) - restoring the previous state"
  restore; $APCTL configtest && ($APCTL graceful 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd); exit 1
fi
[ "$NA" = skip ] || log "ordinary browser check: HTTP $NB before, $NA after"
log "scraper block active on Apache ({what}): $CONF"
"""
    if server == "nginx":
        return nginx
    if server == "apache":
        return apache
    # auto: the web server that runs (nginx in front of Apache sees the same headers), nginx if both only exist
    return PRELUDE + "\nAPCTL=$(command -v apache2ctl || command -v apachectl)\n" + \
        "if has nginx && { pgrep -x nginx >/dev/null 2>&1 || [ -z \"$APCTL\" ]; }; then\n" + \
        "cat > /run/novashield-scraper-$NS_TOKEN.sh <<'NSSCR'\n" + nginx + "\nNSSCR\nelse\n" + \
        "cat > /run/novashield-scraper-$NS_TOKEN.sh <<'NSSCR'\n" + apache + "\nNSSCR\nfi\n" + \
        "NS_TOKEN=$NS_TOKEN sh /run/novashield-scraper-$NS_TOKEN.sh; rc=$?; rm -f /run/novashield-scraper-$NS_TOKEN.sh; exit $rc\n"


# --------------------------------------------------------------------------- traps (novashield/traps.py)

TRAP_CHECK = r"""
answers() {  # $1 host name, $2 path, $3 text: does this site of the server answer the path with that text?
  for ip in 127.0.0.1 $MYIP; do
    curl -sk -m 5 -A ns-trap-check --resolve "$1:443:$ip" "https://$1$2" 2>/dev/null | grep -qE -- "$3" && return 0
    curl -s -m 5 -A ns-trap-check --resolve "$1:80:$ip" "http://$1$2" 2>/dev/null | grep -qE -- "$3" && return 0
  done
  return 1
}
MYIP=$(hostname -I 2>/dev/null | awk '{print $1}')
NAMES=$(sites | tr ' ' '\n' | grep -E '^[A-Za-z0-9.-]+\.[A-Za-z0-9-]+$' | sort -u | head -25)
[ -n "$NAMES" ] || NAMES=localhost
REAL=0
for n in $NAMES; do  # a real secret file that is public right now?
  for p in /.env /.env.bak /.env.production /backup.sql /wp-config.php.bak /.aws/credentials; do
    if answers "$n" "$p" '^[A-Z][A-Z0-9_]+=|CREATE TABLE|DB_PASSWORD|aws_secret_access_key' && ! answers "$n" "$p" "$MARK"; then
      log "WARNING: $n$p is a REAL file anybody can download - change what is in it and move it away"; REAL=$((REAL+1))
    fi
  done
done
"""

TRAP_RESULT = r"""
SITES=0; SERVED=0
for n in $NAMES; do
  SITES=$((SITES+1))
  if answers "$n" /.env "$MARK"; then SERVED=$((SERVED+1)); else log "note: $n does not answer /.env with the trap (another rule, a redirect or a proxy comes first)"; fi
done
has curl || log "curl is missing - not checked whether the sites answer"
log "traps answer on $SERVED of $SITES site(s)"
echo "NS_TRAPS sites=$SITES served=$SERVED real=$REAL"
"""


def _traps(info: dict[str, Any]) -> dict[str, Any]:
    t = info.get("traps")
    if not t:
        raise PlaybookError("switch the traps on under Active Shield - Traps (they need the bait of the server)")
    return t


def build_traps_web(info, p) -> str:
    if str(p.get("action") or "install") == "remove":
        return PRELUDE + r"""
if has nginx && [ -f /etc/nginx/conf.d/novashield-traps.conf ]; then
  for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
    [ -f "$f" ] || continue
    grep -q 'snippets/novashield-traps' "$f" || continue
    t=$(readlink -f "$f"); sed '/novashield-traps\.conf;/d' "$t" > "$t.ns" && cat "$t.ns" > "$t" && rm -f "$t.ns"
  done
  rm -f /etc/nginx/conf.d/novashield-traps.conf /etc/nginx/snippets/novashield-traps.conf
  nginx -t || exit 1
  systemctl reload nginx 2>/dev/null || nginx -s reload
  sleep 2  # a reload only signals nginx: the old workers answer for a moment longer
fi
R=0
if [ -f /etc/apache2/conf-available/zz-novashield-traps.conf ]; then a2disconf -q zz-novashield-traps >/dev/null 2>&1; rm -f /etc/apache2/conf-available/zz-novashield-traps.conf; R=1; fi
if [ -f /etc/httpd/conf.d/zz-novashield-traps.conf ]; then rm -f /etc/httpd/conf.d/zz-novashield-traps.conf; R=1; fi
if [ $R = 1 ]; then
  APCTL=$(command -v apache2ctl || command -v apachectl)
  $APCTL configtest || exit 1
  $APCTL graceful 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd
  sleep 2
fi
rm -rf /var/lib/novashield-traps-web
log "website traps removed"
"""
    from .. import traps

    t = _traps(info)
    http, server = traps.nginx_conf(t)
    nginx = PRELUDE + f"TAG={q(t['tag'])}\nMARK={q(t.get('mark') or '_' + t['tag'])}\n" + SCRAPER_PROBE + rf"""
NS_NORMAL_UA={q(normal_ua())}
has nginx || {{ log "nginx is not installed on this host"; exit 10; }}
B=/var/backups/novashield/traps-$NS_TOKEN; mkdir -p $B
CONF=/etc/nginx/conf.d/novashield-traps.conf
SNIP=/etc/nginx/snippets/novashield-traps.conf
mkdir -p /etc/nginx/conf.d /etc/nginx/snippets
[ -f $CONF ] && cp -a $CONF $B/conf; [ -f $SNIP ] && cp -a $SNIP $B/snip
: > $B/edited
sites() {{ nginx -T 2>/dev/null | sed -n 's/^[[:space:]]*server_name[[:space:]]\+\(.*\);.*/\1/p'; }}
""" + TRAP_CHECK + rf"""
UP=$(probe || true); NB=$(normal)
echo {q(traps.b64(http))} | base64 -d > $CONF && chmod 600 $CONF
echo {q(traps.b64(server))} | base64 -d > $SNIP && chmod 600 $SNIP
n=0
for f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
  [ -f "$f" ] || continue
  t=$(readlink -f "$f")
  [ "$t" = "$CONF" ] && continue
  grep -qxF "$t" $B/edited && continue
  grep -qE '^[[:space:]]*server_name[[:space:]].*;' "$t" || continue
  cp -a "$t" "$B/$(echo "$t" | tr / _)"; echo "$t" >> $B/edited
  # always the first include after server_name: the web protection would close the connection before the trap answers
  sed '/novashield-traps\.conf;/d' "$t" | awk '{{print}} /^[ \t]*server_name[ \t].*;[ \t]*(#.*)?$/ {{match($0,/^[ \t]*/); print substr($0,1,RLENGTH) "include /etc/nginx/snippets/novashield-traps.conf;"}}' > "$t.ns" && cat "$t.ns" > "$t"; rm -f "$t.ns"
  n=$((n+1))
done
restore() {{
  while IFS= read -r t; do [ -n "$t" ] && cp -a "$B/$(echo "$t" | tr / _)" "$t"; done < $B/edited
  if [ -f $B/conf ]; then cp -a $B/conf $CONF; else rm -f $CONF; fi
  if [ -f $B/snip ]; then cp -a $B/snip $SNIP; else rm -f $SNIP; fi
}}
reload() {{ systemctl reload nginx 2>/dev/null || nginx -s reload; }}
[ $n -gt 0 ] || {{ log "no site with a server_name found - nothing to protect"; restore; exit 10; }}
if ! nginx -t; then log "nginx -t failed - all changes restored"; restore; nginx -t; exit 1; fi
reload || {{ restore; exit 1; }}
sleep 2
if [ -n "$UP" ] && ! probe >/dev/null; then log "nginx no longer answers after the change - restoring the previous state"; restore; nginx -t && reload; exit 1; fi
NA=$(normal)
if normal_broken "$NB" "$NA"; then log "an ordinary browser got HTTP $NA after the change (before: $NB) - restoring the previous state"; restore; nginx -t && reload; exit 1; fi
log "website traps active on nginx, added to $n config file(s)"
""" + TRAP_RESULT
    conf, files = traps.apache_conf(t)
    write = "\n".join(f"echo {q(traps.b64(body))} | base64 -d > $NEW/{name}" for name, body in files.items())
    apache = PRELUDE + f"TAG={q(t['tag'])}\nMARK={q(t.get('mark') or '_' + t['tag'])}\n" + SCRAPER_PROBE + rf"""
NS_NORMAL_UA={q(normal_ua())}
APCTL=$(command -v apache2ctl || command -v apachectl)
[ -n "$APCTL" ] || {{ log "Apache is not installed on this host"; exit 10; }}
if [ -d /etc/apache2/conf-available ]; then
  CONF=/etc/apache2/conf-available/zz-novashield-traps.conf; DEB=1
  a2enmod -q alias include authz_core >/dev/null 2>&1
  {"a2enmod -q ratelimit >/dev/null 2>&1" if t.get("slow") else ":"}
else
  CONF=/etc/httpd/conf.d/zz-novashield-traps.conf; DEB=0
fi
B=/var/backups/novashield/traps-$NS_TOKEN; mkdir -p $B
WEB={traps.WEB_DIR}
[ -f "$CONF" ] && cp -a "$CONF" $B/conf; [ -d $WEB ] && cp -a $WEB $B/web
sites() {{ $APCTL -S 2>/dev/null | grep -oE '(namevhost|alias|[0-9*\]]:?[0-9]*) +[A-Za-z0-9.-]+\.[A-Za-z0-9-]+' | awk '{{print $NF}}'; }}
""" + TRAP_CHECK + rf"""
UP=$(probe || true); NB=$(normal)
NEW=$WEB.new; rm -rf $NEW; mkdir -p $NEW
{write}
if ! $APCTL -M 2>/dev/null | grep -q include_module; then  # without mod_include the second of the request is unknown
  for f in $NEW/*; do sed 's/<!--#config timefmt="%s" --><!--#echo var="DATE_LOCAL" -->/'"$(date +%s)"'/g' "$f" > "$f.ns" && mv "$f.ns" "$f"; done
  log "mod_include is not loaded: the fake login is the same for every visitor"
fi
chmod 755 $NEW; chmod 644 $NEW/*; rm -rf $WEB; mv $NEW $WEB
has chcon && chcon -R -t httpd_sys_content_t $WEB 2>/dev/null
echo {q(traps.b64(conf))} | base64 -d > "$CONF" && chmod 600 "$CONF"
[ $DEB = 1 ] && a2enconf -q zz-novashield-traps >/dev/null
restore() {{
  if [ -f $B/conf ]; then cp -a $B/conf "$CONF"; else rm -f "$CONF"; [ $DEB = 1 ] && a2disconf -q zz-novashield-traps >/dev/null 2>&1; fi
  rm -rf $WEB; [ -d $B/web ] && cp -a $B/web $WEB
  return 0
}}
reload() {{ $APCTL graceful 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd; }}
if ! $APCTL configtest; then log "apache configtest failed - restoring the previous state"; restore; $APCTL configtest; exit 1; fi
reload
sleep 2
if [ -n "$UP" ] && ! probe >/dev/null; then log "Apache no longer answers after the change - restoring the previous state"; restore; $APCTL configtest && reload; exit 1; fi
NA=$(normal)
if normal_broken "$NB" "$NA"; then log "an ordinary browser got HTTP $NA after the change (before: $NB) - restoring the previous state"; restore; $APCTL configtest && reload; exit 1; fi
log "website traps active on Apache: $CONF"
""" + TRAP_RESULT
    server_kind = str(p.get("server") or "auto")
    if server_kind in ("nginx", "apache"):
        return nginx if server_kind == "nginx" else apache
    return PRELUDE + "\nAPCTL=$(command -v apache2ctl || command -v apachectl)\n" + \
        "if has nginx && { pgrep -x nginx >/dev/null 2>&1 || [ -z \"$APCTL\" ]; }; then\n" + \
        "cat > /run/novashield-traps-$NS_TOKEN.sh <<'NSTRAP'\n" + nginx + "\nNSTRAP\nelse\n" + \
        "cat > /run/novashield-traps-$NS_TOKEN.sh <<'NSTRAP'\n" + apache + "\nNSTRAP\nfi\n" + \
        "NS_TOKEN=$NS_TOKEN sh /run/novashield-traps-$NS_TOKEN.sh; rc=$?; rm -f /run/novashield-traps-$NS_TOKEN.sh; exit $rc\n"


TRAP_FILES_REMOVE = r"""
D=${NS_TRAPS_DIR:-/var/lib/novashield-traps}
if [ -f $D/files.list ]; then  # "<sha256>  <path>": only what is still exactly as NovaShield wrote it
  while IFS= read -r l; do
    h=${l%%  *}; f=${l#*  }
    { [ -f "$f" ] && [ ! -L "$f" ]; } || continue
    if [ "$(sha256sum < "$f" | cut -d' ' -f1)" = "$h" ]; then rm -f "$f"; else log "left alone, it was changed: $f"; fi
  done < $D/files.list
  [ -f $D/dirs.list ] && while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < $D/dirs.list
fi
rm -rf "$D"
"""


def build_traps_files(info, p) -> str:
    if str(p.get("action") or "install") == "remove":
        return PRELUDE + TRAP_FILES_REMOVE + '\nlog "fake secret files removed"\n'
    from .. import traps

    t = _traps(info)
    lines = [f"put {q(f['path'])} {f['mode']} {1 if f['watch'] else 0} {1 if f.get('only_new_dir') else 0} {q(traps.b64(f['body']))}" for f in t["files"]]
    return PRELUDE + TRAP_FILES_REMOVE + rf"""
DULL={q(t['dull'])}
umask 077; mkdir -p "$D"
: > $D/files.list; : > $D/dirs.list; : > $D/watch.list
OLD=946684800  # an access time long ago: the next time somebody reads the file, it changes (needs no extra software)
N=0; SKIP=0; ALARM=1
put() {{  # path mode watch only-in-a-new-directory content
  dir=$(dirname "$1")
  if [ -e "$1" ] || [ -L "$1" ]; then log "exists already, left alone: $1"; SKIP=$((SKIP+1)); return; fi
  if [ -d "$dir" ]; then
    [ "$4" = 1 ] && ! grep -qxF "$dir" $D/dirs.list && {{ log "in use, left alone: $dir"; SKIP=$((SKIP+1)); return; }}
  else
    mkdir -p "$dir" || {{ SKIP=$((SKIP+1)); return; }}
    case "$dir" in /root/*) chmod 700 "$dir" ;; *) chmod 755 "$dir" ;; esac
    echo "$dir" >> $D/dirs.list
  fi
  printf '%s' "$5" | base64 -d > "$1" || {{ rm -f "$1"; SKIP=$((SKIP+1)); return; }}
  chmod "$2" "$1"; touch -m -d "${{AGE:-97}} days ago" "$1" 2>/dev/null
  printf '%s  %s\n' "$(sha256sum < "$1" | cut -d' ' -f1)" "$1" >> $D/files.list
  N=$((N+1)); log "placed: $1"
  [ "$3" = 1 ] || return 0
  c="$dir/$DULL"  # a dull neighbour: a backup reads both, somebody who looks for secrets only the fake one
  if [ ! -e "$c" ]; then
    echo "$(basename "$dir")" > "$c"; chmod "$2" "$c"; touch -m -d "${{AGE:-97}} days ago" "$c" 2>/dev/null
    printf '%s  %s\n' "$(sha256sum < "$c" | cut -d' ' -f1)" "$c" >> $D/files.list
  fi
  touch -a -d @$OLD "$1" "$c" 2>/dev/null
  cat "$1" >/dev/null
  if [ "$(stat -c %X "$1" 2>/dev/null)" = $OLD ]; then ALARM=0; log "no read alarm for $1: this file system does not record access times (noatime)"; return 0; fi
  touch -a -d @$OLD "$1"
  printf '%s|%s\n' "$1" "$c" >> $D/watch.list
}}
{chr(10).join(lines)}
[ -s $D/watch.list ] || ALARM=0
log "$N fake secret file(s) placed"
echo "NS_TRAPS files=$N skipped=$SKIP alarm=$ALARM"
"""


# --------------------------------------------------------------------------- honeypot sensor (novashield/sensors.py)

SENSOR_COMMON = r"""
DROP=/etc/ssh/sshd_config.d/50-novashield-sensor.conf
ST=/var/lib/novashield-sensor
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
H=$(awk -F: -v u="$U" '$1==u{print $6}' /etc/passwd)
[ -n "$H" ] && [ "$H" != / ] || { log "$U has no home directory"; exit 1; }
AK=$H/.ssh/authorized_keys
for p in "$H" "$H/.ssh" "$AK"; do [ ! -L "$p" ] || { log "$p is a symbolic link - not touching it"; exit 1; }; done
rootdir() { [ -d "$1" ] && [ ! -L "$1" ] && [ -n "$(find "$1" -maxdepth 0 -user 0 ! -perm -0020 ! -perm -0002 2>/dev/null)" ]; }
asuser() { (cd / && su -s /bin/sh -c "$1" "$U" sh "$AK"); }
keys_read() { if rootdir "$H" && rootdir "$H/.ssh"; then [ -f "$AK" ] && cat "$AK"; else asuser '[ -f "$1" ] && cat "$1"' </dev/null; fi; }
keys_write() {  # stdin -> the account's key file; root writes only where root owns every directory on the way
  if rootdir "$H" && rootdir "$H/.ssh"; then cat > "$AK.ns" && cat "$AK.ns" > "$AK" && rm -f "$AK.ns"; else asuser 'umask 077; cat > "$1"'; fi
}
reload_sshd() { systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || rc-service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || kill -HUP $(cat /run/sshd.pid /var/run/sshd.pid 2>/dev/null | head -1) 2>/dev/null; }
close_ports() {
  [ -f $ST/opened ] || return 0
  while read -r kind p; do
    case $kind in
      ufw) ufw delete allow "$p/tcp" >/dev/null 2>&1 ;;
      firewalld) firewall-cmd --permanent --remove-port="$p/tcp" >/dev/null 2>&1; FWR=1 ;;
    esac
  done < $ST/opened
  [ "${FWR:-0}" = 1 ] && firewall-cmd --reload >/dev/null 2>&1
  rm -f $ST/opened
}
"""


def b64(text: str) -> str:
    import base64

    return base64.b64encode(text.encode()).decode()


def _sensor(info: dict[str, Any]) -> dict[str, Any]:
    s = info.get("sensor")
    if not s:
        raise PlaybookError("set the sensor up under Active Shield - Honeypot (it needs the sensor key)")
    if not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", str(s.get("user") or "")) or s["user"] == "root":
        raise PlaybookError("the honeypot sensor needs NovaShield's own account on the server (the gate), not root")
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]{60,80} novashield-honeypot-sensor", str(s.get("key") or "")):
        raise PlaybookError("bad sensor key")
    return s


def sensor_dropin(user: str, ports: list[int]) -> str:
    """sshd: NovaShield's account may listen on these ports for remote forwarding - and on nothing else."""
    return "\n".join(["# Managed by NovaShield: honeypot sensor. Remove: playbook honeypot_sensor, action=remove",
                      f"Match User {user}", "    AllowTcpForwarding remote", "    GatewayPorts clientspecified",
                      "    PermitListen " + " ".join(f"*:{p}" for p in ports)]) + "\n"


def sensor_key_line(key: str, ports: list[int], from_: str = "") -> str:
    """The sensor key may only listen on the ports: no command (forced /bin/false), no shell, no pty, no gate."""
    opts = ["restrict", "port-forwarding"] + [f'permitlisten="*:{p}"' for p in ports] + ['command="/bin/false"']
    if from_:
        opts.append(f'from="{from_}"')
    return ",".join(opts) + " " + key


def build_honeypot_sensor(info, p) -> str:
    from .. import sensors

    s = _sensor(info)
    head = PRELUDE + f"U={q(s['user'])}\n" + SENSOR_COMMON
    if str(p.get("action") or "install") == "remove":
        return head + r"""
B=/var/backups/novashield/sensor-$NS_TOKEN; mkdir -p $B
[ -f $DROP ] && cp -a $DROP $B/drop
keys_read > $B/keys 2>/dev/null
if grep -q ' novashield-honeypot-sensor$' $B/keys; then grep -v ' novashield-honeypot-sensor$' $B/keys | keys_write; fi
rm -f $DROP
close_ports
rmdir $ST 2>/dev/null
if $SSHD -t; then reload_sshd; else log "sshd -t fails - check the sshd configuration"; exit 1; fi
log "honeypot sensor removed"
"""
    try:
        ssh, tcp = sensors.ports(p, info.get("ssh_ports"))
    except ValueError as exc:
        raise PlaybookError(str(exc)) from exc
    ports = ([ssh] if ssh else []) + tcp
    from_ = s.get("from") or ""
    if from_ and not re.fullmatch(r"[0-9a-fA-F.:/]{2,64}", from_):
        from_ = ""
    line = sensor_key_line(s["key"], ports, from_)
    return head + rf"""
PORTS={q(" ".join(map(str, ports)))}
v=$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9]*\)\.\([0-9]*\).*/\1 \2/p')
set -- $v
[ "${{1:-0}}" -gt 7 ] || {{ [ "${{1:-0}}" -eq 7 ] && [ "${{2:-0}}" -ge 8 ]; }} || {{ log "OpenSSH 7.8 or newer is needed (permitlisten)"; exit 10; }}
for p in $PORTS; do
  if ss -ltnH 2>/dev/null | awk '{{print $4}}' | grep -qE "[:.]$p\$"; then log "port $p is in use on this server - choose another one"; exit 1; fi
done
B=/var/backups/novashield/sensor-$NS_TOKEN; mkdir -p $B
[ -f $DROP ] && cp -a $DROP $B/drop
keys_read > $B/keys 2>/dev/null || : > $B/keys
restore() {{
  if [ -f $B/drop ]; then cp -a $B/drop $DROP; else rm -f $DROP; fi
  keys_write < $B/keys
  close_ports
}}
mkdir -p /etc/ssh/sshd_config.d $ST
echo {q(b64(sensor_dropin(s["user"], ports)))} | base64 -d > $DROP && chmod 600 $DROP
{{ grep -v ' novashield-honeypot-sensor$' $B/keys; echo {q(line)}; }} | keys_write
mkdir -p /run/sshd 2>/dev/null
if ! $SSHD -t; then log "sshd -t rejected the configuration - restored"; restore; exit 1; fi
EFF=$($SSHD -T -C "user=$U,host=sensor.invalid,addr=203.0.113.1" 2>/dev/null)
if ! echo "$EFF" | grep -qi '^gatewayports clientspecified' || ! echo "$EFF" | grep -qiE '^allowtcpforwarding (remote|yes|all)'; then
  log "sshd does not read /etc/ssh/sshd_config.d - add 'Include /etc/ssh/sshd_config.d/*.conf' at the top of /etc/ssh/sshd_config. Restored."
  restore; exit 1
fi
for p in $PORTS; do echo "$EFF" | grep -i '^permitlisten' | grep -q ":$p" || {{ log "sshd does not allow port $p - restored"; restore; exit 1; }}; done
reload_sshd || {{ log "sshd could not be reloaded - restored"; restore; reload_sshd; exit 1; }}
: > $ST/opened
if has ufw && ufw status 2>/dev/null | grep -q '^Status: active'; then
  for p in $PORTS; do ufw allow "$p/tcp" comment 'novashield honeypot sensor' >/dev/null && echo "ufw $p" >> $ST/opened; done
fi
if has firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
  for p in $PORTS; do firewall-cmd --permanent --add-port="$p/tcp" >/dev/null && echo "firewalld $p" >> $ST/opened; done
  firewall-cmd --reload >/dev/null
fi
log "honeypot sensor ready: sshd lets NovaShield listen on $PORTS"
echo "NS_SENSOR ports=$(echo $PORTS | tr ' ' ',')"
"""


# --------------------------------------------------------------------------- incident response


def build_isolate(info, p) -> str:
    ns_ip = info.get("ns_ip") or ""
    if not ns_ip:
        raise PlaybookError("NovaShield's own address on this host is unknown - run a scan first")
    fam = "ip6" if ":" in ns_ip else "ip"
    extra = _cidrs(p.get("also_allow"), 16, 48)  # a broad network here would quietly defeat the isolation
    allow = "\n".join(f"    {'ip6' if ':' in c else 'ip'} saddr {c} accept" for c in extra)
    allow_out = "\n".join(f"    {'ip6' if ':' in c else 'ip'} daddr {c} accept" for c in extra)
    return PRELUDE + rf"""
has nft || {{ log "nftables (nft) is required for isolation"; exit 10; }}
cat > /run/novashield-isolate.nft <<'NSEOF'
table inet novashield_isolate
delete table inet novashield_isolate
table inet novashield_isolate {{
  chain input {{
    type filter hook input priority -250; policy drop;
    iif "lo" accept
    {fam} saddr {ns_ip} accept
{allow}
  }}
  chain output {{
    type filter hook output priority -250; policy drop;
    oif "lo" accept
    {fam} daddr {ns_ip} accept
{allow_out}
  }}
  chain forward {{
    type filter hook forward priority -250; policy drop;
  }}
}}
NSEOF
nft -c -f /run/novashield-isolate.nft || exit 1
arm_rollback <<'RB'
nft delete table inet novashield_isolate
RB
nft -f /run/novashield-isolate.nft && log "HOST ISOLATED: only NovaShield ({ns_ip}) can talk to it. Containers are cut off too. Run 'Release isolation' to undo (a reboot also releases it)."
"""


def build_release(info, p) -> str:
    return PRELUDE + r"""
nft delete table inet novashield_isolate 2>/dev/null && log "isolation released" || log "host was not isolated"
exit 0
"""


def build_kill(info, p) -> str:
    pid = str(p.get("pid") or "")
    if not pid.isdigit() or int(pid) <= 1:
        raise PlaybookError("pid must be a process id > 1")
    return PRELUDE + rf"""
P={pid}
[ -d /proc/$P ] || {{ log "process $P does not exist"; exit 1; }}
log "process: $(tr '\0' ' ' < /proc/$P/cmdline 2>/dev/null | head -c 300)"
log "executable: $(readlink /proc/$P/exe 2>/dev/null)"
log "user: $(stat -c %U /proc/$P 2>/dev/null)  parent: $(awk '/^PPid/{{print $2}}' /proc/$P/status)"
has ss && log "connections:" && ss -tunp 2>/dev/null | grep "pid=$P," | head -20
kill -STOP $P 2>/dev/null; sleep 1; kill -KILL $P && log "process $P killed"
"""


def build_custom(info, p) -> str:
    script = str(p.get("script") or "").strip()
    if not script:
        raise PlaybookError("script is empty")
    return "set -u\n" + script + "\n"


# =========================================================================== registry

PLAYBOOKS: dict[str, Playbook] = {pb.id: pb for pb in [
    Playbook("security_updates", "Install security updates",
             "Installs pending security updates only (unattended-upgrade / dnf --security / zypper patch).",
             "medium", "updates", build_security_updates, fixes=["UPD-001", "VUL-001"]),
    Playbook("all_updates", "Install all updates", "Upgrades all packages (keeps existing config files).",
             "medium", "updates", build_all_updates,
             params=[Param("autoremove", "Remove unused packages afterwards", "bool", False)], fixes=["UPD-002"]),
    Playbook("auto_updates", "Enable automatic security updates",
             "Configures unattended-upgrades (Debian/Ubuntu) or dnf-automatic (RHEL family) to install security fixes daily.",
             "low", "updates", build_auto_updates, auto_safe=True,
             params=[Param("auto_reboot", "Reboot automatically when required", "bool", False),
                     Param("reboot_time", "Automatic reboot time (HH:MM)", "str", "03:30")], fixes=["UPD-003"]),
    Playbook("fail2ban", "Install fail2ban for SSH",
             "Bans IPs after repeated failed SSH logins (escalating ban time). NovaShield's own address is never banned.",
             "low", "protection", build_fail2ban, auto_safe=True,
             params=[Param("maxretry", "Failed attempts before ban", "int", 5),
                     Param("ignore_ips", "Never ban these IPs/CIDRs", "str", "")], fixes=["IPS-001"]),
    Playbook("firewall_policy", "Apply firewall policy",
             "Default-deny inbound firewall (ufw or firewalld). SSH stays open (rate-limited or restricted to given sources) and "
             "NovaShield is always allowed. Automatically rolled back if NovaShield cannot reconnect within 2 minutes. "
             "Existing allow rules are kept unless 'reset' is chosen. Note: Docker-published ports bypass ufw.",
             "high", "network", build_firewall, defaults=_defaults_firewall, confirm_reconnect=True,
             params=[Param("allow_tcp", "Allowed TCP ports (comma separated)", "str", "80,443",
                           help="Pre-filled with the non-sensitive ports this host currently serves."),
                     Param("allow_udp", "Allowed UDP ports", "str", ""),
                     Param("ssh_sources", "Restrict SSH to these IPs/CIDRs (empty = anywhere, rate limited)", "str", ""),
                     Param("reset_existing", "Reset existing ufw rules first", "bool", False)],
             fixes=["NET-001", "NET-002", "NET-003", "EXP-001"]),
    Playbook("ssh_hardening", "Harden SSH server",
             "Keys-only login, root login policy, MaxAuthTries 3, short LoginGraceTime, no X11, modern/post-quantum crypto "
             "(only algorithms this OpenSSH supports). Validated with 'sshd -t' and auto-rolled back if NovaShield cannot reconnect.",
             "high", "ssh", build_ssh_hardening, defaults=_defaults_ssh, confirm_reconnect=True,
             params=[Param("disable_password_auth", "Disable password authentication", "bool", True,
                           help="Make sure every admin has an SSH key installed first."),
                     Param("root_login", "Root login", "choice", "prohibit-password", ["prohibit-password", "no", "keep"]),
                     Param("strong_crypto", "Modern algorithms only", "bool", True),
                     Param("max_auth_tries", "MaxAuthTries", "int", 3),
                     Param("disable_x11", "Disable X11 forwarding", "bool", True)],
             fixes=["SSH-001", "SSH-002", "SSH-003", "SSH-004", "SSH-005", "SSH-006", "SSH-007"]),
    Playbook("sysctl_hardening", "Kernel & network hardening (sysctl)",
             "SYN-flood (DDoS) protection, anti-spoofing, no ICMP redirects/source routing, ASLR, kernel pointer/dmesg "
             "restrictions, link protections. Persisted in /etc/sysctl.d/90-novashield.conf. Does not touch IP forwarding.",
             "low", "hardening", build_sysctl, auto_safe=True, fixes=["KRN-001", "KRN-002", "KRN-003"]),
    Playbook("auditd", "Enable audit logging", "Installs auditd with a baseline watching identity, sudo, SSH and persistence files.",
             "low", "logging", build_auditd, auto_safe=True, fixes=["LOG-002"]),
    Playbook("time_sync", "Enable time synchronization", "Enables systemd-timesyncd or chrony.",
             "low", "logging", build_time_sync, auto_safe=True, fixes=["LOG-001"]),
    Playbook("docker_hardening", "Harden Docker daemon",
             "Container log rotation (prevents full disks), live-restore (containers survive daemon restarts), optional "
             "no-new-privileges. Validated with 'dockerd --validate'.",
             "medium", "containers", build_docker_hardening,
             params=[Param("log_max_size", "Max log size per file", "str", "20m"),
                     Param("log_max_file", "Log files to keep", "int", 5),
                     Param("live_restore", "Enable live-restore", "bool", True),
                     Param("no_new_privileges", "Default no-new-privileges (may break images using setuid)", "bool", False),
                     Param("restart_daemon", "Restart dockerd now", "bool", False)],
             fixes=["CTR-011", "CTR-012"]),
    Playbook("nginx_protection", "Web protection for nginx (WAF-lite)",
             "Blocks vulnerability scanners, AI crawlers, exploit paths (/.env, /.git, backups ...) and SQLi/XSS/traversal/"
             "Log4Shell/command-injection patterns; per-IP rate and connection limits (L7 DDoS); security headers; hides "
             "version. Validated with 'nginx -t' and restored automatically on error.",
             "medium", "exposure", build_nginx,
             params=[Param("action", "Action", "choice", "install", ["install", "remove"]),
                     Param("block_scanners", "Block vulnerability scanners", "bool", True),
                     Param("block_ai_crawlers", "Block AI crawlers / scrapers", "bool", True),
                     Param("block_exploit_paths", "Block exploit paths", "bool", True),
                     Param("block_injections", "Block injection patterns", "bool", True),
                     Param("block_empty_ua", "Block requests without User-Agent", "bool", False),
                     Param("rate_limit_rps", "Requests/second per IP", "int", 30),
                     Param("rate_limit_burst", "Burst", "int", 80),
                     Param("conn_limit", "Concurrent connections per IP", "int", 64),
                     Param("security_headers", "Add security headers", "bool", True),
                     Param("hide_version", "Hide nginx version", "bool", True),
                     Param("auto_include", "Add protection to all server blocks", "bool", True)],
             fixes=["EXP-004", "EXP-006", "EXP-008"]),
    Playbook("waf_modsecurity", "Web application firewall (ModSecurity + OWASP CRS)",
             "Installs ModSecurity with the OWASP Core Rule Set for every site on nginx or Apache: inspects each request "
             "including bodies, cookies and headers and blocks SQL injection, XSS, RCE, LFI, scanners and protocol attacks "
             "before they reach your applications. Start in detection mode, check the alerts in Active Shield, then switch "
             "to blocking. Blocked requests feed the fleet-wide shield. Validated before reload, restored on error.",
             "medium", "exposure", build_waf,
             params=[Param("action", "Action", "choice", "install", ["install", "remove"]),
                     Param("use_policy", "Use the central WAF policy (Active Shield → WAF policy)", "bool", True,
                           help="One policy for every server, including rule exclusions. Turn off to use the values below for this server only."),
                     Param("mode", "Mode", "choice", "detect", ["detect", "block"], "detect = log only; block = return 403"),
                     Param("paranoia", "Paranoia level (1-4)", "int", 1, help="1 = few false positives; 2+ catches more but needs tuning"),
                     Param("threshold", "Inbound anomaly score threshold", "int", 5, help="5 = CRS default; raise if legitimate requests get blocked"),
                     Param("exclusions", "Application rule exclusions", "str", "",
                           help="comma separated: " + ", ".join(WAF_EXCLUSIONS)),
                     Param("server", "Web server", "choice", "auto", ["auto", "nginx", "apache"])],
             timeout=900),
    Playbook("apache_protection", "Web protection for Apache (WAF-lite)",
             "Blocks vulnerability scanners, AI crawlers, exploit paths and injection patterns for all sites, adds "
             "security headers, slowloris timeouts, hides the version and disables TRACE. Rules are AND-merged so they only "
             "add restrictions. Validated with 'apachectl configtest' and restored automatically on error. Combine with "
             "Port Guard for per-IP rate limits.",
             "medium", "exposure", build_apache,
             params=[Param("action", "Action", "choice", "install", ["install", "remove"]),
                     Param("block_scanners", "Block vulnerability scanners", "bool", True),
                     Param("block_ai_crawlers", "Block AI crawlers / scrapers", "bool", True),
                     Param("block_exploit_paths", "Block exploit paths", "bool", True),
                     Param("block_injections", "Block injection patterns", "bool", True),
                     Param("security_headers", "Add security headers", "bool", True),
                     Param("hide_version", "Hide Apache version", "bool", True)],
             fixes=["EXP-004", "EXP-006", "EXP-008"]),
    Playbook("web_scraper_block", "Block a distributed scraper",
             "Answers the requests of a scraper that comes from thousands of addresses with one browser signature with 403 "
             "at the web server: exact User-Agent, no Referer and (optionally) no cookie of your application - real visitors "
             "of the site carry one. The application is never reached, so it opens no sessions. Firewall blocks cannot "
             "help here: there are too many addresses and each is used only once or twice. Validated with configtest "
             "before a graceful reload, restored automatically on error or if the web server stops answering. The Active "
             "Shield proposes this with the values it saw when it detects such a scraper.",
             "medium", "exposure", build_scraper, defaults=_defaults_scraper,
             params=[Param("action", "Action", "choice", "install", ["install", "remove"]),
                     Param("user_agents", "Exact User-Agent(s), one per line", "text", "",
                           help="As the alarm shows them. Rules match the whole string, so other browser versions pass."),
                     Param("require_no_referer", "Only requests without Referer", "bool", True,
                           help="Visitors who follow a link or load page assets send one."),
                     Param("cookie", "...and without a cookie containing", "str", "",
                           help="Part of your application's cookie name, e.g. phpbb3_ (phpBB), wordpress_, PHPSESSID. "
                                "Signed-in and returning visitors keep passing. Empty = do not look at cookies."),
                     Param("server", "Web server", "choice", "auto", ["auto", "nginx", "apache"])],
             timeout=300),
    Playbook("traps_web", "Traps on websites (fake secrets for bots)",
             "Files that bots ask every web server for (/.env, /backup.sql, /wp-config.php.bak, /.git/config, /.aws/credentials) answer with an "
             "invented one. The login in it works nowhere; a login attempt with it blocks the source and tells you where it was stolen. Also "
             "warns you if one of these files is REAL and public. Nothing else on the site changes; validated with configtest, graceful reload, "
             "restored on error.",
             "medium", "exposure", build_traps_web,
             params=[Param("action", "Action", "choice", "install", ["install", "remove"]),
                     Param("server", "Web server", "choice", "auto", ["auto", "nginx", "apache"])], timeout=600),
    Playbook("traps_files", "Traps on the server (fake secret files)",
             "Puts a few invented secrets where an intruder looks (/opt, /var/backups, /root) and a fake security review that says everything "
             "here is monitored. Opening one raises an alarm (current gate needed), using the login in it means the server is compromised. Never "
             "overwrites a file, changes no configuration, installs nothing.",
             "low", "exposure", build_traps_files,
             params=[Param("action", "Action", "choice", "install", ["install", "remove"])], timeout=120),
    Playbook("honeypot_sensor", "Honeypot sensor (attackers on this server's ports reach NovaShield's honeypot)",
             "This server's own sshd listens on the chosen ports for NovaShield and passes every connection - with the "
             "attacker's address - over NovaShield's outgoing SSH connection into NovaShield's SSH honeypot and decoy ports. "
             "No honeypot code runs here and nothing is opened where NovaShield lives. A separate key may only listen on these "
             "ports: no command, no shell, no gate. Ports from 1024 up. Validated with sshd -t, restored on error.",
             "medium", "exposure", build_honeypot_sensor,
             params=[Param("action", "Action", "choice", "install", ["install", "remove"]),
                     Param("ssh_port", "SSH honeypot port (0 = none)", "int", 2222),
                     Param("tcp_ports", "Decoy TCP ports", "str", "1723, 2323, 5900",
                           help="Comma separated, 1024-65535. Nothing legitimate connects to them.")], timeout=180),
    Playbook("release_upgrade", "OS release upgrade (Ubuntu / Debian)",
             "Upgrades the system in place to the next distribution release (Ubuntu: do-release-upgrade non-interactive; "
             "Debian: next release in Debian's own sources, then a full upgrade keeping your configuration files). Pre-flight "
             "checks: no pending updates, no broken packages, 5 GB free. Runs detached, so a dropped connection cannot break it. "
             "Cannot be rolled back - take a snapshot or backup first.",
             "high", "updates", build_release_upgrade,
             params=[Param("confirm", "Type UPGRADE to confirm (no rollback possible)", "str", ""),
                     Param("reboot", "Reboot automatically when finished", "bool", True)],
             fixes=["UPD-006"], timeout=7200),
    Playbook("reboot", "Reboot", "Reboots the host (by default only if a reboot is pending).", "high", "updates",
             build_reboot, params=[Param("only_if_required", "Only if a reboot is required", "bool", True)],
             fixes=["UPD-004"], timeout=60),
    Playbook("isolate_host", "Isolate host (incident response)",
             "Cuts the host off the network except for NovaShield (and optional extra addresses). Kills attacker sessions "
             "and container traffic. Released by 'Release isolation' or a reboot.",
             "high", "incident", build_isolate, confirm_reconnect=True,
             params=[Param("also_allow", "Also allow (IPs/CIDRs, e.g. your admin IP)", "str", "")], timeout=120),
    Playbook("release_isolation", "Release isolation", "Removes the isolation firewall.", "low", "incident",
             build_release, timeout=60),
    Playbook("kill_process", "Kill process (incident response)",
             "Prints process details and connections, then kills it.", "high", "incident", build_kill,
             params=[Param("pid", "Process ID", "int", 0)], timeout=60),
    Playbook("custom_command", "Run custom script",
             "Runs your own shell script as root (admin only; must be enabled with NOVASHIELD_ALLOW_CUSTOM_COMMANDS=true).",
             "high", "custom", build_custom, params=[Param("script", "Shell script", "text", "")], admin_only=True),
]}


def get(pid: str) -> Playbook:
    if pid not in PLAYBOOKS:
        raise PlaybookError(f"unknown playbook {pid!r}")
    return PLAYBOOKS[pid]


def render(pb: Playbook, info: dict[str, Any], params: dict[str, Any], token: str) -> str:
    merged = {}
    for prm in pb.params:
        merged[prm.name] = prm.default
    if pb.defaults:
        merged.update(pb.defaults(info))
    merged.update({k: v for k, v in (params or {}).items() if k in {p.name for p in pb.params}})
    if not re.match(r"^[A-Za-z0-9]+$", token):
        raise PlaybookError("bad token")
    return f"NS_TOKEN={token}\n" + pb.build(info, merged)
