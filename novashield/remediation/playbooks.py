# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Remediation playbooks: vetted, idempotent shell scripts with safety nets.

Every script runs as root on the target. Changes that can cut the connection (firewall,
SSH, isolation, sysctl) save the complete earlier state and arm a dead-man's switch: unless
NovaShield can open a *new* SSH connection afterwards and confirm, that state comes back
automatically within a few minutes. A script that a person runs by hand says how to confirm it.
"""
from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import unquote_to_bytes

from ..scanner.checks import CONNTRACK_SIZES
from ..webpatterns import SPOKEN, UPLOADS, USER_FILES, as_sent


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
    verify_waits: tuple[int, ...] = (3,)  # seconds before each new connection that has to work; the last one confirms
    notes: Callable[[dict[str, Any], dict[str, Any]], list[str]] | None = None  # what these values mean for this server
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
                "category": self.category, "params": params, "notes": self.notes_for(info, {}), "confirm_reconnect": self.confirm_reconnect,
                "auto_safe": self.auto_safe, "fixes": self.fixes, "admin_only": self.admin_only}

    def merged(self, info: dict[str, Any], params: dict[str, Any] | None) -> dict[str, Any]:
        """The values of a run: the given ones, the rest from the server's facts or the general defaults."""
        out = {p.name: p.default for p in self.params}
        if self.defaults:
            out.update(self.defaults(info))
        out.update({k: v for k, v in (params or {}).items() if k in {p.name for p in self.params}})
        return out

    def notes_for(self, info: dict[str, Any] | None, params: dict[str, Any] | None) -> list[str]:
        return self.notes(info, self.merged(info, params)) if self.notes and info else []


PRELUDE = r"""set -u
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH
has() { command -v "$1" >/dev/null 2>&1; }
log() { echo "[novashield] $*"; }
if has apt-get; then PM=apt; elif has dnf; then PM=dnf; elif has yum; then PM=yum; elif has zypper; then PM=zypper; elif has apk; then PM=apk; elif has pacman; then PM=pacman; else PM=none; fi
APT_UPDATED=0
pkg_install() {
  case $PM in
    apt) [ $APT_UPDATED = 1 ] || { apt-get update -q >/dev/null 2>&1; APT_UPDATED=1; }; apt-get install -y -q --no-remove "$@" ;;  # never at the price of another package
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
# Dead-man's switch: the commands on standard input put the earlier state back after SECONDS (three minutes more when a person runs
# the script), unless the file $RB is gone by then - taking it away confirms the change. The timer renames the same file before it
# starts: only one of the two can have it, so a change is either kept or undone.
arm_rollback() {  # [SECONDS]
  RB=/run/novashield-rollback-$NS_TOKEN.sh; RB_S=${1:-120}; [ "${NS_MANUAL:-0}" = 0 ] || RB_S=$((RB_S + 180))
  { echo "[ \"\${1:-}\" = now ] || sleep $RB_S"
    echo "mv \"\$0\" \"\$0.run\" 2>/dev/null || { rm -f /run/novashield-confirmed-$NS_TOKEN; exit 0; }"
    cat
    echo 'echo "[novashield] $(date): the earlier state is back"; rm -f "$0.run"'
  } > "$RB" && chmod 700 "$RB" && tail -n 1 "$RB" | grep -q 'rm -f' || { rm -f "$RB"; log "the automatic rollback could not be prepared (is /run full?) - nothing was changed"; exit 1; }
  if has systemd-run && [ -d /run/systemd/system ] && systemd-run --quiet --unit "novashield-rollback-$NS_TOKEN" /bin/sh "$RB" >/dev/null 2>&1; then :
  elif has setsid; then setsid nohup /bin/sh "$RB" >>/var/log/novashield-rollback.log 2>&1 </dev/null &
  else nohup /bin/sh "$RB" >>/var/log/novashield-rollback.log 2>&1 </dev/null &
  fi
  log "dead-man's switch armed (${RB_S}s)"
}
undo_now() { log "$1 - putting the earlier state back"; /bin/sh "$RB" now; exit 1; }  # MESSAGE - does not wait for the timer
# The timer of an earlier change that was not confirmed may still run: what it puts back must not hit the change of this script.
wait_for_rollback() {
  n=0
  while [ -n "$(find /run -maxdepth 1 -name 'novashield-rollback-*' -mmin -9 2>/dev/null)" ]; do
    [ $n = 0 ] && log "an earlier change can still be undone by its timer - waiting until that is over"
    n=$((n + 1)); [ $n -le 110 ] || { log "it is not over after 9 minutes - nothing was changed"; exit 1; }
    sleep 5
  done
}
still_there() {  # FILE...: after an update of NovaShield (webrules.py) a script replaces what is there, and brings back nothing that somebody took out
  [ "${NS_RENEW:-0}" = 1 ] || return 0
  for _f in "$@"; do [ ! -f "$_f" ] || return 0; done
  log "this is not installed here (any more) - left as it is"; exit 10
}
# A scan tells when a file that decides about logins has changed. For what a playbook has done to one it says so itself: what it was and is
# now (runner.own_changes)
sum_of() { if [ -f "$1" ]; then sha256sum "$1" 2>/dev/null | cut -d' ' -f1; else echo -; fi; }
changed_file() { [ "$2" = "$(sum_of "$1")" ] || echo "NS_CHANGED $1 $2 $(sum_of "$1")"; }  # FILE what sum_of said before
by_hand() {  # the last words of a script with an armed switch that a person runs: nobody else confirms it
  [ "${NS_MANUAL:-0}" = 1 ] || return 0
  log "NOT FINISHED: open a NEW login to this server in a second terminal now (and check what else has to work)."
  log "If everything works, keep the change with this command:   rm $RB"
  log "Otherwise it is undone automatically $RB_S seconds after it was started."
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


# Addresses behind which many visitors can be: a reverse proxy in the own network, a tunnel on the server itself (CDN: shield.CDN_RANGES)
PRIVATE_NETS = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10")


def _nginx_allow(var: str, nets: list[str]) -> list[str]:
    """`geo` on the visitor's address: 1 = allowlisted. A request that a proxy hands on carries the proxy's address, unless the site
    names its proxies (real_ip): then nobody knows the visitor and nobody is allowlisted."""
    seen = var.replace("allow", "visitor")
    return [f'map "$realip_remote_addr $remote_addr $http_x_forwarded_for" ${seen} {{', "    default $remote_addr;", '    "~^(\\\\S+) \\\\1 ." "";', "}",
            f"geo ${seen} ${var} {{", "    default 0;"] + [f"    {n} 1;" for n in nets] + ["}"]


def _apache_allow(env: str, nets: list[str]) -> list[str]:
    """Lines that clear `env` again for allowlisted clients - they come after the lines that set it."""
    if not nets:
        return []
    expr = " || ".join(f"-R '{n}'" for n in nets)
    return ["# the Active Shield allowlist has the last word", "<IfModule mod_setenvif.c>", f'    SetEnvIfExpr "{expr}" ns_allow=1',
            "    # handed on by a proxy that mod_remoteip does not know: this is the proxy's address, not the visitor's",
            '    SetEnvIfExpr "-n %{HTTP:X-Forwarded-For} && %{REMOTE_ADDR} == %{CONN_REMOTE_ADDR}" !ns_allow',
            f"    SetEnvIf ns_allow ^1$ !{env}", "</IfModule>"]


def _b(v: Any) -> bool:
    return v in (True, 1, "1", "true", "yes", "on")


# =========================================================================== updates


_UPDATES = r"""
# Reads the package lists. 1: the security updates are unknown now, 2: only other sources could not be read. Another package manager
# at work (the daily timers) may finish first, for up to 10 minutes.
apt_lists() {
  n=0; BUSY='Could not get lock|Unable to (acquire|lock)'
  while U=$(apt-get check 2>&1 | grep -E "$BUSY"; apt-get update -q 2>&1); r=$?; [ $n -lt 40 ] && echo "$U" | grep -qE "$BUSY"; do
    [ $n = 0 ] && log "another package manager is at work - waiting for it"
    n=$((n + 1)); sleep 15
  done
  BAD=$(echo "$U" | grep -E '^(Err:|E: |W: .*(Failed to fetch|GPG error|not signed))' | sort -u | head -20)
  [ $r != 0 ] || [ -n "$BAD" ] || return 0
  echo "$BAD"
  if echo "$U" | grep -E '^(Hit|Get):' | grep -qi security && ! echo "$BAD" | grep -qi security; then
    log "some package sources could not be read - the security updates are not among them"; return 2
  fi
  log "the package lists could not be read"; return 1
}
zypp() {  # 100-103 only say what is left to do; 103: the package manager itself was renewed, the rest comes with a second run
  zypper -n "$@"; r=$?
  if [ $r = 103 ]; then zypper -n "$@"; r=$?; fi
  case $r in 100|101|102|103) return 0 ;; 106) log "a repository could not be read" ;; esac
  return $r
}
finish() {  # STATUS - 10 would mean "not for this system"
  [ -f /var/run/reboot-required ] && log "a reboot is required to finish the update"
  [ "$1" = 0 ] || log "not everything could be updated - see the messages above"
  [ "$1" != 10 ] || exit 1
  exit "$1"
}
"""


def build_security_updates(info, p) -> str:
    return PRELUDE + _UPDATES + r"""
rc=0
case $PM in
  apt)
    apt_lists; [ $? != 1 ] || rc=1
    has unattended-upgrade || pkg_install unattended-upgrades || rc=1
    log "installing security updates (unattended-upgrade, security origins only)"
    O=$(unattended-upgrade -v 2>&1) || rc=1
    echo "$O" | tail -n 150
    if S=$(apt-get -s dist-upgrade 2>/dev/null); then log "remaining security updates: $(echo "$S" | grep '^Inst' | grep -ci -- '-security')"
    else log "remaining security updates: unknown (apt-get reports an error)"; rc=1; fi
    ;;
  dnf) dnf -y upgrade --security || rc=$? ;;
  yum) yum -y update --security || rc=$? ;;
  zypper) zypp patch --category security || rc=$? ;;
  apk) apk upgrade -U || rc=$? ;;
  pacman) pacman -Syu --noconfirm || rc=$? ;;
  *) log "unsupported system"; exit 10 ;;
esac
finish $rc
"""


def build_all_updates(info, p) -> str:
    autoremove = "apt-get -y autoremove --purge" if _b(p.get("autoremove")) else "true"
    return PRELUDE + _UPDATES + rf"""
rc=0
case $PM in
  apt)
    apt_lists || rc=1  # the updates of the sources that answer are installed nevertheless
    apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade --with-new-pkgs && {autoremove} || rc=$? ;;
  dnf) dnf -y upgrade || rc=$? ;;
  yum) yum -y update || rc=$? ;;
  zypper) zypp update || rc=$? ;;
  apk) apk upgrade -U || rc=$? ;;
  pacman) pacman -Syu --noconfirm || rc=$? ;;
  *) log "unsupported system"; exit 10 ;;
esac
finish $rc
"""


DEBIAN_NEXT = {"10": ("buster", "bullseye"), "11": ("bullseye", "bookworm"), "12": ("bookworm", "trixie"), "13": ("trixie", "forky")}


# Moves Debian's own package sources from release CUR to NEXT, whatever mirror they name - apt knows from the downloaded lists which
# ones are Debian's. A copy is changed and read first: only when every one of them offers the next release, the real files follow.
_DEBIAN_SOURCES = r"""
[ ! -f /etc/rpi-issue ] || { log "Raspberry Pi OS is not made for an upgrade in place - install the new release on a fresh card"; exit 10; }
B=/var/backups/novashield/release-$NS_TOKEN; T=$(mktemp -d) && [ -d "$T" ] || exit 1
trap 'rm -rf "$T"' EXIT
chmod 755 "$T" && mkdir -p $B "$T/lists/partial" "$T/sources.list.d" || exit 1
cp -a /etc/apt/sources.list /etc/apt/sources.list.d $B/ 2>/dev/null; cp -a /etc/apt/sources.list /etc/apt/sources.list.d "$T/" 2>/dev/null
lists() { apt-get "$@" indextargets --format '$(ORIGIN)|$(REPO_URI)|$(RELEASE)|$(CODENAME)|$(SUITE)' 'Created-By: Packages' 2>/dev/null | sort -u; }
TRY="-o Dir::Etc::sourcelist=$T/sources.list -o Dir::Etc::sourceparts=$T/sources.list.d -o Dir::State::lists=$T/lists"
NOW=$(lists)
uris() { echo "$NOW" | awk -F'|' -v own="$1" '($1 ~ /^Debian( Backports)?$/) == own { print $2 }' | sort -u | tr '\n' ' '; }
OWN=$(uris 1); OTHER=$(uris 0)
move() {  # FILE - prints it with Debian's sources moved; a source nobody knows goes to standard error
  D=0; case $1 in *.sources) D=1 ;; esac
  awk -v own=" $OWN" -v other=" $OTHER" -v c="$CUR" -v n="$NEXT" -v deb822=$D '
    function has(l, u) { sub(/:\/\/\//, ":/", u); sub(/\/*$/, "/", u); return index(l, " " u " ") }
    function old(s) { return s == c "/updates" || s ~ ("^" c "(-[a-z-]+)?/?$") }
    function moved(s) { return !old(s) ? s : s == c "/updates" ? n "-security" : n substr(s, length(c) + 1) }
    function stanza(   i, j, k, f, l, w, mine, was, off) {
      for (i = 1; i <= m; i++) {
        if (b[i] ~ /^#/) continue
        l = b[i]; if (l !~ /^[ \t]/) { f = tolower(l); sub(/:.*/, "", f); sub(/^[^:]*:/, "", l) }
        k = split(l, w, /[ \t]+/)
        for (j = 1; j <= k; j++) if (w[j] != "") {
          if (f == "uris") { if (has(own, w[j])) mine = 1; else if (!has(other, w[j])) was = was " " w[j] }
          if (f == "suites" && old(w[j])) hit = 1
          if (f == "enabled" && tolower(w[j]) ~ /^(no|false|0|off)$/) off = 1
        }
      }
      if (hit && was != "" && !off) print was > "/dev/stderr"
      f = ""
      for (i = 1; i <= m; i++) {
        if (b[i] !~ /^[ \t#]/) { f = tolower(b[i]); sub(/:.*/, "", f) }
        if (!mine || f != "suites" || b[i] ~ /^#/) { print b[i]; continue }
        k = split(b[i], w, /[ \t]+/); l = moved(w[1]); for (j = 2; j <= k; j++) l = l " " moved(w[j])
        print l
      }
      m = 0; hit = 0
    }
    deb822 { if ($0 ~ /^[ \t]*$/) { stanza(); print } else b[++m] = $0; next }
    match($0, /^[ \t]*deb(-src)?[ \t]+(\[[^]]*\][ \t]*)?/) {
      head = substr($0, 1, RLENGTH); rest = substr($0, RLENGTH + 1); split(rest, w, /[ \t]+/)
      if (old(w[2])) {
        if (has(own, w[1])) { sub(/[ \t]+[^ \t]+/, " " moved(w[2]), rest); $0 = head rest }
        else if (!has(other, w[1])) print w[1] > "/dev/stderr"
      }
    }
    { print }
    END { if (deb822) stanza() }' "$1"
}
for f in "$T/sources.list" "$T"/sources.list.d/*.list "$T"/sources.list.d/*.sources; do
  [ -f "$f" ] || continue
  X=$(move "$f" 2>>"$T/unknown"; echo .) && printf '%s' "${X%.}" > "$f"
done
if [ -s "$T/unknown" ]; then log "these package sources could not be read, so it is unknown whose they are - repair or disable them first. Nothing was changed:"; sort -u "$T/unknown"; exit 1; fi
# what has to be there afterwards: every source of Debian with the name of the next release, and that release is a stable one
WANT=$(echo "$NOW" | awk -F'|' -v c="$CUR" -v n="$NEXT" '$1 ~ /^Debian( Backports)?$/ { r = $3; if (index(r, c) == 1) r = r == c "/updates" ? n "-security" : n substr(r, length(c) + 1); print $2 "|" r }' | sort -u)
switched() { [ -n "$WANT" ] && [ "$WANT" = "$(lists "$@" | awk -F'|' -v n="$NEXT" '$1 ~ /^Debian( Backports)?$/ && index($4, n) == 1 && $5 !~ /testing|unstable|experimental/ { print $2 "|" $3 }' | sort -u)" ]; }
log "looking for Debian $NEXT in the package sources ..."
apt-get $TRY update -q 2>&1 | grep -E '^(Err|E|W):' | head -20
if ! echo "$WANT" | grep -q "|$NEXT\$" || ! switched $TRY; then
  log "not every package source of Debian offers the stable release $NEXT - nothing was changed. Needed:"; echo "${WANT:-(no package source of Debian was found)}"; exit 1
fi
[ -z "$OTHER" ] || log "package sources of others stay as they are, look after them yourself: $OTHER"
{ [ ! -f "$T/sources.list" ] || cp -a "$T/sources.list" /etc/apt/; } && cp -a "$T/sources.list.d/." /etc/apt/sources.list.d/ && apt-get update -q >/dev/null 2>&1; switched || {
  log "the package sources could not be switched to $NEXT - restoring the previous ones"
  [ ! -f $B/sources.list ] || cp -a $B/sources.list /etc/apt/; cp -a $B/sources.list.d/. /etc/apt/sources.list.d/; apt-get update -q; exit 1; }
"""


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
        from .. import releases

        if not releases.newer_release("debian", ver):
            raise PlaybookError(f"Debian {ver} is the newest stable release - there is nothing to upgrade to")
        cur, nxt = DEBIAN_NEXT[major]
        upgrade = f"\nCUR={cur}; NEXT={nxt}\n" + _DEBIAN_SOURCES + r"""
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
HAVE=$(. /etc/os-release; echo "${{VERSION_ID:-}}")
cat > /run/novashield-upgrade-$NS_TOKEN.sh <<NSUPG
#!/bin/sh
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
echo "[novashield] release upgrade started \$(date)"
sh -c "$UPG"; rc=\$?; now=\$(. /etc/os-release; echo "\${{VERSION_ID:-}}")
if [ \$rc = 0 ] && [ "\$now" != "$HAVE" ]; then echo "[novashield] this server is on release \$now now"; echo "[novashield] RELEASE-UPGRADE-OK"; [ {reboot} = 1 ] && {{ echo "[novashield] rebooting"; sleep 5; systemctl reboot 2>/dev/null || reboot; }}
else echo "[novashield] status \$rc, release \$now (before: $HAVE)"; echo "[novashield] RELEASE-UPGRADE-FAILED"; fi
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


# UDP services that are meant for the local network: not opened by default
UDP_LOCAL = {111, 123, 137, 138, 161, 389, 1900, 3702, 5353, 5355, 11211}
UDP_CLIENT = {68, 546}  # DHCP clients: no service


def _listening(info: dict[str, Any]) -> list[dict[str, Any]]:
    """What other machines can reach when no firewall stands in between (SSH is handled on its own)."""
    ssh = set(info.get("ssh_ports") or [22])
    return [l for l in (info.get("facts") or {}).get("listening", []) if l.get("exposed")
            and not (l["port"] in ssh if l["proto"] == "tcp" else l["port"] in UDP_CLIENT)]


def _denies(info: dict[str, Any]) -> bool:
    fw = (info.get("facts") or {}).get("firewall") or {}
    return bool(fw.get("active") and fw.get("default_deny"))


_UFW_RULE = re.compile(r"\[ *\d+\] (?:Anywhere|(\d{1,5}(?::\d{1,5})?(?:,\d{1,5}(?::\d{1,5})?)*))(?:/(tcp|udp))? +(ALLOW|LIMIT|DENY|REJECT) IN +Anywhere *(?:\(log.*?\) *)?(?:#.*)?$")


def _ufw_closes(info: dict[str, Any], l: dict[str, Any]) -> bool:
    """Does the first rule for everybody that fits this port close it ("ufw status numbered" of the last scan)?"""
    for m in map(_UFW_RULE.match, str((info.get("facts") or {}).get("firewall_raw") or "").splitlines()):
        if m and m[2] in (None, l["proto"]) and (not m[1] or any(int(a) <= l["port"] <= int(b or a) for a, _, b in (x.partition(":") for x in m[1].split(",")))):
            return m[3] in ("DENY", "REJECT")
    return False


def _defaults_firewall(info: dict[str, Any]) -> dict[str, Any]:
    """Without a firewall: the services in use that are no databases or admin services. With one that already denies by default
    nothing - its rules stay, and what is closed today stays closed, also by a single rule."""
    from ..portguard import GAME_PORTS
    from ..scanner.checks import RISKY_SERVICES

    if _denies(info):
        return {"allow_tcp": "", "allow_udp": ""}
    listening = [l for l in _listening(info) if not _ufw_closes(info, l)]
    rpc = any(l["port"] == 111 for l in _listening(info))

    def service(l: dict[str, Any]) -> bool:
        """UDP: a high port is a client's own one, except for known services and the kernel's (WireGuard on any port)."""
        return (l["port"] < 32768 or l["port"] in (51820, 41641) or GAME_PORTS.get(l["port"], ("", ""))[1] == "udp"
                or (not l.get("process") and not rpc))
    tcp = sorted({l["port"] for l in listening if l["proto"] == "tcp" and l["port"] not in RISKY_SERVICES})
    udp = sorted({l["port"] for l in listening if l["proto"] == "udp" and l["port"] not in UDP_LOCAL and service(l)})
    return {"allow_tcp": ",".join(map(str, tcp)), "allow_udp": ",".join(map(str, udp))}


def _covered(net: str, by: list[str]) -> bool:
    from ..netutil import net_obj

    n = net_obj(net)
    return n is not None and any(n.version == b.version and n.subnet_of(b) for b in map(net_obj, by) if b is not None)


def _notes_firewall(info: dict[str, Any], p: dict[str, Any]) -> list[str]:
    open_ = {("tcp", x) for x in _ports(p.get("allow_tcp"))} | {("udp", x) for x in _ports(p.get("allow_udp"))}
    names: dict[Any, dict[str, None]] = {True: {}, False: {}, "rule": {}}
    for l in _listening(info):
        if (l["proto"], l["port"]) not in open_:
            docker = l.get("process") == "docker-proxy"
            names["rule" if not docker and _ufw_closes(info, l) else docker][f"{l['port']}/{l['proto']}" + (f" ({l['process']})" if l.get("process") else "")] = None
    lines = {k: ", ".join(list(v)[:40]) + (f" and {len(v) - 40} more" if len(v) > 40 else "") for k, v in names.items()}
    out = []
    facts = info.get("facts") or {}
    tools = (facts.get("firewall") or {}).get("details")
    # (ufw stands between a server and its containers as well, firewalld has a zone of its own for them)
    ufw = "firewalld" not in (tools or {}) and (facts.get("updates") or {}).get("pm") not in ("dnf", "yum")
    others = "other machines" + " and for containers on this server" * bool(ufw and (facts.get("containers") or {}).get("runtimes"))
    if _denies(info) and tools and tools.get("ufw") != "active" and tools.get("firewalld") != "running":
        return ["This server denies by default with rules of its own (iptables, nftables). NovaShield leaves them alone: this playbook changes nothing here."]
    if _denies(info):
        out.append("The firewall of this server already denies by default. Its rules stay, and what is closed today stays closed: only the ports below are opened in addition.")
        if _b(p.get("reset_existing")) and lines[False]:
            out.append(f"Without the existing rules these services are closed for {others}: {lines[False]}")
    elif lines[False]:
        out.append(f"These services listen today and will be closed for {others} (unless a rule of the firewall allows them): {lines[False]}")
    if lines["rule"] and not _denies(info):
        out.append(f"A rule of the firewall closes these services already, and they stay closed unless you enter them: {lines['rule']}")
    if lines[True]:
        out.append(f"Published by Docker, which passes ports around the firewall - they stay reachable: {lines[True]}")
    if _cidrs_or_anywhere(p.get("ssh_sources"))[0]:
        out.append(f"SSH will only be reachable from the networks you enter and from NovaShield's address ({info.get('ns_ip') or 'unknown'}).")
    return out


def _cidrs_or_anywhere(value: Any) -> tuple[list[str], bool]:
    text = str(value or "").strip()
    return ([], True) if text.lower() == "anywhere" else (_cidrs(text), False)


# The addresses NovaShield comes from: the one of the last scan and the one of this connection. IPv6: the whole /64, because the
# address changes within it - written like the one of the scan, so that it is the same network in every run.
_NS_NETS = r"""
NS_NETS=@NETS@; a=${NS_SSH_CLIENT:-}; a=${a%% *}
case "$a" in
  ""|-|*[!0-9a-fA-F.:]*|*:*.*) a="" ;;
  *:*) a=$(echo "$a" | awk -F: '{ z = 8; for (i = 1; i <= NF; i++) if ($i != "") z--
    for (i = 1; i <= NF && n < 4; i++) if ($i != "") g[++n] = tolower($i); else while (z > 0 && n < 4) { g[++n] = "0"; z-- }
    while (n && g[n] == "0") n--
    for (i = 1; i <= n; i++) s = s g[i] ":"; print (n ? s : ":") ":/64" }') ;;
esac
case " $NS_NETS " in *" $a "*) ;; *) NS_NETS="$NS_NETS $a" ;; esac
"""


def _ns_nets(info: dict[str, Any]) -> str:
    from ..selfaddr import network_of

    net = network_of((info.get("ns_ip") or "").partition("/")[0])
    return _NS_NETS.replace("@NETS@", q("" if net is None else str(net).removesuffix("/32")))


# Every rule for incoming connections as one line: action, protocol, ports, target, source port, source, interface, application,
# application of the source, comment (ufw) or the option that removes it (firewalld; the target is its zone, with ">" and the address
# when it is for one address only; the interface is what the zone is bound to). "-" = none.
_FIREWALL_TOOLS = r"""
ufw_rules() {
  cat /etc/ufw/user.rules /etc/ufw/user6.rules 2>/dev/null | awk '$1 == "###" && $2 == "tuple" && $4 !~ /^route:/ {
    n = NF; c = "-"; if ($n ~ /^comment=/) { c = substr($n, 9); n-- }
    if ($n !~ /^in/) next
    i = $n; sub(/^in_?/, "", i)
    print $4, $5, $6, $7, $8, $9, (i == "" ? "-" : i), (n > 10 ? $10 : "-"), (n > 10 ? $11 : "-"), c }'
}
ufw_each() {  # "delete", or "limit" to rate limit them where they stand; lines of ufw_rules on standard input
  verb=$1
  while read -r act proto port dst sport src ifc dapp sapp c; do
    if [ "$verb" = delete ]; then set -- delete "${act%%_*}" in; else set -- "$verb" in; fi
    [ "$ifc" = - ] || set -- "$@" on "$ifc"
    case $act in *_log-all) set -- "$@" log-all ;; *_log) set -- "$@" log ;; esac
    set -- "$@" from "$src"
    if [ "$sapp" != - ]; then set -- "$@" app "$(echo "$sapp" | sed 's/%20/ /g')"; elif [ "$sport" != any ]; then set -- "$@" port "$sport"; fi
    set -- "$@" to "$dst"
    if [ "$dapp" != - ]; then set -- "$@" app "$(echo "$dapp" | sed 's/%20/ /g')"; elif [ "$port" != any ]; then set -- "$@" port "$port"; fi
    [ "$dapp$sapp" != -- ] || [ "$proto" = any ] || set -- "$@" proto "$proto"
    [ "$verb" = delete ] || set -- "$@" comment 'SSH (rate limited)'
    change ufw "$@" >/dev/null 2>&1
  done
}
first() {  # RULE... - in front of all others in ufw. Before version 0.36 there is no "prepend", and places count through the IPv4 rules and then the IPv6 rules
  change ufw prepend "$@" >/dev/null 2>&1 && return; i=1
  while [ $i -le $(($(grep -c '^### tuple' /etc/ufw/user.rules) + 1)) ]; do change ufw insert $i "$@" >/dev/null 2>&1 && return; i=$((i + 1)); done
  add "$@"
}
service_ports() {  # SERVICE - "tcp 22", several ports of a protocol as a list
  firewall-cmd --permanent --service="$1" --get-ports 2>/dev/null | tr ' ' '\n' | awk -F/ 'NF == 2 { gsub(/-/, ":", $1); l[$2] = l[$2] (l[$2] == "" ? "" : ",") $1; n++ }
    END { for (p in l) print p, l[p] (n > 1 && l[p] !~ /,/ ? "," l[p] : "") }'
}
zones() {  # zones in use: name, target (ACCEPT lets everything in), the interfaces and sources it is bound to
  firewall-cmd --list-all-zones 2>/dev/null | awk 'function out() { if (l != "") print z, t, l; l = "" }
    /^[^ \t]/ { out(); z = $1 } $1 == "target:" { t = $2 } $1 == "interfaces:" || $1 == "sources:" { for (i = 2; i <= NF; i++) l = l (l == "" ? "" : ",") $i } END { out() }'
}
zone_rules() {  # ZONE INTERFACE
  for x in $(firewall-cmd --zone="$1" --list-ports 2>/dev/null); do echo "allow ${x#*/} $(echo "${x%/*}" | tr - :) $1 any 0.0.0.0/0 $2 - - --remove-port=$x"; done
  for x in $(firewall-cmd --zone="$1" --list-services 2>/dev/null); do
    service_ports "$x" | while read -r pr po; do echo "allow $pr $po $1 any 0.0.0.0/0 $2 $x - --remove-service=$x"; done
  done
  firewall-cmd --zone="$1" --list-rich-rules 2>/dev/null | while IFS= read -r x; do
    # rules that block count before those that accept, unless they have a later priority; here only those for everybody matter
    act=allow; case $x in *" accept"*) ;; *" source "*|*" destination "*|*'priority="'[1-9]*) continue ;; *" reject"*|*" drop"*) act=deny ;; *) continue ;; esac
    all=0.0.0.0/0; case $x in *'family="ipv6"'*) all=::/0 ;; esac; to=$(echo "$x" | sed -n 's/.*destination [a-z]*="\([^"]*\)".*/>\1/p')
    src=$(echo "$x" | sed -n 's/.*source [a-z]*="\([^"]*\)".*/\1/p'); sv=$(echo "$x" | sed -n 's/.*service name="\([^"]*\)".*/\1/p')
    if [ -n "$sv" ]; then service_ports "$sv"
    elif echo "$x" | grep -q ' port port='; then echo "$x" | sed -n 's/.* port port="\([^"]*\)" protocol="\([^"]*\)".*/\2 \1/p' | tr - :
    elif echo "$x" | grep -qE ' (protocol|icmp-type|masquerade|forward-port|source-port)'; then :
    else echo "any any"; fi | while read -r pr po; do echo "$act $pr $po $1$to any ${src:-$all} $2 - - --remove-rich-rule=$x"; done
  done
}
zone_state() {  # [--permanent] - every entry of every zone as the option that adds it: what is not stored is lost with a reload
  firewall-cmd "$@" --list-all-zones 2>/dev/null | awk '/^[^ \t]/ { z = $1; k = ""; next }
    /^[ \t]+[a-z -]+:/ { k = $0; sub(/:.*/, "", k); gsub(/^[ \t]+/, "", k); one = k !~ /^(rich rules|forward-ports)$/; if (k !~ /^(services|ports|protocols|sources|interfaces|source-ports|icmp-blocks|rich rules|forward-ports)$/) k = ""
      sub(/s$/, "", k); sub(/ /, "-", k); if (one && k != "") for (i = 2; i <= NF; i++) print "--zone=" z " --add-" k "=" $i; next }
    k != "" && NF { sub(/^[ \t]+/, ""); print "--zone=" z " --add-" k "=" $0 }'
}
# The rules for port PORT in the order in which they count: "exact" (for this port alone) or "wide"; "ours" (it lets one of the
# networks in $NETS use SSH), "world" (for everybody, at every address and interface), "part" (for everybody, but at one address or at
# the interface to the outside only) or "some"; the rule. ufw: the first one that fits decides, so after a rule that blocks everybody
# nothing else follows.
port_rules() {  # PORT [PROTOCOL] < rules
  awk -v p="$1" -v pr="${2:-tcp}" -v out=" $OUT_IF " -v nets=" $NETS " -v ufw="$([ "$BACKEND" != ufw ] || echo 1)" '
    function has(l,   a, n, i, r) { if (l == "any") return 1; n = split(l, a, ",")
      for (i = 1; i <= n; i++) if (split(a[i], r, ":") == 2 ? p + 0 >= r[1] + 0 && p + 0 <= r[2] + 0 : a[i] == p) return 1
      return 0 }
    function outside(l,   a, n, i) { n = split(l, a, ","); for (i = 1; i <= n; i++) if (l == "-" || index(out, " " a[i] " ")) return 1; return 0 }
    { six = ($4 $6) ~ /:/; all = $6 == "0.0.0.0/0" || $6 == "::/0"; zone = $4 !~ /[.:>]/; any = $5 == "any" && (zone || $4 == "0.0.0.0/0" || $4 == "::/0") }
    ($2 != pr && $2 != "any") || $7 == "lo" || blocked[six] || !has($3) { next }
    { ours = $1 $2 " " $3 == "allowtcp " p && any && ($7 == "-" || zone) && $8 $9 == "--" && index(nets, " " $6 " ")
      print ($3 == p ? "exact" : "wide"), (ours ? "ours" : !all || !outside($7) ? "some" : any && $7 == "-" ? "world" : "part"), $0
      if (ufw && $1 ~ /^(deny|reject)/ && all && any && $7 == "-") blocked[six] = 1 }'
}
ssh_all() { for p in $SSH_PORTS; do port_rules "$p" < "$1"; done; }  # FILE - for every SSH port
# What happens to everybody there: allow, limit, deny, reject, or nothing without a rule for it. NETWORK: 0.0.0.0/0 for IPv4, ::/0 for IPv6
for_all() {  # PORT PROTOCOL NETWORK FILE ["world|part": it is blocked as well when that is so at one address or the interface to the outside; "world|part|some": at any interface]
  port_rules "$1" "$2" < "$4" | awk -v z="$3" -v c="${5:-world}" '$2 !~ "^(" c ")$" || $8 != z { next }
    { act = $3; sub(/_.*/, "", act) } act ~ /^(deny|reject)$/ && $7 ~ /^[0-9]+$/ { next }  # (one source port: people come from others)
    { place = $6 " " $9; if (first == "") first = act }
    act ~ /^(deny|reject)$/ && !(place in seen) { first = act; exit }  # (behind a rule that lets everybody in at the same place it does nothing)
    $2 == "world" { exit } $7 == "any" { seen[place] = 1 } END { if (first != "") print first }'
}
show() {  # lines of port_rules in words
  awk '{ to = $6; zone = ""; if (to ~ />/ || to !~ /[.:]/) { zone = to; sub(/>.*/, "", zone); to = substr(to, length(zone) + 2) }
      l = "[novashield]   " $3 " " $5 "/" $4 (to == "" || to == "0.0.0.0/0" || to == "::/0" ? "" : " to " to) " from " ($8 == "0.0.0.0/0" ? "anywhere" : $8 == "::/0" ? "anywhere (IPv6)" : $8)
      l = l ($9 == "-" ? "" : zone == "" ? " on " $9 : " in zone " zone " (" $9 ")") ($10 == "-" ? "" : " (" $10 ")") }
    !seen[l]++ { print l }'
}
sockets() { if has ss; then ss -tulnp; else netstat -tulnp; fi 2>/dev/null; }
# What listens for other machines although no rule (on standard input) lets anybody in there
closed_ports() {
  { sed 's/^/rule /'; sockets; } | awk -v ss="$(has ss && echo 1)" -v ssh=" $SSH_PORTS " -v inside="$([ "$BACKEND" = ufw ] && { has docker || has podman; } && echo " and for containers on this server")" '
    $1 == "rule" { if ($2 ~ /^(allow|limit)/) { pr[++n] = $3; po[n] = $4 } next }
    !/^(tcp|udp)/ { next }
    { l = ss ? $5 : $4; proto = substr($1, 1, 3); port = l; sub(/.*:/, "", port); name = ""
      if (l ~ /^127\.|^\[?::1\]?:|%lo:|^\[::ffff:127\./ || port !~ /^[0-9]+$/ || (proto == "udp" && (port == 68 || port == 546)) || (proto == "tcp" && index(ssh, " " port " "))) next
      if (ss) { if (match($0, /\(\("[^"]*"/)) name = substr($0, RSTART + 3, RLENGTH - 4) } else { name = $NF; if (!sub(/^[0-9]+\//, "", name)) name = "" }
      for (i = 1; i <= n; i++) if (pr[i] == "any" || pr[i] == proto) { if (po[i] == "any") next; k = split(po[i], a, ","); for (j = 1; j <= k; j++) if (split(a[j], r, ":") == 2 ? port + 0 >= r[1] + 0 && port + 0 <= r[2] + 0 : a[j] == port) next }
      if (seen[port, proto]++) next
      d = name == "docker-proxy"; if (++c[d] <= 40) t[d] = t[d] (c[d] > 1 ? ", " : "") port "/" proto (name == "" ? "" : " (" name ")") }
    END { if (t[0] != "") print "[novashield] listening, but closed for other machines" inside " by this firewall: " t[0] (c[0] > 40 ? " ..." : "")
      if (t[1] != "") print "[novashield] published by Docker past this firewall, still reachable: " t[1] (c[1] > 40 ? " ..." : "") }'
}
# Rules somebody made who uses no firewall tool: a second firewall on top would be in their way, and they in its way. Rules that only
# let something in or keep out one source, port or kind of packet, and those of Docker, fail2ban, Kubernetes, libvirt and so on, are none.
# (Everything on one interface, every new connection, or all but one source or port ("! -s") is more than that.)
own_firewall() {
  narrow='[^!] (-[sd]|-p [^tu ][^ ]*|--(sport|dport|sports|dports|ports|match-set|mac-source|src-range|dst-range)|--(ct)?state INVALID) '
  narrow="($narrow|! --tcp-flags|--tcp-flags [^ ]+ (NONE|FIN|RST|PSH|ACK|URG|[A-Z]+,[A-Z,]+) | -m (recent|string|limit|hashlimit|connlimit|pkttype|addrtype|geoip|length|ttl|tcpmss) [^!])"
  for x in iptables ip6tables; do
    has $x && $x -S INPUT 2>/dev/null | grep -vE '^-P INPUT ACCEPT|-j (ACCEPT|LOG|NFLOG|RETURN)( |$)|'"$narrow"'.*-j (DROP|REJECT)( |$)|f2b-|fail2ban|DOCKER|KUBE-|cali-|CILIUM|CNI-|NETAVARK|LIBVIRT|LXD|ts-input|ufw6?-|crowdsec|CROWDSEC|sshguard|novashield' |
      grep -E '^-P INPUT| -[jg] ' | sed "s/^/$x: /"
  done
  # iptables keeps its rules in nftables as well, in tables and chains of fixed names: those it lists are looked at above
  seen=" "; ! iptables -S INPUT >/dev/null 2>&1 || seen="$seen ip "; ! ip6tables -S INPUT >/dev/null 2>&1 || seen="$seen ip6 "
  has nft && nft list ruleset 2>/dev/null | awk -v seen="$seen" '$1 == "table" { t = $2 " " $3; skip = $3 ~ /^(novashield|f2b|crowdsec|firewalld|docker|lxd|incus|tailscale|kube|cilium|cni|netavark|libvirt|sshguard|ufw)/
      ipt = t ~ /^ip6? (filter|nat|mangle|raw|security)$/ && index(seen, " " $2 " ") }
    $1 == "chain" { c = $2; h = 0 }
    !skip && /hook input/ { h = !(ipt && c == "INPUT"); if (/policy drop/) print "nftables: table " t ", chain " c; next }
    !skip && h && NF && $1 != "}" && $1 != "type" && !/(^|[ \t])accept( comment ".*")?$/ { print "nftables: table " t ", chain " c; h = 0 }'
  for x in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/sysconfig/iptables /etc/sysconfig/ip6tables; do
    s=netfilter-persistent; case $x in */sysconfig/*) s=${x##*/} ;; esac
    [ -s "$x" ] && has systemctl && systemctl is-enabled "$s" >/dev/null 2>&1 && grep -E '^-A' "$x" 2>/dev/null | grep -qvE 'f2b-|DOCKER|KUBE-|cali-|ufw' && echo "$s: $x"
  done
}
# Rules of iptables in front of ufw's that let somebody use SSH: "all" (everybody, from outside) or "some", and the rule
ahead() {
  for x in iptables ip6tables; do
    has $x && $x -S INPUT 2>/dev/null | awk -v x=$x -v ssh="$SSH_PORTS" -v out="$OUT_IF" '
      / -[jg] ufw/ { exit }
      !/ -j ACCEPT( |$)/ || / -i lo / || /--(ct)?state (RELATED,?|ESTABLISHED,?)+ / { next }
      { proto = port = ifc = ""; some = 0
        for (i = 3; i < NF; i++) {
          if ($i == "-p") proto = $(i + 1); else if ($i ~ /^--dports?$/) port = $(i + 1); else if ($i == "-i") ifc = $(i + 1)
          else if ($i ~ /^(!|-s|-d|--(sports?|match-set|mac-source|src-range|dst-range))$/) some = 1 }
        if (proto !~ /^(tcp|all)?$/) next
        hit = port == ""; n = split(ssh, s, " "); m = split(port, a, ",")
        for (i = 1; i <= n; i++) for (j = 1; j <= m; j++) if (split(a[j], r, ":") == 2 ? s[i] + 0 >= r[1] + 0 && s[i] + 0 <= r[2] + 0 : a[j] == s[i]) hit = 1
        if (!hit) next
        if (ifc != "") { o = " " ifc; if (!sub(/[+]$/, "", o)) o = o " "; if (!index(" " out " ", o)) some = 1 }
        print (some ? "some" : "all"), x ": " $0 }'
  done
}
forwards() {  # does this server pass traffic on for others (VPN, router) that nothing but the general rule lets through?
  { [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = 1 ] || [ "$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null)" = 1 ]; } &&
    { ! has iptables || iptables -S FORWARD 2>/dev/null | grep -q '^-P FORWARD ACCEPT'; }
}
change() {  # a command that changes the firewall - not any more once the timer has put the earlier state back
  [ -f "$RB" ] || { log "this took too long - the earlier state is back"; exit 1; }
  "$@"
}
"""


def build_firewall(info, p) -> str:
    ssh_ports = info.get("ssh_ports") or [22]
    def ports(d: dict[str, Any]) -> list[str]:
        return [f"{x}/tcp" for x in _ports(d.get("allow_tcp")) if x not in ssh_ports] + [f"{x}/udp" for x in _ports(d.get("allow_udp"))]
    allow, proposed = ports(p), ports(_defaults_firewall(info))
    sources, anywhere = _cidrs_or_anywhere(p.get("ssh_sources"))
    sources = [s.removesuffix("/128" if ":" in s else "/32") for s in sources]  # the way ufw writes down a single address
    ns_ip = info.get("ns_ip") or ""
    if sources and not ns_ip:
        raise PlaybookError("NovaShield's own address is unknown yet - run a scan first before restricting SSH sources")
    if sources and info.get("ns_stays") is False and not _covered(ns_ip, sources):
        raise PlaybookError(f"SSH was not restricted: {info.get('ns_why') or 'NovaShield may get another address'}. After the next change only the "
                            "given sources could log in, and NovaShield would be locked out for good. Leave the SSH sources empty (login attempts are "
                            f"rate limited), or add the network NovaShield always comes from to them - {ns_ip} itself only if it is fixed.")
    v = lambda xs: " ".join(map(str, xs))  # noqa: E731
    return PRELUDE + _ns_nets(info) + rf"""
SSH_PORTS={q(v(ssh_ports))}; ALLOW={q(v(allow))}
PROPOSED={q(v(x for x in allow if x in proposed))}  # those of them that nobody typed in
SSH_SOURCES={q(" ".join(sources))}; ANYWHERE={int(anywhere)}; RESET={int(_b(p.get("reset_existing")))}; NS_BEFORE={q(info.get("ns_before") or "")}
SEEN={int(_denies(info))}  # the last scan found a firewall that denies by default
""" + _FIREWALL_TOOLS + r"""
wait_for_rollback
WAS=active
if has ufw && ufw status 2>/dev/null | grep -q '^Status: active'; then BACKEND=ufw
elif has firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then BACKEND=firewalld
else
  WAS=inactive; BACKEND=""
  OWN=$(own_firewall | sort -u | head -8)
  if [ -n "$OWN" ]; then
    log "this server already has firewall rules of its own - a second firewall on top of them would get in their way. Nothing was changed. Found:"
    echo "$OWN"; log "To deny by default there, let those rules end with one that drops everything else."; exit 10
  fi
  if [ $SEEN = 1 ]; then
    log "the last scan found a firewall here that denies by default, but it is neither ufw nor firewalld - nothing was changed. If it has been switched off since then, scan this server first."; exit 10
  fi
  if has ufw; then BACKEND=ufw
  elif has firewall-cmd; then BACKEND=firewalld
  elif [ "$PM" = apt ]; then pkg_install ufw && has ufw && BACKEND=ufw
  elif [ "$PM" = dnf ] || [ "$PM" = yum ]; then pkg_install firewalld && has firewall-cmd && BACKEND=firewalld
  fi
  [ -n "$BACKEND" ] || { log "no supported firewall (ufw/firewalld) available - nothing was changed. Packages that would have to be removed for it (iptables-persistent) stay."; exit 10; }
  if [ "$BACKEND" = firewalld ] && forwards; then
    log "this server passes traffic on for other machines (router, VPN) and firewalld would stop that - nothing was changed"; exit 10
  fi
fi
log "backend: $BACKEND ($WAS)"
B=/var/backups/novashield/firewall-$NS_TOKEN; mkdir -p "$B" || exit 1
OUT_IF=$({ ip route show default; ip -6 route show default; } 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1) }' | sort -u | tr '\n' ' ')
if [ "$BACKEND" = ufw ]; then
  [ -f /etc/ufw/user.rules ] && [ -f /etc/default/ufw ] || { log "this version of ufw is not supported"; exit 10; }
  # without IPv6 in its settings ufw knows no such rules and lets none of it in
  ALL=0.0.0.0/0; [ -d /proc/sys/net/ipv6 ] && { [ $WAS = inactive ] || grep -qi '^IPV6="*yes' /etc/default/ufw; } && ALL="$ALL ::/0"
  rules() { ufw_rules; }
  DENIES=0; [ $WAS = active ] && ! grep -q '^DEFAULT_INPUT_POLICY="*ACCEPT' /etc/default/ufw && DENIES=1
else
  DENIES=0; Z=""; ALL=0.0.0.0/0  # its services and ports are for IPv4 and IPv6
  pick_zone() {  # the zone of the interface to the outside; one that accepts everything is no firewall
    for i in $OUT_IF; do z=$(firewall-cmd --get-zone-of-interface="$i" 2>/dev/null) && [ -n "$z" ] && Z=$z && break; done
    [ -n "$Z" ] || Z=$(firewall-cmd --get-default-zone)
    [ "$(firewall-cmd --permanent --zone="$Z" --get-target 2>/dev/null)" != ACCEPT ] || { log "zone $Z of firewalld accepts everything (target ACCEPT) - set another target or move the interface to another zone first"; return 1; }
  }
  [ $WAS = inactive ] || { DENIES=1; pick_zone || { log "nothing was changed"; exit 1; }; }
  # the other zones in use as well; Docker's and libvirt's look after themselves
  all_zones() {
    zone_rules "$Z" -
    zones | while read -r z t l; do case "$z $t" in "$Z "*|docker*|libvirt*|*" ACCEPT") ;; *) zone_rules "$z" "$l" ;; esac; done
  }
  rules() { all_zones | sort -r -k1,1; }  # those that block come first
fi
rules > "$B/rules"; NETS=""; ssh_all "$B/rules" > "$B/ssh"
# SSH: from the given networks only, or as it is today; LIMIT: ports that are open to everybody (today, or on request), as PORT@NETWORK
LIMIT=""; KEEP=""; FRONT=""
if [ -n "$SSH_SOURCES" ]; then
  [ "$BACKEND" != ufw ] || { FRONT=$(ahead); OPEN=$(printf '%s\n' "$FRONT" | sed -n 's/^all //p')
    [ -z "$OPEN" ] || { log "these rules come before those of ufw and let everybody use SSH - remove them first, SSH cannot be restricted behind them. Nothing was changed:"; echo "$OPEN"; exit 1; }; }
  if grep -E '^wide (world|part) (allow|limit)' "$B/ssh" > "$B/wide"; then log "these rules let everybody in on more ports than SSH - narrow them first, SSH cannot be restricted next to them. Nothing was changed:"; show < "$B/wide"; exit 1; fi
  if [ "$BACKEND" = firewalld ] && awk -v s="$SSH_SOURCES" '$3 == "deny" && ($8 !~ /:/ || s ~ /:/) { print; n = 1 } END { exit !n }' "$B/ssh" > "$B/wide"; then
    log "these rules block SSH for everybody, and firewalld lets them go before every rule for single networks - remove them first. Nothing was changed:"; show < "$B/wide"; exit 1; fi
else
  # a port nothing listens on (NovaShield may come through a port forwarding) is not one that rules keep closed
  LIVE=" "; for p in $SSH_PORTS; do ! sockets | grep -q "^tcp.*:$p[[:space:]]" || LIVE="$LIVE$p "; done; [ "$LIVE" != " " ] || LIVE=" $SSH_PORTS "
  for p in $SSH_PORTS; do
    open=0
    for z in $ALL; do
      now=$(for_all "$p" tcp "$z" "$B/rules"); [ -n "$now" ] || [ $DENIES = 1 ] || now=allow  # without a rule for it the default counts
      case $WAS$ANYWHERE$now in inactive*|active1*|*allow|*limit) LIMIT="$LIMIT $p@$z"; open=1 ;; esac
    done
    case $open$LIVE in 0*" $p "*) KEEP="$KEEP $p" ;; esac
  done
  # rules that close it at one interface or address only would go with the others as well
  if [ "$BACKEND$WAS$RESET$ANYWHERE" = ufwactive10 ] && { [ -n "$KEEP" ] || grep -E '^[a-z]+ (part|some) (deny|reject)[^ ]* [^ ]+ [^ ]+ [^ ]+ [^ ]+ (0\.0\.0\.0|::)/0 ' "$B/ssh" > "$B/wide"; }; then
    log "SSH${KEEP:+ (port$KEEP)} is restricted by the rules that would be removed: enter the networks that may use it (or 'anywhere'). Nothing was changed."; [ -n "$KEEP" ] || show < "$B/wide"; exit 1; fi
fi
N=$(($(echo $SSH_PORTS | wc -w) * (6 + 2 * $(echo $SSH_SOURCES | wc -w))))
[ "$BACKEND" = ufw ] || N=$((N * (1 + $(zones | wc -l))))
N=$((N + 2 * $(echo $ALLOW | wc -w)))
[ "$RESET" = 1 ] && N=$((N + $(wc -l < "$B/rules")))
SECS=$((120 + 2 * N)); [ $SECS -le 300 ] || SECS=300
OK=1
if [ "$BACKEND" = ufw ]; then
  cp -a /etc/ufw "$B/ufw" && cp -a /etc/default/ufw "$B/ufw.default" || { log "could not save the firewall's configuration - nothing was changed"; exit 1; }
  BACK="cp -a $B/ufw /etc/ufw.novashield && rm -rf /etc/ufw && mv /etc/ufw.novashield /etc/ufw; cp -a $B/ufw.default /etc/default/ufw"
  if [ $WAS = active ]; then
    arm_rollback $SECS <<RB
$BACK
ufw reload
RB
  else
    # what ufw changes besides its own rules when it starts: the general rule of each chain and some kernel settings
    for x in iptables ip6tables; do has $x && $x -S 2>/dev/null | grep -E '^-P (INPUT|FORWARD|OUTPUT) ' | sed "s/^/$x /"; done > "$B/state"
    sed -n 's/^[[:space:]]*\(net[^=[:space:]]*\)[[:space:]]*=.*/\1/p' /etc/ufw/sysctl.conf 2>/dev/null | tr . / | while read -r k; do
      [ -r "/proc/sys/$k" ] && echo "echo '$(cat "/proc/sys/$k")' > /proc/sys/$k"; done >> "$B/state"
    arm_rollback $SECS <<RB
ufw --force disable
$BACK
sh $B/state
RB
    ufw default allow outgoing >/dev/null
    if forwards; then ufw default allow routed >/dev/null; log "this server passes traffic on for others - that stays allowed"; fi
    case $ALL in *::*) grep -qi '^IPV6="*yes' /etc/default/ufw || { grep -v '^IPV6=' "$B/ufw.default"; echo IPV6=yes; } > /etc/default/ufw ;; esac
    [ "$(cat /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null)" = 1 ] || sed -i 's|^net/ipv4/conf/[a-z]*/rp_filter=1|#&|' /etc/ufw/sysctl.conf 2>/dev/null
  fi
  add() { change ufw "$@" >/dev/null || OK=0; }
  [ "$RESET" = 1 ] && ufw_each delete < "$B/rules"
  grep -q '^DEFAULT_INPUT_POLICY="*ACCEPT' /etc/default/ufw && add default deny incoming
  case $ALL in *::*) ;; *) NS_NETS=$(for s in $NS_NETS; do case $s in *:*) ;; *) printf '%s ' "$s" ;; esac; done) ;; esac
  # the first rule that fits decides: the networks that may use SSH come before everything else, for IPv4 and for IPv6
  in_front() {  # PORT FILE
    port_rules "$1" < "$2" | awk -v nets="$NETS" 'BEGIN { n = split(nets, a, " "); for (i = 1; i <= n; i++) want[a[i] ~ /:/]++ }
      { six = ($6 $8) ~ /:/ } ++seen[six] <= want[six] && $2 != "ours" { bad = 1; exit } END { exit bad || seen[0] < want[0] || seen[1] < want[1] }'
  }
  ssh_rules_set() {
    for p in $SSH_PORTS; do
      rules > "$B/now"
      in_front "$p" "$B/now" || for s in $LAST_FIRST; do
        c='SSH allowed source'; case " $NS_NETS " in *" $s "*) c='NovaShield management' ;; esac
        awk -v p="$p" -v s="$s" '$2 $3 $5 $6 $7 $8 $9 == "tcp" p "any" s "---" && ($4 == "0.0.0.0/0" || $4 == "::/0")' "$B/now" | ufw_each delete
        first allow proto tcp from "$s" to any port "$p" comment "$c"
      done
      for x in $LIMIT; do
        [ "${x%@*}" = "$p" ] || continue; z=${x#*@}
        # a rule that blocks is replaced only where it is the one that decides
        rules | port_rules "$p" | awk -v z="$z" '$2 == "world" && $8 == z && (!n++ || $3 !~ /^(deny|reject)/) && $1 == "exact"' > "$B/open"
        if [ -s "$B/open" ]; then grep -v ' world limit' "$B/open" | cut -d' ' -f3- | ufw_each limit; else add limit proto tcp from "$z" to any port "$p" comment 'SSH (rate limited)'; fi
      done
    done
  }
  drop_rules() { ufw_each delete; }
else
  cp -a /etc/firewalld "$B/firewalld" || { log "could not save the firewall's configuration - nothing was changed"; exit 1; }
  BACK="cp -a $B/firewalld /etc/firewalld.novashield && rm -rf /etc/firewalld && mv /etc/firewalld.novashield /etc/firewalld"
  if [ $WAS = active ]; then
    zone_state > "$B/now"; zone_state --permanent > "$B/stored"; grep -vxFf "$B/stored" "$B/now" > "$B/only_now"
    arm_rollback $SECS <<RB
$BACK
firewall-cmd --reload
while IFS= read -r x; do firewall-cmd "\${x%% *}" "\${x#* }"; done < $B/only_now
RB
  else
    OFF="stop firewalld"; systemctl is-enabled firewalld >/dev/null 2>&1 || OFF="disable --now firewalld"
    arm_rollback $SECS <<RB
systemctl $OFF
$BACK
RB
    systemctl enable --now firewalld && pick_zone || undo_now "firewalld did not start as a firewall"
    rules > "$B/rules"
  fi
  # both the rules in force and the stored ones, without a reload: what somebody added only until the next restart stays
  fw() { change firewall-cmd --permanent "$@" >/dev/null 2>&1; change firewall-cmd "$@" > "$B/out" 2>&1 || { cat "$B/out"; return 1; }; }
  add() { fw --zone="$z" "$@" || OK=0; }
  rich() { f=ipv4; case "$1" in *:*) f=ipv6 ;; esac; echo "rule family=$f source address=$1 port port=$2 protocol=tcp accept"; }
  if [ "$RESET" = 1 ]; then log "the option to remove the existing rules is for ufw only - firewalld keeps its rules"; fi
  # what is entered for SSH counts in every zone that lets somebody use it, not only in the one to the outside
  ZONES=$({ echo "$Z"; [ "$SSH_SOURCES$ANYWHERE" = 0 ] || ssh_all "$B/rules" | awk '$3 == "allow" { sub(/>.*/, "", $6); print $6 }'; } | sort -u)
  ssh_rules_set() {
    for z in $ZONES; do for p in $SSH_PORTS; do
      for s in $NS_NETS; do fw --zone="$z" --add-rich-rule="$(rich "$s" "$p")"; done
      for s in $SSH_SOURCES; do add --add-rich-rule="$(rich "$s" "$p")"; done
      case "$LIMIT" in *" $p@"*) zone_rules "$z" - | port_rules "$p" | grep -q ' world allow' || add --add-port="$p/tcp" ;; esac
    done; done
  }
  drop_rules() { while read -r _ _ _ z _ _ _ _ _ opt; do fw --zone="${z%%>*}" "$opt"; done; }
fi
LAST_FIRST=""; for s in $NS_NETS $SSH_SOURCES; do case " $NETS " in *" $s "*) ;; *) NETS="$NETS $s"; LAST_FIRST="$s $LAST_FIRST" ;; esac; done
ssh_rules_set
# what they replace goes now that they are in place: every other way in when SSH is restricted, and the rules of an earlier run for an
# address NovaShield no longer has (ufw keeps the comment "NovaShield management" in hexadecimal; firewalld keeps none, the addresses of
# the last runs are remembered in a file) - also where a rule before them blocks
WERE=/var/backups/novashield/firewalld-management; before=""
[ "$BACKEND" = ufw ] || { before=" $NS_BEFORE $(cat $WERE 2>/dev/null | tr '\n' ' ') "; { echo "$NS_NETS"; cat $WERE 2>/dev/null; } | sort -u | head -n 50 > "$B/were"; cat "$B/were" > $WERE; }
rules > "$B/now"
(BACKEND=""; ssh_all "$B/now") | awk -v s="$SSH_SOURCES" -v before="$before" '$2 != "ours" && $3 ~ /^(allow|limit)/ && ((s != "" && $1 == "exact") || $12 == "4e6f7661536869656c64206d616e6167656d656e74" ||
  ($1 == "exact" && index(before, " " $8 " ") && / port port="[0-9]+" protocol="tcp" accept$/))' > "$B/old"
cut -d' ' -f3- "$B/old" | drop_rules
for x in $ALLOW; do
  [ "$BACKEND" = ufw ] || { z=$Z; add --add-port="$x"; continue; }
  for z in $ALL; do
    # only a port somebody typed in takes the place of a rule that closes it
    case $WAS$(for_all "${x%/*}" "${x#*/}" "$z" "$B/rules")" $PROPOSED " in activedeny*" $x "*|activereject*" $x "*) ;; *) add allow proto "${x#*/}" from "$z" to any port "${x%/*}" ;; esac
  done
done
[ $OK = 1 ] || undo_now "a rule could not be set"
if [ "$BACKEND" = ufw ]; then
  change ufw --force enable
  ufw status 2>/dev/null | grep -q '^Status: active' || undo_now "ufw did not start"
fi
rules > "$B/now"; ssh_all "$B/now" > "$B/ssh"
if [ -n "$SSH_SOURCES" ] && grep -E ' (world|part) (allow|limit)' "$B/ssh" > "$B/wide"; then show < "$B/wide"; undo_now "SSH would still be open to everybody"; fi
for p in $SSH_PORTS; do
  [ "$BACKEND" != ufw ] || in_front "$p" "$B/now" || { show < "$B/ssh"; undo_now "another rule for SSH would come before those for the networks that may use it"; }
  [ "$BACKEND" = ufw ] || for z in $ZONES; do for s in $SSH_SOURCES; do
    grep -qF " ours allow tcp $p $z any $s " "$B/ssh" || { show < "$B/ssh"; undo_now "zone $z would not let $s use SSH"; }; done; done
done
# 'anywhere' is also every address and interface to the outside. What was open without a firewall was open at every other interface (VPN), too:
# rules ufw still had from before must not close it
case $ANYWHERE$WAS in 0active) who=world ;; 1active) who="world|part" ;; *) who="world|part|some" ;; esac
for x in $LIMIT; do case $(for_all "${x%@*}" tcp "${x#*@}" "$B/now" "$who") in deny|reject) show < "$B/ssh"; undo_now "a rule from before would block SSH for everybody, at one address or interface at least - remove it first" ;; esac; done
shut=""; for x in $ALLOW; do for z in $ALL; do case $(for_all "${x%/*}" "${x#*/}" "$z" "$B/now" "$who") in
  deny|reject) shut="$shut, $x"; [ "$z" != ::/0 ] || shut="$shut (IPv6)"
    [ $WAS = active ] || port_rules "${x%/*}" "${x#*/}" < "$B/now" | awk -v z="$z" '$3 ~ /^(deny|reject)/ && $8 == z' | show ;; esac; done; done
[ -z "$shut" ] || [ $WAS = active ] || undo_now "rules from before would close ports that are to stay open - remove them, or leave these ports out: ${shut#, }"
if [ "$BACKEND" = ufw ]; then ufw status verbose; else firewall-cmd --zone="$Z" --list-all; fi
[ ! -s "$B/old" ] || { log "SSH rules that were replaced:"; show < "$B/old"; }
log "rules for SSH now, the first one that fits counts:"; show < "$B/ssh"
[ -z "$FRONT" ] || { log "rules of this server that come before those of ufw let in as well:"; echo "$FRONT" | cut -d' ' -f2-; }
[ -z "$KEEP" ] || log "SSH stays restricted as it was: port$KEEP"
if [ "$BACKEND" = ufw ] && [ -d /run/systemd/system ] && ! systemctl is-enabled ufw >/dev/null 2>&1; then  # ("ufw enable" does not look at that)
  systemctl enable ufw >/dev/null 2>&1 && log "the service that loads ufw at the start was switched off - it is on again" || log "NOTE: ufw.service is switched off and cannot be switched on: this firewall is gone after the next reboot"
fi
[ "$BACKEND" = ufw ] || [ -z "$SSH_SOURCES" ] || zones | awk -v restricted=" $(echo $ZONES) " '
  $1 ~ /^(docker|libvirt)/ || $2 == "ACCEPT" { print "[novashield] zone " $1 " (" $3 ") is left as it is: what comes in there may still use SSH"; next }
  !index(restricted, " " $1 " ") { print "[novashield] zone " $1 " (" $3 ") is left as it is: SSH stays closed there" }'
[ -z "$shut" ] || log "a rule of this server closes these ports, and they stay closed: ${shut#, }"
closed_ports < "$B/now"
by_hand
"""


def follow_address() -> str:
    """After NovaShield got another address: the ufw rule that keeps its own logins out of the rate limit names the new one, the address of
    the connection this runs over (engine._follow_address). Only where everybody else may use SSH as well: where it is restricted, what let
    NovaShield in stays as it is. Exit 10: there is nothing to change, 75: not now."""
    return PRELUDE + _ns_nets({}) + _FIREWALL_TOOLS + r"""
has ufw && [ -n "$a" ] && ufw status 2>/dev/null | grep -q '^Status: active' || exit 10
[ -z "$(find /run -maxdepth 1 -name 'novashield-rollback-*' -mmin -9 2>/dev/null)" ] || exit 75  # a playbook is at work, or its undo
BACKEND=ufw; NETS=""; OUT_IF=""; T=$(mktemp) && ufw_rules > "$T" || exit 1
trap 'rm -f "$T" "$T.old"' EXIT
change() { "$@"; }
add() { false; }
OURS="- - - 4e6f7661536869656c64206d616e6167656d656e74"  # "NovaShield management"
case $a in *:*) ALL=::/0; CHAIN="ip6tables -S ufw6-user-input" ;; *) ALL=0.0.0.0/0; CHAIN="iptables -S ufw-user-input" ;; esac
RC=10
for p in $(awk -v o="$OURS" '$1 $2 == "allowtcp" && $7 " " $8 " " $9 " " $10 == o { print $3 }' "$T" | sort -u); do
  case $(for_all "$p" tcp $ALL "$T") in allow|limit) ;; *) log "port $p: SSH is not open to everybody here - the rules stay as they are"; continue ;; esac
  awk -v o="$OURS" -v p="$p" -v z=$ALL -v a="$a" '$0 == "allow tcp " p " " z " any " $6 " " o && $6 != a' "$T" > "$T.old"  # (IPv4 and IPv6 apart)
  there() { ufw_rules | grep -q "^allow tcp $p $ALL any $a - "; }
  ! there || [ -s "$T.old" ] || continue
  there || first allow proto tcp from "$a" to any port "$p" comment 'NovaShield management' </dev/null
  there || { log "port $p: ufw does not take a rule for $a"; RC=1; continue; }
  ufw_each delete < "$T.old"
  $CHAIN 2>/dev/null | grep -q -- "--dport $p " || ufw reload </dev/null >/dev/null 2>&1  # (ufw empties its chain and fills it again)
  log "port $p: the rule 'NovaShield management' is for $a now"; [ $RC = 1 ] || RC=0
done
exit $RC
"""


def _sshd_now(info: dict[str, Any]) -> dict[str, Any]:
    cfg = ((info.get("facts") or {}).get("sshd") or {}).get("config") or {}
    return {k: v.lower() for k, v in cfg.items() if isinstance(v, str)}


def _passwords_on(info: dict[str, Any]) -> bool:
    """May anybody sign in with a password? Yes as well where sshd did not say it itself: in its files a line may be for some users only."""
    cfg = _sshd_now(info)
    if ((info.get("facts") or {}).get("sshd") or {}).get("mode") != "effective":
        return True
    return "yes" in (cfg.get("passwordauthentication", "yes"), cfg.get("kbdinteractiveauthentication", cfg.get("challengeresponseauthentication", "no")))


def _own_keys(info: dict[str, Any]) -> dict[str, list[str]]:
    """The SSH keys in the files of each account that may be a person's, by their comments: not NovaShield's (also of an earlier
    installation), and none that starts a single command (like its gate). Whether somebody holds the other half no scan can tell."""
    out: dict[str, list[str]] = {}
    for k in (info.get("facts") or {}).get("ssh_keys") or []:  # (only a fingerprint can be compared: an old ssh-keygen writes another one)
        fp, comment = str(k.get("fingerprint")), str(k.get("comment") or "")
        if fp.startswith("SHA256:") and fp not in info.get("ns_keys", ()) and not k.get("command") and not re.match(r"novashield(:|-honeypot-sensor|$)", comment):
            out.setdefault(k["user"], []).append(comment[:40] or fp[:19] + "...")
    return out


def _password_users(info: dict[str, Any]) -> list[str] | None:
    """Accounts of people (and root, where it may use a password) without an SSH key of their own: a password is their only way in.
    None: no scan has looked yet."""
    facts = info.get("facts") or {}
    acc = facts.get("accounts")
    if acc is None:
        return None
    if not _passwords_on(info):
        return []
    from .. import gate

    keys, access = _own_keys(info), info.get("access") or {}
    # NovaShield's own account needs no password: one of these names, or bound to a gate that says so when somebody else uses it (since 0.6.3)
    own = {*gate.ACCOUNTS, *([info.get("user")] if access.get("mode") == "gate" and access.get("removes") and not access.get("account") else [])}
    people = acc.get("people") if acc.get("people") is not None else acc.get("shell_users") or []
    return [u for u in people if u not in keys and u not in own and (u != "root" or _sshd_now(info).get("permitrootlogin") == "yes")]


def _defaults_ssh(info: dict[str, Any]) -> dict[str, Any]:
    """How people sign in is never changed unless somebody chooses it: passwords stay where they are allowed today, and the root login
    stays what it is. Never looser than today either: what an earlier run switched off is written again."""
    tries = str(_sshd_now(info).get("maxauthtries", ""))
    return {"disable_password_auth": info.get("cred_kind") != "password" and not _passwords_on(info),  # (a push agent has no login at all)
            "max_auth_tries": min(3, int(tries)) if tries.isdigit() and int(tries) else 3}


def _notes_ssh(info: dict[str, Any], p: dict[str, Any]) -> list[str]:
    out = ["The automatic undo only checks that NovaShield itself can still sign in - keep a session open and test your own login."]
    users, own, now, root = _password_users(info), _own_keys(info), _sshd_now(info).get("permitrootlogin"), str(p.get("root_login") or "")
    shut = root == "no" or root == "keep" and now in ("no", "forced-commands-only")  # root's own keys let nobody in
    if users is None:
        out.append("This server has not been scanned yet, so it is unknown who signs in with a password.")
    elif _passwords_on(info):
        out.append("Passwords and the root login stay as they are unless you change that below.")
        if keys := {u: c for u, c in own.items() if u != "root" or not shut}:
            out.append("With keys only, these let people in: " + "; ".join(f"{u} ({', '.join(c[:5])}{', ...' if len(c) > 5 else ''})" for u, c in list(keys.items())[:20])
                       + ". NovaShield cannot see who holds them: a key this server made for itself, or one of a backup, lets nobody in.")
        if users:
            out.append(f"No SSH key of their own is known for {', '.join(users[:20])} (NovaShield's does not count): with passwords switched off they can no longer sign in. "
                       "Install their keys first.")
        out.append("Accounts without a login shell that upload files with a password (SFTP) are not listed here: with passwords switched off they need a key as well.")
    n = ((info.get("facts") or {}).get("accounts") or {}).get("root_keys") if "no" in (root, now) else len(own.get("root", ()))
    if shut and n:
        out.append(f"root has {n} SSH key{'s' if n != 1 else ''} that cannot be used {'any more' if root == 'no' and now != 'no' else '(as today)'}: "
                   "choose prohibit-password if somebody or something (backups) signs in as root.")
    elif root == "prohibit-password" and "root" in (users or []):
        out.append("root has no SSH key of its own: no person can sign in as root over SSH any more.")
    return out


def build_ssh_hardening(info, p) -> str:
    disable_pw = _b(p.get("disable_password_auth"))
    root = str(p.get("root_login") or "keep")
    if root not in ("keep", "prohibit-password", "no", "server"):
        raise PlaybookError("root_login must be keep, prohibit-password, no or server")
    if disable_pw and info.get("cred_kind") == "password":
        raise PlaybookError("NovaShield logs in with a password - disabling password authentication would lock it out. "
                            "Switch this host to an SSH key first.")
    if root == "prohibit-password" and info.get("user") == "root" and info.get("cred_kind") == "password":
        raise PlaybookError("NovaShield logs in as root with a password - 'PermitRootLogin prohibit-password' would lock it out. "
                            "Switch this host to an SSH key first.")
    if root == "no" and info.get("user") == "root":
        raise PlaybookError("NovaShield logs in as root - 'PermitRootLogin no' would lock it out. Use a sudo user first.")
    mat = int(p.get("max_auth_tries") or 3)
    grace = str(_sshd_now(info).get("logingracetime", ""))
    grace = min(30, int(grace)) if grace.isdigit() and int(grace) else 30
    lines = ["# >>> NovaShield (managed) - remove this block/file to revert"]
    if root in ("prohibit-password", "no"):
        lines.append(f"PermitRootLogin {root}")
    if disable_pw:
        lines += ["PasswordAuthentication no", "KbdInteractiveAuthentication no"]
    lines += ["PermitEmptyPasswords no", f"MaxAuthTries {mat}", f"LoginGraceTime {grace}",
              "ClientAliveInterval 300", "ClientAliveCountMax 2"]
    if _b(p.get("disable_x11", True)):
        lines.append("X11Forwarding no")
    static = "\n".join(lines)
    unticked = not disable_pw and _defaults_ssh(info)["disable_password_auth"]  # passwords are off, and somebody wants them back
    seen_off = int(disable_pw and bool(info.get("facts")) and not _passwords_on(info))  # nobody chose that: it was so at the last scan
    keep = " ".join(["PermitRootLogin"] * (root == "keep") + ["PasswordAuthentication", "KbdInteractiveAuthentication"] * (not disable_pw and not unticked))
    strong = 1 if _b(p.get("strong_crypto", True)) else 0
    return PRELUDE + rf"""
MAIN=/etc/ssh/sshd_config
DROPIN_DIR=/etc/ssh/sshd_config.d
DROPIN=$DROPIN_DIR/00-novashield.conf
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
mkdir -p /run/sshd 2>/dev/null
$SSHD -t || {{ log "the configuration sshd has now is not valid - repair it first, sshd would not start again. Nothing was changed."; exit 1; }}
if [ {seen_off} = 1 ] && $SSHD -T 2>/dev/null | grep -qixE '(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication) yes'; then
  log "the last scan found logins with a password switched off, but they are allowed now: this would switch them off again. Nothing was changed - scan this server, then open the dialog again."; exit 1
fi
wait_for_rollback
B=/var/backups/novashield/ssh-$NS_TOKEN; mkdir -p $B
cp -a $MAIN $B/sshd_config || {{ log "could not save the configuration - nothing was changed"; exit 1; }}
BACK="cp -a $B/sshd_config $MAIN; rm -f $DROPIN"
if [ -f $DROPIN ]; then cp -a $DROPIN $B/ || exit 1; BACK="$BACK; cp -a $B/00-novashield.conf $DROPIN"; fi
# (sshd ends when it has to read a configuration with an error)
RELOAD="$SSHD -t && {{ systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || rc-service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || kill -HUP \$(cat /run/sshd.pid /var/run/sshd.pid 2>/dev/null | head -1); }}"
arm_rollback <<RB
$BACK
$RELOAD
RB
WAS_MAIN=$(sum_of $MAIN); WAS_DROPIN=$(sum_of $DROPIN)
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
# What stays as it is: the value of an earlier run stands in the part that is replaced here, so it moves along (a block in the main file comes first)
for k in {keep}; do
  l=$({{ sed -n '/^# >>> NovaShield/,/^# <<< NovaShield/p' $MAIN; cat $DROPIN 2>/dev/null; }} | grep -iE "^[[:space:]]*$k[[:space:]]" | head -n 1)
  [ -n "$l" ] || continue
  echo "$l" >> "$TMPC"
  case $k in
    PermitRootLogin) log "$l: stays as an earlier run of this playbook set it (Root login 'server' takes it back)" ;;
    *) log "$l: stays as an earlier run of this playbook set it (to allow it again, wait for the scan after that run, then open the dialog again and take the tick out)" ;;
  esac
done
echo "# <<< NovaShield" >> "$TMPC"
# logins in several steps (key and one-time code), also those of single users or networks (Match), need the kind of login they name. What is
# off already stays off: whoever needs it has a line of his own that switches it on
NOW=$($SSHD -T 2>/dev/null)
AM=$(cat $MAIN $DROPIN_DIR/*.conf 2>/dev/null | tr '=,' '  ' | awk 'tolower($1) == "authenticationmethods"' | tr '\n' ' ')
for x in "keyboard-interactive KbdInteractiveAuthentication" "password PasswordAuthentication"; do
  echo "$NOW" | grep -qix "${{x#* }} no" && continue
  case " $AM " in *" ${{x%% *}}"[\ :]*) grep -q "^${{x#* }} no" "$TMPC" && {{ sed -i "/^${{x#* }} no/d" "$TMPC"; log "${{x#* }} stays as it is: AuthenticationMethods in the configuration needs it"; }} ;; esac
done
if grep -qiE '^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf' $MAIN && [ -d $DROPIN_DIR ]; then
  MODE=dropin
  cp "$TMPC" $DROPIN.new && chmod 600 $DROPIN.new && mv -f $DROPIN.new $DROPIN || undo_now "could not write $DROPIN"
  : > "$TMPC"  # a block an earlier run wrote into the main file would win over it
else MODE=main; fi
if [ $MODE = main ] || grep -q '^# >>> NovaShield' $MAIN; then
  sed '/^# >>> NovaShield/,/^# <<< NovaShield/d' $MAIN > $MAIN.ns-tmp
  cat "$TMPC" $MAIN.ns-tmp > $MAIN.ns-new && rm -f $MAIN.ns-tmp
  chmod 600 $MAIN.ns-new && mv -f $MAIN.ns-new $MAIN || undo_now "could not write $MAIN"
fi
rm -f "$TMPC"
log "mode: $MODE"
$SSHD -t || undo_now "sshd -t rejected the new configuration"
eval "$RELOAD"
changed_file $MAIN "$WAS_MAIN"; changed_file $DROPIN "$WAS_DROPIN"
log "sshd reloaded with hardened configuration:"
NOW=$($SSHD -T 2>/dev/null)
echo "$NOW" | grep -iE '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|maxauthtries|x11forwarding|kexalgorithms|ciphers|macs) '
for k in PermitRootLogin PasswordAuthentication; do  # sshd takes the first value it reads: another file may come before this one
  v=$(sed -n '/^# >>> NovaShield/,/^# <<< NovaShield/p' $DROPIN $MAIN 2>/dev/null | awk -v k=$k '$1 == k {{ print $2; exit }}'); [ -n "$v" ] || continue
  if [ "$v" = prohibit-password ]; then v='prohibit-password|without-password'; fi  # (two names for the same)
  echo "$NOW" | grep -qixE "$k ($v)" && continue
  f=$(grep -liE "^[[:space:]]*$k[[:space:]=]" $DROPIN_DIR/*.conf 2>/dev/null | head -n 1); [ -n "$f" ] && [ "$f" != $DROPIN ] || f=$MAIN
  log "NOTE: '$k ${{v%%|*}}' does not take effect, $f sets it first"
done
by_hand
"""


# Setting, the values that are fine (the checks accept the same ones, scanner/checks.py; ">=" at least, "<=" at most), and the
# value it gets when the server has another one. About rp_filter: build_sysctl.
SYSCTL_PROFILE = [
    "net.ipv4.tcp_syncookies 1|2 1", "net.ipv4.tcp_max_syn_backlog >=4096 4096", "net.ipv4.tcp_synack_retries <=2 2",
    "net.ipv4.tcp_rfc1337 1 1", "net.ipv4.conf.all.rp_filter 1|2 2", "net.ipv4.conf.default.rp_filter 1|2 2",
    "net.ipv4.conf.all.accept_redirects 0 0", "net.ipv4.conf.default.accept_redirects 0 0",
    "net.ipv6.conf.all.accept_redirects 0 0", "net.ipv6.conf.default.accept_redirects 0 0",
    "net.ipv4.conf.all.secure_redirects 0 0", "net.ipv4.conf.default.secure_redirects 0 0",
    "net.ipv4.conf.all.send_redirects 0 0", "net.ipv4.conf.default.send_redirects 0 0",
    "net.ipv4.conf.all.accept_source_route 0 0", "net.ipv4.conf.default.accept_source_route 0 0",
    "net.ipv6.conf.all.accept_source_route 0 0", "net.ipv6.conf.default.accept_source_route 0 0",
    "net.ipv4.icmp_echo_ignore_broadcasts 1 1", "net.ipv4.icmp_ignore_bogus_error_responses 1 1",
    "net.ipv4.conf.all.log_martians 1 1", "net.ipv4.conf.default.log_martians 1 1",
    "kernel.randomize_va_space 2 2", "kernel.kptr_restrict 1|2 1", "kernel.dmesg_restrict 1 1",
    "kernel.yama.ptrace_scope 1|2|3 1", "kernel.unprivileged_bpf_disabled 1|2 2", "fs.protected_hardlinks 1 1",
    "fs.protected_symlinks 1 1", "fs.suid_dumpable 0 0",
    # How long the firewall remembers a connection nobody uses (seconds). Linux keeps an open one for five days: clients that vanished fill
    # the table. 7440 is the least RFC 5382 allows, and more than the two hours after which TCP itself asks whether the other side is
    # still there. Closed: as long as TCP itself (60). Half-open: with tcp_synack_retries 2 the server gives up after 7.
    "net.netfilter.nf_conntrack_tcp_timeout_established <=7440 7440", "net.netfilter.nf_conntrack_tcp_timeout_time_wait <=60 60",
    "net.netfilter.nf_conntrack_tcp_timeout_syn_recv <=30 30",
]  # and the size of that table, which depends on the memory: build_sysctl


def build_sysctl(info, p) -> str:
    """Changes only what is weaker than the profile. What a setting was before NovaShield first changed it is kept in
    /var/backups/novashield/sysctl-before for action=remove."""
    tools = PRELUDE + r"""
F=/etc/sysctl.d/90-novashield.conf; BEFORE=/var/backups/novashield/sysctl-before; B=/var/backups/novashield/sysctl-$NS_TOKEN
# The settings of the connection tracking exist only once its module is loaded. At a start that is after the files in sysctl.d were read,
# unless it is named here.
M=/etc/modules-load.d/90-novashield.conf; CT=net.netfilter.nf_conntrack
val() { cat "/proc/sys/$(echo "$1" | tr . /)" 2>/dev/null | tr -s ' \t' ' '; }  # NAME - its value now
put() { { echo "$2" > "/proc/sys/$(echo "$1" | tr . /)"; } 2>/dev/null && [ "$(val "$1")" = "$2" ]; }  # NAME VALUE - did the kernel take it?
stored() {  # NAME FILE... - its value in these files, the last one counts
  k=$1; shift; cat "$@" /dev/null 2>/dev/null | tr -d ' \t' | sed 's/^-//' | awk -F= -v k="$k" '
    { gsub("/", ".", $1); if ($1 == "net.nf_conntrack_max") $1 = "net.netfilter.nf_conntrack_max" }  # (its other name)
    NF > 1 && $1 == k { v = $2 } END { print v }'
}
elsewhere() {  # NAME - what the server's other files say: that is what its admin or its distribution wants
  set -- "$1"; for f in /usr/lib/sysctl.d/*.conf /etc/sysctl.d/*.conf /etc/sysctl.conf; do [ "$f" = $F ] || set -- "$@" "$f"; done; stored "$@"
}
wait_for_rollback
"""
    if str(p.get("action") or "install") == "remove":
        return tools + r"""
[ -f $F ] || [ -f $M ] || { log "NovaShield has set nothing here"; exit 0; }
n=0; left=""
for k in $(sed -n 's/^\([a-z][^ =]*\) *=.*/\1/p' $F 2>/dev/null); do
  v=$(elsewhere "$k"); [ -n "$v" ] || v=$(stored "$k" $BEFORE)
  if [ -n "$v" ]; then put "$k" "$v" && n=$((n+1)); else left="$left $k"; fi
done
rm -f $M
mkdir -p "$B" && { [ ! -f $F ] || mv -f $F "$B/"; } && { [ ! -f $BEFORE ] || mv -f $BEFORE "$B/"; }
log "removed: $n settings are back at their earlier value"
[ -z "$left" ] || log "these are back at the system's own value after the next reboot:$left"
"""
    return tools + rf"""
fine() {{  # VALUE ACCEPTED
  case $2 in ">="*) [ "$1" -ge "${{2#>=}}" ] ;; "<="*) [ "$1" -le "${{2#<=}}" ] ;; *) case "|$2|" in *"|$1|"*) ;; *) return 1 ;; esac ;; esac 2>/dev/null
}}
# Source filtering (rp_filter): 1 is strict and drops traffic whose answer would leave through another interface, 2 is loose. The
# highest of the value for all and the one of the interface counts. So the value for all becomes 1 where every interface filters
# already, 2 where none is strict, and stays where only some are: either value would change what these interfaces do. An own 1 of an
# earlier run stays only where there is one way out or another file of the server says 1 as well.
ONE_WAY=0; [ "$(val net.ipv4.ip_forward)" != 1 ] && [ "$(ip -4 -o addr show scope global 2>/dev/null | awk '{{ print $2 }}' | sort -u | wc -l)" -le 1 ] && ONE_WAY=1
ALL=net.ipv4.conf.all.rp_filter; STRICT=""; OFF=""
for i in /proc/sys/net/ipv4/conf/*/rp_filter; do
  n=${{i%/rp_filter}}; n=${{n##*/}}; case $n in all|default|lo) continue ;; esac
  case $(cat "$i" 2>/dev/null) in 1) STRICT="$STRICT $n" ;; 0) OFF="$OFF $n" ;; esac
done
FILE="# Managed by NovaShield: network (SYN flood, spoofing, redirects) and kernel hardening - only what was weaker"
CHANGE=""; OLD=""; LEFT=""; MOD=""; HAD=""; [ ! -f $M ] || HAD=1; NL='
'
MB=$(awk '/^MemTotal:/ {{ print int($2 / 1024 + 0.5) }}' /proc/meminfo 2>/dev/null); SIZE=0
for s in {" ".join(f"{least}:{size}" for least, size in CONNTRACK_SIZES)}; do [ "${{MB:-0}}" -lt "${{s%:*}}" ] || SIZE=${{s#*:}}; done
while read -r k ok v; do
  now=$(val "$k"); [ -n "$now" ] || continue
  mine=$(stored "$k" $F); other=$(elsewhere "$k"); want=""; line=""
  case $k in
    ${{CT}}_buckets) [ -w "/proc/sys/$(echo "$k" | tr . /)" ] || continue ;;  # fixed in old kernels: the table is only a little slower then
    ${{CT}}_*_timeout_*) [ -z "$other" ] || ok=$other ;;  # somebody has decided how long these are remembered
  esac
  case $k in *.rp_filter) if [ "$mine" = 1 ] && [ "$other" != 1 ]; then [ $ONE_WAY = 1 ] || ok=2; elif [ "$k" = $ALL ] && [ -n "$STRICT" ]; then v=1; fi ;; esac
  if fine "$other" "$ok"; then  # a line of NovaShield would only get in its way
    if [ -n "$mine" ] || ! fine "$now" "$ok"; then want=$other; fi
  elif ! fine "$now" "$ok"; then
    if [ "$k $v" = "$ALL 1" ] && [ -n "$OFF" ]; then LEFT=1; log "$k stays $now: some interfaces filter strictly (${{STRICT# }}) and others not at all (${{OFF# }})"; continue; fi
    want=$v; line=$v
  elif [ -n "$mine" ]; then line=$now
  fi
  if [ -n "$want" ] && [ "$want" != "$now" ]; then
    put "$k" "$now" || {{ LEFT=1; log "$k stays $now: this system does not let it be changed (a container has it from its host)"; continue; }}
    CHANGE="$CHANGE$k $want$NL"; OLD="$OLD$k = $now$NL"
  fi
  [ -z "$line" ] || FILE="$FILE$NL$k = $line"
  case $k in ${{CT}}_*) [ -z "$line$other" ] || MOD=1 ;; esac
done <<EOF
{chr(10).join(SYSCTL_PROFILE)}
${{CT}}_max >=$SIZE $SIZE
${{CT}}_buckets >=$((SIZE / 4)) $((SIZE / 4))
EOF
if [ -z "$CHANGE" ] && [ "$MOD" = "$HAD" ] && {{ [ ! -f $F ] || [ "$(cat $F)" = "$FILE" ]; }}; then
  [ -z "$LEFT" ] || {{ log "nothing that can be done here is left"; exit 10; }}
  log "nothing to do: every setting is as strict as the profile or stricter"; exit 0
fi
mkdir -p "$B" /etc/sysctl.d && printf '%s' "$OLD" > "$B/values" || {{ log "could not save the earlier values - nothing was changed"; exit 1; }}
UNDO="rm -f $F"; if [ -f $F ]; then cp -a $F "$B/" || exit 1; UNDO="cp -a $B/90-novashield.conf $F"; fi
if [ -n "$HAD" ]; then UNDO="$UNDO; echo nf_conntrack > $M"; else UNDO="$UNDO; rm -f $M"; fi
[ -z "$CHANGE" ] || [ "${{NS_MANUAL:-0}}" = 1 ] || arm_rollback <<RB
while read -r k x v; do echo "\$v" > "/proc/sys/\$(echo "\$k" | tr . /)"; done < $B/values
$UNDO
RB
ok=0; fail=0
while read -r k v; do
  [ -n "$k" ] || continue
  if put "$k" "$v"; then
    ok=$((ok+1)); log "$k: $(stored "$k" "$B/values") -> $v"
    [ -n "$(stored "$k" $BEFORE $F)" ] || grep -F "$k = " "$B/values" >> $BEFORE
  else fail=$((fail+1)); log "$k: the kernel does not take $v"; fi
done <<EOF
$CHANGE
EOF
echo "$FILE" > $F.tmp && chmod 644 $F.tmp && mv -f $F.tmp $F
if [ -n "$MOD" ]; then mkdir -p /etc/modules-load.d && echo nf_conntrack > $M && chmod 644 $M; else rm -f $M; fi
log "changed $ok settings, $fail failed; stored in $F. To take it back: this playbook with action=remove"
"""


def build_auditd(info, p) -> str:
    return PRELUDE + r"""
# looked at first: the package starts its service, which then fails for good. Containers (every process space but the first one, whose
# number is fixed) get no auditing from the kernel
none() { log "the kernel of this server offers no auditing ($1) - nothing was changed"; exit 10; }
case $(readlink /proc/self/ns/pid 2>/dev/null) in ""|"pid:[4026531836]") ;; *) none "this is a container" ;; esac
[ -e /proc/self/loginuid ] || none "it was built without it"
! grep -qE '(^| )audit=(0|off)( |$)' /proc/cmdline 2>/dev/null || none "it was started with audit=0"
HAD=$(command -v auditctl)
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
auditctl -s >/dev/null 2>&1 || {
  log "the kernel of this server does not answer auditctl"
  [ -n "$HAD" ] || { systemctl disable --now auditd; systemctl reset-failed auditd; } >/dev/null 2>&1  # nobody has to hear that it fails
  exit 10; }
auditctl -s | head -3
auditctl -s | grep -qE 'pid[ =][1-9]' || { log "auditd does not run"; journalctl -u auditd -n 20 --no-pager 2>/dev/null; exit 1; }
log "auditd active with $(auditctl -l 2>/dev/null | grep -c '^-') rules"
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
if has needs-restarting; then case "$(needs-restarting -r 2>/dev/null)" in *"Reboot is required"*|*"Reboot is suggested"*) need=1 ;; esac; fi
# (the same function as in the collector)
new_kernels() {{
  up=$(cut -d. -f1 /proc/uptime 2>/dev/null)
  for d in /lib/modules/*/kernel; do
    v=${{d%/kernel}}; v=${{v##*/}}
    [ -n "$up" ] && [ -d "$d" ] && [ "$v" != "$(uname -r)" ] && [ "$(stat -c %Z "$d" 2>/dev/null || echo 0)" -gt $(($(date +%s) - up)) ] && echo "$v"
  done
}}
[ -z "$(new_kernels)" ] || need=1
if [ {only} = 1 ] && [ $need = 0 ]; then log "no reboot required - nothing to do"; exit 0; fi
log "rebooting in 5 seconds"
if has systemd-run && [ -d /run/systemd/system ]; then systemd-run --quiet --on-active=5 systemctl reboot
else (sleep 5; reboot) >/dev/null 2>&1 </dev/null & fi
exit 0
"""


def build_docker_hardening(info, p) -> str:
    """Changes its own settings in the daemon.json that is on the server now; everything else in there stays."""
    size, files = str(p.get("log_max_size") or "20m").strip().lower(), str(p.get("log_max_file") or 5).strip()
    if not re.fullmatch(r"[1-9][0-9]{0,8}[kmg]?", size) or not re.fullmatch(r"[1-9][0-9]{0,3}", files):
        raise PlaybookError("log size like 20m and a number of log files, please")
    flag = lambda k, d: int(_b(p.get(k, d)))  # noqa: E731
    return PRELUDE + f"""
SIZE={size}; FILES={files}; LOG=1; LIVE={flag("live_restore", True)}; NNP={flag("no_new_privileges", False)}; RESTART={flag("restart_daemon", False)}
""" + r"""
has dockerd || { log "docker is not installed"; exit 10; }
F=/etc/docker/daemon.json; [ ! -L $F ] || F=$(readlink -f $F)
B=/var/backups/novashield/daemon.json.$NS_TOKEN
has python3 || has jq || pkg_install jq >/dev/null 2>&1 || { log "python3 or jq is needed to change $F without losing anything in it - nothing was changed"; exit 1; }
# live-restore and Swarm exclude each other: dockerd would not start any more. When it does not answer, its files tell.
SWARM=$(docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null)
D=$(sed -n 's/.*"data-root" *: *"\([^"]*\)".*/\1/p' "$F" 2>/dev/null | head -1)
[ -n "$SWARM" ] || [ ! -s "${D:-/var/lib/docker}/swarm/docker-state.json" ] || SWARM=member
case "$SWARM" in
  inactive) ;;
  "") [ $LIVE = 0 ] || { LIVE=0; log "docker does not answer, so it is unknown whether this server belongs to a Swarm - live-restore stays as it is"; } ;;
  *) LIVE=swarm; log "this server belongs to a Docker Swarm ($SWARM) - live-restore cannot be used there" ;;
esac
# an option on dockerd's command line must not stand in the file as well: it would not start any more
ARGS="$(tr '\0' ' ' < "/proc/$(pidof dockerd 2>/dev/null | cut -d' ' -f1)/cmdline" 2>/dev/null) $(systemctl cat docker 2>/dev/null | grep '^ExecStart=')"
case "$ARGS" in *--log-opt*|*--log-driver*) LOG=0; log "dockerd gets its log settings on its command line - they stay as they are" ;; esac
case "$ARGS" in *--live-restore*) [ $LIVE != 1 ] || LIVE=0 ;; esac
case "$ARGS" in *--no-new-privileges*) NNP=0 ;; esac
merge() {  # daemon.json (or nothing) on standard input -> the same with these settings
  if has python3; then python3 -I -c '
import json, sys
log, size, files, live, nnp = sys.argv[1:]
text = sys.stdin.buffer.read().decode("utf-8")
d = json.loads(text) if text.strip() else {}
if log == "1" and d.get("log-driver", "json-file") in ("json-file", "local"):
    d["log-opts"] = dict(d.get("log-opts") or {}, **{"max-size": size, "max-file": files})
if live == "1":
    d["live-restore"] = True
elif live == "swarm" and d.get("live-restore"):
    del d["live-restore"]
if nnp == "1":
    d["no-new-privileges"] = True
print(json.dumps(d, indent=2))' "$LOG" "$SIZE" "$FILES" "$LIVE" "$NNP"
  else jq -s --arg log "$LOG" --arg size "$SIZE" --arg files "$FILES" --arg live "$LIVE" --arg nnp "$NNP" '(.[0] // {})
    | if $log == "1" and ((."log-driver" // "json-file") | . == "json-file" or . == "local") then ."log-opts" = ((."log-opts" // {}) + {"max-size": $size, "max-file": $files}) else . end
    | if $live == "1" then ."live-restore" = true elif $live == "swarm" and ."live-restore" == true then del(."live-restore") else . end
    | if $nnp == "1" then ."no-new-privileges" = true else . end'
  fi
}
mkdir -p /etc/docker; CHANGED=0
NEW=$(cat "$F" 2>/dev/null | merge) && [ -n "$NEW" ] || { log "$F could not be read as JSON - fix it first, nothing was changed"; exit 1; }
if [ "$NEW" = "$(cat "$F" 2>/dev/null)" ] || { [ "$NEW" = "{}" ] && [ ! -s "$F" ]; }; then log "$F has these settings already"
else
  T=$F.ns-new
  if [ -f "$F" ]; then cp -a "$F" "$B" && cp -a "$F" "$T"; else : > "$T" && chmod 644 "$T"; fi && printf '%s\n' "$NEW" > "$T" || { log "could not write to /etc/docker or save the earlier file - nothing was changed"; exit 1; }
  if dockerd --help 2>/dev/null | grep -q -- '--validate'; then
    dockerd --validate --config-file "$T" || { log "docker rejected the configuration - nothing was changed"; mv -f "$T" "$B.rejected"; exit 1; }
  fi
  mv -f "$T" "$F" && CHANGED=1
  log "new $F:"; cat "$F"
  systemctl reload docker 2>/dev/null || kill -HUP $(pidof dockerd) 2>/dev/null
fi
if [ $RESTART = 1 ]; then
  log "restarting the docker daemon$([ $LIVE = 1 ] && echo ' (live-restore keeps the containers running)')"
  sleep 2
  systemctl restart docker || {
    if [ $CHANGED = 1 ]; then
      log "docker did not start with this configuration - putting the earlier one back"
      mv -f "$F" "$B.rejected"; [ ! -f "$B" ] || cp -a "$B" "$F"
    else log "docker did not start. This run changed nothing in $F, so it stays as it is; earlier versions of it: /var/backups/novashield/daemon.json.*"; fi
    if systemctl restart docker; then log "docker runs again"; else log "docker does not run - its messages:"; journalctl -u docker -n 20 --no-pager 2>/dev/null; fi; exit 1; }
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
    r"(^|/)\.(git|svn|hg|aws|ssh|htpasswd|vscode|idea|bash_history|npmrc|docker)(/|$|\.)",
    r"(^|/)\.env(/|$|\.(?!(example|sample|dist|template)$))",
    r"wp-config\.php(\.(bak|old|save|orig|swp|txt)|~)$",
    r"/(vendor/phpunit|phpunit/src/Util/PHP/eval-stdin\.php)",
    r"/(boaform|HNAP1|GponForm|setup\.cgi)",
    r"/(backup|dump|database|db|site|www)\.(sql|bak)$",
    r"^/+((backups?|old|bak|sql|db|tmp|temp)/+)?(backup|dump|database|db|site|www)\.(zip|tar\.gz|tgz|7z|rar)$",
    r"/actuator/(env|heapdump|gateway)",
    r"/(_ignition/execute-solution|telescope/requests)",
    r"/(phpinfo|php_info)\.php$",
]
# These see the URL as it was sent: <_> is a space in any of its forms, <(> a "(" or %28 (see webpatterns.py). Words that people search for
# or that stand in page titles are refused only with what makes them code, like in the log detection.
NGINX_INJECTION = [as_sent(rx) for rx in (
    *SPOKEN,
    r"(%27|')<_>*or<_>+(%27|')?\d+(%27|')?<_>*<=><_>*(%27|')?\d",
    r"(\$|%24)<{>((\$|%24)<{>|jndi|(lower|upper)<:>|env<:>((?-i:[A-Z])|[^}&]{0,60}<:>-)|<:><:>-)",
    r"(\.\.|%2e%2e)(/|%2f|%5c)(\.\.|%2e%2e)",
    r"</>etc</>(passwd|shadow)(?![-._]?\w|(\+|%20)(?!\d<>>)\w)",  # "/etc/shadow 640" is a search, "/etc/shadow 2>&1" a command
    r"php<:></></>(filter|input(?!<_>+\w))|expect<:></></>",
    r"169\.254\.169\.254|metadata\.google\.internal",
    r"class\.module\.classloader",
    r"(base64_decode|shell_exec|passthru)<(>(?!<)>)",
)]


def _nginx_q(rx: str) -> str:
    return '"~*' + rx.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _nginx_exact(text: str) -> str:
    """A map key that matches exactly this string (case-sensitive), as a regex - never hashed."""
    return '"~^' + re.escape(text).replace("\\", "\\\\").replace('"', '\\"') + '$"'


# Puts an include of NovaShield ("file") into the server blocks of a configuration file. act=add: behind the server_name, in blocks that do
# not have it. act=top: directly behind the "{", in blocks with a server_name and in those that have it already (it moves up) - with
# renew=1 only in the latter. act=head: at the end of the blocks that have the web protection and add_header lines of their own. The file
# is read twice; what cannot be understood stays as it is.
# act=http: reads the output of "nginx -T" and names the headers that somebody else sets for all sites (add_header outside of server blocks).
NGINX_AWK = r"""
function own(f,   l, d, r) {  # does a file that a server block includes bring add_header lines of its own?
  if (f ~ /[*?\[]/ || f ~ /novashield-/) return 0
  if (f !~ /^\//) f = "/etc/nginx/" f
  while ((getline l < f) > 0) {
    if (!d && l ~ /^[ \t]*add_header[ \t]/) r = 1
    sub(/^[ \t]*#.*/, "", l); d += gsub(/[{]/, "", l) - gsub(/[}]/, "", l)
  }
  close(f)
  return r
}
function put(at) {  # the include, on a line of its own where the layout allows it
  if (substr(line, at + 1) ~ /^[ \t\r]*(#.*)?$/) after = after ind (act == "top" ? "    " : "") "include " file ";\n"
  else out = out " include " file ";"
}
function done(i) {  # a directive ends at character i
  if (tok != "") words[++w] = tok
  if (act == "http" && all[depth] && w > 1) {
    f = words[2]; gsub(/["']/, "", f)
    if (words[1] == "add_header" && f ~ /^[A-Za-z-]+$/) print tolower(f)
    if (words[1] == "include") {  # as a pattern for the names of the files that follow
      if (f !~ /^\//) f = dir f
      gsub(/[.]/, "[.]", f); gsub(/[+]/, "[+]", f); gsub(/[*]/, "[^/]*", f); gsub(/[?]/, "[^/]", f); inc[++incs] = "^" f "$"
    }
  }
  if (top[depth] && w) {
    s = top[depth]
    if (words[1] == "include") {
      f = words[2]; gsub(/["']/, "", f); base = f; sub(/.*\//, "", base)
      if (base == mine) { has[s] = 1; if (pass2 && act == "top" && sub(/[ \t]*include[ \t]+[^;]*;$/, "", out)) moved = 1 }
      if (base == "novashield-protect.conf") prot[s] = 1
      if (!pass2 && own(f)) heads[s] = 1
    }
    if (words[1] == "add_header") heads[s] = 1
    if (words[1] == "server_name") named[s] = 1
    if (pass2 && act == "add" && words[1] == "server_name" && !has[s]) { put(i); has[s] = 1 }
  }
  w = 0; tok = ""
}
BEGIN { mine = file; sub(/.*\//, "", mine) }
FNR == 1 { if (NR > 1) { pass2 = 1; bad = depth || q; }; depth = w = n = 0; tok = q = "" }
pass2 && bad { print; next }
act == "http" && /^# configuration file .*:$/ {
  f = $0; sub(/^# configuration file /, "", f); sub(/:$/, "", f); depth = w = 0; tok = q = ""
  if (dir == "") { dir = f; sub(/[^\/]*$/, "", dir); all[0] = 1; next }
  all[0] = 0; if (f !~ /novashield-[a-z]*[.]conf$/) for (i = 1; i <= incs; i++) if (f ~ inc[i]) all[0] = 1
  next
}
{
  line = $0; out = after = before = moved = ""; match(line, /^[ \t]*/); ind = substr(line, 1, RLENGTH); L = length(line)
  for (i = 1; i <= L; i++) {
    c = substr(line, i, 1)
    if (c == "\\") { c = substr(line, i, 2); i++; tok = tok c; out = out c; continue }
    if (q != "") { if (c == q) q = ""; tok = tok c; out = out c; continue }
    if (c == "#" && tok == "") { out = out substr(line, i); break }
    if ((c == "\"" || c == "'") && tok == "") { q = c; tok = c; out = out c; continue }
    if (var || (c == "{" && tok ~ /[$]$/)) { var = c != "}"; tok = tok c; out = out c; continue }
    if (c == " " || c == "\t" || c == "\r") { if (tok != "") words[++w] = tok; tok = ""; out = out c; continue }
    if (c == ";") { out = out c; done(i); continue }
    if (c == "{") {
      if (tok != "") words[++w] = tok
      out = out c; all[depth + 1] = all[depth] && words[1] == "http"; top[++depth] = (words[1] == "server" && w == 1) ? ++n : 0; w = 0; tok = ""
      if (pass2 && act == "top" && top[depth] && (has[n] || named[n] && !renew)) put(i)
      continue
    }
    if (c == "}") {
      s = top[depth]; if (depth) depth--; w = 0; tok = ""
      if (pass2 && act == "head" && s && prot[s] && heads[s]) {
        if (out ~ /^[ \t]*$/) before = before out "    include " file ";\n"; else out = out " include " file "; "
      }
    }
    out = out c
    if (c != "}") tok = tok c
  }
  if (q == "" && tok != "") { words[++w] = tok; tok = "" } else if (q != "") tok = tok "\n"
  if (pass2) printf "%s%s%s", before, moved && out ~ /^[ \t\r]*$/ ? "" : out "\n", after
}
"""

# Needs B (where the previous files are kept)
NGINX_LIB = r"""
ng_begin() {  # the files a playbook writes: ng_restore puts the old ones back and takes the new ones away
  mkdir -p "$B" /etc/nginx/conf.d /etc/nginx/snippets; : > "$B/edited"; : > "$B/new"
  for _f in "$@"; do if [ -f "$_f" ]; then ng_save "$_f"; else echo "$_f" >> "$B/new"; fi; done
  cat > "$B/include.awk" <<'NSAWK'
""" + NGINX_AWK.strip() + r"""
NSAWK
  for _x in protect scraper traps visitors; do  # an include whose file is gone keeps nginx from loading anything
    _s=/etc/nginx/snippets/novashield-$_x.conf
    [ -e "$_s" ] || grep -qxF "$_s" "$B/new" || ng_drop novashield-$_x
  done
}
ng_save() { grep -qxF "$1" "$B/edited" || { cp -a "$1" "$B/$(echo "$1" | tr / _)" && echo "$1" >> "$B/edited"; }; }
ng_restore() {
  while IFS= read -r _f; do cp -a "$B/$(echo "$_f" | tr / _)" "$_f"; done < "$B/edited"
  while IFS= read -r _f; do rm -f "$_f"; done < "$B/new"
}
ng_put() { _t=$1; shift; "$@" > "$_t.ns" && cat "$_t.ns" > "$_t"; rm -f "$_t.ns"; }  # FILE COMMAND...: what the command prints
ng_sites() {  # the files in which NovaShield adds its includes
  for _f in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
    [ "${NS_RENEW:-0}" = 0 ] || grep -qsE "^[^#]*include[[:space:]][^;#]*${SNIP##*/}" "$_f" || continue  # (see still_there)
    [ -f "$_f" ] && grep -qE '(^|[[:space:];{])server_name[[:space:]]' "$_f" && readlink -f "$_f"
  done | sort -u
}
ng_files() {  # every file with an include of $1.conf: also of sites that are switched off or were opted in by hand
  _r="include[[:space:]][^;#]*$1[.]conf"
  { nginx -T 2>/dev/null | sed -n 's/^# configuration file \(.*\):$/\1/p' | while IFS= read -r _f; do grep -lsE "$_r" "$_f"; done
    grep -lsE "$_r" /etc/nginx/* /etc/nginx/*/* 2>/dev/null; grep -rlsE "$_r" /etc/nginx
  } | while IFS= read -r _f; do readlink -f "$_f"; done | sort -u
}
ng_add() { ng_save "$1" && ng_put "$1" awk -v act="$2" -v file="$3" -v renew="${NS_RENEW:-0}" -f "$B/include.awk" "$1" "$1"; }  # FILE add|top|head INCLUDE
ng_drop() {  # takes the include of $1.conf out of all files, nothing else
  _i="include[[:space:]][^;#]*$1[.]conf[\"']*[[:space:]]*;"
  ng_files "$1" | while IFS= read -r t; do
    ng_save "$t" && ng_put "$t" sed -e "/^[[:space:]]*#*[[:space:]]*$_i[[:space:]]*\(#.*\)*\$/d" -e "s/$_i[[:space:]]*//g" "$t"
  done
}
ng_master() {  # the process id of the nginx that runs
  _p=$(nginx -T 2>/dev/null | sed -n 's/^[[:space:]]*pid[[:space:]]\{1,\}\([^;]*\);.*/\1/p' | head -n 1)
  [ -n "$_p" ] || _p=$(nginx -V 2>&1 | sed -n 's/.*--pid-path=\([^ ]*\).*/\1/p')
  _p=$(cat "$_p" 2>/dev/null) && kill -0 "$_p" 2>/dev/null && echo "$_p"
}
ng_workers() { cat /proc/[0-9]*/stat 2>/dev/null | awk -v m="$1" '$2 == "(nginx)" && $4 == m { print $1 }'; }
ng_reload() {  # nginx tells nobody when it refuses a configuration that passed its test: then no new worker starts
  _m=$(ng_master); _w=" $(ng_workers "$_m" | tr '\n' ' ')"
  systemctl reload nginx 2>/dev/null || nginx -s reload || return 1
  [ "$_w" != " " ] || { sleep 2; return 0; }
  _n=0
  while [ $_n -lt 10 ]; do
    sleep 1; _n=$((_n+1))
    for _p in $(ng_workers "$_m"); do case "$_w" in *" $_p "*) ;; *) return 0 ;; esac; done
  done
  log "nginx still runs with its old configuration (its error log says why; a restart of nginx helps)"; return 1
}
ng_apply() {  # what was written takes effect, or everything is as before. Where nginx does not run, it waits for its next start
  NG=active
  if ! nginx -t; then log "nginx -t failed - all changes restored"; ng_restore; nginx -t; exit 1; fi
  ng_reload && return
  [ -n "$(ng_master)" ] || { NG="in place"; log "nginx does not run - this applies when it starts"; return; }
  log "nginx did not take over the change - all changes restored"; ng_restore; nginx -t && ng_reload; exit 1
}
ng_remove() {  # $1.conf in conf.d and snippets and every include of it; the other files follow
  _c=/etc/nginx/conf.d/$1.conf; _s=/etc/nginx/snippets/$1.conf
  ng_begin "$_c" "$_s"; ng_drop "$1"
  _s=/etc/nginx/snippets/$1.conf; rm -f "$_c" "$_s"
  _l=$(ng_files "$1" | tr '\n' ' ')
  [ -z "$_l" ] || { log "could not change: $_l- the include there finds an empty file now"; echo "# empty: the include of this file can go" > "$_s"; }
  ng_apply
}
# a build without the real_ip module has no variable for it (and cannot learn the visitor's address)
ng_realip() { nginx -V 2>&1 | grep -q realip || ng_put "$1" sed 's/\$realip_remote_addr/$remote_addr/g' "$1"; }
"""

WEB_PROBE = r"""
probe() {  # does the web server still answer (any HTTP status)?
  for u in http://127.0.0.1/ https://127.0.0.1/; do
    if has curl; then c=$(curl -sk --noproxy '*' -o /dev/null -m 5 -w '%{http_code}' "$u" 2>/dev/null); [ "${c:-000}" != 000 ] && { echo "$u"; return 0; }; fi
  done
  return 1
}
"""

# Behind a reverse proxy the web server sees one address for all visitors, unless it was told about the proxy
WEB_PROXY = r"""
busiest() {  # of these access logs: the addresses that can be a proxy. They send most of the requests, or (other networks) many with different browsers
  # (without those of NovaShield itself, its monitors and scans)
  for _f in "$@"; do [ -f "$_f" ] && tail -n 2000 "$_f"; done | awk -F '"' '/"NovaShield-/ { next } {
      n++; split($1, w, " "); a = w[1]
      if (a !~ /^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$/ && a !~ /^[0-9a-fA-F]*:[0-9a-fA-F:.]*:[0-9a-fA-F:.]*$/) next
      c[a]++; if (!((a, $6, $8) in seen)) { seen[a, $6, $8] = 1; b[a]++ } }
    END { if (n >= 100) for (a in c) {
      own = a ~ /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|::1$|f[cd][0-9a-f][0-9a-f]:)/
      if (c[a] > n / 2 || c[a] > n / 10 && !own && b[a] > 2) print a } }' | sort
}
proxy_note() {  # what "busiest" printed, how to name a proxy, what else is so until then
  for _a in $1; do
    log "note: many requests come from $_a. If that is a reverse proxy or CDN, the web server should learn the visitors' addresses on every site: $2. Until then allowlist entries do not apply to what it hands on${3:-}. (If it does already, these are older lines of the access log.)"
  done
}
"""


WEB_RULES = 2  # raised when these playbooks write something else than before: servers with earlier rules get them again (webrules.py)
WEB_RULES_DONE = f"NS_RULES version={WEB_RULES}"


def build_nginx(info, p) -> str:
    if str(p.get("action") or "install") == "remove":
        return PRELUDE + NGINX_LIB + r"""
has nginx || { log "nginx not installed"; exit 10; }
B=/var/backups/novashield/nginx-$NS_TOKEN
ng_remove novashield-protect
rm -f /etc/nginx/snippets/headers-novashield-protect.conf
log "NovaShield web protection removed"
"""
    from ..shield import CDN_RANGES

    rate = int(p.get("rate_limit_rps") or 30)
    burst = int(p.get("rate_limit_burst") or 80)
    conns = int(p.get("conn_limit") or 64)
    ua = [NGINX_SCANNER_UA] if _b(p.get("block_scanners", True)) else []
    if _b(p.get("block_ai_crawlers", True)):
        ua.append(NGINX_AI_UA)
    http_conf = [f"# Managed by NovaShield, layout {WEB_RULES}. Re-run the playbook to change, or run it with action=remove",
                 *_nginx_allow("ns_allow_p", _allow(info)),
                 "map $http_user_agent $ns_bad_ua_r {", "    default 0;"]
    for rx in ua:
        http_conf.append(f"    {_nginx_q('(' + rx + ')')} 1;")
    if _b(p.get("block_empty_ua", False)):
        http_conf.append('    "" 1;')
    http_conf += ["}", "map $uri $ns_bad_path_r {", "    default 0;"]
    if _b(p.get("block_exploit_paths", True)):
        http_conf += [f"    {_nginx_q(rx)} 0;" for rx in USER_FILES] + [f"    {_nginx_q(rx)} 1;" for rx in NGINX_BAD_PATHS]  # the first match counts
    http_conf += ["}", "map $request_uri $ns_inject_r {", "    default 0;"]
    if _b(p.get("block_injections", True)):
        http_conf += [f"    {_nginx_q(rx)} 1;" for rx in NGINX_INJECTION]
    http_conf += ["}"]
    for v in ("ns_bad_ua", "ns_bad_path", "ns_inject"):  # allowlisted clients are never refused ...
        http_conf += [f'map "$ns_allow_p${v}_r" ${v} {{', "    default 0;", '    "01" 1;', "}"]
    # ... nor rate limited, nor is an address that many visitors can share
    http_conf += ["geo $ns_shared {", "    default 0;"] + [f"    {n} 1;" for n in dict.fromkeys([*PRIVATE_NETS, *CDN_RANGES, *_allow(info)])] + ["}"]
    http_conf += ['map "$ns_shared$remote_addr" $ns_limit_key {', "    default $binary_remote_addr;", '    "~^(1|0unix:)" "";', "}",
                  # a running nginx refuses a zone that has another key than before: another key needs another name
                  f"limit_req_zone $ns_limit_key zone=ns_req2:20m rate={rate}r/s;",
                  "limit_conn_zone $ns_limit_key zone=ns_conn2:20m;",
                  "map $host $ns_site {", "    default 0;", "}"]
    snippet = ["# Managed by NovaShield (server context)",
               "set $ns_site 1;",
               "if ($ns_bad_ua) { return 444; }",
               "if ($ns_bad_path) { return 444; }",
               "if ($ns_inject) { return 403; }",
               f"limit_req zone=ns_req2 burst={burst} nodelay;",
               "limit_req_status 429;",
               f"limit_conn ns_conn2 {conns};",
               "limit_conn_status 429;"]
    # An add_header in a server block switches off all of the http block. So NovaShield's stand in the http block (for sites with the
    # snippet, and only what the answer does not have yet) and in those server blocks that have some of their own anyway.
    headers = []
    if _b(p.get("security_headers", True)):
        for name, value in (("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "SAMEORIGIN"), ("Referrer-Policy", "strict-origin-when-cross-origin")):
            v = name.lower().replace("-", "_")
            http_conf += [f'map "$ns_site$sent_http_{v}" $ns_{v} {{', '    default "";', f'    1 "{value}";', "}"]
            headers.append(f"add_header {name} $ns_{v} always;")
    http_conf += headers
    hide = 1 if _b(p.get("hide_version", True)) else 0
    auto = 1 if _b(p.get("auto_include", True)) else 0
    return PRELUDE + NGINX_LIB + WEB_PROXY + rf"""
has nginx || {{ log "nginx is not installed on this host"; exit 10; }}
B=/var/backups/novashield/nginx-$NS_TOKEN
CONF=/etc/nginx/conf.d/novashield-protect.conf
SNIP=/etc/nginx/snippets/novashield-protect.conf
HEAD=/etc/nginx/snippets/headers-novashield-protect.conf
still_there $CONF
ng_begin $CONF $SNIP $HEAD
cat > $CONF <<'NSEOF'
{chr(10).join(http_conf)}
NSEOF
ng_realip $CONF
cat > $SNIP <<'NSEOF'
{chr(10).join(snippet)}
NSEOF
n=0
if [ {auto} = 1 ]; then
  ng_sites > $B/sites
  while IFS= read -r t; do
    grep -q 'novashield-protect' "$t" && continue
    ng_add "$t" add $SNIP; grep -q "$SNIP" "$t" && n=$((n+1))
  done < $B/sites
fi
ng_drop headers-novashield-protect
if [ {1 if headers else 0} = 1 ]; then
  cat > $HEAD <<'NSEOF'
# Managed by NovaShield: for server blocks with add_header lines of their own, below them
{chr(10).join(headers)}
NSEOF
  ng_files novashield-protect | while IFS= read -r t; do ng_add "$t" head $HEAD; done
else
  rm -f $HEAD
fi
nginx -T > $B/all 2>/dev/null
if [ {hide} = 1 ] && ! grep -qE '^[[:space:]]*server_tokens[[:space:]]' $B/all; then echo "server_tokens off;" >> $CONF; fi
for h in $(awk -v act=http -f $B/include.awk $B/all | sort -u | tr - _); do ng_put $CONF sed "/^add_header [^ ]* [$]ns_$h always;/d" $CONF; done  # the server's own ones count
rm -f $B/all
ng_apply
ALL=$(ng_files novashield-protect | wc -l)
echo "{WEB_RULES_DONE}"
log "web protection $NG; snippet in $((ALL)) config file(s), added to $n of them now"
log "server blocks without the include can opt in with: include $SNIP;"
proxy_note "$(busiest /var/log/nginx/*access*.log /var/log/nginx/*access*.log.1)" "set_real_ip_from and real_ip_header in the http block of nginx" ", and outside of own networks and Cloudflare all of its visitors share one limit"
[ $((ALL)) -gt 0 ] || [ {auto} = 0 ] || {{ log "no site is protected yet: none was found that could get the include automatically"; exit 10; }}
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
    lines = [f"# Managed by NovaShield, layout {WEB_RULES}. Re-run the playbook to change, or run it with action=remove", "<IfModule mod_setenvif.c>"]
    for rx in ua:
        lines.append(f'    SetEnvIfNoCase User-Agent "({_apache_re(rx)})" ns_block')
    if _b(p.get("block_injections", True)):
        for rx in NGINX_INJECTION:
            lines.append(f"    SetEnvIfExpr \"'%{{REQUEST_URI}}?%{{QUERY_STRING}}' =~ m#{_apache_re(rx)}#i\" ns_block")
    lines.append("</IfModule>")
    lines += _apache_allow("ns_block", _allow(info))
    lines += ["# AuthMerging And: only ever ADDS a restriction - existing Require rules of your sites keep applying.", '<Location "/">']
    if _b(p.get("block_exploit_paths", True)):
        # inside of Location it is the path as Apache looks it up: without %xx, "..", "." and double slashes
        lines += ["    <IfModule mod_setenvif.c>"]
        lines += [f'    SetEnvIfExpr "%{{REQUEST_URI}} =~ m#{_apache_re(rx)}#i" {env}' for env, rules in (("ns_path", NGINX_BAD_PATHS), ("!ns_path", USER_FILES)) for rx in rules]
        lines += ["    SetEnvIf ns_allow ^1$ !ns_path", "    </IfModule>"]
    lines += [
        "    AuthMerging And",
        "    <RequireAll>",
        "        Require all granted",
        "        Require not env ns_block",
        "        Require not env ns_path",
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
    return PRELUDE + WEB_PROXY + rf"""
APCTL=$(command -v apache2ctl || command -v apachectl)
[ -n "$APCTL" ] || {{ log "Apache is not installed on this host"; exit 10; }}
if [ -d /etc/apache2/conf-available ]; then
  CONF=/etc/apache2/conf-available/zz-novashield-protect.conf; DEB=1  # zz: loads after security.conf
  a2enmod -q setenvif headers reqtimeout authz_core >/dev/null 2>&1
else
  CONF=/etc/httpd/conf.d/zz-novashield-protect.conf; DEB=0
fi
still_there $(echo $CONF | sed s/-available/-enabled/)
B=/var/backups/novashield/apache-$NS_TOKEN; mkdir -p $B; rm -f $B/conf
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
echo "{WEB_RULES_DONE}"
log "Apache web protection active ($CONF)"
proxy_note "$(busiest /var/log/apache2/*access*.log /var/log/httpd/*access*log)" "RemoteIPHeader and RemoteIPInternalProxy of Apache's mod_remoteip"
"""


# --------------------------------------------------------------------------- real WAF (ModSecurity + OWASP CRS)

WAF_EXCLUSIONS = ["wordpress", "nextcloud", "drupal", "dokuwiki", "phpmyadmin", "phpbb", "xenforo", "cpanel"]
WAF_LOG_DIR = "/var/log/novashield-waf"
# mod_security 2 also writes every hit into Apache's error log, hundreds of lines for one request, and nothing limits its size. In the
# Location it counts for sites with a LogLevel of their own as well; what other modules write stays.
WAF_APACHE_LOG = """LogLevel security2:crit
<Location "/">
  LogLevel security2:crit
</Location>"""


WAF_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/%@+-]{0,200}$")
# CRS initialisation (900-901) and the anomaly score evaluation / reporting (949, 959, 980): never excludable
WAF_CORE_RULES = ((900000, 901999), (949000, 949999), (959000, 959999), (980000, 980999))
WAF_SIZE_RULE, WAF_ARGS_RULE = 109010, 200007  # a body that is too large, one with too many values: refused before anything reads it
# CRS rules that are too slow for long texts: their time grows with the square of the length (in Apache the first four)
WAF_SLOW_RULES = (932100, 932105, 932106, 932150, 932140, 941140, 941160, 942180, 942360, 942361, 942480)
# CRS rules that look at a value after every step of its decoding (multiMatch), with their variables, operator and steps: many hits
# of them take long in libmodsecurity before 3.0.14 (nginx)
WAF_MULTI_RULES = {
    930110: ("REQUEST_URI|ARGS|REQUEST_HEADERS|!REQUEST_HEADERS:Referer|XML:/*", r"@rx (?:^|[\\/])\.\.(?:[\\/]|$)", ("utf8toUnicode", "urlDecodeUni", "removeNulls", "cmdLine")),
    934100: ("REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS|XML:/*",
             r"@rx (?:(?:_(?:\$\$ND_FUNC\$\$_|_js_function)|(?:new\s+Function|\beval)\s*\(|String\s*\.\s*fromCharCode|function\s*\(\s*\)\s*{|this\.constructor)|module\.exports\s*=)",
             ("urlDecodeUni", "base64Decode")),
    942100: ("REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS:User-Agent|REQUEST_HEADERS:Referer|ARGS_NAMES|ARGS|XML:/*", "@detectSQLi",
             ("utf8toUnicode", "urlDecodeUni", "removeNulls")),
    942130: ("ARGS_NAMES|ARGS|XML:/*",  # (paranoia 2)
             r"""@rx (?i:[\s'\"`()]*?\b([\d\w]+)\b[\s'\"`()]*?(?:<(?:=(?:[\s'\"`()]*?(?!\b\1\b)[\d\w]+|>[\s'\"`()]*?(?:\b\1\b))|>?[\s'\"`()]*?(?!\b\1\b)[\d\w]+)|"""
             r"""(?:not\s+(?:regexp|like)|is\s+not|>=?|!=|\^)[\s'\"`()]*?(?!\b\1\b)[\d\w]+|(?:(?:sounds\s+)?like|r(?:egexp|like)|=)[\s'\"`()]*?(?:\b\1\b)))""",
             ("urlDecodeUni", "replaceComments")),
}
WAF_KEPT = "NS_WAF rules=kept"  # what the action renew prints where the rules of an earlier version stay until the next roll-out ("blocks": because of the mode)
WAF_FIRST = " version=1"  # ... and behind it where they are those of 0.6.2 and before
WAF_WAITS_BLOCK = "in block mode new ones can refuse more"
WAF_WAITS_MORE = " (these do: forms, JSON and XML from 500 KB or with 1000 and more values, and what the WAF cannot read)"  # than those of version 1
WAF_WAITS_START = 'with the new ones your exclusions for "/" (rule {rules}) count for the start page alone, not for every page'
WAF_TEMPLATE = 3  # goes into the policy's hash: raise it when _waf_base changes, then every server is due for a roll-out


def _waf_path_rx(path: str, decoded: bool = False) -> str:
    """A path exclusion matches the path and what lies below it - /api is not /apix. "/" is the start page alone.
    `decoded`: libmodsecurity 3 (nginx) compares %20 as the blank it stands for, mod_security 2 as it was sent."""
    chars = unquote_to_bytes(path).decode("latin-1") if decoded else path
    esc = "".join(c if c.isascii() and c.isalnum() or c in "/_" else "\\" + c if c in ".~%@+-" else f"\\x{ord(c):02x}" for c in chars)
    return "^/$" if path == "/" else f"^{esc}" if path.endswith("/") else f"^{esc}(?:/|$)"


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
        if not 1 <= rid <= 99_999_999 or 109000 <= rid <= 109999 and rid != WAF_SIZE_RULE:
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


def waf_policy_hash(policy: dict[str, Any], template: int = WAF_TEMPLATE) -> str:
    """The policy and the rules NovaShield writes with it (version 1 had no number)."""
    import hashlib
    import json

    p = waf_policy_clean(policy)
    p["rules"] = [{"id": r["id"], "path": r["path"]} for r in p["rules"]]
    if template > 1:
        p["template"] = template
    return hashlib.sha256(json.dumps(p, sort_keys=True).encode()).hexdigest()[:12]


def waf_rules_of(policy: dict[str, Any], have: str) -> int:
    """The version of the base rules where the policy with this hash is the present one, but its rules are older (0: anything else)."""
    return next((t for t in range(1, WAF_TEMPLATE) if have == waf_policy_hash(policy, t)), 0)


def waf_waits(policy: dict[str, Any], mode: str, version: int = 1) -> str:
    """Why new base rules wait for a roll-out on a server with this mode and rules of this version ("": they do not). They can refuse more
    requests than before where the WAF blocks, and count more of them as attacks where a rule was excluded for "/": before version 2 that
    was every path."""
    start = ", ".join(dict.fromkeys(str(r["id"]) for r in waf_policy_clean(policy)["rules"] if r["path"] == "/")) if version < 2 else ""
    return " and ".join(([WAF_WAITS_BLOCK + WAF_WAITS_MORE * (version < 2)] if mode.lower() == "on" else []) + ([WAF_WAITS_START.format(rules=start)] if start else []))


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


def _waf_long(nginx: bool) -> list[str]:
    """A long text in a body of 128 KB or more is not read by the slow rules. All else of such a request is: they get the short values as
    copies (see _waf_last). The application exclusions of the CRS go by the names of the fields and do not cover these copies, so there are
    none in smaller bodies, which editors send all the time. (mod_security 2 counts what it holds in memory, never more than 128 KB of JSON.)"""
    size = 20000 if nginx else 100000
    skip = ",".join(f"ctl:ruleRemoveTargetById={i};{v}" for i in _waf_slow(nginx) for v in ("ARGS", "ARGS_NAMES", "XML:/*" if nginx else "XML"))
    return [*(["# A row of 200 signs without a letter behind a < is no tag: rule 941160 has nothing to find there",
              'SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS:User-Agent|REQUEST_HEADERS:Referer|ARGS_NAMES|ARGS|XML:/* "@rx <\\W{200}" "id:109091,phase:2,pass,nolog,'
              't:none,t:utf8toUnicode,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode,t:removeNulls,ctl:ruleRemoveById=941160"'] if nginx else []),
            "# A long text in a large body: without the rules that take too long for it",
            'SecRule REQUEST_BODY_LENGTH "@ge 131072" "id:109015,phase:2,pass,nolog,t:none,chain"',
            f'  SecRule ARGS|ARGS_NAMES|XML:/* "@gt {size}" "t:none,t:length,setvar:tx.ns_long=1"',
            f'SecRule TX:ns_long "@eq 1" "id:109016,phase:2,pass,nolog,t:none,{skip}"',
            'SecRule TX:ns_long "@eq 1" "id:109017,phase:2,pass,nolog,t:none,chain"',
            f'  SecRule ARGS|ARGS_NAMES|XML:/* "@rx \\A[\\s\\S]{{1,{size // 2}}}+[\\s\\S]{{0,{size // 2}}}+\\z" '
            '"t:none,setvar:tx.ns_n=+1,setvar:tx.ns_short_%{tx.ns_n}=%{MATCHED_VAR}"']


def _waf_slow(nginx: bool) -> tuple[int, ...]:
    return WAF_SLOW_RULES if nginx else WAF_SLOW_RULES[:4]


def _waf_last(nginx: bool) -> list[str]:
    """What mod_security 2 wants to read after the CRS (libmodsecurity 3 takes it anywhere)."""
    return [f'SecRuleUpdateTargetById {i} "TX:/^ns_short_/"' for i in _waf_slow(nginx)]


def _waf_multi(pl: int, threshold: int) -> list[str]:
    """Counts the hits of the multiMatch rules, each step in a rule of its own. A request with so many that they reach the threshold
    (5 points each) is refused before the rule itself runs. The answer has the rule's number with a 1 in front (see shield._rule_id)."""
    out, n, most = ["# Many hits of a rule that takes too long for them: refused before it runs"], 109020, max(10, -(-threshold // 5))
    for rid, (names, op, steps) in WAF_MULTI_RULES.items():
        if rid == 942130 and pl < 2:
            continue
        for k in range(len(steps) + 1):
            out.append(f'SecRule {names} "{op}" "id:{n},phase:2,pass,nolog,t:none,{"".join(f"t:{s}," for s in steps[:k])}setvar:tx.ns_hits_{rid}_{k}=+1"')
            n += 1
        out.append(f'SecRule TX:/^ns_hits_{rid}_/ "@ge {most}" "id:1{rid},phase:2,deny,status:403,log,auditlog,t:none,msg:\'Rule {rid} matches {most} or more values\','
                   f'ctl:ruleRemoveById={rid},setvar:tx.anomaly_score_pl1=100,setvar:tx.inbound_anomaly_score_pl1=100"')
    return out


def _waf_base(mode: str, pl: int, threshold: int, excl: list[str], rules: list[dict] | None = None,
              policy_hash: str = "", first: bool = False, server: str = "nginx") -> str:
    """Engine settings + base rules + CRS tuning + rule exclusions. Rule ids 109000-109999 are NovaShield's, 200002-200007 those
    of ModSecurity's recommended configuration (the application exclusions of the CRS switch them off by number).

    The header names the policy and the SHA-256 of everything below it, so the collector can tell a hand edit
    on the server from the policy. `first`: the variant for a first installation (detection only)."""
    import hashlib

    nginx = server == "nginx"
    # A body that is not to be read. libmodsecurity 3 would leave out all rules of phase 2 with it, also those for the address and
    # the headers: there only its complaints about the body are switched off.
    unread = f"ctl:ruleRemoveById=200002-200004,ctl:ruleRemoveById=1{WAF_SIZE_RULE}" if nginx else "ctl:requestBodyAccess=Off"
    setvars = [f"setvar:tx.paranoia_level={pl}", f"setvar:tx.blocking_paranoia_level={pl}",
               f"setvar:tx.inbound_anomaly_score_threshold={threshold}", "setvar:tx.outbound_anomaly_score_threshold=4"]
    setvars += [f"setvar:tx.crs_exclusions_{x}=1" for x in excl]
    excl_lines = []
    for i, r in enumerate(rules or []):
        rid, off = 109100 + i, f"ctl:ruleRemoveById={int(r['id'])}"
        if r["id"] == WAF_SIZE_RULE:  # what is too large to read reaches the application there without being read
            off += ",setvar:tx.ns_whole=1"
        if r["id"] in WAF_MULTI_RULES:
            off += f",ctl:ruleRemoveById=1{r['id']}"
        if r.get("path"):  # normalised (no ./ or //, no dot-segments) and bounded at a path separator
            excl_lines.append(f'SecRule REQUEST_FILENAME "@rx {_waf_path_rx(r["path"], nginx)}" "id:{rid},phase:1,pass,nolog,t:none,t:normalizePath,{off}"')
        else:
            excl_lines.append(f'SecAction "id:{rid},phase:1,pass,nolog,t:none,{off}"')
    # nginx: libmodsecurity holds a body in memory, and the application gets it from nginx: whole, whatever part was read. (Of a form
    # with files that goes on after that, it knows no field.)
    # Apache: mod_security writes it to disk and is the one who passes it on: only Reject never cuts it.
    limit, action = (13107200, "ProcessPartial") if nginx else (134217728, "Reject")
    # From version 2.9.12 on mod_security refuses more text than its limit also where it only detects. There it takes 13 MB: rule 1109010
    # notes what blocking would refuse, and nothing else reads that much. XML would need a lot of memory for it.
    noted = not nginx and (first or mode != "On")
    body = "\n".join([
        f"SecRuleEngine {'DetectionOnly' if first else mode}",
        "SecRequestBodyAccess On",
        f"SecRequestBodyLimit {limit}",
        f"SecRequestBodyNoFilesLimit {13107200 if noted else 524288}",
        f"SecRequestBodyLimitAction {action}",
        # the steps a rule may take for one text (mod_security 2 has such a limit by itself)
        *(["SecPcreMatchLimit 100000"] if nginx else []),
        "SecResponseBodyAccess Off",
        *([] if nginx else ["# The hits are in audit.log, which has an upper size: no copy of each in Apache's error log", WAF_APACHE_LOG]),
        "SecAuditEngine RelevantOnly",
        'SecAuditLogRelevantStatus "^413$"',  # everything else that is worth an entry comes from a rule
        "SecAuditLogParts ABHZ",
        "SecAuditLogType Serial",
        "SecAuditLogFormat JSON",
        f"SecAuditLog {WAF_LOG_DIR}/audit.log",
        "SecArgumentSeparator &",
        "SecCookieFormat 0",
        "SecStatusEngine Off",
        *excl_lines,
        f'SecAction "id:109000,phase:1,nolog,pass,t:none,{",".join(setvars)}"',
        "# A file somebody uploads (WebDAV, Matrix) has the type of the file, also when that is JSON or XML: it is not read as a request",
        *(f'SecRule REQUEST_METHOD "@streq {m}" "id:{i},phase:1,pass,nolog,t:none,skipAfter:NS-NO-FORM,chain"\n'
          f'  SecRule REQUEST_FILENAME "@rx {"|".join(paths)}" "t:none,t:urlDecodeUni,t:normalizePath,{unread}"' for i, m, paths in ((109018, "PUT", UPLOADS), (109019, "POST", UPLOADS[-1:]))),
        'SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\\+|/)|text/)xml" '
        '"id:109001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"',
        'SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:109002,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"',
        "# Forms, JSON and XML are read up to 500 KB, more is refused. Forms with files are read up to 13 MB in nginx, up to 130 MB in Apache, which",
        "# refuses more. Any other large body (WebDAV, git, container images) is not read, and not refused for its size.",
        'SecRule REQUEST_HEADERS:Content-Type "@rx ^(?:application/(?:x-www-form-urlencoded|json|(?:soap\\+)?xml)|text/xml)" '
        '"id:109004,phase:1,pass,nolog,t:none,t:lowercase,setvar:tx.ns_form=1"',
        'SecRule REQUEST_HEADERS:Content-Type "@rx ^multipart/form-data" "id:109005,phase:1,pass,nolog,t:none,t:lowercase,setvar:tx.ns_form=2"',
        "SecMarker NS-NO-FORM",
        'SecRule TX:ns_form "@eq 1" "id:109006,phase:1,pass,nolog,t:none,chain"',
        '  SecRule REQUEST_HEADERS:Content-Length "@rx ^(?:[5-9][0-9]{5}|[0-9]{7,})$" "t:none,setvar:tx.ns_large=yes"',
        *(['SecRule TX:ns_form "@eq 2" "id:109007,phase:2,pass,nolog,t:none,chain"',  # a site takes them only where somebody raised client_max_body_size
           f'  SecRule REQUEST_BODY_LENGTH "@ge {limit}" "t:none,ctl:ruleRemoveById=200002-200004"'] if nginx else
          ['SecRule TX:ns_form "@eq 2" "id:109007,phase:1,pass,nolog,t:none,chain"',
           '  SecRule REQUEST_HEADERS:Content-Length "@rx ^(?:1[3-9][0-9]{7}|[2-9][0-9]{8}|[0-9]{10,})$" "t:none,setvar:tx.ns_large=yes"']),
        'SecRule &TX:ns_form "@eq 0" "id:109008,phase:1,pass,nolog,t:none,chain"',
        '  SecRule &REQUEST_HEADERS:Content-Length|REQUEST_HEADERS:Content-Length "@rx ^(?:0|[5-9][0-9]{5}|[0-9]{7,})$" "t:none,'
        f'{unread}"',
        *(['SecRule REQUEST_HEADERS:Content-Type "@rx ^(?:application/(?:soap\\+)?xml|text/xml)" "id:109090,phase:1,pass,nolog,t:none,t:lowercase,chain"',
           f'  SecRule &REQUEST_HEADERS:Content-Length "@eq 0" "t:none,{unread}"'] if noted else []),
        # (the text in a form with files counts for the limit as well, and how much of it is text shows only when it has been read)
        'SecRule TX:ns_whole "@eq 1" "id:109009,phase:1,pass,nolog,t:none,chain"',
        '  SecRule TX:ns_large|&REQUEST_HEADERS:Content-Length|REQUEST_HEADERS:Content-Length "@rx ^(?:yes|0|[5-9][0-9]{5}|[0-9]{7,})$" "t:none,'
        f'{unread}"',
        f'SecRule TX:ns_large "@streq yes" "id:{WAF_SIZE_RULE},phase:1,deny,status:413,log,auditlog,t:none,'
        f"msg:'Request body larger than the WAF reads',{unread}\"",
        *([f'SecRule ARGS_COMBINED_SIZE "@ge 524288" "id:1{WAF_SIZE_RULE},phase:2,deny,status:413,log,auditlog,t:none,'
           "msg:'Request body larger than the WAF reads',skipAfter:END-NOVASHIELD\""] if noted else []),
        # (nginx, a form with files that has too much text: where the WAF only detects, no other rule reads it. Each hit would repeat it in the log)
        *([f'SecRule REQBODY_ERROR_MSG "@contains excluding files is bigger" "id:1{WAF_SIZE_RULE},phase:2,deny,status:413,log,auditlog,t:none,'
           "msg:'Request body larger than the WAF reads',skipAfter:END-NOVASHIELD\""] if nginx else []),
        "# A body that cannot be read, or has more values than any form. (Answers with 400 count as errors of the client in the shield.)",
        f'SecRule &ARGS "@ge 1000" "id:{WAF_ARGS_RULE},phase:2,deny,status:413,log,auditlog,t:none,'
        "msg:'Request with 1000 or more values',skipAfter:END-NOVASHIELD\"",
        'SecRule &ARGS "@ge 1000" "id:109012,phase:2,pass,nolog,t:none,skipAfter:END-NOVASHIELD"',  # where 200007 is excluded
        # many clients name a type with every request, also without a body
        f'SecRule {"&REQUEST_BODY_LENGTH|" if nginx else ""}REQUEST_BODY_LENGTH "@eq 0" "id:109014,phase:2,pass,nolog,t:none,ctl:ruleRemoveById=200002-200004"',
        'SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,deny,status:422,log,auditlog,t:none,'
        "msg:'Failed to parse request body',logdata:'%{reqbody_error_msg}'\"",
        # (only what the application may read otherwise than the WAF. Quotes around the boundary, an empty line before it and lines that end
        # with a line feed alone are common)
        "SecRule MULTIPART_INVALID_QUOTING|MULTIPART_INVALID_PART|MULTIPART_MISSING_SEMICOLON|MULTIPART_INVALID_HEADER_FOLDING|MULTIPART_FILE_LIMIT_EXCEEDED \"!@eq 0\" \"id:200003,phase:2,deny,status:422,log,auditlog,t:none,msg:'Multipart request body failed strict validation'\"",
        # (mod_security 2 also names a text or picture with a line that starts with "--": a signature, a dividing line)
        *(["SecRule MULTIPART_UNMATCHED_BOUNDARY \"@eq 1\" \"id:200004,phase:2,deny,status:422,log,auditlog,t:none,msg:'Multipart body with an unmatched boundary'\""] if nginx else []),
        "SecRule TX:/^MSC_/ \"!@streq 0\" \"id:200005,phase:2,deny,status:422,log,auditlog,t:none,msg:'ModSecurity internal error: %{MATCHED_VAR_NAME}'\"",
        # where the distribution's own file has these rules (see build_waf): the same answers
        *([] if nginx else [f'SecRuleUpdateActionById {i} "status:{st}"' for i, st in ((200002, 422), (200003, 422), (200005, 422), (WAF_ARGS_RULE, 413))]),
        *_waf_long(nginx),
        *(_waf_last(nginx) + _waf_multi(pl, threshold) if nginx else []),
        "# Hundreds of hits in one request, or many in a long text that nginx repeats with each: the entry in the log stays, without",
        "# their details. (Apache: with the answer instead)",
        f'SecRule TX:/^(?:inbound_)?anomaly_score_pl[1-4]$/ "@gt 1000" "id:109011,phase:5,pass,nolog,t:none,ctl:auditLogParts=-H{"" if nginx else ",ctl:auditLogParts=+F"}"',
        *(['SecRule ARGS|XML:/* "@gt 50000" "id:109013,phase:5,pass,nolog,t:none,t:length,chain"',
           '  SecRule TX:/^(?:inbound_)?anomaly_score_pl[1-4]$/ "@gt 50" "t:none,ctl:auditLogParts=-H"'] if nginx else []),
    ]) + "\n"
    head = ["# Managed by NovaShield (playbook waf_modsecurity) - re-run the playbook to change it"]
    if first:
        head.append("# NovaShield first installation: detection only until the next roll-out")
    head.append(f"# NovaShield WAF policy {policy_hash or 'none'} {hashlib.sha256(body.encode()).hexdigest()[:16]}")
    return "\n".join(head) + "\n" + body.rstrip("\n")


def _waf_allow(nets: list[str]) -> str:
    """The Active Shield allowlist in a file of its own: when it changes, nothing else of the WAF does."""
    nets = [n.removesuffix("/128") if ":" in n else n.removesuffix("/32") for n in nets]  # mod_security 2 takes one address only without it
    return "\n".join(["# Managed by NovaShield: the Active Shield allowlist has the last word - no WAF rule runs for these clients", *([
        "# not for what a proxy hands on that the web server does not know: this is the proxy's address, not the visitor's",
        'SecRule REQUEST_HEADERS:X-Forwarded-For "!@endsWith %{REMOTE_ADDR}" "id:109099,phase:1,pass,nolog,t:none,skip:1"',
        f'SecRule REMOTE_ADDR "@ipMatch {",".join(nets)}" "id:109003,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off"'] if nets else [])])


WAF_SH = r"""
NGX=/etc/nginx/novashield-waf; NGXC=/etc/nginx/conf.d/zz-novashield-waf.conf
LOGD=/var/log/novashield-waf; LOG=$LOGD/audit.log
APCTL=$(command -v apache2ctl || command -v apachectl)
if [ -d /etc/apache2 ]; then DEB=1; SVC=apache2; APD=/etc/modsecurity; APL=/etc/apache2/conf-enabled; else DEB=0; SVC=httpd; APD=/etc/httpd/modsecurity.d; APL=/etc/httpd/conf.d; fi
APC=$APD/novashield-waf.conf; APA=$APD/novashield-waf-allow.conf; MARK=$APD/.novashield-enabled-module
APL=$APL/novashield-waf-last.conf  # Apache reads it after the CRS
B=/var/backups/novashield/waf-$NS_TOKEN
keep() { mkdir -p $B; for f in "$@"; do rm -f "$B/$(basename "$f")"; [ ! -f "$f" ] || cp -a "$f" "$B/$(basename "$f")"; done; }
back() { for f in "$@"; do if [ -f "$B/$(basename "$f")" ]; then cp -a "$B/$(basename "$f")" "$f"; else rm -f "$f"; fi; done; }
# The web server opens the log as root. Its folder and what is in it belong to root alone, and are plain files.
log_ready() {
  if [ -L $LOGD ] || [ ! -d $LOGD ]; then rm -f $LOGD; mkdir -p $LOGD || return 1; fi
  chown 0:0 $LOGD && chmod 750 $LOGD || return 1
  find $LOGD -mindepth 1 \( ! -type f -o -links +1 \) -exec rm -rf {} + 2>/dev/null
  [ -f $LOG ] || ( umask 077; : > $LOG )
  chown 0:0 $LOGD/* && chmod 640 $LOGD/*
  if has getenforce && [ "$(getenforce)" != Disabled ]; then
    has semanage && semanage fcontext -a -t httpd_log_t "$LOGD(/.*)?" 2>/dev/null
    chcon -R -t httpd_log_t $LOGD 2>/dev/null
  fi
  return 0
}
# Its upper size: checked every two seconds, by systemd or cron - logrotate is not needed
log_limit() {
  cat > /usr/local/sbin/novashield-waf-log <<'NSEOF'
#!/bin/sh
# NovaShield (playbook waf_modsecurity): when the WAF's log has more than 50 MB, its last 10 MB go to audit.log.1 and it starts again.
L=/var/log/novashield-waf/audit.log
umask 077
n=0
while :; do
  if [ -n "$(find "$L" -type f -size +102400 2>/dev/null)" ]; then tail -c 10485760 "$L" > "$L.1"; : > "$L"; fi
  n=$((n + 1)); [ "${1:-}" = watch ] || [ $n -lt 30 ] || exit 0
  sleep 2
done
NSEOF
  chmod 755 /usr/local/sbin/novashield-waf-log
  if [ -d /run/systemd/system ]; then
    cat > /etc/systemd/system/novashield-waf-log.service <<'NSEOF'
[Unit]
Description=NovaShield: upper size of the WAF log
[Service]
ExecStart=/bin/sh /usr/local/sbin/novashield-waf-log watch
Restart=always
RestartSec=60
Nice=10
[Install]
WantedBy=multi-user.target
NSEOF
    systemctl daemon-reload; systemctl enable novashield-waf-log >/dev/null 2>&1
    systemctl restart novashield-waf-log || log "NOTE: the service novashield-waf-log does not start - nothing keeps $LOG small"
  else
    has cron || has crond || pkg_install cron >/dev/null 2>&1 || pkg_install cronie >/dev/null 2>&1
    mkdir -p /etc/cron.d; echo '* * * * * root /usr/local/sbin/novashield-waf-log' > /etc/cron.d/novashield-waf-log
    if has cron || has crond; then
      ps -e -o comm= | grep -qE '^crond?$' || svc_enable "$(has cron && echo cron || echo crond)" >/dev/null 2>&1
    else log "NOTE: neither systemd nor cron here - call /usr/local/sbin/novashield-waf-log every minute to keep $LOG small"; fi
  fi
  return 0
}
log_gone() {
  [ ! -f $NGXC ] && [ ! -f $APC ] || return 0  # the other web server on this machine still writes to it
  [ -d /run/systemd/system ] && systemctl disable --now novashield-waf-log >/dev/null 2>&1
  rm -f /etc/systemd/system/novashield-waf-log.service /etc/cron.d/novashield-waf-log /usr/local/sbin/novashield-waf-log
  [ -d /run/systemd/system ] && systemctl daemon-reload
  rm -rf $LOGD
}
# The first line names the policy and the checksum of everything below it. Lines NovaShield itself takes out later do not count as an edit.
checksum() { sed -n '/^# NovaShield WAF policy /,$p' "$1" | sed '1d' | sed '/^Include /,$d' | sha256sum | cut -c1-16; }
edit() {  # FILE SED-SCRIPT
  h=$(grep -m1 '^# NovaShield WAF policy ' "$1"); same=0; [ "${h##* }" = "$(checksum "$1")" ] && same=1
  sed -i "$2" "$1"
  [ $same = 0 ] || sed -i "s/^# NovaShield WAF policy .*/${h% *} $(checksum "$1")/" "$1"
}
without() { ! grep -q "$2" "$1" || edit "$1" "/$2/d"; }  # FILE PATTERN - the file without these lines
allowlist() {
  cat <<'NSEOF'
@ALLOW@
NSEOF
}
fresh() { ls -l "/proc/$(cat $1 2>/dev/null | head -1)/fd" 2>/dev/null | grep -q " -> $LOG\$"; }  # PIDFILES - this log is the one the running server has open
nginx_reload() {
  systemctl reload nginx 2>/dev/null || nginx -s reload || log "NOTE: nginx is not running - it reads the files when it starts"; sleep 2
  # a reload goes on writing to the file that was opened first, also when there is another one now
  [ ! -d "/proc/$(cat /run/nginx.pid 2>/dev/null)/fd" ] || fresh /run/nginx.pid || { svc_restart nginx; sleep 2; }
}
nginx_go() {  # test, reload, look again - or everything back as it was
  up=$(probe || true)
  if ! nginx -t; then
    log "nginx -t failed - restoring the previous state"; nginx_back; nginx -t; exit 1
  fi
  nginx_reload
  if [ -n "$up" ] && ! probe >/dev/null; then
    log "nginx no longer answers after the change - restoring the previous state"; nginx_back
    nginx -t && nginx_reload; exit 1
  fi
}
nginx_back() { back $NGXC $NGX/main.conf $NGX/allow.conf; [ -f $NGXC ] || { rm -rf $NGX; log_gone; }; }
mod_loaded() { $APCTL -M 2>/dev/null | grep -q security2_module; }
mod_on() { if [ $DEB = 1 ]; then a2enmod -q security2 >/dev/null; else sed -i 's/^#NovaShield# *//' /etc/httpd/conf.modules.d/*mod_security*.conf 2>/dev/null; fi; }
mod_off() {  # only when NovaShield switched it on
  [ -f $MARK ] || return 0
  if [ $DEB = 1 ]; then a2dismod -q security2 >/dev/null 2>&1; else sed -i 's/^[[:space:]]*LoadModule[[:space:]]*security2_module/#NovaShield# &/' /etc/httpd/conf.modules.d/*mod_security*.conf; fi
  rm -f $MARK
}
# Files other than NovaShield's that Apache reads
apache_files() {
  f=$($APCTL -t -D DUMP_INCLUDES 2>/dev/null | sed -n 's/^ *([^)]*) *//p')
  [ -n "$f" ] || f=$(find /etc/httpd/conf /etc/httpd/conf.d /etc/httpd/modsecurity.d /etc/apache2/*-enabled /etc/modsecurity -maxdepth 1 -name '*.conf' 2>/dev/null)
  printf '%s\n' "$f" | grep -v '/novashield-waf[^/]*$'
}
having() { while IFS= read -r f; do grep -qsiE "$1" "$f" && echo "$f"; done; }  # REGEX - which of the files on stdin have such a line
apache_up() { [ -e "/proc/$(cat /run/apache2/apache2.pid /run/httpd/httpd.pid 2>/dev/null | head -1)/maps" ] || systemctl is-active --quiet $SVC 2>/dev/null; }
apache_reload() {
  apache_up || { log "NOTE: Apache is not running - it reads the files when it starts"; return 0; }  # ("graceful" would start it)
  # mod_security prepares its log when Apache starts, not at a reload: newly loaded it needs a real restart
  if grep -qs mod_security2 "/proc/$(cat /run/apache2/apache2.pid /run/httpd/httpd.pid 2>/dev/null | head -1)/maps" || ! mod_loaded; then
    $APCTL graceful 2>/dev/null || systemctl reload $SVC 2>/dev/null || svc_restart $SVC
  else
    log "restarting Apache once: ModSecurity was not loaded before"
    svc_restart $SVC || { $APCTL stop; sleep 2; $APCTL start; }
  fi
  sleep 2
}
apache_go() {
  up=$(probe || true)
  if ! $APCTL configtest; then
    log "apache configtest failed - restoring the previous state"; apache_back; $APCTL configtest; exit 1
  fi
  apache_reload
  if [ -n "$up" ] && ! probe >/dev/null; then
    log "Apache no longer answers after the change - restoring the previous state"; apache_back
    $APCTL configtest && { apache_reload; probe >/dev/null || svc_restart $SVC; }; exit 1
  fi
}
apache_back() { back $APC $APA $APL; [ -f $APC ] || { mod_off; log_gone; }; }
"""


def build_waf(info, p) -> str:
    server, action = str(p.get("server") or "auto"), str(p.get("action") or "install")
    allow = _waf_allow(_allow(info))
    sh = PRELUDE + WEB_PROBE + WAF_SH.replace("@ALLOW@", allow)
    if action == "remove":
        return sh + r"""
if [ -f /etc/nginx/conf.d/zz-novashield-waf.conf ]; then
  rm -f /etc/nginx/conf.d/zz-novashield-waf.conf; rm -rf $NGX
  nginx -t && (systemctl reload nginx 2>/dev/null || nginx -s reload)
fi
if [ -f $APC ]; then
  rm -f $APC $APA $APL; mod_off
  [ -z "$APCTL" ] || { $APCTL configtest && apache_up && ($APCTL graceful 2>/dev/null || systemctl reload $SVC); }
fi
log_gone
log "NovaShield WAF and its log removed (packages stay installed)"
if [ -n "$APCTL" ] && mod_loaded; then
  F=$(apache_files | having '^[[:space:]]*SecRuleEngine[[:space:]]+"?(On|DetectionOnly)'); [ -z "$F" ] || log "ModSecurity stays active with the settings in" $F
fi
exit 0
"""
    if action == "allowlist":  # nothing but the allowlist: mode, rules and exclusions stay as they were rolled out
        return sh + r"""
found=0
if [ -f $NGXC ] && [ -f $NGX/main.conf ]; then
  found=1; keep $NGXC $NGX/main.conf $NGX/allow.conf
  without $NGX/main.conf '"id:109003,'  # where older versions had it
  allowlist > $NGX/allow.conf
  grep -q "$NGX/allow.conf;" $NGXC || sed -i "s|^modsecurity_rules_file .*|modsecurity_rules_file $NGX/allow.conf;\n&|" $NGXC
  nginx_go
  log "allowlist of the WAF on nginx written"
fi
if [ -n "$APCTL" ] && [ -f $APC ]; then
  found=1; keep $APC $APA $APL
  without $APC '"id:109003,'
  allowlist > $APA
  apache_go
  log "allowlist of the WAF on Apache written"
fi
[ $found = 1 ] || { log "the NovaShield WAF is not installed here"; exit 10; }
"""
    rules, phash = [], ""
    if p.get("use_policy", True) and info.get("waf_policy") is not None:
        pol = waf_policy_clean(info["waf_policy"])
        p = {**p, "mode": pol["mode"], "paranoia": pol["paranoia"], "threshold": pol["threshold"], "exclusions": pol["exclusions"]}
        rules, phash = pol["rules"], waf_policy_hash(pol)
    mode, pl, threshold, excl = _waf_settings(p)

    def conf(kind: str, path: str) -> str:
        # the very first installation only detects (a rule set that blocks the apps must not take every site down);
        # blocking follows with the next roll-out, after the hits were reviewed
        base, first = (_waf_base(mode, pl, threshold, excl, rules, phash, first=f and mode == "On", server=kind) for f in (False, True))
        return f"if [ $FIRST = 1 ]; then\ncat > {path} <<'NSEOF'\n{first}\nNSEOF\nelse\ncat > {path} <<'NSEOF'\n{base}\nNSEOF\nfi\n"

    done = rf"""
[ $FIRST = 1 ] && [ "{mode}" = On ] && log "first installation: detection only - review the WAF hits, then roll out again to block"
log "forms, JSON and XML are read up to 500 KB, in block mode larger ones get the answer 413 (rule {WAF_SIZE_RULE}, it can be excluded for a path); $READ"
"""
    sh += f"\nRENEW={int(action == 'renew')}; WAITS={int(bool(waf_waits({'rules': rules}, '')))}\n" + r"""
renewed() {  # WHERE THE WAF IS, ITS RULES - for the action renew: one that only detects gets the base rules of this version and goes on doing so
  [ $RENEW = 1 ] || return 0
  [ -f "$1" ] && [ -f "$2" ] || { log "the NovaShield WAF is not installed here"; exit 10; }
  FIRST=1; BLOCKS=""; ! grep -qiE '^[[:space:]]*SecRuleEngine[[:space:]]+"?On' "$2" || BLOCKS=" blocks"
  V1='""" + WAF_FIRST + r"""'; ! grep -q '"id:109009,' "$2" || { V1=""; WAITS=0; }
  [ "$WAITS$BLOCKS" != 0 ] || return 0
  log_ready || { log "the folder of the WAF log cannot be created"; exit 1; }
  log_limit
  [ "$2" != "$APC" ] || apache_limits
  log "the rules here stay as they are until the policy is rolled out: new ones can refuse more requests or count more of them. The log of the WAF has a size limit"
  echo '""" + WAF_KEPT + r"""'"$BLOCKS$V1"; exit 0
}
# Apache, rules of version 1: hits no longer fill its error log. Where they block, mod_security handed on no more than the first 128 KB of
# a request (of a form with files: of its text) and nothing of an upload over 13 MB. These limits change: what is larger than 128 KB and no
# form with files is not read, but whole, as it reaches a server that only detects. Uploads go up to 130 MB. What cannot be handed on whole
# is refused, not cut.
# Where they only detect, nothing may be refused, but mod_security does it from version 2.9.12 on: what may have more than 128 KB is not read.
apache_limits() {
  keep $APC $APA $APL; : > $B/more; whole=""; say=""
  grep -q '^LogLevel security2:crit$' $APC || cat > $B/more <<'NSEOF'
""" + WAF_APACHE_LOG + r"""
NSEOF
  if grep -q '"id:109008,' $APC || ! grep -q '^SecRequestBodyLimitAction ProcessPartial$' $APC; then :
  elif [ -z "$BLOCKS" ]; then
    say="requests over 128 KB, and those that do not say their length, reach the applications whole and are not read: newer versions of the module would refuse them"
    cat >> $B/more <<'NSEOF'
SecRule &REQUEST_HEADERS:Content-Length|REQUEST_HEADERS:Content-Length "@rx ^(?:0|1[3-9][0-9]{4}|[2-9][0-9]{5}|[0-9]{7,})$" "id:109008,phase:1,pass,nolog,t:none,ctl:requestBodyAccess=Off"
NSEOF
  else
    say="requests over 128 KB reach the applications whole again, uploads up to 130 MB: the rules read the first 128 KB only and cut off the rest"
    whole="s/^SecRequestBodyLimit .*/SecRequestBodyLimit 134217728/; s/^SecRequestBodyLimitAction .*/SecRequestBodyLimitAction Reject/; "
    cat >> $B/more <<'NSEOF'
SecRule REQUEST_HEADERS:Content-Type "@rx ^multipart/form-data" "id:109005,phase:1,pass,nolog,t:none,t:lowercase,setvar:tx.ns_form=2"
SecRule &TX:ns_form "@eq 0" "id:109008,phase:1,pass,nolog,t:none,chain"
  SecRule REQUEST_HEADERS:Content-Length "@rx ^(?:1[3-9][0-9]{4}|[2-9][0-9]{5}|[0-9]{7,})$" "t:none,ctl:requestBodyAccess=Off"
NSEOF
  fi
  [ -s $B/more ] || return 0
  edit $APC "$whole/^SecRuleEngine /r $B/more"
  apache_go
  log "the hits of the WAF are in $LOG only, no longer in Apache's error log as well"
  [ -z "$say" ] || log "$say"
}
"""
    nginx = sh + r"""
has nginx || { log "nginx is not installed"; exit 10; }
[ "$PM" = apt ] || { log "ModSecurity for nginx is installed from Debian/Ubuntu packages - on this system use Apache or a reverse proxy with a WAF"; exit 10; }
FIRST=1; [ -f $NGXC ] && FIRST=0
if [ $FIRST = 1 ]; then
  F=$(nginx -T 2>/dev/null | awk '/^# configuration file /{f = $4; sub(/:$/, "", f)} /^[[:space:]]*modsecurity[[:space:]]+on[[:space:]]*;/{print f}' | sort -u)
  [ -z "$F" ] || { log "this server has its own ModSecurity configuration, NovaShield leaves it alone:" $F; log "to use the NovaShield WAF instead, remove the modsecurity lines there and run this playbook again"; exit 10; }
fi
renewed $NGXC $NGX/main.conf
crs() {
  SETUP=$(ls /etc/modsecurity/crs/crs-setup.conf /usr/share/modsecurity-crs/crs-setup.conf 2>/dev/null | head -1)
  RULES=$(ls -d /usr/share/modsecurity-crs/rules 2>/dev/null | head -1)
  [ -n "$SETUP" ] && [ -n "$RULES" ]
}
# Only new base rules for a WAF that is there (nginx takes its lines, so the module is loaded): no need for the package manager, which may be busy
if [ $RENEW = 0 ] || ! crs || ! nginx -t >/dev/null 2>&1; then
  log "installing libnginx-mod-http-modsecurity + OWASP Core Rule Set ..."
  pkg_install libnginx-mod-http-modsecurity modsecurity-crs >/dev/null || { log "package installation failed"; exit 1; }
  crs || { log "OWASP CRS files not found after installation"; exit 1; }
fi
keep $NGXC $NGX/main.conf $NGX/allow.conf
mkdir -p $NGX && log_ready || { log "the folder of the WAF log cannot be created"; exit 1; }
log_limit
""" + conf("nginx", "$NGX/main.conf") + r"""allowlist > $NGX/allow.conf
{ echo "Include $SETUP"
  for f in /etc/modsecurity/crs/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf; do [ -f "$f" ] && echo "Include $f"; done
  echo "Include $RULES/*.conf"
  for f in /etc/modsecurity/crs/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf; do [ -f "$f" ] && echo "Include $f"; done
} >> $NGX/main.conf
cat > $NGXC <<'NSEOF'
# Managed by NovaShield: ModSecurity + OWASP CRS for every site. Turn it off for one site with "modsecurity off;" in its server block.
modsecurity on;
modsecurity_rules_file /etc/nginx/novashield-waf/allow.conf;
modsecurity_rules_file /etc/nginx/novashield-waf/main.conf;
NSEOF
for i in 1 2 3 4 5; do  # each number may exist once: a site that has ModSecurity's recommended file keeps the rules of that
  n=$(nginx -t 2>&1 | sed -n 's/.*Rule id: \(20000[2-7]\) is duplicated.*/\1/p' | head -1)
  [ -n "$n" ] || break
  without $NGX/main.conf "\"id:$n,"
done
grep -q '"id:200002,' $NGX/main.conf || log "NOTE: a site here has ModSecurity's recommended file: its settings count there, its mode too. The checks for bodies that cannot be read come from it alone, other sites go without them"
nginx_go; READ="forms with files are read up to 13 MB, larger ones reach the application without being read"
""" + done + rf"""
log "ModSecurity + OWASP CRS active on nginx: mode $(awk '$1 == "SecRuleEngine" {{ print $2; exit }}' $NGX/main.conf), paranoia {pl}, anomaly threshold {threshold}"
"""
    apache = sh + rf"""
TAKE={int(_b(p.get("take_over")))}; MODE={mode}
""" + r"""
[ -n "$APCTL" ] || { log "Apache is not installed"; exit 10; }
HAD=0; mod_loaded && HAD=1
FIRST=1; [ -f $APC ] && FIRST=0
if [ $FIRST = 1 ] && [ $HAD = 1 ] && [ ! -f $MARK ]; then  # (the mark: NovaShield brought it, an earlier run did not get to its end)
  F=$(apache_files | having '^[[:space:]]*SecRuleEngine[[:space:]]+"?(On|DetectionOnly)')
  if [ -n "$F" ] && [ $TAKE = 0 ]; then
    log "this server has its own ModSecurity configuration, NovaShield leaves it alone:" $F
    log "to put it under the central policy, run this playbook with 'Take over an existing ModSecurity'"; exit 10
  fi
  if printf '%s\n' "$F" | having '^[[:space:]]*SecRuleEngine[[:space:]]+"?On' | grep -q .; then
    [ $MODE = On ] || { log "ModSecurity blocks attacks here, the policy would only log them - nothing changed. Set the policy to block first."; exit 10; }
    FIRST=0  # it goes on blocking
  fi
fi
renewed $APC $APC
if [ $RENEW = 1 ] && [ $HAD = 1 ] && apache_files | grep -q '/REQUEST-901-'; then :  # the module and the CRS are loaded: as for nginx
elif [ $DEB = 1 ]; then
  log "installing libapache2-mod-security2 + OWASP Core Rule Set ..."
  pkg_install libapache2-mod-security2 modsecurity-crs >/dev/null || { log "package installation failed"; exit 1; }
else
  log "installing mod_security + CRS ..."
  pkg_install mod_security mod_security_crs >/dev/null || { log "package installation failed"; exit 1; }
fi
mkdir -p $APD; keep $APC $APA $APL
[ $HAD = 1 ] || touch $MARK
mod_loaded || mod_on
FILES=$(apache_files)
log_ready || { log "the folder of the WAF log cannot be created"; exit 1; }
log_limit
""" + conf("apache", "$APC") + r"""allowlist > $APA
cat > $APL <<'NSEOF'
# Managed by NovaShield (playbook waf_modsecurity)
<IfModule security2_module>
""" + "\n".join(_waf_last(False)) + r"""
</IfModule>
NSEOF
for i in 200002 200003 200005 200007; do  # each number may exist once: the distribution's own file has some of them
  [ -z "$(printf '%s\n' "$FILES" | having "id:'?$i([^0-9]|\$)")" ] || without $APC "\"id:$i,"
done
apache_go; READ="forms with files are read up to 130 MB, larger ones are refused as well"
""" + done + rf"""
log "ModSecurity + OWASP CRS active on Apache: mode $(awk '$1 == "SecRuleEngine" {{ print $2; exit }}' $APC), paranoia {pl}, anomaly threshold {threshold}"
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


SCRAPER_PROBE = WEB_PROBE + r"""normal() {  # HTTP status for an ordinary current browser without Referer or cookie (what the rule must never block)
  has curl || { echo skip; return; }
  u=$(probe) || { echo 000; return; }
  curl -sk --noproxy '*' -o /dev/null -m 5 -A "$NS_NORMAL_UA" -w '%{http_code}' "$u" 2>/dev/null || true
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
    """Pre-filled with the rule the server has - a new one replaces it - and from its distributed-scraper alarm, if one is on."""
    from ..botnet import MAX_UAS, rule_uas

    s, rule = info.get("scraper") or {}, info.get("scraper_rule") or {}
    uas = list(dict.fromkeys(rule_uas(rule) + (s.get("user_agents") or [])))[:MAX_UAS]
    if not uas:
        return {}
    return {**{k: rule[k] for k in ("require_no_referer", "server") if k in rule}, "user_agents": "\n".join(uas),
            "cookie": rule.get("cookie") or s.get("cookie") or ""}


def _notes_scraper(info: dict[str, Any], p: dict[str, Any]) -> list[str]:
    from datetime import date

    from ..botnet import rule_uas, spared

    have, listed = rule_uas(info.get("scraper_rule") or {}), rule_uas(p)
    out = []
    if have:
        gone = [ua for ua in have if ua not in listed] if listed else []
        out.append("This server has a scraper rule already. The new one replaces it" + (": these get through again: " + "; ".join(gone) if gone else
                   ", so leave the User-Agents in the list that are still to be turned away."))
    return out + [f"{why}. Those of them who come without a Referer get 403, too." for ua in listed if (why := spared(ua, {}, date.today()))]


def build_scraper(info, p) -> str:
    from datetime import date

    from ..botnet import current, rule_uas

    server = str(p.get("server") or "auto")
    if str(p.get("action") or "install") == "remove":
        return PRELUDE + NGINX_LIB + r"""
B=/var/backups/novashield/scraper-$NS_TOKEN
removed=0
if has nginx && { [ -f /etc/nginx/conf.d/novashield-scraper.conf ] || [ -n "$(ng_files novashield-scraper)" ]; }; then ng_remove novashield-scraper; fi
if has a2disconf && [ -f /etc/apache2/conf-available/zz-novashield-scraper.conf ]; then a2disconf -q zz-novashield-scraper >/dev/null 2>&1; rm -f /etc/apache2/conf-available/zz-novashield-scraper.conf; removed=1; fi
[ -f /etc/httpd/conf.d/zz-novashield-scraper.conf ] && rm -f /etc/httpd/conf.d/zz-novashield-scraper.conf && removed=1
APCTL=$(command -v apache2ctl || command -v apachectl)
if [ -n "$APCTL" ] && [ $removed = 1 ]; then $APCTL configtest && ($APCTL graceful 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd); fi
log "NovaShield scraper block removed"
"""
    uas, no_ref, cookie = scraper_params(p)
    have = rule_uas(info.get("scraper_rule") or {})  # what an earlier version has put into the rule stays there: writing it again hits nobody new
    for ua in uas:  # the check with an ordinary browser below tries only the one version that should be current today
        if ua not in have and (name := current(ua, date.today())):
            raise PlaybookError(f"{name} is a current browser version - the rule would turn away real visitors who come without a Referer")
    what = "User-Agent " + ("+ no Referer " if no_ref else "") + (f"+ no cookie matching '{cookie}' " if cookie else "") + "-> 403"
    # Apache: one expression, evaluated before authorization (the application - and its session table - is never reached)
    cond = "%{HTTP_USER_AGENT} in { " + ", ".join(f"'{ua}'" for ua in uas) + " }"
    if no_ref:
        cond += " && -z %{HTTP_REFERER}"
    if cookie:
        cond += f" && %{{HTTP_COOKIE}} !~ /{cookie}/"
    apache_conf = "\n".join([
        f"# Managed by NovaShield, layout {WEB_RULES}: distributed scraper block ({what}). Lift it: playbook web_scraper_block, action=remove",
        "<IfModule mod_setenvif.c>",
        f'    SetEnvIfExpr "{cond}" ns_scraper',
        "</IfModule>", *_apache_allow("ns_scraper", _allow(info)),
        "# AuthMerging And: only ever ADDS a restriction - existing Require rules of your sites keep applying.",
        '<Location "/">', "    AuthMerging And", "    <RequireAll>", "        Require all granted",
        "        Require not env ns_scraper", "    </RequireAll>", "</Location>"])
    # nginx: maps in the http context, one "if" per server block
    maps = [f"# Managed by NovaShield, layout {WEB_RULES}: distributed scraper block ({what}). Lift it: playbook web_scraper_block, action=remove",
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
    nginx = PRELUDE + normal_env + SCRAPER_PROBE + NGINX_LIB + rf"""
has nginx || {{ log "nginx is not installed on this host"; exit 10; }}
B=/var/backups/novashield/scraper-$NS_TOKEN
CONF=/etc/nginx/conf.d/novashield-scraper.conf
SNIP=/etc/nginx/snippets/novashield-scraper.conf
still_there $CONF
ng_begin $CONF $SNIP
UP=$(probe || true)
NB=$(normal)
cat > $CONF <<'NSEOF'
{chr(10).join(maps)}
NSEOF
cat > $SNIP <<'NSEOF'
# Managed by NovaShield (server context): distributed scraper block
if ($ns_scraper) {{ return 403; }}
NSEOF
ng_realip $CONF
n=0
ng_sites > $B/sites
while IFS= read -r t; do
  grep -q 'novashield-scraper' "$t" && continue
  ng_add "$t" add $SNIP; grep -q "$SNIP" "$t" && n=$((n+1))
done < $B/sites
ng_apply
if [ -n "$UP" ] && ! probe >/dev/null; then
  log "nginx no longer answers after the change - restoring the previous state"
  ng_restore; nginx -t && ng_reload; exit 1
fi
NA=$(normal)
if normal_broken "$NB" "$NA"; then
  log "an ordinary browser got HTTP $NA after the change (before: $NB) - restoring the previous state"
  ng_restore; nginx -t && ng_reload; exit 1
fi
[ "$NA" = skip ] || log "ordinary browser check: HTTP $NB before, $NA after"
echo "{WEB_RULES_DONE}"
log "scraper block $NG on nginx ({what}); added to $n config file(s)"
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
still_there $(echo $CONF | sed s/-available/-enabled/)
B=/var/backups/novashield/scraper-$NS_TOKEN; mkdir -p $B; rm -f $B/conf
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
echo "{WEB_RULES_DONE}"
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


# --------------------------------------------------------------------------- visitor check (novashield/visitorcheck.py)

def _build_visitor_check(info: dict[str, Any], p: dict[str, Any]) -> str:
    from .. import visitorcheck

    return visitorcheck.build(info, p)


def _notes_visitor_check(info: dict[str, Any], p: dict[str, Any]) -> list[str]:
    from .. import visitorcheck

    return visitorcheck.notes(info, p)


# --------------------------------------------------------------------------- traps (novashield/traps.py)

TRAP_CHECK = r"""
# What the websites of this server answer on the paths of the traps. Without curl nothing is checked.
W=$B/check; rm -rf "$W"; mkdir -p "$W"
has curl || log "curl is missing - not checked whether the sites answer"
MYIP=$(hostname -I 2>/dev/null | awk '{print $1}')
NAMES=$(sites | tr ' ' '\n' | grep -E '^[A-Za-z0-9.-]+\.[A-Za-z0-9-]+$' | sort -u | head -n 100)
[ -n "$NAMES" ] || NAMES=localhost
fetch() {  # scheme name address path, more options of curl
  _u=$1://$2$4; if [ "$1" = https ]; then _r=$2:443:$3; else _r=$2:80:$3; fi
  shift 4; curl -sk --noproxy '*' -A ns-trap-check --resolve "$_r" "$@" "$_u" 2>/dev/null
}
ask() {  # the same: prints the HTTP status, the first 64 KB of the answer are in $W/body
  for _i in 1 2 3; do
    : > "$W/head"; fetch "$@" -m "$LIMIT" -D "$W/head" | head -c 65536 > "$W/body"
    _c=$(awk '/^HTTP\// { c = $2 } END { print c + 0 }' "$W/head")
    [ "$_c" = 429 ] || break
    sleep 1
  done
  echo "$_c"
}
kind() {  # of $W/body: "trap", "fake" (one of another or an earlier NovaShield), "secret" (it looks like a real one) or "other"
  if grep -qE -- "$MARK|href=.$CRAWL/" "$W/body"; then echo trap
  elif grep -qE -- "$FAKE1" "$W/body" && grep -qE -- "$FAKE2" "$W/body"; then echo fake
  elif head -c 1024 "$W/body" | grep -qiE '<html|<!doctype html'; then echo other
  elif grep -qE '^[A-Z][A-Z0-9_]+=|CREATE TABLE|DB_PASSWORD|aws_secret_access_key|url *= *[a-z]+://[^/ ]+:[^/ ]+@' "$W/body"; then echo secret
  else echo other; fi
}
look() {  # $1: the list to write, "name scheme address path status kind"
  : > "$W/$1"; has curl || return 0
  LIMIT=5; _end=$(($(date +%s) + 90))
  for n in $NAMES; do
    for s in https http; do for ip in 127.0.0.1 $MYIP; do
      [ "$(date +%s)" -lt $_end ] || { log "no time left to check $n"; continue 3; }
      [ -n "$(fetch $s "$n" "$ip" / -m 3 -o /dev/null -w '%{time_connect}' | tr -d '0.,')" ] || continue
      for p in $PATHS; do
        t=$(date +%s); c=$(ask $s "$n" "$ip" "$p"); k=$(kind)
        # not all of it came: a slow fake (of another server behind this one) names itself only further down
        [ $k = secret ] && [ $(($(date +%s) - t)) -ge 5 ] && { c=$(LIMIT=15; ask $s "$n" "$ip" "$p"); k=$(kind); }
        echo "$n $s $ip $p $c $k" >> "$W/$1"
      done
    done; done
  done
}
secret() { awk '$5 ~ /^2/ && $6 == "secret" { print $1 $4 }' "$W/$1" 2>/dev/null | sort -u; }
opened() {  # the paths that were refused, missing or covered by a fake before the change and now answer with something else
  awk 'FNR == 1 { f++ } f == 1 { was[$1 $2 $3 $4] = $5; fake[$1 $2 $3 $4] = $6 ~ /^(trap|fake)$/; next } { b = was[$1 $2 $3 $4] }
    $5 ~ /^2/ && ($6 == "secret" || $6 == "other") && (fake[$1 $2 $3 $4] || b >= 300 && b < 500 && b != 429) { print $1 $4 }' "$W/before" "$W/after" | sort -u
}
off() { [ -f "$CONF" ] || echo "NS_TRAPS off=1"; exit 1; }
"""

TRAP_RESULT = r"""
look after
O=$(opened)
if [ -n "$O" ]; then
  for x in $O; do log "WARNING: $x answered after the change, and not with the fake file - all changes are taken back"; done
  restore; off
fi
SITES=0; SERVED=0; REAL=0; OPEN=0
for n in $NAMES; do
  SITES=$((SITES+1))
  if grep -q "^$n [a-z]* [^ ]* /[.]env [0-9]* trap\$" "$W/after"; then SERVED=$((SERVED+1)); else log "note: $n does not answer /.env with the trap (another rule, a redirect or a proxy comes first)"; fi
done
secret after > "$W/still"
for x in $({ secret old; secret before; } | sort -u); do
  REAL=$((REAL+1))
  if grep -qxF "$x" "$W/still"; then OPEN=$((OPEN+1)); log "WARNING: $x is a REAL file anybody can download - change what is in it and move it away"
  else log "WARNING: $x was a REAL file anybody could download until now - change what is in it and move it away"; fi
done
rm -rf "$W"
log "traps answer on $SERVED of $SITES site(s)"
echo "NS_TRAPS sites=$SITES served=$SERVED real=$REAL open=$OPEN"
"""


def _traps(info: dict[str, Any]) -> dict[str, Any]:
    t = info.get("traps")
    if not t:
        raise PlaybookError("switch the traps on under Active Shield - Traps (they need the bait of the server)")
    return t


def build_traps_web(info, p) -> str:
    if str(p.get("action") or "install") == "remove":
        return PRELUDE + NGINX_LIB + r"""
B=/var/backups/novashield/traps-$NS_TOKEN
if has nginx && { [ -f /etc/nginx/conf.d/novashield-traps.conf ] || [ -n "$(ng_files novashield-traps)" ]; }; then ng_remove novashield-traps; fi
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
    # what tells the answers apart: the fakes of this server now, and those of any NovaShield
    marks = "".join(f"{k}={q(v)}\n" for k, v in {
        "MARK": t.get("mark") or "_" + t["tag"], "CRAWL": next(f["path"] for f in t["files"] if f["type"] == "html"), "PATHS": " ".join(f["path"] for f in t["files"]),
        "FAKE1": traps.FAKE_NAME, "FAKE2": traps.FAKE_LOGIN, "NS_NORMAL_UA": normal_ua()}.items())
    nginx = PRELUDE + marks + SCRAPER_PROBE + NGINX_LIB + r"""
has nginx || { log "nginx is not installed on this host"; exit 10; }
B=/var/backups/novashield/traps-$NS_TOKEN
CONF=/etc/nginx/conf.d/novashield-traps.conf
SNIP=/etc/nginx/snippets/novashield-traps.conf
still_there $CONF
ng_begin $CONF $SNIP
sites() { nginx -T 2>/dev/null | sed 's/#.*//' | tr '\n' ' ' | tr '{};' '\n\n\n' | sed -n 's/^[[:space:]]*server_name[[:space:]]\{1,\}//p'; }
restore() { ng_restore; nginx -t && ng_reload; }
""" + TRAP_CHECK + rf"""
if grep -qs 'limit_rate 40;' $SNIP; then ng_put $SNIP sed 's/ limit_rate 40;//' $SNIP; nginx -t && ng_reload; fi  # an earlier version was slow for this check as well
look before
UP=$(probe || true); NB=$(normal)
echo {q(traps.b64(http))} | base64 -d > $CONF && chmod 600 $CONF
echo {q(traps.b64(server))} | base64 -d > $SNIP && chmod 600 $SNIP
n=0
ng_sites > $B/sites
while IFS= read -r t; do  # in front of everything else in the server block: the web protection would close the connection before the trap answers
  ng_add "$t" top $SNIP; grep -q "$SNIP" "$t" && n=$((n+1))
done < $B/sites
[ $n -gt 0 ] || {{ log "no site with a server_name found - nothing to protect"; ng_restore; exit 10; }}
ng_apply
if [ -n "$UP" ] && ! probe >/dev/null; then log "nginx no longer answers after the change - restoring the previous state"; restore; off; fi
NA=$(normal)
if normal_broken "$NB" "$NA"; then log "an ordinary browser got HTTP $NA after the change (before: $NB) - restoring the previous state"; restore; off; fi
log "website traps $NG on nginx, added to $n config file(s)"
[ "$NG" = active ] || {{ log "not checked whether the sites answer"; echo "NS_TRAPS sites=0 served=0 real=0 open=0"; exit 0; }}
""" + TRAP_RESULT
    conf, files = traps.apache_conf(t, traps.WEB_DIR)
    write = "\n".join(f"echo {q(traps.b64(body))} | base64 -d > $NEW/{name}" for name, body in files.items())
    apache = PRELUDE + marks + SCRAPER_PROBE + rf"""
APCTL=$(command -v apache2ctl || command -v apachectl)
[ -n "$APCTL" ] || {{ log "Apache is not installed on this host"; exit 10; }}
if [ -d /etc/apache2/conf-available ]; then
  CONF=/etc/apache2/conf-available/zz-novashield-traps.conf; DEB=1
  a2enmod -q alias include authz_core >/dev/null 2>&1
  {"a2enmod -q ratelimit >/dev/null 2>&1" if t.get("slow") else ":"}
else
  CONF=/etc/httpd/conf.d/zz-novashield-traps.conf; DEB=0
fi
still_there $(echo $CONF | sed s/-available/-enabled/)
B=/var/backups/novashield/traps-$NS_TOKEN; mkdir -p $B; rm -rf $B/conf $B/web  # (a script that is run by hand always has the same token)
WEB={traps.WEB_DIR}
sites() {{ $APCTL -S 2>/dev/null | grep -oE '(namevhost|alias|[0-9*\]]:?[0-9]*) +[A-Za-z0-9.-]+\.[A-Za-z0-9-]+' | awk '{{print $NF}}'; }}
restore() {{
  if [ -f $B/conf ]; then cp -a $B/conf "$CONF"; else rm -f "$CONF"; [ $DEB = 1 ] && a2disconf -q zz-novashield-traps >/dev/null 2>&1; fi
  rm -rf $WEB; [ -d $B/web ] && cp -a $B/web $WEB
  $APCTL configtest && reload
}}
reload() {{ $APCTL graceful 2>/dev/null || systemctl reload apache2 2>/dev/null || systemctl reload httpd; sleep 2; }}
""" + TRAP_CHECK + rf"""
if [ -f "$CONF" ] && ! grep -q '{traps.LAYOUT_TEXT}[.]' "$CONF"; then
  # written by an earlier version: it is not brought back, and what the sites answer without it is what counts below
  if grep -q 'SetEnv rate-limit' "$CONF"; then sed '/SetEnv rate-/d' "$CONF" > "$B/fast" && cat "$B/fast" > "$CONF"; reload; fi
  look old
  restore
else
  [ -f "$CONF" ] && cp -a "$CONF" $B/conf; [ -d $WEB ] && cp -a $WEB $B/web
fi
look before
UP=$(probe || true); NB=$(normal)
NEW=$WEB.new; rm -rf $NEW; mkdir -p $NEW
{write}
if ! $APCTL -M 2>/dev/null | grep -q include_module; then  # without mod_include the second of the request is unknown
  for f in $NEW/*; do sed -e 's/<!--#echo var="ns_ts" -->/'"$(date +%s | tail -c 6)"'/g' -e 's/<!--#[^>]*-->//g' "$f" > "$f.ns" && mv "$f.ns" "$f"; done
  log "mod_include is not loaded: the fake login is the same for every visitor"
fi
chmod 755 $NEW; chmod 644 $NEW/*; rm -rf $WEB; mv $NEW $WEB
has chcon && chcon -R -t httpd_sys_content_t $WEB 2>/dev/null
echo {q(traps.b64(conf))} | base64 -d > "$CONF" && chmod 600 "$CONF"
[ $DEB = 1 ] && a2enconf -q zz-novashield-traps >/dev/null
if ! $APCTL configtest; then log "apache configtest failed - restoring the previous state"; restore; off; fi
reload
if [ -n "$UP" ] && ! probe >/dev/null; then log "Apache no longer answers after the change - restoring the previous state"; restore; off; fi
NA=$(normal)
if normal_broken "$NB" "$NA"; then log "an ordinary browser got HTTP $NA after the change (before: $NB) - restoring the previous state"; restore; off; fi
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
    return PRELUDE + 'still_there "${NS_TRAPS_DIR:-/var/lib/novashield-traps}/files.list"\n' + TRAP_FILES_REMOVE + rf"""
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
  (set -C; : > "$1") || {{ SKIP=$((SKIP+1)); return; }}  # only a file that is new
  printf '%s' "$5" | base64 -d > "$1" || {{ rm -f "$1"; SKIP=$((SKIP+1)); return; }}
  chmod "$2" "$1"; touch -m -d "${{AGE:-97}} days ago" "$1" 2>/dev/null
  printf '%s  %s\n' "$(sha256sum < "$1" | cut -d' ' -f1)" "$1" >> $D/files.list
  N=$((N+1)); log "placed: $1"
  [ "$3" = 1 ] || return 0
  c="$dir/$DULL"  # a dull neighbour: a backup reads both, somebody who looks for secrets only the fake one
  [ ! -L "$c" ] || c=$c-old
  if [ ! -e "$c" ] && [ ! -L "$c" ]; then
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
WAS=$(sum_of $DROP)
if grep -q ' novashield-honeypot-sensor$' $B/keys; then grep -v ' novashield-honeypot-sensor$' $B/keys | keys_write; fi
rm -f $DROP
close_ports
rmdir $ST 2>/dev/null
if $SSHD -t; then reload_sshd; else log "sshd -t fails - check the sshd configuration"; exit 1; fi
changed_file $DROP "$WAS"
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
mkdir -p /etc/ssh/sshd_config.d $ST; WAS=$(sum_of $DROP)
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
changed_file $DROP "$WAS"
log "honeypot sensor ready: sshd lets NovaShield listen on $PORTS"
echo "NS_SENSOR ports=$(echo $PORTS | tr ' ' ',')"
"""


# --------------------------------------------------------------------------- incident response


# A person who runs the script over SSH is not cut off by it: the address of the session, as sshd told it to the process it started (sudo
# takes it out of the environment). In screen or tmux sshd is none of the parents: the address there may be one of yesterday.
_PERSON = r"""
if [ "${NS_MANUAL:-0}" = 1 ]; then
  NS_SSH_CLIENT=""; _p=$$; _a=""
  while [ "${_p:-0}" -gt 1 ]; do
    case $(cat "/proc/$_p/comm" 2>/dev/null) in sshd*|dropbear*)
      _e=${_a#* }  # (what somebody put into the environment has no such connection)
      ! has ss || ss -tn state established | tr -d '[]' | awk -v p="${_a%% *}:${_e%% *}" '{ sub(/^::ffff:/, "", $NF); if ($NF == p) f = 1 } END { exit !f }' || _a=""
      NS_SSH_CLIENT=$_a; break ;;
    esac
    _e=$(cat "/proc/$_p/environ" 2>/dev/null | tr '\0' '\n' | sed -n 's/^SSH_CONNECTION=//p'); _a=${_e:-$_a}
    _p=$(sed -n 's/^PPid:[[:space:]]*//p' "/proc/$_p/status" 2>/dev/null)
  done
fi
"""


def _notes_isolate(info: dict[str, Any], p: dict[str, Any]) -> list[str]:
    return [] if str(p.get("also_allow") or "").strip() else [
        "Your own connections to this server are cut as well. To go on working there, enter your address under 'Also allow'. (Run by hand over SSH, the script "
        "leaves the address it was started from connected; in screen or tmux it does not know that address and changes nothing without 'Also allow'. Nothing "
        "takes the isolation back by itself then, only the command it names or a reboot.)"]


def build_isolate(info, p) -> str:
    ns_ip = info.get("ns_ip") or ""
    if not ns_ip:
        raise PlaybookError("NovaShield's own address on this host is unknown - run a scan first")
    extra = _cidrs(p.get("also_allow"), 16, 48)  # a broad network here would quietly defeat the isolation
    later = "" if info.get("ns_stays") else (" NovaShield's address is not known to be a fixed one: once it changes, only a reboot or the console "
                                             "releases this server - a fixed address of yours under 'Also allow' prevents that.")
    return PRELUDE + _PERSON + _ns_nets(info) + rf"""
EXTRA={q(" ".join(extra))}
has nft || {{ log "nftables (nft) is required for isolation"; exit 10; }}
if [ "${{NS_MANUAL:-0}}" = 1 ] && [ -z "$a$EXTRA" ]; then
  case $(awk '{{ sub(/.*[)] /, ""); print int($5 / 256) % 4096 }}' /proc/$$/stat 2>/dev/null) in ""|0|13[6-9]|14[0-3])  # no terminal, or one over the network
    log "the address you are connected from is unknown (in screen or tmux it always is), and this would cut you off - nothing was changed. Enter it under 'Also allow', or run this on the console"; exit 1 ;;
  esac
fi
wait_for_rollback
only() {{ for n in $NS_NETS $EXTRA; do case $n in *:*) echo "    ip6 $1 $n accept" ;; *) echo "    ip $1 $n accept" ;; esac; done; }}
B=/var/backups/novashield/isolate-$NS_TOKEN.nft  # the isolation this server is in already, if any
nft list table inet novashield_isolate > $B 2>/dev/null || rm -f $B
cat > /run/novashield-isolate.nft <<NSEOF
table inet novashield_isolate
delete table inet novashield_isolate
table inet novashield_isolate {{
  chain input {{
    type filter hook input priority -250; policy drop;
    iif "lo" accept
$(only saddr)
    # what these connections need: the neighbours of an IPv6 network, too large packets, the server's own address (DHCP)
    icmpv6 type {{ nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} ip6 hoplimit 255 accept
    icmpv6 type packet-too-big accept
    icmp type destination-unreachable icmp code 4 accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept
  }}
  chain output {{
    type filter hook output priority -250; policy drop;
    oif "lo" accept
$(only daddr)
    icmpv6 type {{ nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} ip6 hoplimit 255 accept
    icmpv6 type {{ 131, 132, 143 }} ip6 hoplimit 1 accept
    udp sport 68 udp dport 67 accept
    udp sport 546 udp dport 547 accept
  }}
  chain forward {{
    type filter hook forward priority -250; policy drop;
  }}
}}
NSEOF
nft -c -f /run/novashield-isolate.nft || exit 1
WHO="NovaShield ({ns_ip})${{EXTRA:+, $EXTRA}}"
# (a person who runs this has no NovaShield that could confirm it: it stays until it is taken back)
if [ "${{NS_MANUAL:-0}}" = 1 ]; then
  WHO="$WHO${{a:+, $a}}"
  log "in 10 seconds only $WHO can talk to this server. Every other connection is cut - Ctrl+C stops this."
  log "Nothing takes it back by itself. To undo it, as root:   nft delete table inet novashield_isolate   (a reboot does it as well)"
  sleep 10
else
  arm_rollback 240 <<RB
nft delete table inet novashield_isolate
[ ! -f $B ] || nft -f $B
RB
fi
nft -f /run/novashield-isolate.nft || {{ log "the isolation could not be loaded"; exit 1; }}
log "HOST ISOLATED: only $WHO can talk to it. Containers are cut off too. Run 'Release isolation' to undo (a reboot also releases it, as root: nft delete table inet novashield_isolate).{later}"
"""


def build_release(info, p) -> str:
    return PRELUDE + r"""
for f in /run/novashield-rollback-*.sh; do grep -qs novashield_isolate "$f" && rm -f "$f"; done  # nothing brings it back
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
             "Bans IPs after repeated failed SSH logins (escalating ban time). NovaShield's present address is never banned.",
             "low", "protection", build_fail2ban, auto_safe=True,
             params=[Param("maxretry", "Failed attempts before ban", "int", 5),
                     Param("ignore_ips", "Never ban these IPs/CIDRs", "str", "")], fixes=["IPS-001"]),
    Playbook("firewall_policy", "Apply firewall policy",
             "Default-deny inbound firewall (ufw or firewalld). SSH stays reachable as it is today or only from the networks you enter, and "
             "NovaShield is always allowed. The complete earlier state comes back automatically if NovaShield cannot reconnect. "
             "Existing rules, a deny for outgoing connections and forwarding are kept; a server with firewall rules of its own "
             "(iptables, nftables) is left alone. Note: ports published by Docker bypass this firewall.",
             "high", "network", build_firewall, defaults=_defaults_firewall, notes=_notes_firewall, confirm_reconnect=True,
             params=[Param("allow_tcp", "Open these TCP ports (comma separated)", "str", "80,443",
                           help="Without a firewall: pre-filled with what this server offers today, except databases, file shares and admin services."),
                     Param("allow_udp", "Open these UDP ports", "str", "",
                           help="Pre-filled in the same way (DNS, VPN, game servers ...), except services for the local network only."),
                     Param("ssh_sources", "Restrict SSH to these IPs/CIDRs", "str", "",
                           help="Replaces every other rule for SSH. Empty = as it is today (without a firewall: everybody, rate limited); "
                                "'anywhere' = everybody, rate limited. NovaShield's own address is added. While that one is not known to be fixed, the "
                                "networks have to contain it: otherwise NovaShield would be locked out after its next change."),
                     Param("reset_existing", "Remove the existing ufw rules for incoming connections first", "bool", False)],
             fixes=["NET-001", "NET-002", "NET-003", "EXP-001"]),
    Playbook("ssh_hardening", "Harden SSH server",
             "MaxAuthTries 3, short LoginGraceTime, no X11, modern/post-quantum crypto (only algorithms this OpenSSH supports). "
             "Keys-only login and another root login when you choose them. Validated with 'sshd -t' and auto-rolled back if NovaShield cannot reconnect.",
             "high", "ssh", build_ssh_hardening, defaults=_defaults_ssh, notes=_notes_ssh, confirm_reconnect=True,
             params=[Param("disable_password_auth", "Disable password authentication", "bool", False,
                           help="Ticked where passwords are off already. Tick it when everybody who signs in or uploads files has a key and has tried it."),
                     Param("root_login", "Root login", "choice", "keep", ["keep", "prohibit-password", "no", "server"],
                           "keep = as it is today; prohibit-password = only with a key; no = never, not even with a key; server = take back what this playbook "
                           "set, the server's own configuration counts again"),
                     Param("strong_crypto", "Modern algorithms only", "bool", True),
                     Param("max_auth_tries", "MaxAuthTries", "int", 3),
                     Param("disable_x11", "Disable X11 forwarding", "bool", True)],
             fixes=["SSH-001", "SSH-002", "SSH-003", "SSH-004", "SSH-005", "SSH-006", "SSH-007"]),
    Playbook("sysctl_hardening", "Kernel & network hardening (sysctl)",
             "SYN-flood (DDoS) protection, anti-spoofing, no ICMP redirects/source routing, ASLR, kernel pointer/dmesg "
             "restrictions, link protections, a connection tracking table that fits the memory (a full one turns visitors away). "
             "Changes only what is weaker than the profile; stricter values, IP forwarding and other files stay. "
             "Persisted in /etc/sysctl.d/90-novashield.conf, the earlier values are kept for action=remove.",
             "low", "hardening", build_sysctl, confirm_reconnect=True, auto_safe=True,
             params=[Param("action", "Action", "choice", "install", ["install", "remove"])], fixes=["KRN-001", "KRN-002", "KRN-003", "KRN-006"]),
    Playbook("auditd", "Enable audit logging", "Installs auditd with a baseline watching identity, sudo, SSH and persistence files.",
             "low", "logging", build_auditd, auto_safe=True, fixes=["LOG-002"]),
    Playbook("time_sync", "Enable time synchronization", "Enables systemd-timesyncd or chrony.",
             "low", "logging", build_time_sync, auto_safe=True, fixes=["LOG-001"]),
    Playbook("docker_hardening", "Harden Docker daemon",
             "Container log rotation (prevents full disks), live-restore (containers survive daemon restarts; not on a Docker Swarm), "
             "optional no-new-privileges. Everything else in daemon.json stays. Validated with 'dockerd --validate'.",
             "medium", "containers", build_docker_hardening,
             params=[Param("log_max_size", "Max log size per file", "str", "20m"),
                     Param("log_max_file", "Log files to keep", "int", 5),
                     Param("live_restore", "Enable live-restore", "bool", True),
                     Param("no_new_privileges", "Default no-new-privileges (may break images using setuid)", "bool", False),
                     Param("restart_daemon", "Restart dockerd now", "bool", False)],
             fixes=["CTR-011", "CTR-012"]),
    Playbook("nginx_protection", "Web protection for nginx (WAF-lite)",
             "Blocks vulnerability scanners, AI crawlers, exploit paths (/.env, /.git, backups ...) and SQLi/XSS/traversal/"
             "Log4Shell/command-injection patterns; per-IP rate and connection limits (L7 DDoS); security headers next to those the "
             "site sets itself; hides version. Validated with 'nginx -t' and restored automatically on error. Behind a reverse proxy or "
             "CDN nginx has to be told the visitors' addresses (set_real_ip_from, real_ip_header): until then the allowlist does not "
             "apply to requests the proxy hands on (X-Forwarded-For), and all visitors behind it share one limit per IP - except in own "
             "networks and at Cloudflare, which have none. The job output names addresses in the access log that look like a proxy.",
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
             "to blocking. Blocked requests feed the fleet-wide shield. Validated before reload, restored on error. Behind a reverse "
             "proxy or CDN the allowlist applies only when the web server is told the visitors' addresses (real_ip, mod_remoteip).",
             "medium", "exposure", build_waf,
             params=[Param("action", "Action", "choice", "install", ["install", "renew", "allowlist", "remove"],
                           "renew = the base rules of this NovaShield version where the WAF only detects; one that blocks keeps its rules (on Apache only the "
                           "limits that cut large requests change, and hits no longer fill Apache's error log); "
                           "allowlist = write only the Active Shield allowlist again, everything else stays as it is"),
                     Param("use_policy", "Use the central WAF policy (Active Shield → WAF policy)", "bool", True,
                           help="One policy for every server, including rule exclusions. Turn off to use the values below for this server only."),
                     Param("mode", "Mode", "choice", "detect", ["detect", "block"], "detect = log only; block = return 403, also for PUT, PATCH, DELETE, WebDAV, git and uploads of container images: "
                           "exclude the rules the hits show for them first (Active Shield → WAF policy)"),
                     Param("paranoia", "Paranoia level (1-4)", "int", 1, help="1 = few false positives; 2+ catches more but needs tuning"),
                     Param("threshold", "Inbound anomaly score threshold", "int", 5, help="5 = CRS default; raise if legitimate requests get blocked"),
                     Param("exclusions", "Application rule exclusions", "str", "",
                           help="comma separated: " + ", ".join(WAF_EXCLUSIONS)),
                     Param("server", "Web server", "choice", "auto", ["auto", "nginx", "apache"]),
                     Param("take_over", "Take over an existing ModSecurity (Apache)", "bool", False,
                           help="A ModSecurity you configured yourself is left alone. With this it follows the policy above: NovaShield's "
                                "settings are read after yours. Your files stay, and count again after 'remove'.")],
             timeout=900),
    Playbook("apache_protection", "Web protection for Apache (WAF-lite)",
             "Blocks vulnerability scanners, AI crawlers, exploit paths and injection patterns for all sites, adds "
             "security headers, slowloris timeouts, hides the version and disables TRACE. Rules are AND-merged so they only "
             "add restrictions. Validated with 'apachectl configtest' and restored automatically on error. Combine with "
             "Port Guard for per-IP rate limits. Behind a reverse proxy or CDN the allowlist applies only when Apache is told the "
             "visitors' addresses (mod_remoteip).",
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
             "before a graceful reload, restored automatically on error or if the web server stops answering. A server has one such rule: "
             "a new one replaces it, so the form starts with what is in place. The Active Shield proposes this with the values it saw when it "
             "detects such a scraper, for outdated browser versions only: anything else is sent by real visitors as well. Behind a reverse proxy or CDN the allowlist "
             "applies only when the web server is told the visitors' addresses (real_ip, mod_remoteip).",
             "medium", "exposure", build_scraper, defaults=_defaults_scraper, notes=_notes_scraper,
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
    Playbook("visitor_check", "Visitor check (keeps scrapers out)",
             "Puts a check in front of the websites you name, against scrapers that come from thousands of addresses and take a site down although "
             "every request is refused. An unknown visitor's browser solves a small task by itself, once, in about a second; the address then goes "
             "straight to the web server. A scraper never reaches the web server and takes up no room in the connection tracking table. Search engines "
             "(Google, Bing, Apple, DuckDuckGo) and the allowlist are not checked, other websites of the server work as before. If the check "
             "ever stops, visitors go straight to the web server. Tested from the outside when it is set up, restored on error. "
             "Visitors need JavaScript; previews of links in chat programs and unknown bots stay outside. For Apache or nginx on the server itself (not in a container).",
             "medium", "exposure", _build_visitor_check, notes=_notes_visitor_check,
             params=[Param("action", "Action", "choice", "install", ["install", "remove"]),
                     Param("sites", "Websites to check", "str", "", help="Host names, comma separated, for example forum.example.org. Sites that programs use "
                           "(downloads, interfaces) stay out of the list."),
                     Param("open_paths", "Paths without the check", "str", "", help="Comma separated, for example /api/ or /feed.php. /robots.txt and "
                           "/.well-known/ are always open."),
                     Param("trust_hours", "Hours until an address is checked again", "int", 24, help="The browser then gets in by its cookie, without a new task.")],
             timeout=600),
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
             "high", "incident", build_isolate, notes=_notes_isolate, confirm_reconnect=True, verify_waits=(3, 60, 15),  # until addresses of neighbours were looked up again
             params=[Param("also_allow", "Also allow (IPs/CIDRs, e.g. your admin IP)", "str", "",
                           help="NovaShield's address changes from time to time? Then add a fixed one: without it only a reboot or the console "
                                "releases the server after the next change.")], timeout=600),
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


def render(pb: Playbook, info: dict[str, Any], params: dict[str, Any], token: str, manual: bool = False, renew: bool = False) -> str:
    """The script of a job. manual: for a person who runs it on the server - it then says how to keep the change. renew: NovaShield replaces
    what an earlier version wrote."""
    if not re.match(r"^[A-Za-z0-9]+$", token):
        raise PlaybookError("bad token")
    return f"NS_TOKEN={token}\n" + ("NS_MANUAL=1\n" if manual else "") + ("export NS_RENEW=1\n" if renew else "") + pb.build(info, pb.merged(info, params))
