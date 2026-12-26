# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The NovaShield gate: restricted, server-controlled access instead of root over SSH.

On a gated server NovaShield's SSH key can start exactly one program, the gate (authorized_keys
``restrict,command="/usr/local/lib/novashield/gate"``, optionally ``from=`` NovaShield's address), and
sudo allows nothing else. The gate runs only code installed on the server (collector, log stream,
firewall renderer), takes data instead of code for the firewall, and enforces an access tier that is
set on the server - NovaShield can lower its own access but never raise it:

* ``monitor`` - security audit, health metrics, log stream (read-only)
* ``protect`` - plus the Active Shield (blocklist data, validated and rendered on the server)
* ``manage``  - plus playbooks (scripts as root, each logged with its SHA-256 on the server)

Servers set up before the gate existed ("legacy") still work: NovaShield then has full sudo and
offers to switch them to the gate.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import shlex
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import portguard

HERE = Path(__file__).parent / "scanner"
LIB = "/usr/local/lib/novashield"
GATE_CMD = "novashield-gate"
TIERS = ("monitor", "protect", "manage")
TIER_RANK = {"monitor": 1, "protect": 2, "manage": 3}
TIER_TEXT = {
    "monitor": "Read-only: security audit, health metrics and the log stream. NovaShield cannot change anything.",
    "protect": "Monitor + Active Shield. NovaShield sends blocklist data; the firewall rules are rendered, validated and "
               "loaded on the server with an automatic rollback. No scripts, no shell.",
    "manage": "Protect + playbooks (updates, hardening, WAF, reboot ...). Scripts run as root - each one is logged with "
              "its SHA-256 in the server's syslog.",
}
# what each NovaShield feature needs
CAPABILITY = {"collect": "monitor", "watch": "monitor", "uptime": "monitor", "shield": "protect", "block": "protect",
              "cleanup": "protect", "run": "manage"}  # (cleanup: gates since 0.6.3 allow it at every tier, see allows)
NO_SYSTEMD = "without systemd start the agent again as root: /usr/local/lib/novashield/gate agent"
ACCOUNTS = ("novashield", "novashield-gate")  # NovaShield's own account on a server that it reaches as root or with somebody's account
FROM_RE = re.compile(r"^[0-9A-Za-z.:/*?!,-]{1,400}$")
TOKEN_RE = re.compile(r"token=([a-z0-9]{6,40})")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
KEY_RE = re.compile(r"^(ssh-(ed25519|mldsa44-ed25519|rsa|dss)|ecdsa-sha2-nistp\d+|sk-[a-z0-9@.-]+) [A-Za-z0-9+/=]+( [^'\"\\\n]*)?$")
MIN_PREFIX = {4: 8, 6: 16}  # the gate refuses to block anything broader
DEFAULT_COVER = (3, 14)  # all blocked networks together: at most a /3 of IPv4, a /14 of IPv6 (gate.conf COVER4/COVER6)
SOURCES = ("gate", "collect.sh", "watch.sh", "agent.sh")
URL_RE = re.compile(r"^https?://[A-Za-z0-9.:\[\]-]+(:\d+)?(/[A-Za-z0-9._~/-]*)?$")
AGENT_URL_RE = re.compile(r"^https://[A-Za-z0-9.:\[\]-]+(:\d+)?(/[A-Za-z0-9._~/-]*)?$")  # agents talk TLS only
AGENT_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
PIN_RE = re.compile(r"^sha256//[A-Za-z0-9+/]{43}=$")
EOF_MARK = "NOVASHIELD_FILE_EOF"


# Key files (sh): a key is a whole word of its line, and a new file takes the place of the old one only when it is complete -
# on a full disk the old one stays. Owner and mode are kept; the group may become the account's own when it cannot set the old one.
# like OLD NEW: NEW gets owner and mode of OLD. PUT_FILE runs as "sh -c": stdin becomes FILE when it has SIZE bytes.
LIKE = r"""like() { m=$(stat -c "%u:%g %a" "$1") && { chown "${m% *}" "$2" 2>/dev/null || [ "$(stat -c %u "$2")" = "${m%%:*}" ]; } && chmod "${m#* }" "$2" 2>/dev/null; }
"""
PUT_FILE = LIKE + r"""umask 077; n=$(mktemp "${1%/*}/.novashield.XXXXXX") || exit 1
cat > "$n"; [ "$(wc -c < "$n")" -eq "$2" ] && { [ ! -f "$1" ] || like "$1" "$n"; } && mv -f "$n" "$1" || { rm -f "$n"; exit 1; }"""
KEY_FILES = LIKE + r"""keys_without() { awk -v b="$2" '{ for (i = 1; i <= NF; i++) if ($i == b) next; print }' "$1"; }
drop_key() {  # FILE KEY - status 0 when the key was in the file and is gone
  [ -f "$1" ] && awk -v b="$2" '{ for (i = 1; i <= NF; i++) if ($i == b) hit = 1 } END { exit !hit }' "$1" || return 1
  n=$(mktemp "${1%/*}/.novashield.XXXXXX") || { echo "could not write next to $1 - NovaShield's key is still in it"; return 1; }
  keys_without "$1" "$2" > "$n" || :
  if [ "$(keys_without "$1" "$2" | wc -c)" -ne "$(wc -c < "$n")" ]; then
    rm -f "$n"; echo "could not write the new $1 (is the disk full?) - NovaShield's key is still in it"; return 1
  fi
  if [ ! -L "$1" ] && like "$1" "$n"; then mv -f "$n" "$1"
  elif cat "$n" > "$1" && [ "$(wc -c < "$1")" -eq "$(wc -c < "$n")" ]; then rm -f "$n"  # a link (Proxmox VE): written through it
  else echo "could not write $1 - a complete copy of the new file: $n"; return 1; fi
}
"""


# What the installer changes for the account $U is noted in /etc/novashield/backup.* first, and undo puts exactly that back: the
# installer runs it itself when it does not get to its end ("done" is noted there), rollback_script when NovaShield cannot log in with
# the new access.
UNDO = r"""field() { awk -F: -v u="$U" -v n="$2" '$1 == u { print $n }' "$1"; }
state() { stat -c '%u:%g %a' "$1" 2>/dev/null || echo none -; }
# The account owns its home: root writes there only where root owns every directory on the way, anywhere else the account
# writes its own file - a link it planted cannot redirect a write by root.
rootdir() { [ -d "$1" ] && [ ! -L "$1" ] && [ -n "$(find "$1" -maxdepth 0 -user 0 ! -perm -0020 ! -perm -0002 2>/dev/null)" ]; }
asuser() { (cd / && su -s /bin/sh -c "$1" "$U" sh "$AK" "${2:-}"); }
PUT='@@PUT_FILE@@'
put_keys() {  # BYTES - stdin becomes the key file
  if rootdir "$H" && rootdir "$H/.ssh"; then [ ! -L "$AK" ] && sh -c "$PUT" sh "$AK" "$1"; else asuser "$PUT" "$1"; fi
}
get_keys() { if rootdir "$H" && rootdir "$H/.ssh"; then [ -f "$AK" ] && [ ! -L "$AK" ] && cat "$AK"; else asuser '[ -f "$1" ] && cat "$1"' </dev/null; fi; }
undo() {  # 0: everything is as it was
  [ -f "$E/backup.account" ] || return 0
  bad=""
  U=$(sed -n 's/^user //p' "$E/backup.account"); S=/etc/sudoers.d/$U; H=$(field /etc/passwd 6); AK=$H/.ssh/authorized_keys
  if [ -f "$E/backup.sudoers" ]; then
    { cmp -s "$E/backup.sudoers" "$S" || { cp -p "$E/backup.sudoers" "$S.old" && mv -f "$S.old" "$S"; }; } || { rm -f "$S.old"; bad="$bad, the sudo rule (a copy: $E/backup.sudoers)"; }
  elif [ -f "$E/backup.sudoers.none" ]; then rm -f "$S"; fi
  if [ -n "$H" ] && [ -f "$E/backup.keys" ]; then
    { put_keys "$(wc -c < "$E/backup.keys" | tr -d ' ')" < "$E/backup.keys" && get_keys | cmp -s - "$E/backup.keys"; } || bad="$bad, $AK (a copy: $E/backup.keys)"
  elif [ -n "$H" ] && [ -f "$E/backup.keys.none" ]; then
    if rootdir "$H" && rootdir "$H/.ssh"; then rm -f "$AK"; else asuser 'rm -f "$1"' </dev/null || true; fi
  fi
  x=$(sed -n 's/^shell //p' "$E/backup.account")
  [ -z "$x" ] || [ "$(field /etc/passwd 7)" = "$x" ] || usermod -s "$x" "$U" >/dev/null 2>&1 || bad="$bad, the shell ($x)"
  x=$(sed -n 's/^password //p' "$E/backup.account")  # there was none, only a mark like ! or *
  [ -z "$x" ] || [ "$(field /etc/shadow 2)" = "$x" ] || usermod -p "$x" "$U" >/dev/null 2>&1 || bad="$bad, the mark in /etc/shadow ($x)"
  # from the inside out: root owns the directories around what it hands back
  while read -r k o m p; do
    [ "$k" = own ] || continue
    if [ "$o" = none ]; then rmdir "$p" 2>/dev/null || true
    elif [ "$(state "$p")" != "$o $m" ]; then { [ ! -L "$p" ] && chown -h "$o" "$p" && chmod "$m" "$p"; } || bad="$bad, owner and mode of $p ($o $m)"; fi
  done < "$E/backup.account"
  if grep -q '^new$' "$E/backup.account"; then
    for t in 1 2 3 4 5 6; do  # a session that has just ended may still have processes
      id "$U" >/dev/null 2>&1 || break
      [ $t = 1 ] || sleep 2
      userdel -r "$U" </dev/null >/dev/null 2>&1 || deluser --remove-home "$U" </dev/null >/dev/null 2>&1 || true
    done
    ! id "$U" >/dev/null 2>&1 || bad="$bad, the new account $U could not be removed (it has no key and no sudo rule)"
  fi
  [ -z "$bad" ] || { echo "not everything is as it was before: ${bad#, }"; return 1; }
  rm -f "$E"/backup.*
  echo "restored the previous access"
}
""".replace("@@PUT_FILE@@", PUT_FILE)


class GateError(Exception):
    pass


class Restricted(GateError):
    """The server's access tier does not allow this."""


@lru_cache(maxsize=1)
def _sources() -> dict[str, str]:
    return {"gate": (HERE / "gate.sh").read_text(), "collect.sh": (HERE / "collect.sh").read_text(),
            "watch.sh": (HERE / "watch.sh").read_text(), "agent.sh": (HERE / "agent.sh").read_text()}


def version() -> str:
    h = hashlib.sha256()
    for name in SOURCES:
        h.update(name.encode() + b"\0" + _sources()[name].encode())
    return h.hexdigest()[:12]


@lru_cache(maxsize=1)
def files() -> dict[str, str]:
    src = dict(_sources())
    src["gate"] = src["gate"].replace("@@VERSION@@", version())
    return src


def files_hash() -> str:
    """What `cat gate collect.sh watch.sh agent.sh | sha256sum` prints on a server with this version installed."""
    return hashlib.sha256("".join(files()[n] for n in SOURCES).encode()).hexdigest()


def cmd(verb: str, *args: Any) -> str:
    words = [GATE_CMD, verb, *(str(a) for a in args)]
    for w in words:
        if not re.fullmatch(r"[A-Za-z0-9_.:+/=-]+", w):
            raise GateError(f"invalid gate argument: {w!r}")
    return " ".join(words)


# --------------------------------------------------------------------------- installer


def installer(user: str = "", tier: str = "", from_: str = "", key: str = "", protect: str = "",
              keep_root_key: bool = False, backup: bool = False, agent_url: str = "", agent_token: str = "",
              agent_pin: str = "") -> str:
    """Root shell script that installs or updates the gate.

    Without arguments it only installs/updates the files (access tier and keys are left alone); the
    values can then be given as environment variables (NS_USER, NS_TIER, NS_FROM, NS_KEY, NS_PROTECT).
    """
    if user and (not USER_RE.match(user) or user == "root"):
        raise GateError("invalid user name")
    if tier and tier not in TIERS:
        raise GateError("invalid tier")
    if from_ and not FROM_RE.match(from_):
        raise GateError("invalid from= value (addresses, networks or host patterns, comma separated)")
    if key and not KEY_RE.match(key.strip()):
        raise GateError("invalid public key")
    if protect and not FROM_RE.match(protect):
        raise GateError("invalid protected networks")
    if agent_url and not AGENT_URL_RE.match(agent_url):
        raise GateError("the agent needs NovaShield's https:// address (Settings -> public URL)")
    if agent_token and not AGENT_TOKEN_RE.match(agent_token):
        raise GateError("invalid agent token")
    if agent_pin and not PIN_RE.match(agent_pin):
        raise GateError("invalid certificate pin")
    v = version()
    out = [f"#!/bin/sh\n# NovaShield gate installer {v} - https://github.com/Crypto90/NovaShield\n"
           "# Installs the gate (root-owned, /usr/local/lib/novashield) and, with NS_KEY, the account NovaShield uses.\n"
           "set -eu\numask 022\n"
           '[ "$(id -u)" = 0 ] || { echo "NovaShield: run this as root"; exit 1; }\n']
    defaults = {"NS_USER": user, "NS_TIER": tier, "NS_FROM": from_, "NS_KEY": key.strip(), "NS_PROTECT": protect,
                "NS_KEEP_ROOT_KEY": "1" if keep_root_key else "", "NS_BACKUP": "1" if backup else "",
                "NS_AGENT_URL": agent_url, "NS_AGENT_TOKEN": agent_token, "NS_AGENT_PIN": agent_pin}
    for k, val in defaults.items():
        out.append(f"{k}=${{{k}:-{shlex.quote(val) if val else ''}}}\n")
    out.append(PRECHECK)
    out.append(f"L={LIB}\nE=/etc/novashield\nmkdir -p \"$L\" \"$E\"\nchmod 755 \"$L\" \"$E\"\n")
    for name in SOURCES:
        body = files()[name]
        if EOF_MARK in body:
            raise GateError("file contains the heredoc marker")
        out.append(f"cat > \"$L/.{name}.new\" <<'{EOF_MARK}'\n{body}{'' if body.endswith(chr(10)) else chr(10)}{EOF_MARK}\n")
    out.append(KEY_FILES + UNDO + ACCOUNT_CHECK)
    out.append(_release_block())
    out.append(_INSTALL_TAIL.replace("@@VERSION@@", v))
    return "".join(out)


# Before anything is written: can this system get the account NovaShield logs in with? Synology DSM manages its
# accounts itself (no useradd/adduser) and lets only DSM administrators log in over SSH - the push agent needs
# no account at all.
PRECHECK = r"""if [ -n "$NS_KEY" ]; then
  if [ -f /etc/synoinfo.conf ] || command -v synouser >/dev/null 2>&1; then
    echo "NovaShield: this is Synology DSM - it manages accounts itself and lets only DSM administrators log in over SSH,"
    echo "NovaShield: so the SSH gate cannot be set up here. Use the push agent instead (Add system -> How NovaShield"
    echo "NovaShield: reaches this server -> push agent): it needs no account and no inbound SSH. Nothing was changed."
    exit 1
  fi
  if ! id "${NS_USER:-novashield}" >/dev/null 2>&1 && ! command -v useradd >/dev/null 2>&1 && ! command -v adduser >/dev/null 2>&1; then
    echo "NovaShield: neither useradd nor adduser is available to create the account '${NS_USER:-novashield}' -"
    echo "NovaShield: create it yourself (with a shell and a home directory) or use the push agent. Nothing was changed."
    exit 1
  fi
fi
"""


# ... and is the account NovaShield's own (gate: whose)? The installer locks its password, limits its sudo to the gate and lets root own
# its home. An account that somebody uses stays as it is: NovaShield gets one of its own.
ACCOUNT_CHECK = r"""chmod 755 "$L/.gate.new"
if [ -n "$NS_KEY" ]; then
  U=${NS_USER:-novashield}
  refuse() { rm -f "$L"/.*.new; rmdir "$L" "$E" 2>/dev/null || true; echo "NovaShield: $1"; exit 1; }
  case "$U" in root|''|*[!a-z0-9_-]*) refuse "invalid user name '$U'" ;; esac
  case "$NS_FROM" in *[!0-9A-Za-z.:/*?!,-]*) refuse "invalid NS_FROM" ;; esac
  case "$NS_KEY" in *[\"\'\\]*) refuse "invalid key" ;; ssh-*|ecdsa-*|sk-*) ;; *) refuse "invalid key" ;; esac
  B=$(printf '%s\n' "$NS_KEY" | awk '{print $2}')
  if [ "$(sed -n 's/^user //p' "$E/backup.account" 2>/dev/null)" = "$U" ]; then
    # notes of an earlier run. It got to its end, and now somebody sets the account up by hand: it stays, the notes are out of date.
    # Otherwise that attempt was interrupted, by itself or by NovaShield, which did not get to log in: start from the state before it
    if [ "$NS_BACKUP" != 1 ] && grep -q '^done$' "$E/backup.account"; then rm -f "$E"/backup.*; else undo || true; fi
  fi
  W=$(unset SUDO_UID SUDO_GID SUDO_USER SUDO_COMMAND; sh "$L/.gate.new" whose "$U" "$B" </dev/null) || W=""
  case "$W" in
    new|own) ;;
    *) refuse "the account $U is not NovaShield's alone: ${W:-it could not be checked}. It stays as it is - nothing was changed. Choose another name for NovaShield's account (its SSH user), for example $([ "$U" = novashield ] && echo novashield-gate || echo novashield): the installer creates it." ;;
  esac
fi
"""


def _release_block() -> str:
    """Pin NovaShield's release key at the first installation: later updates must be signed with it."""
    from . import release

    rel = release.load()
    if rel is None:
        return ""
    if "NSKEY" in rel["pub"] or not re.fullmatch(r"[A-Za-z0-9+/=\n -]+", rel["pub"]):
        raise GateError("invalid release key")
    return (f"RID={rel['key_id']}\n"
            "rid() { command -v openssl >/dev/null 2>&1 && openssl pkey -pubin -in \"$1\" -outform DER 2>/dev/null | "
            "{ sha256sum 2>/dev/null || openssl dgst -sha256 | sed 's/.*= *//'; } | cut -c1-16; }\n"
            "if [ ! -s \"$E/release.pub\" ]; then\n"
            f"cat > \"$E/release.pub\" <<'NSKEY'\n{rel['pub'].strip()}\nNSKEY\n"
            "chmod 644 \"$E/release.pub\"; echo \"pinned NovaShield's release key $RID (signed updates only)\"\nfi\n"
            "if [ \"$(rid \"$E/release.pub\")\" = \"$RID\" ]; then\n"
            f"  C=$(cat \"$E/release.seq\" 2>/dev/null || true); case \"$C\" in ''|*[!0-9]*) C=0 ;; esac\n"
            f"  if [ {int(rel['seq'])} -gt \"$C\" ]; then echo {int(rel['seq'])} > \"$E/release.seq\"; fi\n"
            "else\n  echo \"NOTE: this server pins another release key ($(rid \"$E/release.pub\")) - signed updates from this "
            "NovaShield ($RID) will be refused\"\nfi\n")


def self_update_command(base_url: str) -> str:
    """For servers with a pinned release key: the installed gate fetches the release and checks the signature itself."""
    base = base_url.rstrip("/")
    if not re.fullmatch(r"https?://[A-Za-z0-9_.:/%~@-]+", base):
        raise GateError("invalid NovaShield URL")
    return f"sudo novashield-gate self-update {base}"


_INSTALL_TAIL = r"""for f in collect.sh watch.sh agent.sh gate; do mv -f "$L/.$f.new" "$L/$f"; done
chown root:root "$L" "$L/gate" "$L/collect.sh" "$L/watch.sh" "$L/agent.sh" 2>/dev/null || chown 0:0 "$L" "$L"/*
chmod 755 "$L/gate"; chmod 644 "$L/collect.sh" "$L/watch.sh" "$L/agent.sh"
mkdir -p /usr/local/bin && ln -sf "$L/gate" /usr/local/bin/novashield-gate
setconf() { touch "$E/gate.conf"; { grep -v "^$1=" "$E/gate.conf" || true; echo "$1=$2"; } > "$E/.conf.new"; mv -f "$E/.conf.new" "$E/gate.conf"; chmod 644 "$E/gate.conf"; }
case "$NS_TIER" in ''|monitor|protect|manage) ;; *) echo "NovaShield: invalid tier '$NS_TIER'"; exit 1 ;; esac
[ -f "$E/gate.conf" ] && grep -q '^TIER=' "$E/gate.conf" || setconf TIER monitor
[ -n "$NS_TIER" ] && setconf TIER "$NS_TIER"
case "$NS_PROTECT" in *[!0-9A-Za-z.:/,-]*) echo "NovaShield: invalid NS_PROTECT"; exit 1 ;; esac
[ -n "$NS_PROTECT" ] && setconf PROTECT "$NS_PROTECT"
if [ -n "$NS_KEY" ]; then
  trap 'rc=$?; trap "" HUP INT TERM; [ $rc = 0 ] || undo || true; exit $rc' EXIT
  trap 'exit 1' HUP INT TERM; trap '' PIPE
  command -v sudo >/dev/null 2>&1 || apt-get install -y sudo || dnf install -y sudo || yum install -y sudo || apk add sudo
  rm -f "$E"/backup.*
  note() { (umask 077; printf '%s\n' "$1" >> "$E/backup.account"); }
  note "user $U"
  if [ "$W" = new ]; then note new; useradd -m -s /bin/sh "$U" 2>/dev/null || adduser -D -s /bin/sh "$U"; fi
  H=$(field /etc/passwd 6)
  [ -n "$H" ] && [ "$H" != / ] || { echo "NovaShield: $U has no home directory"; exit 1; }
  AK=$H/.ssh/authorized_keys
  for p in "$H" "$H/.ssh" "$AK"; do [ ! -L "$p" ] || { echo "NovaShield: $p is a symbolic link - not touching it"; exit 1; }; done
  note "shell $(field /etc/passwd 7)"
  note "password $(field /etc/shadow 2)"
  for p in "$AK" "$H/.ssh" "$H"; do note "own $(state "$p") $p"; done
  # sudo: nothing but the gate
  S=/etc/sudoers.d/$U
  mkdir -p /etc/sudoers.d
  if [ -f "$S" ]; then cp -p "$S" "$E/backup.sudoers"; else : > "$E/backup.sudoers.none"; fi
  printf 'Defaults:%s !requiretty\n%s ALL=(root) NOPASSWD: %s/gate\n' "$U" "$U" "$L" > "$E/.sudoers.new"
  visudo -cf "$E/.sudoers.new" >/dev/null || { rm -f "$E/.sudoers.new"; echo "NovaShield: sudoers check failed"; exit 1; }
  chmod 440 "$E/.sudoers.new"; cp -p "$E/.sudoers.new" "$S.new"; mv -f "$S.new" "$S"  # (sudo reads no file with a dot in its name)
  rm -f "$E/.sudoers.new"
  # the gate is only a boundary if nothing else gives the account root
  X=$(sudo -l -U "$U" 2>/dev/null | grep -E '\) *([A-Z_]+: *)*ALL *$' || true)
  if [ -n "$X" ]; then
    echo "NovaShield: another sudo rule still gives $U full root ($X)."
    echo "NovaShield: remove it (or take $U out of the sudo/wheel group) and run this again - no key was installed."
    exit 1
  fi
  # the key may start the gate and nothing else (no shell, no forwarding, no pty)
  [ -d "$H" ] || { mkdir -p "$H"; chown 0:0 "$H"; chmod 755 "$H"; }
  if rootdir "$H"; then mkdir -p "$H/.ssh"; else asuser 'mkdir -p "${1%/*}"' </dev/null; fi
  T=$(umask 077; mktemp "$E/backup.tmp.XXXXXX")
  get_keys > "$T" 2>/dev/null || true
  if [ "$(state "$AK")" = "none -" ]; then : > "$E/backup.keys.none"; else cp "$T" "$E/backup.keys"; fi
  O="restrict,command=\"$L/gate\""
  [ -n "$NS_FROM" ] && O="$O,from=\"$NS_FROM\""
  { keys_without "$T" "$B"; printf '%s %s\n' "$O" "$NS_KEY"; } > "$T.new"
  SIZE=$(wc -c < "$T.new" | tr -d ' ')
  [ "$SIZE" = "$({ keys_without "$T" "$B"; printf '%s %s\n' "$O" "$NS_KEY"; } | wc -c | tr -d ' ')" ] || \
    { echo "NovaShield: could not write to $E (is the disk full?) - the keys of $U were not changed"; exit 1; }
  put_keys "$SIZE" < "$T.new" || \
    { echo "NovaShield: could not write $AK (is the disk full, or does it belong to another account than $U?) - it was not changed"; exit 1; }
  rm -f "$T" "$T.new"
  R=$(cd / && su -s /bin/sh "$U" -c "SSH_ORIGINAL_COMMAND='novashield-gate version' SSH_CLIENT='127.0.0.1 1 22' HOME='$H' $L/gate" </dev/null 2>&1 || true)
  echo "$R"
  case "$R" in *root=ok*) echo "gate self-test ok" ;; *) echo "NovaShield: gate self-test FAILED"; exit 1 ;; esac
  # everything works: only NovaShield logs in here. No password, no shell of its own, and root owns home, .ssh and the key file, so
  # the account can't lift its restrictions. Ownership moves outside-in, so it cannot swap what root takes over next.
  passwd -l "$U" </dev/null >/dev/null 2>&1 || true
  usermod -s /bin/sh "$U" >/dev/null 2>&1 || true
  if sshd -T 2>/dev/null | grep -qi '^usepam no'; then usermod -p '*' "$U" 2>/dev/null || sed -i "s/^$U:[^:]*:/$U:*:/" /etc/shadow; fi
  chown -h 0:0 "$H"; chmod 755 "$H"
  [ -d "$H/.ssh" ] && [ ! -L "$H/.ssh" ] || { echo "NovaShield: $H/.ssh is a symbolic link - not touching it"; exit 1; }
  chown -h 0:0 "$H/.ssh"; chmod 755 "$H/.ssh"
  [ -f "$AK" ] && [ ! -L "$AK" ] && [ -n "$(find "$AK" -maxdepth 0 -links 1 2>/dev/null)" ] || \
    { echo "NovaShield: $AK is a link - not touching it"; exit 1; }
  chown -h 0:0 "$AK"; chmod 644 "$AK"
  command -v restorecon >/dev/null 2>&1 && restorecon -R "$H/.ssh" || true
  trap - EXIT HUP INT TERM  # done: NovaShield itself undoes it when it cannot log in (NS_BACKUP)
  if [ "$NS_BACKUP" = 1 ]; then note "done"; else rm -f "$E"/backup.*; fi
  if [ "$NS_KEEP_ROOT_KEY" != 1 ] && drop_key /root/.ssh/authorized_keys "$B"; then echo "removed the NovaShield key from root"; fi
  A=$(sshd -T 2>/dev/null | grep -iE '^(allowusers|allowgroups) ' || true)
  [ -z "$A" ] || echo "NOTE: sshd only allows some users ($A) - add $U there"
  for f in /etc/ssh/ssh_host_*_key.pub; do [ ! -f "$f" ] || ssh-keygen -lf "$f" || true; done
fi
if [ -n "$NS_AGENT_URL" ]; then
  # push agent: the server reports to NovaShield, NovaShield never logs in here
  case "$NS_AGENT_URL" in https://*) ;; *) echo "NovaShield: NS_AGENT_URL must be NovaShield's https:// address"; exit 1 ;; esac
  case "$NS_AGENT_URL$NS_AGENT_PIN" in *[!A-Za-z0-9_.:/+=~\[\]-]*) echo "NovaShield: invalid NS_AGENT_URL/PIN"; exit 1 ;; esac
  case "$NS_AGENT_TOKEN" in ''|*[!A-Za-z0-9_-]*) echo "NovaShield: invalid NS_AGENT_TOKEN"; exit 1 ;; esac
  command -v curl >/dev/null 2>&1 || apt-get install -y curl || dnf install -y curl || yum install -y curl || apk add curl
  printf 'URL=%s
PIN=%s
' "${NS_AGENT_URL%/}" "$NS_AGENT_PIN" > "$E/agent.conf"; chmod 644 "$E/agent.conf"
  ( umask 077; printf 'Authorization: Bearer %s
' "$NS_AGENT_TOKEN" > "$E/agent.header" )
  if [ -d /run/systemd/system ]; then
    # sandboxing options only where this systemd knows them (older ones, e.g. Synology DSM, warn about each)
    SV=$(systemctl --version 2>/dev/null | awk 'NR == 1 { print $2 + 0 }'); case "$SV" in ''|*[!0-9]*) SV=0 ;; esac
    opt() { if [ "$SV" -ge "$1" ]; then echo "$2"; fi; }
    {
      printf '[Unit]\nDescription=NovaShield agent (reports to NovaShield - no inbound access)\nAfter=network-online.target\n'
      printf 'Wants=network-online.target\n\n[Service]\nExecStart=%s/gate agent\nRestart=always\nRestartSec=10\nUMask=0077\n' "$L"
      printf 'NoNewPrivileges=yes\nPrivateTmp=yes\nProtectHome=read-only\n'
      opt 245 ProtectClock=yes; opt 242 ProtectHostname=yes; opt 232 ProtectControlGroups=yes; opt 242 RestrictSUIDSGID=yes
      opt 231 RestrictRealtime=yes; opt 233 RestrictNamespaces=yes; opt 235 LockPersonality=yes
      printf '\n[Install]\nWantedBy=multi-user.target\n'
    } > /etc/systemd/system/novashield-agent.service
    systemctl daemon-reload && systemctl enable novashield-agent.service >/dev/null 2>&1 && systemctl restart novashield-agent.service
    echo "NovaShield agent started (systemctl status novashield-agent)"
  else
    echo "NOTE: no systemd - start the agent at boot yourself: $L/gate agent"
  fi
elif [ -f /etc/systemd/system/novashield-agent.service ] && [ -d /run/systemd/system ]; then
  systemctl restart novashield-agent.service && echo "NovaShield agent restarted with the new files"
fi
echo "NovaShield gate @@VERSION@@ installed - access tier: $(sed -n 's/^TIER=//p' "$E/gate.conf" | tail -1)"
"""


def installer_sha256() -> str:
    return hashlib.sha256(installer().encode()).hexdigest()


def setup_command(url: str, user: str, tier: str, from_: str, key: str) -> str:
    """Copy-paste block for a root shell: download the installer, verify its checksum, install."""
    installer(user, tier, from_, key)  # validates the values
    q = shlex.quote
    return (f"sh -es <<'NOVASHIELD'\nF=$(mktemp)\n"
            f"{{ curl -fsSk {q(url)} 2>/dev/null || wget -qO- --no-check-certificate {q(url)}; }} > \"$F\"\n"
            f"[ \"$(sha256sum \"$F\" | cut -c1-64)\" = {installer_sha256()} ] || "
            "{ echo \"NovaShield: checksum mismatch - not installing\"; rm -f \"$F\"; exit 1; }\n"
            f"NS_USER={user} NS_TIER={tier} NS_FROM={q(from_)} NS_KEY={q(key.strip())} sh \"$F\"\nrm -f \"$F\"\nNOVASHIELD")


def agent_setup_command(url: str, base_url: str, tier: str, token: str, pin: str = "") -> str:
    """Copy-paste block for a root shell: install the gate files and the push agent (no account, no key)."""
    installer(tier=tier, agent_url=base_url, agent_token=token, agent_pin=pin)  # validates
    q = shlex.quote
    return (f"sh -es <<'NOVASHIELD'\nF=$(mktemp)\n"
            f"{{ curl -fsSk {q(url)} 2>/dev/null || wget -qO- --no-check-certificate {q(url)}; }} > \"$F\"\n"
            f"[ \"$(sha256sum \"$F\" | cut -c1-64)\" = {installer_sha256()} ] || "
            "{ echo \"NovaShield: checksum mismatch - not installing\"; rm -f \"$F\"; exit 1; }\n"
            f"NS_TIER={tier} NS_AGENT_URL={q(base_url)} NS_AGENT_TOKEN={token} NS_AGENT_PIN={q(pin)} sh \"$F\"\nrm -f \"$F\"\nNOVASHIELD")


def tls_pin(cert_pem: bytes) -> str:
    """curl --pinnedpubkey value for a certificate (sha256 of its public key)."""
    import base64

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cert = x509.load_pem_x509_certificate(cert_pem)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "sha256//" + base64.b64encode(hashlib.sha256(spki).digest()).decode()


def update_command(url: str) -> str:
    return (f"sh -es <<'NOVASHIELD'\nF=$(mktemp)\n"
            f"{{ curl -fsSk {shlex.quote(url)} 2>/dev/null || wget -qO- --no-check-certificate {shlex.quote(url)}; }} > \"$F\"\n"
            f"[ \"$(sha256sum \"$F\" | cut -c1-64)\" = {installer_sha256()} ] || "
            "{ echo \"NovaShield: checksum mismatch - not installing\"; rm -f \"$F\"; exit 1; }\nsh \"$F\"\nrm -f \"$F\"\nNOVASHIELD")


def rollback_script(user: str) -> str:
    """Undo a failed switch to the gate: sudo rule, keys, password mark, shell, owners and modes, and the account if it is a new one."""
    if not USER_RE.match(user):
        raise GateError("invalid user")
    return (f"E=/etc/novashield; U={user}\n{UNDO}"
            '[ "$(sed -n \'s/^user //p\' "$E/backup.account" 2>/dev/null)" = "$U" ] || { echo "nothing to restore"; exit 0; }\nundo\n')


def cleanup_backups_script() -> str:
    return "rm -f /etc/novashield/backup.*\n"


# --------------------------------------------------------------------------- running gate commands without the installed gate


def local_script(args: list[str], data: str = "") -> str:
    """Run the gate from a temporary file as root - for servers without the installed gate (legacy access)."""
    for a in args:
        if not re.fullmatch(r"[A-Za-z0-9_.:+/=-]+", a):
            raise GateError(f"invalid gate argument: {a!r}")
    if data and not data.endswith("\n"):
        data += "\n"
    if "NOVASHIELD_DATA_EOF" in data:
        raise GateError("invalid data")
    return ("G=$(mktemp) && D=$(mktemp) || exit 5\n"
            f"cat > \"$G\" <<'NOVASHIELD_GATE_EOF'\n{files()['gate']}NOVASHIELD_GATE_EOF\n"
            f"cat > \"$D\" <<'NOVASHIELD_DATA_EOF'\n{data}NOVASHIELD_DATA_EOF\n"
            # the caller already has full root through sudo - the copy runs as root, not "as the sudo caller"
            "( unset SUDO_UID SUDO_GID SUDO_USER SUDO_COMMAND; NS_GATE_COPY=1 "
            f"NS_CLIENT=\"${{NS_SSH_CLIENT%% *}}\" sh \"$G\" {' '.join(args)} < \"$D\" )\nrc=$?\nrm -f \"$G\" \"$D\"\nexit $rc\n")


# --------------------------------------------------------------------------- shield data


def _fit(nets: list[str], version_: int) -> list[str]:
    """Split networks broader than the gate accepts (e.g. a collapsed /7) into allowed sizes."""
    out: list[str] = []
    for n in nets:
        try:
            net = ipaddress.ip_network(n, strict=False)
        except ValueError:
            continue
        if net.version != version_:
            continue
        if net.prefixlen < MIN_PREFIX[version_]:
            out += [str(s) for s in net.subnets(new_prefix=MIN_PREFIX[version_])]
        else:
            out.append(str(net))
    return out


def fit_cover(nets: list[str], version_: int, cover: int) -> tuple[list[str], int]:
    """Keep the blocked networks within the gate's coverage limit: the broadest ones go first.

    Returns (networks to send, number left out). Single addresses (threat IPs) are kept before networks."""
    bits = 32 if version_ == 4 else 128
    limit = 2 ** (bits - cover)
    parsed = []
    for n in nets:
        try:
            parsed.append(ipaddress.ip_network(n, strict=False))
        except ValueError:
            continue
    keep, total, dropped = [], 0, 0
    for net in sorted(parsed, key=lambda x: -x.prefixlen):  # narrowest first
        if total + net.num_addresses > limit:
            dropped += 1
            continue
        total += net.num_addresses
        keep.append(net)
    keep.sort()
    return [str(n) for n in keep], dropped


def cover_dropped(sets: dict[str, list[str]], cover: list[int] | tuple[int, int] | None = None) -> int:
    """How many blocked networks the server's coverage limit leaves out."""
    cover = list(cover or DEFAULT_COVER)
    return sum(fit_cover(_fit(sets.get(f"block{v}") or [], v), v, cover[0 if v == 4 else 1])[1] for v in (4, 6))


def shield_data(sets: dict[str, list[str]], ssh_ports: list[int], ratelimit: bool, drop_invalid: bool,
                port_guard: list[dict[str, Any]] | None = None, observe: bool = False,
                cover: list[int] | tuple[int, int] | None = None, access: dict[str, Any] | None = None) -> str:
    """The Active Shield as data for `novashield-gate shield-sync` (the server renders the nftables rules).

    Stored Port Guard rules never stop the blocklist: what this server's gate cannot take is left out (port_guard_notes)."""
    cover = list(cover or DEFAULT_COVER)
    lines = [f"mode {'observe' if observe else 'drop'}", f"ratelimit {int(bool(ratelimit))}",
             f"invalid {int(bool(drop_invalid))}",
             "ssh_ports " + (",".join(str(int(p)) for p in sorted(set(ssh_ports or [])) if 0 < int(p) < 65536) or "22")]
    for name in ("allow4", "allow6", "block4", "block6"):
        v = 6 if name.endswith("6") else 4
        nets = _fit(sets.get(name) or [], v)
        if name.startswith("block"):
            nets = fit_cover(nets, v, cover[0 if v == 4 else 1])[0]
        lines += [f"{name} {n}" for n in nets]
    return "\n".join(lines + port_guard_lines(port_guard, access)) + "\n"


def port_ranges(access: dict[str, Any] | None) -> bool:
    """The gate that renders the server's rules understands port ranges: it reports its Port Guard minimum (since 0.6.2)."""
    access = access or {}
    return access.get("mode") not in ("gate", "agent") or bool(access.get("pg"))


def pg_minimum(access: dict[str, Any] | None) -> tuple[int, int, int]:
    """Lowest Port Guard limits on this server (new TCP connections/s, open TCP connections, UDP packets/s)."""
    pg = (access or {}).get("pg") or []
    return (pg[0], pg[1], pg[2]) if len(pg) == 3 else portguard.MINIMUM


def port_guard_lines(rules: list[dict[str, Any]] | None, access: dict[str, Any] | None) -> list[str]:
    """The stored rules as this server's gate takes them."""
    return portguard.gate_lines(rules, pg_minimum(access), port_ranges(access))[0]


def port_guard_notes(rules: list[dict[str, Any]] | None, access: dict[str, Any] | None) -> list[str]:
    """What this server does not apply as written: rules left out, limits raised to its minimum."""
    return portguard.gate_lines(rules, pg_minimum(access), port_ranges(access))[1]


# --------------------------------------------------------------------------- state


def parse_version(text: str) -> dict[str, Any] | None:
    """Parse `novashield-gate version` output. None when the gate did not answer."""
    line = next((l for l in (text or "").split("\n") if l.startswith("NOVASHIELD-GATE ")), None)
    if not line:
        return None
    kv = dict(p.split("=", 1) for p in line.split()[1:] if "=" in p)
    return {"version": kv.get("version", ""), "tier": kv.get("tier", "monitor"), "forced": kv.get("forced") == "1",
            "user": kv.get("user", ""), "from": "" if kv.get("from") in (None, "-") else kv["from"],
            "files": kv.get("files", ""), "root_ok": "root=ok" in text,
            "shield_disabled": "shield=disabled-on-host" in text, "sudo_full": "sudo=full" in text.split(),
            "cover": _cover(kv.get("cover", "")),
            "removes": kv.get("removes") == "1",  # NovaShield may take back its firewall rules at every tier
            # the account NovaShield uses is somebody's: what shows it
            "account": (re.search(r"^account=([\x20-\x7e]{1,300})", text, re.M) or [None, ""])[1],
            # lowest Port Guard limits of this server; [] = a gate that does not know port ranges either
            "pg": [int(x) for x in kv["pg"].split(",")] if re.fullmatch(r"\d{1,7},\d{1,7},\d{1,7}", kv.get("pg", "")) else [],
            # gate version that rendered the loaded ruleset; "old" = before gates recorded it; None = gate does not report it
            "shield_gate": (kv["shield"] if re.fullmatch(r"[a-z0-9]{1,32}|-", kv["shield"]) else None) if "shield" in kv else None,
            # pinned release key (signed updates), installed release sequence, whether the server accepts signed updates
            "release": kv["release"] if re.fullmatch(r"[0-9a-f]{16}", kv.get("release", "")) else "",
            "seq": int(kv["seq"]) if re.fullmatch(r"[0-9]{1,12}", kv.get("seq", "")) else 0,
            # off: switched off on the server; nocheck: it cannot check signatures (OpenSSL < 3 and no python3)
            "updates": kv["updates"] if kv.get("updates") in ("off", "nocheck") else "signed" if "updates" in kv else ""}


def _cover(value: str) -> list[int]:
    """The gate's limit for all blocked networks together, as prefix lengths [IPv4, IPv6]."""
    try:
        c4, c6 = (int(x) for x in value.split(","))
    except ValueError:
        return list(DEFAULT_COVER)
    return [c4 if 1 <= c4 <= 32 else DEFAULT_COVER[0], c6 if 1 <= c6 <= 128 else DEFAULT_COVER[1]]


def state_of(info: dict[str, Any] | None) -> str:
    """current | outdated | modified | broken (sudo to the gate fails) | none."""
    if not info:
        return "none"
    if not info.get("root_ok"):
        return "broken"
    if info.get("version") != version():
        return "outdated"
    return "current" if info.get("files") == files_hash() else "modified"


def access_record(info: dict[str, Any] | None, checked: str) -> dict[str, Any]:
    whose = {"account": info["account"]} if info and info.get("account") else {}
    if info and info.get("forced"):
        return {"mode": "gate", "tier": info["tier"] if info["tier"] in TIERS else "monitor", "version": info["version"],
                "state": state_of(info), "from": info.get("from", ""), "user": info.get("user", ""),
                "shield_disabled": info.get("shield_disabled", False), "sudo_full": info.get("sudo_full", False),
                "cover": info.get("cover") or list(DEFAULT_COVER), "pg": info.get("pg") or [], "shield_gate": info.get("shield_gate"),
                "release": info.get("release", ""), "seq": info.get("seq", 0), "updates": info.get("updates", ""),
                "removes": info.get("removes", False), "checked": checked, **whose}
    return {"mode": "legacy", "gate_installed": bool(info), "checked": checked, **whose}


def renderer(access: dict[str, Any] | None) -> str:
    """Which gate renders the server's firewall rules: the installed one, or NovaShield's temporary copy (legacy)."""
    access = access or {}
    return str(access.get("version") or "") if access.get("mode") in ("gate", "agent") else version()


def stale_ruleset(access: dict[str, Any] | None) -> bool:
    """The loaded Active Shield was rendered by another gate than the one now installed (e.g. right after a gate update)."""
    sg = (access or {}).get("shield_gate")
    return bool(sg) and sg != "-" and sg != str((access or {}).get("version") or "")


def allows(access: dict[str, Any] | None, capability: str) -> bool:
    access = access or {}
    if access.get("mode") == "agent":  # the server reports and pulls data; NovaShield never connects in
        return capability not in ("run", "cleanup") and \
            TIER_RANK.get(access.get("tier", "monitor"), 1) >= TIER_RANK[CAPABILITY[capability]]
    if access.get("mode") != "gate":
        return True  # legacy: NovaShield has full sudo
    if capability == "cleanup" and access.get("removes"):
        return True
    return TIER_RANK.get(access.get("tier", "monitor"), 1) >= TIER_RANK[CAPABILITY[capability]]


def require(access: dict[str, Any] | None, capability: str, what: str) -> None:
    if not allows(access, capability):
        need = CAPABILITY[capability]
        if (access or {}).get("mode") == "agent":
            raise Restricted(f"{what} is not possible: this server uses the push agent, NovaShield has no access to it. "
                             "Run the script yourself on the server.")
        raise Restricted(f"{what} needs access tier '{need}' - this server grants NovaShield "
                         f"'{(access or {}).get('tier', 'monitor')}'. Change it on the server (as root): "
                         f"novashield-gate set-tier {need}")
