# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NovaShield push agent: this server reports to NovaShield - no inbound SSH, no NovaShield key here.
#
# Runs as root (novashield-agent.service -> novashield-gate agent) and only talks to the NovaShield URL in
# /etc/novashield/agent.conf (TLS certificate pinned when NovaShield uses its own certificate):
#   * every 3 s: attack-relevant log lines and the health metrics (every 10 s) from watch.sh
#   * every probe / scan interval: the output of the read-only collector
#   * receives DATA only - the blocklist - and applies it through the gate's validating renderer when the
#     access tier in /etc/novashield/gate.conf allows it (protect or manage; the gate checks it).
#   * installs new gate releases only if they are signed with the release key pinned on this server (the gate
#     checks the signature; `novashield-gate set-updates off` switches this off). New firewall rules are kept only
#     if NovaShield is still reachable through them; otherwise the gate restores the previous rules.
# NovaShield cannot send commands or scripts to this agent.
set -u
LIB=/usr/local/lib/novashield
ETC=/etc/novashield
SPOOL=/run/novashield-agent
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C
umask 077

conf() { sed -n "s/^$1=\([A-Za-z0-9_.:\/+=-]*\)\$/\1/p" "$ETC/agent.conf" 2>/dev/null | tail -1; }
URL=$(conf URL)
PIN=$(conf PIN)
case "$URL" in https://*) ;; *) echo "novashield-agent: URL in $ETC/agent.conf must start with https://"; exit 2 ;; esac
[ -s "$ETC/agent.header" ] || { echo "novashield-agent: $ETC/agent.header (token) missing"; exit 2; }
command -v curl >/dev/null 2>&1 || { echo "novashield-agent: curl is required"; exit 2; }
H=${URL#*://}
H=${H%%[:/]*}
NSIP=$(getent hosts "$H" 2>/dev/null | awk '{print $1; exit}')
mkdir -p "$SPOOL"
rmdir "$SPOOL/report.lock" 2>/dev/null

call() {  # METHOD PATH [FILE] -> response body
  T=""
  [ -n "$PIN" ] && T="-k --pinnedpubkey $PIN"  # NovaShield's own certificate: trust exactly this key
  if [ -n "${3:-}" ]; then
    # shellcheck disable=SC2086
    curl -fsS --proto =https --max-time 300 $T -H "@$ETC/agent.header" -H "Content-Type: text/plain" -X "$1" --data-binary "@$3" "$URL$2"
  else
    # shellcheck disable=SC2086
    curl -fsS --proto =https --max-time 60 $T -H "@$ETC/agent.header" -X "$1" "$URL$2"
  fi
}
# the gate's agent entry: the access tier in gate.conf applies to everything the agent does for NovaShield
gate() { "$LIB/gate" __agent "${NSIP:--}" "$@"; }
kv() { printf '%s\n' "$2" | sed -n "s/^$1=//p" | head -1; }

hello() { gate version > "$SPOOL/hello" 2>&1; call POST /api/agent/v1/hello "$SPOOL/hello" >/dev/null; }

report() {  # scan|probe
  mkdir "$SPOOL/report.lock" 2>/dev/null || return 0
  c=$(cat "$SPOOL/cursors" 2>/dev/null)
  set -- "$1" ${c:-0 0}
  r=0; [ "$1" = scan ] && r=1
  gate collect "$1" "${2:-0}" "${3:-0}" "$r" 0 > "$SPOOL/report.$1" 2>/dev/null
  if R=$(call POST "/api/agent/v1/report?mode=$1" "$SPOOL/report.$1"); then
    n=$(kv cursors "$R")
    [ -n "$n" ] && echo "$n" > "$SPOOL/cursors"
  fi
  rm -f "$SPOOL/report.$1"
  rmdir "$SPOOL/report.lock"
}

shield() {  # wanted hash ("off" = remove the shield)
  if [ "$1" = off ]; then
    [ "$(cat "$SPOOL/shield.hash" 2>/dev/null)" = off ] || { gate shield-remove >/dev/null 2>&1; echo off > "$SPOOL/shield.hash"; }
    return 0
  fi
  call GET /api/agent/v1/shield > "$SPOOL/shield.data" || return 0
  gate shield-sync < "$SPOOL/shield.data" > "$SPOOL/shield.out" 2>&1
  rc=$?
  TK=$(sed -n 's/.*token=\([a-z0-9]*\).*/\1/p' "$SPOOL/shield.out" | head -1)
  # keep the new rules only if NovaShield is still reachable through them (else the gate rolls back)
  if [ "$rc" = 0 ] && [ -n "$TK" ] && call POST "/api/agent/v1/shield?hash=$1&status=loaded" "$SPOOL/shield.out" >/dev/null; then
    gate shield-confirm "$TK" >> "$SPOOL/shield.out" 2>&1 && echo "$1" > "$SPOOL/shield.hash"
  else
    call POST "/api/agent/v1/shield?hash=$1&status=error" "$SPOOL/shield.out" >/dev/null
    echo "$1" > "$SPOOL/shield.hash"  # do not retry the same rules every 3 seconds
  fi
}

hello
# log lines and metrics (heartbeat lines are not needed: every POST is one)
( sh "$LIB/watch.sh" | while IFS= read -r l; do [ "$l" = H ] || printf '%s\n' "$l" >> "$SPOOL/lines"; done ) &
PROBE_S=300
SCAN_S=21600
LAST_PROBE=0
LAST_SCAN=0
FAILS=0
while :; do
  sleep 3
  now=$(date +%s)
  if [ -s "$SPOOL/lines" ]; then mv -f "$SPOOL/lines" "$SPOOL/lines.send"; else : > "$SPOOL/lines.send"; fi
  if ! R=$(call POST /api/agent/v1/stream "$SPOOL/lines.send"); then
    # NovaShield unreachable: keep the lines (at most ~4 MB) and try again
    cat "$SPOOL/lines.send" "$SPOOL/lines" 2>/dev/null | tail -c 4000000 > "$SPOOL/lines.keep"
    mv -f "$SPOOL/lines.keep" "$SPOOL/lines"
    FAILS=$((FAILS + 1))
    [ "$FAILS" -ge 20 ] && { sleep 30; FAILS=0; hello; }
    continue
  fi
  FAILS=0
  p=$(kv probe_s "$R"); case "$p" in ''|*[!0-9]*) ;; *) [ "$p" -ge 30 ] && PROBE_S=$p ;; esac
  s=$(kv scan_s "$R"); case "$s" in ''|*[!0-9]*) ;; *) [ "$s" -ge 900 ] && SCAN_S=$s ;; esac
  h=$(kv shield "$R")
  case "$h" in ''|*[!a-z0-9]*) ;; *) [ "$h" = "$(cat "$SPOOL/shield.hash" 2>/dev/null)" ] || shield "$h" ;; esac
  [ "$(kv hello "$R")" = 1 ] && hello
  t=$(cat "$SPOOL/update.tried" 2>/dev/null); case "$t" in ''|*[!0-9]*) t=0 ;; esac
  if [ "$(kv update "$R")" = 1 ] && [ $((now - t)) -ge 3600 ]; then
    echo "$now" > "$SPOOL/update.tried"  # at most one attempt an hour
    : > "$SPOOL/update.out"
    if call GET /api/agent/v1/bundle > "$SPOOL/bundle" && gate update < "$SPOOL/bundle" > "$SPOOL/update.out" 2>&1; then
      rm -f "$SPOOL/bundle"
      command -v logger >/dev/null 2>&1 && logger -t novashield-agent "gate updated: $(tail -1 "$SPOOL/update.out")" 2>/dev/null
      exit 0  # systemd starts the new agent
    fi
    rm -f "$SPOOL/bundle"
    # tell NovaShield why - it shows the reason on the server's page
    why=$(grep -v '^ *$' "$SPOOL/update.out" | tail -1 | tr -cd '[:print:]' | cut -c1-300)
    { gate version 2>&1; echo "NOVASHIELD-UPDATE-FAILED ${why:-the signed release could not be downloaded}"; } > "$SPOOL/hello"
    call POST /api/agent/v1/hello "$SPOOL/hello" >/dev/null
  fi
  if [ "$(kv scan "$R")" = 1 ] || [ $((now - LAST_SCAN)) -ge "$SCAN_S" ]; then
    LAST_SCAN=$now; LAST_PROBE=$now; report scan &
  elif [ $((now - LAST_PROBE)) -ge "$PROBE_S" ]; then
    LAST_PROBE=$now; report probe &
  fi
done
