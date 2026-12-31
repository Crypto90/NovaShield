# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NovaShield push agent: this server reports to NovaShield - no inbound SSH, no NovaShield key here.
#
# Runs as root (novashield-agent.service -> novashield-gate agent) and only talks to the NovaShield URL in
# /etc/novashield/agent.conf (TLS: NovaShield's own certificate, pinned there, or a valid one for that address):
#   * every 3 s: attack-relevant log lines and the health metrics (every 10 s) from watch.sh
#   * every probe / scan interval: the output of the read-only collector. It has a time limit, and a report NovaShield would
#     not accept is sent again without the log lines - the server's page in NovaShield says so
#   * receives DATA only - the blocklist - and applies it through the gate's validating renderer when the
#     access tier in /etc/novashield/gate.conf allows it (protect or manage; the gate checks it).
#   * installs new gate releases only if they are signed with the release key pinned on this server (the gate
#     checks the signature; `novashield-gate set-updates off` switches this off), and goes on as the new version. New firewall
#     rules are kept only if NovaShield is still reachable through them; otherwise the gate restores the previous rules.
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
NSIP=""
locate() {  # NovaShield's address as this server resolves it: its rules always allow it. No answer changes nothing
  a=$(getent ahosts "$H" 2>/dev/null || getent hosts "$H" 2>/dev/null)
  a=$(printf '%s\n' "$a" | awk -v now="$NSIP" '$1 == now { same = 1 } NR == 1 { first = $1 } END { if (!same) print first }')
  [ -z "$a" ] || NSIP=$a
}
locate
mkdir -p "$SPOOL"

endtree() {  # PID - ends a process and everything it started
  # shellcheck disable=SC2046
  kill -9 $(cat /proc/[0-9]*/stat 2>/dev/null | awk -v p="$1" '
    { pid = $1; sub(/^.*\) /, ""); parent[pid] = $2 }
    END { hit[p]; do { more = 0; for (x in parent) if (!(x in hit) && (parent[x] in hit)) { hit[x]; more = 1 } } while (more)
      for (x in hit) print x }') 2>/dev/null
}
# One agent per server: a second copy was started twice, or is what an update without systemd left behind - its log stream would
# deliver every line again. (Containers of this server have a process namespace of their own.)
# Two that start together find each other, and one of them has to stay: the one that was started later. It ends the other one. If
# that one is still there after half a minute, it was not seen by the later one (it was just beginning) and ends that one.
NS=$(readlink /proc/self/ns/pid 2>/dev/null)
others() {  # ends the agents that were started before this one, and what is left of this one's earlier self. LATER: the other ones
  found=""; LATER=""
  for p in /proc/[0-9]*; do
    [ -n "$NS" ] && [ "${p#/proc/}" != $$ ] || continue
    c=$({ tr '\0' ' ' < "$p/cmdline"; } 2>/dev/null)  # (it may be gone by now: the shell itself would say so)
    case "$c" in "sh $LIB/agent.sh "|*/sh" $LIB/agent.sh "|*/dash" $LIB/agent.sh "|*/bash" $LIB/agent.sh "|*/busybox" "*sh" $LIB/agent.sh ") ;; *) continue ;; esac
    [ "$(readlink "$p/ns/pid" 2>/dev/null)" != "$NS" ] || found="$found ${p#/proc/}"
  done
  [ -n "$found" ] || return 0
  # an agent has parts that look like it: what counts is when the first of them was started (then the lower number)
  for p in $(cat /proc/[0-9]*/stat 2>/dev/null | awk -v me=$$ -v found="$$$found" '
    BEGIN { n = split(found, f, " "); for (i = 1; i <= n; i++) agent[f[i]] }
    { pid = $1; sub(/^.*\) /, ""); if (pid in agent) { parent[pid] = $2; start[pid] = $20 } }
    END { for (p in start) if (p != me) {
        t = p; for (i = 0; i < 99 && t != me && (parent[t] in start); i++) t = parent[t]
        later = start[t] - start[me]; if (!later) later = t - me
        print (t != me && later > 0 ? "-" : "") p } }'); do
    case $p in -*) LATER="$LATER $p" ;; *) endtree "$p" ;; esac
  done
}
n=0; seen=""
while others; [ -n "$LATER" ] && [ $n -lt 30 ]; do [ $n != 0 ] || seen="$LATER "; n=$((n + 1)); sleep 1; done
for p in $LATER; do case "$seen" in *" $p "*) endtree "${p#-}" ;; esac; done
rm -f "$SPOOL/lines.send"  # agents before 0.6.2 leave the last lines NovaShield has taken in it
: >> "$SPOOL/lines.wait"  # not accepted yet: they stay when the agent is started again
# "off" may have been noted by an agent that did not look whether the rules were gone: they are removed once more
[ "$(cat "$SPOOL/shield.hash" 2>/dev/null)" != off ] || rm -f "$SPOOL/shield.hash"
rmdir "$SPOOL/report.lock" 2>/dev/null

call() {  # METHOD PATH [FILE] -> response body
  if [ -n "${3:-}" ]; then
    # shellcheck disable=SC2086
    curl -fsS --proto =https --max-time 300 $T -H "@$ETC/agent.header" -H "Content-Type: text/plain" -X "$1" --data-binary "@$3" "$URL$2"
  else
    # shellcheck disable=SC2086
    curl -fsS --proto =https --max-time 60 $T -H "@$ETC/agent.header" -X "$1" "$URL$2"
  fi
}
# NovaShield's own certificate: trust exactly this key. Another one, of a reverse proxy in front of it, has to be valid for the address.
trust() {
  T=""
  [ -n "$PIN" ] || return 0
  curl -sS --proto =https --max-time 20 -k --pinnedpubkey "$PIN" -o /dev/null "$URL/healthz" 2>/dev/null
  case $? in 90|2|4) ;; *) T="-k --pinnedpubkey $PIN" ;; esac  # (90: another key, 2 and 4: this curl cannot compare keys)
}
# the gate's agent entry: the access tier in gate.conf applies to everything the agent does for NovaShield
gate() { "$LIB/gate" __agent "${NSIP:--}" "$@"; }
kv() { printf '%s\n' "$2" | sed -n "s/^$1=//p" | head -1; }

# NovaShield keeps what "version" says about this server (tier, limits, shield switched off): said again when that was changed here
settings() { cat "$ETC/gate.conf" 2>/dev/null; [ ! -f "$ETC/shield.disabled" ] || echo off; }
hello() {
  SAID_AT=$(date +%s); NEW=$(settings)
  gate version > "$SPOOL/hello" 2>&1; call POST /api/agent/v1/hello "$SPOOL/hello" >/dev/null && SAID=$NEW
}

log() { if command -v logger >/dev/null 2>&1; then logger -t novashield-agent -- "$*" 2>/dev/null; else echo "novashield-agent: $*" >&2; fi; }
size() { wc -c < "$1" 2>/dev/null || echo 0; }

MAX_BYTES=30000000  # NovaShield takes reports up to 32 MB
busy() {  # a report is being made; a lock older than the longest run is left over from one that was killed
  [ -d "$SPOOL/report.lock" ] || return 1
  [ -n "$(find "$SPOOL/report.lock" -maxdepth 0 -mmin +45 2>/dev/null)" ] || return 0
  rmdir "$SPOOL/report.lock" 2>/dev/null
  return 1
}

without_logs() {  # FILE - empties the log sections: the live stream has those lines
  awk 'NR == 1 { tag = $0; sub(/:.*/, ":", tag) }
    index($0, tag) == 1 { name = substr($0, length(tag) + 1); skip = (name == "web_log" || name == "app_log" || name == "ssh_log"); print; next }
    !skip { print }' "$1" > "$1.small" && mv -f "$1.small" "$1"
}

report() {  # scan|probe
  mkdir "$SPOOL/report.lock" 2>/dev/null || return 0
  m=$1; F=$SPOOL/report.$1; said=""; r=0; max=300
  [ "$m" = scan ] && { r=1; max=1800; }
  c=$(cat "$SPOOL/cursors" 2>/dev/null)
  # shellcheck disable=SC2086
  set -- ${c:-0 0}
  gate collect "$m" "${1:-0}" "${2:-0}" "$r" 0 > "$F" 2>/dev/null &
  p=$!; n=0; why=""
  while kill -0 $p 2>/dev/null; do
    if [ $n -ge $max ]; then endtree $p; why="after $((max / 60)) minutes"; break; fi
    sleep 1; n=$((n + 1))
  done
  # (it always ends with status 0 - anything else means that something on this server ended it)
  [ -n "$why" ] || wait $p || why="by this server"
  if [ -n "$why" ]; then
    # what a probe consists of comes first: a scan that was stopped after it counts as a probe
    tag=$(sed -n '1s/:.*//p' "$F")
    last=$(sed -n "s/^$tag:\([a-z_0-9]*\)\$/\1/p" "$F" | tail -n 1)
    said="the $m was stopped $why (at: ${last:-start})"
    log "$said"
    [ "$m" = probe ] || { date +%s > "$SPOOL/scan.again"; echo "$said" > "$SPOOL/scan.note"; }
    if [ -n "$tag" ] && grep -q "^$tag:processes\$" "$F"; then
      printf '\n%s:notes\n' "$tag" >> "$F"
      m=probe
    else rm -f "$F"; fi
  fi
  # why there is no scan stays on the server's page until there is one: every probe says it again
  if [ "$m" = scan ]; then rm -f "$SPOOL/scan.note"; elif [ -z "$said" ]; then said=$(cat "$SPOOL/scan.note" 2>/dev/null); fi
  # the notes are the last section of the output
  [ -f "$SPOOL/lost" ] && { rm -f "$SPOOL/lost"; said="$said${said:+
}more log lines came in than the agent could send - some are missing, web requests first"; }
  if [ "$(size "$F")" -gt $MAX_BYTES ]; then without_logs "$F"; said="$said${said:+
}the report was too large for NovaShield - sent without the log lines"; fi
  [ -z "$said" ] || [ ! -s "$F" ] || printf '%s\n' "$said" >> "$F"
  if [ -s "$F" ]; then
    R=$(call POST "/api/agent/v1/report?mode=$m" "$F" 2>"$SPOOL/report.err"); rc=$?
    if [ $rc != 0 ] && grep -q ' 413' "$SPOOL/report.err"; then
      without_logs "$F"
      echo "the report was too large for NovaShield - sent without the log lines" >> "$F"
      R=$(call POST "/api/agent/v1/report?mode=$m" "$F" 2>"$SPOOL/report.err"); rc=$?
    fi
    if [ $rc = 0 ]; then
      n=$(kv cursors "$R")
      [ -n "$n" ] && echo "$n" > "$SPOOL/cursors"
    else
      log "the $m report was not accepted: $(tail -n 1 "$SPOOL/report.err")"
      # (429: NovaShield has enough scans of this server for now, the next one is made at the usual time)
      [ "$m" = probe ] || grep -q ' 429' "$SPOOL/report.err" || date +%s > "$SPOOL/scan.again"
    fi
  fi
  rm -f "$F" "$SPOOL/report.err"
  rmdir "$SPOOL/report.lock"
}

# The lines to be sent, shortened to so many bytes: the oldest web requests are left out. Logins, account changes and opened
# traps stay (the newest of them, should they alone be more than half of it).
fit() {  # BYTES
  f=$SPOOL/lines.wait
  [ "$(size "$f")" -gt "$1" ] || return 0
  : > "$SPOOL/lost"
  # (what "tail -c" begins with is no whole line - or the empty one put in front)
  { echo; sed '/^W /d' "$f"; } | tail -c $(($1 / 2)) | tail -n +2 > "$f.cut" &&
    { echo; sed -n '/^W /p' "$f"; } | tail -c $(($1 - $(size "$f.cut"))) | tail -n +2 >> "$f.cut" && mv -f "$f.cut" "$f"
}

shield() {  # wanted hash ("off" = remove the shield) - status 0: that is what is loaded now, 2: nothing was tried
  if [ "$1" = off ]; then
    gate shield-remove >/dev/null 2>&1 || return 1
    echo off > "$SPOOL/shield.hash"; return 0
  fi
  call GET /api/agent/v1/shield > "$SPOOL/shield.data" || return 2  # at the next turn
  gate shield-sync < "$SPOOL/shield.data" > "$SPOOL/shield.out" 2>&1
  rc=$?
  TK=$(sed -n 's/.*token=\([a-z0-9]*\).*/\1/p' "$SPOOL/shield.out" | head -1)
  # keep the new rules only if NovaShield is still reachable through them (else the gate rolls back)
  if [ "$rc" = 0 ] && [ -n "$TK" ] && call POST "/api/agent/v1/shield?hash=$1&status=loaded" "$SPOOL/shield.out" >/dev/null &&
     gate shield-confirm "$TK" >> "$SPOOL/shield.out" 2>&1; then
    echo "$1" > "$SPOOL/shield.hash"; echo "$NSIP" > "$SPOOL/shield.for"
  else
    call POST "/api/agent/v1/shield?hash=$1&status=error" "$SPOOL/shield.out" >/dev/null
    return 1
  fi
}
# Loads or removes the rules when NovaShield wants others than the ones here, and once more when they are gone (a restarted firewall, a
# flush) or NovaShield has another address: looked at every minute. What did not work is tried again after 5 minutes, then after 10, 20 ... 60 - or with the next list.
SHIELD_AT=0; SHIELD_BAD=""; SHIELD_WAIT=0; TABLE_AT=0
keep_shield() {  # wanted hash
  [ ! -f "$ETC/shield.disabled" ] || { rm -f "$SPOOL/shield.hash"; return 0; }  # (shield-off has removed the rules)
  if [ "$1" = "$(cat "$SPOOL/shield.hash" 2>/dev/null)" ]; then
    [ "$1" != off ] && [ $((now - TABLE_AT)) -ge 60 ] || return 0
    TABLE_AT=$now
    locate
    if ! nft list tables 2>/dev/null | grep -qx 'table inet novashield'; then log "the Active Shield rules are gone - loading them again"
    elif [ "$NSIP" = "$(cat "$SPOOL/shield.for" 2>/dev/null)" ]; then return 0; fi
    rm -f "$SPOOL/shield.hash"
  fi
  [ "$1" != "$SHIELD_BAD" ] || [ $((now - SHIELD_AT)) -ge $SHIELD_WAIT ] || return 0
  [ "$1" = "$SHIELD_BAD" ] || SHIELD_WAIT=0
  TABLE_AT=$now
  shield "$1"
  case $? in
    0) SHIELD_BAD=""; SHIELD_WAIT=0 ;;
    1) SHIELD_BAD=$1; SHIELD_AT=$now; SHIELD_WAIT=$((SHIELD_WAIT ? SHIELD_WAIT * 2 : 300)); [ $SHIELD_WAIT -le 3600 ] || SHIELD_WAIT=3600 ;;
  esac
}

SAID=""
trust
hello
# log lines and metrics (heartbeat lines are not needed: every POST is one)
# while NovaShield does not answer up to 16 MB are kept, the last 4 of them for everything but web requests
( n=0
  sh "$LIB/watch.sh" | while IFS= read -r l; do
    case "$l" in H) continue ;; "W "*) max=12000000 ;; *) max=16000000 ;; esac
    [ -f "$SPOOL/lines" ] || n=0
    [ $n -le $max ] || { : > "$SPOOL/lost"; continue; }
    n=$((n + ${#l} + 1))
    printf '%s\n' "$l" >> "$SPOOL/lines"
  done ) &
WATCH=$!
trap 'endtree $WATCH' EXIT  # (without systemd nobody else ends it)
trap 'exit 0' HUP INT TERM  # (the way "systemctl stop" ends it, too: that is no failure of the service)
PROBE_S=300
SCAN_S=21600
LAST_PROBE=0
LAST_SCAN=0
FAILS=0
WANT=0
while :; do
  sleep 3
  [ -f "$LIB/gate" ] || exit 0  # NovaShield was removed from this server
  now=$(date +%s)
  if [ -s "$SPOOL/lines" ]; then
    mv -f "$SPOOL/lines" "$SPOOL/lines.new"; cat "$SPOOL/lines.new" >> "$SPOOL/lines.wait"; rm -f "$SPOOL/lines.new"
  fi
  fit 8000000  # NovaShield takes a little more at once
  if ! R=$(call POST /api/agent/v1/stream "$SPOOL/lines.wait"); then
    fit 4000000  # NovaShield unreachable: keep these lines and try again
    FAILS=$((FAILS + 1))
    [ "$FAILS" -ge 20 ] && { sleep 30; FAILS=0; trust; hello; }
    continue
  fi
  : > "$SPOOL/lines.wait"
  FAILS=0
  p=$(kv probe_s "$R"); case "$p" in ''|*[!0-9]*) ;; *) [ "$p" -ge 30 ] && PROBE_S=$p ;; esac
  s=$(kv scan_s "$R"); case "$s" in ''|*[!0-9]*) ;; *) [ "$s" -ge 900 ] && SCAN_S=$s ;; esac
  h=$(kv shield "$R")
  case "$h" in ''|*[!a-z0-9]*) ;; *) keep_shield "$h" ;; esac
  if [ "$(kv hello "$R")" = 1 ] || { [ $((now - SAID_AT)) -ge 60 ] && [ "$(settings)" != "$SAID" ]; }; then hello; fi
  t=$(cat "$SPOOL/update.tried" 2>/dev/null); case "$t" in ''|*[!0-9]*) t=0 ;; esac
  if [ "$(kv update "$R")" = 1 ] && [ $((now - t)) -ge 3600 ]; then
    echo "$now" > "$SPOOL/update.tried"  # at most one attempt an hour
    : > "$SPOOL/update.out"
    if call GET /api/agent/v1/bundle > "$SPOOL/bundle" && gate update < "$SPOOL/bundle" > "$SPOOL/update.out" 2>&1; then
      rm -f "$SPOOL/bundle"
      log "gate updated: $(tail -n 1 "$SPOOL/update.out")"
      # go on as the new agent, in the same process: it ends what is left of this one, but the log stream has to end before
      endtree $WATCH
      exec sh "$LIB/gate" agent
    fi
    rm -f "$SPOOL/bundle"
    # tell NovaShield why - it shows the reason on the server's page
    why=$(grep -v '^ *$' "$SPOOL/update.out" | tail -1 | tr -cd ' -~' | cut -c1-300)  # (not every busybox knows [:print:])
    { gate version 2>&1; echo "NOVASHIELD-UPDATE-FAILED ${why:-the signed release could not be downloaded}"; } > "$SPOOL/hello"
    call POST /api/agent/v1/hello "$SPOOL/hello" >/dev/null
  fi
  # one report at a time; a scan that did not get through is made again after an hour
  [ "$(kv scan "$R")" = 1 ] && WANT=1
  [ -f "$SPOOL/scan.again" ] && [ $((now - LAST_SCAN)) -ge 3600 ] && WANT=1
  busy && continue
  if [ $WANT = 1 ] || [ $((now - LAST_SCAN)) -ge "$SCAN_S" ]; then
    WANT=0; rm -f "$SPOOL/scan.again"
    LAST_SCAN=$now; LAST_PROBE=$now; report scan &
  elif [ $((now - LAST_PROBE)) -ge "$PROBE_S" ]; then
    LAST_PROBE=$now; report probe &
  fi
done
