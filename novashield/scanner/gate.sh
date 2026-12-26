#!/bin/sh
# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# NovaShield gate: the only program NovaShield's SSH key can start on this server.
#
# The key is bound to this file in authorized_keys (restrict,command="..."), and sudo allows nothing
# but this file. It accepts a fixed set of commands, validates every argument and every line of data,
# and only runs code that is installed here, owned by root. What NovaShield may do is decided on THIS
# server in /etc/novashield/gate.conf - NovaShield can lower its access, never raise it:
#
#   monitor   security audit, health metrics, log stream (read-only)
#   protect   + Active Shield: NovaShield sends blocklist DATA, the ruleset is rendered and validated
#             here, loaded with a dead-man rollback; NovaShield's own address is always allowed
#   manage    + playbooks: scripts run as root, every one logged with its SHA-256 (syslog tag novashield-gate)
#
# As root on this server:  novashield-gate status | set-tier <tier> | set-cover <v4> <v6> | set-pg-min <tcp/s> <conns> <udp/s>
#                          | shield-off | shield-on | self-update <NovaShield URL> | set-updates signed|off | uninstall | agent
#
# Updates of these files are accepted only as a release signed with NovaShield's release key, pinned on this
# server at the first installation (/etc/novashield/release.pub) - NovaShield cannot install code of its own.
# Preview the firewall rules for shield data:  novashield-gate render < data
set -u
umask 022
GATE_VERSION="@@VERSION@@"
LIB=/usr/local/lib/novashield
ETC=/etc/novashield
CONF=$ETC/gate.conf
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
LANG=C
export PATH LC_ALL LANG

conf() { [ -f "$CONF" ] && sed -n "s/^$1=\([A-Za-z0-9_.:\/, -]*\)\$/\1/p" "$CONF" | tail -1; }
MIN4=8                           # broadest networks the shield may block: IPv4 /8, IPv6 /16
MIN6=16
settings() {  # what this server allows; read again when a session has its data (it may have changed while the session waited)
  TIER=$(conf TIER)
  case "$TIER" in monitor|protect|manage) ;; *) TIER=monitor ;; esac
  PROTECT=$(conf PROTECT)        # never-block networks of your own (admin, VPN), comma separated
  CONFIRM_S=$(conf CONFIRM_SECONDS)
  case "$CONFIRM_S" in ''|*[!0-9]*) CONFIRM_S=90 ;; esac
  # All blocked networks together may cover at most as many addresses as one IPv4 /COVER4 and one IPv6 /COVER6
  # network (default: an eighth of all IPv4 addresses, a quarter of a regional registry's IPv6 block). Raise it
  # only here, as root: novashield-gate set-cover 2 12
  COVER4=$(conf COVER4)
  case "$COVER4" in [1-9]|[12][0-9]|3[0-2]) ;; *) COVER4=3 ;; esac
  COVER6=$(conf COVER6)
  case "$COVER6" in [1-9]|[1-9][0-9]|1[01][0-9]|12[0-8]) ;; *) COVER6=14 ;; esac
  # Port Guard limits apply to every address, so they have a lower end: new TCP connections/s, open TCP connections, UDP
  # packets/s per address. Lower values are raised to it. Change it only here, as root: novashield-gate set-pg-min 2 10 100
  PG_MIN=$(conf PG_MIN)
  case "$PG_MIN" in *[!0-9,]*|*,*,*,*|,*|*,,*|*,|????????????????????????*) PG_MIN="" ;; *,*,*) ;; *) PG_MIN="" ;; esac
  [ -n "$PG_MIN" ] || PG_MIN=2,10,100
}
settings
CLIENT=""
SPORT=""                         # port of this server NovaShield's SSH connection came in on
LOCAL=0
AGENT=0

say() { printf '%s\n' "$*"; }
die() { printf 'NOVASHIELD-GATE: %s\n' "$1" >&2; exit "${2:-126}"; }
log() { command -v logger >/dev/null 2>&1 && logger -p auth.notice -t novashield-gate -- "$*" 2>/dev/null; return 0; }
isint() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; [ ${#1} -le 10 ]; }
isip() { case "$1" in ''|*[!0-9a-fA-F:.]*) return 1 ;; esac; [ ${#1} -le 45 ]; }
rank() { case "$1" in monitor) echo 1 ;; protect) echo 2 ;; manage) echo 3 ;; *) echo 9 ;; esac; }
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -c1-64; else openssl dgst -sha256 | sed 's/.*= *//'; fi; }
limit() {  # SECONDS -> LIM: the words that give a command this time limit (none without a timeout tool; busybox before 1.30 wants -t)
  LIM=""
  command -v timeout >/dev/null 2>&1 || return 0
  for t in "timeout -k 5" timeout "timeout -t"; do $t 5 true 2>/dev/null && { LIM="$t $1"; break; }; done
  return 0
}
files_hash() { cat "$LIB/gate" "$LIB/collect.sh" "$LIB/watch.sh" "$LIB/agent.sh" 2>/dev/null | sha; }

need() {  # command -> lowest tier that allows it
  case "$1" in
    version|uptime|ping|collect|watch|render) n=monitor ;;
    lower|uninstall|shield-remove|cleanup) n=monitor ;;  # giving up access and taking back what NovaShield loaded is always allowed
    update) n=monitor ;;  # only signed releases (checked below); the server can switch this off: set-updates off
    shield-sync|shield-confirm|block) n=protect ;;
    run) n=manage ;;
    *) die "unknown command '$1'" 127 ;;
  esac
  [ "$LOCAL" = 1 ] && return 0
  if [ "$(rank "$TIER")" -lt "$(rank "$n")" ]; then
    log "refused '$1': needs tier $n, this server grants $TIER"
    die "'$1' needs access tier '$n' - this server grants NovaShield '$TIER' (as root on the server: novashield-gate set-tier $n)" 77
  fi
}

# A session may wait for its data as long as it likes. Once the data is complete, the tier and the switches of this server are
# read again: set-tier, shield-off and uninstall count for the sessions that are open already.
still_allowed() {  # VERB
  settings
  [ "$LOCAL" = 1 ] || [ -f "$LIB/gate" ] || die "NovaShield was removed from this server" 126
  need "$1"
}
shield_allowed() {  # VERB
  still_allowed "$1"
  [ ! -f "$ETC/shield.disabled" ] || die "the Active Shield was switched off on this server (novashield-gate shield-on enables it again)" 7
}

# Data is stored before it is checked: for at most 10 minutes, and for at most 4 sessions at the same time.
receive() {  # FILE BYTES - stdin -> FILE (made by mktemp: $ETC/<kind>.XXXXXX)
  k=${1##*/}; k=${k%.*}
  find "$ETC" -maxdepth 1 -name "$k.*" -mmin +60 -exec rm -rf {} \; 2>/dev/null  # left over from a session that was killed
  n=0; for x in "$ETC/$k".??????; do n=$((n + 1)); done
  [ $n -le 4 ] || die "other sessions are sending the same kind of data right now - try again in a few minutes" 5
  limit 600
  # shellcheck disable=SC2086
  $LIM head -c $(($2 + 1)) > "$1"
  case $? in 0) ;; 124|137|143) die "the data did not arrive within 10 minutes" 5 ;; *) die "could not store the data (is the disk full?)" 5 ;; esac
  [ ! -f "$1" ] || [ "$(wc -c < "$1")" -le "$2" ] || die "refused: more than $(($2 / 1000000)) MB of data" 4
}

# ------------------------------------------------------------------------------------------ info
cmd_version() {
  forced=0
  [ -n "${SSH_ORIGINAL_COMMAND+x}" ] && forced=1
  fr=""
  [ -r "${HOME:-/nonexistent}/.ssh/authorized_keys" ] && \
    fr=$(grep -F "command=\"$LIB/gate\"" "$HOME/.ssh/authorized_keys" 2>/dev/null | sed -n 's/.*from="\([^"]*\)".*/\1/p' | head -1)
  # pg=<lowest Port Guard limits>: this gate also understands port ranges (27015-27020)
  # removes=1: shield-remove and cleanup work at every tier
  # shield=<gate version that rendered the confirmed ruleset> | old (rendered before gates recorded it) | - (none)
  sg=-
  if [ -s "$ETC/shield.gate" ]; then sg=$(tr -cd 'a-z0-9' < "$ETC/shield.gate" | cut -c1-32); elif [ -s "$ETC/shield.nft" ]; then sg=old; fi
  rs=$(cat "$ETC/release.seq" 2>/dev/null); isint "${rs:-x}" || rs=-
  up=$(conf UPDATES); [ "$up" = off ] || up=signed
  [ "$up" = signed ] && [ -s "$ETC/release.pub" ] && [ "$(sig_tool)" = none ] && up=nocheck  # cannot check signatures
  say "NOVASHIELD-GATE version=$GATE_VERSION tier=$TIER forced=$forced user=$(id -un 2>/dev/null) from=${fr:--} files=$(files_hash) cover=$COVER4,$COVER6 pg=$PG_MIN removes=1 shield=${sg:--} release=$(release_id) seq=$rs updates=$up"
  if [ "$(id -u)" = 0 ]; then say "root=ok"; else
    sudo -n "$LIB/gate" __root - ping 2>&1 | head -3
    # any other sudo rule that gives this account full root makes the gate pointless - NovaShield reports it
    sudo -n -l 2>/dev/null | grep -qE '\) *([A-Z_]+: *)*ALL *$' && say "sudo=full"
  fi
  [ -f "$ETC/shield.disabled" ] && say "shield=disabled-on-host"
  return 0
}

cmd_status() {
  cmd_version
  if command -v nft >/dev/null 2>&1 && nft list table inet novashield >/dev/null 2>&1; then
    say "shield: active ($(nft list set inet novashield block4 2>/dev/null | grep -c '\.') IPv4 block lines)"
  else
    say "shield: not loaded"
  fi
  [ -f "$ETC/shield.token" ] && say "shield: a change is waiting for NovaShield's confirmation"
  return 0
}

# ------------------------------------------------------------------------------------------ monitor
cmd_collect() {  # MODE SINCE_SSH SINCE_WEB REFRESH TRIVY
  case "${1:-}" in scan|probe) ;; *) die "collect: mode must be scan or probe" ;; esac
  for a in "${2:-0}" "${3:-0}" "${4:-0}" "${5:-0}"; do isint "$a" || die "collect: invalid number"; done
  [ -f "$LIB/collect.sh" ] || die "collector missing - reinstall the gate" 5
  # NovaShield waits 2 minutes for a probe and 15 for a scan: a collector that hangs does not stay behind after that (the
  # agent watches its collector itself)
  MAX=125; [ "$1" = scan ] && MAX=905
  LIM=""; [ "$AGENT" = 1 ] || limit $MAX
  # shellcheck disable=SC2086
  exec env NS_MODE="$1" NS_SINCE_SSH="${2:-0}" NS_SINCE_WEB="${3:-0}" NS_REFRESH="${4:-0}" NS_TRIVY="${5:-0}" \
    NS_SSH_CLIENT="${CLIENT:-} 0 0" NS_GATE="$GATE_VERSION" NS_TIER="$TIER" $LIM sh "$LIB/collect.sh"
}

cmd_watch() {
  [ -f "$LIB/watch.sh" ] || die "stream script missing - reinstall the gate" 5
  exec sh "$LIB/watch.sh"
}

# ------------------------------------------------------------------------------------------ protect
# Shield data (stdin, one item per line) - anything else is refused:
#   mode drop|observe        ratelimit 0|1        invalid 0|1        ssh_ports 22,2222
#   allow4|block4 <IPv4 or CIDR>    allow6|block6 <IPv6 or CIDR>
#   pg tcp <ports> <new connections/s> <max connections>      pg udp <ports> <packets/s>      ports: 80,443,27015-27020
SSHD_PORTS=""                    # the login limit applies to these ports only (empty: to all ports in the data)
render() {
  awk -v client="$CLIENT" -v protect="$PROTECT" -v min4="$MIN4" -v min6="$MIN6" -v cover4="$COVER4" -v cover6="$COVER6" \
    -v pgmin="$PG_MIN" -v sshd="$SSHD_PORTS" '
  function fail(m) { if (!bad) printf "NOVASHIELD-GATE: refused line %d: %s\n", NR, m > "/dev/stderr"; bad = 1; exit 1 }
  function v4(s,   a, o, n, i) {
    if (s !~ /^[0-9.]+(\/[0-9]+)?$/) return 0
    n = split(s, a, "/"); if (split(a[1], o, ".") != 4) return 0
    for (i = 1; i <= 4; i++) if (o[i] == "" || length(o[i]) > 3 || o[i] + 0 > 255) return 0
    if (n == 2 && (a[2] + 0 > 32 || a[2] + 0 < min4)) return 0
    return 1
  }
  function v6(s,   a, n) {
    if (s !~ /^[0-9a-fA-F:]+(\/[0-9]+)?$/ || s !~ /:/) return 0
    n = split(s, a, "/"); if (length(a[1]) > 39 || gsub(/::/, "::", a[1]) > 1) return 0
    if (n == 2 && (a[2] + 0 > 128 || a[2] + 0 < min6)) return 0
    return 1
  }
  # "443,80,27015-27020" -> "80,443,27015-27020": sorted, overlapping parts joined (nft refuses those); "" = not valid
  function ports(s, ranges,   p, q, lo, hi, n, m, i, j, k, x, y, out) {
    if (s !~ /^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$/) return ""
    n = split(s, p, ","); if (n > 30) return ""
    for (i = 1; i <= n; i++) {
      k = split(p[i], q, "-"); x = q[1] + 0; y = (k == 2 ? q[2] : q[1]) + 0
      if ((k == 2 && !ranges) || length(p[i]) > 11 || x < 1 || y > 65535 || x > y) return ""
      for (j = i; j > 1 && lo[j - 1] > x; j--) { lo[j] = lo[j - 1]; hi[j] = hi[j - 1] }
      lo[j] = x; hi[j] = y
    }
    for (i = 1; i <= n; i++) if (m && lo[i] <= hi[m]) { if (hi[i] > hi[m]) hi[m] = hi[i] } else { m++; lo[m] = lo[i]; hi[m] = hi[i] }
    for (i = 1; i <= m; i++) out = out (i > 1 ? "," : "") lo[i] (hi[i] > lo[i] ? "-" hi[i] : "")
    return out
  }
  function atleast(v, min, what) {
    if (v + 0 >= min + 0) return v + 0
    notes = notes "# note: Port Guard rule " (npg + 1) ": " what " raised from " v " to " min ", the minimum of this server (set-pg-min)\n"
    return min + 0
  }
  function num(s, lo, hi) { return s ~ /^[0-9]+$/ && length(s) <= 7 && s + 0 >= lo && s + 0 <= hi }
  function add(set, v) { if (cnt[set] >= 500000) fail("too many entries"); el[set] = el[set] (cnt[set]++ ? ", " : "") v }
  function size(v, bits,   a) { return split(v, a, "/") == 2 ? P2[bits - a[2]] : 1 }
  function elements(set) { return cnt[set] ? " elements = { " el[set] " };" : "" }
  BEGIN { mode = "drop"; rl = 0; inv = 0; sshp = "22"; npg = 0; split(pgmin, low, ",")
    P2[0] = 1; for (i = 1; i <= 128; i++) P2[i] = 2 * P2[i - 1] }  # (some busybox builds have no powers)
  /^[ \t]*$/ { next }
  NF > 5 { fail("too many fields") }
  $1 == "mode" { if ($2 != "drop" && $2 != "observe") fail("mode"); mode = $2; next }
  $1 == "ratelimit" { if ($2 != "0" && $2 != "1") fail("ratelimit"); rl = $2 + 0; next }
  $1 == "invalid" { if ($2 != "0" && $2 != "1") fail("invalid"); inv = $2 + 0; next }
  $1 == "ssh_ports" { sshp = ports($2, 0); if (sshp == "") fail("ports"); next }
  $1 == "allow4" || $1 == "block4" { if (NF != 2 || !v4($2)) fail("not an IPv4 address/network, or broader than /" min4); add($1, $2)
    if ($1 == "block4" && (c4 += size($2, 32)) > P2[32 - cover4]) fail("the blocked IPv4 networks add up to more than a /" cover4 " (novashield-gate set-cover)"); next }
  $1 == "allow6" || $1 == "block6" { if (NF != 2 || !v6($2)) fail("not an IPv6 address/network, or broader than /" min6); add($1, $2)
    if ($1 == "block6" && (c6 += size($2, 128)) > P2[128 - cover6]) fail("the blocked IPv6 networks add up to more than a /" cover6 " (novashield-gate set-cover)"); next }
  $1 == "pg" && $2 == "tcp" { if (NF != 5 || (p = ports($3, 1)) == "" || !num($4, 1, 100000) || !num($5, 0, 100000)) fail("port guard")
    if (npg >= 20) fail("too many port guard rules")
    pgr[npg] = atleast($4, low[1], "new connections/s"); pgc[npg] = ($5 + 0 ? atleast($5, low[2], "open connections") : 0)
    pgt[npg] = "tcp"; pgp[npg++] = p; next }
  $1 == "pg" && $2 == "udp" { if (NF != 4 || (p = ports($3, 1)) == "" || !num($4, 1, 10000000)) fail("port guard")
    if (npg >= 20) fail("too many port guard rules")
    pgr[npg] = atleast($4, low[3], "packets/s"); pgt[npg] = "udp"; pgp[npg++] = p; next }
  { fail("unknown item") }
  END {
    if (bad) exit 1
    # NovaShield itself and the networks protected on this server can never be blocked
    if (v4(client)) add("allow4", client); else if (v6(client)) add("allow6", client)
    gsub(/[ \t]/, "", protect); np = split(protect, pr, ","); for (i = 1; i <= np; i++) { if (v4(pr[i])) add("allow4", pr[i]); else if (v6(pr[i])) add("allow6", pr[i]) }
    D = (mode == "observe") ? "" : " drop"
    if (sshd != "") {  # only ports the SSH server of this machine uses
      n = split(sshp, sp, ","); sshp = ""
      for (i = 1; i <= n; i++) if (index("," sshd ",", "," sp[i] ",")) sshp = sshp (sshp == "" ? "" : ",") sp[i]
      if (sshp == "") rl = 0
    }
    gsub(",", ", ", sshp)
    print "table inet novashield"
    print "delete table inet novashield"
    print "table inet novashield {"
    print "  set allow4 { type ipv4_addr; flags interval; auto-merge;" elements("allow4") " }"
    print "  set allow6 { type ipv6_addr; flags interval; auto-merge;" elements("allow6") " }"
    print "  set block4 { type ipv4_addr; flags interval; auto-merge;" elements("block4") " }"
    print "  set block6 { type ipv6_addr; flags interval; auto-merge;" elements("block6") " }"
    print "  set rt4 { type ipv4_addr; size 65536; flags timeout; }"
    print "  set rt6 { type ipv6_addr; size 65536; flags timeout; }"
    if (rl) {
      print "  set sshm4 { type ipv4_addr; flags dynamic,timeout; timeout 2m; }"
      print "  set sshm6 { type ipv6_addr; flags dynamic,timeout; timeout 2m; }"
    }
    for (i = 0; i < npg; i++) {
      if (pgt[i] == "tcp") {
        printf "  set pg%dr4 { type ipv4_addr; flags dynamic,timeout; timeout 1m; }\n  set pg%dr6 { type ipv6_addr; flags dynamic,timeout; timeout 1m; }\n", i, i
        if (pgc[i] > 0) printf "  set pg%dc4 { type ipv4_addr; flags dynamic; }\n  set pg%dc6 { type ipv6_addr; flags dynamic; }\n", i, i
      } else printf "  set pg%du4 { type ipv4_addr; flags dynamic,timeout; timeout 1m; }\n  set pg%du6 { type ipv6_addr; flags dynamic,timeout; timeout 1m; }\n", i, i
    }
    # after conntrack (-200): answers to connections this server opened itself (DNS, updates, ACME) always pass
    print "  chain prerouting {"
    print "    type filter hook prerouting priority -190; policy accept;"
    print "    iif \"lo\" accept"
    print "    ip saddr @allow4 accept"
    print "    ip6 saddr @allow6 accept"
    print "    ct direction reply accept"
    print "    ip saddr @block4 counter" D
    print "    ip6 saddr @block6 counter" D
    print "    ip saddr @rt4 counter" D
    print "    ip6 saddr @rt6 counter" D
    print "  }"
    print "  chain input {"
    print "    type filter hook input priority -5; policy accept;"
    print "    iif \"lo\" accept"
    print "    ip saddr @allow4 accept"
    print "    ip6 saddr @allow6 accept"
    if (inv) print "    ct state invalid counter" D
    if (rl) {
      print "    tcp dport { " sshp " } ct state new add @sshm4 { ip saddr limit rate over 10/minute burst 10 packets } counter" D
      print "    tcp dport { " sshp " } ct state new add @sshm6 { ip6 saddr limit rate over 10/minute burst 10 packets } counter" D
    }
    print "  }"
    if (npg) {
      # after conntrack (-200), before Docker DNAT (-100): protects host and container ports alike
      print "  chain portguard {"
      print "    type filter hook prerouting priority -150; policy accept;"
      print "    iif \"lo\" accept"
      print "    ip saddr @allow4 accept"
      print "    ip6 saddr @allow6 accept"
      print "    ct direction reply accept"  # a range can cover the ports this server uses for its own connections
      # only what is addressed to this server (published container ports are): not what it forwards for its containers and networks
      print "    fib daddr type != local accept"
      for (i = 0; i < npg; i++) {
        p = pgp[i]; gsub(",", ", ", p); r = pgr[i]
        if (pgt[i] == "tcp") {
          printf "    tcp dport { %s } ct state new add @pg%dr4 { ip saddr limit rate over %d/second burst %d packets } counter%s comment \"pg%d rate\"\n", p, i, r, r * 2, D, i
          printf "    tcp dport { %s } ct state new add @pg%dr6 { ip6 saddr limit rate over %d/second burst %d packets } counter%s comment \"pg%d rate6\"\n", p, i, r, r * 2, D, i
          if (pgc[i] > 0) {
            printf "    tcp dport { %s } ct state new add @pg%dc4 { ip saddr ct count over %d } counter%s comment \"pg%d conns\"\n", p, i, pgc[i], D, i
            printf "    tcp dport { %s } ct state new add @pg%dc6 { ip6 saddr ct count over %d } counter%s comment \"pg%d conns6\"\n", p, i, pgc[i], D, i
          }
        } else {
          printf "    udp dport { %s } add @pg%du4 { ip saddr limit rate over %d/second burst %d packets } counter%s comment \"pg%d pps\"\n", p, i, r, r * 2, D, i
          printf "    udp dport { %s } add @pg%du6 { ip6 saddr limit rate over %d/second burst %d packets } counter%s comment \"pg%d pps6\"\n", p, i, r, r * 2, D, i
        }
      }
      print "  }"
    }
    print "}"
    printf "%s", notes
  }'
}

sshd_ports() {  # ports the SSH server here uses (its own settings, and where NovaShield's connection came in), comma separated
  { sshd -T 2>/dev/null || { cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null; echo "port 22"; }; } | \
    awk -v own="$SPORT" '{ k = tolower($1) } k == "port" { p = $2 } k == "listenaddress" { n = split($2, a, ":"); p = a[n] }
      p ~ /^[0-9]+$/ { l = l (l == "" ? "" : ",") p } { p = "" } END { print l (own == "" ? "" : (l == "" ? "" : ",") own) }'
}

token() {
  if command -v od >/dev/null 2>&1; then od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n'
  else tr -dc 'a-f0-9' < /proc/sys/kernel/random/uuid 2>/dev/null | cut -c1-16; fi
}

persist() {  # make the confirmed ruleset survive reboots (systemd)
  [ -d /run/systemd/system ] || return 0
  [ -f /etc/systemd/system/novashield-shield.service ] && return 0
  cat > /etc/systemd/system/novashield-shield.service <<UNIT
[Unit]
Description=NovaShield Active Shield blocklist
After=network-pre.target nftables.service
Wants=network-pre.target
ConditionPathExists=$ETC/shield.nft
ConditionPathExists=!$ETC/shield.disabled

[Service]
Type=oneshot
ExecStart=$(command -v nft) -f $ETC/shield.nft
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload >/dev/null 2>&1 && systemctl enable novashield-shield.service >/dev/null 2>&1
  return 0
}

cmd_shield_sync() {  # ruleset data on stdin
  command -v nft >/dev/null 2>&1 || die "nft (nftables) is not installed" 3
  shield_allowed shield-sync
  mkdir -p "$ETC" && chmod 755 "$ETC"
  D=$(mktemp "$ETC/.shield.XXXXXX") || die "mktemp failed" 5
  trap 'rm -f "$D" "$D.nft" "$D.token"' EXIT
  trap 'exit 1' HUP INT TERM
  receive "$D" 80000000  # 500,000 entries in each of the four lists need less
  shield_allowed shield-sync
  [ "$LOCAL" = 1 ] || SSHD_PORTS=$(sshd_ports)
  ( umask 077; : > "$D.nft" )  # nft lists the rules for root only, and so does this file (shield.pending, then shield.nft)
  if ! render < "$D" > "$D.nft"; then log "refused invalid shield data from ${CLIENT:-?}"; die "refused: invalid shield data" 4; fi
  if ! nft -c -f "$D.nft" 2>/dev/null; then
    sed -i '/^    fib daddr type /d' "$D.nft"  # not every older kernel and nft has it: Port Guard then counts forwarded connections as well
    nft -c -f "$D.nft" || die "ruleset validation failed" 4
  fi
  TK=$(token)
  [ -n "$TK" ] || TK="t$(date +%s)"
  # without the token there is no way back: written before the rules are loaded
  echo "$TK" > "$D.token" && [ "$(cat "$D.token")" = "$TK" ] || die "could not write to $ETC (is the disk full?)" 5
  nft -f "$D.nft" || die "loading the ruleset failed" 5
  mv -f "$D.nft" "$ETC/shield.pending"
  echo "$GATE_VERSION" > "$ETC/shield.pending.gate"
  mv -f "$D.token" "$ETC/shield.token"
  # Dead-man switch: unless a NEW NovaShield connection confirms within CONFIRM_SECONDS, the last confirmed
  # ruleset comes back (or the table is removed when there is none).
  RB="if [ \"\$(cat $ETC/shield.token 2>/dev/null)\" = $TK ]; then if [ -s $ETC/shield.nft ]; then nft -f $ETC/shield.nft; else nft delete table inet novashield; fi; rm -f $ETC/shield.token $ETC/shield.pending $ETC/shield.pending.gate; logger -t novashield-gate 'shield change was not confirmed - rolled back' 2>/dev/null; fi"
  if [ -d /run/systemd/system ] && command -v systemd-run >/dev/null 2>&1 && \
     systemd-run --quiet --unit="novashield-rollback-$TK" --on-active="${CONFIRM_S}s" /bin/sh -c "$RB" >/dev/null 2>&1; then
    :
  else
    nohup /bin/sh -c "sleep $CONFIRM_S; $RB" >/dev/null 2>&1 &
  fi
  # switched off, lowered or removed while the rules were being loaded: they go again
  ( shield_allowed shield-sync ) || { cmd_shield_remove >/dev/null; exit 7; }
  log "shield ruleset loaded from ${CLIENT:-?}, waiting for confirmation ($TK)"
  sed -n 's/^# note: /NOVASHIELD: /p' "$ETC/shield.pending" 2>/dev/null
  say "NOVASHIELD: shield loaded - confirm token=$TK within ${CONFIRM_S}s"
}

cmd_shield_confirm() {
  case "${1:-}" in ''|*[!a-z0-9]*) die "invalid token" ;; esac
  shield_allowed shield-confirm
  [ "$(cat "$ETC/shield.token" 2>/dev/null)" = "$1" ] || die "no change waiting for this token (rolled back already?)" 6
  mv -f "$ETC/shield.pending" "$ETC/shield.nft"
  if [ -f "$ETC/shield.pending.gate" ]; then mv -f "$ETC/shield.pending.gate" "$ETC/shield.gate"; else rm -f "$ETC/shield.gate"; fi
  rm -f "$ETC/shield.token"
  command -v systemctl >/dev/null 2>&1 && systemctl stop "novashield-rollback-$1.timer" >/dev/null 2>&1
  persist
  # switched off or lowered while the rules were being confirmed: they go again
  ( shield_allowed shield-confirm ) || { cmd_shield_remove >/dev/null; exit 7; }
  say "NOVASHIELD: shield confirmed ($(grep -c . "$ETC/shield.nft") lines)"
}

cmd_shield_remove() {
  err=""
  if command -v nft >/dev/null 2>&1; then
    err=$(nft delete table inet novashield 2>&1)
    nft list tables 2>/dev/null | grep -qx 'table inet novashield' || err=""  # (there was none, or it is gone)
  fi
  if [ -f /etc/systemd/system/novashield-shield.service ]; then
    systemctl disable novashield-shield.service >/dev/null 2>&1
    rm -f /etc/systemd/system/novashield-shield.service
    systemctl daemon-reload >/dev/null 2>&1
  fi
  rm -f "$ETC/shield.nft" "$ETC/shield.pending" "$ETC/shield.token" "$ETC/shield.gate" "$ETC/shield.pending.gate"
  [ -z "$err" ] || { say "NOVASHIELD: the firewall rules could not be removed: $(printf '%s\n' "$err" | head -1)"; return 5; }
  say "NOVASHIELD: shield removed"
}

cmd_block() {  # SECONDS IP [IP ...]  (instant blocks between syncs)
  isint "${1:-}" && [ "$1" -ge 1 ] && [ "$1" -le 2592000 ] || die "block: seconds"
  s=$1; shift
  [ $# -ge 1 ] && [ $# -le 500 ] || die "block: 1-500 addresses"
  [ ! -f "$ETC/shield.disabled" ] || die "the Active Shield is switched off on this server" 7
  nft list table inet novashield >/dev/null 2>&1 || die "shield table not loaded" 6
  e4=""; e6=""
  for ip in "$@"; do
    isip "$ip" || die "block: invalid address"
    [ "$ip" = "$CLIENT" ] && continue
    case "$ip" in *:*) e6="$e6${e6:+, }$ip timeout ${s}s" ;; *) e4="$e4${e4:+, }$ip timeout ${s}s" ;; esac
  done
  [ -n "$e4" ] && { nft add element inet novashield rt4 "{ $e4 }" || exit 5; }
  [ -n "$e6" ] && { nft add element inet novashield rt6 "{ $e6 }" || exit 5; }
  return 0
}

cmd_cleanup() {
  cmd_shield_remove; rc=$?
  command -v nft >/dev/null 2>&1 && nft delete table inet novashield_isolate 2>/dev/null
  return $rc
}

# ------------------------------------------------------------------------------------------ signed updates
# id of the pinned release key: first 16 hex digits of the SHA-256 of the key (DER)
# Ed25519 signatures: OpenSSL 3 checks them itself. OpenSSL 1.1.1 (Ubuntu 20.04, Debian 11, RHEL 8, Synology DSM 7)
# has no command for it - there python3 checks them, with the verification of RFC 8032 (section 5.1.7) below.
py3() { for p in python3 /usr/libexec/platform-python; do command -v "$p" 2>/dev/null && return 0; done; return 1; }
sig_tool() {  # openssl | python | none
  if openssl pkeyutl -help 2>&1 | grep -q -- -rawin; then echo openssl; elif py3 >/dev/null; then echo python; else echo none; fi
}
sig_ok() {  # PUBLIC-KEY-PEM FILE SIGNATURE -> 0 valid, 1 not valid, 2 nothing here can check it
  case "$(sig_tool)" in
    openssl) openssl pkeyutl -verify -pubin -inkey "$1" -rawin -in "$2" -sigfile "$3" >/dev/null 2>&1 || return 1 ;;
    python) "$(py3)" -I -S - "$1" "$2" "$3" >/dev/null 2>&1 <<'NSPY' || return 1
import base64, hashlib, sys
p = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p - 2, p) % p
I = pow(2, (p - 1) // 4, p)
def x_of(y, sign):
    if y >= p:
        return None
    x2 = (y * y - 1) * pow(d * y * y + 1, p - 2, p) % p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p:
        x = x * I % p
    if (x * x - x2) % p:
        return None
    return p - x if (x & 1) != sign else x
def add(P, Q):
    a = (P[1] - P[0]) * (Q[1] - Q[0]) % p
    b = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    c = 2 * P[3] * Q[3] * d % p
    e = 2 * P[2] * Q[2] % p
    E, F, G, H = b - a, e - c, e + c, b + a
    return (E * F % p, G * H % p, F * G % p, E * H % p)
def mul(s, P):
    Q = (0, 1, 1, 0)
    while s:
        if s & 1:
            Q = add(Q, P)
        P = add(P, P)
        s >>= 1
    return Q
def point(b):
    y = int.from_bytes(b, "little")
    x = x_of(y & (1 << 255) - 1, y >> 255)
    return None if x is None else (x, y & (1 << 255) - 1, 1, x * (y & (1 << 255) - 1) % p)
def same(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0
gy = 4 * pow(5, p - 2, p) % p
B = (x_of(gy, 0), gy, 1, x_of(gy, 0) * gy % p)
pem, msg, sig = (open(f, "rb").read() for f in sys.argv[1:4])
der = base64.b64decode(b"".join(l.strip() for l in pem.splitlines() if l.strip() and not l.startswith(b"-----")), validate=True)
if len(der) != 44 or der[:12] != bytes.fromhex("302a300506032b6570032100") or len(sig) != 64:
    sys.exit(1)
A, R, s = point(der[12:]), point(sig[:32]), int.from_bytes(sig[32:], "little")
if A is None or R is None or s >= L:
    sys.exit(1)
h = int.from_bytes(hashlib.sha512(sig[:32] + der[12:] + msg).digest(), "little") % L
sys.exit(0 if same(mul(s, B), add(R, mul(h, A))) else 1)
NSPY
      ;;
    *) return 2 ;;
  esac
}

release_id() {
  r=""
  [ -s "$ETC/release.pub" ] && command -v openssl >/dev/null 2>&1 && \
    r=$(openssl pkey -pubin -in "$ETC/release.pub" -outform DER 2>/dev/null | sha | cut -c1-16)
  echo "${r:--}"
}

cmd_update() {  # FILE: signed release bundle - manifest, Ed25519 signature, files (base64)
  [ "$(conf UPDATES)" = off ] && die "updates are switched off on this server (as root: novashield-gate set-updates signed)" 77
  [ -s "$ETC/release.pub" ] || die "no release key pinned on this server - update once with the installer as root" 6
  command -v openssl >/dev/null 2>&1 || die "openssl is required to check signed updates" 3
  W=$(mktemp -d "$ETC/.update.XXXXXX") || die "mktemp failed" 5
  trap 'rm -rf "$W"' EXIT
  awk -v dir="$W" '
    function fail(m) { if (!bad) print "NOVASHIELD-GATE: refused update: " m > "/dev/stderr"; bad = 1; exit 1 }
    NR > 200000 { fail("too large") }
    /^NSB1 / {
      if (out != "") close(out)
      out = ""
      if ($2 == "manifest" && NF == 2 && !m) { out = dir "/manifest"; m = 1; next }
      if ($2 == "signature" && NF == 3 && $3 ~ /^[A-Za-z0-9+\/=]+$/ && !s) { print $3 > (dir "/sig.b64"); close(dir "/sig.b64"); s = 1; next }
      if ($2 == "file" && NF == 3 && ($3 == "gate" || $3 == "collect.sh" || $3 == "watch.sh" || $3 == "agent.sh") && !seen[$3]++) { out = dir "/" $3 ".b64"; next }
      if ($2 == "end" && NF == 2) { done = 1; exit 0 }
      fail("unexpected line " NR)
    }
    { if (out == "") fail("data outside a section"); print > out }
    END { if (bad) exit 1; if (!done || !m || !s) { print "NOVASHIELD-GATE: refused update: incomplete bundle" > "/dev/stderr"; exit 1 } }
  ' "$1" || die "refused update: not a valid release bundle" 4
  openssl base64 -d -A -in "$W/sig.b64" -out "$W/sig" 2>/dev/null || die "refused update: unreadable signature" 4
  sig_ok "$ETC/release.pub" "$W/manifest" "$W/sig"; rc=$?
  [ "$rc" = 2 ] && die "cannot check the signature here: $(openssl version 2>/dev/null | cut -d' ' -f1-2) is older than 3.0 and python3 is missing - install python3, or update with the installer as root" 3
  if [ "$rc" != 0 ]; then
    log "refused an update whose signature does not match the pinned release key (from ${CLIENT:-root on this server})"
    die "refused update: the signature does not match this server's release key $(release_id)" 4
  fi
  # the manifest is signed: from here on its content is the release key holder's
  [ "$(head -1 "$W/manifest")" = "novashield-gate-release 1" ] || die "refused update: unknown release format" 4
  NV=$(awk '$1 == "version" && NF == 2 && $2 ~ /^[a-z0-9]+$/ { print $2; exit }' "$W/manifest")
  NSEQ=$(awk '$1 == "seq" && NF == 2 { print $2; exit }' "$W/manifest")
  isint "${NSEQ:-x}" && [ -n "$NV" ] || die "refused update: incomplete release manifest" 4
  CUR=$(cat "$ETC/release.seq" 2>/dev/null); isint "${CUR:-x}" || CUR=0
  if [ "$NV" = "$GATE_VERSION" ] && [ "$NSEQ" -le "$CUR" ]; then say "NOVASHIELD: gate $NV is already installed"; return 0; fi
  [ "$NSEQ" -gt "$CUR" ] || die "refused update: release $NSEQ is not newer than the installed release $CUR" 4
  for f in gate collect.sh watch.sh agent.sh; do
    want=$(awk -v f="$f" '$1 == "file" && $2 == f && $3 ~ /^[0-9a-f]+$/ && length($3) == 64 { print $3; exit }' "$W/manifest")
    [ -n "$want" ] && [ -s "$W/$f.b64" ] || die "refused update: $f missing" 4
    openssl base64 -d -in "$W/$f.b64" -out "$W/$f" 2>/dev/null || die "refused update: $f unreadable" 4
    [ "$(sha < "$W/$f")" = "$want" ] || die "refused update: $f does not match the signed release" 4
  done
  for f in gate collect.sh watch.sh agent.sh; do
    cp "$W/$f" "$LIB/.$f.new" && chown 0:0 "$LIB/.$f.new" && chmod 644 "$LIB/.$f.new" || die "installing $f failed" 5
  done
  chmod 755 "$LIB/.gate.new"
  # new files, running copies keep theirs; the gate last: an update that is interrupted still reports the old version and is made again
  for f in collect.sh watch.sh agent.sh gate; do mv -f "$LIB/.$f.new" "$LIB/$f"; done
  echo "$NSEQ" > "$W/seq" && [ "$(cat "$W/seq")" = "$NSEQ" ] && mv -f "$W/seq" "$ETC/release.seq"
  log "gate updated to $NV (signed release $NSEQ) by ${CLIENT:-root on this server}"
  say "NOVASHIELD: gate updated to $NV (signed release $NSEQ, key $(release_id))"
}

# ------------------------------------------------------------------------------------------ manage
cmd_run() {  # script on stdin, runs as root
  T=$(mktemp) || die "mktemp failed" 5
  trap 'rm -f "$T"' EXIT
  cat > "$T" || die "could not store the script (is the disk full?) - nothing was run" 5
  still_allowed run
  log "run script sha256=$(sha < "$T") ($(wc -c < "$T" | tr -d ' ') bytes) from ${CLIENT:-?}"
  # the script may use the gate itself (e.g. set-tier) - as root, not as the sudo caller
  ( unset SUDO_UID SUDO_GID SUDO_USER SUDO_COMMAND; NS_SSH_CLIENT="${CLIENT:-} 0 0" sh "$T" )
  exit $?
}

# ------------------------------------------------------------------------------------------ whose account
# The installer locks the password of NovaShield's account, limits its sudo to the gate and lets root own its home. It does that only
# with an account of NovaShield's own: a new one, or one that nobody else can be using. "new", "own", or what shows that it is somebody's.
password_of() {  # ACCOUNT -> "none", "set" or "locked" (there is one, but it is locked)
  awk -F: -v u="$1" '$1 == u { p = $2; n = sub(/^!+/, "", p); r = (p ~ /^\*/ || (n && p == "")) ? "none" : (n ? "locked" : "set") } END { print (r == "" ? "set" : r) }' /etc/shadow 2>/dev/null
}
whose() {  # ACCOUNT [KEY]
  id "$1" >/dev/null 2>&1 || { say new; return 0; }
  w=""
  h=$(awk -F: -v u="$1" '$1 == u { print $6 }' /etc/passwd)
  [ "$(awk -F: -v u="$1" '$1 == u { print $3 }' /etc/passwd)" != 0 ] || w="$w, it is root"
  case "$(password_of "$1")" in none) ;; locked) w="$w, it has a password (locked)" ;; *) w="$w, it has a password" ;; esac
  case "$(awk -F: -v u="$1" '$1 == u { print $7 }' /etc/passwd)" in ''|*/sh|*/bash|*/ash|*/dash) ;; */nologin|*/false) w="$w, it is an account of the system" ;; *) w="$w, it has a shell of its own" ;; esac
  for g in $(id -nG "$1" 2>/dev/null); do
    case "$g" in root|sudo|wheel|admin|adm|docker|lxd|incus-admin) w="$w, it is in the group $g" ;; esac
  done
  for f in /etc/sudoers /etc/sudoers.d/*; do
    [ -f "$f" ] || continue
    if [ "$f" = "/etc/sudoers.d/$1" ]; then  # the rules NovaShield's own setups write
      grep -v '^[[:space:]]*\(#\|$\)' "$f" | grep -qvE "^[[:space:]]*(Defaults:$1[[:space:]]|$1[[:space:]]+ALL[[:space:]]*=[[:space:]]*\((root|ALL|ALL:ALL)\)[[:space:]]*NOPASSWD:[[:space:]]*(ALL|$LIB/gate)[[:space:]]*\$)"
    else grep -qE "^[[:space:]]*$1[[:space:]]" "$f"; fi && w="$w, it has sudo rules of its own ($f)"
  done
  if [ -z "$h" ] || [ "$h" = / ] || [ -L "$h" ] || [ "$(awk -F: -v h="$h" '$6 == h' /etc/passwd | wc -l)" -gt 1 ]; then w="$w, it has no home directory of its own"
  else
    for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
      [ -e "$f" ] || [ -L "$f" ] || continue
      if [ -L "$h/.ssh" ] || [ -L "$f" ] || [ ! -f "$f" ]; then w="$w, its key file is a link"
      elif awk -v g="command=\"$LIB/gate\"" -v b="${2:-}" '/^[ \t]*(#|\r?$)/ { next }
          { own = index($0, g) || ($NF == "novashield-honeypot-sensor" && index($1, ",command=\"/bin/false\"")); for (i = 1; i <= NF; i++) if (b != "" && $i == b) own = 1 } !own { n = 1 } END { exit !n }' "$f"; then
        w="$w, it has other SSH keys"; fi
    done
    # (what a new home has, and what a login over SSH leaves in it)
    f=$(ls -A "$h" 2>/dev/null | while IFS= read -r f; do
      case "$f" in .ssh|.cache|.bashrc|.bash_logout|.bash_profile|.profile|.sudo_as_admin_successful|.novashield.*) ;; *) [ -e "/etc/skel/$f" ] || { printf '%s\n' "$f" | tr -cd 'A-Za-z0-9._-' | cut -c1-40; break; } ;; esac; done)
    [ -z "$f" ] || w="$w, there are files in its home ($f)"
  fi
  w=${w#, }
  say "${w:-own}"
}
account_note() {  # an account that is somebody's, but was changed for the gate: NovaShield says what to do on the server's page
  case "${SUDO_USER:-}" in ''|root|*[!a-z0-9_-]*) return 0 ;; esac
  if grep -qsF "$LIB/gate" "/etc/sudoers.d/$SUDO_USER"; then w=$(whose "$SUDO_USER")
  elif [ "$(password_of "$SUDO_USER")" = locked ]; then w="it has a password (locked)"
  else w=own; fi
  [ "$w" = own ] || say "account=$w"
}

# ------------------------------------------------------------------------------------------ removal
# a directory root may write in: root owns it, it is no link and neither group nor others may change it
rootdir() { [ -d "$1" ] && [ ! -L "$1" ] && [ -n "$(find "$1" -maxdepth 0 -user 0 ! -perm -0020 ! -perm -0002 2>/dev/null)" ]; }
# Takes lines out of a key file (FILE GATE [KEY]): the ones whose options start the gate, NovaShield's honeypot sensor key, and
# the ones with exactly this key. Prints "removed" and "key=<keys that were bound to the gate>" when it changed, and always
# "other=<lines left>". The new file is written next to the old one and takes its place only when it is complete - on a full
# disk the old one stays.
ak_edit() {
  cat <<'NSAK'
set -f; f=$1; g=$2; b=${3:-}; LC_ALL=C; export LC_ALL
[ -f "$f" ] && [ ! -L "$f" ] || exit 1
[ "$(ls -lnd "$f" | awk '{ print $5 }')" -le 4000000 ] || exit 1
keep() {  # NEW-FILE or "" -> "<lines taken out> <bytes left> <key lines left> <keys bound to the gate>"
  awk -v g="command=\"$g\"" -v b="$b" -v out="$1" '{
      l = $0; o = ""; sub(/\r$/, "", l); sub(/^[ \t]+/, "", l); gone = 0; key = (l != "" && l !~ /^#/)
      if (key) {
        if (l !~ /^(ssh-|ecdsa-|sk-)/) {  # options first: up to the first blank outside quotes (all of it when a quote does not end)
          n = match(l, /^([^ \t"\\]|\\+"|\\+[^ \t"\\]|"([^"\\]|\\+"|\\+[^"\\])*")*\\*/) ? RLENGTH : 0
          if (substr(l, n + 1, 1) !~ /^[ \t]?$/) n = length(l)
          o = "," substr(l, 1, n) ","; l = substr(l, n + 1); sub(/^[ \t]+/, "", l)
        }
        split(substr(l, 1, 20000), k, /[ \t]+/)  # the type and the key stand in front
        gone = index(o, "," g ","); if (gone && length(k[2]) < 4000 && ++m <= 20) keys = keys k[2] ","
        gone = gone || (b != "" && k[2] == b) || (k[3] == "novashield-honeypot-sensor" && index(o, ",command=\"/bin/false\","))
      }
      if (gone) { r++; next }
      if (key) left++
      size += length($0) + 1
      if (out != "") print > out
    } END { print r + 0, size + 0, left + 0, keys }' "$f"
}
set -- $(keep "")
[ "${1:-0}" != 0 ] || { echo "other=${3:-0}"; exit 0; }
n=$(mktemp "${f%/*}/.novashield.XXXXXX") || exit 1
keep "$n" >/dev/null
[ "$(wc -c < "$n")" -eq "$2" ] || { rm -f "$n"; exit 1; }
# owner and mode of the old file (an account may not set every group: then its own); where the file system does not allow
# that, the text is written into the old file
if m=$(stat -c '%u:%g %a' "$f") && { chown "${m% *}" "$n" 2>/dev/null || [ "$(stat -c %u "$n")" = "${m%%:*}" ]; } && chmod "${m#* }" "$n" 2>/dev/null; then
  mv -f "$n" "$f" || { rm -f "$n"; exit 1; }
else cat "$n" > "$f" && [ "$(wc -c < "$f")" -eq "$2" ] || { echo "kept=$n"; exit 1; }; rm -f "$n"; fi
command -v restorecon >/dev/null 2>&1 && restorecon "$f" >/dev/null 2>&1
echo removed; echo "key=${4:-}"; echo "other=$3"
NSAK
}
AK_EDIT=$(ak_edit)

# Takes NovaShield's own rule (what the installer writes) out of a sudoers file: the line that allows an account the gate, and that
# account's Defaults line when nothing else in the file is about it. Everything else in the file stays.
sudo_edit() {  # FILE
  r=$(sudo_keep "$1" "")
  [ "${r%% *}" != 0 ] || return 0
  if [ "${r##* }" = 0 ]; then rm -f "$1" && say "removed $1"; return 0; fi
  x=${r#* }
  # (sudo skips files with a dot in the name)
  if t=$(mktemp "${1%/*}/.novashield.XXXXXX") && sudo_keep "$1" "$t" >/dev/null && [ "$(wc -c < "$t")" -eq "${x%% *}" ] && \
     visudo -cf "$t" >/dev/null 2>&1 && chmod "$(stat -c %a "$1" 2>/dev/null || echo 440)" "$t" && mv -f "$t" "$1"; then
    say "removed the line with $LIB/gate from $1 (the other rules in it stay)"
  else rm -f "$t"; say "could not edit $1 - remove the line with $LIB/gate yourself"; fi
}
sudo_keep() {  # FILE NEW-FILE or "" -> "<lines taken out> <bytes left> <lines left that are not blank>"
  awk -v g="$LIB/gate" -v out="$2" '
    { t[NR] = $0; w = $1
      if (last !~ /\\$/ && NF == 4 && w ~ /^[a-z_][a-z0-9_-]*$/ && $2 == "ALL=(root)" && $3 == "NOPASSWD:" && $4 == g) { own[w] = 1; gone[NR] = 1 }
      else if (last !~ /\\$/ && NF == 2 && w ~ /^Defaults:/ && $2 == "!requiretty") def[NR] = substr(w, 10)
      else used[w] = 1
      last = $0 }
    END {
      for (i = 1; i <= NR; i++) {
        if (gone[i] || ((i in def) && own[def[i]] && !used[def[i]])) { r++; continue }
        size += length(t[i]) + 1; if (t[i] !~ /^[ \t]*$/) left++
        if (out != "") print t[i] > out
      }
      print r + 0, size + 0, left + 0
    }' "$1"
}

sensor_remove() {  # honeypot sensor: its firewall openings and sshd settings (its key goes with NovaShield's other keys)
  ST=/var/lib/novashield-sensor
  DROP=/etc/ssh/sshd_config.d/50-novashield-sensor.conf
  [ -e "$ST" ] || [ -e "$DROP" ] || return 0
  if [ -f "$ST/opened" ]; then
    FW=0
    while read -r kind p x; do
      isint "$p" && [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || continue
      case "$kind" in
        ufw) ufw delete allow "$p/tcp" </dev/null ;;
        firewalld) firewall-cmd --permanent --remove-port="$p/tcp" </dev/null; FW=1 ;;
      esac
    done < "$ST/opened" >/dev/null 2>&1
    [ "$FW" = 1 ] && firewall-cmd --reload >/dev/null 2>&1
    rm -f "$ST/opened"
  fi
  rmdir "$ST" 2>/dev/null
  if [ -f "$DROP" ]; then
    rm -f "$DROP"
    mkdir -p /run/sshd 2>/dev/null
    if "$(command -v sshd || echo /usr/sbin/sshd)" -t 2>/dev/null; then
      systemctl reload ssh || systemctl reload sshd || rc-service sshd reload || service ssh reload || kill -HUP "$(head -1 /run/sshd.pid)"
    else say "sshd -t reports an error - sshd was not reloaded, check its configuration"; fi 2>/dev/null
  fi
  say "removed the honeypot sensor (sshd settings and open ports)"
}

cmd_uninstall() {  # [ACCOUNT] [KEY] - remove everything NovaShield put on this server; the account itself stays
  U=${1:-}
  B=${2:-}
  case "$U" in -|root) U="" ;; *[!a-z0-9_-]*) die "uninstall: invalid account name" ;; esac
  case "$B" in -) B="" ;; *[!A-Za-z0-9+/=]*) die "uninstall: invalid key" ;; esac
  [ -z "$B" ] || [ ${#B} -ge 40 ] || die "uninstall: invalid key"
  if [ "$LOCAL" = 0 ]; then
    # over SSH both are only words of the caller: the account is the one sudo was called by, its key is the one bound to the gate
    U=${SUDO_USER:-}
    B=""
    case "$U" in root|*[!a-z0-9_-]*) U="" ;; esac
  fi
  trap '' HUP PIPE  # once begun it goes on to the end, also when the connection ends
  # the accounts that hold NovaShield's access, looked at before anything changes. One that somebody uses keeps everything but the key,
  # and an earlier version may have locked it for the gate: BACK says how to give it back
  WHOSE=own
  BACK=""
  # shellcheck disable=SC2013
  for a in $({ say "$U"; cat /etc/sudoers.d/* 2>/dev/null | awk -v g="$LIB/gate" 'NF == 4 && $1 ~ /^[a-z_][a-z0-9_-]*$/ && $2 == "ALL=(root)" && $4 == g { print $1 }'; } | sort -u); do
    k=""
    [ "$a" != "$U" ] || k=$B
    w=$(whose "$a" "$k")
    case "$w" in own|new) continue ;; esac
    [ "$a" != "$U" ] || WHOSE=$w
    if [ "$(password_of "$a")" = locked ] || rootdir "$(awk -F: -v u="$a" '$1 == u { print $6 }' /etc/passwd)"; then
      BACK="${BACK}the account $a is not NovaShield's alone ($w). If a person uses it, as root: passwd -u $a; usermod -s /bin/bash $a; chown $a: ~$a ~$a/.ssh ~$a/.ssh/authorized_keys; chmod 700 ~$a/.ssh - and give it back its sudo rights
"
    fi
  done
  limit 30  # (an account's own file, read and written with its rights)
  log "NovaShield removed from this server (requested by ${CLIENT:-root on this server})"
  touch "$ETC/shield.disabled" 2>/dev/null  # sessions that are open already load no rules any more
  cmd_cleanup  # Active Shield table, its boot service, isolation
  if [ -f /etc/systemd/system/novashield-agent.service ]; then
    systemctl disable --now novashield-agent.service >/dev/null 2>&1
    rm -f /etc/systemd/system/novashield-agent.service
    systemctl daemon-reload >/dev/null 2>&1
    say "removed the NovaShield agent service"
  fi
  sensor_remove
  # NovaShield's keys: lines bound to the gate, the honeypot sensor's line, and (legacy setups) the line with NovaShield's
  # public key. Accounts own their ~/.ssh: root edits a key file only where root owns every directory on the way, and
  # anywhere else the account edits its own file with its own rights - a link planted there cannot
  # redirect a write by root.
  OTHER=""
  OURS=0
  UH=""
  LEFT=""
  FILES=""
  MINE=""
  [ -n "$U" ] && UH=$(awk -F: -v u="$U" '$1==u{print $6}' /etc/passwd)
  SEEN=" "
  while IFS=: read -r name h; do
    case "$h" in ''|/) continue ;; esac
    case "$SEEN" in *" $h "*) continue ;; esac
    SEEN="$SEEN$h "
    [ -d "$h" ] || continue
    for a in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
      [ -e "$a" ] || [ -L "$a" ] || continue
      if rootdir "$h" && rootdir "$h/.ssh"; then
        # a link made by root (Proxmox VE keeps root's keys in /etc/pve): the file it leads to
        [ -L "$a" ] && l=$(readlink -f "$a" 2>/dev/null) && [ -f "$l" ] && rootdir "${l%/*}" && a=$l
        FILES="${FILES}root:$a
"
        R=$(sh -c "$AK_EDIT" sh "$a" "$LIB/gate" "$B" </dev/null 2>/dev/null)
      elif [ "$name" != root ]; then
        FILES="$FILES$name:$a
"
        # shellcheck disable=SC2086
        R=$(cd / && $LIM su -s /bin/sh -c "$AK_EDIT" "$name" sh "$a" "$LIB/gate" "$B" </dev/null 2>/dev/null)
      else
        R=""
      fi
      case "$R" in
        *other=*) ;;
        *) [ "$h" = "$UH" ] && OTHER="${OTHER}1"  # not known: not an account that only NovaShield used
           # shellcheck disable=SC2086
           if [ -f "$a" ] && $LIM grep -qF -e "command=\"$LIB/gate\"" ${B:+-e "$B"} "$a" 2>/dev/null; then
             LEFT="$LEFT $a"
             case "$R" in *kept=*) say "could not write $a - a complete copy of the new file: ${R##*kept=}" ;; esac
           fi
           continue ;;
      esac
      case "$R" in *removed*) say "removed NovaShield's key from $a"
        [ "$h" = "$UH" ] && OURS=1
        if [ -z "$U" ] || [ "$h" = "$UH" ]; then MINE="$MINE$(printf '%s\n' "$R" | sed -n 's/^key=//p')"; fi ;; esac
      [ "$h" = "$UH" ] && OTHER="$OTHER${R##*other=}"
    done
  done <<PASSWD
$(awk -F: '{print $1 ":" $6}' /etc/passwd)
PASSWD
  # files with the same key, but without the gate (it may also be somebody's own key): only named. An account's own file is read with its rights
  while IFS=: read -r name a; do
    [ -n "$MINE" ] && [ -f "$a" ] || continue
    # shellcheck disable=SC2086
    if [ "$name" = root ]; then cat "$a"; else (cd / && $LIM su -s /bin/sh -c 'cat "$1"' "$name" sh "$a" </dev/null); fi 2>/dev/null | awk -v k=",$MINE" '
      { for (i = 1; i <= NF; i++) if (length($i) > 40 && index(k, "," $i ",")) hit = 1 } END { exit !hit }' &&
      say "NOTE: $a has the same key without the gate - remove that line if only NovaShield uses the key"
  done <<FILES
$FILES
FILES
  f=/etc/sudoers.d/$U-novashield  # NovaShield's setup with full sudo wrote it next to a rule of the account's own
  [ -z "$U" ] || [ ! -f "$f" ] || { rm -f "$f" && say "removed $f"; }
  # sudo rules: the gate-only rule, and (called by root) the full-sudo rule of a legacy account that only NovaShield used:
  # NovaShield's key was in it, no other SSH key is left and it has no usable password. Personal admin
  # accounts keep their sudo rights.
  dedicated=0
  pw=$(awk -F: -v u="$U" '$1==u{print substr($2,1,1)}' /etc/shadow 2>/dev/null)
  [ -n "$U" ] && [ "$OURS" = 1 ] && [ "$(printf '%s' "$OTHER" | tr -d '0')" = "" ] && { [ "$pw" = "!" ] || [ "$pw" = "*" ]; } && dedicated=1
  [ "$WHOSE" = own ] || dedicated=0
  for f in /etc/sudoers.d/*; do
    [ -f "$f" ] || continue
    grep -qF "$LIB/gate" "$f" && sudo_edit "$f"
    [ "$dedicated" = 1 ] && [ "$LOCAL" = 1 ] && [ -f "$f" ] || continue
    if ! grep -v '^[[:space:]]*\(#\|$\)' "$f" | grep -qvE "^[[:space:]]*(Defaults:$U[[:space:]]|$U[[:space:]])"; then
      grep -qE "^[[:space:]]*$U[[:space:]]" "$f" && rm -f "$f" && say "removed $f (sudo rule of $U)"
    fi
  done
  if [ -n "$U" ] && grep -qsE "^[[:space:]]*$U[[:space:]]" /etc/sudoers /etc/sudoers.d/*; then
    say "kept the other sudo rights of $U"; dedicated=0
  fi
  KEPT=""
  for f in /var/lib/novashield-traps /etc/nginx/novashield-waf /etc/modsecurity/novashield-waf.conf /etc/httpd/modsecurity.d/novashield-waf.conf /usr/local/sbin/novashield-waf-log; do
    [ -e "$f" ] && KEPT="$KEPT $f"
  done
  [ -z "$KEPT" ] || say "not removed, set up by playbooks:$KEPT"
  # the gate goes first, then the switch above: a session that is still open finds one or the other
  rm -f /usr/local/bin/novashield-gate
  rm -rf "$LIB"
  rm -f "$ETC/agent.conf" "$ETC/agent.header" "$ETC/gate.conf" "$ETC"/shield.* "$ETC"/backup.* "$ETC"/release.* "$ETC"/.shield.* "$ETC"/.bundle.* "$ETC"/.conf.*
  rmdir "$ETC" 2>/dev/null
  if [ -n "$LEFT" ]; then
    say "NovaShield removed from this server, except its key: remove the line yourself (is the disk full?) in$LEFT"
  elif [ "$dedicated" = 1 ]; then
    say "NovaShield removed from this server - the account $U is left without key and sudo rule (delete it with: userdel -r $U)"
  else
    say "NovaShield removed from this server"
  fi
  printf '%s' "$BACK"
  return 0
}

# ------------------------------------------------------------------------------------------ local admin
set_conf() {  # KEY VALUE - complete or not at all (full disk)
  mkdir -p "$ETC" && N=$(mktemp "$ETC/.conf.XXXXXX") || return 1
  # (awk ends the last line, whatever an editor left there)
  if { [ ! -f "$CONF" ] || awk -v k="$1=" 'index($0, k) != 1' "$CONF"; } > "$N" && echo "$1=$2" >> "$N" && [ "$(tail -n 1 "$N")" = "$1=$2" ] && \
     chmod 644 "$N" && mv -f "$N" "$CONF"; then return 0; fi
  rm -f "$N"
  return 1
}
unsaved() { die "could not write $CONF (is the disk full?) - nothing was changed" 5; }

change_tier() {  # TIER - below "protect" no rules stay behind that NovaShield could not change any more (the tier first: nothing is loaded meanwhile)
  set_conf TIER "$1" || unsaved
  [ "$1" != monitor ] || cmd_shield_remove >/dev/null || die "the tier is '$1' now, but the Active Shield rules could not be removed - try: novashield-gate shield-off" 5
}

local_cmd() {
  case "$1" in
    status) cmd_status ;;
    whose) case "${2:-}" in ''|*[!a-z0-9_-]*) die "whose: account" 2 ;; esac; whose "$2" "${3:-}" ;;
    set-tier)
      case "${2:-}" in monitor|protect|manage) change_tier "$2"; log "tier set to $2 by root"; say "NovaShield access tier: $2" ;;
        *) die "usage: novashield-gate set-tier monitor|protect|manage" 2 ;; esac ;;
    set-cover)  # COVER4 COVER6: how many addresses all blocked networks together may cover
      case "${2:-}" in [1-9]|[12][0-9]|3[0-2]) ;; *) die "usage: novashield-gate set-cover <IPv4 prefix 1-32> <IPv6 prefix 1-128>" 2 ;; esac
      case "${3:-}" in [1-9]|[1-9][0-9]|1[01][0-9]|12[0-8]) ;; *) die "usage: novashield-gate set-cover <IPv4 prefix 1-32> <IPv6 prefix 1-128>" 2 ;; esac
      set_conf COVER4 "$2" && set_conf COVER6 "$3" || unsaved
      log "shield coverage limit set to /$2 and /$3 by root"
      say "The Active Shield may block at most a /$2 worth of IPv4 and a /$3 worth of IPv6 addresses" ;;
    set-pg-min)  # lowest Port Guard limits NovaShield may set, per address
      for a in "${2:-}" "${3:-}" "${4:-}"; do
        isint "$a" && [ "$a" -ge 1 ] && [ "$a" -le 100000 ] || die "usage: novashield-gate set-pg-min <new TCP connections/s> <open TCP connections> <UDP packets/s>" 2
      done
      set_conf PG_MIN "$2,$3,$4" || unsaved
      log "lowest Port Guard limits set to $2,$3,$4 by root"
      say "Port Guard limits are at least $2 new TCP connections/s, $3 open TCP connections and $4 UDP packets/s per address - NovaShield loads its rules again within minutes" ;;
    shield-off) mkdir -p "$ETC"; touch "$ETC/shield.disabled"; cmd_shield_remove || exit 5
      [ -f "$ETC/shield.disabled" ] || die "the rules were removed, but NovaShield can load them again: could not write $ETC/shield.disabled (is the disk full?)" 5
      log "shield switched off by root"
      say "Active Shield switched off on this server. NovaShield cannot load it again until: novashield-gate shield-on" ;;
    shield-on) rm -f "$ETC/shield.disabled"; say "Active Shield allowed again - NovaShield loads it at its next sync" ;;
    agent) [ -f "$LIB/agent.sh" ] || die "agent missing - reinstall the gate" 5; exec sh "$LIB/agent.sh" ;;
    self-update)  # [NovaShield URL]: fetch NovaShield's signed release; the signature is checked here, not by NovaShield
      U=${2:-$(conf UPDATE_URL)}
      case "$U" in https://*|http://*) ;; *) die "usage: novashield-gate self-update https://<NovaShield>:8443" 2 ;; esac
      case "$U" in *[!A-Za-z0-9_.:/%~@-]*) die "invalid URL" 2 ;; esac
      T=$(mktemp "$ETC/.bundle.XXXXXX") || die "mktemp failed" 5
      { curl -fsSk --max-time 120 "${U%/}/api/gate/bundle" 2>/dev/null || wget -qO- -T 120 --no-check-certificate "${U%/}/api/gate/bundle"; } \
        | head -c 4000000 > "$T"
      [ -s "$T" ] || { rm -f "$T"; die "no signed release at ${U%/} (NovaShield must be an official, signed build)" 6; }
      ( cmd_update "$T" ); rc=$?
      rm -f "$T"
      [ "$rc" = 0 ] && { set_conf UPDATE_URL "${U%/}" || say "could not remember ${U%/} in $CONF (is the disk full?)"; }
      exit "$rc" ;;
    set-updates)
      case "${2:-}" in signed|off) set_conf UPDATES "$2" || unsaved; log "signed updates set to $2 by root"; say "Signed gate updates: $2" ;;
        *) die "usage: novashield-gate set-updates signed|off" 2 ;; esac ;;
    uninstall) cmd_uninstall "${2:-}" "${3:-}" ;;
    *) return 1 ;;
  esac
  return 0
}

# ------------------------------------------------------------------------------------------ dispatch
dispatch() {
  verb=${1:-version}
  [ $# -gt 0 ] && shift
  need "$verb"
  case "$verb" in
    version) cmd_version ;;
    ping) say "root=ok tier=$TIER"; account_note ;;
    render) render ;;
    uptime) cut -d. -f1 /proc/uptime ;;
    collect) cmd_collect "$@" ;;
    watch) cmd_watch ;;
    shield-sync) cmd_shield_sync ;;
    shield-confirm) cmd_shield_confirm "$@" ;;
    shield-remove) log "shield removed by ${CLIENT:-?}"; cmd_shield_remove ;;
    block) cmd_block "$@" ;;
    cleanup) log "cleanup by ${CLIENT:-?}"; cmd_cleanup ;;
    run) cmd_run ;;
    update) T=$(mktemp "$ETC/.bundle.XXXXXX") || die "mktemp failed" 5
      trap 'rm -f "$T"' EXIT; trap 'exit 1' HUP INT TERM
      receive "$T" 4000000; ( still_allowed update; cmd_update "$T" ); exit $? ;;
    uninstall) cmd_uninstall "$@" ;;
    lower)  # NovaShield may give up access at any tier - never gain it
      case "${1:-}" in monitor|protect|manage) ;; *) die "lower: tier" ;; esac
      [ "$(rank "$1")" -lt "$(rank "$TIER")" ] || die "lower: '$1' is not below '$TIER'" 77
      change_tier "$1"
      log "NovaShield lowered its access from $TIER to $1"; say "NovaShield access tier: $1" ;;
  esac
}

if [ "$(id -u)" != 0 ]; then
  # Stage 1: NovaShield's SSH session, as the unprivileged account. Never evaluated by a shell: the
  # requested command is split into words and every word is validated before it is used.
  if [ -n "${SSH_ORIGINAL_COMMAND+x}" ]; then
    set -f
    # shellcheck disable=SC2086
    set -- $SSH_ORIGINAL_COMMAND
    set +f
  fi
  [ "${1:-}" = novashield-gate ] && shift
  verb=${1:-version}
  need "$verb"
  case "$verb" in
    version) cmd_version; exit 0 ;;
    uptime) cut -d. -f1 /proc/uptime; exit 0 ;;
    render)  # preview: shield data on stdin -> the nftables ruleset this server would load (changes nothing)
      if [ -z "${SSH_ORIGINAL_COMMAND+x}" ]; then C=${NS_CLIENT:-}; CLIENT=${C%% *}; isip "$CLIENT" || CLIENT=""; render; exit $?; fi ;;
  esac
  C=${SSH_CLIENT:-}  # "<address> <its port> <port here>"
  P=${C##* }
  C=${C%% *}
  isip "$C" || C=-
  isint "$P" && C="$C,$P"
  exec sudo -n "$LIB/gate" __root "$C" "$@"
fi

# Stage 2: root
# A temporary copy started by NovaShield on a legacy server (full sudo, no gate installed) marks itself
# with NS_GATE_COPY=1. The installed gate never honours the mark: sudo removes it from the environment anyway,
# and the check below ignores it when this file runs from its installed path.
COPY=0
case "$0" in
  "$LIB/gate"|/usr/local/bin/novashield-gate) ;;
  *) [ "${NS_GATE_COPY:-}" = 1 ] && COPY=1 ;;
esac
if [ "${1:-}" = __root ]; then
  [ $# -ge 2 ] || die "usage"
  CLIENT=${2%%,*}
  SPORT=${2#*,}
  isint "$SPORT" || SPORT=""
  isip "$CLIENT" || CLIENT=""
  shift 2
elif [ "${1:-}" = __agent ]; then
  # the push agent acts for NovaShield: the access tier applies, and only what the agent needs
  [ $# -ge 3 ] || die "usage"
  AGENT=1
  CLIENT=$2
  isip "$CLIENT" || CLIENT=""
  shift 2
  case "$1" in version|collect|shield-sync|shield-confirm|shield-remove|update) ;; *) die "the agent may not use '$1'" ;; esac
elif [ "$COPY" = 0 ] && [ -n "${SUDO_UID:-}" ] && [ "$SUDO_UID" != 0 ] && \
     ! sudo -l -U "${SUDO_USER:-nobody}" 2>/dev/null | grep -qE '\) *([A-Z_]+: *)*ALL *$'; then
  # called through sudo by an account that may run nothing but the gate (NovaShield's account): the tier applies.
  # Administrators with full sudo rights (sudo novashield-gate ..., sudo -i) count as root.
  die "this account may use the gate only through NovaShield's SSH key - administrators: run it as root or with sudo"
else
  # root on this server: everything is allowed
  LOCAL=1
  C=${NS_CLIENT:-${NS_SSH_CLIENT:-}}
  CLIENT=${C%% *}
  isip "$CLIENT" || CLIENT=""
  [ "${1:-}" = novashield-gate ] && shift
  if [ $# -gt 0 ] && local_cmd "$@"; then exit 0; fi
fi
dispatch "$@"
