# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
# NovaShield realtime stream. Read-only: follows the attack-relevant logs and reports health metrics
# every 10 seconds, so alarms fire within seconds instead of at the next 5-minute probe.
# Output lines:  W <web log line>   S <auth/kernel log line>   A <failed login of a self-hosted service>
#                P <what su, sudo or passwd says about an account>   M <metrics>   H (heartbeat)
#                T <epoch> direct|bulk <path>  (a trap file was opened)
export LC_ALL=C
has() { command -v "$1" >/dev/null 2>&1; }
# A command that can hang (docker, or anything on a network mount whose server is gone) gets a time limit: SECONDS COMMAND...
# With "timeout" where it exists (busybox before 1.30 wants -t), else watched from here. Ended by the limit: status 124, 137 or 143.
TMO=""
if has timeout; then for t in "timeout -k 3" timeout "timeout -t"; do $t 5 true 2>/dev/null && { TMO=$t; break; }; done; fi
lim() {
  if [ -n "$TMO" ]; then $TMO "$@"; return; fi
  _s=$1; shift
  { "$@" <&3 3<&- & } 3<&0
  _p=$!
  ( sleep "$_s"; kill -9 $_p ) </dev/null >/dev/null 2>&1 3>&- &  # (keeps none of this script's outputs open)
  _w=$!
  wait $_p 2>/dev/null; _r=$?
  kill $_w 2>/dev/null
  return $_r
}
# Disk usage (df option: -P or -Pi) of the local file systems only
df_local() {
  _o=$1; set -f; set --
  for m in $(awk '$3 !~ /^(nfs.*|cifs|smb.*|fuse|fuse\..*|9p|ceph|glusterfs|lustre|ocfs2|gfs2?|afs|coda|davfs2?|ncpfs|autofs|squashfs)$/ &&
      ($1 ~ /^\// || $3 == "zfs" || $3 == "bcachefs") && !seen[$1]++ { print $2 }' /proc/mounts); do
    set -- "$@" "$(printf '%b' "$m")"  # /proc/mounts writes a blank as \040
  done
  set +f
  [ $# -gt 0 ] && lim 10 df "$_o" "$@" 2>/dev/null
}
# A long log line is shortened, never left out. Texts between quotes (URL, referer, user agent) are cut to 2200 characters - NovaShield
# looks at no more than 2048 of them. A long JSON line (Caddy, WAF, Docker, Nextcloud) becomes a shorter complete one: only what
# NovaShield reads of it stays, whatever else the request had in it.
CUT='
  BEGIN {
    BS = "\\\\\\\\"; while (length(BS) < 4096) BS = BS BS
    i = split("ts time time_stamp status user_id client_ip remote_ip remote_address remoteaddr method uri request request_line headers " \
              "transaction response http_code producer secrules_engine components audit_data messages message details ruleid data log parts", x, " ")
    for (; i > 0; i--) WANT[x[i]] = 1
    HEAD["user-agent"] = HEAD["referer"] = 1
  }
  function odd(t,   m, k) {  # ends with an odd number of backslashes: the quote behind it belongs to the text
    m = length(t)
    if (substr(t, m) != "\\") return 0
    while (m >= 4096 && substr(t, m - 4095, 4096) == BS) m -= 4096
    if (m > 4096) { t = substr(t, m - 4095, 4096); m = 4096 }
    for (k = 0; k < m && substr(t, m - k, 1) == "\\"; k++);
    return k % 2
  }
  function cut(t, max,   i, k) {
    if (length(t) <= max) return t
    t = substr(t, 1, max)
    for (i = max; i > max - 6; i--) if (substr(t, i, 1) == "\\") {  # not in the middle of \" or \u00e4
      k = 1; while (k < i && substr(t, i - k, 1) == "\\") k++
      return k % 2 ? substr(t, 1, i - 1) : t
    }
    return t
  }
  # a[P] is one of the N pieces of the line between its quotes. text(): the text that starts behind it
  function text(a, max,   t, m) {
    do {
      m = ++P < N && odd(a[P])
      if (length(t) <= max) t = t substr(a[P], 1, max + 1) (m ? "\"" : "")
    } while (m)
    t = cut(t "", max)
    return odd(t) ? substr(t, 1, length(t) - 1) : t
  }
  function plain(s,   n, m, t, quoted, out) {
    while (s != "" && length(out) < 30000) {  # what is read stands in front
      n = length(s); m = match(s, /^([^"\\]|\\.)*"/) ? RLENGTH : n + 1  # the next quote that is not part of a text (\")
      t = substr(s, 1, m - 1)
      if (quoted) t = cut(t, 2200)
      else if (m > 4201) t = substr(t, 1, 4000) substr(t, m - 200)  # not between quotes: beginning and end stay
      out = out t (m > n ? "" : "\""); s = substr(s, m + 1); quoted = !quoted
    }
    return out
  }
  function json(s,   a, m, j, c, d, k, t, out, skip, iskey, obj, num, name, hold, held, more) {
    N = split(s, a, "\""); P = 1
    # too many of them in one log (or in all): the beginning is enough
    if ((WORK > 2000000 || ALL > 6000000) && N > 2000) N = split(substr(s, 1, 1500), a, "\"")
    WORK += N; ALL += N
    for (;;) {
      m = length(a[P])
      for (j = 1; j <= m; j++) {
        c = substr(a[P], j, 1)
        if (c == "{" || c == "[") {
          if (!skip) out = out c
          obj[++d] = iskey = (c == "{"); num[d] = 0; name[d] = k; k = ""
        } else if (c == "," || c == "}" || c == "]") {
          if (skip == d) skip = 0
          if (held && held == d) { out = (out ~ /949110|959100|980130|980170/ && more++ < 10) ? hold out : hold; held = 0 }
          if (c != ",") { if (!skip) out = out c; d--; iskey = 0 }
          else if (obj[d]) iskey = 1
          else if (!skip) {
            if (name[d] in HEAD) skip = d  # one value of a header
            else { if (++num[d] >= 30) { hold = out; out = ""; held = d }; out = out c }  # 30 messages, then only the ones with the score
          }
        } else if (c != ":" && c != " " && !skip) out = out c
      }
      if (P >= N) break
      t = text(a, k == "log" ? 16400 : k == "data" ? 200 : (k == "message" || name[d] == "messages") ? 900 : 4400)  # (with \" for each quote in it)
      if (iskey) {
        iskey = 0; k = tolower(t)
        if (!skip) {
          if (name[d] == "headers" ? (k in HEAD) && num[d] < 4 : (k in WANT)) out = out (num[d]++ ? "," : "") "\"" t "\":"
          else skip = d
        }
      } else if (!skip) out = out "\"" t "\""
      if (P >= N) break
      P++
    }
    if (held) out = hold
    if (out ~ /:$/) out = out "0"
    for (; d > 0; d--) if (!skip || d <= skip) out = out (obj[d] ? "}" : "]")  # a line that was cut before
    return out
  }
  function fit(s, small) {  # lines up to SMALL characters stay as they are, and what Docker wrote (at most 16 KB of text in one entry)
    if (length(s) <= small || (length(s) < 110000 && substr(s, 1, 8) == "{\"log\":\"")) return s
    if (length(s) > 2200) return substr(s, 1, 1) == "{" ? json(s) : plain(s)
    return substr(s, 1, 1) == "{" && ALL < 3000000 ? json(s) : s
  }'
# Line-by-line prefixing in plain sh: awk/mawk would block-buffer piped input.
short() { printf '%s\n' "$1" | lim 10 awk "$CUT"' { print fit($0, 2200) }' || printf '%.30000s\n' "$1"; }
pfx() {
  while IFS= read -r l; do
    [ ${#l} -le 16384 ] || l=$(short "$l")
    printf '%s %s\n' "$1" "$l" || exit 0
  done
}
WEB=$(ls /var/log/novashield-waf/audit.log 2>/dev/null
  ls -td /var/log/nginx/*access*.log /var/log/apache2/*access*.log /var/log/httpd/*access*log /var/log/caddy/*.log 2>/dev/null | head -200)
[ -n "$WEB" ] && tail -n0 -q -F $WEB 2>/dev/null | pfx W &
# Journal fields set by journald itself, not by the sender: the program name (_COMM) AND root (_UID=0), or the
# kernel transport. A local user can name a process "sshd" or call logger -t sshd - but cannot log as uid 0.
JOURNAL=0
if has journalctl; then
  lim 30 journalctl -n 1 -q --no-pager >/dev/null 2>&1
  case $? in 0|124|137|143) JOURNAL=1 ;; esac  # a journal that is slow right after a restart is one as well
fi
if [ $JOURNAL = 1 ]; then
  journalctl -f -n0 -q -o short-iso _UID=0 _COMM=sshd _COMM=sshd-session _COMM=sshd-auth _COMM=sudo _COMM=su \
    _COMM=useradd _COMM=usermod _COMM=groupadd _COMM=gpasswd _COMM=passwd _COMM=chpasswd \
    + _TRANSPORT=kernel 2>/dev/null | pfx S &
  # su, sudo and passwd log under the account that started them, so every account can write such a line. They have a prefix of their
  # own: NovaShield reads nothing from them but failed attempts and changed passwords. Only those are sent, without the command.
  # (sudo-rs has no line for failed attempts, only that of PAM - which the other sudo also has when a password was mistyped once)
  RS="FAILED SU "; case "$(readlink -f "$(command -v sudo 2>/dev/null)" 2>/dev/null)" in */cargo/*|*sudo-rs) RS="pam_unix(sudo:auth): authentication failure;" ;; esac
  journalctl -f -n0 -q -o short-iso SYSLOG_IDENTIFIER=su SYSLOG_IDENTIFIER=sudo SYSLOG_IDENTIFIER=passwd 2>/dev/null | while IFS= read -r l; do
    case "$l" in
      *"FAILED SU "*|*"incorrect password attempt"*|*" : user NOT "*|*"password changed for "*|*"$RS"*) printf 'P %.2000s\n' "${l%% ; COMMAND=*}" || exit 0 ;;
    esac
  done &
else  # no journal: syslog files (any local user can write to them through logger - weaker)
  F=$(ls /var/log/auth.log /var/log/secure /var/log/kern.log 2>/dev/null | head -3)
  [ -n "$F" ] && tail -n0 -q -F $F 2>/dev/null | pfx S &
fi
# Failed logins of self-hosted services (mail, Proxmox, Vaultwarden, Home Assistant, Nextcloud) - only those lines.
# Docker writes a message of more than 16 KB as several entries with the same time, only the last one ends with a line feed (\n).
# Of a beginning without these words the time is sent: NovaShield then knows what continues it. "parts" says that it can rely on that.
appf() {
  while IFS= read -r l; do
    case "$l" in
      *"authentication fail"*|*"Authentication fail"*|*"auth failed"*|*"Username or password is incorrect"*|\
      *"Invalid admin token"*|*"invalid authentication"*|*"Login failed"*|*"Bruteforce attempt"*)
        case "$l" in '{"log":'*'}') l="${l%?},\"parts\":1}" ;; esac
        [ ${#l} -le 16384 ] || l=$(short "$l")
        printf 'A %s\n' "$l" || exit 0 ;;
      *[!\\]'\n","stream":"'*) ;;
      '{"log":'*'","stream":"'*'"time":"'*) printf 'A {"log":"","time":"%s\n' "${l##*\"time\":\"}" || exit 0 ;;
    esac
  done
}
# journald cuts a line of a service at 48 KB: what the same process writes next is the rest of it, no message of its own.
nocont() {
  cut=" "
  while IFS= read -r l; do
    p=${l#* * }; m=${p#*: }; p=${p%%: *}; long=0  # <time> <server> <program>[<pid>]: <message>
    { [ ${#m} -ge 49152 ] || [ "$m" = "[48.0K blob data]" ]; } && long=1
    case "$cut" in *" $p "*) [ $long = 1 ] || cut="${cut%%" $p "*} ${cut#*" $p "}"; continue ;; esac
    [ $long = 0 ] || cut="$cut$p "
    printf '%s\n' "$l" || exit 0
  done
}
if [ $JOURNAL = 1 ]; then
  journalctl -f -n0 -q -o short-iso -u 'postfix*' -u dovecot -u pvedaemon -u pveproxy -u proxmox-backup-proxy -u vaultwarden \
    -u 'home-assistant*' 2>/dev/null | nocont | appf &
fi
containers() {  # in the background: after a restart of the server Docker may need some minutes to answer
  n=0
  until ids=$(lim 60 docker ps -q --no-trunc 2>/dev/null); do
    n=$((n + 1)); [ $n -lt 30 ] || return 0
    sleep 20
  done
  ids=$(printf '%s\n' "$ids" | head -100)
  [ -n "$ids" ] || return 0
  # shellcheck disable=SC2086
  APPF=$(lim 60 docker inspect -f '{{.Config.Image}} {{.LogPath}}' $ids 2>/dev/null | while read -r img lp; do
    case "$img" in *vaultwarden*|*nextcloud*|*home-assistant*|*homeassistant*) ;; *) continue ;; esac
    case "$lp" in /*-json.log) [ -f "$lp" ] && [ ! -L "$lp" ] && printf '%s\n' "$lp" ;; esac
  done)
  # shellcheck disable=SC2086
  [ -z "$APPF" ] || tail -n0 -q -F $APPF 2>/dev/null | appf
}
has docker && containers &
APPF="$(lim 10 sh -c 'for f in /var/www/nextcloud/data/nextcloud.log /var/www/html/data/nextcloud.log \
  /var/www/html/nextcloud/data/nextcloud.log /srv/nextcloud/data/nextcloud.log /var/snap/nextcloud/current/logs/nextcloud.log \
  /var/lib/docker/volumes/*/_data/data/nextcloud.log; do
  [ -f "$f" ] && [ ! -L "$f" ] && printf "%s\n" "$f"
done' </dev/null)"
# shellcheck disable=SC2086
[ -n "$APPF" ] && tail -n0 -q -F $APPF 2>/dev/null | appf &
# Health metrics every 10 s:  M <epoch> <load1> <cpus> <cpu%> <mem%> <swap%>|conntrack <connections>/<limit>|<fs> <use%> <mount>|...
# (conntrack: only where the kernel tracks connections. It has two words, a disk three: an older NovaShield passes over it)
metrics() {
  NP=$(grep -c '^processor' /proc/cpuinfo 2>/dev/null)
  [ "${NP:-0}" -gt 0 ] 2>/dev/null || NP=1
  P="0 0"
  SKIP=0
  while :; do
    # a network mount hangs: only the local disks for the next 5 minutes, everything else goes on
    if [ $SKIP = 0 ]; then D=$(lim 5 df -P 2>/dev/null); case $? in 124|137|143) SKIP=30 ;; esac; fi
    [ $SKIP = 0 ] || { D=$(df_local -P); SKIP=$((SKIP - 1)); }
    CT=""; { read -r a < /proc/sys/net/netfilter/nf_conntrack_count && read -r b < /proc/sys/net/netfilter/nf_conntrack_max; } 2>/dev/null && CT="|conntrack $a/$b"
    R=$(printf '%s\n' "$D" | awk -v prev="$P" -v np="$NP" -v ct="$CT" -v now="$(date +%s)" '
      FNR == 1 { f++ }
      f == 1 && $1 == "cpu" { t = 0; for (i = 2; i <= 9 && i <= NF; i++) t += $i; idle = $5 + $6 }
      f == 2 { sub(":", "", $1); m[$1] = $2 }
      f == 3 { load = $1 }
      f == 4 && FNR > 1 && $5 ~ /%$/ && $1 !~ /^(tmpfs|devtmpfs|overlay|squashfs|shm|udev|none|efivarfs|nsfs|cgroup2?)$/ { mnt = $6; for (i = 7; i <= NF; i++) mnt = mnt " " $i; d = d "|" $1 " " $5 " " mnt }
      END {
        split(prev, p, " "); cpu = -1
        if (p[1] > 0 && t - p[1] > 0) cpu = 100 * (1 - (idle - p[2]) / (t - p[1]))
        av = ("MemAvailable" in m) ? m["MemAvailable"] : m["MemFree"] + m["Buffers"] + m["Cached"]
        mem = m["MemTotal"] > 0 ? 100 * (1 - av / m["MemTotal"]) : -1
        sw = m["SwapTotal"] > 0 ? 100 * (1 - m["SwapFree"] / m["SwapTotal"]) : 0
        printf "M %d %s %d %.1f %.1f %.1f%s%s@%d %d\n", now, load, np, cpu, mem, sw, ct, d, t, idle
      }' /proc/stat /proc/meminfo /proc/loadavg -) || exit 0
    P=${R##*@}
    printf '%s\n' "${R%@*}" || exit 0
    sleep 10
  done
}
metrics &
# Traps: fake secret files NovaShield placed (opt-in, root-owned list "path|neighbour"). Their access time is set far back,
# so a read shows without any extra software. Read together with the dull file next to it: a backup or a search
# through everything ("bulk"); read alone: somebody looked for secrets. The list is read again every time.
traps() {
  L=${NS_TRAPS_DIR:-/var/lib/novashield-traps}/watch.list; OLD=946684800; BAD="|"
  while :; do
    if [ -f "$L" ] && [ ! -L "$L" ]; then
      NOW=$(date +%s)
      while IFS='|' read -r f c; do
        { [ -f "$f" ] && [ ! -L "$f" ]; } || continue
        x=$(stat -c %X "$f" 2>/dev/null); [ -n "$x" ] && [ "$x" != $OLD ] || continue
        case "$BAD" in *"|$f|"*) continue ;; esac
        a=$((NOW - x)); [ $a -ge 0 ] && [ $a -lt "${NS_TRAPS_SETTLE:-8}" ] && continue  # is the neighbour read as well? look again
        w=direct; y=$(stat -c %X "$c" 2>/dev/null)
        if [ -n "$y" ] && [ "$y" != $OLD ]; then d=$((x - y)); [ ${d#-} -le 300 ] && w=bulk; fi
        touch -a -d @$OLD "$f" "$c" 2>/dev/null  # armed again first: a read right after this one is not lost
        [ "$(stat -c %X "$f" 2>/dev/null)" = $OLD ] || BAD="$BAD$f|"  # cannot be set back (read-only disk): report it once
        printf 'T %s %s %s\n' "$x" "$w" "$f" || exit 0
      done < "$L"
    fi
    sleep "${NS_TRAPS_EVERY:-10}"
  done
}
traps &
# Heartbeat: when NovaShield disconnects the write fails and every follower of this group is stopped.
# The stream also ends when the gate was removed from this server (then this file is gone).
( trap '' PIPE
  while printf 'H\n' 2>/dev/null; do
    for i in 1 2 3 4; do
      case "$0" in /*/watch.sh) [ -f "$0" ] || break 2 ;; esac
      sleep 5
    done
  done
  kill 0 ) &
echo "READY"
wait
