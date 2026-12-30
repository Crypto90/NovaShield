# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
# NovaShield collector. Read-only: gathers facts for the security audit, health
# monitoring and attack detection. POSIX sh (works with dash, bash and busybox ash).
# Inputs (environment): NS_MODE=scan|probe, NS_REFRESH=0|1, NS_SINCE_SSH, NS_SINCE_WEB (epoch seconds)
export LC_ALL=C LANG=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH
NS_MODE=${NS_MODE:-scan}
NS_SINCE_SSH=${NS_SINCE_SSH:-0}
NS_SINCE_WEB=${NS_SINCE_WEB:-0}
has() { command -v "$1" >/dev/null 2>&1; }
# Section headers carry a random tag chosen per run: data a local user can put into the output (process
# names, log lines, file names) cannot fake a section, because nobody else knows the tag.
NS_TAG=""
command -v od >/dev/null 2>&1 && NS_TAG=$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
[ -n "$NS_TAG" ] || NS_TAG=$(tr -dc 'a-f0-9' < /proc/sys/kernel/random/uuid 2>/dev/null | cut -c1-16)
[ -n "$NS_TAG" ] || NS_TAG="$(date +%s%N)$$"
export NS_TAG  # (awk takes it from the environment: every account can read the arguments of a command)
# (some shells, e.g. Synology's, log every "command not found" to the system log: every tool is checked first)
sec() { echo "@@NS-$NS_TAG:$1"; }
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
# Files other accounts write to (logs, keys): regular files only, and never more than a set amount of them.
over() { [ -n "$(find -L "$1" -size +$(($2 / 512)) 2>/dev/null)" ]; }  # FILE BYTES (a multiple of 512)
WAIT=20
ending() {  # FILE LINES - its last lines; of a file over 32 MB its last 32 MB
  if over "$1" 33554432; then lim $WAIT tail -c 33554432 "$1"; else lim $WAIT tail -n "$2" "$1"; fi
}
answers() {  # FILE LINES - can this much of it be read in time? (The next time it comes from memory.)
  ending "$1" "$2" >/dev/null
  case $? in 124|137|143) note "$1 did not answer within $WAIT seconds - it was not read"; WAIT=$((WAIT > 3 ? 3 : 1)); return 1 ;; esac
}
# FILE LINES - the last lines of a file that answers. The second tail takes them all at once: the time limit is for the disk,
# not for what is done with them.
newest() { if over "$1" 33554432; then ending "$1" "$2" | tail -n +2; else ending "$1" "$2"; fi | tail -n "$2"; }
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
# Log lines on stdin -> the newest ones, at most BYTES of them. When that is not enough for all, JSON lines are shortened too, and
# then the log with the most text loses its oldest lines. Status 3: lines newer than SINCE were left out, 4: it took too long.
# Several logs at once: a line "$NS_TAG 0|1 FILE" before each (1: only its last 32 MB follow); the files that lost lines go to stderr.
clip() {  # BYTES [SINCE [LINES of each]]
  lim 50 awk -v max="$1" -v since="${2:-0}" -v each="${3:-4000}" "$CUT"'
    function when(s,   d, m, y, z) {  # time of a web log line in seconds since 1970; not known: a very late one
      if (substr(s, 1, 1) == "{" && match(s, /"ts":[0-9]+/)) return substr(s, RSTART + 5, RLENGTH - 5) + 0
      if (!match(s, /\[[0-3][0-9]\/[A-Z][a-z][a-z]\/[0-9][0-9][0-9][0-9]:[0-9][0-9]:[0-9][0-9]:[0-9][0-9] [+-][0-9][0-9][0-9][0-9]\]/)) return 1e12
      s = substr(s, RSTART + 1); d = substr(s, 1, 2) + 0; y = substr(s, 8, 4) + 0
      m = (index("JanFebMarAprMayJunJulAugSepOctNovDec", substr(s, 4, 3)) + 2) / 3; if (m < 3) { m += 12; y-- }
      d += 365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * m - 457) / 5) - 719469
      z = (substr(s, 23, 2) * 60 + substr(s, 25, 2)) * 60; if (substr(s, 22, 1) == "-") z = -z
      return ((d * 24 + substr(s, 13, 2)) * 60 + substr(s, 16, 2)) * 60 + substr(s, 19, 2) - z
    }
    function put(i, j, s) { sum[i] += length(s) - length(l[i, j]); all += length(s) - length(l[i, j]); l[i, j] = s }
    BEGIN { small = 2200; tag = ENVIRON["NS_TAG"] " " }
    index($0, tag) == 1 { part[++g] = substr($0, length(tag) + 1, 1) + 0; name[g] = substr($0, length(tag) + 3); WORK = 0; next }
    { put(g + 0, ++n[g + 0], fit($0, small))
      if (all > max && small > 800) { small = 800; for (i = 0; i <= g; i++) for (j = 1; j <= n[i]; j++) put(i, j, fit(l[i, j], small)) }
      while (all > max) {
        b = 0; for (i = 1; i <= g; i++) if (sum[i] > sum[b]) b = i
        put(b, ++gone[b], ""); delete l[b, gone[b]]
      } }
    END {
      for (i = 0; i <= g; i++) if ((gone[i] || (part[i] && n[i] < each)) && when(l[i, gone[i] + 1]) > since + 0) { lost = 3; if (i && ++k <= 3) files = files " " name[i] }
      print lost + 0 files  # the first line: everything was looked at in time
      for (i = 0; i <= g; i++) {
        if (i) print "#file=" name[i]
        for (j = gone[i] + 1; j <= n[i]; j++) print l[i, j]
      }
    }' 2>/dev/null | (
    IFS= read -r x || exit 4
    [ ${#x} -le 1 ] || echo "${x#* }" >&2
    cat; exit "${x%% *}" )
}
first() { awk -v n="$1" 'NR <= n { print } END { exit (NR > n ? 3 : 0) }'; }  # LINES - the first ones; status 3 when there were more
# Open ports, one line for each address and port. What other machines can reach comes first, TCP before UDP: at most MAX lines of it,
# and a tenth of that for the ports only this server can reach. Status when more were open: 3 TCP and UDP, 4 UDP only, 5 only the latter.
# Only complete lines of the tool count (a process name may contain a line break).
ports() {  # MAX ss|netstat|proc
  awk -v max="$1" -v by="$2" '
    function once(s,  u, n, e, i, name, had, out) {  # ss names every process that holds the port, the first one last: each program once
      if (!(u = index(s, "users:(("))) return s
      n = split(substr(s, u + 8), e, /\),\(/); sub(/\)\)[ \t]*$/, "", e[n])
      for (i = n; i; i--) { name = e[i]; sub(/,pid=[0-9]+,fd=[0-9]+$/, "", name); if (!had[name]++) out = "(" e[i] (out == "" ? "" : ")," out) }
      return substr(s, 1, u + 6) out "))"
    }
    BEGIN { f = by == "ss" ? 5 : by == "netstat" ? 4 : 2 }  # the field with the address
    !/^(tcp|udp)/ || $f !~ /:[0-9A-F]+$/ || (by == "ss" && $2 != (/^tcp/ ? "LISTEN" : "UNCONN")) || (by == "netstat" && /^tcp/ && $6 != "LISTEN") || seen[$1, $f]++ { next }
    { c = ($f ~ /^127\.|^\[?::1\]?:[0-9]+$|^[0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F]7F:|^00000000000000000000000001000000:/ ? 3 : 1) + /^udp/
      l[c, ++n[c]] = substr(once($0), 1, 400) }
    END {
      for (c = 1; c <= 4; c++) {
        if (c == 3) { k = 0; max = max / 10 }
        for (i = 1; i <= n[c]; i++) { if (++k > max) { if (!cut) cut = c < 3 ? c + 2 : 5; break }; print l[c, i] }
      }
      exit cut + 0
    }'
}
# What the owner should know about this run (something was cut off or did not answer) goes into the last section. Lists that are not
# complete are named in the one before it, where nothing else is written: NovaShield compares them with the next scan, and what was
# missing is not new then.
NOTES=""
MARKS=""
note() { NOTES="$NOTES$1
"; }
mark() { for _m in "$@"; do MARKS="$MARKS$_m
"; done; }
left() {  # STATUS LOG [FILES] - what clip left out
  case $1 in 0) ;; 3) note "$2: more than fits into one report - only the newest lines were read${3:+ ($3)}" ;; *) note "$2: not read, this took too long" ;; esac
}
part() {  # STATUS NAME MARK... - a list that may have been cut short by its time limit
  _r=$1; _n=$2; shift 2
  case $_r in 124|137|143) mark "$@"; note "$_n: the list is not complete, this took too long" ;; esac
}
finish() { sec incomplete; printf '%s' "$MARKS"; sec notes; printf '%s' "$NOTES"; exit 0; }
JOURNAL=0
if has journalctl; then
  lim 30 journalctl -n 1 -q --no-pager >/dev/null 2>&1
  case $? in 0) JOURNAL=1 ;; 124|137|143) note "the journal did not answer within 30 seconds - it was not read" ;; esac
fi
SYSTEMD=0; [ -d /run/systemd/system ] && SYSTEMD=1
IS_ROOT=0; [ "$(id -u)" = 0 ] && IS_ROOT=1

# ------------------------------------------------------------------ meta
sec meta
echo "uid=$(id -u)"
echo "user=$(id -un 2>/dev/null)"
echo "hostname=$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null)"
echo "kernel=$(uname -r)"
echo "arch=$(uname -m)"
echo "now=$(date +%s)"
echo "tz=$(date +%z)"
echo "uptime=$(cut -d' ' -f1 /proc/uptime 2>/dev/null)"
echo "systemd=$SYSTEMD"
echo "end=notes"  # the last section: without it the report is not complete
echo "ssh_client=${NS_SSH_CLIENT:-${SSH_CLIENT:-}}"
if has systemd-detect-virt; then echo "virt=$(lim 10 systemd-detect-virt 2>/dev/null)"; fi
[ -f /.dockerenv ] && echo "container=docker"
grep -qa 'container=' /proc/1/environ 2>/dev/null && echo "container=$(tr '\0' '\n' </proc/1/environ | sed -n 's/^container=//p' | head -1)"

sec os_release
cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release 2>/dev/null

# Synology DSM: no os-release; the version lives in /etc.defaults/VERSION. Files only - no Synology tool is run.
if [ -r /etc.defaults/VERSION ]; then
  sec synology
  grep -E '^(majorversion|minorversion|major|minor|micro|productversion|buildphase|buildnumber|smallfixnumber|nano|base|builddate|os_name|unique|packing)=' \
    /etc.defaults/VERSION 2>/dev/null | head -20 | sed 's/^/ver_/'
  [ -r /proc/sys/kernel/syno_hw_version ] && echo "hw_version=$(head -1 /proc/sys/kernel/syno_hw_version 2>/dev/null)"
  grep -E '^(upnpmodelname|unique)=' /etc.defaults/synoinfo.conf 2>/dev/null | head -2 | sed 's/^/info_/'
  # DSM's update setting (Control Panel > Update & Restore): DSM 7 keeps it in update.conf, older ones in synoinfo.conf
  grep -iE '^[a-z_]*(autoupdate|auto_update)[a-z_]*=' /etc/synoinfo.conf 2>/dev/null | head -10 | sed 's/^/conf_/'
  [ -r /usr/syno/etc/update.conf ] && echo "update_conf=$(tr -d '\n\r\t' < /usr/syno/etc/update.conf 2>/dev/null | head -c 1500)"
fi

# ------------------------------------------------------------------ health (scan + probe)
sec health
echo "loadavg=$(cat /proc/loadavg 2>/dev/null)"
if has nproc; then echo "nproc=$(nproc)"; else echo "nproc=$(grep -c ^processor /proc/cpuinfo)"; fi
cpu_sample() { awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8+$9, $5+$6}' /proc/stat; }
a=$(cpu_sample); sleep 1; b=$(cpu_sample)
echo "cpu=$a $b"
awk '/^(MemTotal|MemAvailable|MemFree|Buffers|Cached|SwapTotal|SwapFree):/{gsub(":","",$1); print "mem_"$1"="$2}' /proc/meminfo
# connections the kernel remembers for the firewall, and how many it can: where the module is not loaded there is no such file
[ -r /proc/sys/net/netfilter/nf_conntrack_max ] && echo "conntrack=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null)/$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null)"
echo "rootfs_opts=$(awk '$2=="/"{print $4}' /proc/mounts | tail -1)"
# Kernels installed since the server started (ctime of their modules): a restart brings them into use. One that was there before was not
# started then and will not be the next time either: another kind of kernel beside this one, or a boot loader that is set to this one.
new_kernels() {
  up=$(cut -d. -f1 /proc/uptime 2>/dev/null)
  for d in /lib/modules/*/kernel; do
    v=${d%/kernel}; v=${v##*/}
    [ -n "$up" ] && [ -d "$d" ] && [ "$v" != "$(uname -r)" ] && [ "$(stat -c %Z "$d" 2>/dev/null || echo 0)" -gt $(($(date +%s) - up)) ] && echo "$v"
  done
}
KERNELS=$(new_kernels)
NR=""  # what the package manager says about a restart: 1 needed, 0 not needed, anything else: it could not say (its errors have status 1 too)
if has needs-restarting; then
  l=$(lim 60 needs-restarting -r 2>/dev/null); NR=$?
  case "$l" in *"Reboot is required"*|*"Reboot is suggested"*) NR=1 ;; *) [ $NR != 1 ] || NR=error ;; esac
fi
rr=0; if [ -f /var/run/reboot-required ] || [ -n "$KERNELS" ] || [ "$NR" = 1 ]; then rr=1; fi
echo "reboot_required=$rr"
if [ "$SYSTEMD" = 1 ]; then
  echo "failed_units=$(lim 15 systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | tr '\n' ' ')"
  echo "system_state=$(lim 15 systemctl is-system-running 2>/dev/null)"
fi
if ps -eo pid= >/dev/null 2>&1; then
  echo "zombies=$(ps -eo stat= | grep -c '^Z')"
  echo "dstate=$(ps -eo stat= | grep -c '^D')"
  echo "procs=$(ps -e --no-headers 2>/dev/null | wc -l)"
fi
if [ $JOURNAL = 1 ]; then
  echo "oom_24h=$(lim 60 journalctl -k --since '-24h' -q --no-pager 2>/dev/null | grep -ciE 'out of memory|oom-kill|oom_reaper')"
  echo "kernel_err_24h=$(lim 60 journalctl -k -p err --since '-24h' -q --no-pager 2>/dev/null | wc -l)"
elif [ "$IS_ROOT" = 1 ]; then
  echo "oom_24h=$(if has dmesg; then dmesg 2>/dev/null | grep -ciE 'out of memory|oom-kill'; else echo 0; fi)"
fi

HANGS=0
disks() {  # df option
  if [ $HANGS = 0 ]; then
    d=$(lim 10 df "$1" 2>/dev/null)
    case $? in 124|137|143) HANGS=1; note "disk usage: a network mount does not answer - only local disks are listed" ;;
      *) [ -z "$d" ] || printf '%s\n' "$d"; return ;; esac
  fi
  df_local "$1"
}
sec disks
disks -P
sec inodes
disks -Pi

sec processes
if ps -eo pid= >/dev/null 2>&1; then
  ps -eo pid=,user=,pcpu=,pmem=,etimes=,stat=,comm= --sort=-pcpu 2>/dev/null | head -25
  echo "--mem--"
  ps -eo pid=,user=,pcpu=,pmem=,etimes=,stat=,comm= --sort=-pmem 2>/dev/null | head -10
else
  ps -o pid,user,stat,comm 2>/dev/null | head -60
fi
sec process_names
if ps -eo comm= >/dev/null 2>&1; then ps -eo comm= | sort -u | head -800; else ps -o comm | sort -u | head -800; fi

if [ "$SYSTEMD" = 1 ]; then
  sec restarts
  units=$(lim 15 systemctl list-units --type=service --state=running,failed,activating --no-legend --plain 2>/dev/null | awk '{print $1}' | head -200)
  [ -n "$units" ] && lim 15 systemctl show -p Id -p NRestarts -p ActiveState $units 2>/dev/null
fi

# ------------------------------------------------------------------ attack logs (scan + probe)
sec ssh_log
SSH_PAT='Failed password|Failed publickey|Invalid user|authentication failure|Connection closed by (authenticating|invalid) user|Disconnected from (authenticating|invalid) user|maximum authentication attempts|Did not receive identification|banner exchange|Unable to negotiate|Bad protocol version|Accepted (password|publickey|keyboard)'
if [ $JOURNAL = 1 ]; then
  echo "#source=journal"
  if [ "$NS_SINCE_SSH" -gt 0 ] 2>/dev/null; then SINCE="@$NS_SINCE_SSH"; else SINCE="-24h"; fi
  # trusted journal fields (program AND uid 0) - lines a local user forges with logger -t sshd do not match
  lim 60 journalctl _UID=0 _COMM=sshd _COMM=sshd-session _COMM=sshd-auth --since "$SINCE" -o short-iso -q --no-pager 2>/dev/null \
    | grep -E "$SSH_PAT" | tail -n 5000 | clip 4000000; left $? "SSH log"
else
  for f in /var/log/auth.log /var/log/secure /var/log/messages; do
    if [ -f "$f" ] && [ -r "$f" ] && answers "$f" 20000; then
      echo "#source=$f"
      newest "$f" 20000 | grep -E 'sshd' | grep -E "$SSH_PAT" | tail -n 5000 | clip 4000000; left $? "$f"
      break
    fi
  done
fi

sec web_log
SINCE=$(($(date +%s) - 86400)); [ "$NS_SINCE_WEB" -gt $SINCE ] 2>/dev/null && SINCE=$NS_SINCE_WEB
# The log of the WAF, and the 40 others that were written to last: hosting servers have one for each site.
logs=$(ls -td /var/log/nginx/*access*.log /var/log/apache2/*access*.log /var/log/httpd/*access*log /var/log/caddy/*.log 2>/dev/null)
set --
while IFS= read -r f; do
  [ -f "$f" ] && [ -r "$f" ] && answers "$f" 4000 && set -- "$@" "$f"
done <<NSLOGS
/var/log/novashield-waf/audit.log
$(echo "$logs" | head -40 | sort)
NSLOGS
more=$(echo "$logs" | tail -n +41 | while IFS= read -r f && [ "$(stat -c %Y "$f" 2>/dev/null || echo 0)" -ge "$SINCE" ]; do echo; done | wc -l)
[ "$more" -eq 0 ] || note "web logs: $more more were written to and not read - there is room for 40"
EACH=4000; [ $# -le 12 ] || EACH=$((48000 / $#))  # lines
weblogs() {
  for f in "$@"; do
    if over "$f" 33554432; then echo "$NS_TAG 1 $f"; else echo "$NS_TAG 0 $f"; fi
    newest "$f" $EACH
  done
}
if [ $# -gt 0 ]; then
  exec 3>&1
  L=$(weblogs "$@" | clip 20000000 $SINCE $EACH 2>&1 >&3); r=$?
  exec 3>&-
  if [ $r = 4 ]; then  # nothing was sent yet: the end of every log, its lines as they are
    note "web logs: too much for this server to go through in time - only the last 1 MB of each was read"
    for f in "$@"; do
      echo "#file=$f"
      if over "$f" 1048576; then lim 5 tail -c 1048576 "$f" | tail -n +2; else lim 5 cat "$f"; fi
    done
  else left $r "web logs" "$L"; fi
fi

# Logins of self-hosted services: mail (Postfix, Dovecot), Proxmox VE / Backup Server, Vaultwarden, Home Assistant,
# Nextcloud. Read-only. Journal: the service's own unit (set by journald from the cgroup - a local user cannot log
# into another service's unit). Docker: the JSON log of the app's container. Nextcloud: its own log file.
sec app_log
APP_PAT='authentication fail|auth failed|Username or password is incorrect|Invalid admin token|invalid authentication|Login failed|Bruteforce attempt'
# journald cuts a line of a service at 48 KB: what the same process writes next is the rest of it, no message of its own
nocont() {
  awk '{ n = length($0) - index($0, ": ") - 1; long = n >= 49152 || /: \[48\.0K blob data\]$/ }
    $3 in cut { if (!long) delete cut[$3]; next }
    { if (long) cut[$3] = 1; print }'
}
# Docker writes a message of more than 16 KB as several entries with the same time, only the last one ends with a line feed (\n).
# Of a beginning without the words above the time is sent: NovaShield then knows what continues it. "parts" says that it can rely on that.
docker_app() {
  awk -v pat="$APP_PAT" 'BEGIN { pat = tolower(pat) }
    tolower($0) ~ pat { sub(/}$/, ",\"parts\":1}"); print; next }
    /([^n]|[^\\](\\\\)*n)","stream":"/ { if (sub(/^.*"time":"/, "{\"log\":\"\",\"time\":\"")) print }'
}
if [ $JOURNAL = 1 ]; then
  if [ "$NS_SINCE_SSH" -gt 600 ] 2>/dev/null; then SINCE="@$((NS_SINCE_SSH - 600))"; else SINCE="-24h"; fi
  echo "#source=journal"
  lim 60 journalctl -u 'postfix*' -u dovecot -u pvedaemon -u pveproxy -u proxmox-backup-proxy -u vaultwarden -u 'home-assistant*' \
    --since "$SINCE" -o short-iso -q --no-pager 2>/dev/null | nocont | grep -iE "$APP_PAT" | tail -n 3000 | clip 2000000; left $? "log of the mail and login services"
fi
if has docker; then
  ids=$(lim 30 docker ps -q --no-trunc 2>/dev/null | head -100)
  [ -n "$ids" ] && while read -r img lp; do
    case "$img" in *vaultwarden*|*nextcloud*|*home-assistant*|*homeassistant*) ;; *) continue ;; esac
    case "$lp" in /*-json.log) ;; *) continue ;; esac
    [ -f "$lp" ] && [ ! -L "$lp" ] && answers "$lp" 20000 || continue
    echo "#docker=$img"
    newest "$lp" 20000 | docker_app | tail -n 2000 | clip 2000000; left $? "log of $img"
  done <<NSDOCKER
$(lim 30 docker inspect -f '{{.Config.Image}} {{.LogPath}}' $ids 2>/dev/null)
NSDOCKER
fi
# (looked up under a time limit: a Docker volume can be a network mount)
NC=$(lim 10 sh -c 'for f in /var/www/nextcloud/data/nextcloud.log /var/www/html/data/nextcloud.log \
  /var/www/html/nextcloud/data/nextcloud.log /srv/nextcloud/data/nextcloud.log /var/snap/nextcloud/current/logs/nextcloud.log \
  /var/lib/docker/volumes/*/_data/data/nextcloud.log; do
  [ -f "$f" ] && [ ! -L "$f" ] && [ -r "$f" ] && printf "%s\n" "$f"
done' </dev/null)
for f in $NC; do
  answers "$f" 20000 || continue
  echo "#file=$f"
  newest "$f" 20000 | grep -E 'Login failed|Bruteforce attempt' | tail -n 2000 | clip 2000000; left $? "$f"
done

sec fail2ban
if has fail2ban-client; then
  echo "active=$(lim 15 systemctl is-active fail2ban 2>/dev/null || (has pgrep && pgrep -f fail2ban-server >/dev/null && echo active))"
  for j in $(lim 15 fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
    echo "jail=$j"
    lim 15 fail2ban-client status "$j" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*/banned=/p'
  done
fi

sec shield
if has nft; then
  echo "nft=1"
  lim 15 nft list tables 2>/dev/null | grep -qx 'table inet novashield' && echo "table=1"  # (its lists can be long)
  lim 15 nft list table inet novashield 2>/dev/null | grep -E 'counter packets' | head -20
else
  echo "nft=0"
fi

[ "$NS_MODE" = "probe" ] && finish

# ------------------------------------------------------------------ ssh daemon
sec sshd
if has sshd && SSHD_T=$(lim 15 sshd -T 2>/dev/null) && [ -n "$SSHD_T" ]; then
  echo "#mode=effective"; printf '%s\n' "$SSHD_T"
else
  echo "#mode=file"
  # drop-ins first: on modern distros they are included at the top and the first value wins
  cat /etc/ssh/sshd_config.d/*.conf 2>/dev/null
  cat /etc/ssh/sshd_config 2>/dev/null
fi
sec ssh_version
if has ssh; then ssh -V 2>&1; elif has sshd; then sshd -V 2>&1; fi | head -1

sec listening
if has ss; then
  by=ss; l=$(lim 60 ss -H -tulpn 2>/dev/null); r=$?
  case $r in 0|124|137|143) ;; *) l=$(lim 60 ss -tulpn 2>/dev/null); r=$? ;; esac
elif has netstat; then by=netstat; l=$(lim 60 netstat -tulpn 2>/dev/null); r=$?
else
  by=proc; r=0; echo "#proc"
  # (0A: a TCP port that waits for connections, 07: an open UDP port)
  l=$(for f in tcp tcp6 udp udp6; do [ -r /proc/net/$f ] && awk -v p=$f 'NR > 1 && $4 "" == (p ~ /^tcp/ ? "0A" : "07") { print p, $2, $4 }' /proc/net/$f; done)
fi
printf '%s\n' "$l" | ports 10000 $by
case $? in
  3) mark listening=tcp listening=udp; note "more than 10000 open ports that other machines can reach - the rest is not in the list" ;;
  4) mark listening=udp; note "more than 10000 open ports that other machines can reach - the rest (UDP) is not in the list" ;;
  5) note "more than 1000 open ports that only the server itself can reach - the rest is not in the list" ;;
esac
part $r "open ports" listening=tcp listening=udp

# ------------------------------------------------------------------ firewall
sec firewall
if has ufw; then echo "#ufw"; lim 20 ufw status verbose 2>/dev/null; fi
if has firewall-cmd; then echo "#firewalld state=$(lim 20 firewall-cmd --state 2>/dev/null)"; lim 20 firewall-cmd --list-all 2>/dev/null; fi
if has nft; then echo "#nft rules=$(lim 20 nft list ruleset 2>/dev/null | grep -cE '^\s+(ip|ip6|tcp|udp|iif|oif|ct|meta|counter|jump|drop|accept|reject)')"
  # (NovaShield, fail2ban and CrowdSec have tables of their own for the addresses they block: no policy of the server)
  lim 20 nft list chains 2>/dev/null | awk '$1 == "table" { family = $2; table = $3; bans = $3 ~ /^(novashield$|f2b-|crowdsec)/ } $1 == "chain" { chain = $2 }
    /hook input/ && !bans { print family ": " table " " chain " " $0 }' | head -20
fi
ends() { awk 'NR < 60 { print } { l = $0 } END { if (NR >= 60) print l }'; }  # the first rules and the last one
if has iptables; then echo "#iptables"; lim 20 iptables -S INPUT 2>/dev/null | ends; echo "#iptables_total=$(lim 20 iptables -S 2>/dev/null | wc -l)"; fi
if has ip6tables; then echo "#ip6tables"; lim 20 ip6tables -S INPUT 2>/dev/null | ends; fi
# an address other machines on the internet can use (00: global; fc and fd: local networks)
awk '$4 "" == "00" && $1 !~ /^f[cd]/ { f = 1 } END { exit !f }' /proc/net/if_inet6 2>/dev/null && echo "#public_ipv6"
sec firewall_raw
if has ufw && lim 20 ufw status 2>/dev/null | grep -q active; then lim 20 ufw status numbered 2>/dev/null
elif has firewall-cmd && lim 20 firewall-cmd --state >/dev/null 2>&1; then lim 20 firewall-cmd --list-all-zones 2>/dev/null | head -150
elif has nft; then lim 20 nft list ruleset 2>/dev/null | head -300
elif has iptables; then lim 20 iptables -S 2>/dev/null | head -300
fi

sec intrusion
for s in fail2ban crowdsec crowdsec-firewall-bouncer sshguard; do
  if [ "$SYSTEMD" = 1 ]; then echo "$s=$(lim 15 systemctl is-active $s 2>/dev/null)"; elif has pgrep && pgrep -x "$s" >/dev/null 2>&1; then echo "$s=active"; fi
done

# ------------------------------------------------------------------ updates / packages
sec updates
# "#refresh=failed": the package lists could not be brought up to date, or not read at all. That nothing is pending says nothing then.
asked() {  # NEEDED SECONDS COMMAND... - its output in $l; anything but 0 and NEEDED is no answer
  _n=$1; shift; l=$(lim "$@" 2>/dev/null); _r=$?
  [ $_r = 0 ] || [ $_r = "$_n" ] || { [ -n "$late" ] || echo "#refresh=failed"; late=1; return 1; }
}
late=""; REFRESH=0; [ "${NS_REFRESH:-0}" = 1 ] && [ "$IS_ROOT" = 1 ] && REFRESH=1
if has apt-get; then
  echo "#pm=apt"
  # (without the option a server of packages that does not answer is no error. An apt that does not know it ignores it.)
  [ $REFRESH = 0 ] || asked 0 120 apt-get update -qq -o APT::Update::Error-Mode=any
  asked 0 180 apt-get -s -o Debug::NoLocking=1 dist-upgrade
  printf '%s\n' "$l" | grep '^Inst ' | head -3000
elif has dnf || has yum; then
  # (yum fetches by itself what has expired, also in the list of security updates)
  if has dnf; then P=dnf NEW=--refresh C=-C SEC=--security; else P=yum NEW="" C="" SEC=security; fi
  echo "#pm=$P"
  # Status 100: there are updates. Also a repository that may be left out (skip_if_unavailable) has to answer; what the server
  # knows from the last time is asked for when one does not.
  if [ $REFRESH = 1 ]; then asked 100 120 $P -q $NEW --setopt='*.skip_if_unavailable=0' check-update; else asked 100 60 $P -q $C check-update; fi ||
    asked 100 60 $P -q -C check-update
  printf '%s\n' "$l" | sed '/^Obsoleting/,$d' | head -3000
  asked 0 60 $P -q $C updateinfo list $SEC || asked 0 60 $P -q -C updateinfo list $SEC
  echo "#security"
  printf '%s\n' "$l" | head -3000
elif has apk; then
  echo "#pm=apk"
  [ $REFRESH = 0 ] || asked 0 120 apk update -q
  asked 0 60 apk version -l '<'
  printf '%s\n' "$l" | tail -n +2 | head -3000
elif has zypper; then
  echo "#pm=zypper"
  [ $REFRESH = 0 ] || asked 0 120 zypper -q -n refresh
  asked 0 60 zypper -q -n --no-refresh list-updates
  printf '%s\n' "$l" | head -3000
  asked 0 60 zypper -q -n --no-refresh list-patches --category security
  echo "#security"
  printf '%s\n' "$l" | head -3000
elif has pacman; then
  echo "#pm=pacman"
  (lim 60 checkupdates 2>/dev/null || lim 60 pacman -Qu 2>/dev/null) | head -3000
fi

sec release
if has do-release-upgrade; then
  echo "prompt=$(sed -n 's/^Prompt=//p' /etc/update-manager/release-upgrades 2>/dev/null | head -1)"
  lim 60 do-release-upgrade -c 2>/dev/null | sed -n "s/^New release '\([^']*\)' available.*/new=\1/p" | head -1
fi

sec packages
if has dpkg-query; then
  echo "#fmt=dpkg"
  lim 180 dpkg-query -W -f='${db:Status-Abbrev} ${source:Package} ${source:Version}\n' 2>/dev/null | awk '$1=="ii"{print $2, $3}' | sort -u
elif has rpm; then
  echo "#fmt=rpm"
  lim 180 rpm -qa --qf '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' 2>/dev/null | sort -u
elif has apk; then
  echo "#fmt=apk"
  lim 60 apk list -I 2>/dev/null
elif [ -r /etc.defaults/VERSION ] && [ -d /var/packages ]; then
  # Synology packages: id|version|display name from each package's INFO file
  echo "#fmt=synopkg"
  for f in /var/packages/*/INFO; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    awk '/^(package|version|displayname)=/ { k = substr($0, 1, index($0, "=") - 1); v = substr($0, index($0, "=") + 1)
      gsub(/^"|"$/, "", v); gsub(/[|\r]/, "", v); if (!(k in a)) a[k] = v }
      END { if (a["package"] != "") print a["package"] "|" a["version"] "|" a["displayname"] }' "$f" 2>/dev/null
  done | head -400
fi

sec reboot
[ -f /var/run/reboot-required ] && echo "required_file=1" && cat /var/run/reboot-required.pkgs 2>/dev/null | head -20 | sed 's/^/pkg=/'
[ -z "$NR" ] || echo "needs_restarting=$NR"
echo "running=$(uname -r)"
[ -z "$KERNELS" ] || printf 'newest_module=%s\n' $KERNELS

sec autoupdates
if has apt-config; then
  lim 15 apt-config dump 2>/dev/null | grep -E '^APT::Periodic::(Unattended-Upgrade|Update-Package-Lists) '
  dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed' && echo "unattended_installed=1"
fi
if [ "$SYSTEMD" = 1 ]; then
  for t in dnf-automatic.timer dnf-automatic-install.timer dnf5-automatic.timer yum-cron apt-daily-upgrade.timer unattended-upgrades; do
    echo "unit:$t=$(lim 15 systemctl is-enabled $t 2>/dev/null)"
  done
fi
[ -f /etc/dnf/automatic.conf ] && grep -E '^\s*(apply_updates|upgrade_type)' /etc/dnf/automatic.conf
[ -f /etc/yum/yum-cron.conf ] && grep -E '^\s*(apply_updates|update_cmd)' /etc/yum/yum-cron.conf

# ------------------------------------------------------------------ accounts
sec accounts
awk -F: '$3==0{print "uid0="$1}' /etc/passwd
awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ {print "shell="$1":"$3":"$7}' /etc/passwd
if [ -r /etc/shadow ]; then awk -F: '($2==""){print "emptypw="$1}' /etc/shadow; echo "shadow_readable=1"; fi
grep -rhsE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | head -20 | sed 's/^/nopasswd=/'
[ -f /root/.ssh/authorized_keys ] && echo "root_keys=$(grep -cvE '^\s*(#|$)' /root/.ssh/authorized_keys 2>/dev/null)"

# ------------------------------------------------------------------ kernel hardening
sec sysctl
for k in net.ipv4.tcp_syncookies net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter \
  net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects \
  net.ipv6.conf.all.accept_redirects net.ipv6.conf.default.accept_redirects \
  net.ipv4.conf.all.secure_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects \
  net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route net.ipv6.conf.all.accept_source_route \
  net.ipv4.icmp_echo_ignore_broadcasts net.ipv4.icmp_ignore_bogus_error_responses net.ipv4.conf.all.log_martians \
  net.ipv4.tcp_rfc1337 net.ipv4.ip_forward net.ipv4.tcp_max_syn_backlog net.ipv4.tcp_synack_retries \
  kernel.randomize_va_space kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope \
  kernel.unprivileged_bpf_disabled fs.protected_hardlinks fs.protected_symlinks fs.suid_dumpable kernel.sysrq; do
  p="/proc/sys/$(echo "$k" | tr . /)"
  [ -r "$p" ] && echo "$k=$(cat "$p" 2>/dev/null | head -1)"
done

sec mac
[ -r /sys/module/apparmor/parameters/enabled ] && echo "apparmor=$(cat /sys/module/apparmor/parameters/enabled)"
has aa-status && echo "apparmor_profiles=$(lim 15 aa-status --enabled 2>/dev/null && lim 15 aa-status 2>/dev/null | sed -n 's/^\([0-9]*\) profiles are in enforce mode.*/\1/p')"
has getenforce && echo "selinux=$(getenforce 2>/dev/null)"

sec services
if [ "$SYSTEMD" = 1 ]; then
  for s in auditd systemd-timesyncd chronyd chrony ntpd ntp rsyslog systemd-journald docker containerd; do
    echo "$s=$(lim 15 systemctl is-active $s 2>/dev/null)"
  done
fi
has timedatectl && echo "ntp_synced=$(lim 15 timedatectl show -p NTPSynchronized --value 2>/dev/null)"
has chronyc && lim 15 chronyc tracking 2>/dev/null | grep -E '^(Leap status|System time)' | sed 's/^/chrony:/'

# ------------------------------------------------------------------ filesystem
sec files
for f in /etc/shadow /etc/gshadow /etc/passwd /etc/ssh/sshd_config /etc/sudoers; do
  [ -e "$f" ] && echo "perm=$(stat -c '%a %U %G %n' "$f" 2>/dev/null)"
done
echo "tmp_opts=$(awk '$2=="/tmp"{print $4}' /proc/mounts | tail -1)"
lim 60 find /etc /usr/bin /usr/sbin /bin /sbin /usr/local/bin /usr/local/sbin -xdev -type f -perm -0002 2>/dev/null | head -20 | sed 's/^/ww=/'
lim 60 find /tmp /var/tmp /dev/shm -xdev -maxdepth 3 -type f -perm -0100 ! -path '*/systemd-private-*' ! -path '*/snap-private-tmp/*' 2>/dev/null | head -20 | sed 's/^/tmpexec=/'

# ------------------------------------------------------------------ containers (docker + podman)
sec containers
for rt in docker podman; do
  has $rt || continue
  if [ "$rt" = docker ] && [ ! -S /var/run/docker.sock ] && [ ! -S /run/docker.sock ]; then continue; fi
  v=$(lim 10 $rt --version 2>/dev/null); health=Health  # ("docker" can be Podman, too. Podman 3 has the health under another name)
  case "$v" in podman*) [ "$rt" = podman ] || ! has podman || continue; case "$v" in *" "[123].*) health=Healthcheck ;; esac ;; esac
  lim 60 $rt info >/dev/null 2>&1 || { echo "runtime=$rt|unreachable"; continue; }
  echo "runtime=$rt|$(lim 30 $rt version --format '{{.Server.Version}}' 2>/dev/null)"
  [ "$rt" = docker ] && echo "sock=$(stat -c '%a %U %G' /var/run/docker.sock 2>/dev/null)"
  [ "$rt" = docker ] && echo "swarm=$(lim 30 docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null)"
  [ "$rt" = docker ] && [ -f /etc/docker/daemon.json ] && echo "daemon_json=$(tr -d '\n\t' </etc/docker/daemon.json | head -c 4000)"
  for try in 1 2; do  # (a container that was removed in between: once more)
    ids=$(lim 30 $rt ps -aq 2>/dev/null); r=$?; l=""
    [ -z "$ids" ] || { l=$(lim 60 $rt inspect --format '{{.Name}}|{{.Config.Image}}|{{.State.Status}}|{{with .State.'$health'}}{{.Status}}{{end}}|{{.RestartCount}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.PidMode}}|{{join .HostConfig.CapAdd ","}}|{{range .Mounts}}{{.Source}}:{{.Destination}}:{{.RW}};{{end}}|{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{.HostConfig.Memory}}|{{.HostConfig.RestartPolicy.Name}}|{{.Created}}|{{.Image}}|{{range $p, $c := .NetworkSettings.Ports}}{{range $c}}{{.HostIP}}:{{.HostPort}}->{{$p}},{{end}}{{end}}|{{.State.ExitCode}}|{{.State.StartedAt}}' $(echo "$ids" | head -200) 2>/dev/null); r=$?; }
    [ $r != 0 ] || break
  done
  [ -z "$l" ] || printf '%s\n' "$l" | sed "s/^/ctr=$rt|/"
  [ $r = 0 ] || echo "unread=$rt"  # not all of them are in the list
  imgs=$(lim 30 $rt ps -a --format '{{.Image}}' 2>/dev/null | sort -u | head -100)
  [ -n "$imgs" ] && lim 60 $rt image inspect --format '{{.Id}}|{{.Created}}|{{join .RepoTags ","}}|{{join .RepoDigests ","}}' $imgs 2>/dev/null | sed "s/^/img=$rt|/"
  # runtime drift: files changed inside running containers since they started (immutable images should not change)
  for n in $(lim 30 $rt ps --format '{{.Names}}' 2>/dev/null | head -40); do
    lim 60 $rt diff "$n" 2>/dev/null | awk -v rt="$rt" -v n="$n" '
      { t++ }
      $1 ~ /^[AC]$/ && $2 !~ /__pycache__|\.pyc$/ && ($2 ~ /^\/(usr\/)?(local\/)?(s?bin|lib(32|64)?)\// || $2 ~ /^\/etc\/(passwd|shadow|group|sudoers|ld\.so\.preload|crontab|cron\.|profile\.d\/|rc\.local)/ || $2 ~ /^\/root\/\.(ssh|bashrc|profile)/ || $2 ~ /^\/(tmp|dev\/shm|var\/tmp)\/\.[^\/]+$/ || ($1 == "A" && $2 ~ /^\/(var\/www|app|srv|opt|home|usr\/share\/nginx)\/.*\.(php[0-9]?|phtml|phar|jspx?|aspx?|cgi|pl|sh|so)$/)) { s++; if (s <= 6) e = e (e == "" ? "" : ",") $1 " " $2 }
      END { print "drift=" rt "|" n "|" t + 0 "|" s + 0 "|" e }'
  done
  if [ "${NS_TRIVY:-0}" = 1 ] && has trivy; then
    for i in $(lim 30 $rt ps --format '{{.Image}}' 2>/dev/null | sort -u | head -15); do
      echo "trivy=$i|$(lim 180 trivy image -q --scanners vuln --severity CRITICAL,HIGH --format template --template '{{range .}}{{range .Vulnerabilities}}{{.Severity}} {{.VulnerabilityID}} {{.PkgName}} {{.FixedVersion}};{{end}}{{end}}' "$i" 2>/dev/null | head -c 20000)"
    done
  fi
done
has kubelet && echo "k8s=kubelet"
has k3s && echo "k8s=k3s"

# ------------------------------------------------------------------ kernel
sec kernel
echo "running=$(uname -r)"
echo "version=$(uname -v)"
echo "tainted=$(cat /proc/sys/kernel/tainted 2>/dev/null)"
[ -r /sys/kernel/security/lockdown ] && echo "lockdown=$(cat /sys/kernel/security/lockdown)"
has canonical-livepatch && echo "livepatch=$(lim 15 canonical-livepatch status 2>/dev/null | grep -m1 -E 'running|state' | tr -s ' ')"
has kpatch && echo "kpatch=$(lim 15 kpatch list 2>/dev/null | grep -c '\[enabled\]')"
for f in /sys/devices/system/cpu/vulnerabilities/*; do [ -r "$f" ] && echo "cpuvuln=$(basename "$f")|$(cat "$f")"; done
echo "installed=$(for d in /lib/modules/*/; do [ -d "$d" ] && basename "$d"; done 2>/dev/null | sort -V | tr '\n' ' ')"
echo "cpu_model=$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ *//')"

# ------------------------------------------------------------------ persistence & drift (keys, cron, services, suid)
sec ssh_keys
# The accounts own these files and can change them at any moment: read as a regular file, for at most 10 seconds, and only what
# sshd looks at (no NUL characters, empty lines and comments). That may be 1 MB, taken from the first 20 MB.
KEYS_S=10
readkeys() {  # FILE - ends with "$NS_TAG" when the file did not answer
  { lim $KEYS_S sh -c '[ -f "$1" ] && [ -r "$1" ] && exec head -c 20000000 "$1"' sh "$1" </dev/null 2>/dev/null
    case $? in 124|137|143) printf '\n%s\n' "$NS_TAG" ;; esac
  } | tr -d '\000' | tr -s '\n' | sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' | head -c 1000000
}
KG=0  # ssh-keygen: 1 = reads keys from standard input (OpenSSH 7.2), 2 = older, wants a file
if has ssh-keygen; then case "$(ssh-keygen -lf - </dev/null 2>&1)" in *stdin*) KG=1 ;; *) KG=2 ;; esac; fi
LATE=0; WAITED=0
while IFS=: read -r u home; do
  for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
    [ $WAITED -lt 120 ] || { mark "ssh_keys=$u"; break; }
    keys=$(readkeys "$f")
    case "$keys" in *"$NS_TAG")
      LATE=$((LATE + 1)); WAITED=$((WAITED + KEYS_S)); mark "ssh_keys=$u"
      [ $LATE -gt 2 ] || note "$f did not answer - its keys were not read"
      [ $LATE -lt 2 ] || KEYS_S=2  # many of them: less time for each
      break ;;
    esac
    big=$(lim 10 find -L "$f" -type f -size +39062 2>/dev/null)
    [ ${#keys} -lt 999000 ] || big=1
    [ -z "$big" ] || note "$f is unusually large - only its beginning was read"
    [ -n "$keys" ] || continue
    r=0
    if [ $KG = 1 ]; then
      l=$(printf '%s\n' "$keys" | lim 10 ssh-keygen -lf - 2>/dev/null); r=$?
    elif [ $KG = 2 ] && [ -z "$big" ] && [ "$(lim 10 sh -c '[ -f "$1" ] && exec tr -dc "\000" < "$1"' sh "$f" </dev/null | head -c 1 | wc -c)" -eq 0 ]; then
      l=$(lim 10 ssh-keygen -lf "$f" 2>/dev/null); r=$?
    else
      l=$(printf '%s\n' "$keys" | grep -vE '^[[:space:]]*(#|$)' | awk '{print $1" "substr($2,1,24)"... "$3}')
    fi
    [ -z "$l" ] || printf '%s\n' "$l" | sed "s|^|$u\||" | first 2000 || note "$f has more than 2000 keys - the rest is not in the list"
    # once more those that only start one command: ssh-keygen does not show the options of a line
    [ $KG != 1 ] || printf '%s\n' "$keys" | grep -i 'command="' | lim 10 ssh-keygen -lf - 2>/dev/null | head -n 2000 | sed "s/^[0-9]*/$u|command/"
    part $r "keys in $f" "ssh_keys=$u"
  done
done <<NSPASSWD
$(awk -F: '($7 !~ /(nologin|false)$/ || $1=="root") && $6!="" {print $1":"$6}' /etc/passwd)
NSPASSWD
[ $LATE -le 2 ] || note "$((LATE - 2)) more key files did not answer$([ $WAITED -lt 120 ] || echo ' - the keys of the accounts after them were not read either')"
sec persistence
for f in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do
  [ -f "$f" ] && echo "cron=$f|$(if has cksum; then cksum <"$f" | cut -d' ' -f1; else wc -c <"$f"; fi 2>/dev/null)"
done
if [ "$SYSTEMD" = 1 ]; then
  l=$(lim 60 systemctl list-unit-files --state=enabled --no-legend --plain 2>/dev/null); r=$?
  printf '%s\n' "$l" | awk 'NF { print "enabled="$1 }' | head -300
  part $r "autostart services" persistence=enabled_units
fi
l=$(lim 60 find /usr /bin /sbin /opt -xdev -type f -perm -4000 2>/dev/null); r=$?
printf '%s\n' "$l" | head -100 | sed -n 's/^./suid=&/p'
part $r "SUID programs" persistence=suid
# Files that start programs: at set times, at boot, at a login or together with another program. Listed ("<checksum>|<path>") is only
# what no package vouches for - a new package, or an update of one, changes nothing here. The checksum is the kind the package database has.
packaged() {  # PLACE... -> "<checksum> <path>" of the files that packages brought. Status not 0: they are not all there
  if has dpkg-query; then
    sed -n 's/^ \(\/[^ ]*\) \([0-9a-f]\{32\}\).*/\2 \1/p' /var/lib/dpkg/status
    cat /var/lib/dpkg/info/*.md5sums
    [ -z "$(ls /var/lib/dpkg/updates)" ]  # (else packages are being installed right now)
  elif has rpm; then
    # shellcheck disable=SC2046
    lim 60 rpm -q --qf '[%{FILEDIGESTS} %{FILENAMES}\n]' $(lim 60 find -L "$@" -maxdepth 3 -type f -exec rpm -qf --qf '%{NAME}\n' {} + | grep -v ' ' | sort -u)
  elif has apk; then
    awk 'BEGIN { for (i = 0; i < 64; i++) v[substr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", i + 1, 1)] = i }
      { k = substr($0, 1, 2); t = substr($0, 3) } k == "F:" { d = t } k == "R:" { f = t }
      k == "Z:" && t ~ /^Q1/ && d ~ /^etc/ {  # a SHA-1 in base64: two characters are three hexadecimal digits
        h = ""; for (i = 3; i < 29; i += 2) h = h sprintf("%03x", v[substr(t, i, 1)] * 64 + v[substr(t, i + 1, 1)])
        print h sprintf("%x", int(v[substr(t, 29, 1)] / 4)), d "/" f }' /lib/apk/db/installed
  fi 2>/dev/null
}
if has dpkg-query; then SUM=md5sum; elif has rpm; then SUM=sha256sum; elif has apk; then SUM=sha1sum; else SUM=sha256sum; fi
if has $SUM; then
  set -- /etc/crontab /etc/anacrontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/periodic \
    /var/spool/cron/crontabs /var/spool/cron/tabs /var/spool/cron/atjobs /var/spool/at /etc/systemd/system /etc/systemd/user \
    /etc/systemd/system-generators /etc/systemd/user-generators /usr/local/lib/systemd /etc/rc.d /etc/local.d /usr/local/etc/rc.d \
    /etc/profile.d /etc/environment.d /etc/ssh/sshrc /etc/pam.d /etc/ld.so.conf /etc/ld.so.conf.d /etc/modules /etc/modules-load.d \
    /etc/modprobe.d /etc/udev/rules.d /etc/update-motd.d
  for f in /etc/init.d /etc/rc?.d; do [ -L "$f" ] || set -- "$@" "$f"; done  # (a link: another name of what is in /etc/rc.d)
  for f in /var/spool/cron/* $(grep -lsiE 'invoke|install-pkgs|auto-detect|::(bin|tools)' /etc/apt/apt.conf /etc/apt/apt.conf.d/*); do
    [ ! -f "$f" ] || set -- "$@" "$f"  # (of the settings of apt those that start something)
  done
  if has dpkg-query || has rpm; then  # places of the packages: listed is what was changed or added there
    for f in /usr/lib /lib; do [ -L $f ] || set -- "$@" $f/systemd/system $f/systemd/user $f/systemd/system-generators $f/systemd/user-generators $f/udev/rules.d $f/modprobe.d; done
  fi
  links=$(find "$@" -maxdepth 3 -type l 2>/dev/null)
  # (hidden files and what an update puts next to a changed file are read by nobody)
  files=$(lim 30 find -L "$@" -maxdepth 3 -type f ! -name '.*' ! -name '*~' ! -name '*.dpkg-[a-z][a-z][a-z]' ! -name '*.dpkg-dist' \
    ! -name '*.ucf-[a-z][a-z][a-z]' ! -name '*.ucf-dist' ! -name '*.rpmnew' ! -name '*.rpmsave' ! -name '*.rpmorig' ! -path '/var/spool/at/spool/*' \
    -exec $SUM {} + 2>/dev/null); r=$?
  homes=$(IFS='
'; set -f  # they belong to their accounts: read are only regular files, up to 1 MB
    # shellcheck disable=SC2046
    set -- $(awk -F: '($7 !~ /(nologin|false)$/ || $1 == "root") && $6 != "" { n = split(".bashrc .bash_profile .bash_login .bash_logout .bash_aliases .profile .zshenv .zshrc .ssh/rc .config/systemd/user", f, " ")
      for (i = 1; i <= n; i++) print $6 "/" f[i] }' /etc/passwd)
    unset IFS
    [ $# -gt 0 ] || exit 0
    lim 10 find "$@" -maxdepth 3 ! -type d \( ! -type f -o -size +2048 \) 2>/dev/null | sed 's/^/unread  /'
    lim 20 find "$@" -maxdepth 3 -type f -size -2049 -exec $SUM {} + 2>/dev/null); h=$?
  l=$({ printf '%s\n' "$links" | sed 's/^/l /'; printf '%s\n' "$files" | sed 's/^/f /'; printf '%s\n' "$homes" | sed 's/^/h /'; packaged "$@" && echo all; } | awk '
    function name(p) { sub(/^[ *\/]*(usr\/)?/, "", p); return p }  # (a package may know a file without the /usr it is in today)
    $1 == "l" { link[substr($0, 3)]; next }
    $1 == "f" || $1 == "h" {
      s = substr($0, 3); if (s ~ /^\\/) { s = substr(s, 2); gsub(/\\\\/, "\\", s) }  # the way an unusual name is written
      if ((i = index(s, " ")) < 2) next
      sum[++n] = substr(s, 1, i - 1); path[n] = substr(s, i + 2); want[sum[n]]
      kind[n] = $1 == "f" && path[n] in link ? "l" : $1; if (kind[n] == "f") here[sum[n]]
      next
    }
    $1 == "all" { all = 1 }
    $1 in want { any[$1]; brought[$1, name(substr($0, length($1) + 1))] }
    END {
      if (!all) { print "?"; exit }
      for (i = 1; i <= n; i++) {
        # a link, or a file in a home: does a package have the same file anywhere? A link may also stand for a file looked at here
        if (kind[i] == "f" ? (sum[i], name(path[i])) in brought : sum[i] in any || (kind[i] == "l" && sum[i] in here)) continue
        if (kind[i] == "f" && path[i] ~ /^\/etc\/systemd\/(system|user)\/snap[.-][^\/]*$/) continue  # see below
        if (path[i] ~ /^\/var\/spool\/(cron\/atjobs|at)\//) sub(/[^\/]*$/, "*", path[i])  # (the job of "at" has a number for a name)
        print "start=" sum[i] "|" path[i]
      }
    }' | sort -u | first 2000) || { mark persistence=starts; note "more than 2000 files that start programs - the rest is not in the list"; }
  if [ "$l" = "?" ]; then mark persistence=starts; note "files that start programs were not compared: packages were being installed, or their database does not answer"
  else printf '%s\n' "$l"; fi
  for f in /etc/systemd/system/snap[.-]* /etc/systemd/user/snap[.-]*; do  # of a snap: without what is another one after every update (its revision) or start of snapd (the times of a timer)
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    sed '/^OnCalendar=/d; s/revision x\{0,1\}[0-9]*$//; s/_x\{0,1\}[0-9]*\.snap/.snap/g; s/-x\{0,1\}[0-9]*\.mount/.mount/g; s#\(/snap/[^/ ]*\)/x\{0,1\}[0-9][0-9]*#\1#g' "$f" |
      $SUM | sed "s#[^0-9a-f].*#|$(printf '%s\n' "$f" | sed 's/-x\{0,1\}[0-9]*\.mount$/.mount/; s/\\/\\\\/g')#; s/^/start=/"
  done | sort -u
  for f in /var/lib/systemd/linger/*; do [ ! -f "$f" ] || echo "start=0|$f"; done  # services of this account run without a login
  part $r "files that start programs" persistence=starts
  part $h "files that start programs, in the homes" persistence=starts
  echo "starts=read"
fi

# ------------------------------------------------------------------ websites hosted here
sec websites
if has nginx; then
  echo "server=nginx|$(lim 15 nginx -v 2>&1 | head -1)"
  lim 60 nginx -T 2>/dev/null | grep -E '^\s*server_name\s' | sed 's/^\s*server_name\s*//; s/;.*//' | tr ' ' '\n' | grep -E '^[A-Za-z0-9*.-]+\.[A-Za-z]{2,}$' | sort -u | head -40 | sed 's/^/domain=/'
  [ -f /etc/nginx/conf.d/novashield-protect.conf ] && echo "ns_protect=1"
fi
ACTL=""
# "httpd" is Apache on some systems and the small web server of BusyBox on others, which would start here: only a program with
# Apache's name in it is asked for its version
apache() { has "$1" && { [ "$1" != httpd ] || tr '\0' '\n' <"$(command -v httpd)" | grep -qi apache; } 2>/dev/null; }
for c in apache2ctl apachectl httpd; do apache $c && { ACTL=$c; break; }; done
# rules and traps of NovaShield: playbook, web server, layout (their first line names it since 0.6.3); the last line says that all could be read
ok=read
while read -r p s f; do
  [ -f "$f" ] || continue
  [ -r "$f" ] || { ok=""; continue; }
  v=$(sed -n '1s/^# Managed by NovaShield[^,]*, layout \([0-9]\{1,4\}\)[.:].*/\1/p' "$f")
  echo "webrules=$p|$s|${v:-1}"
done <<NSRULES
nginx_protection nginx /etc/nginx/conf.d/novashield-protect.conf
web_scraper_block nginx /etc/nginx/conf.d/novashield-scraper.conf
traps_web nginx /etc/nginx/conf.d/novashield-traps.conf
apache_protection apache /etc/apache2/conf-enabled/zz-novashield-protect.conf
web_scraper_block apache /etc/apache2/conf-enabled/zz-novashield-scraper.conf
traps_web apache /etc/apache2/conf-enabled/zz-novashield-traps.conf
apache_protection apache /etc/httpd/conf.d/zz-novashield-protect.conf
web_scraper_block apache /etc/httpd/conf.d/zz-novashield-scraper.conf
traps_web apache /etc/httpd/conf.d/zz-novashield-traps.conf
NSRULES
[ -z "$ok" ] || echo "webrules=$ok"
for a in apache2 httpd; do
  apache $a || continue
  echo "server=$a|$(lim 15 $a -v 2>/dev/null | head -1)"
  [ -n "$ACTL" ] && lim 15 $ACTL -S 2>/dev/null | grep -oE '(namevhost|alias) [A-Za-z0-9.-]+\.[A-Za-z]{2,}' | awk '{print "domain="$2}' | sort -u | head -40
done
has caddy && echo "server=caddy|$(lim 15 caddy version 2>/dev/null | head -1)"
if has nginx && lim 60 nginx -T 2>/dev/null | grep -qE '^[[:space:]]*modsecurity[[:space:]]+on'; then echo "waf=modsecurity-nginx"; fi
m=$(grep -hsE '^[[:space:]]*SecRuleEngine' /etc/nginx/novashield-waf/main.conf /etc/modsecurity/novashield-waf.conf /etc/httpd/modsecurity.d/novashield-waf.conf \
  /etc/modsecurity/modsecurity.conf /etc/httpd/conf.d/mod_security.conf 2>/dev/null | head -1 | awk '{print $2}')
if [ -n "$ACTL" ] && lim 15 $ACTL -M 2>/dev/null | grep -q security2_module; then
  echo "waf=modsecurity-apache"
  if [ -z "$m" ]; then  # switched on in another file? The module alone does nothing.
    l=$(lim 15 $ACTL -t -D DUMP_INCLUDES 2>/dev/null | sed -n 's/^ *([^)]*) *//p')
    [ -z "$l" ] || m=$(printf '%s\n' "$l" | while IFS= read -r f; do grep -hsE '^[[:space:]]*SecRuleEngine' "$f"; done | tail -1 | awk '{print $2}')
    [ -z "$l" ] || m=${m:-Off}
  fi
fi
[ -z "$m" ] || echo "waf_mode=$m"
# NovaShield's WAF file names the policy and the SHA-256 of what follows: a hand edit on the server shows up
for f in /etc/nginx/novashield-waf/main.conf /etc/modsecurity/novashield-waf.conf /etc/httpd/modsecurity.d/novashield-waf.conf; do
  [ -f "$f" ] || continue
  echo "waf_own=1"
  h=$(grep -m1 '^# NovaShield WAF policy ' "$f" 2>/dev/null)
  [ -n "$h" ] || continue
  echo "$h" | awk '{print "waf_policy="$5}'
  want=$(echo "$h" | awk '{print $6}')
  if [ -n "$want" ] && has sha256sum; then
    got=$(sed -n '/^# NovaShield WAF policy /,$p' "$f" | sed '1d' | sed '/^Include /,$d' | sha256sum | cut -c1-16)
    if [ "$got" = "$want" ]; then echo "waf_edited=0"; else echo "waf_edited=1"; fi
  fi
  grep -q '^# NovaShield first installation' "$f" && echo "waf_first=1"
  break
done

if has smbd || [ -f /etc/samba/smb.conf ]; then
  echo "samba=$(lim 15 smbd -V 2>/dev/null | head -1)"
  lim 15 testparm -s </dev/null 2>/dev/null | grep -iE '^[[:space:]]*(server min protocol|min protocol)[[:space:]]*=' | head -1 | sed 's/^[[:space:]]*/samba_min_protocol=/'
fi

# ------------------------------------------------------------------ certificates on disk (web server / Let's Encrypt)
sec certs
if has openssl; then
  {
    ls /etc/letsencrypt/live/*/cert.pem 2>/dev/null
    has nginx && lim 60 nginx -T 2>/dev/null | awk '$1=="ssl_certificate"{gsub(";","",$2); print $2}'
    for d in /etc/apache2 /etc/httpd; do
      [ -d "$d" ] && grep -rhsE '^[[:space:]]*SSLCertificateFile[[:space:]]' "$d" 2>/dev/null | awk '{print $2}'
    done
  } | grep -v '\$' | tr -d '"' | sort -u | head -40 | while IFS= read -r f; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    e=$(lim 10 openssl x509 -enddate -noout -in "$f" 2>/dev/null | cut -d= -f2-) || continue
    [ -n "$e" ] || continue
    n=$(lim 10 openssl x509 -subject -noout -in "$f" 2>/dev/null | sed 's/^subject= *//')
    echo "cert=$f|$e|$n"
  done
fi
if [ -d /etc/letsencrypt/renewal ] && ls /etc/letsencrypt/renewal/*.conf >/dev/null 2>&1; then
  echo "letsencrypt=1"
  if [ "$SYSTEMD" = 1 ]; then
    for t in certbot.timer snap.certbot.renew.timer; do lim 15 systemctl is-active -q "$t" 2>/dev/null && echo "renew=$t"; done
  fi
  grep -lsE 'certbot|letsencrypt' /etc/cron.d/* /etc/crontab /var/spool/cron/crontabs/* /var/spool/cron/* 2>/dev/null | head -3 | sed 's/^/renew=cron:/'
fi
[ -d /root/.acme.sh ] && echo "acmesh=1"

# ------------------------------------------------------------------ file integrity (hashes + package verification)
sec integrity
B=""
if has sha256sum; then
  for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d/* /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* \
           /etc/pam.d/sshd /etc/pam.d/sudo /etc/pam.d/common-auth /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/ld.so.preload \
           /etc/hosts /etc/rc.local /etc/profile /etc/bash.bashrc /etc/environment /etc/security/access.conf /root/.bashrc /root/.profile; do
    [ -f "$f" ] && echo "f=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)|$f"
  done
  B=$(for b in sudo su passwd login ssh sshd ps ls netstat ss top find bash sh curl wget crontab systemctl id who w lsof ip cron; do
    p=$(command -v $b 2>/dev/null) || continue
    case "$p" in /*) ;; *) continue ;; esac
    p=$(readlink -f "$p" 2>/dev/null || echo "$p")
    echo "b=$(sha256sum "$p" 2>/dev/null | cut -d' ' -f1)|$p"
  done | sort -u)
  printf '%s\n' "$B"
  B=$(printf '%s\n' "$B" | sed 's/^[^|]*|//')  # their paths
fi
[ -s /etc/ld.so.preload ] && grep -vE '^\s*(#|$)' /etc/ld.so.preload | head -5 | sed 's/^/preload=/'
# Verified are the core packages and those of the programs above; "o=" names the package of a program and its version.
# (A package may know a program without the /usr it is in today.)
r=0
# shellcheck disable=SC2086,SC2046
if has dpkg; then
  echo "verify_tool=dpkg"
  O=$(lim 60 dpkg-query -S $B $(printf '%s\n' "$B" | sed 's/^\/usr//') 2>/dev/null | sed -n 's/^\([^ ,:]*\)\(:[a-z0-9]*\)\{0,1\}: \//\1 \//p')
  P=$(dpkg-query -W -f='${Package} ${Version}\n' openssh-server openssh-client sudo coreutils procps util-linux login passwd bash libpam-modules \
      libpam-runtime systemd iproute2 net-tools findutils curl wget cron libc6 libc-bin $(printf '%s\n' "$O" | cut -d' ' -f1) 2>/dev/null | awk 'NF > 1' | sort -u)
  printf '%s\n' "$P" "$O" | awk '$2 !~ /^\// { v[$1] = $2; next } v[$1] != "" { print "o=" $2 "|" $1 " " v[$1] }'
  P=$(printf '%s\n' "$P" | cut -d' ' -f1 | sort -u)
  [ -z "$P" ] || { l=$(lim 60 dpkg --verify $P 2>/dev/null); r=$?; }
  printf '%s\n' "$l" | grep -vE '^missing|/usr/share/(doc|man|info|locale|lintian)/|^$' | head -60 | sed 's/^/v=/'
elif has rpm; then
  echo "verify_tool=rpm"
  O=$([ -z "$B" ] || lim 60 rpm -qf --qf '[%{=NAME} %{=VERSION}-%{=RELEASE} %{FILENAMES}\n]' $B 2>/dev/null | sort -u | awk -v b="$(echo $B)" '
    function name(p) { sub(/^\/usr/, "", p); return p }
    BEGIN { n = split(b, x, " "); for (i = 1; i <= n; i++) want[name(x[i])] } NF == 3 && name($3) in want')
  printf '%s\n' "$O" | sed -n 's/^\([^ ]* [^ ]*\) \(.*\)/o=\2|\1/p'
  P=$(rpm -q --qf '%{NAME}\n' openssh-server openssh-clients sudo coreutils procps-ng util-linux shadow-utils bash pam systemd \
      iproute net-tools findutils curl wget cronie glibc $(printf '%s\n' "$O" | cut -d' ' -f1) 2>/dev/null | grep -v ' ' | sort -u)
  [ -z "$P" ] || { l=$(lim 60 rpm -V --nodeps --noscripts $P 2>/dev/null); r=$?; }
  printf '%s\n' "$l" | grep -vE ' is not installed|^missing|/usr/share/(doc|man|info|locale)/|^$' | head -60 | sed 's/^/v=/'
elif has apk; then
  echo "verify_tool=apk"
  echo "verified="  # (all of them)
  [ -z "$B" ] || lim 60 apk info --who-owns $B 2>/dev/null | sed -n 's/^\(\/.*\) is owned by \([^ ]*\)$/o=\1|\2/p'
  l=$(lim 60 apk audit --system 2>/dev/null); r=$?
  printf '%s\n' "$l" | grep -E '^[AUD] (usr/)?(s?bin|lib)/' | head -60 | sed 's/^/a=/'
fi
# shellcheck disable=SC2086
[ -z "${P:-}" ] || echo "verified=$(echo $P)"
part $r "verification of the packages"
case $r in 124|137|143) ;; *) echo "verify_done=1" ;; esac

# ------------------------------------------------------------------ Proxmox VE
sec proxmox
if has pveversion; then
  echo "version=$(lim 20 pveversion 2>/dev/null | head -1)"
  grep -rhsE '^[[:space:]]*deb[[:space:]].*enterprise\.proxmox\.com' /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null | head -3 | sed 's/^/enterprise_repo=/'
  for f in /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] && grep -q 'enterprise\.proxmox\.com' "$f" && ! grep -qiE '^Enabled:[[:space:]]*(no|false)' "$f" && echo "enterprise_repo=$f"
  done
  echo "subscription=$(lim 20 pvesubscription get 2>/dev/null | sed -n 's/^status: *//p' | head -1)"
  [ -f /etc/pve/jobs.cfg ] && echo "backup_jobs=$(grep -c '^vzdump:' /etc/pve/jobs.cfg)"
  [ -f /etc/pve/vzdump.cron ] && echo "backup_cron=$(grep -cvE '^[[:space:]]*(#|$|PATH)' /etc/pve/vzdump.cron)"
  echo "tfa_root=$(grep -c 'root@pam' /etc/pve/priv/tfa.cfg 2>/dev/null)"
  echo "fw_cluster=$(sed -n 's/^enable: *//p' /etc/pve/firewall/cluster.fw 2>/dev/null | head -1)"
  lim 20 qm list 2>/dev/null | tail -n +2 | awk '{print "vm="$1"|"$2"|"$3}' | head -200
  lim 20 pct list 2>/dev/null | tail -n +2 | awk '{print "ct="$1"|"$NF"|"$2}' | head -200
fi
finish
