# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
# NovaShield realtime stream. Read-only: follows the attack-relevant logs and reports health metrics
# every 10 seconds, so alarms fire within seconds instead of at the next 5-minute probe.
# Output lines:  W <web log line>   S <auth/kernel log line>   M <metrics>   H (heartbeat)
export LC_ALL=C
has() { command -v "$1" >/dev/null 2>&1; }
# Line-by-line prefixing in plain sh: awk/mawk would block-buffer piped input.
pfx() { while IFS= read -r l; do printf '%s %s\n' "$1" "$l" || exit 0; done; }
WEB=$(ls /var/log/nginx/*access*.log /var/log/apache2/*access*.log /var/log/httpd/*access*log /var/log/caddy/*.log /var/log/novashield-waf/audit.log 2>/dev/null | sort -u | head -13)
[ -n "$WEB" ] && tail -n0 -q -F $WEB 2>/dev/null | pfx W &
# Journal fields set by journald itself, not by the sender: the program name (_COMM) AND root (_UID=0), or the
# kernel transport. A local user can name a process "sshd" or call logger -t sshd - but cannot log as uid 0.
if has journalctl && journalctl -n 1 -q --no-pager >/dev/null 2>&1; then
  journalctl -f -n0 -q -o short-iso _UID=0 _COMM=sshd _COMM=sshd-session _COMM=sshd-auth _COMM=sudo _COMM=su \
    _COMM=useradd _COMM=usermod _COMM=groupadd _COMM=gpasswd _COMM=passwd _COMM=chpasswd \
    + _TRANSPORT=kernel 2>/dev/null | pfx S &
else  # no journal: syslog files (any local user can write to them through logger - weaker)
  F=$(ls /var/log/auth.log /var/log/secure /var/log/kern.log 2>/dev/null | head -3)
  [ -n "$F" ] && tail -n0 -q -F $F 2>/dev/null | pfx S &
fi
# Health metrics every 10 s:  M <epoch> <load1> <cpus> <cpu%> <mem%> <swap%>|<fs> <use%> <mount>|...
metrics() {
  NP=$(grep -c '^processor' /proc/cpuinfo 2>/dev/null)
  [ "${NP:-0}" -gt 0 ] 2>/dev/null || NP=1
  P="0 0"
  while :; do
    R=$(df -P 2>/dev/null | awk -v prev="$P" -v np="$NP" -v now="$(date +%s)" '
      FNR == 1 { f++ }
      f == 1 && $1 == "cpu" { t = 0; for (i = 2; i <= 9 && i <= NF; i++) t += $i; idle = $5 + $6 }
      f == 2 { sub(":", "", $1); m[$1] = $2 }
      f == 3 { load = $1 }
      f == 4 && FNR > 1 && $5 ~ /%$/ && $1 ~ /^\// { mnt = $6; for (i = 7; i <= NF; i++) mnt = mnt " " $i; d = d "|" $1 " " $5 " " mnt }
      END {
        split(prev, p, " "); cpu = -1
        if (p[1] > 0 && t - p[1] > 0) cpu = 100 * (1 - (idle - p[2]) / (t - p[1]))
        av = ("MemAvailable" in m) ? m["MemAvailable"] : m["MemFree"] + m["Buffers"] + m["Cached"]
        mem = m["MemTotal"] > 0 ? 100 * (1 - av / m["MemTotal"]) : -1
        sw = m["SwapTotal"] > 0 ? 100 * (1 - m["SwapFree"] / m["SwapTotal"]) : 0
        printf "M %d %s %d %.1f %.1f %.1f%s@%d %d\n", now, load, np, cpu, mem, sw, d, t, idle
      }' /proc/stat /proc/meminfo /proc/loadavg -) || exit 0
    P=${R##*@}
    printf '%s\n' "${R%@*}" || exit 0
    sleep 10
  done
}
metrics &
# Heartbeat: when NovaShield disconnects the write fails and every follower of this group is stopped.
( trap '' PIPE; while printf 'H\n' 2>/dev/null; do sleep 20; done; kill 0 ) &
echo "READY"
wait
