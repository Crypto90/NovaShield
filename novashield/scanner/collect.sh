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
# (some shells, e.g. Synology's, log every "command not found" to the system log: every tool is checked first)
sec() { echo "@@NS-$NS_TAG:$1"; }
TO=""; has timeout && TO="timeout 60"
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
echo "ssh_client=${NS_SSH_CLIENT:-${SSH_CLIENT:-}}"
if has systemd-detect-virt; then echo "virt=$(systemd-detect-virt 2>/dev/null)"; fi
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
echo "rootfs_opts=$(awk '$2=="/"{print $4}' /proc/mounts | tail -1)"
rr=0; [ -f /var/run/reboot-required ] && rr=1
if has needs-restarting; then needs-restarting -r >/dev/null 2>&1 || rr=1; fi
# (only directories: DSM keeps its modules directly in /lib/modules, without a per-kernel directory)
km=$(ls -1 /lib/modules 2>/dev/null | sort -V | tail -1); [ -n "$km" ] && [ -d "/lib/modules/$km" ] && [ "$(uname -r)" != "$km" ] && rr=1
echo "reboot_required=$rr"
if [ "$SYSTEMD" = 1 ]; then
  echo "failed_units=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | tr '\n' ' ')"
  echo "system_state=$(systemctl is-system-running 2>/dev/null)"
fi
if ps -eo pid= >/dev/null 2>&1; then
  echo "zombies=$(ps -eo stat= | grep -c '^Z')"
  echo "dstate=$(ps -eo stat= | grep -c '^D')"
  echo "procs=$(ps -e --no-headers 2>/dev/null | wc -l)"
fi
if has journalctl; then
  echo "oom_24h=$($TO journalctl -k --since '-24h' -q --no-pager 2>/dev/null | grep -ciE 'out of memory|oom-kill|oom_reaper')"
  echo "kernel_err_24h=$($TO journalctl -k -p err --since '-24h' -q --no-pager 2>/dev/null | wc -l)"
elif [ "$IS_ROOT" = 1 ]; then
  echo "oom_24h=$(if has dmesg; then dmesg 2>/dev/null | grep -ciE 'out of memory|oom-kill'; else echo 0; fi)"
fi

sec disks
df -P 2>/dev/null
sec inodes
df -Pi 2>/dev/null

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
  units=$(systemctl list-units --type=service --state=running,failed,activating --no-legend --plain 2>/dev/null | awk '{print $1}' | head -200)
  [ -n "$units" ] && systemctl show -p Id -p NRestarts -p ActiveState $units 2>/dev/null
fi

# ------------------------------------------------------------------ attack logs (scan + probe)
sec ssh_log
SSH_PAT='Failed password|Failed publickey|Invalid user|authentication failure|Connection closed by (authenticating|invalid) user|Disconnected from (authenticating|invalid) user|maximum authentication attempts|Did not receive identification|banner exchange|Unable to negotiate|Bad protocol version|Accepted (password|publickey|keyboard)'
if has journalctl && $TO journalctl -n 1 -q --no-pager >/dev/null 2>&1; then
  echo "#source=journal"
  if [ "$NS_SINCE_SSH" -gt 0 ] 2>/dev/null; then SINCE="@$NS_SINCE_SSH"; else SINCE="-24h"; fi
  # trusted journal fields (program AND uid 0) - lines a local user forges with logger -t sshd do not match
  $TO journalctl _UID=0 _COMM=sshd _COMM=sshd-session _COMM=sshd-auth --since "$SINCE" -o short-iso -q --no-pager 2>/dev/null \
    | grep -E "$SSH_PAT" | tail -n 5000
else
  for f in /var/log/auth.log /var/log/secure /var/log/messages; do
    if [ -r "$f" ]; then echo "#source=$f"; tail -n 20000 "$f" | grep -E 'sshd' | grep -E "$SSH_PAT" | tail -n 5000; break; fi
  done
fi

sec web_log
n=0; seen=" "
for f in /var/log/nginx/*access*.log /var/log/apache2/*access*.log /var/log/httpd/*access*log /var/log/caddy/*.log /var/log/novashield-waf/audit.log; do
  [ -r "$f" ] || continue
  case "$seen" in *" $f "*) continue ;; esac
  seen="$seen$f "
  n=$((n+1)); [ $n -gt 12 ] && break
  echo "#file=$f"
  tail -n 4000 "$f"
done

# Logins of self-hosted services: mail (Postfix, Dovecot), Proxmox VE / Backup Server, Vaultwarden, Home Assistant,
# Nextcloud. Read-only. Journal: the service's own unit (set by journald from the cgroup - a local user cannot log
# into another service's unit). Docker: the JSON log of the app's container. Nextcloud: its own log file.
sec app_log
APP_PAT='authentication fail|auth failed|Username or password is incorrect|Invalid admin token|invalid authentication|Login failed|Bruteforce attempt'
if has journalctl && $TO journalctl -n 1 -q --no-pager >/dev/null 2>&1; then
  if [ "$NS_SINCE_SSH" -gt 600 ] 2>/dev/null; then SINCE="@$((NS_SINCE_SSH - 600))"; else SINCE="-24h"; fi
  echo "#source=journal"
  $TO journalctl -u 'postfix*' -u dovecot -u pvedaemon -u pveproxy -u proxmox-backup-proxy -u vaultwarden -u 'home-assistant*' \
    --since "$SINCE" -o short-iso -q --no-pager 2>/dev/null | grep -iE "$APP_PAT" | tail -n 3000
fi
if has docker; then
  ids=$($TO docker ps -q --no-trunc 2>/dev/null | head -100)
  [ -n "$ids" ] && $TO docker inspect -f '{{.Config.Image}} {{.LogPath}}' $ids 2>/dev/null | while read -r img lp; do
    case "$img" in *vaultwarden*|*nextcloud*|*home-assistant*|*homeassistant*) ;; *) continue ;; esac
    case "$lp" in /*-json.log) ;; *) continue ;; esac
    [ -f "$lp" ] && [ ! -L "$lp" ] || continue
    echo "#docker=$img"
    tail -n 20000 "$lp" | grep -iE "$APP_PAT" | tail -n 2000
  done
fi
for f in /var/www/nextcloud/data/nextcloud.log /var/www/html/data/nextcloud.log /var/www/html/nextcloud/data/nextcloud.log \
  /srv/nextcloud/data/nextcloud.log /var/snap/nextcloud/current/logs/nextcloud.log /var/lib/docker/volumes/*/_data/data/nextcloud.log; do
  [ -f "$f" ] && [ ! -L "$f" ] && [ -r "$f" ] || continue
  echo "#file=$f"
  tail -n 20000 "$f" | grep -E 'Login failed|Bruteforce attempt' | tail -n 2000
done

sec fail2ban
if has fail2ban-client; then
  echo "active=$(systemctl is-active fail2ban 2>/dev/null || (has pgrep && pgrep -f fail2ban-server >/dev/null && echo active))"
  for j in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
    echo "jail=$j"
    fail2ban-client status "$j" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*/banned=/p'
  done
fi

sec shield
if has nft; then
  echo "nft=1"
  nft list table inet novashield >/dev/null 2>&1 && echo "table=1"
  nft list table inet novashield 2>/dev/null | grep -E 'counter packets' | head -20
else
  echo "nft=0"
fi

[ "$NS_MODE" = "probe" ] && exit 0

# ------------------------------------------------------------------ ssh daemon
sec sshd
if has sshd && SSHD_T=$(sshd -T 2>/dev/null) && [ -n "$SSHD_T" ]; then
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
if has ss; then ss -H -tulpn 2>/dev/null || ss -tulpn 2>/dev/null | tail -n +2
elif has netstat; then netstat -tulpn 2>/dev/null | tail -n +3
else
  echo "#proc"
  for f in tcp tcp6 udp udp6; do [ -r /proc/net/$f ] && awk -v p=$f 'NR>1{print p, $2, $4}' /proc/net/$f; done
fi

# ------------------------------------------------------------------ firewall
sec firewall
if has ufw; then echo "#ufw"; ufw status verbose 2>/dev/null; fi
if has firewall-cmd; then echo "#firewalld state=$(firewall-cmd --state 2>/dev/null)"; firewall-cmd --list-all 2>/dev/null; fi
if has nft; then echo "#nft rules=$(nft list ruleset 2>/dev/null | grep -cE '^\s+(ip|ip6|tcp|udp|iif|oif|ct|meta|counter|jump|drop|accept|reject)')"
  nft list chains 2>/dev/null | grep -E 'hook input' | head -20
fi
if has iptables; then echo "#iptables"; iptables -S INPUT 2>/dev/null | head -60; echo "#iptables_total=$(iptables -S 2>/dev/null | wc -l)"; fi
if has ip6tables; then echo "#ip6tables"; ip6tables -S INPUT 2>/dev/null | head -10; fi
sec firewall_raw
if has ufw && ufw status 2>/dev/null | grep -q active; then ufw status numbered 2>/dev/null
elif has firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then firewall-cmd --list-all-zones 2>/dev/null | head -150
elif has nft; then nft list ruleset 2>/dev/null | head -300
elif has iptables; then iptables -S 2>/dev/null | head -300
fi

sec intrusion
for s in fail2ban crowdsec crowdsec-firewall-bouncer sshguard; do
  if [ "$SYSTEMD" = 1 ]; then echo "$s=$(systemctl is-active $s 2>/dev/null)"; elif has pgrep && pgrep -x "$s" >/dev/null 2>&1; then echo "$s=active"; fi
done

# ------------------------------------------------------------------ updates / packages
sec updates
if has apt-get; then
  echo "#pm=apt"
  if [ "${NS_REFRESH:-0}" = 1 ] && [ "$IS_ROOT" = 1 ]; then
    $TO apt-get update -qq >/dev/null 2>&1 || echo "#refresh=failed"
  fi
  apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep '^Inst ' | head -3000
elif has dnf; then
  echo "#pm=dnf"
  R="-C"; [ "${NS_REFRESH:-0}" = 1 ] && [ "$IS_ROOT" = 1 ] && R="--refresh"
  $TO dnf -q $R check-update 2>/dev/null | sed '/^Obsoleting/,$d' | head -3000
  echo "#security"
  $TO dnf -q -C updateinfo list --security 2>/dev/null | head -3000
elif has yum; then
  echo "#pm=yum"
  $TO yum -q check-update 2>/dev/null | sed '/^Obsoleting/,$d' | head -3000
  echo "#security"
  $TO yum -q updateinfo list security 2>/dev/null | head -3000
elif has apk; then
  echo "#pm=apk"
  [ "${NS_REFRESH:-0}" = 1 ] && [ "$IS_ROOT" = 1 ] && $TO apk update -q >/dev/null 2>&1
  apk version -l '<' 2>/dev/null | tail -n +2 | head -3000
elif has zypper; then
  echo "#pm=zypper"
  $TO zypper -q -n --no-refresh list-updates 2>/dev/null | head -3000
  echo "#security"
  $TO zypper -q -n --no-refresh list-patches --category security 2>/dev/null | head -3000
elif has pacman; then
  echo "#pm=pacman"
  (checkupdates 2>/dev/null || pacman -Qu 2>/dev/null) | head -3000
fi

sec release
if has do-release-upgrade; then
  echo "prompt=$(sed -n 's/^Prompt=//p' /etc/update-manager/release-upgrades 2>/dev/null | head -1)"
  $TO do-release-upgrade -c 2>/dev/null | sed -n "s/^New release '\([^']*\)' available.*/new=\1/p" | head -1
fi

sec packages
if has dpkg-query; then
  echo "#fmt=dpkg"
  dpkg-query -W -f='${db:Status-Abbrev} ${source:Package} ${source:Version}\n' 2>/dev/null | awk '$1=="ii"{print $2, $3}' | sort -u
elif has rpm; then
  echo "#fmt=rpm"
  rpm -qa --qf '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' 2>/dev/null | sort -u
elif has apk; then
  echo "#fmt=apk"
  apk list -I 2>/dev/null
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
if has needs-restarting; then needs-restarting -r >/dev/null 2>&1; echo "needs_restarting=$?"; fi
echo "running=$(uname -r)"
km=$(ls -1 /lib/modules 2>/dev/null | sort -V | tail -1); [ -n "$km" ] && [ -d "/lib/modules/$km" ] && echo "newest_module=$km"

sec autoupdates
if has apt-config; then
  apt-config dump 2>/dev/null | grep -E '^APT::Periodic::(Unattended-Upgrade|Update-Package-Lists) '
  dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed' && echo "unattended_installed=1"
fi
if [ "$SYSTEMD" = 1 ]; then
  for t in dnf-automatic.timer dnf-automatic-install.timer dnf5-automatic.timer yum-cron apt-daily-upgrade.timer unattended-upgrades; do
    echo "unit:$t=$(systemctl is-enabled $t 2>/dev/null)"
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
has aa-status && echo "apparmor_profiles=$(aa-status --enabled 2>/dev/null && aa-status 2>/dev/null | sed -n 's/^\([0-9]*\) profiles are in enforce mode.*/\1/p')"
has getenforce && echo "selinux=$(getenforce 2>/dev/null)"

sec services
if [ "$SYSTEMD" = 1 ]; then
  for s in auditd systemd-timesyncd chronyd chrony ntpd ntp rsyslog systemd-journald docker containerd; do
    echo "$s=$(systemctl is-active $s 2>/dev/null)"
  done
fi
has timedatectl && echo "ntp_synced=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)"
has chronyc && chronyc tracking 2>/dev/null | grep -E '^(Leap status|System time)' | sed 's/^/chrony:/'

# ------------------------------------------------------------------ filesystem
sec files
for f in /etc/shadow /etc/gshadow /etc/passwd /etc/ssh/sshd_config /etc/sudoers; do
  [ -e "$f" ] && echo "perm=$(stat -c '%a %U %G %n' "$f" 2>/dev/null)"
done
echo "tmp_opts=$(awk '$2=="/tmp"{print $4}' /proc/mounts | tail -1)"
$TO find /etc /usr/bin /usr/sbin /bin /sbin /usr/local/bin /usr/local/sbin -xdev -type f -perm -0002 2>/dev/null | head -20 | sed 's/^/ww=/'
$TO find /tmp /var/tmp /dev/shm -xdev -maxdepth 3 -type f -perm -0100 ! -path '*/systemd-private-*' ! -path '*/snap-private-tmp/*' 2>/dev/null | head -20 | sed 's/^/tmpexec=/'

# ------------------------------------------------------------------ containers (docker + podman)
sec containers
for rt in docker podman; do
  has $rt || continue
  if [ "$rt" = docker ] && [ ! -S /var/run/docker.sock ] && [ ! -S /run/docker.sock ]; then continue; fi
  $TO $rt info >/dev/null 2>&1 || { echo "runtime=$rt|unreachable"; continue; }
  echo "runtime=$rt|$($rt version --format '{{.Server.Version}}' 2>/dev/null)"
  [ "$rt" = docker ] && echo "sock=$(stat -c '%a %U %G' /var/run/docker.sock 2>/dev/null)"
  [ "$rt" = docker ] && [ -f /etc/docker/daemon.json ] && echo "daemon_json=$(tr -d '\n\t' </etc/docker/daemon.json | head -c 4000)"
  ids=$($rt ps -aq 2>/dev/null | head -200)
  [ -n "$ids" ] && $TO $rt inspect --format '{{.Name}}|{{.Config.Image}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{.RestartCount}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.PidMode}}|{{join .HostConfig.CapAdd ","}}|{{range .Mounts}}{{.Source}}:{{.Destination}}:{{.RW}};{{end}}|{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{.HostConfig.Memory}}|{{.HostConfig.RestartPolicy.Name}}|{{.Created}}|{{.Image}}|{{range $p, $c := .NetworkSettings.Ports}}{{range $c}}{{.HostIp}}:{{.HostPort}}->{{$p}},{{end}}{{end}}|{{.State.ExitCode}}|{{.State.StartedAt}}' $ids 2>/dev/null | sed "s/^/ctr=$rt|/"
  imgs=$($rt ps -a --format '{{.Image}}' 2>/dev/null | sort -u | head -100)
  [ -n "$imgs" ] && $TO $rt image inspect --format '{{.Id}}|{{.Created}}|{{join .RepoTags ","}}|{{join .RepoDigests ","}}' $imgs 2>/dev/null | sed "s/^/img=$rt|/"
  # runtime drift: files changed inside running containers since they started (immutable images should not change)
  for n in $($rt ps --format '{{.Names}}' 2>/dev/null | head -40); do
    $TO $rt diff "$n" 2>/dev/null | awk -v rt="$rt" -v n="$n" '
      { t++ }
      $1 ~ /^[AC]$/ && $2 !~ /__pycache__|\.pyc$/ && ($2 ~ /^\/(usr\/)?(local\/)?(s?bin|lib(32|64)?)\// || $2 ~ /^\/etc\/(passwd|shadow|group|sudoers|ld\.so\.preload|crontab|cron\.|profile\.d\/|rc\.local)/ || $2 ~ /^\/root\/\.(ssh|bashrc|profile)/ || $2 ~ /^\/(tmp|dev\/shm|var\/tmp)\/\.[^\/]+$/ || ($1 == "A" && $2 ~ /^\/(var\/www|app|srv|opt|home|usr\/share\/nginx)\/.*\.(php[0-9]?|phtml|phar|jspx?|aspx?|cgi|pl|sh|so)$/)) { s++; if (s <= 6) e = e (e == "" ? "" : ",") $1 " " $2 }
      END { print "drift=" rt "|" n "|" t + 0 "|" s + 0 "|" e }'
  done
  if [ "${NS_TRIVY:-0}" = 1 ] && has trivy; then
    for i in $($rt ps --format '{{.Image}}' 2>/dev/null | sort -u | head -15); do
      echo "trivy=$i|$(timeout 180 trivy image -q --scanners vuln --severity CRITICAL,HIGH --format template --template '{{range .}}{{range .Vulnerabilities}}{{.Severity}} {{.VulnerabilityID}} {{.PkgName}} {{.FixedVersion}};{{end}}{{end}}' "$i" 2>/dev/null | head -c 20000)"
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
has canonical-livepatch && echo "livepatch=$(canonical-livepatch status 2>/dev/null | grep -m1 -E 'running|state' | tr -s ' ')"
has kpatch && echo "kpatch=$(kpatch list 2>/dev/null | grep -c '\[enabled\]')"
for f in /sys/devices/system/cpu/vulnerabilities/*; do [ -r "$f" ] && echo "cpuvuln=$(basename "$f")|$(cat "$f")"; done
echo "installed=$(for d in /lib/modules/*/; do [ -d "$d" ] && basename "$d"; done 2>/dev/null | sort -V | tr '\n' ' ')"
echo "cpu_model=$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ *//')"

# ------------------------------------------------------------------ persistence & drift (keys, cron, services, suid)
sec ssh_keys
awk -F: '($7 !~ /(nologin|false)$/ || $1=="root") && $6!="" {print $1":"$6}' /etc/passwd | while IFS=: read -r u home; do
  for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
    [ -r "$f" ] || continue
    if has ssh-keygen; then
      ssh-keygen -lf "$f" 2>/dev/null | sed "s|^|$u\||"
    else
      grep -vE '^\s*(#|$)' "$f" | awk -v u="$u" '{print u"|"$1" "substr($2,1,24)"... "$3}'
    fi
  done
done
sec persistence
for f in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do
  [ -f "$f" ] && echo "cron=$f|$(if has cksum; then cksum <"$f" | cut -d' ' -f1; else wc -c <"$f"; fi 2>/dev/null)"
done
if [ "$SYSTEMD" = 1 ]; then
  systemctl list-unit-files --state=enabled --no-legend --plain 2>/dev/null | awk '{print "enabled="$1}' | head -300
fi
$TO find /usr /bin /sbin /opt -xdev -type f -perm -4000 2>/dev/null | head -100 | sed 's/^/suid=/'

# ------------------------------------------------------------------ websites hosted here
sec websites
if has nginx; then
  echo "server=nginx|$(nginx -v 2>&1 | head -1)"
  $TO nginx -T 2>/dev/null | grep -E '^\s*server_name\s' | sed 's/^\s*server_name\s*//; s/;.*//' | tr ' ' '\n' | grep -E '^[A-Za-z0-9*.-]+\.[A-Za-z]{2,}$' | sort -u | head -40 | sed 's/^/domain=/'
  [ -f /etc/nginx/conf.d/novashield-protect.conf ] && echo "ns_protect=1"
fi
ACTL=""
for c in apache2ctl apachectl httpd; do has $c && { ACTL=$c; break; }; done
for a in apache2 httpd; do
  has $a || continue
  echo "server=$a|$($a -v 2>/dev/null | head -1)"
  [ -n "$ACTL" ] && $ACTL -S 2>/dev/null | grep -oE '(namevhost|alias) [A-Za-z0-9.-]+\.[A-Za-z]{2,}' | awk '{print "domain="$2}' | sort -u | head -40
done
has caddy && echo "server=caddy|$(caddy version 2>/dev/null | head -1)"
if has nginx && $TO nginx -T 2>/dev/null | grep -qE '^[[:space:]]*modsecurity[[:space:]]+on'; then echo "waf=modsecurity-nginx"; fi
if [ -n "$ACTL" ] && $ACTL -M 2>/dev/null | grep -q security2_module; then echo "waf=modsecurity-apache"; fi
grep -hsE '^[[:space:]]*SecRuleEngine' /etc/nginx/novashield-waf/main.conf /etc/modsecurity/novashield-waf.conf /etc/httpd/modsecurity.d/novashield-waf.conf \
  /etc/modsecurity/modsecurity.conf /etc/httpd/conf.d/mod_security.conf 2>/dev/null | head -1 | awk '{print "waf_mode="$2}'
# NovaShield's WAF file names the policy and the SHA-256 of what follows: a hand edit on the server shows up
for f in /etc/nginx/novashield-waf/main.conf /etc/modsecurity/novashield-waf.conf /etc/httpd/modsecurity.d/novashield-waf.conf; do
  [ -f "$f" ] || continue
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
  echo "samba=$(smbd -V 2>/dev/null | head -1)"
  testparm -s 2>/dev/null | grep -iE '^[[:space:]]*(server min protocol|min protocol)[[:space:]]*=' | head -1 | sed 's/^[[:space:]]*/samba_min_protocol=/'
fi

# ------------------------------------------------------------------ certificates on disk (web server / Let's Encrypt)
sec certs
if has openssl; then
  {
    ls /etc/letsencrypt/live/*/cert.pem 2>/dev/null
    has nginx && $TO nginx -T 2>/dev/null | awk '$1=="ssl_certificate"{gsub(";","",$2); print $2}'
    for d in /etc/apache2 /etc/httpd; do
      [ -d "$d" ] && grep -rhsE '^[[:space:]]*SSLCertificateFile[[:space:]]' "$d" 2>/dev/null | awk '{print $2}'
    done
  } | grep -v '\$' | tr -d '"' | sort -u | head -40 | while IFS= read -r f; do
    [ -r "$f" ] || continue
    e=$(openssl x509 -enddate -noout -in "$f" 2>/dev/null | cut -d= -f2-) || continue
    [ -n "$e" ] || continue
    n=$(openssl x509 -subject -noout -in "$f" 2>/dev/null | sed 's/^subject= *//')
    echo "cert=$f|$e|$n"
  done
fi
if [ -d /etc/letsencrypt/renewal ] && ls /etc/letsencrypt/renewal/*.conf >/dev/null 2>&1; then
  echo "letsencrypt=1"
  if [ "$SYSTEMD" = 1 ]; then
    for t in certbot.timer snap.certbot.renew.timer; do systemctl is-active -q "$t" 2>/dev/null && echo "renew=$t"; done
  fi
  grep -lsE 'certbot|letsencrypt' /etc/cron.d/* /etc/crontab /var/spool/cron/crontabs/* /var/spool/cron/* 2>/dev/null | head -3 | sed 's/^/renew=cron:/'
fi
[ -d /root/.acme.sh ] && echo "acmesh=1"

# ------------------------------------------------------------------ file integrity (hashes + package verification)
sec integrity
if has sha256sum; then
  for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d/* /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* \
           /etc/pam.d/sshd /etc/pam.d/sudo /etc/pam.d/common-auth /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/ld.so.preload \
           /etc/hosts /etc/rc.local /etc/profile /etc/bash.bashrc /etc/environment /etc/security/access.conf /root/.bashrc /root/.profile; do
    [ -f "$f" ] && echo "f=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)|$f"
  done
  for b in sudo su passwd login ssh sshd ps ls netstat ss top find bash sh curl wget crontab systemctl id who w lsof ip cron; do
    p=$(command -v $b 2>/dev/null) || continue
    case "$p" in /*) ;; *) continue ;; esac
    p=$(readlink -f "$p" 2>/dev/null || echo "$p")
    echo "b=$(sha256sum "$p" 2>/dev/null | cut -d' ' -f1)|$p"
  done | sort -u
fi
[ -s /etc/ld.so.preload ] && grep -vE '^\s*(#|$)' /etc/ld.so.preload | head -5 | sed 's/^/preload=/'
if has dpkg; then
  P=$(dpkg-query -W -f='${Package}\n' openssh-server openssh-client sudo coreutils procps util-linux login passwd bash libpam-modules \
      libpam-runtime systemd iproute2 net-tools findutils curl wget cron libc6 libc-bin 2>/dev/null)
  echo "verify_tool=dpkg"
  [ -n "$P" ] && $TO dpkg --verify $P 2>/dev/null | grep -vE '^missing|/usr/share/(doc|man|info|locale|lintian)/' | head -60 | sed 's/^/v=/'
elif has rpm; then
  echo "verify_tool=rpm"
  $TO rpm -V --nodeps --noscripts openssh-server openssh-clients sudo coreutils procps-ng util-linux shadow-utils bash pam systemd \
      iproute net-tools findutils curl wget cronie glibc 2>/dev/null | grep -vE ' is not installed|^missing|/usr/share/(doc|man|info|locale)/' | head -60 | sed 's/^/v=/'
elif has apk; then
  echo "verify_tool=apk"
  $TO apk audit --system 2>/dev/null | grep -E '^[AUD] (usr/)?(s?bin|lib)/' | head -60 | sed 's/^/a=/'
fi
echo "verify_done=1"

# ------------------------------------------------------------------ Proxmox VE
sec proxmox
if has pveversion; then
  echo "version=$(pveversion 2>/dev/null | head -1)"
  grep -rhsE '^[[:space:]]*deb[[:space:]].*enterprise\.proxmox\.com' /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null | head -3 | sed 's/^/enterprise_repo=/'
  for f in /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] && grep -q 'enterprise\.proxmox\.com' "$f" && ! grep -qiE '^Enabled:[[:space:]]*(no|false)' "$f" && echo "enterprise_repo=$f"
  done
  echo "subscription=$(pvesubscription get 2>/dev/null | sed -n 's/^status: *//p' | head -1)"
  [ -f /etc/pve/jobs.cfg ] && echo "backup_jobs=$(grep -c '^vzdump:' /etc/pve/jobs.cfg)"
  [ -f /etc/pve/vzdump.cron ] && echo "backup_cron=$(grep -cvE '^[[:space:]]*(#|$|PATH)' /etc/pve/vzdump.cron)"
  echo "tfa_root=$(grep -c 'root@pam' /etc/pve/priv/tfa.cfg 2>/dev/null)"
  echo "fw_cluster=$(sed -n 's/^enable: *//p' /etc/pve/firewall/cluster.fw 2>/dev/null | head -1)"
  qm list 2>/dev/null | tail -n +2 | awk '{print "vm="$1"|"$2"|"$3}' | head -200
  pct list 2>/dev/null | tail -n +2 | awk '{print "ct="$1"|"$NF"|"$2}' | head -200
fi
exit 0
