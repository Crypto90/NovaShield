# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The visitor check (playbook "visitor_check"): a scraper that comes from thousands of addresses never reaches the web server.

Firewall blocks do not help against such a scraper - every address comes once or twice - and a rule in the web server only answers
it sooner: each request still costs a connection, a place in the connection tracking table and a process of the web server. Enough of
them take the site down although every one is refused.

So the firewall hands connections to port 443 of addresses it does not know to a small program (scanner/visitor_gate.py), with TPROXY and
without connection tracking. It answers for the checked sites with a task that a browser solves by itself, and passes the
connections for all other sites on. Who solved the task goes to the web server directly from then on.

What this module writes on the server:
  /usr/local/lib/novashield/visitor-gate.py      the program
  /etc/novashield/visitors.json, visitors.nft    its settings and the firewall rules (a table of their own)
  novashield-visitors.service                    as a user without rights but two: the firewall and reading the certificates
  zzz-novashield-visitors.conf (Apache)          accepts the visitor's address from the program, and from nobody else
  novashield-visitors.conf (nginx: conf.d, snippets, one include per server block)  only refuses a checked site on a connection for another

nginx can be told a visitor's address only by a changed "listen" of every site. So the program connects to it from that address, and a
routing rule keeps nginx's answers on this machine (visitor_gate.py: as_visitor, routes).
"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

PORT = 8444  # on 127.0.0.1 and ::1 only
SOURCE = "127.78.0.0/16"  # the program's addresses towards Apache, one for each visitor: nothing else uses them, and nobody outside can
PROGRAM = "/usr/local/lib/novashield/visitor-gate.py"
UNIT_PATH = "/etc/systemd/system/novashield-visitors.service"
MAX_SITES = 20
HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]{1,200}$")

UNIT = f"""[Unit]
Description=NovaShield visitor check
Documentation=https://github.com/Crypto90/NovaShield
After=network.target nftables.service

[Service]
Type=notify
ExecStart=/usr/bin/python3 -I {PROGRAM}
# Stopped or failed: the web server gets every connection itself
ExecStopPost=-/usr/sbin/nft delete chain inet novashield_visitors divert
ExecStopPost=-/usr/sbin/nft delete chain inet novashield_visitors untracked_in
ExecStopPost=-/usr/sbin/nft delete chain inet novashield_visitors untracked_out
Restart=always
RestartSec=2
WatchdogSec=60
DynamicUser=yes
StateDirectory=novashield-visitors
StateDirectoryMode=0700
RuntimeDirectory=novashield-visitors
AmbientCapabilities=CAP_NET_ADMIN CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
LimitNOFILE=65536
MemoryMax=512M
CPUWeight=50

[Install]
WantedBy=multi-user.target
"""


def program() -> str:
    return (Path(__file__).parent / "scanner" / "visitor_gate.py").read_text(encoding="utf-8")


def sites_of(text: Any) -> list[str]:
    from .remediation.playbooks import PlaybookError

    out = []
    for word in re.split(r"[\s,;]+", str(text or "").strip().lower()):
        host = re.sub(r"^https?://", "", word).split("/")[0].rstrip(".")
        if not word:
            continue
        if not HOST_RE.match(host):
            raise PlaybookError(f"not a host name: {word[:80]!r}")
        if host not in out:
            out.append(host)
    if not 1 <= len(out) <= MAX_SITES:
        raise PlaybookError(f"name the websites to check, for example forum.example.org (at most {MAX_SITES})")
    return out


def paths_of(text: Any) -> list[str]:
    from .remediation.playbooks import PlaybookError

    out = [p for p in re.split(r"[\s,;]+", str(text or "").strip()) if p]
    for p in out:
        if not PATH_RE.match(p) or "//" in p or {".", ".."} & set(p.split("/")):
            raise PlaybookError(f"not a path without a check: {p[:80]!r} (for example /api/ or /feed.php)")
    if len(out) > 50:
        raise PlaybookError("at most 50 paths without a check")
    return out


def rules(always: list[str], port: int = PORT) -> str:
    """The table. Loading it again keeps who was let in; `always` are the networks that are never checked."""
    nets = [ipaddress.ip_network(n, strict=False) for n in always]
    v4, v6 = (", ".join(str(n) for n in ipaddress.collapse_addresses([n for n in nets if n.version == v])) for v in (4, 6))
    known = """        ip {0} @always4 return
        ip6 {0} @always6 return
        ip {0} @trusted4 return
        ip6 {0} & ffff:ffff:ffff:ffff:: @trusted6 return"""
    return f"""# Managed by NovaShield: visitor check (playbook visitor_check). To switch it off at once: systemctl stop novashield-visitors
table inet novashield_visitors {{
    set always4 {{ type ipv4_addr; flags interval; auto-merge; }}
    set always6 {{ type ipv6_addr; flags interval; auto-merge; }}
    set trusted4 {{ type ipv4_addr; size 262144; flags dynamic,timeout; }}
    set trusted6 {{ type ipv6_addr; size 262144; flags dynamic,timeout; }}
    chain untracked_in {{ type filter hook prerouting priority -301; policy accept; }}
    chain untracked_out {{ type filter hook output priority -301; policy accept; }}
    chain divert {{ type filter hook prerouting priority -151; policy accept; }}
}}
flush set inet novashield_visitors always4
flush set inet novashield_visitors always6
flush chain inet novashield_visitors untracked_in
flush chain inet novashield_visitors untracked_out
flush chain inet novashield_visitors divert
{f"add element inet novashield_visitors always4 {{ {v4} }}" if v4 else ""}
{f"add element inet novashield_visitors always6 {{ {v6} }}" if v6 else ""}
table inet novashield_visitors {{
    # who has not passed the check takes up no room in the connection tracking table
    chain untracked_in {{
        iifname "lo" return
        meta l4proto != tcp return
        tcp dport != 443 return
        fib daddr type != local return
{known.format("saddr")}
        notrack
    }}
    chain untracked_out {{
        oifname "lo" return
        meta l4proto != tcp return
        tcp sport != 443 return
{known.format("daddr")}
        notrack
    }}
    # without the program nobody listens on port {port}: then the web server gets the connection
    # (quic: only if nginx speaks HTTP/3. A browser that gets no answer takes TCP)
    chain divert {{
        iifname "lo" return
        #quic udp dport 443 fib daddr type local ip saddr != @always4 ip saddr != @trusted4 drop
        #quic udp dport 443 fib daddr type local ip6 saddr != @always6 ip6 saddr & ffff:ffff:ffff:ffff:: != @trusted6 drop
        meta l4proto != tcp return
        tcp dport != 443 return
        fib daddr type != local return
{known.format("saddr")}
        meta nfproto ipv4 meta l4proto tcp tproxy ip to 127.0.0.1:{port} accept
        meta nfproto ipv6 meta l4proto tcp tproxy ip6 to [::1]:{port} accept
    }}
}}
"""


def apache(sites: list[str]) -> str:
    """The visitor's address comes in a line before the connection (PROXY protocol) - from the program's own addresses alone."""
    others = sorted(ipaddress.ip_network("0.0.0.0/0").address_exclude(ipaddress.ip_network(SOURCE)))
    lines = ["# Managed by NovaShield: visitor check. Lift it: playbook visitor_check, action=remove",
             "RemoteIPProxyProtocolExceptions " + " ".join(map(str, others)) + " ::/1 8000::/1",
             "# only to switch it on for port 443: no visitor asks for this name", "<VirtualHost *:443>",
             "    ServerName visitor-check.novashield.invalid", "    RemoteIPProxyProtocol On", "</VirtualHost>",
             "# a checked site is not handed out over a connection that was opened for another one"]
    for s in sites:
        name = s.replace(".", r"\.")
        lines.append(f"""SetEnvIfExpr "%{{HTTPS}} == 'on' && tolower(%{{HTTP_HOST}}) =~ m#^{name}\\.?(:[0-9]+)?$# && tolower(%{{SSL:SSL_TLS_SNI}}) != '{s}'" ns_fronted""")
    # 421: a browser that shares an HTTP/2 connection between sites opens a new one then; 403 (without mod_alias) it would show
    return "\n".join([*lines, "<IfModule alias_module>", """    <If "-n reqenv('ns_fronted')">""", "        Redirect 421 /", "    </If>", "</IfModule>",
                      "<IfModule !alias_module>", '<Location "/">', "    AuthMerging And", "    <RequireAll>", "        Require all granted",
                      "        Require not env ns_fronted", "    </RequireAll>", "</Location>", "</IfModule>"]) + "\n"


def nginx(sites: list[str]) -> tuple[str, str]:
    """(conf.d, snippet): a checked site is not handed out over a connection that was opened for another one. 421: a browser that shares an
    HTTP/2 connection between sites then opens a new one."""
    lines = ["# Managed by NovaShield: visitor check. Lift it: playbook visitor_check, action=remove",
             'map "$https:$ssl_server_name:$host" $ns_visitor_fronted {', "    default 0;"]
    for s in sites:
        name = s.replace(".", r"\.")
        lines += [f'    "~*^on:{name}:{name}$" 0;', f'    "~*^on:.*:{name}$" 1;']  # the first match counts
    return "\n".join([*lines, "}"]) + "\n", "# Managed by NovaShield: visitor check\nif ($ns_visitor_fronted) { return 421; }\n"


FILES = r"""
P=/usr/local/lib/novashield/visitor-gate.py; J=/etc/novashield/visitors.json; N=/etc/novashield/visitors.nft
U=/etc/systemd/system/novashield-visitors.service; S=novashield-visitors
APCTL=$(command -v apache2ctl || command -v apachectl || command -v httpd)
if [ -d /etc/apache2/sites-available ]; then A=/etc/apache2/sites-available/zzz-novashield-visitors.conf; L=/etc/apache2/sites-enabled/zzz-novashield-visitors.conf
elif [ -d /etc/apache2/vhosts.d ]; then A=/etc/apache2/vhosts.d/zzz-novashield-visitors.conf; L=$A
else A=/etc/httpd/conf.d/zzz-novashield-visitors.conf; L=$A; fi
B=/var/backups/novashield/visitors-$NS_TOKEN; CONF=/etc/nginx/conf.d/novashield-visitors.conf; SNIP=/etc/nginx/snippets/novashield-visitors.conf
reload_apache() { $APCTL graceful >/dev/null 2>&1 || systemctl reload apache2 2>/dev/null || systemctl reload httpd; }
take_out() {  # everything of the check. Apache is asked to forget it last: until then it understands both kinds of connections
  systemctl disable --now $S >/dev/null 2>&1; nft delete table inet novashield_visitors 2>/dev/null
  rm -f $U $P $J $N; systemctl daemon-reload
  for _v in -4 -6; do while ip $_v rule del pref 7883 2>/dev/null; do :; done; ip $_v route flush table 7883 2>/dev/null; done
  if [ -f $CONF ] && has nginx; then ng_remove novashield-visitors; fi
  [ -f $A ] || return 0
  [ "$L" = "$A" ] || rm -f $L
  rm -f $A
  if $APCTL -t >/dev/null 2>&1; then reload_apache; else log "Apache's configuration has an error of its own - it keeps running as it is:"; $APCTL -t; fi
}
"""

INSTALL = r"""
[ -d /run/systemd/system ] || { log "the visitor check needs systemd"; exit 10; }
has nft || pkg_install nftables >/dev/null; has nft || { log "nftables could not be installed"; exit 1; }
[ -x /usr/bin/python3 ] || pkg_install python3 >/dev/null
/usr/bin/python3 -c 'import sys, ssl, asyncio, ipaddress; sys.exit(sys.version_info < (3, 8))' || { log "Python 3.8 or newer is needed at /usr/bin/python3"; exit 10; }
has ip && has curl && has openssl || pkg_install iproute2 curl openssl >/dev/null 2>&1
WHO=$(ss -Hltnp 'sport = :443 and not src 127.0.0.0/8 and not src [::1]' | grep -o '(("[^"]*"' | tr -d '("' | sort -u | tr '\n' ' ')
case "$WHO" in "apache2 "|"httpd "|"httpd-prefork ") W=apache; WEB=127.0.0.1 ;; "nginx ") W=nginx; WEB=127.78.83.2 ;;
  *) log "port 443 belongs to: ${WHO:-nobody} - the check works in front of an Apache or nginx that runs on the server itself (not in a container)"; exit 10 ;; esac
if [ $W = nginx ]; then
  has nginx || { log "the program nginx was not found"; exit 10; }
  nginx -T >/dev/null 2>&1 || { log "nginx's configuration has an error of its own (nginx -t) - nothing changed"; exit 1; }
  LISTEN=$(nginx -T 2>/dev/null | sed 's/#.*//' | tr ';{}' '\n\n\n' | grep -E '^[[:space:]]*listen[[:space:]]+([^[:space:]]*:)?443([[:space:]]|$)' || true)
  if echo "$LISTEN" | grep -q proxy_protocol; then log "nginx already gets its visitors through a proxy (proxy_protocol) - the check has to run there"; exit 10; fi
  ONE=$(echo "$LISTEN" | grep -vE 'listen[[:space:]]+((\*|0\.0\.0\.0|127\.[0-9.]+|\[::\]|\[::1\]):)?443([[:space:]]|$)' | head -n 1 | tr -s ' \t' ' ')
  if [ -n "$ONE" ] && ! echo "$LISTEN" | grep -qF "$WEB:443"; then
    log "nginx listens on single addresses ($ONE) - add 'listen $WEB:443 ssl;' to every site that has one, reload nginx and run this again"; exit 1; fi
elif grep -RlE '^[[:space:]]*RemoteIPProxyProtocol[[:space:]]' /etc/apache2 /etc/httpd 2>/dev/null | grep -v zzz-novashield-visitors | grep -q .; then
  log "Apache already gets its visitors through a proxy (RemoteIPProxyProtocol) - the check has to run there"; exit 10; fi
code() { curl -sk --noproxy '*' -o /dev/null -m 10 -A 'NovaShield-Monitor/1.0' -w '%{http_code}' --resolve "$1:443:$WEB" "https://$1/" 2>/dev/null || true; }
for h in $SITES; do
  c=$(code "$h"); [ "${c:-000}" != 000 ] || { log "$h does not answer on port 443 of this server"; exit 1; }
  r=$(curl -s --noproxy '*' -o /dev/null -m 10 -w '%{http_code} %{redirect_url}' -H "Host: $h" http://127.0.0.1/ 2>/dev/null || true)
  case "$r" in 2*|"30"*" http://"*) log "$h also answers without https (port 80): a scraper would simply go there. Redirect it to https first, then run this again."; exit 1 ;; esac
done
# other sites of this server: they have to work as before
OTHERS=""; n=0
names() {
  if [ $W = apache ]; then $APCTL -S 2>/dev/null | grep -oE '(namevhost|alias|server) [A-Za-z0-9.-]+' | cut -d' ' -f2
  else nginx -T 2>/dev/null | sed 's/#.*//' | tr ';{}' '\n\n\n' | sed -n 's/^[[:space:]]*server_name[[:space:]]//p' | tr -s ' \t' '\n\n' | grep -E '^[A-Za-z0-9][A-Za-z0-9.-]*$'; fi
}
for h in $(names | tr 'A-Z' 'a-z' | sort -u); do
  case " $SITES visitor-check.novashield.invalid " in *" $h "*) continue ;; esac
  case "$h" in *.*) ;; *) continue ;; esac
  [ $n -lt 3 ] || break
  [ "$(code "$h")" != 000 ] && { OTHERS="$OTHERS $h"; n=$((n + 1)); }
done
mkdir -p $B /usr/local/lib/novashield /etc/novashield
[ $W = apache ] || A=$CONF
for f in $P $J $N $U $A; do [ -f $f ] && cp -a $f "$B/$(basename $f)"; done
[ -f $A ] && [ -f $U ] && HAD=1 || HAD=0
[ $W = apache ] || ng_begin $CONF $SNIP
put_back() {  # MESSAGE
  log "$1 - putting the earlier state back"
  if [ $HAD = 1 ]; then
    for f in $P $J $N $U $A; do [ -f "$B/$(basename $f)" ] && cp -a "$B/$(basename $f)" $f; done
    systemctl daemon-reload
    if [ $W = apache ]; then reload_apache; else ng_restore; nginx -t >/dev/null 2>&1 && ng_reload; fi
    systemctl restart $S
  else
    [ $W = apache ] || { ng_restore; nginx -t >/dev/null 2>&1 && ng_reload; }
    take_out
  fi
  exit 1
}
"""

START = r"""
chmod 755 $P; chmod 644 $U $A; chmod 600 $J $N
if [ $W = apache ]; then /usr/bin/python3 -I $P --certificates $SITES > $B/certificates
else nginx -T 2>/dev/null | /usr/bin/python3 -I $P --certificates --nginx $SITES > $B/certificates; fi || put_back "the web server's certificates could not be read"
/usr/bin/python3 -I - $J $B/certificates $W $SITES <<'NSEOF' || put_back "there is no valid certificate for every site in the web server's configuration"
import json, sys
conf, found = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
conf["server"] = sys.argv[3]
missing = [h for h in sys.argv[4:] if h not in found]
if missing:
    sys.exit("[novashield] no valid certificate found for " + ", ".join(missing))
conf["sites"] = found
json.dump(conf, open(sys.argv[1], "w"), indent=1)
NSEOF
if [ $W = nginx ] && ss -Hlunp 'sport = :443' | grep -q '"nginx"'; then sed -i 's/#quic //' $N; fi  # HTTP/3
OUT=$(nft -c -f $N 2>&1) || put_back "this kernel or nftables cannot do it (TPROXY): $(echo "$OUT" | head -n 2)"
if [ $W = nginx ]; then
  ng_sites > $B/sites
  while IFS= read -r t; do ng_add "$t" add $SNIP; done < $B/sites
  (ng_apply) || put_back "nginx does not accept the configuration"  # (it ends the shell it runs in)
else
if [ "$L" != "$A" ]; then a2enmod -q remoteip setenvif authz_core >/dev/null 2>&1; ln -sf ../sites-available/zzz-novashield-visitors.conf $L; fi
OUT=$($APCTL -t 2>&1) || put_back "Apache does not accept the configuration: $(echo "$OUT" | head -n 3)"
reload_apache; sleep 2
fi
for h in $SITES $OTHERS; do [ "$(code "$h")" != 000 ] || put_back "$h no longer answers after the change of the web server"; done
for h in $SITES; do  # no way in through a connection for another site
  c=$(curl -sk --noproxy '*' -o /dev/null -m 10 -A 'NovaShield-Monitor/1.0' -w '%{http_code}' -H "Host: $h" --resolve "visitor-check.novashield.invalid:443:$WEB" https://visitor-check.novashield.invalid/ 2>/dev/null || true)
  case "$W ${c:-000}" in *" 421"|*" 000"|"apache 403") ;;
    "nginx "*) put_back "$h is also handed out over a connection for another site (HTTP $c): its server block is in a file NovaShield does not change (it does in sites-enabled and conf.d)" ;;
    *) put_back "$h is also handed out over a connection for another site (HTTP $c)" ;; esac
done
systemctl daemon-reload; systemctl enable $S >/dev/null 2>&1
systemctl restart $S || { journalctl -u $S -n 15 --no-pager -o cat; put_back "the program does not start"; }

# From the outside, through the server's own firewall: a network of its own with one address stands for a stranger.
NS=novashield-test; IP=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)
end_test() { ip netns del $NS 2>/dev/null; ip link del nsvisit0 2>/dev/null; nft delete element inet novashield_visitors trusted4 '{ 198.18.83.2 }' 2>/dev/null; }
end_test
ip netns add $NS && ip link add nsvisit0 type veth peer name nsvisit1 && ip link set nsvisit1 netns $NS && ip addr add 198.18.83.1/30 dev nsvisit0 &&
  ip link set nsvisit0 up && ip -n $NS addr add 198.18.83.2/30 dev nsvisit1 && ip -n $NS link set nsvisit1 up && ip -n $NS route add default via 198.18.83.1 ||
  { end_test; put_back "the test from the outside could not be prepared"; }
for h in $SITES; do
  ip netns exec $NS /usr/bin/python3 -I $P --test "$h" "$IP" $OTHERS || { end_test; journalctl -u $S -n 10 --no-pager -o cat; put_back "the test from the outside failed"; }
  nft delete element inet novashield_visitors trusted4 '{ 198.18.83.2 }' 2>/dev/null; OTHERS=""
done
end_test
log "visitor check active for: $SITES"
log "to switch it off at once: systemctl stop $S (visitors then go straight to the web server)"
"""


def build(info: dict[str, Any], p: dict[str, Any]) -> str:
    from .remediation.playbooks import NGINX_LIB, PRELUDE, _allow, _cidrs

    if str(p.get("action") or "install") == "remove":
        return PRELUDE + NGINX_LIB + FILES + r"""
[ -f $U ] || [ -f $A ] || [ -f $CONF ] || { log "there is no visitor check on this host"; exit 10; }
take_out
log "visitor check removed"
"""
    sites, days, hours = sites_of(p.get("sites")), 30, min(max(int(p.get("trust_hours") or 24), 1), 720)
    own = _cidrs(info.get("ns_ip") or "", 8, 16) if info.get("ns_stays") else []
    always = [*_allow(info), *own, *(info.get("crawlers") or [])]
    conf = {"port": PORT, "source": SOURCE, "bits": 16, "trust_s": hours * 3600, "cookie_days": days, "open_paths": paths_of(p.get("open_paths")), "sites": {}}

    def write(path: str, text: str) -> str:
        return f"cat > {path} <<'NSEOF'\n{text.rstrip()}\nNSEOF\n"

    conf_d, snippet = nginx(sites)
    return PRELUDE + NGINX_LIB + f"SITES='{' '.join(sites)}'\n" + FILES + INSTALL + write("$P", program()) + "(umask 077; : > $J; : > $N)\n" + \
        write("$J", json.dumps(conf, indent=1)) + write("$N", rules(always)) + write("$U", UNIT) + \
        "if [ $W = apache ]; then\n" + write("$A", apache(sites)) + "else\n" + write("$CONF", conf_d) + write("$SNIP", snippet) + "chmod 644 $SNIP\nfi\n" + START


def notes(info: dict[str, Any], p: dict[str, Any]) -> list[str]:
    if str(p.get("action") or "install") == "remove":
        return []
    out = []
    if not info.get("crawlers"):
        out.append("The lists of the search engines' addresses are missing (or switched off): Google and the others would get the check as well "
                   "and could drop the site from their results.")
    if not info.get("ns_stays"):
        out.append("NovaShield's own address changes from time to time, so it is not exempt: its uptime monitor solves the task like a browser.")
    return out
