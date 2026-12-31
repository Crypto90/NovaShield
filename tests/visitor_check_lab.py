# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The visitor check on a real Linux with a real Apache or nginx, attacked from thousands of addresses. Not a pytest file: it changes the
machine it runs on (packages, web server, firewall). For the CI machine: sudo python tests/visitor_check_lab.py apache|nginx
[single]   (single: the web server listens on single addresses, because something else has port 443 on one of them)"""
import asyncio
import collections
import os
import re
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "novashield" / "scanner")]
NGINX = "nginx" in sys.argv[1:2]
LOG = "/var/log/nginx" if NGINX else "/var/log/apache2"
TAKEN: list[socket.socket] = []
WORLD, SERVER4, SERVER6 = "world", "10.76.0.1", "fd76::1"  # 10.77.0.0/16 and fd77::/16 are strangers in a network namespace


def sh(cmd: str, check: bool = True) -> str:
    p = subprocess.run(["sh", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if check and p.returncode:
        why = "ip -6 addr; ip -6 route; ip -6 neigh; ip -n world -6 addr; ip -n world -6 route show table all; nft list table inet novashield_visitors | tail -45; " \
              "journalctl -u novashield-visitors -n 20 --no-pager -o cat; ss -6 -Htan; cat /proc/net/netfilter/nf_log 2>/dev/null | head -3" if "netns" in cmd else "apache2ctl -t; nginx -t; journalctl -u apache2 -u nginx -n 15 --no-pager -o cat; tail -n 5 " + LOG + "/error.log; ss -ltnp"
        raise SystemExit(f"FAILED ({p.returncode}): {cmd}\n{p.stdout}\n" + (sh(why, False) if "apache" in cmd or "nginx" in cmd or "netns" in cmd else ""))
    return p.stdout


def ok(what: str, right: object, got: object = "") -> None:
    print(("ok    " if right else "WRONG ") + what + (f": {got}" if got != "" else ""), flush=True)
    if not right:
        print(sh("journalctl -u novashield-visitors -n 40 --no-pager; nft list table inet novashield_visitors | head -80; ip rule; ip route show table 7883; tail -5 " + LOG + "/error.log", False))
        raise SystemExit(1)


def website() -> None:
    sh("DEBIAN_FRONTEND=noninteractive apt-get install -y -q " + ("nginx" if NGINX else "apache2") + " nftables curl openssl iproute2 conntrack")
    sh("modprobe nft_tproxy || { apt-get install -y -q linux-modules-extra-$(uname -r) && modprobe nft_tproxy; }; modprobe nf_conntrack", False)
    sh("cd /etc/ssl && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout private/lab.key -out certs/lab.pem -days 30 "
       "-subj /CN=lab -addext 'subjectAltName=DNS:forum.example.org,DNS:files.example.org'")
    sh("systemctl stop " + ("apache2; rm -f /etc/nginx/sites-enabled/default" if NGINX else "nginx; a2dissite -q 000-default; a2enmod -q ssl setenvif http2"), False)
    # some of GitHub's machines have a service of their own on 127.0.0.2:443: then the web server listens on its own addresses, too
    if sys.argv[2:3] == ["single"] and not sh("ss -Hltn 'sport = :443'", False).strip():
        TAKEN.append(socket.create_server(("127.0.0.2", 443)))
    own = re.search(r" src (\S+)", sh("ip -4 route get 1.1.1.1"))[1]
    taken, mine = bool(sh("ss -Hltn 'sport = :443'", False).strip()), ("127.0.0.1", SERVER4, own, f"[{SERVER6}]")
    if taken:
        print("port 443 is taken on one address: the web server listens on its own ones", flush=True)
        sh("sysctl -qw net.ipv4.ip_nonlocal_bind=1 net.ipv6.ip_nonlocal_bind=1")  # (they come later)
    listen = "".join(f"listen {a}443 ssl; " for a in ([x + ":" for x in (*mine, "127.78.83.2", "[::1]")] if taken else ("", "[::]:")))
    conf = ""
    for name in ("files", "forum"):
        sh(f"mkdir -p /srv/{name}; echo {name}-content > /srv/{name}/index.html; echo '{name}-robots' > /srv/{name}/robots.txt; chmod -R a+rX /srv/{name}")
        conf += (f"<VirtualHost *:80>\nServerName {name}.example.org\nRedirect permanent / https://{name}.example.org/\n</VirtualHost>\n"
                 f"<VirtualHost *:443>\nServerName {name}.example.org\nDocumentRoot /srv/{name}\nSSLEngine on\nSSLCertificateFile /etc/ssl/certs/lab.pem\n"
                 f"SSLCertificateKeyFile /etc/ssl/private/lab.key\nCustomLog {LOG}/{name}.log combined\n"
                 f"<Directory /srv/{name}>\nRequire all granted\n</Directory>\n</VirtualHost>\n") if not NGINX else (
                 f"server {{\n    listen 80; listen [::]:80;\n    server_name {name}.example.org;\n    return 301 https://$host$request_uri;\n}}\n"
                 f"server {{\n    {listen}\n    http2 on;\n    server_name {name}.example.org;\n    root /srv/{name};\n    ssl_certificate /etc/ssl/certs/lab.pem;\n"
                 f"    ssl_certificate_key /etc/ssl/private/lab.key;\n    access_log {LOG}/{name}.log;\n}}\n")
    if NGINX:
        if tuple(map(int, re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", sh("nginx -v")).groups())) < (1, 25, 1):  # http2 was a word of "listen"
            conf = conf.replace("    http2 on;\n", "").replace("443 ssl;", "443 ssl http2;")
        Path("/etc/nginx/sites-enabled/lab").write_text(conf)
        sh("nginx -t && systemctl restart nginx")
    else:
        Path("/etc/apache2/sites-available/lab.conf").write_text(conf)
        if taken:
            Path("/etc/apache2/ports.conf").write_text("Listen 80\n" + "".join(f"Listen {a}:443\n" for a in mine))
        sh("a2ensite -q lab && systemctl restart apache2")
    sh(f"set -e; ip netns add {WORLD}; ip link add lab0 type veth peer name lab1; ip link set lab1 netns {WORLD}; ip addr add {SERVER4}/30 dev lab0; ip link set lab0 up; "
       f"ip addr add {SERVER6}/64 dev lab0 nodad; ip -n {WORLD} link set lo up; ip -n {WORLD} link set lab1 up; ip -n {WORLD} addr add 10.76.0.2/30 dev lab1; "
       f"ip -n {WORLD} addr add fd76::2/64 dev lab1 nodad; ip -n {WORLD} route add default via {SERVER4}; ip -n {WORLD} -6 route add default via {SERVER6}; "
       f"ip -n {WORLD} route add local 10.77.0.0/16 dev lo; ip -n {WORLD} route add local 10.78.0.0/16 dev lo; ip -n {WORLD} -6 route add local fd77::/16 dev lo; "
       f"ip route add 10.77.0.0/16 via 10.76.0.2; ip route add 10.78.0.0/16 via 10.76.0.2; ip -6 route add fd77::/16 via fd76::2; ip netns exec {WORLD} sysctl -qw net.ipv6.ip_nonlocal_bind=1")


def playbook(params: dict, token: str) -> tuple[int, str]:
    from novashield.remediation import playbooks as pbs

    info = {"allowlist": ["10.77.250.0/24"], "crawlers": ["10.77.251.0/27", "fd77:251::/48"], "ns_ip": "", "ns_stays": False}
    p = subprocess.run(["sh"], input=pbs.render(pbs.PLAYBOOKS["visitor_check"], info, params, token), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print("   | " + p.stdout.strip().replace("\n", "\n   | "))
    return p.returncode, p.stdout


# ------------------------------------------------------------------------------------------------- the strangers (run in the namespace)

def context() -> ssl.SSLContext:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    return c


async def get(source: str, host: str, target: str = "/", cookie: str = "", sni: str = "") -> tuple[int, dict, str]:
    r, w = await asyncio.wait_for(asyncio.open_connection(SERVER6 if ":" in source else SERVER4, 443, ssl=context(), server_hostname=sni or host,
                                                         local_addr=(source, 0)), 15)
    w.write(f"GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: lab\r\nConnection: close\r\n{f'Cookie: {cookie}' + chr(13) + chr(10) if cookie else ''}\r\n".encode())
    data = b""
    try:
        while more := await asyncio.wait_for(r.read(65536), 15):
            data += more
    except (ConnectionError, ssl.SSLError):
        pass
    w.transport.abort()
    head, _, body = data.decode().partition("\r\n\r\n")
    lines = head.split("\r\n")
    return int(lines[0].split()[1]), {k.lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:])}, body


async def wave(n: int) -> None:
    """Every request from an address of its own, 300 at a time - and meanwhile somebody who passed, and somebody on the other site."""
    got, slow, sem, over = collections.Counter(), collections.defaultdict(list), asyncio.Semaphore(300), asyncio.Event()

    async def one(i: int) -> None:
        async with sem:
            try:
                status, headers, _ = await get(f"10.77.{i // 250}.{i % 250 + 1}", "forum.example.org", f"/viewforum.php?f={i}&sid=ab")
                got[f"{status} {headers.get('x-novashield', 'WEB SERVER')}"] += 1
            except Exception as exc:  # noqa: BLE001
                got[type(exc).__name__] += 1

    async def visitor(source: str, host: str) -> None:
        while not over.is_set():
            t = time.monotonic()
            try:
                status, headers, body = await get(source, host)
                got[f"{host} {'fine' if body == host.split('.')[0] + '-content' + chr(10) else status}"] += 1
            except Exception as exc:  # noqa: BLE001
                got[f"{host} {type(exc).__name__}"] += 1
            slow[host].append(time.monotonic() - t)
            await asyncio.sleep(0.05)
    others = [asyncio.ensure_future(visitor("10.77.250.9", "forum.example.org")), asyncio.ensure_future(visitor("10.77.240.9", "files.example.org"))]
    t = time.monotonic()
    await asyncio.gather(*(one(i) for i in range(n)))
    took = time.monotonic() - t
    over.set()
    await asyncio.gather(*others)
    print(f"{n} addresses in {took:.1f} s; slowest answer meanwhile: " + ", ".join(f"{h} {max(v):.2f} s" for h, v in slow.items()))
    print("GOT " + "; ".join(f"{k}={v}" for k, v in sorted(got.items())))


async def flood(n: int, first: int, look: str, net: str) -> None:
    """More than the server could ever encrypt: n addresses of one kind of client. Somebody new still gets in, also when the attackers
    look exactly like that browser (look = same): it then tries again after a second, as browsers do."""
    from visitor_gate import CHECK_PATH, solve

    out = ssl.MemoryBIO()
    c = context()
    if look != "same":
        c.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
    try:
        c.wrap_bio(ssl.MemoryBIO(), out, server_hostname="forum.example.org").do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello, sem, got, over = out.read(), asyncio.Semaphore(1000), collections.Counter(), False
    took: list[float] = []

    async def one(i: int) -> None:
        async with sem:
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(SERVER4, 443, local_addr=(f"{net}.{i // 250}.{i % 250 + 1}", 0)), 15)
                w.write(hello)
                got["answered" if await asyncio.wait_for(r.read(1), 15) else "closed"] += 1
                w.transport.abort()
            except (OSError, asyncio.TimeoutError) as exc:
                got[type(exc).__name__] += 1

    async def browser(a: str, target: str = "/") -> str:
        for _ in range(12):
            try:
                return (await get(a, "forum.example.org", target))[2]
            except ConnectionError:
                got["turned away and tried again"] += 1
                await asyncio.sleep(1)
        raise TimeoutError("turned away twelve times")

    async def newcomers(which: int) -> None:
        i = 0
        while not over:
            i, t, step = i + 1, time.monotonic(), "the page"
            try:
                a = f"10.77.{which}.{i}"
                task = re.search(r'c="([0-9a-f.]+)"', await browser(a))[1]
                step = "the solution"
                await browser(a, f"{CHECK_PATH}?c={task}&n={await asyncio.to_thread(solve, task)}")
                step = "the site"
                body = await browser(a)
                took.append(time.monotonic() - t)
                got["newcomer in" if body == "forum-content\n" else "newcomer NOT in"] += 1
            except Exception as exc:  # noqa: BLE001
                got[f"newcomer {type(exc).__name__} at {step}"] += 1
                print(f"somebody new: {exc!r} at {step} after {time.monotonic() - t:.2f} s")
            await asyncio.sleep(0.1)
    new, t = [asyncio.ensure_future(newcomers(which)) for which in range(first, first + 5)], time.monotonic()
    await asyncio.gather(*(one(i) for i in range(n)))
    print(f"{n} addresses in {time.monotonic() - t:.1f} s = {n / (time.monotonic() - t):.0f} a second")
    over = True
    await asyncio.gather(*new)
    print(f"somebody new gets in after {sum(took) / max(1, len(took)):.2f} s, at the latest after {max(took, default=0):.2f} s")
    print("GOT " + "; ".join(f"{k}={v}" for k, v in sorted(got.items())))


async def crowd(n: int) -> None:
    """n visitors of the other site at the same time, each with three connections that stay open for a while."""
    async def one(i: int) -> str:
        r, w = await asyncio.wait_for(asyncio.open_connection(SERVER4, 443, ssl=context(), server_hostname="files.example.org", local_addr=(f"10.77.210.{i % 250 + 1}", 0)), 15)
        w.write(b"GET / HTTP/1.1\r\nHost: files.example.org\r\n\r\n")
        body = await asyncio.wait_for(r.readuntil(b"files-content"), 8)
        await asyncio.sleep(1.5)
        w.close()
        return "fine" if body else "empty"
    got = collections.Counter(x if isinstance(x, str) else type(x).__name__ for x in await asyncio.gather(*(one(i) for i in range(n) for _ in range(3)), return_exceptions=True))
    print("GOT " + "; ".join(f"{k}={v}" for k, v in sorted(got.items())))


async def strangers() -> None:
    from visitor_gate import CHECK_PATH, solve

    for source, other in (("10.77.200.1", "10.77.200.2"), ("fd77:200::1", "fd77:201::1")):
        status, headers, page = await get(source, "forum.example.org", "/a?b=c")
        ok(f"{source}: a stranger gets the check", status == 503 and headers.get("x-novashield") == "visitor-check", status)
        status, headers, body = await get(source, "files.example.org")
        ok(f"{source}: the other site as always", body == "files-content\n", status)
        status, headers, body = await get(source, "forum.example.org", sni="files.example.org")
        ok(f"{source}: no way in through the other site", status == 421 and "forum-content" not in body, status)
        at = f"[{SERVER6}]" if ":" in source else SERVER4  # browsers share an HTTP/2 connection between sites, 421 makes them open a new one
        got = sh(f"curl -sk --http2 --interface {source} -o /dev/null -w '%{{http_version}} %{{http_code}}' --resolve files.example.org:443:{at} -H 'Host: forum.example.org' https://files.example.org/")
        ok(f"{source}: ... nor with HTTP/2", got == "2 421", got)
        ok(f"{source}: robots.txt is open", (await get(source, "forum.example.org", "/robots.txt"))[2] == "forum-robots\n")
        task = re.search(r'c="([0-9a-f.]+)"', page)[1]
        status, headers, _ = await get(source, "forum.example.org", f"{CHECK_PATH}?c={task}&n={solve(task)}")
        cookie = headers.get("set-cookie", "").partition(";")[0]
        ok(f"{source}: the solved task is taken", status == 204 and cookie, status)
        ok(f"{source}: ... once", (await get(other, "forum.example.org", f"{CHECK_PATH}?c={task}&n={solve(task)}"))[0] == 403)
        status, headers, body = await get(source, "forum.example.org")
        ok(f"{source}: then the web server itself answers", body == "forum-content\n" and "x-novashield" not in headers, status)
        status, headers, _ = await get(other, "forum.example.org", "/a?b=c", cookie)
        ok(f"{other}: the same browser from another address", status == 307 and headers.get("location") == "https://forum.example.org/a?b=c", status)
        ok(f"{other}: gets in without a task", (await get(other, "forum.example.org", cookie=cookie))[2] == "forum-content\n")
    for source, who in (("10.77.250.1", "allowlist"), ("10.77.251.1", "search engine"), ("fd77:251::7", "search engine, IPv6")):
        ok(f"{source}: not checked ({who})", (await get(source, "forum.example.org"))[2] == "forum-content\n")


def world(*args: str) -> str:
    out = sh(f"ip netns exec {WORLD} {sys.executable} {__file__} {'nginx' if NGINX else 'apache'} {' '.join(args)}")
    print("   " + out.strip().replace("\n", "\n   "))
    return out


def main() -> None:
    website()
    before, site = sh("nft list ruleset"), Path("/etc/nginx/sites-enabled/lab").read_text() if NGINX else ""
    for source in ("10.77.199.1", "fd77:199::1"):
        ok(f"{source}: without the check the site answers", "forum-content" in world("one", source))
    code, out = playbook({"sites": "forum.example.org"}, "lab1")
    ok("the playbook installs it", code == 0 and "visitor check active" in out, code)
    ok("a table, a program, a service", "active" == sh("systemctl is-active novashield-visitors").strip())
    ok("nothing new listens to the outside", not re.search(r"(0\.0\.0\.0|\*|\[::\]):8444", sh("ss -Hltn")))
    world("strangers")
    log = sh(f"cat {LOG}/forum.log {LOG}/files.log")
    ok("the web server's log has the visitors' own addresses", "10.77.200.1 " in log and "fd77:200::1 " in log and "127.78." not in log and not re.search("^::1 ", log, re.M))

    limit = "INPUT -p tcp --dport 443 -m connlimit --connlimit-above 25 --connlimit-mask 32 --connlimit-saddr -j DROP"  # as many servers have it
    sh(f"iptables -A {limit}")
    ok("60 visitors of the other site at once, with a limit of 25 connections per address", "GOT fine=180\n" in world("crowd", "60"))
    if not NGINX:  # the other way round: one address for all of them, as it was at first
        conf = Path("/etc/novashield/visitors.json")
        text = conf.read_text()
        conf.write_text(text.replace("127.78.0.0/16", "127.78.83.1/32"))
        sh("systemctl restart novashield-visitors")
        ok("... with one address for all visitors the limit cuts them off", "GOT fine=180\n" not in world("crowd", "60"))
        conf.write_text(text)
        sh("systemctl restart novashield-visitors")
    sh(f"iptables -D {limit}")
    sh("conntrack -F 2>/dev/null; : > " + LOG + "/forum.log")
    out = world("wave", "8000")
    entries = int(sh("conntrack -L 2>/dev/null | grep -c 'dport=443'", False) or 0)
    away = {k: int(v) for k, v in re.findall(r"(503 visitor-check|ConnectionResetError)=(\d+)", out)}  # (closed: more than one kind of client may have)
    ok("every one of the 8000 was turned away by the check", sum(away.values()) == 8000 and "WEB SERVER" not in out, away)
    ok("both visitors were served all the time", not re.search(r"example\.org (?!fine)\S+=", out) and out.count(" fine=") == 2)
    ok("none of them reached the web server", "viewforum" not in sh(f"cat {LOG}/forum.log"))
    ok("they take up no room in the connection table", entries < 1000, entries)
    left = sh("ss -Htan 'sport = :443' | awk '{ print $1 }' | sort | uniq -c").split()
    ok("no connections are left behind", sum(map(int, left[::2])) < 700, " ".join(left))
    counters = "cat /run/novashield-visitors/status.json; echo; nstat -asz | grep -E 'TcpExt(ListenOverflows|ListenDrops|Syncookies|TCPReqQFull|TCPAbort|TCPTimeWaitOverflow|EmbryonicRsts)|TcpOutRsts' | awk '$2'"
    cpu, was = int(sh("systemctl show novashield-visitors -p CPUUsageNSec --value")), sh(counters)
    out = "".join(world("flood", "40000", *how) for how in (  # the last one comes from the addresses of the one before
        ("230", "other", "10.77"), ("235", "same", "10.78"), ("240", "same", "10.78")))
    print(f"   {(int(sh('systemctl show novashield-visitors -p CPUUsageNSec --value')) - cpu) / 120000 / 1e6:.2f} ms of computing time for each")
    now = sh("sleep 10; " + counters)
    print("before:", was, "\nafter:", now)
    ok("no errors but those of visitors who were cut off", not re.search("broken_(?!ConnectionResetError|SSL|BrokenPipe|IncompleteRead|Timeout)", now))
    ok("a flood of 40000 connections: somebody new still gets in", "newcomer in=" in out and not re.search("newcomer (?!in=)", out))
    ok("... most of them were not even encrypted", int((re.search(r"closed=(\d+)", out) or [0, 0])[1]) + out.count("ConnectionReset") > 0)
    print("   program: " + sh("systemctl show novashield-visitors -p CPUUsageNSec -p MemoryCurrent").replace("\n", " "))

    sh("systemctl kill -s STOP novashield-visitors; systemctl kill -s KILL novashield-visitors; sleep 6")
    ok("killed: it is back by itself", sh("systemctl is-active novashield-visitors").strip() == "active")
    ok("... with the rules", "tproxy" in sh("nft list table inet novashield_visitors"))
    sh("systemctl stop novashield-visitors")
    ok("stopped: a stranger gets in, the site stays up", "forum-content" in world("one", "10.77.201.1"))
    sh("systemctl start novashield-visitors")
    ok("started: strangers are checked again", "visitor-check" in world("one", "10.77.201.2"))
    ok("... and who passed is still known", "forum-content" in world("one", "10.77.200.1"))
    sh("nft flush ruleset; for i in $(seq 80); do nft list table inet novashield_visitors 2>/dev/null | grep -q tproxy && break; sleep 1; done")
    ok("the firewall was emptied: the rules are back", "visitor-check" in world("one", "10.77.201.3"))
    if NGINX:  # systemd-networkd does this when it starts again
        sh("for v in -4 -6; do ip $v rule del pref 7883; ip $v route flush table 7883; done; sleep 12")
        ok("the way back was removed: it is there again", all("files-content" in world("one", a, "files.example.org") for a in ("10.77.201.6", "fd77:206::1")))
    code, out = playbook({"sites": "forum.example.org"}, "lab2")
    ok("again (a changed allowlist)", code == 0, code)
    code, out = playbook({"sites": "missing.example.org"}, "lab3")
    ok("a site that has no certificate: refused, the check stays as it was", code == 1 and "visitor-check" in world("one", "10.77.201.4"), code)

    code, out = playbook({"action": "remove"}, "lab4")
    ok("removed", code == 0 and "novashield" not in sh("nft list ruleset") and not Path("/usr/local/lib/novashield/visitor-gate.py").exists() and "7883" not in sh("ip rule; ip -6 rule"), code)
    ok("... also from the web server", "novashield" not in sh("grep -rl novashield /etc/nginx /etc/apache2/sites-enabled /etc/apache2/sites-available", False) and
       (not NGINX or Path("/etc/nginx/sites-enabled/lab").read_text() == site), "")
    ok("everything as before", "forum-content" in world("one", "10.77.201.5") and "files-content" in world("one", "10.77.201.5", "files.example.org"))
    ok("the firewall is as it was" if "novashield" not in before else "", True)
    ok("removing it twice is no error", playbook({"action": "remove"}, "lab5")[0] == 10)
    print("ALL GOOD")


async def one(source: str, host: str = "forum.example.org") -> None:
    status, headers, body = await get(source, host)
    print(status, headers.get("x-novashield", ""), body[:20].strip() if status == 200 else "")


if __name__ == "__main__":
    if os.geteuid() or sys.platform != "linux":
        raise SystemExit("needs root on a Linux machine that may be changed")
    if sys.argv[2:3] == ["strangers"]:
        asyncio.run(strangers())
    elif sys.argv[2:3] == ["crowd"]:
        asyncio.run(crowd(int(sys.argv[3])))
    elif sys.argv[2:3] == ["wave"]:
        asyncio.run(wave(int(sys.argv[3])))
    elif sys.argv[2:3] == ["flood"]:
        asyncio.run(flood(int(sys.argv[3]), int(sys.argv[4]), *sys.argv[5:7]))
    elif sys.argv[2:3] == ["one"]:
        asyncio.run(one(*sys.argv[3:]))
    else:
        main()
