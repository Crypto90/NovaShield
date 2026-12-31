# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The visitor check: tasks, cookies, what is let through, and the connections to the web server. The whole thing on a real Linux with a
real Apache and a real nginx: tests/visitor_check_lab.py."""
import asyncio
import hashlib
import ipaddress
import re
import shutil
import ssl
import subprocess

import pytest

from novashield import visitorcheck
from novashield.remediation import playbooks as pbs
from novashield.scanner import checks
from novashield.scanner import visitor_gate as vg

NOW = 1_800_000_000
INFO = {"allowlist": ["203.0.113.0/24"], "crawlers": ["66.249.64.0/27", "2001:4860:4801:10::/64"], "ns_ip": "198.51.100.250", "ns_stays": True}


def script(**params):
    return pbs.render(pbs.PLAYBOOKS["visitor_check"], INFO, params, "t1")


# ---------------------------------------------------------------------------------------------------------- tasks and cookies

def test_a_task_counts_once_and_only_for_a_while():
    c = vg.Checks(b"s" * 32, bits=8)
    task = c.task(NOW)
    n = str(vg.solve(task))
    assert len(task) == 63  # with the colon one SHA-256 block: the page hashes it once for all tries
    assert not c.solved(task, str(int(n) + 1), NOW) or vg.solve(task) != int(n)
    assert not c.solved(task, n, NOW + vg.TASK_S + 1)
    assert not c.solved(task.replace(".08.", ".00."), "0", NOW)  # nobody makes it easier for himself
    assert not c.solved("x", n, NOW) and not c.solved("", "", NOW) and not c.solved(task, "1e3", NOW)
    assert c.solved(task, n, NOW + 1) and not c.solved(task, n, NOW + 2)
    assert not vg.Checks(b"t" * 32, bits=8).solved(task, n, NOW)


def test_a_cookie_belongs_to_one_browser_and_not_to_a_thousand_addresses():
    c = vg.Checks(b"s" * 32)
    cookie = c.cookie("Firefox", NOW)
    assert c.known(cookie, "Firefox", "192.0.2.1", NOW)
    assert not c.known(cookie, "Chrome", "192.0.2.1", NOW)
    assert not c.known(cookie, "Firefox", "192.0.2.1", NOW + 31 * 86400)
    assert not c.known(cookie[:-1] + ("0" if cookie[-1] != "0" else "1"), "Firefox", "192.0.2.1", NOW)
    got = [c.known(cookie, "Firefox", f"198.51.100.{i}", NOW) for i in range(100)]
    assert sum(got) == vg.COOKIE_ADDRESSES - 1 and c.known(cookie, "Firefox", "192.0.2.1", NOW)
    c.tidy(NOW + 90000)
    assert not c.seen and c.known(cookie, "Firefox", "198.51.100.99", NOW + 90000)


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_page_finds_the_solution_that_the_program_expects():
    task = vg.Checks(b"s" * 32, bits=12).task(NOW)
    js = re.search(r'<script nonce="@NONCE@">(.*)</script>', vg.PAGE, re.S)[1].replace("@TASK@", task).replace("@BITS@", "12")
    env = ('Object.defineProperty(globalThis,"navigator",{value:{language:"de"},configurable:true});globalThis.sessionStorage={getItem(){},setItem(){}};'
           'globalThis.document={documentElement:{},getElementById(){return{}}};globalThis.location={reload(){console.log("reload")}};'
           'let n=0;globalThis.fetch=u=>{console.log(u);return n++?Promise.resolve({status:204}):Promise.reject(new TypeError("reset"))};')
    out = subprocess.run(["node", "-e", env + js], capture_output=True, text=True, timeout=60, check=True).stdout.split()
    assert out == [f"{vg.CHECK_PATH}?c={task}&n={vg.solve(task)}"] * 2 + ["reload"]  # (cut off once: it tries again)
    assert "@" not in re.sub(r"@(NONCE|TASK|BITS)@|@media", "", vg.PAGE)


def test_round_constants():
    k = vg._round_constants()
    assert (len(k), k[0], k[63]) == (64, 0x428A2F98, 0xC67178F2)


@pytest.mark.parametrize("ip,key", [("192.0.2.7", "192.0.2.7"), ("::ffff:192.0.2.7", "192.0.2.7"), ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::"), ("fe80::1%eth0", "fe80::")])
def test_what_is_let_in(ip, key):
    assert vg.ip_key(ip) == key


# --------------------------------------------------------------------------------------------------------- the start of a connection

def hello(name="forum.example.org", ciphers=None):
    c, out = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), ssl.MemoryBIO()
    c.check_hostname = False
    if ciphers:
        c.set_ciphers(ciphers)
    try:
        c.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name).do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def test_the_name_in_a_client_hello():
    data = hello()
    assert vg.client_hello(data)[:2] == (True, "forum.example.org") and vg.client_hello(hello(None))[:2] == (True, None)
    assert all(vg.client_hello(data[:i])[0] is False for i in range(1, len(data)))  # it can come in any pieces
    assert vg.client_hello(data)[2] == vg.client_hello(hello("other.example.org"))[2] != vg.client_hello(hello(ciphers="ECDHE-RSA-AES128-GCM-SHA256"))[2]
    for bad in (b"GET / HTTP/1.1\r\n\r\n", b"\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00", b"\x00" * 100):
        with pytest.raises(ValueError):
            vg.client_hello(bad)
    for i in range(5, len(data)):  # whatever stands there: an answer or a ValueError
        try:
            vg.client_hello(data[:i] + bytes([data[i] ^ 0xFF]) + data[i + 1:])
        except ValueError:
            pass


@pytest.mark.parametrize("path,is_open", [("/robots.txt", True), ("/.well-known/acme-challenge/x-Y_1", True), ("/api/v1", True), ("/feed.php", True),
                                       ("/", False), ("/robots.txt/", False), ("/robots.txtx", False), ("/feed.php/x", False), ("/.well-known/../x", False),
                                       ("/.well-known/%2e%2e/x", False), ("/api/./x", False), ("/api//x", False), ("/api/x\\y", False), ("/api", False)])
def test_paths_without_a_check(path, is_open):
    assert gate(open_paths=["/api/", "/feed.php"]).is_open(path) is is_open


@pytest.mark.parametrize("head", [b"GET / HTTP/1.1\r\nHost : x", b"GET / HTTP/1.1\r\nA: b\r\n c: d", b"GET http://x/ HTTP/1.1", b"get / HTTP/1.1", b"GET /\x00 HTTP/1.1", b"GET / HTTP/2"])
def test_requests_that_two_programs_could_read_differently_are_refused(head):
    with pytest.raises(vg.Refused):
        vg.parse_head(head)


# --------------------------------------------------------------------------------------------------------------- the program

class Firewall:
    def __init__(self):
        self.keys = []

    async def trust(self, key):
        self.keys.append(key)
        return True


def gate(**conf):
    return vg.Gate({"sites": {}, "source": "127.0.0.1", **conf}, b"k" * 32, Firewall())


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("needs openssl")
    d = tmp_path_factory.mktemp("cert")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", d / "k.pem", "-out", d / "c.pem", "-days", "2",
                    "-subj", "/CN=x", "-addext", "subjectAltName=DNS:forum.example.org,DNS:files.example.org"], check=True, capture_output=True)
    return {"cert": str(d / "c.pem"), "key": str(d / "k.pem")}


def run(cert, talk, **conf):
    """talk(port, gate, requests): the program between a client and a web server that notes (PROXY line, name, request). With
    server="nginx" the web server gets no such line; then the visitor's address is noted."""
    async def main():
        seen, ctx = [], ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert["cert"], cert["key"])

        async def web(reader, writer):
            proxy = await reader.readline() if "server" not in conf else writer.get_extra_info("peername")[0].encode()
            data, name, _ = await vg.Gate.hello(reader)
            tls = vg.Tls(reader, writer, ctx, data)
            await tls.handshake()
            head = b""
            while b"\r\n\r\n" not in head:
                head += await tls.read()
            seen.append((proxy.decode().split(), name, head.decode()))
            await tls.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nweb server of " + name.encode())
            await tls.end()
            writer.close()
        up = await asyncio.start_server(web, "127.0.0.1", 0)
        g = gate(sites={"forum.example.org": cert}, upstream=["127.0.0.1", up.sockets[0].getsockname()[1]], **conf)
        assert g.load_certificates()
        srv = vg.listener("127.0.0.1", 0, False)
        g.listen(srv)
        try:
            return await asyncio.wait_for(talk(srv.getsockname()[1], g, seen), 60)
        finally:
            asyncio.get_running_loop().remove_reader(srv)
            srv.close()
            up.close()
    return asyncio.run(main())


def ask(port, host, target="/", cookie=""):
    return asyncio.to_thread(vg.ask, host, "127.0.0.1", port, target, cookie)


def test_a_visitor_from_the_first_request_to_the_web_server(cert):
    async def talk(port, g, seen):
        status, headers, page = await ask(port, "forum.example.org", "/a?b=c")
        assert status == 503 and headers["x-novashield"] == "visitor-check" and "no-store" in headers["cache-control"]
        task = re.search(r'c="([0-9a-f.]+)"', page)[1]
        n = await asyncio.to_thread(vg.solve, task)
        assert (await ask(port, "forum.example.org", f"{vg.CHECK_PATH}?c={task}&n={n + 1}"))[0] == 403 and not g.firewall.keys
        status, headers, _ = await ask(port, "forum.example.org", f"{vg.CHECK_PATH}?c={task}&n={n}")
        assert status == 204 and g.firewall.keys == ["127.0.0.1"]
        assert {"Secure", "HttpOnly", "SameSite=Lax", "Path=/"} <= {x.strip() for x in headers["set-cookie"].split(";")}
        assert (await ask(port, "forum.example.org", f"{vg.CHECK_PATH}?c={task}&n={n}"))[0] == 403
        status, headers, _ = await ask(port, "forum.example.org", "//evil.example/x", "a=1; " + headers["set-cookie"].split(";")[0])
        assert status == 307 and headers["location"] == "https://forum.example.org//evil.example/x"
        assert not seen  # the web server has heard nothing of all this
    run(cert, talk)


def test_other_sites_and_open_paths_reach_the_web_server_with_the_visitors_address(cert):
    async def talk(port, g, seen):
        assert (await ask(port, "files.example.org", "/big"))[2] == "web server of files.example.org"
        assert (await ask(port, "forum.example.org", "/robots.txt"))[2] == "web server of forum.example.org"
        for proxy, _, _ in seen:
            assert proxy[:4] == ["PROXY", "TCP4", "127.0.0.1", "127.0.0.1"] and proxy[5] == str(port)
        assert [x[1] for x in seen] == ["files.example.org", "forum.example.org"] and seen[1][2].count("Connection:") == 1
        assert not g.firewall.keys
    run(cert, talk)


def test_a_site_is_not_handed_out_under_another_name(cert):
    async def talk(port, g, seen):
        def fronted():
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            import socket
            with socket.create_connection(("127.0.0.1", port), 5) as raw, ctx.wrap_socket(raw, server_hostname="forum.example.org") as s:
                s.sendall(b"GET / HTTP/1.1\r\nHost: files.example.org\r\n\r\n")
                return s.recv(100)
        assert (await asyncio.to_thread(fronted)).startswith(b"HTTP/1.1 421") and not seen
    run(cert, talk)


def wave(g, kind, now, n=5000, net=10):
    """n addresses in this second: how many of them are answered."""
    return sum(not g.crowded(kind, f"{net}.0.{i // 250}.{i % 250}", now) for i in range(n))


def test_in_a_wave_the_others_still_get_an_answer():
    g = gate()
    assert wave(g, "chrome", 5.0) == vg.BUSY
    assert not any(g.crowded("firefox", f"11.0.0.{i}", 5.1) for i in range(vg.SHARE)) and g.crowded("firefox", "11.0.0.200", 5.1)
    # one who looks like the wave: turned away once, but not when coming back - and not with the solution either
    assert g.crowded("chrome", "192.0.2.1", 5.2)
    assert not any(g.crowded("chrome", "192.0.2.1", 5.3 + i / 100) for i in range(3))
    assert not g.crowded("chrome", "10.9.9.9", 6.0)  # the next second


def test_in_a_wave_that_comes_back_who_is_more_patient_gets_in():
    """The same 5000 addresses every ten seconds. A visitor who comes at the end of each wave is turned away once more than they were."""
    g = gate()
    for n in range(3):
        assert wave(g, "chrome", 5.0 + 10 * n) <= 3 * vg.BUSY
        tries = 1
        while g.crowded("chrome", f"192.0.2.{n}", 5.5 + 10 * n):
            tries += 1
        assert tries <= n + 2
        assert not g.crowded("chrome", f"192.0.2.{n}", 5.6 + 10 * n)  # the solution
    assert max(wave(g, "chrome", 35.0 + 10 * n) for n in range(9)) <= 3 * vg.BUSY


def test_who_had_an_answer_makes_room():
    """An address that gets the task again and again without solving it has no advantage over a new one."""
    g = gate()
    for i in range(5):
        assert not g.crowded("chrome", "198.51.100.1", 1.0 + i)
    wave(g, "chrome", 9.0)
    assert g.crowded("chrome", "198.51.100.1", 9.5)


def test_who_comes_all_the_time_and_never_solves_it_is_last():
    g = gate()
    for n in range(vg.PATIENCE):
        wave(g, "chrome", 5.0 + n, 2000)
    assert wave(g, "chrome", 5.0 + vg.PATIENCE, 2000) == vg.BUSY // 2  # the same 2000 addresses in every second
    assert not any(g.crowded("chrome", f"192.0.2.{i}", 5.5 + vg.PATIENCE) for i in range(100))  # new ones get in at once


def test_in_a_wave_nobody_gets_more_than_the_server_can_do():
    g = gate()
    answers = [not g.crowded(f"kind {i}", f"10.0.{i // 250}.{i % 250}", 5.0) for i in range(5000)]  # every one looks different
    assert sum(answers) == vg.BUSY * 3 // 2
    assert max(wave(g, "kind", 6.0 + i) for i in range(12)) <= 3 * vg.BUSY  # all of them come back, again and again


def test_who_was_here_is_forgotten_again():
    g = gate()
    for i in range(vg.MAX_SEEN + 50):
        g.crowded("scraper", i, 5.0)
    assert len(g.seen) == vg.MAX_SEEN and 0 not in g.seen
    assert wave(g, "scraper", 6.0, 1000, 10) == vg.BUSY  # (others)
    g.seen = type(g.seen)((k, v) for k, v in g.seen.items() if isinstance(k, int))
    late = 5.0 + vg.AGAIN_S + 1
    assert [g.crowded("scraper", i, late) for i in range(vg.MAX_SEEN - 400, vg.MAX_SEEN)].count(False) == vg.BUSY


def test_turned_away_and_back_again(cert):
    """Over real connections: the first one is cut off, the next ones from the same address are answered."""
    async def talk(port, g, seen):
        real = g.crowded
        g.crowded = lambda kind, key, now: real("wave", key, 1000.0)  # (all in one second, and this browser looks like the wave)
        for i in range(vg.BUSY + 1):
            real("wave", f"10.0.{i // 250}.{i % 250}", 1000.0)
        with pytest.raises(OSError):
            await ask(port, "forum.example.org")
        assert g.count["crowded_out"] == 1 and g.open == 0
        status, _, page = await ask(port, "forum.example.org")
        assert status == 503
        task = re.search(r'c="([0-9a-f.]+)"', page)[1]
        assert (await ask(port, "forum.example.org", f"{vg.CHECK_PATH}?c={task}&n={await asyncio.to_thread(vg.solve, task)}"))[0] == 204
        g.seen.clear()
        assert (await ask(port, "files.example.org"))[2] == "web server of files.example.org"  # other sites are not counted
        assert g.count["crowded_out"] == 1
    run(cert, talk)


def test_every_visitor_has_an_address_of_his_own_towards_apache():
    """A limit of connections per address (connlimit) in the server's firewall counted all visitors of the other sites as one."""
    g = gate(source=visitorcheck.SOURCE)
    got = [g.source(f"198.51.{i // 250}.{i % 250}") for i in range(2000)]
    assert len(set(got)) > 1900 and got[7] == g.source("198.51.0.7") and g.source("2001:db8:1:2::7") == g.source("2001:db8:1:2::8")
    net = ipaddress.ip_network(visitorcheck.SOURCE)
    assert all(ipaddress.ip_address(x) in net and not x.endswith((".0.0", ".255.255")) for x in got)
    assert gate().source("198.51.100.1") == "127.0.0.1"


def test_nginx_is_reached_from_the_visitors_address(cert, monkeypatch):
    asked = []
    monkeypatch.setattr(vg, "transparent", lambda s, v6: asked.append(v6))  # (needs root on Linux: tests/visitor_check_lab.py)

    async def talk(port, g, seen):
        assert (await ask(port, "files.example.org", "/big"))[2] == "web server of files.example.org"
        assert (await ask(port, "forum.example.org", "/robots.txt"))[2] == "web server of forum.example.org"
        assert [x[:2] for x in seen] == [(["127.0.0.1"], "files.example.org"), (["127.0.0.1"], "forum.example.org")] and asked == [False, False]
        real, g.conf["upstream"] = g.conf["upstream"], ["127.0.0.1", 1]
        with pytest.raises(OSError):  # the web server is down: the visitor is told at once, nothing is left behind
            await ask(port, "files.example.org")
        g.conf["upstream"] = real
        assert (await ask(port, "files.example.org"))[0] == 200
    run(cert, talk, server="nginx")


def test_a_web_server_that_closes_at_once_is_no_error(cert):
    """nginx closes as soon as it has answered. The visitor's last words then end the connection, before the visitor does."""
    async def talk(port, g, seen):
        async def web(reader, writer):
            await reader.read(65536)
            writer.write(b"answer")
            writer.close()
        up = await asyncio.start_server(web, "127.0.0.1", 0)
        g.conf["upstream"] = ["127.0.0.1", up.sockets[0].getsockname()[1]]
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(hello("files.example.org"))
        got = await r.read()
        w.write(b"last words")
        await asyncio.sleep(0.2)
        w.close()
        for _ in range(100):
            await asyncio.sleep(0.02)
            if not g.open:
                break
        up.close()
        return got, dict(g.count), g.open
    got, count, left = run(cert, talk)
    assert (got, count, left) == (b"answer", {"passed_on": 1}, 0)


def test_the_uptime_monitor_solves_the_task(cert, monkeypatch):
    from novashield import monitors, netutil

    async def nothing(_):
        return None
    monkeypatch.setattr(netutil, "guard_request", nothing)

    async def talk(port, g, seen):
        async def trust(key):  # what the firewall does: from now on the web server gets the connections
            g.firewall.keys.append(key)
            g.contexts.clear()
            return True
        g.firewall.trust = trust
        return *await monitors.check_http(f"https://127.0.0.1:{port}/", 10, False, "", "web server of"), g.firewall.keys

    def named(data, _hello=vg.client_hello):  # (an address as the host sends no name)
        complete, _, kind = _hello(data)
        return complete, "forum.example.org" if complete else None, kind
    monkeypatch.setattr(vg, "client_hello", named)
    monkeypatch.setattr(vg, "parse_head", lambda head, _p=vg.parse_head: (lambda m, t, n, x: (m, t, {**n, "host": "forum.example.org"}, x))(*_p(head)))
    ok, _, status, why, keys = run(cert, talk)
    assert (ok, status, why, keys) == (True, 200, "", ["127.0.0.1"])


# ---------------------------------------------------------------------------------------------------------- what is installed

def test_certificates_from_apaches_configuration(cert, tmp_path):
    (tmp_path / "sites-available").mkdir()
    (tmp_path / "sites-enabled").mkdir()
    text = f"<VirtualHost *:443>\n ServerName forum.example.org\n  SSLCertificateFile {cert['cert']}\n\tSSLCertificateKeyFile \"{cert['key']}\"\n</VirtualHost>\n"
    (tmp_path / "sites-available" / "off.conf").write_text(text)
    assert vg.certificates(["forum.example.org"], (str(tmp_path),)) == {}
    (tmp_path / "sites-enabled" / "on.conf").write_text("SSLCertificateFile /nowhere\n" + text)
    assert vg.certificates(["forum.example.org", "else.example.org"], (str(tmp_path),)) == {"forum.example.org": cert}


def test_certificates_from_nginx(cert):
    good = f"ssl_certificate {cert['cert']}; ssl_certificate_key '{cert['key']}';"
    text = f"""# configuration file /etc/nginx/nginx.conf:
http {{ ssl_certificate relative.pem; ssl_certificate_key relative.key; }}
# configuration file /etc/nginx/sites-enabled/a:
server {{ server_name forum.example.org;
  # ssl_certificate {cert['key']};
  ssl_certificate /nowhere;
  ssl_certificate_key /nowhere;
  ssl_certificate_key {cert['key']};
  ssl_certificate "{cert['cert']}";
}}
"""
    assert vg.certificates(["forum.example.org", "else.example.org"], nginx=text) == {"forum.example.org": cert}
    assert vg.certificates(["forum.example.org"], nginx=f"# configuration file /x:\nserver {{ {good} }}\n") == {"forum.example.org": cert}
    assert vg.certificates(["forum.example.org"], nginx=f"# configuration file /x:\n# {good}\n") == {} == vg.certificates(["forum.example.org"], nginx="")


def test_nginx_gives_out_a_checked_site_only_under_its_own_name():
    conf, snippet = visitorcheck.nginx(["forum.example.org", "a.example"])
    rules = re.findall(r'^    "~\*(.*)" ([01]);$', conf, re.M)

    def refused(https, sni, host):
        return next((v for rx, v in rules if re.search(rx, f"{https}:{sni}:{host}", re.I)), "0") == "1"
    assert len(rules) == 4 and "return 421;" in snippet
    assert not refused("on", "forum.example.org", "forum.example.org") and not refused("on", "Forum.Example.org", "forum.example.org")
    assert refused("on", "files.example.org", "forum.example.org") and refused("on", "", "forum.example.org") and refused("on", "forum.example.org", "a.example")
    assert refused("on", "forumxexample.org", "forum.example.org")
    assert not refused("on", "forum.example.org", "files.example.org") and not refused("", "", "forum.example.org")  # (without https: redirected)
    assert not refused("on", "x", "my-a.example") and not refused("on", "x", "forum.example.org.evil.example")


def test_the_playbook_knows_apache_and_nginx():
    s, off = script(sites="a.example"), script(action="remove")
    assert "RemoteIPProxyProtocol On" in s and "$ns_visitor_fronted" in s and "ng_remove novashield-visitors" in s and "ng_remove novashield-visitors" in off
    assert f"WEB={vg.WEB4}" in s and f"pref {vg.ROUTES}" in off and f"table {vg.ROUTES}" in off
    r = visitorcheck.rules([])
    quic = [x.replace("#quic ", "") for x in r.splitlines() if "#quic" in x]
    assert len(quic) == 2 and all(x.strip().endswith("drop") for x in quic)  # comments, until nginx speaks HTTP/3
    assert r.index("#quic") < r.index("meta l4proto != tcp return", r.index("chain divert {\n"))


def test_the_firewall_never_checks_the_allowlist_search_engines_and_novashield():
    s = script(sites="Forum.Example.org, https://www.example.org/x")
    assert "add element inet novashield_visitors always4 { 66.249.64.0/27, 198.51.100.250/32, 203.0.113.0/24 }" in s
    assert "add element inet novashield_visitors always6 { 2001:4860:4801:10::/64 }" in s
    assert "SITES='forum.example.org www.example.org'" in s and s.count("NSEOF\n") % 2 == 0
    assert "198.51.100.250" not in pbs.render(pbs.PLAYBOOKS["visitor_check"], {**INFO, "ns_stays": False}, {"sites": "a.example"}, "t1")
    r = visitorcheck.rules([])
    assert "add element" not in r and r.count("tproxy") == 2 and "flush set inet novashield_visitors trusted4" not in r


def test_apache_believes_only_the_program():
    text = visitorcheck.apache(["forum.example.org"])
    nets = [ipaddress.ip_network(n) for n in re.search(r"^RemoteIPProxyProtocolExceptions (.*)$", text, re.M)[1].split()]
    inside = [ip for ip in ("127.0.0.1", "127.77.255.255", "127.79.0.0", "203.0.113.9", "0.0.0.0", "255.255.255.255", "::1", "2001:db8::1")
              if not any(ipaddress.ip_address(ip) in n for n in nets if n.version == ipaddress.ip_address(ip).version)]
    assert inside == [] and not any(ipaddress.ip_network(visitorcheck.SOURCE).overlaps(n) for n in nets if n.version == 4)
    assert r"m#^forum\.example\.org\.?(:[0-9]+)?$#" in text
    assert "Redirect 421 /" in text and "Require not env ns_fronted" in text  # (without mod_alias: 403)


@pytest.mark.parametrize("params,msg", [({}, "name the websites"), ({"sites": "forum"}, "host name"), ({"sites": "a.example; rm -rf /"}, "host name"),
                                        ({"sites": "$(id).example"}, "host name"), ({"sites": "a.example", "open_paths": "/a/../b"}, "path"),
                                        ({"sites": "a.example", "open_paths": "/a'b"}, "path"), ({"sites": " ".join(f"a{i}.example" for i in range(21))}, "at most")])
def test_refusals(params, msg):
    with pytest.raises(pbs.PlaybookError, match=msg):
        script(**params)


def test_the_scan_knows_the_service():
    unit = visitorcheck.UNIT.encode()
    assert {f"{visitorcheck.UNIT_PATH}|{h(unit).hexdigest()}" for h in (hashlib.md5, hashlib.sha256)} <= checks.OWN_STARTS
    assert visitorcheck.UNIT in script(sites="a.example") and "NSEOF" not in visitorcheck.program()


def test_notes():
    assert visitorcheck.notes(INFO, {}) == [] and len(visitorcheck.notes({}, {})) == 2 and visitorcheck.notes({}, {"action": "remove"}) == []
