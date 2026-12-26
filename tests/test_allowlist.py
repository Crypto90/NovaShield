# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The allowlist has the highest priority: firewall, web protection, WAF, scraper rule and fail2ban."""
import asyncio
import http.client
import os
import re
import shutil
import socket
import subprocess
import time
from types import SimpleNamespace

import pytest

from novashield import allowsync, shield
from novashield.db import session_scope
from novashield.models import Host, Job
from novashield.remediation import playbooks as pbs

UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
INFO = {"ssh_ports": [22], "ns_ip": "198.51.100.250", "facts": {}}


def render(pid, allow, **params):
    return pbs.render(pbs.PLAYBOOKS[pid], {**INFO, "allowlist": allow}, params, "t1")


def heredocs(script):
    return re.findall(r"<<'NSEOF'\n(.*?)\nNSEOF", script, re.S)


def test_every_rule_carries_the_allowlist():
    allow = ["203.0.113.0/24", "2001:db8::/48"]
    s = render("nginx_protection", allow)
    assert "geo $ns_visitor_p $ns_allow_p {" in s and "    203.0.113.0/24 1;" in s and "    2001:db8::/48 1;" in s
    assert 'map "$ns_allow_p$ns_bad_ua_r" $ns_bad_ua' in s and "limit_req_zone $ns_limit_key" in s
    a = render("apache_protection", allow)
    assert "SetEnvIfExpr \"-R '203.0.113.0/24' || -R '2001:db8::/48'\" ns_allow=1" in a and "SetEnvIf ns_allow ^1$ !ns_block" in a
    assert a.index("!ns_block") < a.index('<Location "/">')
    sn = render("web_scraper_block", allow, user_agents=UA, server="nginx")
    assert "geo $ns_visitor_s $ns_allow_s {" in sn and 'map "$ns_allow_s$ns_scraper_r" $ns_scraper' in sn
    assert "SetEnvIf ns_allow ^1$ !ns_scraper" in render("web_scraper_block", allow, user_agents=UA, server="apache")
    w = render("waf_modsecurity", allow, server="nginx")
    assert 'SecRule REMOTE_ADDR "@ipMatch 203.0.113.0/24,2001:db8::/48" "id:109003,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off"' in w
    f = render("fail2ban", allow)
    assert "ignoreip = 127.0.0.1/8 ::1 198.51.100.250/32 203.0.113.0/24 2001:db8::/48" in f
    # without an allowlist nothing extra and nothing broken
    assert "SecRule REMOTE_ADDR" not in render("waf_modsecurity", [], server="nginx") and "ns_allow=1" not in render("apache_protection", [])
    assert "geo $ns_visitor_p $ns_allow_p {\n    default 0;\n}" in render("nginx_protection", [])
    for bad in (["0.0.0.0/0"], ["1.2.3.4; reboot"], ["10.0.0.0/4"]):
        with pytest.raises(pbs.PlaybookError):
            render("nginx_protection", bad)
    for pid in ("nginx_protection", "apache_protection", "waf_modsecurity", "fail2ban"):
        if shutil.which("sh"):
            subprocess.run(["sh", "-n"], input=render(pid, allow), text=True, check=True)


# --------------------------------------------------------------------------- real web servers


def _port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _get(port, path="/", ua="curl/8", ref=""):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        c.request("GET", path, headers={"User-Agent": ua, "X-Real-IP": "198.51.100.9", **({"Referer": ref} if ref else {})})
        return c.getresponse().status
    except (ConnectionError, http.client.RemoteDisconnected):
        return 444  # nginx closed the connection without an answer
    finally:
        c.close()


def _wait(port):
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return
        except OSError:
            time.sleep(0.05)


def _nginx(tmp_path, http_confs, snippets):
    nginx = shutil.which("nginx") or ("/usr/sbin/nginx" if os.path.exists("/usr/sbin/nginx") else None)
    if not nginx:
        pytest.skip("no nginx")
    port = _port()
    (tmp_path / "www").mkdir(exist_ok=True)
    (tmp_path / "www" / "index.html").write_text("hello")
    tmpdirs = "".join(f"{x}_temp_path {tmp_path}/{x};" for x in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
    (tmp_path / "n.conf").write_text(f"pid {tmp_path}/n.pid; error_log {tmp_path}/err.log; daemon off; master_process off; events {{}}\n"
                                     f"http {{ {tmpdirs} access_log off;\n{chr(10).join(http_confs)}\n"
                                     f"server {{ listen 127.0.0.1:{port}; server_name a.example;\n{chr(10).join(snippets)}\n"
                                     f"location / {{ root {tmp_path}/www; }} }} }}\n")
    p = subprocess.Popen([nginx, "-c", str(tmp_path / "n.conf"), "-e", str(tmp_path / "err.log")], start_new_session=True,
                         stderr=subprocess.PIPE, text=True)
    _wait(port)
    if p.poll() is not None:
        pytest.fail(p.stderr.read())
    return p, port


@pytest.mark.parametrize("allowed", [False, True])
def test_real_nginx_lets_allowlisted_clients_through(tmp_path, allowed):
    allow = ["198.51.100.9/32"] if allowed else []  # a visitor from outside: the own network has no limit
    prot = heredocs(render("nginx_protection", allow, rate_limit_rps=1, rate_limit_burst=1))
    scr = heredocs(render("web_scraper_block", allow, user_agents=UA, server="nginx"))
    p, port = _nginx(tmp_path, ["set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP;", prot[0], scr[0]], [prot[1].replace("server_tokens off;", ""), scr[1]])
    try:
        assert _get(port) == 200
        results = {"scanner": _get(port, ua="sqlmap/1.8"), "exploit": _get(port, "/.git/config"), "scraper": _get(port, ua=UA),
                   "flood": max(_get(port) for _ in range(12))}
        if allowed:
            assert results == {"scanner": 200, "exploit": 404, "scraper": 200, "flood": 200}  # 404: the file simply does not exist
        else:
            assert results["scanner"] == 444 and results["exploit"] == 444 and results["scraper"] == 403 and results["flood"] == 429
    finally:
        p.terminate()
        p.wait(10)


def _apache_mods():
    for d in ("/usr/lib/apache2/modules", "/usr/libexec/apache2", "/usr/lib64/httpd/modules"):
        if os.path.isdir(d):
            return d
    return None


@pytest.mark.parametrize("allowed", [False, True])
def test_real_apache_lets_allowlisted_clients_through(tmp_path, allowed):
    httpd = next((x for x in ("/usr/sbin/apache2", "/usr/sbin/httpd") if os.path.exists(x)), None)
    mods = _apache_mods()
    if not httpd or not mods:
        pytest.skip("no Apache")
    allow = ["127.0.0.1/32"] if allowed else []
    prot = heredocs(render("apache_protection", allow))[0]
    scr = heredocs(render("web_scraper_block", allow, user_agents=UA, server="apache"))[0]
    port = _port()
    (tmp_path / "www").mkdir()
    (tmp_path / "www" / "index.html").write_text("hello")
    load = "\n".join(f"LoadModule {m}_module {mods}/mod_{m}.so" for m in
                     ("mpm_prefork" if os.path.exists(f"{mods}/mod_mpm_prefork.so") else "mpm_event", "authz_core", "authz_host", "dir", "mime",
                      "setenvif", "headers", "reqtimeout", "unixd", "log_config") if os.path.exists(f"{mods}/mod_{m}.so"))
    types = next((x for x in ("/etc/mime.types", "/etc/apache2/mime.types", "/private/etc/apache2/mime.types") if os.path.exists(x)), None)
    if types is None:
        (tmp_path / "mime.types").write_text("text/html html\n")
        types = tmp_path / "mime.types"
    (tmp_path / "h.conf").write_text(f"ServerRoot {tmp_path}\nServerName localhost\nListen 127.0.0.1:{port}\nPidFile {tmp_path}/h.pid\nTypesConfig {types}\n"
                                     f"ErrorLog {tmp_path}/err.log\nMutex file:{tmp_path}\n{load}\nDocumentRoot {tmp_path}/www\n"
                                     f"<Directory {tmp_path}/www>\n  Require all granted\n</Directory>\n{prot}\n{scr}\n")
    t = subprocess.run([httpd, "-t", "-f", str(tmp_path / "h.conf")], capture_output=True, text=True)
    assert t.returncode == 0, t.stderr
    p = subprocess.Popen([httpd, "-D", "FOREGROUND", "-f", str(tmp_path / "h.conf")], stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        _wait(port)
        log = tmp_path / "err.log"
        assert _get(port) == 200, (p.poll(), log.read_text()[-2000:] if log.exists() else "no error log")
        got = {"scanner": _get(port, ua="sqlmap/1.8"), "exploit": _get(port, "/.git/config"), "scraper": _get(port, ua=UA),
               "scraper_with_referer": _get(port, ua=UA, ref="https://a.example/")}
        if allowed:
            assert got == {"scanner": 200, "exploit": 404, "scraper": 200, "scraper_with_referer": 200}
        else:
            assert got == {"scanner": 403, "exploit": 403, "scraper": 403, "scraper_with_referer": 200}
    finally:
        p.terminate()
        p.wait(15)


# --------------------------------------------------------------------------- writing the rules again


def test_a_new_allowlist_rewrites_the_installed_rules(monkeypatch):
    from novashield.api import system_routes
    from novashield.remediation import runner

    started, sent = [], []
    monkeypatch.setattr(runner, "start_job", lambda hid, pb, params, actor: started.append((hid, pb, params, actor)) or 100 + len(started))
    monkeypatch.setattr(allowsync, "notify", lambda *a, **k: sent.append((a, k)))
    with session_scope() as db:
        for h in db.query(Host).all():
            h.enabled = False
        web = Host(name=f"al-web-{time.time_ns()}", address="192.0.2.90", kind="linux", enabled=True)
        ro = Host(name=f"al-ro-{time.time_ns()}", address="192.0.2.91", kind="linux", enabled=True,
                  options={"access": {"mode": "gate", "tier": "protect"}})
        db.add_all([web, ro])
        db.flush()
        jobs = [(web.id, "nginx_protection", {"rate_limit_rps": 7}, "success"),
                (web.id, "web_scraper_block", {"action": "install", "user_agents": UA}, "success"),
                (web.id, "web_scraper_block", {"action": "remove"}, "success"),  # removed again: not rewritten
                (web.id, "waf_modsecurity", {"action": "install"}, "failed"),  # never in place
                (web.id, "fail2ban", {"maxretry": 4}, "success"),
                (web.id, "fail2ban", {"maxretry": 9}, "failed"),  # the last good parameters count
                (ro.id, "apache_protection", {}, "success")]
        db.add_all([Job(host_id=h, playbook=pb, params=prm, status=st, triggered_by="t") for h, pb, prm, st in jobs])
        ids = (web.id, ro.id)
    p, req = SimpleNamespace(username="alice", ip="192.0.2.1"), SimpleNamespace(headers={}, client=None)

    def put(values):
        with session_scope() as db:
            return asyncio.run(system_routes.put_settings(values, req, p, db))

    try:
        out = put({"shield_allowlist": ["203.0.113.7"]})
        assert sorted((s[1], s[2]) for s in started) == [("fail2ban", {"maxretry": 4}), ("nginx_protection", {"rate_limit_rps": 7})]
        assert all(s[0] == ids[0] and s[3] == "alice" for s in started)
        assert out["allowlist_sync"]["manual"][0]["playbooks"] == ["apache_protection"]  # monitor/protect tier: by hand
        assert "by hand" in sent[-1][0][3] and sent[-1][0][1] == "high"
        started.clear()
        put({"shield_threshold": 21})
        assert started == []  # other settings change nothing
    finally:
        put({"shield_allowlist": [], "shield_threshold": 20})
        with session_scope() as db:
            db.query(Job).filter(Job.host_id.in_(ids)).delete()
            for hid in ids:
                db.delete(db.get(Host, hid))
            for h in db.query(Host).all():
                h.enabled = True


def test_firewall_and_decisions_put_the_allowlist_first():
    """What already held before: the shield never blocks, and the gate accepts allowlisted traffic before any block rule."""
    with session_scope() as db:
        from novashield.settings_store import all_settings

        s = {**all_settings(db), "shield_allowlist": ["203.0.113.0/24"]}
        assert shield.protected_reason("203.0.113.9", shield.protected_entries(db, s)) == "on the allowlist"
    from novashield import gate

    data = gate.shield_data({"allow4": ["203.0.113.0/24"], "block4": ["203.0.113.0/24", "198.51.100.0/24"]}, [22], True, True,
                            [{"proto": "tcp", "ports": "25565", "new_per_sec": 20}])
    r = subprocess.run(["sh", "-c", gate.local_script(["render"], data)], env={"PATH": os.environ.get("PATH", ""), "NS_SSH_CLIENT": "192.0.2.5 1 22"},
                       capture_output=True, text=True)
    if r.returncode != 0 or "table inet novashield" not in r.stdout:
        pytest.skip("the gate renders its rules only where it can run: " + (r.stderr or r.stdout)[-200:])
    chains = re.findall(r"chain (\w+) \{(.*?)\n  \}", r.stdout, re.S)
    hooked = [(n, body) for n, body in chains if "hook" in body]
    assert hooked
    for name, body in hooked:  # in every chain the allowlist is accepted before any drop or limit
        rules = [l.strip() for l in body.splitlines() if l.strip() and not l.strip().startswith("type")]
        first_cut = next((i for i, l in enumerate(rules) if " drop" in l or "limit" in l or "@block" in l), len(rules))
        assert any("@allow4 accept" in l for l in rules[:first_cut]), (name, rules[:6])
