# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Website traps on real web servers: what the playbook checks, what it does with an earlier version, and what the administrator hears."""
import re
import socket
import subprocess
import threading
import time
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

import pytest
from web_lab import SHELL, Apache, Nginx, lab_fixture

from novashield import traps
from novashield.db import session_scope
from novashield.models import Host, TrapBait
from novashield.remediation import playbooks as pbs

nginx, apache = lab_fixture(Nginx), lab_fixture(Apache)
SECRETS = {"/.env": "APP_KEY=not-a-fake\nDB_PASSWORD=not-a-fake-either\n", "/backup.sql": "CREATE TABLE people (id int);\n", "/.git/config": "[core]\n"}


@pytest.fixture()
def host():
    with session_scope() as db:
        h = Host(name=f"site-{time.time_ns()}", address="192.0.2.80", kind="linux", status="online")
        db.add(h)
        db.flush()
        hid = h.id
    yield hid
    with session_scope() as db:
        db.delete(db.get(Host, hid))


@pytest.fixture()
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(traps, "notify", lambda event, severity, title, message="", **kw: out.append((severity, title, message, kw)))
    return out


def info(username="kbrandt", seed="seed", slow=False):
    b = traps.Bait(1, "web", 1, "h", "abcdefg", username, "pwPWpwPWpwPWpwPWpwPW", seed)
    return {"tag": b.tag, "mark": traps.mark(b), "loc": traps.names(b)["loc"], "files": traps.web_files(b, {}), "slow": slow}


def result(out):
    return {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", re.search(r"^NS_TRAPS .*$", out, re.M).group())}


@pytest.fixture()
def shop(apache, monkeypatch):
    """Four sites with files of these names: two that Apache hands on or looks up elsewhere, one with a rule of its own, a plain one."""
    lab = apache()
    monkeypatch.setattr(traps, "WEB_DIR", f"{lab.root}/var/lib/novashield-traps-web")
    app = lab.root / "app"
    for path, body in SECRETS.items():
        f = app / path[1:]
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(body)
    (app / "index.html").write_text("hello")
    backend = ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=str(app)))
    monkeypatch.setattr(SimpleHTTPRequestHandler, "log_message", lambda *a: None)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    lab.site("plain.example")
    lab.site("proxied.example", f"  ProxyPass / http://127.0.0.1:{backend.server_port}/")
    lab.site("rewritten.example", f"  RewriteEngine On\n  RewriteRule ^/(.*)$ {app}/$1 [L]")
    lab.site("rule.example", f'  RewriteEngine On\n  RewriteRule ^/(.*)$ {app}/$1 [L]\n  <FilesMatch "^\\.env|\\.sql$">\n    Require all denied\n  </FilesMatch>')
    yield lab
    backend.shutdown()


SITES = ("proxied.example", "rewritten.example")


def refuse(lab):
    """The rule of the shop's administrator: nobody gets these files."""
    names = "|".join(re.escape(p) for p in SECRETS)
    lab.write("/etc/apache2/conf-enabled/admin.conf", f'SetEnvIf Request_URI "^({names})$" secret\n<Location "/">\n  AuthMerging And\n  <RequireAll>\n'
              '    Require all granted\n    Require not env secret\n  </RequireAll>\n</Location>\n')


def earlier(lab):
    """The configuration as it was before it named its layout: another rule for the trap paths, and slow for everybody."""
    conf = lab.read("/etc/apache2/conf-available/zz-novashield-traps.conf")
    conf = re.sub(r"Require expr .*", "Require all granted", conf.replace(f", {traps.LAYOUT_TEXT}", ""))
    lab.write("/etc/apache2/conf-available/zz-novashield-traps.conf", re.sub(r" *</?If\b.*\n", "", conf))
    lab.run("apache2ctl graceful; sleep 1")


def test_paths_that_were_refused_stay_refused(shop):
    shop.start().run("apache_protection")
    refuse(shop)
    shop.run("apache2ctl graceful; sleep 1")
    before = {(s, p): shop.get(p, s)[0] for s in (*SITES, "rule.example") for p in SECRETS}
    assert set(before.values()) == {403}
    out = shop.run("traps_web", traps=info(), server="apache")
    assert {k: shop.get(k[1], k[0])[0] for k in before} == before
    assert re.search(info()["mark"], shop.get("/.env", "plain.example")[2]) and re.search(info()["mark"], shop.get("/.git/config", "plain.example")[2])
    crawl = info()["files"][-1]["path"]
    assert shop.get(crawl + "/a/b/", "plain.example")[0] == 200
    res = result(out)
    assert (res["served"], res["real"], res["open"]) == (1, 0, 0) and "note: proxied.example does not answer /.env with the trap" in out
    assert "website traps removed" in shop.run("traps_web", action="remove") and shop.get("/.env", "plain.example")[0] == 403


def test_the_rules_of_an_earlier_version_are_replaced_and_what_was_readable_is_named(shop, host, sent):
    refuse(shop)
    shop.start().run("traps_web", traps=info(slow=True), server="apache")
    earlier(shop)
    assert shop.get("/.env", "proxied.example")[2] == SECRETS["/.env"]
    out = shop.run("traps_web", traps=info("alinamaier", "other"), server="apache")  # with another bait: the old fakes are no secrets
    assert {shop.get(p, s)[0] for s in SITES for p in SECRETS} == {403}
    assert (result(out)["real"], result(out)["open"]) == (6, 0) and result(out)["served"] == 1
    for s in (*SITES, "rule.example"):
        assert f"WARNING: {s}/.env was a REAL file anybody could download until now" in out
    assert "plain.example/.env was" not in out and traps.LAYOUT_TEXT in shop.read("/etc/apache2/conf-available/zz-novashield-traps.conf")
    with session_scope() as db:
        traps.job_done(db, db.get(Host, host), "traps_web", {"action": "install"}, "success", out)
        assert traps.state(db.get(Host, host))["web"]["layout"] == traps.LAYOUT
    (severity, title, message, kw), = sent
    assert severity == "high" and "Real secret files were public" in title and "proxied.example/.env" in message and "still" not in message
    assert result(shop.run("traps_web", traps=info(), server="apache"))["real"] == 0


def test_a_public_file_the_trap_cannot_hide_is_named(shop, host, sent):
    out = shop.start().run("traps_web", traps=info(), server="apache")
    # without any rule in front of them these files were public; the paths of the traps are closed on every site now
    assert result(out)["real"] >= 4 and {shop.get(p, s)[0] for s in SITES for p in ("/.env", "/backup.sql")} == {403}
    with session_scope() as db:
        traps.job_done(db, db.get(Host, host), "traps_web", {}, "success", "[novashield] WARNING: a.example/.env is a REAL file anybody can download - x\nNS_TRAPS sites=1 served=0 real=1 open=1\n")
    assert "a.example/.env" in sent[0][2] and "1 of them can still be downloaded" in sent[0][2]


def test_a_path_that_opens_takes_the_traps_out_again(shop, host, sent):
    refuse(shop)
    grant = shop.root / "grant.conf"
    grant.write_text('<Location "/.env">\n  AuthMerging Off\n  Require all granted\n</Location>\n')
    for name, cmd in {"a2enconf": "ln -sf", "a2disconf": "rm -f #"}.items():  # something else that comes and goes with the traps
        text = (shop.bin / name).read_text()
        shop.wrap(name, text.split("\n", 1)[1] + f"\n{cmd} {grant} {shop.root}/etc/apache2/conf-enabled/zzz.conf".replace(f"rm -f # {grant}", "rm -f"))
    shop.start()
    out = shop.run("traps_web", code=1, traps=info(), server="apache")
    assert "WARNING: rewritten.example/.env answered after the change, and not with the fake file" in out and result(out) == {"off": 1}
    assert {shop.get("/.env", s)[0] for s in (*SITES, "plain.example")} == {403}
    with session_scope() as db:
        h = db.get(Host, host)
        traps._set_state(h, "web", {"at": "2026-01-01T00:00:00Z"})
        traps.job_done(db, h, "traps_web", {"action": "install"}, "failed", out)
        assert "web" not in traps.state(h)
    assert sent == []  # the failed job itself is reported by the runner


def received(lab, seconds):
    """How much of the fake file a visitor has after this time, compared with all of it (what the playbook's own check gets)."""
    size = len(lab.run('curl -sk -A ns-trap-check http://a.example/.env'))
    with socket.create_connection(("127.0.0.1", lab.port), 10) as c:
        c.sendall(b"GET /.env HTTP/1.0\r\nHost: a.example\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
        got, end = b"", time.monotonic() + seconds
        while time.monotonic() < end and (part := c.recv(4096)):
            got += part
    return len(got.split(b"\r\n\r\n", 1)[-1]) / size


def test_slow_traps_on_apache(apache, monkeypatch):
    lab = apache()
    monkeypatch.setattr(traps, "WEB_DIR", f"{lab.root}/var/lib/novashield-traps-web")
    lab.site("a.example")
    lab.start()
    assert result(lab.run("traps_web", traps=info(slow=True), server="apache"))["served"] == 1 and received(lab, 0.4) < 1
    assert result(lab.run("traps_web", traps=info(), server="apache"))["served"] == 1 and received(lab, 10) == 1


@pytest.mark.parametrize("slow", [False, True])
def test_writing_the_traps_again_with_another_bait(nginx, slow):
    lab = nginx()
    for s in ("a.example", "b.example"):
        lab.site(s)
    lab.start().run("nginx_protection")
    first = info("deploy_k7m2qwx", "old", slow)
    assert result(lab.run("traps_web", traps=first, server="nginx")) == {"sites": 2, "served": 2, "real": 0, "open": 0}
    conf = lab.read("/etc/nginx/conf.d/novashield-traps.conf")  # as 0.6.0 wrote the login: with the whole second
    lab.write("/etc/nginx/conf.d/novashield-traps.conf", conf.replace("deploy_k7m2qwx${ns_trap_ts}", "deploy_k7m2qwx_1797681951"))
    snip = "/etc/nginx/snippets/novashield-traps.conf"
    lab.write(snip, lab.read(snip).replace("set $limit_rate $ns_trap_rate;", "limit_rate 40;"))  # ... and slow for everybody
    lab.run("nginx -s reload; sleep 1")
    assert result(lab.run("traps_web", traps=info(slow=slow), server="nginx")) == {"sites": 2, "served": 2, "real": 0, "open": 0}
    assert received(lab, 0.4) < 1 if slow else received(lab, 10) == 1
    assert lab.read("/etc/nginx/sites-available/a.example").count("novashield-traps.conf;") == 1


def test_a_trap_comes_before_the_web_protection_whatever_is_installed_first(nginx):
    lab = nginx()
    lab.site("a.example")
    lab.start().run("traps_web", traps=info(), server="nginx")
    lab.run("nginx_protection")
    assert re.search(info()["mark"], lab.get("/.env")[2]) and lab.get("/.svn/entries")[0] == 444
    lab.run("traps_web", action="remove")
    assert lab.get("/.env")[0] == 444


def test_a_trap_somebody_included_by_hand_stays(nginx):
    lab, line = nginx(), "include /etc/nginx/snippets/novashield-traps.conf;"
    lab.site("a.example")
    hand = lab.site("hand.example", where="/etc/nginx/vhosts/{}")
    lab.write("/etc/nginx/conf.d/vhosts.conf", "include /etc/nginx/vhosts/*;\n")
    # the first server block has no name
    mixed = lab.write("/etc/nginx/conf.d/mixed.conf", f"server {{\n  listen 127.0.0.1:{lab.port} default_server;\n  location / {{ return 200 none; }}\n}}\n"
                      f"server {{\n  listen 127.0.0.1:{lab.port};\n  server_name b.example;\n  location / {{ return 200 b; }}\n}}\n")
    lab.start().run("traps_web", traps=info(), server="nginx")
    lab.write(hand, lab.read(hand).replace("server_name", f"{line} server_name"))
    mixed.write_text(mixed.read_text().replace("  location / { return 200 none;", lab.at(f"  {line}\n  location / {{ return 200 none;")))
    (lab.root / "www" / ".env").write_text(SECRETS["/.env"])
    lab.run("nginx -s reload; sleep 1")
    kept = lab.read(hand)
    for _ in range(2):
        assert result(lab.run("traps_web", traps=info(), server="nginx")) == {"sites": 3, "served": 3, "real": 0, "open": 0}
        for h in ("a.example", "hand.example", "b.example", "none.example"):
            assert re.search(info()["mark"], lab.get("/.env", h)[2]), h
        assert lab.read(hand) == kept and mixed.read_text().count("novashield-traps.conf;") == 2


def test_what_counts_as_opened(tmp_path):
    (tmp_path / "before").write_text("".join(f"a.example http 127.0.0.1 /{x}\n" for x in ("1 403 other", "2 404 other", "3 200 trap", "4 200 fake", "5 200 trap", "6 200 secret", "7 200 other", "8 403 other", "9 429 other")))
    (tmp_path / "after").write_text("".join(f"a.example http 127.0.0.1 /{x}\n" for x in ("1 200 secret", "2 200 trap", "3 200 secret", "4 200 other", "5 404 other", "6 200 secret", "7 200 other", "8 403 other", "9 200 other")))
    code = re.search(r"^opened\(\) \{.*?^\}$", pbs.TRAP_CHECK, re.M | re.S).group()
    assert subprocess.run([SHELL], input=f"W={tmp_path}\n{code}\nopened", text=True, capture_output=True, check=True).stdout.split() == ["a.example/1", "a.example/3", "a.example/4"]


def test_real_files_are_found_on_nginx(nginx):
    lab = nginx()
    lab.site("a.example")
    (lab.root / "www" / ".env").write_text(SECRETS["/.env"])
    out = lab.start().run("traps_web", traps=info(), server="nginx")
    assert result(out) == {"sites": 1, "served": 1, "real": 1, "open": 0} and "a.example/.env was a REAL file" in out


# --------------------------------------------------------------------------- recognising the fakes, and writing them again


def test_every_fake_is_recognised_without_the_database():
    for user, stamp in (("kbrandt", "45308"), ("m.ferreira", "00012"), ("deploy_k7m2qwx", "_1797681951")):
        for seed in range(30):
            b = traps.Bait(1, "web", 1, "h", "abcdefg", user, "pwPWpwPWpwPWpwPWpwPW", str(seed))
            for f in traps.web_files(b, {"traps_ai_notice": seed % 2, "traps_ai_stop_text": "stop"}):
                body = f["body"].replace(traps.TS, stamp)
                assert f["type"] == "html" or traps.is_bait_body(body.encode()), (user, f["path"])
                assert not traps.is_bait_body(body.replace(user + stamp, "webapp").encode())
    assert not traps.is_bait_body(b"APP_NAME=harbor\nDB_DATABASE=harbor_prod\nDB_USERNAME=harbor\nDB_PASSWORD=x\n")


def test_a_replaced_name_keeps_the_paths(host):
    with session_scope() as db:
        h = db.get(Host, host)
        db.add(TrapBait(place="web", host_id=h.id, host_name=h.name, tag="k7m2qwx", username="deploy_k7m2qwx", password="x" * 20, seed="s1"))
        db.flush()
        traps.reset_index()
        old, new = traps.ensure(db, "web", h), traps.ensure(db, "web", h, fresh=True)
        assert new.username != old.username and traps.names(new) == traps.names(old)


# --------------------------------------------------------------------------- fake files on the server


def test_no_fake_file_lies_where_a_program_looks_by_itself(host, sent):
    with session_scope() as db:
        h = db.get(Host, host)
        bait = traps.ensure(db, "files", h)
        files = traps.host_files(bait, {})
        assert not any(f["path"].startswith("/root/.aws/") for f in files) and any("aws" in f["path"] and "aws_access_key_id" in f["body"] for f in files)
        assert all(f.get("only_new_dir") for f in files if f["path"].startswith("/opt/"))
        path = files[0]["path"]
        h.options = {"traps": {"files": {"at": "2020-01-01T00:00:00Z", "paths": ["/root/.aws/credentials", path]}}}
        now = int(time.time())
        traps.read_line(db, h, f"{now} direct /root/.aws/credentials")  # still there from an earlier version
        assert sent == []
        traps.read_line(db, h, f"{now} direct {path}")
        assert len(sent) == 1 and path in sent[0][2]


def test_a_directory_that_exists_is_left_alone(tmp_path):
    b = traps.Bait(1, "files", 1, "h", "abcdefg", "kbrandt", "pw", "seed")
    files = [{**f, "path": f"{tmp_path}{f['path']}"} for f in traps.host_files(b, {})]
    app = tmp_path / "opt" / traps.names(b)["app"]
    app.mkdir(parents=True)
    (app / "compose.yml").write_text("services: {}\n")
    for d in ("root", "var/backups"):
        (tmp_path / d).mkdir(parents=True)
    dull = tmp_path / "var/backups" / ("." + traps.names(b)["job"])
    dull.symlink_to(tmp_path / "elsewhere")
    s = pbs.render(pbs.get("traps_files"), {"traps": {"tag": b.tag, "dull": dull.name, "files": files}}, {}, "t1")
    s = s.replace("/var/backups/novashield", f"{tmp_path}/nsb").replace("/var/lib/novashield-traps", f"{tmp_path}/var/lib/novashield-traps")
    r = subprocess.run([SHELL], input=s, text=True, capture_output=True, timeout=60)
    assert "NS_TRAPS files=3 skipped=2" in r.stdout, r.stdout + r.stderr
    assert [p.name for p in app.iterdir()] == ["compose.yml"] and not (tmp_path / "elsewhere").exists()
