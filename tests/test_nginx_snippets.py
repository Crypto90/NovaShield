# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What NovaShield writes into the configuration of a real nginx: headers, includes, upgrades and the way back."""
import re
import subprocess

import pytest
from web_lab import SHELL, Nginx, lab_fixture

from novashield.remediation import playbooks as pbs

nginx = lab_fixture(Nginx)
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
SNIP = "/etc/nginx/snippets/novashield-protect.conf"
HSTS, CSP = "max-age=31536000", "default-src 'self'"


def test_the_headers_of_a_site_stay(nginx):
    lab = nginx(http=f'add_header Strict-Transport-Security "{HSTS}" always;\n  add_header Content-Security-Policy "{CSP}" always;')
    lab.write("/etc/nginx/snippets/tls.conf", 'ssl_protocols TLSv1.2;\nadd_header X-Snippet "yes" always;\n')
    lab.site("a.example")
    lab.site("own.example", 'add_header X-Own "1";\nadd_header X-Frame-Options "DENY" always;')
    lab.site("inc.example", "include snippets/tls.conf;\nserver_tokens off;")
    lab.site("app.example", "location / { add_header X-App 1; return 200 app; }\nlocation /sub/ { return 200 sub; }")
    lab.site("off.example", where="/etc/nginx/vhosts/{}.conf")
    lab.write("/etc/nginx/conf.d/vhosts.conf", "include /etc/nginx/vhosts/*.conf;\n")
    lab.start()
    before = {h: lab.get("/", h)[1] for h in ("a.example", "own.example", "inc.example", "app.example", "off.example")}
    assert before["a.example"]["strict-transport-security"] == HSTS and "strict-transport-security" not in before["own.example"]
    for _ in range(2):  # the second run changes nothing
        out = lab.run("nginx_protection")
        assert "snippet in 4 config file(s)" in out
        after = {h: lab.get("/", h)[1] for h in before}
        for h in before:  # nothing of the site is missing, nothing is there twice
            assert {k: v for k, v in before[h].items() if k not in ("date", "server")}.items() <= after[h].items(), h
        for h in ("a.example", "own.example", "inc.example"):
            assert after[h]["x-content-type-options"] == "nosniff" and after[h]["referrer-policy"] == "strict-origin-when-cross-origin", h
        assert after["a.example"]["x-frame-options"] == "SAMEORIGIN" and after["own.example"]["x-frame-options"] == "DENY"
        assert "x-content-type-options" not in after["off.example"]  # not opted in
        assert lab.get("/sub/", "app.example")[1]["x-content-type-options"] == "nosniff"
    lab.run("nginx_protection", security_headers=False)
    assert "x-content-type-options" not in lab.get("/", "a.example")[1] and "novashield-protect" not in str(list((lab.root / "etc/nginx/snippets").glob("headers*")))
    lab.run("nginx_protection", action="remove")
    assert {h: lab.get("/", h)[1].keys() for h in before} == {h: before[h].keys() for h in before}
    assert "novashield" not in "".join(p.read_text() for p in (lab.root / "etc/nginx").rglob("*") if p.is_file())


def test_an_application_behind_nginx_keeps_its_own_values(nginx):
    lab = nginx()
    lab.site("app.example", f"location / {{ proxy_pass http://127.0.0.1:{lab.port}/; proxy_set_header Host backend.example; }}")
    lab.site("backend.example", 'add_header X-Frame-Options "DENY";\nadd_header Referrer-Policy "no-referrer";', where="/etc/nginx/extra/{}")
    lab.write("/etc/nginx/conf.d/extra.conf", "include /etc/nginx/extra/*;\n")
    lab.start().run("nginx_protection")
    head = lab.get("/", "app.example")[1]
    assert (head["x-frame-options"], head["referrer-policy"], head["x-content-type-options"]) == ("DENY", "no-referrer", "nosniff")


@pytest.mark.parametrize("where", ["behind it in conf.d", "in a file of a file", "below the include"])
def test_headers_the_server_sets_for_all_sites_are_sent_once(nginx, where):
    lines = 'add_header X-Frame-Options "DENY" always;\nadd_header "Referrer-Policy" no-referrer always;\n'
    lab = nginx(after=lines if where == "below the include" else "")
    if where == "behind it in conf.d":
        lab.write("/etc/nginx/conf.d/security-headers.conf", "# }}} add_header X-Content-Type-Options x;\n" + lines)
    elif where == "in a file of a file":
        lab.write("/etc/nginx/snippets/all.conf", lines)
        lab.write("/etc/nginx/conf.d/ssl.conf", "include snippets/a*.conf;\n")
    lab.write("/etc/nginx/snippets/one.conf", 'add_header X-Content-Type-Options "nosniff";\n')  # this one is for one site only
    lab.site("a.example")
    lab.site("own.example", "include snippets/one.conf;")
    lab.start()
    for _ in range(2):
        lab.run("nginx_protection")
        for host, frame, referrer in (("a.example", "DENY", "no-referrer"), ("own.example", "SAMEORIGIN", "strict-origin-when-cross-origin")):
            sent = subprocess.run(["curl", "-s", "--noproxy", "*", "-I", "-H", f"Host: {host}", f"http://127.0.0.1:{lab.port}/"], capture_output=True, text=True, check=True).stdout.lower().splitlines()
            sent = sorted(x for x in sent if x.startswith(("x-frame", "referrer", "x-content")))
            assert sent == [f"referrer-policy: {referrer}", "x-content-type-options: nosniff", f"x-frame-options: {frame.lower()}"]


def test_includes_go_where_they_belong(nginx):
    lab = nginx()
    lab.site("a.example")
    f = lab.write("/etc/nginx/conf.d/many.conf", f"""# server {{ server_name comment.example; }}
server {{ listen 127.0.0.1:{lab.port}; server_name line.example; return 200 line; }}
server {{
  listen 127.0.0.1:{lab.port};
  server_name two.example
              three.example;  # over two lines
  set $x "a {{ b"; set $y '}}';
  location ~ "^/x{{2}}$" {{ return 200 "${{x}}"; }}
  location / {{ return 200 two; }}
}}
server {{
  listen 127.0.0.1:{lab.port};
  server_name four.example;
  server_name five.example;
  add_header X-Four 1; location / {{ return 200 four; }} }}
server {{ listen 127.0.0.1:{lab.port} default_server; return 200 none; }}
""")
    lab.start()
    lab.run("nginx_protection")
    text = f.read_text()
    assert text.count(lab.at(SNIP)) == 3 and text.count("headers-novashield") == 1
    for h, body in {"line.example": "line", "three.example": "two", "five.example": "four", "a.example": "hello"}.items():
        assert lab.get("/", h)[2] == body and lab.get("/.git/config", h)[0] == 444, h
    assert lab.get("/xx", "two.example")[2] == "a { b" and lab.get("/", "four.example")[1]["x-content-type-options"] == "nosniff"
    lab.run("nginx_protection", action="remove")
    assert "novashield" not in f.read_text() and lab.get("/.git/config", "line.example")[2] == "line"


def test_an_include_comes_first_and_only_in_named_blocks(tmp_path):
    (tmp_path / "x.awk").write_text(pbs.NGINX_AWK)
    text = """server { listen 80 default_server; return 444; }
server {
\tlisten 80; # here
\tserver_name a.example;
}
server { server_name b.example; }
# server_name c.example;
upstream u { server 192.0.2.1; }
"""
    (tmp_path / "x.conf").write_text(text)

    def awk(act):
        r = subprocess.run(["awk", "-v", f"act={act}", "-v", "file=/s/t.conf", "-f", str(tmp_path / "x.awk"), str(tmp_path / "x.conf"), str(tmp_path / "x.conf")],
                           capture_output=True, text=True, check=True)
        return r.stdout
    assert awk("top") == text.replace("server {\n", "server {\n    include /s/t.conf;\n").replace("server { server_name b", "server { include /s/t.conf; server_name b")
    assert awk("add") == text.replace("server_name a.example;\n", "server_name a.example;\n\tinclude /s/t.conf;\n").replace("b.example;", "b.example; include /s/t.conf;")
    assert awk("head") == text
    top, add = awk("top"), awk("add")
    (tmp_path / "x.conf").write_bytes(text.replace("\n", "\r\n").encode())
    assert awk("top") == top and awk("add") == add  # (Windows line ends: read as text here)
    (tmp_path / "x.conf").write_text(text)
    # where a block has it already it moves up, also without a server_name; other blocks and lines stay
    (tmp_path / "x.conf").write_text("""server {
  listen 80 default_server;
  include /s/p.conf; include "s/t.conf";
  include s/t.conf;
}
server { listen 81; include /s/t.conf; return 444; }
server { listen 82; }
""")
    top = awk("top")
    assert top == """server {
    include /s/t.conf;
  listen 80 default_server;
  include /s/p.conf;
}
server { include /s/t.conf; listen 81; return 444; }
server { listen 82; }
"""
    (tmp_path / "x.conf").write_text(top)
    assert awk("top") == top
    for broken in ("server {\n server_name a;\n", "server { server_name 'a; }\n"):  # not understood: not changed
        (tmp_path / "x.conf").write_text(broken)
        assert awk("top") == awk("add") == broken


@pytest.mark.parametrize("playbook,params,name", [("nginx_protection", {}, "protect"), ("web_scraper_block", {"user_agents": UA, "server": "nginx"}, "scraper")])
def test_a_site_with_windows_line_ends_gets_its_include(nginx, playbook, params, name):
    lab = nginx()
    site = lab.root / "etc/nginx/sites-available/a.example"
    lab.site("a.example", 'add_header X-Own "1"; # own')
    before = site.read_bytes().replace(b"\n", b"\r\n")
    site.write_bytes(before)
    out = lab.start().run(playbook, **params)
    assert re.search(r"added to 1 (of them|config file)", out) and site.read_bytes().count(f"/novashield-{name}.conf".encode()) == 1
    assert lab.get("/", headers={"User-Agent": "sqlmap/1.8" if name == "protect" else UA})[0] in (444, 403)
    assert name != "protect" or lab.get("/")[1]["x-content-type-options"] == "nosniff"  # this one stands at the end of the block
    lab.run(playbook, action="remove", **params)
    assert site.read_bytes() == before


OLD_CONF = """map $http_user_agent $ns_bad_ua { default 0; "~*sqlmap" 1; }
map $uri $ns_bad_path { default 0; }
map $request_uri $ns_inject { default 0; }
limit_req_zone $binary_remote_addr zone=ns_req:20m rate=30r/s;
limit_conn_zone $binary_remote_addr zone=ns_conn:20m;
"""
OLD_SNIP = """if ($ns_bad_ua) { return 444; }
limit_req zone=ns_req burst=80 nodelay;
limit_conn ns_conn 64;
add_header X-Content-Type-Options "nosniff" always;
"""


def test_an_earlier_version_is_replaced_while_nginx_runs(nginx):
    lab = nginx(http="server_tokens off;")
    site = lab.site("a.example")
    lab.write("/etc/nginx/conf.d/novashield-protect.conf", OLD_CONF)
    lab.write(SNIP, OLD_SNIP)
    lab.write(site, lab.read(site).replace("server_name a.example;", f"server_name a.example;\n    include {SNIP};"))
    lab.start()
    assert lab.get("/", headers={"User-Agent": "sqlmap/1.8"})[0] == 444 and lab.get("/.git/config")[0] == 404
    lab.run("nginx_protection")
    assert lab.get("/.git/config")[0] == 444 and lab.read(site).count("novashield-protect.conf;") == 1  # the new rules are the ones that run
    lab.write(site, lab.read(site).replace("location / {", 'location /new { return 200 new; }\n    location / {'))
    lab.run("nginx -s reload; sleep 1")
    assert lab.get("/new")[2] == "new" and "[emerg]" not in lab.log()


def test_a_configuration_nginx_does_not_take_over_is_no_success(nginx):
    """`nginx -t` and the signal both succeed: whether new workers start is what counts."""
    lab = nginx()
    site = lab.site("a.example")
    lab.write("/etc/nginx/conf.d/zone.conf", "limit_req_zone $binary_remote_addr zone=mine:1m rate=9r/s;\n")
    lab.start()
    lab.write("/etc/nginx/conf.d/zone.conf", "limit_req_zone $remote_addr zone=mine:1m rate=9r/s;\n")
    lab.wrap("sleep", "exec /bin/sleep 0.1")  # nothing comes, however long it waits
    out = lab.run("nginx_protection", code=1)
    assert "nginx still runs with its old configuration" in out and "web protection active" not in out
    assert "novashield" not in lab.read(site) and not (lab.root / "etc/nginx/conf.d/novashield-protect.conf").exists()
    lab.write("/etc/nginx/conf.d/zone.conf", "")
    assert "web protection active" in lab.run("nginx_protection")


def test_rules_wait_for_an_nginx_that_does_not_run(nginx):
    from test_website_trap_checks import info

    lab = nginx()
    lab.site("a.example")
    for playbook, params in (("nginx_protection", {}), ("web_scraper_block", {"user_agents": UA, "server": "nginx"}), ("traps_web", {"server": "nginx", "traps": info()})):
        out = lab.run(playbook, **params)
        assert "nginx does not run - this applies when it starts" in out and "active" not in out
    lab.start()
    assert lab.get("/.svn/entries")[0] == 444 and lab.get("/", headers={"User-Agent": UA})[0] == 403 and "DB_" in lab.get("/.env")[2]


@pytest.mark.parametrize("playbook,name,params", [("nginx_protection", "novashield-protect", {}), ("web_scraper_block", "novashield-scraper", {"user_agents": UA, "server": "nginx"})])
def test_removing_leaves_a_configuration_nginx_can_start_with(nginx, playbook, name, params):
    lab = nginx()
    lab.site("a.example")
    lab.site("later.example")
    hand = lab.site("hand.example", f"include snippets/{name}.conf; client_max_body_size 5m;", where="/etc/nginx/vhosts/{}")
    lab.site("plain.example", where="/etc/nginx/vhosts/{}")
    hand_text = lab.read(hand)
    lab.write(hand, hand_text.replace(f"include snippets/{name}.conf; ", ""))
    lab.write("/etc/nginx/conf.d/vhosts.conf", "include /etc/nginx/vhosts/*;\n")
    lab.start().run(playbook, **params)
    lab.write(hand, hand_text)  # opted in by hand, as the playbook says
    lab.run("nginx -s reload; sleep 1")
    refused = {"User-Agent": "sqlmap/1.8"} if playbook == "nginx_protection" else {"User-Agent": UA}
    assert lab.get("/", "hand.example", headers=refused)[0] in (403, 444)
    lab.enable("later.example", False)
    lab.run(playbook, **{**params, "action": "remove"})
    assert lab.get("/", "hand.example", headers=refused)[0] == 200 and "client_max_body_size 5m;" in lab.read(hand)
    lab.enable("later.example")
    assert lab.test().returncode == 0, lab.test().stderr
    assert "novashield" not in "".join(p.read_text() for p in (lab.root / "etc/nginx").rglob("*") if p.is_file())


def test_removing_what_an_earlier_version_left_behind(nginx):
    """Only the include is still there, its file is not: nginx cannot load that - neither can it be left so."""
    lab = nginx()
    site = lab.site("a.example")
    good = lab.read(site)
    lab.start()
    lab.write(site, good.replace("server_name a.example;", f"server_name a.example;\n    include {SNIP};\n    include snippets/novashield-scraper.conf;"))
    assert lab.test().returncode != 0
    lab.run("nginx_protection", action="remove")
    assert lab.read(site) == good and lab.test().returncode == 0


def test_a_failed_removal_puts_everything_back(nginx):
    lab = nginx()
    site = lab.site("a.example")
    lab.start().run("web_scraper_block", user_agents=UA, server="nginx")
    kept = lab.read(site)
    lab.write("/etc/nginx/conf.d/typo.conf", "no_such_directive on;\n")
    out = lab.run("web_scraper_block", code=1, action="remove")
    assert "scraper block removed" not in out and lab.read(site) == kept and (lab.root / "etc/nginx/conf.d/novashield-scraper.conf").exists()
    assert lab.get("/", headers={"User-Agent": UA})[0] == 403


def test_without_a_site_nothing_is_called_active(nginx):
    lab = nginx()
    lab.write("/etc/nginx/conf.d/default.conf", f"server {{\n  listen 127.0.0.1:{lab.port};\n  return 200 hello;\n}}\n")
    lab.start()
    assert "no site is protected yet" in lab.run("nginx_protection", code=10)
    lab.write("/etc/nginx/conf.d/default.conf", f"server {{\n  listen 127.0.0.1:{lab.port};\n  include {SNIP};\n  location / {{ return 200 hello; }}\n}}\n")
    assert "snippet in 1 config file(s), added to 0" in lab.run("nginx_protection")
    assert lab.get("/.git/config")[0] == 444


def test_the_scripts_are_plain_shell():
    for pid, sets in {"nginx_protection": [{}, {"action": "remove"}, {"auto_include": False, "security_headers": False, "hide_version": False, "block_injections": False}],
                      "apache_protection": [{}, {"action": "remove"}, {"block_exploit_paths": False}],
                      "web_scraper_block": [{"user_agents": UA, "server": s} for s in ("auto", "nginx", "apache")] + [{"action": "remove"}]}.items():
        for p in sets:
            s = pbs.render(pbs.PLAYBOOKS[pid], {"allowlist": ["198.51.100.0/24", "2001:db8::/48"]}, p, "t1")
            subprocess.run([SHELL, "-n"], input=s, text=True, check=True)
