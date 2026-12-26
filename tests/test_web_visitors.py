# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Whose address the web rules look at when a reverse proxy or CDN stands in front of the web server."""
import pytest
from web_lab import Apache, Nginx, lab_fixture

from novashield.remediation import playbooks as pbs

nginx, apache = lab_fixture(Nginx), lab_fixture(Apache)
SCANNER = {"User-Agent": "sqlmap/1.8"}
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
KNOWN = "set_real_ip_from 127.0.0.1;\n  real_ip_header X-Forwarded-For;"


def statuses(lab, n, **headers):
    return {lab.get("/", headers=headers)[0] for _ in range(n)}


def test_the_limits_are_for_one_visitor_each(nginx):
    lab = nginx(http=KNOWN)
    lab.site("a.example")
    lab.start().run("nginx_protection", rate_limit_rps=1, rate_limit_burst=5, allow=["203.0.113.0/24"])
    assert statuses(lab, 12, **{"X-Forwarded-For": "198.51.100.7"}) == {200, 429}
    for same in ("198.51.100.8", "192.168.1.20", "10.0.0.2", "fd00::7", "203.0.113.5", "104.16.0.9"):  # another one; own network, allowlist, CDN
        assert statuses(lab, 5 if same == "198.51.100.8" else 12, **{"X-Forwarded-For": same}) == {200}, same
    assert statuses(lab, 12, **{"X-Forwarded-For": "2001:db8::9"}) == {200, 429}


def test_visitors_behind_an_unknown_proxy_share_no_limit(nginx):
    lab = nginx()
    lab.site("a.example")
    lab.start().run("nginx_protection", rate_limit_rps=1, rate_limit_burst=5)
    assert {lab.get("/", headers={"X-Forwarded-For": f"198.51.100.{i}"})[0] for i in range(40)} == {200}


@pytest.mark.parametrize("playbook,params,sent", [("nginx_protection", {}, SCANNER), ("web_scraper_block", {"user_agents": BROWSER, "server": "nginx"}, {"User-Agent": BROWSER})])
def test_an_allowlisted_network_is_not_the_proxy_in_it_nginx(nginx, playbook, params, sent):
    lab = nginx()
    lab.site("a.example")
    lab.start().run(playbook, allow=["127.0.0.0/8"], **params)
    assert lab.get("/", headers=sent)[0] == 200
    assert lab.get("/", headers={**sent, "X-Forwarded-For": "198.51.100.7"})[0] in (403, 444)
    text = lab.read("/etc/nginx/nginx.conf")
    lab.write("/etc/nginx/nginx.conf", text.replace("  include", f"  {KNOWN}\n  include", 1))
    lab.run(playbook, allow=["127.0.0.0/8", "198.51.100.7/32"], **params)
    assert lab.get("/", headers={**sent, "X-Forwarded-For": "198.51.100.7"})[0] == 200  # the visitor himself is on the list
    assert lab.get("/", headers={**sent, "X-Forwarded-For": "198.51.100.8"})[0] in (403, 444)


@pytest.mark.parametrize("playbook,params,sent", [("apache_protection", {}, SCANNER), ("web_scraper_block", {"user_agents": BROWSER, "server": "apache"}, {"User-Agent": BROWSER})])
def test_an_allowlisted_network_is_not_the_proxy_in_it_apache(apache, playbook, params, sent):
    lab = apache()
    lab.site("a.example")
    lab.start().run(playbook, allow=["127.0.0.0/8"], **params)
    assert lab.get("/", headers=sent)[0] == 200
    assert lab.get("/", headers={**sent, "X-Forwarded-For": "198.51.100.7"})[0] == 403
    lab.write("/etc/apache2/conf-enabled/remoteip.conf", "RemoteIPHeader X-Forwarded-For\nRemoteIPInternalProxy 127.0.0.1\n")
    lab.run(playbook, allow=["127.0.0.0/8", "198.51.100.7/32"], **params)
    assert lab.get("/", headers={**sent, "X-Forwarded-For": "198.51.100.7"})[0] == 200
    assert lab.get("/", headers={**sent, "X-Forwarded-For": "198.51.100.8"})[0] == 403


def access_log(lab, addresses, agents, n=300):
    lab.write("/var/log/nginx/shop.access.log", "".join(
        f'{addresses[i % len(addresses)]} - - [08/Dec/2026:11:58:00 +0000] "GET / HTTP/1.1" 200 9 "-" "{agents[i % len(agents)]}"\n' for i in range(n)))


@pytest.mark.parametrize("addresses,agents,named", [
    (["192.168.1.5"], "a", "192.168.1.5"), (["127.0.0.1", "127.0.0.1", "10.1.1.1"], "a", "127.0.0.1"),
    (["198.51.100.5", "198.51.100.5", "203.0.113.9"], "abcd", "198.51.100.5"), (["2001:db8::5"], "abcd", "2001:db8::5"),  # a proxy on another server, a CDN - or one client
    (["198.51.100.5"] + [f"203.0.113.{i}" for i in range(4)], "abc", "198.51.100.5"), (["198.51.100.5"], "a", "198.51.100.5"),
    ([f"198.51.100.{i}" for i in range(20)], "abc", ""), (["10.1.1.1", "10.1.1.2"], "abc", ""), (["a.example:80"], "abcd", "")])
def test_an_address_that_can_be_a_proxy_is_named_and_only_own_networks_have_no_limit(nginx, addresses, agents, named):
    lab = nginx(http="set_real_ip_from 127.0.0.1;\n  real_ip_header X-Test;")
    lab.site("a.example")
    text = lab.read("/etc/nginx/nginx.conf")
    access_log(lab, addresses, agents)
    lab.start()
    lab.write("/etc/nginx/nginx.conf", text.replace("set_real_ip_from", "#"))
    out = lab.run("nginx_protection", rate_limit_rps=1, rate_limit_burst=5)
    if not named:
        assert "many requests come from" not in out
        return
    assert f"many requests come from {named}." in out and "outside of own networks and Cloudflare all of its visitors share one limit" in out
    lab.write("/etc/nginx/nginx.conf", text)  # (only to send requests from that address)
    lab.run("nginx -s reload; sleep 1")
    assert statuses(lab, 12, **{"X-Test": named}) == ({200} if named.startswith(("192.168.", "127.")) else {200, 429})
    assert statuses(lab, 12, **{"X-Test": "203.0.113.77"}) == {200, 429}
    assert f"many requests come from {named}." in lab.run("nginx_protection")  # the setting may be for other sites or another proxy


def test_a_few_requests_name_no_proxy(nginx):
    lab = nginx()
    lab.site("a.example")
    access_log(lab, ["198.51.100.5"], "abcd", n=90)
    assert "many requests come from" not in lab.start().run("nginx_protection")


def test_novashields_own_requests_name_no_proxy(nginx):
    """Its uptime monitor and its scans can be the busiest visitor of a quiet site. What a proxy hands on of them does not hide the proxy."""
    from novashield import monitors, selfaddr

    own = ["NovaShield-Monitor/1.0", f"{selfaddr.SCANNER_UA}0.1 (+security self-assessment)"]
    assert f'"{own[0]}"' in open(monitors.__file__, encoding="utf-8").read()
    lab = nginx()
    lab.site("a.example")
    access_log(lab, ["198.51.100.5"], own)
    assert "many requests come from" not in lab.start().run("nginx_protection")
    access_log(lab, ["198.51.100.5"], own * 2 + ["a", "b", "c", "d"])
    assert "many requests come from 198.51.100.5." in lab.run("nginx_protection")


def test_the_waf_exemption_needs_the_address_of_the_visitor():
    rules = pbs._waf_allow(["198.51.100.0/24", "203.0.113.7/32", "2001:db8::/32", "2001:db8:1::5/128"]).splitlines()
    i = next(i for i, x in enumerate(rules) if "@ipMatch" in x)
    assert '"@ipMatch 198.51.100.0/24,203.0.113.7,2001:db8::/32,2001:db8:1::5"' in rules[i]
    assert "X-Forwarded-For" in rules[i - 1] and "!@endsWith %{REMOTE_ADDR}" in rules[i - 1] and "skip:1" in rules[i - 1]
    assert "X-Forwarded-For" not in pbs._waf_allow([]) and '"id:109099,' not in pbs._waf_base("On", 1, 5, [])


@pytest.mark.parametrize("server", ["nginx", "apache"])
def test_the_waf_keeps_this_rule_whatever_the_web_server_is_told(server):
    """real_ip and mod_remoteip can be for one site or one CDN only: the address says less than the header then."""
    script = pbs.render(pbs.PLAYBOOKS["waf_modsecurity"], {"allowlist": ["198.51.100.0/24"]}, {"server": server}, "t1")
    lines = [x for x in script.splitlines() if "109099" in x]
    assert lines and all(x.startswith("SecRule REQUEST_HEADERS:X-Forwarded-For ") for x in lines)


def test_the_descriptions_name_the_condition():
    for pid in ("nginx_protection", "apache_protection", "web_scraper_block", "waf_modsecurity"):
        assert "real_ip" in pbs.PLAYBOOKS[pid].description or "mod_remoteip" in pbs.PLAYBOOKS[pid].description, pid
