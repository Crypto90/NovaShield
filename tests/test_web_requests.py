# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Requests of ordinary applications pass the web rules of nginx and Apache and score nothing; attacks are refused and scored."""
import re
from datetime import datetime, timezone

import pytest
from web_lab import Apache, Nginx, lab_fixture
from web_requests import ATTACKS, LOG_ONLY, ORDINARY

from novashield import shield, webpatterns

nginx, apache = lab_fixture(Nginx), lab_fixture(Apache)
NOW = datetime(2026, 12, 8, 12, 0, 0)


def line(method, url, status, ip="203.0.113.9"):
    return f'{ip} - - [08/Dec/2026:11:58:00 +0000] "{method} {url} HTTP/1.1" {status} 900 "-" "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"'


@pytest.mark.parametrize("method,url,status", ORDINARY)
def test_ordinary_requests_score_nothing(method, url, status):
    assert shield.parse_web_line(line(method, url, status), NOW)[0] is None


@pytest.mark.parametrize("method,url,status", ATTACKS + LOG_ONLY)
def test_attacks_are_scored(method, url, status):
    ev, _ = shield.parse_web_line(line(method, url, status), NOW)
    assert ev is not None and ev.kind in ("web_injection", "web_exploit")


def test_a_download_with_a_token_scores_nothing():
    for url in ("/api/raw/backup.sql?auth=x", "/bucket/db.sql?X-Amz-Algorithm=AWS4-HMAC-SHA256"):  # File Browser, S3
        assert shield.parse_web_line(line("GET", url, 444), NOW)[0] is None
    assert shield.parse_web_line(line("GET", "/.env?x=1", 444), NOW)[0].kind == "web_exploit"


def test_a_share_is_asked_for_missing_files_all_the_time():
    mac = [line("PROPFIND", f"/share/folder{i}/._report", 404) for i in range(200)]
    probes = [line("GET", f"/old{i}.php", 404, "203.0.113.10") for i in range(200)]
    now = datetime.now(timezone.utc).strftime("%d/%b/%Y")
    events, _, _ = shield.parse_log_batch([], [x.replace("08/Dec/2026:11:58:00", now + ":00:00:01") for x in mac + probes], "+0000", datetime.now(timezone.utc).replace(tzinfo=None), 0, 0)
    assert [(e.kind, e.ip) for e in events] == [("web_404", "203.0.113.10")]


def test_patterns_for_both_views_of_a_url():
    rx = "a<(>b<_><'>|<<>x<>>"
    assert re.fullmatch(webpatterns.decoded(rx), "a(b '") and re.fullmatch(webpatterns.decoded(rx), "<x>")
    assert all(re.fullmatch(webpatterns.as_sent(rx), x) for x in ("a(b+'", "a%28b%20%27", "a%28b %22", "%3cx%3e", "<x>"))
    for rx in webpatterns.SPOKEN:
        assert not re.search("<[^!=]>", webpatterns.decoded(rx) + webpatterns.as_sent(rx))
        assert len(webpatterns.as_sent(rx)) < 2000 and "#" not in webpatterns.as_sent(rx)  # nginx: 4096 characters at most; Apache: # ends the pattern


def refused(lab, requests):
    return [f"{m} {u}" for m, u, _ in requests if lab.get(u, method=m)[0] in (403, 444)]


def test_nginx_lets_ordinary_requests_through(nginx):
    lab = nginx()
    lab.site("a.example", "location / { return 200 ok; }")
    lab.start().run("nginx_protection")
    assert refused(lab, ORDINARY) == []
    assert refused(lab, ATTACKS) == [f"{m} {u}" for m, u, _ in ATTACKS]


def test_apache_lets_ordinary_requests_through(apache):
    lab = apache()
    lab.site("a.example")
    lab.start().run("apache_protection")
    assert refused(lab, ORDINARY) == []  # most of it is "not found" here
    assert refused(lab, ATTACKS) == [f"{m} {u}" for m, u, _ in ATTACKS]


@pytest.mark.parametrize("kind,playbook", [("nginx", "nginx_protection"), ("apache", "apache_protection")])
def test_files_with_such_names_stay_closed_whatever_the_way_to_them(request, kind, playbook):
    lab = request.getfixturevalue(kind)()
    lab.site("a.example")
    for f in (".env", ".git/config", "backup.sql", "backup.zip", "shop/.env", "dav/notes.txt", "x/tree/a"):
        (lab.root / "www" / f).parent.mkdir(parents=True, exist_ok=True)
        (lab.root / "www" / f).write_text("content")
    lab.start()
    assert lab.get("/dav/../.env")[2] == lab.get("//backup.zip")[2] == "content"
    lab.run(playbook, block_injections=False)
    for way in ("/", "//", "/./", "/shop/../", "/dav/../", "/dav/%2e%2e/", "/dav/.%2e/", "/dav//../", "/dav/./../", "/x/tree/../../", "/a/-/../../", "/a/b/src/c/../../../../", "/_matrix/media/../../"):
        for f in (".env", ".git/config", "backup.sql", "backup.zip", "shop/.env"):
            status, _, body = lab.get(way + f)
            assert body != "content" and status != 200, way + f
    assert lab.get("/dav/notes.txt")[2] == "content" and lab.get("/")[2] == "hello"
    lab.run(playbook, block_injections=False, allow=["127.0.0.0/8"])
    assert lab.get("/dav/../.env")[2] == "content"  # the allowlist has the last word


def test_a_refused_request_counts_only_if_it_is_an_attack(nginx):
    lab = nginx()
    lab.site("a.example", "location / { return 200 ok; }")
    lab.start().run("nginx_protection")
    for m, u, _ in ORDINARY:
        lab.get(u, method=m)
    for _ in range(3):
        lab.get("/.env")
    kinds = [ev.kind for x in lab.read("/var/log/nginx/access.log").splitlines() if "Mozilla" in x for ev in [shield.parse_web_line(x, datetime.now(timezone.utc).replace(tzinfo=None))[0]] if ev]
    assert kinds == ["web_exploit"] * 3
