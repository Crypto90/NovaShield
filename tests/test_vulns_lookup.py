# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
import asyncio
import json
from datetime import timedelta

import httpx
import pytest

from novashield import engine
from novashield.db import session_scope
from novashield.models import Finding, Scan, VulnCache, Vulnerability, utcnow
from novashield.scanner import checks, vulns
from novashield.scanner.parse import parse_packages
import scan_helpers


def test_osv_lookup_dedupes_and_prefers_cve_records():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            body = json.loads(request.content)
            names = [q["package"]["name"] for q in body["queries"]]
            assert body["queries"][0]["package"]["ecosystem"] == "Debian:12"
            results = [{"vulns": [{"id": "DSA-1-1"}, {"id": "DEBIAN-CVE-2024-6387"}]} if n == "openssh" else {} for n in names]
            return httpx.Response(200, json={"results": results})
        vid = request.url.path.rsplit("/", 1)[-1]
        assert vid == "DEBIAN-CVE-2024-6387"  # advisory bundle skipped when CVE-level records exist
        return httpx.Response(200, json={
            "id": vid, "upstream": ["CVE-2024-6387"], "summary": "regreSSHion",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"package": {"name": "openssh", "ecosystem": "Debian:12"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.2p1-2+deb12u3"}]}],
                          "ecosystem_specific": {"urgency": "high"}}]})

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await vulns.lookup({"openssh": "1:9.2p1-2", "bash": "5.2.15-2"}, "Debian:12", client)

    matches, unread = asyncio.run(run())
    assert len(matches) == 1 and unread == 0
    m = matches[0]
    assert m["vuln_id"] == "CVE-2024-6387" and m["severity"] == "high" and m["fixed_version"] == "1:9.2p1-2+deb12u3"
    assert m["cvss"] == 8.1


def test_a_record_that_cannot_be_read_again_keeps_what_is_known():
    vid, answers = "DEBIAN-CVE-2026-9", True

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            return httpx.Response(200, json={"results": [{"vulns": [{"id": vid}]}]})
        return httpx.Response(200, json={"id": vid, "aliases": ["CVE-2026-9"], "affected": [{"package": {"name": "openssl", "ecosystem": "Debian:12"}}]}) \
            if answers else httpx.Response(503)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return [m["vuln_id"] for m in (await vulns.lookup({"openssl": "3.0"}, "Debian:12", client))[0]]

    assert asyncio.run(run()) == ["CVE-2026-9"]
    with session_scope() as db:
        db.get(VulnCache, vid).fetched_at = utcnow() - timedelta(days=vulns.CACHE_DAYS + 1)
    answers = False
    assert asyncio.run(run()) == ["CVE-2026-9"]
    with session_scope() as db:
        assert db.get(VulnCache, vid).fetched_at < utcnow() - timedelta(days=vulns.CACHE_DAYS)  # asked again next time
        db.delete(db.get(VulnCache, vid))


class Osv:
    """OSV.dev: package -> [(id, fixed in, severity)], answered in pages of this size."""

    def __init__(self, known, page=1000):
        self.known, self.page, self.answer = known, page, 200
        self.asked: list[str] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            results = []
            for q in json.loads(request.content)["queries"]:
                ids, start = [i for i, *_ in self.known.get(q["package"]["name"], [])], int(q.get("page_token") or 0)
                end = start + self.page
                results.append({"vulns": [{"id": i} for i in ids[start:end]], **({"next_page_token": str(end)} if end < len(ids) else {})} if ids else {})
            return httpx.Response(200, json={"results": results})
        vid = request.url.path.rsplit("/", 1)[-1].removesuffix(".json")
        self.asked.append(vid)
        if self.answer != 200:
            return httpx.Response(self.answer)
        name, fixed, severity = next((n, f, s) for n, rows in self.known.items() for i, f, s in rows if i == vid)
        return httpx.Response(200, json={"id": vid, "aliases": [vid[vid.index("CVE-"):]], "details": "d" * 5000, "affected": [
            {"package": {"name": "other", "ecosystem": "Debian:12"}, "versions": ["1"] * 1000},
            {"package": {"name": name, "ecosystem": "Debian:12"}, "versions": [str(n) for n in range(1000)], "ecosystem_specific": {"urgency": severity, "binaries": ["x"] * 1000},
             "ranges": [{"events": [{"introduced": "0"}, *([{"fixed": fixed}] if fixed else [])]}]}]})

    def scan(self, packages):
        self.asked.clear()

        async def run():
            async with httpx.AsyncClient(transport=httpx.MockTransport(self.handle)) as client:
                return await vulns.lookup(packages, "Debian:12", client)
        return asyncio.run(run())


@pytest.fixture(autouse=True)
def nothing_cached():
    with session_scope() as db:
        db.query(VulnCache).delete()


def kernel(n):
    """n CVEs without a fix, the same number in each of ten years."""
    return [(f"DEBIAN-CVE-{2016 + i * 10 // n}-{1000 + i}", "", "low") for i in range(n)]


def result(matches, unread):
    ctx = checks.Context(kind="linux", facts={"os": {"id": "debian"}}, vulns=matches, vulns_unread=unread, osv_status="ok")
    return checks.known_vulns(ctx)[0]


def test_every_page_of_an_answer_is_read():
    osv = Osv({"linux": kernel(1400), "bash": [("DEBIAN-CVE-2024-1", "5.3", "high")]}, page=1000)
    matches, unread = osv.scan({"linux": "6.1.99-1", "bash": "5.2", "zlib": "1"})
    assert unread == 0 and len(matches) == 1401 and matches[0]["package"] == "bash"
    assert {m["vuln_id"][4:8] for m in matches} == {str(y) for y in range(2016, 2026)}


def test_more_than_one_scan_can_read(monkeypatch):
    """The newest of every package first; the next scans go on, and until then the result is not complete."""
    monkeypatch.setattr(vulns, "MAX_FETCH", 50)
    osv = Osv({"linux": kernel(120), "openssl": [("DEBIAN-CVE-2017-3", "", "low"), ("DEBIAN-CVE-2025-99999", "3.0.17-1", "critical")]})
    packages = {"linux": "6.1.99-1", "openssl": "3.0.16-1"}
    matches, unread = osv.scan(packages)
    assert len(osv.asked) == 50 and unread == 72 and matches[0]["vuln_id"] == "CVE-2025-99999"
    assert {m["vuln_id"][4:8] for m in matches if m["package"] == "linux"} == {"2025", "2024", "2023", "2022"}
    r = result(matches, unread)
    assert r.status == "fail" and "72 more entries" in r.detail
    osv.known["openssl"].pop()  # updated: nothing with a fix is left, as far as anybody has read
    r = result(*osv.scan(packages))
    assert r.status == "na" and "22 more entries" in r.detail
    matches, unread = osv.scan(packages)
    assert unread == 0 and len(matches) == 121 and result(matches, unread).status == "pass"
    osv.scan(packages)
    assert osv.asked == []
    with session_scope() as db:
        assert all(len(json.dumps(row.data)) < 2000 for row in db.query(VulnCache).all())


def test_records_nobody_could_read_are_no_all_clear():
    osv = Osv({"openssl": [("DEBIAN-CVE-2025-5", "3.1", "critical")]})
    osv.answer = 503
    matches, unread = osv.scan({"openssl": "3.0"})
    assert (matches, unread) == ([], 1) and result(matches, unread).status == "na"
    osv.answer = 404  # taken back meanwhile
    assert osv.scan({"openssl": "3.0"}) == ([], 0)


def test_an_answer_without_an_end():
    osv = Osv({"linux": kernel(2000)}, page=1)
    with pytest.raises(ValueError):
        osv.scan({"linux": "6.1"})


def test_the_newest_of_several_installed_versions_counts():
    """apt and dnf keep the kernel before; the list of the server is sorted as text."""
    def newest(fmt, *vers):
        return parse_packages([f"#fmt={fmt}", *(f"linux {v}" for v in vers)])["packages"]["linux"]
    for vers in (("5.15.0-126.136", "5.15.0-92.102"), ("5.15.0-92.102", "5.15.0-126.136")):
        assert newest("dpkg", *vers) == "5.15.0-126.136"
    assert newest("rpm", "0:5.14.0-611.11.1.el9_7", "0:5.14.0-611.5.1.el9_7", "0:5.14.0-611.9.1.el9_7") == "5.14.0-611.11.1.el9_7"
    assert newest("dpkg", "1:1.0-1", "2.0-1") == "1:1.0-1"
    order = ["1.0~rc1-1", "1.0-1", "1.0-1+deb12u9", "1.0-1+deb12u10", "1.0a-1", "1.0.1-1"]
    for a, b in zip(order, order[1:]):
        assert newest("dpkg", a, b) == newest("dpkg", b, a) == b


def test_a_scan_says_what_is_missing_and_stores_the_most_important(monkeypatch):
    found = [{"package": "linux", "installed_version": "6.1", "fixed_version": "", "vuln_id": f"CVE-2025-{n}", "aliases": [], "severity": "low", "cvss": None, "summary": ""} for n in range(20)]
    text = scan_helpers.report(extra="@@NS:sshd\n@@NS:packages\n#fmt=dpkg\nlinux 6.1\n@@NS:end\n")
    scan_helpers.connect(monkeypatch, scan_helpers.Server(text))
    real = engine.all_settings
    monkeypatch.setattr(engine, "all_settings", lambda db: {**real(db), "osv_enabled": True})
    monkeypatch.setattr(engine, "MAX_VULNS", 15)

    async def lookup(pkgs, eco):
        return found, 7
    monkeypatch.setattr(engine, "lookup", lookup)
    hid = scan_helpers.add_host("vulns")
    sid = asyncio.run(engine.scan_host(hid))
    with session_scope() as db:
        assert db.get(Scan, sid).summary["vulns_unfixed"] == 20 and db.query(Vulnerability).filter(Vulnerability.scan_id == sid).count() == 15
        f = db.query(Finding).filter(Finding.scan_id == sid, Finding.check_id == "VUL-001").one()
        assert f.status == "na" and "7 more entries" in f.detail
