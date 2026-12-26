# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
import asyncio
import json
from datetime import timedelta

import httpx

from novashield.db import session_scope
from novashield.models import VulnCache, utcnow
from novashield.scanner import vulns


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

    matches = asyncio.run(run())
    assert len(matches) == 1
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
            return [m["vuln_id"] for m in await vulns.lookup({"openssl": "3.0"}, "Debian:12", client)]

    assert asyncio.run(run()) == ["CVE-2026-9"]
    with session_scope() as db:
        db.get(VulnCache, vid).fetched_at = utcnow() - timedelta(days=vulns.CACHE_DAYS + 1)
    answers = False
    assert asyncio.run(run()) == ["CVE-2026-9"]
    with session_scope() as db:
        assert db.get(VulnCache, vid).fetched_at < utcnow() - timedelta(days=vulns.CACHE_DAYS)  # asked again next time
        db.delete(db.get(VulnCache, vid))
