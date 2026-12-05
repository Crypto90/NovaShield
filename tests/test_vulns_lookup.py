# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
import asyncio
import json

import httpx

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
