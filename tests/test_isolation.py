# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""An isolated server stays reachable for NovaShield: what its connection needs is allowed, and an isolation is never lost by accident."""
import re

from novashield.remediation import playbooks as pbs
from playbook_lab import Lab


def server(tmp_path):
    """nft: the loaded table is a file."""
    lab = Lab(tmp_path)
    lab.tool("nft", f'T={tmp_path}/table\ncase "$1" in -c) ;; -f) cp "$2" $T ;; delete) [ -f $T ] && rm $T ;; list) cat $T 2>/dev/null ;; esac')
    return lab


def test_what_the_connection_needs_is_allowed(tmp_path):
    lab = server(tmp_path)
    r = lab.run("isolate_host", {"ns_ip": "2001:db8:1::2"}, {"also_allow": "192.0.2.7"}, env={"NS_SSH_CLIENT": "198.51.100.10 0 0"})
    assert r.returncode == 0, r.stdout
    table = lab.file("table")
    chain = {n: re.search(rf"chain {n} {{(.*?)\n  }}", table, re.S)[1] for n in ("input", "output", "forward")}
    assert all("policy drop" in c for c in chain.values())
    for n, side in (("input", "saddr"), ("output", "daddr")):
        for rule in (f"ip6 {side} 2001:db8:1::/64 accept", f"ip {side} 198.51.100.10 accept", f"ip {side} 192.0.2.7/32 accept",
                     "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept"):
            assert rule in chain[n]
    assert "packet-too-big" in chain["input"] and "udp dport 68" in chain["input"] and "udp dport 67" in chain["output"] and "accept" not in chain["forward"]


def test_undo_returns_to_the_isolation_before(tmp_path):
    lab = server(tmp_path)
    lab.run("isolate_host", {"ns_ip": "198.51.100.250"})
    lab.timer().unlink()  # confirmed
    first = lab.file("table")
    assert lab.run("isolate_host", {"ns_ip": "203.0.113.9"}, token="t2").returncode == 0 and "203.0.113.9" in lab.file("table")
    lab.fire("t2")
    assert lab.file("table") == first
    lab.run("isolate_host", {"ns_ip": "198.51.100.250"}, token="t3")
    assert lab.run("release_isolation", {}, token="t4").returncode == 0 and not lab.file("table") and not lab.timer("t3").exists()  # and nothing brings it back


def test_time_to_look_the_neighbours_up_again():
    pb = pbs.get("isolate_host")
    script = pbs.render(pb, {"ns_ip": "2001:db8:1::2"}, {}, "t1")
    assert sum(pb.verify_waits) > 70 and pb.timeout > 300 and sum(pb.verify_waits) + 100 < int(re.search(r"arm_rollback (\d+)", script)[1])
