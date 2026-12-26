# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Port Guard counts connections to this server, not those it forwards for its containers and networks."""
import pytest

from gate_lab import SHELLS, Lab
from novashield import gate

SETS = {"allow4": [], "allow6": [], "block4": ["203.0.113.0/24"], "block6": []}
WEB = [{"proto": "tcp", "ports": "80,443", "new_per_sec": 50, "max_conns": 200}, {"proto": "udp", "ports": "443", "pps": 400}]
LOCAL = "    fib daddr type != local accept\n"


@pytest.fixture(params=SHELLS)
def lab(request, tmp_path):
    lab = Lab(tmp_path, request.param)
    lab.conf(TIER="protect")
    return lab


def test_forwarded_connections_are_left_alone(lab):
    rules = lab.run("render", data=gate.shield_data(SETS, [22], True, True, WEB)).stdout
    chain = rules[rules.index("  chain portguard {"):]
    assert chain.index(LOCAL) < chain.index("tcp dport { 80, 443 }") and chain.index(LOCAL) < chain.index("udp dport { 443 }")
    assert LOCAL not in rules[:rules.index("  chain portguard {")]  # the blocklist drops attackers of containers as well
    assert LOCAL not in lab.run("render", data=gate.shield_data(SETS, [22], True, True)).stdout


@pytest.mark.parametrize("broken", [False, True])
def test_a_kernel_that_cannot_tell(lab, broken):
    """Without fib the rules are loaded as before; rules that are wrong for another reason are refused."""
    lab.tool("nft", f'case "$1" in -c) ! grep -qE "fib daddr{"|table" if broken else ""}" "$3" || {{ echo "Error: unknown expression" >&2; exit 1; }} ;; -f) cp "$2" {lab.table} ;; esac')
    r = lab.ssh("shield-sync", data=gate.shield_data(SETS, [22], False, False, WEB))
    if broken:
        assert r.returncode == 4 and "validation failed" in r.stderr and "unknown expression" in r.stderr and not lab.table.exists()
    else:
        assert r.returncode == 0 and "tcp dport { 80, 443 }" in lab.table.read_text() and "fib" not in lab.table.read_text(), r.stderr
