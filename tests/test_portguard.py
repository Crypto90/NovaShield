# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
import pytest

from novashield import portguard


def test_clean_rules_validation():
    rules = portguard.clean_rules([{"proto": "udp", "ports": "27015-27020", "profile": "game_udp"},
                                   {"proto": "tcp", "ports": "80, 443", "profile": "web", "new_per_sec": 99, "max_conns": 10}])
    assert rules[0]["pps"] == 400 and rules[1]["ports"] == "80,443" and rules[1]["new_per_sec"] == 99
    for bad in ({"proto": "icmp", "ports": "1"}, {"proto": "tcp", "ports": "80;drop"}, {"proto": "tcp", "ports": "70000"},
                {"proto": "tcp", "ports": "200-100"}):
        with pytest.raises(ValueError):
            portguard.clean_rules([bad])


def test_render_and_suggest():
    sets, rules = portguard.render(portguard.clean_rules([{"proto": "tcp", "ports": "25565", "profile": "game_tcp", "max_conns": 15}]))
    assert any("ct count over 15" in r for r in rules) and any("pg0r4" in s for s in sets)
    facts = {"listening": [{"proto": "tcp", "port": 443, "exposed": True}, {"proto": "udp", "port": 27015, "exposed": True},
                           {"proto": "tcp", "port": 25565, "exposed": True}], "process_names": ["srcds_linux"]}
    sugg = portguard.suggest(facts)
    assert {(s["proto"], s["ports"]) for s in sugg} == {("tcp", "443"), ("udp", "27015"), ("tcp", "25565")}
    assert portguard.covered(sugg, "udp", 27015) and not portguard.covered(sugg, "udp", 27016)
    assert "Source / CS2 / Garry's Mod (udp/27015)" in portguard.detect_games(facts)
