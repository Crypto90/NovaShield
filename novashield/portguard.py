# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Port Guard: per-source flood / DDoS limits for any TCP or UDP port.

Rules are enforced in NovaShield's nftables table in the prerouting hook (after
connection tracking, before Docker's DNAT), so they also protect containers and
game servers whose ports bypass ufw/firewalld.
"""
from __future__ import annotations

import re
from typing import Any

PROFILES: dict[str, dict[str, Any]] = {
    "web": {"label": "Web server (HTTP/HTTPS)", "proto": "tcp", "new_per_sec": 50, "max_conns": 200},
    "game_udp": {"label": "Game server (UDP)", "proto": "udp", "pps": 400},
    "game_tcp": {"label": "Game server (TCP)", "proto": "tcp", "new_per_sec": 10, "max_conns": 30},
    "ssh": {"label": "SSH / admin service", "proto": "tcp", "new_per_sec": 2, "max_conns": 10},
    "custom": {"label": "Custom", "proto": "tcp", "new_per_sec": 20, "max_conns": 100},
}

# Well-known game / voice servers: port -> (name, proto)
GAME_PORTS: dict[int, tuple[str, str]] = {
    25565: ("Minecraft Java", "tcp"), 19132: ("Minecraft Bedrock", "udp"), 27015: ("Source / CS2 / Garry's Mod", "udp"),
    27016: ("Source / ARK query", "udp"), 28015: ("Rust", "udp"), 28016: ("Rust RCON", "tcp"), 7777: ("ARK / Terraria / Unreal", "udp"),
    2456: ("Valheim", "udp"), 2457: ("Valheim", "udp"), 30120: ("FiveM / RedM", "udp"), 9987: ("TeamSpeak 3 voice", "udp"),
    10011: ("TeamSpeak 3 query", "tcp"), 30033: ("TeamSpeak 3 files", "tcp"), 8211: ("Palworld", "udp"),
    34197: ("Factorio", "udp"), 7779: ("Satisfactory", "udp"), 15777: ("Satisfactory query", "udp"),
    26900: ("7 Days to Die", "udp"), 64738: ("Mumble", "udp"), 3074: ("Xbox Live / CoD", "udp"),
    2302: ("DayZ / Arma", "udp"), 25575: ("Minecraft RCON", "tcp"), 16261: ("Project Zomboid", "udp"),
    27960: ("Quake 3 / ET", "udp"), 5520: ("Enshrouded", "udp"), 9876: ("V Rising", "udp"),
}
GAME_PROCESSES = {"srcds_linux": "Source dedicated server", "srcds_run": "Source dedicated server", "RustDedicated": "Rust",
                  "valheim_server": "Valheim", "FXServer": "FiveM", "ts3server": "TeamSpeak 3", "PalServer-Linux": "Palworld",
                  "factorio": "Factorio", "FactoryServer": "Satisfactory", "ShooterGameServer": "ARK", "7DaysToDieServer": "7 Days to Die",
                  "murmurd": "Mumble", "bedrock_server": "Minecraft Bedrock", "enshrouded_server": "Enshrouded",
                  "TerrariaServer": "Terraria", "DayZServer": "DayZ"}

PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\s*\d{1,5}(-\d{1,5})?)*$")


def clean_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for r in rules or []:
        proto = r.get("proto", "tcp")
        if proto not in ("tcp", "udp"):
            raise ValueError("proto must be tcp or udp")
        ports = re.sub(r"\s+", "", str(r.get("ports", "")))
        if not PORTS_RE.match(ports):
            raise ValueError(f"invalid ports {ports!r} (use 80,443 or 27015-27020)")
        for part in ports.split(","):
            a, _, b = part.partition("-")
            if not 0 < int(a) < 65536 or (b and not int(a) <= int(b) < 65536):
                raise ValueError(f"invalid port range {part}")
        profile = r.get("profile", "custom") if r.get("profile") in PROFILES else "custom"
        rule = {"proto": proto, "ports": ports, "profile": profile, "label": str(r.get("label", ""))[:60]}
        if proto == "tcp":
            rule["new_per_sec"] = max(1, min(int(r.get("new_per_sec") or PROFILES[profile].get("new_per_sec", 20)), 100000))
            rule["max_conns"] = max(0, min(int(r.get("max_conns") or 0), 100000))
        else:
            rule["pps"] = max(10, min(int(r.get("pps") or PROFILES[profile].get("pps", 400)), 1000000))
        out.append(rule)
    return out[:40]


def render(rules: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    """Return (set definitions, chain rules) for the novashield nft table."""
    sets, chain = [], []
    for i, r in enumerate(rules):
        ports = "{ " + ", ".join(r["ports"].split(",")) + " }"
        if r["proto"] == "tcp":
            sets += [f"  set pg{i}r4 {{ type ipv4_addr; flags dynamic,timeout; timeout 1m; }}",
                     f"  set pg{i}r6 {{ type ipv6_addr; flags dynamic,timeout; timeout 1m; }}"]
            burst = r["new_per_sec"] * 2
            chain += [f"    tcp dport {ports} ct state new add @pg{i}r4 {{ ip saddr limit rate over {r['new_per_sec']}/second burst {burst} packets }} counter drop comment \"pg{i} rate\"",
                      f"    tcp dport {ports} ct state new add @pg{i}r6 {{ ip6 saddr limit rate over {r['new_per_sec']}/second burst {burst} packets }} counter drop comment \"pg{i} rate6\""]
            if r.get("max_conns"):
                sets += [f"  set pg{i}c4 {{ type ipv4_addr; flags dynamic; }}", f"  set pg{i}c6 {{ type ipv6_addr; flags dynamic; }}"]
                chain += [f"    tcp dport {ports} ct state new add @pg{i}c4 {{ ip saddr ct count over {r['max_conns']} }} counter drop comment \"pg{i} conns\"",
                          f"    tcp dport {ports} ct state new add @pg{i}c6 {{ ip6 saddr ct count over {r['max_conns']} }} counter drop comment \"pg{i} conns6\""]
        else:
            sets += [f"  set pg{i}u4 {{ type ipv4_addr; flags dynamic,timeout; timeout 1m; }}",
                     f"  set pg{i}u6 {{ type ipv6_addr; flags dynamic,timeout; timeout 1m; }}"]
            chain += [f"    udp dport {ports} add @pg{i}u4 {{ ip saddr limit rate over {r['pps']}/second burst {r['pps'] * 2} packets }} counter drop comment \"pg{i} pps\"",
                      f"    udp dport {ports} add @pg{i}u6 {{ ip6 saddr limit rate over {r['pps']}/second burst {r['pps'] * 2} packets }} counter drop comment \"pg{i} pps6\""]
    return sets, chain


def suggest(facts: dict[str, Any]) -> list[dict[str, Any]]:
    """Suggest rules for the exposed services found on a host."""
    listening = [l for l in facts.get("listening", []) if l.get("exposed")]
    procs = {p.strip() for p in facts.get("process_names", [])}
    out: list[dict[str, Any]] = []
    tcp = {l["port"] for l in listening if l["proto"] == "tcp"}
    udp = {l["port"] for l in listening if l["proto"] == "udp"}
    web = sorted(tcp & {80, 443, 8080, 8443})
    if web:
        out.append({"proto": "tcp", "ports": ",".join(map(str, web)), "profile": "web", "label": "Web", **{k: v for k, v in PROFILES["web"].items() if k in ("new_per_sec", "max_conns")}})
    for port, (name, proto) in sorted(GAME_PORTS.items()):
        if (proto == "udp" and port in udp) or (proto == "tcp" and port in tcp):
            prof = "game_udp" if proto == "udp" else "game_tcp"
            out.append({"proto": proto, "ports": str(port), "profile": prof, "label": name,
                        **{k: v for k, v in PROFILES[prof].items() if k in ("new_per_sec", "max_conns", "pps")}})
    found_procs = sorted({GAME_PROCESSES[p] for p in procs if p in GAME_PROCESSES})
    return [dict(r, detected_processes=found_procs) if i == 0 and found_procs else r for i, r in enumerate(out)]


def detect_games(facts: dict[str, Any]) -> list[str]:
    listening = [l for l in facts.get("listening", []) if l.get("exposed")]
    hits = [f"{GAME_PORTS[l['port']][0]} ({l['proto']}/{l['port']})" for l in listening
            if l["port"] in GAME_PORTS and GAME_PORTS[l["port"]][1] == l["proto"]]
    procs = {p.strip() for p in facts.get("process_names", [])}
    hits += [f"{GAME_PROCESSES[p]} (process {p})" for p in sorted(procs) if p in GAME_PROCESSES]
    return sorted(set(hits))


def covered(rules: list[dict[str, Any]], proto: str, port: int) -> bool:
    for r in rules or []:
        if r.get("proto") != proto:
            continue
        for part in str(r.get("ports", "")).split(","):
            a, _, b = part.partition("-")
            if a.isdigit() and int(a) <= port <= int(b or a):
                return True
    return False
