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

PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
MAX_RULES, MAX_PORTS = 20, 30  # what the gate takes: lines, and ports or ranges in each of them
# Lowest limits per address: new TCP connections/s, open TCP connections, UDP packets/s. A limit applies to everybody, so a
# lower one would slow the service down for its users. The gate enforces its own (on the server: novashield-gate set-pg-min).
MINIMUM = (2, 10, 100)


def parse_ports(text: Any) -> list[tuple[int, int]]:
    """"443,80,27015-27020" -> [(80, 80), (443, 443), (27015, 27020)]: sorted, overlapping parts joined."""
    ports = ",".join("-".join(p.strip() for p in part.split("-")) for part in str(text or "").split(","))
    if not PORTS_RE.match(ports):
        raise ValueError(f"invalid ports {ports[:80]!r} (use 80,443 or 27015-27020)")
    found = []
    for part in ports.split(","):
        a, _, b = part.partition("-")
        lo, hi = int(a), int(b or a)
        if not 0 < lo <= hi < 65536:
            raise ValueError(f"invalid port range {part}")
        found.append((lo, hi))
    out: list[tuple[int, int]] = []
    for lo, hi in sorted(found):
        if out and lo <= out[-1][1]:
            out[-1] = (out[-1][0], max(hi, out[-1][1]))
        else:
            out.append((lo, hi))
    return out


def format_ports(parts: list[tuple[int, int]]) -> str:
    return ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in parts)


def _about(rule: Any) -> tuple | None:
    """Protocol and ports of a stored rule (None: not valid)."""
    try:
        return "udp" if rule.get("proto") == "udp" else "tcp", *parse_ports(rule.get("ports"))
    except (ValueError, AttributeError):
        return None


def _limit(value: Any, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(int(value or default), high))
    except (ValueError, TypeError, OverflowError):
        raise ValueError(f"{str(value)[:20]!r} is not a number") from None


def gate_lines(rules: list[dict[str, Any]] | None, minimum: Any = MINIMUM, ranges: bool = True) -> tuple[list[str], list[str], dict[int, str]]:
    """Stored rules as data for the gate, what could not be passed on as written (short sentences for the owner), and which
    rules were left out (their place in the list, with the sentence).

    ranges=False: a gate that only knows single ports (before 0.6.2) - small ranges are written out port by port.
    """
    rate, conns, pps = minimum
    lines: list[str] = []
    notes: list[str] = []
    left_out: dict[int, str] = {}
    needed = 0  # lines on a gate that knows ranges
    for i, r in enumerate(rules or []):
        try:
            udp = r.get("proto") == "udp"
            parts = parse_ports(r.get("ports"))
            name = f"{'udp' if udp else 'tcp'}/{format_ports(parts)}"[:80]
            if udp:
                asked = [_limit(r.get("pps"), 200, 1, 1000000)]
                sent = [max(asked[0], pps)]
            else:
                asked = [_limit(r.get("new_per_sec"), 20, 1, 100000), _limit(r.get("max_conns"), 0, 0, 100000)]
                sent = [max(asked[0], rate), max(asked[1], conns) if asked[1] else 0]
        except (ValueError, AttributeError) as exc:
            left_out[i] = f"a rule was left out: {exc}"
            notes.append(left_out[i])
            continue
        size = len(parts) if ranges else sum(hi - lo + 1 for lo, hi in parts)
        needed += -(-len(parts) // MAX_PORTS)
        if len(lines) - (-size // MAX_PORTS) > MAX_RULES:
            left_out[i] = f"{name} was left out: " + (f"a server takes {MAX_RULES} rules with {MAX_PORTS} ports or ranges each"
                                                      if ranges or needed > MAX_RULES else "the gate on this server does not know port ranges yet - update the gate")
            notes.append(left_out[i])
            continue
        if not ranges:
            parts = [(p, p) for lo, hi in parts for p in range(lo, hi + 1)]
        chunks = [parts[n:n + MAX_PORTS] for n in range(0, len(parts), MAX_PORTS)]
        lines += [f"pg {'udp' if udp else 'tcp'} {format_ports(c)} {' '.join(map(str, sent))}" for c in chunks]
        if sent != asked:
            units = ["packets/s"] if udp else ["new connections/s", "open connections"]
            notes.append(f"{name}: raised to the minimum of " + " and ".join(f"{s} {u}" for a, s, u in zip(asked, sent, units) if a != s))
    return lines, notes, left_out


def clean_rules(rules: list[dict[str, Any]], minimum: Any = MINIMUM, ranges: bool = True,
                stored: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Rules as they are stored. Limits below the server's minimum are raised to it. ValueError when a rule is not valid or the
    server could not take it - except for ports in ``stored``, the rules so far, when no more are left out than now: so rules
    from earlier can always be removed one by one."""
    out = []
    for r in rules or []:
        proto = r.get("proto", "tcp")
        if proto not in ("tcp", "udp"):
            raise ValueError("proto must be tcp or udp")
        profile = r.get("profile", "custom") if r.get("profile") in PROFILES else "custom"
        rule = {"proto": proto, "ports": format_ports(parse_ports(r.get("ports", ""))), "profile": profile, "label": str(r.get("label", ""))[:60]}
        if proto == "tcp":
            rule["new_per_sec"] = _limit(r.get("new_per_sec"), PROFILES[profile].get("new_per_sec", 20), minimum[0], 100000)
            conns = _limit(r.get("max_conns"), 0, 0, 100000)
            rule["max_conns"] = max(conns, minimum[1]) if conns else 0  # 0: no limit
        else:
            rule["pps"] = _limit(r.get("pps"), PROFILES[profile].get("pps", 400), minimum[2], 1000000)
        out.append(rule)
    left_out = gate_lines(out, minimum, ranges)[2]
    if left_out:
        known = {_about(r) for r in stored or []}
        unfit = [n for i, n in left_out.items() if _about(out[i]) not in known]
        if len(left_out) > len(gate_lines(stored, minimum, ranges)[2]):
            unfit += left_out.values()
        if unfit:
            raise ValueError(unfit[0].replace(" was left out:", " does not fit:"))
    return out


def render(rules: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    """Return (set definitions, chain rules) for the novashield nft table."""
    sets, chain = [], []
    for i, r in enumerate(rules):
        ports = "{ " + format_ports(parse_ports(r["ports"])).replace(",", ", ") + " }"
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
