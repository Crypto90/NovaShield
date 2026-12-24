# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Numbers and names in a server's report: only values that can be stored, compared and shown get into the facts."""
import json

import pytest

from novashield import engine
from novashield.scanner import parse

NO_NUMBER = ["nan", "inf", "-inf", "1e999", "9" * 400, "9" * 5000, "\u00b2", "x", ""]


def report(**sections: str) -> dict:
    text = "@@NS:meta\nuid=0\nhostname=h\n" + sections.pop("meta", "") + "".join(f"\n@@NS:{k}\n{v}" for k, v in {"sshd": "", **sections}.items())
    facts, _ = parse.parse_all(text)
    json.dumps([facts, engine._summary_facts(facts)], allow_nan=False, ensure_ascii=False).encode()  # what the interface answers with
    return facts


@pytest.mark.parametrize("v", NO_NUMBER)
def test_values_that_are_no_numbers(v, monkeypatch):
    monkeypatch.setattr(parse, "MAX_LINE", 100_000)  # the longest value stays whole
    f = report(meta=f"uptime={v}",
               health=f"loadavg={v} {v} {v} 1/2 3\nnproc={v}\ncpu={v} 1 {v} 2\nmem_MemTotal={v}\nmem_SwapTotal={v}\nzombies={v}",
               disks=f"/dev/sda1 {v} {v} {v} {v}% /\n/dev/sdb1 100 50 50 50% /srv",
               processes="{0} root {0} {0} {0} S x\n1 root {0} 1.5 {0} S init".format(v or "-"),
               sshd=f"port {v}\nport 22", listening=f"tcp LISTEN 0 128 0.0.0.0:{v} 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*",
               firewall=f"#nft rules={v}", restarts=f"Id=x.service\nNRestarts={v}\n", kernel=f"tainted={v}", accounts=f"root_keys={v}")
    h = f["health"]
    assert float(f["meta"]["uptime"]) == 0 and h["nproc"] == 1 and h.get("load1") is None and "cpu_pct" not in h and "mem_pct" not in h
    assert [d["mount"] for d in f["disks"]] == ["/srv"] and f["sshd"]["config"]["port"] == ["22"] and [x["port"] for x in f["listening"]] == [22]
    assert f["processes"]["top_cpu"][-1] == {"pid": 1, "user": "root", "cpu": 0.0, "mem": 1.5, "etimes": 0, "stat": "S", "comm": "init"}


def test_ordinary_values_stay_as_they_are():
    f = report(meta="uptime=12345.67\ntz=+0100", health="loadavg=0.52 1.5 12.25 1/2 3\nnproc=8\ncpu=100 40 200 90\nmem_MemTotal=16000\nmem_MemAvailable=4000\n"
               "mem_SwapTotal=1000\nmem_SwapFree=250\nzombies=2\noom_24h=0", disks="/dev/sda1 1000 990 10 99% /\n//nas/x 9000000000000 1 1 1% /mnt/a b", sshd="port 2222\nport 22")
    h = f["health"]
    assert (h["load1"], h["load5"], h["load15"], h["nproc"], h["cpu_pct"], h["mem_pct"], h["swap_pct"], h["zombies"], h["oom_24h"]) == (0.52, 1.5, 12.25, 8, 50.0, 75.0, 75.0, 2, 0)
    assert [(d["mount"], d["pct"], d["size"]) for d in f["disks"]] == [("/", 99, 1000), ("/mnt/a b", 1, 9000000000000)]
    s = engine._summary_facts(f)
    assert s["uptime_s"] == 12345.67 and s["ssh_ports"] == [2222, 22] and s["tz"] == "+0100"


def test_values_outside_their_range():
    f = report(health="loadavg=-1 1e9 5 1/2 3\nnproc=0\nmem_MemTotal=100\nmem_MemAvailable=900\nmem_SwapTotal=100\nmem_SwapFree=-50", disks="/dev/sda1 1 1 1 700% /",
               sshd="port 0\nport 70000\nport 22", listening="tcp LISTEN 0 128 0.0.0.0:99999 0.0.0.0:*")
    h = f["health"]
    assert (h["load1"], h["load5"], h["load15"], h["nproc"], h["mem_pct"], h["swap_pct"]) == (None, None, 5.0, 1, 0.0, 100.0)
    assert f["disks"][0]["pct"] == 100 and f["sshd"]["config"]["port"] == ["22"] and f["listening"] == []
    rows = parse.parse_listening(["#proc", "tcp 00000000:0016 0A", "tcp6 0000:0016 0A", "tcp 00000000 0A", "udp zz:35 07"])
    assert [r["port"] for r in rows] == [22]


@pytest.mark.parametrize("raw,want", [
    ('{"log-driver":"local","log-opts":{"max-size":"10m"},"n":3,"f":1.5}', {"log-driver": "local", "log-opts": {"max-size": "10m"}, "n": 3, "f": 1.5}),
    ('{"a":NaN,"b":Infinity,"c":1e999,"d":"\\ud800","e":' + "9" * 400 + "}", {"a": None, "b": None, "c": None, "d": "?", "e": None}),
    ("[1]", {"_unparsable": True}), ("{", {"_unparsable": True}), ('{"a":' * 50000, {"_unparsable": True})])
def test_docker_daemon_settings(raw, want):
    assert report(containers="daemon_json=" + raw)["containers"]["daemon"] == want


def test_website_names():
    names = ["Example.org", "a-b.example.org", "*.example.org", "localhost", "_", "[x", "x/y", "a b", "-", ".", "\u00e4.example.org", "a" * 300, "1.example.org:80", "x" * 253]
    assert report(websites="\n".join("domain=" + n for n in names))["websites"]["domains"] == ["a-b.example.org", "example.org", "x" * 253]


def test_package_lists():
    f = report(updates="#pm=apk\nmusl-1.2.4-r1 < 1.2.4-r2\npy3-x-1-2.0-r0 < 2.1-r0\nInstalled:   Available:\n" + "-1" * 100000)
    assert [(p["name"], p["current"], p["new"]) for p in f["updates"]["pending"]] == [("musl", "1.2.4-r1", "1.2.4-r2"), ("py3-x", "1-2.0-r0", "2.1-r0")]
    f = report(updates="#pm=dnf\nbash.x86_64 5.2-1 baseos\n#security\nRHSA-2026:1234 Important/Sec. bash-5.2-1.x86_64\n" + "A" * 100000 + " b c")
    assert f["updates"]["pending"][0]["severity"] == "Important" and f["updates"]["security_count"] == 1
    f = report(firewall="#nft rules=3\ntype filter hook input priority 0; policy drop;\n" + "hook input " * 30000)
    assert f["firewall"]["active"] and f["firewall"]["default_deny"] and f["firewall"]["details"]["nft_rules"] == 3
    assert not report(firewall="#nft rules=3\ntype filter hook forward priority 0; policy drop;\n")["firewall"]["active"]
