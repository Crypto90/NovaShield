# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
import shutil
import subprocess
from datetime import date
from pathlib import Path

import pytest

from novashield.scanner import checks, parse, scoring, vulns
from novashield.scanner.eol import eol_date

COLLECT = Path(__file__).parent.parent / "novashield" / "scanner" / "collect.sh"

SAMPLE = """@@NS:meta
uid=0
ssh_client=198.51.100.250 50000 22
tz=+0000
@@NS:os_release
ID=debian
VERSION_ID="11"
PRETTY_NAME="Debian GNU/Linux 11 (bullseye)"
@@NS:health
loadavg=9.50 4.00 2.00 3/200 1
nproc=2
cpu=1000 800 1100 820
mem_MemTotal=2048000
mem_MemAvailable=102400
mem_SwapTotal=0
mem_SwapFree=0
rootfs_opts=rw,relatime
failed_units=nginx.service
zombies=0
dstate=0
oom_24h=2
@@NS:disks
Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/sda1 1000 970 30 97% /
@@NS:sshd
#mode=effective
permitrootlogin yes
passwordauthentication yes
maxauthtries 6
x11forwarding yes
ciphers aes128-cbc,chacha20-poly1305@openssh.com
macs hmac-sha2-256-etm@openssh.com
kexalgorithms curve25519-sha256
@@NS:listening
tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))
tcp   LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=2,fd=3))
udp   UNCONN 0 0 0.0.0.0:27015 0.0.0.0:* users:(("srcds_linux",pid=3,fd=3))
tcp   LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=4,fd=3))
@@NS:firewall
#iptables
-P INPUT ACCEPT
@@NS:updates
#pm=apt
Inst openssl [1.1.1n-0+deb11u4] (1.1.1n-0+deb11u5 Debian-Security:11/oldstable-security [amd64])
Inst vim [2:8.2.2434-3] (2:8.2.2434-3+deb11u1 Debian:11/oldstable [amd64])
@@NS:accounts
uid0=root
uid0=toor
shell=root:0:/bin/bash
shadow_readable=1
emptypw=guest
@@NS:sysctl
net.ipv4.tcp_syncookies=0
kernel.randomize_va_space=2
@@NS:process_names
xmrig
sshd
srcds_linux
@@NS:containers
runtime=docker|27.0
sock=666 root docker
ctr=docker|/portainer|portainer/portainer-ce:latest|running||0|false|bridge|||/var/run/docker.sock:/var/run/docker.sock:true;||false|0|always|2025-01-01|sha256:abc|0.0.0.0:9443->9443/tcp,|0|2026-01-01
@@NS:ssh_keys
root|256 SHA256:newkey attacker@evil (ED25519)
@@NS:shield
nft=1
"""


@pytest.fixture(scope="module")
def results():
    facts, raw = parse.parse_all(SAMPLE)
    prev = {"sshd": {}, "ssh_keys": [], "accounts": {"shell_users": ["root"]}, "listening": [], "persistence": {}}
    ctx = checks.Context(kind="linux", facts=facts, settings={}, previous=prev, today=date(2026, 12, 5))
    return {r.check_id: r for r in checks.run_checks(ctx)}, facts


def test_parser(results):
    _, facts = results
    assert facts["os"]["id"] == "debian"
    assert facts["health"]["mem_pct"] == 95.0 and facts["health"]["cpu_pct"] == 80.0
    assert {(l["port"], l["exposed"]) for l in facts["listening"]} >= {(6379, True), (5432, False)}
    assert facts["updates"]["security_count"] == 1
    assert facts["containers"]["containers"][0]["name"] == "portainer"


@pytest.mark.parametrize("cid,status,severity", [
    ("SSH-001", "fail", "high"), ("SSH-002", "fail", "high"), ("SSH-007", "fail", "medium"), ("NET-001", "fail", "high"),
    ("NET-003", "fail", "high"), ("NET-006", "fail", "medium"), ("UPD-001", "fail", "high"), ("UPD-005", "fail", "critical"),
    ("ACC-001", "fail", "critical"), ("ACC-002", "fail", "critical"), ("KRN-001", "fail", "high"), ("INT-001", "fail", "critical"),
    ("CTR-001", "fail", "high"), ("CTR-004", "fail", "high"), ("CTR-005", "fail", "high"), ("CHG-001", "warn", "high"),
    ("HLT-001", "fail", "high"), ("HLT-003", "fail", "medium"), ("HLT-005", "fail", "medium"), ("HLT-006", "fail", "medium"),
    ("HLT-010", "fail", "high"),
])
def test_checks_detect_problems(results, cid, status, severity):
    res, _ = results
    assert cid in res, f"{cid} missing"
    assert (res[cid].status, res[cid].severity) == (status, severity), res[cid]


def test_scoring_caps_critical(results):
    res, _ = results
    sec = [r.dict() | {"accepted": False} for r in res.values() if r.category != "health"]
    s = scoring.score(sec)
    assert s <= 49 and scoring.grade(s) == "F"
    assert scoring.grade(96) == "A+" and scoring.grade(91) == "A" and scoring.grade(None) is None
    accepted = [dict(f, accepted=True) for f in sec]
    assert scoring.score(accepted) == 100


def test_eol_dates():
    assert eol_date("debian", "11") == date(2026, 8, 31)
    assert eol_date("ubuntu", "24.04") == date(2029, 5, 31)
    assert eol_date("rocky", "9.4") == date(2032, 5, 31)
    assert eol_date("alpine", "3.20.3") == date(2026, 4, 1)
    assert eol_date("centos", "9", "CentOS Stream") == date(2027, 5, 31)


def test_cvss_and_ecosystems():
    assert vulns.cvss3_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H") == 8.1
    assert vulns.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert vulns.cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert vulns.ecosystem_for({"id": "ubuntu", "version_id": "24.04"}) == "Ubuntu:24.04:LTS"
    assert vulns.ecosystem_for({"id": "ubuntu", "version_id": "26.10"}) == "Ubuntu:26.10"
    assert vulns.ecosystem_for({"id": "debian", "version_id": "12"}) == "Debian:12"
    assert vulns.ecosystem_for({"id": "alpine", "version_id": "3.19.1"}) == "Alpine:v3.19"
    assert vulns.ecosystem_for({"id": "rocky", "version_id": "9.3"}) == "Rocky Linux:9"
    rec = {"severity": [{"type": "Ubuntu", "score": "high"}]}
    assert vulns.classify(rec, None)[0] == "high"
    assert vulns.classify({}, {"ecosystem_specific": {"urgency": "unimportant"}})[0] == "ignore"


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_collector_syntax_and_probe_run():
    subprocess.run(["sh", "-n", str(COLLECT)], check=True)
    out = subprocess.run(["sh", str(COLLECT)], env={"NS_MODE": "probe", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
                         capture_output=True, text=True, timeout=120).stdout
    facts, _ = parse.parse_all(out)
    assert facts["health"].get("nproc", 0) >= 1 and "kernel" in facts["meta"]


def test_container_drift_and_image_changes():
    from novashield.scanner.parse import parse_containers

    fields = ["docker", "/web", "nginx:1.27", "running", "", "0", "false", "bridge", "", "", "", "", "false", "0", "always",
              "2026-11-01T00:00:00Z", "sha256:{img}", "0.0.0.0:80->80/tcp,", "0", "2026-11-01T00:00:00Z"]
    ctr = "ctr=" + "|".join(fields)
    lines = ["runtime=docker|27.3.1", ctr.format(img="b" * 64), "drift=docker|web|12|2|A /usr/bin/xmrig,C /etc/passwd"]
    cur = parse_containers(lines)
    assert cur["containers"][0]["drift"] == {"changes": 12, "suspicious": 2, "sample": ["A /usr/bin/xmrig", "C /etc/passwd"]}
    prev = parse_containers(["runtime=docker|27.3.1", ctr.format(img="a" * 64)])
    ctx = checks.Context(kind="linux", facts={"containers": cur}, previous={"containers": prev})
    res = {r.check_id: r for r in checks._container_integrity(ctx, cur["containers"], cur["containers"])}
    assert res["CTR-015"].status == "fail" and "xmrig" in res["CTR-015"].evidence
    assert res["CTR-017"].status == "warn" and "web" in res["CTR-017"].evidence
    clean = parse_containers(["runtime=docker|27.3.1", ctr.format(img="a" * 64), "drift=docker|web|3|0|"])
    ctx = checks.Context(kind="linux", facts={"containers": clean}, previous={"containers": prev})
    res = {r.check_id: r for r in checks._container_integrity(ctx, clean["containers"], clean["containers"])}
    assert res["CTR-015"].status == "pass" and "CTR-017" not in res and "CTR-016" not in res



def test_smb1_probe_and_samba():
    import socket
    import threading
    import time

    from novashield.scanner.external import smb1_enabled

    def server(kind, ready):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        s.settimeout(5)
        ready.append(s.getsockname()[1])
        c, _ = s.accept()
        c.settimeout(5)
        c.recv(1024)
        if kind in ("smb1", "none"):
            hdr = b"\xffSMB\x72" + b"\x00" * 4 + b"\x98" + b"\x01\xc0" + b"\x00" * 20
            body = b"\x11" + (0 if kind == "smb1" else 0xFFFF).to_bytes(2, "little") + b"\x00" * 40
            msg = hdr + body
            c.sendall(b"\x00" + len(msg).to_bytes(3, "big") + msg)
        c.close()
        s.close()

    for kind, want in (("smb1", True), ("none", False), ("close", False)):
        ready: list = []
        t = threading.Thread(target=server, args=(kind, ready), daemon=True)
        t.start()
        while not ready:
            time.sleep(0.01)
        assert smb1_enabled("127.0.0.1", ready[0], 3) is want, kind
        t.join(6)
    ctx = checks.Context(kind="endpoint", facts={}, external={"address": "192.0.2.9", "open_ports": [445], "smb1": True})
    res = {r.check_id: r for r in checks.run_checks(ctx)}
    assert res["EXP-011"].severity == "critical" and res["EXP-011"].status == "fail"

    def samba(ver, mp=""):
        ctx = checks.Context(kind="linux", facts={"websites": {"samba": ver, "samba_min_protocol": mp}})
        return checks.samba_smb1(ctx)[0].status

    assert samba("Version 4.9.5-Debian") == "fail"  # SMB1 allowed by default before 4.11
    assert samba("Version 4.19.5-Ubuntu") == "pass"
    assert samba("Version 4.19.5-Ubuntu", "samba_min_protocol=server min protocol = NT1") == "fail"


BASIC = ("sh bash awk grep sed cat head tail sort uniq cut tr wc ls find ps date id uname df stat readlink mktemp timeout "
         "env printf echo sleep basename dirname test expr tee xargs mkdir rm touch chmod ln hostname").split()


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_collector_calls_no_missing_tool(tmp_path):
    """Synology's shell logs every "command not found" to the system log: optional tools are checked first."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    # a system with systemd always has its tools (the collector uses them when /run/systemd/system exists)
    for t in BASIC + (["systemctl", "journalctl"] if Path("/run/systemd/system").is_dir() else []):
        p = shutil.which(t)
        if p:
            (bin_ / t).symlink_to(p)
    log = tmp_path / "cnf.log"
    script = tmp_path / "collect.sh"
    src = COLLECT.read_text()
    line = next(l for l in src.splitlines() if l.startswith("export PATH="))
    assert "find /usr /bin /sbin /opt " in src  # searching the whole disk of the test machine takes a minute on a large one
    script.write_text(src.replace(line, f"export PATH={bin_}", 1).replace("find /usr /bin /sbin /opt ", f"find {bin_} "))
    hook = f'command_not_found_handle() {{ echo "$1" >> {log}; return 127; }}; export -f command_not_found_handle; '
    subprocess.run([str(bin_ / "bash"), "-c", hook + f"bash {script} >/dev/null 2>&1"], env={"PATH": str(bin_), "NS_MODE": "scan"},
                   timeout=180)
    assert not log.exists() or log.read_text() == "", log.read_text()


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_agent_unit_has_only_options_systemd_knows(tmp_path):
    import re as _re

    from novashield import gate

    src = gate.installer(agent_url="https://ns.example:8443", agent_token="t" * 40)
    block = _re.search(r"    SV=\$\(systemctl.*?\n    \} > /etc/systemd/system/novashield-agent\.service\n", src, _re.S).group(0)
    block = block.replace("> /etc/systemd/system/novashield-agent.service", "")
    fake = tmp_path / "systemctl"
    for version, absent, present in ((219, "ProtectClock", "ProtectHome"), (252, None, "LockPersonality")):
        fake.write_text(f"#!/bin/sh\necho 'systemd {version} (v{version})'\n")
        fake.chmod(0o755)
        out = subprocess.run(["sh", "-c", "L=/usr/local/lib/novashield\n" + block], env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
                             capture_output=True, text=True, timeout=10).stdout
        assert present in out and "ExecStart=/usr/local/lib/novashield/gate agent" in out and "WantedBy=multi-user.target" in out
        if absent:
            assert absent not in out and "LockPersonality" not in out and "RestrictNamespaces" not in out
