# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a scan reports: what the scans before did not have - each thing a check names, and a severity that rose - once."""
import copy

import pytest

from novashield import engine
from novashield.db import session_scope
from novashield.models import Finding, RiskAcceptance, Scan, Setting, Vulnerability
from novashield.scanner.checks import Context, containers, run_checks
from phone_helpers import phone  # noqa: F401
from scan_helpers import Server, add_host, connect, host

BASE = {
    "meta": {"hostname": "unit", "uptime": "4711"}, "os": {"id": "ubuntu", "version_id": "24.04", "pretty": "Ubuntu 24.04", "name": "Ubuntu"},
    "sshd": {"mode": "effective", "config": {"permitrootlogin": "no", "passwordauthentication": "no"}},
    "accounts": {"uid0": ["root"], "shadow_readable": True, "empty_password": [], "shell_users": ["root"], "nopasswd": []},
    "process_names": ["sshd"], "integrity": {"verify_tool": "dpkg", "verify_done": True, "modified": [], "preload": []},
    "files": {"tmp_executables": [], "world_writable": []}, "health": {"nproc": 2, "load1": 0.1}, "listening": [],
    "firewall": {"active": True, "default_deny": True, "backends": ["nftables"]}, "disks": [], "ssh_keys": [], "persistence": {},
}


class Lab:
    """A server whose facts, outside view and package vulnerabilities a test sets by hand."""

    def __init__(self, monkeypatch, phone):
        self.phone, self.facts, self.external, self.vulns = phone, copy.deepcopy(BASE), {"open_ports": [22]}, []
        connect(monkeypatch, Server())
        settings = engine.all_settings

        async def collect(conn, mode, cursors, **kw):
            return copy.deepcopy(self.facts), {"packages": {"packages": {"openssl": "3.0"}}}

        async def outside(*args):
            return copy.deepcopy(self.external)

        async def lookup(pkgs, eco):
            if isinstance(self.vulns, Exception):
                raise self.vulns
            return copy.deepcopy(self.vulns), 0

        monkeypatch.setattr(engine, "all_settings", lambda db: {**settings(db), "osv_enabled": True, "external_scan_enabled": True})
        monkeypatch.setattr(engine, "run_collect", collect)
        monkeypatch.setattr(engine, "_external", outside)
        monkeypatch.setattr(engine, "lookup", lookup)
        self.id = add_host("lab")
        self.name = host(self.id).name

    def scan(self, minutes=360) -> list:
        """One scan, hours after the last one: the messages it leads to."""
        self.phone.now += minutes * 60
        self.phone.do(engine.scan_host, self.id)
        with session_scope() as db:
            s = db.query(Scan).filter(Scan.host_id == self.id).order_by(Scan.id.desc()).first()
            assert s.status == "done", s.error
        got = [n for _, n in self.phone.got]
        self.phone.got.clear()
        return got

    def finding(self, check_id) -> Finding:
        with session_scope() as db:
            sid = db.query(Scan.id).filter(Scan.host_id == self.id).order_by(Scan.id.desc()).limit(1).scalar()
            return db.query(Finding).filter(Finding.scan_id == sid, Finding.check_id == check_id).first()

    def cert(self, days, label="shop.example.com", **kw):
        self.external["tls"] = [t for t in self.external.get("tls", []) if t["host"] != label] + [
            {"host": label, "port": 443, "days_left": days, "valid": True, "issuer": "Test CA", "not_after": "x", **kw}]


@pytest.fixture()
def lab(monkeypatch, phone):  # noqa: F811
    return Lab(monkeypatch, phone)


def _set(facts, path, value):
    *way, last = path.split(".")
    for k in way:
        facts = facts.setdefault(k, {})
    facts[last] = value


@pytest.mark.parametrize("path,first,second,name", [
    ("process_names", ["xmrig"], ["xmrig", "kinsing"], "kinsing"),
    ("accounts.uid0", ["root", "toor"], ["root", "toor", "admin2"], "admin2"),
    ("integrity.modified", [{"path": "/usr/bin/vim", "content": True}],
     [{"path": "/usr/bin/vim", "content": True}, {"path": "/usr/lib/x/pam_unix.so", "content": True}], "/usr/lib/x/pam_unix.so"),
    ("files.world_writable", ["/etc/a.conf"], ["/etc/a.conf", "/etc/b.conf"], "/etc/b.conf"),
    ("containers", {"runtimes": {"docker": "27"}, "containers": [{"name": "a", "image": "wordpress:6", "state": "running", "drift": {"suspicious": 1, "sample": ["C /usr/lib/x/y"]}}]},
     {"runtimes": {"docker": "27"}, "containers": [{"name": n, "image": "wordpress:6", "state": "running", "drift": {"suspicious": 1, "sample": [f]}}
                                                   for n, f in (("a", "C /usr/lib/x/y"), ("shop", "A /var/www/html/s.php"))]}, "shop: /var/www"),
], ids=["processes", "accounts", "programs", "files", "containers"])
def test_every_new_thing_is_told_once(lab, path, first, second, name):
    assert lab.scan() == []
    _set(lab.facts, path, first)
    (n,) = lab.scan()
    assert n.event == "finding" and n.title == f"1 new security issue(s) on {lab.name}"
    assert lab.scan() == []
    _set(lab.facts, path, second)
    (n,) = lab.scan()
    assert n.event == "finding" and n.title.startswith("1 new security issue(s)") and f"({name})" in n.message
    assert lab.scan() == lab.scan() == []


def test_open_ports_and_files(lab):
    lab.scan()
    lab.external = {"open_ports": [22, 3306], "sensitive_files": [{"url": "http://192.0.2.10/.env", "status": 200, "size": 90}], "sensitive_probed": 9}
    (n,) = lab.scan()
    assert "(3306/tcp MySQL/MariaDB)" in n.message and "(http://192.0.2.10/.env)" in n.message and n.severity == "critical"
    lab.external["sensitive_files"][0]["size"] = 91  # the same file with another size
    assert lab.scan() == []
    lab.external["open_ports"].append(6379)
    lab.external["sensitive_files"].append({"url": "http://192.0.2.10/backup.sql", "status": 200, "size": 1})
    (n,) = lab.scan()
    assert "(6379/tcp Redis)" in n.message and "(http://192.0.2.10/backup.sql)" in n.message and "/.env" not in n.message


def test_a_certificate_that_runs_out(lab):
    lab.cert(40)
    lab.scan()
    lab.cert(13)
    (n,) = lab.scan()
    assert n.severity == "high" and "expires in 13 days" in n.message
    for days in (12, 5, 0):
        lab.cert(days)
        assert lab.scan() == []
    lab.cert(-1)
    (n,) = lab.scan()
    assert n.severity == "critical" and "EXPIRED 1 days ago" in n.message
    lab.cert(-2)
    assert lab.scan() == []


def test_certificates_on_the_server(lab):
    def cert(path, days):
        return {"path": path, "days_left": days, "subject": path}

    lab.facts["certs"] = {"certs": [cert("/a.pem", 13), cert("/b.pem", 80)]}
    lab.scan()
    lab.facts["certs"] = {"certs": [cert("/a.pem", 12), cert("/b.pem", 79)]}
    assert lab.scan() == []
    lab.facts["certs"] = {"certs": [cert("/a.pem", -1), cert("/b.pem", 13)]}
    (n,) = lab.scan()
    assert "(/a.pem expired, /b.pem expires within 14 days)" in n.message


EXPOSED = [{"proto": "tcp", "addr": "0.0.0.0", "port": 2375, "process": "dockerd", "exposed": True}]
LEAK = {"open_ports": [22], "sensitive_files": [{"url": "http://192.0.2.10/.env", "status": 200, "size": 90}], "sensitive_probed": 9}


@pytest.mark.parametrize("clean", [1, 7])
@pytest.mark.parametrize("path,there,gone,check_id", [
    ("external", LEAK, {"open_ports": [22], "sensitive_files": [], "sensitive_probed": 9}, "EXP-008"),
    ("external", {"open_ports": [22, 3306]}, {"open_ports": [22]}, "EXP-001"),
    ("facts.listening", EXPOSED, [], "NET-004"),
    ("facts.accounts.empty_password", ["bob"], [], "ACC-002"),
    ("facts.health.rootfs_ro", True, False, "HLT-012"),
    ("facts.internet_view", [{"ip": "192.0.2.10", "tags": ["compromised"]}], [{"ip": "192.0.2.10", "tags": []}], "EXP-103"),
    ("vulns", [{"package": "openssl", "installed_version": "3.0", "fixed_version": "3.1", "vuln_id": "CVE-2026-1", "severity": "critical"}], [], "VUL-001"),
], ids=lambda x: x if isinstance(x, str) and x[3:4] == "-" else "")
def test_what_is_gone_and_comes_back_is_told_again(lab, path, there, gone, check_id, clean):
    def now(value):
        _set(vars(lab), path, copy.deepcopy(value))
        return [n for n in lab.scan() if n.severity in ("high", "critical")]

    now(gone)
    for _ in range(2):
        told = now(there)
        assert told and lab.finding(check_id).status == "fail"
        assert now(there) == now(there) == []
        for _ in range(clean):
            assert now(gone) == [] and lab.finding(check_id).status == "pass"


def test_what_could_not_be_checked_says_nothing(lab):
    lab.scan()
    lab.cert(-1)
    assert len(lab.scan()) == 1
    tls = lab.external.pop("tls")  # the website does not answer for days
    for _ in range(9):
        assert lab.scan() == []
    lab.external["tls"] = tls
    assert lab.scan() == []
    lab.cert(80)
    lab.scan()
    lab.cert(-1)
    assert len(lab.scan()) == 1
    lab.facts["integrity"]["modified"] = [{"path": "/usr/bin/vim", "content": True}]
    assert len(lab.scan()) == 1
    lab.facts["integrity"]["verify_done"] = False  # the verification was not finished
    assert lab.scan() == []
    lab.facts["integrity"]["verify_done"] = True
    assert lab.scan() == []


def test_what_keeps_coming_and_going_does_not_flood(lab):
    def scan(ports):
        lab.external["open_ports"] = [22, *ports]
        return lab.scan()

    scan([])
    told = [n for i in range(20) for n in scan([3306] if i % 2 else [])]
    assert len(told) == 3 and all("(3306/tcp MySQL/MariaDB)" in n.message for n in told)
    assert ["keeps coming and going" in n.message for n in told] == [False, False, True]
    (n,) = scan([3306, 6379])  # another one is news as before
    assert "(6379/tcp Redis)" in n.message and "keeps" not in n.message
    got = [scan([3306]) for _ in range(12)]  # and then it stays
    assert [len(x) for x in got] == [0] * 2 + [1] + [0] * 9 and "(3306/tcp MySQL/MariaDB)" in got[2][0].message


def test_times():
    from novashield.findings import _times

    assert [_times([c == "x" for c in s]) for s in ("", "x", ".", ".x", ".x.x", ".x.x.x", ".xxx.x.x.x", "x.x.x.x", "xxx.x.x.x", "xxxx.x.x.x", "xxxxx.x.x.x", "xxxx.x.x")] == \
        [1, 0, 1, 2, 3, 0, 0, 0, 0, 4, 0, 4]
    assert _times([True] * 4 + [False] * 40 + [True, False] * 9) == 0  # too long ago to count


@pytest.mark.parametrize("scans,told", [
    ("x.xx.xxxx.x.xxxxxxx", [0, 2, 5, 16]),  # the third message says that the next one comes when it stays
    ("x.x.xxxxxxxxx", [0, 2, 4, 8]),
    ("x.x.x." + "-" * 38 + "xxxxxxx", [0, 2, 4, 48]),  # "-": the check could not be judged
    ("-x-.-x--.-x-.x-----x--x-x---x-x", [1, 5, 10, 28]),
    ("x--x---x----x" + "-" * 60 + "x-x", [0]),
])
def test_what_stays_is_told_whatever_could_not_be_checked(scans, told):
    from novashield import findings

    hid, got = add_host("history"), []
    for i, c in enumerate(scans):
        f = {"check_id": "EXP-004", "title": "Certificate of shop", "severity": "critical", "status": {"x": "fail", ".": "pass", "-": "na"}[c], "items": ["*"]}
        with session_scope() as db:
            s = Scan(host_id=hid, status="done")
            db.add(s)
            db.flush()
            if c == "x" and findings.news(f, findings.known(db, hid, s.id, [f])):
                got.append(i)
            db.add(Finding(scan_id=s.id, host_id=hid, category="exposure", **f))
    assert got == told


@pytest.mark.parametrize("bands", [("WPA", "11i"), ("11i", "WPA"), ("None", "11i"), ("None", "WPA")])
def test_two_bands_with_the_same_name(lab, monkeypatch, bands):
    from novashield.scanner import checks
    from novashield.scanner.checks_integrations import fritzbox

    now, real = {}, checks.run_checks
    monkeypatch.setattr(checks, "run_checks", lambda ctx: real(ctx) + fritzbox(Context("fritzbox", {"fritzbox": {"wlans": [
        {"index": i + 1, "enabled": True, "ssid": "Home", "beacon": b, "wps": "off"} for i, b in enumerate(now["bands"])]}})))
    now["bands"] = ("11i", "11i")
    lab.scan()
    now["bands"] = bands
    (n,) = lab.scan()
    assert "Wi-Fi security (Home) (radio " in n.message
    assert [lab.scan() for _ in range(5)] == [[]] * 5
    now["bands"] = ("None", "None")
    for name in {f"radio {i + 1}" for i, b in enumerate(bands) if b == "11i"}:
        (n,) = lab.scan()
        assert name in n.message
    now["bands"] = ("11i", "11i")
    assert lab.scan() == []


def test_the_next_scan_soon_after_the_last_one(lab, monkeypatch):
    """Whether something is news does not depend on how long ago the last message was."""
    from novashield.scanner import checks
    from novashield.scanner.checks_integrations import portainer

    down, real = [], checks.run_checks
    monkeypatch.setattr(checks, "run_checks", lambda ctx: real(ctx) + portainer(Context("portainer", {"portainer": {
        "version": "2.21", "environments": [{"name": n, "up": n not in down} for n in ("prod", "nas", "lab")]}})))
    lab.scan()
    for names, new in ((["prod"], "prod"), (["nas"], "nas"), ([], ""), (["prod"], "prod"), (["prod", "lab"], "prod, lab")):
        down[:], lab.vulns = names, [_vuln(1)] if names else []
        health = [n for n in lab.scan(20) if n.event == "health"]
        assert [n.message.rsplit(". ")[-1].strip() for n in health] == ([new] if new else [])
        assert lab.scan(20) == []
    lab.vulns = []
    lab.scan(20)
    lab.vulns = [_vuln(1)]
    assert [n.event for n in lab.scan(20)].count("vulnerability") == 1


def test_the_severity_of_password_logins_follows_the_attacks(lab, monkeypatch):
    from novashield import shield

    lab.facts["sshd"]["config"]["passwordauthentication"], lab.facts["intrusion"] = "yes", {"fail2ban": "active"}
    lab.scan()
    for fails in (300, 20, 300, 20):
        monkeypatch.setattr(shield, "host_threat_stats", lambda *a, **k: {"ssh_failures_24h": fails})
        assert lab.scan() == [] and lab.finding("SSH-002").severity == ("critical" if fails > 200 else "high")


def _vuln(n, **kw):
    return {"package": "openssl", "installed_version": "3.0", "fixed_version": "3.1", "vuln_id": f"CVE-2026-{n}", "severity": "critical",
            "aliases": [], "cvss": 9.8, "summary": "", **kw}


def test_vulnerabilities_are_told_when_they_are_new(lab):
    lab.scan()
    lab.vulns = [_vuln(1), _vuln(2), _vuln(9, severity="high"), _vuln(8, fixed_version="")]
    (n,) = [x for x in lab.scan() if x.event == "vulnerability"]
    assert n.title == f"2 new critical CVEs with fixes on {lab.name}" and n.message == "CVE-2026-1, CVE-2026-2"
    assert lab.scan() == lab.scan() == []
    known = lab.vulns
    lab.vulns = RuntimeError("no answer")  # the database could not be asked
    for _ in range(9):
        assert lab.scan() == []
    lab.vulns = known
    assert lab.scan() == []
    lab.vulns = known + [_vuln(3)]
    (n,) = [x for x in lab.scan() if x.event == "vulnerability"]
    assert n.message == "CVE-2026-3"


def test_health_problems_are_told_once(lab):
    lab.scan()
    lab.facts["health"]["rootfs_ro"] = True
    (n,) = lab.scan()
    assert n.event == "health" and n.severity == "critical" and "read-only" in n.message
    assert lab.scan() == lab.scan() == []


def test_a_lower_score_is_part_of_the_message(lab):
    lab.scan()
    lab.facts["process_names"] = ["xmrig"]
    (n,) = lab.scan()
    assert n.event == "finding" and "Security score: " in n.message
    lab.facts["files"]["tmp_executables"] = ["/tmp/x"]
    lab.facts["process_names"] = []
    assert lab.scan() == []


def test_a_scan_of_the_version_before_counts_as_known(lab):
    """After an update the last scans have no names stored: what they found is known, whatever it was."""
    lab.scan()
    lab.facts["process_names"], lab.facts["accounts"]["uid0"] = ["xmrig", "kinsing"], ["root", "toor"]
    lab.cert(13)
    assert len(lab.scan()) == 1
    with session_scope() as db:
        from sqlalchemy import text

        db.execute(text("UPDATE findings SET items = NULL WHERE host_id = :h"), {"h": lab.id})
    assert lab.scan() == []
    lab.facts["process_names"].append("minerd")  # from the next scan on
    (n,) = lab.scan()
    assert "(minerd)" in n.message


def test_names_that_stay_the_same():
    from novashield.scanner.checks import _software

    assert [_software({"name": "x", "image": i}) for i in ("nginx:1.27", "nginx", "ghcr.io/acme/app:v2@sha256:ab", "registry:5000/a/b:1", "sha256:abcdef",
                                                           "0123456789ab")] == ["nginx", "nginx", "ghcr.io/acme/app", "registry:5000/a/b", "x", "x"]

    def ctr(name, *paths, **kw):
        return {"name": name, "image": "wordpress:6", "state": "running", "drift": {"suspicious": len(paths), "sample": list(paths)}, "mounts": [], **kw}

    def drift(*ctrs):
        facts = {"containers": {"runtimes": {"docker": "27"}, "containers": list(ctrs)}}
        return next(r.items for r in containers(Context("linux", facts)) if r.check_id == "CTR-015")

    assert drift(ctr("web_app.1.abcdefghijklmnopqrstuvwxy", "C /usr/lib/x/a.so", "A /usr/lib/y/b.so")) == ["web_app.1.#: /usr/lib"] * 2
    assert drift(ctr("shop", *(["A /usr/bin/x"] * 6))) == ["shop: /usr/bin"] * 6 and drift(ctr("shop", *(["A /usr/bin/x"] * 7))) == ["shop: more than 6 files"]
    assert set(drift(ctr("shop", "A /var/www/html/up/s.php", "C /etc/passwd"))) == {"shop: /var/www", "shop: /etc/passwd"}


def test_a_container_with_many_changed_files(lab):
    """Its report names any six of them, others each time."""
    import random

    from novashield import findings

    files, pick = [f"A /usr/{d}/tool{i}" for d in ("bin", "sbin", "lib", "share", "local/bin") for i in range(11)], random.Random(4)

    def scan(n=55):
        lab.facts["containers"] = {"runtimes": {"docker": "27"}, "containers": [{"name": "media", "image": "example/media:1", "state": "running", "mounts": [], "drift": {
            "suspicious": n, "sample": pick.sample(files, min(n, 6))}}]}
        return lab.scan()

    lab.scan()
    assert len(scan()) == 1
    assert [scan() for _ in range(9)] == [[]] * 9
    with session_scope() as db:
        assert findings.accept(db, "CTR-015", lab.id, None, "installs its packages when it starts", "boss", None)
    try:
        for _ in range(9):
            assert scan() == [] and lab.finding("CTR-015").accepted
    finally:
        with session_scope() as db:
            db.query(RiskAcceptance).delete()


def test_a_check_that_finds_nothing_says_so():
    """Otherwise nobody could tell later whether something was gone or only not looked at."""
    facts = {**copy.deepcopy(BASE), "internet_view": [{"ip": "192.0.2.10"}], "access": {"mode": "gate", "tier": "manage", "state": "current"}}
    facts["health"]["rootfs_ro"] = False
    status = {r.check_id: r.status for r in run_checks(Context("linux", facts, external={"open_ports": [22]}))}
    assert {c: status.get(c) for c in ("NSA-003", "NET-003", "NET-004", "EXP-001", "EXP-011", "EXP-103", "HLT-012", "INT-001", "ACC-001", "ACC-002")} == \
        dict.fromkeys(("NSA-003", "NET-003", "NET-004", "EXP-001", "EXP-011", "EXP-103", "HLT-012", "INT-001", "ACC-001", "ACC-002"), "pass")


def test_every_check_has_names_or_none():
    from novashield import findings

    for r in run_checks(Context("linux", copy.deepcopy(BASE), external={"open_ports": [22, 3306]})):
        assert r.items is None or all(isinstance(i, str) for i in r.items)
        assert findings.items_of(r.items) == (["*"] if r.items is None else sorted(set(r.items)))
    assert len(findings.items_of([f"{i}" * 300 for i in range(9)] * 200)) == 9


@pytest.fixture(autouse=True)
def _clean():
    yield
    with session_scope() as db:
        db.query(Vulnerability).delete()
        db.query(Setting).filter(Setting.key == "ai_usage").delete()


def test_many_small_things_that_lower_the_score_are_named(lab):
    lab.scan()
    lab.facts["sysctl"] = {"net.ipv4.conf.all.rp_filter": "0", "kernel.kptr_restrict": "0"}
    lab.facts["files"]["tmp_executables"] = ["/tmp/x"]
    lab.external = {"open_ports": [22, 8443], "expected_ports": [22]}
    (n,) = lab.scan()
    assert n.event == "score_drop" and "Unexpected open ports" in n.message and "[medium] Executable files in temp directories" in n.message
    lab.external["open_ports"] = [22]
    assert lab.scan() == []
    lab.external["open_ports"] = [22, 8443]
    assert lab.scan() == []
