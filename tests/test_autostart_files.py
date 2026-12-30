# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Files that start programs: which ones the collector lists, and which of them a scan calls new."""
import base64
import hashlib
import os
import re
import subprocess
from pathlib import Path

import pytest

from gate_lab import SHELLS, Lab
from novashield import gate
from novashield.remediation import playbooks
from novashield.scanner import checks, parse
from test_collector_limits import _part

SUMS = {"dpkg-query": "md5", "rpm": "sha256", "apk": "sha1", "": "sha256"}


class Machine:
    """A server in a folder: its files, the package database it has, and the collector's part about them."""

    def __init__(self, tmp_path, shell="sh", db="dpkg-query"):
        self.lab, self.root, self.db = Lab(tmp_path, shell), tmp_path / "r", db
        self.lab.tool("systemctl", "exit 0", log=False)
        self.packaged: dict[str, str] = {}
        self.put("/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n")
        for d in ("/usr/lib/systemd/system", "/etc/systemd/system", "/root", "/home/alice", "/var/lib/dpkg/info", "/lib/apk/db"):
            (self.root / d[1:]).mkdir(parents=True, exist_ok=True)

    def put(self, path, text="#!/bin/sh\n", package=False, link=False):
        f = self.root / path[1:]
        f.parent.mkdir(parents=True, exist_ok=True)
        f.unlink(missing_ok=True)
        if link:
            f.symlink_to(text)
        else:
            f.write_text(text)
        if package:
            self.packaged[path] = text
        return f

    def _database(self):
        kinds = [(p, hashlib.new(SUMS[self.db], t.encode())) for p, t in self.packaged.items()]
        if self.db == "dpkg-query":
            conf = "".join(f" {p} {h.hexdigest()}\n" for p, h in kinds if p.startswith("/etc/"))
            self.put("/var/lib/dpkg/status", f"Package: some\nStatus: install ok installed\nConffiles:\n{conf}Description: /usr/bin things\n more\n")
            self.put("/var/lib/dpkg/info/some.md5sums", "".join(f"{h.hexdigest()}  {p[1:]}\n" for p, h in kinds if not p.startswith("/etc/")))
        elif self.db == "rpm":  # -qf: who owns these files, -q: what the packages brought
            self.put("/rpm.files", "".join(f"{h.hexdigest()} {p}\n" for p, h in kinds))
            self.lab.tool("rpm", f'case "$1" in -qf) echo some; echo "file x is not owned by any package" ;; *) cat {self.root}/rpm.files ;; esac', log=False)
        elif self.db == "apk":
            self.put("/lib/apk/db/installed", "".join(f"C:Q1x\nP:some\nF:{os.path.dirname(p)[1:]}\nR:{os.path.basename(p)}\nZ:Q1{base64.b64encode(h.digest()).decode()}\n" for p, h in kinds))

    def scan(self):
        self._database()
        text = _part("persistence")(gate.files()["collect.sh"])
        text = re.sub(r"export PATH=\S+", f"export PATH={self.lab.path}", text)
        for tool in ("dpkg-query", "rpm", "apk"):
            text = text.replace(f"has {tool}", "true" if tool == self.db else "false")
        text = text.replace("find /usr /bin /sbin /opt ", f"find {self.root}/bin ").replace("/run/systemd/system", "/none")
        text = re.sub(r"(?<![\w.$/}\\^-])/(?=(?:etc|usr|var|lib|proc)\b)", f"{self.root}/", text.replace("/^\\/etc\\/", "/\\/etc\\/").replace("/^\\/var\\/", "/\\/var\\/"))
        text = text.replace("function name(p) {", f'function name(p) {{ sub(/^[ *]*{re.escape(str(self.root)).replace("/", chr(92) + "/")}/, "", p);')
        (self.root / "etc/passwd").write_text((self.root / "etc/passwd").read_text().replace("::/", f"::{self.root}/").replace(f"{self.root}{self.root}", str(self.root)))
        (self.root / "part.sh").write_text(text)
        r = subprocess.run([*self.lab.shell, str(self.root / "part.sh")], env={"PATH": self.lab.path, "NS_MODE": "scan"}, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and r.stderr == "", r.stderr
        facts, _ = parse.parse_all(r.stdout.replace(str(self.root), ""))
        self.sections = parse.split_sections(r.stdout)
        return facts

    def listed(self):
        return {x.rpartition("|")[0] for x in self.scan()["persistence"]["starts"]}


def _changes(now, before):
    ctx = checks.Context(kind="linux", facts=now, previous=before)
    return next(r for r in checks.drift(ctx) if r.check_id == "CHG-004")


@pytest.fixture(params=SHELLS)
def server(request, tmp_path):
    m = Machine(tmp_path, request.param)
    m.put("/etc/crontab", "# m h\n", package=True)
    m.put("/etc/cron.daily/logrotate", package=True)
    m.put("/usr/lib/systemd/system/ssh.service", "[Service]\nExecStart=/usr/sbin/sshd\n", package=True)
    m.put("/etc/pam.d/su", "auth required pam_unix.so\n", package=True)
    m.put("/home/alice/.bashrc", "# ~/.bashrc\n")
    m.put("/etc/skel/.bashrc", "# ~/.bashrc\n", package=True)
    return m


PLACES = {
    "a changed service": {"/usr/lib/systemd/system/ssh.service": "[Service]\nExecStart=/opt/x\n"},
    "a drop-in of a service": {"/etc/systemd/system/ssh.service.d/x.conf": "[Service]\nExecStartPre=/opt/x\n"},
    "a service of an account": {"/home/alice/.config/systemd/user/x.service": "[Service]\n", "/var/lib/systemd/linger/alice": ""},
    "a generator": {"/etc/systemd/system-generators/x": "x\n"},
    "a unit with an escaped name": {"/etc/systemd/system/srv-my\\x2ddata.mount": "[Mount]\n"},
    "cron.hourly": {"/etc/cron.hourly/x": "x\n"},
    "cron.daily": {"/etc/cron.daily/logrotate": "x\n", "/etc/anacrontab": "1 5 x /opt/x\n"},
    "a crontab": {"/var/spool/cron/crontabs/alice": "* * * * * /opt/x\n", "/var/spool/cron/root": "* * * * * /opt/x\n"},
    "login scripts": {"/etc/profile.d/x.sh": "x\n", "/root/.bash_profile": "x\n", "/home/alice/.bashrc": "x\n", "/home/alice/.bash_aliases": "x\n", "/home/alice/.zshenv": "x\n"},
    "scripts of sshd": {"/home/alice/.ssh/rc": "x\n", "/etc/ssh/sshrc": "x\n"},
    "a udev rule": {"/etc/udev/rules.d/99-x.rules": 'RUN+="/opt/x"\n', "/usr/lib/udev/rules.d/99-y.rules": 'RUN+="/opt/x"\n'},
    "a hook of apt": {"/etc/apt/apt.conf.d/99x": 'DPkg::Post-Invoke {"/opt/x";};\n'},
    "PAM": {"/etc/pam.d/su": "session optional pam_exec.so /opt/x\n", "/etc/pam.d/common-session": "x\n"},
    "kernel modules": {"/etc/modules-load.d/x.conf": "x\n", "/etc/modprobe.d/x.conf": "install x /opt/x\n", "/usr/lib/modprobe.d/x.conf": "install x /opt/x\n"},
    "library paths": {"/etc/ld.so.conf.d/x.conf": "/opt/lib\n"},
    "an init script": {"/etc/init.d/x": "x\n"},
    "update-motd.d": {"/etc/update-motd.d/99-x": "x\n"},
}


@pytest.mark.parametrize("files", PLACES.values(), ids=PLACES)
def test_what_starts_programs_is_noticed(server, files):
    before = server.scan()
    assert before["persistence"]["starts"] == [] and _changes(before, before).status == "pass"
    for path, text in files.items():
        server.put(path, text)
    now = server.scan()
    r = _changes(now, before)
    assert r.status == "warn" and set(r.items) == set(files) and all(p in r.evidence for p in files)
    assert _changes(server.scan(), now).status == "pass"
    for path, text in files.items():
        server.put(path, text + "# y\n")
    assert set(_changes(server.scan(), now).items) == {p for p in files if "/linger/" not in p}


def test_packages_change_nothing(server):
    """A package with a cron job, a service and settings is installed, then updated. What the update leaves next to a changed file is
    no news either, and a file somebody has changed keeps being the one that is known."""
    server.put("/etc/cron.daily/logrotate", "# mine\n")
    before = server.scan()
    assert before["persistence"]["starts"] == ["/etc/cron.daily/logrotate|" + hashlib.md5(b"# mine\n").hexdigest()]
    server.put("/etc/cron.d/php", "09 * * * * root true\n", package=True)
    server.put("/usr/lib/systemd/system/php.service", "[Service]\n", package=True)
    server.put("/etc/systemd/system/multi-user.target.wants/php.service", "../../../../usr/lib/systemd/system/php.service", link=True)
    server.put("/etc/init.d/php", "#!/bin/sh\n# php\n", package=True)
    server.put("/etc/rc3.d/S01php", "../init.d/php", link=True)
    installed = server.scan()
    assert _changes(installed, before).status == "pass"
    server.packaged["/etc/cron.daily/logrotate"] = "# version 2\n"
    server.put("/etc/cron.daily/logrotate.dpkg-dist", "# version 2\n")
    server.put("/usr/lib/systemd/system/php.service", "[Service]\nNice=5\n", package=True)
    server.put("/etc/apt/apt.conf.d/01autoremove", 'APT::NeverAutoRemove { "^linux-image-6.8.0-45$"; };\n')
    updated = server.scan()
    assert _changes(updated, installed).status == "pass" and updated["persistence"]["starts"] == before["persistence"]["starts"]


def test_only_the_leftovers_of_an_update_are_left_out(server):
    """A login script may have any name that ends in .sh."""
    server.put("/etc/profile.d/x.sh.dpkg-old", "x\n")
    server.put("/etc/profile.d/x.sh.rpmsave", "x\n")
    server.put("/etc/profile.d/x.dpkg-.sh", "x\n")
    server.put("/etc/profile.d/y.dpkg-old.sh", "x\n")
    assert server.listed() == {"/etc/profile.d/x.dpkg-.sh", "/etc/profile.d/y.dpkg-old.sh"}


def test_a_scan_while_packages_are_installed(server):
    """Files and database do not fit together then: nothing is called new, and the next scan compares with what was known before."""
    before = server.scan()
    server.put("/usr/lib/systemd/system/ssh.service", "[Service]\nNice=1\n")  # already the new one
    server.put("/var/lib/dpkg/updates/0001", "Package: openssh-server\n")
    during = server.scan()
    assert during["incomplete"] == {"persistence": ["starts"]} and "packages were being installed" in during["meta"]["_warning"]
    parse.complete_from(during, before)
    assert _changes(during, before).status == "pass"
    (server.root / "var/lib/dpkg/updates/0001").unlink()
    server.packaged["/usr/lib/systemd/system/ssh.service"] = "[Service]\nNice=1\n"
    server.put("/etc/cron.daily/x", "x\n")
    assert _changes(server.scan(), during).items == ["/etc/cron.daily/x"]


def test_packages_that_know_a_path_without_usr(server):
    """Debian 12 and Ubuntu 22.04: the package says /lib/systemd/system, the file is in /usr/lib."""
    text = "[Service]\nExecStart=/usr/sbin/cron\n"
    server.put("/usr/lib/systemd/system/cron.service", text)
    server.packaged["/lib/systemd/system/cron.service"] = text
    assert server.listed() == set()


def test_a_link_counts_as_what_it_leads_to(server):
    server.put("/opt/x.sh", "x\n")
    server.put("/opt/x.service", "[Service]\n")
    before = server.scan()
    server.put("/etc/cron.daily/x", str(server.root / "opt/x.sh"), link=True)
    server.put("/etc/systemd/system/x.service", str(server.root / "opt/x.service"), link=True)
    server.put("/etc/systemd/system/sshd.service", str(server.root / "usr/lib/systemd/system/ssh.service"), link=True)  # another name of a known one
    now = server.scan()
    assert _changes(now, before).items == ["/etc/cron.daily/x", "/etc/systemd/system/x.service"]
    server.put("/opt/x.sh", "y\n")
    assert _changes(server.scan(), now).items == ["/etc/cron.daily/x"]


def test_homes_belong_to_their_accounts(server):
    """A pipe, a link to an endless file or a huge file in a home neither stops the scan nor is it read - but it is in the list."""
    before = server.scan()
    os.mkfifo(server.root / "home/alice/.profile")
    server.put("/home/alice/.bash_login", "/dev/zero", link=True)
    with server.put("/home/alice/.zshrc", "").open("r+b") as f:
        f.truncate(3 << 30)
    server.put("/home/alice/.bashrc", "x\n")
    now = server.scan()
    assert [x.partition("|")[2] for x in now["persistence"]["starts"]] == ["unread", hashlib.md5(b"x\n").hexdigest(), "unread", "unread"]
    assert _changes(now, before).items == [f"/home/alice/.{f}" for f in ("bash_login", "bashrc", "profile", "zshrc")] and not [l for l in server.sections["notes"] if l]


def test_a_new_revision_of_a_snap_is_no_news(server):
    """Nor are the times of its timers: snapd draws them anew at every start, also for the same revision."""
    def snap(rev, extra="", times=("04:30", "21:24")):
        for f in (server.root / "etc/systemd/system").glob("snap*"):
            f.unlink()
        server.put(f"/etc/systemd/system/snap-lxd-{rev}.mount", f"[Unit]\nDescription=Mount unit for lxd, revision {rev}\n[Mount]\nWhat=/var/lib/snapd/snaps/lxd_{rev}.snap\nWhere=/snap/lxd/{rev}\n")
        server.put("/etc/systemd/system/snap.lxd.daemon.service", f"[Unit]\nRequires=snap-lxd-{rev}.mount\n[Service]\nExecStart=/usr/bin/snap run lxd.daemon\nWorkingDirectory=/var/snap/lxd/{rev}\n{extra}")
        server.put("/etc/systemd/system/snap.lxd.renew.timer", f"[Unit]\nRequires=snap-lxd-{rev}.mount\n[Timer]\nUnit=snap.lxd.renew.service\n" + "".join(f"OnCalendar=*-*-* {t}\n" for t in times))
        facts = server.scan()
        facts["persistence"]["enabled_units"] = [f"snap-lxd-{rev}.mount", "snap.lxd.daemon.service"]
        return facts

    before = snap(24322)
    assert {x.rpartition("|")[0] for x in before["persistence"]["starts"]} == {f"/etc/systemd/system/snap{f}" for f in ("-lxd.mount", ".lxd.daemon.service", ".lxd.renew.timer")}
    assert _changes(snap(24322, times=("01:34", "12:16")), before).status == "pass"
    assert _changes(snap(24918), before).status == _changes(snap("x1"), before).status == "pass"
    assert _changes(snap(24918, "ExecStartPre=/opt/x\n"), before).items == ["/etc/systemd/system/snap.lxd.daemon.service"]


def test_a_job_of_at_is_known_by_what_it_does(server):
    """Its file has a number for a name: a job that enters itself again every day is no news."""
    old = server.put("/var/spool/cron/atjobs/a0000101c0ffee", "#!/bin/sh\n/opt/x\n")
    before = server.scan()
    old.unlink()
    server.put("/var/spool/cron/atjobs/a0000201c0ffff", "#!/bin/sh\n/opt/x\n")
    server.put("/var/spool/cron/atjobs/.SEQ", "00002\n")
    assert _changes(server.scan(), before).status == "pass"
    server.put("/var/spool/cron/atjobs/a0000301c10000", "#!/bin/sh\n/opt/y\n")
    assert _changes(server.scan(), before).items == ["/var/spool/cron/atjobs/*"]


@pytest.mark.parametrize("db", ["rpm", "apk", ""], ids=["rpm", "apk", "no-packages"])
def test_other_package_databases(tmp_path, db):
    m = Machine(tmp_path, SHELLS[0], db)
    m.put("/etc/init.d/crond", "#!/sbin/openrc-run\n", package=True)
    m.put("/etc/periodic/daily/logrotate", package=True)
    m.put("/etc/local.d/own.start", "own\n")
    m.put("/usr/lib/systemd/system/x.service", "[Service]\n")
    known = set() if db else {"/etc/init.d/crond", "/etc/periodic/daily/logrotate"}
    # without a list of what packages brought their own folders would be nothing but noise
    assert m.listed() == {"/etc/local.d/own.start"} | known | ({"/usr/lib/systemd/system/x.service"} if db == "rpm" else set())
    before = m.scan()
    m.put("/etc/periodic/daily/logrotate", "x\n")
    assert _changes(m.scan(), before).items == ["/etc/periodic/daily/logrotate"]


def test_the_first_scan_with_the_list_takes_it_as_known(server):
    """After an update of the gate nothing is new that was there before. A cron job that is new since then is still found."""
    for i in range(45):
        server.put(f"/etc/cron.daily/backup{i:02}", "x\n")
    now = server.scan()
    before = {**now, "persistence": {k: v for k, v in now["persistence"].items() if k != "starts"}}
    r = _changes(now, before)
    assert r.status == "pass" and "From now on" in r.detail and "(45 here)" in r.detail and r.evidence.startswith("/etc/cron.daily/backup00; ") and r.evidence.endswith("; /etc/cron.daily/backup44")
    server.put("/etc/cron.d/x", "* * * * * root /opt/x\n")
    assert _changes(server.scan(), before).items == ["/etc/cron.d/x"]
    old_gate = _changes(before, before)
    assert old_gate.status == "pass" and "With a newer gate" in old_gate.detail


def test_a_list_that_took_too_long_is_completed_from_the_last_scan(server):
    server.put("/etc/cron.daily/backup", "x\n")
    before = server.scan()
    during = server.scan()
    during["persistence"]["starts"], during["incomplete"] = [], parse.parse_incomplete(["persistence=starts"])
    parse.complete_from(during, before)
    assert during["incomplete"] == {} and _changes(server.scan(), during).status == "pass"
    first = {**server.scan(), "incomplete": {"persistence": ["starts"]}}
    parse.complete_from(first, None)
    server.put("/etc/cron.daily/more", "x\n")
    assert _changes(server.scan(), first).status == "pass"


def test_a_first_list_that_is_not_complete_is_no_list(server):
    """The scan before came from a collector that does not know this list, and the first one that does could not read it: the next one takes it as known."""
    server.put("/etc/cron.daily/backup", "x\n")
    before, during = server.scan(), server.scan()
    del before["persistence"]["starts"]
    during["persistence"]["starts"], during["incomplete"] = [], parse.parse_incomplete(["persistence=starts", "persistence=suid"])
    parse.complete_from(during, before)
    assert during["incomplete"] == {"persistence": ["starts"]} and "No scan so far could read all files" in _changes(during, before).detail
    now = server.scan()
    r = _changes(now, during)
    assert r.status == "pass" and "(1 here)" in r.detail and r.evidence == "/etc/cron.daily/backup"
    server.put("/etc/cron.daily/more", "x\n")
    assert _changes(server.scan(), now).items == ["/etc/cron.daily/more"]


def test_what_novashield_starts_itself_is_no_news():
    """Known by its content: the same name with something else in it is reported."""
    waf = re.search(r"/etc/systemd/system/novashield-waf-log\.service <<'NSEOF'\n(.*?)NSEOF\n", Path(playbooks.__file__).read_text(), re.S)[1]
    shield = re.search(r"/etc/systemd/system/novashield-shield\.service <<UNIT\n(.*?)UNIT\n", gate.files()["gate"], re.S)[1].replace("$ETC", "/etc/novashield").replace("$(command -v nft)", "/usr/sbin/nft")
    before = {"sshd": {}, "persistence": {"starts": [], "enabled_units": []}}

    def found(text, name, kind):
        path = f"/etc/systemd/system/{name}"
        return _changes({"persistence": {"starts": [f"{path}|{hashlib.new(kind, text.encode()).hexdigest()}"], "enabled_units": [name]}}, before).items
    for text, name in ((waf, "novashield-waf-log.service"), (shield, "novashield-shield.service")):
        for kind in ("md5", "sha256"):
            assert found(text, name, kind) == []
            assert found(text + "ExecStartPre=/opt/x\n", name, kind) == [f"/etc/systemd/system/{name}", name]
    assert "echo nf_conntrack > $M" in playbooks.build_sysctl({}, {}) and "M=/etc/modules-load.d/90-novashield.conf;" in playbooks.build_sysctl({}, {})
    for kind in ("md5", "sha1", "sha256"):
        for text, news in (("nf_conntrack\n", []), ("nf_conntrack\nevil\n", ["/etc/modules-load.d/90-novashield.conf"])):
            now = {"persistence": {"starts": [f"/etc/modules-load.d/90-novashield.conf|{hashlib.new(kind, text.encode()).hexdigest()}"], "enabled_units": []}}
            assert _changes(now, before).items == news
