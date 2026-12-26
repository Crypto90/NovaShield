# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A release upgrade goes to the next stable release, with all of Debian's own package sources or not at all."""
import pytest

from gate_lab import SHELLS
from novashield import releases
from novashield.remediation import playbooks as pbs
from playbook_lab import Lab

# reads the sources and answers like the real one: only what an archive offers is in the lists afterwards
APT = r'''import glob, json, os, re, sys
a = sys.argv[1:]; o = dict(x.split("=", 1) for x in a if x.startswith("Dir::")); a = [x for x in a if x != "-o" and not x.startswith("Dir::")]
SL, SP = o.get("Dir::Etc::sourcelist", ROOT + "/etc/apt/sources.list"), o.get("Dir::Etc::sourceparts", ROOT + "/etc/apt/sources.list.d")
STATE = o.get("Dir::State::lists", ROOT + "/run") + "/lists.json"
A = json.load(open(ROOT + "/archives.json"))
def sources():
    for f in [SL, *glob.glob(SP + "/*.list")]:
        for l in open(f).read().splitlines() if os.path.exists(f) else []:
            m = re.match(r"deb(?:-src)?\s+(?:\[[^]]*\]\s*)?(\S+)\s+(\S+)", l)
            if m: yield m.groups()
    for f in glob.glob(SP + "/*.sources"):
        for s in open(f).read().split("\n\n"):
            d = {k.lower(): v.split() for k, v in re.findall(r"^([\w-]+):((?:.*\n?)(?:[ \t].*\n?)*)", s, re.M)}
            if d.get("enabled") != ["no"]: yield from ((u, x) for u in d.get("uris", []) for x in d.get("suites", []))
if "update" in a:
    got = [[A[u.rstrip("/")][s][0], u.replace(":///", ":/").rstrip("/") + "/", s, *A[u.rstrip("/")][s][1:]] for u, s in sources() if s in A.get(u.rstrip("/"), {})]
    json.dump(got, open(STATE, "w"))
elif "indextargets" in a:
    print("\n".join("|".join(x) for x in json.load(open(STATE))) if os.path.exists(STATE) else "")
elif "full-upgrade" in a:
    print("full-upgrade")
    if not os.path.exists(ROOT + "/stays"): open(ROOT + "/etc/os-release", "w").write('VERSION_ID="13"\n')
'''


def suites(names, origin="Debian", **extra):
    kind = {"bookworm": "oldstable", "trixie": "stable", "forky": "testing"}
    return {n: (origin + (" Backports" if n.endswith("backports") else ""), n, kind[n.partition("-")[0]] + n[len(n.partition("-")[0]):]) for n in names.split()}


ARCHIVES = {"http://deb.example.test/debian": suites("bookworm bookworm-updates bookworm-backports trixie trixie-updates trixie-backports forky"),
            "mirror+file:///etc/apt/mirrors/debian.list": suites("bookworm bookworm-updates trixie trixie-updates"),
            "http://security.example.test/debian-security": suites("bookworm-security trixie-security"),
            "http://old.example.test/debian": suites("bookworm bookworm-updates"),
            "http://apps.example.test/linux/debian": {"bookworm": ("Docker", "bookworm", "bookworm")}}
INFO = {"os": {"id": "debian", "version_id": "12"}}


def server(tmp_path, sources="", shell="sh", **parts):
    import json

    lab = Lab(tmp_path, shell)
    lab.file("archives.json", json.dumps(ARCHIVES))
    lab.file("etc/os-release", 'VERSION_ID="12"\n')
    (tmp_path / "etc/apt/sources.list.d").mkdir(parents=True)
    if sources:
        lab.file("etc/apt/sources.list", sources)
    for name, text in parts.items():
        lab.file("etc/apt/sources.list.d/" + name.replace("__", "."), text)
    lab.tool("apt-get", APT)
    lab.tool("dpkg")
    lab.tool("apt-mark")
    lab.tool("df", 'echo x; echo "x x x 90000"')
    lab.tool("setsid", 'shift; exec "$@"')  # (the upgrade itself runs right away)
    lab.tool("reboot", f"echo reboot >> {tmp_path}/reboots")
    return lab


def upgrade(lab, **params):
    return lab.run("release_upgrade", INFO, {"confirm": "UPGRADE", "reboot": True, **params})


CLOUD = """# the image's own file
Types: deb deb-src
URIs: mirror+file:///etc/apt/mirrors/debian.list
Suites: bookworm bookworm-updates
Components: main

Types: deb
URIs: http://security.example.test/debian-security
Suites: bookworm-security
Components: main

Enabled: no
Types: deb
URIs: http://gone.example.test/debian
Suites: bookworm
Components: main
"""


@pytest.mark.parametrize("shell", SHELLS)
def test_every_source_of_debian_moves_whatever_mirror_it_names(tmp_path, shell):
    other = "# bookworm\ndeb [arch=amd64 signed-by=/etc/apt/keyrings/x.asc] http://apps.example.test/linux/debian bookworm stable\n"
    lab = server(tmp_path, shell=shell, debian__sources=CLOUD, docker__list=other,
                 own__list="deb http://deb.example.test/debian  bookworm-backports main\n#deb http://deb.example.test/debian bookworm main\n")
    r = upgrade(lab)
    assert r.returncode == 0 and "on release 13 now" in r.stdout and lab.file("reboots") == "reboot\n", r.stdout
    new = lab.file("etc/apt/sources.list.d/debian.sources")
    assert new == CLOUD.replace("Suites: bookworm bookworm-updates", "Suites: trixie trixie-updates").replace("bookworm-security", "trixie-security")
    assert lab.file("etc/apt/sources.list.d/docker.list") == other and "stay as they are" in r.stdout and "apps.example.test" in r.stdout
    assert lab.file("etc/apt/sources.list.d/own.list") == "deb http://deb.example.test/debian trixie-backports main\n#deb http://deb.example.test/debian bookworm main\n"
    assert not any((tmp_path / "tmp").iterdir())


@pytest.mark.parametrize("sources,text", [
    ("deb http://old.example.test/debian bookworm main\ndeb http://security.example.test/debian-security bookworm-security main\n", "http://old.example.test/debian/|trixie"),
    ("deb http://deb.example.test/debian bookworm main\ndeb http://gone.example.test/debian bookworm-security main\n", "http://gone.example.test/debian"),
    ("deb http://apps.example.test/linux/debian bookworm stable\n", "no package source of Debian was found"),
    ("deb http://security.example.test/debian-security bookworm-security main\n", "trixie-security"),  # without the main archive
])
def test_nothing_changes_when_one_of_them_cannot(tmp_path, sources, text):
    lab = server(tmp_path, sources)
    r = upgrade(lab)
    assert r.returncode == 1 and text in r.stdout and "othing was changed" in r.stdout and "full-upgrade" not in r.stdout, r.stdout
    assert lab.file("etc/apt/sources.list") == sources and not lab.file("reboots")


def test_success_means_the_new_release_is_there(tmp_path):
    lab = server(tmp_path, "deb http://deb.example.test/debian bookworm main\n")
    lab.file("stays", "")
    r = upgrade(lab)
    assert r.returncode == 1 and "the release upgrade FAILED" in r.stdout and not lab.file("reboots"), r.stdout


def test_only_to_a_stable_release(monkeypatch):
    def build(version):
        return pbs.render(pbs.get("release_upgrade"), {"os": {"id": "debian", "version_id": version}}, {"confirm": "UPGRADE"}, "t1")
    monkeypatch.setattr(releases, "_cache", {})
    with pytest.raises(pbs.PlaybookError, match="newest stable release"):
        build("13")
    assert "CUR=bullseye; NEXT=bookworm" in build("11")
    monkeypatch.setattr(releases, "_cache", {"debian": {"fetched": 0, "cycles": [{"cycle": "14", "releaseDate": "2020-01-01"}]}})
    assert "CUR=trixie; NEXT=forky" in build("13")  # once it is released


def test_a_next_release_that_is_not_stable_yet(tmp_path, monkeypatch):
    monkeypatch.setattr(releases, "newer_release", lambda *a, **k: "14")
    lab = server(tmp_path, "deb http://deb.example.test/debian trixie main\n")
    r = lab.run("release_upgrade", {"os": {"id": "debian", "version_id": "13"}}, {"confirm": "UPGRADE"})
    assert r.returncode == 1 and "stable release forky - nothing was changed" in r.stdout and "trixie main" in lab.file("etc/apt/sources.list"), r.stdout
