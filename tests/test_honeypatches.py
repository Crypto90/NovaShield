# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The patch level list of the invented machines: built in, replaceable by an update, never trusted unchecked."""
import copy
import json
import random
import time
from collections import OrderedDict
from datetime import datetime, timezone

import pytest

from novashield import honeypatches, honeysys

SHIPPED = honeypatches.BUILTIN  # the list that comes with NovaShield
DAY = 86400
SSH = {"20.04": "1:8.2p1-4ubuntu0.13", "22.04": "1:8.9p1-3ubuntu0.18", "24.04": "1:9.6p1-3ubuntu13.14"}


def banner(rid, kernel, built, build="110"):
    t = datetime.fromisoformat(built)
    return (f"{kernel}-generic (buildd@lcy02-amd64-014) #{build}-Ubuntu SMP{honeypatches.PREEMPT.get(rid, '')} "
            f"{t:%a %b} {t.day:>2} {t:%H:%M:%S} UTC {t.year}")


def rebuilt(d, rid, n, built):
    """Level n of a release built at another time."""
    x = d["releases"][rid][n]
    x["banner"] = banner(rid, x["kernel"], built)


def level(rid, day="2026-11-01", abi="100", built="2026-10-20T08:00:00+00:00"):
    kernel = honeypatches.EXPECT[rid][0] + abi
    pk = {p: "1.0-1" for p in honeypatches.NEEDED}
    pk.update({"openssh-server": SSH[rid], "openssh-client": SSH[rid], "openssh-sftp-server": SSH[rid],
               f"linux-image-{kernel}-generic": f"{kernel}.110"})
    return {"date": day, "pretty": f"Ubuntu {rid}.1 LTS", "kernel": kernel, "banner": banner(rid, kernel, built),
            "gcc": "11.4.0-1ubuntu1~22.04", "packages": pk}


def document(version=2026120100):
    return {"format": 1, "version": version, "generated": "2026-12-01",
            "releases": {rid: [level(rid, "2026-07-25", "99", "2026-07-10T08:00:00+00:00"), level(rid)] for rid in honeypatches.EXPECT},
            "published": {rid: {"cloud-init": [["2026-01-01T00:00:00+00:00", "25.1-0ubuntu1"]]} for rid in honeypatches.EXPECT}}


@pytest.fixture()
def lists(tmp_path, monkeypatch):
    """A built-in list and an update location of the test's own."""
    builtin, update = tmp_path / "builtin.json", tmp_path / "data" / "honeypot" / "patch_levels.json"
    monkeypatch.setattr(honeypatches, "BUILTIN", builtin)
    monkeypatch.setattr(honeypatches, "update_path", lambda: update)
    honeypatches.reload()
    yield builtin, update
    honeypatches.reload()


def test_a_good_document_is_read_with_its_dates():
    got = honeypatches.check(document())
    assert set(got) == set(honeypatches.EXPECT) and len(got["22.04"]) == 2
    p = got["22.04"][1]
    assert p["date"] == datetime(2026, 11, 1, tzinfo=timezone.utc).timestamp()
    assert p["kernel_built"] == datetime(2026, 10, 20, 8, tzinfo=timezone.utc).timestamp() and p["packages"]["openssh-server"] == SSH["22.04"]
    assert p["uts"] == "#110-Ubuntu SMP Tue Oct 20 08:00:00 UTC 2026" and p["host"] == "buildd@lcy02-amd64-014"
    assert got["24.04"][1]["uts"].startswith("#110-Ubuntu SMP PREEMPT_DYNAMIC ")


@pytest.mark.parametrize("spoil", [
    lambda d: d["releases"]["22.04"][0]["packages"].update({"openssh-server": "1:8.9p1-3ubuntu0.18\r\nX"}),  # would break the SSH banner
    lambda d: d["releases"]["22.04"][0]["packages"].update({"mysql-server-8.0": "8.0.46\x00"}),  # would end the MySQL version early
    lambda d: d["releases"]["22.04"][0]["packages"].update({"nginx": "1.18.0 (Ubuntu)"}),
    lambda d: d["releases"]["22.04"][0]["packages"].update({"Bad Name": "1.0"}),
    lambda d: d["releases"]["22.04"][0]["packages"].pop("vsftpd"),
    lambda d: d["releases"]["22.04"][0]["packages"].update({"openssh-server": "1:9.6p1-3ubuntu13.14"}),  # another release's OpenSSH
    lambda d: d["releases"]["22.04"][0]["packages"].update({"openssh-client": "1:8.9p1-3ubuntu0.10"}),  # client and server apart
    lambda d: d["releases"]["22.04"][0].update({"kernel": "6.8.0-100"}),
    lambda d: d["releases"]["22.04"][0].update({"pretty": "Ubuntu 24.04.1 LTS"}),
    lambda d: d["releases"]["22.04"][0].update({"date": "2026-07-01"}),  # kernel built after the level's day
    lambda d: (d["releases"]["22.04"][0].update({"date": "1970-01-02"}), rebuilt(d, "22.04", 0, "1970-01-01T00:00:00+00:00")),  # before the release
    lambda d: (d["releases"]["22.04"][1].update({"date": "2026-07-25"}), rebuilt(d, "22.04", 1, "2026-07-10T08:00:00+00:00")),  # two levels on one day
    lambda d: d["releases"]["22.04"][0].update({"date": "2026-10-30"}),  # nothing months older than the list
    lambda d: d["releases"]["22.04"][1].update({"date": "2026-12-05"}),  # newer than the list
    lambda d: d["releases"]["22.04"][1].update({"date": "２０２６-11-01"}),  # digits that are not ASCII
    lambda d: d["releases"]["22.04"][1].update({"kernel": "5.15.0-١٠٠"}),
    lambda d: d["releases"]["22.04"][1]["packages"].update({"linux-image-5.15.0-100-generic": "5.15.0-100"}),  # no build number for uname -v
    lambda d: d["releases"]["22.04"][1]["packages"].update({"linux-image-5.15.0-100-generic": "5.15.0-99.110"}),  # another kernel
    lambda d: d["releases"]["22.04"][1].update({"date": "2099-01-01"}),  # from the future
    lambda d: rebuilt(d, "22.04", 1, "2026-11-02T08:00:00+00:00"),  # built after the level's day
    lambda d: d["releases"]["22.04"][1].update({"banner": d["releases"]["22.04"][1]["banner"].replace("Tue", "Wed")}),  # not that day's weekday
    lambda d: d["releases"]["22.04"][1].update({"banner": d["releases"]["22.04"][1]["banner"].replace("#110", "#111")}),  # another build
    lambda d: d["releases"]["22.04"][1].update({"banner": d["releases"]["22.04"][1]["banner"].replace("-100-generic", "-99-generic")}),
    lambda d: d["releases"]["22.04"][1].update({"banner": d["releases"]["22.04"][1]["banner"].replace("SMP", "SMP PREEMPT_DYNAMIC")}),
    lambda d: d["releases"]["24.04"][1].update({"banner": d["releases"]["24.04"][1]["banner"].replace(" PREEMPT_DYNAMIC", "")}),
    lambda d: d["releases"]["22.04"][1].update({"banner": d["releases"]["22.04"][1]["banner"] + "\nX"}),
    lambda d: d["releases"]["22.04"][1].update({"banner": d["releases"]["22.04"][1]["banner"].replace("buildd@", "evil) (buildd@")}),
    lambda d: d["releases"]["22.04"][1].update({"gcc": "11.4.0 (evil)"}),
    lambda d: d["releases"]["22.04"][1].pop("gcc"),
    lambda d: d["releases"]["22.04"][1].update({"banner": d["releases"]["22.04"][1]["banner"].replace("Oct 20", "Oct  20")}),
    lambda d: d["releases"]["22.04"][0].update({"extra": 1}),
    lambda d: d["releases"]["22.04"].reverse(),  # not oldest first
    lambda d: d["releases"].pop("20.04"),
    lambda d: d["releases"].update({"22.04": []}),
    lambda d: d.update({"format": 2}),
    lambda d: d.update({"generated": None}),
    lambda d: d.pop("version"),
    lambda d: d.update({"version": "2026120100"}),
    lambda d: d.update({"version": True}),
    lambda d: d.update({"version": 0}),
    lambda d: d["releases"]["22.04"].__setitem__(0, level("22.04", "2026-07-25", "101", "2026-07-10T08:00:00+00:00")),  # the kernel goes back
    lambda d: d["releases"]["22.04"][0]["packages"].update({p: "1:8.9p1-3ubuntu0.19" for p in ("openssh-server", "openssh-client", "openssh-sftp-server")}),
    lambda d: d["releases"]["22.04"][0].update({"pretty": "Ubuntu 22.04.5 LTS"}),  # the point release goes back
    lambda d: d["releases"]["22.04"][1].update({"built": {"not-in-level": "2026-10-01"}}),
    lambda d: d["releases"]["22.04"][1].update({"built": {"nginx": "2026-12-05T00:00:00+00:00"}}),  # after the level
    lambda d: d["releases"]["22.04"][1].update({"built": {"nginx": "Nov 19 2026"}}),
    lambda d: d["releases"]["22.04"][1].update({"built": ["nginx"]}),
    lambda d: d["releases"]["22.04"][1].update({"vmlinuz": "2026-11-03"}),
    lambda d: d["releases"]["22.04"][1].update({"vmlinuz": 1761955200}),
    lambda d: d["releases"]["22.04"][1].update({"vmlinuz": "2026-10-20T08:00:01+00:00"}),  # after the kernel's build
    lambda d: d["releases"]["22.04"][1].update({"vmlinuz": "2026-10-13T07:59:59+00:00"}),  # more than a week before it
    lambda d: d["releases"]["22.04"][0].update({"date": "2026-08-10"}),  # some machines booted before its first upgrade
    lambda d: d.update({"published": []}),
    lambda d: d.pop("published"),
    lambda d: d["published"]["22.04"].clear(),
    lambda d: (d["releases"]["22.04"][0].update({"date": "2025-11-30"}), rebuilt(d, "22.04", 0, "2025-11-10T08:00:00+00:00")),  # before OLDEST
    lambda d: d.update({"published": {"22.04": {"bash": [["2026-01-01", "1.0"]]}}}),  # not a package a list may carry a history of
    lambda d: d.update({"published": {"22.04": {"cloud-init": [["2026-02-01", "1.0"], ["2026-01-01", "1.1"]]}}}),
    lambda d: d.update({"published": {"22.04": {"cloud-init": [["2026-01-01", "1.0\n"]]}}}),
    lambda d: d.update({"published": {"22.04": {"cloud-init": [["2026-01-01"]]}}}),
    lambda d: d.update({"published": {"22.04": {"cloud-init": [["2027-01-01", "1.0"]]}}}),  # after the list
    lambda d: d.update({"published": {"22.04": {"cloud-init": [["2026-01-01", "1.0"]] * (honeypatches.MAX_PUBLISHED + 1)}}}),
])
def test_a_spoilt_document_is_refused_whole(spoil):
    d = copy.deepcopy(document())
    spoil(d)
    with pytest.raises(ValueError):
        honeypatches.check(d)


def test_build_times_and_the_publishing_history_are_read(lists):
    """When packages of a level were made and the kernel file's time (both optional), when the versions of cloud-init came out."""
    builtin, _ = lists
    d = document()
    d["releases"]["22.04"][1].update({"built": {"nginx": "2026-10-28T10:51:56+00:00"}, "vmlinuz": "2026-10-20T07:12:00+00:00"})
    d["published"]["22.04"] = {"cloud-init": [["2026-01-01T00:00:00+00:00", "25.1-0ubuntu1"], ["2026-06-01T00:00:00+00:00", "25.2-0ubuntu1"]]}
    builtin.write_text(json.dumps(d))
    p = honeypatches.levels()["22.04"][1]
    assert p["built"] == {"nginx": 1793184716} and p["vmlinuz"] == 1792480320
    assert honeypatches.levels()["22.04"][0]["built"] == {} and honeypatches.levels()["22.04"][0]["vmlinuz"] is None
    assert honeypatches.published("22.04", "cloud-init") == ((1767225600, "25.1-0ubuntu1"), (1780272000, "25.2-0ubuntu1"))
    assert honeypatches.published("22.04", "bash") == ()
    assert honeypatches._level("22.04", honeypatches._raw(p), 0) == p  # what a running machine keeps reads back the same


def test_nesting_too_deep_is_refused_not_a_crash(lists):
    builtin, update = lists
    builtin.write_text(json.dumps(document()))
    update.parent.mkdir(parents=True)
    update.write_bytes(b"[" * 200000)
    assert honeypatches.version() == 2026120100  # the broken update is passed over
    with pytest.raises(ValueError):
        honeypatches.install(b"[" * 200000)


def test_install_leaves_no_temporary_file(lists):
    builtin, update = lists
    builtin.write_text(json.dumps(document()))
    honeypatches.install(json.dumps(document(2026120200)).encode())
    assert sorted(p.name for p in update.parent.iterdir()) == ["patch_levels.json"] and honeypatches.version() == 2026120200


def test_releases_the_machines_do_not_know_are_ignored():
    d = document()
    d["releases"]["26.04"] = [{"anything": "goes"}]
    assert set(honeypatches.check(d)) == set(honeypatches.EXPECT)


def test_a_newer_valid_update_replaces_the_builtin_list(lists):
    builtin, update = lists
    builtin.write_text(json.dumps(document(2026120100)))
    assert honeypatches.levels()["22.04"][1]["packages"]["vsftpd"] == "1.0-1"
    newer = document(2026121500)
    newer["releases"]["22.04"][1]["packages"]["vsftpd"] = "3.0.5-0ubuntu1.1"
    honeypatches.install(json.dumps(newer).encode())
    assert update.exists() and not update.with_suffix(".tmp").exists()
    assert honeypatches.levels()["22.04"][1]["packages"]["vsftpd"] == "3.0.5-0ubuntu1.1" and honeypatches.version() == 2026121500
    honeypatches.reload()  # also after a restart
    assert honeypatches.levels()["22.04"][1]["packages"]["vsftpd"] == "3.0.5-0ubuntu1.1"


def test_an_older_or_broken_update_leaves_the_builtin_list(lists):
    builtin, update = lists
    builtin.write_text(json.dumps(document(2026121500)))
    update.parent.mkdir(parents=True)
    older = document(2026120100)
    older["releases"]["22.04"][1]["packages"]["vsftpd"] = "9.9-9"
    update.write_text(json.dumps(older))
    assert honeypatches.levels()["22.04"][1]["packages"]["vsftpd"] == "1.0-1"
    update.write_text("{not json")
    honeypatches.reload()
    assert honeypatches.levels()["22.04"][1]["packages"]["vsftpd"] == "1.0-1"


def test_install_refuses_what_it_cannot_use(lists):
    _, update = lists
    bad = document(2026121500)
    bad["releases"]["24.04"][0]["packages"]["nginx"] = "1.24\n"
    with pytest.raises(ValueError):
        honeypatches.install(json.dumps(bad).encode())
    with pytest.raises(ValueError):
        honeypatches.install(b" " * (honeypatches.MAX_BYTES + 1))
    assert not update.exists()


def test_without_any_list_there_are_no_patch_levels(lists):
    assert honeypatches.levels() == {}


def test_an_old_list_cannot_be_played_back(lists):
    """A validly signed but older list (or the same one again) must not replace the one in use."""
    builtin, update = lists
    builtin.write_text(json.dumps(document(2026120100)))
    honeypatches.install(json.dumps(document(2026121500)).encode())
    for v in (2026121500, 2026121000, 2026120100):
        with pytest.raises(ValueError, match="not higher"):
            honeypatches.install(json.dumps(document(v)).encode())
    assert honeypatches.version() == 2026121500


def test_a_wrong_clock_does_not_refuse_the_builtin_list(monkeypatch):
    """A machine whose clock is years behind still reads the list it shipped with: how new a level may be is
    bounded by the list's own day, not by the clock."""
    import time
    monkeypatch.setattr(time, "time", lambda: 1_577_836_800.0)  # 2020-01-01
    assert set(honeypatches.check(json.loads(honeypatches.BUILTIN.read_text()))) == set(honeypatches.EXPECT)


@pytest.fixture()
def machines(lists, tmp_path, monkeypatch):
    """NovaShield as it runs: the shipped list, its running machines kept in a file of the test's own."""
    builtin, update = lists
    builtin.write_bytes(SHIPPED.read_bytes())
    kept = tmp_path / "data" / "honeypot" / "running.json"
    monkeypatch.setattr(honeypatches, "kept_path", lambda: kept)
    monkeypatch.setattr(honeysys, "_ids", OrderedDict())
    honeypatches.reload()
    return update, kept


def restart():
    """What a restart of NovaShield forgets: the machines built, the lists read."""
    honeysys._ids.clear()
    honeypatches.reload()


def test_a_new_list_changes_a_machine_at_its_next_reboot_only(machines):
    """The running level stays - also across a restart - until the invented reboot; then the new list is used."""
    now = time.time()
    i = honeysys.identity("kept-a", now)
    rid, day, curl = i.version_id, i.patch["date"], i.patch["packages"]["curl"]
    doc = json.loads(SHIPPED.read_bytes())
    doc["version"] += 1
    changed = next(x for x in doc["releases"][rid] if honeypatches._epoch(x["date"], "date") == day)
    changed["packages"]["curl"] = f"{curl}.9"  # the level it runs, published anew
    honeypatches.install(json.dumps(doc).encode())
    restart()
    j = honeysys.identity("kept-a", now)
    assert (j.patch, j.booted, j.upgraded, j.ssh_version) == (i.patch, i.booted, i.upgraded, i.ssh_version)
    k = int((i.booted - i.phase) // i.period) + 1
    later = honeysys.identity("kept-a", i._boot_at(k) + 3600)
    assert later.booted > i.booted and later.patch["date"] >= day
    if later.patch["date"] == day:  # the same level: what it had installed stays installed
        assert later.patch == i.patch and later.upgraded == i.upgraded
    else:
        assert any(later.patch is x for x in honeypatches.levels()[rid]) and later.upgraded > i.booted


@pytest.mark.parametrize("what", ["late", "lost", "clock", "window"])
def test_visit_after_visit_the_past_stays(machines, monkeypatch, what):
    """Whatever list is in use at a visit - weeks late, lost for a while, without its oldest levels - and with the clock set
    back in between: nothing an earlier visit saw is taken back."""
    _, kept = machines
    shipped = honeypatches.levels()
    forward = honeypatches._FORWARD["the kernel"]  # numbers, not text: 94 comes before 101
    seen = 0
    for n in range(24):
        seed, r = f"visits-{n}", random.Random(f"{what}{n}")
        kept.unlink(missing_ok=True)
        restart()
        i = honeysys.Identity(seed)
        rid, before = i.version_id, None
        k = i._period_of(shipped[rid][2]["date"]) + 1
        for t in sorted(b + s for b in (i._boot_at(k + n) for n in range(420 * DAY // i.period)) for s in (3600, 9 * DAY)):
            out = [x for x in shipped[rid] if x["date"] + r.randint(0, 40) * DAY <= t]
            if what == "lost" and before and r.random() < 0.3:
                out = []
            if what == "window" and before:
                out = out[-3:]
            monkeypatch.setattr(honeypatches, "levels", lambda out=tuple(out): {rid: out})
            honeysys._ids.clear()
            honeypatches._kept = None  # NovaShield started again
            if what == "clock" and r.random() < 0.3:
                honeysys.identity(seed, t - 150 * DAY)
            j = honeysys.identity(seed, t)
            if before:
                was, at = before
                assert j.installed == was.installed and j.patch["date"] >= was.patch["date"]
                if j.patch["date"] == was.patch["date"]:
                    assert (j.patch, j.previous, j.upgraded) == (was.patch, was.previous, was.upgraded)
                else:
                    assert j.booted > was.booted and j.upgraded > at and j.previous["date"] >= was.patch["date"]
                    seen += 1
                kernels = [(x["kernel"], x["vmlinuz"], t0) for x, t0 in ((was.patch, was.kernel_upgraded), (was.old_kernel, was.old_kernel_upgraded)) if x]
                if j.kernel_release == was.kernel_release:
                    assert j.kernel_upgraded == was.kernel_upgraded and (j.old_kernel or {}).get("kernel") == (was.old_kernel or {}).get("kernel")
                    assert j.old_kernel_upgraded == was.old_kernel_upgraded
                else:
                    assert j.kernel_upgraded > at and forward(j.patch) > forward(j.old_kernel) >= forward(was.patch)
                    if j.old_kernel["kernel"] == was.patch["kernel"]:
                        assert (j.old_kernel["kernel"], j.old_kernel["vmlinuz"], j.old_kernel_upgraded) == kernels[0]
            if j.patch:
                before = j, t
    assert seen > 40  # upgrades between two visits


@pytest.mark.parametrize("change", [
    lambda m: m.setattr(honeypatches, "NEEDED", honeypatches.NEEDED + ("containerd",)),
    lambda m: m.setattr(honeypatches, "FORMAT", 2),
    lambda m: m.setattr(honeypatches, "IMAGE_AGE", 0),
])
def test_a_new_version_with_other_rules_for_lists_knows_its_machines(machines, monkeypatch, change):
    i = honeysys.identity("kept-f")
    honeypatches.reload()
    change(monkeypatch)
    assert honeypatches.running("kept-f", i.version_id)[:4] == (i.booted, i.patch, i.previous, i.upgraded)


@pytest.mark.parametrize("spoil", [
    lambda d: b"{not json",
    lambda d: json.dumps(d).encode()[:-20],
    lambda d: b"[" * 100_000,
    lambda d: json.dumps({**d, "format": 2}).encode(),
    lambda d: json.dumps({**d, "machines": []}).encode(),
    lambda d: (d["machines"]["kept-b"]["level"]["packages"].update({"openssh-server": "1:8.9p1-3ubuntu0.18\r\nX"}), json.dumps(d).encode())[1],
    lambda d: (d["machines"]["kept-b"]["level"].update({"pretty": "Ubuntu 18.04 LTS"}), json.dumps(d).encode())[1],
    lambda d: (d["machines"]["kept-b"].update({"upgraded": d["machines"]["kept-b"]["boot"] + 60}), json.dumps(d).encode())[1],
    lambda d: (d["machines"]["kept-b"].update({"upgraded": "soon"}), json.dumps(d).encode())[1],
    lambda d: (d["machines"]["kept-b"].update({"level": None}), json.dumps(d).encode())[1],
    lambda d: (d["machines"]["kept-b"].pop("previous"), json.dumps(d).encode())[1],
    lambda d: (d["machines"]["kept-b"].update({"kernel_upgraded": d["machines"]["kept-b"]["boot"]}), json.dumps(d).encode())[1],
    lambda d: (d["machines"]["kept-b"].update({"old_kernel": d["machines"]["kept-b"]["level"]}), json.dumps(d).encode())[1],
])
def test_a_spoilt_file_of_running_machines_is_not_used(machines, spoil):
    """The machine is built from the list again; the file is written anew, usable."""
    _, kept = machines
    now = time.time()
    i = honeysys.identity("kept-b", now)
    kept.write_bytes(spoil(json.loads(kept.read_bytes())))
    doc = json.loads(SHIPPED.read_bytes())  # a list that differs from what is kept, so the two can be told apart
    doc["version"] += 1
    changed = next(x for x in doc["releases"][i.version_id] if honeypatches._epoch(x["date"], "date") == i.patch["date"])
    changed["packages"]["curl"] += ".9"
    honeypatches.install(json.dumps(doc).encode())
    restart()
    j = honeysys.identity("kept-b", now)
    assert j.patch["packages"]["curl"] == i.patch["packages"]["curl"] + ".9"  # from the list, not from the file
    assert (j.pretty, j.ssh_version, j.patch["date"], j.upgraded) == (i.pretty, i.ssh_version, i.patch["date"], i.upgraded)
    assert "\r" not in j.ssh_version and json.loads(kept.read_bytes())["machines"]["kept-b"]["boot"] == j.booted


@pytest.mark.parametrize("other", [
    "deep", None, [], {}, {"release": "18.04"}, {"boot": float("inf")}, {"boot": 10 ** 400}, {"boot": "soon"}, {"upgraded": 0}, {"more": 1}])
def test_only_what_fits_is_written_again(machines, other):
    """Another machine's entry that does not fit is dropped when the file is read, not carried along."""
    _, kept = machines
    honeysys.identity("kept-c")
    doc = json.loads(kept.read_bytes())
    good = doc["machines"]["kept-c"]
    doc["machines"]["other"] = {**good, **other} if isinstance(other, dict) and other else other
    raw = json.dumps(doc)
    kept.write_text(raw.replace('"deep"', "[" * 900 + "]" * 900) if other == "deep" else raw)
    restart()
    honeysys.identity("kept-d")
    assert set(json.loads(kept.read_bytes())["machines"]) == {"kept-c", "kept-d"}


def test_a_file_is_the_owners_alone_unless_others_read_it(machines, tmp_path):
    _, kept = machines
    honeysys.identity("kept-e")
    assert kept.stat().st_mode & 0o777 == 0o600
    honeypatches._write(tmp_path / "list.json", b"{}", 0o644)  # the list the package ships
    assert (tmp_path / "list.json").stat().st_mode & 0o777 == 0o644


def test_only_a_few_machines_are_kept(machines):
    _, kept = machines
    for n in range(honeypatches.KEPT_MAX + 10):
        honeysys.identity(f"kept-{n}")
    doc = json.loads(kept.read_bytes())
    assert len(doc["machines"]) == honeypatches.KEPT_MAX and "kept-0" not in doc["machines"] and f"kept-{honeypatches.KEPT_MAX + 9}" in doc["machines"]
    assert not list(kept.parent.glob("*.tmp"))
