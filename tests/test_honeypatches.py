# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The patch level list of the invented machines: built in, replaceable by an update, never trusted unchecked."""
import copy
import json
from datetime import datetime, timezone

import pytest

from novashield import honeypatches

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
            "releases": {rid: [level(rid, "2026-07-25", "99", "2026-07-10T08:00:00+00:00"), level(rid)] for rid in honeypatches.EXPECT}}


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
])
def test_a_spoilt_document_is_refused_whole(spoil):
    d = copy.deepcopy(document())
    spoil(d)
    with pytest.raises(ValueError):
        honeypatches.check(d)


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
