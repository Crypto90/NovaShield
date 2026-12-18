# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Automatic updates: deploy/novashield-autoupdate.sh (run against a fake docker) and NovaShield's report of it."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from novashield import autoupdate
from novashield.db import session_scope
from novashield.models import AuditLog

SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "novashield-autoupdate.sh"
OLD, NEW = "sha256:" + "a" * 64, "sha256:" + "b" * 64
OLD_REV, NEW_REV = "1111111" + "0" * 33, "2222222" + "0" * 33

# A docker stand-in: images are ids, tags point at ids, "compose up" runs what novashield:latest points at, and a
# container is healthy unless its image is listed in $FAKE/broken. Every call is logged to $FAKE/calls.
FAKE_DOCKER = r'''#!PYTHON
import json, os, sys
fake = os.environ["FAKE"]
st_path = os.path.join(fake, "state.json")
st = json.load(open(st_path))
a = sys.argv[1:]
open(os.path.join(fake, "calls"), "a").write(" ".join(a) + "\n")
def resolve(ref):
    return ref if ref.startswith("sha256:") else st["tags"].get(ref)
def save():
    json.dump(st, open(st_path, "w"))
if a[0] == "pull":
    st["tags"][a[-1]] = st["published"]; save()
elif a[:2] == ["image", "inspect"]:
    i = resolve(a[-1])
    if i is None: sys.exit(1)
    print(i if "{{.Id}}" in a[3] else st["revs"].get(i, ""))
elif a[:2] == ["image", "tag"]:
    st["tags"][a[3]] = resolve(a[2]); save()
elif a[0] == "inspect":
    if "{{.Image}}" in a[2]: print(st["running"])
    else: print(("unhealthy" if st["running"] in st["broken"] else "healthy") + " 0")
elif a[0] in ("stop", "start"):
    pass
elif a[0] == "logs":
    print("Traceback: boom")
elif a[0] == "compose":
    st["running"] = st["tags"]["novashield:latest"]; st["ups"] += 1; save()
elif a[0] == "run":
    args = " ".join(a)
    if "czf" in a:
        host = [x.split(":")[0] for x in a if x.endswith(":/backup")][0]
        name = a[a.index("czf") + 1].replace("/backup/", "")
        import gzip; gzip.open(os.path.join(host, name), "wb").write(b"data")
    elif "autoupdate-status.json" in args:
        open(os.path.join(fake, "status.json"), "w").write(sys.stdin.read())
'''


@pytest.fixture()
def env(tmp_path):
    if not shutil.which("sh"):
        pytest.skip("no sh")
    fake = tmp_path / "fake"
    (fake / "bin").mkdir(parents=True)
    docker = fake / "bin" / "docker"
    docker.write_text(FAKE_DOCKER.replace("PYTHON", sys.executable))
    docker.chmod(0o755)
    (tmp_path / "backups").mkdir()
    (tmp_path / "compose").mkdir()

    def state(**kw):
        st = {"published": NEW, "running": OLD, "tags": {"novashield:latest": OLD}, "revs": {OLD: OLD_REV, NEW: NEW_REV},
              "broken": [], "ups": 0}
        st.update(kw)
        (fake / "state.json").write_text(json.dumps(st))

    def run(*args):
        e = {**os.environ, "FAKE": str(fake), "PATH": f"{fake / 'bin'}:{os.environ['PATH']}", "HOME": str(tmp_path),
             "NOVASHIELD_COMPOSE_DIR": str(tmp_path / "compose"), "NOVASHIELD_BACKUP_DIR": str(tmp_path / "backups"),
             "NOVASHIELD_HEALTH_WAIT": "10"}
        r = subprocess.run(["sh", str(SCRIPT), *args], env=e, capture_output=True, text=True, timeout=60)
        st = json.loads((fake / "state.json").read_text())
        calls = (fake / "calls").read_text() if (fake / "calls").exists() else ""
        (fake / "calls").write_text("")
        status = json.loads((fake / "status.json").read_text()) if (fake / "status.json").exists() else None
        return r, st, calls, status

    state()
    return state, run, tmp_path


def test_nothing_to_do_when_the_running_image_is_the_published_one(env):
    state, run, _ = env
    state(published=OLD)
    r, st, calls, status = run()
    assert r.returncode == 0 and "stop" not in calls and status is None and st["ups"] == 0


def test_check_only_reports(env):
    _, run, _ = env
    r, st, calls, _ = run("--check")
    assert r.returncode == 0 and "update due: " + OLD_REV in r.stdout and "stop" not in calls and st["running"] == OLD


def test_update_with_backup_and_rollback_tag(env):
    _, run, home = env
    r, st, calls, status = run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert st["running"] == NEW and st["tags"]["novashield:rollback"] == OLD
    assert calls.index("stop") < calls.index("czf") < calls.index("compose")  # backup while stopped, then the switch
    backups = list((home / "backups").glob("novashield-data-auto-*.tar.gz"))
    assert len(backups) == 1 and oct(backups[0].stat().st_mode)[-3:] in ("600", "644")
    assert status["result"] == "updated" and status["from"] == OLD_REV and status["to"] == NEW_REV and not status["reported"]
    assert not (home / ".novashield-autoupdate" / "bad-image").exists()
    assert "updated to " + NEW_REV in r.stdout


def test_unhealthy_update_rolls_back_and_is_not_retried(env):
    state, run, home = env
    state(broken=[NEW])
    r, st, calls, status = run()
    assert r.returncode == 1 and st["running"] == OLD and st["tags"]["novashield:latest"] == OLD
    assert status["result"] == "rolled_back" and "boom" in status["detail"]
    assert (home / ".novashield-autoupdate" / "bad-image").read_text().strip() == NEW
    assert "rolled back to " + OLD_REV in r.stdout
    r, st, calls, _ = run()  # the same image again: skipped
    assert r.returncode == 0 and "stop" not in calls and st["running"] == OLD
    state(broken=[NEW], published="sha256:" + "c" * 64, revs={OLD: OLD_REV, NEW: NEW_REV})  # the next published image is tried
    r, st, calls, status = run()
    assert r.returncode == 0 and st["running"] == "sha256:" + "c" * 64


def test_failed_backup_stops_the_update(env):
    state, run, home = env
    (home / "backups").chmod(0o500)  # the fake docker writes the backup as this user: cannot
    try:
        r, st, calls, status = run()
    finally:
        (home / "backups").chmod(0o700)
    if os.geteuid() == 0:
        pytest.skip("root writes anywhere")
    assert r.returncode == 1 and "backup failed" in r.stdout and st["running"] == OLD and status is None


# --------------------------------------------------------------------------- NovaShield's report at start


def test_report_once(tmp_path, monkeypatch):
    sent = []
    import novashield.notify as nt

    monkeypatch.setattr(nt, "notify", lambda *a, **k: sent.append((a, k)))
    path = tmp_path / autoupdate.STATUS
    path.write_text(json.dumps({"result": "updated", "from": OLD_REV, "to": NEW_REV, "from_image": OLD, "to_image": NEW,
                                "at": "2026-12-18T15:00:00Z", "detail": "", "reported": False}))
    d = autoupdate.report(tmp_path)
    assert d["result"] == "updated"
    (event, severity, title, msg), _ = sent[-1]
    assert (event, severity) == ("update", "low") and "2222222" in title and "compare/1111111...2222222" in msg
    assert json.loads(path.read_text())["reported"] is True
    assert autoupdate.report(tmp_path) is None and len(sent) == 1  # once
    with session_scope() as db:
        assert db.query(AuditLog).filter(AuditLog.action == "system.autoupdate.updated", AuditLog.actor == "auto-update").count() >= 1
    path.write_text('{"result": "rolled_back", "from": "1111111", "to": "<script>", "detail": "not healthy\\u0007", "reported": false}')
    d = autoupdate.report(tmp_path)
    (event, severity, title, msg), _ = sent[-1]
    assert severity == "high" and "rolled back" in title and "<script>" not in title and "not healthy" in msg
    for bad in ("not json", "[]", '{"result": "other"}'):
        path.write_text(bad)
        assert autoupdate.report(tmp_path) is None
    assert autoupdate.report(tmp_path / "missing") is None
