# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Automatic updates: deploy/novashield-autoupdate.sh (run against a fake docker) and NovaShield's report of it."""
import asyncio
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from novashield import autoupdate, notify, scheduler
from novashield.config import get_settings
from novashield.db import session_scope
from novashield.models import AuditLog
from scan_helpers import quiet_scheduler

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy" / "novashield-autoupdate.sh"
OLD, NEW, NEXT = ("sha256:" + x * 64 for x in "abc")
OLD_REV, NEW_REV = "1111111" + "0" * 33, "2222222" + "0" * 33
SIGNER = "https://github.com/Crypto90/NovaShield/.github/workflows/docker.yml@refs/heads/main"

# A docker stand-in: images are ids, tags point at ids, volumes are folders and what runs on them really runs. "compose up" starts
# the image its compose file names, and a container is healthy unless its image is broken. A broken image changes the data. Every
# call is logged; $FAIL is the number of the call that fails, $KILL of the one during which the power goes off, $TERM of the one
# during which the script is asked to end, $HALF of the "compose up" that leaves a container that is not started and still has the
# name docker compose makes it with. A container made with --env-file has the options of that file.
FAKE_DOCKER = r"""#!PYTHON -IS
import json, os, re, signal, subprocess, sys
fake, a = os.environ["FAKE"], sys.argv[1:]
path = os.path.join(fake, "state.json")
st = json.load(open(path))
st["n"] += 1
open(os.path.join(fake, "calls"), "a").write(" ".join(a).replace("\n", " ") + "\n")
def end(code=0, out="", err=""):
    json.dump(st, open(path + ".new", "w")); os.replace(path + ".new", path)
    for sig in ("KILL", "TERM"):
        if st["n"] == int(os.environ.get(sig, 0)): os.kill(int(open(os.path.join(fake, "pid")).read()), signal.Signals["SIG" + sig])
    sys.stdout.write(out and out + "\n"); sys.stderr.write(err and err + "\n"); sys.stdout.flush(); os._exit(code)
if st["n"] == int(os.environ.get("FAIL", 0)): end(1, err="Error response from daemon")
def full(ref): return ref if ":" in ref.split("/")[-1] else ref + ":latest"
def ident(ref):
    i = ref if ref in st["images"] else st["tags"].get(full(ref), ref)
    return i if i in st["images"] else end(1, err="no such image " + ref)
def start(image):
    broken = image in st["broken"]
    c.update(image=image, running=True, health="unhealthy" if broken else "healthy")
    if broken: open(os.path.join(volume(st["mount"]), "novashield.db"), "a").write("changed by a broken version")
def volume(name):
    d = name if name.startswith("/") else os.path.join(fake, "volumes", name)
    os.makedirs(d, exist_ok=True)  # docker creates a volume it does not know
    return d
c = st["container"]
if a[0] in ("inspect", "start", "stop", "logs") and a[-1] != c.get("name", "novashield"): end(1, err="No such container: " + a[-1])
if a[0] == "ps":
    end(out=c["name"] if re.search(a[-1].removeprefix("name="), c.get("name", "novashield")) else "")
if a[0] == "rename":
    c["name"] = a[2]; end()
if a[0] == "pull":
    st["tags"][full(a[-1])] = st["published"]; end()
if a[:2] == ["image", "tag"]:
    st["tags"][full(a[3])] = ident(a[2]); end()
if a[:2] == ["image", "inspect"]:
    i, what = ident(a[-1]), a[3]
    label = re.search(r'image\.(\w+)"', what)
    end(out=st["images"][i].get(label[1], "") if label else i if ".Id" in what else "ghcr.io/crypto90/novashield@" + i)
if a[0] == "inspect":
    label = re.search(r'compose\.([\w.]+)"', a[2])
    out = {"{{.Image}}": c["image"], "{{.RestartCount}}": "0"}.get(a[2])
    if label: out = st["labels"].get(label[1], "")
    elif ".Mounts" in a[2]: out = st["mount"]
    elif ".State.Running" in a[2]: out = ("true " if c["running"] else "false ") + c["health"] + " 0"
    elif out is None: out = c["health"] + " 0"
    end(out=out)
if a[0] == "stop":
    c.update(running=False, health="unhealthy"); end()
if a[0] == "start":
    start(c["image"]); end()
if a[0] == "logs":
    end(out="Traceback: boom \"quoted\"")
if a[0] == "compose":
    args, files, env, options = a[1:], [], os.environ, ""
    while args[0].startswith("-"):
        if args[0] == "-f": files = [args[1]]
        if args[0] == "--env-file": options += open(args[1]).read()
        args = args[2:]
    files = files or env.get("COMPOSE_FILE", "docker-compose.yml").split(env.get("COMPOSE_PATH_SEPARATOR", ":"))
    for f in files:
        if not os.path.isfile(f): end(1, err="open " + os.path.abspath(f) + ": no such file or directory")
    text = "".join(open(f).read() for f in files)
    image = re.findall(r"^ +image: (\S+)", text, re.M)[-1]
    if args[0] == "config": end(out=image)
    if st["no_up"]: end(1, err="driver failed programming external connectivity")
    if c["image"] != ident(image): c.pop("name", None)
    start(ident(image)); c["options"] = options; c["network"] = "host" if "network_mode: host" in text else "bridge"
    c["project"] = env.get("COMPOSE_PROJECT_NAME") or os.path.basename(os.getcwd()).lower()
    if st["n"] == int(env.get("HALF", 0)): c.update(name="0123456789ab_novashield", running=False)
    end()
if a[0] == "run":
    opts, i = {"-v": []}, 1
    while a[i].startswith("-"):
        flag = a[i] in ("--rm", "-i", "--read-only")
        opts.setdefault(a[i], []).append(None if flag else a[i + 1]); i += 1 if flag else 2
    image, args = a[i], a[i + 1:]
    if "cosign" in image:
        signer = st["signed"].get(args[-1].split("@")[1])
        ok = signer and signer == args[args.index("--certificate-identity") + 1]
        end(0 if ok else 1, err="Error: no matching attestations: " + ("expected SAN value" if signer else ""))
    if opts["--entrypoint"] == ["python"]:
        end(1, err="urllib.error.URLError: <urlopen error timed out>") if st["offline"] else end(out="https://github.com/" + args[-1] + st["branch"])
    ident(image)
    for m in opts["-v"]:
        host, inside = m.split(":")[:2]
        args = [x.replace(inside, volume(host)) for x in args]
    p = subprocess.run(opts["--entrypoint"] + args, umask=0o022)
    end(p.returncode)
end(1, err="unknown command")
"""


class Machine:
    """The machine NovaShield runs on: installed from this checkout with docker-compose.yml, in a folder of its own."""

    def __init__(self, tmp: Path):
        self.home, self.fake, self.dir, self.backups = tmp, tmp / "fake", tmp / "My shield", tmp / "backups"
        for d in (self.fake / "bin", self.backups, self.dir):
            d.mkdir(parents=True)
        docker = self.fake / "bin" / "docker"
        docker.write_text(FAKE_DOCKER.replace("PYTHON", sys.executable, 1))
        docker.chmod(0o755)
        for f in ("docker-compose.yml", "docker-compose.home.yml"):
            shutil.copy(ROOT / f, self.dir)
        self.data = self.fake / "volumes" / "myshield_novashield-data"
        self.data.mkdir(parents=True)
        (self.data / "novashield.db").write_text("the data")
        (self.data / ".hidden").write_text("x")
        self.state_dir = tmp / ".novashield-autoupdate"
        self.set(n=0, published=NEW, broken=[], no_up=False, offline=False, branch="/.github/workflows/docker.yml@refs/heads/main",
                 images={OLD: {"revision": OLD_REV, "created": "2026-12-01T10:00:00.000Z"}, NEXT: {},
                         NEW: {"revision": NEW_REV, "created": "2026-12-02T10:00:00.000Z"}},
                 signed={NEW: SIGNER, NEXT: SIGNER}, tags={"novashield:latest": OLD}, mount="myshield_novashield-data",
                 container={"image": OLD, "running": True, "health": "healthy", "network": "bridge", "project": "myshield", "options": ""},
                 labels={"project": "myshield", "project.working_dir": str(self.dir), "project.config_files": str(self.dir / "docker-compose.yml")})

    @property
    def st(self) -> dict:
        return json.loads((self.fake / "state.json").read_text())

    def set(self, **kw) -> None:
        old = self.st if (self.fake / "state.json").exists() else {}
        (self.fake / "state.json").write_text(json.dumps({**old, **kw}))

    def run(self, *args, script=SCRIPT, **env) -> subprocess.CompletedProcess:
        self.set(n=0)
        (self.fake / "calls").write_text("")
        e = {"FAKE": str(self.fake), "PATH": f"{self.fake / 'bin'}:{os.environ['PATH']}", "HOME": str(self.home),
             "NOVASHIELD_BACKUP_DIR": str(self.backups), "NOVASHIELD_HEALTH_WAIT": "10", "GIT_CONFIG_GLOBAL": "/dev/null", **env}
        return subprocess.run(["sh", "-c", 'echo $$ > "$FAKE/pid"; exec sh "$0" "$@"', str(script), *args], env=e, capture_output=True,
                              text=True, timeout=60, cwd=self.home, umask=0o022)

    @property
    def calls(self) -> list[str]:
        return (self.fake / "calls").read_text().splitlines()

    @property
    def runs(self) -> str | None:
        c = self.st["container"]
        return c["image"] if c["running"] else None

    @property
    def told(self) -> dict | None:
        """What NovaShield finds in its data."""
        f = self.data / autoupdate.STATUS
        return json.loads(f.read_text()) if f.exists() else None


@pytest.fixture()
def machine(tmp_path):
    return Machine(tmp_path)


def test_nothing_to_do_when_the_running_image_is_the_published_one(machine):
    machine.set(published=OLD)
    r = machine.run()
    assert r.returncode == 0 and machine.runs == OLD and machine.told is None and len(machine.calls) < 8 and r.stdout == ""


def test_check_only_reports(machine):
    r = machine.run("--check")
    assert r.returncode == 0 and "update due: " + OLD_REV in r.stdout and machine.runs == OLD and not any(c.startswith("stop") for c in machine.calls)


def test_update_with_backup_and_rollback_tag(machine):
    r = machine.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert machine.runs == NEW and machine.st["tags"]["novashield:rollback"] == OLD and "updated to " + NEW_REV in r.stdout
    order = [next(i for i, c in enumerate(machine.calls) if x in c) for x in ("verify-attestation", "config --images", "stop", "tar czf", "up -d")]
    assert order == sorted(order)  # all checks while it runs, the backup while it is stopped, then the switch
    d = machine.told
    assert d["result"] == "updated" and d["from"] == OLD_REV and d["to"] == NEW_REV and not d["reported"]
    assert sorted(p.name for p in machine.state_dir.iterdir()) == ["error", "running"]
    assert machine.run().stdout == "" and machine.runs == NEW


@pytest.mark.parametrize("how", ["folder", "bind mount"])
def test_the_backup_is_the_data_of_the_running_container_and_only_the_owner_reads_it(machine, how):
    """... whatever the folder of the installation is called, and from its first byte on."""
    if how == "bind mount":
        machine.data = machine.data.rename(machine.home / "data")
        machine.set(mount=str(machine.data))
    fake = machine.fake / "bin" / "docker"
    fake.write_text(fake.read_text().replace("    p = subprocess.run(", "    print(*[oct(os.stat(os.path.join(BK, f)).st_mode)[-3:] for f in os.listdir(BK)], file=open(os.path.join(fake, 'modes'), 'a'))\n"
                                             "    p = subprocess.run(").replace('fake, a =', 'BK = os.environ["NOVASHIELD_BACKUP_DIR"]\nfake, a =', 1))
    assert machine.run().returncode == 0
    [bk] = machine.backups.iterdir()
    assert set((machine.fake / "modes").read_text().split()) == {"600"} and oct(bk.stat().st_mode)[-3:] == "600"
    names = subprocess.run(["tar", "tzf", str(bk)], capture_output=True, text=True, check=True).stdout.split()
    assert {"./novashield.db", "./.hidden"} <= set(names)
    assert not (machine.fake / "volumes" / "novashield_novashield-data").exists()  # no volume of another name was made


def test_helpers_get_the_data_and_nothing_else(machine):
    machine.set(broken=[NEW, OLD])
    machine.run()
    helpers = [c for c in machine.calls if c.startswith("run") and "cosign" not in c and "python" not in c]
    assert len(helpers) == 5  # backup, three times the status, the restored data
    for c in helpers:
        assert "--network none" in c and "--cap-drop ALL" in c and "--read-only" in c and "no-new-privileges" in c
        assert c.count(" -v ") == 1 and " -v myshield_novashield-data:/data:" in c
        assert re.findall(r"--cap-add (\S+)", c) == ["CHOWN", "DAC_OVERRIDE", "FOWNER"]


@pytest.mark.parametrize("file,network", [("docker-compose.yml", "bridge"), ("docker-compose.home.yml", "host")])
def test_the_new_version_starts_the_way_the_old_one_was_started(machine, file, network):
    machine.set(labels={**machine.st["labels"], "project.config_files": str(machine.dir / file)})
    assert machine.run().returncode == 0
    assert machine.st["container"] == {"image": NEW, "running": True, "health": "healthy", "network": network, "project": "myshield", "options": ""}


def test_several_compose_files_and_a_folder_that_moved(machine):
    (machine.dir / "docker-compose.override.yml").write_text("services:\n  novashield:\n    network_mode: host\n")
    machine.set(labels={**machine.st["labels"], "project.config_files": f"{machine.dir}/docker-compose.yml,{machine.dir}/docker-compose.override.yml"})
    machine.dir.rename(machine.home / "moved")
    r = machine.run()
    assert r.returncode == 1 and machine.runs == OLD and "docker compose cannot use docker-compose.yml,docker-compose.override.yml in " in r.stdout
    r = machine.run(NOVASHIELD_COMPOSE_DIR=str(machine.home / "moved"))
    assert r.returncode == 0 and machine.st["container"]["network"] == "host" and machine.st["container"]["project"] == "myshield"
    machine.set(published=NEXT)  # what somebody sets counts more than how it was started
    r = machine.run(NOVASHIELD_COMPOSE_DIR=str(machine.home / "moved"), NOVASHIELD_COMPOSE_FILE="docker-compose.yml")
    assert r.returncode == 0 and machine.runs == NEXT and machine.st["container"]["network"] == "bridge"


def test_env_files_it_was_started_with_count_after_an_update_and_a_rollback(machine):
    (machine.dir / "prod.env").write_text("NOVASHIELD_SECRET_KEY=the key\n")
    (machine.home / "more.env").write_text("NOVASHIELD_PORT=9443\n")
    machine.set(labels={**machine.st["labels"], "project.environment_file": f"{machine.dir}/prod.env,{machine.home}/more.env"})
    options = "NOVASHIELD_SECRET_KEY=the key\nNOVASHIELD_PORT=9443\n"
    assert machine.run().returncode == 0 and machine.runs == NEW and machine.st["container"]["options"] == options
    machine.set(published=NEXT, broken=[NEXT])
    assert machine.run().returncode == 1 and machine.runs == NEW and machine.st["container"]["options"] == options
    (machine.home / "more.env").unlink()
    machine.set(published=OLD)
    machine.set(images={**machine.st["images"], OLD: {}})
    assert machine.run().returncode == 1 and machine.runs == NEW and not any(c.startswith("stop") for c in machine.calls)


@pytest.mark.parametrize("trouble,why", [
    ("folder", "docker compose cannot use"), ("image", "does not run novashield:latest"), ("labels", "was not started with docker compose"),
    ("no attestation", "the build attestation of the new image could not be confirmed"), ("other branch", "could not be confirmed"),
    ("offline", "could not be confirmed (urllib.error.URLError"), ("older", "older than the running one"), ("mount", "has no volume at /data")])
def test_what_does_not_fit_is_found_before_anything_stops(machine, trouble, why):
    """NovaShield runs on as before, and tells it once: when the next run still finds it."""
    text = (machine.dir / "docker-compose.yml").read_text()
    {"folder": lambda: machine.set(labels={**machine.st["labels"], "project.working_dir": "/data/compose/7", "project.config_files": "/data/compose/7/docker-compose.yml"}),
     "image": lambda: (machine.dir / "docker-compose.yml").write_text(text.replace("novashield:latest", "ghcr.io/crypto90/novashield:0.6.3")),
     "labels": lambda: machine.set(labels={}), "no attestation": lambda: machine.set(signed={}), "mount": lambda: machine.set(mount=""),
     "other branch": lambda: machine.set(signed={NEW: SIGNER.replace("main", "feature")}), "offline": lambda: machine.set(offline=True),
     "older": lambda: machine.set(images={**machine.st["images"], NEW: {"created": "2026-11-30T10:00:00.000Z"}})}[trouble]()
    told = []
    for _ in range(4):
        r = machine.run()
        assert r.returncode == 1 and why in r.stdout and "not updating" in r.stdout and machine.runs == OLD
        assert not any(c.startswith(("stop", "start")) for c in machine.calls) and machine.st["tags"]["novashield:latest"] == OLD
        told.append(machine.told)
        (machine.data / autoupdate.STATUS).unlink(missing_ok=True)
    if trouble != "mount":
        assert [bool(t) for t in told] == [False, True, False, False] and told[1]["result"] == "refused" and why in told[1]["detail"]
    assert not list(machine.backups.iterdir())


def test_a_refusal_is_told_again_after_an_update_worked(machine):
    for image in (NEW, NEXT):
        signed = machine.st["signed"]
        machine.set(published=image, signed={})
        machine.run()
        machine.run()
        assert machine.told["result"] == "refused"
        machine.set(signed=signed)
        assert machine.run().returncode == 0 and machine.runs == image and machine.told["result"] == "updated"


@pytest.mark.parametrize("image,local", [("", ":latest"), ("", ""), (":latest", ""), (":latest", ":latest")])
def test_a_compose_file_that_runs_the_published_name_never_gets_an_unchecked_image(machine, image, local):
    """... with and without the tag, which is the same image for docker."""
    name = "ghcr.io/crypto90/novashield"
    (machine.dir / "docker-compose.yml").write_text(f"services:\n  novashield:\n    image: {name}{local}\n")
    machine.set(signed={}, tags={name + ":latest": OLD})
    names = {"NOVASHIELD_UPDATE_IMAGE": name + image, "NOVASHIELD_LOCAL_TAG": name + local}
    assert "could not be confirmed" in machine.run(**names).stdout
    assert machine.st["tags"][name + ":latest"] == OLD and machine.runs == OLD
    machine.set(signed={NEW: SIGNER})
    assert machine.run(**names).returncode == 0 and machine.runs == NEW


def test_who_built_another_image_is_checked_when_it_is_said(machine):
    machine.set(signed={})
    r = machine.run(NOVASHIELD_UPDATE_IMAGE="registry.example.com/shield:latest")
    assert r.returncode == 0 and machine.runs == NEW and "nobody checks who built registry.example.com/shield:latest" in r.stdout
    machine.set(published=NEXT)
    assert machine.run(NOVASHIELD_UPDATE_IMAGE="registry.example.com/shield:latest", NOVASHIELD_UPDATE_REPO="example/shield").returncode == 1
    assert machine.runs == NEW
    assert machine.run(NOVASHIELD_UPDATE_REPO="").returncode == 0 and machine.runs == NEXT  # switched off


def test_unhealthy_update_rolls_back_and_is_not_retried(machine):
    machine.set(broken=[NEW])
    r = machine.run()
    assert r.returncode == 1 and machine.runs == OLD and machine.st["tags"]["novashield:latest"] == OLD
    assert machine.told["result"] == "rolled_back" and "boom quoted" in machine.told["detail"] and "rolled back to " + OLD_REV in r.stdout
    assert (machine.state_dir / "bad-image").read_text().strip() == NEW
    r = machine.run()  # the same image again: skipped
    assert r.returncode == 0 and machine.runs == OLD and not any(c.startswith("stop") for c in machine.calls)
    machine.set(published=NEXT)  # the next published image is tried
    assert machine.run().returncode == 0 and machine.runs == NEXT


def test_restored_data_is_that_of_the_backup(machine):
    machine.set(broken=[NEW, OLD])
    r = machine.run()
    assert r.returncode == 1 and "restoring the data backup" in r.stdout and machine.runs == OLD
    # (the stand-in for a broken version changes it with every start: two before the data is restored, two after it)
    assert (machine.data / "novashield.db").read_text().count("changed") == 2 and (machine.data / ".hidden").read_text() == "x"
    assert not (machine.data / ".restore").exists() and "data restored from novashield-data-auto-" in machine.told["detail"]


def test_a_backup_that_cannot_be_unpacked_deletes_nothing(machine):
    machine.set(broken=[NEW, OLD])
    fake = machine.fake / "bin" / "docker"
    fake.write_text(fake.read_text().replace("    p = subprocess.run(", "    if 'tar xzf' in args[-1]: args[-1] = args[-1].replace('tar xzf -', 'tar xzf /nonexistent')\n    p = subprocess.run("))
    r = machine.run()
    assert r.returncode == 1 and "restore failed" in r.stdout and machine.runs == OLD
    assert (machine.data / "novashield.db").read_text().startswith("the data") and (machine.data / ".hidden").exists()


def test_when_compose_starts_nothing_the_old_container_runs_again(machine):
    machine.set(no_up=True)
    r = machine.run()
    assert r.returncode == 1 and machine.runs == OLD and "driver failed" in r.stdout and "restoring" not in r.stdout
    assert machine.told["result"] == "rolled_back" and "driver failed" in machine.told["detail"]
    assert (machine.data / "novashield.db").read_text() == "the data"


def test_failed_backup_stops_the_update(machine):
    fake = machine.fake / "bin" / "docker"
    whole = fake.read_text()
    for broken in ("args[-1] = 'echo data'", "args[-1] = 'tar czf - -T /dev/null'", "args[-1] += ' /nonexistent'"):  # no archive, an empty one, half of one
        fake.write_text(whole.replace("    p = subprocess.run(", f"    if 'tar czf' in args[-1]: {broken}\n    p = subprocess.run("))
        r = machine.run()
        assert r.returncode == 1 and "backup failed" in r.stdout and machine.runs == OLD and not list(machine.backups.iterdir())
        assert machine.told["result"] == "refused" and "this image is skipped, the next published one is tried" in machine.told["detail"]
        assert machine.run().returncode == 0 and not any(c.startswith("stop") for c in machine.calls)  # not down every 15 minutes for it
        (machine.state_dir / "bad-image").unlink()


def test_no_room_for_the_backup(machine):
    r = machine.run(NOVASHIELD_BACKUP_DIR=str(machine.home / "missing"))
    assert r.returncode == 1 and machine.runs == OLD and not any(c.startswith("stop") for c in machine.calls)


def test_the_checkout_comes_along_and_goes_back_with_the_version(machine):
    def git(*a, cwd=machine.dir):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()

    up = machine.home / "upstream"
    shutil.copytree(machine.dir, up)
    git("init", "-q", "-b", "main", cwd=up)
    git("add", "-A", cwd=up)
    git("commit", "-qm", "1", cwd=up)
    shutil.rmtree(machine.dir)
    git("clone", "-q", str(up), str(machine.dir), cwd=machine.home)
    first = git("rev-parse", "HEAD")
    (machine.dir / ".env").write_text("TZ=UTC\n")
    (up / "docker-compose.yml").write_text((up / "docker-compose.yml").read_text() + "    network_mode: host\n")
    git("commit", "-qam", "2", cwd=up)
    machine.set(broken=[NEW])
    machine.run()
    assert machine.runs == OLD and git("rev-parse", "HEAD") == first and machine.st["container"]["network"] == "bridge"
    machine.set(published=NEXT)
    assert machine.run().returncode == 0 and machine.st["container"]["network"] == "host" and git("rev-parse", "HEAD") != first
    (up / "docker-compose.yml").unlink()  # upstream breaks it
    git("commit", "-qam", "3", cwd=up)
    machine.set(published=NEW, broken=[])
    r = machine.run()
    assert r.returncode == 1 and "docker compose cannot use" in r.stdout and machine.runs == NEXT and (machine.dir / "docker-compose.yml").exists()


def _again(machine) -> subprocess.CompletedProcess:
    """The next run (cron)."""
    for _ in range(50):
        r = machine.run()
        if "another update is running" not in r.stdout:
            return r
        time.sleep(0.1)
    raise AssertionError("still locked")


@pytest.mark.parametrize("what", ["FAIL", "KILL"])
def test_whatever_fails_novashield_runs_afterwards(machine, what):
    """One docker command after the other fails, or the machine goes down during it."""
    machine.set(broken=[NEW, OLD])
    machine.run()
    steps = len(machine.calls)
    down = next(i for i, c in enumerate(machine.calls) if c.startswith("stop"))
    assert steps > 30
    for n in range(down, steps + 1):
        machine.set(tags={"novashield:latest": OLD}, container={**machine.st["container"], "image": OLD, "running": True, "health": "healthy"})
        (machine.state_dir / "bad-image").unlink()
        r = machine.run(**{what: str(n)})
        where = f"{n}: {(machine.calls + [''] * n)[n - 1]}\n{r.stdout}"
        if what == "KILL":
            assert r.returncode == -signal.SIGKILL, where
            _again(machine)
        elif " start " in where and not machine.runs:  # starting it again was what failed
            _again(machine)
        assert machine.runs and (machine.data / "novashield.db").read_text().startswith("the data"), where
        (machine.state_dir / "bad-image").touch()


@pytest.mark.parametrize("broken,what", [([], "KILL"), ([NEW], "KILL"), ([NEW], "TERM")])
def test_an_update_that_was_cut_off_is_looked_after_by_the_next_run(machine, broken, what):
    """Whenever it was ended: a version that does not come up does not stay, one that does is not thrown away."""
    machine.set(broken=broken)
    machine.run()
    steps = len(machine.calls)
    down = next(i for i, c in enumerate(machine.calls) if c.startswith("stop"))
    for n in range(down, steps + 1):
        machine.set(tags={"novashield:latest": OLD}, container={**machine.st["container"], "image": OLD, "running": True, "health": "healthy"})
        (machine.state_dir / "bad-image").unlink(missing_ok=True)
        r = machine.run(**{what: str(n)})
        where = f"{n}: {(machine.calls + [''] * n)[n - 1]}\n{r.stdout}"
        _again(machine)
        assert machine.runs == (OLD if broken else NEW) and machine.st["container"]["health"] == "healthy", where
        assert (machine.state_dir / "bad-image").exists() == bool(broken), where
        assert machine.run().stdout == "" and not any(c.startswith("stop") for c in machine.calls), where  # and that was it


@pytest.mark.parametrize("broken,up,runs", [([], 0, NEW), ([NEW], 0, OLD), ([NEW], 1, OLD)])
def test_docker_compose_was_cut_off_while_it_replaced_the_container(machine, broken, up, runs):
    machine.set(broken=broken)
    machine.run()
    ups = [i for i, c in enumerate(machine.calls, 1) if "up -d" in c]
    machine.set(tags={"novashield:latest": OLD}, container={**machine.st["container"], "image": OLD, "running": True, "health": "healthy"})
    (machine.state_dir / "bad-image").unlink(missing_ok=True)
    machine.run(KILL=str(ups[up]), HALF=str(ups[up]))
    assert machine.runs is None and machine.st["container"]["name"] != "novashield"
    machine.run()
    assert machine.runs == runs and machine.st["container"].get("name", "novashield") == "novashield"


def test_what_a_cut_off_update_left_is_only_touched_when_it_is_not_healthy(machine):
    machine.set(broken=[NEW])
    machine.run()
    up = next(i for i, c in enumerate(machine.calls, 1) if "up -d" in c)
    (machine.state_dir / "bad-image").unlink()
    machine.set(tags={"novashield:latest": OLD})
    machine.run(KILL=str(up))
    assert machine.runs == NEW and machine.st["container"]["health"] == "unhealthy"
    kept = (machine.state_dir / "switch").read_text()
    assert "cut off" in machine.run("--check").stdout and machine.runs == NEW  # only tells
    machine.set(broken=[NEW, OLD])  # what the new version left is not replaced by an older backup
    r = machine.run()
    assert r.returncode == 1 and "not healthy after the rollback" in r.stdout and str(machine.backups) in r.stdout and machine.runs == OLD
    assert not any("tar xzf" in c for c in machine.calls) and not (machine.state_dir / "switch").exists()
    (machine.state_dir / "switch").write_text(kept)
    machine.set(broken=[], tags={"novashield:latest": NEXT}, container={**machine.st["container"], "image": NEXT, "health": "healthy"})
    machine.run()  # somebody repaired it by hand meanwhile
    assert machine.runs == NEXT and not (machine.state_dir / "switch").exists()


def test_one_run_at_a_time(machine):
    machine.state_dir.mkdir()
    with open(machine.state_dir / "running", "w") as f:
        import fcntl

        fcntl.flock(f, fcntl.LOCK_EX)
        r = machine.run()
        assert r.returncode == 0 and "another update is running" in r.stdout and machine.calls == [] and machine.runs == OLD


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


def test_what_keeps_it_from_updating_is_told_while_it_runs(monkeypatch):
    """... without a promise: after a failed backup the same image is not tried again."""
    sent, path = [], Path(get_settings().data_dir) / autoupdate.STATUS
    monkeypatch.setattr(notify, "notify", lambda *a, **k: sent.append(a))
    # (cut off in the middle of a letter)
    path.write_bytes(json.dumps({"result": "refused", "to": NEW_REV, "detail": "docker compose cannot use X", "reported": False}).encode().replace(b" X", b" \xc3"))
    for due in (["autoupdate"], ["autoupdate"]):
        quiet_scheduler(monkeypatch, *due)
        asyncio.run(scheduler.tick())
    path.unlink()
    [(event, severity, title, msg)] = sent
    assert (event, severity) == ("update", "high") and "not updated automatically to 2222222" in title and "docker compose cannot use" in msg
    assert "The running version stays. If this" in msg and "trying" not in msg
