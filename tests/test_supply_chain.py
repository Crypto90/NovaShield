# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What goes into an image and who may publish one: the pinned packages, the workflows, the options of the compose files."""
import base64
import importlib.metadata
import io
import os
import re
import shutil
import subprocess
import tarfile
import textwrap
from pathlib import Path

import pytest

from novashield import release

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
DEFAULT_BRANCH = "if: github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"


def _name(n: str) -> str:
    return re.sub(r"[-_.]+", "-", n).lower()


def _pins(file: str) -> dict[str, str]:
    return {_name(n): v for n, v in re.findall(r"^([\w.-]+)==([\w.]+)", (ROOT / file).read_text(), re.M)}


# --------------------------------------------------------------------------- packages


@pytest.mark.parametrize("file", ["requirements", "requirements-dev"])
def test_every_package_that_is_installed_is_pinned_with_hashes(file):
    """... also what the direct dependencies bring: nothing newer comes in without a change here."""
    from packaging.requirements import Requirement

    direct, locked = _pins(f"{file}.in"), _pins(f"{file}.txt")
    assert direct and direct.items() <= locked.items()  # (else pip-compile has to run again, see requirements.in)
    text = (ROOT / f"{file}.txt").read_text()
    for block in re.split(r"^(?=[\w.-]+==)", text, flags=re.M)[1:]:
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", block), block.splitlines()[0]
    for name in locked:
        for line in importlib.metadata.requires(name) or []:
            need = Requirement(line)
            if need.marker is None or need.marker.evaluate({"extra": ""}):
                assert _name(need.name) in locked, f"{name} brings {need.name}"
                assert need.specifier.contains(locked[_name(need.name)], prereleases=True), f"{name} needs {line}"


def test_the_image_and_the_tests_install_the_same_pinned_files():
    runtime, dev = _pins("requirements.txt"), _pins("requirements-dev.txt")
    assert all(runtime[n] == dev[n] for n in runtime.keys() & dev.keys())
    for f in (ROOT / "Dockerfile", *WORKFLOWS.glob("*.yml")):
        for line in re.findall(r"^.*\bpip3? install\b.*$", f.read_text(), re.M):
            assert "--require-hashes --only-binary :all: -r requirements.txt" in line, f"{f.name}: {line}"
    assert re.search(r"^COSIGN=\S+:v[\d.]+@sha256:[0-9a-f]{64}$", (ROOT / "deploy/novashield-autoupdate.sh").read_text(), re.M)
    assert "pip install" in (ROOT / "Dockerfile").read_text() and "-r requirements-dev.txt" in (WORKFLOWS / "ci.yml").read_text()


# --------------------------------------------------------------------------- workflows


def _jobs(file: str) -> dict[str, str]:
    text = (WORKFLOWS / file).read_text()
    head, _, jobs = text.partition("\njobs:\n")
    return {"": head, **{m[1]: m[2] for m in re.finditer(r"^  ([\w-]+):.*\n((?:(?:    .*|\s*#.*|)\n)+)", jobs, re.M)}}


def _step(job: str, name: str) -> str:
    """What a step of a job runs."""
    m = re.search(rf"name: {re.escape(name)}\n(?:.*\n)*?( +)run: \|\n((?:\1  .*\n|\n)+)", job)
    return textwrap.dedent(m[2])


def test_only_the_default_branch_gets_the_release_key_and_may_publish():
    """Every other branch and every pull request is tested all the same."""
    writes = {}
    for file in WORKFLOWS.glob("*.yml"):
        jobs = _jobs(file.name)
        assert re.search(r"^permissions:\n  contents: read\n(?!  )", jobs[""] + "\n", re.M)
        assert "pull_request_target" not in jobs[""]
        for name, job in jobs.items():
            if "secrets." in job or ": write" in job:
                writes[file.name, name] = set(re.findall(r"([\w-]+): write", job)), set(re.findall(r"secrets\.(\w+)", job))
                assert DEFAULT_BRANCH in job
    assert writes == {("docker.yml", "sign"): (set(), {"NOVASHIELD_RELEASE_KEY"}),
                      ("docker.yml", "image"): ({"packages", "attestations", "id-token"}, {"GITHUB_TOKEN"})}
    jobs = _jobs("docker.yml")
    assert "environment: release" in jobs["sign"] and "needs: test" in jobs["sign"] and "needs: [test, sign]" in jobs["image"]
    ci = _jobs("ci.yml")
    assert re.search(r"^  push:\n  pull_request:\n", ci[""], re.M) and "if:" not in ci["test"] + ci["build"] and "push: false" in ci["build"]


@pytest.mark.skipif(not shutil.which("openssl") or not shutil.which("bash"), reason="needs openssl and bash")
def test_the_release_is_signed_by_openssl_alone(tmp_path, monkeypatch):
    """The steps of the workflow as they are: the manifest is made without the key, and what comes out is a release that servers accept."""
    if "OpenSSL 3" not in subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout:
        pytest.skip("needs OpenSSL 3")
    job = _jobs("docker.yml")["sign"]
    key = subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519"], capture_output=True, text=True, check=True).stdout
    (tmp_path / "git").write_text("#!/bin/sh\necho 1700000000\n")
    (tmp_path / "git").chmod(0o755)
    tree = tmp_path / "tree"
    shutil.copytree(ROOT / "novashield", tree / "novashield", ignore=shutil.ignore_patterns("web", "__pycache__", "release"))
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "GITHUB_OUTPUT": str(tmp_path / "out"), "PYTHONDONTWRITEBYTECODE": "1"}

    def step(name, **more):
        return subprocess.run(["bash", "-e", "-c", _step(job, name)], cwd=tree, env={**env, **more}, capture_output=True, text=True, timeout=60)

    make, sign = "Manifest of the gate files", "Sign the gate release"
    assert "python" not in _step(job, sign) and "pip install" not in job and "KEY" not in _step(job, make)
    r = step(make)
    assert r.returncode == 0, r.stderr
    r = step(sign, NOVASHIELD_RELEASE_KEY="", GITHUB_REPOSITORY="someone/NovaShield")
    assert r.returncode == 0 and "::warning::" in r.stdout and not (tmp_path / "out").exists()  # a fork without a key
    r = step(sign, NOVASHIELD_RELEASE_KEY="", GITHUB_REPOSITORY="Crypto90/NovaShield")
    assert r.returncode != 0 and "::error::" in r.stdout and not (tmp_path / "out").exists()  # nothing is published: the image needs this job
    env["GITHUB_REPOSITORY"] = "Crypto90/NovaShield"
    assert step(sign, NOVASHIELD_RELEASE_KEY="no key").returncode != 0 and not (tmp_path / "out").exists()
    r = step(sign, NOVASHIELD_RELEASE_KEY=key.strip())
    assert r.returncode == 0, r.stderr
    out = (tmp_path / "out").read_text()
    assert out.startswith("release=") and out.count("\n") == 1 and "PRIVATE" not in r.stdout
    unpack = _step(_jobs("docker.yml")["image"], "Signed gate release")
    subprocess.run(["bash", "-e", "-c", unpack], cwd=tree, env={**env, "RELEASE": out[8:].strip()}, check=True, capture_output=True)
    files = tarfile.open(fileobj=io.BytesIO(base64.b64decode(out[8:]))).getnames()
    assert files == ["manifest", "manifest.sig", "release.pub"] == sorted(p.name for p in (tree / "novashield/scanner/release").iterdir())
    monkeypatch.setenv("NOVASHIELD_RELEASE_DIR", str(tree / "novashield/scanner/release"))
    release._load_cached.cache_clear()
    rel = release.load()
    release._load_cached.cache_clear()
    assert rel and rel["seq"] == 1700000000 and rel["key_id"] in r.stdout


def test_two_pushes_do_not_publish_at_the_same_time():
    head = _jobs("docker.yml")[""]
    assert "\nconcurrency:\n  group: image-${{ github.ref }}\n  cancel-in-progress: false\n" in head and "concurrency:" not in (WORKFLOWS / "ci.yml").read_text()


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
@pytest.mark.parametrize("status,answer,said", [
    (0, "Name: ghcr.io/x/novashield:1.2.3", "VERSION_TAG=false\n"),
    (1, "ERROR: ghcr.io/x/novashield:1.2.3: not found", "VERSION_TAG=true\n"),
    (1, "ERROR: unexpected status from HEAD request to https://ghcr.io/v2/x/novashield/manifests/1.2.3: 503 Service Unavailable", None),
    (1, "ERROR: failed to authorize: failed to fetch oauth token: 403 Forbidden", None),
    (1, "docker: 'buildx' is not a docker command: not found", None),
    (1, "", None),
])
def test_only_a_version_the_registry_does_not_have_gets_its_tag(tmp_path, status, answer, said):
    (tmp_path / "answer").write_text(answer + "\n")
    (tmp_path / "docker").write_text(f"#!/bin/sh\ncat {tmp_path}/answer >&2\nexit {status}\n")
    (tmp_path / "docker").chmod(0o755)
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "GITHUB_ENV": str(tmp_path / "env"), "IMAGE": "ghcr.io/x/novashield", "APP_VERSION": "1.2.3"}
    r = subprocess.run(["bash", "-e", "-c", _step(_jobs("docker.yml")["image"], "Is this version already published?")], env=env, capture_output=True, text=True, timeout=60)
    assert (r.returncode == 0) == (said is not None) and ((tmp_path / "env").read_text() if said else None) == said
    assert said or answer in r.stdout and "::error::" in r.stdout and not (tmp_path / "env").exists()


# --------------------------------------------------------------------------- compose files


@pytest.mark.parametrize("file", ["docker-compose.yml", "docker-compose.home.yml", "deploy/portainer-stack.yml"])
def test_every_documented_option_reaches_the_container(file, monkeypatch):
    text = (ROOT / file).read_text()
    env = dict(re.findall(r"^      (NOVASHIELD_\w+): (\S+)$", text, re.M))
    documented = set(re.findall(r"NOVASHIELD_[A-Z_]+(?==|\s{3})", (ROOT / ".env.example").read_text()))
    assert len(documented) >= 16
    for name in documented - {"NOVASHIELD_BIND"} - ({"NOVASHIELD_PORT"} if file == "docker-compose.yml" else set()):  # (where the port is published)
        assert env.get(name, "").startswith("${" + name), name
    # an option that is not set arrives empty: that has to mean the default
    from novashield import config, watchdog

    before = {n: os.environ.get(n) for n in env}
    for name, value in env.items():
        if value.endswith(":-}") and before[name] is None:
            monkeypatch.delenv(name, raising=False)
    default = config.load_settings(), watchdog.limit_from_env()
    for name, value in env.items():
        if value.endswith(":-}") and before[name] is None:
            monkeypatch.setenv(name, "")
    assert (config.load_settings(), watchdog.limit_from_env()) == default


def test_the_page_names_the_update_commands_of_the_readme():
    """One for each compose file: the other one would replace the container by one with another network. The stack names its version."""
    texts = [(ROOT / f).read_text() for f in ("README.md", "novashield/web/assets/pages/settings.js")]
    commands = [set(re.findall(r"git pull && docker compose (?:-f \S+ )?up -d --build", t)) for t in texts]
    assert commands[0] == commands[1] == {f"git pull && docker compose {f}up -d --build" for f in ("", "-f docker-compose.home.yml ")}
    assert all(re.search(r"Portainer: \w+ NOVASHIELD_VERSION [\w ]*in the stack's environment, then \W?Update the stack", re.sub("<[^<>]*>|`", "", t)) for t in texts)


def test_certificate_files_that_are_not_there_do_not_keep_novashield_from_starting(tmp_path, monkeypatch):
    from novashield import __main__ as main, gate, webserver
    from novashield.api import host_routes

    served = []
    monkeypatch.setattr(webserver, "serve", lambda *a, **k: served.append(k))
    monkeypatch.delenv("NOVASHIELD_TLS", raising=False)
    monkeypatch.setenv("NOVASHIELD_COOKIE_SECURE", "")
    cert, key = tmp_path / "my.crt", tmp_path / "my.key"
    monkeypatch.setenv("NOVASHIELD_TLS_CERT", str(cert))
    monkeypatch.setenv("NOVASHIELD_TLS_KEY", str(key))
    main.main()
    assert Path(served[-1]["ssl_certfile"]).name == "tls.crt" and Path(served[-1]["ssl_keyfile"]).exists()
    monkeypatch.setenv("NOVASHIELD_TLS_CERT", str(cert))
    main.ensure_certificate(tmp_path)[0].rename(cert)  # the certificate can be read, its key cannot
    main.main()
    assert Path(served[-1]["ssl_certfile"]).name == "tls.crt"
    assert host_routes.own_pin() == gate.tls_pin(Path(served[-1]["ssl_certfile"]).read_bytes()) != gate.tls_pin(cert.read_bytes())  # what agents are given
    monkeypatch.setenv("NOVASHIELD_TLS_CERT", str(cert))
    key.write_text("x")
    main.main()
    assert served[-1] == {"factory": True, "ssl_certfile": str(cert), "ssl_keyfile": str(key)}
