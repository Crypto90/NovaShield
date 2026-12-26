# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The containers of a server: what Docker and Podman are asked, and what the checks say when not all of them could be read."""
import socket
from datetime import date

import pytest

from gate_lab import SHELLS
from novashield import gate, service_alarms
from novashield.scanner import checks, parse
from playbook_lab import Lab

# web publishes a port and has no health check, priv is privileged. The field of an address is HostIP for Docker and Podman. With a name
# it does not know, Docker leaves out the containers it matters for, and Podman ends there, in the middle of the line.
RUNTIME = """case "$1" in
  --version) echo "{product}"; exit 0 ;;
  info) {info} ;;
  version) echo "{version}" ;;
  ps) case "$*" in *-aq*) {list} ;; *Image*) echo img:1 ;; esac ;;
  image) echo "sha256:1|2026-12-01|img:1|" ;;
  inspect)
    web=a1; case "$3" in *{unknown}*) {gives_up} ;; esac
    shift 3; r=0
    for c in "$@"; do case $c in
      $web) echo "/web|img:1|running||0|false|bridge|||||false|0||2026-12-26|sha256:1|0.0.0.0:8080->80/tcp,|0|2026-12-26" ;;
      a2) echo "/priv|img:1|running|healthy|0|true|bridge|||||false|0||2026-12-26|sha256:1||0|2026-12-26" ;;
      *) r=1 ;;
    esac; done; exit $r ;;
esac"""
ABOUT = ("CTR-002", "CTR-004", "CTR-005", "CTR-007", "CTR-009", "CTR-010", "CTR-014")


def runtime(lab, tool, product, unknown="HostIp}", info="exit 0", ids="echo a1; echo a2"):
    gives_up = "printf 'web|img:1|running||0|false|bridge|||||false|0||2026-12-26|sha256:1|'; exit 125" if "podman" in product else "web="
    lab.tool(tool, RUNTIME.format(product=product, version=product.split()[-1], unknown=unknown, gives_up=gives_up, info=info, list=ids))
    if tool == "docker" and not (lab.root / "run/docker.sock").exists():
        s = socket.socket(socket.AF_UNIX)
        s.bind(str((lab.root / "run/docker.sock").relative_to(lab.root)))


def report(lab):
    text = gate.files()["collect.sh"]
    part = text[text.index("sec containers\n"):text.index('has kubelet && echo "k8s=kubelet"')]
    r = lab.sh("export PATH=/bin\nhas() { command -v \"$1\" >/dev/null 2>&1; }\nlim() { shift; \"$@\"; }\nsec() { echo \"@@NS:$1\"; }\nsec sshd\n" + part)
    return parse.parse_all(r.stdout)[0]


def results(facts):
    return {r.check_id: r for r in checks.containers(checks.Context(kind="linux", facts=facts, today=date(2026, 12, 26)))}


@pytest.fixture
def lab(tmp_path, monkeypatch, request):
    monkeypatch.chdir(tmp_path)  # (the path of a socket has a limit)
    lab = Lab(tmp_path, getattr(request, "param", "sh"))
    return lab


@pytest.mark.parametrize("lab", SHELLS, indirect=True)
@pytest.mark.parametrize("tool,product,unknown", [
    ("docker", "Docker version 29.1.3", "HostIp}"), ("podman", "podman version 4.9.3", "HostIp}"), ("podman", "podman version 5.8.0", "HostIp}"),
    ("podman", "podman version 3.4.4", ".State.Health}"), ("docker", "podman version 4.9.3", "HostIp}"),
])
def test_every_container_is_read(lab, tool, product, unknown):
    runtime(lab, tool, product, unknown)
    facts = report(lab)
    d = facts["containers"]
    assert [(c["name"], c["privileged"], c["ports"], c["health"]) for c in d["containers"]] == [("web", False, ["0.0.0.0:8080->80/tcp"], ""), ("priv", True, [], "healthy")]
    assert d["unread"] == [] and results(facts)["CTR-002"].evidence == "priv" and results(facts)["CTR-009"].status == "pass"


def test_podman_that_answers_for_docker_is_asked_once(lab):
    for tool in ("podman", "docker"):
        runtime(lab, tool, "podman version 4.9.3")
    d = report(lab)["containers"]
    assert list(d["runtimes"]) == ["podman"] and len(d["containers"]) == 2


def test_a_container_that_is_gone_meanwhile(lab):
    ids = f"echo a1; echo a2; [ -e {lab.root}/asked ] || echo a9; touch {lab.root}/asked"
    runtime(lab, "docker", "Docker version 29.1.3", ids=ids)
    d = report(lab)["containers"]
    assert [c["name"] for c in d["containers"]] == ["web", "priv"] and d["unread"] == []


@pytest.mark.parametrize("why", [{"info": "exit 1"}, {"ids": "exit 124"}, {"ids": "echo a1; echo a9"}, {"ids": "echo a1", "unknown": "HostIP}"}])
def test_nothing_found_among_containers_nobody_could_read_is_unknown(lab, why):
    runtime(lab, "docker", "Docker version 29.1.3", **why)
    facts = report(lab)
    found = results(facts)
    assert facts["containers"]["unread"] == ["docker"]
    assert {found[c].status for c in ABOUT} == {"na"} and "docker did not answer" in found["CTR-002"].detail


def test_what_was_found_stays(lab):
    runtime(lab, "docker", "Docker version 29.1.3", ids="echo a2; echo a9")
    found = results(report(lab))
    assert found["CTR-002"].status == "fail" and found["CTR-009"].status == "na"


@pytest.mark.parametrize("port,public", [
    ("0.0.0.0:8080->80/tcp", True), ("[::]:8080->80/tcp", True), (":::8080->80/tcp", True), (":8080->80/tcp", True), ("0.0.0.0:8000-8010->8000-8010/udp", True),
    ("127.0.0.1:8080->80/tcp", False), ("::1:8080->80/tcp", False), ("[::1]:8080->80/tcp", False), ("192.0.2.7:8080->80/tcp", False),
    ("[2001:db8::7]:8080->80/tcp", False), ("2001:db8::7:8080->80/tcp", False), ("80/tcp", False),
])
def test_a_port_published_on_every_address(port, public):
    assert checks._public_ports({"ports": [port]}) == [port] * public


def test_a_line_that_ends_in_the_middle(lab):
    """A collector before 0.6.4 asked Podman for a name it does not know: the first container with a port was the last in the report."""
    cut = "ctr=podman|web|img:1|running||0|false|bridge|private||||false|0||2026-12-26 01:35:52 +0000 UTC|c346d1|"
    for line in (cut, cut + "img=podman|c346d1|2026-12-26 01:35:52 +0000 UTC|img:1|img@sha256:8b"):
        d = parse.parse_containers(["runtime=podman|4.9.3", line])
        assert d["containers"] == [] and d["unread"] == ["podman"]


def test_alarms_and_a_list_that_is_not_complete():
    """A container the list names is judged as always. One that is missing may be there all the same."""
    sick, old = {"name": "db", "state": "restarting", "restarts": 3}, {"ctr": {"web": 0}}
    for part, seen, whole in (({"unread": ["podman"]}, True, False), ({"unread": []}, True, True), ({"runtimes": {"podman": "unreachable"}}, False, False)):
        found, kinds = service_alarms._found({"containers": {"runtimes": {"podman": "4.9.3"}, "containers": [sick], **part}}, old, {}, 0.0)
        assert list(found) == ["container:db"] * seen and kinds == ("container:",) * whole


@pytest.mark.parametrize("mounts,status,severity", [
    ("/:/host:true;", "fail", "high"), ("/:/host:false;", "pass", "medium"), ("/etc/:/host:true;", "fail", "medium"), ("/etc:/a:true;/:/b:true;", "fail", "high"),
    (":/run:true;", "pass", "medium"), ("/srv/data:/data:true;", "pass", "medium"), ("", "pass", "medium"),
])
def test_host_paths_a_container_can_write_to(mounts, status, severity):
    line = f"ctr=docker|/evil|img:1|running||0|false|bridge|||{mounts}||false|0||2026-12-26|sha256:1||0|2026-12-26"
    r = results({"containers": parse.parse_containers(["runtime=docker|29.1.3", line])})["CTR-009"]
    assert (r.status, r.severity) == (status, severity) and (not mounts or status == "pass" or "evil: /" in r.evidence)
