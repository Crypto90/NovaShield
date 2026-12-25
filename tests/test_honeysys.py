# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The invented server of the SSH honeypot (honeysys.py): limits, safety and the shell's grammar."""
import ast
import json
import re
import time
from pathlib import Path

import pytest

from novashield import honeypatches, honeysys


def system(seed="unit", ip="198.51.100.20", now=None, terminal=True):
    ident = honeysys.identity(seed)
    return honeysys.System(ident, honeysys.overlay(seed, ip), peer=ip, terminal=terminal, now=now or time.time)


def test_nothing_is_ever_executed():
    """The module maps text to text: no process, no file, no network, no eval."""
    tree = ast.parse(Path(honeysys.__file__).read_text())
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert not imported & {"os", "subprocess", "socket", "shutil", "pathlib", "urllib", "requests", "httpx", "asyncio", "ctypes", "pty"}
    calls = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert not calls & {"eval", "exec", "compile", "open", "__import__"}
    s = system()
    assert s.run("python3 -c 'import os; os.system(\"id\")'").startswith("Command 'python3' not found")
    assert s.run("perl -e 'print 6*7'") == "" and s.run("bash -c 'echo $((6*7))'") == "42"


def test_what_a_visitor_writes_is_limited_and_its_own():
    a, b = system(ip="198.51.100.21"), system(ip="198.51.100.22")
    assert a.run("echo secret > /tmp/mine; cat /tmp/mine") == "secret"
    assert "No such file" in b.run("cat /tmp/mine")  # another address
    assert system(ip="198.51.100.21").run("cat /tmp/mine") == "secret"  # the same one, reconnected
    assert "No such file" in system(seed="other", ip="198.51.100.21").run("cat /tmp/mine")  # another installation
    big = "x" * 3000
    assert "No space left on device" in a.run(f"yes {'y' * 100} > /tmp/big")  # one file: 200 lines of 101 bytes
    for k in range(25):
        a.run(f"echo {big} > /tmp/f{k}")
    assert "No space left on device" in a.run(f"echo {big} > /tmp/f99") and a.ov.size <= honeysys.MAX_TOTAL
    c = system(ip="198.51.100.23")
    out = c.run("for i in " + " ".join(str(k) for k in range(100)) + "; do touch /tmp/t$i; done")
    assert "No space left on device" in out and len(c.ov.files) + len(c.ov.dirs) <= honeysys.MAX_ENTRIES
    assert "Permission denied" not in c.run("rm -rf /tmp/t1") and "No such file" in c.run("ls /tmp/t1")
    assert "Device or resource busy" in c.run("rm -rf /etc") and c.run("cat /etc/hostname").strip() == c.hostname
    assert "dangerous" in c.run("rm -rf /")
    for i in range(honeysys.MAX_VISITORS + 5):  # never more than this many visitors in memory
        honeysys.overlay("crowd", f"10.9.{i // 250}.{i % 250}")
    assert len(honeysys._overlays) <= honeysys.MAX_VISITORS


def test_the_shell_grammar_bots_use():
    s = system(ip="198.51.100.30")
    assert s.run("echo '$HOME' \"$HOME\" $HOME") == "$HOME /root /root"
    assert s.run("cat /nope 2>/dev/null; echo rc=$?") == "rc=1"
    assert s.run("ls /nope 2>&1 | wc -l") == "1"
    assert s.run("echo a; echo b && echo c || echo d") == "a\nb\nc" and s.run("false && echo x || echo y") == "y"
    assert s.run("X=5; echo $((X*2+1)) ${X} ${NOPE:-dflt} ${#X}") == "11 5 dflt 1"
    assert s.run("echo $((2**64)) $((2**200000000)) $((7/2)) $((-7%3))").split() == ["0", "0", "3", "-1"]
    assert "division by 0" in s.run("echo $((1%0))") and "syntax error" in s.run("echo $((1+))")
    assert s.run("echo $(echo $(whoami))") == "root" and s.run("cd /tmp; echo $(cd /; pwd) $(pwd)") == "/ /tmp"
    assert s.run("n=0; while true; do n=$((n+1)); echo $n; done | tail -1") == "20"  # loops end soon
    assert s.run("for x in $(seq 1 500); do echo $x; done | wc -l") == "100"
    assert s.run("cd /etc && ls *release") == "lsb-release\nos-release" and s.run("echo /etc/host*") == "/etc/hostname /etc/hosts"
    assert "unexpected EOF" in s.run("echo 'open") and "syntax error" in s.run("| ls")
    assert s.run("echo hi > /tmp/a b") == "" and s.run("cat /tmp/a") == "hi b"
    assert s.run("printf '%s-%05d\\n' a 42") == "a-00042" and s.run("printf '%999999999s' x") == "x".rjust(999)
    assert s.run("exit") is None


def test_the_clock_runs_and_the_machine_reboots():
    t = [1_800_000_000.0]
    s = system(seed="clock", now=lambda: t[0])
    ident = s.ident
    seen = []
    for _ in range(400):  # a year and a bit
        t[0] += 86400 + 37
        up = ident.uptime(t[0])
        assert 0 < up <= ident.period + 6 * 3600
        seen.append(up)
    assert sum(1 for a, b in zip(seen, seen[1:]) if b < a) >= 3  # it was rebooted
    l1 = [ident.load(t[0] + k * 600)[0] for k in range(30)]
    assert len(set(l1)) > 10 and all(x >= 0 for x in l1)
    m1, m2 = ident.mem(t[0]), ident.mem(t[0] + 5000)
    assert m1["total"] == m2["total"] and m1["used"] != m2["used"]
    assert s.run("date +%s") == str(int(t[0]))


@pytest.mark.parametrize("seed", [f"s{i}" for i in range(30)])
def test_every_invented_machine_is_consistent(seed):
    s = system(seed=seed, ip="198.51.100.40")
    i = s.ident
    assert i.kernel_release.startswith({"20.04": "5.4.", "22.04": "5.15.", "24.04": "6.8."}[i.version_id])
    assert i.ssh_version.split("_")[1][:3] == {"20.04": "8.2", "22.04": "8.9", "24.04": "9.6"}[i.version_id]
    assert i.kernel_built < time.time() and i.installed < i.kernel_built
    assert s.run("hostname -I").split()[0] == i.ip and i.ip.startswith(i.subnet + ".0.")
    if i.hostname.startswith("ip-"):
        assert i.hostname == "ip-" + i.ip.replace(".", "-")
    size, used = i.disk_bytes(time.time())
    assert 0 < used < size
    assert len({honeysys.identity(f"s{k}").hostname for k in range(30)}) > 20


def test_decoy_ports_speak_for_the_same_machine():
    from novashield import honeypot, ssh_honeypot

    a, b = honeysys.identity("decoy-a"), honeysys.identity("decoy-b")
    assert a.banner(22) == f"SSH-2.0-{a.ssh_version}\r\n".encode() and a.banner(2222) == a.banner(22)
    assert a.banner(25) != b.banner(25) and a.hostname.encode() in a.banner(23) and a.pretty.encode() in a.banner(2323)
    pkt = a.banner(3306)
    assert int.from_bytes(pkt[:3], "little") == len(pkt) - 4 and pkt[4] == 10 and b"-0ubuntu0." + a.version_id.encode() in pkt
    assert honeypot.banner(22) == ssh_honeypot.identity().banner(22) and honeypot.banner(8080) is None


def test_every_port_the_machine_speaks_on_gets_its_words():
    """A decoy port says what the machine would say - 2222 too, like 22 (it used to stay silent)."""
    from novashield import honeypot, ssh_honeypot

    speaking = {p for p in range(1, 65536) if honeysys.identity("decoy-a").banner(p)}
    assert speaking <= set(honeypot.BANNERS)
    assert honeypot.banner(2222) == ssh_honeypot.identity().banner(22) == honeypot.banner(22)
    assert honeypot.banner(5900) is None and honeypot.banner(3389) is None


def _mysql_greeting(pkt: bytes) -> tuple[bytes, int, bytes]:
    body = pkt[4:]
    end = body.index(b"\x00", 1)  # after the version
    return body[1:end], int.from_bytes(body[end + 1:end + 5], "little"), body[end + 5:end + 13] + body[end + 32:end + 44]


def test_mysql_greets_every_connection_anew():
    """mysqld sends a new scramble and the next connection id each time: two connections must not look alike."""
    a, now = honeysys.identity("decoy-mysql"), time.time()
    greetings = [_mysql_greeting(a.banner(3306, now)) for _ in range(50)]
    assert len({g[0] for g in greetings}) == 1  # the version stays
    ids = [g[1] for g in greetings]
    assert ids == list(range(ids[0], ids[0] + 50))  # one connection after the other: the next id each
    salts = [g[2] for g in greetings]
    assert len(set(salts)) == len(salts) and all(len(s) == 20 for s in salts)
    assert all(0 < b < 128 and b != ord("$") for s in salts for b in s)
    pkt = a.banner(3306)
    assert int.from_bytes(pkt[:3], "little") == len(pkt) - 4 and pkt.endswith(b"\x00caching_sha2_password\x00")


def test_mysql_connection_ids_follow_the_machines_uptime():
    """The id grows with the uptime even without visitors, starts low after a reboot, and does not repeat after our restart."""
    seed = "decoy-mysql-clock"
    a = honeysys.Identity(seed)
    t = a.boot(time.time()) + 3 * honeysys.DAY
    first = _mysql_greeting(a.banner(3306, t))[1]
    assert first == 8 + int(3 * honeysys.DAY * a.mysql_rate)
    later = _mysql_greeting(a.banner(3306, t + 3600))[1]
    assert later - first == int((3 * honeysys.DAY + 3600) * a.mysql_rate) - int(3 * honeysys.DAY * a.mysql_rate)
    restarted = honeysys.Identity(seed)  # NovaShield restarted: the machine has been up all along
    assert _mysql_greeting(restarted.banner(3306, t + 3600))[1] == later
    reboot = a.boot(t + a.period * 2)
    assert reboot > t
    assert _mysql_greeting(a.banner(3306, reboot + 600))[1] == 8 + int(600 * a.mysql_rate)  # boot() counts from 5 min on
    assert honeysys.Identity(seed).mysql_rate == a.mysql_rate and honeysys.Identity("other").mysql_rate != a.mysql_rate


def _machine_of(release: str, stack: str | None = None) -> honeysys.System:
    for n in range(500):
        i = honeysys.Identity(f"fmt{n}")
        if i.version_id == release and (stack is None or stack in i.stack):
            return honeysys.System(i, now=lambda: time.time())
    raise AssertionError(f"no {release} machine with {stack}")


def test_sbin_commands_live_in_usr_sbin():
    s = _machine_of("22.04")
    assert s.run("which sshd ls ip") == "/usr/sbin/sshd\n/usr/bin/ls\n/usr/sbin/ip"
    assert s.run("type sshd") == "sshd is /usr/sbin/sshd" and s.run("command -v ufw") == "/usr/sbin/ufw"
    assert "sshd" in s.run("ls /usr/sbin").split() and "sshd" not in s.run("ls /usr/bin").split()
    assert int(s.run("ls -l /usr/sbin/sshd").split()[4]) > 500_000


def test_sshd_answers_like_sshd():
    s = _machine_of("24.04")
    assert s.run("sshd 2>&1") == "sshd re-exec requires execution with an absolute path"
    assert "Cannot bind any address." in s.run("/usr/sbin/sshd 2>&1") and s.run("sshd -t 2>&1") == ""


def test_php_7_writes_nts_with_spaces():
    for release, mark in (("20.04", "( NTS )"), ("22.04", "(NTS)")):
        s = _machine_of(release, "php")
        assert s.run("php -v").splitlines()[0].endswith(f") {mark}")


def test_dpkg_details():
    s = _machine_of("22.04")
    assert s.run("dpkg --print-architecture") == "amd64"
    assert s.run("dpkg -s nosuchpkg 2>&1").endswith("Use dpkg --info (= dpkg-deb --info) to examine archive files.")
    files = s.run("dpkg -L openssh-server").split()
    assert "/usr/sbin/sshd" in files and "/usr/share/doc/openssh-server/copyright" in files
    assert s.run("dpkg -L nosuchpkg 2>&1").endswith("Use dpkg --contents (= dpkg-deb --contents) to list archive files contents.")


def test_docker_answers_like_the_installed_release():
    for release, new in (("20.04", False), ("22.04", True)):
        s = _machine_of(release, "docker")
        up = s.run("docker --version").split()[2].rstrip(",")
        full = s.run("dpkg-query -W -f '${Version}' docker.io")
        version = s.run("docker version")
        assert f" Version:           {up}" in version and f" Git commit:        {full}" in version
        assert all(len(x) > 20 and x[20] != " " and x[19] == " " for x in version.splitlines() if ":" in x and not x.rstrip().endswith(":")
                   and "GitCommit" not in x)  # every value at index 20, as docker lines them up
        info = s.run("docker info 2>/dev/null")
        assert f" Kernel Version: {s.run('uname -r')}\n" in info and f" Name: {s.run('hostname')}\n" in info
        assert f" CPUs: {s.run('nproc')}\n" in info and f" Operating System: {s.ident.pretty}\n" in info
        assert (" Cgroup Version: 1\n" in info) == (release == "20.04")
        assert s.run("docker pull nginx").splitlines()[0] == "Using default tag: latest"  # stdout first, then the daemon's error
        assert s.run("docker pull nginx 2>/dev/null") == "Using default tag: latest"
        assert s.run("docker pull nginx:1.25 2>&1").startswith("Error response from daemon: Get ") and s.status == 1
        run = s.run("docker run alpine 2>&1")
        assert run.startswith("Unable to find image 'alpine:latest' locally\ndocker: Error response") and s.status == 125
        assert run.endswith("Run 'docker run --help' for more information" if new else "server misbehaving.\nSee 'docker run --help'.")
        assert s.run("docker foo 2>&1").startswith("docker: unknown command: docker foo" if new else "docker: 'foo' is not a docker command.")


@pytest.mark.parametrize("release", ["20.04", "22.04", "24.04"])
def test_docker_takes_options_with_values(release):
    s = _machine_of(release, "docker")
    for line, image in (("docker run -v /:/mnt --rm -it alpine chroot /mnt sh", "alpine:latest"), ("docker run -itv /:/mnt alpine -v x", "alpine:latest"),
                        ("docker run -d --name web -p80:80 nginx:1", "nginx:1"), ("docker run --privileged --net=host --pid host busybox", "busybox:latest")):
        assert s.run(line + " 2>&1").startswith(f"Unable to find image '{image}' locally"), line
    assert s.run("docker -H unix:///var/run/docker.sock ps").startswith("CONTAINER ID") and s.run("docker container ls") == s.run("docker ps -a")
    assert s.run("docker ps -q | wc -l") == "0" and s.run("docker images --format '{{.Repository}}'") == ""
    up = s.run("docker --version").split()[2].rstrip(",")
    assert s.run("docker version --format '{{.Server.Version}}'") == up == s.run("docker info -f '{{.ServerVersion}}'")
    assert s.run("docker info --format '{{.KernelVersion}}'") == s.run("uname -r")
    assert json.loads(s.run("docker version --format '{{json .}}'"))["Server"]["Version"] == up
    assert s.run("docker ps -a --format 'table {{.ID}}\\t{{.Names}}'").split() == ["CONTAINER", "ID", "NAMES"]
    assert s.run("ctr version").count(s.run("containerd --version").split()[2]) == 2
    assert "can't evaluate field Nope" in s.run("docker info -f '{{.Nope}}' 2>&1")
    assert [x.split()[1] for x in s.run("docker network ls").splitlines()[1:]] == ["bridge", "host", "none"]
    assert s.run("docker volume ls") == "DRIVER    VOLUME NAME"


@pytest.mark.parametrize("release", ["20.04", "22.04", "24.04"])
def test_what_runs_has_its_program(release):
    """The services ps shows are files on the disk, belong to a package and tell the version the client tells."""
    s = _machine_of(release, "docker")
    parts = s.run("docker version")
    assert "/usr/bin/dockerd -H fd://" in s.run("ps aux") and s.run("which dockerd containerd runc") == "/usr/bin/dockerd\n/usr/bin/containerd\n/usr/bin/runc"
    assert s.run("ls /usr/bin/dockerd") == "/usr/bin/dockerd" and s.run("dpkg -S /usr/bin/dockerd") == "docker.io: /usr/bin/dockerd"
    assert s.run("dockerd --version") == s.run("docker --version")
    assert s.run("containerd --version").split()[2] in parts and s.run("runc --version").split()[2] in parts
    assert "is still running" in s.run("dockerd 2>&1")
    s = _machine_of(release, "php")
    v = s.ident.rel["php"]
    assert "php-fpm: master process" in s.run("ps aux") and s.run(f"which php-fpm{v} php{v}") == f"/usr/sbin/php-fpm{v}\n/usr/bin/php{v}"
    assert f"/usr/sbin/php-fpm{v}" in s.run(f"dpkg -L php{v}-fpm").splitlines()
    assert s.run(f"php-fpm{v} -t 2>&1").endswith("test is successful") and "already listen" in s.run(f"php-fpm{v} 2>&1")
    assert s.run(f"php{v} -v") == s.run("php -v") and s.run(f"php-fpm{v} -v").split()[1] == s.run("php -v").split()[1]


def test_cloud_init_ran_at_the_first_boot_and_at_this_one():
    s = _machine_of("24.04")
    rows = s.run("cat /var/log/cloud-init.log").splitlines()
    i, now = s.ident, s.now()
    day = lambda t: time.strftime("%Y-%m-%d %H:%M", time.gmtime(t))  # noqa: E731
    assert len(rows) == 4 and rows[0].startswith(day(i.installed + 8)) and rows[2].startswith(day(i.boot(now) + 8))
    assert all(s.run("cloud-init --version").split()[1] in x for x in rows[2:])
    assert s.stat("/var/log/cloud-init.log")[2] == i.boot(now) + 21


def test_apt_and_dpkg_tell_the_same_in_every_form():
    s = _machine_of("22.04", "nginx")
    pk = s.packages()
    assert f"Version: {pk['nginx']}\n" in s.run("apt show nginx 2>/dev/null") and "SHA256" not in s.run("apt show nginx")
    assert s.run("apt policy nginx") == s.run("apt-cache policy nginx") != ""
    assert f"nginx/jammy-updates,jammy-security,now {pk['nginx']} amd64 [installed]" in s.run("apt search nginx")
    assert [x.split()[0] for x in s.run("apt-cache search '^openssh'").splitlines()] == ["openssh-client", "openssh-server", "openssh-sftp-server"]
    assert s.run("apt-cache search '^bash$'").startswith("bash - ") and s.run("apt-cache search '^ash'") == ""
    assert "0 to remove" in s.run("apt autoremove -y")
    assert s.run("apt remove nginx").endswith("Do you want to continue? [Y/n] Abort.")
    assert s.run("apt-get purge -y nginx").endswith("returned an error code (1)") and s.run("dpkg -s nginx | grep Status") == "Status: install ok installed"
    assert s.run("apt remove nmap").endswith("E: Unable to locate package nmap")
    chosen = dict(x.split() for x in s.run("dpkg --get-selections").splitlines())
    assert {n.split(":")[0] for n in chosen} == set(pk) and set(chosen.values()) == {"install"}
    shell = next(f for f in s.run("dpkg -L bash").splitlines() if f.endswith("/bash") and "bin" in f)
    assert s.run(f"dpkg -S {shell}") == f"bash: {shell}" == s.run(f"dpkg-query -S {shell}")
    kr = s.run("uname -r")
    assert s.run(f"dpkg -S /boot/vmlinuz-{kr}") == f"linux-image-{kr}: /boot/vmlinuz-{kr}" and s.run(f"dpkg -S /boot/config-{kr}").startswith(f"linux-modules-{kr}: ")
    assert s.run("dpkg -S /bin/ls") == "coreutils: /bin/ls" and _machine_of("24.04").run("dpkg -S /usr/bin/ls") == "coreutils: /usr/bin/ls"
    assert s.run("dpkg -S /nowhere 2>&1") == "dpkg-query: no path found matching pattern /nowhere"


def test_lsb_release_takes_its_flags_together():
    s = _machine_of("22.04")
    assert (s.run("lsb_release -cs"), s.run("lsb_release -sr"), s.run("lsb_release -c -s"), s.run("lsb_release --short --id")) == ("jammy", "22.04", "jammy", "Ubuntu")
    assert s.run("lsb_release -sd") == s.ident.pretty and s.run("lsb_release -c") == "Codename:\tjammy"
    assert s.run("lsb_release -a").splitlines()[0] == "No LSB modules are available." and len(s.run("lsb_release -a").splitlines()) == 5
    assert s.run("lsb_release") == "No LSB modules are available."


def test_apt_update_warns_at_the_end():
    s = _machine_of("22.04")
    lines = s.run("apt update").splitlines()
    assert lines[0].startswith("Err:1 ") and lines[-1].startswith("W: ")


def test_a_package_keeps_its_build_date_from_boot_to_boot():
    for stack, name, cmd, pick in (("docker", "docker.io", "docker version", lambda o: [x for x in o.splitlines() if "Built:" in x][0]),
                                   ("php", "php8.1-cli", "php -v", lambda o: o.splitlines()[0]),
                                   ("nginx", "vim", "vim --version", lambda o: o.splitlines()[0]),
                                   ("apache2", "apache2", "apache2 -v", lambda o: o.splitlines()[1])):
        s = _machine_of("22.04", stack)
        seen: dict[str, set[str]] = {}
        end = honeypatches.levels()["22.04"][-1]["date"] + 60 * honeysys.DAY  # the boots of the list's own time, whenever the test runs
        t = end - 460 * honeysys.DAY
        while t < end:
            m = honeysys.System(honeysys.Identity(s.ident.seed, t), now=lambda t=t: t)
            if m.ident.patch:  # before the first patch level of the list there is nothing to compare
                seen.setdefault(m.run("dpkg-query -W -f '${Version}' " + name), set()).add(pick(m.run(cmd)))
            t += 20 * honeysys.DAY
        assert len(seen) > 1 and all(len(x) == 1 for x in seen.values()), seen


def test_apt_knows_the_installed_packages_and_their_sources():
    for release in ("20.04", "22.04", "24.04"):
        s = _machine_of(release, "docker")
        c = s.ident.codename
        sources = s.run("cat /etc/apt/sources.list /etc/apt/sources.list.d/*.sources 2>/dev/null")
        assert f"{c}-security" in sources and ("Types: deb" in sources) == (release == "24.04")
        assert ("keyrings" in s.run("ls /etc/apt").split()) == (release != "20.04")
        docker, sshd = (s.run(f"dpkg-query -W -f '${{Version}}' {n}") for n in ("docker.io", "openssh-server"))
        policy = s.run("apt-cache policy docker.io openssh-server")
        assert f"docker.io:\n  Installed: {docker}\n  Candidate: {docker}\n" in policy and f" *** {sshd} 500\n" in policy
        assert f"{c}-updates/universe amd64 Packages" in policy and f"{c}-security/main amd64 Packages" in policy
        files = s.run("apt-cache policy")
        assert files.startswith("Package files:\n 100 /var/lib/dpkg/status\n") and files.endswith("Pinned packages:")
        assert (" i386 Packages" in files) == (release == "20.04")  # what dpkg --print-foreign-architectures says
        show = s.run("apt-cache show openssh-server")
        assert f"Version: {sshd}\n" in show and "Source: openssh\n" in show and f"_{sshd.split(':')[1]}_amd64.deb\n" in show
        assert show.split("Installed-Size: ")[1].split()[0] == s.run("dpkg -s openssh-server").split("Installed-Size: ")[1].split()[0]
        sums = [show.split(f"{k}: ")[1].split()[0] for k in ("MD5sum", "SHA1", "SHA256", "SHA512")]
        assert [len(x) for x in sums] == [32, 40, 64, 128] and not any(sums[-1].startswith(x) or x.startswith(sums[0]) for x in sums[1:-1])
        assert s.run("apt-cache show nmap 2>&1") == "N: Unable to locate package nmap\nE: No packages found" and s.status == 100
        assert s.run("apt-cache search openssh").splitlines()[0].startswith("openssh-client - ")
        assert s.run("apt-cache search nmap") == ""  # the same packages apt install finds
        assert s.run("apt install nmap").splitlines()[-1] == "E: Unable to locate package nmap"
        assert s.run("apt install openssh-server").splitlines()[3] == f"openssh-server is already the newest version ({sshd})." and s.status == 0


def test_nginx_names_how_it_was_built():
    for release in ("20.04", "22.04", "24.04"):
        s = _machine_of(release, "nginx")
        full = s.run("dpkg-query -W -f '${Version}' nginx")
        out = s.run("nginx -V 2>&1").splitlines()
        assert out[0] == f"nginx version: nginx/{full.split('-')[0]} (Ubuntu)" and out[1] == f"built with {honeysys.OPENSSL[release]}"
        conf = out[3]
        assert conf.startswith("configure arguments: --with-cc-opt='-g -O2 ") and "--conf-path=/etc/nginx/nginx.conf" in conf
        build = re.search(r"/build/nginx-(\w{6})/nginx-", conf)
        assert build and conf.count(build.group(0)) == len(re.findall(r"/build/nginx-\w+/", conf))  # one build directory throughout
        assert (f"/usr/src/nginx-{full} " in conf) == (release == "24.04")


def test_apt_cache_search_takes_words():
    s = _machine_of("22.04")
    assert s.run("apt-cache search SSH server").startswith("openssh-server - ")


def test_programs_show_when_their_package_was_built(monkeypatch):
    """php -v, docker version and the kernel file in /boot show the times the list carries for the level (the changelog's
    time, which Ubuntu's builds take for the build time); cloud-init's log the version out when the machine was installed."""

    made, kernel_file = 1763549516, 1763560000  # 2025-11-19 10:51:56 UTC, some hours later
    levels = {rid: tuple(dict(lv, built={n: made for n in lv["packages"]}, vmlinuz=kernel_file) for lv in ls)
              for rid, ls in honeypatches.levels().items()}
    monkeypatch.setattr(honeypatches, "levels", lambda: levels)
    monkeypatch.setattr(honeypatches, "published", lambda rid, name: ((0, "99.1-0ubuntu1"), (2 ** 40, "99.2-0ubuntu1")))
    now = time.time()

    def machine(part):
        seed = next(f"built{n}" for n in range(3000) if part in honeysys.Identity(f"built{n}", now).stack)
        return honeysys.System(honeysys.Identity(seed, now), now=lambda: now)

    php, docker = machine("php"), machine("docker")
    assert f"(built: {time.strftime('%b %d %Y %H:%M:%S', time.gmtime(made))})" in php.run("php -v")
    assert re.search(r"Built:\s+" + re.escape(time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime(made))), docker.run("docker version"))
    assert php._boot_stat(f"/boot/vmlinuz-{php.ident.kernel_release}")[2] == kernel_file
    assert "Cloud-init v. 99.1-0ubuntu1 running" in php.run("cat /var/log/cloud-init.log")


def test_the_next_reboot_is_known_to_the_second():
    """next_boot(): the moment boot() names the next boot - the SSH banner changes then, not up to a minute later."""
    import random

    r = random.Random(7)
    for n in range(200):
        i = honeysys.Identity(f"nb{n}", 1_790_000_000)
        now = 1_760_000_000 + r.uniform(0, 60_000_000)
        nb = i.next_boot(now)
        assert now < nb and i.boot(nb - 0.5) == i.boot(now) != i.boot(nb), (n, now)


def test_php_tells_about_itself_and_runs_nothing():
    for release in ("20.04", "22.04", "24.04"):
        s = _machine_of(release, "php")
        v = s.run(f"dpkg-query -W -f '${{Version}}' php{s.ident.rel['php']}-cli")
        assert s.run("php -r 'echo 1;'") == "1" and s.run("php -r 'echo \"a b\";'") == "a b" and s.run("php -r 'echo PHP_VERSION;'") == v
        assert "Zend OPcache" in s.run("php -m") and s.run("php nosuch.php") == "Could not open input file: nosuch.php"
        assert s.run("php -r 'echo 6*7;'; php -r 'echo (1+2)*3 - 10;'") == "42-1" and s.run("php -r 'echo ;'; php -r 'echo 1+;'; php -r 'echo 9**99;'") == ""
        assert s.run("php /etc/hostname; php -f /etc/hostname; echo hi | php") == f"{s.ident.hostname}\n{s.ident.hostname}\nhi"
        assert s.run("php -f nosuch.php || echo $?") == "Could not open input file: nosuch.php\n1"
        assert s.run("php -r 'system(\"id\");'; echo '<?php system(\"id\");' > /tmp/x.php; php /tmp/x.php; php < /tmp/x.php") == ""
        assert re.search(r"built: [A-Z][a-z]{2} [ 1-3]\d 20", s.run("php -v"))
