# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Facts every invented machine must keep, checked over many machines.

A detector compares what two commands say about the same thing: the SSH banner with `ssh -V` and `dpkg -l`, the kernel with
the package list, the build date with the uptime. One machine that contradicts itself is enough to tell a honeypot, so these
checks run over a thousand seeds.

The software of a machine comes from one patch level - a snapshot of a real Ubuntu installation on one day
(`honeypatches.levels()`, the one a machine runs is `Identity.patch`). Nothing is drawn on its own.
"""
import calendar
import hashlib
import io
import json
import pickle
import re
import time
from functools import lru_cache

from novashield import honeybox, honeypatches, honeysys

SEEDS = [f"inv{n}" for n in range(1000)]
NOW = time.time()
SHOWN = 5  # failing machines named in a report



@lru_cache(maxsize=None)
def machine(seed: str) -> honeysys.System:
    ident = honeysys.Identity(seed, NOW)  # not the time of the call: it may have rebooted since this file was loaded
    return honeysys.System(ident, honeysys.overlay(seed, "198.51.100.60"), peer="198.51.100.60", terminal=True, now=lambda: NOW)


def run(s: honeysys.System, line: str) -> str:
    return s.run(line) or ""


def check(seeds, problem) -> None:
    """problem(seed) is None for a machine that is fine, else what is wrong with it."""
    bad = [(seed, p) for seed in seeds if (p := problem(seed))]
    assert not bad, f"{len(bad)} of {len(seeds)} machines: " + "; ".join(f"{seed}: {p}" for seed, p in bad[:SHOWN])


def installed(s: honeysys.System) -> dict[str, str]:
    """{package: version} as dpkg-query tells it."""
    out = run(s, "dpkg-query -W -f='${Package} ${Version}\\n'")
    return dict(line.split(" ", 1) for line in out.splitlines() if " " in line)


def deb_of(banner_version: str) -> str:
    """OpenSSH_8.9p1 Ubuntu-3ubuntu0.10 -> 1:8.9p1-3ubuntu0.10 (the Debian version of openssh-server)."""
    upstream, _, ubuntu = banner_version.removeprefix("OpenSSH_").partition(" Ubuntu-")
    return f"1:{upstream}-{ubuntu}"


def test_openssh_is_one_version_everywhere():
    """The banner, `ssh -V`, `sshd`, `dpkg -l` and `dpkg -s` name the same OpenSSH build."""
    def problem(seed):
        s = machine(seed)
        v = s.ident.ssh_version
        banner = s.ident.banner(22).decode().strip()
        if banner != f"SSH-2.0-{v}":
            return f"banner {banner!r}"
        if not run(s, "ssh -V").startswith(f"{v}, OpenSSL "):
            return f"ssh -V {run(s, 'ssh -V')[:60]!r}"
        if v not in run(s, "sshd -V"):
            return f"sshd -V {run(s, 'sshd -V')[:60]!r}"
        deb = deb_of(v)
        pk = installed(s)
        for name in ("openssh-server", "openssh-client", "openssh-sftp-server"):
            if pk.get(name) != deb:
                return f"{name} {pk.get(name)!r} != {deb!r}"
        listed = {f[1]: f[2] for f in (line.split() for line in run(s, "dpkg -l").splitlines()) if len(f) > 2 and f[0] == "ii"}
        if listed.get("openssh-server") != deb:
            return f"dpkg -l openssh-server {listed.get('openssh-server')!r}"
        status = run(s, "dpkg -s openssh-server")
        if "Status: install ok installed" not in status or f"\nVersion: {deb}\n" not in status:
            return f"dpkg -s {status[:80]!r}"
        return None
    check(SEEDS, problem)


def test_the_software_comes_from_one_patch_level():
    """Every package, the kernel, the point release and what the decoy ports say belong to the machine's patch level."""
    def problem(seed):
        s = machine(seed)
        i, p = s.ident, s.ident.patch
        if p not in honeypatches.levels()[i.version_id]:
            return "patch level of another release"
        pk = installed(s)
        old = honeypatches.kernel_packages(i.old_kernel) if i.old_kernel else {}  # still there: `apt upgrade` removes nothing
        wrong = {n: v for n, v in pk.items() if (p["packages"].get(n) or old.get(n)) != v}
        if wrong:
            return f"not from the patch level: {sorted(wrong.items())[:3]}"
        if i.pretty != p["pretty"]:
            return f"{i.pretty!r} on a {p['pretty']!r} patch level"
        if run(s, "uname -r") != f"{p['kernel']}-generic" or pk.get(f"linux-image-{p['kernel']}-generic") is None:
            return f"kernel {run(s, 'uname -r')!r}, patch level {p['kernel']!r}"
        build = pk[f"linux-image-{p['kernel']}-generic"].rsplit(".", 1)[1]
        if not run(s, "uname -v").startswith(f"#{build}-Ubuntu SMP"):
            return f"uname -v {run(s, 'uname -v')[:30]!r} for build {build}"
        mysql = i.banner(3306, NOW)[5:].split(b"\x00", 1)[0].decode()
        if mysql != p["packages"]["mysql-server-8.0"]:
            return f"MySQL greets as {mysql!r}, patch level {p['packages']['mysql-server-8.0']!r}"
        ftp = re.search(r"vsFTPd ([\d.]+)", i.banner(21).decode()).group(1)
        if not p["packages"]["vsftpd"].startswith(ftp + "-"):
            return f"vsFTPd {ftp} greets, patch level {p['packages']['vsftpd']!r}"
        if "nginx" in i.stack and run(s, "nginx -v") != f"nginx version: nginx/{pk['nginx'].split('-')[0]} (Ubuntu)":
            return f"nginx -v {run(s, 'nginx -v')!r} with {pk.get('nginx')!r}"
        return None
    check(SEEDS, problem)


def test_the_timeline_runs_forward():
    """The release came out, then the machine was installed, the kernel built, the patch level's day, the last boot, now."""
    def problem(seed):
        i = machine(seed).ident
        times = {"release": honeysys.RELEASED[i.version_id], "installed": i.installed, "kernel built": i.kernel_built, "patch level": i.patch["date"],
                 "upgrade": i.upgraded, "boot": i.boot(NOW), "now": NOW}
        names = list(times)
        for a, b in zip(names, names[1:]):
            if not times[a] <= times[b]:
                return f"{a} {time.strftime('%Y-%m-%d', time.gmtime(times[a]))} after {b} {time.strftime('%Y-%m-%d', time.gmtime(times[b]))}"
        return None
    check(SEEDS, problem)


def test_the_upgrade_is_its_own_moment():
    """`apt upgrade` ran at some time of its own - not to the second at the boot's time of day, a few days before it."""
    same = [seed for seed in SEEDS if int(machine(seed).ident.boot(NOW) - machine(seed).ident.upgraded) % 86400 == 0]
    assert len(same) <= 2, f"{len(same)} of {len(SEEDS)} machines upgraded at the boot's time of day: {same[:SHOWN]}"


def test_a_stale_list_makes_no_upgrade_from_the_future():
    """Years without a new list: the machines run its newest levels, upgraded at the first reboot some weeks after those came out."""
    later = NOW + 5 * 365 * 86400

    def problem(seed):
        i = honeysys.Identity(seed, now=later)
        if i.patch is None:
            return "no patch level"
        if not i.patch["date"] < i.upgraded <= i.patch["date"] + 22 * 86400 + i.period:
            return f"upgraded {time.strftime('%Y-%m-%d', time.gmtime(i.upgraded))} for the level of {time.strftime('%Y-%m-%d', time.gmtime(i.patch['date']))}"
        return None
    check(SEEDS[:200], problem)


def test_boot_after_boot_the_upgrades_stay_where_they_were():
    """Who comes back after the next reboot finds the same past: an upgrade shown once keeps its time, a new level was
    installed after the boot that did not run it yet, and every upgrade was done before the reboot that runs it."""
    def at(s: honeysys.System, field: str) -> float:
        m = re.search(field + r": (\d{4}-\d\d-\d\d) +(\d\d:\d\d:\d\d)", run(s, "cat /var/log/apt/history.log"))
        return calendar.timegm(time.strptime(f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S"))

    def problem(seed):
        i = honeysys.Identity(seed, now=NOW)
        levels = honeypatches.levels()[i.version_id]
        first, last = int((levels[0]["date"] - i.phase) // i.period), int((NOW - i.phase) // i.period)
        before = None
        for k in range(first, last + 1):
            b = i._boot_at(k)
            j = honeysys.Identity(seed, now=b + 3600)
            day = time.strftime("%Y-%m-%d", time.gmtime(b))
            if j.booted != b:
                return f"boot of {day} not found"
            if j.patch and j.previous:
                s = honeysys.System(j, now=lambda b=b: b + 3600)
                if not j.patch["date"] + 3600 <= j.upgraded == at(s, "Start-Date") < at(s, "End-Date") <= b - 60:
                    return f"boot of {day}: upgrade {j.upgraded} for a level of {j.patch['date']}, history {at(s, 'Start-Date')}-{at(s, 'End-Date')}"
            if j.patch and j.installed != i.installed:
                return f"boot of {day}: installed {j.installed}, now {i.installed}"
            if before and before.patch and j.patch:
                if j.patch["date"] == before.patch["date"]:
                    shown = lambda x: x.previous and (x.previous["date"], x.upgraded)  # noqa: E731 - without a previous level no upgrade is shown
                    if shown(j) != shown(before):
                        return f"boot of {day}: the same level, yet another upgrade or previous level"
                elif not (j.patch["date"] > before.patch["date"] and j.upgraded > before.booted and j.previous
                          and j.previous["date"] >= before.patch["date"]):
                    return f"boot of {day}: level of {j.patch['date']} after {before.patch['date']}, upgraded {j.upgraded}, booted before {before.booted}"
            before = j
        return None
    check(SEEDS[:60], problem)


def test_the_upgrade_comes_right_before_the_first_boot_that_runs_it():
    """`apt upgrade`, then `reboot`: 10 to 50 minutes apart, the admin still in `last`."""
    def problem(seed):
        i = honeysys.Identity(seed, now=NOW)
        k = i._period_of(i.booted)
        while (j := honeysys.Identity(seed, now=i._boot_at(k - 1) + 3600)).patch and j.patch["date"] == i.patch["date"]:
            k -= 1
        if not 600 <= i._boot_at(k) - i.upgraded <= 3000:
            return f"upgraded {i._boot_at(k) - i.upgraded:.0f} s before the first boot of its level"
        b = i._boot_at(k)
        rows = run(honeysys.System(honeysys.Identity(seed, now=b + 3600), now=lambda: b + 3600), "last").splitlines()
        reboot = next(n for n, x in enumerate(rows) if x.startswith("reboot"))
        if not (rows[reboot + 1].startswith(f"root     pts/0        {i.admin}") and " - down " in rows[reboot + 1]):
            return f"nobody in last before the reboot: {rows[reboot:]}"
        return None
    check(SEEDS[:80], problem)


def test_a_list_newer_than_the_boot_is_not_used(monkeypatch):
    """Levels that all came out after the machine's boot cannot be what it runs: then it runs on the values drawn on their own."""
    i = honeysys.Identity("inv0", now=NOW)
    boot = i.boot(NOW)
    levels = {rid: [dict(x, date=int(boot) + 86400) for x in ls] for rid, ls in honeypatches.levels().items()}
    monkeypatch.setattr(honeypatches, "levels", lambda: levels)
    j = honeysys.Identity("inv0", now=NOW)
    assert j.patch is None and j.upgraded == 0.0
    assert j.kernel_release.endswith("-generic") and j.ssh_version.startswith("OpenSSH_")


def test_the_admins_history_runs():
    """What .bash_history says the admin ran is there: no `command not found` for the machine's own tools."""
    def problem(seed):
        s = machine(seed)
        for line in run(s, "cat /root/.bash_history").splitlines():
            if line in ("reboot", "exit") or line.startswith("tail -f"):
                continue  # would end the session or wait
            out = run(machine.__wrapped__(seed), line)
            if "not found" in out:
                return f"{line!r}: {out.splitlines()[0][:60]!r}"
        return None
    check(SEEDS, problem)


def test_what_is_listed_can_be_read():
    """A file `ls` shows in the places a detector looks at first can be opened (logs of the package manager, host keys, /boot)."""
    places = ("/etc/ssh", "/var/log", "/var/log/apt", "/boot", "/root", "/home/ubuntu")

    def problem(seed):
        s = machine(seed)
        for d in places:
            for name in run(s, f"ls -A {d}").split():
                out = run(s, f"cat {d}/{name}")
                if "No such file or directory" in out:
                    return f"{d}/{name} listed but missing"
        return None
    check(SEEDS[:100], problem)  # the same tree on every machine: a hundred suffice


def test_boot_fits_the_running_kernel():
    """/boot: directories are directories, nothing is empty, the kernel's files are as big as kernels and have the time its
    packages give them (the list's, the changelog's: before the compiler ran) or else one after its build,
    the initrd and grub.cfg as old as the upgrade that brought the kernel, and the links point at it - .old at the kernel
    before, which `apt upgrade` leaves installed: in /boot, for dpkg, in grub's menu."""
    def walk(s, d):
        for name in s.listing(d) or []:
            p = f"{d}/{name}"
            yield p
            if s.listing(p) is not None:
                yield from walk(s, p)

    def problem(seed):
        s = machine(seed)
        i, kr, up = s.ident, s.ident.kernel_release, s.ident.kernel_upgraded
        for p in walk(s, "/boot"):
            st = s.stat(p)
            if st is None:
                return f"{p} listed, no stat"
            mode, size, t = st
            if mode.startswith("-") and size == 0:
                return f"{p} empty"
            if not 0 <= t <= NOW:
                return f"{p} from {time.strftime('%Y-%m-%d', time.gmtime(t))}"
        for name in ("vmlinuz", "System.map", "config"):
            mode, size, t = s.stat(f"/boot/{name}-{kr}")
            listed = i.patch.get("vmlinuz") if name == "vmlinuz" else None  # the changelog's time, up to days before the build
            fits = t == listed and i.kernel_built - 7 * 86400 <= t <= i.kernel_built if listed else i.kernel_built <= t <= i.kernel_built + 86400
            if not fits or size < 200_000:
                return f"{name}-{kr}: {size} bytes, {time.strftime('%Y-%m-%d %H:%M', time.gmtime(t))}"
        for p in (f"/boot/initrd.img-{kr}", "/boot/grub/grub.cfg", "/boot"):
            t = s.stat(p)[2]
            if not up <= t <= up + 500 or t > i.boot(NOW):
                return f"{p} at {time.strftime('%Y-%m-%d %H:%M', time.gmtime(t))}, upgrade {time.strftime('%Y-%m-%d %H:%M', time.gmtime(up))}"
        for link in ("vmlinuz", "vmlinuz.old", "initrd.img", "initrd.img.old"):
            of = f"{i.old_kernel['kernel']}-generic" if i.old_kernel and link.endswith(".old") else kr
            if run(s, f"readlink /boot/{link}").strip() != f"{link.removesuffix('.old')}-{of}":
                return f"/boot/{link} -> {run(s, f'readlink /boot/{link}').strip()!r}"
        there = {kr} | ({f"{i.old_kernel['kernel']}-generic"} if i.old_kernel else set())
        for what, cmd in (("/boot", "ls /boot"), ("dpkg", "dpkg -l"), ("grub", "cat /boot/grub/grub.cfg")):
            got = set(re.findall(r"(?:vmlinuz-|linux-image-)(\d\S*-generic)", run(s, cmd)))
            if got != there:
                return f"{what}: kernels {got}, installed {there}"
        if i.old_kernel and not s.stat(f"/boot/initrd.img-{i.old_kernel['kernel']}-generic")[2] < up:
            return "the old kernel's initrd is younger than the new kernel"
        if i.previous and i.previous["kernel"] == i.patch["kernel"] and "linux-image-" in run(s, "cat /var/log/apt/history.log").replace("linux-image-virtual", ""):
            return "an upgrade without a new kernel installs one"
        if not run(s, "ls -ld /boot/efi").startswith("drwx------") or "d" != run(s, "ls -ld /boot/grub/fonts")[:1]:
            return "efi or grub/fonts not a directory as on the disk"
        return None
    check(SEEDS[:100], problem)


def test_ls_lines_up_its_columns():
    """GNU ls makes each column as wide as its widest entry: the names start in one column."""
    s = machine("inv0")
    for d in ("/boot", "/etc", "/", "/usr/bin"):
        rows = [r for r in run(s, f"ls -la {d}").splitlines()[1:]]
        starts = {len(m.group(0)) if (m := re.match(r"\S+ +\d+ root root +\d+ \w{3} [ \d]\d( \d\d:\d\d|  \d{4}) ", r)) else -1 for r in rows}
        assert len(starts) == 1, f"{d}: names start in columns {sorted(starts)}"


# package: (command that tells its version, how the version shows: "up" upstream 2.34.1, "full" the Debian version)
PACKAGE_VERSION_COMMANDS = {
    "git": ("git --version", "up"), "snapd": ("snap version", "full"), "cloud-init": ("cloud-init --version", "full"), "apt": ("apt --version", "num"),
    "perl-base": ("perl -v", "up"), "mysql-server-8.0": ("mysqld --version", "full"), "mysql-client-8.0": ("mysql --version", "full"),
    "postgresql": ("psql --version", "full"), "redis-server": ("redis-cli --version", "up"), "apache2": ("apache2 -v", "up"),
    "nginx": ("nginx -v", "up"), "openssh-client": ("ssh -V", "up"),
    "bash": ("bash --version", "up"), "coreutils": ("ls --version", "up"), "grep": ("grep --version", "up"), "sed": ("sed --version", "up"),
    "tar": ("tar --version", "up"), "gzip": ("gzip --version", "up"), "procps": ("ps --version", "up"), "util-linux": ("lsblk --version", "up"),
    "less": ("less --version", "up"), "nano": ("nano --version", "up"), "tmux": ("tmux -V", "up"), "vim": ("vim --version", "major"),
    "ufw": ("ufw --version", "up"), "sudo": ("sudo -V", "up"), "iptables": ("iptables -V", "up"),
    "curl": ("curl --version", "up"), "wget": ("wget --version", "up"), "rsync": ("rsync --version", "up"), "systemd": ("systemctl --version", "full"),
    "docker.io": ("docker --version", "full"), "dpkg": ("dpkg --version", "num"),
}
# no command of theirs tells the package's version (iproute2 tells a snapshot's name on 20.04, openssl and screen their own way)
NO_VERSION_COMMAND = re.compile(r"base-files|ca-certificates|dash|iproute2|libssl.*|linux-.*|lsb-release|netplan\.io|openssh-s.*|openssl|php.*|postfix|screen|tzdata|vsftpd")


def test_every_package_answers_with_its_version():
    """A package dpkg lists has its command, and the command tells the version dpkg tells."""
    def problem(seed):
        s = machine(seed)
        for name, version in installed(s).items():
            key = "postgresql" if re.fullmatch(r"postgresql-\d+", name) else name
            if key not in PACKAGE_VERSION_COMMANDS:
                if NO_VERSION_COMMAND.fullmatch(key):
                    continue
                return f"{name}: neither a command that tells its version nor known to have none"
            line, how = PACKAGE_VERSION_COMMANDS[key]
            bare = version.split(":", 1)[-1]
            want = bare if how == "full" else re.split(r"[+~]", bare.rsplit("-", 1)[0] if "-" in bare else bare)[0]
            if how == "major":
                want = want.rpartition(".")[0] + " "
            if how == "num":
                want = re.match(r"[\d.]*\d", want).group(0) + " "
            if key == "openssh-client":
                want = bare.split("-")[0]
            out = run(s, line + " 2>&1")
            if want not in out:
                return f"{name} {version}: `{line}` says {out.strip()[:80]!r}"
        for svc in ("nginx", "mysql"):
            if svc not in s.ident.stack and "No such file" not in run(s, f"ls /var/log/{svc} 2>&1"):
                return f"/var/log/{svc} there without {svc}"
        return None
    check(SEEDS[:300], problem)


def test_new_software_comes_with_a_reboot_only():
    """Over a year and a half the kernel, OpenSSH and the packages change only where the machine booted again - and a
    restart of NovaShield in between (the machine built anew at the same moment) changes nothing."""
    day = 86400

    def problem(seed):
        last = None
        for k in range(0, 540, 3):
            t = NOW + k * day
            i = honeysys.identity(seed, now=t)
            if i is not honeysys.identity(seed, now=t + 3600) and i.boot(t) == i.boot(t + 3600):
                return f"built anew within one boot on day {k}"
            again = honeysys.Identity(seed, now=t)  # NovaShield restarted
            if (again.kernel_release, again.ssh_version, again.patch and again.patch["date"]) != (i.kernel_release, i.ssh_version, i.patch and i.patch["date"]):
                return f"day {k}: a restart gives {again.ssh_version}, the running machine {i.ssh_version}"
            now_ = (i.boot(t), i.kernel_release, i.ssh_version)
            if last and now_[1:] != last[1:] and now_[0] == last[0]:
                return f"day {k}: {last[1]} -> {now_[1]} without a reboot"
            last = now_
        return None
    check(SEEDS[:100], problem)


def test_the_patch_levels_are_real_and_safe():
    """Patch levels of each release, oldest first; none with the OpenSSH hole that lets anyone in (CVE-2024-6387)."""
    first_fixed = {"22.04": (0, 10), "24.04": (13, 3)}  # 1:8.9p1-3ubuntu0.10, 1:9.6p1-3ubuntu13.3; 20.04's 8.2p1 was never affected
    need = ("openssh-server", "openssh-client", "openssh-sftp-server", "mysql-server-8.0", "vsftpd", "nginx")
    for rel in honeysys.RELEASES:
        levels = honeypatches.levels()[rel["id"]]
        assert 5 <= len(levels) <= honeypatches.MAX_LEVELS  # ten when chosen anew, more as a kept list grows
        assert [p["date"] for p in levels] == sorted(p["date"] for p in levels)
        for p in levels:
            assert p["pretty"].startswith(f"Ubuntu {rel['id']}") and p["kernel"].startswith(rel["kernel"] + "-")
            assert p["kernel_built"] <= p["date"] < NOW
            assert all(n in p["packages"] for n in need), p["date"]
            if rel["id"] in first_fixed:
                m = re.fullmatch(r"1:[\d.]+p1-3ubuntu(\d+)\.(\d+)", p["packages"]["openssh-server"])
                assert m and tuple(map(int, m.groups())) >= first_fixed[rel["id"]], p["packages"]["openssh-server"]


def test_the_same_seed_is_the_same_machine():
    """Restarting NovaShield must not change a machine: everything above depends on the seed, never on chance."""
    a, b = honeysys.Identity("inv-same"), honeysys.Identity("inv-same")
    assert (a.ssh_version, a.kernel_release, a.kernel_version, a.pretty, a.installed) == (b.ssh_version, b.kernel_release, b.kernel_version,
                                                                                          b.pretty, b.installed)


def test_the_host_key_files_hold_valid_keys():
    """Without the honeypot's own keys (no SSH listener) the .pub files still hold keys ssh-keygen would read."""
    from cryptography.hazmat.primitives.serialization import load_ssh_public_key

    def problem(seed):
        s = machine(seed)
        for kind in ("ed25519", "ecdsa", "rsa"):
            line = run(s, f"cat /etc/ssh/ssh_host_{kind}_key.pub")
            try:
                load_ssh_public_key(" ".join(line.split()[:2]).encode())
            except ValueError as exc:
                return f"{kind}: {exc}"
        return None
    check(SEEDS[:50], problem)


def test_the_upgrade_logs_agree_with_their_files():
    """No log line of the last upgrade is later than its file; term.log names the packages like apt (epoch as %3a, the
    real architecture) and sets up what it unpacked."""
    from datetime import datetime, timezone

    def stamp(text):
        return datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()

    def problem(seed):
        s = machine(seed)
        _, ups = s._upgrade()
        if not ups:
            return None
        for path in ("/var/log/dpkg.log", "/var/log/apt/history.log", "/var/log/apt/term.log"):
            mtime = s.stat(path)[2]
            text = s.read(path)
            times = [stamp(x.replace("  ", " ")) for x in re.findall(r"\d{4}-\d\d-\d\d  ?\d\d:\d\d:\d\d", text)]
            if not times or max(times) > mtime:
                return f"{path}: last line {max(times or [0])} after the file's time {mtime}"
        term = s.read("/var/log/apt/term.log")
        for name, old, new in ups:
            arch = "all" if s._info(name)[1] == "all" else "amd64"
            if f"{name}_{new.replace(':', '%3a')}_{arch}.deb" not in term or f"Setting up {name} ({new}) ..." not in term:
                return f"term.log: {name} {new} not unpacked and set up as apt writes it"
        return None
    check(SEEDS[:200], problem)


GOLDEN_FIELDS = ("hostname", "ip", "cores", "mem_kb", "swap_kb", "mac", "stack", "cpu", "virt", "disk_gb", "iface", "admin", "period", "phase",
                 "machine_id", "version_id")


def test_the_machine_is_what_it_was_before_the_patch_levels():
    """Host name, hardware, addresses, services and reboot rhythm of an installation stay what the honeypot has shown
    so far: the patch levels draw from streams of their own. Values from the version before them."""
    rows = {f"golden{n}": [list(v) if isinstance(v := getattr(honeysys.Identity(f"golden{n}"), f), tuple) else v for f in GOLDEN_FIELDS]
            for n in range(6)}
    assert rows["golden0"] == ["shop-20", "10.27.0.180", 8, 16559246, 0, "52:54:00:d2:db:f6", ["nginx", "php", "mysql"],
                               ["Intel Xeon Processor (Skylake, IBRS)", "GenuineIntel", 6, 85, 4, 2099.998, "16384 KB",
                                "40 bits physical, 48 bits virtual"], ["kvm", "52:54:00", "QEMU", "Standard PC (Q35 + ICH9, 2009)", "vda"], 240,
                               "eth0", "10.8.0.37", 2419200, 1651268, "c121271ff88df9dea4f02b0d0ea96bb9", "22.04"]
    assert hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest() == "d831a12e8697720c78f37091ff0420eebb9c5703d68374e5626096554771137c"


def test_without_a_patch_level_list_the_machine_still_answers(monkeypatch):
    monkeypatch.setattr(honeypatches, "levels", lambda: {})
    seen = set()
    for n in range(400):
        i = honeysys.Identity(f"bare{n}")
        assert i.patch is None and i.upgraded == 0
        if (i.version_id, i.stack) in seen:
            continue
        seen.add((i.version_id, i.stack))
        s = honeysys.System(i, now=lambda: NOW)
        assert s.run("uname -r") == i.kernel_release and s.run("ssh -V 2>&1").startswith(i.ssh_version)
        assert s.run("cat /proc/version").startswith(f"Linux version {i.kernel_release} (")
        sshd = s.run("dpkg-query -W -f '${Version}' openssh-server")
        assert f" *** {sshd} 500" in s.run("apt-cache policy openssh-server")
        for cmd in ("dpkg -l", "apt list --installed", "ls -l /boot", "cat /var/log/apt/history.log", "docker version", "php -v", "nginx -V"):
            out = s.run(cmd + " 2>&1")
            stack = {"docker version": "docker", "php -v": "php", "nginx -V": "nginx"}.get(cmd)
            if stack is None or stack in i.stack:
                assert "not found" not in out and (out or "history.log" in cmd), cmd  # without a patch level there was no upgrade
    assert len(seen) > 10


VERSIONS = ("php -v", "docker version", "docker info", "vim --version | head -3", "apache2 -v", "nginx -V", "head -2 /var/log/cloud-init.log", "dpkg -l | tail -5",
            "apt list --installed | head", "apt-cache policy openssh-server", "tail -3 /var/log/dpkg.log", "ls -l /boot", "uname -a", "lsb_release -a")


def test_the_shell_process_needs_no_file_of_the_program(monkeypatch):
    """The fake shell runs in a process that has no data directory: the machine it gets with a line knows everything."""
    machines = [honeysys.Identity(f"box-{n}") for n in range(40)]
    want = [[honeysys.System(i, honeysys.Overlay(), peer="198.51.100.20").execute(line) for line in VERSIONS] for i in machines]

    def refuse(*a, **k):
        raise AssertionError("read a file")
    for name in ("levels", "published", "running", "keep", "_read", "update_path", "kept_path"):
        monkeypatch.setattr(honeypatches, name, refuse)
    monkeypatch.setattr("novashield.config.get_settings", refuse)
    monkeypatch.setattr(honeysys, "_reported", set())
    for i, answers in zip(machines, want):
        sent = pickle.dumps(honeysys.System(i, honeysys.Overlay(), peer="198.51.100.20"), protocol=5)
        assert len(sent) < 200_000
        sh = honeybox._Loader(io.BytesIO(sent)).load()
        assert [sh.execute(line) for line in VERSIONS] == answers
    assert not honeysys._reported


def test_patterns_for_packages_stay_within_the_budget(monkeypatch):
    monkeypatch.setattr(honeysys, "_reported", set())
    sh = honeysys.System(honeysys.Identity("box-1"), honeysys.Overlay(), peer="198.51.100.20")
    stars = "*a" * 40 + "Q"
    for line in (f"dpkg -S '{stars}'", f"dpkg -l '{stars}'", f"dpkg-query -W '{stars}'", f"apt list '{stars}'", "dpkg -S " + f"'{stars}' " * 45,
                 "docker version --format '" + "{{ " * 1300 + "'", "docker version --format '{{" + " " * 4000 + "'", "dpkg-query -W -f='" + "${" * 1900 + "'"):
        t = time.thread_time()
        sh.execute(line)
        assert time.thread_time() - t < honeysys.LINE_S + 0.5, line[:60]
        assert sh.run("echo still here") == "still here"
    assert not honeysys._reported


def test_nothing_is_below_a_program(monkeypatch):
    monkeypatch.setattr(honeysys, "_reported", set())
    sh = honeysys.System(honeysys.Identity("box-1"), honeysys.Overlay(), peer="198.51.100.20")
    for path in ("/usr/bin/ls/x", "/bin/none/x/y", "/usr/sbin/sshd/ls", "/usr/bin/*/ls"):
        for cmd in ("ls -l", "cat", "stat", "file"):
            assert sh.run(f"{cmd} '{path}'"), (cmd, path)
        assert sh.stat(path) is None and sh.read(path) is None
    assert not honeysys._reported


def test_a_loop_shows_its_own_mistakes_first():
    """apt update writes its errors at the end - what bash says about the head of a loop still comes before its body."""
    sh = honeysys.System(honeysys.Identity("box-1"), honeysys.Overlay(), peer="198.51.100.20")
    for line in ("for i in $(nosuchcmd) a; do apt update; done", "f() { apt update; }; f $(nosuchcmd)"):
        got = sh.run(line)
        assert "nosuchcmd: command not found" in got.splitlines()[0] and "Err:" in got, line


def test_an_upgrade_brings_the_newest_level_that_is_out():
    """apt upgrade fetches what the archive has that day: no level of the list that was out by then is newer."""
    for seed in SEEDS[:300]:
        for days in (0, 40, 120):
            i = honeysys.Identity(seed, NOW - days * 86400)
            if i.patch:
                assert not [x for x in honeypatches.levels()[i.version_id] if i.patch["date"] < x["date"] <= i.booted - honeysys.SETTLED], seed
