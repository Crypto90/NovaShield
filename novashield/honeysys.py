# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The invented server behind the SSH honeypot's fake shell.

Every installation - and every sensor server - is a different machine. Host name, Ubuntu release, kernel, OpenSSH,
hardware, addresses and the reboot rhythm are derived from its own SSH host key, so no value is shared between
installations. The clock runs, the machine reboots now and then, load and memory move, and every command reads the
same facts: `uptime`, /proc/uptime, `w` and the login banner agree, so do `free`, /proc/meminfo and `top`, `df` and
`mount`, `ip a` and `hostname -I`, `ps` and `ss`.

What a visitor writes (`echo x > /tmp/y`, touch, mkdir, cp, mv, rm, chmod) is kept in memory for that address only,
with tight limits, so it is still there when an agent reconnects for its next command.

Nothing is executed, fetched or written to disk: this module maps a command line to text. Interpreters are "not
installed"; arithmetic in `$((...))` is evaluated by a small integer parser, never by Python.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import logging
import math
import re
import secrets
import time
import traceback
from collections import OrderedDict, deque
from typing import Any, Callable, Iterable

from . import honeymatch, honeypatches, honeyworld

log = logging.getLogger("novashield.honeysys")

OUT_MAX = 24000
# What one command line may use, loops, pipes, searches and everything it starts included: commands, characters of text handled
# on the way, seconds of CPU time. After that the answer is "Killed". (honeybox.py adds the limits of a process of its own.)
LINE_COMMANDS, LINE_TEXT, LINE_S = 2000, 4_000_000, 2.0
ARG_WORDS, ARG_TEXT = 10_000, 131_072  # words and characters after the name of a command
MAX_NEST = 30  # loops, $(...), bash -c in each other
ENV_MAX = 32768  # characters in all variables, and in the history
DAY = 86400
# the kernel's compiler when no patch level tells it (its Debian version), and the release's binutils
KERNEL_GCC = {"20.04": "9.4.0-1ubuntu1~20.04.2", "22.04": "11.4.0-1ubuntu1~22.04", "24.04": "13.3.0-6ubuntu2~24.04"}
BINUTILS = {"20.04": "2.34", "22.04": "2.38", "24.04": "2.42"}
RELEASED = honeypatches.RELEASED  # the day each release came out
CLOUD_INIT_GA = {"20.04": "20.1-10-g71af48df-0ubuntu5", "22.04": "22.1-14-g2e17a0d6-0ubuntu1~22.04.5", "24.04": "24.1.3-0ubuntu3"}

# --------------------------------------------------------------------------- the machine

RELEASES = (
    {"id": "20.04", "pretty": ("Ubuntu 20.04.6 LTS",), "code": "focal", "name": "Focal Fossa", "kernel": "5.4.0", "abi": (182, 216),
     "base": 1713225600, "build": 20, "preempt": "", "ssh": ("OpenSSH_8.2p1 Ubuntu-4ubuntu0.11", "OpenSSH_8.2p1 Ubuntu-4ubuntu0.12"),
     "php": "7.4", "pg": "12", "perl": "30",
     "sshd": "/usr/sbin/sshd -D", "cron": "/usr/sbin/cron -f", "procps": "3.3.16", "bash": "5.0.17(1)-release"},
    {"id": "22.04", "pretty": ("Ubuntu 22.04.4 LTS", "Ubuntu 22.04.5 LTS"), "code": "jammy", "name": "Jammy Jellyfish", "kernel": "5.15.0",
     "abi": (101, 131), "base": 1707782400, "build": 10, "preempt": "",
     "ssh": ("OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.11", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.13"),
     "php": "8.1", "pg": "14",
     "perl": "34", "sshd": "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "cron": "/usr/sbin/cron -f -P", "procps": "3.3.17",
     "bash": "5.1.16(1)-release"},
    {"id": "24.04", "pretty": ("Ubuntu 24.04.1 LTS", "Ubuntu 24.04.2 LTS", "Ubuntu 24.04.3 LTS"), "code": "noble", "name": "Noble Numbat",
     "kernel": "6.8.0", "abi": (40, 64), "base": 1721001600, "build": 0, "preempt": " PREEMPT_DYNAMIC",
     "ssh": ("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.8", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.11"),
     "php": "8.3", "pg": "16",
     "perl": "38", "sshd": "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "cron": "/usr/sbin/cron -f -P", "procps": "4.0.4",
     "bash": "5.2.21(1)-release"},
)
# What sshd offers when a connection starts (its KEXINIT), by OpenSSH version and in sshd's order: read from the sshd of Ubuntu's
# own packages with its default configuration and the host keys an Ubuntu server has (RSA, ECDSA, Ed25519). Every patch level of
# a release says the same. A scanner reads these lists before it tries a single password.
_SSHD_KEX = ("curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
             "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
             "diffie-hellman-group14-sha256")
_SSHD_SNTRUP = ("sntrup761x25519-sha512@openssh.com",)
_SSHD_KEYS = ("rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519")  # in the order of sshd's HostKey files
_SSHD_REST = {
    "cipher": ("chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"),
    "mac": ("umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
            "hmac-sha1-etm@openssh.com", "umac-64@openssh.com", "umac-128@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"),
    "compression": ("none", "zlib@openssh.com"),
}
SSHD_OFFERS: dict[tuple[int, int], dict[str, tuple[str, ...]]] = {
    (8, 2): {"kex": _SSHD_KEX, "host_key": _SSHD_KEYS[:2] + ("ssh-rsa",) + _SSHD_KEYS[2:], **_SSHD_REST},  # the last with SHA-1 signatures
    (8, 9): {"kex": _SSHD_KEX[:5] + _SSHD_SNTRUP + _SSHD_KEX[5:], "host_key": _SSHD_KEYS, **_SSHD_REST},
    (9, 6): {"kex": _SSHD_SNTRUP + _SSHD_KEX, "host_key": _SSHD_KEYS, **_SSHD_REST},
}


def sshd_offers(ssh_version: str) -> dict[str, tuple[str, ...]]:
    """The lists the sshd of a version ("OpenSSH_8.9p1 Ubuntu-3ubuntu0.13") offers: kex, host_key, cipher, mac and compression.
    A version that is not recorded gets those of the last one before it."""
    v = tuple(map(int, re.findall(r"\d+", ssh_version)[:2]))
    known = sorted(SSHD_OFFERS)
    return SSHD_OFFERS[max((k for k in known if k <= v), default=known[0])]


CPUS = (  # model name, vendor, family, model, stepping, MHz, cache, address sizes
    ("Intel Xeon Processor (Skylake, IBRS)", "GenuineIntel", 6, 85, 4, 2099.998, "16384 KB", "40 bits physical, 48 bits virtual"),
    ("Intel Xeon Processor (Cascadelake)", "GenuineIntel", 6, 85, 6, 2194.842, "16384 KB", "46 bits physical, 48 bits virtual"),
    ("Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz", "GenuineIntel", 6, 85, 7, 2992.968, "36608 KB", "46 bits physical, 48 bits virtual"),
    ("Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz", "GenuineIntel", 6, 79, 1, 2399.996, "35840 KB", "46 bits physical, 48 bits virtual"),
    ("AMD EPYC 7282 16-Core Processor", "AuthenticAMD", 23, 49, 0, 2794.748, "512 KB", "40 bits physical, 48 bits virtual"),
    ("AMD EPYC-Rome Processor", "AuthenticAMD", 23, 49, 0, 2445.406, "512 KB", "40 bits physical, 48 bits virtual"),
    ("AMD EPYC-Milan Processor", "AuthenticAMD", 25, 1, 1, 2445.404, "512 KB", "40 bits physical, 48 bits virtual"),
    ("AMD EPYC 9454P 48-Core Processor", "AuthenticAMD", 25, 17, 1, 2749.998, "1024 KB", "52 bits physical, 57 bits virtual"),
)
ROLES = ("web", "app", "api", "srv", "node", "prod", "www", "vm", "backend", "shop", "host", "data", "cloud", "edge")
CITIES = ("fra", "ams", "nbg", "fsn", "hel", "par", "lon", "waw", "vie", "zrh", "nyc", "sfo", "tor", "sgp", "muc", "ber", "dus", "ham")
VIRT = (("kvm", "52:54:00", "QEMU", "Standard PC (i440FX + PIIX, 1996)", "vda"), ("kvm", "52:54:00", "QEMU", "Standard PC (Q35 + ICH9, 2009)", "vda"),
        ("kvm", "fa:16:3e", "OpenStack Foundation", "OpenStack Nova", "vda"), ("vmware", "00:50:56", "VMware, Inc.", "VMware Virtual Platform", "sda"),
        ("microsoft", "00:15:5d", "Microsoft Corporation", "Virtual Machine", "sda"))
STACKS = (("nginx", "php", "mysql"), ("nginx", "docker"), ("apache2", "mysql"), ("nginx", "postgres", "redis"), ("docker",),
          ("nginx", "php", "mysql", "redis"), ("apache2", "php", "mysql"))


def _r(seed: str, *what: Any):
    return honeyworld.rng(seed, *what)


def _hostname(r, ip: str, cores: int, mem_gb: int, cloud: bool) -> str:
    role, city, n, w = r.choice(ROLES), r.choice(CITIES), r.randint(1, 24), r.choice(honeyworld.HOST_WORDS)
    style = r.randrange(9)
    if style in (4, 5) and not cloud:  # cloud-provider names only on the hypervisor those providers use
        style = 0
    return (f"{role}{n:02d}", f"{role}-{n:02d}", f"{w}-{role}", f"{role}-{city}{r.randint(1, 3)}",
            "ip-" + ip.replace(".", "-"), f"ubuntu-s-{cores}vcpu-{mem_gb}gb-{city}{r.randint(1, 3)}-01",
            f"vps{r.randint(100000, 999999)}", f"{w}{r.randint(1, 9)}", f"{w}-{city}-{n:02d}")[style]


SETTLED = 26 * 3600  # a level's packages are all out this long after the start of its day; an upgrade starts up to 50 minutes before its boot


BUILT = ("vim", "docker.io", "apache2")  # packages whose programs tell when they were built (and PHP, whose name has its version)


def _some_days_before(day: int, name: str, version: str) -> int:
    """A build time where no list has one: the same for a package version on every boot."""
    h = int(hashlib.md5(f"{name}:{version}".encode(), usedforsecurity=False).hexdigest()[:8], 16)
    return day - (3 + h % 20) * DAY - (h >> 8) % DAY


class Identity:
    """One invented server. Everything is derived from the seed; time-dependent values from the seed and the clock."""

    def __init__(self, seed: str, now: float | None = None, keep: bool = False) -> None:
        self.seed = seed
        r = _r(seed, "identity")
        rel = self.rel = r.choice(RELEASES)
        self.version_id, self.codename = rel["id"], rel["code"]
        # Drawn as always, so that every value after them (host name, hardware, addresses) stays what an installation
        # has shown so far. The software itself comes from the machine's patch level, chosen at the end (_software).
        drawn = {"pretty": r.choice(rel["pretty"]), "ssh": r.choice(rel["ssh"]), "abi": r.randint(*rel["abi"])}
        drawn["built"] = rel["base"] + (drawn["abi"] - rel["abi"][0]) * 11 * DAY + r.randint(0, 5 * DAY)
        drawn["installed"] = drawn["built"] - r.randint(40, 420) * DAY
        cpu = self.cpu = r.choice(CPUS)
        self.cores = r.choice((2, 2, 4, 4, 4, 6, 8))
        mem_gb = self.mem_gb = {2: r.choice((2, 4)), 4: r.choice((8, 8, 16)), 6: 16, 8: r.choice((16, 32))}[self.cores]
        self.mem_kb = mem_gb * 1024 * 1024 - r.randint(150_000, 240_000)
        self.swap_kb = r.choice((0, 0, 0, 2097148, 4194300))
        v = self.virt = r.choice(VIRT)
        self.disk_gb = r.choice({2: (25, 40, 50, 80), 4: (80, 80, 100, 160), 6: (160, 240), 8: (160, 240, 320)}[self.cores])
        self.disk = v[4]
        self.iface = r.choice(("eth0", "eth0", "ens3", "ens18", "enp1s0"))
        self.subnet = honeyworld.net(seed)
        self.ip = f"{self.subnet}.0.{honeyworld.own_host(seed)}"
        self.gateway = f"{self.subnet}.0.1"
        self.mac = v[1] + "".join(f":{r.randrange(256):02x}" for _ in range(3))
        self.hostname = _hostname(r, self.ip, self.cores, mem_gb, v[0] == "kvm")
        self.machine_id = hashlib.sha256(f"{seed}:machine-id".encode()).hexdigest()[:32]
        self.admin = r.choice((f"10.8.0.{r.randint(2, 40)}", f"192.168.{r.choice((0, 1, 2, 10, 178))}.{r.randint(2, 250)}",
                               f"172.{r.randint(16, 31)}.{r.randint(0, 255)}.{r.randint(2, 250)}"))
        self.stack = r.choice(STACKS)
        self.period = r.randint(19, 96) * DAY
        self.phase = r.randrange(self.period)
        self.load_base = r.uniform(0.02, 0.12) * self.cores
        self.load_phase = r.uniform(0, 6.3)
        self.mem_used = r.uniform(0.11, 0.38)
        self.disk_used = r.uniform(0.09, 0.47)
        self.disk_growth = r.uniform(2, 60) * 1024 ** 2  # bytes a day
        self.mysql_rate = _r(seed, "mysql").uniform(0.2, 20) / 60  # the other clients' connections a second (own stream: the rest stays)
        self._mysql_boot, self._mysql_id = 0.0, 0
        self.host_keys: dict[str, str] = {}  # kind (ed25519, ecdsa, rsa) -> "type base64" of the honeypot's real host keys
        self._software(time.time() if now is None else now, drawn, keep)
        # What the patch level lists say beyond the machine's own level. Worked out here: the process of the fake shell
        # (honeybox.py) gets the machine with every line and never reads a file of NovaShield's.
        levels = honeypatches.levels().get(self.version_id) or ()
        self.built = {n: self._built(levels, n, self.patch["packages"][n]) for n in (*BUILT, f"php{rel['php']}-cli") if self.patch and n in self.patch["packages"]}
        came = [v for day, v in honeypatches.published(self.version_id, "cloud-init") if day <= self.installed]
        self.first_cloud_init = came[-1] if came else CLOUD_INIT_GA[self.version_id]  # the newest out by the installation, else the one the release came with

    def _built(self, levels: Any, name: str, version: str) -> int:
        """When a package version was built: as a level that has it says, else some days before the first level that has it."""
        known = [lv for lv in (self.patch, *levels) if lv and lv["packages"].get(name) == version]
        made = next((lv["built"][name] for lv in known if name in lv.get("built", {})), None)
        if made is not None:
            return made
        return _some_days_before(next((lv["date"] for lv in levels if lv["packages"].get(name) == version), self.patch["date"] if self.patch else self.kernel_built), name, version)

    def _software(self, now: float, drawn: dict[str, Any], keep: bool) -> None:
        """Kernel, OpenSSH, point release and every package version: one patch level. The admin runs `apt upgrade`, then
        reboots: a level arrives minutes before the first boot that runs it, never while a boot goes on.
        keep: what the machine showed last is kept (honeypatches.running) and binds what it shows next, whatever list is in
        use by then: the same boot shows the same, a later one never an older level nor an upgrade it had not seen yet."""
        self.booted = boot = self.boot(now)  # the boot this software runs since: identity() builds the machine again after the next one
        kept = honeypatches.running(self.seed, self.version_id) if keep else None
        if kept and kept.boot > boot:  # the clock is behind what it was: worked out from the list alone, what is kept stays for later
            kept, keep = None, False
        if kept is None or kept.boot != boot:
            levels = sorted(honeypatches.levels().get(self.version_id) or (), key=lambda x: x["date"])
            ran = self._ran(levels, boot)
            if kept and (ran is None or ran["date"] <= kept.level["date"]):  # nothing newer (or no usable list): it goes on as it was
                kept = kept._replace(boot=boot)
            elif ran is None:  # no level older than this boot: the values drawn on their own, as before the patch levels
                return self._drawn(drawn)
            else:
                kept = self._upgraded(levels, boot, ran, kept)
            if keep:
                honeypatches.keep(self.seed, self.version_id, kept)
        _, p, self.previous, self.upgraded, self.kernel_upgraded, self.old_kernel, self.old_kernel_upgraded = kept
        self.patch = p
        pk = p["packages"]
        self.pretty = p["pretty"]
        upstream, _, debian = pk["openssh-server"].split(":", 1)[1].partition("-")
        self.ssh_version = f"OpenSSH_{upstream} Ubuntu-{debian}"
        self.kernel_release = f"{p['kernel']}-generic"
        self.kernel_built, self.kernel_host, self.kernel_gcc = p["kernel_built"], p["host"], p["gcc"]
        # installed before any level a list may carry, on a day of its own: the one drawn so far where it fits. It depends on
        # nothing that changes, so the files of the installation keep their times whatever the machine runs
        lo, hi = RELEASED[self.version_id] + 14 * DAY, honeypatches.OLDEST[self.version_id] - 30 * DAY
        self.installed = drawn["installed"] if lo <= drawn["installed"] < hi else _r(self.seed, "installed").randrange(lo, hi)
        self.kernel_version = p["uts"]  # the kernel's own build stamp: #140-Ubuntu SMP Wed Dec 18 17:59:53 UTC 2024

    def _upgraded(self, levels: list[dict[str, Any]], boot: float, p: dict[str, Any], kept: honeypatches.Running | None) -> honeypatches.Running:
        """The machine at a boot that runs level p, newer than the one kept: which boots before it ran p, its kernel and the
        kernel before that. Up to the boot kept it ran what is kept, whatever the list says now."""
        since = self._period_of(kept.boot) + 1 if kept else None

        def before(k: int) -> dict[str, Any] | None:  # the level the boot before the k-th ran
            x = self._ran(levels, self._boot_at(k - 1)) if k != since else None
            return kept.level if kept and (x is None or x["date"] < kept.level["date"]) else x

        def first(k: int, what: str) -> int:  # the first boot in a row that ran the same (date: level, kernel) as the k-th
            x = self._ran(levels, self._boot_at(k))
            while k != since and (y := before(k)) and y[what] == x[what]:
                k -= 1
            return k

        def upgrade(k: int) -> float:  # the `apt upgrade` right before the k-th boot, which runs its level for the first time
            return self._boot_at(k) - _r(self.seed, "upgrade", k).randint(600, 3000)

        k = first(self._period_of(boot), "date")
        previous = before(k)
        n = first(k, "kernel")
        old = before(n)
        if kept and p["kernel"] == kept.level["kernel"]:
            return kept._replace(boot=boot, level=p, previous=previous, upgraded=upgrade(k))
        old_since = 0.0 if old is None else kept.kernel_upgraded if kept and old["kernel"] == kept.level["kernel"] else upgrade(first(n - 1, "kernel"))
        return honeypatches.Running(boot, p, previous, upgrade(k), upgrade(n), old, old_since)

    def upgrade_end(self, start: float) -> float:
        """When an `apt upgrade` was done: some minutes later, and before the reboot (ten minutes after its start, or more)."""
        return start + _r(self.seed, "upgrade-end", int(start)).randint(110, 440)

    def _drawn(self, drawn: dict[str, Any]) -> None:
        """Without a usable patch level: the values drawn on their own, as before the patch levels."""
        rel = self.rel
        self.patch, self.previous, self.upgraded = None, None, 0.0
        self.old_kernel, self.kernel_upgraded, self.old_kernel_upgraded = None, 0.0, 0.0
        self.pretty, self.ssh_version, abi = drawn["pretty"], drawn["ssh"], drawn["abi"]
        self.kernel_release = f"{rel['kernel']}-{abi}-generic"
        self.kernel_built, self.installed = drawn["built"], drawn["installed"]
        self.kernel_host, self.kernel_gcc = f"buildd@lcy02-amd64-{_r(self.seed, 'b').randint(10, 99):03d}", KERNEL_GCC[self.version_id]
        build = abi + rel["build"]
        b = time.gmtime(self.kernel_built)
        self.kernel_version = (f"#{build}-Ubuntu SMP{self.rel['preempt']} {time.strftime('%a %b', b)} {b.tm_mday:>2} "
                               f"{time.strftime('%H:%M:%S UTC %Y', b)}")

    def package(self, name: str) -> str | None:
        """Version of an installed package on this machine (from its patch level), None if it is not there."""
        return self.patch["packages"].get(name) if self.patch else None

    # ------------------------------------------------------------- what changes with time

    def _boot_at(self, k: int) -> float:
        """The k-th boot of the machine's rhythm (one a period, at some hour of the period's first day)."""
        return float(self.phase + k * self.period + _r(self.seed, "boot", k).randint(0, 5 * 3600))

    def _period_of(self, boot: float) -> int:
        """The k of _boot_at(k)."""
        return int((boot - self.phase) // self.period)

    def boot(self, now: float) -> float:
        k = int((now - self.phase) // self.period)
        for kk in (k, k - 1, k - 2):
            t = self._boot_at(kk)
            if t <= now - 300:
                return t
        return now - 3600.0

    def _ran(self, levels: list[dict[str, Any]], boot: float) -> dict[str, Any] | None:
        """The level of a list (oldest first) that a boot runs: the newest that was out when the admin ran `apt upgrade`, minutes
        before it. Later boots never run an older one. None: every level came out after the boot, or just before it."""
        due = [x for x in levels if x["date"] + SETTLED <= boot]
        return due[-1] if due else None

    def next_boot(self, now: float) -> float:
        """When boot() next names another boot: 300 s after the next boot of the rhythm (it counts once it is that old)."""
        b = self.boot(now)
        k = self._period_of(b)
        nxt = next(t for t in (self._boot_at(k + 1), self._boot_at(k + 2)) if t > b)
        return nxt + 300

    def up_for(self, now: float) -> float:
        """Seconds until the machine goes down for its next reboot; 0 or less while it reboots: nobody is logged in then."""
        return self.next_boot(now) - 300 - now

    def uptime(self, now: float) -> float:
        return now - self.boot(now)

    def _load_at(self, t: float) -> float:
        wave = 1 + 0.55 * math.sin(t / 26000 + self.load_phase) + 0.25 * math.sin(t / 2300 + 2 * self.load_phase)
        noise = _r(self.seed, "load", int(t // 60)).random()
        return max(0.0, self.load_base * wave + noise * self.load_base * 0.8)

    def load(self, now: float) -> tuple[float, float, float]:
        l1 = self._load_at(now)
        l5 = sum(self._load_at(now - 60 * i) for i in range(5)) / 5
        l15 = sum(self._load_at(now - 60 * i) for i in range(0, 15, 2)) / 8
        return round(l1, 2), round(l5, 2), round(l15, 2)

    def mem(self, now: float) -> dict[str, int]:
        """kB, like /proc/meminfo."""
        total = self.mem_kb
        up_days = self.uptime(now) / DAY
        used = int(total * (self.mem_used + 0.025 * math.sin(now / 7000 + self.load_phase)))
        cache = int(total * min(0.55, 0.12 + 0.012 * up_days))
        buffers = int(total * 0.012)
        shared = int(total * 0.004) + 1200
        free = max(int(total * 0.03), total - used - cache - buffers)
        swap_used = 0 if not self.swap_kb else int(self.swap_kb * min(0.08, 0.002 * up_days))
        return {"total": total, "used": used, "free": free, "shared": shared, "buffers": buffers, "cached": cache,
                "available": free + int(cache * 0.85) + buffers, "swap_total": self.swap_kb, "swap_free": self.swap_kb - swap_used}

    def disk_bytes(self, now: float) -> tuple[int, int]:
        """(size, used) of /."""
        size = self.disk_gb * 1024 ** 3 - 1270 * 1024 ** 2
        used = int(size * self.disk_used + max(0.0, (now - self.installed) / DAY) * self.disk_growth * 0.1)
        return size, min(used, int(size * 0.93))

    # ------------------------------------------------------------- processes

    def services(self) -> list[tuple[str, str, int, float, str]]:
        """(user, command, rss kB, cpu share, unit) of the system services."""
        rel, s = self.rel, self.stack
        out = [("root", "/sbin/init", 13100, 0.0004, "init"), ("root", "/lib/systemd/systemd-journald", 19800, 0.0002, "systemd-journald"),
               ("root", "/lib/systemd/systemd-udevd", 6400, 0.0001, "systemd-udevd"),
               ("systemd-network", "/lib/systemd/systemd-networkd", 8100, 0.0001, "systemd-networkd"),
               ("systemd-resolve", "/lib/systemd/systemd-resolved", 13600, 0.0001, "systemd-resolved"),
               ("systemd-timesync", "/lib/systemd/systemd-timesyncd", 7200, 0.0, "systemd-timesyncd"),
               ("root", rel["cron"], 2900, 0.0, "cron"),
               ("messagebus", "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only", 4900, 0.0, "dbus"),
               ("syslog", "/usr/sbin/rsyslogd -n -iNONE", 6100, 0.0001, "rsyslog"), ("root", "/lib/systemd/systemd-logind", 7400, 0.0, "systemd-logind"),
               ("root", "/sbin/agetty -o -p -- \\u --keep-baud 115200,57600,38400,9600 ttyS0 vt220", 2000, 0.0, "serial-getty@ttyS0"),
               ("root", "/sbin/agetty -o -p -- \\u --noclear tty1 linux", 1900, 0.0, "getty@tty1"),
               ("root", rel["sshd"], 8900, 0.0001, "ssh")]
        if "nginx" in s:
            out.append(("root", "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;", 2300, 0.0, "nginx"))
            out += [("www-data", "nginx: worker process", 5600, 0.0002, "nginx")] * self.cores
        if "apache2" in s:
            out.append(("root", "/usr/sbin/apache2 -k start", 9800, 0.0001, "apache2"))
            out += [("www-data", "/usr/sbin/apache2 -k start", 11200, 0.0002, "apache2")] * 5
        if "php" in s and "nginx" in s:
            out.append(("root", f"php-fpm: master process (/etc/php/{rel['php']}/fpm/php-fpm.conf)", 31000, 0.0001, f"php{rel['php']}-fpm"))
            out += [("www-data", "php-fpm: pool www", 22000, 0.0004, f"php{rel['php']}-fpm")] * 2
        if "mysql" in s:
            out.append(("mysql", "/usr/sbin/mysqld", 391000, 0.004, "mysql"))
        if "postgres" in s:
            v = rel["pg"]
            out.append(("postgres", f"/usr/lib/postgresql/{v}/bin/postgres -D /var/lib/postgresql/{v}/main -c config_file=/etc/postgresql/{v}/main/postgresql.conf",
                        30000, 0.0005, "postgresql"))
            out += [("postgres", f"postgres: {v}/main: {w} ", 7000, 0.0001, "postgresql") for w in ("checkpointer", "background writer", "walwriter",
                                                                                                    "autovacuum launcher", "logical replication launcher")]
        if "redis" in s:
            out.append(("redis", "/usr/bin/redis-server 127.0.0.1:6379", 6300, 0.0006, "redis-server"))
        if "docker" in s:
            out += [("root", "/usr/bin/containerd", 46000, 0.002, "containerd"),
                    ("root", "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock", 82000, 0.001, "docker")]
        return out

    def banner(self, port: int, now: float | None = None) -> bytes | None:
        """What a decoy port of this machine says first - the same software the rest of the machine shows."""
        v = self.version_id
        if port in (22, 2222):
            return f"SSH-2.0-{self.ssh_version}\r\n".encode()
        if port in (23, 2323):
            return f"{self.pretty}\r\n{self.hostname} login: ".encode()
        if port in (21, 2121):
            ftp = (self.package("vsftpd") or f"3.0.{3 if v == '20.04' else 5}-").split("-")[0]
            return f"220 (vsFTPd {ftp})\r\n".encode()
        if port in (25, 587, 2525):
            return f"220 {self.hostname} ESMTP Postfix (Ubuntu)\r\n".encode()
        if port == 3306:
            version = self.package("mysql-server-8.0") or {"20.04": "8.0.36-0ubuntu0.20.04.1", "22.04": "8.0.40-0ubuntu0.22.04.1",
                                                            "24.04": "8.0.40-0ubuntu0.24.04.1"}[v]
            salt = _mysql_scramble()  # like mysqld: a new one for every connection
            payload = (b"\x0a" + version.encode() + b"\x00" + self._mysql_connection_id(time.time() if now is None else now).to_bytes(4, "little") + salt[:8] + b"\x00" + b"\xff\xff"
                       + b"\xff" + b"\x02\x00" + b"\xff\xdf" + b"\x15" + b"\x00" * 10 + salt[8:] + b"\x00" + b"caching_sha2_password\x00")
            return len(payload).to_bytes(3, "little") + b"\x00" + payload
        return None

    def _mysql_connection_id(self, now: float) -> int:
        """mysqld numbers its connections from its start: the other clients' since the machine booted, then the next one."""
        boot = self.boot(now)
        if boot != self._mysql_boot:  # first greeting since our own start, or the machine rebooted
            self._mysql_boot, self._mysql_id = boot, 0
        self._mysql_id = max(self._mysql_id + 1, 8 + int((now - boot) * self.mysql_rate))
        return self._mysql_id

    def kthreads(self) -> list[str]:
        k = ["kthreadd", "pool_workqueue_release" if self.rel["id"] == "24.04" else "rcu_gp", "rcu_par_gp", "slub_flushwq", "netns",
             "kworker/0:0H-events_highpri", "mm_percpu_wq", "rcu_tasks_rude_kthread", "rcu_tasks_trace_kthread"]
        for c in range(self.cores):
            k += [f"cpuhp/{c}", f"idle_inject/{c}", f"migration/{c}", f"ksoftirqd/{c}", f"kworker/{c}:0H-events_highpri"]
        k += ["rcu_sched", "kdevtmpfs", "inet_frag_wq", "kauditd", "khungtaskd", "oom_reaper", "writeback", "kcompactd0", "ksmd", "khugepaged",
              "kintegrityd", "kblockd", "blkcg_punt_bio", "tpm_dev_wq", "ata_sff", "md", "edac-poller", "devfreq_wq", "watchdogd", "kswapd0",
              "ecryptfs-kthread", "kthrotld", "acpi_thermal_pm", "scsi_eh_0", "scsi_tmf_0", "mld", "ipv6_addrconf", "kstrp", "zswap-shrink",
              f"jbd2/{self.disk}1-8", "ext4-rsv-conver", "kworker/u4:1-events_unbound", "kworker/0:1-events", "kworker/1:2-mm_percpu_wq",
              "kworker/u4:0-flush-252:0", "kworker/0:2-events_power_efficient", "irq/24-virtio0-config", "kaluad", "kmpath_rdacd",
              "kmpathd", "kmpath_handlerd"]
        return k


_ids: "OrderedDict[str, Identity]" = OrderedDict()


def _mysql_scramble() -> bytes:
    """20 random bytes the way mysqld picks them: 7 bits each, never NUL or '$'."""
    return bytes({0: 1, 36: 37}.get(b, b) for b in (x & 0x7F for x in secrets.token_bytes(20)))


def program_size(name: str) -> int:
    """Size of a program file: the real one for the common ones, else one of its own between 30 and 230 kB."""
    return SIZES.get(name, 30000 + int(hashlib.md5(name.encode(), usedforsecurity=False).hexdigest()[:4], 16) * 3)


def bin_path(cmd: str) -> str:
    return f"/usr/{'sbin' if cmd in SBIN else 'bin'}/{cmd}"


def host_pub(i: Identity, kind: str) -> str:
    """/etc/ssh/ssh_host_<kind>_key.pub: the public host key the honeypot really presents (Identity.host_keys, set by the SSH
    honeypot), so it matches the fingerprint a visitor saw; without one a valid key of the seed's own."""
    key = i.host_keys.get(kind)
    if key is None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519

        d = hashlib.sha256(f"{i.seed}:hostkey:{kind}".encode()).digest()
        if kind == "ed25519":
            pub = ed25519.Ed25519PrivateKey.from_private_bytes(d).public_key()
        elif kind == "ecdsa":
            pub = ec.derive_private_key(int.from_bytes(d, "big") % (2 ** 255) + 1, ec.SECP256R1()).public_key()
        else:  # an odd 3072-bit modulus: what ssh-keygen -l reads as an RSA key (a real one cannot be derived from a seed)
            n = bytearray(b"".join(hashlib.sha512(d + bytes([k])).digest() for k in range(6)))
            n[0] |= 0x80
            n[-1] |= 1
            blob = b"\x00\x00\x00\x07ssh-rsa\x00\x00\x00\x03\x01\x00\x01" + (len(n) + 1).to_bytes(4, "big") + b"\x00" + bytes(n)
            return f"ssh-rsa {base64.b64encode(blob).decode()} root@{i.hostname}\n"
        key = pub.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    return f"{key} root@{i.hostname}\n"


def identity(seed: str, now: float | None = None) -> Identity:
    """The machine of a seed, as it runs now: built again once it has rebooted, so a new patch level comes with a reboot
    only - never while the uptime goes on."""
    now = time.time() if now is None else now
    ident = _ids.get(seed)
    if ident is None or ident.boot(now) != ident.booted:
        ident = _ids[seed] = Identity(seed, now, keep=True)
        while len(_ids) > 64:
            _ids.popitem(last=False)
    return ident


def seed_of(public_key: bytes, sensor: int | None = None) -> str:
    """The seed of an installation (or sensor): its honeypot host key - random, kept, different everywhere."""
    return hashlib.sha256(b"novashield-honeypot:" + public_key + (f":{sensor}".encode() if sensor else b"")).hexdigest()


# --------------------------------------------------------------------------- what visitors write (memory only)

MAX_ENTRIES, MAX_FILE, MAX_TOTAL = 64, 16384, 65536  # per visitor
MAX_VISITORS, GLOBAL_MAX, VISITOR_TTL_S = 1000, 16 * 1024 * 1024, 6 * 3600


class Overlay:
    """Files and directories one visitor created, changed or removed."""

    def __init__(self) -> None:
        self.files: dict[str, list[Any]] = {}  # path -> [content, mode, mtime]
        self.dirs: dict[str, float] = {}
        self.gone: set[str] = set()
        self.seen = time.monotonic()

    @property
    def size(self) -> int:
        """Characters of all contents and names."""
        return sum(len(p) + len(f[0]) for p, f in self.files.items()) + sum(map(len, self.dirs)) + sum(map(len, self.gone))

    def removed(self, path: str) -> bool:
        while path not in ("", "/"):
            if path in self.gone:
                return True
            path = path.rsplit("/", 1)[0]
        return False


_overlays: "OrderedDict[tuple[str, str], Overlay]" = OrderedDict()


def overlay(seed: str, ip: str) -> Overlay:
    key, now = (seed, ip), time.monotonic()
    ov = _overlays.get(key)
    if ov is None or now - ov.seen > VISITOR_TTL_S:
        ov = _overlays[key] = Overlay()
    ov.seen = now
    _overlays.move_to_end(key)
    while len(_overlays) > MAX_VISITORS or (len(_overlays) > 1 and sum(o.size for o in _overlays.values()) > GLOBAL_MAX):
        _overlays.popitem(last=False)
    return ov


# --------------------------------------------------------------------------- formatting helpers


def human(n: float, df: bool = False) -> str:
    """Like `df -h` / `ls -lh`: 1024-based, one decimal below 10."""
    units = "BKMGTP" if not df else "KMGTP"
    if not df and n < 1024:
        return str(int(n))
    i = 0 if df else 1
    n = n / 1024 if not df else n
    while n >= 1024 and i < len(units) - 1:
        n /= 1024
        i += 1
    s = f"{math.ceil(n * 10) / 10:.1f}" if n < 10 else str(math.ceil(n))
    return s + units[i]


def free_h(kb: int) -> str:
    """`free -h` units (Ki, Mi, Gi)."""
    v, units = float(kb), ("Ki", "Mi", "Gi", "Ti")
    i = 0
    while v >= 1024 and i < 3:
        v /= 1024
        i += 1
    return (f"{v:.1f}" if v < 10 and i else f"{v:.0f}") + units[i] if kb else "0B"


def lsdate(t: float, now: float) -> str:
    g = time.gmtime(t)
    if now - t > 180 * DAY or t > now + 3600:
        return f"{time.strftime('%b', g)} {g.tm_mday:>2}  {g.tm_year}"
    return f"{time.strftime('%b', g)} {g.tm_mday:>2} {time.strftime('%H:%M', g)}"


def psstart(t: float, now: float) -> str:
    g = time.gmtime(t)
    if now - t < DAY and time.gmtime(now).tm_yday == g.tm_yday:
        return time.strftime("%H:%M", g)
    return time.strftime("%b%d", g) if now - t < 365 * DAY else str(g.tm_year)


def duration(seconds: float) -> str:
    """`uptime`: up 3 days,  4:12 | up 12 min | up 1 day, 23 min."""
    s = int(seconds)
    d, h, m = s // DAY, s % DAY // 3600, s % 3600 // 60
    day = f"{d} day{'s' if d != 1 else ''}, " if d else ""
    return day + (f"{h:>2}:{m:02d}" if h else f"{m} min")


# --------------------------------------------------------------------------- the shell


class Exit(Exception):
    """exit, return, break or continue: what follows in the shell, the function or the loop is not run."""


class Syntax(Exception):
    pass


class Arith(Exception):
    pass


class Spent(Exception):
    """The command line used up its budget."""


_reported: set[tuple] = set()  # mistakes in here that are in the log already
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_FUNC = re.compile(r"(function[ \t]+)?([^\s()'\"`$\\;|&<>{}=]+)(?:[ \t]*\([ \t]*\))?")  # function name, name(), function name()
_ASSIGN = re.compile(r"(\+\+|--)?\s*([A-Za-z_]\w*)\s*(?:(\+\+|--)|([-+*/%]?)=(?!=)(.*))?", re.S)  # in ((...))
_SPEC = re.compile(r"%%|%[-0-9.]*[sdixXouc]")  # printf
_LINES = re.compile(r"(\d+|\$)(?:,(\d+|\$))?")  # sed
SPECIAL = "?$#!@*-0123456789"  # $? $$ $1 ...


def _int(text: Any, default: int = 0) -> int:
    """A number a visitor typed."""
    m = re.match(r"\s*([+-]?[0-9]{1,15})", str(text))
    return int(m.group(1)) if m else default


class Reader:
    """The tokens of System.lex as a tree. Every token is read once.

    A list is [(connector, pipeline, is it negated with "!"?)], a pipeline a list of commands: ("simple", tokens), ("for", (name, words), body,
    redirections), ("for((", text, body, redirections), ("while" | "until", condition, body, redirections), ("if", else, [(condition, then)],
    redirections), ("case", word, [(patterns, body)], redirections), ("{" | "(", None, body, redirections), ("((", text, None, redirections),
    ("def", (name, size), command, [])."""

    STOP = ("then", "do", "done", "else", "elif", "fi", "}", "esac")
    OPEN = ("for", "while", "until", "if", "case", "{")

    def __init__(self, tokens: list[tuple]) -> None:
        self.t, self.i, self.depth = tokens, 0, 0

    def _at(self, kind: str, ahead: int = 0) -> str:
        """The word ("w") or operator ("op") at the current place, "" if something else is there."""
        i = self.i + ahead
        return self.t[i][1] if i < len(self.t) and self.t[i][0] == kind else ""

    def _fail(self) -> None:
        if self.i >= len(self.t):
            raise Syntax("")
        kind, *t = self.t[self.i]
        raise Syntax("newline" if t[0] == "\n" else t[0] if kind in ("w", "op") else t[1] if kind == "r" else "(")

    def _expect(self, word: str, kind: str = "w") -> None:
        if self._at(kind) != word:
            self._fail()
        self.i += 1

    def _newlines(self) -> None:
        while self._at("op") == "\n":
            self.i += 1

    def whole(self) -> list:
        tree = self.seq()
        if self.i < len(self.t):
            self._fail()
        return tree

    def seq(self, needed: bool = False) -> list:
        out, conn = [], ";"
        while True:
            self._newlines()
            if self.i >= len(self.t) or self._at("w") in self.STOP or self._at("op") in (")", ";;"):
                if conn != ";" or (needed and not out):
                    self._fail()
                return out
            negated = False
            while self._at("w") == "!":
                negated = not negated
                self.i += 1
            out.append((conn, self.pipeline(), negated))
            op = self._at("op")
            if op in ("", ")", ";;"):
                return out
            self.i += 1
            conn = op if op in ("&&", "||") else ";"

    def pipeline(self) -> list:
        out = [self.command()]
        while self._at("op") == "|":
            self.i += 1
            self._newlines()
            out.append(self.command())
        return out

    def _opens(self, ahead: int = 0) -> bool:
        """Does a loop, a branch or a group start here?"""
        return self._at("w", ahead) in self.OPEN or self._at("op", ahead) == "(" or bool(self._at("a", ahead))

    def command(self) -> tuple:
        self.i += self._at("w") in ("time", "coproc") and self._opens(1)
        word = self._at("w") or self._at("op")
        if self._at("def"):
            return self._def()
        if self._opens():
            self.depth += 1
            if self.depth > MAX_NEST:
                raise Spent()
            self.i += 1
            node = {"for": self._for, "if": self._if, "case": self._case, "{": self._group, "(": self._group, "": self._math}.get(word, self._while)(word)
            self.depth -= 1
            return (*node, self._take("r"))
        tokens = self._take("w", "r")
        if not tokens:
            self._fail()
        return ("simple", tokens)

    def _take(self, *kinds: str) -> list[tuple]:
        start = self.i
        while self.i < len(self.t) and self.t[self.i][0] in kinds:
            self.i += 1
        return self.t[start:self.i]

    def _def(self) -> tuple:
        name, start = self._at("def"), self.i
        self.i += 1
        self._newlines()
        if not self._opens():
            self._fail()
        body = self.command()
        return ("def", (name, sum(len(t[-1]) + 8 for t in self.t[start:self.i])), body, [])

    def _math(self, word: str) -> tuple:
        return ("((", self.t[self.i - 1][1], None)

    def _for(self, word: str) -> tuple:
        name, math = self._at("w"), self._at("a")
        if not math and not _NAME.fullmatch(name):
            self._fail()
        self.i += 1
        if math:
            self.i += self._at("op") == ";"
            self._newlines()
            return ("for((", math, self._body())
        words = []
        if self._at("w") == "in":
            self.i += 1
            words = [t[1] for t in self._take("w")]
        if self._at("op") not in (";", "\n"):
            self._fail()
        self.i += 1
        self._newlines()
        return ("for", (name, words), self._body())

    def _body(self) -> list:
        self._expect("do")
        body = self.seq(needed=True)
        self._expect("done")
        return body

    def _while(self, word: str) -> tuple:
        return (word, self.seq(needed=True), self._body())

    def _group(self, word: str) -> tuple:
        body = self.seq(needed=True)
        self._expect("}" if word == "{" else ")", "w" if word == "{" else "op")
        return (word, None, body)

    def _case(self, word: str) -> tuple:
        value, rules = self._at("w"), []
        if not value:
            self._fail()
        self.i += 1
        self._newlines()
        self._expect("in")
        self._newlines()
        while self._at("w") != "esac":
            self.i += self._at("op") == "("
            patterns = self._take("w")
            while patterns and self._at("op") == "|":
                self.i += 1
                patterns += self._take("w")
            if not patterns:
                self._fail()
            self._expect(")", "op")
            rules.append(([t[1] for t in patterns], self.seq()))
            if self._at("op") != ";;":
                break
            self.i += 1
            self._newlines()
        self._expect("esac")
        return ("case", value, rules)

    def _if(self, word: str) -> tuple:
        pairs, other = [], []
        while True:
            cond = self.seq(needed=True)
            self._expect("then")
            pairs.append((cond, self.seq(needed=True)))
            word = self._at("w")
            self.i += word in ("elif", "else")
            if word == "elif":
                continue
            if word == "else":
                other = self.seq(needed=True)
            self._expect("fi")
            return ("if", other, pairs)


ERR_RE = re.compile(r"^(-bash: |bash: |\S+: (cannot|can't|invalid|missing|unrecognized|unknown)|\S+: .*: (No such file or directory|Is a directory|"
                    r"Not a directory|Permission denied|File exists|Directory not empty|No such process|not found)|Command '.*' not found|"
                    r"usage:|Usage:|E: |W: |Err:)", re.I)
NOT_INSTALLED = {"python3": "python3", "python": "python3", "python2": "python2", "pip": "python3-pip", "pip3": "python3-pip", "php": "php-cli",
                 "nginx": "nginx-core", "mysql": "mysql-client-core-8.0",
                 "node": "nodejs", "nodejs": "nodejs", "npm": "npm", "ruby": "ruby", "gcc": "gcc", "cc": "gcc", "g++": "g++", "make": "make",
                 "java": "openjdk-17-jre-headless", "go": "golang-go", "lua": "lua5.4", "ifconfig": "net-tools", "netstat": "net-tools",
                 "route": "net-tools", "arp": "net-tools", "nmap": "nmap", "masscan": "masscan", "zmap": "zmap", "docker": "docker.io",
                 "gdb": "gdb", "strace": "strace", "unzip": "unzip", "zip": "zip", "7z": "p7zip-full", "socat": "socat", "busybox": "busybox",
                 "tftp": "tftp-hpa", "ftp": "tnftp", "lynx": "lynx", "aria2c": "aria2", "proxychains": "proxychains4", "jq": "jq"}
INSTALLED = ("bash", "sh", "dash", "ls", "cat", "echo", "printf", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "chmod", "chown", "ln", "pwd", "cd",
             "grep", "egrep", "fgrep", "sed", "awk", "mawk", "cut", "sort", "uniq", "head", "tail", "wc", "tr", "tee", "find", "xargs", "which",
             "whereis", "file", "stat", "du", "df", "free", "ps", "top", "kill", "pkill", "pgrep", "pidof", "uptime", "w", "who", "whoami", "id",
             "groups", "last", "hostname", "hostnamectl", "uname", "date", "sleep", "nproc", "lscpu", "lsblk", "mount", "dmesg", "ip", "ss", "ping",
             "wget", "curl", "ssh", "scp", "sftp", "rsync", "nc", "telnet", "dig", "host", "nslookup", "apt", "apt-get", "dpkg", "systemctl", "service",
             "journalctl", "crontab", "sudo", "su", "passwd", "chpasswd", "useradd", "adduser", "usermod", "userdel", "base64", "md5sum", "sha1sum",
             "sha256sum", "strings", "less", "more", "tar", "gzip", "gunzip", "zcat", "env", "printenv", "nohup", "timeout", "perl", "vi", "vim", "nano",
             "tmux", "screen", "history", "getconf", "arch", "lsb_release", "timedatectl", "systemd-detect-virt", "locale", "chattr", "lsattr",
             "iptables", "ufw", "nft", "shutdown", "reboot", "users", "true", "false", "test", "basename", "dirname", "realpath", "readlink", "rev",
             "nl", "seq", "yes", "expr", "openssl", "lsof", "fuser", "watch", "clear", "reset", "tput", "stty", "logger", "chage", "visudo", "sshd",
             "dpkg-query", "apt-cache")
STACK_COMMANDS = {"nginx": ("nginx",), "docker": ("docker", "dockerd", "containerd", "ctr", "runc"), "php": ("php",), "mysql": ("mysql",)}  # there with the service only
# packages of a service, shown when the machine runs it ({php}/{pg}: the release's)
STACK_PACKAGES = {"nginx": ("nginx",), "mysql": ("mysql-server-8.0", "mysql-client-8.0"), "php": ("php{php}-fpm", "php{php}-cli"),
                  "postgres": ("postgresql-{pg}",), "redis": ("redis-server",), "docker": ("docker.io",), "apache2": ("apache2",)}
# `--version` of the common tools: the package they come from, its upstream version decides the text (System.version_text)
GPL3 = ("License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
        "This is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n")
COREUTILS = ("ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "chmod", "chown", "ln", "cut", "sort", "uniq", "head", "tail", "wc", "tr",
             "tee", "du", "df", "date", "sleep", "nproc", "env", "printenv", "basename", "dirname", "md5sum", "sha1sum", "sha256sum", "base64", "id",
             "whoami", "uname", "stat", "seq", "yes", "nl", "timeout", "nohup", "users", "groups", "realpath", "readlink", "arch")
COREUTILS_AUTHORS = {"ls": "Richard M. Stallman and David MacKenzie", "cat": "Torbjorn Granlund and Richard M. Stallman",
                     "cp": "Torbjorn Granlund, David MacKenzie, and Jim Meyering", "mv": "Mike Parker, David MacKenzie, and Jim Meyering",
                     "rm": "Paul Rubin, David MacKenzie, Richard M. Stallman,\nand Jim Meyering", "head": "David MacKenzie and Jim Meyering",
                     "tail": "Paul Rubin, David MacKenzie, Ian Lance Taylor,\nand Jim Meyering", "wc": "Paul Rubin and David MacKenzie",
                     "id": "Arnold Robbins and David MacKenzie", "whoami": "Richard Mlynarik", "sort": "Mike Haertel and Paul Eggert",
                     "chmod": "David MacKenzie and Jim Meyering", "sleep": "Jim Meyering and Paul Eggert", "base64": "Simon Josefsson",
                     "md5sum": "Ulrich Drepper, Scott Miller, and David Madore", "sha256sum": "Ulrich Drepper, Scott Miller, and David Madore",
                     "sha1sum": "Ulrich Drepper, Scott Miller, and David Madore", "stat": "Michael Meskes",
                     "du": "Torbjorn Granlund, David MacKenzie, Paul Eggert,\nand Jim Meyering", "df": "Torbjorn Granlund, David MacKenzie, and Paul Eggert",
                     "env": "Richard Mlynarik, David MacKenzie, and Assaf Gordon", "tee": "Mike Parker, Richard M. Stallman, and David MacKenzie"}
COPYRIGHT = {"coreutils": {"8.30": 2018, "8.32": 2020, "9.4": 2023}, "grep": {"3.4": 2020, "3.7": 2021, "3.11": 2023},
             "sed": {"4.7": 2018, "4.8": 2020, "4.9": 2022}, "tar": {"1.30": 2017, "1.34": 2021, "1.35": 2023}, "gzip": {"1.10": 2018, "1.12": 2022},
             "less": {"551": 2019, "590": 2021}}
PROCPS = ("ps", "free", "uptime", "w", "pgrep", "pkill", "watch", "top", "pidof")
UTIL_LINUX = ("lsblk", "dmesg", "more", "lscpu", "su", "logger", "mount")
SCREEN_DATES = {"4.8.0": "05-Feb-20", "4.9.0": "30-Jan-22", "4.9.1": "20-Aug-23"}
VIM_DATES = {"8.1": "2018 May 18", "8.2": "2019 Dec 12", "9.1": "2024 Jan 02"}

# commands a package brings, there when `dpkg -l` lists the package (postgresql-<n>: any version)
PACKAGE_COMMANDS = {"git": ("git",), "snapd": ("snap",), "cloud-init": ("cloud-init",), "netplan.io": ("netplan",), "mysql-server-8.0": ("mysqld",),
                    "postgresql": ("psql",), "redis-server": ("redis-cli", "redis-server"), "apache2": ("apache2", "apache2ctl"),
                    "docker.io": ("docker", "dockerd"),
                    **{f"php{r['php']}-{x}": (f"php{r['php']}" if x == "cli" else f"php-fpm{r['php']}",) for r in RELEASES for x in ("cli", "fpm")}}
# the package a command comes from (dpkg -L)
PACKAGE_OF = {**{c: p for p, cs in PACKAGE_COMMANDS.items() for c in cs}, **{c: "coreutils" for c in COREUTILS},
              **{c: "procps" for c in PROCPS}, **{c: "util-linux" for c in UTIL_LINUX},
              **{c: p for p, cs in {"grep": ("grep", "egrep", "fgrep"), "sed": ("sed",), "tar": ("tar",), "gzip": ("gzip", "gunzip", "zcat"),
                                    "bash": ("bash",), "dash": ("dash", "sh"), "less": ("less",), "nano": ("nano",), "vim": ("vim",),
                                    "tmux": ("tmux",), "screen": ("screen",), "sudo": ("sudo", "visudo"), "ufw": ("ufw",),
                                    "iptables": ("iptables", "iptables-save"), "curl": ("curl",), "wget": ("wget",), "rsync": ("rsync",),
                                    "openssh-client": ("ssh", "scp", "sftp"), "openssh-server": ("sshd",), "nginx": ("nginx",),
                                    "mysql-client-8.0": ("mysql",), "openssl": ("openssl",), "apt": ("apt", "apt-get", "apt-cache"),
                                    "dpkg": ("dpkg", "dpkg-query"), "systemd": ("systemctl", "journalctl", "hostnamectl", "timedatectl"),
                                    "iproute2": ("ip", "ss"), "perl-base": ("perl",)}.items() for c in cs}}
SERVICE_PACKAGE = re.compile(r"(mysql-(server|client)-[\d.]+|nginx|vsftpd|postfix|apache2|redis-server|docker\.io|php[\d.]+-\w+|postgresql-\d+)")
# docker.io: (API version, oldest API it still serves) by docker release, and (Go, containerd, runc) as Ubuntu built it
DOCKER_API = {(20, 10): ("1.41", "1.12"), (24, 0): ("1.43", "1.12"), (26, 1): ("1.45", "1.24"), (28, 2): ("1.50", "1.24"), (29, 1): ("1.52", "1.44")}
DOCKER_PARTS = {("20.04", (20, 10)): ("go1.18.1", "1.6.12", "1.1.4-0ubuntu1~20.04.1"), ("20.04", (26, 1)): ("go1.21.13", "1.7.12", "1.1.12-0ubuntu1~20.04.1"),
                ("22.04", (28, 2)): ("go1.23.1", "1.7.27", "1.2.5-0ubuntu1~22.04.1"), ("22.04", (29, 1)): ("go1.24.4", "1.7.28", "1.3.3-0ubuntu1~22.04.2"),
                ("24.04", (28, 2)): ("go1.23.1", "1.7.27", "1.2.5-0ubuntu1~24.04.1"), ("24.04", (29, 1)): ("go1.24.4", "1.7.28", "1.3.3-0ubuntu1~24.04.2"),
                None: ("go1.21.1", "1.7.12", "1.1.12-0ubuntu2~22.04.1")}
OPENSSL = {"20.04": "OpenSSL 1.1.1f  31 Mar 2020", "22.04": "OpenSSL 3.0.2 15 Mar 2022", "24.04": "OpenSSL 3.0.13 30 Jan 2024"}
# what the libraries behind `curl --version` and the build of systemd are on each release: (libraries, day, features added)
CURL_BUILD = {
    "20.04": ("OpenSSL/1.1.1f zlib/1.2.11 brotli/1.0.7 libidn2/2.2.0 libpsl/0.21.0 (+libidn2/2.2.0) libssh/0.9.3/openssl/zlib nghttp2/1.40.0 librtmp/2.3",
              "2020-01-08", "dict file ftp ftps gopher http https imap imaps ldap ldaps pop3 pop3s rtmp rtsp scp sftp smb smbs smtp smtps telnet tftp",
              "AsynchDNS brotli GSS-API HTTP2 HTTPS-proxy IDN IPv6 Kerberos Largefile libz NTLM NTLM_WB PSL SPNEGO SSL TLS-SRP UnixSockets"),
    "22.04": ("OpenSSL/3.0.2 zlib/1.2.11 brotli/1.0.9 zstd/1.4.8 libidn2/2.3.2 libpsl/0.21.0 (+libidn2/2.3.2) libssh/0.9.6/openssl/zlib nghttp2/1.43.0 "
              "librtmp/2.3 OpenLDAP/2.5.19", "2022-01-05",
              "dict file ftp ftps gopher gophers http https imap imaps ldap ldaps mqtt pop3 pop3s rtmp rtsp scp sftp smb smbs smtp smtps telnet tftp",
              "alt-svc AsynchDNS brotli GSS-API HSTS HTTP2 HTTPS-proxy IDN IPv6 Kerberos Largefile libz NTLM NTLM_WB PSL SPNEGO SSL TLS-SRP UnixSockets zstd"),
    "24.04": ("OpenSSL/3.0.13 zlib/1.3 brotli/1.1.0 zstd/1.5.5 libidn2/2.3.7 libpsl/0.21.2 (+libidn2/2.3.7) libssh/0.10.6/openssl/zlib nghttp2/1.59.0 "
              "librtmp/2.3 OpenLDAP/2.6.7", "2023-12-06, security patched: {v}",
              "dict file ftp ftps gopher gophers http https imap imaps ldap ldaps mqtt pop3 pop3s rtmp rtsp scp sftp smb smbs smtp smtps telnet tftp",
              "alt-svc AsynchDNS brotli GSS-API HSTS HTTP2 HTTPS-proxy IDN IPv6 Kerberos Largefile libz NTLM PSL SPNEGO SSL threadsafe TLS-SRP UnixSockets zstd")}
SYSTEMD_BUILD = {
    "20.04": "+PAM +AUDIT +SELINUX +IMA +APPARMOR +SMACK +SYSVINIT +UTMP +LIBCRYPTSETUP +GCRYPT +GNUTLS +ACL +XZ +LZ4 +SECCOMP +BLKID +ELFUTILS "
             "+KMOD +IDN2 -IDN +PCRE2 default-hierarchy=hybrid",
    "22.04": "+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT +GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD "
             "+LIBCRYPTSETUP +LIBFDISK +PCRE2 -PWQUALITY -P11KIT -QRENCODE +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -XKBCOMMON +UTMP +SYSVINIT default-hierarchy=unified",
    "24.04": "+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD "
             "+LIBCRYPTSETUP +LIBFDISK +PCRE2 -PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -BPF_FRAMEWORK -XKBCOMMON +UTMP +SYSVINIT "
             "default-hierarchy=unified"}
IPROUTE2 = {"20.04": "iproute2-ss200127", "22.04": "iproute2-5.15.0, libbpf 0.5.0", "24.04": "iproute2-6.1.0, libbpf 1.3.0"}
# docker's options that take the next word as their value: the ones before the command, and those of the commands
DOCKER_VALUES = frozenset("-H --host --context --config -l --log-level".split())
DOCKER_RUN_VALUES = frozenset((
    "-v -p -e -w -u -h -m -l -a -c --name --volume --publish --env --env-file --network --net --workdir --user --hostname --memory --cpus --restart "
    "--entrypoint --mount --label --cap-add --cap-drop --device --pid --ipc --uts --userns --security-opt --platform --pull --runtime --shm-size "
    "--ulimit --add-host --dns --log-driver --log-opt --gpus --cidfile --link --expose --tmpfs --volumes-from --cgroupns --stop-signal").split())
DOCKER_LIST_VALUES = frozenset("-f --filter --format -n --last".split())
PACKAGE_INFO = {  # name: (section, architecture, description) - what `dpkg -l` and `dpkg -s` say
    "apache2": ("httpd", "amd64", "Apache HTTP Server"), "apt": ("admin", "amd64", "commandline package manager"),
    "base-files": ("admin", "amd64", "Debian base system miscellaneous files"), "bash": ("shells", "amd64", "GNU Bourne Again SHell"),
    "ca-certificates": ("misc", "all", "Common CA certificates"),
    "cloud-init": ("admin", "all", "initialization and customization tool for cloud instances"),
    "coreutils": ("utils", "amd64", "GNU core utilities"), "curl": ("web", "amd64", "command line tool for transferring data with URL syntax"),
    "dash": ("shells", "amd64", "POSIX-compliant shell"), "docker.io": ("admin", "amd64", "Linux container runtime"),
    "dpkg": ("admin", "amd64", "Debian package management system"), "git": ("vcs", "amd64", "fast, scalable, distributed revision control system"),
    "grep": ("utils", "amd64", "GNU grep, egrep and fgrep"), "gzip": ("utils", "amd64", "GNU compression utilities"),
    "iproute2": ("net", "amd64", "networking and traffic control tools"),
    "iptables": ("net", "amd64", "administration tools for packet filtering and NAT"), "less": ("text", "amd64", "pager program similar to more"),
    "linux-image-virtual": ("kernel", "amd64", "Virtual Linux kernel image"),
    "lsb-release": ("misc", "all", "Linux Standard Base version reporting utility"),
    "mysql-client-8.0": ("database", "amd64", "MySQL database client binaries"),
    "mysql-server-8.0": ("database", "amd64", "MySQL database server binaries and system database setup"),
    "nano": ("editors", "amd64", "small, friendly text editor inspired by Pico"),
    "netplan.io": ("net", "amd64", "YAML network configuration abstraction for various backends"),
    "nginx": ("httpd", "amd64", "small, powerful, scalable web/proxy server"),
    "openssh-client": ("net", "amd64", "secure shell (SSH) client, for secure access to remote machines"),
    "openssh-server": ("net", "amd64", "secure shell (SSH) server, for secure access from remote machines"),
    "openssh-sftp-server": ("net", "amd64", "secure shell (SSH) sftp server module, for SFTP access from remote machines"),
    "openssl": ("utils", "amd64", "Secure Sockets Layer toolkit - cryptographic utility"), "perl-base": ("perl", "amd64", "minimal Perl system"),
    "postfix": ("mail", "amd64", "High-performance mail transport agent"), "procps": ("admin", "amd64", "/proc file system utilities"),
    "redis-server": ("database", "amd64", "Persistent key-value database with network interface"),
    "rsync": ("net", "amd64", "fast, versatile, remote (and local) file-copying tool"),
    "screen": ("misc", "amd64", "terminal multiplexer with VT100/ANSI terminal emulation"),
    "sed": ("utils", "amd64", "GNU stream editor for filtering/transforming text"),
    "snapd": ("devel", "amd64", "Daemon and tooling that enable snap packages"),
    "sudo": ("admin", "amd64", "Provide limited super user privileges to specific users"), "systemd": ("admin", "amd64", "system and service manager"),
    "tar": ("utils", "amd64", "GNU version of the tar archiving utility"), "tmux": ("admin", "amd64", "terminal multiplexer"),
    "tzdata": ("localization", "all", "time zone and daylight-saving time data"), "ufw": ("admin", "all", "program for managing a Netfilter firewall"),
    "util-linux": ("utils", "amd64", "miscellaneous system utilities"), "vim": ("editors", "amd64", "Vi IMproved - enhanced vi editor"),
    "vsftpd": ("net", "amd64", "lightweight, efficient FTP server written for security"), "wget": ("web", "amd64", "retrieves files from the web"),
}
_NGINX_PATHS = ("--prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf --http-log-path=/var/log/nginx/access.log "
                "--error-log-path=/var/log/nginx/error.log --lock-path=/var/lock/nginx.lock --pid-path=/run/nginx.pid --modules-path=/usr/lib/nginx/modules "
                "--http-client-body-temp-path=/var/lib/nginx/body --http-fastcgi-temp-path=/var/lib/nginx/fastcgi --http-proxy-temp-path=/var/lib/nginx/proxy "
                "--http-scgi-temp-path=/var/lib/nginx/scgi --http-uwsgi-temp-path=/var/lib/nginx/uwsgi")
_NGINX_HTTP = ("--with-pcre-jit --with-http_ssl_module --with-http_stub_status_module --with-http_realip_module --with-http_auth_request_module "
               "--with-http_v2_module --with-http_dav_module --with-http_slice_module --with-threads")
NGINX_CONFIGURE = {  # how Ubuntu built nginx: {d} the build directory, {v} the upstream version, {full} the package version
    "20.04": ("--with-cc-opt='-g -O2 -fdebug-prefix-map={d}/nginx-{v}=. -fstack-protector-strong -Wformat -Werror=format-security -fPIC -Wdate-time "
              "-D_FORTIFY_SOURCE=2' --with-ld-opt='-Wl,-Bsymbolic-functions -Wl,-z,relro -Wl,-z,now -fPIC' " + _NGINX_PATHS + " --with-debug --with-compat "
              + _NGINX_HTTP + " --with-http_addition_module --with-http_gunzip_module --with-http_gzip_static_module --with-http_image_filter_module=dynamic "
              "--with-http_sub_module --with-http_xslt_module=dynamic --with-stream=dynamic --with-stream_ssl_module --with-mail=dynamic --with-mail_ssl_module"),
    "22.04": ("--with-cc-opt='-g -O2 -ffile-prefix-map={d}/nginx-{v}=. -flto=auto -ffat-lto-objects -flto=auto -ffat-lto-objects -fstack-protector-strong "
              "-Wformat -Werror=format-security -fPIC -Wdate-time -D_FORTIFY_SOURCE=2' --with-ld-opt='-Wl,-Bsymbolic-functions -flto=auto -ffat-lto-objects "
              "-flto=auto -Wl,-z,relro -Wl,-z,now -fPIC' " + _NGINX_PATHS + " --with-compat --with-debug " + _NGINX_HTTP
              + " --add-dynamic-module={d}/nginx-{v}/debian/modules/http-geoip2 --with-http_addition_module --with-http_gunzip_module "
              "--with-http_gzip_static_module --with-http_sub_module"),
    "24.04": ("--with-cc-opt='-g -O2 -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer -ffile-prefix-map={d}/nginx-{v}=. -flto=auto -ffat-lto-objects "
              "-fstack-protector-strong -fstack-clash-protection -Wformat -Werror=format-security -fcf-protection -fdebug-prefix-map={d}/nginx-{v}=/usr/src/"
              "nginx-{full} -fPIC -Wdate-time -D_FORTIFY_SOURCE=3' --with-ld-opt='-Wl,-Bsymbolic-functions -flto=auto -ffat-lto-objects -Wl,-z,relro "
              "-Wl,-z,now -fPIC' " + _NGINX_PATHS + " --with-compat --with-debug " + _NGINX_HTTP + " --with-http_addition_module --with-http_flv_module "
              "--with-http_gunzip_module --with-http_gzip_static_module --with-http_mp4_module --with-http_random_index_module --with-http_secure_link_module "
              "--with-http_sub_module --with-mail_ssl_module --with-stream_ssl_module --with-stream_ssl_preread_module --with-stream_realip_module "
              "--with-http_geoip_module=dynamic --with-http_image_filter_module=dynamic --with-http_perl_module=dynamic --with-http_xslt_module=dynamic "
              "--with-mail=dynamic --with-stream=dynamic --with-stream_geoip_module=dynamic"),
}
UNIVERSE = {"docker.io", "redis-server", "redis-tools", "nmap", "masscan", "zmap"}  # packages from universe, the rest is main
SOURCE = {"openssh-server": "openssh", "openssh-client": "openssh", "nginx-core": "nginx", "redis-server": "redis", "redis-tools": "redis",
          "mysql-server-8.0": "mysql-8.0", "mysql-client-8.0": "mysql-8.0", "mysql-client-core-8.0": "mysql-8.0", "perl-base": "perl",
          "libssl3": "openssl", "libssl3t64": "openssl", "libssl1.1": "openssl", "snapd": "snapd", "procps": "procps"}  # source package, if other


def sources_list(codename: str, version_id: str) -> dict[str, str]:
    """/etc/apt/sources.list as cloud-init writes it on a cloud image; 24.04 keeps its sources in deb822 form."""
    if version_id == "24.04":
        part = lambda uri, suites: (f"Types: deb\nURIs: {uri}\nSuites: {suites}\nComponents: main universe restricted multiverse\n"  # noqa: E731
                                    "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n")
        return {"/etc/apt/sources.list": "# Ubuntu sources have moved to /etc/apt/sources.list.d/ubuntu.sources\n",
                "/etc/apt/sources.list.d/ubuntu.sources": part("http://archive.ubuntu.com/ubuntu/", f"{codename} {codename}-updates {codename}-backports")
                + "\n" + part("http://security.ubuntu.com/ubuntu/", f"{codename}-security")}
    a, c = "http://archive.ubuntu.com/ubuntu", codename
    return {"/etc/apt/sources.list": (
        "## Note, this file is written by cloud-init on first boot of an instance\n## modifications made here will not survive a re-bundle.\n"
        "## if you wish to make changes you can:\n## a.) add 'apt_preserve_sources_list: true' to /etc/cloud/cloud.cfg\n##     or do the same in user-data\n"
        "## b.) add sources in /etc/apt/sources.list.d\n## c.) make changes to template file /etc/cloud/templates/sources.list.tmpl\n\n"
        "# See http://help.ubuntu.com/community/UpgradeNotes for how to upgrade to\n# newer versions of the distribution.\n"
        f"deb {a} {c} main restricted\n# deb-src {a} {c} main restricted\n\n"
        "## Major bug fix updates produced after the final release of the\n## distribution.\n"
        f"deb {a} {c}-updates main restricted\n# deb-src {a} {c}-updates main restricted\n\n"
        f"deb {a} {c} universe\n# deb-src {a} {c} universe\ndeb {a} {c}-updates universe\n# deb-src {a} {c}-updates universe\n\n"
        f"deb {a} {c} multiverse\n# deb-src {a} {c} multiverse\ndeb {a} {c}-updates multiverse\n# deb-src {a} {c}-updates multiverse\n\n"
        f"deb {a} {c}-backports main restricted universe multiverse\n# deb-src {a} {c}-backports main restricted universe multiverse\n\n"
        f"deb http://security.ubuntu.com/ubuntu {c}-security main restricted\n# deb-src http://security.ubuntu.com/ubuntu {c}-security main restricted\n"
        f"deb http://security.ubuntu.com/ubuntu {c}-security universe\n# deb-src http://security.ubuntu.com/ubuntu {c}-security universe\n"
        f"deb http://security.ubuntu.com/ubuntu {c}-security multiverse\n# deb-src http://security.ubuntu.com/ubuntu {c}-security multiverse\n")}


REQUIRED = {"base-files", "bash", "coreutils", "dash", "dpkg", "grep", "gzip", "perl-base", "sed", "tar", "util-linux"}
# commands Ubuntu keeps in /usr/sbin (the rest are in /usr/bin)
SBIN = frozenset({"sshd", "nginx", "mysqld", "apache2", "apache2ctl", "netplan", "iptables", "ufw", "useradd", "usermod", "userdel", "adduser",
                  "chpasswd", "visudo", "shutdown", "reboot", "service", "nft", "ip", "sysctl", "iptables-save", "cron", "rsyslogd"} | {f"php-fpm{r['php']}" for r in RELEASES})
SHIPPED_IN_BIN = frozenset((  # as their packages had them before 24.04
    "bash cat chgrp chmod chown cp date dash df dmesg echo egrep false fgrep grep gunzip gzip ip journalctl kill ln ls lsblk mkdir more mount mv nano "
    "ps pwd readlink rm rmdir sed sh sleep ss stty sync systemctl tar touch true umount uname zcat").split())
BUILTINS = ("cd", "pwd", "echo", "printf", "export", "unset", "alias", "unalias", "set", "source", ".", "type", "history", "exit", "logout",
            "true", "false", "test", "[", "ulimit", "umask", "wait", "jobs", "fg", "bg", "disown", "trap", "read", "command", "builtin", "hash",
            "shopt", "eval", "exec", "kill", "let", "declare", "local", "readonly", "times", "help", ":", "return", "break", "continue", "shift")
# /boot of an Ubuntu cloud server. Sizes as on such machines, rounded (vmlinuz, config, System.map, initrd per release)
KERNEL_SIZES = {"20.04": (11_760_000, 237_900, 4_730_000, 64_000_000), "22.04": (11_640_000, 261_800, 6_210_000, 68_000_000),
                "24.04": (14_930_000, 287_600, 8_650_000, 72_000_000)}
EFI_FILES = {"BOOT": ("BOOTX64.EFI", "fbx64.efi", "mmx64.efi"), "ubuntu": ("BOOTX64.CSV", "grub.cfg", "grubx64.efi", "mmx64.efi", "shimx64.efi")}
BOOT_SIZES = {"BOOTX64.EFI": 966_664, "shimx64.efi": 966_664, "mmx64.efi": 856_280, "fbx64.efi": 88_856, "grubx64.efi": 2_392_968,
              "BOOTX64.CSV": 108, "unicode.pf2": 2_393_617, "core.efi": 188_416, "grub.efi": 188_416}
GRUB_MODULES = ("acpi.mod", "all_video.mod", "boot.mod", "cat.mod", "chain.mod", "command.lst", "configfile.mod", "core.efi", "echo.mod",
                "efi_gop.mod", "efinet.mod", "ext2.mod", "fat.mod", "fs.lst", "grub.efi", "gzio.mod", "linux.mod", "load.cfg", "loadenv.mod",
                "moddep.lst", "normal.mod", "part_gpt.mod", "part_msdos.mod", "search.mod", "search_label.mod", "test.mod", "video.mod")

SIZES = {"sshd": 917192, "git": 3901224, "nginx": 1194616, "mysqld": 64886736, "docker": 34537448, "snap": 22176712, "psql": 723528,
         "php": 5612448, "apache2": 696152, "redis-server": 1834512, "vim": 3670144, "bash": 1396520, "ls": 138208, "cat": 35280, "ps": 137688, "sh": 125688, "wget": 503856, "curl": 260328, "ssh": 846888, "cp": 141824,
         "rm": 59912, "chmod": 59816, "sudo": 232416, "top": 133520, "grep": 186408, "uname": 35208, "id": 39432, "ip": 723440, "nc": 39400}
FILTERS = ("cat", "head", "tail", "grep", "egrep", "fgrep", "wc", "sort", "uniq", "cut", "awk", "mawk", "tr", "tee", "base64", "md5sum", "sha1sum",
           "sha256sum", "rev", "nl", "less", "more", "strings", "xargs", "sed")


class System:
    """One connection to the invented server: `execute(line)` gives (text, end of session)."""

    def __init__(self, ident: Identity, files: Overlay | None = None, *, peer: str = "", peer_port: int = 0, port: int = 22,
                 terminal: bool = True, now: Callable[[], float] = time.time) -> None:
        self.ident, self.ov, self.now = ident, files if files is not None else Overlay(), now
        self.peer, self.peer_port, self.port, self.terminal = peer or self._local_peer(), peer_port or 50000 + int(now()) % 9000, port, terminal
        self.login = now()
        self.cwd, self.oldpwd, self.status, self.depth = "/root", "/root", 0, 0
        up = ident.uptime(self.login)
        self.pid = 1500 + int(up / 31) % 30000 + int(self.login) % 97
        self.next_pid = self.pid + 7
        self.tty = "pts/0" if terminal else "?"
        self.history: list[str] = []
        self.funcs: dict[str, tuple] = {}  # name -> (size, body)
        self.args: list[str] = []  # $1 $2 ... of the function that runs
        self.fds: dict[str, Any] = {"0": None, "1": "1", "2": "2"}  # open file descriptors: where they go (the terminal, or nowhere)
        self.delay = 0.0
        self._late = False  # the last command wrote its stderr after its stdout (docker pull, apt update)
        self.env = {"SHELL": "/bin/bash", "PWD": "/root", "LOGNAME": "root", "HOME": "/root", "LANG": "C.UTF-8", "USER": "root",
                    "SHLVL": "1", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin",
                    "MAIL": "/var/mail/root", "SSH_CLIENT": f"{self.peer} {self.peer_port} {port}",
                    "SSH_CONNECTION": f"{self.peer} {self.peer_port} {ident.ip} {port}", "HOSTNAME": ident.hostname, "_": "/usr/bin/env"}
        if terminal:
            self.env.update(TERM="xterm-256color", SSH_TTY="/dev/pts/0")
        kernels = self._kernels()  # their links in /boot, kept up by the kernel packages: .old is the kernel before (or the only one)
        self.LINKS = {**System.LINKS, **{f"/boot/{n}{old}": f"{n}-{kernels[k][0]}" for n in ("vmlinuz", "initrd.img") for old, k in (("", 0), (".old", -1))}}

    def __getstate__(self) -> dict[str, Any]:
        """What goes to the process of the fake shell and back (honeybox.py): the session, not what can be worked out again."""
        return {k: v for k, v in self.__dict__.items() if k not in ("_base", "_texts", "_dirs", "_feed", "_fds")}

    @staticmethod
    def _local_peer() -> str:
        return "10.8.0.6"

    # ------------------------------------------------------------- facts

    @property
    def bash(self) -> str:
        """How bash names itself in its messages."""
        return "-bash" if self.terminal else "bash: line 1"

    @property
    def hostname(self) -> str:
        return self.ident.hostname

    def users_logged_in(self) -> int:
        return 1 if self.terminal else 0

    def processes(self) -> list[dict[str, Any]]:
        """Every process, like ps sees it (the list is the same within a boot; this connection's ones come last)."""
        i, now = self.ident, self.now()
        boot = i.boot(now)
        r = _r(i.seed, "pids", int(boot))
        out, pid = [], 1
        svc = i.services()
        out.append(dict(user="root", pid=1, ppid=0, cmd=svc[0][1], rss=svc[0][2], cpu=svc[0][3], start=boot + 1, tty="?", stat="Ss"))
        for name in i.kthreads():
            pid += 1 if pid < 20 else r.randint(1, 4)
            out.append(dict(user="root", pid=pid, ppid=2 if name != "kthreadd" else 0, cmd=f"[{name}]", rss=0, cpu=0.0,
                            start=boot + (1 if pid < 200 else r.randint(2, 900)), tty="?", stat="I<" if "H" in name or name in ("netns", "md") else "S"))
        pid = max(pid + 40, 380)
        for user, cmd, rss, cpu, _unit in svc[1:]:
            pid += r.randint(3, 60)
            stat = "Ss" if not cmd.startswith(("nginx: worker", "php-fpm: pool", "postgres: ", "/usr/sbin/apache2 -k start")) or user == "root" else "S"
            out.append(dict(user=user, pid=pid, ppid=1, cmd=cmd, rss=int(rss * r.uniform(0.9, 1.15)), cpu=cpu, start=boot + r.randint(4, 30),
                            tty="ttyS0" if "ttyS0" in cmd else "tty1" if "tty1" in cmd else "?", stat=stat + ("+" if "agetty" in cmd else "")))
        sshd = next(p["pid"] for p in out if "sshd" in p["cmd"])
        out.append(dict(user="root", pid=self.pid, ppid=sshd, cmd=f"sshd: root@{'pts/0' if self.terminal else 'notty'}", rss=11200, cpu=0.0,
                        start=self.login, tty="?", stat="Ss"))
        out.append(dict(user="root", pid=self.pid + 6, ppid=self.pid, cmd="-bash" if self.terminal else "bash -c", rss=5200, cpu=0.0,
                        start=self.login, tty=self.tty, stat="Ss"))
        return out

    def listening(self) -> list[tuple[str, str, int, str]]:
        """(proto, address, port, process) - the services that listen."""
        procs = {p["cmd"]: p["pid"] for p in self.processes()}

        def pid(part: str) -> int:
            return next((v for k, v in procs.items() if part in k), 1)
        out = [("udp", "127.0.0.53%lo", 53, f'"systemd-resolve",pid={pid("resolved")},fd=13'),
               ("tcp", "127.0.0.53%lo", 53, f'"systemd-resolve",pid={pid("resolved")},fd=14'),
               ("tcp", "0.0.0.0", self.port, f'"sshd",pid={pid("sshd -D")},fd=3'), ("tcp", "[::]", self.port, f'"sshd",pid={pid("sshd -D")},fd=4')]
        s = self.ident.stack
        if "nginx" in s:
            out += [("tcp", "0.0.0.0", 80, f'"nginx",pid={pid("nginx: master")},fd=6'), ("tcp", "0.0.0.0", 443, f'"nginx",pid={pid("nginx: master")},fd=8'),
                    ("tcp", "[::]", 80, f'"nginx",pid={pid("nginx: master")},fd=7')]
        if "apache2" in s:
            out += [("tcp", "*", 80, f'"apache2",pid={pid("apache2")},fd=4')]
        if "mysql" in s:
            out += [("tcp", "127.0.0.1", 3306, f'"mysqld",pid={pid("mysqld")},fd=23'), ("tcp", "127.0.0.1", 33060, f'"mysqld",pid={pid("mysqld")},fd=21')]
        if "postgres" in s:
            out.append(("tcp", "127.0.0.1", 5432, f'"postgres",pid={pid("bin/postgres")},fd=5'))
        if "redis" in s:
            out.append(("tcp", "127.0.0.1", 6379, f'"redis-server",pid={pid("redis-server")},fd=6'))
        return out

    # ------------------------------------------------------------- files

    def path(self, p: str) -> str:
        p = "/root" + p[1:] if p.startswith("~") else p
        parts: list[str] = [] if p.startswith("/") else [x for x in self.cwd.split("/") if x]
        for x in p[:2000].split("/"):
            if x == "..":
                parts = parts[:-1]
            elif x not in ("", "."):
                parts.append(x)
        return "/" + "/".join(parts[:200])

    _base: tuple[float, dict[str, list[str]]] | None = None
    _texts: dict[str, Any] | None = None

    def base_dirs(self) -> dict[str, list[str]]:
        """The directories of the machine (built once a minute per connection - /proc and /tmp change with the boot)."""
        now = self.now()
        if self._base is not None and abs(now - self._base[0]) < 60:
            return self._base[1]
        d = self._build_dirs()
        self._base = (now, d)
        return d

    def _build_dirs(self) -> dict[str, list[str]]:
        i = self.ident
        d = {"/": ["bin", "boot", "dev", "etc", "home", "lib", "lib32", "lib64", "libx32", "lost+found", "media", "mnt", "opt", "proc", "root", "run",
                   "sbin", "srv", "sys", "tmp", "usr", "var"],
             "/etc": ["adduser.conf", "alternatives", "apt", "bash.bashrc", "cloud", "cron.d", "cron.daily", "crontab", "debian_version", "default",
                      "fstab", "group", "hostname", "hosts", "init.d", "issue", "issue.net", "ld.so.conf", "localtime", "logrotate.d", "lsb-release",
                      "machine-id", "netplan", "network", "os-release", "pam.d", "passwd", "profile", "resolv.conf", "security", "shadow", "shells",
                      "ssh", "ssl", "sudoers", "sudoers.d", "sysctl.conf", "systemd", "timezone", "ufw"] + [s for s in ("nginx", "mysql", "php", "redis",
                                                                                                                          "postgresql", "docker", "apache2")
                                                                                                             if any(s.startswith(x[:5]) for x in i.stack)],
             "/etc/ssh": ["moduli", "ssh_config", "ssh_config.d", "ssh_host_ecdsa_key.pub", "ssh_host_ed25519_key.pub", "ssh_host_rsa_key.pub",
                          "sshd_config", "sshd_config.d"],
             "/etc/apt": ["apt.conf.d", "auth.conf.d"] + ([] if i.version_id == "20.04" else ["keyrings"])
             + ["preferences.d", "sources.list", "sources.list.d", "trusted.gpg.d"],
             "/etc/apt/sources.list.d": ["ubuntu.sources"] if i.version_id == "24.04" else [], "/etc/apt/apt.conf.d": [], "/etc/apt/auth.conf.d": [],
             "/etc/apt/keyrings": [], "/etc/apt/preferences.d": [], "/etc/apt/trusted.gpg.d": [],
             "/etc/ssh/sshd_config.d": [], "/etc/ssh/ssh_config.d": [], "/etc/cron.d": ["e2scrub_all"], "/etc/sudoers.d": ["README"],
             "/home": ["ubuntu"], "/home/ubuntu": [".bash_logout", ".bashrc", ".profile", ".ssh"], "/home/ubuntu/.ssh": ["authorized_keys"],
             "/root": [".bashrc", ".profile", ".bash_history", ".ssh", ".cache"], "/root/.ssh": ["authorized_keys"], "/root/.cache": [],
             "/tmp": self._private(), "/var/tmp": self._private(), "/dev/shm": [], "/opt": [], "/srv": [], "/mnt": [], "/media": [],
             "/var": ["backups", "cache", "crash", "lib", "local", "lock", "log", "mail", "opt", "run", "snap", "spool", "tmp", "www"],
             "/var/log": ["alternatives.log", "apt", "auth.log", "btmp", "cloud-init.log", "dmesg", "dpkg.log", "journal", "kern.log", "lastlog",
                          "syslog", "wtmp"] + (["nginx"] if "nginx" in i.stack else []) + (["mysql"] if "mysql" in i.stack else []),
             "/var/www": ["html"], "/var/www/html": ["index.html" if "php" not in i.stack else "index.php"], "/var/backups": [], "/var/spool": ["cron"],
             "/usr": ["bin", "games", "include", "lib", "lib32", "lib64", "libexec", "libx32", "local", "sbin", "share", "src"],
             "/usr/local": ["bin", "etc", "games", "include", "lib", "man", "sbin", "share", "src"], "/usr/local/bin": [],
             "/usr/bin": sorted((set(INSTALLED) - set(BUILTINS) - {"sh", "dash"} | {"[", "dash", "sh", "bash"} | self.own_commands()) - SBIN),
             "/usr/sbin": sorted((set(INSTALLED) | self.own_commands()) & SBIN),
             "/proc": [str(p["pid"]) for p in self.processes()] + ["cpuinfo", "loadavg", "meminfo", "mounts", "uptime", "version", "stat", "self"],
             "/proc/self": ["cgroup", "status"], "/proc/1": ["cgroup", "status"], "/sys": ["block", "class", "devices", "firmware", "fs", "kernel", "module"],
             "/sys/class": ["dmi", "net"], "/sys/class/dmi": ["id"], "/sys/class/dmi/id": ["product_name", "sys_vendor", "board_vendor"],
             "/boot": ["efi", "grub", *(f"{n}{x}" for n in ("initrd.img", "vmlinuz") for x in ("", ".old")),
                       *(f"{n}-{k[0]}" for n in ("System.map", "config", "initrd.img", "vmlinuz") for k in self._kernels())],
             "/dev": ["null", "zero", "random", "urandom", "tty", "pts", "shm", i.disk, f"{i.disk}1", f"{i.disk}15"], "/run": ["sshd", "systemd", "user"],
             "/lost+found": [], "/boot/efi": ["EFI"], "/boot/efi/EFI": ["BOOT", "ubuntu"], "/boot/efi/EFI/BOOT": list(EFI_FILES["BOOT"]),
             "/boot/efi/EFI/ubuntu": list(EFI_FILES["ubuntu"]), "/boot/grub": ["fonts", "grub.cfg", "grubenv", "unicode.pf2", "x86_64-efi"],
             "/boot/grub/fonts": ["unicode.pf2"], "/boot/grub/x86_64-efi": list(GRUB_MODULES),
             "/var/log/apt": ["eipp.log.xz", "history.log", "term.log"], "/var/log/journal": [i.machine_id], f"/var/log/journal/{i.machine_id}": [],
             "/var/log/nginx": ["access.log", "error.log"], "/var/log/mysql": ["error.log"]}
        for link in ("bin", "sbin", "lib", "lib32", "lib64", "libx32"):
            d.pop("/" + link, None)
        for svc in ("nginx", "mysql"):  # a service's log directory is there with the service only
            if svc not in i.stack:
                d.pop(f"/var/log/{svc}", None)
        for t in ("/tmp", "/var/tmp"):
            for x in self._private():
                d[f"{t}/{x}"] = ["tmp"]
                d[f"{t}/{x}/tmp"] = []
        return d

    def _private(self) -> list[str]:
        i = self.ident
        h = hashlib.md5(f"{i.seed}:{int(i.boot(self.now()))}".encode(), usedforsecurity=False).hexdigest()
        r = _r(i.seed, "private", h)
        units = ["systemd-logind.service", "systemd-resolved.service", "systemd-timesyncd.service"]
        return [f"systemd-private-{h}-{u}-{''.join(r.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789') for _ in range(6))}"
                for u in units]

    LINKS = {"/bin": "usr/bin", "/sbin": "usr/sbin", "/lib": "usr/lib", "/lib32": "usr/lib32", "/lib64": "usr/lib64", "/libx32": "usr/libx32"}

    def base_file(self, p: str) -> str | None:
        i, now = self.ident, self.now()
        if p.startswith(("/bin/", "/sbin/")):
            p = "/usr" + p
        if p.startswith(("/usr/bin/", "/usr/sbin/")) and p.rsplit("/", 1)[1] in self.base_dirs().get(p.rsplit("/", 1)[0], ()):
            name = p.rsplit("/", 1)[1]
            return "\x7fELF" + "\0" * min(program_size(name), 200)
        if p.startswith(("/var/log/nginx/", "/var/log/mysql/")) and p.split("/")[3] not in i.stack:  # logs of a service it does not run
            return None
        if self._texts is None:
            self._texts = self._build_texts()
        f = self._texts.get(p)
        return f() if callable(f) else f

    def _build_texts(self) -> dict[str, Any]:
        """Every file with content: fixed texts once, what changes with time as a function."""
        i, now = self.ident, self.now()
        return sources_list(i.codename, i.version_id) | {
            "/etc/hostname": i.hostname + "\n", "/etc/timezone": "Etc/UTC\n", "/etc/machine-id": i.machine_id + "\n",
            "/etc/hosts": f"127.0.0.1 localhost\n127.0.1.1 {i.hostname}\n\n# The following lines are desirable for IPv6 capable hosts\n::1 ip6-localhost ip6-loopback\n"
                          "fe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n",
            "/etc/issue": f"{i.pretty} \\n \\l\n\n", "/etc/issue.net": i.pretty + "\n",
            "/etc/os-release": (f'PRETTY_NAME="{i.pretty}"\nNAME="Ubuntu"\nVERSION_ID="{i.version_id}"\nVERSION="{i.pretty[7:].replace(" LTS", "")} LTS '
                                f'({i.rel["name"]})"\nVERSION_CODENAME={i.codename}\nID=ubuntu\nID_LIKE=debian\nHOME_URL="https://www.ubuntu.com/"\n'
                                'SUPPORT_URL="https://help.ubuntu.com/"\nBUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\n'
                                f'PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"\nUBUNTU_CODENAME={i.codename}\n'),
            "/etc/lsb-release": f"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={i.version_id}\nDISTRIB_CODENAME={i.codename}\nDISTRIB_DESCRIPTION=\"{i.pretty}\"\n",
            "/etc/debian_version": {"20.04": "bullseye/sid", "22.04": "bookworm/sid", "24.04": "trixie/sid"}[i.version_id] + "\n",
            "/etc/passwd": self.passwd(), "/etc/group": self.group(), "/etc/shadow": self.shadow(),
            "/etc/shells": "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n/usr/bin/sh\n/bin/dash\n/usr/bin/dash\n",
            "/etc/resolv.conf": "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n",
            "/etc/fstab": f"LABEL=cloudimg-rootfs\t/\t ext4\tdiscard,errors=remount-ro\t0 1\nLABEL=UEFI\t/boot/efi\tvfat\tumask=0077\t0 1\n",
            "/etc/crontab": ("SHELL=/bin/sh\n# You can also override PATH, but by default, newer versions inherit it from the environment\n\n"
                             "17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n25 6\t* * *\troot\ttest -x /usr/sbin/anacron || "
                             "{ cd / && run-parts --report /etc/cron.daily; }\n47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report "
                             "/etc/cron.weekly; }\n52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }\n#\n"),
            "/etc/ssh/sshd_config": ("Include /etc/ssh/sshd_config.d/*.conf\n\n" + (f"Port {self.port}\n" if self.port != 22 else "#Port 22\n") +
                                     "#AddressFamily any\n#ListenAddress 0.0.0.0\n\nPermitRootLogin yes\n#StrictModes yes\n#MaxAuthTries 6\n\n"
                                     "PasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM yes\n\nX11Forwarding yes\nPrintMotd no\n"
                                     "AcceptEnv LANG LC_*\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server\n"),
            "/etc/sudoers.d/README": "#\n# Files in /etc/sudoers.d are parsed and included by sudo\n#\n",
            "/root/.bashrc": "# ~/.bashrc: executed by bash(1) for non-login shells.\n\n[ -z \"$PS1\" ] && return\n\nHISTCONTROL=ignoredups:ignorespace\n"
                             "shopt -s histappend\nHISTSIZE=1000\nHISTFILESIZE=2000\nshopt -s checkwinsize\n\nalias ls='ls --color=auto'\n",
            "/root/.profile": "# ~/.profile: executed by Bourne-compatible login shells.\n\nif [ \"$BASH\" ]; then\n  if [ -f ~/.bashrc ]; then\n    . ~/.bashrc\n"
                              "  fi\nfi\n\nmesg n 2> /dev/null || true\n",
            "/root/.bash_history": self.bash_history(), "/root/.ssh/authorized_keys": self.admin_key(),
            "/home/ubuntu/.ssh/authorized_keys": self.admin_key(), "/home/ubuntu/.bashrc": "# ~/.bashrc: executed by bash(1) for non-login shells.\n",
            "/home/ubuntu/.profile": "# ~/.profile: executed by the command interpreter for login shells.\n", "/home/ubuntu/.bash_logout": "# ~/.bash_logout\n",
            "/proc/cpuinfo": self.cpuinfo(), "/proc/meminfo": self.meminfo, "/proc/version": self.proc_version() + "\n",
            "/proc/uptime": lambda: f"{i.uptime(self.now()):.2f} {i.uptime(self.now()) * i.cores * 0.93:.2f}\n",
            "/proc/loadavg": lambda: "{:.2f} {:.2f} {:.2f} 1/{} {}\n".format(*i.load(self.now()), len(self.processes()) + 30, self.next_pid),
            "/proc/mounts": self.mounts(proc=True), "/proc/self/cgroup": f"0::/user.slice/user-0.slice/session-{self.pid % 900 + 3}.scope\n",
            "/proc/1/cgroup": "0::/init.scope\n", "/proc/self/status": lambda: f"Name:\tcat\nState:\tR (running)\nPid:\t{self.next_pid}\nPPid:\t{self.pid + 6}\nUid:\t0\t0\t0\t0\n",
            "/proc/1/status": "Name:\tsystemd\nState:\tS (sleeping)\nPid:\t1\nPPid:\t0\nUid:\t0\t0\t0\t0\n",
            "/proc/stat": lambda: f"cpu  {int(i.uptime(self.now()) * 2.1)} 1204 {int(i.uptime(self.now()) * 0.9)} {int(i.uptime(self.now()) * 92 * i.cores)} 2108 0 311 77 0 0\n",
            "/sys/class/dmi/id/product_name": i.virt[3] + "\n", "/sys/class/dmi/id/sys_vendor": i.virt[2] + "\n",
            "/sys/class/dmi/id/board_vendor": i.virt[2] + "\n",
            "/var/www/html/index.html": "<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n</head>\n<body>\n<h1>Welcome to nginx!</h1>\n</body>\n</html>\n",
            "/var/www/html/index.php": "<?php\nrequire __DIR__ . '/../app/bootstrap.php';\n",
            "/etc/ssh/ssh_host_ed25519_key.pub": host_pub(i, "ed25519"),
            "/dev/null": "", "/var/log/auth.log": self.auth_log, "/var/log/syslog": self.syslog,
            "/var/log/dpkg.log": self.dpkg_log, "/var/log/apt/history.log": self.apt_history, "/var/log/apt/term.log": self.apt_term,
            "/var/log/apt/eipp.log.xz": "\xfd7zXZ\x00\x00\x04\xe6\xd6\xb4F", "/var/log/kern.log": "", "/var/log/nginx/access.log": "",
            "/var/log/nginx/error.log": "", "/var/log/mysql/error.log": "",
            "/var/log/dmesg": lambda: self.command(["dmesg"], None)[0], "/var/log/btmp": "", "/var/log/wtmp": "\x07\x00" + "\x00" * 380,
            "/var/log/lastlog": "\x00" * 292, "/var/log/cloud-init.log": self.cloud_init_log,
            "/var/log/alternatives.log": time.strftime("update-alternatives %Y-%m-%d %H:%M:%S: run with --install /usr/bin/editor editor /usr/bin/vim.basic 30\n",
                                                       time.gmtime(i.installed + 400)),
            **{f"/boot/{n}-{k[0]}": c for k in self._kernels() for n, c in (
                ("vmlinuz", "MZ\xea\x07\x00\xc0\x07\x8c\xc8\x8e\xd8"), ("initrd.img", "070701" + "0" * 104),
                ("System.map", "0000000000000000 D __per_cpu_start\n0000000000001000 D cpu_debug_store\n"),
                ("config", f"#\n# Automatically generated file; DO NOT EDIT.\n# Linux/x86 {k[0].removesuffix('-generic')} Kernel Configuration\n#\n"
                           "CONFIG_64BIT=y\nCONFIG_X86_64=y\nCONFIG_LOCALVERSION=\"\"\nCONFIG_HYPERVISOR_GUEST=y\nCONFIG_KVM_GUEST=y\nCONFIG_VIRTIO_BLK=y\n"
                           "CONFIG_VIRTIO_NET=y\n"))},
            "/boot/grub/unicode.pf2": "FILE\x00\x00\x00\x04PFF2NAME", "/boot/grub/fonts/unicode.pf2": "FILE\x00\x00\x00\x04PFF2NAME",
            **{f"/boot/grub/x86_64-efi/{n}": "\x7fELF\x02\x01\x01" for n in GRUB_MODULES if n.endswith(".mod")},
            "/boot/grub/x86_64-efi/core.efi": "MZ\x90\x00\x03", "/boot/grub/x86_64-efi/grub.efi": "MZ\x90\x00\x03",
            "/boot/grub/x86_64-efi/command.lst": "".join(f"{n}: {n}\n" for n in ("acpi", "boot", "cat", "chainloader", "configfile", "echo",
                                                                                   "insmod", "linux", "initrd", "load_env", "normal", "search", "test")),
            "/boot/grub/x86_64-efi/fs.lst": "btrfs\next2\nfat\niso9660\nntfs\nxfs\nzfs\n",
            "/boot/grub/x86_64-efi/moddep.lst": "boot:\ncat: extcmd\nconfigfile: normal\nlinux: relocator mmap boot fdt\nnormal: boot extcmd crypto terminal gettext\n",
            "/boot/grub/x86_64-efi/load.cfg": "search.fs_label cloudimg-rootfs root\nset prefix=($root)'/boot/grub'\n",
            **{f"/boot/efi/EFI/{d}/{n}": "MZ\x90\x00\x03" for d, names in EFI_FILES.items() for n in names if n.endswith(".efi") or n.endswith(".EFI")},
            "/boot/efi/EFI/ubuntu/BOOTX64.CSV": "\xff\xfes\x00h\x00i\x00m\x00x\x006\x004\x00.\x00e\x00f\x00i\x00,\x00",
            "/boot/efi/EFI/ubuntu/grub.cfg": "search.fs_label cloudimg-rootfs root\nset prefix=($root)'/boot/grub'\nconfigfile $prefix/grub.cfg\n",
            "/boot/grub/grub.cfg": (f"#\n# DO NOT EDIT THIS FILE\n#\n# It is automatically generated by grub-mkconfig using templates\n#\n"
                                    f"menuentry 'Ubuntu' --class ubuntu --class gnu-linux --class gnu --class os {{\n"
                                    f"\tlinux\t/boot/vmlinuz-{i.kernel_release} root=LABEL=cloudimg-rootfs ro console=tty1 console=ttyS0\n"
                                    f"\tinitrd\t/boot/initrd.img-{i.kernel_release}\n}}\n"
                                    "submenu 'Advanced options for Ubuntu' {\n" + "".join(
                                        f"\tmenuentry 'Ubuntu, with Linux {k[0]}' --class ubuntu --class gnu-linux --class gnu --class os {{\n"
                                        f"\t\tlinux\t/boot/vmlinuz-{k[0]} root=LABEL=cloudimg-rootfs ro console=tty1 console=ttyS0\n"
                                        f"\t\tinitrd\t/boot/initrd.img-{k[0]}\n\t}}\n" for k in self._kernels()) + "}\n"),
            "/boot/grub/grubenv": (lambda head: head + "#" * (1024 - len(head)))(
                "# GRUB Environment Block\n# WARNING: Do not edit this file by tools other than grub-editenv!!!\n"),
            "/etc/ssh/ssh_config": ("# This is the ssh client system-wide configuration file.  See\n# ssh_config(5) for more information.\n\n"
                                    "Include /etc/ssh/ssh_config.d/*.conf\n\nHost *\n#   ForwardAgent no\n#   PasswordAuthentication yes\n"
                                    "#   Port 22\n    SendEnv LANG LC_*\n    HashKnownHosts yes\n    GSSAPIAuthentication yes\n"),
            "/etc/ssh/moduli": "# $OpenBSD: moduli,v 1.33 2023/10/25 20:26:01 dtucker Exp $\n# Time Type Tests Tries Size Generator Modulus\n" + "".join(
                f"20230529{h:06d} 2 6 100 3071 {g} {hashlib.sha512(f'{i.version_id}:{k}'.encode()).hexdigest().upper() * 3}\n"
                for k, (h, g) in enumerate(((10101, 2), (10233, 5), (11532, 2), (12004, 5)))),
            "/etc/ssh/ssh_host_ecdsa_key.pub": host_pub(i, "ecdsa"), "/etc/ssh/ssh_host_rsa_key.pub": host_pub(i, "rsa"),
        }

    def stat(self, p: str) -> tuple[str, int, float] | None:
        """(mode string, size, mtime) of a path, None if it does not exist."""
        i, now = self.ident, self.now()
        self.spend(20)
        if self.ov.removed(p):
            return None
        if p in self.ov.files:
            c, mode, t = self.ov.files[p]
            return mode, len(c), t
        if p in self.ov.dirs:
            return "drwxr-xr-x", 4096, self.ov.dirs[p]
        if p in self.LINKS:
            return "lrwxrwxrwx", len(self.LINKS[p]), self._kernels()[0][3] - 11 if p.startswith("/boot/") else i.installed
        boot = self._boot_stat(p)
        if boot is not None:
            return boot
        h = int(hashlib.md5(f"{i.seed}:{p}".encode(), usedforsecurity=False).hexdigest()[:6], 16)
        if self.listing(p) is not None:
            t = (now if p.startswith(("/proc", "/tmp", "/run", "/dev")) else self.login if p == "/root" else self._upgrade_end() + 1
                 if p == "/var/log/apt" else i.installed + h % (300 * DAY))
            return ("drwx------" if p in ("/root", "/root/.ssh", "/root/.cache", "/home/ubuntu/.ssh") or "/systemd-private-" in p and p.count("/") == 2
                    else "drwxrwxrwt" if p in ("/tmp", "/var/tmp") or p.endswith(".service-" + p[-6:] + "/tmp")
                    else "drwxr-xr-x"), 4096, min(t, now)
        c = self.read(p)
        if c is None:
            return None
        t = (now if p.startswith(("/proc", "/sys", "/dev")) else self._upgrade_end() + 1 if p.startswith(("/var/log/apt/", "/var/log/dpkg.log"))
             else i.installed + 600 if p == "/var/log/alternatives.log"
             else i.boot(now) + 21 if p == "/var/log/cloud-init.log"
             else self.login - 7 * DAY + h % (6 * DAY) if p.startswith(("/root/.bash_history", "/var/log"))
             else i.installed + h % (200 * DAY))
        mode = ("-rwxr-xr-x" if "/bin/" in p or p.startswith("/usr/sbin") else "-rw-------" if p.startswith("/root/") or p in ("/etc/shadow",)
                else "-r--r-----" if p == "/etc/sudoers" else "-r--r--r--" if p.startswith(("/proc", "/sys")) else "-rw-r--r--")
        size = 0 if p.startswith("/proc") else program_size(p.rsplit("/", 1)[-1]) if "/bin/" in p or "/sbin/" in p else len(c)
        return mode, size, min(t, now)

    def _kernels(self) -> list[tuple[str, float, float | None, float]]:
        """The installed kernels, the running one first: (release, built, the kernel file's time if known, when the `apt upgrade`
        that brought it was done). `apt upgrade` puts a new kernel beside the old one, and autoremove keeps that one too."""
        i = self.ident
        if not i.patch:
            return [(i.kernel_release, i.kernel_built, None, i.installed + 620)]
        rows = [(i.patch, i.kernel_upgraded)] + ([(i.old_kernel, i.old_kernel_upgraded)] if i.old_kernel else [])
        return [(f"{x['kernel']}-generic", x["kernel_built"], x["vmlinuz"], i.upgrade_end(t)) for x, t in rows]

    def _boot_stat(self, p: str) -> tuple[str, int, float] | None:
        """/boot: the kernel's files as its package brought them, the initrd and grub.cfg from the upgrade that installed it,
        grubenv from the last boot, the rest from the image; the EFI partition is vfat with the masks of /etc/fstab."""
        if not (p == "/boot" or p.startswith("/boot/")):
            return None
        i, now = self.ident, self.now()
        end = self._kernels()[0][3]
        hm = int(hashlib.md5(f"{i.seed}:{p}".encode(), usedforsecurity=False).hexdigest()[:8], 16)
        vml, cfg, smap, initrd = KERNEL_SIZES[i.version_id]
        name = p.rsplit("/", 1)[-1]
        if p.startswith("/boot/efi"):  # vfat: no times for its root directory, owner only (umask 0077)
            if p == "/boot/efi":
                return "drwx------", 4096, 0.0
            if self.listing(p) is not None:
                return "drwx------", 4096, min(i.installed, now)
            c = self.read(p)
            return None if c is None else ("-rwx------", BOOT_SIZES.get(name, len(c)), min(i.installed, now))
        known = {"/boot": ("drwxr-xr-x", 4096, end - 11), "/boot/grub": ("drwxr-xr-x", 4096, end - 4),
                 "/boot/grub/grubenv": ("-rw-r--r--", 1024, i.boot(now) + 7)}
        for kr, compiled, image, done in self._kernels():
            hk = int(hashlib.md5(kr.encode(), usedforsecurity=False).hexdigest()[:8], 16)  # the same kernel is the same file everywhere
            scale = 1 + (hk % 400 - 200) / 10000
            # some time after the build; the kernel itself comes from a package of its own (linux-image, signed), whose time a
            # patch level may carry: the changelog's, before the compiler ran
            built = compiled + 1200 + hk % 5400
            known |= {f"/boot/vmlinuz-{kr}": ("-rw-------", int(vml * scale), image or built), f"/boot/System.map-{kr}": ("-rw-------", int(smap * scale), built),
                      f"/boot/config-{kr}": ("-rw-r--r--", int(cfg * scale), built),
                      f"/boot/initrd.img-{kr}": ("-rw-r--r--", int(initrd * (0.88 + (hm % 2400) / 10000)), done - 12)}
        if p in known:
            mode, size, t = known[p]
            return mode, size, min(t, now)
        if p in ("/boot/grub/fonts", "/boot/grub/x86_64-efi"):
            return "drwxr-xr-x", 4096, min(i.installed, now)
        c = self.read(p)
        if c is None:
            return None
        if p == "/boot/grub/grub.cfg":
            return "-r--r--r--", len(c), min(end - 4, now)
        size = BOOT_SIZES.get(name) or (1_500 + hm % 60_000 if name.endswith(".mod") else len(c))
        return "-rw-r--r--", size, min(i.installed, now)

    def read(self, p: str) -> str | None:
        """The content of a file - what this visitor wrote, then the invented machine."""
        self.spend(20)
        if p in self._fds:
            return self._fds[p]
        if self.ov.removed(p):
            return None
        if p in self.ov.files:
            return self.ov.files[p][0]
        if p.startswith("/boot/") and p in self.LINKS:
            return self.read("/boot/" + self.LINKS[p])
        x = self.extra_read(p)
        return x if x is not None else self.base_file(p)

    def listing(self, p: str) -> list[str] | None:
        """The names in a directory, None if it is not one."""
        self.spend(20)
        if self.ov.removed(p):
            return None
        p = "/usr" + p if p in ("/bin", "/sbin") else p
        base = self.base_dirs().get(p)
        extra = self.extra_list(p)
        mine = p in self.ov.dirs
        if base is None and extra is None and not mine:
            return None
        names = set(base or []) | set(extra or [])
        pre = "" if p == "/" else p
        for x in [*self.ov.files, *self.ov.dirs]:
            if x.startswith(pre + "/") and "/" not in x[len(pre) + 1:]:
                names.add(x[len(pre) + 1:])
        return sorted(n for n in names if n and not self.ov.removed(f"{pre}/{n}"))

    def extra_read(self, p: str) -> str | None:  # the honeypot's own files (honeyshell.Shell)
        return None

    def extra_list(self, p: str) -> list[str] | set[str] | None:
        return None

    def is_dir(self, p: str) -> bool:
        return self.listing(p) is not None

    def write(self, p: str, data: str, append: bool = False, mode: str = "-rw-r--r--") -> str:
        """'' or the error text."""
        parent = p.rsplit("/", 1)[0] or "/"
        if p.startswith(("/proc/", "/sys/")) or p == "/dev/null":
            return ""
        if self.is_dir(p):
            return "Is a directory"
        if not self.is_dir(parent):
            return "No such file or directory"
        old = self.read(p) if append else ""
        new = (old or "") + data
        cur = self.ov.files.get(p)
        if len(new) > MAX_FILE or self.ov.size - len(cur[0] if cur else "") + len(new) + (0 if cur else len(p)) > MAX_TOTAL or \
                (cur is None and len(self.ov.files) + len(self.ov.dirs) >= MAX_ENTRIES):
            return "No space left on device"
        self.ov.gone.discard(p)
        self.ov.files[p] = [new, cur[1] if cur else mode, self.now()]
        return ""

    def mkdir(self, p: str) -> str:
        if self.stat(p) is not None:
            return "File exists"
        if not self.is_dir(p.rsplit("/", 1)[0] or "/"):
            return "No such file or directory"
        if len(self.ov.files) + len(self.ov.dirs) >= MAX_ENTRIES or self.ov.size + len(p) > MAX_TOTAL:
            return "No space left on device"
        self.ov.gone.discard(p)
        self.ov.dirs[p] = self.now()
        return ""

    def remove(self, p: str) -> None:
        for x in [x for x in self.ov.files if x == p or x.startswith(p + "/")]:
            del self.ov.files[x]
        for x in [x for x in self.ov.dirs if x == p or x.startswith(p + "/")]:
            del self.ov.dirs[x]
        if self.stat(p) is not None and len(self.ov.gone) < 200 and self.ov.size + len(p) <= MAX_TOTAL:
            self.ov.gone.add(p)

    def walk(self, root: str, limit: int = 160) -> list[str]:
        out, todo = [], [root]
        while todo and len(out) < limit:
            d = todo.pop(0)
            if d.startswith(("/proc", "/sys", "/dev")) and d != root:
                continue
            for n in self.listing(d) or []:
                p = ("" if d == "/" else d) + "/" + n
                out.append(p)
                if self.listing(p) is not None and p not in self.LINKS:
                    todo.append(p)
        return out[:limit]

    _walk = walk

    # ------------------------------------------------------------- generated texts

    def passwd(self) -> str:
        rows = ["root:x:0:0:root:/root:/bin/bash", "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin", "bin:x:2:2:bin:/bin:/usr/sbin/nologin",
                "sys:x:3:3:sys:/dev:/usr/sbin/nologin", "sync:x:4:65534:sync:/bin:/bin/sync", "games:x:5:60:games:/usr/games:/usr/sbin/nologin",
                "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin", "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin", "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin",
                "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin", "uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin",
                "proxy:x:13:13:proxy:/bin:/usr/sbin/nologin", "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
                "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin", "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin",
                "irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin", "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
                "_apt:x:100:65534::/nonexistent:/usr/sbin/nologin", "systemd-network:x:101:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin",
                "systemd-resolve:x:102:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin", "messagebus:x:103:104::/nonexistent:/usr/sbin/nologin",
                "systemd-timesync:x:104:105:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin", "syslog:x:105:111::/home/syslog:/usr/sbin/nologin",
                "uuidd:x:106:112::/run/uuidd:/usr/sbin/nologin", "tcpdump:x:107:113::/nonexistent:/usr/sbin/nologin", "sshd:x:108:65534::/run/sshd:/usr/sbin/nologin",
                "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash"]
        uid = 109
        for user, name in (("mysql", "MySQL Server,,,"), ("redis", ""), ("postgres", "PostgreSQL administrator,,,")):
            if user in self.ident.stack or (user == "mysql" and "mysql" in self.ident.stack):
                rows.append(f"{user}:x:{uid}:{uid + 7}:{name}:/var/lib/{user}:{'/bin/bash' if user == 'postgres' else '/usr/sbin/nologin'}")
                uid += 1
        return "\n".join(rows) + "\n"

    def group(self) -> str:
        return ("root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:syslog,ubuntu\ntty:x:5:\ndisk:x:6:\nlp:x:7:\nmail:x:8:\nwww-data:x:33:\n"
                "sudo:x:27:ubuntu\nusers:x:100:\nnogroup:x:65534:\nsystemd-journal:x:101:\nubuntu:x:1000:\n")

    def shadow(self) -> str:
        h = hashlib.sha512(f"{self.ident.seed}:shadow".encode()).digest()
        b = base64.b64encode(h).decode().replace("+", ".").rstrip("=")
        alg = "$6$" + b[:16] + "$" + b[16:] if self.ident.version_id == "20.04" else "$y$j9T$" + b[:22] + "$" + b[22:65]
        days = int(self.ident.installed // DAY)
        return f"root:{alg}:{days}:0:99999:7:::\ndaemon:*:{days}:0:99999:7:::\nubuntu:!:{days}:0:99999:7:::\n"

    def admin_key(self) -> str:
        k = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + hashlib.sha256(f"{self.ident.seed}:admin".encode()).digest()).decode()
        return f"ssh-ed25519 {k} admin@{_r(self.ident.seed, 'admin').choice(('laptop', 'workstation', 'deploy', 'build'))}\n"

    def bash_history(self) -> str:
        s = self.ident.stack
        rows = ["apt update", "apt upgrade -y", "df -h", "free -m", "systemctl status ssh", "ufw status"]
        if "nginx" in s:
            rows += ["nginx -t", "systemctl reload nginx", "tail -f /var/log/nginx/error.log"]
        if "mysql" in s:
            rows += ["systemctl restart mysql", "mysql -u root -p"]
        if "docker" in s:
            rows += ["docker ps", "docker images", "docker system prune -f"]
        rows += ["reboot", "uptime", "exit"]
        return "\n".join(rows) + "\n"

    def _upgrade(self) -> tuple[float, list[tuple[str, str, str]]]:
        """When the patch level was installed, and (package, old version, new version) of that `apt upgrade -y`."""
        i = self.ident
        if not i.patch:
            return i.installed + 600, []
        if not i.previous:  # what it ran before is not known: the logs are empty
            return i.upgraded, []
        own, old = self.packages(), i.previous["packages"]
        for n in honeypatches.kernel_packages(i.old_kernel) if i.old_kernel else ():  # there before, whatever brought this level
            own.pop(n, None)
        # old "": newly installed, which `apt upgrade` does for a new kernel only - another package the previous level does
        # not name was there all the same: that list knew fewer packages
        return i.upgraded, [(n, old.get(n, ""), v) for n, v in own.items()
                            if old.get(n) != v and (n in old or n.startswith(("linux-image-", "linux-modules-")))]

    def _upgrade_end(self) -> float:
        i = self.ident
        return i.upgrade_end(i.upgraded) if i.patch else i.installed + 620

    def _arch(self, name: str) -> str:
        return "all" if self._info(name)[1] == "all" else "amd64"

    def dpkg_log(self) -> str:
        t, ups = self._upgrade()
        if self.ident.patch and not ups:
            return ""
        end, n = self._upgrade_end(), len(ups)
        f = lambda x: time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(x))  # noqa: E731
        unpack = lambda k: t + 8 + int(k * (end - 40 - t) / 2 / max(n, 1))  # noqa: E731
        conf = lambda k: unpack(n) + (end - 5 - unpack(n)) * (k + 1) / max(n, 1)  # noqa: E731
        rows = [f"{f(t + 8)} startup archives unpack"]
        for k, (name, old, new) in enumerate(ups):
            a = f"{name}:{self._arch(name)}"
            rows += ([f"{f(unpack(k))} install {a} <none> {new}", f"{f(unpack(k))} status half-installed {a} {new}"] if not old else
                     [f"{f(unpack(k))} upgrade {a} {old} {new}", f"{f(unpack(k))} status half-configured {a} {old}"]) + [f"{f(unpack(k))} status unpacked {a} {new}"]
        rows.append(f"{f(unpack(n))} startup packages configure")
        for k, (name, old, new) in enumerate(ups):
            a = f"{name}:{self._arch(name)}"
            rows += [f"{f(conf(k))} configure {a} {new} <none>", f"{f(conf(k))} status installed {a} {new}"]
        return "\n".join(rows) + "\n"

    def apt_history(self) -> str:
        t, ups = self._upgrade()
        if not ups:
            return ""
        stamp = lambda x: time.strftime("%Y-%m-%d  %H:%M:%S", time.gmtime(x))  # noqa: E731
        new = ", ".join(f"{n}:{self._arch(n)} ({v}, automatic)" for n, old, v in ups if not old)
        items = ", ".join(f"{n}:{self._arch(n)} ({old}, {v})" for n, old, v in ups if old)
        return (f"\nStart-Date: {stamp(t)}\nCommandline: apt upgrade -y\n" + (f"Install: {new}\n" if new else "")
                + f"Upgrade: {items}\nEnd-Date: {stamp(self._upgrade_end())}\n")

    def apt_term(self) -> str:
        """What dpkg printed during that upgrade: unpacking (files named like apt names them: epoch as %3a, a number each),
        then setting up, then the triggers - for a new kernel the initramfs and grub."""
        t, ups = self._upgrade()
        if not ups:
            return ""
        stamp = lambda x: time.strftime("%Y-%m-%d  %H:%M:%S", time.gmtime(x))  # noqa: E731
        files = 68000 + int(hashlib.md5(f"{self.ident.seed}:dpkg-db".encode(), usedforsecurity=False).hexdigest()[:4], 16) % 40000
        width = len(str(len(ups) - 1))
        out = [f"\nLog started: {stamp(t)}"]
        for k, (n, old, new) in enumerate(ups):
            num = f"{k:0{max(2, width)}d}-" if len(ups) > 1 else ""
            out += ([] if old else [f"Selecting previously unselected package {n}."]) + \
                ([] if k else [f"(Reading database ... {files} files and directories currently installed.)"]) + \
                [f"Preparing to unpack .../{num}{n}_{new.replace(':', '%3a')}_{self._arch(n)}.deb ...",
                 f"Unpacking {n} ({new}) " + (f"over ({old}) ..." if old else "...")]
        out += [f"Setting up {n} ({new}) ..." for n, _, new in ups]
        out += ["Processing triggers for man-db (2.10.2-1) ..." if self.ident.version_id == "22.04" else
                "Processing triggers for man-db (2.12.0-4build2) ..." if self.ident.version_id == "24.04" else "Processing triggers for man-db (2.9.1-1) ..."]
        kernel = next((n.removeprefix("linux-image-") for n, _, _ in ups if n.startswith("linux-image-")), None)
        if kernel:
            out += [f"Processing triggers for linux-image-{kernel} ({self.packages().get(f'linux-image-{kernel}', '')}) ...",
                    "/etc/kernel/postinst.d/initramfs-tools:", f"update-initramfs: Generating /boot/initrd.img-{kernel}",
                    "/etc/kernel/postinst.d/zz-update-grub:", "Sourcing file `/etc/default/grub'", "Generating grub configuration file ...",
                    *(f"Found {what}: /boot/{n}-{k[0]}" for k in self._kernels() for what, n in (("linux image", "vmlinuz"), ("initrd image", "initrd.img"))),
                    "done"]
        return "\n".join(out) + f"\nLog ended: {stamp(self._upgrade_end())}\n\n"

    def cloud_init_log(self) -> str:
        """The first boot, with the version of that day, and the running one, with the installed version."""
        i = self.ident

        def ran(boot: float, v: str) -> str:
            at = lambda s: (time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(boot + s)), time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime(boot + s)))  # noqa: E731
            (a, b), (c, d) = at(8), at(21)
            r = _r(i.seed, "cloud-init", int(boot))
            return (f"{a},{r.randrange(1000):03d} - util.py[DEBUG]: Cloud-init v. {v} running 'init-local' at {b}. Up 8.{r.randrange(100):02d} seconds.\n"
                    f"{c},{r.randrange(1000):03d} - util.py[DEBUG]: Cloud-init v. {v} finished at {d}. Datasource DataSourceNoCloud [seed=/dev/sr0].  Up 21.{r.randrange(100):02d} seconds\n")
        pv = self._pv("cloud-init")
        return ran(i.installed, i.first_cloud_init) + (ran(i.boot(self.now()), pv[1]) if pv else "")

    def cpuinfo(self) -> str:
        i = self.ident
        name, vendor, fam, model, step, mhz, cache, addr = i.cpu
        flags = ("fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss syscall nx pdpe1gb rdtscp lm "
                 "constant_tsc rep_good nopl xtopology cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes "
                 "xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch fsgsbase bmi1 avx2 smep bmi2 erms invpcid rdseed adx smap clflushopt xsaveopt "
                 "xsavec xgetbv1 arat")
        blocks = []
        for c in range(i.cores):
            blocks.append(f"processor\t: {c}\nvendor_id\t: {vendor}\ncpu family\t: {fam}\nmodel\t\t: {model}\nmodel name\t: {name}\nstepping\t: {step}\n"
                          f"microcode\t: 0x1\ncpu MHz\t\t: {mhz:.3f}\ncache size\t: {cache}\nphysical id\t: {c}\nsiblings\t: 1\ncore id\t\t: 0\ncpu cores\t: 1\n"
                          f"apicid\t\t: {c}\ninitial apicid\t: {c}\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 13\nwp\t\t: yes\nflags\t\t: {flags}\n"
                          f"bugs\t\t: spectre_v1 spectre_v2 spec_store_bypass\nbogomips\t: {mhz * 2:.2f}\nclflush size\t: 64\ncache_alignment\t: 64\n"
                          f"address sizes\t: {addr}\npower management:\n")
        return "\n".join(blocks) + "\n"

    def meminfo(self) -> str:
        m = self.ident.mem(self.now())
        rows = [("MemTotal", m["total"]), ("MemFree", m["free"]), ("MemAvailable", m["available"]), ("Buffers", m["buffers"]), ("Cached", m["cached"]),
                ("SwapCached", 0), ("Active", int(m["used"] * 0.6 + m["cached"] * 0.3)), ("Inactive", int(m["cached"] * 0.6)),
                ("Unevictable", 27648), ("Mlocked", 27648), ("SwapTotal", m["swap_total"]), ("SwapFree", m["swap_free"]), ("Dirty", 120),
                ("Writeback", 0), ("AnonPages", int(m["used"] * 0.7)), ("Mapped", int(m["used"] * 0.15)), ("Shmem", m["shared"]),
                ("KReclaimable", int(m["cached"] * 0.08)), ("Slab", int(m["cached"] * 0.12)), ("SReclaimable", int(m["cached"] * 0.08)),
                ("SUnreclaim", int(m["cached"] * 0.04)), ("KernelStack", 3200), ("PageTables", 6400), ("CommitLimit", m["total"] // 2 + m["swap_total"]),
                ("Committed_AS", int(m["used"] * 2.2)), ("VmallocTotal", 34359738367), ("VmallocUsed", 21000), ("HugePages_Total", 0),
                ("HugePages_Free", 0), ("Hugepagesize", 2048), ("DirectMap4k", 180000), ("DirectMap2M", m["total"] - 180000)]
        return "".join(f"{k + ':':<16}{v:>8} kB\n" if not k.startswith("HugePages_") else f"{k + ':':<16}{v:>8}\n" for k, v in rows)

    def proc_version(self) -> str:
        i = self.ident
        gcc = i.kernel_gcc.split("-")[0]
        cc = f"x86_64-linux-gnu-gcc-{gcc.split('.')[0]}" if i.version_id == "24.04" else "gcc"  # 24.04 builds with a versioned compiler
        return (f"Linux version {i.kernel_release} ({i.kernel_host}) ({cc} (Ubuntu {i.kernel_gcc}) {gcc}, GNU ld (GNU Binutils for Ubuntu) "
                f"{BINUTILS[i.version_id]}) {i.kernel_version}")

    def mounts(self, proc: bool = False) -> str:
        i = self.ident
        m = self.ident.mem_kb
        rows = [("sysfs", "/sys", "sysfs", "rw,nosuid,nodev,noexec,relatime"), ("proc", "/proc", "proc", "rw,nosuid,nodev,noexec,relatime"),
                ("udev", "/dev", "devtmpfs", f"rw,nosuid,relatime,size={m // 2 - 4000}k,nr_inodes={m // 8},mode=755,inode64"),
                ("devpts", "/dev/pts", "devpts", "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000"),
                ("tmpfs", "/run", "tmpfs", f"rw,nosuid,nodev,noexec,relatime,size={m // 10}k,mode=755,inode64"),
                (f"/dev/{i.disk}1", "/", "ext4", "rw,relatime,discard,errors=remount-ro"),
                ("securityfs", "/sys/kernel/security", "securityfs", "rw,nosuid,nodev,noexec,relatime"),
                ("tmpfs", "/dev/shm", "tmpfs", "rw,nosuid,nodev,inode64"), ("tmpfs", "/run/lock", "tmpfs", "rw,nosuid,nodev,noexec,relatime,size=5120k,inode64"),
                ("cgroup2", "/sys/fs/cgroup", "cgroup2", "rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot"),
                ("bpf", "/sys/fs/bpf", "bpf", "rw,nosuid,nodev,noexec,relatime,mode=700"),
                ("debugfs", "/sys/kernel/debug", "debugfs", "rw,nosuid,nodev,noexec,relatime"),
                ("configfs", "/sys/kernel/config", "configfs", "rw,nosuid,nodev,noexec,relatime"),
                (f"/dev/{i.disk}15", "/boot/efi", "vfat", "rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro"),
                ("tmpfs", "/run/user/0", "tmpfs", f"rw,nosuid,nodev,relatime,size={m // 10}k,nr_inodes={m // 40},mode=700,inode64")]
        if proc:
            return "".join(f"{a} {b} {c} {d} 0 0\n" for a, b, c, d in rows)
        return "".join(f"{a} on {b} type {c} ({d})\n" for a, b, c, d in rows)

    def auth_log(self) -> str:
        t = time.gmtime(self.login)
        stamp = f"{time.strftime('%b', t)} {t.tm_mday:>2} {time.strftime('%H:%M:%S', t)}"
        return (f"{stamp} {self.hostname} sshd[{self.pid}]: Accepted password for root from {self.peer} port {self.peer_port} ssh2\n"
                f"{stamp} {self.hostname} sshd[{self.pid}]: pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)\n")

    def syslog(self) -> str:
        t = time.gmtime(self.now() - 240)
        stamp = f"{time.strftime('%b', t)} {t.tm_mday:>2} {time.strftime('%H:%M:%S', t)}"
        return (f"{stamp} {self.hostname} systemd[1]: Starting Daily apt download activities...\n"
                f"{stamp} {self.hostname} systemd[1]: apt-daily.service: Deactivated successfully.\n")

    def motd(self) -> str:
        """What Ubuntu shows at an interactive login."""
        i, now = self.ident, self.now()
        size, used = i.disk_bytes(now)
        m = i.mem(now)
        g = time.gmtime(now)
        prev = self.login - _r(i.seed, "lastlogin", int(self.login // DAY)).randint(3 * 3600, 6 * DAY)
        lg = time.gmtime(prev)
        usage = f"{100 * used / size:.1f}% of {size / 1024 ** 3:.2f}GB"
        memory = f"{100 * m['used'] // m['total']}%"
        swap = f"{100 * (m['swap_total'] - m['swap_free']) // m['swap_total']}%" if m["swap_total"] else "0%"
        return (f"Welcome to {i.pretty} (GNU/Linux {i.kernel_release} x86_64)\n\n * Documentation:  https://help.ubuntu.com\n"
                " * Management:     https://landscape.canonical.com\n * Support:        https://ubuntu.com/pro\n\n"
                f" System information as of {time.strftime('%a %b', g)} {g.tm_mday:>2} {time.strftime('%H:%M:%S UTC %Y', g)}\n\n"
                f"  System load:  {i.load(now)[0]:<18} Processes:             {len(self.processes())}\n"
                f"  Usage of /:   {usage:<18} Users logged in:       0\n"
                f"  Memory usage: {memory:<18} IPv4 address for {i.iface}: {i.ip}\n"
                f"  Swap usage:   {swap}\n\n"
                f"Last login: {time.strftime('%a %b', lg)} {lg.tm_mday:>2} {time.strftime('%H:%M:%S %Y', lg)} from {i.admin}\n")

    # ------------------------------------------------------------- the budget of a command line

    _until, _text, _runs, _nest = math.inf, math.inf, math.inf, 0  # unlimited outside of execute()
    _in = ""  # "f": in a function, "l" after that: in a loop
    _fds: dict[str, str] = {}  # <(...) of this line: /dev/fd/63 -> the text

    def spend(self, n: int = 1) -> None:
        """Every loop and every command that handles text reports it here: n characters (or steps)."""
        self._text -= n
        if self._text < 0 or time.thread_time() > self._until:
            raise Spent()

    def rows(self, items: Iterable[str]) -> str:
        """Lines as one text - counted while they are made, not when they are already there."""
        out = []
        for x in items:
            self.spend(len(x) + 1)
            out.append(x + "\n")
        return "".join(out)

    def setenv(self, name: str, value: str) -> None:
        value = value[:4000]
        if (name in self.env or len(self.env) < 300) and sum(map(len, self.env.values())) + len(value) <= ENV_MAX:
            self.env[name] = value

    # ------------------------------------------------------------- parsing

    _REDIR = re.compile(r"(\d{0,9})(>>|>\||>&|&>>|&>|>|<<<|<<-?|<>|<&|<)")
    _BREAKS = " \t\r\n;|&<>"
    _BEFORE = ("then", "do", "else", "elif", "if", "while", "until", "for", "{", "!", "time", "coproc")

    def lex(self, line: str) -> list[tuple]:
        """Words ("w"), operators ("op") and redirections ("r") - quotes and $(...) are kept raw and expanded when the command runs.
        Where a command can start, also the name of a new function ("def"), ((...)) ("a") and the brackets of a subshell; elsewhere
        a bracket is a letter like any other."""
        out: list[tuple] = []
        waiting: list[tuple[int, str, bool]] = []  # here-documents: their text starts on the next line
        inside: list[str] = []  # "(" and "case" that are open: in them ")" ends a word
        i, n, first = 0, len(line), True  # first: a command can start here
        while i < n:
            c = line[i]
            if c == "\n":
                out.append(("op", "\n"))
                i, first = i + 1, True
                for at, end, tabs in waiting:
                    body, i = self._heredoc(line, i, end, tabs)
                    out[at] = (*out[at][:3], body)
                waiting = []
                continue
            if c in " \t\r":
                i += 1
                continue
            if c == "#":
                j = line.find("\n", i)
                i = j if j >= 0 else n
                continue
            if c == ")" and inside:
                if inside[-1] == "(":
                    inside.pop()
                out.append(("op", ")"))
                i, first = i + 1, True
                continue
            if c == "(" and first:
                if line.startswith("((", i):
                    j = self._close(line, i)
                    self.spend(j - i)
                    if self._close(line, i + 1) == j - 1:
                        out.append(("a", line[i + 2:j - 2]))
                        i, first = j, False
                        continue
                if len(inside) >= MAX_NEST:
                    raise Spent()
                inside.append("(")
                out.append(("op", "("))
                i += 1
                continue
            m = None if line.startswith("<(", i) else self._REDIR.match(line, i)
            if m:
                fd, op = m.group(1), m.group(2).replace(">|", ">")
                i = m.end()
                while i < n and line[i] in " \t":
                    i += 1
                j = self._word_end(line, i, bool(inside))
                if j == i:
                    raise Syntax("newline" if i >= n or line[i] == "\n" else line[i])
                if op in ("<<", "<<-"):
                    waiting.append((len(out), line[i:j], op == "<<-"))
                    op = "<<"
                out.append(("r", fd or ("0" if op.startswith("<") else "1"), op, line[i:j]))
                i = j
                continue
            if c in ";|&":
                op = line[i:i + 2] if line[i:i + 2] in ("&&", "||", ";;") else c
                out.append(("op", op if op != ";;" or inside[-1:] == ["case"] else ";"))
                i, first = i + len(op), True
                continue
            m = _FUNC.match(line, i) if first else None
            if m and (m.group(1) or m.group(0)[-1] == ")"):
                out.append(("def", m.group(2)))
                i = m.end()
                continue
            j = self._word_end(line, i, bool(inside))
            word = line[i:j]
            out.append(("w", word))
            if first and word == "case":
                inside.append("case")
            elif first and word == "esac" and inside[-1:] == ["case"]:
                inside.pop()
            i, first = j, (first and word in self._BEFORE) or (word == "in" and inside[-1:] == ["case"])
        for at, _, _ in waiting:  # a here-document without its text
            out[at] = (*out[at][:3], "''")
        return out

    @staticmethod
    def _heredoc(s: str, i: int, end: str, tabs: bool) -> tuple[str, int]:
        """The lines from s[i] up to the end word, as a quoted word, and the index after them."""
        plain = end.replace("'", "").replace('"', "").replace("\\", "")
        body = []
        while i < len(s):
            j = s.find("\n", i)
            j = j if j >= 0 else len(s)
            row = s[i:j].rstrip("\r")
            row = row.lstrip("\t") if tabs else row
            i = j + 1
            if row == plain:
                break
            body.append(row)
        text = "\n".join(body)
        quoted = "'" + text.replace("'", "'\\''") + "'" if plain != end else '"' + text.replace('"', '\\"') + '"'
        return quoted, min(i, len(s))

    # lex() and expand() use the same functions to find where a quote or bracket ends, so they always agree

    @staticmethod
    def _quote_end(s: str, i: int, depth: int = 0) -> int:
        """Index after the quote ' " or ` that opens at s[i]."""
        q = s[i]
        if q == '"':
            j, n = i + 1, len(s)
            while j < n:
                if s[j] == '"':
                    return j + 1
                j = System._skip(s, j, depth, quotes="`")
        else:
            j = s.find(q, i + 1)
            if j >= 0:
                return j + 1
        raise Syntax(f"EOF while looking for matching `{q}'")

    @staticmethod
    def _skip(s: str, i: int, depth: int = 0, quotes: str = "'\"`") -> int:
        """Index after what stands at s[i]: an escaped character, a quoted text, $(...), ${...}, $$ or one character."""
        c, nxt = s[i], s[i + 1:i + 2]
        if c == "\\":
            return i + 2
        if c in quotes:
            return System._quote_end(s, i, depth)
        if c == "$" and nxt and nxt in "({":
            return System._close(s, i + 1, depth + 1)
        return i + 2 if c == "$" and nxt and nxt in SPECIAL else i + 1

    @staticmethod
    def _close(s: str, i: int, depth: int = 0) -> int:
        """Index after the bracket that closes s[i]."""
        open_, close = s[i], ")" if s[i] == "(" else "}"
        if depth > MAX_NEST:
            raise Syntax(f"EOF while looking for matching `{close}'")
        level, j, n = 0, i, len(s)
        while j < n:
            c = s[j]
            if c == open_ or c == close:
                level += 1 if c == open_ else -1
                if level == 0:
                    return j + 1
                j += 1
            else:
                j = System._skip(s, j, depth, quotes="'\"`" if open_ == "(" else "")
        raise Syntax(f"EOF while looking for matching `{close}'")

    @classmethod
    def _word_end(cls, s: str, i: int, inside: bool = False) -> int:
        """Index after the word at s[i]. inside: a bracket that is open ends it, unless it opened in the word."""
        n = len(s)
        if s.startswith("<(", i):
            i = cls._close(s, i + 1)
        while i < n and s[i] not in cls._BREAKS and not (inside and s[i] == ")"):
            i = cls._close(s, i) if s[i] == "(" and (inside or s[i - 1:i] == "=") else cls._skip(s, i)
        return min(i, n)

    def expand(self, raw: str, split: bool = True, files: bool = True) -> list[str]:
        """Quotes, ~, $VAR, ${VAR}, $((...)), $(...), <(...), `...` and globs (files) - like bash, for the common cases."""
        if raw.startswith("<(") and raw.endswith(")"):
            text, name = self.substitute(raw[2:-1]), f"/dev/fd/{63 - len(self._fds)}"
            self._fds[name] = text + "\n" if text else ""
            return [name]
        if raw == '"$@"':
            self.spend(sum(map(len, self.args)) + 50 * len(self.args))
            return list(self.args)
        fields: list[list] = [[[], False, False]]  # pieces of text, quoted, glob
        i, n = 0, len(raw)

        def add(text: str, splittable: bool, glob_ok: bool = False) -> None:
            self.spend(len(text) + 1)
            if splittable and split and re.search(r"\s", text):
                parts = text.split()
                self.spend(50 * len(parts))  # a word takes more room than its characters
                if text[:1].isspace() and any(fields[-1][0]):
                    fields.append([[], False, False])
                for k, part in enumerate(parts):
                    if k:
                        fields.append([[], False, False])
                    fields[-1][0].append(part)
                if text[-1:].isspace() and parts:
                    fields.append([[], False, False])
                return
            fields[-1][0].append(text)
            if glob_ok and re.search(r"[*?\[]", text):
                fields[-1][2] = True

        if raw.startswith("~") and (n == 1 or raw[1] == "/"):
            add(self.env.get("HOME", "/root"), False)
            fields[-1][1] = True
            i = 1
        while i < n:
            c = raw[i]
            if c == "\\":
                add(raw[i + 1:i + 2], False)
                fields[-1][1] = True
                i += 2
            elif c == "'":
                j = self._quote_end(raw, i)
                add(raw[i + 1:j - 1], False)
                fields[-1][1] = True
                i = j
            elif c == '"':
                fields[-1][1] = True
                i, end = i + 1, self._quote_end(raw, i) - 1
                while i < end:
                    if raw[i] == "\\" and raw[i + 1:i + 2] in ('"', "\\", "$", "`"):
                        add(raw[i + 1], False)
                        i += 2
                    elif raw[i] in "$`":
                        val, i = self._dollar(raw, i)
                        add(val, False)
                    else:
                        j = i + 1
                        while j < end and raw[j] not in "\\$`":
                            j += 1
                        add(raw[i:j], False)
                        i = j
                i = end + 1
            elif c in "$`":
                val, i = self._dollar(raw, i)
                add(val, True)
            else:
                j = i
                while j < n and raw[j] not in "\\'\"$`":
                    j += 1
                add(raw[i:j], False, glob_ok=True)
                i = j
        out = []
        for pieces, quoted, glob in fields:
            text = "".join(pieces)
            if glob and files:
                hits = self.glob(text)
                if hits:
                    out += hits
                    continue
            if text or quoted:
                out.append(text)
        return out

    def _dollar(self, s: str, i: int) -> tuple[str, int]:
        """Expand the $... or `...` at s[i]: (value, index after it)."""
        if s[i] == "`":
            j = self._quote_end(s, i)
            return self.substitute(s[i + 1:j - 1]), j
        if s.startswith("$((", i):
            j = self._close(s, i + 1)
            return str(self.let(s[i + 3:j - 2])), j
        if s.startswith("$(", i):
            j = self._close(s, i + 1)
            return self.substitute(s[i + 2:j - 1]), j
        if s.startswith("${", i):
            j = self._close(s, i + 1)
            body = s[i + 2:j - 1]
            if body.startswith("#"):
                return str(len(self.var(body[1:]))), j
            name, _, default = body.partition(":-")
            v = self.var(name)
            return (v if v else default if ":-" in body else v), j
        m = _NAME.match(s, i + 1)
        if m:
            return self.var(m.group(0)), m.end()
        c = s[i + 1:i + 2]
        return (self.var(c), i + 2) if c and c in SPECIAL else ("$", i + 1)

    def let(self, expr: str) -> int:
        """((i=1, i++, i < $n)): what the last part is worth."""
        value = 0
        if "$" in expr or "`" in expr:
            expr = "".join(self.expand('"' + expr.replace('"', "") + '"', split=False))
        for part in expr.split(","):
            self.spend(len(part) + 20)
            m = _ASSIGN.fullmatch(part.strip()) if len(part) <= 400 else None
            before, name, after, op, right = m.groups() if m else (None, "", None, None, None)
            if not (before or after or right is not None):
                value = int(self.arith(part))
                continue
            old = int(self.arith(name))
            if right is not None:
                value = int(self.arith(f"{name} {op} ({right})" if op else right))
            else:
                value = old + (1 if "++" in (before, after) else -1)
            self.setenv(name, str(value))
            value = old if after else value
        return value

    def var(self, name: str) -> str:
        if name in ("@", "*"):
            return " ".join(self.args)
        if name.isdecimal() and name != "0":
            return self.args[int(name) - 1] if len(name) < 6 and int(name) <= len(self.args) else ""
        special = {"?": str(self.status), "$": str(self.pid + 6), "#": str(len(self.args)), "!": "", "0": "-bash" if self.terminal else "bash",
                   "-": "himBHs" if self.terminal else "hBc", "PWD": self.cwd, "OLDPWD": self.oldpwd, "UID": "0", "EUID": "0", "PPID": str(self.pid),
                   "RANDOM": str(int(self.now() * 1000) * 7919 % 32768), "BASH_VERSION": self.ident.rel["bash"], "HOSTTYPE": "x86_64",
                   "SECONDS": str(int(self.now() - self.login)), "PS1": "\\u@\\h:\\w\\$ " if self.terminal else "",
                   "HISTFILE": "/root/.bash_history", "BASH": "/usr/bin/bash", "OSTYPE": "linux-gnu", "MACHTYPE": "x86_64-pc-linux-gnu"}
        if name in special and name not in self.env:
            return special[name]
        return self.env.get(name, "")

    def arith(self, expr: str) -> str:
        expr = expr.strip()
        bad = Arith(f"{expr}: syntax error: operand expected (error token is \"{expr[-1:]}\")")
        if len(expr) > 400:
            raise bad
        toks = re.findall(r"\s*(0x[0-9a-fA-F]+|\d+|[A-Za-z_]\w*|\*\*|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%()<>!~&|^])", expr)
        if "".join(toks).replace(" ", "") != expr.replace(" ", ""):
            raise Arith(f"{expr}: syntax error: invalid arithmetic operator (error token is \"{expr}\")")
        toks = [t.strip() for t in toks]
        pos = [0]

        def wrap(v: int) -> int:
            v &= (1 << 64) - 1
            return v - (1 << 64) if v >> 63 else v

        def peek():
            return toks[pos[0]] if pos[0] < len(toks) else None

        def take():
            pos[0] += 1
            return toks[pos[0] - 1]

        def atom(level: int) -> int:
            if level > MAX_NEST:
                raise Arith(f"{expr}: expression recursion level exceeded (error token is \"{expr[-1:]}\")")
            t = take() if peek() is not None else None
            if t is None:
                raise bad
            if t == "(":
                v = binary(0, level + 1)
                if peek() != ")":
                    raise bad
                take()
                return v
            if t in ("-", "+", "!", "~"):
                v = atom(level + 1)
                return wrap(-v) if t == "-" else v if t == "+" else int(not v) if t == "!" else wrap(~v)
            if re.fullmatch(r"0x[0-9a-fA-F]+", t):
                return wrap(int(t, 16))
            if t.isdecimal():
                return wrap(int(t[:30]))
            if re.fullmatch(r"[A-Za-z_]\w*", t):
                v = self.var(t).strip()
                return wrap(int(v)) if re.fullmatch(r"-?\d{1,19}", v) else 0
            raise bad

        prec = {"||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, ">": 7, "<=": 7, ">=": 7, "<<": 8, ">>": 8, "+": 9, "-": 9,
                "*": 10, "/": 10, "%": 10, "**": 11}

        def binary(above: int, level: int) -> int:
            left = atom(level)
            while peek() in prec and prec[peek()] > above:
                op = take()
                right = binary(prec[op] - (1 if op == "**" else 0), level + (op == "**"))
                if op in ("/", "%") and right == 0:
                    raise Arith(f"{expr}: division by 0 (error token is \"{expr.split(op)[-1].strip()}\")")
                if op == "**":
                    if right < 0:
                        raise Arith(f"{expr}: exponent less than 0")
                    left = wrap(pow(left, min(right, 64 if abs(left) > 1 else right) if abs(left) > 1 else left ** min(right, 2), 1 << 64))
                    continue
                left = wrap({"+": left + right, "-": left - right, "*": left * right,
                             "/": int(left / right) if right else 0, "%": int(math.fmod(left, right)) if right else 0,
                             "<<": left << min(right & 63, 63), ">>": left >> min(right & 63, 63), "&": left & right, "|": left | right, "^": left ^ right,
                             "==": int(left == right), "!=": int(left != right), "<": int(left < right), ">": int(left > right),
                             "<=": int(left <= right), ">=": int(left >= right), "&&": int(bool(left and right)), "||": int(bool(left or right))}[op])
            return left

        if not toks:
            return "0"
        v = binary(0, 0)
        if pos[0] != len(toks):
            raise Arith(f"{expr}: syntax error in expression (error token is \"{' '.join(toks[pos[0]:])}\")")
        return str(v)

    def _saved(self) -> tuple:
        """What a subshell cannot change."""
        self.spend(len(self.env) + len(self.funcs))
        return self.cwd, self.oldpwd, dict(self.env), dict(self.funcs)

    def substitute(self, cmd: str) -> str:
        """$(...): runs the inner command line in a subshell (cwd and variables are not changed)."""
        if self.depth >= 8:
            return ""
        saved, err0 = self._saved(), self._sub_err
        self.depth += 1
        try:
            out, err, _ = self._list(cmd, capture=True)
        finally:
            self.depth -= 1
            self.cwd, self.oldpwd, self.env, self.funcs = saved
        self._sub_err = err0 + err
        return out.rstrip("\n")

    _sub_err = ""

    def glob(self, pattern: str) -> list[str]:
        if "/" in pattern:
            d, _, pat = pattern.rpartition("/")
            if re.search(r"[*?\[]", d):
                return []
            base = self.path(d or "/")
            names = self.listing(base) or []
            pre = d + "/" if d else "/"
        else:
            names, pat, pre = self.listing(self.cwd) or [], pattern, ""
        hits = [pre + x for x in names if (pat.startswith(".") or not x.startswith(".")) and honeymatch.glob(pat, x, spend=self.spend)]
        self.spend(sum(map(len, hits)))
        return sorted(hits)[:500]

    # ------------------------------------------------------------- running

    def execute(self, line: str) -> tuple[str, bool]:
        """(what the terminal shows, end of session). One line has one budget, whatever it is made of."""
        line = line.strip()[:4096]
        self.delay, self.depth, self._nest, self._sub_err, self._feed = 0.0, 0, 0, "", None
        self.args, self._fds, self._in = [], {}, ""
        self._late = False  # the last command wrote its stderr after its stdout (docker pull, apt update)
        if not line:
            return "", False
        if len(self.history) < 1000 and sum(map(len, self.history)) + len(line) <= ENV_MAX:
            self.history.append(line)
        self._until, self._text, self._runs = time.thread_time() + LINE_S, LINE_TEXT, LINE_COMMANDS
        try:
            out, err, end = self._list(line)
        except (Spent, MemoryError, RecursionError):  # what a real server's shell shows when the kernel ends a command
            self.status = 137
            self.delay += 2
            return "Killed", False
        except Exception as exc:  # noqa: BLE001 - a mistake in here: the visitor gets an empty answer, the log says where it is
            self.broken(exc, line)
            return "", False
        finally:
            self._until, self._text, self._runs, self._fds = math.inf, math.inf, math.inf, {}
        return (err + out).rstrip("\n")[:OUT_MAX], bool(end)

    def broken(self, exc: Exception, what: str) -> None:
        """Log a mistake of the fake shell once per place."""
        at = traceback.extract_tb(exc.__traceback__)[-1]
        self.status = 1
        if (type(exc), at.lineno) not in _reported and len(_reported) < 100:
            _reported.add((type(exc), at.lineno))
            log.warning("fake shell: %s: %s in %s, line %s, for %r", type(exc).__name__, str(exc)[:200], at.name, at.lineno, what[:200])

    def run(self, line: str) -> str | None:
        """Plain shell: the text, None at the end of the session."""
        text, end = self.execute(line)
        return None if end else text

    def _list(self, line: str, capture: bool = False) -> tuple[str, str, str]:
        """Read and run a command line: (stdout, stderr, what ended it before its end: exit, return, break, continue or "")."""
        self.spend(len(line))
        try:
            tree = Reader(self.lex(line)).whole()
        except Syntax as exc:
            return "", self._syntax(exc), ""
        return self._run(tree, capture)

    def _syntax(self, exc: Syntax) -> str:
        self.status = 2
        msg, where = str(exc), "-bash" if self.terminal else "bash: -c: line 1"
        return f"{where}: unexpected {msg}\n" if msg.startswith("EOF") else f"{where}: syntax error" + \
            (": unexpected end of file\n" if not msg else f" near unexpected token `{msg}'\n")

    def _run(self, tree: list, capture: bool) -> tuple[str, str, str]:
        if self._nest >= MAX_NEST:
            raise Spent()
        self._nest += 1
        out, err = [], []
        try:
            for conn, pipe, negated in tree:
                if (conn == "&&" and self.status != 0) or (conn == "||" and self.status == 0):
                    continue
                o, e, end = self._pipeline(pipe, capture)
                if capture:
                    err.append(e)
                else:  # stderr and stdout interleave on a terminal
                    o = o + e if self._late else e + o
                out.append(o)
                if end:
                    return "".join(out), "".join(err), end
                if negated:
                    self.status = int(not self.status)
        finally:
            self._nest -= 1
        return "".join(out), "".join(err), ""

    def _pipeline(self, pipe: list[tuple], capture: bool) -> tuple[str, str, str]:
        inp: str | None = None
        errs, o = [], ""
        for cmd in pipe:
            end = ""
            words = [t[1] for t in cmd[1] if t[0] == "w"] if cmd[0] == "simple" and self.funcs else []
            if words and words[0] in self.funcs:
                cmd = ("call", words[1:], self.funcs[words[0]][1], [t for t in cmd[1] if t[0] == "r"])
            try:
                if cmd[0] == "simple":
                    o, e, self.status = self._simple(cmd[1], inp)
                else:
                    o, e, end = self._compound(cmd, inp, capture or len(pipe) > 1)
                    self._late = False  # what is left of its stderr came before its body
            except Exit as exc:
                o, e, end = "", "", exc.args[0]
            except Arith as exc:
                o, e, self.status = "", f"-bash: {exc}\n", 1
            except Syntax as exc:
                o, e = "", self._syntax(exc)
            self.spend(len(o) + len(e))
            errs.append(e)
            inp = o
            if end and len(pipe) == 1:  # in a pipe only its own part of it ends
                return o, "".join(errs), end
        return o, "".join(errs), ""

    def _compound(self, cmd: tuple, stdin: str | None, capture: bool) -> tuple[str, str, str]:
        """for / while / until / if / case / { } / ( ) / (( )) and functions - the bodies share the budget of the line, and an endless loop ends after a few rounds."""
        kind, head, body, redirs = cmd
        self._sub_err = ""
        stdin, bad = self._inputs(redirs, stdin)
        if bad:
            self.status = 1
            return "", bad, ""
        outs, errs = [], []
        kept = self._feed, self._in, self.args
        if stdin is not None:
            self._feed = deque(stdin.splitlines())

        def run(tree: list, quiet: bool = False) -> str:
            o, e, end = self._run(tree, capture or bool(redirs))
            if not quiet:
                outs.append(o)
                errs.append(e)
            return end

        def over(tree: list, quiet: bool = False) -> bool:
            """Run a part of a loop: was it the last one?"""
            nonlocal end
            end = run(tree, quiet)
            last = end not in ("", "continue")
            end = "" if end in ("break", "continue") else end
            return last
        end = ""
        if kind in ("for", "for((", "while", "until"):
            self._in += "l"
        try:
            if kind == "for":
                words = [w for t in head[1] for w in self.expand(t)]
                errs.append(self._sub_err)
                self.status = self.status if words else 0
                for w in words[:100]:
                    self.setenv(head[0], w)
                    if over(body):
                        break
            elif kind == "for((":
                start, more, step = (*head.split(";"), "", "")[:3]
                self.let(start)
                for _ in range(100):
                    if (more.strip() and not self.let(more)) or over(body):
                        break
                    self.let(step)
            elif kind == "((":
                self.status = int(not self.let(head))
            elif kind == "def":
                self.status = 0
                if sum(size for size, _ in self.funcs.values()) + head[1] <= ENV_MAX:
                    self.funcs[head[0]] = (head[1], body)
            elif kind == "call":
                self._runs -= 1
                if self._runs < 0:
                    raise Spent()
                args = [w for t in head for w in self.expand(t)]
                errs.append(self._sub_err)
                self.args, self._in = args, "f"
                end = run([(";", [body], False)])
                end = "" if end == "return" else end
            elif kind == "(":
                saved = self._saved()
                try:
                    run(body)
                finally:
                    self.cwd, self.oldpwd, self.env, self.funcs = saved
            elif kind == "case":
                value = " ".join(self.expand(head, split=False, files=False))
                errs.append(self._sub_err)
                then = next((then for patterns, then in body for p in patterns
                             if honeymatch.glob(" ".join(self.expand(p, split=False, files=False)), value, spend=self.spend)), [])
                self.status = self.status if then else 0
                end = run(then)
            elif kind == "{":
                end = run(body)
            elif kind == "if":
                for cond, then in body:
                    if end := run(cond):
                        break
                    if self.status == 0:
                        end = run(then)
                        break
                else:
                    self.status = self.status if head else 0
                    end = run(head)
            else:
                last = 0
                for _ in range(20 if self._feed is None else 100):
                    if over(head, quiet=True):
                        break
                    if (self.status == 0) != (kind == "while"):
                        self.status = last
                        break
                    if over(body):
                        break
                    last = self.status
                self.delay += self._feed is None
        finally:
            self._feed, self._in, self.args = kept
        o, e, st = self._outputs(redirs, "".join(outs), "".join(errs), self.status)
        self.status = st
        return o, e, end

    def _simple(self, cmd: list[tuple], inp: str | None) -> tuple[str, str, int]:
        self._sub_err = ""
        self._runs -= 1
        if self._runs < 0:
            raise Spent()
        words, redirs, assigns = [], [], []
        for t in cmd:
            if t[0] == "r":
                redirs.append(t)
                continue
            name, eq, val = t[1].partition("=")
            if not words and eq and _NAME.fullmatch(name):
                assigns.append((name, " ".join(self.expand(val, split=False))))
            else:
                words += self.expand(t[1])
        if not words:
            for name, val in assigns:
                self.setenv(name, val)
        stdin, bad = self._inputs(redirs, inp)
        err = self._sub_err + bad
        self._sub_err = ""
        if len(words) > ARG_WORDS or sum(map(len, words)) > ARG_TEXT:
            return self._outputs(redirs, "", f"{err}-bash: {words[0][:200]}: Argument list too long\n", 126)
        if words == ["exec"] and not bad and len(self.fds) < 20:  # exec 3<>x: they stay open
            self.fds.update({fd: self.fds.get(target) if op == ">&" else None for _, fd, op, target in redirs if fd not in "012"})
        self._late = False
        o, e, st = self.command(words, stdin) if words and not bad else ("", "", 1 if err else 0)
        return self._outputs(redirs, o, err + e, st)

    def _net(self, name: str) -> str | None:
        """/dev/tcp/HOST/PORT and /dev/udp/HOST/PORT are no files, bash makes the connection itself: what it says about it ("": there is one),
        None for any other name."""
        m = re.fullmatch(r"/dev/(tcp|udp)/([^/]+)/([^/]+)", name)
        if m is None:
            return None
        kind, host, port = m.groups()
        if not self._resolves(host):
            return f"{self.bash}: {host}: Temporary failure in name resolution\n{self.bash}: {name}: Invalid argument\n"
        here = host in ("localhost", self.ident.hostname, self.ident.ip) or host.startswith("127.")
        if kind == "udp" or (here and any(p == "tcp" and str(n) == port for p, _, n, _ in self.listening())):
            return ""
        why = "Connection refused" if here else "Connection timed out"
        self.delay += 0 if here else 2
        return f"{self.bash}: connect: {why}\n{self.bash}: {name}: {why}\n"

    def _inputs(self, redirs: list[tuple], stdin: str | None) -> tuple[str | None, str]:
        """(standard input after < << <<<, error text). With an error the command is not run."""
        for _, _, op, target in redirs:
            if op in ("<<", "<<<"):
                text = " ".join(self.expand(target, split=False))
                stdin = text + "\n" if text or op == "<<<" else ""
            elif op == "<&" and target.isdigit() and target not in self.fds:
                return stdin, f"{self.bash}: {target}: Bad file descriptor\n"
            elif op in ("<", "<>") or target.lstrip("'\"").startswith(("/dev/tcp/", "/dev/udp/")):
                name = " ".join(self.expand(target))
                said = self._net(name)
                if said is not None:
                    stdin = "" if op[0] == "<" else stdin
                    if said:
                        return stdin, said
                elif op == "<":
                    stdin = self.read(self.path(name))
                    if stdin is None:
                        return stdin, f"-bash: {target}: No such file or directory\n"
        return stdin, ""

    def _outputs(self, redirs: list[tuple], o: str, e: str, st: int) -> tuple[str, str, int]:
        """What is left of stdout and stderr after > >> 2> &> 2>&1, read from left to right."""
        to = dict(self.fds)  # where they go: the terminal (1, 2), a (file, append) or nowhere
        for _, fd, op, target in redirs:
            if op[0] == "<" and op != "<>":
                continue
            if op == ">&" and (target in to or target == "-"):
                to[fd] = to.get(target)
                continue
            names = self.expand(target)
            if len(names) != 1:
                return o, e + f"-bash: {target}: ambiguous redirect\n", 1
            said = f"{self.bash}: {target}: Bad file descriptor\n" if op == ">&" and target.isdigit() else self._net(names[0])
            if said:  # _inputs may have said it already
                o, e, st = "", e if said in e else e + said, 1
                break
            if op == "<>":
                continue
            where = {"/dev/null": None, "/dev/stderr": "2", "/dev/stdout": "1", "/dev/tty": "1"}.get(names[0], (names[0], op.endswith(">>"))) if said is None else None
            if op in ("&>", "&>>", ">&"):
                to["1"] = to["2"] = where
            else:
                to[fd] = where
            if isinstance(where, tuple) and not where[1]:
                e, st = self._store(where[0], "", False, e, st)
        both = (("1", o), ("2", e))
        o, e = ("".join(text for fd, text in both if to[fd] == x) for x in ("1", "2"))
        for where in {w: 0 for w in (to["1"], to["2"]) if isinstance(w, tuple)}:
            e, st = self._store(where[0], "".join(text for fd, text in both if to[fd] == where), True, e, st)
        return o, e, st

    def _store(self, name: str, data: str, append: bool, e: str, st: int) -> tuple[str, int]:
        problem = self.write(self.path(name), data, append=append)
        note = f"-bash: {name}: {problem}\n"
        return (e if note in e else e + note, 1) if problem else (e, st)

    def command(self, argv: list[str], stdin: str | None) -> tuple[str, str, int]:
        """(stdout, stderr, status) of one command - also for those that start another one (xargs, watch, bash -c ...)."""
        self.spend(sum(map(len, argv)) + len(stdin or ""))
        if self._nest >= MAX_NEST:
            raise Spent()
        self._nest += 1
        try:
            return self.dispatch(argv, stdin)
        except (Exit, Spent, Arith, Syntax, MemoryError, RecursionError):
            raise
        except honeymatch.BadPattern as exc:
            return "", f"{argv[0]}: {exc}\n", 2
        except Exception as exc:  # noqa: BLE001 - only this command stays silent
            self.broken(exc, " ".join(argv))
            return "", "", 1
        finally:
            self._nest -= 1

    WRAPPERS = ("sudo", "nohup", "time", "nice", "timeout", "exec", "builtin", "command")

    def dispatch(self, argv: list[str], stdin: str | None) -> tuple[str, str, int]:
        k, n = 0, len(argv)
        while k < n - 1 and (argv[k] in self.WRAPPERS or (argv[k] == "env" and "=" not in argv[k + 1] and not argv[k + 1].startswith("-"))):
            if argv[k] == "command" and argv[k + 1] in ("-v", "-V") or argv[k] in ("sudo", "timeout", "nohup") and argv[k + 1:] in (["-V"], ["--version"]):
                break
            k += 1
            if argv[k].startswith("-") or (re.fullmatch(r"\d+[smh]?", argv[k]) and k < n - 1):
                k += 1
        argv = argv[k:]
        if not argv:
            return "", "", 0
        cmd = argv[0].rsplit("/", 1)[-1] if argv[0].startswith(("/usr/", "/bin/", "/sbin/", "/usr/local/")) else argv[0]
        if cmd in ("exit", "logout", "quit") or (cmd == "return" and "f" in self._in):
            self.status = _int(argv[1]) & 255 if len(argv) > 1 else self.status
            raise Exit("return" if cmd == "return" else "exit")
        if cmd in ("break", "continue") and self._in.endswith("l"):
            self.status = 0
            raise Exit(cmd)
        if "/" in argv[0]:
            return self.run_file(argv)
        fn = getattr(self, "c_" + re.sub(r"\W", "_", cmd), None) if re.fullmatch(r"[\w.\[-]+", cmd) else None
        told = self.version_text(cmd, argv[1:]) if cmd in INSTALLED or cmd in self.own_commands() else None
        if told is not None:
            return told
        fn = {"[": self.c_test, ":": self.c_true}.get(cmd, fn)
        if fn is not None and (cmd in INSTALLED or cmd in BUILTINS or cmd == "[" or cmd in getattr(self, "EXTRA_COMMANDS", ())
                               or cmd in self.own_commands()):
            return fn(argv, stdin)
        if cmd in NOT_INSTALLED and cmd not in self.own_commands():
            return "", (f"Command '{cmd}' not found, but can be installed with:\n"
                        f"apt install {NOT_INSTALLED[cmd]}\n" if self.terminal else f"bash: line 1: {cmd}: command not found\n"), 127
        if cmd in INSTALLED:
            return "", "", 0
        return "", f"{self.bash}: {cmd}: command not found\n", 127

    def run_file(self, argv: list[str]) -> tuple[str, str, int]:
        p = self.path(argv[0])
        st = self.stat(p)
        if st is None:
            return "", f"-bash: {argv[0]}: No such file or directory\n", 127
        if st[0].startswith("d"):
            return "", f"-bash: {argv[0]}: Is a directory\n", 126
        if "x" not in st[0]:
            return "", f"-bash: {argv[0]}: Permission denied\n", 126
        name = p.rsplit("/", 1)[-1]
        if name == "sshd" and p.startswith(("/usr/sbin/", "/sbin/")):  # sshd cares how it was called: by its absolute path it would start
            return self.c_sshd([p] + argv[1:], None)
        if p.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")) or name in INSTALLED:
            return self.command([name] + argv[1:], None)
        return "", "", 0  # a script of its own "ran"

    # ------------------------------------------------------------- the commands
    # c_<name>(argv, stdin) -> (stdout, stderr, status)

    def _err(self, cmd: str, msg: str, st: int = 1) -> tuple[str, str, int]:
        return "", f"{cmd}: {msg}\n", st

    def c_true(self, a, i):
        return "", "", 0

    def c_return(self, a, i):
        return self._err(f"{self.bash}: return", "can only `return' from a function or sourced script", 2)

    def c_break(self, a, i):
        return self._err(f"{self.bash}: {a[0]}", "only meaningful in a `for', `while', or `until' loop", 0)

    c_continue = c_break

    def c_shift(self, a, i):
        n = _int(a[1]) if len(a) > 1 else 1
        if not 0 <= n <= len(self.args):
            return "", "", 1
        self.args = self.args[n:]
        return "", "", 0

    c_ulimit = c_umask = c_alias = c_unalias = c_shopt = c_hash = c_wait = c_trap = c_disown = c_sleep = c_sync = c_true
    c_chown = c_chgrp = c_chattr = c_ln = c_useradd = c_userdel = c_usermod = c_chpasswd = c_logger = c_iptables = c_nft = c_true
    c_renice = c_ionice = c_mesg = c_stty = c_tput = c_exec = c_true

    def c_false(self, a, i):
        return "", "", 1

    def c_echo(self, a, i):
        k, nl, esc = 1, True, False
        while k < len(a) and re.fullmatch(r"-[neE]+", a[k]):
            nl = nl and "n" not in a[k]
            esc = ("e" in a[k]) or (esc and "E" not in a[k])
            k += 1
        text = " ".join(a[k:])
        if esc:
            text = text.replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
        return text + ("\n" if nl else ""), "", 0

    def c_printf(self, a, i):
        if len(a) < 2:
            return "", "printf: usage: printf [-v var] format [arguments]\n", 2
        fmt, args = a[1], a[2:]
        out, k, specs = [], 0, len(_SPEC.findall(fmt))

        def sub(m):
            nonlocal k
            spec = m.group(0)
            if spec == "%%":
                return "%"
            v = args[k] if k < len(args) else ""
            k += 1
            width = re.match(r"%(-?)(0?)(\d{0,3})", spec)
            if spec[-1] in "dixXou":
                try:
                    n = int(v, 0) if v else 0
                except ValueError:
                    n = 0
                v = {"x": f"{n:x}", "X": f"{n:X}", "o": f"{n:o}"}.get(spec[-1], str(n))
            elif spec[-1] == "c":
                v = v[:1]
            w = int(width.group(3) or 0)
            self.spend(w + len(v))
            if width.group(1):
                return v.ljust(w)
            return v.rjust(w, "0") if width.group(2) and spec[-1] in "dixXou" else v.rjust(w)
        while True:  # the format is used again until all arguments are printed
            self.spend(len(fmt))
            out.append(_SPEC.sub(sub, fmt))
            if k >= len(args) or not specs:
                break
        return "".join(out).replace("\\n", "\n").replace("\\t", "\t")[:OUT_MAX], "", 0

    def c_pwd(self, a, i):
        return self.cwd + "\n", "", 0

    def c_cd(self, a, i):
        target = a[1] if len(a) > 1 else self.env.get("HOME", "/root")
        if target == "-":
            target = self.oldpwd
        p = self.path(target)
        st = self.stat(p)
        if st is None:
            return self._err("-bash: cd", f"{target}: No such file or directory")
        if not st[0].startswith(("d", "l")):
            return self._err("-bash: cd", f"{target}: Not a directory")
        self.oldpwd, self.cwd = self.cwd, ("/usr" + p if p in ("/bin", "/sbin") and False else p)
        self.env["PWD"] = self.cwd
        return (self.cwd + "\n" if target == self.oldpwd and len(a) > 1 and a[1] == "-" else ""), "", 0

    def c_export(self, a, i):
        if len(a) == 1 or a[1:] == ["-p"]:
            return "".join(f'declare -x {k}="{v}"\n' for k, v in sorted(self.env.items())), "", 0
        for x in a[1:]:
            name, eq, val = x.partition("=")
            if re.fullmatch(r"[A-Za-z_]\w*", name) and eq:
                self.setenv(name, val)
        return "", "", 0

    c_declare = c_readonly = c_local = c_export

    def c_unset(self, a, i):
        for x in a[1:]:
            (self.env if x in self.env else self.funcs).pop(x, None)
        return "", "", 0

    def c_set(self, a, i):
        if len(a) > 1:
            return "", "", 0
        return "".join(f"{k}={v}\n" for k, v in sorted(self.env.items())), "", 0

    def c_env(self, a, i):
        return "".join(f"{k}={v}\n" for k, v in self.env.items()), "", 0

    def c_printenv(self, a, i):
        if len(a) > 1:
            v = [self.env[x] for x in a[1:] if x in self.env]
            return "".join(x + "\n" for x in v), "", 0 if v else 1
        return self.c_env(["env"], i)

    def c_history(self, a, i):
        return "".join(f"{n:>5}  {h}\n" for n, h in enumerate(self.history[-200:], 1)), "", 0

    def c_source(self, a, i):
        if len(a) < 2:
            return self._err("-bash: source", "filename argument required", 2)
        if self.read(self.path(a[1])) is None:
            return self._err("-bash", f"{a[1]}: No such file or directory")
        return "", "", 0

    c__ = c_source

    _feed: deque | None = None  # what is piped or redirected into the loop around a command

    def c_read(self, a, i):
        """read [-r] [name ...]: one line of the input; the last name gets the rest of it."""
        names = [x for x in a[1:] if _NAME.fullmatch(x)] or ["REPLY"]
        rows = self._feed if i is None else deque(i.splitlines())
        words = (rows.popleft() if rows else "").split(None, len(names) - 1)
        for k, name in enumerate(names):
            self.setenv(name, words[k].rstrip() if k < len(words) else "")
        return "", "", 0 if rows is not None and (words or rows) else 1

    def c_type(self, a, i):
        out, st, own = "", 0, self.own_commands()
        for x in a[1:]:
            if x in BUILTINS:
                out += f"{x} is a shell builtin\n"
            elif x in INSTALLED or x in own:
                out += f"{x} is {bin_path(x)}\n"
            else:
                return out, f"-bash: type: {x}: not found\n", 1
        return out, "", st

    def c_which(self, a, i):
        own = self.own_commands()
        hits = [bin_path(x) for x in a[1:] if (x in INSTALLED or x in own) and x not in ("cd", "history")]
        return "".join(h + "\n" for h in hits), "", 0 if hits and len(hits) == len([x for x in a[1:] if not x.startswith("-")]) else 1

    def c_command(self, a, i):
        if len(a) > 2 and a[1] in ("-v", "-V"):
            x = a[2]
            if x in BUILTINS:
                return x + "\n", "", 0
            return (f"{bin_path(x)}\n", "", 0) if x in INSTALLED or x in self.own_commands() else ("", "", 1)
        return self.command(a[1:], i)

    def c_whereis(self, a, i):
        own = self.own_commands()
        return "".join(f"{x}: {bin_path(x)} /usr/share/man/man{8 if x in SBIN else 1}/{x}.{8 if x in SBIN else 1}.gz\n"
                       if x in INSTALLED or x in own else f"{x}:\n" for x in a[1:]), "", 0

    def c_test(self, a, i):
        args = a[1:-1] if a[0] == "[" and a[-1:] == ["]"] else a[1:]
        neg = bool(args) and args[0] == "!"
        args = args[1:] if neg else args
        ok = False
        if len(args) == 2 and args[0] in ("-e", "-f", "-d", "-s", "-r", "-w", "-x", "-L", "-h"):
            st = self.stat(self.path(args[1]))
            ok = st is not None and ({"-f": st[0].startswith("-"), "-d": st[0].startswith("d"), "-s": st[1] > 0, "-x": "x" in st[0],
                                       "-L": st[0].startswith("l"), "-h": st[0].startswith("l")}.get(args[0], True))
        elif len(args) == 2 and args[0] in ("-z", "-n"):
            ok = (args[1] == "") == (args[0] == "-z")
        elif len(args) == 1:
            ok = bool(args[0])
        elif len(args) == 3 and args[1] in ("=", "==", "!="):
            ok = (args[0] == args[2]) == (args[1] != "!=")
        elif len(args) == 3 and args[1] in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
            try:
                x, y = int(args[0]), int(args[2])
                ok = {"-eq": x == y, "-ne": x != y, "-lt": x < y, "-le": x <= y, "-gt": x > y, "-ge": x >= y}[args[1]]
            except ValueError:
                return "", f"-bash: [: {args[0]}: integer expression expected\n", 2
        return "", "", 0 if ok != neg else 1

    # ---- who and what

    def c_whoami(self, a, i):
        return "root\n", "", 0

    def c_id(self, a, i):
        flags = "".join(x[1:] for x in a[1:] if x.startswith("-"))
        user = next((x for x in a[1:] if not x.startswith("-")), "root")
        row = next((r.split(":") for r in (self.read("/etc/passwd") or "").splitlines() if r.split(":")[0] == user), None)
        if row is None or len(row) < 4:
            return self._err("id", f"'{user}': no such user")
        uid, gid = row[2], row[3]
        groups = f"{gid}({user})" + (",4(adm),24(cdrom),27(sudo),30(dip),46(plugdev),110(lxd)" if user == "ubuntu" else "")
        if "u" in flags:
            return (user if "n" in flags else uid) + "\n", "", 0
        if "g" in flags:
            return (user if "n" in flags else gid) + "\n", "", 0
        if "G" in flags:
            return (" ".join(g.split("(")[1].rstrip(")") if "n" in flags else g.split("(")[0] for g in groups.split(","))) + "\n", "", 0
        return f"uid={uid}({user}) gid={gid}({user}) groups={groups}\n", "", 0

    def c_groups(self, a, i):
        return "root\n", "", 0

    def c_hostname(self, a, i):
        i_ = self.ident
        if "-I" in a or "--all-ip-addresses" in a:
            return i_.ip + " \n", "", 0
        if "-i" in a:
            return "127.0.1.1\n", "", 0
        if "-d" in a:
            return "\n", "", 0
        if len(a) > 1 and not a[1].startswith("-"):
            return "", "hostname: you must be root to change the host name\n" if False else "", 0
        return i_.hostname + "\n", "", 0

    def c_uname(self, a, i):
        i_ = self.ident
        fields = {"s": "Linux", "n": i_.hostname, "r": i_.kernel_release, "v": i_.kernel_version, "m": "x86_64", "p": "x86_64", "i": "x86_64",
                  "o": "GNU/Linux"}
        long_ = {"--kernel-name": "s", "--nodename": "n", "--kernel-release": "r", "--kernel-version": "v", "--machine": "m", "--processor": "p",
                 "--hardware-platform": "i", "--operating-system": "o", "--all": "a"}
        want = ""
        for x in a[1:]:
            if x in long_:
                want += long_[x]
            elif x.startswith("-") and re.fullmatch(r"-[asnrvmpio]+", x):
                want += x[1:]
            else:
                return "", f"uname: {'extra operand' if not x.startswith('-') else 'invalid option --'} '{x.lstrip('-')}'\nTry 'uname --help' for more information.\n", 1
        if not want:
            want = "s"
        if "a" in want:
            want = "snrvmpio"
        return " ".join(fields[k] for k in "snrvmpio" if k in want) + "\n", "", 0

    def c_arch(self, a, i):
        return "x86_64\n", "", 0

    def c_nproc(self, a, i):
        return f"{self.ident.cores}\n", "", 0

    def c_getconf(self, a, i):
        v = {"LONG_BIT": "64", "_NPROCESSORS_ONLN": str(self.ident.cores), "_NPROCESSORS_CONF": str(self.ident.cores), "PAGESIZE": "4096",
             "PAGE_SIZE": "4096", "CLK_TCK": "100"}.get(a[1] if len(a) > 1 else "")
        return (v + "\n", "", 0) if v else ("", f"getconf: Unrecognized variable '{a[1] if len(a) > 1 else ''}'\n", 1)

    def c_date(self, a, i):
        now = self.now()
        fmt = next((x[1:] for x in a[1:] if x.startswith("+")), None)
        if any(x in ("-d", "--date") or x.startswith(("--date=", "-s", "--set")) for x in a[1:]):
            if any(x.startswith(("-s", "--set")) for x in a[1:]):
                return "", "date: cannot set date: Operation not permitted\n", 1
        if "-R" in a[1:] or "--rfc-email" in a[1:]:
            fmt = "%a, %d %b %Y %H:%M:%S +0000"
        if fmt is None:
            g = time.gmtime(now)
            return f"{time.strftime('%a %b', g)} {g.tm_mday:>2} {time.strftime('%H:%M:%S UTC %Y', g)}\n", "", 0
        fmt = fmt[:200].replace("%N", f"{int(now * 1e9) % 1000000000:09d}").replace("%s", str(int(now))).replace("%-", "%")
        try:
            return time.strftime(fmt, time.gmtime(now)) + "\n", "", 0
        except ValueError:
            return fmt + "\n", "", 0

    def c_uptime(self, a, i):
        i_, now = self.ident, self.now()
        up = i_.uptime(now)
        if "-s" in a or "--since" in a:
            return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(i_.boot(now))) + "\n", "", 0
        if "-p" in a or "--pretty" in a:
            s = int(up)
            w, d, h, m = s // (7 * DAY), s % (7 * DAY) // DAY, s % DAY // 3600, s % 3600 // 60
            parts = [f"{w} week{'s' if w != 1 else ''}"] * bool(w) + [f"{d} day{'s' if d != 1 else ''}"] * bool(d or w) + \
                    [f"{h} hour{'s' if h != 1 else ''}"] * bool(h) + [f"{m} minute{'s' if m != 1 else ''}"]
            return "up " + ", ".join(parts) + "\n", "", 0
        return self._uptime_line() + "\n", "", 0

    def _uptime_line(self) -> str:
        i_, now = self.ident, self.now()
        n = self.users_logged_in()
        return (f" {time.strftime('%H:%M:%S', time.gmtime(now))} up {duration(i_.uptime(now))},  {n} user{'s' if n != 1 else ''},  "
                "load average: {:.2f}, {:.2f}, {:.2f}".format(*i_.load(now)))

    def c_w(self, a, i):
        head = self._uptime_line() + "\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
        if not self.terminal:
            return head, "", 0
        return head + f"root     pts/0    {self.peer:<16} {time.strftime('%H:%M', time.gmtime(self.login))}    0.00s  0.03s  0.00s w\n", "", 0

    def c_who(self, a, i):
        if "-b" in a:
            return f"         system boot  {time.strftime('%Y-%m-%d %H:%M', time.gmtime(self.ident.boot(self.now())))}\n", "", 0
        if not self.terminal:
            return "", "", 0
        return f"root     pts/0        {time.strftime('%Y-%m-%d %H:%M', time.gmtime(self.login))} ({self.peer})\n", "", 0

    def c_users(self, a, i):
        return ("root\n" if self.terminal else ""), "", 0

    def c_last(self, a, i):
        i_, now = self.ident, self.now()

        def t(x: float) -> str:
            g = time.gmtime(x)
            return f"{time.strftime('%a %b', g)} {g.tm_mday:>2} {time.strftime('%H:%M', g)}"
        rows = []
        if self.terminal:
            rows.append(f"root     pts/0        {self.peer:<16} {t(self.login)}   still logged in")
        boot = i_.boot(now)
        r = _r(i_.seed, "last", int(boot))
        x = self.login - r.randint(3 * 3600, 3 * DAY)
        while x > boot and len(rows) < 6:
            dur = r.randint(4, 95) * 60
            rows.append(f"root     pts/0        {i_.admin:<16} {t(x)} - {time.strftime('%H:%M', time.gmtime(x + dur))}  ({dur // 3600:02d}:{dur % 3600 // 60:02d})")
            x -= r.randint(DAY // 2, 9 * DAY)
        rows.append(f"reboot   system boot  {i_.kernel_release[:16]:<16} {t(boot)}   still running")
        begins = boot - min(r.randint(2, 20), 18) * DAY  # after the reboot before this one: periods are 19 days and more
        if begins < i_.upgraded < boot:  # who ran the `apt upgrade` the logs show, then rebooted
            x = i_.upgraded - r.randint(60, 600)
            dur = int(boot - 40 - x)
            rows.append(f"root     pts/0        {i_.admin:<16} {t(x)} - down   ({dur // 3600:02d}:{dur % 3600 // 60:02d})")
        g = time.gmtime(begins)
        return "\n".join(rows) + f"\n\nwtmp begins {time.strftime('%a %b', g)} {g.tm_mday:>2} {time.strftime('%H:%M:%S %Y', g)}\n", "", 0

    c_lastlog = c_last

    # ---- resources

    def c_free(self, a, i):
        m = self.ident.mem(self.now())
        flags = "".join(x.lstrip("-") for x in a[1:] if x.startswith("-"))
        used = m["total"] - m["free"] - m["buffers"] - m["cached"]

        def f(kb: int) -> str:
            if "h" in flags:
                return free_h(kb)
            if "g" in flags:
                return str(kb // 1024 // 1024)
            if "m" in flags or "mega" in flags:
                return str(kb // 1024)
            return str(kb)
        row = [m["total"], used, m["free"], m["shared"], m["buffers"] + m["cached"], m["available"]]
        sw = [m["swap_total"], m["swap_total"] - m["swap_free"], m["swap_free"]]
        out = "               total        used        free      shared  buff/cache   available\n"
        out += "Mem:    " + "".join(f"{f(v):>12}" for v in row) + "\n" + "Swap:   " + "".join(f"{f(v):>12}" for v in sw) + "\n"
        if "t" in flags:
            out += "Total:  " + "".join(f"{f(v):>12}" for v in (row[0] + sw[0], row[1] + sw[1], row[2] + sw[2])) + "\n"
        return out, "", 0

    def _df_rows(self) -> list[tuple[str, int, int, str]]:
        """(filesystem, size kB, used kB, mount)."""
        i_, now = self.ident, self.now()
        size, used = i_.disk_bytes(now)
        m = i_.mem_kb
        return [("tmpfs", m // 10, 1100 + int(now) % 300, "/run"), (f"/dev/{i_.disk}1", size // 1024, used // 1024, "/"),
                ("tmpfs", m // 2, 0, "/dev/shm"), ("tmpfs", 5120, 0, "/run/lock"), (f"/dev/{i_.disk}15", 106858, 6186, "/boot/efi"),
                ("tmpfs", m // 10, 4, "/run/user/0")]

    def c_df(self, a, i):
        flags = "".join(x.lstrip("-") for x in a[1:] if x.startswith("-"))
        paths = [x for x in a[1:] if not x.startswith("-")]
        rows = self._df_rows()
        if paths:
            pick = []
            for p in paths:
                ap = self.path(p)
                if self.stat(ap) is None:
                    return "", f"df: {p}: No such file or directory\n", 1
                pick.append(max((r for r in rows if ap == r[3] or ap.startswith(r[3].rstrip("/") + "/")), key=lambda r: len(r[3])))
            rows = pick
        human_ = "h" in flags or "human-readable" in flags
        fs_t = "T" in flags
        head = "Filesystem     " + (" Type " if fs_t else "") + ("   Size  Used Avail Use% Mounted on\n" if human_ else "1K-blocks     Used Available Use% Mounted on\n")
        out = head
        for fs, size, used, mnt in rows:
            avail = max(0, int(size * (0.95 if mnt == "/" else 1)) - used)
            pct = f"{math.ceil(100 * used / (used + avail)) if used else 0}%"
            t = (" ext4 " if mnt == "/" else " vfat " if "efi" in mnt else " tmpfs") if fs_t else ""
            if human_:
                out += f"{fs:<15}{t}{human(size, True):>6} {human(used, True) if used else '0':>5} {human(avail, True):>5} {pct:>4} {mnt}\n"
            else:
                out += f"{fs:<15}{t}{size:>9} {used:>8} {avail:>9} {pct:>4} {mnt}\n"
        return out, "", 0

    def c_du(self, a, i):
        p = next((x for x in a[1:] if not x.startswith("-")), ".")
        ap = self.path(p)
        if self.stat(ap) is None:
            return "", f"du: cannot access '{p}': No such file or directory\n", 1
        total = 4 + sum(len(self.read(x) or "") // 1024 + 4 for x in self.walk(ap, 300) if not x.startswith("/proc"))
        return (f"{human(total * 1024) if 'h' in ''.join(a[1:]) else total}\t{p}\n"), "", 0

    def c_mount(self, a, i):
        if len(a) > 1:
            return "", "mount: only root can use \"--options\" option\n" if False else "", 0
        return self.mounts(), "", 0

    def c_lsblk(self, a, i):
        d, gb = self.ident.disk, self.ident.disk_gb
        return (f"NAME    MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\n{d}     252:0    0   {gb}G  0 disk \n├─{d}1  252:1    0 {gb - 0.1:.1f}G  0 part /\n"
                f"├─{d}14 252:14   0    4M  0 part \n└─{d}15 252:15   0  106M  0 part /boot/efi\n"), "", 0

    def c_lscpu(self, a, i):
        i_ = self.ident
        name, vendor, fam, model, step, mhz, cache, addr = i_.cpu
        hyp = {"kvm": "KVM", "vmware": "VMware", "microsoft": "Microsoft"}[i_.virt[0]]
        return (f"Architecture:            x86_64\n  CPU op-mode(s):        32-bit, 64-bit\n  Address sizes:         {addr}\n  Byte Order:            Little Endian\n"
                f"CPU(s):                  {i_.cores}\n  On-line CPU(s) list:   0-{i_.cores - 1}\nVendor ID:               {vendor}\n  Model name:            {name}\n"
                f"    CPU family:          {fam}\n    Model:               {model}\n    Thread(s) per core:  1\n    Core(s) per socket:  1\n"
                f"    Socket(s):           {i_.cores}\n    Stepping:            {step}\n    BogoMIPS:            {mhz * 2:.2f}\n"
                f"Virtualization features: \n  Hypervisor vendor:     {hyp}\n  Virtualization type:   full\nCaches (sum of all):     \n"
                f"  L1d:                   {32 * i_.cores} KiB ({i_.cores} instances)\n  L1i:                   {32 * i_.cores} KiB ({i_.cores} instances)\n"
                f"  L2:                    {i_.cores * (1 if vendor == 'AuthenticAMD' else 4)} MiB ({i_.cores} instances)\nNUMA:                    \n"
                f"  NUMA node(s):          1\n  NUMA node0 CPU(s):     0-{i_.cores - 1}\n"), "", 0

    def c_dmesg(self, a, i):
        i_ = self.ident
        m = i_.mem_kb
        up = i_.uptime(self.now())
        rows = [(0.0, self.proc_version()), (0.0, f"Command line: BOOT_IMAGE=/boot/vmlinuz-{i_.kernel_release} root=LABEL=cloudimg-rootfs ro console=tty1 console=ttyS0"),
                (0.0, "KERNEL supported cpus:"), (0.0, "  Intel GenuineIntel"), (0.0, "  AMD AuthenticAMD"),
                (0.0, f"DMI: {i_.virt[2]} {i_.virt[3]}, BIOS 1.15.0-1 04/01/2014"), (0.0, "Hypervisor detected: " + {"kvm": "KVM", "vmware": "VMware", "microsoft": "Microsoft Hyper-V"}[i_.virt[0]]),
                (0.004, f"Memory: {m - 210000}K/{m + 300000}K available (16384K kernel code, 4442K rwdata, 10372K rodata, 3248K init, 6084K bss)"),
                (0.031, f"smpboot: CPU0: {i_.cpu[0]} (family: 0x{i_.cpu[2]:x}, model: 0x{i_.cpu[3]:x}, stepping: 0x{i_.cpu[4]:x})"),
                (0.112, f"smp: Brought up 1 node, {i_.cores} CPUs"), (0.402, "NET: Registered PF_INET protocol family"),
                (0.981, f"virtio_blk virtio2: [{i_.disk}] {i_.disk_gb * 2097152} 512-byte logical blocks ({i_.disk_gb * 1.074:.1f} GB/{i_.disk_gb} GiB)"),
                (1.207, f" {i_.disk}: {i_.disk}1 {i_.disk}14 {i_.disk}15"), (2.418, f"EXT4-fs ({i_.disk}1): mounted filesystem with ordered data mode. Quota mode: none."),
                (3.902, "systemd[1]: Inserted module 'autofs4'"), (4.355, f"systemd[1]: Set hostname to <{i_.hostname}>."),
                (5.877, f"EXT4-fs ({i_.disk}1): re-mounted. Quota mode: none."), (7.102, f"{i_.iface}: renamed from eth0" if i_.iface != "eth0" else "virtio_net virtio0 eth0: link up"),
                (11.53, "audit: type=1400 audit(1.000:2): apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"lsb_release\""),
                (min(up, 3 * DAY) * 0.7, "workqueue: drm_fb_helper_damage_work hogged CPU for >10000us 4 times, consider switching to WQ_UNBOUND")]
        out = "".join(f"[{t:>12.6f}] {text}\n" for t, text in rows)
        return out, "", 0

    # ---- processes

    def c_ps(self, a, i):
        args = "".join(x for x in a[1:])
        procs = self.processes()
        mine = self.next_pid
        self.next_pid += 1
        now, i_ = self.now(), self.ident
        up = i_.uptime(now)
        procs.append(dict(user="root", pid=mine, ppid=self.pid + 6, cmd=" ".join(a), rss=3900, cpu=0.0, start=now, tty=self.tty, stat="R+"))

        def tm(p, colon: bool = False) -> str:
            s = int(max(0.0, now - p["start"]) * p["cpu"] * (1 if p["cpu"] else 0))
            return f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}" if colon else f"{s // 60}:{s % 60:02d}"
        total = i_.mem_kb
        if not args or args in ("-f",):
            own = [p for p in procs if p["tty"] == self.tty and self.terminal] or procs[-2:]
            return "    PID TTY          TIME CMD\n" + "".join(f"{p['pid']:>7} {('pts/0' if self.terminal else '?'):<8} 00:00:00 "
                                                             f"{'bash' if 'bash' in p['cmd'] else p['cmd'].split()[0]}\n" for p in own), "", 0
        if "e" in args and "f" in args or "-e" in a or "-A" in a:
            out = "UID          PID    PPID  C STIME TTY          TIME CMD\n"
            for p in procs:
                out += f"{p['user'][:8]:<8} {p['pid']:>7} {p['ppid']:>7}  0 {psstart(p['start'], now):<5} {p['tty']:<8} {tm(p, True)} {p['cmd']}\n"
            return out, "", 0
        out = "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
        for p in procs:
            vsz = p["rss"] * 3 + 4000 if p["rss"] else 0
            cpu = round(p["cpu"] * 100 * (up / max(1.0, now - p["start"])) if p["cpu"] else 0.0, 1)
            out += (f"{p['user'][:8]:<8} {p['pid']:>7} {min(cpu, 99.9):>4.1f} {100 * p['rss'] / total:>4.1f} {vsz:>6} {p['rss']:>5} {p['tty']:<8} "
                    f"{p['stat']:<4} {psstart(p['start'], now):>5} {tm(p):>6} {p['cmd']}\n")
        return out, "", 0

    def c_top(self, a, i):
        i_, now = self.ident, self.now()
        procs = self.processes()
        m = i_.mem(now)
        l1, l5, l15 = i_.load(now)
        head = (f"top - {self._uptime_line()[1:].replace('load average', 'load average')}\nTasks: {len(procs)} total,   1 running, {len(procs) - 1} sleeping,"
                f"   0 stopped,   0 zombie\n%Cpu(s): {min(99, l1 * 100 / i_.cores):4.1f} us,  0.3 sy,  0.0 ni, {max(0, 99 - l1 * 100 / i_.cores):4.1f} id,  0.0 wa,"
                f"  0.0 hi,  0.0 si,  0.0 st\nMiB Mem : {m['total'] / 1024:8.1f} total, {m['free'] / 1024:8.1f} free, "
                f"{(m['total'] - m['free'] - m['cached'] - m['buffers']) / 1024:8.1f} used, {(m['cached'] + m['buffers']) / 1024:8.1f} buff/cache\n"
                f"MiB Swap: {m['swap_total'] / 1024:8.1f} total, {m['swap_free'] / 1024:8.1f} free, {(m['swap_total'] - m['swap_free']) / 1024:8.1f} used. "
                f"{m['available'] / 1024:8.1f} avail Mem\n\n    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n")
        rows = sorted(procs, key=lambda p: -p["rss"])[:20]
        return head + "".join(f"{p['pid']:>7} {p['user'][:8]:<8}  20   0 {p['rss'] * 3 + 4000:>7} {p['rss']:>6} {p['rss'] // 3:>6} S   0.0 "
                              f"{100 * p['rss'] / m['total']:>5.1f}   0:00.00 {p['cmd'].split()[0].rsplit('/', 1)[-1][:15]}\n" for p in rows), "", 0

    def c_pgrep(self, a, i):
        pat = next((x for x in a[1:] if not x.startswith("-")), "")
        if not pat:
            return "", "pgrep: no matching criteria specified\nTry `pgrep --help' for more information.\n", 2
        rx = honeymatch.reader(pat, spend=self.spend)
        hits = [p for p in self.processes() if rx.search(p["cmd"].split()[0] if "-f" not in a else p["cmd"])]
        return "".join(f"{p['pid']}" + (f" {p['cmd']}" if "-a" in a or "-l" in a else "") + "\n" for p in hits), "", 0 if hits else 1

    def c_pidof(self, a, i):
        hits = [str(p["pid"]) for p in self.processes() if a[1:] and p["cmd"].split()[0].rsplit("/", 1)[-1].rstrip(":") in a[1:]]
        return (" ".join(reversed(hits)) + "\n", "", 0) if hits else ("", "", 1)

    def c_kill(self, a, i):
        pids = {p["pid"] for p in self.processes()}
        for x in a[1:]:
            if x.startswith("-"):
                continue
            number = x.isascii() and x.isdigit()
            if not number or _int(x) not in pids:
                return "", f"-bash: kill: ({x}) - No such process\n" if number else f"-bash: kill: {x}: arguments must be process or job IDs\n", 1
        return "", "", 0

    def c_pkill(self, a, i):
        return "", "", 0 if any(a[-1] in p["cmd"] for p in self.processes()) else 1

    c_killall = c_pkill

    # ---- the system

    def _units(self) -> dict[str, tuple[str, str, int]]:
        """unit -> (description, main command, pid)."""
        out = {}
        procs = self.processes()
        names = {"init": "", "systemd-journald": "Journal Service", "systemd-udevd": "Rule-based Manager for Device Events and Files",
                 "systemd-networkd": "Network Configuration", "systemd-resolved": "Network Name Resolution", "systemd-timesyncd": "Network Time Synchronization",
                 "cron": "Regular background program processing daemon", "dbus": "D-Bus System Message Bus", "rsyslog": "System Logging Service",
                 "systemd-logind": "User Login Management", "ssh": "OpenBSD Secure Shell server", "nginx": "A high performance web server and a reverse proxy server",
                 "apache2": "The Apache HTTP Server", "mysql": "MySQL Community Server", "postgresql": "PostgreSQL RDBMS", "redis-server": "Advanced key-value store",
                 "containerd": "containerd container runtime", "docker": "Docker Application Container Engine",
                 f"php{self.ident.rel['php']}-fpm": f"The PHP {self.ident.rel['php']} FastCGI Process Manager", "serial-getty@ttyS0": "Serial Getty on ttyS0",
                 "getty@tty1": "Getty on tty1"}
        svc = self.ident.services()
        for (user, cmd, rss, cpu, unit), p in zip(svc, [p for p in procs if p["ppid"] in (0, 1) and not p["cmd"].startswith("[")]):
            if unit not in out and unit != "init":
                out[unit] = (names.get(unit, unit), cmd, p["pid"])
        return out

    def c_systemctl(self, a, i):
        args = [x for x in a[1:] if not x.startswith("-")]
        verb = args[0] if args else "list-units"
        units = self._units()
        alias = {"sshd": "ssh", "redis": "redis-server", "mysqld": "mysql", "php-fpm": f"php{self.ident.rel['php']}-fpm", "postgres": "postgresql",
                 "httpd": "apache2", "crond": "cron", "syslog": "rsyslog"}
        if verb in ("list-units", "list-unit-files") or not args:
            rows = [f"  {u + '.service':<40} loaded active running {d}" for u, (d, _, _) in sorted(units.items())]
            return ("  UNIT                                     LOAD   ACTIVE SUB     DESCRIPTION\n" + "\n".join(rows) +
                    f"\n\nLOAD   = Reflects whether the unit definition was properly loaded.\n{len(rows)} loaded units listed.\n"), "", 0
        names = [alias.get(x.removesuffix(".service"), x.removesuffix(".service")) for x in args[1:]]
        if verb in ("is-active", "is-enabled"):
            known = [n in units or n in ("ufw", "apparmor") for n in names]
            if verb == "is-active":
                return "".join("active\n" if k else "inactive\n" for k in known), "", 0 if all(known) else 3
            err = "".join(f"Failed to get unit file state for {n}.service: No such file or directory\n" for n, k in zip(names, known) if not k)
            return "".join("enabled\n" for k in known if k), err, 0 if all(known) else 1
        if verb in ("start", "stop", "restart", "reload", "enable", "disable", "mask", "unmask", "daemon-reload", "reset-failed"):
            missing = [n for n in names if n not in units and n not in ("ufw", "apparmor")]
            if missing and verb != "daemon-reload":
                return "", f"Failed to {verb} {missing[0]}.service: Unit {missing[0]}.service not found.\n", 5
            return "", "", 0
        if verb == "status":
            out, st = "", 0
            now = self.now()
            boot = self.ident.boot(now)
            for n in names or ["ssh"]:
                if n in ("ufw", "apparmor"):
                    out += (f"● {n}.service - {'Uncomplicated firewall' if n == 'ufw' else 'Load AppArmor profiles'}\n     Loaded: loaded (/lib/systemd/system/{n}.service; enabled; vendor preset: enabled)\n"
                            f"     Active: active (exited) since {time.strftime('%a %Y-%m-%d %H:%M:%S UTC', time.gmtime(boot + 9))}; {self._ago(now - boot)} ago\n")
                    continue
                if n not in units:
                    return out, f"Unit {n}.service could not be found.\n", 4
                d, cmd, pid = units[n]
                started = boot + 12
                out += (f"● {n}.service - {d}\n     Loaded: loaded (/lib/systemd/system/{n}.service; enabled; vendor preset: enabled)\n"
                        f"     Active: active (running) since {time.strftime('%a %Y-%m-%d %H:%M:%S UTC', time.gmtime(started))}; {self._ago(now - started)} ago\n"
                        + ("       Docs: man:sshd(8)\n             man:sshd_config(5)\n" if n == "ssh" else "") +
                        f"   Main PID: {pid} ({cmd.split()[0].rsplit('/', 1)[-1].rstrip(':')})\n      Tasks: {3 if n != 'mysql' else 38} (limit: {self.ident.mem_kb // 840})\n"
                        f"     Memory: {_r(self.ident.seed, 'mem', n).randint(18, 400) / 10:.1f}M\n        CPU: {int((now - started) / 9000)}.{int(now) % 1000:03d}s\n"
                        f"     CGroup: /system.slice/{n}.service\n             └─{pid} \"{cmd}\"\n")
                if n == "ssh":
                    g = time.gmtime(self.login)
                    out += (f"\n{time.strftime('%b', g)} {g.tm_mday:02d} {time.strftime('%H:%M:%S', g)} {self.ident.hostname} sshd[{self.pid}]: "
                            f"Accepted password for root from {self.peer} port {self.peer_port} ssh2\n")
            return out, "", st
        return "", f"Unknown command verb {verb}.\n", 1

    @staticmethod
    def _ago(s: float) -> str:
        s = int(s)
        if s >= 7 * DAY:
            return f"{s // (7 * DAY)} week{'s' if s >= 14 * DAY else ''} {s % (7 * DAY) // DAY} days"
        if s >= DAY:
            return f"{s // DAY} day{'s' if s >= 2 * DAY else ''} {s % DAY // 3600}h"
        return f"{s // 3600}h {s % 3600 // 60}min" if s >= 3600 else f"{s // 60}min {s % 60}s"

    def c_service(self, a, i):
        if "--status-all" in a:
            units = self._units()
            return "".join(f" [ + ]  {u}\n" for u in sorted(units)) + " [ - ]  plymouth\n [ + ]  ufw\n", "", 0
        if len(a) >= 3:
            return self.c_systemctl(["systemctl", a[2], a[1]], i)
        return "", "Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]\n", 1

    def c_hostnamectl(self, a, i):
        i_ = self.ident
        return (f" Static hostname: {i_.hostname}\n       Icon name: computer-vm\n         Chassis: vm\n      Machine ID: {i_.machine_id}\n"
                f"         Boot ID: {hashlib.md5(f'{i_.seed}:{int(i_.boot(self.now()))}'.encode(), usedforsecurity=False).hexdigest()}\n"
                f"  Virtualization: {i_.virt[0]}\nOperating System: {i_.pretty}\n          Kernel: Linux {i_.kernel_release}\n"
                f"    Architecture: x86-64\n Hardware Vendor: {i_.virt[2]}\n  Hardware Model: {i_.virt[3]}\n"), "", 0

    def c_systemd_detect_virt(self, a, i):
        return self.ident.virt[0] + "\n", "", 0

    def c_timedatectl(self, a, i):
        g = time.gmtime(self.now())
        stamp = time.strftime("%a %Y-%m-%d %H:%M:%S", g)
        return (f"               Local time: {stamp} UTC\n           Universal time: {stamp} UTC\n                 RTC time: {stamp}\n"
                "                Time zone: Etc/UTC (UTC, +0000)\nSystem clock synchronized: yes\n              NTP service: active\n          RTC in local TZ: no\n"), "", 0

    def c_lsb_release(self, a, i):
        i_ = self.ident
        out = {"-i": "Distributor ID:\tUbuntu\n", "-d": f"Description:\t{i_.pretty}\n", "-r": f"Release:\t{i_.version_id}\n", "-c": f"Codename:\t{i_.codename}\n"}
        long = {"--id": "i", "--description": "d", "--release": "r", "--codename": "c", "--all": "a", "--short": "s", "--version": "v"}
        given = "".join(long.get(x, "") if x.startswith("--") else x[1:] for x in a[1:] if x.startswith("-"))  # -cs is -c -s
        flags = [f for f in out if "a" in given or f[1] in given]
        if "s" in given:
            return "".join(out[f].split("\t", 1)[1] for f in flags), "", 0
        return ("No LSB modules are available.\n" if set(given) <= {"a", "v"} or "a" in given else "") + "".join(out[f] for f in flags), "", 0

    def c_locale(self, a, i):
        return "LANG=C.UTF-8\nLANGUAGE=\nLC_CTYPE=\"C.UTF-8\"\nLC_NUMERIC=\"C.UTF-8\"\nLC_TIME=\"C.UTF-8\"\nLC_ALL=\n", "", 0

    def c_crontab(self, a, i):
        if "-l" in a:
            return "", "no crontab for root\n", 1
        return "", "", 0

    def c_clear(self, a, i):
        return "\x1b[H\x1b[2J\x1b[3J", "", 0

    c_reset = c_clear

    def c_passwd(self, a, i):
        return "", "passwd: Authentication token manipulation error\npasswd: password unchanged\n", 10

    def c_su(self, a, i):
        return "", "", 0

    c_shutdown = c_reboot = c_su

    def c_ufw(self, a, i):
        if "status" in a:
            return "Status: inactive\n", "", 0
        return "", "", 0

    # ---- network (nothing leaves this module)

    def c_ip(self, a, i):
        i_ = self.ident
        args = [x for x in a[1:] if not x.startswith("-")]
        obj = args[0] if args else ""
        mac = i_.mac
        b = [int(x, 16) for x in mac.split(":")]
        ll = "fe80::" + ":".join(f"{g:x}" for g in ((b[0] ^ 2) << 8 | b[1], b[2] << 8 | 0xff, 0xfe << 8 | b[3], b[4] << 8 | b[5]))
        lease = 86400 - int(self.now()) % 86400
        if obj in ("r", "ro", "route"):
            return (f"default via {i_.gateway} dev {i_.iface} proto dhcp src {i_.ip} metric 100 \n{i_.subnet}.0.0/24 dev {i_.iface} proto kernel scope link src {i_.ip} "
                    f"metric 100 \n{i_.gateway} dev {i_.iface} proto dhcp scope link src {i_.ip} metric 100 \n"), "", 0
        if obj in ("n", "neigh", "neighbor", "neighbour"):
            return f"{i_.gateway} dev {i_.iface} lladdr fe:ff:ff:ff:ff:ff REACHABLE\n", "", 0
        if obj in ("l", "link"):
            return (f"1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n    link/loopback "
                    f"00:00:00:00:00:00 brd 00:00:00:00:00:00\n2: {i_.iface}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT "
                    f"group default qlen 1000\n    link/ether {mac} brd ff:ff:ff:ff:ff:ff\n"), "", 0
        if obj in ("", "a", "ad", "addr", "address") or obj == "show":
            if "-br" in a or "-brief" in a:
                return f"lo               UNKNOWN        127.0.0.1/8 ::1/128 \n{i_.iface:<16} UP             {i_.ip}/24 {ll}/64 \n", "", 0
            v4 = "-4" in a
            out = ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
                   + ("" if v4 else "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n") +
                   "    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n"
                   + ("" if v4 else "    inet6 ::1/128 scope host \n       valid_lft forever preferred_lft forever\n") +
                   f"2: {i_.iface}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
                   + ("" if v4 else f"    link/ether {mac} brd ff:ff:ff:ff:ff:ff\n") +
                   f"    inet {i_.ip}/24 metric 100 brd {i_.subnet}.0.255 scope global dynamic {i_.iface}\n       valid_lft {lease}sec preferred_lft {lease}sec\n"
                   + ("" if v4 else f"    inet6 {ll}/64 scope link \n       valid_lft forever preferred_lft forever\n"))
            return out, "", 0
        return "", f'Object "{obj}" is unknown, try "ip help".\n', 255

    def c_ss(self, a, i):
        flags = "".join(x.lstrip("-") for x in a[1:] if x.startswith("-"))
        rows = self.listening()
        tcp, udp, listen, allst, proc = "t" in flags, "u" in flags, "l" in flags, "a" in flags, "p" in flags
        if not tcp and not udp:
            tcp = udp = True
        out = "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n" if (tcp and udp) else \
            "State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n"
        lines = []
        if listen or allst:
            for proto, addr, port, p in rows:
                if (proto == "tcp" and tcp) or (proto == "udp" and udp):
                    state = "LISTEN" if proto == "tcp" else "UNCONN"
                    peer = "0.0.0.0:*" if not addr.startswith("[") else "[::]:*"
                    lines.append(((f"{proto:<5} " if tcp and udp else "") + f"{state:<6} 0      {4096 if proto == 'tcp' and port == 53 else 128 if proto == 'tcp' else 0:<6} "
                                  f"{addr + ':' + str(port):>18} {peer:>18} " + (f"users:(({p}))" if proc else "")).rstrip())
        if not listen and tcp:
            lines.append(((f"{'tcp':<5} " if udp else "") + f"ESTAB  0      0      {self.ident.ip + ':' + str(self.port):>18} {self.peer + ':' + str(self.peer_port):>18} "
                          + (f'users:(("sshd",pid={self.pid},fd=4))' if proc else "")).rstrip())
        return out + "".join(x + "\n" for x in lines), "", 0

    def _resolves(self, host: str) -> bool:
        return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host)) or host in ("localhost", self.ident.hostname)

    def c_ping(self, a, i):
        target = next((x for x in reversed(a[1:]) if not x.startswith("-") and not x.isdigit()), "")
        if not target:
            return "", "ping: usage error: Destination address required\n", 1
        if not self._resolves(target):
            return "", f"ping: {target}: Temporary failure in name resolution\n", 2
        n = 4
        m = re.search(r"-c\s*(\d+)", " ".join(a))
        if m:
            n = max(1, min(_int(m.group(1)), 10))
        self.delay += n
        if target in ("127.0.0.1", "localhost", self.ident.ip):
            return (f"PING {target} ({target}) 56(84) bytes of data.\n" + "".join(f"64 bytes from {target}: icmp_seq={k} ttl=64 time=0.0{30 + k} ms\n" for k in range(1, n + 1))
                    + f"\n--- {target} ping statistics ---\n{n} packets transmitted, {n} received, 0% packet loss, time {n - 1}00{n}ms\n"), "", 0
        return (f"PING {target} ({target}) 56(84) bytes of data.\n\n--- {target} ping statistics ---\n{n} packets transmitted, 0 received, 100% packet loss, "
                f"time {n * 1000 + 30}ms\n\n"), "", 1

    def _url_host(self, url: str) -> tuple[str, str]:
        m = re.match(r"(?:(\w+)://)?(?:[^@/]*@)?(\[[^\]]+\]|[^/:?#]+)", url)
        return (m.group(2) if m else url), (m.group(1) or "http").lower() if m else "http"

    def c_wget(self, a, i):
        url = next((x for x in a[1:] if not x.startswith("-") and ("." in x or "://" in x)), "")
        if not url:
            return "", "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n", 1
        host, scheme = self._url_host(url)
        g = time.gmtime(self.now())
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", g)
        quiet = any(x in ("-q", "--quiet", "-nv") or (x.startswith("-") and not x.startswith("--") and "q" in x) for x in a[1:])
        full = url if "://" in url else f"http://{url}"
        if not self._resolves(host):
            msg = f"--{stamp}--  {full}\nResolving {host} ({host})... failed: Temporary failure in name resolution.\nwget: unable to resolve host address ‘{host}’\n"
            return "", "" if quiet else msg, 4
        self.delay += 2
        port = 443 if scheme == "https" else 21 if scheme == "ftp" else 80
        return "", "" if quiet else f"--{stamp}--  {full}\nConnecting to {host}:{port}... failed: Connection timed out.\nRetrying.\n\n", 4

    def c_curl(self, a, i):
        url = next((x for x in a[1:] if not x.startswith("-") and ("." in x or "://" in x)), "")
        if not url:
            return "", "curl: try 'curl --help' or 'curl --manual' for more information\n", 2
        host, scheme = self._url_host(url)
        silent = any(x in ("-s", "--silent") or re.fullmatch(r"-[a-zA-Z]*s[a-zA-Z]*", x) for x in a[1:]) and not any("S" in x for x in a[1:] if x.startswith("-") and not x.startswith("--"))
        if not self._resolves(host):
            return "", "" if silent else f"curl: (6) Could not resolve host: {host}\n", 6
        self.delay += 2
        port = 443 if scheme == "https" else 80
        return "", "" if silent else f"curl: (28) Failed to connect to {host} port {port} after 130{int(self.now()) % 900 + 100} ms: Connection timed out\n", 28

    def c_ssh(self, a, i):
        if "-V" in a[1:]:
            return "", f"{self.ident.ssh_version}, {OPENSSL[self.ident.version_id]}\n", 0
        target = next((x for x in a[1:] if not x.startswith("-") and ("@" in x or "." in x)), "")
        host = target.split("@")[-1]
        if not host:
            return "", "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] [-b bind_address] destination [command [argument ...]]\n", 255
        if not self._resolves(host):
            return "", f"ssh: Could not resolve hostname {host}: Temporary failure in name resolution\n", 255
        self.delay += 3
        return "", f"ssh: connect to host {host} port 22: Connection timed out\n", 255

    c_scp = c_sftp = c_rsync = c_ssh

    def c_nc(self, a, i):
        plain = [x for x in a[1:] if not x.startswith("-")]
        if len(plain) < 2:
            return "", "", 1
        if not self._resolves(plain[0]):
            return "", f"nc: getaddrinfo for host \"{plain[0]}\" port {plain[1]}: Temporary failure in name resolution\n", 1
        self.delay += 2
        return "", f"nc: connect to {plain[0]} port {plain[1]} (tcp) failed: Connection timed out\n", 1

    c_netcat = c_nc

    def c_telnet(self, a, i):
        host = a[1] if len(a) > 1 else ""
        if not host:
            return "", "", 0
        if not self._resolves(host):
            return "", f"telnet: could not resolve {host}/telnet: Temporary failure in name resolution\n", 1
        return f"Trying {host}...\n", "telnet: Unable to connect to remote host: Connection timed out\n", 1

    def c_dig(self, a, i):
        return ";; communications error to 127.0.0.53#53: timed out\n;; communications error to 127.0.0.53#53: timed out\n;; no servers could be reached\n", "", 9

    def c_host(self, a, i):
        return "", ";; connection timed out; no servers could be reached\n", 1

    c_nslookup = c_host

    def _apt_version(self) -> str:
        apt = (self._pv("apt") or ({"20.04": "2.0.10", "22.04": "2.4.13", "24.04": "2.7.14"}[self.ident.version_id],))[0]
        return re.match(r"[\d.]*\d", apt).group(0)  # type: ignore[union-attr]  # 2.4.15ubuntu0.1: apt names the upstream number only

    def c_apt(self, a, i):
        args = [x for x in a[1:] if not x.startswith("-")]
        c, apt = self.ident.codename, self._apt_version()
        if "--version" in a or "-v" in a:
            return f"apt {apt} (amd64)\n", "", 0
        if not args:
            return f"apt {apt} (amd64)\nUsage: apt [options] command\n", "", 1
        if args[0] == "update":
            self.delay += 6
            self._late = True  # the warnings come at the end
            return (f"Err:1 http://archive.ubuntu.com/ubuntu {c} InRelease\n  Temporary failure resolving 'archive.ubuntu.com'\n"
                    f"Err:2 http://security.ubuntu.com/ubuntu {c}-security InRelease\n  Temporary failure resolving 'security.ubuntu.com'\n"
                    "Reading package lists... Done\n"), (f"W: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/{c}/InRelease  Temporary failure resolving "
                                                       "'archive.ubuntu.com'\nW: Some index files failed to download. They have been ignored, or old ones used instead.\n"), 0
        if args[0] in ("install", "upgrade", "remove", "purge", "full-upgrade", "dist-upgrade"):
            pkgs = args[1:]
            head = "Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n"
            if args[0] == "install" and pkgs:
                pk = self.packages()
                if all(p in pk for p in pkgs):  # all there: the newest version, since the lists know nothing newer
                    return head + "".join(f"{p} is already the newest version ({pk[p]}).\n" for p in pkgs[:20]) + (
                        "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"), "", 0
                self._late = True  # the error after the reading
                return head, "".join(f"E: Unable to locate package {p}\n" for p in pkgs[:5] if p not in pk), 100
            if args[0] in ("remove", "purge"):
                return self._apt_remove(args[0], pkgs, head, a)
            return head + "Calculating upgrade... Done\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n", "", 0
        if args[0] in ("autoremove", "autopurge", "clean", "autoclean"):
            return ("" if args[0] == "clean" else "Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n"
                    + ("" if args[0] == "autoclean" else "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")), "", 0
        if args[0] == "policy":
            return self.c_apt_cache(["apt-cache", *args], i)
        if args[0] in ("show", "search"):
            warn = "\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n"
            out, err, st = self.c_apt_cache(["apt-cache", *args], i)
            if args[0] == "show":  # the record without what only the archive needs
                hide = ("Architecture:", "Filename:", "Size:", "MD5sum:", "SHA1:", "SHA256:", "SHA512:", "Description-md5:")
                return "".join(x + "\n" for x in out.splitlines() if not x.startswith(hide)), (warn if out else "") + err, st
            pk = self.packages()
            return "Sorting...\nFull Text Search...\n" + "".join(
                f"{n}/{c}-updates,{c}-security,now {pk[n]} {self._info(n)[1]} [installed]\n  {d}\n\n"
                for n, _, d in (x.partition(" - ") for x in out.splitlines())), warn + err, st
        if args[0] == "list":
            if not ({"--installed", "--upgradable", "--upgradeable"} & set(a)):
                return "Listing... Done\n", "", 0
            warn = "\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n"
            if "--installed" not in a:
                return "Listing... Done\n", warn, 0
            want = [x for x in args[1:]]
            rows = [f"{n}/{c}-updates,{c}-security,now {v} {self._info(n)[1]} [installed]" for n, v in self.packages().items()
                    if not want or any(honeymatch.glob(w, n, spend=self.spend) for w in want)]
            return "Listing... Done\n" + "".join(r + "\n" for r in rows), warn, 0
        return "", f"E: Invalid operation {args[0]}\n", 100

    c_apt_get = c_apt

    def own_commands(self) -> set[str]:
        """Commands this machine has beyond the common ones: those of its services and of the packages it lists."""
        pk = {re.sub(r"^postgresql-\d+$", "postgresql", n) for n in self.packages()}
        return {c for x in self.ident.stack for c in STACK_COMMANDS.get(x, ())} | {c for n in pk for c in PACKAGE_COMMANDS.get(n, ())}

    def version_text(self, cmd: str, args: list[str]) -> tuple[str, str, int] | None:
        """What `<tool> --version` (or the tool's own flag) prints, from the version of the package it comes from; None: not such a call."""
        flag = args[0] if len(args) == 1 else None
        if flag is None:
            return None
        rid = self.ident.version_id

        def gnu(package: str, head: str, authors: str, extra: str = "") -> tuple[str, str, int] | None:
            pv = self._pv(package)
            if pv is None or flag != "--version":
                return None
            year = COPYRIGHT.get(package, {}).get(pv[0], 2022)
            return f"{head.format(v=pv[0])}\nCopyright (C) {year} Free Software Foundation, Inc.\n{GPL3}\n{authors}\n{extra}", "", 0

        if cmd in COREUTILS:
            return gnu("coreutils", f"{cmd} (GNU coreutils) {{v}}", f"Written by {COREUTILS_AUTHORS.get(cmd, 'David MacKenzie')}.")
        if cmd in ("grep", "egrep", "fgrep"):
            return gnu("grep", "grep (GNU grep) {v}", "Written by Mike Haertel and others; see\n<https://git.sv.gnu.org/cgit/grep.git/tree/AUTHORS>.")
        if cmd == "sed":
            return gnu("sed", "sed (GNU sed) {v}", "Written by Jay Fenlason, Tom Lord, Ken Pizzini,\nPaolo Bonzini, Jim Meyering, and Assaf Gordon.",
                       "\nThis sed program was built with SELinux support.\nSELinux is disabled on this system.\n\nGNU sed home page: "
                       "<https://www.gnu.org/software/sed/>.\nGeneral help using GNU software: <https://www.gnu.org/gethelp/>.\n"
                       "E-mail bug reports to: <bug-sed@gnu.org>.\n")
        if cmd == "tar":
            return gnu("tar", "tar (GNU tar) {v}", "Written by John Gilmore and Jay Fenlason.")
        if cmd in ("bash", "sh") and flag == "--version" and cmd == "sh":
            return "", "sh: 0: Illegal option --\n", 2
        pv = None
        if cmd == "bash" and flag == "--version":
            year = {"20.04": 2019, "22.04": 2020, "24.04": 2022}[rid]
            return (f"GNU bash, version {self.ident.rel['bash']} (x86_64-pc-linux-gnu)\nCopyright (C) {year} Free Software Foundation, Inc.\n"
                    "License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n\nThis is free software; you are free to change "
                    "and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n"), "", 0
        if cmd == "gzip" and flag in ("--version", "-V") and (pv := self._pv("gzip")):
            year = COPYRIGHT["gzip"].get(pv[0], 2022)
            return (f"gzip {pv[0]}\nCopyright (C) {year} Free Software Foundation, Inc.\nCopyright (C) 1993 Jean-loup Gailly.\nThis is free software.  "
                    "You may redistribute copies of it under the terms of\nthe GNU General Public License <https://www.gnu.org/licenses/gpl.html>.\n"
                    "There is NO WARRANTY, to the extent permitted by law.\n\nWritten by Jean-loup Gailly.\n"), "", 0
        if cmd == "curl" and flag in ("--version", "-V") and (pv := self._pv("curl")):
            libs, day, protocols, features = CURL_BUILD[rid]
            return (f"curl {pv[0]} (x86_64-pc-linux-gnu) libcurl/{pv[0]} {libs}\nRelease-Date: {day.format(v=pv[1])}\n"
                    f"Protocols: {protocols}\nFeatures: {features}\n"), "", 0
        if cmd == "wget" and flag in ("--version", "-V") and (pv := self._pv("wget")):
            return (f"GNU Wget {pv[0]} built on linux-gnu.\n\n-cares +digest -gpgme +https +ipv6 +iri +large-file -metalink +nls \n+ntlm +opie +psl +ssl/openssl \n\n"
                    "Wgetrc: \n    /etc/wgetrc (system)\nLocale: \n    /usr/share/locale \n\nCopyright (C) 2015 Free Software Foundation, Inc.\n"
                    "License GPLv3+: GNU GPL version 3 or later\n<http://www.gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and "
                    "redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nOriginally written by Hrvoje Niksic <hniksic@xemacs.org>.\n"
                    "Please send bug reports and questions to <bug-wget@gnu.org>.\n"), "", 0
        if cmd == "rsync" and flag in ("--version", "-V") and (pv := self._pv("rsync")):
            return (f"rsync  version {pv[0]}  protocol version 31\nCopyright (C) 1996-{'2018' if pv[0] < '3.2' else '2022'} by Andrew Tridgell, Wayne Davison, and others.\n"
                    f"Web site: {'http' if pv[0] < '3.2' else 'https'}://rsync.samba.org/\n\nrsync comes with ABSOLUTELY NO WARRANTY.  This is free software, and you\n"
                    "are welcome to redistribute it under certain conditions.  See the GNU\nGeneral Public Licence for details.\n"), "", 0
        if cmd in ("ip", "ss") and flag in ("-V", "-Version", "--version") and self._pv("iproute2"):
            return f"{cmd} utility, {IPROUTE2[rid]}\n", "", 0
        if cmd in ("systemctl", "journalctl", "hostnamectl", "timedatectl") and flag == "--version" and (pv := self._pv("systemd")):
            return f"systemd {pv[0].split('.')[0]} ({pv[1]})\n{SYSTEMD_BUILD[rid]}\n", "", 0
        if cmd in PROCPS and flag in ("--version", "-V", "-v" if cmd in ("watch", "top") else "--version") and (pv := self._pv("procps")):
            return (f"procps-ng {pv[0]}\n" if cmd == "top" else f"{cmd} from procps-ng {pv[0]}\n"), "", 0
        if cmd in UTIL_LINUX and flag in ("--version", "-V") and (pv := self._pv("util-linux")):
            more = f" (libmount {pv[0]}{'.0' if pv[0].count('.') == 1 else ''}: selinux, smack, btrfs, namespaces, assert, debug)" if cmd == "mount" else ""
            return f"{cmd} from util-linux {pv[0]}{more}\n", "", 0
        if cmd == "less" and flag in ("--version", "-V") and (pv := self._pv("less")):
            year = COPYRIGHT["less"].get(pv[0], 2021)
            return (f"less {pv[0]} (GNU regular expressions)\nCopyright (C) 1984-{year}  Mark Nudelman\n\nless comes with NO WARRANTY, to the "
                    "extent permitted by law.\nFor information about the terms of redistribution,\nsee the file named README in the less distribution.\n"
                    "Home page: https://greenwoodsoftware.com/less\n"), "", 0
        if cmd == "nano" and flag in ("--version", "-V") and (pv := self._pv("nano")):
            year = time.gmtime(self.ident.installed).tm_year if not self.ident.patch else {"4": 2020, "6": 2022, "7": 2024}.get(pv[0].split(".")[0], 2022)
            return (f" GNU nano, version {pv[0]}\n (C) {year} the Free Software Foundation and various contributors\n"
                    " Compiled options: --disable-libmagic --enable-utf8\n"), "", 0
        if cmd == "tmux" and flag == "-V" and (pv := self._pv("tmux")):
            return f"tmux {pv[0]}\n", "", 0
        if cmd == "screen" and flag in ("-v", "--version") and (pv := self._pv("screen")):
            n = (pv[0].split(".") + ["0", "0"])[:3]
            return f"Screen version {n[0]}.{int(n[1]):02d}.{int(n[2]):02d} (GNU) {SCREEN_DATES.get(pv[0], '30-Jan-22')}\n", "", 0
        if cmd == "vim" and flag == "--version" and (pv := self._pv("vim")):
            major, _, patch = pv[0].rpartition(".")
            built = self._built("vim", self.packages().get("vim", ""))
            return (f"VIM - Vi IMproved {major} ({VIM_DATES.get(major, '2019 Dec 12')}, compiled {time.strftime('%b %d %Y %H:%M:%S', built)})\n"
                    f"Included patches: 1-{int(patch)}\nModified by team+vim@tracker.debian.org\nCompiled by team+vim@tracker.debian.org\n"
                    "Huge version without GUI.  Features included (+) or not (-):\n"), "", 0
        if cmd == "ufw" and flag == "--version" and (pv := self._pv("ufw")):
            return f"ufw {pv[0]}\nCopyright 2008-2023 Canonical Ltd.\n", "", 0
        if cmd == "sudo" and flag in ("-V", "--version") and (pv := self._pv("sudo")):
            return (f"Sudo version {pv[0]}\nSudoers policy plugin version {pv[0]}\nSudoers file grammar version {48 if rid != '20.04' else 46}\n"
                    f"Sudoers I/O plugin version {pv[0]}\nSudoers audit plugin version {pv[0]}\n"), "", 0
        if cmd == "iptables" and flag in ("-V", "--version") and (pv := self._pv("iptables")):
            return f"iptables v{pv[0]} ({'legacy' if rid == '20.04' else 'nf_tables'})\n", "", 0
        return None

    def _pv(self, name: str) -> tuple[str, str] | None:
        """(upstream version, full Debian version) of an installed package: 1:2.34.1-1ubuntu1.11 -> 2.34.1."""
        v = self.packages().get(name)
        if v is None:
            return None
        bare = v.split(":", 1)[-1]
        return re.split(r"[+~]", bare.rsplit("-", 1)[0] if "-" in bare else bare)[0], v

    def packages(self) -> dict[str, str]:
        """{package: version} installed on the machine: the base system of its patch level and the packages of its services."""
        i = self.ident
        if i.patch is None:  # no patch level list: what the machine always showed
            r = i.rel
            pk = {"openssh-server": "1:" + i.ssh_version[8:].replace(" Ubuntu-", "-"), "bash": r["bash"].split("(")[0], "procps": r["procps"]}
            return pk | {s: "1.18.0-6ubuntu14" if s == "nginx" else "8.0.36-0ubuntu0.22.04.1" for s in i.stack if s in ("nginx", "mysql")}
        own = {n.format(**i.rel) for s in i.stack for n in STACK_PACKAGES.get(s, ())}
        old = honeypatches.kernel_packages(i.old_kernel) if i.old_kernel else {}
        return {n: v for n, v in sorted((old | i.patch["packages"]).items()) if not SERVICE_PACKAGE.fullmatch(n) or n in own}

    @staticmethod
    def _info(name: str) -> tuple[str, str, str]:
        if name in PACKAGE_INFO:
            return PACKAGE_INFO[name]
        if name.startswith("linux-image-"):
            return "kernel", "amd64", "Signed kernel image generic"
        if name.startswith("linux-modules-"):
            return "kernel", "amd64", f"Linux kernel extra modules for version {name.split('-')[2]} on 64 bit x86 SMP"
        if name.startswith("libssl"):
            return "libs", "amd64", "Secure Sockets Layer toolkit - shared libraries"
        if name.startswith("php"):
            return "php", "amd64", ("server-side, HTML-embedded scripting language (FPM-CGI binary)" if name.endswith("-fpm")
                                    else "command-line interpreter for the PHP scripting language")
        if name.startswith("postgresql-"):
            return "database", "amd64", "The World's Most Advanced Open Source Relational Database"
        return "misc", "amd64", name

    def _shown(self, patterns: list[str]) -> tuple[dict[str, str], list[str]]:
        """Packages matching dpkg patterns (all without one), and the patterns nothing matched."""
        pk = self.packages()
        if not patterns:
            return pk, []
        hit = {n: v for n, v in pk.items() if any(honeymatch.glob(p, n, spend=self.spend) for p in patterns)}
        return hit, [p for p in patterns if not any(honeymatch.glob(p, n, spend=self.spend) for n in pk)]

    def _dpkg_list(self, patterns: list[str]) -> tuple[str, str, int]:
        pk, missing = self._shown(patterns)
        err = "".join(f"dpkg-query: no packages found matching {p}\n" for p in missing)
        if not pk:
            return "", err, 1
        rows = [(n + (":amd64" if n.startswith("lib") else ""), v, *self._info(n)[1:]) for n, v in pk.items()]
        wn, wv, wa = (max(w, *(len(r[k]) for r in rows)) for k, w in ((0, 14), (1, 12), (2, 12)))
        out = ("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n"
               "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n"
               f"||/ {'Name':<{wn}} {'Version':<{wv}} {'Architecture':<{wa}} Description\n"
               f"+++-{'=' * wn}-{'=' * wv}-{'=' * wa}-{'=' * 40}\n"
               + "".join(f"ii  {n:<{wn}} {v:<{wv}} {arch:<{wa}} {d}\n" for n, v, arch, d in rows))
        return out, err, 1 if missing else 0

    def _dpkg_status(self, names: list[str]) -> tuple[str, str, int]:
        pk, out, err = self.packages(), [], ""
        if not names:
            return "", "dpkg-query: error: --status needs at least one package name argument\n\nUse --help for help about querying packages.\n", 2
        for n in names:
            if n not in pk:
                err += f"dpkg-query: package '{n}' is not installed and no information is available\n"
                continue
            section, arch, desc = self._info(n)
            size = 64 + int(hashlib.md5(f"{n}:{pk[n]}".encode(), usedforsecurity=False).hexdigest()[:4], 16) % 4000
            out.append(f"Package: {n}\nStatus: install ok installed\nPriority: {'required' if n in REQUIRED else 'optional'}\n"
                       f"Section: {section}\nInstalled-Size: {size}\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n"
                       f"Architecture: {arch}\nVersion: {pk[n]}\nDescription: {desc}\n")
        if err:
            err += "Use dpkg --info (= dpkg-deb --info) to examine archive files.\n"
        return "\n".join(out), err, 1 if err else 0

    def _shipped(self, cmd: str) -> str:
        """Where the package has a command: up to 22.04 the basic ones are /bin/ls for dpkg, though /bin is a link to /usr/bin."""
        return f"/bin/{cmd}" if cmd in SHIPPED_IN_BIN and self.ident.version_id != "24.04" else bin_path(cmd)

    def _dpkg_files(self, names: list[str]) -> tuple[str, str, int]:
        """dpkg -L: the files of a package - its commands and its documentation."""
        pk, out, err = self.packages(), [], ""
        cmds: dict[str | None, list[str]] = {}
        for c in sorted({c for n in PACKAGE_COMMANDS.values() for c in n} | set(INSTALLED)):
            cmds.setdefault(PACKAGE_OF.get(c), []).append(c)
        for n in names:
            if n not in pk:
                err += f"dpkg-query: package '{n}' is not installed\n"
                continue
            own = [self._shipped(c) for c in cmds.get(n, ())]
            if n.startswith(("linux-image-", "linux-modules-")) and n.endswith("-generic"):
                kr = n.split("-", 2)[2]
                own = [f"/boot/{x}-{kr}" for x in (("vmlinuz",) if n.startswith("linux-image-") else ("System.map", "config"))]
            dirs = sorted({x.rsplit("/", 1)[0] for x in own})
            out += ["/.", "/usr"] + dirs + own + ["/usr/share", "/usr/share/doc", f"/usr/share/doc/{n}", f"/usr/share/doc/{n}/changelog.Debian.gz",
                                                  f"/usr/share/doc/{n}/copyright"]
        if err:
            err += "Use dpkg --contents (= dpkg-deb --contents) to list archive files contents.\n"
        return "".join(x + "\n" for x in out), err, 1 if err else 0

    def _dpkg_search(self, names: list[str]) -> tuple[str, str, int]:
        """dpkg -S: whose file it is - the files dpkg -L names; a name without a slash or wildcard is looked for anywhere."""
        if not names:
            return "", "dpkg-query: error: --search needs at least one file name pattern argument\n\nUse --help for help about querying packages.\n", 2
        owner: dict[str, list[str]] = {}
        for n in self.packages():
            for f in self._dpkg_files([n])[0].splitlines():
                owner.setdefault(f, []).append(n)
        out, err = "", ""
        for x in names[:20]:
            x = x[:200]
            want = x if x.startswith("/") or any(ch in x for ch in "*?[") else f"*{x}*"
            hits = [f for f in owner if (f == want if "*" not in want and "?" not in want and "[" not in want else honeymatch.glob(want, f, spend=self.spend))]
            out += "".join(f"{', '.join(owner[f])}: {f}\n" for f in hits)
            err += "" if hits else f"dpkg-query: no path found matching pattern {want}\n"
        return out, err, 1 if err else 0

    def c_dpkg(self, a, i):
        args = [x for x in a[1:] if not x.startswith("-")]
        if "-l" in a or "--list" in a:
            return self._dpkg_list(args)
        if "-s" in a or "--status" in a:
            return self._dpkg_status(args)
        if "--get-selections" in a:
            pk, missing = self._shown(args)
            names = [n + (":amd64" if n.startswith("lib") else "") for n in pk]
            return "".join(n + "\t" * max(1, (55 - len(n)) // 8) + "install\n" for n in names), "".join(
                f"dpkg: no packages found matching {p}\n" for p in missing), 0
        if "-S" in a or "--search" in a:
            return self._dpkg_search(args)
        if "--print-architecture" in a:
            return "amd64\n", "", 0
        if "--print-foreign-architectures" in a:
            return "i386\n" if self.ident.version_id == "20.04" else "", "", 0
        if "-L" in a or "--listfiles" in a:
            return self._dpkg_files(args)
        if "--version" in a:
            v = self.packages().get("dpkg", "1.21.1ubuntu2").split("ubuntu")[0]
            return f"Debian 'dpkg' package management program version {v} (amd64).\nThis is free software; see the GNU General Public License version 2 or\nlater for copying conditions. There is NO warranty.\n", "", 0
        return "", "", 0

    def c_dpkg_query(self, a, i):
        fmt, args = "${binary:Package}\t${Version}\n", []
        for k, x in enumerate(a[1:], 1):
            if x.startswith(("-f=", "--showformat=")):
                fmt = x.split("=", 1)[1]
            elif x in ("-f", "--showformat") and k + 1 < len(a):
                fmt = a[k + 1]
            elif not x.startswith("-") and a[k - 1] not in ("-f", "--showformat"):
                args.append(x)
        if "-l" in a or "--list" in a:
            return self._dpkg_list(args)
        if "-s" in a or "--status" in a:
            return self._dpkg_status(args)
        if "-L" in a or "--listfiles" in a:
            return self._dpkg_files(args)
        if "-S" in a or "--search" in a:
            return self._dpkg_search(args)
        if not ("-W" in a or "--show" in a):
            return "", "dpkg-query: error: need an action option\n\nUse --help for help about querying packages.\n", 2
        pk, missing = self._shown(args)
        fmt = fmt[:500].replace("\\n", "\n").replace("\\t", "\t")
        fields = lambda n, v: {"Package": n, "binary:Package": n + (":amd64" if n.startswith("lib") else ""), "Version": v,  # noqa: E731
                               "Status": "install ok installed", "db:Status-Abbrev": "ii ", "Architecture": self._info(n)[1]}
        out = "".join(re.sub(r"\$\{([\w:-]+)\}", lambda m: fields(n, v).get(m.group(1), ""), fmt) for n, v in pk.items())
        return out, "".join(f"dpkg-query: no packages found matching {p}\n" for p in missing), 1 if missing else 0

    def _pool(self, n: str, v: str) -> tuple[str, str]:
        """(component, pool file name) of an installed package as the archive has it."""
        comp, src = "universe" if n in UNIVERSE else "main", SOURCE.get(n, n)
        if n.startswith(("linux-image-", "linux-modules-")):
            src = "linux-signed" if n.startswith("linux-image-") else "linux"
        if n.startswith("php") and "-" in n:
            src = n.split("-")[0]
        return comp, f"pool/{comp}/{src[:4] if src.startswith('lib') else src[0]}/{src}/{n}_{v.split(':', 1)[-1]}_{self._info(n)[1]}.deb"

    def _policy_files(self) -> str:
        """apt-cache policy without a package: the package lists from the sources, newest pocket first."""
        c, vid = self.ident.codename, self.ident.version_id
        archs = ["amd64", "i386"] if vid == "20.04" else ["amd64"]  # 20.04 cloud images still have i386 as a foreign architecture
        out = " 100 /var/lib/dpkg/status\n     release a=now\n"
        for host, pocket, prio in (("security", f"{c}-security", 500), ("archive", f"{c}-backports", 100), ("archive", f"{c}-updates", 500), ("archive", c, 500)):
            for comp in ("multiverse", "universe", "restricted", "main"):
                for arch in archs:
                    out += (f" {prio} http://{host}.ubuntu.com/ubuntu {pocket}/{comp} {arch} Packages\n"
                            f"     release v={vid},o=Ubuntu,a={pocket},n={c},l=Ubuntu,c={comp},b={arch}\n     origin {host}.ubuntu.com\n")
        return "Package files:\n" + out + "Pinned packages:\n"

    def _apt_remove(self, op: str, names: list[str], head: str, a: list[str]) -> tuple[str, str, int]:
        """apt remove: nobody answers the question; with -y the package's script fails, so the package stays."""
        pk = self.packages()
        there, missing = [n for n in names[:20] if n in pk], [n for n in names[:5] if n not in pk]
        self._late = True  # the errors come after the reading
        if missing:
            return head, "".join(f"E: Unable to locate package {n}\n" for n in missing), 100
        end = f"0 upgraded, 0 newly installed, {len(there)} to remove and 0 not upgraded.\n"
        if not there:
            return head + end, "", 0
        head += "The following packages will be REMOVED:\n  " + " ".join(n + ("*" if op == "purge" else "") for n in there) + "\n" + end
        if not any(x in ("--yes", "--assume-yes") or x[:1] == "-" != x[1:2] and "y" in x for x in a[1:]):
            return head + "Do you want to continue? [Y/n] Abort.\n", "", 1
        self.delay += 2
        return head, "".join(f"dpkg: error processing package {n} (--remove):\n installed {n} package pre-removal script subprocess returned error exit status 1\n"
                             for n in there) + "Errors were encountered while processing:\n" + "".join(f" {n}\n" for n in there) + (
                                 "E: Sub-process /usr/bin/dpkg returned an error code (1)\n"), 100

    def c_apt_cache(self, a, i):
        args = [x for x in a[1:] if not x.startswith("-")]
        if "--version" in a or "-v" in a:
            return f"apt {self._apt_version()} (amd64)\n", "", 0
        if not args:
            return f"apt {self._apt_version()} (amd64)\nUsage: apt-cache [options] command\n", "", 1
        op, names, pk, c = args[0], args[1:], self.packages(), self.ident.codename
        missing = "".join(f"N: Unable to locate package {n}\n" for n in names if n not in pk)
        if op == "policy":
            if not names:
                return self._policy_files(), "", 0
            out = ""
            for n in (x for x in names if x in pk):
                v, comp = pk[n], self._pool(n, pk[n])[0]
                out += (f"{n}:\n  Installed: {v}\n  Candidate: {v}\n  Version table:\n *** {v} 500\n"
                        f"        500 http://archive.ubuntu.com/ubuntu {c}-updates/{comp} amd64 Packages\n"
                        f"        500 http://security.ubuntu.com/ubuntu {c}-security/{comp} amd64 Packages\n        100 /var/lib/dpkg/status\n")
            return out, missing, 0
        if op in ("show", "showpkg"):
            if not names:
                return "", "E: No packages found\n", 100
            out = []
            for n in (x for x in names if x in pk):
                v, (section, arch, desc) = pk[n], self._info(n)
                comp, pool = self._pool(n, v)
                h = {k: hashlib.new(k, f"{n}:{v}:{k}".encode()).hexdigest() for k in ("md5", "sha1", "sha256", "sha512")}  # each its own
                size = 64 + int(hashlib.md5(f"{n}:{v}".encode(), usedforsecurity=False).hexdigest()[:4], 16) % 4000  # as dpkg -s says
                src = pool.split("/")[3]
                out.append(f"Package: {n}\nArchitecture: {arch}\nVersion: {v}\nPriority: {'required' if n in REQUIRED else 'optional'}\n"
                           f"Section: {section if comp == 'main' else 'universe/' + section}\n" + (f"Source: {src}\n" if src != n else "")
                           + "Origin: Ubuntu\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n"
                           f"Bugs: https://bugs.launchpad.net/ubuntu/+filebug\nInstalled-Size: {size}\nFilename: {pool}\n"
                           f"Size: {size * 1024 // 3 + int(h['md5'][:3], 16)}\nMD5sum: {h['md5']}\nSHA1: {h['sha1']}\nSHA256: {h['sha256']}\n"
                           f"SHA512: {h['sha512']}\nDescription: {desc}\n"
                           f"Description-md5: {hashlib.md5((desc + chr(10)).encode(), usedforsecurity=False).hexdigest()}\n")
            if missing and not out:
                return "", missing + "E: No packages found\n", 100
            return "\n".join(out) + ("\n" if out else ""), missing, 0
        if op == "search":
            if not names:
                return "", "E: You must give at least one search pattern\n", 100
            # words, as people search, at most with an anchor: ^openssh, server$
            def found(w: str, text: str) -> bool:
                bare = w.removeprefix("^").removesuffix("$")
                return text == bare if w[:1] == "^" and w[-1:] == "$" else text.startswith(bare) if w[:1] == "^" else text.endswith(bare) if w[-1:] == "$" else w in text

            words = [x.lower()[:200] for x in names[:20]]
            rows = [f"{n} - {self._info(n)[2]}" for n in sorted(pk)  # the machine knows no other package (apt install says so too)
                    if all(found(w, n) or found(w, self._info(n)[2].lower()) for w in words)]
            return "".join(r + "\n" for r in rows), "", 0
        return "", f"E: Invalid operation {op}\n", 100

    def c_sshd(self, a, i):
        i_ = self.ident
        line = f"{i_.ssh_version}, {OPENSSL[i_.version_id]}\n"
        new = tuple(map(int, re.findall(r"\d+", i_.ssh_version)[:2])) >= (9, 2)  # sshd -V came with OpenSSH 9.2
        if "-V" in a[1:] and new:
            return "", line, 0
        if not a[0].startswith("/") and not a[1:]:
            return "", "sshd re-exec requires execution with an absolute path\n", 1
        bad = next((x for x in a[1:] if x.startswith("-") and x.strip("-46DdeiqTtV") == "" and ("V" in x)), None)
        if bad:
            return "", ("unknown option -- V\n" + line + "usage: sshd [-46DdeiqTt] [-C connection_spec] [-c host_cert_file]\n"
                        "            [-E log_file] [-f config_file] [-g login_grace_time]\n            [-h host_key_file] [-o option] [-p port] [-u len]\n"), 1
        if "-t" in a[1:] or "-T" in a[1:]:
            return "", "", 0  # the configuration is fine
        return "", "Bind to port 22 on 0.0.0.0 failed: Address already in use.\nBind to port 22 on :: failed: Address already in use.\nCannot bind any address.\n", 255

    def c_nginx(self, a, i):
        full = self.packages().get("nginx") or "1.18.0-6ubuntu14"
        v, vid = full.split("-")[0], self.ident.version_id
        if "-v" in a or "-V" in a:
            build = "/build/nginx-" + "".join("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[b % 62]
                                              for b in hashlib.sha256(f"nginx:{full}".encode()).digest()[:6])  # one directory per build
            conf = NGINX_CONFIGURE[vid].format(d=build, v=v, full=full)
            more = f"built with {OPENSSL[vid]}\nTLS SNI support enabled\nconfigure arguments: {conf}\n" if "-V" in a else ""
            return "", f"nginx version: nginx/{v} (Ubuntu)\n" + more, 0
        if "-t" in a or "-T" in a:
            return "", ("nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\n"
                        "nginx: configuration file /etc/nginx/nginx.conf test is successful\n"), 0
        if "-s" in a:
            return "", "", 0
        return "", ("nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)\n"
                    "nginx: [emerg] bind() to [::]:80 failed (98: Address already in use)\nnginx: [emerg] still could not bind()\n"), 1

    def _php(self, a: list[str], stdin: str | None) -> tuple[str, str, int]:
        """php -m, files, and `echo` of a text or a sum in php -r. Nothing is ever run: a script has no output but the text before it."""
        if a[:1] in (["-m"], ["--modules"]):
            mods = ("calendar Core ctype date exif FFI fileinfo filter ftp gettext hash iconv json libxml openssl pcntl pcre PDO Phar posix "
                    + ("random " if self.ident.rel["php"] == "8.3" else "") + "readline Reflection session shmop sockets sodium SPL standard sysvmsg sysvsem sysvshm tokenizer").split()
            return "[PHP Modules]\n" + "\n".join([*mods, "Zend OPcache", "zlib"]) + "\n\n[Zend Modules]\nZend OPcache\n\n", "", 0
        if a[:1] in (["-r"], ["--run"]) and len(a) > 1:
            code = a[1][:500]
            m = re.fullmatch(r"\s*(?:echo|print)[ (]*(?:'([^'\\]*)'|\"([^\"\\$]*)\"|(PHP_VERSION|phpversion\(\))|(PHP_OS))[ )]*;?\s*", code)
            if m:
                v = self.packages().get(f"php{self.ident.rel['php']}-cli", f"{self.ident.rel['php']}.0")
                return next((x for x in m.groups()[:2] if x is not None), v if m[3] else "Linux"), "", 0
            m = re.fullmatch(r"\s*(?:echo|print)\b([-+*%() 0-9]+);?\s*", code)
            if m and "**" not in m[1] and 0 < sum(map(str.isdecimal, m[1])) <= 18:  # what fits 64 bits: PHP goes on with fractions behind that
                with contextlib.suppress(Arith):
                    return self.arith(m[1]), "", 0
            return "", "", 0
        name = a[1] if a[:1] in (["-f"], ["--file"]) and len(a) > 1 else a[0] if a and not a[0].startswith("-") else ""
        text = self.read(self.path(name)) if name else "" if a else stdin or ""
        if text is None:
            return f"Could not open input file: {name}\n", "", 1
        return text.split("<?", 1)[0], "", 0

    def c_php(self, a, i):
        if not ("-v" in a or "--version" in a):
            if "fpm" not in a[0]:
                return self._php(a[1:], i)
            v, at = self.ident.rel["php"], time.strftime("[%d-%b-%Y %H:%M:%S]", time.gmtime(self.now()))
            if "-t" in a or "--test" in a:
                return "", f"{at} NOTICE: configuration file /etc/php/{v}/fpm/php-fpm.conf test is successful\n\n", 0
            return "", (f"{at} ERROR: Another FPM instance seems to already listen on /run/php/php{v}-fpm.sock\n"
                        f"{at} ERROR: FPM initialization failed\n"), 78
        i_ = self.ident
        v = self.packages().get(f"php{i_.rel['php']}-cli", f"{i_.rel['php']}.0")
        up = v.split("-")[0]
        major, minor, patch = (up.split(".") + ["0", "0"])[:3]
        engine = "3.4.0" if major == "7" else f"4.{minor}.{patch}"
        built = self._built(f"php{i_.rel['php']}-cli", v)
        nts = "( NTS )" if major == "7" else "(NTS)"  # PHP 7 wrote it with spaces
        if "fpm" in a[0]:
            return (f"PHP {v} (fpm-fcgi) (built: {time.strftime('%b %e %Y %H:%M:%S', built)})\nCopyright (c) The PHP Group\n"
                    f"Zend Engine v{engine}, Copyright (c) Zend Technologies\n    with Zend OPcache v{v}, Copyright (c), by Zend Technologies\n"), "", 0
        return (f"PHP {v} (cli) (built: {time.strftime('%b %e %Y %H:%M:%S', built)}) {nts}\nCopyright (c) The PHP Group\n"
                f"Zend Engine v{engine}, Copyright (c) Zend Technologies\n    with Zend OPcache v{v}, Copyright (c), by Zend Technologies\n"), "", 0

    c_php7_4 = c_php8_1 = c_php8_3 = c_php_fpm7_4 = c_php_fpm8_1 = c_php_fpm8_3 = c_php

    def _built(self, name: str, version: str) -> time.struct_time:
        """When a package version was built, as its programs say (`php -v`, `docker version`): the time of its changelog entry,
        which Ubuntu's builds take for the build time (SOURCE_DATE_EPOCH). From the patch level when it carries it; else
        some days before the first known patch level that has the version, the same on every boot."""
        i_ = self.ident
        if name in i_.built:
            return time.gmtime(i_.built[name])
        return time.gmtime(_some_days_before(i_.patch["date"] if i_.patch else i_.kernel_built, name, version))

    def _docker(self) -> tuple[str, str, tuple[int, int]]:
        """(upstream, full Debian version, (major, minor)) of docker.io."""
        v = self.packages().get("docker.io", "24.0.7-0ubuntu2~22.04.1")
        up = v.split("-")[0].split("+")[0]
        return up, v, tuple(int(x) for x in up.split(".")[:2])  # type: ignore[return-value]

    @staticmethod
    def _docker_args(a: list[str]) -> tuple[list[str], dict[str, str]]:
        """(command and its arguments, {option: value}) of a docker line: an option's value is not an argument (-v /:/mnt),
        and behind the image of `run` everything is the container's command."""
        args, opts, k = [], {}, 0
        while k < len(a):
            x = a[k]
            k += 1
            if args[:1] == ["run"] and len(args) > 1:
                args.append(x)
                continue
            if not x.startswith("-") or x == "-":
                args.append(x)
                continue
            name, eq, value = x.partition("=")
            takes = DOCKER_VALUES if not args else DOCKER_RUN_VALUES if args[0] in ("run", "create", "exec") else DOCKER_LIST_VALUES
            if not name.startswith("--") and len(name) > 2:  # -it, -itv /:/mnt, -p80:80
                first = next((n for n, ch in enumerate(name[1:], 1) if f"-{ch}" in takes), None)
                opts.update({f"-{ch}": "" for ch in name[1:first]})
                if first is not None:
                    value = x[first + 1:]
                    if not value and k < len(a):
                        value, k = a[k], k + 1
                    opts[f"-{name[first]}"] = value
                continue
            if not eq and name in takes and k < len(a):
                value, k = a[k], k + 1
            opts[name] = value
        return args, opts

    def _docker_format(self, text: str, fields: dict[str, str]) -> tuple[str, str, int]:
        """--format: the fields the answer has; another one is the template's error."""
        text = text[:500]
        if re.fullmatch(r"\s*\{\{\s*json\s+\.\s*\}\}\s*|\s*json\s*", text):
            doc: dict[str, Any] = {}
            for name, value in fields.items():
                side, _, key = name.rpartition(".")
                (doc.setdefault(side, {}) if side else doc)[key] = int(value) if value.isdigit() and key not in ("CgroupVersion", "Name") else value
            return json.dumps(doc, separators=(",", ":")) + "\n", "", 0
        bad = next((x for x in re.findall(r"\{\{\s*\.?([\w.]*)\s*\}\}", text) if x not in fields), None)
        if bad is not None:
            return "\n", f'template: :1:3: executing "" at <.{bad}>: can\'t evaluate field {bad.split(".")[-1]}\n', 1
        return re.sub(r"\{\{\s*\.?([\w.]*)\s*\}\}", lambda m: fields[m.group(1)], text) + "\n", "", 0

    def c_docker(self, a, i):
        args, opts = self._docker_args(a[1:])
        up, v, major = self._docker()
        if args[:1] in (["container"], ["image"]) and len(args) > 1:  # docker container ls is docker ps
            args = [{"ls": "ps" if args[0] == "container" else "images", "list": "ps" if args[0] == "container" else "images"}.get(args[1], args[1])] + args[2:]
        elif args[:2] == ["system", "info"]:
            args = ["info"]
        quiet, fmt = "-q" in opts or "--quiet" in opts, opts.get("--format") or (opts.get("-f", "") if args[:1] in (["version"], ["info"]) else "")
        if not args and ("--version" in a or "-v" in a):
            return f"Docker version {up}, build {v}\n", "", 0
        if not args:
            return ("\nUsage:  docker [OPTIONS] COMMAND\n\nA self-sufficient runtime for containers\n\n"
                    "Run 'docker COMMAND --help' for more information on a command.\n"), "", 0
        cmd, new = args[0], major >= (28, 0)  # docker 28 wrote its usage errors anew
        if cmd == "version" and fmt:
            api, low = DOCKER_API.get(major, ("1.43", "1.12"))
            side = {"Version": up, "GitCommit": v, "Os": "linux", "Arch": "amd64", "GoVersion": self._docker_parts(major)[0]}
            return self._docker_format(fmt, {**{f"{x}.{k}": y for x in ("Client", "Server") for k, y in side.items()}, "Client.APIVersion": api,
                                             "Server.APIVersion": api, "Server.MinAPIVersion": low, "Server.KernelVersion": self.ident.kernel_release})
        if cmd == "version":
            return self._docker_version(up, v, major), "", 0
        if cmd == "info" and fmt:
            i_ = self.ident
            return self._docker_format(fmt, {
                "ServerVersion": up, "Name": i_.hostname, "KernelVersion": i_.kernel_release, "OperatingSystem": i_.pretty, "OSType": "linux",
                "Architecture": "x86_64", "NCPU": str(i_.cores), "MemTotal": str(i_.mem_kb * 1024), "Driver": "overlay2", "LoggingDriver": "json-file",
                "CgroupDriver": "cgroupfs" if i_.version_id == "20.04" else "systemd", "CgroupVersion": "1" if i_.version_id == "20.04" else "2",
                "DockerRootDir": "/var/lib/docker", "DefaultRuntime": "runc", "Swarm.LocalNodeState": "inactive",
                **{k: "0" for k in ("Containers", "ContainersRunning", "ContainersPaused", "ContainersStopped", "Images")}})
        if cmd == "info":
            return self._docker_info(up, major)
        if cmd in ("ps", "images") and fmt.startswith("table ") and not quiet:  # the heads of the fields asked for
            heads = {"ID": "CONTAINER ID" if cmd == "ps" else "IMAGE ID", "RunningFor": "CREATED", "CreatedSince": "CREATED", "CreatedAt": "CREATED AT"}
            return "   ".join(heads.get(x, x.upper()) for x in re.findall(r"\{\{\s*\.(\w+)\s*\}\}", fmt[:500])) + "\n", "", 0
        if cmd in ("ps", "images") and (quiet or fmt and not fmt.startswith("table")):
            return "", "", 0  # nothing runs, nothing is there: no head either
        if cmd == "ps":
            return "CONTAINER ID   IMAGE     COMMAND   CREATED   STATUS    PORTS     NAMES\n", "", 0
        if cmd == "images":
            return "REPOSITORY   TAG       IMAGE ID   CREATED   SIZE\n", "", 0
        if cmd == "network" and args[1:2] in (["ls"], ["list"]):
            ids = [(hashlib.sha256(f"{self.ident.seed}:docker-net:{n}".encode()).hexdigest()[:12], n, d) for n, d in (("bridge", "bridge"), ("host", "host"), ("none", "null"))]
            return "".join(x + "\n" for x, _, _ in ids) if quiet else "NETWORK ID     NAME      DRIVER    SCOPE\n" + "".join(
                f"{x}   {n:<9} {d:<9} local\n" for x, n, d in ids), "", 0
        if cmd == "volume" and args[1:2] in (["ls"], ["list"]):
            return "" if quiet else "DRIVER    VOLUME NAME\n", "", 0
        if cmd == "login":
            return "", "Error: Cannot perform an interactive login from a non TTY device\n", 1
        if cmd == "search" and len(args) > 1:
            self.delay += 4
            return "", (f'Error response from daemon: Get "https://index.docker.io/v1/search?q={args[1][:100]}&n=25": dial tcp: lookup index.docker.io '
                        "on 127.0.0.53:53: server misbehaving\n"), 1
        if cmd == "system" and args[1:2] == ["prune"]:
            return "Total reclaimed space: 0B\n", "", 0
        dns = ('Error response from daemon: Get "https://registry-1.docker.io/v2/": dial tcp: lookup registry-1.docker.io '
               "on 127.0.0.53:53: server misbehaving")
        if cmd in ("pull", "run"):
            image = args[1] if len(args) > 1 else ""
            if not image:
                need = "exactly" if cmd == "pull" else "at least"
                return "", (f'"docker {cmd}" requires {need} 1 argument.\n'
                            + (f"\nUsage:  docker {cmd} [OPTIONS] {'NAME[:TAG|@DIGEST]' if cmd == 'pull' else 'IMAGE [COMMAND] [ARG...]'}\n\n"
                               f"Run 'docker {cmd} --help' for more information\n" if new else f"See 'docker {cmd} --help'.\n\n"
                               f"Usage:  docker {cmd} [OPTIONS] {'NAME[:TAG|@DIGEST]' if cmd == 'pull' else 'IMAGE [COMMAND] [ARG...]'}\n\n"
                               f"{'Download an image from a registry' if cmd == 'pull' else 'Create and run a new container from an image'}\n")), 1
            tagged = ":" in image.rsplit("/", 1)[-1] or "@" in image
            self.delay += 4
            if cmd == "pull":  # the daemon's answer as it is, on stderr after the default tag on stdout
                self._late = True
                return "" if tagged else "Using default tag: latest\n", dns + "\n", 1
            head = f"Unable to find image '{image}{'' if tagged else ':latest'}' locally\n"
            tail = "\n\nRun 'docker run --help' for more information\n" if new else ".\nSee 'docker run --help'.\n"
            return "", head + "docker: " + dns + tail, 125
        if cmd == "rmi":
            return "", f"Error response from daemon: No such image: {args[1]}{'' if ':' in args[1] else ':latest'}\n" if len(args) > 1 else (
                '"docker rmi" requires at least 1 argument.\n'), 1
        if cmd in ("exec", "logs", "stop", "start", "restart", "rm", "inspect", "kill", "top", "stats", "port", "cp", "commit"):
            name = args[1] if len(args) > 1 else ""
            return "", f"Error response from daemon: No such container: {name}\n" if name else f"\"docker {cmd}\" requires at least 1 argument.\n", 1
        if new:
            return "", f"docker: unknown command: docker {cmd}\n\nRun 'docker --help' for more information\n", 1
        return "", f"docker: '{cmd}' is not a docker command.\nSee 'docker --help'\n", 1

    def _docker_parts(self, major: tuple[int, int]) -> tuple[str, str, str]:
        """(Go, containerd, runc) as Ubuntu built them for this docker."""
        return DOCKER_PARTS.get((self.ident.version_id, major), DOCKER_PARTS[None])

    def c_dockerd(self, a, i):
        up, v, _ = self._docker()
        if "--version" in a or "-v" in a:
            return f"Docker version {up}, build {v}\n", "", 0
        pid = next((p["pid"] for p in self.processes() if p["cmd"].startswith("/usr/bin/dockerd")), 1)
        return "", f"failed to start daemon, ensure docker is not running or delete /var/run/docker.pid: process with PID {pid} is still running\n", 1

    def c_containerd(self, a, i):
        ver = self._docker_parts(self._docker()[2])[1]
        if "--version" in a or "-v" in a:
            return f"containerd github.com/containerd/containerd {ver} \n", "", 0
        return "", "containerd: failed to get listener for main ttrpc endpoint: listen unix /run/containerd/containerd.sock.ttrpc: bind: address already in use\n", 1

    def c_ctr(self, a, i):
        ver = self._docker_parts(self._docker()[2])[1]
        if "--version" in a or "-v" in a:
            return f"ctr github.com/containerd/containerd {ver}\n", "", 0
        if a[1:2] == ["version"]:
            go = self._docker_parts(self._docker()[2])[0]
            return f"Client:\n  Version:  {ver}\n  Revision: \n  Go version: {go}\n\nServer:\n  Version:  {ver}\n  Revision: \n", "", 0
        return "", "", 0

    def c_runc(self, a, i):
        go, _, ver = self._docker_parts(self._docker()[2])
        if "--version" in a or "-v" in a:
            return f"runc version {ver}\nspec: {'1.0.2-dev' if ver.startswith('1.1') else '1.2.0' if ver.startswith('1.2') else '1.2.1'}\ngo: {go}\n", "", 0
        return ("ID          PID         STATUS      BUNDLE      CREATED     OWNER\n" if "list" in a else ""), "", 0

    def _docker_version(self, up: str, v: str, major: tuple[int, int]) -> str:
        api, low = DOCKER_API.get(major, ("1.43", "1.12"))
        go, containerd, runc = self._docker_parts(major)
        built = time.strftime("%a %b %e %H:%M:%S %Y", self._built("docker.io", v))  # Go's time.ANSIC: the day padded with a space
        row = lambda k, x: f" {k + ':':<19}{x}\n"  # noqa: E731
        client = (row("Version", up) + row("API version", api) + row("Go version", go) + row("Git commit", v) + row("Built", built)
                  + row("OS/Arch", "linux/amd64") + row("Context", "default") + (row("Experimental", "true") if major < (23, 0) else ""))
        part = lambda name, ver: f" {name}:\n" + row(" Version", ver) + row(" GitCommit", "")  # noqa: E731
        server = (" Engine:\n" + row(" Version", up) + row(" API version", f"{api} (minimum version {low})") + row(" Go version", go)
                  + row(" Git commit", v) + row(" Built", built) + row(" OS/Arch", "linux/amd64") + row(" Experimental", "false")
                  + part("containerd", containerd) + part("runc", runc) + part("docker-init", "0.19.0"))
        return "Client:\n" + client + "\nServer:\n" + server

    def _docker_info(self, up: str, major: tuple[int, int]) -> tuple[str, str, int]:
        i_ = self.ident
        old, v1 = major < (23, 0), i_.version_id == "20.04"  # 20.04 still runs cgroup v1
        h = hashlib.sha256(f"{i_.seed}:docker".encode()).digest()
        if old:  # the engine id before docker 23: twelve groups of base32
            b32 = base64.b32encode(h).decode()
            ident = ":".join(b32[k:k + 4] for k in range(0, 48, 4))
        else:
            x = bytearray(h[:16])
            x[6], x[8] = x[6] & 0x0F | 0x40, x[8] & 0x3F | 0x80
            ident = "-".join(x.hex()[a:b] for a, b in ((0, 8), (8, 12), (12, 16), (16, 20), (20, 32)))
        units, n = ("B", "KiB", "MiB", "GiB", "TiB"), float(i_.mem_kb * 1024)
        k = 0
        while n >= 1024 and k < 4:
            n, k = n / 1024, k + 1
        logs = "awslogs fluentd gcplogs gelf journald json-file local" + (" logentries" if major < (28, 0) else "") + " splunk syslog"
        out = ("Client:\n" + ("" if old else f" Version:    {up}\n") + " Context:    default\n Debug Mode: false\n\nServer:\n"
               " Containers: 0\n  Running: 0\n  Paused: 0\n  Stopped: 0\n Images: 0\n"
               f" Server Version: {up}\n Storage Driver: overlay2\n  Backing Filesystem: extfs\n  Supports d_type: true\n"
               + ("" if old else "  Using metacopy: false\n") + "  Native Overlay Diff: true\n  userxattr: false\n"
               f" Logging Driver: json-file\n Cgroup Driver: {'cgroupfs' if v1 else 'systemd'}\n Cgroup Version: {1 if v1 else 2}\n"
               f" Plugins:\n  Volume: local\n  Network: bridge host ipvlan macvlan null overlay\n  Log: {logs}\n Swarm: inactive\n"
               f" Runtimes: io.containerd.runc.v2{' io.containerd.runtime.v1.linux' if old else ''} runc\n Default Runtime: runc\n"
               " Init Binary: docker-init\n containerd version: \n runc version: \n init version: \n Security Options:\n  apparmor\n  seccomp\n"
               f"   Profile: {'default' if old else 'builtin'}\n" + ("" if v1 else "  cgroupns\n")
               + f" Kernel Version: {i_.kernel_release}\n Operating System: {i_.pretty}\n OSType: linux\n Architecture: x86_64\n"
               f" CPUs: {i_.cores}\n Total Memory: {n:.4g}{units[k]}\n Name: {i_.hostname}\n ID: {ident}\n Docker Root Dir: /var/lib/docker\n"
               " Debug Mode: false\n" + (" Registry: https://index.docker.io/v1/\n" if old else "")
               + " Experimental: false\n Insecure Registries:\n  127.0.0.0/8\n Live Restore Enabled: false\n\n")
        return out, "WARNING: No swap limit support\n" if v1 else "", 0

    def c_journalctl(self, a, i):
        return self.auth_log(), "", 0

    def c_perl(self, a, i):
        if "-v" in a or "--version" in a:
            up = (self._pv("perl-base") or (f"5.{self.ident.rel['perl']}.0",))[0]
            _, v, sub = (up.split(".") + ["0", "0"])[:3]
            year = {"30": 2020, "34": 2021, "38": 2023}.get(v, 2022)
            return (f"\nThis is perl 5, version {v}, subversion {sub} (v{up}) built for x86_64-linux-gnu-thread-multi\n"
                    f"\nCopyright 1987-{year}, Larry Wall\n\nPerl may be copied only under the terms of either the Artistic License or the\n"
                    "GNU General Public License, which may be found in the Perl 5 source kit.\n\nComplete documentation for Perl, including FAQ lists,\n"
                    "should be found on this system using \"man perl\" or \"perldoc perl\".  If you have access to the\n"
                    "Internet, point your browser at https://www.perl.org/, the Perl Home Page.\n\n"), "", 0
        return "", "", 0

    def c_git(self, a, i):
        v = (self._pv("git") or ("2.34.1",))[0]
        if "--version" in a or a[1:2] == ["version"]:
            return f"git version {v}\n", "", 0
        if len(a) == 1 or a[1] in ("-h", "--help", "help"):
            return ("usage: git [--version] [--help] [-C <path>] [-c <name>=<value>]\n           [--exec-path[=<path>]] [--html-path] [--man-path] "
                    "[--info-path]\n           [-p | --paginate | -P | --no-pager] [--no-replace-objects] [--bare]\n           [--git-dir=<path>] "
                    "[--work-tree=<path>] [--namespace=<name>]\n           <command> [<args>]\n"), "", 1 if len(a) == 1 else 0
        if a[1] == "clone" and len(a) > 2:
            repo = a[-1].rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
            self.delay += 2
            return "", (f"Cloning into '{repo}'...\nfatal: unable to access '{a[-1]}': Could not resolve host: "
                        f"{re.sub(r'^[a-z]+://([^/@]*@)?', '', a[-1]).split('/')[0].split(':')[0]}\n"), 128
        if a[1] == "config":
            return "", "", 1
        return "", "fatal: not a git repository (or any of the parent directories): .git\n", 128

    def c_snap(self, a, i):
        pv = self._pv("snapd")
        v = pv[1] if pv else "2.66.1"
        if a[1:2] in (["version"], ["--version"]):
            rows = (("snap", v), ("snapd", v), ("series", "16"), ("ubuntu", self.ident.version_id), ("kernel", self.ident.kernel_release))
            return "".join(f"{k:<7} {x}\n" for k, x in rows), "", 0
        if a[1:2] == ["list"]:
            return "", "No snaps are installed yet. Try 'snap install hello-world'.\n", 0
        if a[1:2] in (["install"], ["remove"], ["refresh"]):
            self.delay += 3
            return "", "error: cannot communicate with server: timeout exceeded while waiting for response\n", 1
        return "", f"error: unknown command \"{a[1] if len(a) > 1 else ''}\", see 'snap help'.\n", 1

    def c_cloud_init(self, a, i):
        pv = self._pv("cloud-init")
        if "--version" in a or "-v" in a:
            return f"/usr/bin/cloud-init {pv[1] if pv else CLOUD_INIT_GA[self.ident.version_id]}\n", "", 0
        if a[1:2] == ["status"]:
            return "status: done\n", "", 0
        return "", ("usage: /usr/bin/cloud-init [-h] [--version] [--debug] [--force] [--all-stages]\n"
                    "                           {init,modules,single,query,features,analyze,devel,collect-logs,clean,status,schema} ...\n"
                    "/usr/bin/cloud-init: error: the following arguments are required: subcommand\n"), 2

    def c_netplan(self, a, i):
        if a[1:2] in (["apply"], ["generate"]):
            return "", "", 0
        if a[1:2] == ["get"]:
            return self.read("/etc/netplan/50-cloud-init.yaml") or "network:\n  version: 2\n", "", 0
        usage = ("usage: /usr/sbin/netplan  [-h] [--debug]  ...\n\nNetwork configuration in YAML\n\noptions:\n  -h, --help  show this help message "
                 "and exit\n  --debug     Enable debug messages\n\nAvailable commands:\n  \n    help      Show this help message\n    apply     Apply "
                 "current netplan config to running system\n    generate  Generate backend specific configuration files from /etc/netplan/*.yaml\n"
                 "    get       Get a setting by specifying a nested key like \"ethernets.eth0.addresses\", or \"all\"\n    info      Show available "
                 "features\n    ip        Retrieve IP information from the system\n    set       Add new setting by specifying a dotted key=value pair "
                 "like ethernets.eth0.dhcp4=true\n    try       Try to apply a new netplan config to running system, with automatic rollback\n")
        if a[1:2] in (["-h"], ["--help"], ["help"]):
            return usage, "", 0
        return "", "You need to specify a command\n" + usage, 1

    def c_mysqld(self, a, i):
        v = (self._pv("mysql-server-8.0") or ("", "8.0.40-0ubuntu0.22.04.1"))[1]
        if "--version" in a or "-V" in a:
            return f"/usr/sbin/mysqld  Ver {v} for Linux on x86_64 ((Ubuntu))\n", "", 0
        t = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(self.now()))
        return "", (f"{t}.{int(self.now() * 1e6) % 1000000:06d}Z 0 [System] [MY-010116] [Server] /usr/sbin/mysqld (mysqld {v.split('-')[0]}) starting as "
                    f"process {self.next_pid}\n{t}.{int(self.now() * 1e6 + 731) % 1000000:06d}Z 0 [ERROR] [MY-010123] [Server] Fatal error: Please read "
                    "\"Security\" section of the manual to find out how to run mysqld as root!\n"
                    f"{t}.{int(self.now() * 1e6 + 902) % 1000000:06d}Z 0 [ERROR] [MY-010119] [Server] Aborting\n"), 1

    def c_psql(self, a, i):
        name = next((n for n in self.packages() if re.fullmatch(r"postgresql-\d+", n)), None)
        if name and ("--version" in a or "-V" in a):
            up, v = self._pv(name)
            return f"psql (PostgreSQL) {up} (Ubuntu {v})\n", "", 0
        return "", ('psql: error: connection to server on socket "/var/run/postgresql/.s.PGSQL.5432" failed: FATAL:  role "root" does not exist\n'), 2

    def c_redis_cli(self, a, i):
        up = (self._pv("redis-server") or ("6.0.16",))[0]
        if "--version" in a or "-v" in a:
            return f"redis-cli {up}\n", "", 0
        words = [x for x in a[1:] if not x.startswith("-")]
        if words[:1] and words[0].lower() == "ping":
            return "PONG\n", "", 0
        return "(error) NOAUTH Authentication required.\n", "", 0

    def c_redis_server(self, a, i):
        up = (self._pv("redis-server") or ("6.0.16",))[0]
        if "--version" in a or "-v" in a:
            build = hashlib.md5(f"redis:{up}".encode(), usedforsecurity=False).hexdigest()[:16]
            return f"Redis server v={up} sha=00000000:0 malloc=jemalloc-5.3.0 bits=64 build={build}\n", "", 0
        return "", "# Warning: Could not create server TCP listening socket *:6379: bind: Address already in use\n", 1

    def c_apache2(self, a, i):
        up = (self._pv("apache2") or ("2.4.52",))[0]
        if "-v" in a or "-V" in a or "--version" in a:
            t = time.strftime("%Y-%m-%dT%H:%M:%S", self._built("apache2", self.packages().get("apache2", "")))
            return f"Server version: Apache/{up} (Ubuntu)\nServer built:   {t}\n", "", 0
        if a[0].endswith("apache2ctl") and a[1:2] == ["configtest"]:
            return "", "Syntax OK\n", 0
        return "", "[core:warn] [pid 1] AH00111: Config variable ${APACHE_RUN_DIR} is not defined\napache2: Syntax error on line 80 of /etc/apache2/apache2.conf: DefaultRuntimeDir must be a valid directory, absolute or relative to ServerRoot\n", 1

    c_apache2ctl = c_apache2

    # ---- files

    def c_ls(self, a, i):
        flags = "".join(x[1:] for x in a[1:] if x.startswith("-") and not x.startswith("--"))
        if "--all" in a:
            flags += "a"
        plain = [x for x in a[1:] if not x.startswith("-")] or ["."]
        long_, all_, almost, hum = "l" in flags or "n" in flags, "a" in flags, "A" in flags, "h" in flags
        out, err, st = [], "", 0
        now = self.now()

        def row(p: str, name: str) -> tuple[str, str, str, str]:
            s = self.stat(p) or ("-rw-r--r--", 0, now)
            size = human(s[1]) if hum else str(s[1])
            links = 2 + len([n for n in (self.listing(p) or []) if self.listing(p + "/" + n) is not None]) if s[0].startswith("d") else 1
            tail = f" -> {self.LINKS[p]}" if p in self.LINKS else ""
            return s[0], str(links), size, f"{lsdate(s[2], now)} {name}{tail}"

        def table(rows: list[tuple[str, str, str, str]]) -> list[str]:
            """Columns as wide as their widest entry, like GNU ls."""
            wl, ws = max((len(r[1]) for r in rows), default=1), max((len(r[2]) for r in rows), default=1)
            return [f"{m} {lk:>{wl}} root root {sz:>{ws}} {rest}" for m, lk, sz, rest in rows]
        files = [t for t in plain if self.listing(self.path(t)) is None or "d" in flags]
        dirs = [t for t in plain if t not in files]
        shown = []
        for t in files:
            p = self.path(t)
            if self.stat(p) is None:
                err += f"ls: cannot access '{t}': No such file or directory\n"
                st = 2
                continue
            shown.append((p, t))
        if shown:  # the files named come first, as one block
            out.append("\n".join(table([row(p, t) for p, t in shown]) if long_ else [t for _, t in shown]))
        for t in dirs:
            p = self.path(t)
            names = self.listing(p) or []
            if all_:
                names = [".", ".."] + names
            elif not almost:
                names = [n for n in names if not n.startswith(".")]
            if "t" in flags:
                names.sort(key=lambda n: -(self.stat(p + "/" + n) or ("", 0, 0))[2])
            if "r" in flags:
                names.reverse()
            block = []
            if len(plain) > 1:
                block.append(f"{t}:")
            if long_:
                total = sum(max(4, ((self.stat(self.path(p + '/' + n)) or ('', 0, 0))[1] + 4095) // 4096 * 4) for n in names if n not in (".", ".."))
                block.append(f"total {total}")
                block += table([row(self.path(p + "/" + n), n) for n in names])
            else:
                block += names
            out.append("\n".join(block))
        text = ("\n\n" if len(dirs) > 1 else "\n").join(x for x in out if x)
        return (text + "\n" if text else ""), err, st

    c_dir = c_ls

    def c_ll(self, a, i):
        return self.c_ls(["ls", "-alF"] + a[1:], i)

    def c_cat(self, a, i):
        plain = [x for x in a[1:] if not x.startswith("-") or x == "-"]
        if not plain:
            return i or "", "", 0
        out, err, st = [], "", 0
        for t in plain[:20]:
            p = self.path(t)
            text = self.read(p) if t != "-" else i or ""
            if text is None:
                err += f"{a[0]}: {t}: {'Is a directory' if self.listing(p) is not None else 'No such file or directory'}\n"
                st = 1
                continue
            self.spend(len(text))
            out.append(text)
        text = "".join(out)
        return self.rows(f"{k:>6}\t{x}" for k, x in enumerate(text.splitlines(), 1)) if "-n" in a else text, err, st

    c_less = c_more = c_strings = c_cat

    def _lines_of(self, a, i, cmd):
        plain = [x for x in a[1:] if not x.startswith("-") and not re.fullmatch(r"\d+", x)]
        if not plain:
            return i or "", ""
        out, err = [], ""
        for t in plain[:10]:
            text = self.read(self.path(t))
            if text is None:
                err += f"{cmd}: cannot open '{t}' for reading: No such file or directory\n"
                continue
            self.spend(len(text))
            out.append(text)
        return "".join(out), err

    def _count(self, a) -> int:
        j = " ".join(a[1:])
        m = re.search(r"(?:-n\s*|-)(\d+)", j) or re.search(r"--lines=(\d+)", j)
        return _int(m.group(1)) if m else 10

    def c_head(self, a, i):
        text, err = self._lines_of([x for k, x in enumerate(a) if not (k and a[k - 1] == "-n")], i, "head")
        n = self._count(a)
        m = re.search(r"-c\s*(\d+)", " ".join(a))
        if m:
            return text[:_int(m.group(1))], err, 0
        return "".join(x + "\n" for x in text.splitlines()[:n]), err, 1 if err and not text else 0

    def c_tail(self, a, i):
        text, err = self._lines_of([x for k, x in enumerate(a) if not (k and a[k - 1] == "-n")], i, "tail")
        n = self._count(a)
        rows = text.splitlines()
        return "".join(x + "\n" for x in (rows[-n:] if n else [])), err, 1 if err and not text else 0

    def c_wc(self, a, i):
        flags = "".join(x[1:] for x in a[1:] if x.startswith("-"))
        files = [x for x in a[1:] if not x.startswith("-")]
        texts = [(None, i or "")] if not files else [(f, self.read(self.path(f))) for f in files]
        out, err = "", ""
        for name, text in texts:
            if text is None:
                err += f"wc: {name}: No such file or directory\n"
                continue
            nums = [("l", text.count("\n")), ("w", len(text.split())), ("c", len(text.encode()))]
            pick = [str(v) for k, v in nums if k in flags] or [str(v) for _, v in nums]
            sep = " " if len(pick) > 1 or name else ""
            out += (" ".join(pick) if not name else " ".join(pick) + " " + name).strip() + "\n" if not (len(pick) > 1 and not name) else \
                " ".join(f"{v:>7}" for v in pick).lstrip() + "\n"
        return out, err, 1 if err else 0

    def c_grep(self, a, i):
        flags, pats, files = "", [], []
        args = a[1:]
        k = 0
        while k < len(args):
            x = args[k]
            if x in ("-e", "--regexp") and k + 1 < len(args):
                pats.append(args[k + 1])
                k += 2
                continue
            if x.startswith("-") and len(x) > 1 and not pats and not files or (x.startswith("-") and len(x) > 1 and x[1] != "-" and not files and pats):
                flags += x.lstrip("-") if not x.startswith("--") else {"--ignore-case": "i", "--invert-match": "v", "--count": "c", "--recursive": "r",
                                                                       "--line-number": "n", "--only-matching": "o", "--extended-regexp": "E"}.get(x, "")
            elif not pats:
                pats.append(x)
            else:
                files.append(x)
            k += 1
        if not pats:
            return "", "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2
        ext = "E" in flags or "P" in flags or a[0] == "egrep"
        if "F" in flags or a[0] == "fgrep":
            ext, pats = True, [honeymatch.quote(p) for p in pats]
        rx = honeymatch.reader(("|" if ext else "\\|").join(pats), ext, "i" in flags, self.spend)
        rec = "r" in flags or "R" in flags
        sources: list[tuple[str | None, str]] = []
        err = ""
        if not files and not rec:
            sources = [(None, i or "")]
        for f in files or (["."] if rec else []):
            p = self.path(f)
            if self.listing(p) is not None:
                if not rec:
                    err += f"grep: {f}: Is a directory\n"
                    continue
                for x in self.walk(p, 160):
                    if not x.startswith(("/proc", "/sys", "/dev")) and self.listing(x) is None:
                        sources.append((x if f != "." else x.replace(self.cwd + "/", "", 1), self.read(x) or ""))
                continue
            text = self.read(p)
            if text is None:
                err += f"grep: {f}: No such file or directory\n"
                continue
            sources.append((f, text))
        out, hits = [], 0
        many = len(sources) > 1 or rec
        for name, text in sources:
            n = 0
            for k, row in enumerate(text.splitlines(), 1):
                m = rx.search(row)
                if bool(m) != ("v" in flags):
                    n += 1
                    if "c" in flags or "l" in flags or "q" in flags:
                        continue
                    front = (f"{name}:" if many and "h" not in flags else "") + (f"{k}:" if "n" in flags else "")
                    if "o" not in flags:
                        out.append(front + row)
                    while m and "o" in flags:  # every match on a line of its own
                        if m[1] > m[0]:
                            out.append(front + row[m[0]:m[1]])
                        m = rx.search(row, max(m[1], m[0] + 1)) if max(m[1], m[0] + 1) <= len(row) else None
            hits += n
            if "c" in flags:
                out.append((f"{name}:" if many else "") + str(n))
            elif "l" in flags and n:
                out.append(name or "(standard input)")
        if "q" in flags:
            return "", "", 0 if hits else 1
        return self.rows(out[:2000]), err if "s" not in flags else "", 0 if hits else (2 if err and not sources else 1)

    c_egrep = c_fgrep = c_grep

    def c_sort(self, a, i):
        text, err = self._lines_of(a, i, "sort")
        rows = text.splitlines()
        if "-n" in a or any(x.startswith("-") and "n" in x for x in a[1:]):
            rows.sort(key=lambda x: float(re.match(r"\s*(-?\d+(\.\d+)?)", x).group(1)) if re.match(r"\s*-?\d", x) else 0)
        else:
            rows.sort()
        if any(x.startswith("-") and "r" in x for x in a[1:]):
            rows.reverse()
        if any(x.startswith("-") and "u" in x for x in a[1:]):
            rows = list(dict.fromkeys(rows))
        return self.rows(rows), err, 0

    def c_uniq(self, a, i):
        text, err = self._lines_of(a, i, "uniq")
        out, prev, n = [], None, 0
        for row in text.splitlines() + [None]:
            if row != prev and prev is not None:
                out.append(f"{n:>7} {prev}" if "-c" in a else prev)
                n = 0
            prev = row
            n += 1
        return "".join(x + "\n" for x in out), err, 0

    def c_cut(self, a, i):
        j = " ".join(a[1:])
        d = re.search(r"-d\s*(\S)|-d'(.)'", j)
        delim = (d.group(1) or d.group(2)) if d else "\t"
        f = re.search(r"-f\s*([\d,-]+)", j)
        c = re.search(r"-c\s*([\d,-]+)", j)
        text = i or ""
        files = [x for x in a[1:] if not x.startswith("-") and not re.fullmatch(r"[\d,-]+|\S", x)]
        if files:
            text = "".join(self.read(self.path(x)) or "" for x in files)

        spec = (f or c).group(1).split(",") if f or c else []
        if not all(re.fullmatch(r"\d+(-\d*)?|-\d+", x) for x in spec):
            return "", f"cut: invalid {'field' if f else 'byte or character'} range\nTry 'cut --help' for more information.\n", 1

        def picks(parts: Any) -> Iterable[Any]:
            for x in spec:
                lo, dash, hi = x.partition("-")
                first = max(1, _int(lo, 1))
                got = parts[first - 1:_int(hi, len(parts)) if dash else first]
                self.spend(sum(map(len, got)) + 1)
                yield from got
        if f:
            return self.rows(delim.join(picks(row.split(delim))) if delim in row else row for row in text.splitlines()), "", 0
        return self.rows("".join(picks(row)) for row in text.splitlines() if c), "", 0

    def c_awk(self, a, i):
        """The awk that bots use: [-F sep] '[NR==n] {print $1,$2}' [file]."""
        args = a[1:]
        sep = None
        if args and args[0].startswith("-F"):
            sep = args[0][2:] or (args[1] if len(args) > 1 else " ")
            args = args[1:] if args[0][2:] else args[2:]
        if not args:
            return "", "usage: awk [-F fs][-v var=value][prog | -f progfile][file ...]\n", 2
        prog, files = args[0], args[1:]
        text = "".join(self.read(self.path(x)) or "" for x in files) if files else (i or "")
        rule, brace, rest = prog.strip().partition("{")
        what = rest.strip()
        if "/" in rule:  # a pattern may have a { of its own
            front, _, tail = prog.strip().partition("/")
            pattern, _, tail = tail.partition("/")
            rule, brace, what = front, tail.lstrip()[:1], tail.lstrip()[1:].strip()
        else:
            pattern = None
        nr = re.fullmatch(r"F?NR ?== ?(\d+)", " ".join(rule.split()))
        if brace != "{" or not what.startswith("print") or not what.endswith("}") or (rule.strip() and not nr):
            return "", "", 0
        what = what[5:-1].strip().removesuffix(";").strip()
        rx = honeymatch.reader(pattern, spend=self.spend) if pattern is not None else None
        items = [x.strip() for x in what.split(",")] if what else []

        def printed() -> Iterable[str]:
            for n, row in enumerate(text.splitlines(), 1):
                self.spend(1)
                if (nr and n != _int(nr.group(1))) or (rx is not None and not rx.search(row)):
                    continue
                cols = row.split("\t") if sep == "\\t" else row.split(sep) if sep and sep != " " else row.split()
                parts = [] if items else [row]
                for item in items:
                    k = len(cols) if item == "$NF" else _int(item[1:], -1) if item[:1] == "$" and item[1:].isdecimal() else -1
                    parts.append(row if k == 0 else cols[k - 1] if 0 < k <= len(cols) else "" if k > 0 or item == "$NF" else str(n) if item == "NR" else item.strip('"'))
                    self.spend(len(parts[-1]))
                yield " ".join(parts)
        return self.rows(printed()), "", 0

    c_mawk = c_gawk = c_awk

    def c_tr(self, a, i):
        args = [x for x in a[1:] if not x.startswith("-")]
        text = i or ""
        if "-d" in a and args:
            drop = set(self._tr_set(args[0]))
            return "".join(ch for ch in text if ch not in drop), "", 0
        if len(args) == 2:
            s1, s2 = self._tr_set(args[0]), self._tr_set(args[1])
            table = {ord(c): s2[min(k, len(s2) - 1)] for k, c in enumerate(s1)} if s2 else {}
            return text.translate(table), "", 0
        return text, "", 0

    @staticmethod
    def _tr_set(s: str) -> str:
        s = s.replace("[:lower:]", "a-z").replace("[:upper:]", "A-Z").replace("[:digit:]", "0-9").replace("[:space:]", " \t\n").replace("\\n", "\n")
        return re.sub(r"(.)-(.)", lambda m: "".join(chr(c) for c in range(ord(m.group(1)), ord(m.group(2)) + 1)) if ord(m.group(2)) - ord(m.group(1)) < 128 else m.group(0), s)[:512]

    def c_rev(self, a, i):
        return "".join(x[::-1] + "\n" for x in (i or "").splitlines()), "", 0

    def c_nl(self, a, i):
        return self.rows(f"{k:>6}\t{x}" for k, x in enumerate((i or "").splitlines(), 1)), "", 0

    def c_sed(self, a, i):
        """The sed that bots use: s, p, d and q for all lines, a line, a range of lines or the lines with a pattern."""
        opts, scripts, files, k = "", [], [], 1
        while k < len(a):
            if a[k] in ("-e", "--expression") and k + 1 < len(a):
                k += 1
                scripts.append(a[k])
            elif a[k].startswith("-") and len(a[k]) > 1:
                opts += {"--in-place": "i", "--quiet": "n", "--silent": "n", "--regexp-extended": "E"}.get(a[k], a[k][1:] if a[k][1] != "-" else "")
            else:
                files.append(a[k])
            k += 1
        if not scripts and not files:
            return "", "Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n", 1
        try:
            rules = self._sed_rules("\n".join(scripts or [files.pop(0)]), "E" in opts or "r" in opts)
        except honeymatch.BadPattern as exc:
            return "", f"sed: -e expression #1, char {len((scripts or a[1:2] or [''])[0])}: {exc}\n", 1
        if "i" not in opts[:1] or not files:
            text, err = self._lines_of(["sed", *files], i, "sed")
            return self._sed_run(rules, text, "n" in opts), err.replace("sed: cannot open '", "sed: can't read ").replace("' for reading: ", ": "), 2 if err else 0
        err = ""
        for f in files[:10]:
            text = self.read(self.path(f))
            problem = "No such file or directory" if text is None else self.write(self.path(f), self._sed_run(rules, text, "n" in opts))
            err += f"sed: can't read {f}: {problem}\n" if problem else ""
        return "", err, 2 if err else 0

    def _sed_rules(self, script: str, ext: bool) -> list[tuple]:
        """[(first line, last line, pattern, command, its arguments)]"""
        def until(d: str, at: int, what: str = "unterminated `s' command") -> tuple[str, int]:
            """The text up to the next d without a backslash before it, and the index after it."""
            j = at
            while j < len(script) and script[j] != d:
                j += 2 if script[j] == "\\" else 1
            if j >= len(script):
                raise honeymatch.BadPattern(what)
            return script[at:j].replace("\\" + d, d), j + 1
        rules, i = [], 0
        while i < len(script):
            if script[i] in " \t\n;":
                i += 1
                continue
            lo, hi, rx, args = 1, math.inf, None, None
            m = _LINES.match(script, i)
            if m:
                lo = _int(m.group(1), -1)  # -1: the last line
                hi, i = (_int(m.group(2), -1) if m.group(2) else lo), m.end()
            elif script[i] == "/":
                pat, i = until("/", i + 1, "unterminated address regex")
                rx = honeymatch.reader(pat, ext, spend=self.spend)
            cmd = script[i:i + 1]
            i += 1
            if cmd == "s" and i < len(script):
                d = script[i]
                pat, i = until(d, i + 1)
                to, i = until(d, i)
                j = i
                while i < len(script) and script[i] in "gpIi0123456789":
                    i += 1
                args = (honeymatch.reader(pat, ext, "i" in script[j:i].lower(), self.spend), to, "g" in script[j:i], "p" in script[j:i])
            elif cmd not in ("p", "d", "q"):
                raise honeymatch.BadPattern("missing command" if not cmd else f"unknown command: `{cmd}'" if cmd != "s" else "unterminated `s' command")
            rules.append((lo, hi, rx, cmd, args))
        return rules

    def _sed_run(self, rules: list[tuple], text: str, quiet: bool) -> str:
        def lines() -> Iterable[str]:
            rows = text.splitlines()
            for n, row in enumerate(rows, 1):
                shown, stop = not quiet, False
                for lo, hi, rx, cmd, args in rules:
                    self.spend(1)
                    lo, hi = (len(rows) if x == -1 else x for x in (lo, hi))
                    if not (lo <= n <= max(lo, hi)) or (rx is not None and not rx.search(row)):
                        continue
                    if cmd == "s":
                        new = self._replace(args[0], args[1], row, args[2])
                        if new is not None:
                            row = new
                            if args[3]:
                                yield row
                    elif cmd == "p":
                        yield row
                    elif cmd == "d":
                        shown = False
                        break
                    else:
                        stop = True
                        break
                if shown:
                    yield row
                if stop:
                    return
        return self.rows(lines())

    def _replace(self, rx: honeymatch.Pattern, to: str, row: str, every: bool) -> str | None:
        """s/.../to/ on one line: the new line, None if nothing matched."""
        out, at, m = [], 0, rx.search(row)
        if m is None:
            return None
        while m is not None:
            out.append(row[at:m[0]])
            k = 0
            while k < len(to):
                c = to[k]
                k += 1
                group = 0 if c == "&" else -1
                if c == "\\" and k < len(to):
                    c = to[k]
                    k += 1
                    group = int(c) if c in "123456789" else -1
                    c = {"n": "\n", "t": "\t"}.get(c, c)
                piece = c if group < 0 else row[m[2 * group]:m[2 * group + 1]] if 2 * group < len(m) and m[2 * group] >= 0 else ""
                self.spend(len(piece) + 1)
                out.append(piece)
            at = m[1]
            if m[1] == m[0]:  # an empty match: go on behind the next character
                out.append(row[at:at + 1])
                at += 1
            m = rx.search(row, at) if every and at <= len(row) else None
        return "".join(out) + row[at:]

    def c_tee(self, a, i):
        err = ""
        for f in [x for x in a[1:] if not x.startswith("-")][:5]:
            problem = self.write(self.path(f), i or "", append="-a" in a)
            if problem:
                err += f"tee: {f}: {problem}\n"
        return i or "", err, 1 if err else 0

    def c_xargs(self, a, i):
        cmd = a[1:] or ["echo"]
        return self.command(cmd + (i or "").split()[:50], None)

    def c_base64(self, a, i):
        files = [x for x in a[1:] if not x.startswith("-")]
        data = self.read(self.path(files[0])) if files else (i or "")
        if data is None:
            return "", f"base64: {files[0]}: No such file or directory\n", 1
        if "-d" in a or "--decode" in a:
            try:
                return base64.b64decode(re.sub(r"\s", "", data) + "==", validate=False).decode("utf-8", "replace"), "", 0
            except ValueError:
                return "", "base64: invalid input\n", 1
        enc = base64.b64encode(data.encode()).decode()
        return "\n".join(enc[k:k + 76] for k in range(0, len(enc), 76)) + "\n", "", 0

    def _sum(self, a, i, algo: str):
        files = [x for x in a[1:] if not x.startswith("-")]
        out, err = "", ""
        for f in files or ["-"]:
            data = (i or "") if f == "-" else self.read(self.path(f))
            if data is None:
                err += f"{a[0]}: {f}: No such file or directory\n"
                continue
            out += f"{hashlib.new(algo, data.encode()).hexdigest()}  {f}\n"
        return out, err, 1 if err else 0

    def c_md5sum(self, a, i):
        return self._sum(a, i, "md5")

    def c_sha1sum(self, a, i):
        return self._sum(a, i, "sha1")

    def c_sha256sum(self, a, i):
        return self._sum(a, i, "sha256")

    def c_touch(self, a, i):
        err = ""
        for f in [x for x in a[1:] if not x.startswith("-")][:20]:
            p = self.path(f)
            if self.stat(p) is not None:
                if p in self.ov.files:
                    self.ov.files[p][2] = self.now()
                continue
            problem = self.write(p, "")
            if problem:
                err += f"touch: cannot touch '{f}': {problem}\n"
        return "", err, 1 if err else 0

    def c_mkdir(self, a, i):
        err = ""
        parents = any(x.startswith("-") and "p" in x for x in a[1:])
        for f in [x for x in a[1:] if not x.startswith("-")][:20]:
            p = self.path(f)
            if parents:
                cur = ""
                for part in p.strip("/").split("/"):
                    cur += "/" + part
                    if self.stat(cur) is None:
                        problem = self.mkdir(cur)
                        if problem:
                            err += f"mkdir: cannot create directory '{f}': {problem}\n"
                            break
                continue
            problem = self.mkdir(p)
            if problem:
                err += f"mkdir: cannot create directory ‘{f}’: {problem}\n"
        return "", err, 1 if err else 0

    def c_rm(self, a, i):
        flags = "".join(x[1:] for x in a[1:] if x.startswith("-"))
        err = ""
        for f in [x for x in a[1:] if not x.startswith("-")][:50]:
            p = self.path(f)
            st = self.stat(p)
            if st is None:
                if "f" not in flags:
                    err += f"rm: cannot remove '{f}': No such file or directory\n"
                continue
            if st[0].startswith("d") and "r" not in flags.lower():
                err += f"rm: cannot remove '{f}': Is a directory\n"
                continue
            if p in ("/", "/root", "/etc", "/usr", "/var", "/proc", "/sys", "/dev", "/boot"):
                if p == "/" and "--no-preserve-root" not in a:
                    err += "rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n"
                    continue
                err += f"rm: cannot remove '{f}': Device or resource busy\n"
                continue
            self.remove(p)
        return "", err, 1 if err else 0

    def c_rmdir(self, a, i):
        err = ""
        for f in [x for x in a[1:] if not x.startswith("-")]:
            p = self.path(f)
            names = self.listing(p)
            if names is None:
                err += f"rmdir: failed to remove '{f}': No such file or directory\n"
            elif names:
                err += f"rmdir: failed to remove '{f}': Directory not empty\n"
            else:
                self.remove(p)
        return "", err, 1 if err else 0

    def _copy(self, a, move: bool):
        cmd = a[0]
        plain = [x for x in a[1:] if not x.startswith("-")]
        if len(plain) < 2:
            return "", f"{cmd}: missing destination file operand after '{plain[0] if plain else ''}'\nTry '{cmd} --help' for more information.\n", 1
        *srcs, dst = plain
        dp = self.path(dst)
        err = ""
        for s in srcs[:20]:
            sp = self.path(s)
            text = self.read(sp)
            st = self.stat(sp)
            if st is None:
                err += f"{cmd}: cannot stat '{s}': No such file or directory\n"
                continue
            target = dp + "/" + sp.rsplit("/", 1)[-1] if self.listing(dp) is not None else dp
            if text is None:  # a directory
                if not move and not any("r" in x.lower() for x in a[1:] if x.startswith("-")):
                    err += f"cp: -r not specified; omitting directory '{s}'\n"
                    continue
                problem = self.mkdir(target) if self.stat(target) is None else ""
                for x in self.walk(sp, 60):
                    rel = target + x[len(sp):]
                    problem = problem or (self.mkdir(rel) if self.listing(x) is not None else self.write(rel, self.read(x) or ""))
                if problem:
                    err += f"{cmd}: cannot create '{target}': {problem}\n"
                elif move:
                    self.remove(sp)
                continue
            problem = self.write(target, text, mode=st[0])
            if problem:
                err += f"{cmd}: cannot create regular file '{target}': {problem}\n"
            elif move:
                self.remove(sp)
        return "", err, 1 if err else 0

    def c_cp(self, a, i):
        return self._copy(a, False)

    def c_mv(self, a, i):
        return self._copy(a, True)

    def c_chmod(self, a, i):
        plain = [x for x in a[1:] if not x.startswith("-") or re.fullmatch(r"-[rwx]+", x)]
        if len(plain) < 2:
            return "", "chmod: missing operand\nTry 'chmod --help' for more information.\n", 1
        mode, files = plain[0], plain[1:]
        err = ""
        for f in files[:20]:
            p = self.path(f)
            if self.stat(p) is None:
                err += f"chmod: cannot access '{f}': No such file or directory\n"
                continue
            if p in self.ov.files:
                cur = self.ov.files[p][1]
                if re.fullmatch(r"[0-7]{3,4}", mode):
                    bits = mode[-3:]
                    cur = "-" + "".join("".join(c if int(b) & m else "-" for c, m in (("r", 4), ("w", 2), ("x", 1))) for b in bits)
                elif "+x" in mode:
                    cur = "-" + "".join(c if c != "-" or k % 3 != 2 else "x" for k, c in enumerate(cur[1:]))
                elif "-x" in mode:
                    cur = cur.replace("x", "-")
                self.ov.files[p][1] = cur
        return "", err, 1 if err else 0

    def c_stat(self, a, i):
        out, err = "", ""
        for f in [x for x in a[1:] if not x.startswith("-")][:10]:
            p = self.path(f)
            s = self.stat(p)
            if s is None:
                err += f"stat: cannot statx '{f}': No such file or directory\n"
                continue
            stamp = time.strftime("%Y-%m-%d %H:%M:%S.000000000 +0000", time.gmtime(s[2]))
            kind = "directory" if s[0].startswith("d") else "symbolic link" if s[0].startswith("l") else "regular file" if s[1] else "regular empty file"
            out += (f"  File: {f}\n  Size: {s[1]:<15} Blocks: {(s[1] + 511) // 512:<10} IO Block: 4096   {kind}\nDevice: fc01h/64513d\tInode: "
                    f"{int(hashlib.md5(p.encode(), usedforsecurity=False).hexdigest()[:6], 16)}     Links: 1\nAccess: (0{self._octal(s[0])}/{s[0]})  "
                    f"Uid: (    0/    root)   Gid: (    0/    root)\nAccess: {stamp}\nModify: {stamp}\nChange: {stamp}\n Birth: -\n")
        return out, err, 1 if err else 0

    @staticmethod
    def _octal(mode: str) -> str:
        return "".join(str(sum(v for c, v in zip(mode[1 + 3 * k:4 + 3 * k], (4, 2, 1)) if c != "-" and c != "T" and c != "t" or c == "t")) for k in range(3))

    def c_file(self, a, i):
        out = ""
        for f in [x for x in a[1:] if not x.startswith("-")][:10]:
            p = self.path(f)
            s = self.stat(p)
            if s is None:
                out += f"{f}: cannot open `{f}' (No such file or directory)\n"
            elif s[0].startswith("d"):
                out += f"{f}: directory\n"
            elif s[0].startswith("l"):
                out += f"{f}: symbolic link to {self.LINKS.get(p, '')}\n"
            else:
                c = self.read(p) or ""
                out += f"{f}: " + ("ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, stripped"
                                   if c.startswith("\x7fELF") else "empty" if not c else "POSIX shell script, ASCII text executable" if c.startswith("#!")
                                   else "ASCII text") + "\n"
        return out, "", 0

    def c_find(self, a, i):
        n = next((k for k, x in enumerate(a) if k and x.startswith("-")), len(a))
        roots, args = a[1:n], a[n:]
        names = [(args[k + 1], args[k] == "-iname") for k in range(len(args) - 1) if args[k] in ("-name", "-iname")]
        kind = next((args[k + 1] for k in range(len(args) - 1) if args[k] == "-type"), "")
        out = []
        for r in roots or ["."]:
            p = self.path(r)
            if self.stat(p) is None:
                return "", f"find: ‘{r}’: No such file or directory\n", 1
            rows = [p] + self.walk(p, 400)
            for x in rows:
                n = x.rsplit("/", 1)[-1]
                if names and not any(honeymatch.glob(pat, n, fold, self.spend) for pat, fold in names):
                    continue
                if kind == "f" and self.listing(x) is not None or kind == "d" and self.listing(x) is None:
                    continue
                out.append(x if r.startswith("/") else (r.rstrip("/") + x[len(p):]) if x != p else r)
        self.delay += 0.5
        return "".join(x + "\n" for x in out[:400]) + self.find_note(roots, out), "", 0

    def find_note(self, roots: list[str], rows: list[str]) -> str:
        return ""

    def c_tar(self, a, i):
        return "", "tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\nTry 'tar --help' or 'tar --usage' for more information.\n" \
            if len(a) == 1 else "", 2 if len(a) == 1 else 0

    def c_gzip(self, a, i):
        files = [x for x in a[1:] if not x.startswith("-")]
        for f in files:
            if self.read(self.path(f)) is None:
                return "", f"gzip: {f}: No such file or directory\n", 1
        return "", "", 0

    c_gunzip = c_zcat = c_gzip

    def c_openssl(self, a, i):
        if len(a) > 1 and a[1] == "version":
            o = OPENSSL[self.ident.version_id]
            return (o if o.startswith("OpenSSL 1.") else f"{o} (Library: {o})") + "\n", "", 0
        return "", "", 0

    def c_basename(self, a, i):
        return (a[1].rstrip("/").rsplit("/", 1)[-1] + "\n" if len(a) > 1 else ""), "", 0

    def c_dirname(self, a, i):
        return ((a[1].rstrip("/").rsplit("/", 1)[0] or "/") + "\n" if len(a) > 1 and "/" in a[1] else ".\n"), "", 0

    def resolve(self, p: str) -> str:
        """A path with its symbolic links followed (/bin/ls -> /usr/bin/ls, /boot/vmlinuz -> /boot/vmlinuz-<kernel>)."""
        cur = ""
        for part in p.strip("/").split("/"):
            if not part:
                continue
            cur = f"{cur}/{part}"
            if cur in self.LINKS:
                t = self.LINKS[cur]
                cur = t if t.startswith("/") else cur.rsplit("/", 1)[0] + "/" + t
        return cur or "/"

    def c_realpath(self, a, i):
        return "".join(self.resolve(self.path(x)) + "\n" for x in a[1:] if not x.startswith("-")), "", 0

    def c_readlink(self, a, i):
        flags = "".join(x[1:] for x in a[1:] if x.startswith("-") and not x.startswith("--"))
        names = [x for x in a[1:] if not x.startswith("-")]
        if set(flags) & set("fem") or "--canonicalize" in a:
            return self.c_realpath(["realpath"] + names, i)
        out = [self.LINKS[self.path(x)] for x in names if self.path(x) in self.LINKS]
        return "".join(x + "\n" for x in out), "", 0 if len(out) == len(names) and names else 1

    def c_seq(self, a, i):
        nums = [_int(x) for x in a[1:] if re.fullmatch(r"-?[0-9]{1,6}", x)]
        lo, hi = (1, nums[0]) if len(nums) == 1 else (nums[0], nums[-1]) if nums else (1, 0)
        return "".join(f"{k}\n" for k in range(lo, min(hi, lo + 999) + 1)), "", 0

    def c_expr(self, a, i):
        try:
            return self.arith(" ".join(a[1:]).replace("\\*", "*")) + "\n", "", 0
        except Arith:
            return "", "expr: syntax error: unexpected argument\n", 2

    def c_let(self, a, i):
        value = [self.let(x) for x in a[1:]]
        return "", "", int(not value or not value[-1])

    def c_yes(self, a, i):
        text = " ".join(a[1:]) or "y"
        return self.rows(text for _ in range(200)), "", 0

    def c_vi(self, a, i):
        return "", "Vim: Warning: Output is not to a terminal\n" if not self.terminal else "", 0

    c_vim = c_nano = c_vi

    def c_tmux(self, a, i):
        return "", "open terminal failed: not a terminal\n" if not self.terminal else "", 1 if not self.terminal else 0

    c_screen = c_tmux

    def c_lsof(self, a, i):
        return "", "", 1

    c_fuser = c_lsof

    def c_watch(self, a, i):
        return self.command(a[1:], i) if len(a) > 1 else ("", "", 0)

    def c_mysql(self, a, i):
        if ("--version" in a or "-V" in a) and self._pv("mysql-client-8.0"):
            return f"mysql  Ver {self._pv('mysql-client-8.0')[1]} for Linux on x86_64 ((Ubuntu))\n", "", 0
        return "", "ERROR 1045 (28000): Access denied for user 'root'@'localhost' (using password: NO)\n" if "mysql" in self.ident.stack else \
            "ERROR 2002 (HY000): Can't connect to local MySQL server through socket '/var/run/mysqld/mysqld.sock' (2)\n", 1

    def c_bash(self, a, i):
        if "-c" in a and a.index("-c") + 1 < len(a):
            out, err, _ = self._list(a[a.index("-c") + 1], capture=True)
            return out, err, self.status
        if len(a) > 1 and not a[1].startswith("-"):
            p = self.path(a[1])
            if self.read(p) is None:
                return "", f"{a[0]}: {a[1]}: No such file or directory\n", 127
            return "", "", 0
        if i:
            out, err, _ = self._list(i[:MAX_FILE], capture=True)
            return out, err, self.status
        return "", "", 0

    c_sh = c_dash = c_bash
