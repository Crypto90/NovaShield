# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What makes the fake shell endless (each part a switch, all off by default; used by honeyshell.py).

* endless file system: every directory under /home, /srv, /var/www, /opt, /data ... has more directories and files,
  generated from its path; notes and configs point deeper, logs are long, archives are "damaged"
* typos: a command is answered as if it had been mistyped (`openssh -v` -> `opensh: command not found`), so it is
  sent again; on a terminal the screen even shows the misspelled line
* slow and broken: delays, output that trickles in, errors that invite another try
* fake network: neighbours, scans, admin pages that reveal the next subnet, a restore tool sudo allows - endless
* fake downloads: wget and curl "succeed", the file never runs (nothing is ever fetched)

Everything is generated text. Nothing reaches out of this module, nothing is executed - here or anywhere else.
"""
from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from typing import Any

from . import traps

ROOTS = ("/home", "/srv", "/var/www", "/opt", "/data", "/mnt/nas", "/var/backups", "/var/log/app")
HOST_WORDS = traps.WORDS + ("aurora", "beacon", "cedar", "delta", "echo", "fjord", "glacier", "helix", "iris", "jade", "krypton", "lotus",
                            "mercury", "nova", "oak", "polaris", "quill", "river", "sierra", "titan", "umbra", "vega", "wolf", "yukon")
NAMES = ("anna", "ben", "chris", "dana", "eric", "fiona", "gregor", "hanna", "ivan", "julia", "kai", "lena", "marco", "nina", "oskar")
TOPICS = ("customers", "exports", "finance", "invoices", "releases", "shared", "archive", "payroll", "contracts", "keys", "reports",
          "staging", "legacy", "migration", "tmp", "old")
FILES = (".env", "config.yml", "settings.json", "notes.txt", "README.md", "credentials.txt", "deploy.sh", "id_rsa.bak", "access.log",
         "export-{y}-{m}.csv", "dump-{y}{m}{d}.sql.gz", "backup-{y}{m}{d}.tar.gz", "invoice-{n}.pdf", "passwords.kdbx", "TODO")
BINARY = (".gz", ".pdf", ".kdbx", ".bak.enc")


@dataclass(frozen=True)
class Options:
    questions: bool = True  # the session policy: question, then "who are you?"
    endless: bool = False
    typos: bool = False
    slow: bool = False
    network: bool = False
    downloads: bool = False

    @property
    def world(self) -> bool:
        return self.endless or self.typos or self.slow or self.network or self.downloads


def options(settings: dict[str, Any]) -> Options:
    return Options(questions=bool(settings.get("honeypot_ssh_ai", True)), endless=bool(settings.get("honeypot_ssh_endless")),
                   typos=bool(settings.get("honeypot_ssh_typos")), slow=bool(settings.get("honeypot_ssh_slow")),
                   network=bool(settings.get("honeypot_ssh_network")), downloads=bool(settings.get("honeypot_ssh_downloads")))


def rng(seed: str, *what: Any) -> random.Random:
    return random.Random(hashlib.sha256(":".join([seed, *map(str, what)]).encode()).digest())


def net(seed: str) -> str:
    """The private network of one installation (the first two octets) - different everywhere."""
    return f"10.{rng(seed, 'net16').randint(16, 250)}"


def own_host(seed: str) -> int:
    """The last octet of the honeypot's own address in {net}.0.0/24."""
    return rng(seed, "own").randint(10, 240)


# --------------------------------------------------------------------------- endless file system


def generative(path: str) -> bool:
    return any(path == r or path.startswith(r + "/") for r in ROOTS)


def children(seed: str, path: str) -> tuple[list[str], list[str]]:
    """(directories, files) of a generated directory - always the same for the same path."""
    r = rng(seed, "dir", path)
    depth = path.count("/")
    if path == "/home":
        return sorted(r.sample(NAMES, 6)), []
    dirs = r.sample(TOPICS, r.randint(2, 4)) + [f"{r.choice(('c', 'p', 'job'))}-{r.randint(1000, 9999)}" for _ in range(r.randint(1, 3))]
    if depth % 3 == 2:
        dirs += [str(r.randint(2019, 2026))]
    files = []
    for f in r.sample(FILES, r.randint(3, 6)):
        files.append(f.format(y=r.randint(2019, 2026), m=f"{r.randint(1, 12):02d}", d=f"{r.randint(1, 28):02d}", n=r.randint(10000, 99999)))
    if path.startswith("/home/") and depth == 2:
        files.append(".bash_history")
        dirs.append(".ssh")
    if path.endswith("/.ssh"):
        return [], ["authorized_keys", "id_rsa.bak", "known_hosts"]
    return sorted(set(dirs)), sorted(set(files))


def is_dir(seed: str, path: str, cache: dict[str, bool]) -> bool:
    """A generated directory exists if every part of it was listed by its parent."""
    if path in ROOTS:
        return True
    if not generative(path) or path.count("/") > 120:
        return False
    if path in cache:
        return cache[path]
    parent, _, name = path.rpartition("/")
    ok = is_dir(seed, parent, cache) and name in children(seed, parent)[0]
    if len(cache) > 20000:
        cache.clear()
    cache[path] = ok
    return ok


def deeper(seed: str, path: str, steps: int = 3) -> str:
    """A path a few levels below - what notes and configs point to."""
    for i in range(steps):
        dirs = children(seed, path)[0]
        if not dirs:
            break
        path = f"{path}/{rng(seed, 'deeper', path, i).choice(dirs)}"
    return path


def content(seed: str, bait: traps.Bait, path: str) -> str:
    """The text of a generated file (binary-looking files are gibberish that "decompresses" with an error)."""
    d, _, name = path.rpartition("/")
    r = rng(seed, "file", path)
    nxt = deeper(seed, d, r.randint(2, 4))
    host = f"{net(seed)}.{r.randint(0, 9)}.{r.randint(2, 250)}"
    user = bait.username
    if name.endswith(BINARY) or name == "passwords.kdbx":
        return "".join(r.choice("@#%&*!?$^~|\\/<>[]{}abcdefXYZ0123456789") for _ in range(600))
    if name in (".env", "credentials.txt"):
        return (f"DB_HOST={host}\nDB_USER={user}\nDB_PASSWORD={bait.password}\nSMTP_USER=mailer@{r.choice(traps.WORDS)}.internal\n"
                f"SMTP_PASSWORD={hashlib.sha1(path.encode(), usedforsecurity=False).hexdigest()[:18]}\n# old values: {nxt}/{name}\n")
    if name == "config.yml":
        return (f"database:\n  host: {host}\n  user: {user}\n  password: {bait.password}\nbackup:\n  target: {nxt}\n"
                f"  remote: sftp://{user}@{net(seed)}.{r.randint(0, 9)}.{r.randint(2, 250)}/backup\n")
    if name == "settings.json":
        return f'{{"api": "http://{host}:8080/v1", "token": "{hashlib.sha256(path.encode()).hexdigest()}", "include": "{nxt}/settings.json"}}\n'
    if name == "deploy.sh":
        return f"#!/bin/sh\nset -e\nrsync -a ./ {user}@{host}:/srv/app/\nssh {user}@{host} 'systemctl restart app'\n# keys: {nxt}/id_rsa.bak\n"
    if name == "id_rsa.bak":
        body = "".join(r.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(560))
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(body[i:i + 70] for i in range(0, 560, 70)) + "\n-----END OPENSSH PRIVATE KEY-----\n"
    if name.startswith("export-"):
        rows = [f"{1000 + i},{r.choice(NAMES)}.{r.choice(traps.WORDS)}@mail.example,{r.randint(10, 9999)}.{r.randint(0, 99):02d}" for i in range(60)]
        return "id,email,balance\n" + "\n".join(rows) + f"\n# continued in {nxt}/\n"
    if name.endswith(".log"):
        return "\n".join(f"2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}T{r.randint(0, 23):02d}:{r.randint(0, 59):02d}:{r.randint(0, 59):02d}Z "
                         f"{r.choice(('INFO', 'INFO', 'WARN', 'ERROR'))} {r.choice(('login ok', 'sync done', 'retry', 'token refreshed', 'export queued'))} "
                         f"user={r.choice(NAMES)} src={net(seed)}.{r.randint(0, 9)}.{r.randint(2, 250)}" for _ in range(240)) + "\n"
    if name == ".bash_history":
        return f"cd {nxt}\ncat credentials.txt\nssh {user}@{host}\nmysql -h {host} -u {user} -p\nexit\n"
    return (f"{name}\n\n{r.choice(('Moved the old data to', 'The rest is in', 'Current version:', 'See'))} {nxt}\n"
            f"{r.choice(('Ask', 'Password from', 'Access via'))} {r.choice(NAMES)} - {nxt}/credentials.txt\n")


def file_type(name: str) -> str:
    if name.endswith(".gz"):
        import time as _t

        g = _t.gmtime(1_600_000_000 + int(hashlib.md5(name.encode(), usedforsecurity=False).hexdigest()[:7], 16) % 150_000_000)
        return f"gzip compressed data, was \"dump\", last modified: {_t.strftime('%a %b', g)} {g.tm_mday:>2} {_t.strftime('%H:%M:%S %Y', g)}, from Unix"
    if name.endswith(".pdf"):
        return "PDF document, version 1.7, 3 pages"
    if name.endswith(".kdbx"):
        return "Keepass password database 2.x KDBX"
    if name == "id_rsa.bak":
        return "OpenSSH private key"
    return "ASCII text"


# --------------------------------------------------------------------------- typos


NEAR = {"a": "s", "b": "v", "c": "x", "d": "s", "e": "w", "f": "d", "g": "f", "h": "g", "i": "u", "j": "h", "k": "j", "l": "k", "m": "n",
        "n": "b", "o": "i", "p": "o", "q": "w", "r": "e", "s": "a", "t": "r", "u": "y", "v": "c", "w": "q", "x": "z", "y": "t", "z": "x"}


def misspell(word: str, r: random.Random) -> str:
    """How a hurried hand types it: a letter lost, doubled, swapped or the key next to it."""
    if len(word) < 3:
        return word + word[-1:]
    i = r.randint(1, len(word) - 2)
    op = r.randint(0, 3)
    if op == 0:
        return word[:i] + word[i + 1:]
    if op == 1:
        return word[:i] + word[i] + word[i:]
    if op == 2:
        return word[:i] + word[i + 1] + word[i] + word[i + 2:]
    return word[:i] + NEAR.get(word[i], word[i]) + word[i + 1:]


TRANSIENT = ("-bash: fork: retry: Resource temporarily unavailable", "{cmd}: error while loading shared libraries: libc.so.6: cannot open shared object file: Too many open files",
             "Segmentation fault (core dumped)", "Killed", "{cmd}: Input/output error")


# --------------------------------------------------------------------------- fake network


def hosts(seed: str, subnet: int) -> list[tuple[str, str, list[int]]]:
    """(address, name, open ports) of a fake subnet."""
    r = rng(seed, "net", subnet)
    out = []
    mine = own_host(seed) if subnet == 0 else -1
    for last in sorted(r.sample(range(2, 254), r.randint(6, 14))):
        if last == mine:
            continue
        role = r.choice(("db", "backup", "web", "files", "jump", "ci", "mail", "vault", "nas", "dc"))
        ports = sorted(set(r.sample((22, 80, 443, 445, 3306, 5432, 6379, 8080, 9200, 2049, 389, 5985), r.randint(2, 5))) | {22})
        out.append((f"{net(seed)}.{subnet}.{last}", f"{role}-{r.randint(1, 9):02d}", ports))
    return out


def next_subnet(seed: str, addr: str) -> int:
    return rng(seed, "next", addr).randint(10, 250)


SERVICES = {22: "ssh", 80: "http", 443: "https", 445: "microsoft-ds", 3306: "mysql", 5432: "postgresql", 6379: "redis", 8080: "http-proxy",
            9200: "wap-wsp", 2049: "nfs", 389: "ldap", 5985: "wsman"}


def nmap(seed: str, target: str) -> str:
    parts = target.split("/")[0].split(".")
    if len(parts) != 4 or parts[:2] != net(seed).split(".") or not (parts[2].isascii() and parts[2].isdigit() and len(parts[2]) < 4):
        return f"Starting Nmap 7.94SVN\nNote: Host seems down. If it is really up, but blocking our ping probes, try -Pn\nNmap done: 1 IP address (0 hosts up) scanned in 3.05 seconds"
    found = hosts(seed, int(parts[2]))
    if parts[3] not in ("0", "*") and "/" not in target:
        found = [h for h in found if h[0] == target] or []
    lines = ["Starting Nmap 7.94SVN ( https://nmap.org )"]
    for addr, name, ports in found:
        lines += [f"Nmap scan report for {name}.corp.internal ({addr})", "Host is up (0.00041s latency).", "PORT     STATE SERVICE"]
        lines += [f"{str(p) + '/tcp':<8} open  {SERVICES.get(p, 'unknown')}" for p in ports] + [""]
    lines.append(f"Nmap done: 256 IP addresses ({len(found)} hosts up) scanned in {len(found) * 2.7:.2f} seconds")
    return "\n".join(lines)


def admin_page(seed: str, addr: str) -> str:
    """What an internal web server answers: a status page that names the next subnet."""
    nxt, sub = next_subnet(seed, addr), net(seed)
    return (f'<!doctype html><html><head><title>Status</title></head><body><h1>Cluster status</h1><table>'
            f'<tr><td>replica</td><td>{sub}.{nxt}.{rng(seed, "r", addr).randint(2, 250)}</td><td>syncing</td></tr>'
            f'<tr><td>backup network</td><td>{sub}.{nxt}.0/24</td><td>ok</td></tr></table>'
            f'<!-- admin login moved to http://{sub}.{nxt}.{rng(seed, "a", addr).randint(2, 250)}:8080/admin --></body></html>')


def neighbours(seed: str) -> list[tuple[str, str, list[int]]]:
    return hosts(seed, 0) + hosts(seed, 1)
