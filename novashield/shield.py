# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Active Shield: attack detection from logs, fleet-wide threat scoring and nftables enforcement."""
from __future__ import annotations

import functools
import hashlib
import heapq
import ipaddress
import json
import logging
import math
import posixpath
import re
import threading
import time
from bisect import bisect_right
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable
from urllib.parse import unquote_plus

from sqlalchemy import and_, func, or_
from sqlalchemy.orm import Session

from . import crawlers, selfaddr, webpatterns
from .netutil import clean_ip, ip_obj, net_obj, single_host_net
from .models import BlockFeed, Host, ThreatEvent, ThreatIP, User, utcnow
from .notify import notify
from .scanner.parse import split_lines
from .settings_store import limited

log = logging.getLogger("novashield.shield")

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network

# Cloudflare edge ranges: blocking them would take proxied websites offline.
CDN_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
]

WEIGHTS = {
    "ssh_failed": 1.0, "ssh_invalid_user": 1.5, "ssh_preauth": 0.5, "ssh_probe": 1.0,
    "web_exploit": 5.0, "web_injection": 10.0, "web_scanner": 10.0, "web_ai_crawler": 5.0,
    "web_404": 0.25, "web_flood": 25.0, "web_bruteforce": 1.0, "honeypot": 25.0, "win_logon_failed": 1.0,
    "ssh_honeypot": 25.0, "web_probe": 3.0, "web_auth_fail": 1.0, "web_errors": 0.25,
    "waf_block": 6.0, "waf_alert": 3.0,
    "waf_body": 0.0, "waf_protocol": 0.0,  # no attack yet: often a large form, an application that saves with PUT, or an editor
    # logins of self-hosted services: about ten failures from one source within hours cross the default threshold
    "mail_auth": 2.0, "proxmox_auth": 2.0, "nextcloud_auth": 2.0, "vaultwarden_auth": 2.0, "homeassistant_auth": 2.0,
    # traps (traps.py): whoever uses a bait login is blocked at once, whatever the threshold (see ingest)
    # a fetch counts like the probe it is: another site can make a visitor's browser request any path here
    "trap_fetch": 5.0, "trap_crawl": 8.0, "trap_use": 30.0,
}
KIND_LABEL = {
    "ssh_failed": "SSH password guessing", "ssh_invalid_user": "SSH invalid users", "ssh_preauth": "SSH pre-auth drops",
    "ssh_probe": "SSH protocol probing", "web_exploit": "exploit path probes", "web_injection": "injection attempts",
    "web_scanner": "vulnerability scanner", "web_ai_crawler": "AI crawler", "web_404": "404 flood",
    "web_flood": "request flood (L7 DDoS)", "web_bruteforce": "web login brute force", "honeypot": "honeypot",
    "win_logon_failed": "Windows logon failures", "ssh_honeypot": "SSH honeypot login",
    "bad_reputation": "known malicious (reputation)", "web_probe": "protocol / proxy / method probing",
    "web_auth_fail": "web login failures (credential stuffing)", "web_errors": "error burst (400/403/405)",
    "waf_block": "blocked by the WAF (ModSecurity)", "waf_alert": "WAF alert (detection mode)",
    "waf_body": "request body the WAF cannot read", "waf_protocol": "method, protocol detail or plain HTML noticed by the WAF",
    "mail_auth": "mail login failures (SMTP / IMAP)", "proxmox_auth": "Proxmox login failures",
    "nextcloud_auth": "Nextcloud login failures", "vaultwarden_auth": "Vaultwarden login failures",
    "homeassistant_auth": "Home Assistant login failures", "ssh_own": "refused passwords for NovaShield's own account",
    "trap_fetch": "fetched a fake secret", "trap_crawl": "crawled a forbidden trap path", "trap_use": "used a fake login",
}
NO_ATTACK = ("waf_body", "waf_protocol")  # these events show on the page of the WAF and count nowhere as attacks
ATTACKS = ThreatEvent.kind.notin_(NO_ATTACK)


def no_attacker(t: ThreatIP) -> bool:
    """Is there nothing else about this entry?"""
    return t.status == "observed" and bool(t.kinds) and set(t.kinds) <= set(NO_ATTACK)


# =========================================================================== parsing


@dataclass
class LogEvent:
    ts: datetime  # naive UTC
    ip: str
    kind: str
    sample: str = ""
    user: str = ""
    status: int = 0
    extra: dict = field(default_factory=dict)
    dated: bool = True  # False: the line carries no usable time, ts is when it was read


LINE_MAX = {"ssh": 4096, "app": 4096, "web": 32768, "json": 262144, "metrics": 32768}  # characters of one line
FIELD_MAX = 4096  # ... and of one field of a web log or JSON line that is longer
LETTER = {"S": "ssh", "A": "app", "W": "web", "M": "metrics"}  # the stream's first letter of a line
JSON_STATUS = re.compile(r'[,{]"(?:http_code|status)":[0-9]{3}[,}]')  # the answer's status in a web server's or WAF's JSON line


def clip_line(source: str, line: str) -> str:
    """One log line, not longer than its parser needs. source: "ssh", "app", "web" or the stream's letter; the letter may still
    be in front of the line. A web log line and a JSON line (Caddy, WAF audit, Docker, Nextcloud) get shorter fields, so all of them
    stay. A JSON line with very many fields loses its middle, except for the status, which stands at the end."""
    kind = LETTER.get(source, source)
    if kind in ("app", "web") and line.startswith(("{", "A {", "W {")):
        kind = "json"
    limit = LINE_MAX.get(kind, 4096)
    if len(line) <= limit:
        return line
    if kind == "json":
        line = WEB_FIELD.sub(_shorter_text, line)
        if len(line) <= limit:
            return line
        status = JSON_STATUS.search(line)
        middle = f" {status.group()} " if status else " "  # a space: the texts on both sides stay apart
        return line[: limit // 2 - len(middle)] + middle + line[-(limit // 2):]
    return (_shorter_fields(line) if kind == "web" else line)[:limit]


def _one_line(source: str, nothing: Any) -> Callable:
    """Every parser of a log line runs through this: the line is cut to its limit, and whatever is in it that cannot be
    read skips this one line, never the rest of the batch."""
    def wrap(parse: Callable) -> Callable:
        @functools.wraps(parse)
        def run(line: str, *args: Any, **kw: Any) -> Any:
            try:
                return parse(clip_line(source, line), *args, **kw)
            except Exception:  # noqa: BLE001 - see above
                log.debug("one %s log line skipped", source, exc_info=True)
                return nothing
        return run
    return wrap


def _text(v: Any) -> str:
    """Text of a JSON field: half of a character pair (possible in JSON, not in the database) becomes "?"."""
    return ("" if v is None else str(v)).encode("utf-8", "replace").decode()


def valid_ip(tok: str) -> str | None:
    """Canonical address from untrusted text (scope IDs refused - see netutil)."""
    tok = tok.strip("[](),;")
    if not tok or not (tok[0].isdigit() or ":" in tok):
        return None
    return clean_ip(tok)


ISO_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?")
SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2})")
MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def _tz(offset: str) -> timezone:
    m = re.match(r"([+-])(\d{2}):?(\d{2})", offset or "")
    delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3))) if m else timedelta(0)
    if delta >= timedelta(hours=24):
        return timezone.utc
    return timezone(delta if not m or m.group(1) == "+" else -delta)


def parse_syslog_ts(line: str, host_tz: str, now: datetime) -> datetime | None:
    """The time in front of a log line as naive UTC - None if there is none or it is no real time."""
    try:
        m = ISO_TS.match(line)
        if m:
            tz = _tz(host_tz) if m.group(2) is None else timezone.utc if m.group(2) == "Z" else _tz(m.group(2))
            return datetime.fromisoformat(m.group(1)).replace(tzinfo=tz).astimezone(timezone.utc).replace(tzinfo=None)
        m = SYSLOG_TS.match(line)
        if m and m.group(1) in MONTHS:
            day = [MONTHS[m.group(1)], *(int(m.group(i)) for i in range(2, 6))]
            read = lambda year: datetime(year, *day, tzinfo=_tz(host_tz)).astimezone(timezone.utc).replace(tzinfo=None)  # noqa: E731
            dt = read(now.year)
            return read(now.year - 1) if dt - now > timedelta(days=2) else dt  # December logs read in January
    except (ValueError, OverflowError):
        pass
    return None


def _when(ts: datetime | None, now: datetime) -> tuple[datetime, bool]:
    """(time of a line, whether the line has one). More than a day ahead of NovaShield's clock is no time: it would move
    the cursor there and every later line would count as already read. Nor is a number that is no date (1970)."""
    if ts is None or ts - now > timedelta(days=1) or ts.year < 2000:
        return now, False
    return ts, True


# sshd's messages, each matched from its first word and with its own place for the address: a client chooses its user name,
# its version text, its algorithm list and its goodbye text, and all of them are logged. Whatever is not listed is ignored.
_FROM = r"(?P<ip>\S+) port \d+"
_FROM_OLD = r"(?P<ip>\S+)(?: port \d+)?"  # old OpenSSH versions name no port here
_END = r"(?: \[preauth\])?$"
SSH_BODY = re.compile(r"(?:\S*[^\s:]\s+){0,7}?sshd(?:-session|-auth)?(?:\[\d+\])?: (?:message repeated \d+ times: \[ ?(?P<rep>.*)\]$|(?P<msg>.*))")
SSH_RULES: list[tuple[re.Pattern, str]] = [(re.compile(r"(?:error: |fatal: )?" + rx), kind) for rx, kind in (
    # the user name comes first, the address is the last one of the message
    (rf"Failed password for invalid user (?P<user>.*) from {_FROM} ssh2{_END}", "ssh_invalid_user"),
    (rf"Failed password for (?P<user>.*) from {_FROM} ssh2{_END}", "ssh_failed"),
    (rf"Invalid user (?P<user>.*) from {_FROM_OLD}{_END}", "ssh_invalid_user"),
    (rf"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>.*) from {_FROM} ssh2{_END}", "ssh_preauth"),
    (rf"(?:Connection closed by|Disconnected from) (?:authenticating|invalid) user (?P<user>.*) {_FROM}{_END}", "ssh_preauth"),
    (rf"Bad protocol version identification '.*' from {_FROM}{_END}", "ssh_probe"),
    # the address comes first
    (rf"Did not receive identification string from {_FROM_OLD}{_END}", "ssh_probe"),
    (r"Unable to negotiate with (?P<ip>\S+) port \d+: ", "ssh_probe"),
    (r"banner exchange: Connection from (?P<ip>\S+) port \d+: ", "ssh_probe"),
    (r"\w+: Connection from (?P<ip>\S+) port \d+: invalid format", "ssh_probe"),
)]
# an account that exists has no space in its name; what follows "ssh2:" describes the key (its type and fingerprint) or certificate
SSH_ACCEPT = re.compile(r"Accepted (password|publickey|keyboard-interactive/pam|keyboard-interactive) for (\S+) from (\S+) port \d+ ssh2(?:: \S+ (SHA256:[\w+/]+)|:|$)")


@_one_line("ssh", None)
def parse_ssh_line(line: str, host_tz: str, now: datetime) -> LogEvent | None:
    b = SSH_BODY.match(line.rstrip())
    if not b:
        return None
    body = b.group("rep") or b.group("msg") or ""
    ts, dated = _when(parse_syslog_ts(line, host_tz, now), now)
    m = SSH_ACCEPT.match(body)
    if m:
        ip = valid_ip(m.group(3))
        return LogEvent(ts, ip, "ssh_login", line[:300], user=m.group(2), extra={"method": m.group(1), "key": m.group(4)}, dated=dated) if ip else None
    for rx, kind in SSH_RULES:
        m = rx.match(body)
        if m:
            ip = valid_ip(m.group("ip"))
            return LogEvent(ts, ip, kind, line[:300], user=m.groupdict().get("user", "")[:128], dated=dated) if ip else None
    return None


# --------------------------------------------------------------------------- logins of self-hosted services
# Lines come from the journal of the service's own unit (set by journald from the cgroup - a local user cannot log
# into another service's unit), from the JSON log of the app's Docker container, or from Nextcloud's own log.
# Every message is matched from its first word, with everything the service writes in front of it: other lines (requests, HELO
# names, message IDs, the user names of an access log) can contain the same words, chosen by a client.
_IP = r"([0-9A-Fa-f:.]{3,45})"
_TAGS = r"(?:\[[^\]]{0,200}\]\s?){0,8}"  # [time][module][level] of Vaultwarden, [php:notice] [pid 7] ... of a container
APP_TAG = re.compile(r"(?:\S*[^\s:]\s+){0,7}?[^\s:\[]+(?:\[\d+\])?:\s+")  # "<time> <host> <program>[<pid>]: "
APP_RULES: list[tuple[re.Pattern, str, int]] = [
    (re.compile(r"warning: \S+\[" + _IP + r"\](?::\d+)?:? SASL \S+ authentication failed"), "mail_auth", 1),  # Postfix
    # Dovecot: connection closed after failures; the user name comes before the address, 2.4 adds a reason in brackets
    (re.compile(r"[\w-]+-login: (?:(?!\(auth failed).)*\(auth failed[^)]*\)(?: \(\w+\))?:.*\brip=" + _IP), "mail_auth", 1),
    (re.compile(r"authentication failure; rhost=\[?(?:::ffff:)?" + _IP), "proxmox_auth", 1),  # PVE, PBS
    (re.compile(_TAGS + r"Username or password is incorrect\. Try again\. IP: " + _IP), "vaultwarden_auth", 1),
    (re.compile(_TAGS + r"Invalid admin token\. IP: " + _IP), "vaultwarden_auth", 3),
    (re.compile(r"(?:\x1b\[[\d;]*m)*\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:[.,]\d+)? [A-Z]{1,10} \([^()\[\]]{1,60}\) \[homeassistant\.components\.http\.ban\] "
                r"Login attempt or request with invalid authentication from (?P<text>.{0,330})"), "homeassistant_auth", 1),
    (re.compile(r"(?:NOTICE: PHP message: )?" + _TAGS + r"Login failed: (?P<text>.*)"), "nextcloud_auth", 1),
    (re.compile(r"(?:NOTICE: PHP message: )?" + _TAGS + r'Bruteforce attempt from (?:"' + _IP + ")?"), "nextcloud_auth", 3),
]
# Where the address stands when a text of any form comes before it. Home Assistant: behind the reverse name (at most 255
# characters), in front of URL and User-Agent - the first address counts. Nextcloud: behind the user name, at the end or in front
# of the referer that Apache adds - a message with two different addresses in such a place counts for neither of them.
APP_PLACE = {"homeassistant_auth": re.compile(r"\(" + _IP + r"(?:%[\w.-]{1,32})?\)\. (?:Requested URL: '|\()"),
             "nextcloud_auth": re.compile(r"\(Remote IP: '?" + _IP + r"'?\)(?=, referer: |$)")}
JOURNAL_ONLY = {"mail_auth", "proxmox_auth"}  # read from the journal of their own units, never from a container
QUOTE_END = re.compile(r'(?<!\\)(?:\\\\)*"$')  # the last field of an access log line, up to its closing quote
APP_HINT = re.compile(r"authentication fail|auth failed|Username or password is incorrect|Invalid admin token|"
                      r"invalid authentication|Login failed|Bruteforce attempt", re.I)
# Nextcloud's entry in a container's log, behind what PHP and Apache write in front of it - and its first fields, in the
# order Nextcloud writes them, for an entry that was cut
NEXTCLOUD_FRONT = re.compile(r"(?:NOTICE: PHP message: )?" + _TAGS + r"(?=\{)")
NEXTCLOUD_HEAD = re.compile(r'\{"reqId":"[^"]*","level":\d,"time":"([^"]*)","remoteAddr":"([^"]*)",.*?"message":"(Login failed: |Bruteforce attempt from )')
_JSON_TIME = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?$")


def _json_ts(value: Any) -> datetime | None:
    m = _JSON_TIME.match(str(value or "").strip())
    if not m:
        return None
    try:
        tz = timezone.utc if m.group(2) in (None, "Z") else _tz(m.group(2))
        return datetime.fromisoformat(m.group(1)).replace(tzinfo=tz).astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError):
        return None


def _nextcloud(text: str) -> tuple[str, str | None, datetime | None]:
    """(message, address, time) of a Nextcloud entry: {"time": "...", "remoteAddr": "...", "message": "Login failed: ..."}
    remoteAddr is set by Nextcloud, not part of the user's input."""
    try:
        d = json.loads(text)
        at, addr, msg = d.get("time"), d.get("remoteAddr"), _text(d.get("message"))
    except ValueError:
        m = NEXTCLOUD_HEAD.match(text)
        at, addr, msg = m.groups() if m else ("", "", "")
    return msg, valid_ip(str(addr or "")), _json_ts(at)


def _app_ip(text: str) -> str | None:
    text = text.rstrip(".,;:")
    if text.count(":") == 1 and "." in text:  # address:port (Proxmox Backup Server)
        text = text.split(":")[0]
    return valid_ip(text)


class DockerParts:
    """Which entries of a container's log are no message of their own: Docker writes a message of more than 16 KB as several
    entries with the same time, and only the last one ends with a line feed. "parts" in an entry: the server sends the time of
    every beginning (watch.sh, collect.sh). Without it (older gates) the beginning of a message may be missing, so an entry
    without a line feed can be a later part and does not count."""

    def __init__(self) -> None:
        self.open: deque[str] = deque(maxlen=64)  # the times of the messages whose end has not come yet

    def continues(self, line: str) -> bool:
        if not line.startswith('{"log":'):
            return False
        try:
            d = json.loads(line)
            text, at = str(d["log"]), str(d["time"])[:40]
        except (ValueError, KeyError, RecursionError):
            return False
        if at in self.open:
            if text.endswith("\n"):
                self.open.remove(at)
            return True
        if at and not text.endswith("\n"):
            self.open.append(at)
            return not d.get("parts")
        return False


@_one_line("app", None)
def parse_app_line(line: str, host_tz: str, now: datetime) -> LogEvent | None:
    """A failed login of a self-hosted service: journal line, Docker JSON log line or Nextcloud log line."""
    if not APP_HINT.search(line):
        return None
    remote, whole, container, nextcloud = None, True, line.startswith('{"log":'), False
    if container:  # Docker json-file: {"log": "...", "stream": "stdout", "time": "..."}
        d = json.loads(line)
        msg, ts = _text(d.get("log")), _json_ts(d.get("time"))
        msg, whole = msg.rstrip("\r\n"), msg.endswith("\n")
        front = NEXTCLOUD_FRONT.match(msg)
        if front:
            nextcloud = True
            msg, remote, _ = _nextcloud(msg[front.end():])
        elif whole and QUOTE_END.search(msg):  # the end of an access log line - no login message ends like this
            return None
    elif line.startswith("{"):
        nextcloud = True
        msg, remote, ts = _nextcloud(line)
    else:
        ts = parse_syslog_ts(line, host_tz, now)
        tag = APP_TAG.match(line)
        msg = line[tag.end():] if tag else line
    for rx, kind, count in APP_RULES:
        m = None if container and kind in JOURNAL_ONLY or nextcloud and kind != "nextcloud_auth" else rx.match(msg)
        if not m:
            continue
        if kind == "nextcloud_auth" and remote:
            ip = remote
        elif "text" in rx.groupindex:
            named = [a for a in map(_app_ip, APP_PLACE[kind].findall(m.group("text"))) if a]
            if kind == "nextcloud_auth" and (len(set(named)) > 1 or not whole):
                return None
            ip = named[0] if named else None
        else:
            ip = _app_ip(m.group(1) or "")
        if not ip:
            return None
        ts, dated = _when(ts, now)
        sample = re.sub(r"\s+", " ", msg[:MAX_SCAN].strip())[:300]
        return LogEvent(ts, ip, kind, sample, extra={"count": count} if count > 1 else {}, dated=dated)
    return None


USER_FOLDER = re.compile("|".join(webpatterns.USER_FILES), re.I)
DAV_METHODS = {"PROPFIND", "PROPPATCH", "MKCOL", "MKCALENDAR", "MOVE", "COPY", "LOCK", "UNLOCK", "REPORT", "SEARCH", "PUT", "DELETE"}
EXPLOIT_PATHS = re.compile(
    r"(/\.env(?!\.(?:example|sample|dist|template)\b)(\.|$|\?|/)|/\.git/|/\.svn/|/\.hg/|/\.aws/|/\.ssh/|/\.htpasswd|/\.vscode/|/\.idea/|"
    r"/\.(bash_)?history|wp-config\.php(\.|~)|/vendor/phpunit|/cgi-bin/(?:(?!/cgi-bin/).)*\.(sh|cgi)|"
    r"/boaform|/HNAP1|/GponForm|/setup\.cgi|/shell\?|/actuator/(env|heapdump|gateway)|"
    r"/jmx-console|/(admin|backup|db|database|dump|sql|site|www)\.(sql|bak)$|"
    r"^/((backups?|old|bak|sql|db|tmp|temp)/)?(admin|backup|db|database|dump|sql|site|www)\.(zip|tar|tar\.gz|tgz|rar|7z)$|"
    r"/server-status|/(phpinfo|info|test|php_info)\.php|/docker-compose\.ya?ml|/containers/json|"
    r"/remote/fgt_lang|/dana-na/|/cgi-bin/luci|/mgmt/tm/|/geoserver/|/telescope/requests|"
    r"/_ignition/execute-solution|/autodiscover/autodiscover\.json[^ ]{0,200}?/(powershell|mapi|owa|ews|ecp)|/\.well-known/[^/]*\.php|"
    r"/wp-content/plugins/[^/]+/readme\.txt|^/(xampp|install)/|/etc/passwd|/hudson|/druid/index\.html|"
    r"/api/v1/pods|/debug/pprof|/_profiler|/sftp-config\.json|/aws\.yml|/config\.json\.bak)",
    re.I,
)
# sign-in pages of applications that may well be installed: there, a redirect to the next page is an ordinary answer
APP_PATHS = re.compile(r"/phpmyadmin(?!$)|/pma/|/myadmin/|/solr/admin|/console/login|/manager/html|/v2/_catalog|/remote/login|/global-protect/|/owa/auth/", re.I)
MAX_SCAN = 2048
INJECTION = re.compile("|".join(map(webpatterns.decoded, (
    *webpatterns.SPOKEN,
    # linear: what may be of any length (a tag) ends where the same pattern could start again
    r"\bwaitfor\s+delay\b|extractvalue\(|updatexml\(|'\s*or\s+'?\d+'?\s*=\s*'?\d|\bor\s+1\s*=\s*1\b|"
    r"(?<![?&\w])on(?:error|load)\s*=|<svg(?:(?!<svg)[^>])*\bon\w+=|document\.cookie(?!<_>+\w)|"
    r"\.\./\.\./|/proc/self/environ|php://(?:filter/|input(?!<_>+\w))|"
    r"file://[^/\s]{0,60}/(?:(?:etc|proc|root|var/log|var/www|flag)\b|[a-z]:[/\\]+(?:windows|boot\.ini))|"
    r"expect://|data://text|\$\{jndi:|\$\{(\$\{|env:(?:(?-i:[A-Z])|[^}]{0,60}:-)|lower:|upper:|::-)|"
    r"(?:wget|curl)\s\S{0,100}?[/.-][^|]{0,200}\|\s?(?:ba)?sh\b|base64\s+--?d\w*\s?\||`(wget|curl|id|uname)|"
    r"\$\((wget|curl|id|uname|cat)|(?:cmd\.exe|/bin/(?:ba)?sh)(?!<_>+[a-z])|(?:base64_decode|\beval|\bsystem|shell_exec|passthru)\((?!s?\))|"
    r"(?:\]|[?&](?:f|fn|func|function|callback|cmd|command))=(?:shell_exec|passthru)(?=&|$)|/invokefunction\b|"  # the name of a function as a value
    r"eval-stdin\.php|\bnc\s+-e\b|allow_url_include|auto_prepend_file|169\.254\.169\.254|"
    r"metadata\.google\.internal|class\.module\.classloader|\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\d+\*\d+\}|"
    r"<!entity|<!doctype(?:(?!<!doctype)[^>])*\bsystem\b|\[\$(ne|gt|lt|regex|where|nin)\]|\{\s*\"\$(ne|gt|where|regex)\"|"
    r"__proto__|constructor\[prototype\]|\r\n(set-cookie|location|content-length)\s*:|"
    r"\.\.[/\\](etc|windows|boot\.ini|proc|var/log)|%c0%ae|%252e%252e|\.\.;/|/\.\.\\",
))), re.I)
SCANNER_UA = re.compile(
    r"(sqlmap|nikto|nuclei|masscan|zgrab|zmap|nmap|wpscan|dirbuster|gobuster|feroxbuster|ffuf|wfuzz|acunetix|"
    r"nessus|openvas|qualys|netsparker|burpcollaborator|whatweb|jaeles|arachni|skipfish|w3af|commix|xsstrike|"
    r"dalfox|joomscan|droopescan|censysinspect|expanse|internet-measurement|l9explore|l9tcpid|"
    r"nmap scripting engine|fuzz faster|hydra|medusa|zgrab|httpx - open-source|projectdiscovery|"
    r"mozi\.|morfeus|hello,? world|xfa1|test-bot|keydrop|odin\.|netcraft)",
    re.I,
)
AI_CRAWLER_UA = re.compile(
    r"(GPTBot|ChatGPT-User|OAI-SearchBot|ClaudeBot|Claude-Web|Claude-User|Claude-SearchBot|anthropic-ai|CCBot|"
    r"PerplexityBot|Perplexity-User|Bytespider|Amazonbot|cohere-ai|cohere-training-data-crawler|Diffbot|"
    r"ImagesiftBot|Omgilibot|Omgili|FacebookBot|meta-externalagent|meta-externalfetcher|YouBot|Timpibot|AI2Bot|"
    r"Ai2Bot-Dolma|Scrapy|img2dataset|Kangaroo Bot|Sidetrade indexer|webzio-extended|PanguBot|"
    r"Google-CloudVertexBot|DuckAssistBot|MistralAI-User|iaskspider|ICC-Crawler|Brightbot|QualifiedBot|"
    r"VelenPublicWebCrawler|Webzio|TikTokSpider|PetalBot|SemrushBot-OCOB|NovaAct|Manus)",
    re.I,
)
WEB_LOGIN_PATHS = re.compile(r"(/wp-login\.php|/xmlrpc\.php|/user/login|/administrator/index\.php|/admin/login)", re.I)
# any application's login/auth endpoint: repeated 401/403 answers there are password guessing / credential stuffing
AUTH_PATHS = re.compile(r"(login|log-in|signin|sign-in|sign_in|auth|session|token|oauth|account|password|/admin)", re.I)
BAD_METHODS = {"TRACE", "TRACK", "CONNECT", "DEBUG"}
# access log line (nginx, Apache, Traefik): [<server name>] <address> - <user> [<date>] "<request>" <status> <bytes> "<referer>" "<agent>"
WEB_DATE = re.compile(r' \[([^\[\]"]{1,64})\] "')  # a quote inside the user name has a backslash in front
_IN_QUOTES = r'[^"\\]*(?:\\.[^"\\]*)*'  # up to the closing quote: a quote inside has a backslash in front (Apache, JSON)
WEB_QUOTED = re.compile(_IN_QUOTES)
WEB_FIELD = re.compile(f'"{_IN_QUOTES}(?:"|\\\\?$)', re.S)
JSON_CHARS = re.compile(r'"(?:[^"\\]|\\u[0-9a-fA-F]{4}|\\[^u])*')
WEB_STATUS = re.compile(r'" ([0-9]{3})(?: \S+ "|(?= |$))')
# For a JSON line that is not whole: its first fields, in the order Caddy and ModSecurity write them. All others are found by
# their name in quotes behind a comma or bracket - a quote that belongs to a text has a backslash in front.
_JSON_STR = f'"({_IN_QUOTES})'
CADDY_HEAD = re.compile(r'\{"level":"\w*","ts":"?([^",]{1,40})"?,"logger":"[^"\\]{0,100}","msg":"[^"\\]{0,100}","request":\{"remote_ip":"([^"]{1,60})"'
                        r'(?:,"remote_port":"\d*")?(?:,"client_ip":"([^"]{1,60})")?,')
WAF_HEAD = re.compile(r'\{"transaction":\{(?:"client_ip":"([^"]{1,60})","time_stamp":"([^"]{1,40})"|'
                      r'"time":"([^"]{1,60})","transaction_id":"[^"]{0,60}","remote_address":"([^"]{1,60})")')
WAF_RULE = re.compile(r'(?:"ruleId":|\[id \\)"([0-9]{1,9})\\?"')


WAF_SCORE_RULES = {"949110", "980130", "980170", "959100"}  # CRS anomaly evaluation / correlation rules
WAF_BODY_RULES = {"109010", "200002", "200003", "200004", "200005", "200007"}  # too large, too many values or not readable (remediation.playbooks)
WAF_HTML_RULES = {"941100", "941130", "941160", "941170", "941180"}  # tags, comments and pasted pictures
WAF_HTML_ACTIVE = re.compile(r"!ENTITY|data:(?://|;|text/(?:html|plain))|formaction|document\.(?:cookie|write)|window\.location", re.I)  # they match this as well: no editor writes it


def _rule_id(v: Any) -> str:
    """The number of a rule. 1942100 is NovaShield's answer to many hits of rule 942100, 1109010 what 109010 is where the WAF only
    detects (remediation.playbooks): these are named."""
    m = re.fullmatch(r"1(9[0-9]{5}|109010)|([0-9]{1,9})", str(v))
    return (m.group(1) or m.group(2)) if m else ""


def _status(v: Any) -> int:
    return int(v) if re.fullmatch(r"[1-9][0-9]{2}", str(v)) else 0


def _json_field(line: str, name: str) -> str:
    """The text with this name in a JSON line that is not whole (of a list: its first one)."""
    m = re.search(f'[,{{]"{name}":\\[?{_JSON_STR}', line)
    return _json_text(m.group(1)) if m else ""


def _json_status(line: str, name: str) -> int:
    m = re.search(f'[,{{]"{name}":([0-9]{{3}})[,}}]', line)
    return _status(m.group(1)) if m else 0


def _json_text(text: str) -> str:
    try:
        return _text(json.loads(f'"{text}"'))
    except ValueError:  # it ends inside an escape
        return text


def _part(d: Any, key: str) -> dict[str, Any]:
    v = d.get(key) if isinstance(d, dict) else None
    return v if isinstance(v, dict) else {}


def parse_waf_entry(d: dict[str, Any], now: datetime, host_tz: str = "+0000") -> tuple[LogEvent | None, dict[str, Any] | None]:
    """ModSecurity JSON audit log entry (libmodsecurity 3 and mod_security 2 formats).

    Only transactions the WAF blocked or whose anomaly score crossed the threshold count as attacks - CRS also logs
    low-score notices (e.g. a numeric Host header) for ordinary visitors.
    """
    t = _part(d, "transaction")
    if "client_ip" in t:  # libmodsecurity 3 (nginx)
        ip = valid_ip(str(t.get("client_ip", "")))
        req = _part(t, "request")
        method, uri = _text(req.get("method")), _text(req.get("uri"))
        code = _status(_part(t, "response").get("http_code"))
        refused = code == 403 and _part(t, "producer").get("secrules_engine") != "DetectionOnly"  # (otherwise the application's own answer)
        many = "messages" not in t  # left out by NovaShield's rule for entries that would get very long
        msgs = [(_rule_id(_part(m, "details").get("ruleId")), _text(m.get("message"))) for m in t.get("messages") or [] if isinstance(m, dict)]
        crs, found = _part(t, "producer").get("components"), [_text(_part(m, "details").get("data")) for m in t.get("messages") or [] if isinstance(m, dict)]
        try:
            ts = datetime.strptime(" ".join(str(t.get("time_stamp", "")).split()), "%a %b %d %H:%M:%S %Y")
            ts = ts.replace(tzinfo=_tz(host_tz)).astimezone(timezone.utc).replace(tzinfo=None)
        except (ValueError, OverflowError):
            ts = None
    else:  # mod_security 2 (Apache)
        ip = valid_ip(str(t.get("remote_address", "")))
        req = _part(d, "request")
        rl = _text(req.get("request_line")).split(" ")
        method, uri = rl[0], (rl[1] if len(rl) > 1 else "")
        code, said = _status(_part(d, "response").get("status")), [_text(x) for x in _part(d, "audit_data").get("messages") or []]
        denied = next((x for x in (re.match(r"(?:Access denied|Request body .{1,100} Deny) with code \(?([1-5][0-9]{2})\b", m) for m in said) if x), None)
        code = code or (int(denied.group(1)) if denied else 0)  # an entry with its messages has no status
        refused, many = code == 403, d.get("audit_data") == {} and _status(_part(d, "response").get("status")) > 0  # that rule adds the answer
        msgs, crs, found = [], _part(d, "audit_data").get("producer"), re.findall(r'\[data "([^"]*)', " ".join(said))
        for m in said:
            if re.match(r'Rule [0-9a-f]+ \[id "', m):
                continue  # the engine gave up on this rule: that is no hit
            rid = re.search(r'\[id "([0-9]{1,9})"\]', m)
            txt = re.search(r'\[msg "([^"]*)"\]', m)
            size = "larger than the configured limit" in m and not rid  # said by the engine itself, not by a rule
            msgs.append((_rule_id(rid.group(1)) if rid else "109010" if size else "", txt.group(1) if txt else m[:120].strip()))
        try:
            ts = datetime.strptime(str(t.get("time", "")).split(".")[0] + " " + str(t.get("time", "")).split(" ")[-1], "%d/%b/%Y:%H:%M:%S %z")
            ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
        except (ValueError, OverflowError):
            ts = None
    if not ip:
        return None, None
    ts, dated = _when(ts, now)
    ua = next((_text(v) for k, v in _part(req, "headers").items() if str(k).lower() == "user-agent"), "")[:MAX_SCAN]
    info = {"ip": ip, "ts": ts, "dated": dated, "status": code, "waf": True, "ua": ua, "method": method, "url": uri[:MAX_SCAN]}
    exceeded, unread = many or any(rid in WAF_SCORE_RULES for rid, _ in msgs), any(rid in WAF_BODY_RULES for rid, _ in msgs)
    if not (exceeded or unread or refused and msgs):
        return None, info
    if many:
        msgs = [("", "too many hits to list")]
    # each once: some rules write a message for every field they match
    reasons = list(dict.fromkeys(m for rid, m in msgs if rid not in WAF_SCORE_RULES | {"920350"} and m))[:3]  # 920350: numeric Host header (noise)
    rules = list(dict.fromkeys(rid for rid, _ in msgs if rid and rid not in WAF_SCORE_RULES))[:6]
    # HTML somebody saves. Only with the rules of CRS 3: there scripts and event handlers hit others as well, those of CRS 4 for them belong to
    # a higher paranoia. (An entry of nginx that does not name its CRS was shortened by a collector of 0.6.3 or before: it counts)
    html = method not in ("GET", "HEAD") and "OWASP_CRS/3" in str(crs) and not any(WAF_HTML_ACTIVE.search(x.partition(" found within ")[0]) for x in found)
    # That, PUT, DELETE, WebDAV, an unusual header: no attack by itself, also where it is refused (the collector keeps 30 messages of a long
    # entry, what followed is unknown. A message without a number is the engine's own, about a body it cannot read)
    hits = {rid for rid, _ in msgs if rid} - WAF_SCORE_RULES - WAF_BODY_RULES
    ordinary = bool(hits) and len(msgs) < 30 and all(rid.startswith(("911", "920")) or html and rid in WAF_HTML_RULES for rid in hits)
    kind = "waf_body" if unread and not exceeded else "waf_protocol" if ordinary else "waf_block" if refused else "waf_alert"
    said = "refused: " if refused and kind == "waf_protocol" else ""  # (the application can answer 403 as well)
    answer = f" -> {code}" if code else ""  # (what Apache writes about a hit has no status)
    sample = f"{method} {uri[:160]}{answer} [{', '.join(rules)}] {said}{'; '.join(reasons)}"[:400]
    return LogEvent(ts, ip, kind, sample, status=code, dated=dated), info


def _waf_entry(line: str) -> dict[str, Any]:
    """The WAF entry in a line. One that is not whole has the numbers of the rules it still names, without their texts."""
    try:
        return json.loads(line)
    except ValueError:
        m = WAF_HEAD.match(line)
    if not m:
        return {}
    rules = WAF_RULE.findall(line)
    if m.group(1):
        return {"transaction": {"client_ip": m.group(1), "time_stamp": m.group(2), "request": {"method": _json_field(line, "method"), "uri": _json_field(line, "uri")},
                                "response": {"http_code": _json_status(line, "http_code")}, "messages": [{"details": {"ruleId": r}} for r in rules]}}
    return {"transaction": {"time": m.group(3), "remote_address": m.group(4)}, "request": {"request_line": _json_field(line, "request_line")},
            "response": {"status": _json_status(line, "status")}, "audit_data": {"messages": [f'[id "{r}"] [msg ""]' for r in rules]}}


def _caddy_time(v: Any) -> datetime | None:
    """Caddy's ts: seconds since 1970, or an ISO time if the log format says so."""
    try:
        return datetime.fromtimestamp(float(v), timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError, OSError, TypeError):
        return _json_ts(v)


def _caddy_request(line: str) -> dict[str, Any] | None:
    try:
        d = json.loads(line)
    except ValueError:
        m = CADDY_HEAD.match(line)
        return m and {"ip": valid_ip(m.group(3) or m.group(2)), "time": _caddy_time(m.group(1)), "method": _json_field(line, "method"), "path": _json_field(line, "uri"),
                      "status": _json_status(line, "status"), "ua": _json_field(line, "User-Agent"), "ref": _json_field(line, "Referer"),
                      "user": _json_field(line, "user_id")}
    req = _part(d, "request")

    def header(name: str) -> str:
        v = _part(req, "headers").get(name)
        return _text(v[0] if isinstance(v, list) and v else v or "")

    return {"ip": valid_ip(str(req.get("client_ip") or req.get("remote_ip") or "")), "time": _caddy_time(d.get("ts")),
            "method": _text(req.get("method")), "path": _text(req.get("uri")), "status": _status(d.get("status")),
            "ua": header("User-Agent"), "ref": header("Referer"), "user": _text(d.get("user_id"))}


def _shorter_fields(line: str) -> str:
    """An access log line in which no field is longer than FIELD_MAX: user name, request, referer and user agent."""
    m = WEB_DATE.search(line)
    if not m:
        return line
    cut = lambda f: f.group() if len(f.group()) <= FIELD_MAX else f.group()[:FIELD_MAX].rstrip("\\") + '"'  # noqa: E731
    return line[: m.start()][:FIELD_MAX] + line[m.start(): m.end() - 1] + WEB_FIELD.sub(cut, line[m.end() - 1:])


def _shorter_text(m: re.Match) -> str:
    """A text of a JSON line, not longer than FIELD_MAX and not cut inside an escape: the line stays complete."""
    return m.group() if len(m.group()) <= FIELD_MAX else JSON_CHARS.match(m.group(), 0, FIELD_MAX).group() + '"'


def _clf_time(text: str) -> datetime | None:
    """08/Dec/2026:11:58:00 +0000 - or, as some log formats have it, with parts of a second, an ISO time or seconds since 1970."""
    try:
        return datetime.strptime(re.sub(r"(:\d\d)\.\d+", r"\1", text), "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError, OverflowError):
        return _caddy_time(text)


def _clf_client(head: str) -> tuple[str | None, str]:
    """(address, user name) from what stands in front of the date: the address is the word before the first "-" field.
    Some formats put the server name in front of it, syslog the time, the server and the program. Everything after the "-" is
    the user name, which a client chooses."""
    words = head.split(" ", 10)
    if len(words) == 3:
        return valid_ip(words[0]), words[2]
    for i in range(1, min(len(words), 10)):
        if words[i] == "-":
            return valid_ip(words[i - 1]), " ".join(words[i + 1:])
    return None, ""


def _clf_request(line: str) -> dict[str, Any] | None:
    m = WEB_DATE.search(line)
    if not m:
        return None
    ip, user = _clf_client(line[: m.start()])
    if not ip:
        return None

    def quoted(pos: int) -> tuple[str, int]:
        end = WEB_QUOTED.match(line, pos).end()
        return re.sub(r'\\(["\\])', r"\1", line[pos:min(end, pos + FIELD_MAX)]), end

    request, end = quoted(m.end())
    status, ref, ua = 0, "", ""  # a line that ends inside the request has no status: the request still counts
    st = WEB_STATUS.match(line, end)
    if st:
        status = int(st.group(1))
        if st.group(0).endswith(' "'):
            ref, end = quoted(st.end())
            if line.startswith('" "', end):
                ua, _ = quoted(end + 3)
    request, ref = ("" if v == "-" else v for v in (request, ref))  # "-": the connection brought no request (Apache, 408)
    parts = request.split() or [""]  # the URL may contain spaces, and more than one can stand in front of it
    url = " ".join(parts[1:-1] if parts[-1].startswith("HTTP/") else parts[1:])
    return {"ip": ip, "time": _clf_time(m.group(1)), "method": parts[0], "path": url or request, "status": status,
            "ua": ua, "ref": ref, "user": "" if user == "-" else user}


@_one_line("web", (None, None))
def parse_web_line(line: str, now: datetime, host_tz: str = "+0000", after: datetime | None = None) -> tuple[LogEvent | None, dict[str, Any] | None]:
    """Return (attack event or None, request info for rate/404 accounting).

    after: an access log line that is not newer was counted before and is not looked at any further."""
    if line.startswith('{"transaction"'):
        return parse_waf_entry(_waf_entry(line), now, host_tz)
    r = _caddy_request(line) if line.startswith("{") else _clf_request(line)
    if not r or not r["ip"]:
        return None, None
    ts, dated = _when(r["time"], now)
    if after is not None and ts <= after:
        return None, None
    ip, status, user = r["ip"], r.get("status", 0), r.get("user", "")
    method, path, ua = r["method"][:MAX_SCAN], r["path"][:MAX_SCAN], r.get("ua", "")[:MAX_SCAN]  # the patterns never see more
    decoded = unquote_plus(unquote_plus(path))[:MAX_SCAN]
    # rejected login *submissions* only: apps polling a session endpoint while logged out also get 401 on GET
    info = {"ip": ip, "ts": ts, "dated": dated, "status": status, "ua": ua, "ref": r.get("ref", "")[:300], "method": method, "url": path, "path": path[:300], "user": user[:128],
            "auth": method in ("POST", "PUT", "PATCH") and status in (401, 403) and bool(AUTH_PATHS.search(decoded.split("?")[0]))}
    kind = _web_kind(method, path, decoded, ua, status)
    sample = f'{method[:200]} {path[:200]} -> {status} "{ua[:80]}"'
    return LogEvent(ts, ip, kind, sample, status=status, dated=dated) if kind else None, info


def _file_of(url: str) -> str:
    """The path of a URL as web servers look it up: decoded, without "..", "." and double slashes."""
    path = unquote_plus(unquote_plus(url.split("?", 1)[0]))
    return re.sub("^/+", "/", posixpath.normpath("/" + path)) + ("/" if path.endswith(("/", "/.", "/..")) else "")


def _web_kind(method: str, path: str, decoded: str, ua: str, status: int) -> str:
    """What kind of attack one request is ("" = none)."""
    # binary / foreign protocol on the HTTP port (TLS ClientHello, SSH banner, RDP cookie ...), odd methods, open-proxy tests
    first = method or path
    if first.startswith("\\x") or first.startswith("SSH-") or "mstshash" in path or method in BAD_METHODS or re.match(r"^https?://", path, re.I):
        return "web_probe"
    if INJECTION.search(decoded) or INJECTION.search(path) or INJECTION.search(ua) or (method and not re.match(r"^[A-Z]{3,10}$", method)):
        return "web_injection"
    if SCANNER_UA.search(ua):
        return "web_scanner"
    if not (200 <= status < 300 or status == 304) and method not in DAV_METHODS:
        file = _file_of(path)  # what follows it stays: "backup.sql?token=..." is the download of an application
        if not USER_FOLDER.match(file) and (EXPLOIT_PATHS.search(decoded) or EXPLOIT_PATHS.search(file + "".join(path.partition("?")[1:])) or
                                            status not in (302, 303, 307) and APP_PATHS.search(decoded)):
            return "web_exploit"
    if AI_CRAWLER_UA.search(ua):
        return "web_ai_crawler"
    if method == "POST" and WEB_LOGIN_PATHS.search(decoded):
        return "web_bruteforce"
    return ""


# refused requests of one source within five minutes: event, from how many on, what the event says (a few typos and dead links are normal)
RATES = {"web_404": (20, "x 404"), "web_errors": (30, "x 400/403/405"), "web_auth_fail": (5, "rejected logins (401/403)")}


def rate_kind(info: dict[str, Any]) -> str:
    """Which of these a request counts for ("" = none). A share is asked for files that do not exist all the time (macOS: ._name), and
    a server that takes no WebDAV, or whose WAF refuses such methods with 403, refuses every request of such a program."""
    if info.get("method") in DAV_METHODS | {"PATCH"} and info["status"] != 401:
        return ""
    return "web_auth_fail" if info.get("auth") else "web_404" if info["status"] == 404 else "web_errors" if info["status"] in (400, 403, 405) else ""


def parse_log_batch(ssh_lines: list[str], web_lines: list[str], host_tz: str, now: datetime,
                    ssh_cursor: float, web_cursor: float, flood_threshold: int = 1500,
                    window_s: float = 300, cursors: dict[str, float] | None = None,
                    own_probe: Callable[[str, datetime, str, str, str], bool] | None = None,
                    app_lines: Iterable[str] = (),
                    traffic: Callable[[dict[str, Any]], None] | None = None,
                    trap: Any = None,
                    brought: Callable[[str, LogEvent | None, dict[str, Any] | None], bool] = lambda *line: False) -> tuple[list[LogEvent], float, float]:
    """Parse collected log tails. Returns (events, new_ssh_cursor, new_web_cursor).

    WAF audit entries have their own cursor (cursors["waf"], read and updated in place): they carry the same
    timestamps as the access log lines of the same requests, so a shared cursor would skip them.
    own_probe(ip, ts, user_agent, url, method): True for NovaShield's own scan requests - they count for nothing. It is
    asked once for every new line: it counts them.
    app_lines: logins of self-hosted services (mail, Proxmox, Nextcloud ...) - own cursor cursors["app"].
    traffic(info): called with every new access log request (the cross-address statistics of novashield.botnet).
    trap: a traps.Lookup that recognizes bait logins and fake files.
    brought(log, event, request info): True for a line the live stream has counted already. Asked once for every new line.
    """
    events: list[LogEvent] = []
    floor = now - timedelta(hours=24)
    ssh_after = max(datetime.fromtimestamp(ssh_cursor, timezone.utc).replace(tzinfo=None), floor) if ssh_cursor else floor
    web_after = max(datetime.fromtimestamp(web_cursor, timezone.utc).replace(tzinfo=None), floor) if web_cursor else floor
    max_ssh, max_web = ssh_after, web_after
    waf_cursor = float((cursors or {}).get("waf", 0) or 0)
    waf_after = max(datetime.fromtimestamp(waf_cursor, timezone.utc).replace(tzinfo=None), floor) if waf_cursor else floor
    max_waf = waf_after
    # a line without a usable time is left to the live stream: here it would count again at every probe
    for line in ssh_lines:
        if line.startswith("#"):
            continue
        ev = parse_ssh_line(line, host_tz, now)
        if ev and ev.dated and ev.ts > ssh_after:
            max_ssh = max(max_ssh, ev.ts)
            if brought("ssh", ev, None):
                continue
            events.append(ev)
            hit = trap.line(ev, line, "SSH login") if trap is not None else None
            if hit:
                events.append(hit)
    refused: dict[tuple[str, str], list[datetime]] = defaultdict(list)
    per_ip_req: dict[str, list[datetime]] = defaultdict(list)
    for line in web_lines:
        if line.startswith("#"):
            continue
        ev, info = parse_web_line(line, now, host_tz, web_after)
        if not info or not info["dated"]:
            continue
        waf = info.get("waf")
        if info["ts"] <= (waf_after if waf else web_after):
            continue
        if waf:
            max_waf = max(max_waf, info["ts"])
        else:
            max_web = max(max_web, info["ts"])
        if brought("web", ev, info):
            continue
        if own_probe is not None and info.get("ua") and own_probe(info["ip"], info["ts"], info["ua"], info["url"], info["method"]):
            continue  # NovaShield's own scan request: moves the cursor, counts for nothing
        if waf:  # the access log already counts the same request for 404/error/flood statistics
            if ev:
                events.append(ev)
            continue
        if ev:
            events.append(ev)
        hit = trap.web(info) if trap is not None else None
        if hit:
            events.append(hit)
        kind = rate_kind(info)
        if kind:
            refused[kind, info["ip"]].append(info["ts"])
        per_ip_req[info["ip"]].append(info["ts"])
        if traffic is not None:
            traffic(info)
    events += aggregate_web(refused, per_ip_req, flood_threshold, window_s)
    to_epoch = lambda d: d.replace(tzinfo=timezone.utc).timestamp()  # noqa: E731
    app_cursor = float((cursors or {}).get("app", 0) or 0)
    app_after = max(datetime.fromtimestamp(app_cursor, timezone.utc).replace(tzinfo=None), floor) if app_cursor else floor
    max_app, parts = app_after, DockerParts()
    for line in app_lines:
        if line.startswith("#") or parts.continues(line):
            continue
        ev = parse_app_line(line, host_tz, now)
        if ev and ev.dated and ev.ts > app_after:
            max_app = max(max_app, ev.ts)
            if brought("app", ev, None):
                continue
            events.append(ev)
            hit = trap.line(ev, line, "login to a service") if trap is not None else None
            if hit:
                events.append(hit)
    if cursors is not None:
        cursors["waf"] = to_epoch(max_waf)
        cursors["app"] = to_epoch(max_app)
    return events, to_epoch(max_ssh), to_epoch(max_web)


def _bursts(stamps: list[datetime], limit: int, window_s: float) -> tuple[int, datetime]:
    """(how many of these moments lie in a window of this length that has at least so many of them, the last of those). A report
    can cover a day: what is spread over it is no burst."""
    stamps.sort()
    first = done = n = 0
    for i, t in enumerate(stamps):
        while (t - stamps[first]).total_seconds() > window_s:
            first += 1
        if i + 1 - first >= limit:
            n += i + 1 - max(first, done)
            done = i + 1
    return n, stamps[done - 1]


def aggregate_web(refused: dict[tuple[str, str], list[datetime]], per_ip_req: dict[str, list[datetime]], flood_threshold: int,
                  window_s: float) -> list[LogEvent]:
    """Bursts of refused requests (event, source -> their times) and floods, by the time of the log lines."""
    events = []
    for (kind, ip), stamps in refused.items():
        limit, what = RATES[kind]
        n, last = _bursts(stamps, limit, window_s)
        if n:
            events.append(LogEvent(last, ip, kind, f"{n} {what}", extra={"count": n}))
    for ip, stamps in per_ip_req.items():
        stamps.sort()
        # sliding window: max requests within window_s
        j, best = 0, 0
        for i, t in enumerate(stamps):
            while (t - stamps[j]).total_seconds() > window_s:
                j += 1
            best = max(best, i - j + 1)
        if best >= flood_threshold:
            events.append(LogEvent(stamps[-1], ip, "web_flood", f"{best} requests in {int(window_s)}s"))
    return events


# =========================================================================== protection lists

PRIVATE = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
    "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "::/128")]


def _nets(items: Iterable[str]) -> list[IPNet]:
    out = []
    for it in items:
        net = net_obj(it)
        if net is not None:
            out.append(net)
    return out


class NetSet:
    """Networks as sorted ranges: one lookup tells whether an address or a network touches any of them."""

    def __init__(self, nets: Iterable[IPNet]) -> None:
        self.ranges: dict[int, tuple[list[int], list[int]]] = {4: ([], []), 6: ([], [])}
        for lo, hi, v in sorted((int(n.network_address), int(n.broadcast_address), n.version) for n in nets):
            starts, ends = self.ranges[v]
            if ends and lo <= ends[-1] + 1:
                ends[-1] = max(ends[-1], hi)
            else:
                starts.append(lo)
                ends.append(hi)

    def touches(self, net: IPNet) -> bool:
        starts, ends = self.ranges[net.version]
        i = bisect_right(starts, int(net.broadcast_address)) - 1
        return i >= 0 and ends[i] >= int(net.network_address)

    def cut(self, net: IPNet) -> list[IPNet]:
        """What is left of a network without the parts in these ranges."""
        starts, ends = self.ranges[net.version]
        at, last, out, address = int(net.network_address), int(net.broadcast_address), [], type(net.network_address)
        for i in range(max(0, bisect_right(starts, at) - 1), bisect_right(starts, last)):
            if at < starts[i]:
                out += ipaddress.summarize_address_range(address(at), address(starts[i] - 1))
            at = max(at, ends[i] + 1)
        return out + (list(ipaddress.summarize_address_range(address(at), address(last))) if at <= last else [])


def protected_entries(db: Session, settings: dict[str, Any]) -> list[tuple[IPNet, str]]:
    """Every network the Active Shield never blocks, with the reason shown in the UI."""
    out: list[tuple[IPNet, str]] = [(n, "on the allowlist") for n in _nets(settings.get("shield_allowlist") or [])]
    if settings.get("shield_protect_private", True):
        out += [(n, "private or special address range") for n in PRIVATE]
    out += [(n, "CDN / proxy range") for n in _nets(CDN_RANGES)]
    out += own_entries(db)
    out += crawlers.entries(db, settings)
    if settings.get("shield_allowlist_admin_ips", True):
        cutoff = utcnow() - timedelta(days=30)
        for u in db.query(User).filter(User.last_login >= cutoff, User.role == "admin").all():
            n = single_host_net(u.last_login_ip)
            if n is not None:
                out.append((n, "recent sign-in of an admin"))
    return out


def own_entries(db: Session) -> list[tuple[IPNet, str]]:
    """NovaShield's own addresses (its scans must never block NovaShield or, over IPv6, its whole network) and those
    of the systems it manages. What a single server reports about NovaShield's address, or only the DNS says about a
    system's, is not enough to get here without an admin."""
    hosts, said = selfaddr.host_rows(db), selfaddr.answers(db)
    out = selfaddr.own_networks() + selfaddr.confirmed_networks(hosts, said)
    for h in hosts:
        nets = (single_host_net(a) for a in selfaddr.system_addresses(h))
        out += [(n, f"address of your system {h.name}") for n in nets if n is not None]
        out += [(n, f"address of your system {h.name}, confirmed by an admin") for n in selfaddr.dns_networks(h) if said.get(str(n))]
    return out


def protected_networks(db: Session, settings: dict[str, Any]) -> list[IPNet]:
    return [n for n, _ in protected_entries(db, settings)]


def protected_reason(ip: str, entries: list[tuple[IPNet, str]]) -> str:
    """Why an address or network is never blocked ("" if it is not protected)."""
    target_net = net_obj(ip) if "/" in str(ip) else single_host_net(ip)
    if target_net is None:
        return "not a clean address"
    for n, why in entries:
        if target_net.version == n.version and target_net.overlaps(n):
            return why
    return ""


def is_protected(ip: str, nets: list[IPNet]) -> bool:
    """An address - or a network ("addr/prefix") that touches any protected network - is never blocked."""
    if "/" in str(ip):
        net = net_obj(ip)
        return net is None or any(net.version == n.version and net.overlaps(n) for n in nets)
    addr = ip_obj(ip)
    if addr is None:
        return True  # not a clean address: never act on it
    return any(addr.version == n.version and addr in n for n in nets)


def ipv6_prefix(settings: dict[str, Any] | None) -> int:
    try:
        p = int((settings or {}).get("shield_ipv6_prefix", 64) or 128)
    except (TypeError, ValueError):
        p = 64
    return p if p in (48, 56, 64) else 128


def threat_key(ip: str, settings: dict[str, Any] | None = None) -> tuple[str, int]:
    """(key, prefix) under which an attacker address is scored: IPv6 per /64 (configurable), IPv4 per address.
    One host on IPv6 gets a whole /64 and can use a new address for every request."""
    addr = ip_obj(ip)
    if addr is None or addr.version == 4:
        return ip, 0
    p = ipv6_prefix(settings)
    if p >= 128:
        return str(addr), 0
    return str(ipaddress.ip_network(f"{addr}/{p}", strict=False).network_address), p


def target(t: "ThreatIP") -> str:
    """What a threat entry blocks: the address, or its network."""
    return f"{t.ip}/{t.prefix_len}" if t.prefix_len else t.ip


def threats_of(db: Session, ip: str) -> "list[ThreatIP]":
    """Every entry an address belongs to: its own one and those of its IPv6 networks. The blocked ones first, of these the largest."""
    addr = ip_obj(ip)
    if addr is None:
        return []
    nets = [ipaddress.ip_network(f"{addr}/{p}", strict=False) for p in (64, 56, 48)] if addr.version == 6 else []
    rows = db.query(ThreatIP).filter(or_(ThreatIP.ip == str(addr), *(and_(ThreatIP.ip == str(n.network_address), ThreatIP.prefix_len == n.prefixlen) for n in nets)))
    return sorted(rows, key=lambda t: (t.status != "blocked", t.prefix_len or 128))


def find_threat(db: Session, ip: str) -> "ThreatIP | None":
    """The threat entry that says how an address is treated: its own one, or the one of its IPv6 network."""
    return next(iter(threats_of(db, ip)), None)


def rows_of(query: Any, column: Any, what: str, most: int) -> list[Any]:
    """The first rows of a query about an address, or about any address of the IPv6 network that target() names. Addresses are stored
    as text: the database only compares the part that all of a network begin with, which ends at the first group of zeros."""
    if "/" not in what:
        return query.filter(column == what).limit(most).all()
    net = ipaddress.ip_network(what)
    groups = [int(g, 16) for g in net.network_address.exploded.split(":")[:net.prefixlen // 16]]
    start = "".join(f"{g:x}:" for g in groups[:(groups + [0]).index(0)])
    rows = query.filter(column >= start, column < start[:-1] + ";").limit(5000)
    return [r for r in rows if (a := ip_obj(getattr(r, column.key))) is not None and a in net][:most]


def block_target(db: Session, ip: str, settings: dict[str, Any]) -> str:
    """What a block of this address by hand or by the AI covers: for IPv6 the network an attacker is counted by - unless something
    that is never blocked lies in it as well: then the address alone."""
    key, p = threat_key(ip, settings)
    if not p:
        return key
    net = f"{key}/{p}"
    return ip if ip != key and (is_protected(net, protected_networks(db, settings)) or selfaddr.open_question(db, net)) else net


def block(db: Session, target_: str, hours: float, note: str) -> str:
    """Blocks what block_target() says, in the entry the attacker is counted in. A block that lasts longer stays as it is - for a
    shorter one somebody unblocks first - and the answer says so (otherwise "")."""
    key, _, p = target_.partition("/")
    until = utcnow() + timedelta(hours=hours)
    t = db.query(ThreatIP).filter(ThreatIP.ip == key).first()
    if t is not None and t.status == "blocked" and target(t) == target_ and (t.blocked_until is None or t.blocked_until > until):
        return f"{target_} stays blocked " + (f"until {t.blocked_until:%Y-%m-%d %H:%M} UTC, as before" if t.blocked_until else "without an end, as before")
    if t is None:
        t = ThreatIP(ip=key, score=0, kinds={}, host_ids=[])
        db.add(t)
    t.prefix_len, t.status, t.source, t.note = int(p or 0), "blocked", "manual", note
    t.blocked_until = until
    t.block_count = (t.block_count or 0) + 1
    return ""


def unblock(db: Session, ip: str, actor: str) -> list[str]:
    """Afterwards nothing blocks this address any more: neither its own entry nor one of its IPv6 networks. Says what was blocked."""
    lifted = [t for t in threats_of(db, ip) if t.status == "blocked"]
    for t in lifted:
        t.status, t.score, t.blocked_until, t.note = "observed", 0.0, None, f"unblocked by {actor}"
    return [target(t) for t in lifted]


# =========================================================================== scoring & decisions


def decayed(score: float, last: datetime, now: datetime, half_life_h: float) -> float:
    if not last or half_life_h <= 0:
        return score
    hours = max(0.0, (now - last).total_seconds() / 3600)
    return score * 0.5 ** (hours / half_life_h)


@dataclass
class IngestResult:
    touched: set[str] = field(default_factory=set)
    logins: list[LogEvent] = field(default_factory=list)
    suspicious: list[str] = field(default_factory=list)
    attack_events: int = 0
    lines: int = 0  # log lines the report was too long for
    skipped: int = 0  # sources it was too long for
    waiting: int = 0  # new sources beyond NEW_SOURCES_HOUR: only remembered with their points
    networks: Counter = field(default_factory=Counter)  # ... and the networks they lie in
    unlisted: int = 0  # events beyond EVENT_ROWS_HOUR: they count, but are not listed

    def note(self) -> str:
        """What a report was too long for, in one line for the server's page ("" = everything was read)."""
        parts = [f"{self.lines:,} log lines"] * bool(self.lines) + [f"{self.skipped:,} source addresses"] * bool(self.skipped)
        cut = (f"The last report was longer than NovaShield reads from one server: {' and '.join(parts)} left out "
               "(the newest lines and the strongest attackers are read first).") if parts else ""
        return " ".join(t for t in (cut, self.crowd()) if t)

    def crowd(self) -> str:
        """The same for more new sources or events within the hour than NovaShield records one by one."""
        out = []
        if self.waiting:
            net, n = self.networks.most_common(1)[0]
            out.append(f"This server names more new source addresses within an hour than NovaShield records: {self.waiting:,} of the last ones"
                       f"{f', most of them from {net},' if n > self.waiting / 2 else ''} are only remembered with their points. Whoever reaches the "
                       "block threshold is recorded and blocked all the same.")
        if self.unlisted:
            out.append(f"{self.unlisted:,} of its last attack events count, but are not listed: there are too many within the hour.")
        return " ".join(out)


# What one server may deliver. Normal servers stay far below; for the others the newest lines and the sources with the
# most points come first, and the rest is counted (IngestResult.note).
MAX_LINES = {"ssh": 20000, "web": 60000, "app": 20000}  # log lines per report (the collector sends at most 48,000 web lines)
MAX_SOURCES = 5000  # sources scored per report: this many of web requests and as many of logins, so neither hides the other
NEW_SOURCES_HOUR = 10000  # sources nobody has reported before, per server and hour (_new_source) ...
NEW_PER_NETWORK = 1000  # ... of which one IPv6 /48 gets this many
MAX_REMEMBERED = 100000  # sources beyond that, remembered with their points
SOURCES_PER_WRITE = 200  # sources per transaction: the write lock is held for some milliseconds, then others have a turn
ROWS_PER_NETWORK = 10  # event rows per report, IPv6 network and kind (of the WAF: also per address, see _examples); what is more shares one row
EVENT_ROWS_HOUR = 5000  # event rows per server and hour, for web requests and for logins; then a source gets one row per kind and
# hour, up to twice this number
EVIDENCE_H = 24  # reports that arrived earlier do not count as what a second server saw
STRONG = 5  # times the block threshold: a source far above it

_turns: dict[int, threading.Lock] = defaultdict(threading.Lock)  # one reader per server (stream, probe and scan overlap)
_named: dict[int, dict[str, Any]] = {}  # server -> the new sources it named in the current hour
_storing: set[int] = set()  # servers whose long report is being stored
_event_rows: dict[int, dict[str, Any]] = {}  # server -> the event rows of the current hour, and the failed logins without one (_rows_of)


def host_turn(host_id: int) -> threading.Lock:
    """Hold this while reading what a server delivered - and take it before a database session is open."""
    return _turns[host_id]


def newest_lines(source: str, lines: list[str], res: IngestResult) -> list[str]:
    """The lines of one log that are read, cut to length; the ones too many are counted in the result."""
    limit = MAX_LINES[source]
    res.lines += max(0, len(lines) - limit)
    return [clip_line(source, l) for l in lines[-limit:]]


def _give_way(db: Session, since: float) -> None:
    """End a transaction and leave the write lock to others for as long as it was held - longer while several servers' long
    reports are stored at once: together they use it half of the time at most."""
    db.commit()
    time.sleep(min(0.25, max(0.005, time.monotonic() - since)) * max(1, 2 * len(_storing) - 1))


def _weights(settings: dict[str, Any]) -> dict[str, float]:
    weights = dict(WEIGHTS)
    if not settings.get("shield_block_ai_crawlers", True):
        weights["web_ai_crawler"] = 0.0
    weights["trap_use"] = max(weights["trap_use"], float(settings.get("shield_threshold", 20) or 20) + 5)
    return weights


def _near(key: str) -> str:
    """The network a source shares with its neighbours: IPv6 /48, IPv4 /24."""
    first = key.split(":", 3)[:3]
    if len(first) == 3 and not {"", "0"} & set(first):  # the usual form, without the cost of parsing
        return f"{':'.join(first)}::/48"
    addr = ip_obj(key)
    return str(ipaddress.ip_network(f"{addr}/{48 if addr.version == 6 else 24}", strict=False)) if addr else ""


def _is_web(kinds: Iterable[str]) -> bool:
    return all(k.startswith(("web_", "waf_", "trap_")) for k in kinds)


def _new_source(host_id: int, key: str, web: bool, points: float, events: int, threshold: float, now_ts: float) -> tuple[float, int] | None:
    """A source nobody has reported before: its points and events, or None when the server has named too many within this hour.

    Web requests and logins have their own number of places. So have sources that reach the block threshold and those far
    above it, and those beyond the number are remembered with their points until they do: a flood of sources that send one
    request each - from one network or from everywhere - does not hide an attacker who goes on."""
    cur, hour = _named.get(host_id), int(now_ts // 3600)
    if cur is None or cur["hour"] != hour:
        old = cur["waiting"] if cur and cur["hour"] == hour - 1 else {}  # half of the points last another hour
        cur = _named[host_id] = {"hour": hour, "n": Counter(), "waiting": {
            w: {k: (p / 2, n) for k, (p, n) in old.get(w, {}).items() if p >= 1} for w in (False, True)}}
    n, waiting, near = cur["n"], cur["waiting"][web], _near(key) if ":" in key else ""
    before = waiting.pop(key, (0.0, 0))
    points, events = points + before[0], events + before[1]
    for level in range(1 + (points >= threshold) + (points >= STRONG * threshold)):
        if n[web, level] < NEW_SOURCES_HOUR and not (near and n[web, level, near] >= NEW_PER_NETWORK):
            n[web, level] += 1
            n[web, level, near] += 1
            return points, events
    waiting[key] = (points, events)
    if len(waiting) > MAX_REMEMBERED:  # the half with the most points stays, of equal ones the last named
        cur["waiting"][web] = dict(sorted(waiting.items(), key=lambda kv: kv[1][0])[len(waiting) // 2:])
    return None


def _not_listed(key: str) -> int:
    """Failed logins of a source without an event row: it is only remembered so far, or there were too many rows."""
    return (sum(cur["waiting"][False].get(key, (0, 0))[1] for cur in list(_named.values()))
            + sum(cur["failed"].get(key, (0, 0))[0] for cur in list(_event_rows.values())))


def _chunks(items: list, n: int) -> Iterable[list]:
    return (items[i:i + n] for i in range(0, len(items), n))


def _epoch(t: datetime) -> float:
    return t.replace(tzinfo=timezone.utc).timestamp()


def credit(t: ThreatIP, host_id: int | None, points: float, at: datetime, now: datetime, half_life: float) -> None:
    """Give an entry points for what happened at a time (of the log line), and keep whose word they are: the server's, or
    NovaShield's own decoys' (None). That part goes by the time the report arrived - a server chooses what its lines say."""
    stamp, me, shares, more = round(_epoch(now)), str(host_id or 0), dict(t.shares or {}), 0.0
    if host_id and host_id not in (t.host_ids or []):
        if points and any(h not in ("0", me) and p > 0 and stamp - s < EVIDENCE_H * 3600 for h, (p, s) in shares.items()):
            more = 10.0  # the same source attacks several of your systems: part of the score, but nobody's word
        t.host_ids = [*(t.host_ids or []), host_id]
    if points:
        p, s = shares.get(me, (0.0, stamp))
        t.shares = {**shares, me: [round(decayed(p, now - timedelta(seconds=stamp - s), now, half_life) + points, 2), stamp]}
    last = max(t.last_seen or at, at)
    t.score = round(decayed(t.score or 0.0, t.last_seen, last, half_life) + decayed(points + more, at, last, half_life), 2)
    t.last_seen = last


def ingest(db: Session, host: Host, events: list[LogEvent], settings: dict[str, Any], now: datetime | None = None,
           marks: dict[str, Any] | None = None) -> IngestResult:
    """Persist attack events and update fleet-wide IP scores. ``marks``: how far the logs are read with these events; stored with
    the first part of them, so that a report that ends halfway is not counted a second time.

    A long report is written in several short transactions, so this runs in a worker thread. An error is raised only
    while nothing has been stored yet; after that the parts written so far stay and the result counts the missing ones."""
    now, marks = now or utcnow(), marks or {}
    res = IngestResult()
    weights = _weights(settings)
    with db.no_autoflush:  # nothing is written - and nobody waits for it - until the points are added up
        scans = selfaddr.ScanTraffic(db)
    view = selfaddr.view_of(host)  # where this server sees NovaShield: its word is enough for its own reports
    ways = selfaddr.ways_in(host)
    groups: dict[str, dict[tuple[str, str], list[LogEvent]]] = {}
    keys: dict[str, str] = {}
    here: set[str] = set()
    for ev in events:
        if ev.kind == "ssh_login":
            res.logins.append(ev)
            continue
        if scans.own(ev.ip, ev.ts, ev.kind):
            continue  # NovaShield's own scan (ports, TLS, SMB)
        key = keys.get(ev.ip)
        if key is None:
            key = keys[ev.ip] = threat_key(ev.ip, settings)[0]  # the event keeps the real address, the score adds up per IPv6 /64
            if view is not None and is_protected(ev.ip, [view]):
                here.add(ev.ip)
        kind = ev.kind
        if ev.ip in here and kind in FAILED_LOGIN:
            mine = [with_key for user, with_key, until in ways if ev.user == user != "" and ev.ts <= until]
            if mine and kind != "ssh_failed":
                continue  # NovaShield's own login was refused (its key is not installed yet, for example)
            if False in mine:
                kind = "ssh_own"  # the password NovaShield logs in with was refused: listed, but nobody has to have guessed it
        groups.setdefault(key, {}).setdefault((ev.ip, kind), []).append(ev)
    counts = {key: {k: min(10 ** 6, sum(int(e.extra.get("count", 1)) for e in evs)) for k, evs in g.items()} for key, g in groups.items()}
    points = {key: sum(weights.get(kind, 1.0) * n for (ip, kind), n in c.items() if ip not in here) for key, c in counts.items()}
    entered = {threat_key(ip, settings)[0] for ip in {e.ip for e in res.logins}}  # who logged in comes first: did it guess before?
    order: list[str] = []
    for web in (False, True):
        some = sorted((k for k, c in counts.items() if _is_web(kind for _, kind in c) == web), key=lambda k: (k in entered, points[k]), reverse=True)
        res.skipped += max(0, len(some) - MAX_SOURCES)
        order += some[:MAX_SOURCES]
    stored, long = False, len(order) > SOURCES_PER_WRITE
    if long:
        _storing.add(host.id)
    try:
        for part in _chunks(order, SOURCES_PER_WRITE):
            _writing(db, host)
            since = time.monotonic()
            set_marks(db, host, marks)
            _store_sources(db, host, part, groups, counts, points, settings, now, res)
            if long:
                _give_way(db, since)
                stored = True
    except Exception as exc:  # noqa: BLE001 - e.g. the database was busy for too long
        if not stored:
            raise
        db.rollback()
        missing = len(order) - order.index(part[0])
        res.skipped += missing
        log.warning("%s sources reported by host %s not stored: %s", missing, host.id, str(exc)[:300])
    finally:
        _storing.discard(host.id)
    try:
        for part in _chunks([keys[ip] for ip in here], 500):  # never blocked, but not hidden either
            db.query(ThreatIP).filter(ThreatIP.ip.in_(part), ThreatIP.note == "").update({"note": SHARED_NOTE}, synchronize_session=False)
        set_marks(db, host, marks)
        _handle_logins(db, host, res, settings, now)
        _record_traps(db, host, events, settings, now)
    except Exception as exc:  # noqa: BLE001
        if not stored:
            raise
        db.rollback()
        log.warning("logins and traps reported by host %s not stored: %s", host.id, str(exc)[:300])
    return res


FAILED_LOGIN = ("ssh_failed", "ssh_invalid_user", "ssh_preauth")
SHARED_NOTE = "NovaShield uses this address as well: its events are listed, not scored"


def _rows_of(host_id: int) -> dict[str, Any]:
    """What was written of a server within this hour: n - event rows of web requests (True) and of logins (False), failed - the
    failed logins of the last 24 hours that got no row: source -> (number, hour)."""
    cur, hour = _event_rows.get(host_id), int(time.time() // 3600)
    if cur is None or cur["hour"] != hour:
        failed = {k: v for k, v in cur["failed"].items() if hour - v[1] < 24} if cur else {}
        cur = _event_rows[host_id] = {"hour": hour, "n": {True: 0, False: 0}, "failed": failed}
    return cur


def _without_row(cur: dict[str, Any], key: str, n: int) -> None:
    failed = cur["failed"]
    failed[key] = (failed.pop(key, (0, 0))[0] + n, cur["hour"])
    if len(failed) > MAX_REMEMBERED:  # the half with the most failures stays, of equal ones the last
        cur["failed"] = dict(sorted(failed.items(), key=lambda kv: kv[1][0])[len(failed) // 2:])


def _writing(db: Session, host: Host) -> None:
    """Take the database's write lock now: what is read from here to the commit is not changed by another server's report meanwhile."""
    db.flush()
    db.query(Host).filter(Host.id == host.id).update({"name": Host.name}, synchronize_session=False)


def set_marks(db: Session, host: Host, marks: dict[str, Any]) -> None:
    """Change some of what is remembered of a server in log_cursors: how far its logs are read, who logged in, a planned reboot,
    the jobs of the day, the last external scan, its first values, the address its firewall rule is for. Worker threads and the event
    loop do that at the same time: what others have written meanwhile stays."""
    if any((host.log_cursors or {}).get(k) != v for k, v in marks.items()):
        _writing(db, host)
        db.refresh(host, ["log_cursors"])
        host.log_cursors = {**(host.log_cursors or {}), **marks}


WAF_SAMPLE = re.compile(r"(\S+) (\S+)(?: -> (\d+))? \[([^\]]*)\]( refused:)?")  # method, address, status, rules (see parse_waf_entry)


def waf_path(kind: str, url: str) -> str:
    """Where a hit of the WAF belongs: its path - of a method or protocol detail the first folder, a sync client asks for thousands of paths."""
    path = url.split("?")[0]
    folder = re.match("/[^/]+/", path) if kind == "waf_protocol" else None
    return folder.group() if folder else path


def _examples(kind: str, evs: list[LogEvent]) -> list[list[LogEvent]]:
    """The events of one source and kind as the rows they get: one, with the last of them as its example. Exclusions for the WAF are made from
    these, so its hits get one for each path and rules."""
    out: dict[Any, list[LogEvent]] = defaultdict(list)
    for ev in evs:
        m = WAF_SAMPLE.match(ev.sample) if kind.startswith("waf_") else None
        out[m and (waf_path(kind, m.group(2)), m.group(4))].append(ev)
    return list(out.values())


def _store_sources(db: Session, host: Host, part: list[str], groups: dict, counts: dict, points: dict[str, float], settings: dict[str, Any],
                   now: datetime, res: IngestResult) -> None:
    half_life = float(settings.get("shield_score_decay_hours", 24) or 24)
    threshold = float(settings.get("shield_threshold", 20) or 20)
    rows = _rows_of(host.id)
    shared: dict[tuple[str, str], ThreatEvent] = {}  # rows that take more than one event: (source, kind) -> row
    with db.no_autoflush:
        known = {t.ip: t for t in db.query(ThreatIP).filter(ThreatIP.ip.in_(part)).populate_existing().all()}
        if max(rows["n"].values()) >= EVENT_ROWS_HOUR:
            last = (db.query(func.max(ThreatEvent.id)).filter(ThreatEvent.ip.in_(part), ThreatEvent.host_id == host.id,
                                                              ThreatEvent.ts >= now - timedelta(hours=1)).group_by(ThreatEvent.ip, ThreatEvent.kind))
            shared = {(e.ip, e.kind): e for e in db.query(ThreatEvent).filter(ThreatEvent.id.in_([i for i, in last])).all()}
    for key in part:
        last_ts = min(now, max(e.ts for evs in groups[key].values() for e in evs))
        t, add, waited = known.get(key), points[key], 0
        if t is None:
            n = sum(counts[key].values())
            new = _new_source(host.id, key, _is_web(kind for _, kind in counts[key]), add, n, threshold, time.time())
            if new is None:
                res.waiting += 1
                res.networks[_near(key)] += 1
                continue
            add, waited = new[0], new[1] - n
            t = ThreatIP(ip=key, prefix_len=threat_key(key, settings)[1], score=0.0, first_seen=last_ts, last_seen=last_ts, kinds={},
                         host_ids=[], shares={})
            db.add(t)
        own_rows, kinds, total = Counter(), dict(t.kinds or {}), 0
        for (ip, kind), all_evs in groups[key].items():
            left = counts[key][ip, kind] + waited  # what was only remembered counts with the first kind
            waited = 0
            total += left
            kinds[kind] = kinds.get(kind, 0) + left
            res.attack_events += left if kind not in NO_ATTACK else 0
            web, parts = _is_web([kind]), _examples(kind, all_evs)
            for evs in parts:
                n, at = left if evs is parts[-1] else len(evs), min(now, max(e.ts for e in evs))
                left -= n
                own_rows[kind] += 1
                alone = rows["n"][web] < EVENT_ROWS_HOUR and own_rows[kind] <= ROWS_PER_NETWORK
                row = None if alone else shared.get((key, kind))
                if row is not None:
                    row.count, row.ts = row.count + n, max(row.ts, at)
                elif rows["n"][web] < 2 * EVENT_ROWS_HOUR:
                    rows["n"][web] += 1
                    row = ThreatEvent(ip=ip if alone else key, host_id=host.id, kind=kind, count=n, ts=at, sample=evs[-1].sample[:500])
                    db.add(row)
                    if not alone:
                        shared[key, kind] = row
                else:
                    res.unlisted += n
                    if kind in FAILED_LOGIN:
                        _without_row(rows, key, n)
        credit(t, host.id, add, last_ts, now, half_life)
        t.kinds, t.events_total = kinds, (t.events_total or 0) + total
        res.touched.add(key)
    db.flush()


def _record_traps(db: Session, host: Host, events: list[LogEvent], settings: dict[str, Any], now: datetime) -> None:
    from . import traps

    hits = [e for e in events if e.kind in traps.KINDS]
    if len(hits) > 100:  # the same source with the same bait again tells nothing new
        hits = list({(e.kind, e.ip, e.extra.get("tag"), e.extra.get("served")): e for e in hits}.values())[:1000]
    for part in _chunks(hits, 100):
        since = time.monotonic()
        traps.record(db, host, part, settings, now)
        if len(hits) > 100:
            _give_way(db, since)


MAX_LOGINS = 200  # different logins judged per report


def _handle_logins(db: Session, host: Host, res: IngestResult, settings: dict[str, Any], now: datetime) -> None:
    before = (host.log_cursors or {}).get("own_key") or {}
    if not res.logins and not before:
        return
    known: list[str] = list((host.log_cursors or {}).get("login_ips", []))
    source = selfaddr.login_sources(db, host)
    waiting = _own_key_elsewhere(host, before, source, known, settings, now)
    others = {(e.user, e.ip, e.extra.get("method"), e.extra.get("key")): (e, s) for e in res.logins for s in [source(e)] if s != "own"}
    for ev, where in list(others.values())[-MAX_LOGINS:]:
        if where == "shared" and ev.extra.get("method") == "publickey":
            continue  # a key is not guessed: somebody at the same place as NovaShield, its owner most likely
        key = threat_key(ev.ip, settings)[0]
        nfail = _not_listed(key) + (db.query(func.sum(ThreatEvent.count)).filter(
            ThreatEvent.ip.in_({ev.ip, key}), ThreatEvent.kind.in_(FAILED_LOGIN),
            ThreatEvent.ts >= now - timedelta(hours=24)).scalar() or 0)
        if nfail >= 5:
            msg = f"{ev.user}@{ev.ip} logged in via {ev.extra.get('method')} after {nfail} failed attempts in 24h"
            res.suspicious.append(msg)
            notify("login", "critical", f"Successful SSH login after brute force on {host.name}",
                   msg + ". " + ("NovaShield uses this address as well: it was a device or person behind the same internet connection, and the "
                                 "address is not blocked. " if where == "shared" else "")
                   + "Verify this was legitimate - otherwise isolate the host.", host=host.name,
                   dedup_key=f"susp:{host.id}:{ev.ip}", link_path=f"/#/hosts/{host.id}")
        elif where == "shared":
            continue  # nothing new: NovaShield is there as well
        elif ev.ip in known:
            continue
        elif where == "key":  # NovaShield itself after its address has changed, or somebody who has its key: a later report tells
            waiting.setdefault(ev.ip, [now.isoformat(), ev.ts.isoformat(), ev.user])
        else:
            sev = "high" if ev.user == "root" else "medium"
            notify("login", sev, f"SSH login from new address on {host.name}",
                   f"{ev.user} logged in from {ev.ip} ({ev.extra.get('method')}).", host=host.name,
                   dedup_key=f"login:{host.id}:{ev.ip}", link_path=f"/#/hosts/{host.id}")
        if ev.ip not in known and not where:
            known.append(ev.ip)
    set_marks(db, host, {"login_ips": known[-100:], **({"own_key": dict(list(waiting.items())[-20:])} if waiting != before else {})})


def _own_key_elsewhere(host: Host, waiting: dict[str, list[str]], source: Callable[[Any], str], known: list[str], settings: dict[str, Any],
                       now: datetime) -> dict[str, list[str]]:
    """Logins with NovaShield's own key from an address it was not known to have: address -> when the line was read, its time, the account.
    It was somebody else when a report from 15 minutes later (more than one further probe) still does not see NovaShield there, or when no
    such report has come for an hour: whoever has the key can take NovaShield's access away. Returns what is not sure yet."""
    left, wait = {}, timedelta(minutes=max(15, 2 * float(settings.get("probe_interval_minutes") or 5)))
    for ip, (read, ts, user) in waiting.items():
        since, at = datetime.fromisoformat(read), datetime.fromisoformat(ts)
        if source(LogEvent(at, ip, "ssh_login", user=user)) == "own" or not host.observed_source_ip:  # (it has the push agent by now)
            continue
        silent = (host.observed_at or since) < since + wait
        if silent and now - since < 4 * wait:
            left[ip] = [read, ts, user]
            continue
        known.append(ip)
        notify("login", "high", f"NovaShield's own key was used from another address on {host.name}",
               f"{user} logged in from {ip} on {at:%Y-%m-%d at %H:%M} UTC with the key NovaShield uses there. NovaShield itself comes from "
               f"{host.observed_source_ip}{', and no reports come from this server any more' if silent else ''}. " + (
                   f"Unless a second NovaShield runs from a backup, or its address changed {'' if silent else 'more than once '}at that time, somebody has "
                   "a copy of the key: generate a new one (Settings, SSH credentials), switch your servers to it and remove the old one there." if host.credential is not None and host.credential.managed else
                   "The key was imported: if you do not log in with it yourself, somebody has a copy of it - replace it."),
               host=host.name, dedup_key=f"own-key:{host.id}:{ip}", link_path=f"/#/hosts/{host.id}")
    return left


class Budget:
    """The blocks that only one server's reports justified within the last hour, in total and per network (_near).

    So that one network cannot use the hour up for all other attackers, an IPv6 /48 gets a tenth of the limit and an IPv4 /24
    a quarter. The last fifth is kept for sources far above the threshold, which also get half as much again per network."""

    def __init__(self) -> None:
        self.blocks: deque[tuple[float, str]] = deque()
        self.near: Counter = Counter()
        self.looked = 0.0  # when the sources that wait for this server's next blocks were last looked through

    def __len__(self) -> int:
        return len(self.blocks)

    def room(self, limit: int, now_ts: float, strong: bool = False) -> bool:
        while self.blocks and now_ts - self.blocks[0][0] > 3600:
            near = self.blocks.popleft()[1]
            self.near[near] -= 1
            if self.near[near] <= 0:
                del self.near[near]
        return len(self.blocks) < limit - (0 if strong else limit // 5)

    def fits(self, limit: int, now_ts: float, near: str, strong: bool) -> bool:
        share = max(10, limit // (10 if ":" in near else 4))
        return self.room(limit, now_ts, strong) and self.near[near] < share + (max(5, share // 2) if strong else 0)

    def take(self, now_ts: float, near: str) -> None:
        self.blocks.append((now_ts, near))
        self.near[near] += 1


_single_host_blocks: dict[int, Budget] = defaultdict(Budget)
_budget_lock = threading.Lock()


def _single_host_budget(host_id: int, limit: int, now_ts: float, near: str = "", strong: bool = False) -> bool:
    """One server's reports alone may block at most `limit` addresses an hour fleet-wide.

    Whoever has root on one server can write any log line; this keeps such a server from blocking half
    the internet for every other server. Evidence from two or more servers is not limited."""
    with _budget_lock:
        b = _single_host_blocks[host_id]
        if not b.fits(limit, now_ts, near, strong):
            return False
        b.take(now_ts, near)
        return True


_BRIEF = (ThreatIP.id, ThreatIP.ip, ThreatIP.score, ThreatIP.last_seen)
_WHOLE = (*_BRIEF, ThreatIP.prefix_len, ThreatIP.host_ids, ThreatIP.shares, ThreatIP.note, ThreatIP.held_by, ThreatIP.told_until)


def _above(db: Session, threshold: float, half_life: float, now: datetime, *conds: Any, most: int | None = None, cols: tuple = _WHOLE) -> list[tuple[float, Any]]:
    """(current score, row) of the observed entries over the threshold, the highest score first."""
    q = (db.query(*cols).filter(ThreatIP.status == "observed", ThreatIP.score >= threshold, *conds))
    if half_life > 0:  # scores only fall: after n half-lives an entry needs 2^n times the threshold to be still above it
        step = timedelta(hours=min(half_life, 24 * 3650))  # with more than ten years every entry is still above it
        q = q.filter(or_(ThreatIP.score >= threshold * 2 ** 16, *(
            (ThreatIP.score >= threshold * 2 ** n) & (ThreatIP.last_seen >= now - step * (n + 1)) for n in range(16))))
    if most is not None:
        q = q.order_by(ThreatIP.score.desc()).limit(most)
    cur = [(decayed(r.score, r.last_seen, now, half_life), r) for r in q.all()]
    return sorted((c for c in cur if c[0] >= threshold), key=lambda c: (c[0], c[1].last_seen), reverse=True)


HELD_EVERY_S = 60  # the sources that wait for one server's next blocks are looked through at most this often


def _held_back(db: Session, limit: int, above: Callable[..., list], strong: float, now_ts: float) -> list[Iterable[tuple[float, Any]]]:
    """For each server whose hour is not used up: the sources held back so far, until it is. Strongest first."""
    def room(b: Budget) -> bool:
        with _budget_lock:
            return b.room(limit, now_ts, True)

    def rows(hid: int, b: Budget) -> Iterable[tuple[float, Any]]:
        for score, brief in above(ThreatIP.held_by == hid, cols=_BRIEF):
            near = _near(brief.ip)
            with _budget_lock:
                if not b.room(limit, now_ts, True):
                    return
                fits = b.fits(limit, now_ts, near, score >= strong)
            yield from above(ThreatIP.id == brief.id) if fits else ()
    out = []
    for hid, in db.query(ThreatIP.held_by).filter(ThreatIP.held_by.isnot(None)).distinct().all():
        b = _single_host_blocks[hid]
        if now_ts - b.looked >= HELD_EVERY_S and room(b):
            b.looked = now_ts
            out.append(rows(hid, b))
    return out


def _supplier(r: Any, threshold: float, now_ts: float) -> int | None:
    """The one server whose reports carry an entry - None when another one, or NovaShield's own decoys, saw a real share of it.
    Only reports that arrived within EVIDENCE_H count; when there are none, it is the server that reported last."""
    shares = {int(h): (p, s) for h, (p, s) in (r.shares or {}).items()}
    recent = {h: p for h, (p, s) in shares.items() if now_ts - s < EVIDENCE_H * 3600}
    top = max((h for h in recent if h), key=recent.__getitem__, default=0)
    if top:
        return None if sum(recent.values()) - recent[top] >= threshold / 4 else top
    if recent:
        return None
    last = max(shares, key=lambda h: shares[h][1], default=0) if shares else (list(r.host_ids or []) or [0])[-1]
    return last or None


MAX_BLOCKS = 500  # new blocks per run; the next run (seconds later) takes the next ones
MAX_DECIDED = 5000  # undecided entries the periodic run looks at
OWN_NOTE, OWN_BLOCKED = "held: perhaps your own address", "perhaps your own address"


def _mark(db: Session, ids: list[int], note: str, held_by: int | None = None) -> None:
    for part in _chunks(ids, 500):
        db.query(ThreatIP).filter(ThreatIP.id.in_(part)).update({"note": note, "held_by": held_by})


def _above_until(r: Any, threshold: float, half_life: float) -> datetime:
    """When an entry has fallen below the threshold if nothing more is reported about it."""
    return r.last_seen + timedelta(minutes=5, hours=min(half_life * math.log2(r.score / threshold), 24 * 365) if half_life > 0 else 24 * 365)


def evaluate(db: Session, settings: dict[str, Any], ips: Iterable[str] | None = None,
             now: datetime | None = None) -> list[ThreatIP]:
    """Apply block decisions: about the given entries, or - the periodic run, in a worker thread - about all that are still
    undecided or held back. Returns newly blocked entries."""
    now = now or utcnow()
    mode = settings.get("shield_mode", "monitor")
    threshold = float(settings.get("shield_threshold", 20) or 20)
    bans = limited("shield_ban_hours", settings.get("shield_ban_hours"))
    half_life = float(settings.get("shield_score_decay_hours", 24) or 24)
    # expire bans
    for t in db.query(ThreatIP).filter(ThreatIP.status == "blocked", ThreatIP.blocked_until.isnot(None),
                                       ThreatIP.blocked_until < now).all():
        t.status = "observed"
        t.score = round(decayed(t.score, t.last_seen, now, half_life), 2)
    if ips is None:  # the periodic run (scheduler): blocks NovaShield's own addresses never should have had
        release_own(db)
        release_crawlers(db, settings)
        _ask_about_blocked(db)
    if mode == "off":
        return []
    try:
        limit = max(0, int(float(settings.get("shield_single_host_block_limit", 200) or 0))) if mode == "protect" else 0
    except (TypeError, ValueError):
        limit = 200

    def above(*conds: Any, **kw: Any) -> list[tuple[float, Any]]:
        return _above(db, threshold, half_life, now, *conds, **kw)
    if ips is not None:
        candidates: Iterable[tuple[float, Any]] = heapq.merge(*(above(ThreatIP.ip.in_(part)) for part in _chunks(list(ips), 500)), key=lambda c: c[0], reverse=True)
    else:  # an entry found protected is looked at again when something new is reported about it
        undecided = [ThreatIP.held_by.is_(None)] if limit else [] if mode == "protect" else [or_(ThreatIP.told_until.is_(None), ThreatIP.told_until <= now)]
        candidates = heapq.merge(above(~ThreatIP.note.like("protected%"), *undecided, most=MAX_DECIDED),
                                 *(_held_back(db, limit, above, STRONG * threshold, time.time()) if limit else []), key=lambda c: c[0], reverse=True)
    lists: tuple[NetSet, ...] = ()
    newly: list[ThreatIP] = []
    protected: list[int] = []
    unsure: list[Any] = []
    held: dict[int, list[Any]] = defaultdict(list)
    told = 0
    for score, r in candidates:
        if not lists:
            named = selfaddr.unconfirmed(db)
            lists = NetSet(n for n, _ in protected_entries(db, settings)), NetSet(x.net for x in named), NetSet(x.net for x in named if x.ask)
        net = net_obj(target(r))
        if net is None or lists[0].touches(net):
            if not (r.note or "").startswith("protected"):
                protected.append(r.id)
            continue
        if lists[1].touches(net):  # one server sees NovaShield there, or the DNS names it for a system: the admin decides (own_address)
            if r.note != OWN_NOTE and lists[2].touches(net):
                unsure.append(r)
            continue
        if mode != "protect":  # reported when it crosses the threshold: once, as long as it stays above it, and at most once a day
            until = _above_until(r, threshold, half_life)
            if r.told_until and r.told_until > now:
                if until > r.told_until:
                    db.query(ThreatIP).filter(ThreatIP.id == r.id).update({"told_until": until})
                continue
            if told >= MAX_BLOCKS:
                break
            told += 1
        elif limit:
            by = _supplier(r, threshold, _epoch(now))
            if by is not None and not _single_host_budget(by, limit, time.time(), _near(r.ip), score >= STRONG * threshold):
                held[by].append(r)
                continue
        t = db.get(ThreatIP, r.id)
        if t is None or t.status != "observed":
            continue
        kinds = ", ".join(f"{KIND_LABEL.get(k, k)} x{v}" for k, v in sorted((t.kinds or {}).items(), key=lambda kv: -kv[1])[:4])
        hosts = len(t.host_ids or [])
        if mode == "protect":
            hours = bans[min(t.block_count or 0, len(bans) - 1)]
            t.status = "blocked"
            t.blocked_until = now + timedelta(hours=float(hours))
            t.block_count = (t.block_count or 0) + 1
            t.held_by = None
            if (t.note or "").startswith(("held", "protected", SHARED_NOTE)):
                t.note = ""
            newly.append(t)
            from . import intel

            if not t.prefix_len:  # reputation services know addresses, not networks
                intel.queue_report(t.ip, t.kinds or {}, f"{kinds} - automatically blocked")
            notify("attack_blocked", "high" if hosts > 1 or "web_injection" in (t.kinds or {}) else "medium",
                   f"Blocked {target(t)} for {hours:g}h", f"Score {t.score:.0f} - {kinds}. Seen on {hosts} system(s). "
                   f"Ban #{t.block_count}.", dedup_key=f"block:{t.ip}", link_path=f"/#/shield/ip/{t.ip}",
                   actions=[{"action": "unblock_ip", "params": {"ip": t.ip}, "label": "Unblock (false alarm)"}])
            if len(newly) >= MAX_BLOCKS:
                break
        else:
            t.told_until = max(until, now + timedelta(days=1))
            notify("attack_detected", "medium", f"Attacker {target(t)} crossed the block threshold (monitor mode)",
                   f"Score {t.score:.0f} - {kinds}. Seen on {hosts} system(s). Enable 'protect' mode to block automatically.",
                   dedup_key=f"detect:{t.ip}", link_path=f"/#/shield/ip/{t.ip}",
                   actions=[{"action": "block_ip", "params": {"ip": t.ip, "hours": 24}, "label": "Block 24h"},
                            {"action": "block_ip", "params": {"ip": t.ip, "hours": 168}, "label": "Block 7 days"}])
    db.flush()
    _mark(db, protected, "protected")
    if unsure:
        _mark(db, [r.id for r in unsure], OWN_NOTE)
        for r in unsure:
            _notify_unsure(db.get(ThreatIP, r.id), named)
    for hid, rows in held.items():
        fresh = [r.id for r in rows if r.note != "held" or r.held_by != hid]
        if fresh:
            _mark(db, fresh, "held", hid)
            _notify_held(db, hid, rows, limit)
    db.flush()
    return newly


def _ask_about_blocked(db: Session) -> None:
    """An address may have been blocked before a server saw NovaShield come from there, or before the DNS named it for a system.
    Neither lifts a block: the admin is asked."""
    named = [x for x in selfaddr.unconfirmed(db) if x.ask]
    keys = {threat_key(str(x.net.network_address), {"shield_ipv6_prefix": p})[0] for x in named for p in (48, 56, 64, 128)}
    for t in db.query(ThreatIP).filter(ThreatIP.ip.in_(keys), ThreatIP.status == "blocked", ThreatIP.source != "manual").all() if keys else []:
        if t.note != OWN_BLOCKED and NetSet(x.net for x in named).touches(net_obj(target(t))):
            t.note = OWN_BLOCKED
            _notify_unsure(t, named)


def _notify_unsure(t: ThreatIP, named: list[selfaddr.Named]) -> None:
    """Said once per address - the Active Shield page asks for the answer."""
    net, blocked = net_obj(target(t)), t.status == "blocked"
    _, h, _, system = next(x for x in named if x.net.version == net.version and x.net.overlaps(net))
    kinds = ", ".join(f"{KIND_LABEL.get(k, k)} x{v}" for k, v in sorted((t.kinds or {}).items(), key=lambda kv: -kv[1])[:4])
    if system:
        whose = f"is it an address of {h.name}"
        why = (f"but the DNS says that it belongs to {h.address}, the name {h.name} was added with. If that is right, find out what runs on that "
               "system; if not, it is an attacker - check who can change this name")
    else:
        whose = "is it your own address"
        why = (f"but {h.name} sees NovaShield itself connect from there, and no second server can confirm it. If it is your own internet connection, "
               f"look for a device with an old password; if not, it is an attacker and {h.name} names a wrong address - check who has root there")
    notify("gate", "high", f"{target(t)} is {'' if blocked else 'not '}blocked: {whose}?",
           f"It {'was blocked' if blocked else 'crossed the block threshold'} ({kinds}), {why}. Please answer on the Active Shield page.",
           host=h.name, dedup_key=f"own:{target(t)}", link_path="/#/shield")


def _notify_held(db: Session, host_id: int, rows: list[Any], limit: int) -> None:
    host = db.get(Host, host_id)
    hname = host.name if host else f"#{host_id}"
    done = _single_host_blocks[host_id]
    waiting = db.query(func.count(ThreatIP.id)).filter(ThreatIP.held_by == host_id, ThreatIP.status == "observed").scalar()
    near, n = (done.near + Counter(_near(r.ip) for r in rows)).most_common(1)[0]
    crowd = ""
    if n >= 10:
        crowd = f"{n} of these sources lie in the same network {near}. " + (
            "If they belong together, set 'IPv6 attackers count per' to /48 in the Active Shield settings: it is then blocked as one. "
            if ":" in near else "If they belong together, block their provider's network on the Active Shield map page. ")
    notify("attack_detected", "high", f"{hname} reports unusually many attackers - blocks held",
           f"What {hname} alone reports (logs, honeypot sensor) justified {len(done)} blocks within an hour; at most {limit} are allowed, and "
           f"a single network gets only a part of them. {waiting} further sources wait until the hour is over, the strongest first, so one "
           f"server cannot block large parts of the internet for all others. {crowd}If this is a real attack, raise 'blocks per server and "
           "hour' in the Active Shield settings; if not, its logs may be forged - check who has root there.",
           host=hname, dedup_key=f"held:{host_id}", link_path="/#/shield")


MAX_OBSERVED = 200000


def tidy(db: Session) -> int:
    """Keep the table of observed sources at a size every page and decision can handle: beyond MAX_OBSERVED those go that
    were not seen for the longest time and never led to a block. Runs in a worker thread, in short transactions."""
    many = db.query(func.count(ThreatIP.id)).filter(ThreatIP.status == "observed").scalar() - MAX_OBSERVED
    if many <= 0:
        return 0
    old = (ThreatIP.status == "observed", func.coalesce(ThreatIP.block_count, 0) == 0)
    until, gone = db.query(ThreatIP.last_seen).filter(*old).order_by(ThreatIP.last_seen).offset(many - 1).limit(1).scalar(), 0
    while until is not None and gone < many:
        since = time.monotonic()
        ids = [i for i, in db.query(ThreatIP.id).filter(*old, ThreatIP.last_seen <= until).limit(min(1000, many - gone))]
        if not ids:
            break
        gone += db.query(ThreatIP).filter(ThreatIP.id.in_(ids), *old).delete(synchronize_session=False)
        _give_way(db, since)
    log.info("%s sources that were not seen for the longest time removed (at most %s are kept)", f"{gone:,}", f"{MAX_OBSERVED:,}")
    return gone


_release_state: dict[str, Any] = {"t": 0.0, "sig": "", "crawlers": 0.0}


def release_own(db: Session, force: bool = False) -> list[str]:
    """Lift blocks that hit NovaShield's own addresses or those of its systems, from before the address was known.
    Every 5 minutes, or at once when these addresses change. A block the admin set on a system stays in the list."""
    own = own_entries(db)
    sig = ",".join(sorted(str(n) for n, _ in own))
    if not own or (not force and sig == _release_state["sig"] and time.time() - _release_state["t"] < 300):
        return []
    _release_state.update(t=time.time(), sig=sig)
    lifted = _lift(db, own, lambda source, why: source == "manual" and why.startswith("address of your system"), "shield.unblock_own",
                   "address of NovaShield itself or of one of its systems")
    if lifted:
        notify("attack_blocked", "medium", "Lifted blocks of NovaShield's own addresses",
               f"{', '.join(lifted[:5])} belong to NovaShield itself or to one of your systems (known only now). The blocks are "
               "lifted; these addresses are protected from now on.",
               dedup_key="unblock-own", link_path="/#/shield")
    return lifted


def release_crawlers(db: Session, settings: dict[str, Any], force: bool = False) -> list[str]:
    """Lift the blocks of genuine search engine crawlers from before their addresses were known, every 5 minutes. What somebody blocked by
    hand stays in the list."""
    if not force and time.time() - _release_state["crawlers"] < 300 or not (ours := crawlers.entries(db, settings)):
        return []
    _release_state["crawlers"] = time.time()
    lifted = _lift(db, ours, lambda source, why: source == "manual", "shield.unblock_crawler", "address of a search engine crawler")
    if lifted:
        notify("attack_blocked", "medium", "Lifted blocks of search engine crawlers",
               f"{', '.join(lifted[:5])} belong to a search engine: its operator lists these addresses. The blocks are lifted, so that your websites "
               "stay in the search results.", dedup_key="unblock-crawler", link_path="/#/shield")
    return lifted


def _lift(db: Session, entries: list[tuple[IPNet, str]], stays: Callable[[str, str], bool], action: str, detail: str) -> list[str]:
    """Lift the blocks that hit these networks, except where ``stays`` (who blocked it, why it is protected) says otherwise."""
    lifted, ranges = [], NetSet(n for n, _ in entries)
    for r in db.query(ThreatIP.id, ThreatIP.ip, ThreatIP.prefix_len, ThreatIP.source).filter(ThreatIP.status == "blocked").all():
        net = net_obj(target(r))
        if net is None or not ranges.touches(net):
            continue
        why = protected_reason(target(r), entries)
        if stays(r.source, why):
            continue
        t = db.get(ThreatIP, r.id)
        t.status, t.blocked_until, t.note = "observed", None, f"protected: {why} - block lifted"
        lifted.append(target(t))
        if t.reported_at:
            from . import intel

            intel.queue_clear(t.ip)  # take back NovaShield's own reports of this address
    if lifted:
        db.flush()
        from .models import AuditLog

        db.add(AuditLog(actor="system", action=action, target=", ".join(lifted)[:250], detail=detail))
        from . import realtime

        realtime.broadcast_block([])
    return lifted


def host_threat_stats(db: Session, host_id: int, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    rows = (db.query(ThreatEvent.ip, ThreatEvent.kind, func.sum(ThreatEvent.count).label("n"))
            .filter(ThreatEvent.host_id == host_id, ThreatEvent.ts >= now - timedelta(hours=24)).group_by(ThreatEvent.ip, ThreatEvent.kind).all())
    ssh = [r for r in rows if r.kind.startswith("ssh_")]
    web = [r for r in rows if r.kind.startswith("web_") and r.kind != "web_ai_crawler"]
    def top(items):
        agg: dict[str, int] = defaultdict(int)
        for r in items:
            agg[r.ip] += r.n
        return [f"{ip} ({n})" for ip, n in sorted(agg.items(), key=lambda kv: -kv[1])[:10]]
    return {
        "ssh_failures_24h": sum(r.n for r in ssh if r.kind in ("ssh_failed", "ssh_invalid_user")),
        "ssh_attacker_ips_24h": len({r.ip for r in ssh}),
        "top_ssh_ips": top(ssh),
        "web_attacks_24h": sum(r.n for r in web if r.kind != "web_404"),
        "web_attacker_ips_24h": len({r.ip for r in web}),
        "top_web_ips": top(web),
        "ai_crawler_requests_24h": sum(r.n for r in rows if r.kind == "web_ai_crawler"),
    }


# =========================================================================== enforcement (nftables)


def _collapse(nets: Iterable[IPNet]) -> tuple[list[str], list[str]]:
    v4 = [n for n in nets if n.version == 4]
    v6 = [n for n in nets if n.version == 6]
    return ([str(n) for n in ipaddress.collapse_addresses(v4)], [str(n) for n in ipaddress.collapse_addresses(v6)])


MAX_CUT = 50_000  # networks that blocked networks may be split into (a gate takes 500,000 entries)


def without(nets: Iterable[IPNet], never: NetSet) -> list[IPNet]:
    """Blocked networks without the addresses that are never blocked: a network around one of them is split, not left out."""
    out, extra = [], 0
    for n in nets:
        parts = never.cut(n) if never.touches(n) and extra < MAX_CUT else [] if never.touches(n) else [n]
        extra += max(0, len(parts) - 1)
        out += parts
    return out


def listed_networks(db: Session, now: datetime | None = None) -> list[IPNet]:
    """What is to be blocked, before anything that is never blocked is taken out: the attackers, and the networks of every feed and
    country or provider block (its neighbouring entries are one network)."""
    now, listed = now or utcnow(), []
    for t in db.query(ThreatIP.ip, ThreatIP.prefix_len, ThreatIP.blocked_until).filter(ThreatIP.status == "blocked"):
        if not (t.blocked_until and t.blocked_until < now):
            listed += _nets([target(t)])
    for f in db.query(BlockFeed).filter(BlockFeed.enabled.is_(True)).all():
        listed += _collapse_nets(_nets(f.entries or []))
    return listed


def desired_sets(db: Session, settings: dict[str, Any], now: datetime | None = None, view: str = "", listed: list[IPNet] | None = None) -> dict[str, list[str]]:
    """``view``: the address one server sees NovaShield at, for its own blocklist."""
    listed = listed_networks(db, now) if listed is None else listed
    own = selfaddr.view_network(view)
    # NovaShield's next address may be any other one of the network that has its address now: that network is not blocked at all, unless
    # the address is known to be fixed. Around every other protected address the network stays blocked
    moving = NetSet(selfaddr.moving_networks(db, NetSet(listed), [view]))
    never = NetSet(protected_networks(db, settings) + ([own] if own else []))
    block = without((n for n in listed if not moving.touches(n)), never)
    # NovaShield's own address is allowed per server by the gate (from sshd's SSH_CLIENT on that server);
    # what one host reports about itself never goes into the fleet-wide allow sets
    allow = _nets(settings.get("shield_allowlist") or [])
    b4, b6 = _collapse(block)
    a4, a6 = _collapse(allow)
    return {"block4": b4, "block6": b6, "allow4": a4, "allow6": a6}


_sets_lock = threading.Lock()
_sets: dict[str, Any] = {"key": None, "listed": [], "ranges": None, "sets": {}}


def fleet_sets(settings: dict[str, Any], view: str = "") -> dict[str, list[str]]:
    """The blocklist, the same for every server (run it in a worker thread). It is computed again only when a block,
    a feed or something that is never blocked has changed. view: the address this server sees NovaShield at - its own
    blocklist never contains it."""
    from .db import session_scope

    with _sets_lock, session_scope() as db:
        now = utcnow()
        ids = [i for i, in db.query(ThreatIP.id).filter(ThreatIP.status == "blocked", or_(ThreatIP.blocked_until.is_(None),
                                                                                         ThreatIP.blocked_until >= now)).order_by(ThreatIP.id)]
        feeds = [tuple(r) for r in db.query(BlockFeed.id, BlockFeed.last_fetch).filter(BlockFeed.enabled.is_(True)).order_by(BlockFeed.id)]
        key = (ids, feeds, sorted(map(str, _nets(settings.get("shield_allowlist") or []))), [str(n) for n in protected_networks(db, settings)],
               sorted(selfaddr.seen_addresses(db)))
        if _sets["key"] != key:
            listed = listed_networks(db, now)
            _sets.update(key=key, listed=listed, ranges=NetSet(listed), sets={"": desired_sets(db, settings, now, "", listed)})
        own = selfaddr.view_network(view)
        name = str(own) if own is not None and _sets["ranges"].touches(own) else ""
        if name not in _sets["sets"]:
            _sets["sets"][name] = desired_sets(db, settings, now, view, _sets["listed"])
        return _sets["sets"][name]


_left_out: dict[str, Any] = {"key": None, "feeds": {}}


def left_out(db: Session, never: NetSet) -> dict[int, tuple[list[str], int]]:
    """What is not blocked of the feeds and country or provider blocks: (networks left out because NovaShield itself comes from there and
    its address may change, the number of networks around other protected addresses). Counted again after a change."""
    feeds = db.query(BlockFeed).filter(BlockFeed.enabled.is_(True)).order_by(BlockFeed.id).all()
    views = sorted({h.observed_source_ip for h in selfaddr.host_rows(db) if selfaddr.view_of(h) is not None})
    key = ([(f.id, f.name, f.last_fetch, len(f.entries or [])) for f in feeds], never.ranges, views, sorted(selfaddr.seen_addresses(db)))
    if _left_out["key"] != key:
        nets = {f.id: _collapse_nets(_nets(f.entries or [])) for f in feeds}
        moving = NetSet(selfaddr.moving_networks(db, NetSet(n for f in nets.values() for n in f), views))
        _left_out.update(key=key, feeds={i: ([str(n) for n in f if moving.touches(n)], sum(never.touches(n) and not moving.touches(n) for n in f)) for i, f in nets.items()})
    return _left_out["feeds"]


def sets_hash(sets: dict[str, list[str]], opts: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps([sets, opts], sort_keys=True).encode()).hexdigest()


# =========================================================================== feeds


# A subscribed feed is someone else's server: its entries may be no broader than these prefixes, one feed may
# cover at most this many addresses, and a feed that suddenly grows a lot is not applied (NovaShield keeps the
# previous list and reports it). Country and ASN blocks are the admin's own choice and not limited here; the
# gate's coverage limit on each server applies to everything together.
FEED_MIN_PREFIX = {4: 12, 6: 24}
FEED_MAX_COVER = {4: 2 ** 26, 6: 2 ** 104}  # a /6 of IPv4, a /24 of IPv6
FEED_LINES, FEED_ENTRIES = 500_000, 50_000  # read and used of one feed


def coverage(entries: Iterable[str]) -> dict[int, int]:
    total = {4: 0, 6: 0}
    for n in _collapse_nets(_nets(entries)):
        total[n.version] += n.num_addresses
    return total


def _collapse_nets(nets: list[IPNet]) -> list[IPNet]:
    out: list[IPNet] = []
    for v in (4, 6):
        out += list(ipaddress.collapse_addresses([n for n in nets if n.version == v]))
    return out


def check_feed(new: list[str], old: list[str] | None) -> str:
    """Why a downloaded feed must not be applied ("" = fine)."""
    cur, prev = coverage(new), coverage(old or [])
    for v in (4, 6):
        if cur[v] > FEED_MAX_COVER[v]:
            return (f"the feed covers {cur[v]:,} IPv{v} addresses - more than NovaShield accepts from one feed "
                    f"({FEED_MAX_COVER[v]:,}); the previous list stays")
        unit = 2 ** 20 if v == 4 else 2 ** 84
        if old and cur[v] > 4 * prev[v] + unit:
            return (f"the feed grew from {prev[v]:,} to {cur[v]:,} IPv{v} addresses at once - not applied, the previous "
                    "list stays. If the feed really grew, remove it and add it again.")
    return ""


def read_feed(text: str, old: list[str] | None) -> tuple[list[str] | None, str]:
    """A downloaded feed: (its entries - None when they must not be applied -, why not or what was left out). Worker thread:
    a long one takes some seconds."""
    entries, note = parse_feed(text, FEED_ENTRIES + 1), ""
    if len(entries) > FEED_ENTRIES:
        entries, note = entries[:FEED_ENTRIES], f"only the first {FEED_ENTRIES:,} entries of this feed are used"
    elif text.count("\n") > FEED_LINES:
        note = f"only the first {FEED_LINES:,} lines of this feed are read"
    refused = check_feed(entries, old)
    return (None, refused) if refused else (entries, note)


def parse_feed(text: str, limit: int = FEED_ENTRIES) -> list[str]:
    out = []
    for raw in text.split("\n", FEED_LINES)[:FEED_LINES]:
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("{"):
            try:
                line = str(json.loads(line).get("cidr", ""))
            except ValueError:
                continue
        tok = re.split(r"[\s;,#]", line, maxsplit=1)[0]
        net = net_obj(tok)
        if net is None:
            continue
        if any(net.version == p.version and net.overlaps(p) for p in PRIVATE):
            continue  # never import private/reserved ranges (some feeds include bogons)
        if net.prefixlen < FEED_MIN_PREFIX[net.version]:
            continue  # huge ranges in a blocklist are a mistake or an attack
        out.append(str(net))
        if len(out) >= limit:
            break
    return out
