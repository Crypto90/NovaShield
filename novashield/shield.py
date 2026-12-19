# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Active Shield: attack detection from logs, fleet-wide threat scoring and nftables enforcement."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable
from urllib.parse import unquote_plus

from sqlalchemy.orm import Session

from .netutil import clean_ip, ip_obj, net_obj, single_host_net
from .models import BlockFeed, Host, ThreatEvent, ThreatIP, User, utcnow
from .notify import notify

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
    "mail_auth": "mail login failures (SMTP / IMAP)", "proxmox_auth": "Proxmox login failures",
    "nextcloud_auth": "Nextcloud login failures", "vaultwarden_auth": "Vaultwarden login failures",
    "homeassistant_auth": "Home Assistant login failures",
    "trap_fetch": "fetched a fake secret", "trap_crawl": "crawled a forbidden trap path", "trap_use": "used a fake login",
}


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
    if not m:
        return timezone.utc
    delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    return timezone(delta if m.group(1) == "+" else -delta)


def parse_syslog_ts(line: str, host_tz: str, now: datetime) -> datetime | None:
    m = ISO_TS.match(line)
    if m:
        dt = datetime.fromisoformat(m.group(1))
        tz = timezone.utc if m.group(2) in (None, "Z") else _tz(m.group(2))
        if m.group(2) is None:
            tz = _tz(host_tz)
        return dt.replace(tzinfo=tz).astimezone(timezone.utc).replace(tzinfo=None)
    m = SYSLOG_TS.match(line)
    if m:
        month = MONTHS.get(m.group(1))
        if not month:
            return None
        local = datetime(now.year, month, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), tzinfo=_tz(host_tz))
        dt = local.astimezone(timezone.utc).replace(tzinfo=None)
        if dt - now > timedelta(days=2):  # December logs read in January
            dt = dt.replace(year=dt.year - 1)
        return dt
    return None


SSH_RULES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"Failed password for invalid user|Invalid user "), "ssh_invalid_user"),
    (re.compile(r"Failed password for |authentication failure;.*rhost="), "ssh_failed"),
    (re.compile(r"maximum authentication attempts exceeded|Connection closed by (authenticating|invalid) user|Disconnected from (authenticating|invalid) user"), "ssh_preauth"),
    (re.compile(r"Did not receive identification|banner exchange|Unable to negotiate|Bad protocol version|invalid format"), "ssh_probe"),
]
SSH_ACCEPT = re.compile(r"Accepted (password|publickey|keyboard-interactive/pam|keyboard-interactive) for (\S+) from (\S+) port \d+")
# sshd writes the client address as "<ip> port <n>" AFTER anything the client chose (the user name can contain
# spaces and look like an address) - so the address is the LAST "<ip> port <n>" of the message, never a guess.
SSH_SOURCE = re.compile(r"(?:^|\s)(?:from\s+)?(\S+) port (\d{1,5})(?=$|[\s:])")


def ssh_source(body: str) -> str | None:
    found = SSH_SOURCE.findall(body)
    return valid_ip(found[-1][0]) if found else None


def parse_ssh_line(line: str, host_tz: str, now: datetime) -> LogEvent | None:
    ts = parse_syslog_ts(line, host_tz, now) or now
    body = line.split("]: ", 1)[-1] if "]: " in line else line
    m = SSH_ACCEPT.search(body)
    if m:
        ip = ssh_source(body)
        if ip:
            return LogEvent(ts, ip, "ssh_login", line[:300], user=m.group(2), extra={"method": m.group(1)})
        return None
    for rx, kind in SSH_RULES:
        if rx.search(line):
            ip = ssh_source(body)
            if not ip:
                return None
            user = ""
            um = re.search(r"(?:invalid user|for|user) (\S+) from", body)
            if um:
                user = um.group(1)
            return LogEvent(ts, ip, kind, line[:300], user=user)
    return None


# --------------------------------------------------------------------------- logins of self-hosted services
# Lines come from the journal of the service's own unit (set by journald from the cgroup - a local user cannot log
# into another service's unit), from the JSON log of the app's Docker container, or from Nextcloud's own log.
_IP = r"([0-9A-Fa-f:.]{3,45})"
APP_RULES: list[tuple[re.Pattern, str, int]] = [
    (re.compile(r"\[" + _IP + r"\]:? SASL \S+ authentication failed"), "mail_auth", 1),  # Postfix
    (re.compile(r"\(auth failed[^)]*\):.*\brip=" + _IP), "mail_auth", 1),  # Dovecot: connection closed after failures
    (re.compile(r"authentication failure; rhost=\[?(?:::ffff:)?" + _IP), "proxmox_auth", 1),  # PVE, PBS
    (re.compile(r"Username or password is incorrect\. Try again\. IP: " + _IP), "vaultwarden_auth", 1),
    (re.compile(r"Invalid admin token\. IP: " + _IP), "vaultwarden_auth", 3),
    (re.compile(r"invalid authentication from " + _IP), "homeassistant_auth", 1),
    (re.compile(r"Login failed: .*\(Remote IP: '?" + _IP), "nextcloud_auth", 1),
    (re.compile(r'Bruteforce attempt from \\?"' + _IP), "nextcloud_auth", 3),
]
APP_HINT = re.compile(r"authentication fail|auth failed|Username or password is incorrect|Invalid admin token|"
                      r"invalid authentication|Login failed|Bruteforce attempt", re.I)
_JSON_TIME = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?$")


def _json_ts(value: Any, now: datetime) -> datetime:
    m = _JSON_TIME.match(str(value or "").strip())
    if not m:
        return now
    tz = timezone.utc if m.group(2) in (None, "Z") else _tz(m.group(2))
    return datetime.fromisoformat(m.group(1)).replace(tzinfo=tz).astimezone(timezone.utc).replace(tzinfo=None)


def parse_app_line(line: str, host_tz: str, now: datetime) -> LogEvent | None:
    """A failed login of a self-hosted service: journal line, Docker JSON log line or Nextcloud log line."""
    line = line[:MAX_SCAN]
    if not APP_HINT.search(line):
        return None
    ts, msg, remote = None, line, None
    if line.startswith("{"):
        try:
            d = json.loads(line)
        except ValueError:
            return None
        if not isinstance(d, dict):
            return None
        if "log" in d:  # Docker json-file: {"log": "...", "stream": "stdout", "time": "..."}
            msg, ts = str(d.get("log", "")), _json_ts(d.get("time"), now)
        else:  # Nextcloud: {"time": "...", "remoteAddr": "...", "message": "Login failed: ..."}
            msg, ts = str(d.get("message", "")), _json_ts(d.get("time"), now)
            remote = valid_ip(str(d.get("remoteAddr") or ""))  # set by Nextcloud, not part of the user's input
    else:
        ts = parse_syslog_ts(line, host_tz, now)
    msg = msg[:MAX_SCAN]
    for rx, kind, count in APP_RULES:
        m = rx.search(msg)
        if not m:
            continue
        cand = m.group(1).rstrip(".,;:")
        if cand.count(":") == 1 and "." in cand:  # address:port (Proxmox Backup Server)
            cand = cand.split(":")[0]
        ip = remote if kind == "nextcloud_auth" and remote else valid_ip(cand)
        if not ip:
            return None
        sample = re.sub(r"\s+", " ", msg.strip())[:300]
        return LogEvent(ts or now, ip, kind, sample, extra={"count": count} if count > 1 else {})
    return None


EXPLOIT_PATHS = re.compile(
    r"(/\.env(\.|$|\?|/)|/\.git/|/\.svn/|/\.hg/|/\.aws/|/\.ssh/|/\.htpasswd|/\.DS_Store|/\.vscode/|/\.idea/|"
    r"/\.(bash_)?history|wp-config\.php(\.|~)|/phpmyadmin|/pma/|/myadmin/|/vendor/phpunit|/cgi-bin/.*\.(sh|cgi)|"
    r"/boaform|/HNAP1|/GponForm|/setup\.cgi|/shell\?|/actuator/(env|heapdump|gateway)|/solr/admin|/console/login|"
    r"/manager/html|/jmx-console|/(admin|backup|db|database|dump|sql|site|www)\.(sql|zip|tar|tar\.gz|tgz|rar|7z|bak)$|"
    r"/server-status|/(phpinfo|info|test|php_info)\.php|/docker-compose\.ya?ml|/containers/json|/v2/_catalog|"
    r"/remote/(login|fgt_lang)|/dana-na/|/global-protect/|/cgi-bin/luci|/mgmt/tm/|/geoserver/|/telescope/requests|"
    r"/_ignition/execute-solution|/owa/auth/|/autodiscover/autodiscover\.json|/\.well-known/[^/]*\.php|"
    r"/wp-content/plugins/[^/]+/readme\.txt|/(xampp|webdav|config|install)/|/etc/passwd|/hudson|/druid/index\.html|"
    r"/api/v1/pods|/debug/pprof|/_profiler|/sftp-config\.json|/aws\.yml|/config\.json\.bak)",
    re.I,
)
MAX_SCAN = 2048
INJECTION = re.compile(
    # SQL comments are matched linearly (a /*...*/ alternative with .*? backtracks exponentially over many blocks)
    r"(union(?:\s|\+|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/)+(?:all(?:\s|\+)+)?select\s|select\s.{0,200}?from\s+information_schema|"
    r"sleep\(\s*\d+\s*\)|benchmark\(|"
    r"\bwaitfor\s+delay\b|extractvalue\(|updatexml\(|'\s*or\s+'?\d+'?\s*=\s*'?\d|\bor\s+1\s*=\s*1\b|"
    r"<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*\bon\w+=|document\.cookie|"
    r"\.\./\.\./|/proc/self/environ|php://(filter|input)|file://|expect://|data://text|"
    r"\$\{jndi:|\$\{(\$\{|env:|lower:|upper:|::-)|;\s*(wget|curl)\s|\|\s*(sh|bash)\b|`(wget|curl|id|uname)|"
    r"\$\((wget|curl|id|uname|cat)|cmd\.exe|/bin/(ba)?sh|base64_decode\(|\beval\(|\bsystem\(|shell_exec|"
    r"passthru\(|eval-stdin\.php|\bnc\s+-e\b|allow_url_include|auto_prepend_file|169\.254\.169\.254|"
    r"metadata\.google\.internal|class\.module\.classloader|\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\d+\*\d+\}|"
    r"<!entity|<!doctype[^>]*\bsystem\b|\[\$(ne|gt|lt|regex|where|nin)\]|\{\s*\"\$(ne|gt|where|regex)\"|"
    r"__proto__|constructor\[prototype\]|\r\n(set-cookie|location|content-length)\s*:|"
    r"\.\.[/\\](etc|windows|boot\.ini|proc|var/log)|%c0%ae|%252e%252e|\.\.;/|/\.\.\\)",
    re.I,
)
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
BAD_METHODS = {"TRACE", "TRACK", "CONNECT", "DEBUG", "PROPPATCH", "SEARCH"}
COMBINED = re.compile(r'(\S+) \S+ (?P<user>\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')


WAF_SCORE_RULES = {"949110", "980130", "980170", "959100"}  # CRS anomaly evaluation / correlation rules


def parse_waf_entry(d: dict[str, Any], now: datetime, host_tz: str = "+0000") -> tuple[LogEvent | None, dict[str, Any] | None]:
    """ModSecurity JSON audit log entry (libmodsecurity 3 and mod_security 2 formats).

    Only transactions the WAF blocked or whose anomaly score crossed the threshold count as attacks - CRS also logs
    low-score notices (e.g. a numeric Host header) for ordinary visitors.
    """
    t = d.get("transaction") or {}
    if "client_ip" in t:  # libmodsecurity 3 (nginx)
        ip = valid_ip(str(t.get("client_ip", "")))
        req = t.get("request") or {}
        method, uri = str(req.get("method", "")), str(req.get("uri", ""))
        code = int((t.get("response") or {}).get("http_code") or 0)
        msgs = [(str((m.get("details") or {}).get("ruleId", "")), str(m.get("message", ""))) for m in t.get("messages") or []]
        try:
            ts = datetime.strptime(" ".join(str(t.get("time_stamp", "")).split()), "%a %b %d %H:%M:%S %Y")
            ts = ts.replace(tzinfo=_tz(host_tz)).astimezone(timezone.utc).replace(tzinfo=None)
        except ValueError:
            ts = now
    else:  # mod_security 2 (Apache)
        ip = valid_ip(str(t.get("remote_address", "")))
        rl = str((d.get("request") or {}).get("request_line", "")).split(" ")
        method, uri = (rl[0] if rl else ""), (rl[1] if len(rl) > 1 else "")
        code = int((d.get("response") or {}).get("status") or 0)
        msgs = []
        for m in (d.get("audit_data") or {}).get("messages") or []:
            rid = re.search(r'\[id "(\d+)"\]', str(m))
            txt = re.search(r'\[msg "([^"]*)"\]', str(m))
            msgs.append((rid.group(1) if rid else "", txt.group(1) if txt else str(m)[:120]))
        try:
            ts = datetime.strptime(str(t.get("time", "")).split(".")[0] + " " + str(t.get("time", "")).split(" ")[-1], "%d/%b/%Y:%H:%M:%S %z")
            ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
        except ValueError:
            ts = now
    if not ip:
        return None, None
    hdrs = ((t.get("request") or {}) if "client_ip" in t else (d.get("request") or {})).get("headers") or {}
    ua = ""
    if isinstance(hdrs, dict):
        ua = next((str(v) for k, v in hdrs.items() if str(k).lower() == "user-agent"), "")[:MAX_SCAN]
    info = {"ip": ip, "ts": ts, "status": code, "waf": True, "ua": ua}
    blocked = code == 403 and bool(msgs)
    exceeded = any(rid in WAF_SCORE_RULES for rid, _ in msgs)
    if not (blocked or exceeded):
        return None, info
    reasons = [m for rid, m in msgs if rid not in WAF_SCORE_RULES | {"920350"} and m][:3]  # 920350: numeric Host header (noise)
    rules = [rid for rid, _ in msgs if rid and rid not in WAF_SCORE_RULES][:6]
    sample = f"{method} {uri[:160]} -> {code} [{', '.join(rules)}] {'; '.join(reasons)}"[:400]
    return LogEvent(ts, ip, "waf_block" if code == 403 else "waf_alert", sample, status=code), info


def parse_web_line(line: str, now: datetime, host_tz: str = "+0000") -> tuple[LogEvent | None, dict[str, Any] | None]:
    """Return (attack event or None, request info for rate/404 accounting)."""
    ip = ts = None
    method = path = ua = ref = ""
    status = 0
    if line.startswith('{"transaction"'):
        try:
            return parse_waf_entry(json.loads(line), now, host_tz)
        except (ValueError, TypeError, AttributeError):
            return None, None
    if line.startswith("{"):
        try:
            d = json.loads(line)
            req = d.get("request", {})
            ip = valid_ip(str(req.get("client_ip") or req.get("remote_ip") or ""))
            uri = req.get("uri", "")
            method = req.get("method", "")
            path = uri
            ua = ((req.get("headers") or {}).get("User-Agent") or [""])[0]
            ref = ((req.get("headers") or {}).get("Referer") or [""])[0]
            user = str(d.get("user_id") or "")
            status = int(d.get("status", 0))
            ts = datetime.fromtimestamp(float(d.get("ts", 0)), timezone.utc).replace(tzinfo=None)
        except (ValueError, TypeError, AttributeError):
            return None, None
    else:
        m = COMBINED.search(line)
        if not m:
            return None, None
        ip = valid_ip(m.group(1))
        user = "" if m.group("user") == "-" else m.group("user")
        try:
            ts = datetime.strptime(m.group(3), "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc).replace(tzinfo=None)
        except ValueError:
            ts = now
        req = m.group(4).split(" ")
        method = req[0] if req else ""
        path = req[1] if len(req) > 1 else m.group(4)
        status = int(m.group(5))
        ua = m.group(8) or ""
        ref = "" if m.group(7) in (None, "-") else m.group(7)
    if not ip:
        return None, None
    path, ua = (path or "")[:MAX_SCAN], ua[:MAX_SCAN]  # a log line cannot make the patterns work on megabytes
    decoded = unquote_plus(unquote_plus(path))[:MAX_SCAN]
    # rejected login *submissions* only: apps polling a session endpoint while logged out also get 401 on GET
    info = {"ip": ip, "ts": ts, "status": status, "ua": ua, "ref": str(ref or "")[:300], "path": path[:300], "user": user[:128],
            "auth": method in ("POST", "PUT", "PATCH") and status in (401, 403) and bool(AUTH_PATHS.search(decoded.split("?")[0]))}
    sample = f'{method} {path[:200]} -> {status} "{ua[:80]}"'
    # binary / foreign protocol on the HTTP port (TLS ClientHello, SSH banner, RDP cookie ...), odd methods, open-proxy tests
    first = method or path or ""
    if first.startswith("\\x") or first.startswith("SSH-") or "mstshash" in (path or "") or method in BAD_METHODS \
            or re.match(r"^https?://", path or "", re.I):
        return LogEvent(ts, ip, "web_probe", sample, status=status), info
    if INJECTION.search(decoded) or INJECTION.search(path or "") or INJECTION.search(ua) or (method and not re.match(r"^[A-Z]{3,10}$", method)):
        return LogEvent(ts, ip, "web_injection", sample, status=status), info
    if SCANNER_UA.search(ua):
        return LogEvent(ts, ip, "web_scanner", sample, status=status), info
    if EXPLOIT_PATHS.search(decoded) and status not in (200, 206, 304):
        return LogEvent(ts, ip, "web_exploit", sample, status=status), info
    if AI_CRAWLER_UA.search(ua):
        return LogEvent(ts, ip, "web_ai_crawler", sample, status=status), info
    if method == "POST" and WEB_LOGIN_PATHS.search(decoded):
        return LogEvent(ts, ip, "web_bruteforce", sample, status=status), info
    return None, info


def parse_log_batch(ssh_lines: list[str], web_lines: list[str], host_tz: str, now: datetime,
                    ssh_cursor: float, web_cursor: float, flood_threshold: int = 1500,
                    window_s: float = 300, cursors: dict[str, float] | None = None,
                    own_probe: Callable[[str, datetime, str], bool] | None = None,
                    app_lines: Iterable[str] = (),
                    traffic: Callable[[dict[str, Any]], None] | None = None,
                    trap: Any = None) -> tuple[list[LogEvent], float, float]:
    """Parse collected log tails. Returns (events, new_ssh_cursor, new_web_cursor).

    WAF audit entries have their own cursor (cursors["waf"], read and updated in place): they carry the same
    timestamps as the access log lines of the same requests, so a shared cursor would skip them.
    own_probe(ip, ts, user_agent): True for NovaShield's own scan requests - they count for nothing.
    app_lines: logins of self-hosted services (mail, Proxmox, Nextcloud ...) - own cursor cursors["app"].
    traffic(info): called with every new access log request (the cross-address statistics of novashield.botnet).
    trap: a traps.Lookup that recognizes bait logins and fake files.
    """
    events: list[LogEvent] = []
    floor = now - timedelta(hours=24)
    ssh_after = max(datetime.fromtimestamp(ssh_cursor, timezone.utc).replace(tzinfo=None), floor) if ssh_cursor else floor
    web_after = max(datetime.fromtimestamp(web_cursor, timezone.utc).replace(tzinfo=None), floor) if web_cursor else floor
    max_ssh, max_web = ssh_after, web_after
    waf_cursor = float((cursors or {}).get("waf", 0) or 0)
    waf_after = max(datetime.fromtimestamp(waf_cursor, timezone.utc).replace(tzinfo=None), floor) if waf_cursor else floor
    max_waf = waf_after
    for line in ssh_lines:
        if line.startswith("#"):
            continue
        ev = parse_ssh_line(line, host_tz, now)
        if ev and ev.ts > ssh_after:
            events.append(ev)
            max_ssh = max(max_ssh, ev.ts)
            hit = trap.line(ev, line, "SSH login") if trap is not None else None
            if hit:
                events.append(hit)
    per_ip_404: dict[str, int] = defaultdict(int)
    per_ip_err: dict[str, int] = defaultdict(int)
    per_ip_auth: dict[str, int] = defaultdict(int)
    per_ip_req: dict[str, list[datetime]] = defaultdict(list)
    for line in web_lines:
        if line.startswith("#"):
            continue
        ev, info = parse_web_line(line, now, host_tz)
        if not info:
            continue
        if own_probe is not None and info.get("ua") and own_probe(info["ip"], info["ts"], info["ua"]):
            if info.get("waf"):  # NovaShield's own scan request: moves the cursor, counts for nothing
                max_waf = max(max_waf, info["ts"]) if info["ts"] > waf_after else max_waf
            elif info["ts"] > web_after:
                max_web = max(max_web, info["ts"])
            continue
        if info.get("waf"):  # own cursor; the access log already counts the same request for 404/error/flood statistics
            if info["ts"] > waf_after:
                max_waf = max(max_waf, info["ts"])
                if ev:
                    events.append(ev)
            continue
        if info["ts"] <= web_after:
            continue
        max_web = max(max_web, info["ts"])
        if ev:
            events.append(ev)
        hit = trap.web(info) if trap is not None else None
        if hit:
            events.append(hit)
        if info["status"] == 404:
            per_ip_404[info["ip"]] += 1
        elif info["status"] in (400, 403, 405) and not info.get("auth"):
            per_ip_err[info["ip"]] += 1
        if info.get("auth"):
            per_ip_auth[info["ip"]] += 1
        per_ip_req[info["ip"]].append(info["ts"])
        if traffic is not None:
            traffic(info)
    events += aggregate_web(per_ip_404, per_ip_req, flood_threshold, window_s, per_ip_err, per_ip_auth)
    to_epoch = lambda d: d.replace(tzinfo=timezone.utc).timestamp()  # noqa: E731
    app_cursor = float((cursors or {}).get("app", 0) or 0)
    app_after = max(datetime.fromtimestamp(app_cursor, timezone.utc).replace(tzinfo=None), floor) if app_cursor else floor
    max_app = app_after
    for line in app_lines:
        if line.startswith("#"):
            continue
        ev = parse_app_line(line, host_tz, now)
        if ev and ev.ts > app_after:
            events.append(ev)
            max_app = max(max_app, ev.ts)
            hit = trap.line(ev, line, "login to a service") if trap is not None else None
            if hit:
                events.append(hit)
    if cursors is not None:
        cursors["waf"] = to_epoch(max_waf)
        cursors["app"] = to_epoch(max_app)
    return events, to_epoch(max_ssh), to_epoch(max_web)


def aggregate_web(per_ip_404: dict[str, int], per_ip_req: dict[str, list[datetime]], flood_threshold: int,
                  window_s: float, per_ip_err: dict[str, int] | None = None, per_ip_auth: dict[str, int] | None = None) -> list[LogEvent]:
    events = []
    last = lambda ip: max(per_ip_req[ip]) if per_ip_req.get(ip) else utcnow()  # noqa: E731
    for ip, n in per_ip_404.items():
        if n >= 20:
            events.append(LogEvent(last(ip), ip, "web_404", f"{n} x 404", extra={"count": n}))
    for ip, n in (per_ip_err or {}).items():
        if n >= 30:
            events.append(LogEvent(last(ip), ip, "web_errors", f"{n} x 400/403/405", extra={"count": n}))
    for ip, n in (per_ip_auth or {}).items():
        if n >= 5:  # a few typos are normal, a stream of rejected logins is not
            events.append(LogEvent(last(ip), ip, "web_auth_fail", f"{n} rejected logins (401/403)", extra={"count": n}))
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


def protected_entries(db: Session, settings: dict[str, Any]) -> list[tuple[IPNet, str]]:
    """Every network the Active Shield never blocks, with the reason shown in the UI."""
    from . import selfaddr

    out: list[tuple[IPNet, str]] = [(n, "on the allowlist") for n in _nets(settings.get("shield_allowlist") or [])]
    if settings.get("shield_protect_private", True):
        out += [(n, "private or special address range") for n in PRIVATE]
    out += [(n, "CDN / proxy range") for n in _nets(CDN_RANGES)]
    # NovaShield's own outbound addresses (its scans must never block NovaShield or, over IPv6, its whole network)
    out += selfaddr.own_networks()
    # values reported by hosts or set by logins never widen to networks - except IPv6 to the /64 the address lives
    # in: privacy addresses rotate inside it, and attackers are grouped per /64 anyway
    for h in db.query(Host).all():
        n = _own_net(h.observed_source_ip)
        if n is not None:
            out.append((n, f"NovaShield's address as {h.name} sees it"))
        n = single_host_net(h.address) if h.kind in ("linux", "windows") and h.host_key else None
        if n is not None:
            out.append((n, f"address of your system {h.name}"))
    if settings.get("shield_allowlist_admin_ips", True):
        cutoff = utcnow() - timedelta(days=30)
        for u in db.query(User).filter(User.last_login >= cutoff, User.role == "admin").all():
            n = single_host_net(u.last_login_ip)
            if n is not None:
                out.append((n, "recent sign-in of an admin"))
    return out


def _own_net(value: Any) -> IPNet | None:
    """NovaShield's source address seen by a server: the address itself, for IPv6 the /64 around it."""
    n = single_host_net(value)
    if n is not None and n.version == 6:
        n = ipaddress.ip_network(f"{n.network_address}/64", strict=False)
    return n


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


def find_threat(db: Session, ip: str, settings: dict[str, Any] | None = None) -> "ThreatIP | None":
    """The threat entry of an address: its own one, or the one of its IPv6 network."""
    t = db.query(ThreatIP).filter(ThreatIP.ip == ip).first()
    if t is None:
        key, p = threat_key(ip, settings)
        if p:
            t = db.query(ThreatIP).filter(ThreatIP.ip == key, ThreatIP.prefix_len == p).first()
    return t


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


def ingest(db: Session, host: Host, events: list[LogEvent], settings: dict[str, Any], now: datetime | None = None) -> IngestResult:
    """Persist attack events and update fleet-wide IP scores."""
    now = now or utcnow()
    res = IngestResult()
    weights = dict(WEIGHTS)
    if not settings.get("shield_block_ai_crawlers", True):
        weights["web_ai_crawler"] = 0.0
    weights["trap_use"] = max(weights["trap_use"], float(settings.get("shield_threshold", 20) or 20) + 5)
    half_life = float(settings.get("shield_score_decay_hours", 24) or 24)
    grouped: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    from . import selfaddr

    for ev in events:
        if ev.kind != "ssh_login" and selfaddr.own_traffic(ev.ip, ev.ts):
            continue  # NovaShield's own scan (ports, TLS, SMB) from its own address
        if ev.kind == "ssh_login":
            res.logins.append(ev)
        else:
            grouped[(ev.ip, ev.kind)].append(ev)
    for (ip, kind), evs in grouped.items():
        count = sum(int(e.extra.get("count", 1)) for e in evs)
        last_ts = max(e.ts for e in evs)
        db.add(ThreatEvent(ip=ip, host_id=host.id, kind=kind, count=count, ts=last_ts, sample=evs[-1].sample[:500]))
        key, prefix = threat_key(ip, settings)  # the event keeps the real address, the score adds up per IPv6 /64
        t = db.query(ThreatIP).filter(ThreatIP.ip == key).first()
        if t is None:
            t = ThreatIP(ip=key, prefix_len=prefix, score=0.0, first_seen=last_ts, last_seen=last_ts, kinds={}, host_ids=[])
            db.add(t)
        ip = key
        base = decayed(t.score or 0.0, t.last_seen, now, half_life)
        add = weights.get(kind, 1.0) * count
        hosts = list(t.host_ids or [])
        if host.id not in hosts:
            if hosts:
                add += 10.0  # the same source attacks several of your systems
            hosts.append(host.id)
        t.host_ids = hosts
        t.score = round(base + add, 2)
        kinds = dict(t.kinds or {})
        kinds[kind] = kinds.get(kind, 0) + count
        t.kinds = kinds
        t.events_total = (t.events_total or 0) + count
        t.last_seen = max(t.last_seen or last_ts, last_ts)
        res.touched.add(ip)
        res.attack_events += count
    db.flush()
    _handle_logins(db, host, res, now)
    from . import traps

    traps.record(db, host, events, settings, now)
    return res


def _handle_logins(db: Session, host: Host, res: IngestResult, now: datetime) -> None:
    if not res.logins:
        return
    cursors = dict(host.log_cursors or {})
    known: list[str] = list(cursors.get("login_ips", []))
    src = host.observed_source_ip
    for ev in res.logins:
        if ev.ip == src:
            continue
        fails = db.query(ThreatEvent).filter(
            ThreatEvent.ip == ev.ip, ThreatEvent.kind.in_(["ssh_failed", "ssh_invalid_user", "ssh_preauth"]),
            ThreatEvent.ts >= now - timedelta(hours=24)).all()
        nfail = sum(f.count for f in fails)
        if nfail >= 5:
            msg = f"{ev.user}@{ev.ip} logged in via {ev.extra.get('method')} after {nfail} failed attempts in 24h"
            res.suspicious.append(msg)
            notify("login", "critical", f"Successful SSH login after brute force on {host.name}",
                   msg + ". Verify this was legitimate - otherwise isolate the host.", host=host.name,
                   dedup_key=f"susp:{host.id}:{ev.ip}", link_path=f"/#/hosts/{host.id}")
        elif ev.ip not in known:
            sev = "high" if ev.user == "root" else "medium"
            notify("login", sev, f"SSH login from new address on {host.name}",
                   f"{ev.user} logged in from {ev.ip} ({ev.extra.get('method')}).", host=host.name,
                   dedup_key=f"login:{host.id}:{ev.ip}", link_path=f"/#/hosts/{host.id}")
        if ev.ip not in known:
            known.append(ev.ip)
    cursors["login_ips"] = known[-100:]
    host.log_cursors = cursors


_single_host_blocks: dict[int, deque] = defaultdict(deque)  # host -> times of blocks only its logs justified


def _single_host_budget(host_id: int, limit: int, now_ts: float) -> bool:
    """One server's logs alone may block at most `limit` addresses an hour fleet-wide.

    Whoever has root on one server can write any log line; this keeps such a server from blocking half
    the internet for every other server. Evidence from two or more servers is not limited."""
    dq = _single_host_blocks[host_id]
    while dq and now_ts - dq[0] > 3600:
        dq.popleft()
    if len(dq) >= limit:
        return False
    dq.append(now_ts)
    return True


def evaluate(db: Session, settings: dict[str, Any], ips: Iterable[str] | None = None,
             now: datetime | None = None) -> list[ThreatIP]:
    """Apply block decisions. Returns newly blocked entries."""
    now = now or utcnow()
    mode = settings.get("shield_mode", "monitor")
    threshold = float(settings.get("shield_threshold", 20) or 20)
    bans = settings.get("shield_ban_hours") or [24, 168, 720]
    half_life = float(settings.get("shield_score_decay_hours", 24) or 24)
    # expire bans
    for t in db.query(ThreatIP).filter(ThreatIP.status == "blocked", ThreatIP.blocked_until.isnot(None),
                                       ThreatIP.blocked_until < now).all():
        t.status = "observed"
        t.score = round(decayed(t.score, t.last_seen, now, half_life), 2)
    if ips is None:  # the periodic run (scheduler): blocks NovaShield's own addresses never should have had
        release_own(db)
    if mode == "off":
        return []
    q = db.query(ThreatIP).filter(ThreatIP.status == "observed")
    if ips is not None:
        ips = list(ips)
        if not ips:
            return []
        q = q.filter(ThreatIP.ip.in_(ips))
    candidates = [t for t in q.all() if decayed(t.score, t.last_seen, now, half_life) >= threshold]
    if not candidates:
        return []
    entries = protected_entries(db, settings)
    try:
        limit = max(0, int(float(settings.get("shield_single_host_block_limit", 200) or 0)))
    except (TypeError, ValueError):
        limit = 200
    newly = []
    for t in candidates:
        kinds = ", ".join(f"{KIND_LABEL.get(k, k)} x{v}" for k, v in sorted((t.kinds or {}).items(), key=lambda kv: -kv[1])[:4])
        hosts = len(t.host_ids or [])
        why = protected_reason(target(t), entries)
        if why:
            if not (t.note or "").startswith("protected"):
                t.note = "protected"
            continue
        if mode == "protect" and limit and hosts == 1 and not _single_host_budget(t.host_ids[0], limit, time.time()):
            if t.note != "held":
                t.note = "held"
                host = db.get(Host, t.host_ids[0])
                hname = host.name if host else f"#{t.host_ids[0]}"
                notify("attack_detected", "high", f"{hname} reports unusually many attackers - blocks held",
                       f"The logs of {hname} alone justified {limit} blocks within an hour. Further blocks based only on "
                       "this server's logs wait until the hour is over, so one server cannot block large parts of the "
                       "internet for all others. If this is a real attack, raise 'blocks per server and hour' in the "
                       "Active Shield settings; if not, its logs may be forged - check who has root there.",
                       host=hname, dedup_key=f"held:{t.host_ids[0]}", link_path="/#/shield")
            continue
        if mode == "protect":
            hours = bans[min(t.block_count or 0, len(bans) - 1)]
            t.status = "blocked"
            t.blocked_until = now + timedelta(hours=float(hours))
            t.block_count = (t.block_count or 0) + 1
            newly.append(t)
            from . import intel

            if not t.prefix_len:  # reputation services know addresses, not networks
                intel.queue_report(t.ip, t.kinds or {}, f"{kinds} - automatically blocked")
            notify("attack_blocked", "high" if hosts > 1 or "web_injection" in (t.kinds or {}) else "medium",
                   f"Blocked {target(t)} for {hours}h", f"Score {t.score:.0f} - {kinds}. Seen on {hosts} system(s). "
                   f"Ban #{t.block_count}.", dedup_key=f"block:{t.ip}", link_path=f"/#/shield/ip/{t.ip}",
                   actions=[{"action": "unblock_ip", "params": {"ip": t.ip}, "label": "Unblock (false alarm)"}])
        else:
            notify("attack_detected", "medium", f"Attacker {target(t)} crossed the block threshold (monitor mode)",
                   f"Score {t.score:.0f} - {kinds}. Seen on {hosts} system(s). Enable 'protect' mode to block automatically.",
                   dedup_key=f"detect:{t.ip}", link_path=f"/#/shield/ip/{t.ip}",
                   actions=[{"action": "block_ip", "params": {"ip": t.ip, "hours": 24}, "label": "Block 24h"},
                            {"action": "block_ip", "params": {"ip": t.ip, "hours": 168}, "label": "Block 7 days"}])
    db.flush()
    return newly


_release_state: dict[str, Any] = {"t": 0.0, "sig": ""}


def release_own(db: Session, force: bool = False) -> list[str]:
    """Lift blocks that hit NovaShield's own addresses (e.g. its external scan over IPv6 before 0.4.5).
    Every 5 minutes, or at once when NovaShield's addresses change."""
    from . import selfaddr

    own = selfaddr.own_networks()
    sig = ",".join(sorted(str(n) for n, _ in own))
    if not own or (not force and sig == _release_state["sig"] and time.time() - _release_state["t"] < 300):
        return []
    _release_state.update(t=time.time(), sig=sig)
    lifted = []
    for t in db.query(ThreatIP).filter(ThreatIP.status == "blocked").all():
        why = protected_reason(target(t), own)
        if not why:
            continue
        t.status, t.blocked_until, t.note = "observed", None, f"protected: {why} - block lifted"
        lifted.append(target(t))
        if t.reported_at:
            from . import intel

            intel.queue_clear(t.ip)  # take back NovaShield's own reports of this address
    if lifted:
        db.flush()
        from .models import AuditLog

        db.add(AuditLog(actor="system", action="shield.unblock_own", target=", ".join(lifted)[:250],
                        detail="NovaShield's own address - its own scan traffic had been scored as an attack"))
        notify("attack_blocked", "medium", "Lifted blocks of NovaShield's own address",
               f"{', '.join(lifted[:5])} belong to NovaShield itself (its external scan had been counted as an "
               "attack). The blocks are lifted; NovaShield's own addresses are protected from now on.",
               dedup_key="unblock-own", link_path="/#/shield")
        from . import realtime

        realtime.broadcast_block([])
    return lifted


def host_threat_stats(db: Session, host_id: int, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    rows = db.query(ThreatEvent).filter(ThreatEvent.host_id == host_id, ThreatEvent.ts >= now - timedelta(hours=24)).all()
    ssh = [r for r in rows if r.kind.startswith("ssh_")]
    web = [r for r in rows if r.kind.startswith("web_") and r.kind != "web_ai_crawler"]
    def top(items):
        agg: dict[str, int] = defaultdict(int)
        for r in items:
            agg[r.ip] += r.count
        return [f"{ip} ({n})" for ip, n in sorted(agg.items(), key=lambda kv: -kv[1])[:10]]
    return {
        "ssh_failures_24h": sum(r.count for r in ssh if r.kind in ("ssh_failed", "ssh_invalid_user")),
        "ssh_attacker_ips_24h": len({r.ip for r in ssh}),
        "top_ssh_ips": top(ssh),
        "web_attacks_24h": sum(r.count for r in web if r.kind != "web_404"),
        "web_attacker_ips_24h": len({r.ip for r in web}),
        "top_web_ips": top(web),
        "ai_crawler_requests_24h": sum(r.count for r in rows if r.kind == "web_ai_crawler"),
    }


# =========================================================================== enforcement (nftables)


def _collapse(nets: Iterable[IPNet]) -> tuple[list[str], list[str]]:
    v4 = [n for n in nets if n.version == 4]
    v6 = [n for n in nets if n.version == 6]
    return ([str(n) for n in ipaddress.collapse_addresses(v4)], [str(n) for n in ipaddress.collapse_addresses(v6)])


def desired_sets(db: Session, settings: dict[str, Any], now: datetime | None = None) -> dict[str, list[str]]:
    now = now or utcnow()
    protected = protected_networks(db, settings)
    block: list[IPNet] = []
    for t in db.query(ThreatIP).filter(ThreatIP.status == "blocked").all():
        if t.blocked_until and t.blocked_until < now:
            continue
        block += _nets([target(t)])
    for f in db.query(BlockFeed).filter(BlockFeed.enabled.is_(True)).all():
        block += _nets(f.entries or [])
    # never enforce a block that overlaps a protected network
    block = [b for b in block if not any(b.version == p.version and b.overlaps(p) for p in protected)]
    # NovaShield's own address is allowed per server by the gate (from sshd's SSH_CLIENT on that server);
    # what one host reports about itself never goes into the fleet-wide allow sets
    allow = _nets(settings.get("shield_allowlist") or [])
    b4, b6 = _collapse(block)
    a4, a6 = _collapse(allow)
    return {"block4": b4, "block6": b6, "allow4": a4, "allow6": a6}


def sets_hash(sets: dict[str, list[str]], opts: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps([sets, opts], sort_keys=True).encode()).hexdigest()


# =========================================================================== feeds


# A subscribed feed is someone else's server: its entries may be no broader than these prefixes, one feed may
# cover at most this many addresses, and a feed that suddenly grows a lot is not applied (NovaShield keeps the
# previous list and reports it). Country and ASN blocks are the admin's own choice and not limited here; the
# gate's coverage limit on each server applies to everything together.
FEED_MIN_PREFIX = {4: 12, 6: 24}
FEED_MAX_COVER = {4: 2 ** 26, 6: 2 ** 104}  # a /6 of IPv4, a /24 of IPv6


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


def parse_feed(text: str, limit: int = 50000) -> list[str]:
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("{"):
            try:
                line = json.loads(line).get("cidr", "")
            except ValueError:
                continue
        tok = re.split(r"[\s;,#]", line)[0]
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
