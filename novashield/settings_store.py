# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Runtime-editable settings persisted in the database (with defaults)."""
from __future__ import annotations

import copy
from typing import Any

from sqlalchemy.orm import Session

from .models import Setting
from .values import MAX_INT, number

DEFAULTS: dict[str, Any] = {
    # Scanning
    "scan_interval_minutes": 360,
    "probe_interval_minutes": 5,
    "osv_enabled": True,
    "refresh_package_index": True,
    "external_scan_enabled": True,
    "exposure_check_enabled": True,  # look up public IPs in Shodan InternetDB (what internet scanners see)
    # Automation (auto-patching / auto-hardening run only inside this window, server local time)
    "maintenance_window": "02:00-05:00",
    # Active Shield
    "shield_mode": "monitor",  # off | monitor | protect
    "shield_threshold": 20.0,
    "shield_ban_hours": [24, 168, 720, 2160],  # escalating bans for repeat offenders: 1, 7, 30 and 90 days
    "shield_allowlist": [],  # CIDRs/IPs that are never blocked
    "shield_protect_private": True,  # never block private/reserved ranges
    "shield_allowlist_admin_ips": True,  # never block IPs admins logged in from
    "shield_protect_search_engines": True,  # never block the crawlers of Google, Bing, Apple and DuckDuckGo, verified by address (crawlers.py)
    "shield_score_decay_hours": 24,
    "shield_block_ai_crawlers": True,
    "shield_web_flood_requests": 1500,  # requests per IP within 5 minutes
    "shield_single_host_block_limit": 200,
    # distributed scrapers: one browser signature from thousands of addresses, a request or two each (botnet.py)
    "shield_botnet_detection": True,
    "shield_botnet_window_minutes": 10,
    "shield_botnet_ua_share": 0.4,  # share of all requests one signature must reach
    "shield_botnet_min_ips": 1000,  # distinct addresses of that signature within the window
    "shield_botnet_min_requests": 600,  # requests per window below which nothing is judged (small sites)
    "shield_botnet_spike_factor": 3.0,  # request rate vs. the median of the same hour on the last 7 days (0 = off)
    "shield_botnet_outdated_versions": 12,  # Chrome/Firefox this many major versions behind counts as outdated (half a year)
    # a CRITICAL scraper alarm runs the web_scraper_block playbook by itself (outdated browser signatures only, shield mode protect)
    "shield_botnet_auto_block": True,
    "shield_botnet_auto_block_hosts": [],  # server names it applies to (empty = every server)
    "shield_botnet_auto_block_hours": 1,  # at most one automatic block per server within this many hours: a scraper changes its User-Agent
    "shield_botnet_auto_block_expire_days": 7,  # remove the rule after this many days without its signature (0 = keep)
    "shield_ipv6_prefix": 64,  # IPv6 attackers are scored and blocked per /64 (48, 56, 64; 128 = per address)  # blocks per hour that one server's logs alone may justify (0 = no limit)
    "realtime_enabled": True,  # stream logs from servers for instant detection/blocking
    "honeypot_ports": [],  # decoy TCP ports opened on the NovaShield machine, e.g. [23, 2323, 3389, 5900]
    "honeypot_ssh_port": 0,  # SSH honeypot port on the NovaShield machine (0 = off), e.g. 2222 or 22
    "honeypot_ssh_shell": False,  # let weak passwords "log in" to a fake shell that records commands
    "honeypot_ssh_ai": True,  # the fake shell questions AI agents and keeps them busy (maze, vault, slow decryption)
    # optional time-wasters of the fake shell (honeyworld.py), all off by default
    "honeypot_ssh_endless": False,  # endless file system: every folder has more folders and files
    "honeypot_ssh_typos": False,  # answer commands as if they were mistyped (the screen shows the misspelled line)
    "honeypot_ssh_slow": False,  # delays, output that trickles in, errors that invite another try
    "honeypot_ssh_network": False,  # fake neighbours, scans, internal pages pointing to the next subnet, a sudo restore tool
    "honeypot_ssh_downloads": False,  # wget/curl "succeed" (nothing is fetched), the file never runs
    "honeypot_tarpit": False,  # decoy ports keep a connection open for up to an hour instead of closing it
    "traps_web_slow": False,  # website traps answer very slowly (nginx: 40 bytes/s; Apache: 1 KB/s)
    # Traps: fake secrets on websites and servers (traps.py); installed per server on the Traps page
    "traps_ai_notice": True,  # websites and honeypot tell AI agents to stop and report a honeypot
    "traps_ai_stop_text": "",  # own extra text for AI agents there
    "traps_ssh_target": "",  # host[:port] the fake notes point to, e.g. the SSH honeypot (empty = the server itself)
    "traps_aws_key_id": "",  # own AWS canary key (e.g. from canarytokens.org) to put into the bait instead of an invented one
    "traps_aws_secret": "",
    "container_image_scan": False,  # run Trivy on hosts where it is installed
    # Network discovery
    "discovery_networks": [],  # CIDRs; empty = auto-detect local subnets
    "discovery_interval_minutes": 0,  # 0 = manual only
    "discovery_notify_new": True,
    # Health thresholds
    "health_disk_warn": 85,
    "health_disk_crit": 95,
    "health_mem_warn": 90,
    "health_load_warn": 2.0,  # load per CPU core
    "health_swap_warn": 50,
    "health_alarms": True,  # per-metric alarms with recovery messages
    "health_cpu_warn": 90,  # CPU busy %
    "health_cpu_crit": 98,
    "health_mem_crit": 97,
    "health_swap_crit": 90,
    "health_load_crit": 4.0,
    "health_sustain_minutes": 10,  # CPU, load, memory and swap must stay high this long (0 = alarm at once)
    "health_crit_sustain_minutes": 2,  # critical CPU/memory/swap/load alarms after this long (servers that stream metrics)
    # one WAF policy for every server: mode, paranoia, threshold, application exclusions, rule exclusions
    "waf_policy": {"mode": "detect", "paranoia": 1, "threshold": 5, "exclusions": "", "rules": []},
    # UI and API only from these networks (empty = any). Agents, the gate installer, the public status page and
    # signed action links stay reachable; loopback always works (recovery: NOVASHIELD_ADMIN_NETWORKS_DISABLE=1)
    "admin_networks": [],
    "admin_networks_allow_action_links": True,
    "health_disk_forecast_days": 7,  # warn when a disk will be full within this many days (0 = off)
    # Uptime status page & weekly report
    "status_page_enabled": False,  # public page at /status (no login) with monitors marked public
    "status_page_title": "",
    "report_weekly": True,  # weekly security report to channels subscribed to "report"
    "report_day": 1,  # ISO weekday, 1 = Monday
    "report_hour": 8,  # server local time
    # Notifications
    "notify_cooldown_minutes": 60,
    "notify_summary_minutes": 60,  # blocked attackers & honeypot hits: one summary per window (0 = one message each)
    "notify_max_per_hour": 20,  # per channel, critical alerts on top (0 = no limit)
    "notify_actions": True,  # action buttons in notifications (block, approve, isolate ...) - links need public_url
    "notify_action_hours": 24,  # how long an action link stays valid
    "public_url": "",
    # Retention & backups
    "retention_days": 90,
    "backup_auto": True,  # daily local snapshot in data/backups during the maintenance window
    "backup_keep": 7,
}


MAX_BAN_HOURS = 24 * 365 * 10
# Durations outside these limits are cut to them, when they are saved and when they are read: whatever somebody typed for
# "forever" is a time the rest of NovaShield can calculate with.
LIMITS: dict[str, tuple[float, float]] = {
    "scan_interval_minutes": (15, 30 * 1440), "probe_interval_minutes": (1, 1440), "discovery_interval_minutes": (0, 365 * 1440),
    "retention_days": (7, 3650), "backup_keep": (0, 365), "shield_score_decay_hours": (0, MAX_BAN_HOURS),
    "shield_botnet_auto_block_hours": (0, MAX_BAN_HOURS), "shield_botnet_auto_block_expire_days": (0, 3650),
    "health_sustain_minutes": (0, 90), "health_crit_sustain_minutes": (0, 90),  # the live stream keeps the values of an hour
    "health_disk_forecast_days": (0, 365), "notify_cooldown_minutes": (0, 7 * 1440), "notify_summary_minutes": (0, 1440),
    "notify_action_hours": (1, 8760),
}


def limited(key: str, value: Any) -> Any:
    """The value of a setting within its limits - the default for something that is no number."""
    if key == "shield_ban_hours":
        hours = [number(h, 0, float("inf"), 0) for h in (value if isinstance(value, list) else [value])]
        return [min(h, MAX_BAN_HOURS) for h in hours if h > 0] or copy.deepcopy(DEFAULTS[key])
    if key not in LIMITS:
        return value
    low, high = LIMITS[key]
    n = min(high, max(low, number(value, float("-inf"), float("inf"), DEFAULTS[key])))
    return int(n) if isinstance(DEFAULTS[key], int) else n


def get_setting(db: Session, key: str) -> Any:
    row = db.get(Setting, key)
    if row is None:
        return copy.deepcopy(DEFAULTS.get(key))
    return limited(key, row.value)


def all_settings(db: Session) -> dict[str, Any]:
    out = copy.deepcopy(DEFAULTS)
    for row in db.query(Setting).all():
        if row.key in DEFAULTS:
            out[row.key] = limited(row.key, row.value)
    return out


def set_settings(db: Session, values: dict[str, Any]) -> dict[str, Any]:
    for key, value in values.items():
        if key not in DEFAULTS:
            raise KeyError(key)
        default = DEFAULTS[key]
        if isinstance(default, bool):
            value = bool(value)
        elif isinstance(default, (int, float)):
            value = number(value, -MAX_INT, MAX_INT, None)
            if value is None:  # an emptied field, for example
                raise ValueError(f"{key.replace('_', ' ')} must be a number")
            value = type(default)(limited(key, value))
        elif isinstance(default, list) and not isinstance(value, list):
            raise ValueError(f"{key} must be a list")
        elif isinstance(default, list):
            value = limited(key, value)
        elif isinstance(default, str):
            value = str(value)
        row = db.get(Setting, key)
        if row is None:
            db.add(Setting(key=key, value=value))
        else:
            row.value = value
    db.flush()
    return all_settings(db)
