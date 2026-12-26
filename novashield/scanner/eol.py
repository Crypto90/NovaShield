# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""End-of-life dates (end of standard security support) for common distributions."""
from __future__ import annotations

from datetime import date

# Dates are the end of free/standard security support. Ubuntu LTS releases can
# get extended (paid/registered) ESM coverage via Ubuntu Pro.
EOL: dict[str, dict[str, str]] = {
    "ubuntu": {
        "14.04": "2019-04-30", "16.04": "2021-04-30", "18.04": "2023-05-31", "20.04": "2025-05-31",
        "22.04": "2027-06-01", "24.04": "2029-05-31", "26.04": "2031-05-31",
        "23.04": "2024-01-25", "23.10": "2024-07-11", "24.10": "2025-07-10", "25.04": "2026-01-15",
        "25.10": "2026-07-09",
    },
    "debian": {"8": "2020-06-30", "9": "2022-06-30", "10": "2024-06-30", "11": "2026-08-31",
               "12": "2028-06-30", "13": "2030-06-30"},
    "centos": {"6": "2020-11-30", "7": "2024-06-30", "8": "2021-12-31"},
    "centos-stream": {"8": "2024-05-31", "9": "2027-05-31", "10": "2030-01-01"},
    "rhel": {"6": "2020-11-30", "7": "2024-06-30", "8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
    "rocky": {"8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
    "almalinux": {"8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
    "alpine": {"3.15": "2023-11-01", "3.16": "2024-05-23", "3.17": "2024-11-22", "3.18": "2025-05-09",
               "3.19": "2025-11-01", "3.20": "2026-04-01", "3.21": "2026-11-01", "3.22": "2027-05-01",
               "3.23": "2027-11-01"},
    "amzn": {"2": "2026-06-30", "2023": "2029-06-30"},
    "opensuse-leap": {"15.4": "2023-12-07", "15.5": "2024-12-31", "15.6": "2026-04-30"},
    "proxmox-ve": {"4": "2018-06-30", "5": "2020-07-31", "6": "2022-09-30", "7": "2024-07-31", "8": "2026-08-31"},
}


def eol_date(os_id: str, version_id: str, name: str = "") -> date | None:
    os_id = (os_id or "").lower()
    if os_id == "centos" and "stream" in (name or "").lower():
        os_id = "centos-stream"
    table = EOL.get(os_id)
    if not table or not version_id:
        return None
    candidates = [version_id]
    if os_id in ("rhel", "rocky", "almalinux", "centos", "centos-stream", "debian"):
        candidates.append(version_id.split(".")[0])
    if os_id in ("alpine", "opensuse-leap"):
        candidates.append(".".join(version_id.split(".")[:2]))
    for c in candidates:
        if c in table:
            return date.fromisoformat(table[c])
    return None
