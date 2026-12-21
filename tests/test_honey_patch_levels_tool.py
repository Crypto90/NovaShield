# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""tools/honey_patch_levels.py without the network: which days it picks and which version counts on a day."""
import importlib.util
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

spec = importlib.util.spec_from_file_location("honey_patch_levels", Path(__file__).parent.parent / "tools" / "honey_patch_levels.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


def test_ten_days_of_the_last_year_far_apart():
    days = [date(2026, 12, 13) - timedelta(days=9 * k) for k in range(60)][::-1]  # an image every 9 days, for well over a year
    got = tool.pick(days)
    assert len(got) == 10 and got == sorted(got) and got[-1] == days[-1]
    assert all((b - a).days >= 14 for a, b in zip(got, got[1:]))
    assert got[0] >= days[-1] - timedelta(days=tool.WINDOW)


def test_the_version_of_a_day_is_the_newest_published_before_it():
    t = lambda d: datetime.fromisoformat(d).replace(tzinfo=timezone.utc)  # noqa: E731
    entries = [{"pocket": "Proposed", "date_published": "2026-11-01T00:00:00Z", "status": "Superseded", "source_package_version": "3"},
               {"pocket": "Updates", "date_published": "2026-10-01T00:00:00Z", "status": "Superseded", "source_package_version": "2"},
               {"pocket": "Security", "date_published": "2026-09-20T00:00:00Z", "status": "Superseded", "source_package_version": "2"},
               {"pocket": "Release", "date_published": "2026-04-01T00:00:00Z", "status": "Superseded", "source_package_version": "1"},
               {"pocket": "Updates", "date_published": "2026-11-05T00:00:00Z", "status": "Deleted", "source_package_version": "4"}]
    pubs = tool.published(entries)
    assert pubs == [(t("2026-04-01"), "1"), (t("2026-09-20"), "2")]  # proposed and deleted ones never reach a server
    assert tool.at(pubs, t("2026-12-01"))[1] == "2" and tool.at(pubs, t("2026-05-01"))[1] == "1" and tool.at(pubs, t("2026-01-01")) is None
