# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""tools/honey_patch_levels.py without the network: which days it picks and which version counts on a day."""
import importlib.util
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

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


def _deb(files: dict[str, bytes]) -> bytes:
    """A .deb (ar: debian-binary, control.tar.xz, data.tar.xz) holding the given files."""
    import io
    import lzma
    import tarfile

    def tar(members: dict[str, bytes]) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as t:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size, info.mtime = len(data), 1734544793
                t.addfile(info, io.BytesIO(data))
        return lzma.compress(buf.getvalue())

    out = b"!<arch>\n"
    for name, data in (("debian-binary", b"2.0\n"), ("control.tar.xz", tar({"./control": b"Package: x\n"})), ("data.tar.xz", tar(files))):
        out += f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n".encode() + data + (b"\n" if len(data) % 2 else b"")
    return out


def _bzimage(banner: str) -> bytes:
    head = bytearray(0x4000)
    head[0x202:0x206] = b"HdrS"
    head[0x20E:0x210] = (0x1000 - 0x200).to_bytes(2, "little")
    head[0x1000:0x1000 + len(banner) + 1] = banner.encode() + b"\0"
    import random

    return bytes(head) + random.Random(1).randbytes(300000)  # does not compress: the package stays as big as a kernel


def test_the_kernel_banner_is_read_from_the_package_head():
    banner = "5.15.0-130-generic (buildd@lcy02-amd64-056) #140-Ubuntu SMP Wed Dec 18 17:59:53 UTC 2024"
    deb = _deb({"./boot/vmlinuz-5.15.0-130-generic": _bzimage(banner), "./usr/share/doc/x/changelog.gz": b"\x1f\x8b" * 3000})
    chunks = [deb[k:k + 4096] for k in range(0, len(deb), 4096)]
    seen = []

    def stream():
        for c in chunks:
            seen.append(len(c))
            yield c
    head = tool.deb_file(stream(), lambda p: "/boot/vmlinuz-" in p, 0x10000)
    assert tool.bzimage_banner(head) == banner
    assert sum(seen) < len(deb)  # it stopped reading once it had the head


def test_a_package_without_the_file_is_an_error():
    import pytest

    deb = _deb({"./usr/share/doc/x/copyright": b"text"})
    with pytest.raises(LookupError):
        tool.deb_file([deb], lambda p: p.endswith("/compiler"), 4096)
    with pytest.raises(ValueError):
        tool.bzimage_banner(b"\0" * 0x1000)


def test_a_renewed_list_keeps_its_days_and_adds_newer_ones():
    days = [date(2026, 12, 13) - timedelta(days=9 * k) for k in range(60)][::-1]
    first = tool.pick(days)
    later = days + [days[-1] + timedelta(days=9 * k) for k in range(1, 8)]  # two months of new images
    again = tool.pick(later, first)
    kept = [d for d in first if d >= later[-1] - timedelta(days=tool.WINDOW)]
    assert again[:len(kept)] == kept  # no machine's level moves
    new = again[len(kept):]
    assert new and all((b - a).days >= tool.APPEND_GAP for a, b in zip(again[len(kept) - 1:], new))
    assert again == sorted(again) and len(again) <= 40


def test_days_out_of_the_window_or_gone_are_dropped():
    days = [date(2026, 12, 13) - timedelta(days=9 * k) for k in range(60)][::-1]
    old = [date(2024, 1, 1), days[-30], days[-20], date(2026, 12, 12)]  # too old, kept, kept, no such image
    got = tool.pick(days, old)
    assert date(2024, 1, 1) not in got and date(2026, 12, 12) not in got and got[:2] == [days[-30], days[-20]]
    assert tool.pick(days, [date(2024, 1, 1)]) == tool.pick(days)  # nothing usable left: chosen anew


def _archive(days: list[date], bad: set[date]) -> httpx.MockTransport:
    """Cloud image listing, manifests (OpenSSH before its CVE fix on the `bad` days) and an empty Launchpad."""
    def answer(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url.endswith("/releases/jammy/"):
            return httpx.Response(200, text="".join(f'<a href="release-{d:%Y%m%d}/">' for d in days))
        if url.endswith(".manifest"):
            day = datetime.strptime(url.split("release-")[1][:8], "%Y%m%d").date()
            ssh = "1:8.9p1-3ubuntu0.6" if day in bad else "1:8.9p1-3ubuntu0.10"
            return httpx.Response(200, text=f"openssh-server\t{ssh}\nbash\t5.1-6ubuntu1.1\nlinux-image-5.15.0-91-generic\t5.15.0-91.101\n")
        if "all_milestones" in url:
            return httpx.Response(200, json={"entries": [{"name": "ubuntu-22.04.3", "date_targeted": "2023-08-10"}]})
        return httpx.Response(200, json={"entries": []})
    return httpx.MockTransport(answer)


def test_a_day_skipped_for_its_openssh_is_replaced(monkeypatch):
    monkeypatch.setattr(tool, "kernel_build", lambda c, kernel, version: ("banner", "gcc", 0))
    days = [date(2026, 12, 13) - timedelta(days=9 * k) for k in range(60)][::-1]
    plain = tool.pick(days)
    bad = {plain[-1], plain[3]}  # the newest and one in between
    with httpx.Client(transport=_archive(days, bad)) as c:
        levels = tool.release(c, {"id": "22.04", "code": "jammy", "php": "8.1", "pg": "14"})
    got = [date.fromisoformat(x["date"]) for x in levels]
    assert len(got) == tool.LEVELS and not bad & set(got) and got == sorted(got)
    assert got == tool.pick([d for d in days if d not in bad])  # chosen as if the skipped days had never been
    assert all(x["packages"]["openssh-server"] == "1:8.9p1-3ubuntu0.10" for x in levels)


def test_a_broken_connection_is_tried_again(monkeypatch):
    monkeypatch.setattr(tool.time, "sleep", lambda s: None)
    calls = []

    def flaky(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        if len(calls) < 3:
            raise httpx.ConnectError("reset", request=req)
        return httpx.Response(200, text="ok")
    with httpx.Client(transport=httpx.MockTransport(flaky)) as c:
        assert tool.get(c, "https://example.invalid/x").text == "ok" and len(calls) == 3
    calls.clear()
    with httpx.Client(transport=httpx.MockTransport(lambda req: (calls.append(req), (_ for _ in ()).throw(httpx.ConnectError("down", request=req)))[1])) as c:
        with pytest.raises(httpx.ConnectError):
            tool.get(c, "https://example.invalid/x")
    assert len(calls) == 4


def test_the_kernel_file_keeps_its_time_from_the_package():
    deb = _deb({"./boot/vmlinuz-5.15.0-130-generic": b"MZ" + b"\0" * 100})
    assert tool.deb_member([deb], lambda p: "/boot/vmlinuz-" in p, 16) == (b"MZ" + b"\0" * 14, 1734544793)


def test_the_build_time_of_a_package_is_its_changelog_time():
    """php -v and docker version show the changelog entry's time (SOURCE_DATE_EPOCH) - the .changes file's Date, in UTC."""
    tool._changes.clear()
    pub = tool.LP + "/+archive/primary/+sourcepub/7"
    entries = [{"source_package_name": "php8.1", "source_package_version": "8.1.2-1ubuntu2.29", "pocket": "Proposed", "self_link": pub + "x"},
               {"source_package_name": "php8.1", "source_package_version": "8.1.2-1ubuntu2.29", "pocket": "Security", "self_link": pub}]
    asked = []

    def answer(req: httpx.Request) -> httpx.Response:
        asked.append(str(req.url))
        if req.url.params.get("ws.op") == "changesFileUrl":
            assert str(req.url).startswith(tool.LP_DEVEL + "/+archive/primary/+sourcepub/7?")  # the published one, not the proposed
            return httpx.Response(200, json="https://launchpad.example/php8.1_8.1.2-1ubuntu2.29_source.changes")
        return httpx.Response(200, text="Format: 1.8\nDate: Thu, 19 Nov 2026 16:21:56 +0530\nSource: php8.1\n")
    with httpx.Client(transport=httpx.MockTransport(answer)) as c:
        assert tool.changelog_time(c, entries, "8.1.2-1ubuntu2.29") == "2026-11-19T10:51:56+00:00"
        assert tool.changelog_time(c, entries, "8.1.2-1ubuntu2.29") == "2026-11-19T10:51:56+00:00" and len(asked) == 2  # asked once
        assert tool.changelog_time(c, entries, "8.1.2-1ubuntu2.30") is None
    tool._changes.clear()
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, content=b"null"))) as c:
        assert tool.changelog_time(c, entries, "8.1.2-1ubuntu2.29") is None  # a copied upload without .changes


def test_versions_come_out_one_at_a_time_oldest_first():
    entries = [{"pocket": "Updates", "date_published": "2026-03-01T00:00:00.123456+00:00", "status": "Published", "source_package_version": "2"},
               {"pocket": "Release", "date_published": "2026-01-01T00:00:00Z", "status": "Superseded", "source_package_version": "1"},
               {"pocket": "Security", "date_published": "2026-03-01T00:00:00Z", "status": "Published", "source_package_version": "2b"},
               {"pocket": "Proposed", "date_published": "2026-02-01T00:00:00Z", "status": "Published", "source_package_version": "1.5"}]
    assert tool.came(entries) == [["2026-01-01T00:00:00+00:00", "1"], ["2026-03-01T00:00:00+00:00", "2b"]]  # the first of a second, to the second
    assert tool.came(entries, datetime(2026, 2, 1, tzinfo=timezone.utc).timestamp()) == [["2026-03-01T00:00:00+00:00", "2b"]]


def test_a_package_download_is_tried_again(monkeypatch):
    monkeypatch.setattr(tool.time, "sleep", lambda s: None)
    deb, calls = _deb({"./usr/lib/x/compiler": b"GCC: (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\n"}), []

    def flaky(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        if len(calls) == 1:
            raise httpx.ReadError("reset", request=req)
        return httpx.Response(503) if len(calls) == 2 else httpx.Response(200, content=deb)
    with httpx.Client(transport=httpx.MockTransport(flaky)) as c:
        assert tool.member(c, "https://example.invalid/x.deb", lambda p: p.endswith("/compiler"), 4096)[0].startswith(b"GCC:") and len(calls) == 3
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(404))) as c:
        with pytest.raises(httpx.HTTPStatusError):
            tool.member(c, "https://example.invalid/x.deb", lambda p: True, 1)


def test_an_image_without_a_kernel_or_point_release_is_a_clear_error(monkeypatch):
    rel = {"id": "22.04", "code": "jammy", "php": "8.1", "pg": "14"}
    monkeypatch.setattr(tool, "manifest", lambda c, code, rid, day: {"openssh-server": "1:8.9p1-3ubuntu0.10", "bash": "5.1"})
    with pytest.raises(LookupError, match="no generic kernel"):
        tool.level(None, rel, date(2026, 12, 1), {}, [(date(2023, 8, 10), "22.04.3")])
    monkeypatch.setattr(tool, "manifest", lambda c, code, rid, day: {"openssh-server": "1:8.9p1-3ubuntu0.10", "linux-image-5.15.0-91-generic": "5.15.0-91.101"})
    with pytest.raises(LookupError, match="no point release"):
        tool.level(None, rel, date(2026, 12, 1), {}, [(date(2027, 1, 1), "22.04.9")])
