# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Is there a newer NovaShield: the version in its public repository, asked for without telling anything, and one message per version."""
import asyncio
from types import SimpleNamespace

import httpx
import pytest

import novashield
from novashield import updates
from novashield.db import session_scope
from novashield.models import Setting


@pytest.fixture()
def github(monkeypatch):
    """github.answer is what GitHub sends; github.asked the requests, github.sent the messages."""
    monkeypatch.delenv("NOVASHIELD_UPDATE_CHECK", raising=False)
    monkeypatch.setattr(updates, "__version__", "0.6.4")
    g = SimpleNamespace(answer=(200, '"""NovaShield"""\n__version__ = "0.6.5"\n'), asked=[], sent=[])

    def handler(req):
        g.asked.append(req)
        return httpx.Response(g.answer[0], text=g.answer[1])
    monkeypatch.setattr(updates, "TRANSPORT", httpx.MockTransport(handler))
    monkeypatch.setattr(updates, "notify", lambda *a, **k: g.sent.append(a))

    def restart():
        monkeypatch.setattr(updates, "state", {"latest": None, "url": "", "checked": 0.0, "available": False, "error": ""})
    g.restart = restart
    restart()
    with session_scope() as db:
        db.query(Setting).filter(Setting.key == updates.TOLD).delete()
    yield g
    with session_scope() as db:
        db.query(Setting).filter(Setting.key == updates.TOLD).delete()


def check():
    return asyncio.run(updates.check())


def test_a_newer_version_is_found_and_told_once(github):
    r = check()
    assert (r["latest"], r["available"], r["error"], r["url"]) == ("0.6.5", True, "", "https://github.com/Crypto90/NovaShield/commits")
    assert r["checked"] and [m[2] for m in github.sent] == ["NovaShield 0.6.5 is available"] and "You run 0.6.4" in github.sent[0][3]
    check()
    github.restart()
    assert check()["available"] and len(github.sent) == 1  # neither the next check nor a restart tells it again
    github.answer = (200, '__version__ = "0.7.0"\n')
    assert check()["latest"] == "0.7.0" and len(github.sent) == 2


def test_the_request_says_nothing_about_the_installation(github):
    check()
    req, = github.asked
    assert str(req.url) == "https://raw.githubusercontent.com/Crypto90/NovaShield/HEAD/novashield/__init__.py"
    assert req.headers["user-agent"] == "NovaShield" and not {"authorization", "cookie", "referer"} & set(req.headers)


@pytest.mark.parametrize("version", ["0.6.4", "0.6.3"])
def test_the_newest_version_is_up_to_date(github, version):
    github.answer = (200, f'__version__ = "{version}"\n')
    r = check()
    assert (r["latest"], r["available"], r["error"], github.sent) == (version, False, "", [])


@pytest.mark.parametrize("answer,says", [((404, "Not Found"), "404"), ((200, "<html>sign in</html>"), "no version")])
def test_no_version_is_not_up_to_date(github, answer, says):
    github.answer = answer
    r = check()
    assert r["latest"] is None and not r["available"] and says in r["error"] and github.sent == []


def test_switched_off_or_somewhere_else_it_says_so_and_asks_nobody(github, monkeypatch):
    monkeypatch.setattr(updates, "get_settings", lambda: SimpleNamespace(source_url="https://git.example.com/me/novashield"))
    assert "not on GitHub" in check()["error"]
    monkeypatch.setenv("NOVASHIELD_UPDATE_CHECK", "false")
    assert "switched off" in check()["error"] and github.asked == []


def test_the_version_is_where_the_check_looks_for_it():
    import re
    from pathlib import Path

    text = Path(novashield.__file__).read_text()
    assert re.search(r'^__version__ = "(\d+(?:\.\d+)+)"', text, re.M).group(1) == novashield.__version__
