# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What the package managers answer about pending updates: a question without an answer does not mean that everything is installed.
The outputs and exit codes are those of apt 2.8, dnf 4.14 and zypper 1.14."""
import pytest

from gate_lab import SHELLS
from novashield import gate
from novashield.scanner import checks, parse
from playbook_lab import Lab

# UP: the repositories answer, CACHE: lists from the last time are there, NEW: there are updates, SKIP: repositories may be left out
DNF = """refresh=0; strict=0; cached=0
for a in "$@"; do case $a in --refresh) refresh=1 ;; --setopt=*skip_if_unavailable=0) strict=1 ;; -C) cached=1 ;; esac; done
[ $cached = 1 ] || [ $UP = 1 ] || { [ $SKIP = 1 ] && [ $strict = 0 ] && exit 0; echo "Error: Failed to download metadata for repo 'baseos'" >&2; exit 1; }
[ $cached = 0 ] || [ $CACHE = 1 ] || { [ $SKIP = 1 ] && exit 0; echo "Error: Cache-only enabled but no cache for 'baseos'" >&2; exit 1; }
[ $NEW = 1 ] || exit 0
case "$*" in
  *check-update*)
    printf '\\nopenssl-libs.x86_64    1:3.0.7-28.el9    baseos\\ntool.noarch            2.0-1    baseos\\nObsoleting Packages\\nold.noarch 1 baseos\\n'
    exit 100 ;;
  *updateinfo*) echo "RHSA-2026:1234 Important/Sec. openssl-libs-1:3.0.7-28.el9.x86_64" ;;
esac"""
APT = """case "$*" in
  *update*) [ $UP = 1 ] || case "$*" in *Error-Mode=any*) echo "E: Failed to fetch" >&2; exit 100 ;; *) echo "W: Failed to fetch" >&2 ;; esac ;;
  *dist-upgrade*) [ $NEW = 0 ] || echo "Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])"; [ $CACHE = 1 ] || exit 100 ;;
esac"""
APK = """case "$1" in update) [ $UP = 1 ] || exit 2 ;; version) echo "Installed: Available:"; [ $NEW = 0 ] || echo "musl-1.2.4-r1 < 1.2.4-r2" ;; esac"""
ZYPPER = """case "$*" in
  *" refresh"*) [ $UP = 1 ] || exit 4 ;;
  *list-updates*) [ $CACHE = 1 ] || exit 106
    [ $NEW = 0 ] || echo "v | baseos | openssl-libs | 1:3.0.7-1 | 1:3.0.7-28 | x86_64" ;;
  *list-patches*) [ $CACHE = 1 ] || exit 106
    [ $NEW = 0 ] || echo "baseos | SUSE-2026-1 | security | important | --- | needed | openssl" ;;
esac"""
TOOLS = {"dnf": ("dnf", DNF), "yum": ("yum", DNF), "apt": ("apt-get", APT), "apk": ("apk", APK), "zypper": ("zypper", ZYPPER)}


def ask(folder, pm, shell="sh", refresh=1, **state):
    """The states of UPD-001, UPD-002 and of the finding about the package lists, and what was read."""
    lab = Lab(folder, shell)
    tool, body = TOOLS[pm]
    lab.tool(tool, " ".join(f"{k}={v}" for k, v in {"UP": 1, "CACHE": 1, "NEW": 0, "SKIP": 0, **state}.items()) + "\n" + body)
    text = gate.files()["collect.sh"]
    part = text[text.index("sec updates\n"):text.index("sec release\n")]
    r = lab.sh(f"export PATH=/bin\nIS_ROOT=1 NS_REFRESH={refresh}\nhas() {{ command -v \"$1\" >/dev/null 2>&1; }}\nlim() {{ shift; \"$@\"; }}\n"
               f"sec() {{ echo \"@@NS:$1\"; }}\nsec sshd\n" + part)
    facts, _ = parse.parse_all(r.stdout)
    found = {x.title: x.status for x in checks.pending_updates(checks.Context(kind="linux", facts=facts))}
    return [found.get(t) for t in ("Pending security updates", "Pending package updates", "Package index refresh failed")], facts["updates"]


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("pm", TOOLS)
def test_an_answer_counts(tmp_path, pm, shell):
    assert ask(tmp_path / "all", pm, shell)[0] == ["pass", "pass", None]
    found, up = ask(tmp_path / "new", pm, shell, NEW=1)
    assert found[2] is None and up["total"] >= 1 and up["pm"] == pm
    assert found[0] == ("warn" if pm == "apk" else "fail")
    if pm in ("dnf", "yum"):
        assert {p["name"]: (p["new"], p["security"]) for p in up["pending"]} == {"openssl-libs": ("1:3.0.7-28.el9", True), "tool": ("2.0-1", False)}


@pytest.mark.parametrize("pm", TOOLS)
def test_no_answer_is_unknown(tmp_path, pm):
    """The mirror is away: nothing known to be pending is not the same as nothing pending."""
    assert ask(tmp_path / "gone", pm, UP=0)[0] == ["na", "na", "warn"]
    if pm != "apk":  # (apk goes on with an empty list then)
        assert ask(tmp_path / "empty", pm, UP=0, CACHE=0)[0] == ["na", "na", "warn"]
    if pm not in ("apk", "yum"):  # (yum fetches by itself what it does not have)
        assert ask(tmp_path / "quiet", pm, refresh=0, CACHE=0)[0] == ["na", "na", "warn"]
        assert ask(tmp_path / "cached", pm, refresh=0, UP=0)[0] == ["pass", "pass", None]  # new lists were not asked for


@pytest.mark.parametrize("pm", TOOLS)
def test_what_was_known_before_stays_pending(tmp_path, pm):
    found, up = ask(tmp_path, pm, UP=0, NEW=1)
    assert found[0] in ("fail", "warn") and found[2] == "warn" and up["total"] >= 1
    if pm in ("dnf", "yum"):
        assert found[1] == "warn" and len(up["pending"]) == 2  # not only what the security list has


def test_a_repository_that_may_be_left_out_has_to_answer(tmp_path):
    """dnf ends without an error when it leaves one out (skip_if_unavailable, the default of Fedora)."""
    assert ask(tmp_path, "dnf", UP=0, SKIP=1)[0] == ["na", "na", "warn"]
