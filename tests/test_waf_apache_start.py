# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""mod_security prepares its log when Apache starts: newly loaded it gets a restart, later changes a reload. A web server that
was stopped stays stopped."""
import sys

import pytest
from waf_lab import APACHE, APACHE_LAST, NGINX, Server

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the playbook is for Linux servers")
LOADED = "etc/apache2/mods-enabled/security2.load"


def test_a_newly_loaded_module_gets_a_restart(tmp_path):
    s = Server(tmp_path, "apache")
    r = s.run()
    assert r.returncode == 0, r.stderr
    assert "service apache2 restart" in s.called and "apache2ctl graceful" not in s.called
    assert s.called.index("apache2ctl configtest") < s.called.index("service apache2 restart")
    s.run()
    assert "apache2ctl graceful" in s.called and "service apache2 restart" not in s.called
    s.run(allow=("192.0.2.0/24",), action="allowlist")
    assert "apache2ctl graceful" in s.called and "service apache2 restart" not in s.called


def test_a_module_that_was_enabled_but_never_started(tmp_path):
    s = Server(tmp_path, "apache")
    s.write(LOADED, "")
    s.run()
    assert "service apache2 restart" in s.called


def test_a_configuration_that_fails_changes_nothing(tmp_path):
    s = Server(tmp_path, "apache")
    s.write("etc/modsecurity/site.conf", "nonsense\n")
    r = s.run()
    assert r.returncode == 1 and "restoring the previous state" in r.stdout
    assert not (s.root / APACHE).exists() and not (s.root / LOADED).exists() and "service apache2 restart" not in s.called


def test_an_apache_that_does_not_come_back_gets_its_old_state(tmp_path):
    s = Server(tmp_path, "apache")
    s.write("bin/curl", f"#!/bin/sh\n[ -e {s.root}/down ] || printf 200\n")
    s.write("bin/service", f'#!/bin/sh\necho "service $*" >> {s.calls}\nif [ -e {s.root}/{APACHE} ]; then touch {s.root}/down; else rm -f {s.root}/down; fi\n')
    r = s.run()
    assert r.returncode == 1 and "no longer answers" in r.stdout
    assert not (s.root / APACHE).exists() and not (s.root / LOADED).exists() and not (s.root / "down").exists()


def test_removing_takes_the_module_out_again(tmp_path):
    s = Server(tmp_path, "apache")
    s.run()
    assert (s.root / LOADED).exists()
    s.run(action="remove")
    assert not (s.root / LOADED).exists()
    s = Server(tmp_path / "2", "apache")
    s.write(LOADED, "")  # it was there before
    s.run()
    s.run(action="remove")
    assert (s.root / LOADED).exists()


@pytest.mark.parametrize("web,main,pid", [("nginx", NGINX, "run/nginx.pid"), ("apache", APACHE, "run/apache2/apache2.pid")])
def test_a_stopped_web_server_stays_stopped(tmp_path, web, main, pid):
    s = Server(tmp_path, web)
    started = lambda: [c for c in s.called if c.startswith("service ") or c in ("apache2ctl graceful", "apache2ctl start")]  # noqa: E731
    s.run()
    s.write(pid, "")
    s.write("bin/curl", "#!/bin/sh\nprintf 000\n")
    for what in ({"allow": ("192.0.2.0/24",), "action": "allowlist"}, {}, {"action": "remove"}, {}):
        r = s.run(**what)
        assert r.returncode == 0 and started() == [], (what, r.stderr)
        assert ("is not running" in r.stdout) == (what.get("action") != "remove")
        assert (s.root / main).exists() == (what.get("action") != "remove")


def test_what_apache_reads_after_the_rule_set(tmp_path):
    s = Server(tmp_path, "apache")
    s.run()
    text = s.text(APACHE_LAST).splitlines()
    assert text[1] == "<IfModule security2_module>" and text[-1] == "</IfModule>" and all(x.startswith("SecRuleUpdateTargetById ") for x in text[2:-1])
    s.run(action="allowlist")
    assert s.text(APACHE_LAST).splitlines() == text
    s.write("etc/modsecurity/site.conf", "nonsense\n")
    assert s.run(action="allowlist").returncode == 1 and s.text(APACHE_LAST).splitlines() == text
    s.write("etc/modsecurity/site.conf", "")
    s.run(action="remove")
    assert not (s.root / APACHE_LAST).exists()
