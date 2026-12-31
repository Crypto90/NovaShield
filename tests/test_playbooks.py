# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
import shutil
import subprocess

import pytest

from novashield.remediation import playbooks as pbs

INFO = {"ssh_ports": [22, 2222], "user": "root", "cred_kind": "ssh_key", "ns_ip": "198.51.100.250",
        "facts": {"listening": [{"proto": "tcp", "port": 443, "exposed": True}, {"proto": "tcp", "port": 6379, "exposed": True}],
                  "containers": {"daemon": {"log-driver": "json-file"}}}}
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
PARAMS = {"kill_process": {"pid": 4242}, "custom_command": {"script": "echo hi"}, "release_upgrade": {"confirm": "UPGRADE"},
          "web_scraper_block": {"user_agents": UA, "cookie": "phpbb3_"}, "honeypot_sensor": {"ssh_port": 2200, "tcp_ports": "2323, 5900"},
          "visitor_check": {"sites": "forum.example.org", "open_paths": "/api/"}}
SENSOR = {"key": "ssh-ed25519 " + "A" * 68 + " novashield-honeypot-sensor", "user": "novashield", "from": "198.51.100.250"}


@pytest.mark.parametrize("pid", sorted(pbs.PLAYBOOKS))
def test_every_playbook_renders_valid_shell(pid):
    info = {**INFO, "os": {"id": "ubuntu", "version_id": "24.04"}} if pid == "release_upgrade" else INFO
    if pid == "honeypot_sensor":
        info = {**INFO, "sensor": SENSOR}
    if pid.startswith("traps_"):
        from novashield import traps

        b = traps.Bait(1, "web", 1, "h", "abcdefg", "deploy_abcdefg", "pw", "seed")
        files = traps.web_files(b, {}) if pid == "traps_web" else traps.host_files(b, {})
        info = {**INFO, "traps": {"tag": b.tag, "loc": "x1", "dull": ".d", "files": files}}
    script = pbs.render(pbs.PLAYBOOKS[pid], info, PARAMS.get(pid, {}), "abc123")
    assert script.startswith("NS_TOKEN=abc123\n")
    if shutil.which("sh"):
        subprocess.run(["sh", "-n"], input=script, text=True, check=True)
    if shutil.which("bash"):
        subprocess.run(["bash", "-n"], input=script, text=True, check=True)


def test_firewall_defaults_exclude_risky_ports():
    d = pbs._defaults_firewall(INFO)
    assert d["allow_tcp"] == "443"  # redis 6379 is never opened automatically
    script = pbs.render(pbs.PLAYBOOKS["firewall_policy"], INFO, {}, "t1")
    assert "198.51.100.250" in script and "arm_rollback" in script


@pytest.mark.parametrize("pid,info,params,msg", [
    ("ssh_hardening", {**INFO, "cred_kind": "password"}, {"disable_password_auth": True}, "lock it out"),
    ("ssh_hardening", INFO, {"root_login": "no"}, "lock it out"),
    ("firewall_policy", INFO, {"allow_tcp": "80; rm -rf /"}, "invalid port"),
    ("firewall_policy", {**INFO, "ns_ip": ""}, {"ssh_sources": "203.0.113.0/24"}, "unknown"),
    ("isolate_host", {**INFO, "ns_ip": ""}, {}, "unknown"),
    ("kill_process", INFO, {"pid": 1}, "pid"),
    ("auto_updates", INFO, {"reboot_time": "3am; reboot"}, "HH:MM"),
])
def test_safety_refusals(pid, info, params, msg):
    with pytest.raises(pbs.PlaybookError, match=msg):
        pbs.render(pbs.PLAYBOOKS[pid], info, params, "t2")


def test_injection_safe_quoting():
    script = pbs.render(pbs.PLAYBOOKS["fail2ban"], INFO, {"ignore_ips": "203.0.113.0/24"}, "t3")
    assert "ignoreip = 127.0.0.1/8 ::1 198.51.100.250/32 203.0.113.0/24" in script
    with pytest.raises(pbs.PlaybookError):
        pbs.render(pbs.PLAYBOOKS["fail2ban"], INFO, {"ignore_ips": "$(reboot)"}, "t3")
    with pytest.raises(pbs.PlaybookError):
        pbs.render(pbs.PLAYBOOKS["fail2ban"], INFO, {}, "bad token;")


def test_waf_modsecurity_playbook_and_check():
    from novashield.remediation import playbooks as pbs
    from novashield.scanner import checks

    s = pbs.build_waf({}, {"mode": "block", "paranoia": 2, "threshold": 7, "exclusions": "wordpress, nextcloud", "server": "nginx"})
    assert "libnginx-mod-http-modsecurity modsecurity-crs" in s and "SecRuleEngine On" in s and "nginx -t" in s
    assert "tx.blocking_paranoia_level=2" in s and "inbound_anomaly_score_threshold=7" in s and "crs_exclusions_nextcloud=1" in s
    assert "restoring the previous state" in s and "SecAuditLog /var/log/novashield-waf/audit.log" in s
    a = pbs.build_waf({}, {"server": "apache"})
    assert "SecRuleEngine DetectionOnly" in a and "libapache2-mod-security2" in a and "configtest" in a
    assert "NSWAF" in pbs.build_waf({}, {}) and "rm -f /etc/nginx/conf.d/zz-novashield-waf.conf" in pbs.build_waf({}, {"action": "remove"})
    for bad in ({"exclusions": "wordpress,evil"}, {"paranoia": "x"}):
        with pytest.raises(pbs.PlaybookError):
            pbs.build_waf({}, bad)

    def run(websites):
        ctx = checks.Context(kind="linux", facts={"sshd": {}, "websites": websites}, settings={}, threat_stats={}, vulns=[],
                             osv_status="ok", external=None, shield_enabled=False, previous=None)
        return {r.check_id: r for r in checks.run_checks(ctx)}.get("WAF-001")
    assert run({"servers": ["caddy|v2"]}) is None
    r = run({"servers": ["nginx|nginx/1.24"], "domains": ["shop.example.com"], "waf": [], "waf_mode": ""})
    assert r.status == "fail" and r.playbook == "waf_modsecurity"
    assert run({"servers": ["nginx|x"], "waf": ["modsecurity-nginx"], "waf_mode": "DetectionOnly"}).status == "warn"
    assert run({"servers": ["apache2|x"], "waf": ["modsecurity-apache"], "waf_mode": "On"}).status == "pass"


def test_central_waf_policy():
    pol = {"mode": "block", "paranoia": 2, "threshold": 7, "exclusions": "wordpress",
           "rules": [{"id": 942100, "path": "/api/upload", "note": "upload form"}, {"id": "920350"}]}
    clean = pbs.waf_policy_clean(pol)
    assert clean["rules"][1] == {"id": 920350, "path": "", "note": "", "added": ""}
    h = pbs.waf_policy_hash(pol)
    assert h == pbs.waf_policy_hash({**pol, "rules": [{**r, "note": "other note"} for r in pol["rules"]]})  # notes do not matter
    assert h != pbs.waf_policy_hash({**pol, "mode": "detect"})
    for bad in ({"rules": [{"id": 109000}]}, {"rules": [{"id": 942100, "path": "/x\" ; SecRuleEngine Off"}]},
                {"rules": [{"id": "abc"}]}, {"exclusions": "notanapp"}):
        with pytest.raises(pbs.PlaybookError):
            pbs.waf_policy_clean(bad)
    info = {"os": {"id": "ubuntu"}, "waf_policy": pol}
    script = pbs.render(pbs.get("waf_modsecurity"), info, {"action": "install", "mode": "detect", "server": "nginx"}, "T")
    assert "SecRuleEngine On" in script and f"# NovaShield WAF policy {h}" in script  # the central policy wins
    assert ('SecRule REQUEST_FILENAME "@rx ^/api/upload(?:/|$)" "id:109100,phase:1,pass,nolog,t:none,t:normalizePath,'
            'ctl:ruleRemoveById=942100,ctl:ruleRemoveById=1942100"') in script
    assert 'SecAction "id:109101,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=920350"' in script
    own = pbs.render(pbs.get("waf_modsecurity"), info, {"action": "install", "use_policy": False, "mode": "detect", "server": "nginx"}, "T")
    assert "SecRuleEngine DetectionOnly" in own and "# NovaShield WAF policy none " in own  # per-server values: no policy
    # scoring rules cannot be excluded (that would switch blocking off everywhere)
    for rid in (949110, 959100, 980130, 901100):
        with pytest.raises(pbs.PlaybookError):
            pbs.waf_policy_clean({"rules": [{"id": rid}]})
