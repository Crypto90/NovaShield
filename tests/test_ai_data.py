# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What the AI is given and what it uses: secrets taken out of texts, the daily token budget, addresses of IPv6 attackers."""
import asyncio
import json
import time
from datetime import timedelta
from types import SimpleNamespace

import pytest

from novashield import actions, ai, redact, shield
from novashield.api import system_routes
from novashield.db import session_scope
from novashield.models import AIPendingAction, Host, Job, Setting, ThreatEvent, ThreatIP, utcnow
from novashield.settings_store import all_settings

S = "S3cr3t-Value9"

# --------------------------------------------------------------------------- secrets


@pytest.mark.parametrize("line", [
    f"DB_PASSWORD={S}", f"export AWS_SECRET_ACCESS_KEY={S}/abc", f'SMTP_PASS="{S}"', f"password: '{S}'", f"client_secret={S}", f"DB_PASSWORD_PROD={S}",
    f"  - MYSQL_ROOT_PASSWORD={S};x&y,z", f'"Env": ["DB_PASSWORD={S};x&y", "TZ=UTC"]', f"- name: DB_PASSWORD\n  value: {S}", f"APP_KEY=base64:{S}",
    f"postgres://app:{S}@db.example/app", f"redis://:{S}@cache:6379/0", f"https://{S}abcdefghijk@git.example/a.git", f"GET /reset?user=a&token={S}&x=1",
    f"Authorization: Basic {S}", f'curl -H "Authorization: Bearer {S}" https://a.example/', f"X-Api-Key: {S}", f"Cookie: a=1{S}; b={S}",
    f"PGPASSWORD={S} psql -h db", f"mysql -u root -p{S} app", f"mysqldump --password={S} app", f"sshpass -p '{S}' ssh a", f"curl -u admin:{S} https://a.example",
    f"kubeadm join --token {S} 192.0.2.1", f"machine a.example login bob password {S}", f"requirepass {S}", f"rocommunity {S}",
    f'{{"password":"{S}"}}', f'{{"dbPassword": "{S}", "user": "app"}}', f"'password' => '{S}',", f"{{password: {S}, user: app}}", f"<password>{S}</password>",
    f"Server=db;User Id=app;Password={S};Encrypt=yes", f"AccountName=a;AccountKey={S}==;EndpointSuffix=x", f"PrivateKey = {S}=",
    f"//registry.example/:_authToken={S}", f"root:$6$salt${S}abcdefgh:19000:0", f"-----BEGIN PGP PRIVATE KEY BLOCK-----\n{S}\n-----END PGP PRIVATE KEY BLOCK-----",
    f"https://hooks.slack.com/services/T000/B000/{S}",
    # names without = or :, an argument in front of the password, PHP, compact JSON, XML, SQL, the value on the next line
    f"mysqldump -h 192.0.2.7 -P 3306 -u backup -p{S} shop", f"docker login -u bob -p {S} registry.example", f"app --db-pass {S} --port 80", f"keytool -storepass {S}",
    f"SetEnv DB_PASSWORD {S}", f"SetEnv SMTP_PASS {S}", f"  fastcgi_param DB_PASSWORD {S};", f"define( 'DB_PASSWORD', '{S}' );", f'define("AUTH_KEY",\t"{S} |x&y");',
    f"define('LOGGED_IN_SALT',   '{S}');", f"'password' => env('DB_PASSWORD', '{S}'),", f'[{{"name":"DB_PASSWORD","value":"{S}"}}]', f'<add key="DbPassword" value="{S}"/>',
    f'"applied": "{{\\"password\\":\\"{S}\\"}}"', f'"applied": "[{{\\"name\\":\\"DB_PASSWORD\\",\\"value\\":\\"{S}\\"}}]"',
    f"CREATE USER 'app'@'%' IDENTIFIED BY '{S}';", f"ALTER USER 'app'@'%' IDENTIFIED WITH caching_sha2_password BY '{S}';", f"SET PASSWORD FOR 'app'@'%' = PASSWORD('{S}');",
    f"password:\n  {S}", f"db:\n  password: |\n    {S}\n  user: app"])
def test_a_secret_in_its_usual_places_is_taken_out(line):
    out = redact.text(line)
    assert S not in out and "x&y" not in out and "redacted]" in out
    assert redact.text(out) == out
    for around in ("first line\n{}\nlast line", "\n{}\n"):
        assert S not in redact.text(around.format(line))


def test_the_rest_of_the_line_stays():
    assert redact.text(f"mysqldump -h 192.0.2.7 -P 3306 -u backup -p{S} shop") == "mysqldump -h 192.0.2.7 -P 3306 -u backup -p[redacted] shop"
    assert redact.text("SetEnv APP_SECRET correcthorse") == "SetEnv APP_SECRET [redacted]"
    assert redact.text(f"password:\n  {S}\nuser: bob") == "password:\n  [redacted]\nuser: bob"
    token = "123456:" + "ABC-DEF1234ghIkl-zyx57W2v1u123ew11"  # the form of Telegram's documentation
    assert redact.text(f"https://api.telegram.org/bot{token}/getMe") == "https://api.telegram.org/bot[token redacted]/getMe"


@pytest.mark.parametrize("key", [
    "sk-ant-api03-" + "aB3_-" * 10, "sk-proj-" + "aB3" * 10, "ghp_" + "a1B2" * 9, "github_pat_" + "a1B2_" * 9, "glpat-" + "aB3_x" * 4, "glrt-" + "aB3_x" * 4, "xapp-1-A0" + "aB3" * 6, "xoxb-123456789012-abcdefghijkl",
    "AIza" + "Sy3_-" * 7, "hf_" + "aBc1" * 8, "sk_live_" + "a1B2" * 6, "hvs." + "abC1" * 8, "npm_" + "abC1" * 9, "ns_" + "abC1" * 8, "AKIAIOSFODNN7EXAMPLE",
    "123456789:" + "AAbbCC11_" * 3 + "abcdefgh", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc-_123"])
def test_keys_are_known_by_their_form(key):
    out = redact.text(f"it uses {key} for that")
    assert key[8:] not in out and out.startswith("it uses [") and out.endswith("] for that")


@pytest.mark.parametrize("line", [
    "Failed password for root from 203.0.113.5 port 22 ssh2", "Accepted password for bob from 192.0.2.4", "SSH password authentication is enabled",
    "PasswordAuthentication no", "passwordauthentication: no", "PASS_MAX_DAYS: 99999", "password_file: /etc/x", "DB_PASSWORD_FILE=/run/secrets/db", "bypass: true",
    "PWD=/root/app", "pass: 40, fail: 3", "token_type: bearer", "/etc/passwd: ok", "bob ALL=(ALL) NOPASSWD: ALL", "The token expired yesterday",
    "dovecot: auth: passwd-file(bob,192.0.2.4): Password mismatch", "Change the password of the admin account", "http://a.example:8080/path", "git@git.example:a/b.git",
    "Bearer token required", "public_key: ssh-ed25519 AAAAC3Nza", "docker run -u 1000:1000 x", "docker run -p 8080:80 nginx", "mysql -P 3306 -h db",
    "glibc-minimal-langpack", "glibc-common-2.34-100.el9_4.4.x86_64, openssl-3.0.7", "glib-networking-services", "xapp-symbolic-icons-common", "cat /etc/passwd /etc/group",
    "location / { proxy_pass http://127.0.0.1:8080; }", "kpasswd 464/tcp", "first-pass results", "DB_PASSWORD is not set", "password:\nusername:\n", "password:\nPermission denied, please try again."])
def test_ordinary_text_stays_as_it_is(line):
    assert redact.text(line) == line


def test_values_are_redacted_before_they_become_json():
    sealed = ai._untrusted('a password=abcdef" , x\\')
    out = json.loads(ai._j({"output": f"x\npassword={S}\ntoken: {S}", "sample": 'a password=abcdef" , x', "log": sealed, "db_password": "geheim", "api_key_set": True,
                            "passwordauthentication": "no", "list": [f"SMTP_PASS={S}", 5, None],
                            "env": [{"name": "DB_PASSWORD", "value": "geheim"}, {"name": "TZ", "value": "UTC"}, {"value": "geheim", "Key": "api_key"}]}))
    assert out["output"] == "x\npassword=[redacted]\ntoken: [redacted]" and out["sample"].endswith(" , x") and out["log"] == sealed
    assert out["db_password"] == "[redacted]" and out["api_key_set"] is True and out["passwordauthentication"] == "no" and out["list"] == ["SMTP_PASS=[redacted]", 5, None]
    assert [x["value"] for x in out["env"]] == ["[redacted]", "UTC", "[redacted]"]
    assert json.loads(sealed.split(">", 1)[1].rsplit("<", 1)[0]) == 'a password=[redacted]" , x\\'


def test_the_output_of_a_job_goes_to_the_ai_without_its_secrets():
    with session_scope() as db:
        h = Host(name=f"red-{time.time_ns()}", address="192.0.2.61", kind="linux")
        db.add(h)
        db.flush()
        j = Job(host_id=h.id, playbook="custom_command", status="success", output=f"--- .env\nDB_PASSWORD={S}\npostgres://app:{S}@db/app\nDEBUG=true\n" + "." * 5950)
        db.add(j)
        db.flush()
        jid = j.id
    out = json.loads(ai._tool_read("get_job_output", {"job_id": jid}))["output"]
    assert S not in out and S[-6:] not in out and "@db/app\nDEBUG=true" in out  # also where the cut goes through a line


def test_redacting_takes_time_in_step_with_the_text():
    for part in ("password", "password=", '"', "a-", "://", "a://b:", "mysql ", "curl -u ", "cookie: a=", "name: password\n", "eyJaaaaaaaa.", "authorization: ", "secret_a", "a.b_",
                 "mysql -P ", "--a-", "password:\n", "name:password,value", "identified with a ", "('password',", "password('", "key=password ", "bot123456:"):
        t = time.perf_counter()
        redact.text(part * (100_000 // len(part)))
        assert time.perf_counter() - t < 3, part


# --------------------------------------------------------------------------- the daily budget


def test_what_comes_from_the_cache_counts_as_well(monkeypatch):
    """The API reports it apart from input_tokens; in an investigation of several rounds that is nearly the whole prompt."""
    import anthropic

    rounds = [{"cache_creation_input_tokens": 20_000, "cache_read_input_tokens": 0}, {"cache_creation_input_tokens": 1_000, "cache_read_input_tokens": 20_000},
              {"cache_creation_input_tokens": None, "cache_read_input_tokens": None}]

    class Messages:
        async def create(self, **kw):
            use = rounds.pop(0)
            text = [] if rounds else [SimpleNamespace(type="text", text="done", model_dump=lambda **k: {})]
            call = [SimpleNamespace(type="tool_use", id="1", name="list_playbooks", input={}, model_dump=lambda **k: {})] if rounds else []
            return SimpleNamespace(usage=SimpleNamespace(input_tokens=4, output_tokens=100, **use), model="m", content=text + call, stop_reason="tool_use" if call else "end_turn")

    class Client:
        beta = SimpleNamespace(messages=Messages())

        def __init__(self, **kw):
            pass

        async def close(self):
            pass

    monkeypatch.setattr(anthropic, "AsyncAnthropic", Client)
    with session_scope() as db:
        db.query(Setting).filter(Setting.key == "ai_usage").delete()
    trace, cfg = [], {**ai.DEFAULT_CONFIG, "max_tokens_per_day": 20_000}
    try:
        assert asyncio.run(ai.run_model(cfg, "s", [{"role": "user", "content": "?"}], ai.ActionContext("readonly", cfg), trace)) == "done"
        assert [t["input"] for t in trace if t["type"] == "usage"] == [25_004, 3_254, 4]  # written 1.25 times, read a tenth
        assert ai.usage_today()["tokens"] == 25_004 + 3_254 + 4 + 300 and "used up" in ai.budget_left(cfg)
    finally:
        with session_scope() as db:
            db.query(Setting).filter(Setting.key == "ai_usage").delete()


# --------------------------------------------------------------------------- IPv6 attackers

NET = "2001:db8:51:2::"
ADMIN = SimpleNamespace(username="alice", ip="192.0.2.1", has=lambda role: True)


@pytest.fixture()
def attacked():
    """Three addresses of one /64 have attacked; the mode is "monitor", so nothing is blocked by itself."""
    with session_scope() as db:
        h = Host(name=f"v6-{time.time_ns()}", address="192.0.2.62", kind="linux")
        db.add(h)
        db.flush()
        hid = h.id
        settings = {**all_settings(db), "shield_mode": "monitor"}
        shield.ingest(db, h, [shield.LogEvent(utcnow(), f"{NET}{i}", "web_injection", "GET /?x") for i in (1, 2, 3)], settings, utcnow())
    yield hid
    with session_scope() as db:
        db.query(ThreatIP).filter(ThreatIP.ip.like("2001:db8:51:%")).delete()
        db.query(ThreatEvent).filter(ThreatEvent.ip.like("2001:db8:51:%")).delete()
        db.delete(db.get(Host, hid))


def _entries():
    with session_scope() as db:
        return [(shield.target(t), t.status) for t in db.query(ThreatIP).filter(ThreatIP.ip.like("2001:db8:51:%")).order_by(ThreatIP.ip)]


CTX = ai.ActionContext("act", {**ai.DEFAULT_CONFIG, "allowed_actions": ["block_ip"], "max_actions_per_hour": 50})


@pytest.mark.parametrize("named", [NET, f"{NET}/64", f"{NET}2"])
def test_the_ai_blocks_the_network_an_ipv6_attacker_is_counted_in(attacked, named):
    listed = json.loads(ai._tool_read("list_attackers", {"limit": 100}))
    assert f"{NET}/64" in [x["ip"] for x in listed]
    said = asyncio.run(ai._tool_action("block_ip", {"ip": named, "reason": "x"}, CTX))
    assert said.startswith(f"EXECUTED: {NET}/64 blocked") and _entries() == [(f"{NET}/64", "blocked")]
    with session_scope() as db:
        assert f"{NET}/64" in shield.desired_sets(db, all_settings(db))["block6"]
    intel = json.loads(ai._tool_read("get_ip_intel", {"ip": named}))
    assert intel["status"] == "blocked" and intel["counted_as"] == f"{NET}/64" and {e["ip"] for e in intel["events"]} == {f"{NET}{i}" for i in (1, 2, 3)}


def test_only_an_attacker_and_never_a_wider_network(attacked):
    for ip in ("2001:db8:51:3::1", "2001:db8:51::/48", "203.0.113.0/24", "nonsense"):
        assert asyncio.run(ai._tool_action("block_ip", {"ip": ip, "reason": "x"}, CTX)).startswith("REJECTED"), ip
    assert _entries() == [(f"{NET}/64", "observed")]


def test_a_proposal_says_that_it_is_about_a_network(attacked):
    ctx = ai.ActionContext("chat", CTX.cfg)
    asyncio.run(ai._tool_action("block_ip", {"ip": f"{NET}1", "reason": "x"}, ctx))
    with session_scope() as db:
        pa = db.get(AIPendingAction, ctx.proposed[0])
        assert pa.params == {"ip": f"{NET}1", "hours": 24.0, "network": f"{NET}/64"}
        params = dict(pa.params)
        db.delete(pa)
    assert asyncio.run(ai.execute_action("block_ip", params, "alice")).startswith(f"{NET}/64 blocked")


def test_a_network_with_something_protected_in_it_is_not_blocked_as_a_whole(attacked):
    with session_scope() as db:
        db.get(Host, attacked).address, db.get(Host, attacked).host_key = f"{NET}ffff", "ssh-ed25519 AAAA"
    assert "protected" in asyncio.run(ai._tool_action("block_ip", {"ip": NET, "reason": "x"}, CTX))
    assert asyncio.run(ai._tool_action("block_ip", {"ip": f"{NET}1", "reason": "x"}, CTX)).startswith(f"EXECUTED: {NET}1 blocked")
    assert _entries() == [(f"{NET}/64", "observed"), (f"{NET}1", "blocked")]


def test_the_buttons_and_the_page_mean_the_same_entry(attacked):
    assert asyncio.run(actions._execute("block_ip", {"ip": f"{NET}1", "hours": 168}, "alice")).startswith(f"{NET}/64 blocked")  # the button of a trap
    with session_scope() as db:
        seen = system_routes.shield_ip(f"{NET}1", ADMIN, db)
        assert seen["ip"]["target"] == f"{NET}/64" and seen["ip"]["status"] == "blocked"
        assert len(system_routes.shield_ip(NET, ADMIN, db)["events"]) == 3
        system_routes.unblock(system_routes.IpIn(ip=f"{NET}1"), ADMIN, db)
    assert _entries() == [(f"{NET}/64", "observed")]
    with session_scope() as db:
        assert asyncio.run(system_routes.manual_block(system_routes.BlockIn(ip=f"{NET}7"), ADMIN, db)) == {"ok": True, "blocked": f"{NET}/64", "longer": ""}
    assert _entries() == [(f"{NET}/64", "blocked")]


@pytest.mark.parametrize("ip,entry,prefix", [(f"{NET}1", NET, 64), ("203.0.113.77", "203.0.113.77", 0)])
def test_a_block_does_not_shorten_a_longer_one(attacked, ip, entry, prefix):
    end = utcnow() + timedelta(days=30)
    with session_scope() as db:
        shield.ingest(db, db.get(Host, attacked), [shield.LogEvent(utcnow(), "203.0.113.77", "web_injection", "GET /?x")], {**all_settings(db), "shield_mode": "monitor"}, utcnow())
        t = db.query(ThreatIP).filter(ThreatIP.ip == entry).first()
        t.status, t.blocked_until, t.block_count, t.note = "blocked", end, 3, ""
        name = shield.target(t)
    said = asyncio.run(ai._tool_action("block_ip", {"ip": ip, "hours": 1, "reason": "x"}, CTX))
    assert said == f"EXECUTED: {name} stays blocked until {end:%Y-%m-%d %H:%M} UTC, as before"
    with session_scope() as db:
        assert "stays blocked" in asyncio.run(system_routes.manual_block(system_routes.BlockIn(ip=ip, hours=2), ADMIN, db))["longer"]
        t = db.query(ThreatIP).filter(ThreatIP.ip == entry).first()
        assert (t.blocked_until, t.block_count, t.note) == (end, 3, "")
        assert asyncio.run(system_routes.manual_block(system_routes.BlockIn(ip=ip, hours=24 * 60), ADMIN, db))["longer"] == ""  # longer it may become
        assert t.blocked_until > end
        t.blocked_until = None  # without an end
        db.commit()
        assert "without an end" in asyncio.run(system_routes.manual_block(system_routes.BlockIn(ip=ip), ADMIN, db))["longer"]
        db.query(ThreatIP).filter(ThreatIP.ip == "203.0.113.77").delete()


@pytest.mark.parametrize("own", ["observed", "blocked"])
def test_an_address_with_an_entry_of_its_own_in_a_blocked_network(attacked, own):
    """Blocks of a single IPv6 address by hand or by the AI had an entry of their own before 0.6.4."""
    with session_scope() as db:
        db.add(ThreatIP(ip=f"{NET}1", score=0, kinds={}, host_ids=[], status=own, blocked_until=utcnow() + timedelta(hours=9) if own == "blocked" else None))
    with session_scope() as db:
        assert asyncio.run(system_routes.manual_block(system_routes.BlockIn(ip=f"{NET}1"), ADMIN, db))["blocked"] == f"{NET}/64"
        seen = system_routes.shield_ip(f"{NET}1", ADMIN, db)["ip"]
        assert seen["target"] == f"{NET}/64" and seen["status"] == "blocked"
        system_routes.unblock(system_routes.IpIn(ip=f"{NET}1"), ADMIN, db)
    assert _entries() == [(f"{NET}/64", "observed"), (f"{NET}1", "observed")]
    with session_scope() as db:
        assert NET not in str(shield.desired_sets(db, all_settings(db))["block6"])
        for t in db.query(ThreatIP).filter(ThreatIP.ip.like("2001:db8:51:%")):
            t.status = "blocked"
    assert "unblocked" in asyncio.run(actions._execute("unblock_ip", {"ip": f"{NET}1"}, "alice"))
    assert "blocked" not in [st for _, st in _entries()]
