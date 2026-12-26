# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The interface in a browser: what an action has done is shown, what is typed stays, late answers go nowhere, pages fit a phone."""
import pytest

from browser_lab import page

# two systems with everything their pages ask for
SYSTEMS = """
  "GET /hosts": () => [sys(1, "web-01"), sys(2, "web-02")],
  ...Object.fromEntries([1, 2].flatMap((id) => [[`GET /hosts/${id}`, () => sys(id, `web-0${id}`)], [`GET /hosts/${id}/health`, []], [`GET /hosts/${id}/disks`, { disks: [] }],
    [`GET /hosts/${id}/findings`, { scan: { id: 1, summary: { counts: {} }, finished_at: "2026-12-01T00:00:00Z" }, findings: ["SSH-001", "SSH-002", "NET-001"].map((check_id, i) => ({
      id: i, check_id, title: `Finding ${i}`, category: "ssh", severity: "high", status: "fail", detail: "detail", evidence: "evidence", remediation: "remediation" })) }],
    [`GET /hosts/${id}/portguard`, { rules: [], suggested: [], games: [], counters: [], profiles: { web: { label: "Web" }, game: { label: "Game" } } }]])),
  "GET /scans/1": { facts: {} }, "GET /jobs": [],
"""


def test_what_a_removal_left_on_the_server_is_shown():
    shown, bulk, toasts = page(SYSTEMS + """
      "DELETE /hosts/1": { ok: true, cleanup: "firewall rules removed; finish on the server with: sudo novashield-gate uninstall" },
      "POST /hosts/bulk": { ok: true, count: 1, results: { 1: "not removed: cannot reach 192.0.2.1:22", 2: "" } },""", """
      await go("#/hosts/1"); $("[data-action=remove]").click(); await wait(50); $("#del-go").click(); await wait(1000);
      const one = [location.hash, text(".modal h2"), text(".modal .kv")]; $(".modal .btn").click();
      for (const x of $$("[data-change=sel]")) { $(`[data-change=sel][data-id="${x.dataset.id}"]`).click(); await wait(50); }
      $("[data-action=bulkDelete]").click(); await wait(50); $("#bulk-del").click(); await wait(1000);
      return [one, [text(".modal h2"), text(".modal .kv")], text(".toast")];""")
    assert shown == ["#/hosts", ["Deleted web-01"], ["web-01 firewall rules removed finish on the server with: sudo novashield-gate uninstall"]]
    assert bulk == [["Deleted 1 system(s)"], ["web-01 not removed: cannot reach 192.0.2.1:22"]] and toasts == []


def test_a_bulk_action_says_which_systems_it_left_out():
    out = page(SYSTEMS + """"POST /hosts/bulk": (body) => ({ count: 1, results: body.action === "shield_on" ? { 2: "skipped: tier 'monitor' does not allow the Active Shield" } : {} }),""", """
      await go("#/hosts"); $('[data-change=sel]').click(); await wait(50); $("[data-op=shield_on]").click(); await wait(200);
      const said = text(".modal"); $(".modal .btn").click(); $("[data-op=scan]").click(); await wait(200); return [said, text(".modal"), text(".toast")];""")
    assert "web-02 skipped: tier 'monitor' does not allow the Active Shield" in out[0][0] and out[1:] == [[], ["⟳ Scan: 1 system(s)"]]


def test_an_edit_of_something_else_leaves_the_login_alone():
    creds = """"GET /credentials": [{ id: 1, name: "NovaShield key", kind: "ssh_key" }, { id: 2, name: "nas password", kind: "password" }, { id: 3, name: "nas password 2", kind: "password" }, { id: 4, name: "Imported", kind: "password" }],
      "PATCH /hosts/1": {}, "GET /hosts/1": () => sys(1, "nas", { credential_id: LOGIN }),"""
    steps = """await go("#/hosts/1"); $("[data-action=edit]").click(); await wait(200); const s = $("[name=credential_id]"), offered = [...s.options].map((o) => o.text), chosen = s.selectedOptions[0].text;
      set(".modal [name=notes]", "rack 3"); PICK $(".modal .btn.primary").click(); await wait(200); const sent = asked("PATCH /hosts/1")[0]; return [offered, chosen, sent.notes, sent.credential_id ?? null];"""

    def edit(login: str, pick: str = "", more: str = ""):
        return page(SYSTEMS + creds.replace("LOGIN", login) + more, steps.replace("PICK", pick))

    offered, *rest = edit("3")
    assert offered == ["NovaShield key (SSH key)", "nas password (password)", "nas password 2 (password)", "Imported (password)", "New password ..."]
    assert rest == ["nas password 2 (password)", "rack 3", None]
    assert edit("3", 'set("[name=credential_id]", "4");')[1:] == ["nas password 2 (password)", "rack 3", 4]
    assert edit("null")[1:] == ["None", "rack 3", None]  # a push agent has no login, and does not get one
    # the list of logins did not come: nothing to choose, nothing changed
    assert edit("3", more='"GET /credentials": () => refuse(403, "no"),')[1:] == ["Stays as it is", "rack 3", None]


def test_a_late_answer_does_not_replace_the_page_that_was_opened_after_it():
    slow = """"GET /hosts/1/health": async () => { await wait(3000); BAD return []; },"""
    steps = """const seen = []; const look = () => seen.push([location.hash, text("#main h1, #main h2")[0]]);
      await go("#/hosts/1"); await go("#/hosts/2"); look(); await wait(4000); look(); $("[data-action=scan]").click(); await wait(100);
      return [seen, calls.filter(([k]) => k.startsWith("POST")).map(([k]) => k)];"""
    for bad in ("", 'refuse(500, "broken");'):
        seen, sent = page(SYSTEMS + slow.replace("BAD", bad) + '"POST /hosts/2/scan": {}, "POST /hosts/1/scan": {},', steps)
        assert seen == [["#/hosts/2", "web-02"]] * 2 and sent == ["POST /hosts/2/scan"]


def test_a_page_that_takes_longer_than_its_refresh_is_shown_all_the_same():
    """The refresh of the page before does not get in the way either, nor does it hide that the new page cannot be loaded."""
    first, second, broken = page(SYSTEMS + """"GET /jobs/7": async () => { await wait(2000); return { job: 1, id: 7, title: "Slow job", status: "running", params: {}, output: "x" }; },
      "GET /fleet": async () => { await wait(12000); refuse(500, "broken"); },""", """
      await go("#/jobs/7"); await wait(3000); const a = text("#main h1"); await wait(9000); const n = asked("GET /jobs/7").length;
      await go("#/jobs"); await go("#/fleet"); await wait(15000); return [a, n, text("#main")];""")
    assert first == ["Slow job"] and second == 4  # every 1.5 s after the answer before: 2 + 1.5 + 2 + ...
    assert broken == ["Could not load this page broken"]


def test_a_page_that_could_not_be_loaded_comes_with_the_next_refresh():
    out = page(SYSTEMS + """"GET /hosts": () => (asked("GET /hosts").length === 1 ? refuse(502, "restarting") : [sys(1, "web-01")]),""", """
      await go("#/hosts/1/network"); await go("#/hosts"); const first = text("#main"); await wait(16000); return [first, text("#main tbody b")];""")
    assert out == [["Could not load this page restarting"], ["web-01"]]


def test_the_refresh_leaves_what_somebody_types_and_reads():
    waf, saved, after = page("""
      "GET /waf": () => ({ policy: { mode: "detect", paranoia: 1, threshold: 5, exclusions: "", rules: [] }, hash: "x", servers: [], hits: [], protocol: [], known_exclusions: [], size_rule: 109010 }), "PUT /waf/policy": {},""", """
      await go("#/shield/waf"); set("[name=mode]", "block"); set("[name=paranoia]", "3"); document.activeElement.blur(); await wait(25000);
      const kept = [$("[name=mode]").value, $("[name=paranoia]").value], n = asked("GET /waf").length; $("[data-form=wafPolicy] .btn").click(); await wait(11000);
      return [kept, asked("PUT /waf/policy")[0].mode, [n, asked("GET /waf").length]];""")
    assert waf == ["block", "3"] and saved == "block" and after == [1, 3]  # saved: it is read again, and refreshes go on
    rule, still, findings = page(SYSTEMS, """
      await go("#/hosts/1/network"); const n = () => asked("GET /hosts/1/portguard").length; await wait(16000); const still = n();  // choices without a preset one are no change
      set("[name=ports]", "27015-27016"); document.activeElement.blur(); await wait(40000); const rule = [$("[name=ports]").value, n() - still];
      await go("#/hosts/1/findings"); $$(".finding summary")[1].click(); await wait(16000);
      return [rule, still, [asked("GET /hosts/1/findings").length > 3, $$(".finding").map((d) => d.open)]];""", budget=90_000)
    assert rule == ["27015-27016", 0] and still == 2 and findings == [True, [False, True, False]]
    # typed while the answer was on its way
    late = page(SYSTEMS + """"GET /hosts/2/portguard": async () => { await wait(3000); return { rules: [], suggested: [], games: [], counters: [], profiles: {} }; },""", """
      await go("#/hosts/2/network"); await wait(19000); set("[name=ports]", "25565"); document.activeElement.blur(); await wait(5000); return [asked("GET /hosts/2/portguard").length, $("[name=ports]").value];""")
    assert late == [2, "25565"]


JOBS = """"GET /jobs": Array.from({ length: 5 }, (_, i) => ({ id: i, host_name: "customers-database-server.example.com", title: "Harden the SSH server", status: "not_applicable", triggered_by: "automation", started_at: "2026-12-01T00:00:00Z" })),"""


def test_a_table_scrolled_sideways_stays_there():
    out = page(JOBS, """await go("#/jobs"); const box = () => $("#main table").parentElement; box().scrollLeft = 60; const n = asked("GET /jobs").length; await wait(9000);
      return [box().scrollLeft, asked("GET /jobs").length - n, wide()];""", width=390)
    assert out == [60, 1, 0]


PHOTO = "/remote.php/dav/files/anna/InstantUpload/Camera/2026/12/IMG_20261224_183015_HDR_portrait_original_from_phone.jpg"
WAF = """"GET /waf": { policy: { mode: "detect", paranoia: 1, threshold: 5, exclusions: "", rules: [{ id: 920420, path: "/", note: "false positive (120 hits)", added: "2026-12-01" },
    { id: 911100, path: "PHOTO", note: "false positive (1204 hits)", added: "2026-12-01" }] }, hash: "x", servers: [], known_exclusions: [], size_rule: 109010,
  hits: [{ rule: 941100, path: "PHOTO", here: true, count: 1204, ips: 12, hosts: ["web-01", "customers-database"], blocked: 12 }],
  protocol: [{ rule: 911100, path: "/remote.php/", here: true, count: 1204, ips: 12, hosts: ["web-01", "customers-database"], blocked: 1204 }] },""".replace("PHOTO", PHOTO)


def test_pages_and_dialogs_fit_a_phone():
    api = SYSTEMS + JOBS + WAF + """
      "GET /settings": { values: {} }, "GET /notifications": { kinds: {}, events: {}, channels: [{ id: 1, name: "Pushover", kind: "pushover", min_severity: "medium", events: ["attack_blocked", "host_offline"], last_status: "error: 400 user identifier is not valid", enabled: true }] },
      "GET /credentials": [{ id: 1, name: "NovaShield key", kind: "ssh_key", key_type: "ssh-ed25519", public_key: "x", fingerprint: "SHA256:Nv4S0hield5gmRk2bWcE0yL1pJxG7aQ9tZ3uV8wXyD0", managed: true, used_by: 4 }],
      "GET /credentials/1/install": { command: "x", setup: "x", gate_setup: "x".repeat(300), tiers: { protect: "x" }, from: "", gate_version: "x" },
      "GET /hosts/1": () => sys(1, "customers-database-server.internal.example.com", { host_key_fp: "SHA256:Nv4S0hield5gmRk2bWcE0yL1pJxG7aQ9tZ3uV8wXyD0" }), "GET /hosts/1/scans": [{ id: 1, trigger: "manual:administrator", status: "done", started_at: "2026-12-01T00:00:00Z" }],"""
    out = page(api, """const over = {};
      for (const h of ["hosts/new", "hosts/1", "hosts/1/network", "hosts/1/history", "jobs", "shield/waf", "settings/notifications", "settings/credentials"]) { await go("#/" + h); if (wide() > 0 || !$("#main h1")) over[h] = wide(); }
      const dialogs = []; const look = () => { const b = $(".modal").getBoundingClientRect(); dialogs.push(b.left >= 0 && b.right <= innerWidth && $(".modal").scrollWidth <= $(".modal").clientWidth && $$(".modal .foot .btn").every((x) => x.getBoundingClientRect().left >= b.left && x.getBoundingClientRect().right <= b.right)); };
      await go("#/shield/waf"); $("[data-action=wafExclude]").click(); await wait(50); look(); $("[data-c=no]").click();
      await go("#/hosts/1"); $("[data-action=remove]").click(); await wait(50); look(); return [over, dialogs];""", width=390)
    assert out == [{}, [True, True]]


OUTSIDE = """$$("#main td .btn").filter((b) => b.getBoundingClientRect().right >= b.closest(".card").getBoundingClientRect().right).map((b) => b.innerText)"""


def test_long_values_and_buttons_have_room_on_a_desktop():
    values, buttons, dialog = page(SYSTEMS + WAF + """"GET /hosts/1": () => sys(1, "web-01", { host_key_fp: "SHA256:Nv4S0hield5gmRk2bWcE0yL1pJxG7aQ9tZ3uV8wXyD0", facts: { cpu_model: "Example-Processor-9454P-with-48-Cores-and-SMT", ssh_version: "OpenSSH_9.6p1-example-build-with-a-long-name" } }),""", """
      await go("#/hosts/1"); const values = $$("#main .card .kv > div").every((e) => e.scrollWidth <= e.clientWidth && e.getBoundingClientRect().right <= e.closest(".card").getBoundingClientRect().right);
      await go("#/shield/waf"); const buttons = OUTSIDE;
      $("[data-action=wafExclude]").click(); await wait(50); const b = $(".modal").getBoundingClientRect(), c = $("[data-c=no]").getBoundingClientRect();
      return [values, buttons, [c.left > b.left, $(".modal").scrollWidth <= $(".modal").clientWidth]];""".replace("OUTSIDE", OUTSIDE), width=1300)
    assert values and buttons == [] and dialog == [True, True]
    assert page(WAF, f"""await go("#/shield/waf"); return [$$("#main td .btn").length, {OUTSIDE}, wide() <= 0];""", width=1024) == [7, [], True]


def test_the_first_page_says_where_the_setup_token_is():
    said = page('"GET /status": { setup_required: true, source_url: "x", support_url: "x" },', 'return text(".notice")[0];')
    assert "setup-token.txt" in said and "log" not in said.split()


@pytest.mark.parametrize("answer,toast,row", [
    ({"latest": "9.0.0", "available": True, "url": "https://example.com/commits", "error": ""}, "NovaShield 9.0.0 is available", "9.0.0 update available"),
    ({"latest": "0.0.1", "available": False, "url": "https://example.com/commits", "error": ""}, "You are up to date", "0.0.1 up to date"),
    ({"latest": None, "available": False, "url": "", "error": "no answer"}, "Update check: no answer", "unknown Last check: no answer"),
    ({"latest": None, "available": False, "url": "", "error": "switched off (NOVASHIELD_UPDATE_CHECK)"}, "Update check: switched off (NOVASHIELD_UPDATE_CHECK)", "unknown Last check: switched off (NOVASHIELD_UPDATE_CHECK)"),
])
def test_the_update_check_says_what_it_found(answer, toast, row):
    import json

    out = page(f"""{WAF} "GET /settings": {{ values: {{}} }}, "GET /backup": {{ snapshots: [] }}, "GET /backup/offsite": {{}}, "POST /updates/check": {json.dumps(answer)},""", """
      await go("#/settings/backup"); const row = () => { const k = $$(".kv > div").find((e) => e.innerText === "Latest version"); return k.nextElementSibling.innerText.replace(/\\s+/g, " ").trim(); };
      const before = row(); $("[data-action=checkUpdates]").click(); await wait(200); return [before, text(".toast"), row(), text(".card").find((c) => c.startsWith("Updates"))];""")
    assert out[:3] == ["not checked yet", [toast], row]
    assert "NOVASHIELD_UPDATE_CHECK=false in the container's environment switches it off" in out[3]  # true whether it is on or off
