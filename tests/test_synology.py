# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synology DSM: detection, Synology's security advisories, DSM updates, end of life, DSM-aware update checks."""
import asyncio
import shutil
import subprocess
from datetime import date
from pathlib import Path

import httpx
import pytest

from novashield.scanner import checks, parse, synology

COLLECT = Path(__file__).parent.parent / "novashield" / "scanner" / "collect.sh"

# /etc.defaults/VERSION as DSM ships it (7.2.2 from the DS920+ install image, nano update 3 applied)
VERSION_722 = """majorversion="7"
minorversion="2"
major="7"
minor="2"
micro="2"
buildphase="GM"
buildnumber="72806"
smallfixnumber="3"
nano="3"
base="72806"
productversion="7.2.2"
os_name="DSM"
builddate="2025/01/22"
buildtime="10:14:56"
unique="synology_geminilake_920+"
"""
# DSM 6 has no major/minor/micro/nano/base keys
VERSION_624 = """majorversion="6"
minorversion="2"
productversion="6.2.4"
buildphase="GM"
buildnumber="25556"
smallfixnumber="7"
packing="official"
packing_id="18"
builddate="2023/04/24"
buildtime="16:28:51"
"""

ROW = "<tr> <td>{}</td> <td>{}</td> <td>{}</td> </tr>"


def advisory_page(title: str, severity: str, rows: list[tuple[str, str, str]], cves: list[str], score: str = "9.8") -> str:
    """An advisory page with the structure of synology.com/en-global/security/advisory/Synology_SA_xx_yy."""
    detail = "".join(f"<li><p>{c}</p><ul><li>Severity: {severity}</li><li>CVSS3 Base Score: {score}</li></ul></li>" for c in cves)
    return f"""<html><body><h1>{title}</h1><dl class="right"><dt>Severity</dt> <dd class="h4">{severity}</dd></dl>
<dl class="right"><dt>Status</dt> <dd class="h4">Resolved</dd></dl>
<div id="md-content"> <p><strong>Abstract</strong></p> <div>Synology has released a security update for the DSM to
address {', '.join(cves)}.</div> <p><strong>Affected Products</strong> <table> <thead> <tr> <th>Product</th> <th>Severity</th>
<th>Fixed Release Availability</th> </tr> </thead> <tbody> {''.join(ROW.format(*r) for r in rows)} </tbody> </table></p>
<p><strong>Mitigation</strong></p> <p>None</p> <p><strong>Detail</strong></p> <ul>{detail}</ul>
<p><strong>Revision</strong> <table><tbody><tr><td>1</td><td>2026-11-10</td><td>Initial public release.</td></tr></tbody></table></p>
</div></body></html>"""


PAGES = {
    # two fixes in one cell (7.2 series row covers 7.2.2 and 7.2.1)
    "Synology_SA_26_19": advisory_page("Synology-SA-26:19 DSM", "Critical", [
        ("DSM 7.4", "Critical", "Upgrade to 7.4.1-90080-1 or above."),
        ("DSM 7.3", "Critical", "Upgrade to 7.3.2-86009-5 or above."),
        ("DSM 7.2", "Critical", 'Upgrade to 7.2.2-72806-10 or above.<span style="display: block; height: 1.0em;"></span>'
                                "Upgrade to 7.2.1-69057-13 or above.")], ["CVE-2026-76954", "CVE-2026-85101"]),
    # per-micro rows, a recommendation in parentheses, products that are not affected
    "Synology_SA_26_21": advisory_page("Synology-SA-26:21 DSM, BeeStation OS", "Critical", [
        ("APM 2.0", "Not affected", "N/A"),
        ("DSM 7.3", "Critical", "Upgrade to 7.3.2-86009-6 or above."),
        ("DSM 7.2.2", "Critical", "Upgrade to 7.2.2-72806-11 or above.<br>(Upgrading to 7.3.2-86009-6 or above is recommended)."),
        ("DSM 7.2.1", "Critical", "Upgrade to 7.2.1-69057-14 or above.<br>(Upgrading to 7.3.2-86009-6 or above is recommended)."),
        ("DSM 6.2", "Critical", "Upgrade to 6.2.4-25556-9 or above."),
        ("DSM Enterprise 1.0", "Not affected", "N/A")], ["CVE-2026-120382"]),
    # already fixed in the installed update
    "Synology_SA_24_20": advisory_page("Synology-SA-24:20 DSM (PWN2OWN 2024)", "Critical", [
        ("DSM 7.2.2", "Critical", "Upgrade to 7.2.2-72806-1 or above."),
        ("DSM 7.2.1", "Critical", "Upgrade to 7.2.1-69057-6 or above."),
        ("DSM 6.2", "Moderate", "Upgrade to 6.2.4-25556-8 or above.")], ["CVE-2024-10441", "CVE-2024-10445"]),
    # package advisories: rows per package series, per DSM version, and fixes that depend on the DSM version
    "Synology_SA_26_05": advisory_page("Synology-SA-26:05 Synology Photos", "Important", [
        ("Synology Photos 1.7", "Important", "Upgrade to 1.7.2-0812 or above."),
        ("Synology Photos 1.6", "Important", "Upgrade to 1.6.2-0720 or above.")], ["CVE-2026-1111"], "8.1"),
    "Synology_SA_24_21": advisory_page("Synology-SA-24:21 Synology Drive Server (PWN2OWN 2024)", "Important", [
        ("Synology Drive Server for DSM 7.1", "Important", "Upgrade to 3.2.1-23280 or above."),
        ("Synology Drive Server for DSM 7.2.1", "Important", "Upgrade to 3.5.0-26085 or above."),
        ("Synology Drive Server for DSM 7.2.2", "Important", "Upgrade to 3.5.1-26102 or above.")], ["CVE-2024-10443"], "8.8"),
    "Synology_SA_26_14": advisory_page("Synology-SA-26:14 PHP2Shell", "Critical", [
        ("PHP 7.3", "Critical", "No fix will be provided as this version has reached end of life."),
        ("PHP 8.0", "Critical", "Upgrade to 8.0.30-0122 or above. (DSM 7.2 or above)<br>Upgrade to 8.0.30-0104 or above. "
                                "(DSM 7.0 – 7.1)"),
        ("Mail Station", "Critical", "Upgrade to 30000002.3.19-20333 or above. (DSM 7.2 or above) Upgrade to "
                                     "30000002.3.19-10333 or above. (DSM 7.0 – 7.1) Upgrade to 30000002.3.19-0333 or above. (DSM 6.2)"),
        ("VPN Server for DSM 6.2", "Moderate", "Upgrade DSM 6.2 to 7.1-42661 or above."),
        ("VPN Server for SRM 1.2", "Moderate", "Upgrade SRM to 1.2.5-8225 or above.")], ["CVE-2026-4444"]),
    # unfixed: ongoing, and "will not fix" for an old DSM series
    "Synology_SA_26_06": advisory_page("Synology-SA-26:06 Samba", "Moderate", [
        ("DSM 7.2", "Moderate", "Ongoing"), ("SRM 1.3", "Moderate", "Pending")], ["CVE-2026-2222"], "5.3"),
    "Synology_SA_23_02": advisory_page("Synology-SA-23:02 Sudo", "Low", [
        ("DSM 7.1", "Low", "Upgrade to 7.2.1-69057 or above."), ("DSM 6.2", "Low", "Will not fix")], ["CVE-2023-22809"], "3.3"),
    # an older advisory that lists models instead of DSM versions
    "Synology_SA_22_17": advisory_page("Synology-SA-22:17 DSM", "Critical", [
        ("DS3622xs+", "Critical", "Upgrade to 7.1.1-42962-2 or above."),
        ("FS3410", "Critical", "Upgrade to 7.1.1-42962-2 or above.")], ["CVE-2022-27626"], "10.0"),
}

RSS = """<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Synology Security Advisory</title>
""" + "".join(f"""<item><title>Synology-SA-{slug[12:14]}:{slug[15:]} {title}</title>
<link>https://www.synology.com/en-global/support/security/{slug}</link>
<description><![CDATA[Synology has released a security update ... {cve}]]></description>
<pubDate>{pub} +0800</pubDate></item>""" for slug, title, cve, pub in [
    ("Synology_SA_26_19", "DSM", "CVE-2026-76954", "Tue, 10 Nov 2026 16:00:00"),
    ("Synology_SA_26_21", "DSM, BeeStation OS", "CVE-2026-120382", "Thu, 19 Nov 2026 15:47:20"),
    ("Synology_SA_24_20", "DSM (PWN2OWN 2024)", "CVE-2024-10441", "Tue, 05 Nov 2024 15:15:05"),
    ("Synology_SA_26_05", "Synology Photos", "CVE-2026-1111", "Mon, 02 Mar 2026 10:00:00"),
    ("Synology_SA_26_06", "Samba", "CVE-2026-2222", "Tue, 03 Mar 2026 10:00:00"),
    ("Synology_SA_24_21", "Synology Drive Server (PWN2OWN 2024)", "CVE-2024-10443", "Tue, 05 Nov 2024 15:20:00"),
    ("Synology_SA_26_14", "PHP2Shell", "CVE-2026-4444", "Mon, 06 Jul 2026 10:00:00"),
    ("Synology_SA_23_02", "Sudo", "CVE-2023-22809", "Tue, 07 Feb 2023 10:00:00"),
    ("Synology_SA_22_17", "DSM", "CVE-2022-27626", "Thu, 20 Oct 2022 13:53:15"),
    ("Synology_SA_26_20", "SRM", "CVE-2026-3333", "Thu, 12 Nov 2026 10:00:00"),       # router: never fetched
    ("Synology_SA_19_01", "DSM", "CVE-2019-0001", "Wed, 02 Jan 2019 10:00:00"),       # before SINCE_YEAR: not fetched
]) + "</channel></rss>"

CHANGELOG = {"success": True, "info": {"versions": {"DSM": {"all_versions": [
    {"version": "7.4.1-90080 Update 2", "publish_date": "2026-11-20", "is_security_version": True, "is_rc": False},
    {"version": "7.4.1-90080", "publish_date": "2026-07-23", "is_security_version": True, "is_rc": False},
    {"version": "7.2.2-72806 Update 11", "publish_date": "2026-11-25", "is_security_version": True, "is_rc": False},
    {"version": "7.2.2-72806 Update 4", "publish_date": "2025-07-24", "is_security_version": True, "is_rc": False},
    {"version": "7.2.2-72806 Update 3", "publish_date": "2025-02-04", "is_security_version": True, "is_rc": False},
    {"version": "7.2.2-72806", "publish_date": "2024-09-11", "is_security_version": False, "is_rc": False},
    {"version": "7.2.1-69057 Update 14", "publish_date": "2026-11-25", "is_security_version": True, "is_rc": False},
]}}}}
STATUS_PAGE = ('<script>var data = {"products":{"DS920+":{"category":"NAS","type":"DiskStation","name":"DS920+","series":"plus",'
               '"is_c2538_chips":false,"firmware_support":"full","status":"Phase Out","download_center_link":"https:\\/\\/x"},'
               '"DS214play":{"category":"NAS","type":"DiskStation","name":"DS214play","series":"value","is_c2538_chips":false,'
               '"firmware_support":"suspended","status":"Phase Out"},'
               '"header":{"model":"Product Name","firmware_support":"DSM Enterprise"}}};</script>')


def dsm_output(version: str, packages: str = "", model: str = "DS920+", update_conf: str = '{"autoupdate_type":"notify"}') -> str:
    ver = "\n".join("ver_" + l for l in version.strip().splitlines())
    return f"""@@NS:meta
uid=0
@@NS:os_release
@@NS:synology
{ver}
hw_version={model}-j
info_upnpmodelname="{model}"
update_conf={update_conf}
@@NS:sshd
#mode=effective
permitrootlogin no
@@NS:reboot
running=4.4.302+
newest_module=zram.ko
@@NS:packages
#fmt=synopkg
{packages}
"""


PKGS = ("SynologyPhotos|1.6.1-0710|Synology Photos\nSynologyDrive|3.5.0-26085|Synology Drive Server\nPython3|3.8.12-0150|\n"
        "PHP8.0|8.0.30-0110|PHP 8.0\nPHP7.3|7.3.33-0100|PHP 7.3\nMailStation|30000002.3.19-20333|Mail Station")


def advisories_parsed() -> list[dict]:
    out = []
    for a in synology.parse_rss(RSS):
        if a["slug"] in PAGES:
            out.append({**a, **synology.parse_advisory(PAGES[a["slug"]])})
    return out


# --------------------------------------------------------------------------- detection


def test_dsm7_and_dsm6_detected_from_version_file():
    facts, raw = parse.parse_all(dsm_output(VERSION_722, PKGS))
    os_ = facts["os"]
    assert (os_["id"], os_["version_id"], os_["build"], os_["update"]) == ("synology-dsm", "7.2.2", "72806", "3")
    assert os_["pretty"] == "Synology DSM 7.2.2-72806 Update 3" and synology.installed(os_) == (7, 2, 2, 72806, 3)
    assert facts["synology"]["model"] == "DS920+" and facts["synology"]["platform"] == "synology_geminilake_920+"
    assert facts["synology"]["autoupdate"] == {"type": "notify", "state": "off"}
    assert raw["packages"]["packages"]["SynologyPhotos"] == "1.6.1-0710" and raw["packages"]["packages"]["PHP8.0"] == "8.0.30-0110"
    assert raw["packages"]["names"]["SynologyDrive"] == "Synology Drive Server" and raw["packages"]["names"]["Python3"] == "Python3"
    assert facts["package_count"] == 6

    facts6, _ = parse.parse_all(dsm_output(VERSION_624, model="DS214play"))
    assert facts6["os"]["pretty"] == "Synology DSM 6.2.4-25556 Update 7"
    assert synology.installed(facts6["os"]) == (6, 2, 4, 25556, 7)
    # no update applied, no build: no "Update 0", and matching is refused (version unknown)
    assert synology.os_facts({"productversion": "7.1.1", "buildnumber": "42962", "smallfixnumber": "0"})["pretty"] == "Synology DSM 7.1.1-42962"
    assert synology.installed(synology.os_facts({"majorversion": "7", "minorversion": "1"})) is None


def test_model_and_autoupdate_variants():
    assert synology.clean_model("DS918+-j") == "DS918+" and synology.clean_model("DS218pv10-j") == "DS218"
    assert synology.clean_model("x; rm -rf /") == ""
    assert synology.autoupdate_setting('{"autoupdate_type":"hotfix-security","smart_nano_enabled":true}', {})["state"] == "on"
    assert synology.autoupdate_setting("", {"autoupdate_type": "notify"})["state"] == "off"
    assert synology.autoupdate_setting("", {})["state"] == "unknown"


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_collector_reads_a_dsm_system(tmp_path):
    """The collector on a (simulated) DSM file tree: VERSION, model, update setting and package INFO files - files only."""
    root = tmp_path / "nas"
    (root / "etc.defaults").mkdir(parents=True)
    (root / "etc.defaults" / "VERSION").write_text(VERSION_722)
    (root / "etc.defaults" / "synoinfo.conf").write_text('upnpmodelname="DS920+"\nunique="synology_geminilake_920+"\n')
    (root / "etc").mkdir()
    (root / "etc" / "synoinfo.conf").write_text('pkg_autoupdate_important="yes"\nenable_pkg_autoupdate_all="no"\n')
    (root / "usr" / "syno" / "etc").mkdir(parents=True)
    (root / "usr" / "syno" / "etc" / "update.conf").write_text('{\n  "autoupdate_type": "hotfix-security",\n  "smart_nano_enabled": true\n}\n')
    (root / "hw").write_text("DS920+\n")
    for pid, ver, disp in [("SynologyPhotos", "1.6.1-0710", "Synology Photos"), ("Python3", "3.8.12-0150", "")]:
        (root / "var" / "packages" / pid).mkdir(parents=True)
        (root / "var" / "packages" / pid / "INFO").write_text(
            f'package="{pid}"\nversion="{ver}"\n' + (f'displayname="{disp}"\n' if disp else "") + 'arch="noarch"\n')
    (root / "lib" / "modules").mkdir(parents=True)
    (root / "lib" / "modules" / "zram.ko").write_text("")
    src = COLLECT.read_text()
    for a, b in [("/etc.defaults/", f"{root}/etc.defaults/"), ("/etc/synoinfo.conf", f"{root}/etc/synoinfo.conf"),
                 ("/usr/syno/etc/update.conf", f"{root}/usr/syno/etc/update.conf"), ("/var/packages", f"{root}/var/packages"),
                 ("/proc/sys/kernel/syno_hw_version", f"{root}/hw"), ("/lib/modules", f"{root}/lib/modules"),
                 ("/etc/os-release", f"{root}/none"), ("/usr/lib/os-release", f"{root}/none"),
                 # the reboot check must not see the test machine: Debian/Ubuntu write this file when a newer kernel
                 # is installed, Red Hat answers through needs-restarting
                 ("/var/run/reboot-required", f"{root}/none-reboot-required"), ("has needs-restarting", "false"),
                 ("find /usr /bin /sbin /opt ", f"find {root} ")]:  # searching the test machine's disk takes a minute on a large one
        assert a in src, a
        src = src.replace(a, b)
    # the package section prefers dpkg/rpm/apk when the test machine has them: hide them
    src = src.replace("if has dpkg-query; then", "if false; then").replace("elif has rpm; then\n  echo \"#fmt=rpm\"", "elif false; then\n  echo \"#fmt=rpm\"")
    src = src.replace("elif has apk; then\n  echo \"#fmt=apk\"", "elif false; then\n  echo \"#fmt=apk\"")
    script = tmp_path / "collect.sh"
    script.write_text(src)
    out = subprocess.run(["bash", str(script)], env={"NS_MODE": "scan", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
                         capture_output=True, text=True, timeout=240).stdout
    facts, raw = parse.parse_all(out)
    assert facts["os"]["pretty"] == "Synology DSM 7.2.2-72806 Update 3"
    assert facts["synology"]["model"] == "DS920+"
    assert facts["synology"]["autoupdate"] == {"type": "hotfix-security", "state": "on"}
    assert raw["packages"]["fmt"] == "synopkg" and raw["packages"]["packages"]["SynologyPhotos"] == "1.6.1-0710"
    assert raw["packages"]["names"] == {"SynologyPhotos": "Synology Photos", "Python3": "Python3"}
    assert "newest_module" not in facts["reboot"] and facts["health"].get("reboot_required") is False


# --------------------------------------------------------------------------- advisories


def test_rss_and_advisory_parsing():
    feed = synology.parse_rss(RSS)
    assert [a["id"] for a in feed][:2] == ["Synology-SA-26:19", "Synology-SA-26:21"]
    assert feed[0] == {"id": "Synology-SA-26:19", "title": "DSM", "slug": "Synology_SA_26_19", "published": "2026-11-10",
                       "cves": ["CVE-2026-76954"]}
    a = synology.parse_advisory(PAGES["Synology_SA_26_19"])
    assert a["severity"] == "critical" and a["cvss"] == 9.8 and a["cves"] == ["CVE-2026-76954", "CVE-2026-85101"]
    assert a["rows"][2] == {"product": "DSM 7.2", "severity": "critical", "fixed": ["7.2.2-72806-10", "7.2.1-69057-13"],
                            "when": ["", ""], "state": "fixed"}
    b = synology.parse_advisory(PAGES["Synology_SA_26_21"])
    assert b["rows"][2]["fixed"] == ["7.2.2-72806-11"]  # the recommended 7.3 upgrade is not the fix of this row
    assert b["rows"][0]["state"] == "not_affected" and b["rows"][-1]["state"] == "not_affected"
    assert [r["state"] for r in synology.parse_advisory(PAGES["Synology_SA_26_06"])["rows"]] == ["ongoing", "ongoing"]
    assert synology.parse_advisory(PAGES["Synology_SA_23_02"])["rows"][1]["state"] == "wontfix"
    php = synology.parse_advisory(PAGES["Synology_SA_26_14"])["rows"]
    assert php[0]["state"] == "wontfix"
    assert (php[1]["fixed"], php[1]["when"]) == (["8.0.30-0122", "8.0.30-0104"], ["7.2-", "7.0-7.1"])
    assert php[2]["when"] == ["7.2-", "7.0-7.1", "6.2-6.2"]
    assert (php[3]["fixed"], php[3]["when"]) == (["7.1-42661"], ["dsm"]) and php[4]["fixed"] == []
    assert synology.parse_advisory(PAGES["Synology_SA_26_05"])["rows"][0]["severity"] == "high"  # Important
    assert synology.parse_advisory("<html>maintenance</html>") is None
    # a feed link that is not an advisory page is ignored
    assert synology.parse_rss(RSS.replace("security/Synology_SA_26_19", "security/../../evil")) [0]["id"] != "Synology-SA-26:19"


def test_versions():
    assert synology.vtuple("7.2.2-72806-10") == (7, 2, 2, 72806, 10)
    assert synology.vtuple("7.2.2-72806 Update 10") == (7, 2, 2, 72806, 10)
    assert synology.vtuple("7.2-64570") == (7, 2, 0, 64570, 0)
    assert synology.vtuple("1.6.2-0720") == (1, 6, 2, 720, 0)
    assert synology.vtext((7, 2, 0, 64570, 4)) == "7.2-64570-4"


def by_id(res):
    return {v["vuln_id"]: v for v in res["vulns"]}


def test_matching_vulnerable_fixed_and_unknown():
    advs = advisories_parsed()
    os_ = synology.os_facts(synology.parse_section(["ver_" + l for l in VERSION_722.splitlines()])["version"])
    vers, names = synology.parse_packages(PKGS.splitlines())
    res = synology.match(os_, "DS920+", vers, names, advs)
    hits = by_id(res)
    # vulnerable: 7.2.2-72806-3 < 7.2.2-72806-10 (series row "DSM 7.2") and < 7.2.2-72806-11 (row "DSM 7.2.2")
    assert hits["Synology-SA-26:19"]["fixed_version"] == "7.2.2-72806-10"
    assert hits["Synology-SA-26:19"]["severity"] == "critical" and hits["Synology-SA-26:19"]["aliases"] == ["CVE-2026-76954", "CVE-2026-85101"]
    assert hits["Synology-SA-26:21"]["fixed_version"] == "7.2.2-72806-11" and hits["Synology-SA-26:21"]["package"] == "DSM"
    # fixed: the installed update 3 already contains 7.2.2-72806-1
    assert "Synology-SA-24:20" not in hits
    # package row of the installed series (1.6), via the display name; Drive Server is not listed
    assert hits["Synology-SA-26:05"]["package"] == "Synology Photos" and hits["Synology-SA-26:05"]["fixed_version"] == "1.6.2-0720"
    assert hits["Synology-SA-26:05"]["severity"] == "high"
    # package row for the installed DSM version (7.2.2 wins over 7.2.1): Drive Server 3.5.0-26085 < 3.5.1-26102
    assert hits["Synology-SA-24:21"]["package"] == "Synology Drive Server" and hits["Synology-SA-24:21"]["fixed_version"] == "3.5.1-26102"
    # a fix per DSM version: on DSM 7.2 PHP 8.0 needs -0122 (the -0104 build is for DSM 7.0/7.1); Mail Station is fixed
    php = [v for v in res["vulns"] if v["vuln_id"] == "Synology-SA-26:14"]
    assert {(v["package"], v["fixed_version"]) for v in php} == {("PHP 8.0", "8.0.30-0122"), ("PHP 7.3", "")}
    assert next(v for v in php if v["package"] == "PHP 7.3")["summary"].startswith("Synology will not fix this in PHP 7.3.")
    # ongoing: affected, no fix yet
    assert hits["Synology-SA-26:06"]["fixed_version"] == ""
    # another DSM series only
    assert "Synology-SA-23:02" not in hits
    # model rows: another model is not affected
    assert "Synology-SA-22:17" not in hits
    assert all(v["source"] == "synology" for v in res["vulns"]) and res["unknown"] is False

    # the whole update: nothing left
    patched = synology.os_facts({"productversion": "7.2.2", "buildnumber": "72806", "smallfixnumber": "11"})
    assert set(by_id(synology.match(patched, "DS920+", {"SynologyPhotos": "1.6.2-0720"}, names, advs))) == {"Synology-SA-26:06"}
    # an older micro release in the 7.2 series: needs the 7.2.1 fix of the multi-fix cell
    old = synology.os_facts({"productversion": "7.2.1", "buildnumber": "69057", "smallfixnumber": "5"})
    assert by_id(synology.match(old, "", {}, {}, advs))["Synology-SA-26:19"]["fixed_version"] == "7.2.1-69057-13"
    # DSM 6.2: only the rows for 6.2 apply (SA-26:21 critical, SA-24:20 moderate and fixed in Update 8)
    dsm6 = synology.os_facts({"productversion": "6.2.4", "buildnumber": "25556", "smallfixnumber": "7"})
    res6 = synology.match(dsm6, "DS214play", {"VPNCenter": "1.4.6-2900", "MailStation": "30000002.3.19-0300"},
                          {"VPNCenter": "VPN Server", "MailStation": "Mail Station"}, advs)
    hits6 = by_id(res6)
    assert hits6["Synology-SA-26:21"]["fixed_version"] == "6.2.4-25556-9"
    assert hits6["Synology-SA-24:20"]["severity"] == "medium" and "Synology-SA-26:19" not in hits6
    # "Will not fix" for DSM 6.2: reported, with the newer DSM release that has the fix
    assert hits6["Synology-SA-23:02"]["fixed_version"] == "7.2.1-69057"
    assert "will not fix this in DSM 6.2" in hits6["Synology-SA-23:02"]["summary"]
    # package rows on DSM 6.2: the VPN Server fix is a DSM upgrade; Mail Station needs its DSM 6.2 build -0333
    adv14 = {v["package"]: v["fixed_version"] for v in res6["vulns"] if v["vuln_id"] == "Synology-SA-26:14"}
    assert adv14 == {"VPN Server": "DSM 7.1-42661", "Mail Station": "30000002.3.19-0333"}
    # a model listed in an old advisory
    m = synology.os_facts({"productversion": "7.1", "buildnumber": "42661", "smallfixnumber": "4"})
    assert by_id(synology.match(m, "DS3622xs+", {}, {}, advs))["Synology-SA-22:17"]["fixed_version"] == "7.1.1-42962-2"
    # unknown version (no build number): nothing is matched, and that is reported
    unknown = synology.match({"id": "synology-dsm", "version_id": "7.2"}, "DS920+", {}, {}, advs)
    assert unknown["unknown"] is True and not [v for v in unknown["vulns"] if v["package"] == "DSM"]


def test_releases_lifecycle_and_model_support():
    os_ = synology.os_facts({"productversion": "7.2.2", "buildnumber": "72806", "smallfixnumber": "3"})
    rel = synology.release_status(os_, synology.parse_changelog(CHANGELOG))
    assert rel["update"] == "7.2.2-72806 Update 11" and rel["update_security"] and rel["updates_behind"] == 2
    assert rel["newest"] == "7.4.1-90080 Update 2" and rel["series_last"] == "2026-11-25"
    newest = synology.os_facts({"productversion": "7.4.1", "buildnumber": "90080", "smallfixnumber": "2"})
    assert synology.release_status(newest, synology.parse_changelog(CHANGELOG))["update"] == ""
    assert synology.parse_status_page(STATUS_PAGE) == {"DS920+": "full", "DS214play": "suspended"}
    assert synology.lifecycle_end("7.2.2") == (date(2025, 12, 31), "maintenance")
    assert synology.lifecycle_end("7.3.2") == (date(2028, 10, 31), "extended life")
    assert synology.lifecycle_end("7.1.1", "DS214play") == (date(2025, 6, 30), "extended life")
    assert synology.lifecycle_end("7.1.1", "DS920+") == (date(2024, 6, 30), "maintenance")
    assert synology.lifecycle_end("8.0") == (None, "")


# --------------------------------------------------------------------------- checks


def dsm_results(version=VERSION_722, model="DS920+", update_conf='{"autoupdate_type":"notify"}', online=None, vulns=None,
                today=date(2026, 12, 18)):
    facts, _ = parse.parse_all(dsm_output(version, PKGS, model=model, update_conf=update_conf))
    if online is not None:
        facts["synology"]["online"] = online
    ctx = checks.Context(kind="linux", facts=facts, settings={}, vulns=vulns or [], osv_status="ok", today=today)
    return {r.check_id: r for r in checks.run_checks(ctx)}


def test_dsm_checks_with_advisories_and_pending_update():
    os_ = synology.os_facts({"productversion": "7.2.2", "buildnumber": "72806", "smallfixnumber": "3"})
    vers, names = synology.parse_packages(PKGS.splitlines())
    found = synology.match(os_, "DS920+", vers, names, advisories_parsed())["vulns"]
    online = {"advisories": 6, "unreadable": 0, "version_unknown": False, "model_support": "full",
              "releases": synology.release_status(os_, synology.parse_changelog(CHANGELOG))}
    r = dsm_results(online=online, vulns=found)
    assert (r["VUL-001"].status, r["VUL-001"].severity) == ("fail", "critical")
    assert "Synology-SA-26:21" in r["VUL-001"].evidence and "7.2.2-72806-11" in r["VUL-001"].evidence
    assert "Synology Photos" in r["VUL-001"].remediation and r["VUL-001"].playbook is None
    assert r["VUL-002"].status == "info" and "Synology-SA-26:06" in r["VUL-002"].evidence
    assert (r["UPD-001"].status, r["UPD-001"].severity) == ("fail", "critical")
    assert "7.2.2-72806 Update 11" in r["UPD-001"].detail and r["UPD-001"].playbook is None
    assert "Update & Restore" in r["UPD-001"].remediation
    assert (r["UPD-003"].status, r["UPD-003"].playbook) == ("fail", None)  # DSM only notifies
    assert r["UPD-004"].status == "pass"  # no false "reboot required" from /lib/modules/zram.ko
    # DSM 7.2 is past its maintenance phase (Dec 2025) but Synology published a fix on 2026-11-25: warn, not fail
    assert (r["UPD-005"].status, r["UPD-005"].severity) == ("warn", "medium")
    assert r["UPD-006"].status == "warn" and "7.4.1-90080 Update 2" in r["UPD-006"].detail


def test_dsm_checks_up_to_date_and_auto_updates_on():
    os_ = synology.os_facts({"productversion": "7.2.2", "buildnumber": "72806", "smallfixnumber": "11"})
    online = {"advisories": 6, "unreadable": 1, "version_unknown": False, "model_support": "full",
              "releases": synology.release_status(os_, synology.parse_changelog(CHANGELOG))}
    version = VERSION_722.replace('smallfixnumber="3"', 'smallfixnumber="11"')
    r = dsm_results(version=version, update_conf='{"autoupdate_type":"hotfix-security"}', online=online, today=date(2025, 6, 1))
    assert r["VUL-001"].status == "pass" and "1 advisory pages could not be read" in r["VUL-001"].detail
    assert r["UPD-001"].status == "pass" and r["UPD-002"].status == "pass" and r["UPD-003"].status == "pass"
    assert r["UPD-005"].status == "pass" and "Dec 2025" in r["UPD-005"].detail


def test_dsm_end_of_life():
    # model on Synology's end-of-life list, nothing published for it lately
    online = {"advisories": 6, "version_unknown": False, "model_support": "suspended",
              "releases": {"update": "", "newest": "", "series_last": "2024-12-03"}}
    r = dsm_results(version=VERSION_624, model="DS214play", online=online)
    assert (r["UPD-005"].status, r["UPD-005"].severity) == ("fail", "critical")
    assert "DS214play" in r["UPD-005"].detail and "replace" in r["UPD-005"].remediation
    # a fix that needs DSM 7 is not something the pending DSM 6.2 update delivers
    dsm6 = synology.os_facts({"productversion": "6.2.4", "buildnumber": "25556", "smallfixnumber": "7"})
    found = synology.match(dsm6, "DS214play", {}, {}, advisories_parsed())["vulns"]
    online["releases"] = {"update": "6.2.4-25556 Update 9", "update_date": "2026-12-09", "update_security": True,
                          "updates_behind": 2, "newest": "", "series_last": "2026-12-09"}
    r = dsm_results(version=VERSION_624, model="DS214play", online=online, vulns=found)
    assert (r["UPD-001"].status, r["UPD-001"].severity) == ("fail", "critical")
    assert "Synology-SA-26:21" in r["UPD-001"].detail and "Synology-SA-23:02" not in r["UPD-001"].detail
    assert "Synology-SA-23:02" in r["VUL-001"].evidence and "7.2.1-69057" in r["VUL-001"].evidence
    # Synology still published a fix for the end-of-life model this month: a warning, not "no more updates"
    assert (r["UPD-005"].status, r["UPD-005"].severity) == ("warn", "high")
    # DSM 7.1 on a model without the extended life phase, no recent release: past end of life
    online = {"advisories": 6, "version_unknown": False, "model_support": "full",
              "releases": {"update": "", "newest": "7.3.2-86009 Update 6", "series_last": "2025-02-20"}}
    v71 = VERSION_722.replace('productversion="7.2.2"', 'productversion="7.1.1"').replace('buildnumber="72806"', 'buildnumber="42962"')
    r = dsm_results(version=v71, online=online)
    assert (r["UPD-005"].status, r["UPD-005"].severity) == ("fail", "critical")
    assert "7.3.2-86009 Update 6" in r["UPD-005"].remediation


def test_dsm_checks_without_online_data_or_version():
    r = dsm_results(online={})
    assert r["UPD-001"].status == "info" and r["UPD-003"].status == "fail" and r["UPD-004"].status == "pass"
    r = dsm_results(version='majorversion="7"\nminorversion="2"\n', online={"version_unknown": True}, update_conf="")
    assert r["VUL-001"].status == "warn" and r["UPD-003"].status == "warn"


# --------------------------------------------------------------------------- fetching, caching, notification


def test_lookup_fetches_caches_and_skips_other_products(monkeypatch):
    from novashield.db import session_scope
    from novashield.models import VulnCache

    with session_scope() as db:
        db.query(VulnCache).filter(VulnCache.vuln_id.like("synology:%")).delete(synchronize_session=False)
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/api/rssfeed/security/en-global":
            return httpx.Response(200, text=RSS)
        if request.url.path.startswith("/en-global/security/advisory/"):
            slug = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, text=PAGES[slug]) if slug in PAGES else httpx.Response(404)
        if request.url.path == "/api/releaseNote/findChangeLog":
            assert request.url.params["model"] == "DS920+"
            return httpx.Response(200, json=CHANGELOG)
        if request.url.path == "/en-global/products/status":
            return httpx.Response(200, text=STATUS_PAGE)
        return httpx.Response(404)

    os_ = synology.os_facts({"productversion": "7.2.2", "buildnumber": "72806", "smallfixnumber": "3"})
    vers, names = synology.parse_packages(PKGS.splitlines())

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await synology.lookup(os_, "DS920+", vers, names, client, today=date(2026, 12, 18))

    res = asyncio.run(run())
    assert {v["vuln_id"] for v in res["vulns"]} == {"Synology-SA-26:19", "Synology-SA-26:21", "Synology-SA-26:05",
                                                     "Synology-SA-26:06", "Synology-SA-24:21", "Synology-SA-26:14"}
    assert res["online"]["advisories"] == 9 and res["online"]["unreadable"] == 0
    assert res["online"]["model_support"] == "full" and res["online"]["releases"]["update"] == "7.2.2-72806 Update 11"
    assert not any("Synology_SA_26_20" in c or "Synology_SA_19_01" in c for c in calls)  # SRM, too old
    n = len(calls)
    asyncio.run(run())  # second scan: everything from the cache
    assert len(calls) == n

    # synology.com down, cache stale: the cached copies are used
    with session_scope() as db:
        for row in db.query(VulnCache).filter(VulnCache.vuln_id.like("synology:%")).all():
            row.fetched_at = row.fetched_at.replace(year=2020)

    def down(request):
        raise httpx.ConnectError("offline")

    async def run_down():
        async with httpx.AsyncClient(transport=httpx.MockTransport(down)) as client:
            return await synology.lookup(os_, "DS920+", vers, names, client, today=date(2026, 12, 18))

    assert len(asyncio.run(run_down())["vulns"]) == 7


def test_critical_advisories_are_notified(monkeypatch):
    from novashield import engine

    sent = []
    monkeypatch.setattr(engine, "notify", lambda *a, **kw: sent.append((a, kw)))
    os_ = synology.os_facts({"productversion": "7.2.2", "buildnumber": "72806", "smallfixnumber": "3"})
    found = synology.match(os_, "DS920+", {}, {}, advisories_parsed())["vulns"]
    engine._scan_notifications(7, "Platinspeicher", [], set(), 80, 80, found, True)
    (args, kw), = [s for s in sent if s[0][0] == "vulnerability"]
    assert args[1] == "critical" and args[2] == "2 critical Synology security advisories with fixes on Platinspeicher"
    assert "Synology-SA-26:21 (DSM 7.2.2-72806-3, fixed in 7.2.2-72806-11): CVE-2026-120382" in args[3]
    assert kw["dedup_key"] == "vuln:7:Synology-SA-26:19,Synology-SA-26:21"
