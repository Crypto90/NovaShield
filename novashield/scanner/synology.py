# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synology DiskStation Manager (DSM): version, security advisories, end of life and DSM updates.

DSM is not a Linux distribution with a package database that OSV.dev knows, so the generic CVE matching
does not reach it. Synology publishes its own data instead - none of it as a JSON API, but all of it in a
stable, server-rendered form:

* Security advisories: an RSS feed (www.synology.com/api/rssfeed/security/en-global) lists every advisory;
  each advisory page carries an "Affected Products" table (product | severity | fixed release, e.g.
  ``DSM 7.2.2 | Critical | Upgrade to 7.2.2-72806-1 or above.``). The feed alone has no versions, so the
  pages are read (and cached) as well.
* DSM releases per model: the release-notes API behind synology.com/releaseNote (JSON) lists every DSM
  version and "Update N" with its date and whether it is a security release.
* Model support: the product status page embeds one JSON record per model; ``firmware_support`` is
  ``full``, ``limited`` (security updates only) or ``suspended`` (end of life - no more DSM updates).
* DSM life-cycle dates come from Synology's Software Life Cycle Policy (built in below).

Everything is fetched by NovaShield itself and cached; nothing is run or changed on the NAS.
"""
from __future__ import annotations

import asyncio
import calendar
import html
import json
import logging
import re
from datetime import date, datetime, timedelta
from typing import Any
from urllib.parse import quote

import httpx

from ..netutil import Client

log = logging.getLogger("novashield.synology")

OS_ID = "synology-dsm"
RSS_URL = "https://www.synology.com/api/rssfeed/security/en-global"
ADVISORY_URL = "https://www.synology.com/en-global/security/advisory/{slug}"
CHANGELOG_URL = "https://www.synology.com/api/releaseNote/findChangeLog?identify=DSM&lang=en-global&model={model}"
STATUS_URL = "https://www.synology.com/en-global/products/status"
SINCE_YEAR = 2021  # older advisories only concern DSM 6.2 and earlier, which are past their end of life anyway
TRANSPORT: httpx.AsyncBaseTransport | None = None  # tests
RSS_HOURS = 6
RECENT_DAYS, RECENT_TTL_DAYS, OLD_TTL_DAYS = 365, 2, 30
RELEASES_HOURS = 12
PARSER = "p1"  # part of the cache key of parsed advisories: a new parser re-reads the pages
SLUG_RE = re.compile(r"^Synology_SA_\d{2}_\d{1,3}$")
MODEL_RE = re.compile(r"^[A-Za-z]{1,4}\d{2,5}[A-Za-z0-9+]*$")
# advisories for products that never run on a DSM system (routers, cameras, desktop/mobile clients)
NOT_DSM = re.compile(r"^(SRM|BeeStation|BeeDrive|BeePhotos|DSM UC|APM|ActiveProtect|Synology Router|VPN Plus|Safe Access|"
                     r"Synology Assistant|Synology Camera|BC500|TC500|VS\d|VisualStation|Synology Mobile|"
                     r".*\bClient\b|.*\bAgent\b|.*\bfor desktop\b|.*\bfor (Android|iOS)\b)", re.I)
SEVERITY = {"critical": "critical", "important": "high", "high": "high", "moderate": "medium", "medium": "medium",
            "low": "low"}

# Synology Software Life Cycle Policy (kb.synology.com/en-global/WP/Software_Life_Cycle_Policy/2), as of 2026-12:
# minor version -> (end of maintenance phase, end of extended life phase or None). Dates are months; the policy
# calls them "close approximations ... subject to be extended" - Synology does ship fixes after them, so a check
# also looks at what Synology really still publishes for the model.
LIFECYCLE: dict[str, tuple[str, str | None]] = {
    "7.4": ("2028-06", None), "7.3": ("2027-10", "2028-10"), "7.2": ("2025-12", None), "7.1": ("2024-06", "2025-06"),
    "7.0": ("2023-06", None), "6.2": ("2021-06", "2024-09"), "6.1": ("2019-06", None), "6.0": ("2018-06", None),
    "5.2": ("2017-06", "2019-06"), "5.1": ("2016-12", None), "5.0": ("2016-06", None), "4.3": ("2015-12", None),
    "4.2": ("2015-06", "2017-06"),
}
# the extended life phase of DSM 7.1 applies only to these models
EXTENDED_71 = set("""RS10613xs+ RS3413xs+ RS3614xs+ RS3614xs RS3614RPxs RC18015xs+ DS3615xs DS2015xs DS2413+ DS1813+ DS1513+
DS713+ RS2414RP+ RS2414+ RS814RP+ RS814+ DS214+ RS815RP+ RS815+ DS2415+ DS1815+ DS1515+ DS415+ DS215+ RS814 RS214 DS414
DS214 DS214play DS114 RS815 DS1515 DS715 DS415play DS115 DS213j DS414slim DS414j DS214se DS215j DS115j DS216se""".split())

# --------------------------------------------------------------------------- versions


def vtuple(text: str) -> tuple[int, ...] | None:
    """DSM / package version as a comparable tuple.

    ``7.2.2-72806-10`` and ``7.2.2-72806 Update 10`` -> (7, 2, 2, 72806, 10); ``7.2-64570`` -> (7, 2, 0, 64570, 0);
    packages: ``1.6.2-0720`` -> (1, 6, 2, 0, 720) (a release number counts like a DSM build).
    """
    m = re.search(r"(\d{1,12})\.(\d{1,12})(?:\.(\d{1,12}))?(?:-(\d{1,12}))?(?:(?:-|\s{1,9}Update\s{1,9})(\d{1,12}))?", text or "")
    if not m:
        return None
    major, minor, micro, build, upd = m.groups()
    return (int(major), int(minor), int(micro or 0), int(build or 0), int(upd or 0))


def ptuple(text: str) -> tuple[int, ...]:
    """Package version as all its numbers: 1.6.2-0720, 20230626-10322 and 1.43.5.11079-700011079 compare correctly."""
    return tuple(int(x) for x in re.findall(r"\d+", text or ""))


def vtext(t: tuple[int, ...]) -> str:
    base = f"{t[0]}.{t[1]}" + (f".{t[2]}" if t[2] else "") + (f"-{t[3]}" if t[3] else "")
    return base + (f"-{t[4]}" if len(t) > 4 and t[4] else "")


def os_facts(v: dict[str, str]) -> dict[str, str]:
    """os facts (like /etc/os-release) from the keys of /etc.defaults/VERSION."""
    pv = v.get("productversion") or ".".join(x for x in (v.get("majorversion") or v.get("major", ""),
                                                          v.get("minorversion") or v.get("minor", "")) if x)
    if not pv:
        return {}
    build = v.get("buildnumber", "")
    upd = v.get("smallfixnumber") or v.get("nano") or "0"
    upd = upd if upd.isdigit() else "0"
    pretty = f"Synology DSM {pv}" + (f"-{build}" if build else "") + (f" Update {upd}" if upd != "0" else "")
    return {"id": OS_ID, "id_like": "linux", "version_id": pv, "name": "Synology DSM", "pretty": pretty, "codename": "",
            "build": build, "update": upd, "full_version": f"{pv}-{build}" + (f"-{upd}" if upd != "0" else "") if build else ""}


def installed(os_: dict[str, Any]) -> tuple[int, ...] | None:
    """The installed DSM as a version tuple - None if the build is unknown (matching would be guesswork)."""
    if os_.get("id") != OS_ID or not os_.get("build"):
        return None
    return vtuple(os_.get("full_version") or "")


def clean_model(raw: str) -> str:
    """'DS920+' from synoinfo's upnpmodelname; syno_hw_version can carry suffixes (DS918+-j, DS218pv10-j)."""
    m = (raw or "").strip()
    m = re.sub(r"(pv\d+)?-j$", "", m)
    return m if MODEL_RE.match(m) else ""


def parse_section(lines: list[str]) -> dict[str, Any]:
    """The collector's `synology` section -> facts."""
    ver: dict[str, str] = {}
    info: dict[str, str] = {}
    conf: dict[str, str] = {}
    hw, update_conf = "", ""
    for line in lines:
        k, sep, v = line.partition("=")
        if not sep:
            continue
        v = v.strip().strip('"')
        if k.startswith("ver_"):
            ver[k[4:]] = v
        elif k.startswith("info_"):
            info[k[5:]] = v
        elif k.startswith("conf_"):
            conf[k[5:]] = v
        elif k == "hw_version":
            hw = v
        elif k == "update_conf":
            update_conf = line.partition("=")[2].strip()
    model = clean_model(info.get("upnpmodelname", "")) or clean_model(hw)
    return {"version": ver, "model": model, "hw_version": hw, "platform": ver.get("unique") or info.get("unique", ""),
            "autoupdate": autoupdate_setting(update_conf, conf), "conf": conf}


def autoupdate_setting(update_conf: str, conf: dict[str, str]) -> dict[str, str]:
    """DSM's own update setting (Control Panel -> Update & Restore).

    DSM 7 keeps it in /usr/syno/etc/update.conf (``"autoupdate_type": "hotfix-security"`` - install important
    and security updates automatically - or ``"notify"``); the key/value form is accepted as well.
    """
    typ = ""
    m = re.search(r'"?autoupdate_type"?\s*[:=]\s*"?([A-Za-z_-]+)', update_conf or "")
    if m:
        typ = m.group(1).lower()
    elif conf.get("autoupdate_type"):
        typ = conf["autoupdate_type"].lower()
    if not typ:
        return {"type": "", "state": "unknown"}
    if typ in ("notify", "none", "disable", "disabled", "off", "manual"):
        state = "off"
    elif re.search(r"security|hotfix|important|all|auto|nano|latest", typ):
        state = "on"
    else:
        state = "unknown"
    return {"type": typ, "state": state}


def parse_packages(lines: list[str]) -> tuple[dict[str, str], dict[str, str]]:
    """'id|version|display name' lines from /var/packages/*/INFO -> ({id: version}, {id: display name})."""
    vers: dict[str, str] = {}
    names: dict[str, str] = {}
    for line in lines:
        parts = line.split("|")
        if len(parts) >= 2 and parts[0] and re.match(r"^[A-Za-z0-9._+-]{1,80}$", parts[0]):
            vers[parts[0]] = parts[1].strip()
            names[parts[0]] = (parts[2] if len(parts) > 2 else "").strip() or parts[0]
    return vers, names


# --------------------------------------------------------------------------- advisories


def _text(fragment: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


def parse_rss(xml: str) -> list[dict[str, Any]]:
    """Advisory list from the RSS feed: id, product title, slug of the advisory page, publish date, CVEs."""
    out = []
    for item in re.findall(r"<item>(.*?)</item>", xml or "", re.S):
        title = _text((re.search(r"<title>(.*?)</title>", item, re.S) or [None, ""])[1])
        link = (re.search(r"<link>(.*?)</link>", item, re.S) or [None, ""])[1].strip()
        m = re.match(r"^(Synology-SA-\d{2}:\d{1,3})\s*(.*)$", title)
        slug = link.rstrip("/").rsplit("/", 1)[-1]
        if not m or not SLUG_RE.match(slug):
            continue
        pub = None
        pm = re.search(r"<pubDate>(.*?)</pubDate>", item, re.S)
        if pm:
            try:
                pub = datetime.strptime(" ".join(pm.group(1).split()[1:4]), "%d %b %Y").date().isoformat()
            except ValueError:
                pub = None
        desc = (re.search(r"<description>(.*?)</description>", item, re.S) or [None, ""])[1]
        out.append({"id": m.group(1), "title": m.group(2).strip(), "slug": slug, "published": pub,
                    "cves": sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", desc)))})
    return out


FIX_RE = re.compile(r"(?:Upgrade|Update)\b(?: ([A-Za-z]+)(?: \d+(?:\.\d+)*)?)? to (?:DSM |version )?(\d+(?:\.\d+)*(?:-\d+){0,2})"
                    r"(?: or above)?\.?\s*(?:\(([^)]*)\))?", re.I)


def _when(qualifier: str) -> str:
    """'DSM 7.2 or above' -> '7.2-', 'DSM 7.0 – 7.1' -> '7.0-7.1', 'DSM 6.2' -> '6.2-6.2'; other products -> 'never'."""
    q = (qualifier or "").strip()
    if not q:
        return ""
    if re.search(r"Enterprise|DSM ?UC|SRM|BeeStation", q, re.I) or "DSM" not in q:
        return "never"
    m = re.search(r"DSM (\d+\.\d+)(?:\.\d+)?\s*(?:or (?:above|later|newer)|and (?:above|later)|\+)", q)
    if m:
        return f"{m.group(1)}-"
    m = re.search(r"DSM (\d+\.\d+)(?:\.\d+)?\s*[–-]\s*(?:DSM )?(\d+\.\d+)", q)
    if m:
        return f"{m.group(1)}-{m.group(2)}"
    m = re.search(r"DSM (\d+\.\d+)", q)
    return f"{m.group(1)}-{m.group(1)}" if m else "never"


def _applies(when: str, dsm: tuple[int, ...] | None) -> bool:
    if not when:
        return True
    if when == "dsm":
        return True
    if when == "never" or not dsm:
        return False
    lo, _, hi = when.partition("-")
    key = dsm[:2]
    lo_t = tuple(int(x) for x in lo.split("."))
    return key >= lo_t and (not hi or key <= tuple(int(x) for x in hi.split(".")))


def _fixes(cell: str) -> tuple[list[str], list[str]]:
    """Fixed releases in a 'Fixed Release Availability' cell and the DSM versions each one is for."""
    text = re.sub(r"\([^)]*recommended[^)]*\)", " ", _text(cell), flags=re.I)  # "(Upgrading to ... is recommended)"
    fixed, when = [], []
    for m in FIX_RE.finditer(text):
        what = (m.group(1) or "").upper()
        if what and what not in ("DSM", "PACKAGE", "IT"):
            continue  # "Upgrade SRM to ..."
        fixed.append(m.group(2))
        # "Upgrade DSM 6.2 to 7.1-42661" in a package's row: the fix is a DSM release, not a package version
        when.append("dsm" if what == "DSM" else _when(m.group(3) or ""))
    return fixed, when


def parse_advisory(page: str) -> dict[str, Any] | None:
    """One advisory page -> severity, CVEs, max CVSS, abstract and the Affected Products rows (None: no table)."""
    m = re.search(r"<strong>\s*Affected Products\s*</strong>(.*?)</table>", page or "", re.S | re.I)
    if not m:
        return None
    rows = []
    for tr in re.findall(r"<tr>(.*?)</tr>", m.group(1), re.S):
        cells = re.findall(r"<td[^>]*>(.*?)</td>", tr, re.S)
        if len(cells) < 3:
            continue
        product, sev, fix = _text(cells[0]), _text(cells[1]).lower(), cells[2]
        if not product:
            continue
        fixed, when = _fixes(fix)
        fix_text = _text(fix).lower()
        if "not affected" in sev or "not affected" in fix_text:
            state = "not_affected"
        elif fixed:
            state = "fixed"
        elif re.search(r"will not fix|no fix will be|won't fix|not be fixed", fix_text):
            state = "wontfix"
        elif re.search(r"ongoing|pending", fix_text + " " + sev):
            state = "ongoing"
        else:
            state = "unknown"
        rows.append({"product": product, "severity": SEVERITY.get(sev.split()[0] if sev else "", "medium"),
                     "fixed": fixed, "when": when, "state": state})
    sev = re.search(r"<dt>\s*Severity\s*</dt>\s*<dd[^>]*>(.*?)</dd>", page, re.S)
    status = re.search(r"<dt>\s*Status\s*</dt>\s*<dd[^>]*>(.*?)</dd>", page, re.S)
    body = page[m.start():]
    abstract = re.search(r"<strong>\s*Abstract\s*</strong>(.*?)<strong>", page, re.S)
    scores = [float(x) for x in re.findall(r"CVSS3 Base Score:\s*([\d.]+)", _text(body))]
    return {"severity": SEVERITY.get(_text(sev.group(1)).lower() if sev else "", "medium"),
            "status": _text(status.group(1)) if status else "",
            "cves": sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", _text(page)))),
            "cvss": max(scores) if scores else None,
            "summary": _text(abstract.group(1))[:500] if abstract else "", "rows": rows}


def _norm(name: str) -> str:
    n = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    return n[8:] if n.startswith("synology") and len(n) > 8 else n


def _split_product(product: str) -> tuple[str, tuple[int, ...]]:
    """'DSM 7.2.1' -> ('DSM', (7, 2, 1)); 'Synology Photos 1.6' -> ('Synology Photos', (1, 6)); 'DS3622xs+' -> (.., ())."""
    m = re.match(r"^(.*?)\s+(\d+(?:\.\d+)*)\s*$", product.strip())
    if not m:
        return product.strip(), ()
    return m.group(1).strip(), tuple(int(x) for x in m.group(2).split("."))


def _verdict(inst: tuple[int, ...], fixes: list[tuple[int, ...]]) -> tuple[bool, tuple[int, ...] | None]:
    """(vulnerable, fixed version) for an installed version and the fixed releases of the matching row."""
    same = sorted(f for f in fixes if f[:3] == inst[:3])
    if same:
        return inst < same[0], same[0]
    higher = sorted(f for f in fixes if f > inst)
    if not higher:
        return False, None  # newer than every fixed release listed
    return True, higher[0]


def _prefix(series: tuple[int, ...], version: tuple[int, ...]) -> bool:
    return not series or tuple(version[: len(series)]) == series


def _dsm_rows(rows: list[dict[str, Any]], inst: tuple[int, ...], model: str) -> dict[str, Any] | None:
    """The row for the installed DSM: the longest matching series ('DSM 7.2.1' before 'DSM 7.2'), else the model."""
    cands = []
    for r in rows:
        name, series = _split_product(r["product"])
        if name.upper() == "DSM" and _prefix(series, inst):
            cands.append((len(series), r))
        elif model and r["product"].strip().lower() == model.lower():
            cands.append((-1, r))  # older advisories list models instead of DSM versions
    return max(cands, key=lambda c: c[0])[1] if cands else None


def _package_rows(rows: list[dict[str, Any]], inst: tuple[int, ...] | None, by_norm: dict[str, str],
                  packages: dict[str, str]) -> dict[str, dict[str, Any]]:
    """{package id: row} - rows name a package ('Audio Station'), a package series ('Synology Photos 1.6') or a package
    for a DSM version ('Synology Photos for DSM 7.2.2'; the longest DSM series that matches wins)."""
    best: dict[str, tuple[int, dict[str, Any]]] = {}
    for r in rows:
        product = r["product"].strip()
        m = re.match(r"^(.*?)\s+for\s+(DSM|SRM|BeeStation OS|DSM ?UC|DSM Enterprise)\b\s*([\d.]*)\s*$", product, re.I)
        dsm_series: tuple[int, ...] = ()
        pkg_series: tuple[int, ...] = ()
        if m:
            if m.group(2).upper() != "DSM":
                continue
            name = m.group(1)
            dsm_series = tuple(int(x) for x in m.group(3).split(".") if x)
            if dsm_series and (not inst or not _prefix(dsm_series, inst)):
                continue
        elif _norm(product) in by_norm:
            name = product  # 'PHP 7.4' is a package of its own
        else:
            name, pkg_series = _split_product(product)
            if name.upper().startswith(("DSM", "SRM")):
                continue
        pid = by_norm.get(_norm(name))
        if not pid or not ptuple(packages.get(pid, "")):
            continue
        if pkg_series and not _prefix(pkg_series, ptuple(packages[pid])):
            continue
        rank = len(dsm_series) + len(pkg_series)
        if pid not in best or rank > best[pid][0]:
            best[pid] = (rank, r)
    return {pid: r for pid, (_, r) in best.items()}


def match(os_: dict[str, Any], model: str, packages: dict[str, str], names: dict[str, str],
          advisories: list[dict[str, Any]]) -> dict[str, Any]:
    """Match parsed advisories against the installed DSM (and model) and DSM packages.

    Returns {"vulns": [...rows like vulns.lookup()...], "unknown": bool (DSM version unreadable)}.
    A DSM series or package the advisory does not list is not affected. "Ongoing"/"Pending" rows are reported
    without a fixed version; "Will not fix" rows with the first newer DSM release that has the fix, if any.
    """
    inst = installed(os_)
    out: list[dict[str, Any]] = []
    by_norm: dict[str, str] = {}
    for pid, disp in names.items():
        by_norm.setdefault(_norm(disp), pid)
        by_norm.setdefault(_norm(pid), pid)
    for adv in advisories:
        rows = adv.get("rows") or []
        hits: list[tuple[str, str, tuple[int, ...], dict[str, Any]]] = []  # (package, installed text, version, row)
        if inst:
            r = _dsm_rows(rows, inst, model)
            if r:
                hits.append(("DSM", vtext(inst), inst, r))
        for pid, r in _package_rows(rows, inst, by_norm, packages).items():
            hits.append((names.get(pid) or pid, packages[pid], ptuple(packages[pid]), r))
        for pkg, inst_text, cur, r in hits:
            if r["state"] in ("not_affected", "unknown"):
                continue
            fixed, note = "", ""
            if r["state"] == "fixed":
                when = r.get("when") or [""] * len(r["fixed"])
                cands = [(f, w) for f, w in zip(r["fixed"], when) if _applies(w, inst)]
                dsm_fix = [f for f, w in cands if w == "dsm"]
                if pkg != "DSM" and dsm_fix:  # only a DSM upgrade fixes the package
                    if inst and all(vtuple(f) and inst >= vtuple(f) for f in dsm_fix):
                        continue
                    fixed = f"DSM {dsm_fix[0]}"
                else:
                    conv = vtuple if pkg == "DSM" else ptuple
                    pool = [f for f, _ in cands]
                    vulnerable, fix = _verdict(cur, [t for t in (conv(f) for f in pool) if t])
                    if not vulnerable:
                        continue
                    fixed = next((f for f in pool if conv(f) == fix), "")
            elif r["state"] == "wontfix":
                note = f"Synology will not fix this in {r['product']}."
                if pkg == "DSM":  # the fix is in a newer DSM version
                    newer = sorted(t for x in rows if _split_product(x["product"])[0].upper() == "DSM"
                                   for t in (vtuple(f) for f in x.get("fixed", [])) if t and t > cur)
                    if newer:
                        fixed = vtext(newer[0])
                        note += f" Upgrade to DSM {fixed} or later."
            out.append({"package": pkg, "installed_version": inst_text[:128], "fixed_version": fixed[:128],
                        "vuln_id": adv["id"], "aliases": adv.get("cves", [])[:40], "severity": r["severity"],
                        "cvss": adv.get("cvss"),
                        "summary": (f"{note} " if note else "") + (adv.get("summary") or adv.get("title") or "")[:500 - len(note) - 1],
                        "source": "synology"})
    return {"vulns": out, "unknown": inst is None}


# --------------------------------------------------------------------------- releases and model support


def parse_changelog(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Release-notes API -> [{version, date, security}] (newest first as Synology lists them)."""
    versions = (((data or {}).get("info") or {}).get("versions") or {}).get("DSM") or {}
    seen, out = set(), []
    for e in versions.get("all_versions") or [v for k, vs in versions.items() for v in vs or []]:
        v = str(e.get("version", "")).strip()
        if not v or v in seen or e.get("is_rc") or not vtuple(v):
            continue
        seen.add(v)
        out.append({"version": v, "date": str(e.get("publish_date", ""))[:10], "security": bool(e.get("is_security_version"))})
    return out


def release_status(os_: dict[str, Any], releases: list[dict[str, Any]]) -> dict[str, Any]:
    """What Synology publishes for this model compared with what is installed.

    update: newer "Update N" of the installed DSM build (what DSM itself offers), newer: newest DSM for the model,
    series_last: date of the newest release of the installed minor version (still maintained?).
    """
    inst = installed(os_)
    if not inst or not releases:
        return {}
    parsed = [(vtuple(r["version"]), r) for r in releases]
    parsed = [(t, r) for t, r in parsed if t]
    same_build = sorted([(t, r) for t, r in parsed if t[:4] == inst[:4] and t > inst], key=lambda x: x[0])
    newest = max(parsed, key=lambda x: x[0])
    series = [r["date"] for t, r in parsed if t[:2] == inst[:2] and r["date"]]
    return {
        "update": same_build[-1][1]["version"] if same_build else "",
        "update_date": same_build[-1][1]["date"] if same_build else "",
        "update_security": any(r["security"] for _, r in same_build),
        "updates_behind": len(same_build),
        "newest": newest[1]["version"] if newest[0] > inst else "",
        "series_last": max(series) if series else "",
    }


def parse_status_page(page: str) -> dict[str, str]:
    """Product status page -> {model: firmware_support} (full | limited | suspended)."""
    out: dict[str, str] = {}
    for obj in re.findall(r"\{[^{}]*\"firmware_support\"[^{}]*\}", page or ""):
        try:
            rec = json.loads(obj)
        except ValueError:
            continue
        name = rec.get("name") or rec.get("model")
        fw = str(rec.get("firmware_support", "")).lower()
        if isinstance(name, str) and MODEL_RE.match(name) and fw in ("full", "limited", "suspended"):
            out[name] = fw
    return out


def lifecycle_end(version: str, model: str = "") -> tuple[date | None, str]:
    """End of security support of a DSM minor version per Synology's life-cycle policy, and which phase ends."""
    key = ".".join((version or "").split(".")[:2])
    entry = LIFECYCLE.get(key)
    if not entry:
        return None, ""
    maint, extended = entry
    if key == "7.1" and model not in EXTENDED_71:
        extended = None
    ym, phase = (extended, "extended life") if extended else (maint, "maintenance")
    y, m = (int(x) for x in ym.split("-"))
    return date(y, m, calendar.monthrange(y, m)[1]), phase


# --------------------------------------------------------------------------- fetching (cached)


def _cache_get(key: str, max_age: timedelta) -> tuple[Any, bool]:
    """(data, fresh) from VulnCache - stale data is still returned for use when a refresh fails."""
    from ..db import session_scope
    from ..models import VulnCache, utcnow

    with session_scope() as db:
        row = db.get(VulnCache, key)
        if not row:
            return None, False
        return row.data, row.fetched_at >= utcnow() - max_age


def _cache_put(key: str, data: Any) -> None:
    from ..db import session_scope
    from ..models import VulnCache, utcnow

    with session_scope() as db:
        db.merge(VulnCache(vuln_id=key, data=data, fetched_at=utcnow()))


async def _cached(client: httpx.AsyncClient, key: str, url: str, max_age: timedelta, parse, as_json: bool = False) -> Any:
    data, fresh = _cache_get(key, max_age)
    if fresh:
        return data
    try:
        r = await client.get(url)
        r.raise_for_status()
        parsed = parse(r.json() if as_json else r.text)
    except (httpx.HTTPError, ValueError) as exc:
        if data is not None:
            log.info("synology: %s refresh failed (%s), using the cached copy", key, exc)
            return data
        raise
    if parsed is not None:
        _cache_put(key, {"v": parsed})
        return {"v": parsed}
    return data


async def advisories(client: httpx.AsyncClient, today: date | None = None) -> tuple[list[dict[str, Any]], int]:
    """All advisories since SINCE_YEAR that may concern a DSM system, parsed. Returns (advisories, unreadable)."""
    today = today or date.today()
    feed = (await _cached(client, "synology:rss", RSS_URL, timedelta(hours=RSS_HOURS), parse_rss))["v"]
    wanted = [a for a in feed if (a.get("published") or "0000")[:4] >= str(SINCE_YEAR) and not NOT_DSM.match(a["title"])]
    sem = asyncio.Semaphore(4)
    out: list[dict[str, Any]] = []
    failed = 0

    async def one(a: dict[str, Any]) -> None:
        nonlocal failed
        recent = a.get("published") and (today - date.fromisoformat(a["published"])).days < RECENT_DAYS
        ttl = timedelta(days=RECENT_TTL_DAYS if recent else OLD_TTL_DAYS)
        async with sem:
            try:
                got = await _cached(client, f"synology:{PARSER}:{a['id']}", ADVISORY_URL.format(slug=a["slug"]), ttl, parse_advisory)
            except (httpx.HTTPError, ValueError) as exc:
                log.info("synology: advisory %s unavailable: %s", a["id"], exc)
                got = None
        if not got or not got.get("v"):
            failed += 1
            return
        out.append({**a, **got["v"], "cves": sorted(set(a.get("cves", [])) | set(got["v"].get("cves", [])))})

    await asyncio.gather(*(one(a) for a in wanted))
    out.sort(key=lambda a: a["id"])
    return out, failed


async def lookup(os_: dict[str, Any], model: str, packages: dict[str, str], names: dict[str, str],
                 client: httpx.AsyncClient | None = None, today: date | None = None) -> dict[str, Any]:
    """Advisory matches plus release and model-support information for one DSM system."""
    own = client is None
    client = client or Client(timeout=30, transport=TRANSPORT, follow_redirects=False,
                              headers={"User-Agent": "NovaShield", "Accept-Language": "en", "Accept-Encoding": "gzip"})
    try:
        advs, failed = await advisories(client, today)
        res = match(os_, model, packages, names, advs)
        online: dict[str, Any] = {"advisories": len(advs), "unreadable": failed, "version_unknown": res["unknown"]}
        if model:
            try:
                rel = await _cached(client, f"synology:releases:{model}", CHANGELOG_URL.format(model=quote(model)),
                                    timedelta(hours=RELEASES_HOURS), parse_changelog, as_json=True)
                online["releases"] = release_status(os_, rel["v"])
            except (httpx.HTTPError, ValueError) as exc:
                online["releases_error"] = f"{type(exc).__name__}"
            try:
                st = await _cached(client, "synology:status", STATUS_URL, timedelta(hours=24), parse_status_page)
                online["model_support"] = (st["v"] or {}).get(model, "")
            except (httpx.HTTPError, ValueError) as exc:
                online["model_support_error"] = f"{type(exc).__name__}"
        return {"vulns": res["vulns"], "online": online}
    finally:
        if own:
            await client.aclose()
