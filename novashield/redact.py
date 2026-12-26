# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Takes passwords, tokens and keys out of a text before it goes to an AI provider.

Recognised by the name in front of them (DB_PASSWORD=, "client_secret": "...", --token ..., Authorization:), by their place
(scheme://user:password@host, mysql -p...) or by their form (the key formats the providers document). Rather one value too many than
one too few - but a sentence about passwords stays a sentence. It cannot recognise a secret that looks like any other word.

Attackers write part of these texts: every pattern has a bounded length, so the time grows with the text and not faster.
"""
from __future__ import annotations

import re
from typing import Any

GONE = "[redacted]"


class Sealed(str):
    """A text that was redacted before it was quoted as JSON: values() leaves it as it is (it would take the quoting apart)."""


KEY = (r"(?:(?<!by)(?<!com)(?<!sur)(?<!tres)(?<!no)(?<!/etc/)pass(?:word|wd|phrase|wort)?|pwd|secret|token|credentials?|psk|sess(?:ion)?[_-]?id"
       r"|(?:password|_)salt|(?:api|access|secret|private|pre[_-]?shared|encryption|signing|master|account|auth|app|license|session|storage|webhook|service|nonce|logged_in)[_-]?key)")
# DB_PASSWORD_PROD, password2, passwordHash - but not PASS_MAX_DAYS, password_file or token_type
AFTER = (r"(?:[_-]?hash|\d{1,3}|(?:[_.-](?!(?:max|min|warn|days?|len|length|polic|auth|age|type|count|expir|set|required|enabled|algo|chang|limit|status|"
         r"valid|url|uri|endpoint|file|path|dir|name|user|attempts|quality|last|created|updated)(?![a-z]*[0-9]))[A-Za-z0-9]{1,30}){1,3})?")
NAME = KEY + AFTER
QUOTED = r'"(?:[^"\\\r\n]|\\.){1,1000}"?|' + r"'(?:[^'\\\r\n]|\\.){1,1000}'?"
IS = r"[ \t]{0,20}(?:=>|:=|==?|:)[ \t]{0,20}"

# values that tell something and give nothing away
PLAIN = set("no yes true false none null nil on off required optional disabled enabled empty set unset missing present absent n/a * x ! !! - -- | |- |+ > >- >+ prohibit-password "
            "without-password all".split())
# what follows the word in a sentence: "password authentication", "Failed password for root"
WORDS = set("a an the and or after before while since during also be been being would could might for from in is was were are has have had on off with without not of to by at as that this if when than but via only never no yes may can "
            "must will should here there again until into it its you your they authentication authentications auth login logins sign-in sign-ins signin policy policies hash "
            "hashes hashing based change changes changed changing expired expires expiry expiration required requirement requirements manager managers file files accepted failed "
            "failure failures incorrect invalid mismatch attempt attempts guess guesses guessing guessed spraying brute brute-force cracking protected protection prompt reset "
            "rotation strength length quality field fields entry entries access set used unused disabled enabled allowed sent stored works stays confirmation database store "
            "scanning values value name names expression received missing found leaked locked unlocked variable variables contains".split())

FORMS = [(re.compile(rx, flags), repl) for rx, flags, repl in (
    (r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|\Z)", re.S, "[private key redacted]"),
    (r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b", 0, "[aws key redacted]"),
    # Anthropic, OpenAI, OpenRouter, DeepSeek (sk-...), Stripe, GitHub, GitLab, Slack, Google, Hugging Face, npm, PyPI, Docker, DigitalOcean, SendGrid,
    # Grafana, Vault, Tailscale, Linear, Notion, Groq, xAI, Perplexity, Replicate, Shopify, Atlassian, Databricks, age, NovaShield
    (r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{16,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9+/=]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}"
     r"|gl(?:pat|oas|dt|rt|rtr|jsrt|cbt|ptt|ft|imt|agent|wt|soat|ffct|hcat)-[A-Za-z0-9_.-]{16,}|xox[a-z][.-][A-Za-z0-9.-]{10,}|xapp-\d-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,}|ya29\.[A-Za-z0-9_-]{16,}|GOCSPX-[A-Za-z0-9_-]{16,}"
     r"|hf_[A-Za-z0-9]{16,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{30,}|dckr_[a-z]{3}_[A-Za-z0-9_-]{16,}|do[opr]_v1_[a-f0-9]{30,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
     r"|gl(?:sa|c)_[A-Za-z0-9+/=_]{16,}|hv[sbr]\.[A-Za-z0-9_-]{16,}|tskey-[A-Za-z0-9-]{16,}|lin_api_[A-Za-z0-9]{16,}|(?:ntn|secret)_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{16,}"
     r"|xai-[A-Za-z0-9]{16,}|pplx-[A-Za-z0-9]{16,}|r8_[A-Za-z0-9]{16,}|shp(?:at|ss|ca|pa)_[a-f0-9]{16,}|ATATT3[A-Za-z0-9_=-]{16,}|dapi[a-f0-9]{30,}"
     r"|AGE-SECRET-KEY-1[A-Z0-9]{16,}|ns_[A-Za-z0-9_-]{16,})", 0, "[token redacted]"),
    (r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,4000}\.eyJ[A-Za-z0-9_-]{8,4000}(?:\.[A-Za-z0-9_-]{0,4000})?", 0, "[token redacted]"),  # JSON Web Token
    (r"(?<![A-Za-z0-9])(bot)?\d{6,12}:[A-Za-z0-9_-]{34,36}(?![A-Za-z0-9_-])", 0, r"\1[token redacted]"),  # Telegram, also as in https://api.telegram.org/bot<token>/getMe
    (r"(?i)(hooks\.slack\.com/(?:services|workflows)/|discord(?:app)?\.com/api/(?:v\d{1,2}/)?webhooks/)[^\s\"'<>]{8,300}", 0, r"\1" + GONE),
    (r"\$(?:1|2[abxy]?|5|6|7|y|gy|argon2[a-z]{0,2}|scrypt|apr1)\$[^\s:\"',]{8,300}", 0, "[password hash redacted]"),
    (r"(?i)(\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@\"'<>]{0,200}:)[^\s/\"'<>]{1,300}@", 0, r"\1" + GONE + "@"),
    (r"(?i)(\b[a-z][a-z0-9+.-]{1,20}://)[^\s:/@\"'<>]{20,300}@", 0, r"\1" + GONE + "@"),
    (r"(?i)([?&](?:x-amz-signature|signature|sig)=)[^\s&\"'<>]{8,2000}", 0, r"\1" + GONE),
    (r"(?i)\b(authorization[\"']?[ \t]{0,5}[:=][ \t]{0,5}[\"']?(?![a-z]{0,20}[ \t]{0,5}\[redacted)(?:(?:basic|bearer|digest|token|negotiate|apikey|key)[ \t]{1,5})?)[^\s\"'][^\"'\r\n]{0,2000}", 0, r"\1" + GONE),
    (r"(?i)\b(bearer[ \t]{1,5})(?=[a-z._~+/=-]{0,60}\d)[A-Za-z0-9._~+/=-]{8,4000}", 0, r"\1" + GONE),
    # programs that take the password as an argument (-P is the port)
    (r"(?i)(\b(?:(?:mysql|mariadb)[a-z_-]{0,15}|sshpass|(?:docker|podman)[ \t]{1,5}login)\b[^\r\n|]{0,400}?[ \t](?-i:-p)[ \t]?)(?:" + QUOTED + r"|[^\s\"'-][^\s\"']{0,200})", 0, r"\1" + GONE),
    (r"(?i)(\bredis-cli\b[^\r\n|]{0,200}?[ \t]-a[ \t]{1,5})[^\s]{1,200}", 0, r"\1" + GONE),
    (r"(?i)(\b(?:curl|wget)\b[^\r\n|]{0,300}?[ \t](?:-u|--user|--proxy-user)[ \t=]{0,3}[\"']?[^\s:\"']{1,100}:)[^\s\"']{1,200}", 0, r"\1" + GONE),
    (r"(?i)(\b[\"']?_?auth[\"']?[ \t]{0,3}[:=][ \t]{0,3}[\"']?)(?=[A-Za-z0-9+/]{0,60}[A-Z0-9+/=])[A-Za-z0-9+/]{12,2000}={0,2}(?![A-Za-z0-9+/ ])", 0, r"\1" + GONE),  # .npmrc, Docker's config.json
    (r"(?i)(\bidentified[ \t]{1,5}(?:with[ \t]{1,5}\S{1,60}[ \t]{1,5})?(?:by|as)[ \t]{1,5}(?:password[ \t]{1,5})?|\bpassword[ \t]{0,3}\([ \t]{0,3})(?:" + QUOTED + r")", 0, r"\1" + GONE),  # SQL
    (r"(?i)(<[\w.-]{0,40}?" + KEY + r"[\w.-]{0,40}>)[^<\r\n]{1,1000}(?=<)", 0, r"\1" + GONE),
)]
COOKIE = re.compile(r"(?i)\b((?:set-)?cookie[\"']?[ \t]{0,5}:[ \t]{0,5}[\"']?)([^\s=;\"']{1,100}=[^\r\n\"']{1,4000})")
COOKIE_PAIR = re.compile(r"(?i)(?<![^;\s])(?!(?:path|domain|expires|max-age|samesite|version)=)([^\s=;]{1,100}=)[^;]{1,4000}")
NAMED = [re.compile(rx) for rx in (
    # NAME=value as a line of its own (.env, export, a list in a compose file): the value ends with the line, whatever is in it
    r"(?im)^([ \t]{0,40}(?:export[ \t]{1,5}|set[ \t]{1,5}|-[ \t]{1,5})?[A-Za-z0-9_.-]{0,80}?" + NAME + r"[ \t]{0,20}=[ \t]{0,20})([^\s=].{0,2000})$",
    r"(?i)((?P<q>[\"'])[A-Za-z0-9_.-]{0,80}?" + NAME + r"=)((?:(?!(?P=q))[^\\\r\n]|\\.){1,1000})",  # "NAME=value" as docker inspect shows it
    # Kubernetes, <add key="..." value="..."/>
    r"(?i)(\b(?:name|key)[\"']?[ \t]{0,3}[:=][ \t]{0,3}[\"']?[\w.-]{0,80}?" + NAME + r"[\"']?,?\s{0,60}[\"']?value[\"']?[ \t]{0,3}[:=][ \t]{0,3})(" + QUOTED + r"|[^\s\"',}]{1,1000})",
    r"(?i)(\([ \t]{0,5}[\"'][\w.-]{0,80}?" + NAME + r"[\"'][ \t]{0,20},[ \t]{0,20})(" + QUOTED + r")",  # define('DB_PASSWORD', '...'), env('DB_PASSWORD', '...')
    r"(?i)(" + NAME + r"\\\"(?:,[ ]?\\\"value\\\")?:[ ]?\\\")((?:(?!\\\")[^\r\n]){1,1000})",  # JSON as a text in JSON: {\"password\":\"...\"}
    # the value alone on the next line - but not the next name
    r"(?im)(" + NAME + r"[\"']?:[ \t]{0,5}(?:[|>][+-]?)?[ \t]{0,5}\r?\n[ \t]{0,40})(?![\w.\"'/-]{1,80}:(?:\s|$))(\S{4,1000})(?=[ \t]{0,40}\r?$)",
    r"(?i)(" + NAME + r"[\"'\]]{0,2}" + IS + r")(" + QUOTED + r"|(?<==)[^\s\"'<>,;&]{1,1000}|(?<==[ \t])[^\s\"'<>,;&]{1,1000}|(?<![=])[^\s\"'<>]{1,1000})",
)]
# --db-pass value, SetEnv DB_PASSWORD value, but not proxy_pass http://...
SPACED = re.compile(r"(?i)((?<![\w-])--?[a-z0-9-]{0,40}?pass|(?:--[a-z0-9-]{0,40})?(?:_|(?<![A-Za-z0-9]))(?:(?<!/etc/)pass(?:word|wd|phrase)|(?-i:(?<=_)PASS)|requirepass|masterauth|r[ow]community"
                    r"|secret|token|(?:api|access)[_-]?key))([\"']?[ \t]{1,20})(?!value=)(" + QUOTED + r"|[^\s\"'<>]{4,1000})")
SECRET_NAME = re.compile(r"(?i)" + NAME + r"$")


def _keeps(name: str, value: str) -> bool:
    """Is this value none that has to be hidden?"""
    bare = value.strip("\"' \t").rstrip(".,;:)}]").lower()
    return (not bare or bare in PLAIN or "redacted]" in value[:40]
            or re.search(r"(?i)(?:^|[^a-z0-9_])(?:old)?pwd\W*$", name) is not None and bare.startswith("/")  # the working directory
            or re.search(r"(?i)(?:^|[^a-z0-9_-])pass\W*$", name) is not None and re.match(r"\d{1,4}(?!\S)", bare) is not None)  # pass: 40, fail: 3


def _named(m: re.Match) -> str:
    value = m.group(m.lastindex)
    if _keeps(m.group(1), value):
        return m.group(0)
    quote = value[0] if value[0] in "\"'" else ""
    return m.group(1) + quote + GONE + (quote if quote and value.endswith(quote) and len(value) > 1 else "")


def _spaced(m: re.Match) -> str:
    name, gap, value = m.groups()
    bare = value.strip("\"'").rstrip(".,;:)!?").lower()
    sentence = bare in WORDS or bare in PLAIN or not bare or "redacted]" in value or bare[0] in "=:([{-"
    sure = (re.search(r"(?i)^--|pass|auth$|community", name) or value[0] in "\"'" or re.search(r"\d", value)
            or name[0] == "_" and name.isupper() and value[0] not in "/$")  # APP_SECRET value
    if sentence or not sure:
        return m.group(0)
    return name + gap + GONE


def text(s: str) -> str:
    """The text without what looks like a password, token or key."""
    for rx, repl in FORMS:
        s = rx.sub(repl, s)
    s = COOKIE.sub(lambda m: m.group(1) + COOKIE_PAIR.sub(r"\1" + GONE, m.group(2)), s)
    for rx in NAMED:
        s = rx.sub(_named, s)
    return SPACED.sub(_spaced, s)


def values(obj: Any) -> Any:
    """The same for every text in a structure, before it is written as JSON - and for what stands under the name of a secret."""
    if isinstance(obj, Sealed):
        return obj
    if isinstance(obj, str):
        return text(obj)
    if isinstance(obj, dict):
        named = {str(k).lower(): v for k, v in obj.items() if isinstance(v, str)}  # {"name": "DB_PASSWORD", "value": "..."}
        if "value" in named and SECRET_NAME.search(named.get("name") or named.get("key") or ""):
            obj = {k: GONE if str(k).lower() == "value" and not _keeps("", str(v)) else v for k, v in obj.items()}
        return {k: GONE if isinstance(v, str) and not isinstance(v, Sealed) and SECRET_NAME.search(str(k)) and not _keeps(str(k), v) else values(v)
                for k, v in obj.items()}
    return [values(v) for v in obj] if isinstance(obj, (list, tuple, set)) else obj
