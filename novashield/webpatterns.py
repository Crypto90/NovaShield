# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Patterns for web requests that the log detection (shield.py) and the rules for nginx and Apache (remediation/playbooks.py) share.

They are about words that also stand in searches, page titles and file names: "union select committee", "JavaScript: The Good Parts",
"sleep (8) hours", a repository with a file .env. These count only together with what makes them code, or outside a user's folder.
"""
from __future__ import annotations

import re

# Folders in which people keep files with any name: WebDAV shares, repositories in the web view and API of Git servers, Matrix media.
# A name alone says nothing there. For a path as the web server looks it up: decoded, without ".." and double slashes. They are the whole
# addresses of these programs: "/shop/src/main/" or "/uploads/media/2024/" are folders of any website, and secrets in them stay closed.
UPLOADS = (  # what is sent there is a file, whatever its type (the last one: with POST, too)
    r"^(/[^/?]+)*/(remote|public)\.php/(web)?dav/",
    r"^(/[^/?]+)?/(web|cal|card)?dav/",
    r"^/_matrix/(client/v[0-9]+/)?media/",
)
USER_FILES = (
    *UPLOADS,
    r"^/[^?]+/-/",  # GitLab
    r"^(/[^/?]+)?/api/v[0-9]/(repos|projects)/",
    r"^(?![^?]*/(vendor/|phpunit/src/Util/))(/[^/?]+){2,}/((src|raw|media|blame|commits)/(branch|tag|commit)|_edit|_new|_delete|_upload)/[^/?]+/",  # Gitea
    r"^(?![^?]*/(vendor/|phpunit/src/Util/))(/[^/?]+){2,}/(src|raw|blob|tree|blame)/(master|[0-9a-f]{40})/",  # Gogs, GitBucket
    r"^(?![^?]*/(vendor/|phpunit/src/Util/))(/cgit(/[^/?]+)+|(/[^/?]+)*/[^/?]+[.]git)/(tree|plain|blame)/",  # cgit: the file follows directly
    r"^(/[^/?]+)*/s/[A-Za-z0-9-]{8,}/download/",  # a file somebody shares in Nextcloud
)

# In the patterns below <x> stands for the character x, which a URL can also carry in its %xx form, and
#   <_> a space   <S> what separates words in SQL   <C> a comment there   <'> any quote   <E> the end of the value, or of the path
#   <B> no letter, digit or dot in front   <1> a digit that is no part of %xx   <0> the character 0   <O> an arithmetic operator
_DECODED = {"<_>": r"(?:[\s+]|%20)", "<S>": r"(?:[\s+]|/\*[^*]{0,80}\*/)", "<'>": "[\"'`]", "<E>": "(?:$|[&?])", "<B>": r"(?<![.\w])",
            "<1>": r"\d", "<0>": r"\x00", "<#>": "#", "<&>": "&", "<O>": r"(?:[*/+]|%(?:2b|(?![0-9a-f]{2})))",
            "<C>": r"/\*(?:(?!union[\s+]*/\*[^/])[^*]|\*(?!/))*\*/"}  # linear: of any length, but it ends where the same pattern could start again
_SENT = {"<_>": r"(?:\s|\+|%20|%0[9a-d])", "<S>": r"(?:\s|\+|%20|%0[9a-d]|/\*[^*]{0,80}\*/)", "<'>": r"(?:['\x22`]|%2[27]|%60)", "<E>": "(?:$|[&?])",
         "<B>": r"(?:[^.\w%]|%[0-9a-f]{2})", "<1>": r"(?<!%)(?<!%[0-9a-f])\d", "<0>": "%00", "<#>": "%23", "<&>": "%26",
         "<O>": r"(?:[*/]|%2[abf5])",  # (a "+" as it is stands for a space)
         "<C>": r"/\*(?:[^*]|\*(?!/)){0,200}\*/"}


def _write(rx: str, tokens: dict[str, str], char: str) -> str:
    rx = re.sub("<[_SCEB01O'#&]>", lambda m: tokens[m[0]], rx)
    return re.sub(r"<([^\w])>", lambda m: char.format(re.escape(m[1]), ord(m[1])), rx)


def decoded(rx: str) -> str:
    """The pattern for text without %xx."""
    return _write(rx, _DECODED, "{0}")


def as_sent(rx: str) -> str:
    """The pattern for a URL as it was sent: the web servers see it that way."""
    return _write(rx, _SENT, "(?:{0}|%{1:02x})")


_WORD = r"[\w.$]{1,64}"
_ITEM = rf"{_WORD}(?:<S>+as<S>+{_WORD})?"
_CALL = rf"(?!\w+<(>s<)>){_WORD}<(>"  # version(, not "committee(s)"
_SELECT = r"union(?:<_>|<C>|<(>)+(?:(?:all|distinct)<S>+)?select(?:<S>|<(>)"
_UNION = rf"{_SELECT}(?:<S>|<(>)*(?:(?:all|distinct|top<S>*\d+)<S>+)?"
_IP = r"(?:\d{1,3}(?:\.\d{1,3}){3}|<[>[\da-f]{0,4}<:>)"  # 192.0.2.1, [2001:
_NAME = r"[\w-]{1,63}(?:\.[\w-]{1,63}){0,5}\.[a-z]{2,24}\b"
_NEXT = "(?:<;>|<`>|<&><&>|<|><|>)<_>*"  # another command follows
_SCRIPT = r"(?:java|vb)script<:>"
# sleep(5) and sleep(5*1) have the same end. (Decoded, a "+" is a space as well as an operator: counted spaces keep it fast)
_SUM = r"<_>{0,8}<O><_>{0,8}(?:\d|<(>)"
# sleep( that code calls: on its own, of a database or of an object. "time.sleep(5)" and "Thread.sleep(5)" are what people search for
_SLEEP = r"(?:<B>|(?:<)>|<]>|<'>)\.|(?:dbms|user)_\w{1,30}\.|<{><{>[^&]{0,80}?\.|pg_)sleep"

UNION_SELECT = (
    # a value, a function or a keyword directly behind it
    rf"{_UNION}(?:[xnb]?<'>|<@>|<*>|<~>|<!>|0x|null\b|select<S>|case<S>+when\b|{_CALL}|"
    r"(?:-|<+>)?\d[\w.]*(?:(?:-|<+>|<*>|</>|<_>)\d+){1,5}<S>*<,>|(?:-|<+>)?\d[\w.]*<S>*(?:<E>|<,>|<)>|<;>|<#>|<|>|<=>|--|</><*>|(?:from|where|as|and|or|order|group|limit|into|union)\b)|"
    r"(?:true|false|default|(?:current|session|system)_user)<S>*(?:<E>|<,>|<)>|<;>|<#>|--|from\b))",
    # further on: joined columns, a value or a function in the list, a comment that cuts off the rest
    rf"{_SELECT}(?:(?!union)[^&]){{0,200}}?(?:<|><|>|<:><:>\w|<,><S>*(?:null\b|0x|<'>|<@>|<*>|{_CALL})|<'>(?:\W|%[0-9a-f]{{2}}){{0,8}}<'>|0x[0-9a-f]{{2}}|(?:--|<#>|<;>)(?:<S>|-|<0>)*<E>)",
    # a list of columns, or one with another name
    rf"{_UNION}{_WORD}(?:<S>+as<S>+{_WORD}|<S>?<,><S>*{_ITEM})(?:<S>*<,><S>*{_ITEM}){{0,40}}<S>+from<S>",
    # a single column: of a table that only programs know, or behind the end of another value (1 union ..., x' union ...)
    rf"{_UNION}{_WORD}<S>+from(?:<S>*<(>|<S>+(?:\w*users?|\w*admins?|accounts?|members?|customers?|logins?|passwd|dual|\w+_\w+|(?:mysql|sys|dbo|master|public)\.\w+)\b)",
    rf"(?:<1>|<'>|<)>)(?:<S>|<(>|<)>){{0,10}}{_UNION}{_WORD}(?:<S>+{_WORD})?<S>+from<S>",
)
SPOKEN = (
    *UNION_SELECT,
    r"from(?:<S>|<(>|<'>)+information_schema(?:<S>|<'>)*\.",
    rf"{_SLEEP}<(><_>*(?:0x[0-9a-f]{{1,8}}|\d{{1,9}}(?:\.\d+)?)(?:<_>*(?:<)>|-)|{_SUM})|benchmark<(><_>*\d\w{{0,20}}(?:<_>*<,>|{_SUM})",
    r"<=>-?\d{1,9}<'>?<)>{0,3}<S>+(?:and|or)<S>+(?:pg_)?sleep<S>+<(><S>*\d",  # behind a number, not "food and sleep (8)"
    r"<<><_>{0,3}script(?!<>>?<_>+[\w.,?!-]{1,64}(?:<_>|<E>))|<<><_>{0,3}script[^&]{0,200}?(?:<=>|\w<(>(?!<)>)|<<></>script)",
    # a page title goes on with a space (in a wiki "_") and has no call or assignment
    rf"{_SCRIPT}(?!<_>|_|<;>|<E>|void<(>0?<)>)|{_SCRIPT}[^&]{{0,80}}?(?:(?:alert|confirm|prompt|eval|fetch|import|atob|msgbox)(?:<(>|<`>)(?!<)>)|\w<_>{{0,2}}<=>(?!<=>))",
    rf"{_NEXT}(?:wget|curl|nc)<_>+(?:--?[a-z]|<'>?(?:https?<:>|ftp<:>|<$>(?:<{{>|<(>|[a-z])|[\w.:-]{{1,80}}</>|{_IP}|{_NAME}))",
    rf"(?:{_NEXT}|<|><_>*)(?:ba)?sh<_>+(?:-\w|</>|[\w-]+\.sh\b)",
    # one "|" or "&" also stands in page titles ("Linux | curl - manual", "Wash & Curl set"): there only with an address to fetch from
    rf"(?:<|>|<&>)<_>*(?:wget|curl|nc)<_>+(?:--?[a-z][^&]{{0,80}}?<_>)?<'>?(?:(?:https?|ftp)<:></></>|<`>|<$>(?:<{{>|<(>)|{_IP}|{_NAME}(?:</>|<:>\d|<_>\d{{2,5}}\b))",
)
