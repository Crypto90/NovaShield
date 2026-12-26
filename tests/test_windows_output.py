# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Windows collector prints plain ASCII JSON, whatever code page the console uses."""
import base64
import json
import shutil
import subprocess

import pytest

from novashield.scanner import windows

NAMES = ["Büro \u201cPlan\u201d \uff02a\uff02\uff1a b", "naïve \U0001f600", "plain \"quoted\" \\ name", "日本語", "ソフト 功能更新", "half \ud83d pair \udc4d", "\ude00\U0001f600\ud83d"]
LAST = windows.SCRIPT[windows.SCRIPT.index("$json ="):]


def test_the_script_is_ascii_and_escapes_the_rest():
    assert windows.SCRIPT.isascii()  # it travels through the console's code page as well
    assert "ConvertTo-Json" in LAST and "[^\\x00-\\x7F]" in LAST and "\\u{0:x4}" in LAST and windows.SCRIPT.count("ConvertTo-Json") == 1


@pytest.mark.skipif(not (shutil.which("pwsh") or shutil.which("powershell")), reason="needs PowerShell")
@pytest.mark.parametrize("page", [437, 850, 932, 950, 1252, 65001])
def test_names_survive_every_code_page(page):
    data = base64.b64encode(json.dumps(NAMES).encode()).decode()
    script = (f"[Console]::OutputEncoding = [Text.Encoding]::GetEncoding({page})\n"
              f"$n = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{data}')) | ConvertFrom-Json\n"
              "$r = [ordered]@{ firewall = @([ordered]@{ name = 'Public'; enabled = $false }); listening = @($n | ForEach-Object { [ordered]@{ process = [string]$_ } }) }\n"
              + LAST + "\n")
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    out = subprocess.run([shutil.which("pwsh") or shutil.which("powershell"), "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                         capture_output=True, timeout=120).stdout
    assert out.isascii()
    d = json.loads(out)
    # half of a surrogate pair is no character
    names = [n.encode("utf-16", "surrogatepass").decode("utf-16", "replace") for n in NAMES]
    assert [l["process"] for l in d["listening"]] == names and d["firewall"] == [{"name": "Public", "enabled": False}] and list(d) == ["firewall", "listening"]
