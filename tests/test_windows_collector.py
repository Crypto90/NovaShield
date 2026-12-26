# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The whole Windows collector in a real PowerShell; the cmdlets of Windows are functions here that answer in their documented form."""
import json
import shutil
import subprocess
import time
from datetime import date

import pytest

from novashield.scanner import checks, windows

PWSH = shutil.which("pwsh") or shutil.which("powershell")
WINDOWS = r"""
$env:COMPUTERNAME = 'WINSRV1'; $env:SystemDrive = 'C:'
function Get-CimInstance { param($ClassName, $Namespace, $Filter)
  switch ($ClassName) {
    'Win32_OperatingSystem' { [pscustomobject]@{ Caption = 'Microsoft Windows 10 Enterprise LTSC'; Version = '10.0.17763'; BuildNumber = '17763'; OSArchitecture = '64-bit'
        LastBootUpTime = (Get-Date).AddDays(-3); TotalVisibleMemorySize = [uint64]16776704; FreePhysicalMemory = [uint64]8388608 } }
    'Win32_Processor' { [pscustomobject]@{ LoadPercentage = [uint16]7 } }
    'Win32_ComputerSystem' { [pscustomobject]@{ NumberOfLogicalProcessors = [uint32]4 } }
    'Win32_LogicalDisk' { [pscustomobject]@{ DeviceID = 'C:'; Size = [uint64]100000000000; FreeSpace = [uint64]50000000000 } }
    'AntivirusProduct' { $script:Av }
  } }
$Av = @([pscustomobject]@{ displayName = 'Windows Defender'; productState = [uint32]397568 })
function Get-ItemProperty { param($Path) $script:Registry.GetEnumerator() | Where-Object { $Path.EndsWith($_.Key) } | ForEach-Object { [pscustomobject]$_.Value } }
$Registry = @{ 'Windows NT\CurrentVersion' = @{ UBR = 2849; EditionID = 'EnterpriseS'; InstallationType = 'Client' }; 'RDP-Tcp' = @{ UserAuthentication = 1; PortNumber = 3389 }
  'Terminal Server' = @{ fDenyTSConnections = 0 }; 'Policies\System' = @{ EnableLUA = 1; ConsentPromptBehaviorAdmin = 5 } }
function Get-MpComputerStatus { [pscustomobject]@{ AntivirusEnabled = $true; RealTimeProtectionEnabled = $true; AntivirusSignatureAge = [uint32]0; IsTamperProtected = $true } }
enum GpoBoolean { False = 0; True = 1; NotConfigured = 2 }
function Get-NetFirewallProfile { foreach ($n in 'Domain', 'Private', 'Public') { [pscustomobject]@{ Name = $n; Enabled = [GpoBoolean]::True; DefaultInboundAction = 'NotConfigured' } } }
enum ServiceState { Stopped = 1; Running = 4 }
function Get-Service { param($Name) [pscustomobject]@{ Name = $Name; Status = [ServiceState]$script:Firewall } }
$Firewall = 'Running'
function Get-SmbServerConfiguration { [pscustomobject]@{ EnableSMB1Protocol = $false; RequireSecuritySignature = $true } }
function Get-LocalGroupMember { param($SID) [pscustomobject]@{ Name = 'WINSRV1\Administrator' } }
function Get-LocalUser { foreach ($u in @('Administrator', 500, $true), @('Gast', 501, $false)) {
  [pscustomobject]@{ Name = $u[0]; Enabled = $u[2]; PasswordNeverExpires = $false; SID = [pscustomobject]@{ Value = "S-1-5-21-1-2-3-$($u[1])" } } } }
function Get-HotFix { [pscustomobject]@{ HotFixID = 'KB5050000'; InstalledOn = (Get-Date).AddDays(-9) } }
function New-Object { param($ComObject)
  $q = [pscustomobject]@{}; $q | Add-Member ScriptMethod Search { param($x) [pscustomobject]@{ Updates = $script:Updates } }
  $s = [pscustomobject]@{}; $s | Add-Member NoteProperty Q $q; $s | Add-Member ScriptMethod CreateUpdateSearcher { $this.Q }; $s }
function Update($title, $id, $name, $severity) { [pscustomobject]@{ Title = $title; MsrcSeverity = $severity; KBArticleIDs = @('5050000')
  Categories = @([pscustomobject]@{ CategoryID = $id; Name = $name }) } }
$Updates = @()
function Get-NetTCPConnection { param($State) }
# the order of the fields of event 4625: 19 is the address
function Logon($ip, $minutes = 5) { [pscustomobject]@{ LogName = 'Security'; TimeCreated = (Get-Date).AddMinutes(-$minutes); Properties = @(0..20 | ForEach-Object { [pscustomobject]@{ Value = $(if ($_ -eq 19) { $ip } else { '-' }) } }) } }
function Sshd($text, $minutes = 5, $by = 'S-1-5-18', $process = 'sshd') { [pscustomobject]@{ LogName = 'OpenSSH/Operational'; TimeCreated = (Get-Date).AddMinutes(-$minutes); UserId = $by
  Properties = @([pscustomobject]@{ Value = $process }, [pscustomobject]@{ Value = $text }) } }
$Events = @()
function Get-WinEvent { param($FilterHashtable, $MaxEvents) $found = @($script:Events | Where-Object { $_.LogName -eq $FilterHashtable.LogName -and $_.TimeCreated -ge $FilterHashtable.StartTime -and
    (-not $FilterHashtable.EndTime -or $_.TimeCreated -le $FilterHashtable.EndTime) })
  if (-not $found) { Write-Error 'No events were found that match the specified selection criteria.' }; $found | Sort-Object TimeCreated -Descending | Select-Object -First $MaxEvents }
"""


def test_the_collector_asks_for_ids_and_reads_the_log_of_openssh():
    """The part that needs no PowerShell: names of categories are translated, IDs are not."""
    assert "0fa1201d-4330-4fa8-8ae9-b877473b6441" in windows.SCRIPT and "'Security'" not in windows.SCRIPT.split("CreateUpdateSearcher")[1].split("rebootPending")[0]
    assert "OpenSSH/Operational" in windows.SCRIPT and "S-1-5-18" in windows.SCRIPT and "mpssvc" in windows.SCRIPT
    assert windows.SCRIPT.index("$r.now =") < windows.SCRIPT.index("Get-WinEvent")


def run(script, since=0):
    if not PWSH:
        pytest.skip("needs PowerShell")
    return subprocess.run([PWSH, *windows.command(since).split()[1:]], input=f"{WINDOWS}\n{script}", capture_output=True, text=True, timeout=120).stdout


def collect(change="", since=0):
    """The report of a machine that differs from the one above by `change`, and the checks of it."""
    report = json.loads(run(f"{change}\n{windows.SCRIPT}", since))
    raw = windows.logons(report)
    facts = windows.to_facts(report)
    return report, raw, {r.check_id: r for r in checks.run_checks(checks.Context(kind="windows", facts=facts, today=date(2026, 12, 22)))}


def test_a_machine_where_all_is_well():
    w, raw, res = collect()
    assert w["firewallService"] == "Running" and w["users"] == 2 and w["avNotOn"] == [] and raw["win_ssh"] == []
    assert {i: res[i].status for i in ("WIN-001", "WIN-003", "WIN-004", "WIN-006", "WIN-008", "WIN-010", "WIN-011", "WIN-013")} == dict.fromkeys(
        ("WIN-001", "WIN-003", "WIN-004", "WIN-006", "WIN-008", "WIN-010", "WIN-011", "WIN-013"), "pass")
    assert "2029-01-09" in res["WIN-013"].detail  # LTSC 2019 has no DisplayVersion: known by its build
    assert "WIN-015" not in res


def test_security_updates_under_a_translated_name():
    security = "Update '2026-12 Kumulatives Update' '0fa1201d-4330-4fa8-8ae9-b877473b6441' 'Sicherheitsupdates' $null"
    other = "Update 'Treiber' 'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0' 'Driver Security Tools' $null"
    w, _, res = collect(f"$Updates = @(({security}), ({other}))")
    assert [u["security"] for u in w["pending"]] == [True, False]
    assert res["WIN-010"].status == "fail" and "1 security updates" in res["WIN-010"].detail and "Kumulatives" in res["WIN-010"].evidence


def test_a_firewall_that_does_not_run():
    broken = "function Get-NetFirewallProfile { Write-Error 'There are no more endpoints available from the endpoint mapper.' }\n"
    _, _, res = collect(broken + "$Firewall = 'Stopped'")
    assert res["WIN-003"].status == "fail" and "not running" in res["WIN-003"].detail and "Start-Service mpssvc" in res["WIN-003"].remediation
    _, _, res = collect(broken)
    assert res["WIN-003"].status == "na" and "0 of 3" in res["WIN-003"].detail


def test_what_windows_does_not_answer_is_not_fine():
    w, _, res = collect("function Get-LocalUser { Write-Error 'not found' }\n$Registry = @{}")
    assert w["users"] == 0 and w["rdp"]["enabled"] is None and w["uac"]["enabled"] is None
    assert [res[i].status for i in ("WIN-004", "WIN-006", "WIN-008", "WIN-009")] == ["na"] * 4


def test_antivirus_that_is_not_switched_on():
    off = "function Get-MpComputerStatus { Write-Error 'not found' }\n"
    product = "$Av = @([pscustomobject]@{{ displayName = 'Example AV'; productState = {} }})"
    for state, status in (("[uint32]266240", "pass"), ("[uint32]262144", "warn"), ("$null", "pass")):
        _, _, res = collect(off + product.format(state))
        assert res["WIN-001"].status == status, state
    assert collect(off + "$Av = @()")[2]["WIN-001"].status == "fail"
    two = "$Av = @(262144, {} | ForEach-Object {{ [pscustomobject]@{{ displayName = 'Example AV'; productState = [uint32]$_ }} }})"
    assert collect(off + two.format(266240))[2]["WIN-001"].status == "pass"  # an old entry that stayed behind
    assert collect(off + two.format(262144))[2]["WIN-001"].status == "warn"


def test_logons_over_ssh():
    lines = """$Events = @(
      (Logon '203.0.113.9'), (Logon '-'), (Logon '-'), (Logon '-'), (Logon '-'),
      (Sshd 'Failed password for administrator from 198.51.100.7 port 50001 ssh2'), (Sshd 'Failed password for invalid user x from 192.0.2.1 port 1 ssh2 from 198.51.100.7 port 50002 ssh2'),
      (Sshd 'Failed password for administrator from 198.51.100.7 port 50003 ssh2' 5 'S-1-5-18' 'sshd-session'),
      (Sshd 'Failed password for root from 192.0.2.2 port 4 ssh2' 5 'S-1-5-21-1-2-3-1001'),
      (Sshd 'Accepted password for administrator from 198.51.100.7 port 50004 ssh2' 4), (Sshd 'Connection closed by 198.51.100.7 port 50005 [preauth]'),
      (Sshd 'Failed password for administrator from 198.51.100.8 port 50006 ssh2' 2000))"""
    w, raw, res = collect(lines)
    assert [(e.kind, e.ip) for e in raw["win_ssh"]] == [("ssh_login", "198.51.100.7"), ("ssh_failed", "198.51.100.7"), ("ssh_invalid_user", "198.51.100.7"), ("ssh_failed", "198.51.100.7")]
    assert all(e.dated for e in raw["win_ssh"]) and "ssh" not in w and w["sshFailures"] == 3 and w["sshOther"] == 1
    r = res["WIN-015"]
    assert r.detail.startswith("5 failed logons since the last scan, 3 of them over SSH, 1 without an address") and "1 entries in OpenSSH's log do not count" in r.detail
    assert r.evidence == "203.0.113.9 (1), 198.51.100.7 (SSH, 3)"
    w, raw, _ = collect(lines, since=int(time.time()) - 3 * 86400)  # since the last scan, however long ago
    assert w["sshFailures"] == 4


def test_logons_written_while_the_logs_are_read_are_in_the_next_report():
    """Two scans, one after the other. During the first one somebody logs in while each of the two logs is read."""
    busy = """$Answer = ${function:Get-WinEvent}; $Reads = 0
      function Get-WinEvent { param($FilterHashtable, $MaxEvents) & $script:Answer $FilterHashtable $MaxEvents
        if (++$script:Reads -le 2) { $script:Events += Sshd "Accepted password for administrator from 198.51.100.$($script:Reads) port 50001 ssh2" 0; Start-Sleep -Milliseconds 1100 } }
      $Events = @(Sshd 'Accepted password for administrator from 198.51.100.9 port 50001 ssh2')"""
    out = run(f"{busy}\n{windows.SCRIPT}\n$env:NS_SINCE = $r.now\n{windows.SCRIPT}")
    first, second = ([e.ip for e in windows.logons(json.loads(line))["win_ssh"]] for line in out.splitlines())
    assert first == ["198.51.100.9"] and sorted(second) == ["198.51.100.1", "198.51.100.2"]
