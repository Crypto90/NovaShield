# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
# NovaShield Windows collector (read-only). Runs via OpenSSH as an administrator; prints one JSON object.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
function Iso($d) { if ($d) { try { return ([datetime]$d).ToUniversalTime().ToString('o') } catch { return $null } } return $null }
$r = [ordered]@{}
$os = Get-CimInstance Win32_OperatingSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$r.os = [ordered]@{ caption = $os.Caption; version = $os.Version; build = $os.BuildNumber; ubr = $cv.UBR; displayVersion = $cv.DisplayVersion
  edition = $cv.EditionID; arch = $os.OSArchitecture; lastBoot = (Iso $os.LastBootUpTime); installType = $cv.InstallationType }
$r.hostname = $env:COMPUTERNAME
$r.ssh_client = $env:SSH_CLIENT
$r.isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

try { $mp = Get-MpComputerStatus; $r.defender = [ordered]@{ enabled = [bool]$mp.AntivirusEnabled; realtime = [bool]$mp.RealTimeProtectionEnabled
  sigAgeDays = $mp.AntivirusSignatureAge; tamper = [bool]$mp.IsTamperProtected; lastQuickScan = (Iso $mp.QuickScanEndTime) } } catch { $r.defender = $null }
try { $r.av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct | ForEach-Object { $_.displayName }) } catch { $r.av = @() }
$r.firewall = @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ name = [string]$_.Name; enabled = [bool]$_.Enabled; inbound = [string]$_.DefaultInboundAction } })

$ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
$rdp = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$r.rdp = [ordered]@{ enabled = ($ts.fDenyTSConnections -eq 0); nla = ($rdp.UserAuthentication -eq 1); port = $rdp.PortNumber }
try { $smb = Get-SmbServerConfiguration; $r.smb = [ordered]@{ v1 = [bool]$smb.EnableSMB1Protocol; signing = [bool]$smb.RequireSecuritySignature } } catch { $r.smb = $null }
$pol = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$r.uac = [ordered]@{ enabled = ($pol.EnableLUA -ne 0); consentAdmin = $pol.ConsentPromptBehaviorAdmin }
try { $r.bitlocker = @(Get-BitLockerVolume | ForEach-Object { [ordered]@{ mount = $_.MountPoint; status = [string]$_.ProtectionStatus; pct = $_.EncryptionPercentage } }) } catch { $r.bitlocker = @() }
$r.systemDrive = $env:SystemDrive

try { $r.admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { [string]$_.Name }) } catch { $r.admins = @() }
$users = @(Get-LocalUser)
$g = $users | Where-Object { $_.SID.Value -like '*-501' }
$a = $users | Where-Object { $_.SID.Value -like '*-500' }
$r.guestEnabled = [bool]($g -and $g.Enabled)
$r.builtinAdmin = [ordered]@{ enabled = [bool]($a -and $a.Enabled); name = [string]$a.Name }
$r.pwNeverExpires = @($users | Where-Object { $_.Enabled -and $_.PasswordNeverExpires } | ForEach-Object { [string]$_.Name })

$hf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
$r.lastHotfix = [ordered]@{ id = $hf.HotFixID; installed = (Iso $hf.InstalledOn) }
try {
  $sess = New-Object -ComObject Microsoft.Update.Session
  $res = $sess.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $r.pending = @($res.Updates | ForEach-Object { [ordered]@{ title = $_.Title; severity = $_.MsrcSeverity; kb = (@($_.KBArticleIDs) -join ',')
      security = [bool](@($_.Categories) | Where-Object { $_.Name -match 'Security' }) } })
} catch { $r.pendingError = $_.Exception.Message; $r.pending = @() }
$r.rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
$au = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$r.autoUpdate = [ordered]@{ noAutoUpdate = $au.NoAutoUpdate; option = $au.AUOptions }

$r.listening = @(Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique | ForEach-Object {
  [ordered]@{ proto = 'tcp'; addr = [string]$_.LocalAddress; port = [int]$_.LocalPort; process = [string](Get-Process -Id $_.OwningProcess).ProcessName } })

$cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
$r.health = [ordered]@{ cpu = $cpu; memTotalMB = [math]::Round($os.TotalVisibleMemorySize / 1024); memFreeMB = [math]::Round($os.FreePhysicalMemory / 1024)
  nproc = (Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors
  disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { [ordered]@{ name = $_.DeviceID; size = [int64]$_.Size; free = [int64]$_.FreeSpace } }) }
$r.stoppedAuto = @(Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" |
  Where-Object { $_.Name -notmatch '^(sppsvc|RemoteRegistry|gupdate|gupdatem|edgeupdate|edgeupdatem|MapsBroker|tiledatamodelsvc|WbioSrvc|CDPSvc|BITS|wuauserv|TrustedInstaller|GoogleUpdater.*|MicrosoftEdgeElevationService|Intel.*|SysMain|DoSvc|UsoSvc|WaaSMedicSvc|ShellHWDetection|sedsvc|clr_optimization.*)$' } |
  ForEach-Object { [string]$_.Name })

$since = (Get-Date).AddHours(-24)
if ($env:NS_SINCE) { try { $since = [DateTimeOffset]::FromUnixTimeSeconds([int64]$env:NS_SINCE).LocalDateTime } catch {} }
$r.failedLogons = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -MaxEvents 5000 |
  ForEach-Object { [string]$_.Properties[19].Value } | Where-Object { $_ -and $_ -ne '-' } | Group-Object |
  Sort-Object Count -Descending | Select-Object -First 50 | ForEach-Object { [ordered]@{ ip = $_.Name; count = $_.Count } })
$r.now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
# Pure ASCII, everything else as \u00e4: the output does not depend on the code page of the console. Half of a surrogate pair is not a
# character (file names may contain one): U+FFFD takes its place
$json = ($r | ConvertTo-Json -Depth 6 -Compress) -replace '[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]', [string][char]0xFFFD
[regex]::Replace($json, '[^\x00-\x7F]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
