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
$av = @(try { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct } catch { })
$r.av = @($av | ForEach-Object { $_.displayName })
# productState is not documented: in all known values 0x1000 means switched on. Anything else is a doubt, no proof. An upgrade may leave an
# old entry behind: a name is in doubt when none of its entries is on
$r.avNotOn = @($av | Group-Object displayName | Where-Object {
  -not ($_.Group | Where-Object { $null -eq $_.productState -or (($_.productState -shr 12) -band 15) -eq 1 }) } | ForEach-Object { $_.Name })
$r.firewallService = [string](Get-Service -Name mpssvc).Status
$r.firewall = @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ name = [string]$_.Name; enabled = [bool]$_.Enabled; inbound = [string]$_.DefaultInboundAction } })

$ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
$rdp = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$r.rdp = [ordered]@{ enabled = $(if ($ts) { $ts.fDenyTSConnections -eq 0 }); nla = ($rdp.UserAuthentication -eq 1); port = $rdp.PortNumber }
try { $smb = Get-SmbServerConfiguration; $r.smb = [ordered]@{ v1 = [bool]$smb.EnableSMB1Protocol; signing = [bool]$smb.RequireSecuritySignature } } catch { $r.smb = $null }
$pol = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$r.uac = [ordered]@{ enabled = $(if ($pol) { $pol.EnableLUA -ne 0 }); consentAdmin = $pol.ConsentPromptBehaviorAdmin }
try { $r.bitlocker = @(Get-BitLockerVolume | ForEach-Object { [ordered]@{ mount = $_.MountPoint; status = [string]$_.ProtectionStatus; pct = $_.EncryptionPercentage } }) } catch { $r.bitlocker = @() }
$r.systemDrive = $env:SystemDrive

try { $r.admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { [string]$_.Name }) } catch { $r.admins = @() }
$users = @(Get-LocalUser)
$r.users = $users.Count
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
      security = [bool](@($_.Categories) | Where-Object { $_.CategoryID -eq '0fa1201d-4330-4fa8-8ae9-b877473b6441' }) } })  # Security Updates: its name is translated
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

# The next scan reads on from here. What is written while the logs are read is left to it: nothing is lost, nothing is told twice
$r.now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$until = [DateTimeOffset]::FromUnixTimeSeconds($r.now).LocalDateTime
$since = (Get-Date).AddHours(-24)
if ([int64]$env:NS_SINCE -gt 0) { try { $since = [DateTimeOffset]::FromUnixTimeSeconds([int64]$env:NS_SINCE).LocalDateTime } catch {} }
$from = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since; EndTime = $until } -MaxEvents 5000 | ForEach-Object { [string]$_.Properties[19].Value })
$r.failedLogons = @($from | Where-Object { $_ -and $_ -ne '-' } | Group-Object |
  Sort-Object Count -Descending | Select-Object -First 50 | ForEach-Object { [ordered]@{ ip = $_.Name; count = $_.Count } })
$r.failedNoAddress = @($from | Where-Object { -not $_ -or $_ -eq '-' }).Count
# The security log has no address for logons over SSH, sshd's own log has. Every account may write to that one: only what the system account
# (sshd) wrote counts. The logins come first: many failures must not push them out
$all = @(Get-WinEvent -FilterHashtable @{ LogName = 'OpenSSH/Operational'; StartTime = $since; EndTime = $until } -MaxEvents 20000 |
  Where-Object { $_.Properties[0].Value -like 'sshd*' -and $_.Properties[1].Value -match '^(Accepted|Failed password) ' })
$ssh = @($all | Where-Object { [string]$_.UserId -eq 'S-1-5-18' })
$r.sshOther = $all.Count - $ssh.Count
$failed = @($ssh | Where-Object { $_.Properties[1].Value -like 'Failed *' })
$r.sshFailures = $failed.Count
$r.ssh = @(@($ssh | Where-Object { $_.Properties[1].Value -like 'Accepted *' } | Select-Object -First 200) + @($failed | Select-Object -First 2000) | ForEach-Object { "$(Iso $_.TimeCreated) sshd: $($_.Properties[1].Value)" })
# Pure ASCII, everything else as \u00e4: the output does not depend on the code page of the console. Half of a surrogate pair is not a
# character (file names may contain one): U+FFFD takes its place
$json = ($r | ConvertTo-Json -Depth 6 -Compress) -replace '[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]', [string][char]0xFFFD
[regex]::Replace($json, '[^\x00-\x7F]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
