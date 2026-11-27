# RigCheck security scan: prints one JSON object. Read-only, no admin needed.
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$inv = [Globalization.CultureInfo]::InvariantCulture
# A failed probe yields nothing, so @(Try-Get {...}) is an empty list and a scalar probe is $null.
function Try-Get($block) { try { & $block } catch { } }
function Reg($path, $name) { Try-Get { (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } }
function AsBool($v) { if ($null -ne $v) { [bool]$v } else { $null } }

# The two slowest probes (hotfix list, driver list) run on their own threads while the rest runs here.
function Start-Async($script) { $p = [powershell]::Create().AddScript($script); [pscustomobject]@{ P = $p; H = $p.BeginInvoke() } }
# 15 s at most; $null on timeout or error (a stuck probe must not hang the whole scan).
function Wait-Async($a) { try { if ($a.H.AsyncWaitHandle.WaitOne(15000)) { @($a.P.EndInvoke($a.H)) } else { $null } } catch { $null } }
# Newest valid hotfix date that is not in the future (garbled or future InstalledOn values are ignored).
$hotfixJob = Start-Async { $ErrorActionPreference = 'Stop'; $now = Get-Date; Get-HotFix | Where-Object { $_.InstalledOn -and $_.InstalledOn -le $now } | Sort-Object InstalledOn -Descending | Select-Object -First 1 -ExpandProperty InstalledOn }
$driversJob = Start-Async {
  $ErrorActionPreference = 'Stop'
  Get-CimInstance Win32_PnPSignedDriver |
    Where-Object { $_.DriverProviderName -and $_.DriverProviderName -notmatch '^Microsoft' -and $_.DeviceClass -in 'DISPLAY','NET','BLUETOOTH','MEDIA','HDC','SCSIADAPTER','USB','SYSTEM' } |
    ForEach-Object {
      [ordered]@{
        device = "$($_.DeviceName)"; class = "$($_.DeviceClass)"; provider = "$($_.DriverProviderName)"; version = "$($_.DriverVersion)"
        date = if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { '' }
      }
    }
}

# Listening TCP ports (unique port+address) with owning process name.
$names = @{}
$listening = @(Try-Get {
  Get-NetTCPConnection -State Listen -ErrorAction Stop | Sort-Object LocalPort, LocalAddress -Unique | ForEach-Object {
    $p = $_.OwningProcess
    if (-not $names.ContainsKey($p)) { $names[$p] = "$((Get-Process -Id $p -ErrorAction SilentlyContinue).ProcessName)" }
    [ordered]@{ port = [int]$_.LocalPort; address = "$($_.LocalAddress)"; process = $names[$p]; protocol = 'TCP' }
  }
})

$firewall = @(Try-Get { Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { [ordered]@{ name = "$($_.Name)"; enabled = ("$($_.Enabled)" -eq 'True') } } })
# Security Center productState: (state >> 12) & 0xF == 1 means switched on; (state >> 4) & 0xF != 0 means definitions out of date.
$avRaw = @(Try-Get { Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ n = "$($_.displayName)"; s = [int64]$_.productState } } } | Where-Object { $_.n })
$av = @($avRaw | ForEach-Object { $_.n } | Select-Object -Unique)
$avOn = @($avRaw | Where-Object { (($_.s -shr 12) -band 0xF) -eq 1 } | ForEach-Object { $_.n } | Select-Object -Unique)
$avOld = @($avRaw | Where-Object { (($_.s -shr 4) -band 0xF) -ne 0 } | ForEach-Object { $_.n } | Select-Object -Unique)
# Firewalls of security suites (Norton, Bitdefender, ESET...) that are switched on: they turn the Windows firewall off on purpose.
$fwProducts = @(Try-Get { Get-CimInstance -Namespace root\SecurityCenter2 -ClassName FirewallProduct -ErrorAction Stop | Where-Object { (([int64]$_.productState -shr 12) -band 0xF) -eq 1 } | ForEach-Object { "$($_.displayName)" } } | Where-Object { $_ } | Select-Object -Unique)
$mp = Try-Get { Get-MpComputerStatus -ErrorAction Stop }
# Get-MpComputerStatus can throw while Defender is off: then the service decides, unless another antivirus is on.
$wd = Try-Get { (Get-Service -Name WinDefend -ErrorAction Stop).Status -eq 'Running' }
$otherAv = @($avOn | Where-Object { $_ -notmatch 'defender|microsoft|^windows' }).Count -gt 0
$realtime = if ($mp) { AsBool $mp.RealTimeProtectionEnabled } elseif (-not $wd -and -not $otherAv) { $false } else { $null }

# BitLocker without admin: Explorer's shell property. 1 on, 2 off, 3/4 encrypting/decrypting, 5 suspended, 6 on (locked).
$cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$edition = "$(Reg $cv 'EditionID')"
$bl = Try-Get { (New-Object -ComObject Shell.Application).NameSpace(17).ParseName($env:SystemDrive).ExtendedProperty('System.Volume.BitLockerProtection') }
$bitlocker = switch ($bl) {
  { $_ -in 1, 6 } { 'on'; break }
  { $_ -eq 2 } { 'off'; break }
  { $_ -eq 3 } { 'encrypting'; break }
  { $_ -eq 4 } { 'decrypting'; break }
  { $_ -eq 5 } { 'suspended'; break }
  default { if ($edition -like 'Core*') { 'unsupported' } else { '' } }
}

$build = Reg $cv 'CurrentBuild'

$deny = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$ra = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
$lua = Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
$uacLevel = Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin'

# SMBv1 server (what attackers connect to) and client driver (only lets this PC talk to old servers) are separate.
$smb = Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
if ($null -eq $smb) {
  $srv = Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\srv' 'Start'   # the server driver exists only when the feature is installed
  $smb1 = if ($null -ne $srv) { $srv -ne 4 } else { $false }
} else { $smb1 = [bool]($smb -ne 0) }
$cli = Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
$smb1Client = if ($null -ne $cli) { $cli -ne 4 } else { $false }

$hv = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled'
$ppl = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
$ps2 = Reg 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine' 'PowerShellVersion'

# Local accounts; admins matched by SID so it works on any Windows language.
# Get-LocalGroupMember throws when a member is an orphaned domain/AzureAD account: then ask ADSI (group name resolved from the SID).
$admins = $null
try { $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { "$($_.SID)" }) } catch { }
if ($null -eq $admins) {
  try {
    $gname = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $admins = @(([ADSI]"WinNT://./$gname,group").Invoke('Members') | ForEach-Object {
      try { $b = $_.GetType().InvokeMember('ObjectSid', 'GetProperty', $null, $_, $null); "$(New-Object Security.Principal.SecurityIdentifier($b, 0))" } catch { }
    })
  } catch { $admins = $null }
}
$adminsKnown = ($null -ne $admins)
$users = @(Try-Get {
  Get-LocalUser -ErrorAction Stop | ForEach-Object {
    $sid = "$($_.SID)"
    $rid = [uint32]($sid.Split('-')[-1])   # 500 = built-in Administrator, 501 = Guest, on any Windows language
    [ordered]@{
      name = "$($_.Name)"; enabled = [bool]$_.Enabled; admin = ($admins -contains $sid)
      password_required = AsBool $_.PasswordRequired
      builtin = ($rid -in 500, 501, 503, 504); rid = $rid
    }
  }
})

$drivers = @(Wait-Async $driversJob | Where-Object { $_ })
$hotfix = Wait-Async $hotfixJob | Select-Object -First 1
$lastUpdate = if ($hotfix) { [int][math]::Max(0, [math]::Floor(((Get-Date) - $hotfix).TotalDays)) } else { $null }

$obj = [ordered]@{
  checked = $true
  listening = $listening
  firewall = $firewall
  av_products = $av
  av_enabled = $avOn
  av_outdated = $avOld
  firewall_products = $fwProducts
  defender_realtime = $realtime
  defender_signature_age_days = if ($mp -and $null -ne $mp.AntivirusSignatureAge) { [int]$mp.AntivirusSignatureAge } else { $null }
  defender_tamper = if ($mp) { AsBool $mp.IsTamperProtected } else { $null }
  bitlocker_system = $bitlocker
  os_edition = $edition
  os_display_version = "$(Reg $cv 'DisplayVersion')"
  os_build = if ($build) { [int]$build } else { $null }
  last_update_days = $lastUpdate
  rdp_enabled = if ($null -ne $deny) { $deny -eq 0 } else { $null }
  remote_assistance = if ($null -ne $ra) { $ra -eq 1 } else { $null }
  uac_enabled = if ($null -ne $lua) { $lua -eq 1 } else { $null }
  uac_level = if ($null -ne $uacLevel) { [int]$uacLevel } else { $null }
  smb1_enabled = $smb1
  smb1_client = $smb1Client
  hvci = ($hv -eq 1)
  lsa_protection = ($ppl -in 1, 2)
  powershell_v2 = [bool]("$ps2" -like '2.0*')
  admins_known = $adminsKnown
  users = $users
  drivers = $drivers
}
@{ security = $obj } | ConvertTo-Json -Depth 6
