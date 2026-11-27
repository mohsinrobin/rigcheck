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
function Wait-Async($a) { try { @($a.P.EndInvoke($a.H)) } catch { @() } }
$hotfixJob = Start-Async { $ErrorActionPreference = 'Stop'; Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1 -ExpandProperty InstalledOn }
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
$av = @(Try-Get { Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { "$($_.displayName)" } })
$mp = Try-Get { Get-MpComputerStatus -ErrorAction Stop }

# BitLocker without admin: Explorer's shell property. 1 on, 2 off, 3/4 encrypting/decrypting, 5 suspended, 6 on (locked).
$cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$edition = "$(Reg $cv 'EditionID')"
$bl = Try-Get { (New-Object -ComObject Shell.Application).NameSpace(17).ParseName($env:SystemDrive).ExtendedProperty('System.Volume.BitLockerProtection') }
$bitlocker = switch ($bl) {
  { $_ -in 1, 6 } { 'on'; break }
  { $_ -in 2, 5 } { 'off'; break }
  { $_ -in 3, 4 } { 'encrypting'; break }
  default { if ($edition -like 'Core*') { 'unsupported' } else { '' } }
}

$build = Reg $cv 'CurrentBuild'

$deny = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$ra = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
$lua = Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
$uacLevel = Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin'

$smb = Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
if ($null -eq $smb) {
  $start = Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
  $smb1 = if ($null -ne $start) { $start -ne 4 } else { $null }
} else { $smb1 = [bool]($smb -ne 0) }

$hv = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled'
$ppl = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
$ps2 = Reg 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine' 'PowerShellVersion'
$ar = @((Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'), (Reg 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun')) -contains 255

# Local accounts; admins matched by SID so it works on any Windows language.
$admins = @(Try-Get { Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { "$($_.SID)" } })
$users = @(Try-Get {
  Get-LocalUser -ErrorAction Stop | ForEach-Object {
    $sid = "$($_.SID)"
    [ordered]@{
      name = "$($_.Name)"; enabled = [bool]$_.Enabled; admin = ($admins -contains $sid)
      password_required = AsBool $_.PasswordRequired
      builtin = ($sid -match '-(500|501|503|504)$')
    }
  }
})

$drivers = @(Wait-Async $driversJob)
$hotfix = Wait-Async $hotfixJob | Select-Object -First 1
$lastUpdate = if ($hotfix) { [int][math]::Floor(((Get-Date) - $hotfix).TotalDays) } else { $null }

$obj = [ordered]@{
  checked = $true
  listening = $listening
  firewall = $firewall
  av_products = $av
  defender_realtime = if ($mp) { AsBool $mp.RealTimeProtectionEnabled } else { $null }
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
  hvci = ($hv -eq 1)
  lsa_protection = ($ppl -in 1, 2)
  powershell_v2 = [bool]("$ps2" -like '2.0*')
  autorun_disabled = $ar
  users = $users
  drivers = $drivers
}
@{ security = $obj } | ConvertTo-Json -Depth 6
