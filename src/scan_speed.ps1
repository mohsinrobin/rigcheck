# RigCheck speed scan: prints {"speed": {...}, "software": {...}}. Read-only, no admin needed.
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
# A failed probe yields nothing: a scalar probe is $null and @(Try-Get {...}) is an empty list.
function Try-Get($block) { try { & $block } catch { } }
function R1($x) { if ($null -eq $x) { $null } else { [math]::Round([double]$x, 1) } }
$winDir = "$env:SystemRoot"

# ---- programs: Uninstall keys (machine 64/32-bit + user), de-duplicated by name+version ----
$programs = @(Try-Get {
  $seen = @{}; $out = @()
  foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*') {
    foreach ($p in @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue)) {
      $n = "$($p.DisplayName)".Trim()
      if (-not $n -or $p.SystemComponent -eq 1) { continue }
      $id = "$n|$($p.DisplayVersion)"
      if ($seen[$id]) { continue }; $seen[$id] = 1
      $out += [ordered]@{ name = $n; publisher = "$($p.Publisher)".Trim(); version = "$($p.DisplayVersion)".Trim() }
    }
  }
  $out
})

# ---- services. microsoft = binary under %SystemRoot% (svchost etc.) or Microsoft named in path/display ----
$services = @(Try-Get {
  Get-CimInstance Win32_Service | ForEach-Object {
    $path = "$($_.PathName)"
    $ms = $path.TrimStart('"').StartsWith($winDir, [StringComparison]::OrdinalIgnoreCase) -or $path -match 'Microsoft' -or "$($_.DisplayName)" -match '^Microsoft '
    [ordered]@{ name = $_.Name; display = "$($_.DisplayName)"; start_mode = "$($_.StartMode)"; state = "$($_.State)"; microsoft = [bool]$ms; path = $path }
  }
})

# ---- startup: Run keys + Startup folders; enabled from StartupApproved (first byte 2 = on, 3 = off, missing = on) ----
function Approved($hive, $sub, $name) {
  $b = Try-Get { (Get-ItemProperty -Path "${hive}:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$sub" -Name $name -ErrorAction Stop).$name }
  if ($b -and $b.Length -gt 0) { return (($b[0] -band 1) -eq 0) }   # 2/6 enabled, 3/7 disabled
  $true
}
$startup = @(Try-Get {
  $out = @()
  $runs = @(
    @{ h = 'HKCU'; k = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; a = 'Run'; loc = 'HKCU Run' },
    @{ h = 'HKLM'; k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; a = 'Run'; loc = 'HKLM Run' },
    @{ h = 'HKLM'; k = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; a = 'Run32'; loc = 'HKLM Run (32-bit)' })
  foreach ($r in $runs) {
    $p = Get-ItemProperty -Path $r.k -ErrorAction SilentlyContinue
    if (-not $p) { continue }
    foreach ($e in $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
      $out += [ordered]@{ name = $e.Name; command = "$($e.Value)"; location = $r.loc; enabled = (Approved $r.h $r.a $e.Name) }
    }
  }
  foreach ($f in @(@{ h = 'HKCU'; d = [Environment]::GetFolderPath('Startup') }, @{ h = 'HKLM'; d = [Environment]::GetFolderPath('CommonStartup') })) {
    if (-not $f.d) { continue }
    foreach ($i in @(Get-ChildItem -LiteralPath $f.d -File -Force -ErrorAction SilentlyContinue | Where-Object Name -ne 'desktop.ini')) {
      $out += [ordered]@{ name = $i.BaseName; command = $i.FullName; location = 'Startup folder'; enabled = (Approved $f.h 'StartupFolder' $i.Name) }
    }
  }
  $out
})

# ---- speed ----
$plan = Try-Get {
  $o = (powercfg /getactivescheme | Out-String)
  $g = [regex]::Match($o, '[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}').Value.ToLower()
  $names = @{ '381b4222' = 'Balanced'; '8c5e7fda' = 'High performance'; 'a1841308' = 'Power saver'; 'e9a42b02' = 'Ultimate Performance' }
  $n = $names[$g.Substring(0, 8)]
  if ($n) { $n } else { ([regex]::Match($o, '\((.+)\)')).Groups[1].Value }
}
$bat = Try-Get { Get-CimInstance Win32_Battery | Select-Object -First 1 }
$onBattery = if ($bat) { [bool]($bat.BatteryStatus -eq 1) } else { $null }

$sysDrive = "$env:SystemDrive"
$volumes = @(Try-Get {
  Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object Size | ForEach-Object {
    [ordered]@{ letter = $_.DeviceID; label = "$($_.VolumeName)"; size_gb = (R1 ($_.Size / 1GB)); free_gb = (R1 ($_.FreeSpace / 1GB)); system = [bool]($_.DeviceID -eq $sysDrive) }
  }
})

# Folder size in MB; stops after $capSec seconds (checked per file) and returns what it counted so far (a lower bound).
# Skips junctions/symlinks (no following) and OneDrive placeholders: ReparsePoint 0x400, Offline 0x1000, RecallOnOpen 0x40000, RecallOnDataAccess 0x400000.
function Dir-Mb($paths, $capSec) {
  $sw = [Diagnostics.Stopwatch]::StartNew(); $total = [long]0; $any = $false; $skip = 0x441400
  $stack = New-Object Collections.Generic.Stack[string]
  foreach ($p in $paths) { if ($p -and (Test-Path -LiteralPath $p)) { $stack.Push($p); $any = $true } }
  if (-not $any) { return $null }
  :walk while ($stack.Count -gt 0) {
    $d = $stack.Pop()
    try {
      foreach ($e in ([IO.DirectoryInfo]$d).EnumerateFileSystemInfos()) {
        if ($sw.Elapsed.TotalSeconds -ge $capSec) { break walk }
        $a = [int]$e.Attributes
        if ($a -band $skip) { continue }
        if ($a -band 0x10) { $stack.Push($e.FullName) } else { $total += $e.Length }
      }
    } catch {}
  }
  R1 ($total / 1MB)
}
$tempMb = Try-Get { Dir-Mb @($env:TEMP, "$winDir\Temp") 3 }
$dlPath = Try-Get { [Environment]::ExpandEnvironmentVariables((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name '{374DE290-123F-4565-9164-39C4925E467B}' -ErrorAction Stop).'{374DE290-123F-4565-9164-39C4925E467B}') }
if (-not $dlPath) { $dlPath = Join-Path $env:USERPROFILE 'Downloads' }
$dlMb = Try-Get { Dir-Mb @($dlPath) 3 }

$os = Try-Get { Get-CimInstance Win32_OperatingSystem }
$ramPct = $null; $cu = $null; $cl = $null; $up = $null
if ($os) {
  if ($os.TotalVisibleMemorySize) { $ramPct = R1 (100 * ($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) }
  $cl = R1 ($os.TotalVirtualMemorySize / 1MB)
  $cu = R1 (($os.TotalVirtualMemorySize - $os.FreeVirtualMemory) / 1MB)
  if ($os.LastBootUpTime) { $up = R1 (((Get-Date) - $os.LastBootUpTime).TotalDays) }
}

$topMem = @(Try-Get {
  Get-Process | Group-Object Name | ForEach-Object { [pscustomobject]@{ name = $_.Name; value = (R1 (($_.Group | Measure-Object WorkingSet64 -Sum).Sum / 1MB)) } } |
    Sort-Object value -Descending | Select-Object -First 5
})
# CPU: two samples ~1 s apart, grouped by process name, % of all logical CPUs.
# The scan itself is left out of the CPU list.
$scanProcs = 'powershell', 'pwsh', 'rigcheck', 'conhost', 'wmiprvse'
$topCpu = @(Try-Get {
  $n = [Environment]::ProcessorCount
  $a = @{}; Get-Process | ForEach-Object { $a[$_.Id] = $_.CPU }
  $t0 = [Diagnostics.Stopwatch]::StartNew(); Start-Sleep -Milliseconds 1000
  $b = Get-Process; $el = $t0.Elapsed.TotalSeconds
  $b | Where-Object { $null -ne $_.CPU -and $a.ContainsKey($_.Id) -and $scanProcs -notcontains $_.Name } |
    ForEach-Object { [pscustomobject]@{ name = $_.Name; d = ($_.CPU - $a[$_.Id]) } } | Group-Object name |
    ForEach-Object { [pscustomobject]@{ name = $_.Name; value = (R1 (100 * ($_.Group | Measure-Object d -Sum).Sum / $el / $n)) } } |
    Sort-Object value -Descending | Select-Object -First 5
})
$svc = { param($n) $s = Get-Service -Name $n -ErrorAction SilentlyContinue; if ($s) { [bool]($s.Status -eq 'Running') } else { $null } }

$speed = [ordered]@{
  checked = $true; power_plan = "$plan"; on_battery = $onBattery; volumes = $volumes
  temp_mb = $tempMb; downloads_mb = $dlMb; ram_used_pct = $ramPct; commit_used_gb = $cu; commit_limit_gb = $cl
  top_memory = $topMem; top_cpu = $topCpu; uptime_days = $up
  sysmain_running = (& $svc 'SysMain'); search_indexer_running = (& $svc 'WSearch')
}
[ordered]@{ speed = $speed; software = [ordered]@{ programs = $programs; services = $services; startup = $startup } } | ConvertTo-Json -Depth 6 -Compress
