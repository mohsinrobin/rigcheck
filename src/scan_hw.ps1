# RigCheck scan: prints one JSON document. Read-only, no admin needed.
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$inv = [Globalization.CultureInfo]::InvariantCulture
function Try-Get($block) { try { & $block } catch { $null } }
function Reg($path, $name) { Try-Get { (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } }

$cs   = Get-CimInstance Win32_ComputerSystem
$os   = Get-CimInstance Win32_OperatingSystem
$bios = Get-CimInstance Win32_BIOS
$cpu  = Get-CimInstance Win32_Processor | Select-Object -First 1

$sb = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
# null when the probe itself fails, so "unknown" is never reported as "Not found".
# Not by the (localized) FriendlyName: a SecurityDevices device, or the ACPI TPM 2.0 hardware ID MSFT0101.
$tpm = Try-Get { (@(Get-PnpDevice -Class SecurityDevices -PresentOnly -ErrorAction Stop).Count -gt 0) -or (@(Get-CimInstance Win32_PnPEntity -Filter "PNPDeviceID LIKE 'ACPI\\MSFT0101%'" -ErrorAction Stop).Count -gt 0) }
$chassis = [int[]]@(Try-Get { (Get-CimInstance Win32_SystemEnclosure -ErrorAction Stop | Select-Object -First 1).ChassisTypes })

$system = [ordered]@{
  manufacturer  = "$($cs.Manufacturer)".Trim()
  model         = "$($cs.Model)".Trim()
  sku           = "$($cs.SystemSKUNumber)".Trim()
  os            = "$($os.Caption) build $($os.BuildNumber)".Trim()
  bios_version  = "$($bios.SMBIOSBIOSVersion)".Trim()
  bios_date     = if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString('yyyy-MM-dd', $inv) } else { '' }
  secure_boot   = if ($null -ne $sb) { [bool]$sb } else { $null }
  tpm_present   = $tpm
  chassis_types = $chassis
}

$cpuObj = [ordered]@{
  name     = "$($cpu.Name)".Trim()
  cores    = $cpu.NumberOfCores
  threads  = $cpu.NumberOfLogicalProcessors
  base_mhz = $cpu.MaxClockSpeed
  max_mhz  = $null
  l2_kb    = $cpu.L2CacheSize
  l3_kb    = $cpu.L3CacheSize
}

# SMBIOS memory type codes (decimal); LPDDR4X/5X are not distinguishable by code.
$ddr = @{ 18='DDR'; 19='DDR2'; 20='DDR2'; 24='DDR3'; 26='DDR4'; 27='LPDDR'; 28='LPDDR2'; 29='LPDDR3'; 30='LPDDR4'; 32='HBM'; 33='HBM2'; 34='DDR5'; 35='LPDDR5'; 36='HBM3' }
# WMI FormFactor = SMBIOS form factor - 1 (SODIMM: SMBIOS 13, WMI 12). Soldered memory shows up as
# 4 (SMBIOS Chip), 10 (Row of chips) or 15 (Die).
$form = @{ 4='Chip'; 8='DIMM'; 10='Row of chips'; 11='RIMM'; 12='SODIMM'; 13='SRIMM'; 15='Die'; 0='Unknown' }
$arr = Get-CimInstance Win32_PhysicalMemoryArray | Where-Object Use -eq 3 | Select-Object -First 1
if (-not $arr) { $arr = Get-CimInstance Win32_PhysicalMemoryArray | Select-Object -First 1 }
$sticks = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
  [ordered]@{
    slot           = "$($_.BankLabel) $($_.DeviceLocator)".Trim()
    maker          = "$($_.Manufacturer)".Trim()
    part           = "$($_.PartNumber)".Trim()
    size_gb        = [math]::Round($_.Capacity / 1GB, 1)
    rated_mhz      = $_.Speed
    configured_mhz = $_.ConfiguredClockSpeed
    ddr            = if ($ddr.ContainsKey([int]$_.SMBIOSMemoryType)) { $ddr[[int]$_.SMBIOSMemoryType] } else { '' }
    form           = if ($form.ContainsKey([int]$_.FormFactor)) { $form[[int]$_.FormFactor] } else { '' }
    form_code      = if ($null -ne $_.FormFactor) { [int]$_.FormFactor } else { $null }
    type_code      = if ($null -ne $_.SMBIOSMemoryType) { [int]$_.SMBIOSMemoryType } else { $null }
  }
})
$maxKb = if ($arr.MaxCapacityEx) { $arr.MaxCapacityEx } else { $arr.MaxCapacity }
$ram = [ordered]@{
  total_gb      = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
  free_gb       = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
  slots         = $arr.MemoryDevices
  smbios_max_gb = if ($maxKb) { [math]::Round($maxKb / 1MB, 0) } else { $null }
  sticks        = $sticks
}

$slots = @(Try-Get { Get-CimInstance Win32_SystemSlot -ErrorAction Stop } | ForEach-Object {
  $d = "$($_.SlotDesignation)".Trim()
  $kind = if ("$d $($_.Tag)" -match 'M\.?2|NGFF') { 'M.2' }
          elseif ("$d $($_.Tag)" -match 'PCI') { if ($_.MaxDataWidth) { "PCIe x$($_.MaxDataWidth)" } else { 'PCIe' } }
          else { '' }
  [ordered]@{
    designation = $d
    usage       = switch ([int]$_.CurrentUsage) { 3 { 'available' } 4 { 'in use' } default { 'unknown' } }
    kind        = $kind
  }
})

# VRAM: AdapterRAM caps at 4 GB, so read qwMemorySize from the display class key.
$vramByName = @{}
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue |
  ForEach-Object {
    $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($p.DriverDesc -and $p.'HardwareInformation.qwMemorySize') { $vramByName[$p.DriverDesc] = [double]$p.'HardwareInformation.qwMemorySize' }
  }
$nvsmi = @{}
$smi = Try-Get { & nvidia-smi --query-gpu=name,memory.total --format=csv,noheader,nounits 2>$null }
foreach ($line in @($smi)) { if ($line -match '^(.+),\s*(\d+)') { $nvsmi[$matches[1].Trim()] = [double]$matches[2] * 1MB } }

$vcs = @(Get-CimInstance Win32_VideoController)
$gpus = @($vcs | ForEach-Object {
  $n = "$($_.Name)".Trim()
  $bytes = if ($nvsmi.ContainsKey($n)) { $nvsmi[$n] } elseif ($vramByName.ContainsKey($n)) { $vramByName[$n] } elseif ($_.AdapterRAM) { [double]$_.AdapterRAM } else { $null }
  [ordered]@{
    name           = $n
    vram_gb        = if ($bytes) { [math]::Round($bytes / 1GB, 1) } else { $null }
    driver_version = "$($_.DriverVersion)"
    driver_date    = if ($_.DriverDate) { $_.DriverDate.ToString('yyyy-MM-dd', $inv) } else { '' }
  }
})

# NVMe: PCIe link per controller, keyed by controller instance id. A disk reaches its
# controller through its DiskDrive PnP node (DEVPKEY_Device_Parent), never by order.
function Pnp-Parent($id) { Try-Get { "$((Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_Device_Parent' -ErrorAction Stop).Data)".ToUpper() } }
$link = @{}
foreach ($c in @(Get-PnpDevice -Class SCSIAdapter -PresentOnly | Where-Object { $_.FriendlyName -match 'NVM' })) {
  $id = $c.InstanceId
  $link[$id.ToUpper()] = [pscustomobject]@{
    gen   = Try-Get { (Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_PciDevice_CurrentLinkSpeed' -ErrorAction Stop).Data }
    lanes = Try-Get { (Get-PnpDeviceProperty -InstanceId $id -KeyName 'DEVPKEY_PciDevice_CurrentLinkWidth' -ErrorAction Stop).Data }
  }
}
# Disk number -> controller instance id. Get-Disk.Path is the DiskDrive instance id with '#' for '\'.
$ctlOfDisk = @{}
foreach ($d in @(Try-Get { Get-Disk -ErrorAction Stop })) {
  if ("$($d.Path)" -match '^\\\\\?\\(.+)#\{[0-9a-f-]+\}$') {
    $ctlOfDisk[[int]$d.Number] = Pnp-Parent ($matches[1] -replace '#', '\')
  }
}
# External USB drives aren't the machine's storage.
$disks = @(Get-PhysicalDisk | Where-Object { "$($_.BusType)" -ne 'USB' } | Sort-Object DeviceId | ForEach-Object {
  $l = $null
  if ("$($_.BusType)" -eq 'NVMe') {
    $ctl = $ctlOfDisk[[int]$_.DeviceId]
    if ($ctl) { $l = $link[$ctl] }
    elseif ($link.Count -eq 1) { $l = @($link.Values)[0] }   # one controller: unambiguous even if Get-Disk failed
  }
  [ordered]@{
    model      = "$($_.FriendlyName)".Trim()
    size_gb    = [math]::Round($_.Size / 1GB, 0)
    bus        = "$($_.BusType)"
    firmware   = "$($_.FirmwareVersion)".Trim()
    media      = if ("$($_.MediaType)" -in 'SSD', 'HDD') { "$($_.MediaType)" } else { 'Unspecified' }
    pcie_gen   = if ($l -and $l.gen) { [int]$l.gen } else { $null }
    pcie_lanes = if ($l -and $l.lanes) { [int]$l.lanes } else { $null }
  }
})

$trimReg = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' 'DisableDeleteNotification'
$trim = if ($null -ne $trimReg) { $trimReg -eq 0 } else { $null }

$design = Try-Get { (Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -ErrorAction Stop | Select-Object -First 1).DesignedCapacity }
$full   = Try-Get { (Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity -ErrorAction Stop | Select-Object -First 1).FullChargedCapacity }
$cycles = Try-Get { (Get-CimInstance -Namespace root\wmi -ClassName BatteryCycleCount -ErrorAction Stop | Select-Object -First 1).CycleCount }
if (-not $design -and (Get-CimInstance Win32_Battery)) {
  # root\wmi battery classes need admin; powercfg's XML report does not.
  $f = Join-Path $env:TEMP 'rigcheck-battery.xml'
  powercfg /batteryreport /xml /output $f | Out-Null
  $b = Try-Get { ([xml](Get-Content $f -Raw)).BatteryReport.Batteries.Battery | Select-Object -First 1 }
  Remove-Item $f -ErrorAction SilentlyContinue
  if ($b) { $design = [int]$b.DesignCapacity; if (-not $full) { $full = [int]$b.FullChargeCapacity }; if (-not $cycles) { $cycles = [int]$b.CycleCount } }
}
$battery = if ($design -or $full -or (Get-CimInstance Win32_Battery)) {
  [ordered]@{ design_mwh = $design; full_mwh = $full; cycles = if ($cycles) { $cycles } else { $null } }
} else { $null }

# One entry per monitor attached to the desktop (not per graphics adapter).
$displays = @()
try {
  Add-Type -ErrorAction Stop -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class RigMon {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct DD { public int cb; [MarshalAs(UnmanagedType.ByValTStr, SizeConst=32)] public string Name; [MarshalAs(UnmanagedType.ByValTStr, SizeConst=128)] public string Str; public int Flags; [MarshalAs(UnmanagedType.ByValTStr, SizeConst=128)] public string Id; [MarshalAs(UnmanagedType.ByValTStr, SizeConst=128)] public string Key; }
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct DM { [MarshalAs(UnmanagedType.ByValTStr, SizeConst=32)] public string Name; public short Spec, Drv, Size, DrvExtra; public int Fields; public int X, Y; public int Orient, Fifo; public short Color, Dup, YRes, TT, Coll; [MarshalAs(UnmanagedType.ByValTStr, SizeConst=32)] public string Form; public short Log; public int Bits, W, H, Flags, Freq; public int ICM, ICMIntent, Media, Dither, Reserved1, Reserved2, PanW, PanH; }
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern bool EnumDisplayDevices(string dev, int i, ref DD d, int flags);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern bool EnumDisplaySettings(string dev, int mode, ref DM m);
  [DllImport("user32.dll")] static extern IntPtr MonitorFromPoint(long pt, int flags);
  [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
  [DllImport("shcore.dll")] static extern int GetDpiForMonitor(IntPtr h, int type, out uint x, out uint y);
  // One "pnpId|width|height|hz|scalePct" per attached monitor.
  public static string[] List() {
    try { SetProcessDPIAware(); } catch {}
    var r = new List<string>();
    for (int a = 0; ; a++) {
      var ad = new DD(); ad.cb = Marshal.SizeOf(ad);
      if (!EnumDisplayDevices(null, a, ref ad, 0)) break;
      if ((ad.Flags & 1) == 0) continue;               // not attached to the desktop
      var dm = new DM(); dm.Size = (short)Marshal.SizeOf(dm);
      if (!EnumDisplaySettings(ad.Name, -1, ref dm)) continue;
      int scale = 0;
      try { uint dx, dy; long pt = ((long)dm.Y << 32) | (uint)dm.X;
            if (GetDpiForMonitor(MonitorFromPoint(pt, 2), 0, out dx, out dy) == 0) scale = (int)Math.Round(dx * 100.0 / 96); } catch {}
      string pnp = "";
      var mo = new DD(); mo.cb = Marshal.SizeOf(mo);
      if (EnumDisplayDevices(ad.Name, 0, ref mo, 0)) { var p = (mo.Id ?? "").Split('\\'); if (p.Length > 1) pnp = p[1]; }
      r.Add(pnp + "|" + dm.W + "|" + dm.H + "|" + dm.Freq + "|" + scale);
    }
    return r.ToArray();
  }
}
'@
  $ids = @(Try-Get { Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction Stop } | ForEach-Object {
    [pscustomobject]@{
      pnp  = (("$($_.InstanceName)" -split '\\')[1])
      name = ((@($_.UserFriendlyName) | Where-Object { $_ -gt 31 } | ForEach-Object { [char]$_ }) -join '').Trim()
      used = $false
    }
  })
  # VideoOutputTechnology: 0x80000000 internal, 11 DisplayPort embedded, 14 UDI embedded.
  $builtin = @(Try-Get { Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorConnectionParams -ErrorAction Stop } |
    Where-Object { $_.VideoOutputTechnology -in 2147483648, -2147483648, 11, 14 } | ForEach-Object { ("$($_.InstanceName)" -split '\\')[1] })
  $n = 0
  $displays = @([RigMon]::List() | ForEach-Object {
    $n++
    $f = $_ -split '\|'
    $m = $ids | Where-Object { -not $_.used -and $_.pnp -eq $f[0] } | Select-Object -First 1
    $name = ''
    if ($m) { $m.used = $true; $name = $m.name }
    if (-not $name) { $name = if ($builtin -contains $f[0]) { 'Built-in display' } else { "Display $n" } }
    [ordered]@{
      name      = $name
      width     = [int]$f[1]
      height    = [int]$f[2]
      hz        = if ([int]$f[3] -gt 1) { [int]$f[3] } else { $null }   # 0/1 = "default" adapter rate
      scale_pct = if ([int]$f[4] -gt 0) { [int]$f[4] } else { $null }
    }
  })
} catch { $displays = @() }

[ordered]@{
  scanned_at = (Get-Date).ToString('yyyy-MM-dd HH:mm', $inv)
  platform = 'windows'
  system = $system; cpu = $cpuObj; ram = $ram; gpus = $gpus; disks = $disks
  trim_enabled = $trim; battery = $battery; displays = $displays; slots = $slots
} | ConvertTo-Json -Depth 6
