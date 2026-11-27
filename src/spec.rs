//! What the scan reports about the machine. Shape mirrors the JSON of scan_hw.ps1 (+ the security/speed scripts) on Windows and linux_scan.rs on Linux.
use serde::{Deserialize, Deserializer, Serialize};

/// WMI can hand back null for any number; treat it as 0 instead of failing the whole scan.
fn nz<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(d: D) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

fn yes() -> bool {
    true
}

/// Days since the last update; a garbled or future hotfix date can come out negative: clamp to 0.
fn days_ago<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    Ok(Option::<i64>::deserialize(d)?.map(|v| v.clamp(0, u32::MAX as i64) as u32))
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Spec {
    pub system: System,
    pub cpu: Cpu,
    pub ram: Ram,
    pub gpus: Vec<Gpu>,
    pub disks: Vec<Disk>,
    pub trim_enabled: Option<bool>,
    pub battery: Option<Battery>,
    pub displays: Vec<Display>,
    pub slots: Vec<SystemSlot>,
    pub scanned_at: String,
    /// "windows" or "linux"; empty (older scans) means windows.
    pub platform: String,
    /// Installed programs, services, startup entries (shared by Security and Speed).
    pub software: Software,
    pub security: Security,
    pub speed: Speed,
    /// Parts of the scan that failed (the rest still shows).
    pub scan_errors: Vec<String>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct SystemSlot {
    pub designation: String,
    /// "available" | "in use" | "unknown"
    pub usage: String,
    pub kind: String,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct System {
    pub manufacturer: String,
    pub model: String,
    pub sku: String,
    pub os: String,
    pub bios_version: String,
    pub bios_date: String,
    pub secure_boot: Option<bool>,
    pub tpm_present: Option<bool>,
    /// Running in a VM / WSL: hardware limits are not real.
    pub is_virtual: Option<bool>,
    #[serde(deserialize_with = "nz")]
    pub chassis_types: Vec<u32>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Cpu {
    pub name: String,
    pub cores: Option<u32>,
    pub threads: Option<u32>,
    pub base_mhz: Option<u32>,
    pub max_mhz: Option<u32>,
    pub l2_kb: Option<u32>,
    pub l3_kb: Option<u32>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Ram {
    #[serde(deserialize_with = "nz")]
    pub total_gb: f64,
    #[serde(deserialize_with = "nz")]
    pub free_gb: f64,
    pub slots: Option<u32>,
    pub smbios_max_gb: Option<f64>,
    pub sticks: Vec<Stick>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Stick {
    pub slot: String,
    pub maker: String,
    pub part: String,
    #[serde(deserialize_with = "nz")]
    pub size_gb: f64,
    pub rated_mhz: Option<u32>,
    pub configured_mhz: Option<u32>,
    pub ddr: String,
    pub form: String,
    pub form_code: Option<u32>,
    pub type_code: Option<u32>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Gpu {
    pub name: String,
    pub vram_gb: Option<f64>,
    pub driver_version: String,
    pub driver_date: String,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Disk {
    pub model: String,
    #[serde(deserialize_with = "nz")]
    pub size_gb: f64,
    pub bus: String,
    pub firmware: String,
    pub media: String,
    pub pcie_gen: Option<u8>,
    pub pcie_lanes: Option<u8>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Battery {
    pub design_mwh: Option<u32>,
    pub full_mwh: Option<u32>,
    pub cycles: Option<u32>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Display {
    pub name: String,
    #[serde(deserialize_with = "nz")]
    pub width: u32,
    #[serde(deserialize_with = "nz")]
    pub height: u32,
    #[serde(deserialize_with = "nz")]
    pub hz: u32,
    pub scale_pct: Option<u32>,
}

// ---------- software, security, speed (filled by scan_security.ps1 / scan_speed.ps1) ----------

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Software {
    #[serde(deserialize_with = "nz")]
    pub programs: Vec<Program>,
    #[serde(deserialize_with = "nz")]
    pub services: Vec<Service>,
    #[serde(deserialize_with = "nz")]
    pub startup: Vec<StartupItem>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Program {
    pub name: String,
    pub publisher: String,
    pub version: String,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Service {
    pub name: String,
    pub display: String,
    /// "Auto" | "Manual" | "Disabled" | "Boot" | "System"
    pub start_mode: String,
    /// "Running" | "Stopped" | …
    pub state: String,
    /// Binary lives under the Windows folder or is signed by Microsoft.
    pub microsoft: bool,
    pub path: String,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct StartupItem {
    pub name: String,
    pub command: String,
    /// e.g. "HKCU Run", "HKLM Run", "Startup folder"
    pub location: String,
    /// false when disabled in Task Manager; None if unknown.
    pub enabled: Option<bool>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Security {
    /// false = not scanned (Linux for now, older scans, or the security scan failed).
    pub checked: bool,
    #[serde(deserialize_with = "nz")]
    pub listening: Vec<Listener>,
    #[serde(deserialize_with = "nz")]
    pub firewall: Vec<FirewallProfile>,
    /// Display names from Security Center (e.g. "Windows Defender", "Avast Antivirus").
    #[serde(deserialize_with = "nz")]
    pub av_products: Vec<String>,
    /// Enabled third-party or Microsoft AV products only (Security Center productState), de-duplicated.
    #[serde(deserialize_with = "nz")]
    pub av_enabled: Vec<String>,
    /// Enabled firewall products registered in Security Center (e.g. from a Norton or ESET suite).
    #[serde(deserialize_with = "nz")]
    pub firewall_products: Vec<String>,
    /// AV products whose virus definitions are out of date (Security Center productState).
    #[serde(deserialize_with = "nz")]
    pub av_outdated: Vec<String>,
    pub defender_realtime: Option<bool>,
    pub defender_signature_age_days: Option<u32>,
    pub defender_tamper: Option<bool>,
    /// System drive: "on" | "off" | "encrypting" | "unsupported" (e.g. Home edition) | "" unknown.
    pub bitlocker_system: String,
    pub os_edition: String,
    /// e.g. "24H2"
    pub os_display_version: String,
    pub os_build: Option<u32>,
    #[serde(deserialize_with = "days_ago")]
    pub last_update_days: Option<u32>,
    pub rdp_enabled: Option<bool>,
    pub remote_assistance: Option<bool>,
    pub uac_enabled: Option<bool>,
    /// ConsentPromptBehaviorAdmin (0 = never notify … 5 = default).
    pub uac_level: Option<u32>,
    /// SMB1 server (LanmanServer) on. The client driver alone is `smb1_client`.
    pub smb1_enabled: Option<bool>,
    pub smb1_client: Option<bool>,
    /// Memory integrity (HVCI).
    pub hvci: Option<bool>,
    pub lsa_protection: Option<bool>,
    pub powershell_v2: Option<bool>,
    pub autorun_disabled: Option<bool>,
    #[serde(deserialize_with = "nz")]
    pub users: Vec<UserAccount>,
    /// false when the Administrators group could not be read: `admin` flags are then unreliable.
    #[serde(default = "yes")]
    pub admins_known: bool,
    /// Non-Microsoft drivers only (inbox drivers are dated 2006 and would all look "old").
    #[serde(deserialize_with = "nz")]
    pub drivers: Vec<DriverInfo>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Listener {
    pub port: u16,
    /// "0.0.0.0", "::", "127.0.0.1", …
    pub address: String,
    pub process: String,
    /// "TCP" | "UDP"
    pub protocol: String,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct FirewallProfile {
    /// "Domain" | "Private" | "Public"
    pub name: String,
    pub enabled: Option<bool>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct UserAccount {
    pub name: String,
    pub enabled: bool,
    pub admin: bool,
    pub password_required: Option<bool>,
    /// Built-in Administrator / Guest / DefaultAccount / WDAGUtilityAccount.
    pub builtin: bool,
    /// Last part of the account SID: 500 = built-in Administrator, 501 = Guest.
    pub rid: Option<u32>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct DriverInfo {
    pub device: String,
    /// e.g. "Display", "Net", "HDC", "MEDIA", "Bluetooth"
    pub class: String,
    pub provider: String,
    pub version: String,
    /// YYYY-MM-DD
    pub date: String,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Speed {
    /// false = not scanned.
    pub checked: bool,
    /// Active power plan name, e.g. "Balanced".
    pub power_plan: String,
    pub on_battery: Option<bool>,
    #[serde(deserialize_with = "nz")]
    pub volumes: Vec<Volume>,
    pub temp_mb: Option<f64>,
    pub downloads_mb: Option<f64>,
    pub ram_used_pct: Option<f64>,
    pub commit_used_gb: Option<f64>,
    pub commit_limit_gb: Option<f64>,
    #[serde(deserialize_with = "nz")]
    pub top_memory: Vec<ProcUsage>,
    #[serde(deserialize_with = "nz")]
    pub top_cpu: Vec<ProcUsage>,
    pub uptime_days: Option<f64>,
    pub sysmain_running: Option<bool>,
    pub search_indexer_running: Option<bool>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Volume {
    /// "C:"
    pub letter: String,
    pub label: String,
    pub size_gb: f64,
    pub free_gb: f64,
    pub system: bool,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
#[serde(default)]
pub struct ProcUsage {
    pub name: String,
    /// MB for memory lists, % of all CPUs for CPU lists.
    pub value: f64,
}

#[cfg_attr(not(windows), allow(dead_code))] // Windows scan + tests
pub fn parse(json: &str) -> Result<Spec, String> {
    // PowerShell may prepend a UTF-8 BOM.
    serde_json::from_str(json.trim_start_matches('\u{feff}')).map_err(|e| format!("Could not read scan output: {e}"))
}

/// Runs the embedded scan script. Written to a temp file, then run as a script block
/// (execution policy, even Group Policy, doesn't apply to script blocks). 60 s timeout.
/// Linux: read /sys, /proc and the udev database directly (no root, no shell).
#[cfg(not(windows))]
pub fn scan() -> Result<(Spec, String), String> {
    let spec = crate::linux_scan::scan_root(std::path::Path::new("/"));
    let raw = serde_json::to_string_pretty(&spec).map_err(|e| format!("Could not encode scan: {e}"))?;
    Ok((spec, raw))
}

/// The security and speed scripts print these parts; they're merged into the hardware Spec.
#[derive(Deserialize, Default)]
#[serde(default)]
#[cfg_attr(not(windows), allow(dead_code))]
struct Part {
    software: Option<Software>,
    security: Option<Security>,
    speed: Option<Speed>,
}

/// Runs one embedded PowerShell script (temp file + scriptblock, so execution policy doesn't apply)
/// with a 60 s timeout. Returns stdout.
#[cfg(windows)]
fn run_ps(tag: &str, script: &str) -> Result<String, String> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let path = std::env::temp_dir().join(format!("rigcheck-{tag}.ps1"));
    std::fs::write(&path, script).map_err(|e| format!("Could not write scan script: {e}"))?;
    let cmd = format!("& ([scriptblock]::Create([IO.File]::ReadAllText('{}')))", path.display().to_string().replace('\'', "''"));
    let child = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &cmd])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            return Err(format!("Could not start PowerShell: {e}"));
        }
    };
    // Drain both pipes on threads so a full pipe can't block the child.
    fn drain(mut r: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = r.read_to_end(&mut v);
            v
        })
    }
    let out_t = drain(child.stdout.take().unwrap());
    let err_t = drain(child.stderr.take().unwrap());
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Ok(s),
            Ok(None) if start.elapsed() > Duration::from_secs(60) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_file(&path);
                return Err("timed out after 60 s".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => break Err(e),
        }
    };
    let _ = std::fs::remove_file(&path);
    let status = status.map_err(|e| format!("Could not wait for PowerShell: {e}"))?;
    let stdout = String::from_utf8_lossy(&out_t.join().unwrap_or_default()).trim_start_matches('\u{feff}').trim().to_string();
    let stderr = String::from_utf8_lossy(&err_t.join().unwrap_or_default()).trim().to_string();
    if stdout.is_empty() || (!status.success() && !stdout.starts_with('{')) {
        return Err(if stderr.is_empty() { "no output".into() } else { stderr });
    }
    Ok(stdout)
}

/// Returns the parsed spec and the raw JSON (the HTML report embeds it).
/// Hardware, security and speed scripts run in parallel; only the hardware part is required.
#[cfg(windows)]
pub fn scan() -> Result<(Spec, String), String> {
    let jobs: Vec<_> = [
        ("hw", include_str!("scan_hw.ps1")),
        ("security", include_str!("scan_security.ps1")),
        ("speed", include_str!("scan_speed.ps1")),
    ]
    .into_iter()
    .map(|(tag, src)| std::thread::spawn(move || run_ps(tag, src)))
    .collect();
    let mut outs = jobs.into_iter().map(|j| j.join().unwrap_or_else(|_| Err("scan thread panicked".into())));
    let hw = outs.next().unwrap().map_err(|e| format!("Scan failed: {e}"))?;
    let mut spec = parse(&hw)?;
    for (name, out) in ["Security", "Speed"].into_iter().zip(outs) {
        match out.and_then(|o| serde_json::from_str::<Part>(&o).map_err(|e| format!("could not read output: {e}"))) {
            Ok(p) => {
                if let Some(x) = p.software {
                    spec.software = x;
                }
                if let Some(x) = p.security {
                    spec.security = x;
                }
                if let Some(x) = p.speed {
                    spec.speed = x;
                }
            }
            Err(e) => spec.scan_errors.push(format!("{name} scan: {e}")),
        }
    }
    let raw = serde_json::to_string_pretty(&spec).map_err(|e| format!("Could not encode scan: {e}"))?;
    Ok((spec, raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_parses() {
        let s = parse(include_str!("../tests/fixtures/2021_hp_pavilion_15_ec2.json")).unwrap();
        assert_eq!(s.ram.sticks.len(), 2);
        assert_eq!(s.disks[0].pcie_gen, Some(3));
        assert_eq!(s.gpus[0].vram_gb, Some(4.0));
    }

    #[test]
    fn missing_fields_parse() {
        let s = parse("{}").unwrap();
        assert!(s.battery.is_none());
        let s = parse(r#"{"cpu":{"name":"X","cores":null},"battery":{"full_mwh":null}}"#).unwrap();
        assert_eq!(s.cpu.cores, None);
        assert_eq!(s.battery.unwrap().full_mwh, None);
    }

    #[test]
    fn null_numbers_parse() {
        let s = parse(r#"{"ram":{"total_gb":null,"sticks":[{"size_gb":null}]},"disks":[{"size_gb":null}],"displays":[{"width":null,"hz":null}]}"#).unwrap();
        assert_eq!(s.displays[0].hz, 0);
    }

    #[test]
    fn new_fields_parse() {
        let s = parse(r#"{"scanned_at":"2026-11-27 10:15","system":{"chassis_types":[10],"tpm_present":null},
            "ram":{"sticks":[{"form_code":12,"type_code":34},{"form_code":null,"type_code":null}]},
            "slots":[{"designation":"M2","usage":"available","kind":"M.2"}],
            "disks":[{"media":"SSD"}]}"#).unwrap();
        assert_eq!(s.scanned_at, "2026-11-27 10:15");
        assert_eq!(s.system.chassis_types, vec![10]);
        assert_eq!(s.system.tpm_present, None);
        assert_eq!(s.ram.sticks[0].form_code, Some(12));
        assert_eq!(s.ram.sticks[0].type_code, Some(34));
        assert_eq!(s.ram.sticks[1].type_code, None);
        assert_eq!(s.slots[0].usage, "available");
        assert_eq!(s.disks[0].media, "SSD");
        let e = parse("{}").unwrap();
        assert!(e.slots.is_empty() && e.system.chassis_types.is_empty() && e.scanned_at.is_empty());
    }

    #[test]
    fn hp_fixture_has_new_fields() {
        let s = parse(include_str!("../tests/fixtures/2021_hp_pavilion_15_ec2.json")).unwrap();
        assert!(!s.system.chassis_types.is_empty());
        assert!(!s.scanned_at.is_empty());
    }

    #[test]
    fn bad_json_errs() {
        assert!(parse("nope").is_err());
    }
}
