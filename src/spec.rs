//! What the scan script reports about the machine. Shape mirrors scan.ps1's JSON.
use serde::{Deserialize, Deserializer, Serialize};

/// WMI can hand back null for any number; treat it as 0 instead of failing the whole scan.
fn nz<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(d: D) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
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

/// Returns the parsed spec and the raw JSON (the HTML report embeds it).
#[cfg(windows)]
pub fn scan() -> Result<(Spec, String), String> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let path = std::env::temp_dir().join("rigcheck-scan.ps1");
    std::fs::write(&path, include_str!("scan.ps1")).map_err(|e| format!("Could not write scan script: {e}"))?;
    let cmd = format!(
        "& ([scriptblock]::Create([IO.File]::ReadAllText('{}')))",
        path.display().to_string().replace('\'', "''")
    );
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
                return Err("Scan timed out after 60 s".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => break Err(e),
        }
    };
    let _ = std::fs::remove_file(&path);
    let status = status.map_err(|e| format!("Could not wait for PowerShell: {e}"))?;
    let stdout = String::from_utf8_lossy(&out_t.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&err_t.join().unwrap_or_default()).into_owned();
    let spec = parse(&stdout).map_err(|e| {
        let st = stderr.trim();
        if st.is_empty() && status.success() { e } else { format!("{e}. Scan {}: {st}", if status.success() { "stderr" } else { "failed" }) }
    })?;
    Ok((spec, stdout.trim_start_matches('\u{feff}').trim().to_string()))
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
