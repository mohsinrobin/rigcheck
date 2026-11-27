//! Linux GPU / disk / display scan from sysfs, pci.ids and EDID. Pure std file reads under `root`
//! ("/" in real use), so it builds and tests on any OS. Never panics on missing/garbled files.
use crate::spec::{Disk, Display, Gpu};
use std::path::{Path, PathBuf};

fn rd(p: &Path) -> String {
    std::fs::read_to_string(p).map(|s| s.trim().to_string()).unwrap_or_default()
}

/// Symlink target, or the text of a sibling `<p>.link` file (fake trees committed from Windows).
fn link_target(p: &Path) -> Option<String> {
    if let Ok(t) = std::fs::read_link(p) {
        return Some(t.to_string_lossy().into_owned());
    }
    let mut s = p.as_os_str().to_owned();
    s.push(".link");
    std::fs::read_to_string(s).ok().map(|t| t.trim().to_string())
}

/// Sorted sub-directories (symlinks to directories count).
fn subdirs(p: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(p).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    v.sort();
    v
}

fn fname(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

// ---------- GPUs ----------

fn pci_ids_name(root: &Path, ven: &str, dev: &str) -> Option<String> {
    let text = ["usr/share/hwdata/pci.ids", "usr/share/misc/pci.ids", "usr/share/pci.ids"]
        .iter()
        .find_map(|f| std::fs::read_to_string(root.join(f)).ok())?;
    let mut in_vendor = false;
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() || line.starts_with("\t\t") {
            continue;
        }
        if let Some(l) = line.strip_prefix('\t') {
            if in_vendor {
                if let Some((id, name)) = l.split_once("  ") {
                    if id.eq_ignore_ascii_case(dev) {
                        return Some(name.trim().to_string());
                    }
                }
            }
        } else {
            in_vendor = line.split_once("  ").is_some_and(|(id, _)| id.eq_ignore_ascii_case(ven));
        }
    }
    None
}

/// pci.ids device text -> Windows-like name.
fn gpu_name(ven: &str, dev: &str, text: Option<String>) -> String {
    let prefix = match ven {
        "10de" => "NVIDIA ",
        "1002" => "AMD ",
        "8086" => "Intel(R) ",
        _ => "",
    };
    let Some(t) = text else {
        let v = if prefix.is_empty() { "Unknown " } else { prefix };
        return format!("{v}GPU [{ven}:{dev}]");
    };
    // "TU117M [GeForce GTX 1650 Mobile / Max-Q]" -> bracket content
    let inner = match (t.find('['), t.rfind(']')) {
        (Some(a), Some(b)) if a < b => t[a + 1..b].trim().to_string(),
        _ => t,
    };
    let inner = if ven == "8086" { inner.replace("Iris ", "Iris(R) ") } else { inner };
    format!("{prefix}{inner}")
}

fn nvidia_smi_vram() -> Vec<(String, f64)> {
    let Ok(o) = std::process::Command::new("nvidia-smi")
        .args(["--query-gpu=pci.bus_id,memory.total", "--format=csv,noheader,nounits"])
        .output()
    else {
        return vec![];
    };
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter_map(|l| {
            let (id, mib) = l.split_once(',')?;
            let bus = id.trim().to_lowercase();
            Some((bus.split_once(':')?.1.to_string(), round1(mib.trim().parse::<f64>().ok()? / 1024.0)))
        })
        .collect()
}

pub fn gpus(root: &Path) -> Vec<Gpu> {
    let real = root == Path::new("/");
    let mut smi: Option<Vec<(String, f64)>> = None;
    let mut out = vec![];
    for d in subdirs(&root.join("sys/bus/pci/devices")) {
        if !rd(&d.join("class")).starts_with("0x03") {
            continue;
        }
        let hex = |f: &str| rd(&d.join(f)).trim_start_matches("0x").to_lowercase();
        let (ven, dev) = (hex("vendor"), hex("device"));
        let drv = link_target(&d.join("driver")).and_then(|t| t.rsplit(['/', '\\']).next().map(str::to_string)).unwrap_or_default();
        let ver = if drv.is_empty() { String::new() } else { rd(&root.join("sys/module").join(&drv).join("version")) };
        let vram_gb = if let Ok(b) = rd(&d.join("mem_info_vram_total")).parse::<f64>() {
            Some(round1(b / (1u64 << 30) as f64))
        } else if real && ven == "10de" {
            // fake dirs use '_' for ':'; real ones are "0000:01:00.0"
            let bus = fname(&d).to_lowercase().replace('_', ":");
            let bus = bus.split_once(':').map_or(bus.clone(), |x| x.1.to_string());
            smi.get_or_insert_with(nvidia_smi_vram).iter().find(|(b, _)| *b == bus).map(|x| x.1)
        } else {
            None
        };
        out.push(Gpu {
            name: gpu_name(&ven, &dev, pci_ids_name(root, &ven, &dev)),
            vram_gb,
            driver_version: if ver.is_empty() { drv } else { format!("{drv} {ver}") },
            driver_date: String::new(),
        });
    }
    out
}

// ---------- disks ----------

fn gt_to_gen(s: &str) -> Option<u8> {
    Some(match s.split_whitespace().next()?.parse::<f64>().ok()? as u32 {
        2 => 1,
        5 => 2,
        8 => 3,
        16 => 4,
        32 => 5,
        64 => 6,
        _ => return None,
    })
}

pub fn disks(root: &Path) -> Vec<Disk> {
    let mut out = vec![];
    for d in subdirs(&root.join("sys/block")) {
        let n = fname(&d);
        if ["loop", "ram", "zram", "dm-", "sr", "md", "fd", "nbd"].iter().any(|p| n.starts_with(p)) || (n.starts_with("mmcblk") && n.contains("boot")) {
            continue;
        }
        let link = link_target(&d).unwrap_or_default();
        let sectors: f64 = rd(&d.join("size")).parse().unwrap_or(0.0);
        if rd(&d.join("removable")) == "1" || link.contains("/usb") || sectors == 0.0 {
            continue;
        }
        let nvme = n.starts_with("nvme");
        let (model, fw) = (rd(&d.join("device/model")), rd(&d.join(if nvme { "device/firmware_rev" } else { "device/rev" })));
        let pci = d.join("device/device");
        out.push(Disk {
            model: if model.is_empty() { n.clone() } else { model },
            size_gb: (sectors * 512.0 / (1u64 << 30) as f64).round(),
            bus: if nvme { "NVMe" } else if n.starts_with("sd") && link.contains("/ata") { "SATA" } else { "Unspecified" }.into(),
            firmware: fw,
            media: match rd(&d.join("queue/rotational")).as_str() { "1" => "HDD", "0" => "SSD", _ => "Unspecified" }.into(),
            pcie_gen: if nvme { gt_to_gen(&rd(&pci.join("current_link_speed"))) } else { None },
            pcie_lanes: if nvme { rd(&pci.join("current_link_width")).parse().ok() } else { None },
        });
    }
    out
}

// ---------- displays ----------

/// (name, w, h, hz) from a 128-byte EDID base block.
fn parse_edid(b: &[u8]) -> Option<(String, u32, u32, u32)> {
    if b.len() < 128 || b[..8] != [0, 255, 255, 255, 255, 255, 255, 0] {
        return None;
    }
    let name = (0..4)
        .map(|i| &b[54 + 18 * i..72 + 18 * i])
        .find(|d| d[..3] == [0, 0, 0] && d[3] == 0xFC)
        .map(|d| String::from_utf8_lossy(&d[5..18]).split('\n').next().unwrap_or("").trim().to_string())
        .unwrap_or_default();
    let d = &b[54..72];
    let clk = u32::from(u16::from_le_bytes([d[0], d[1]])) * 10_000;
    let (ha, hb) = (u32::from(d[2]) | u32::from(d[4] & 0xF0) << 4, u32::from(d[3]) | u32::from(d[4] & 0x0F) << 8);
    let (va, vb) = (u32::from(d[5]) | u32::from(d[7] & 0xF0) << 4, u32::from(d[6]) | u32::from(d[7] & 0x0F) << 8);
    let total = (ha + hb) * (va + vb);
    // ponytail: only the first detailed timing; no CTA/DisplayID extension blocks.
    Some((name, ha, va, if clk == 0 || total == 0 { 0 } else { (f64::from(clk) / f64::from(total)).round() as u32 }))
}

pub fn displays(root: &Path) -> Vec<Display> {
    let mut out = vec![];
    for d in subdirs(&root.join("sys/class/drm")) {
        let conn = fname(&d).split_once('-').map(|x| x.1.to_string()).unwrap_or_default();
        if conn.is_empty() || rd(&d.join("status")) != "connected" {
            continue;
        }
        let edid = std::fs::read(d.join("edid")).ok().and_then(|b| parse_edid(&b));
        let (name, w, h, hz) = edid.unwrap_or_else(|| {
            let m = rd(&d.join("modes"));
            let (a, b) = m.lines().next().unwrap_or("").split_once('x').unwrap_or(("", ""));
            let b = b.split(|c: char| !c.is_ascii_digit()).next().unwrap_or("");
            (String::new(), a.parse().unwrap_or(0), b.parse().unwrap_or(0), 0)
        });
        let internal = ["eDP", "LVDS", "DSI"].iter().any(|p| conn.starts_with(p));
        let name = if !name.is_empty() { name } else if internal { "Built-in display".into() } else { conn };
        out.push(Display { name, width: w, height: h, hz, scale_pct: None });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpu_db::classify_gpu;

    type G = (String, u8, bool, Option<f64>);
    type D = (String, f64, String, String, Option<u8>, Option<u8>);

    fn root(m: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/linux").join(m)
    }
    fn g(m: &str) -> Vec<G> {
        gpus(&root(m)).into_iter().map(|x| { let c = classify_gpu(&x.name); (x.name, c.tier, c.dedicated, x.vram_gb) }).collect()
    }
    fn gp(n: &str, t: u8, d: bool, v: Option<f64>) -> G {
        (n.into(), t, d, v)
    }
    fn dk(m: &str) -> Vec<D> {
        disks(&root(m)).into_iter().map(|d| (d.model, d.size_gb, d.bus, d.media, d.pcie_gen, d.pcie_lanes)).collect()
    }
    fn dp(m: &str, s: f64, b: &str, me: &str, g: Option<u8>, l: Option<u8>) -> D {
        (m.into(), s, b.into(), me.into(), g, l)
    }

    #[test]
    fn hp_pavilion() {
        let m = "hp_pavilion_15_ec2_ubuntu";
        assert_eq!(g(m), vec![
            gp("NVIDIA GeForce GTX 1650 Mobile / Max-Q", 2, true, None),
            gp("AMD Radeon Vega Series / Radeon Vega Mobile Series", 1, false, Some(0.5)),
        ]);
        let gpus = gpus(&root(m));
        assert_eq!(gpus[0].driver_version, "nvidia 550.120");
        assert_eq!(gpus[1].driver_version, "amdgpu");
        assert_eq!(disks(&root(m))[0].firmware, "HPS4NFXV"); // loop0 excluded, trimmed
        assert_eq!(dk(m), vec![dp("SAMSUNG MZVLQ512HALU-000H1", 477.0, "NVMe", "SSD", Some(3), Some(4))]);
        let s = displays(&root(m));
        assert_eq!((s[0].name.as_str(), s[0].width, s[0].height, s[0].hz, s[0].scale_pct), ("Built-in display", 1920, 1080, 60, None));
    }

    #[test]
    fn thinkpad_t480() {
        assert_eq!(g("thinkpad_t480"), vec![
            gp("Intel(R) UHD Graphics 620", 1, false, None),
            gp("NVIDIA GeForce MX150", 2, true, None),
        ]);
        assert_eq!(dk("thinkpad_t480"), vec![dp("Micron_1100_MTFDDAV256TBN", 238.0, "SATA", "SSD", None, None)]);
        let s = displays(&root("thinkpad_t480")); // no EDID: modes file
        assert_eq!((s[0].name.as_str(), s[0].width, s[0].height, s[0].hz), ("Built-in display", 1920, 1080, 0));
    }

    #[test]
    fn xps13() {
        assert_eq!(g("xps13_9310"), vec![gp("Intel(R) Iris(R) Xe Graphics", 1, false, None)]);
        assert_eq!(dk("xps13_9310"), vec![dp("PM9A1 NVMe Samsung 512GB", 477.0, "NVMe", "SSD", Some(4), Some(4))]);
        assert!(displays(&root("xps13_9310")).is_empty());
    }

    #[test]
    fn desktop_5600x() {
        assert_eq!(g("desktop_5600x_rx6600"), vec![gp("AMD Radeon RX 6600/6600 XT/6600M", 3, true, Some(8.0))]);
        assert_eq!(dk("desktop_5600x_rx6600"), vec![dp("WD_BLACK SN850X 1000GB", 932.0, "NVMe", "SSD", Some(4), Some(4))]);
        let s = displays(&root("desktop_5600x_rx6600"));
        assert_eq!((s[0].name.as_str(), s[0].width, s[0].height, s[0].hz), ("DELL U2720Q", 3840, 2160, 60));
    }

    #[test]
    fn desktop_12700k() {
        // pci dir order: 0000_00_02.0 (iGPU) before 0000_01_00.0
        assert_eq!(g("desktop_12700k_rtx3060"), vec![
            gp("Intel(R) UHD Graphics 770", 1, false, None),
            gp("NVIDIA GeForce RTX 3060 Lite Hash Rate", 3, true, None),
        ]);
        assert_eq!(dk("desktop_12700k_rtx3060"), vec![
            dp("Samsung SSD 980 PRO 1TB", 932.0, "NVMe", "SSD", Some(4), Some(4)),
            dp("CT2000P5PSSD8", 1863.0, "NVMe", "SSD", Some(4), Some(4)),
        ]);
    }

    #[test]
    fn framework_and_minipc() {
        assert_eq!(g("framework13_7840u"), vec![gp("AMD Radeon 780M Graphics", 2, false, Some(0.5))]);
        assert_eq!(dk("framework13_7840u")[0].4, Some(4));
        assert_eq!(g("minipc_n100"), vec![gp("Intel(R) UHD Graphics", 1, false, None)]);
        assert_eq!(dk("minipc_n100"), vec![dp("NVMe SSD 512GB", 477.0, "NVMe", "SSD", Some(3), Some(2))]);
    }

    #[test]
    fn sata_hdd_usb_excluded() {
        assert_eq!(g("desktop_sata_hdd_usb"), vec![gp("NVIDIA GeForce GTX 1660 SUPER", 2, true, None)]);
        assert_eq!(dk("desktop_sata_hdd_usb"), vec![
            dp("CT500MX500SSD1", 466.0, "SATA", "SSD", None, None),
            dp("ST2000DM008-2FR102", 1863.0, "SATA", "HDD", None, None),
        ]);
        let s = displays(&root("desktop_sata_hdd_usb"));
        assert_eq!((s[0].name.as_str(), s[0].width, s[0].height, s[0].hz), ("LG FULL HD", 1920, 1080, 60));
    }

    #[test]
    fn no_udev_and_wsl() {
        assert_eq!(g("no_udev_memory"), vec![gp("Intel(R) UHD Graphics 630", 1, false, None)]);
        assert_eq!(dk("no_udev_memory"), vec![dp("KINGSTON SA400S37240G", 224.0, "SATA", "SSD", None, None)]);
        assert!(gpus(&root("wsl_vm")).is_empty());
        assert!(displays(&root("wsl_vm")).is_empty());
        assert_eq!(dk("wsl_vm"), vec![dp("sda", 1024.0, "Unspecified", "SSD", None, None)]);
    }

    #[test]
    fn missing_and_garbled_do_not_panic() {
        let nowhere = root("does_not_exist");
        assert!(gpus(&nowhere).is_empty() && disks(&nowhere).is_empty() && displays(&nowhere).is_empty());
        assert!(parse_edid(&[1, 2, 3]).is_none());
        assert!(parse_edid(&[0xAB; 128]).is_none());
        assert_eq!(gpu_name("dead", "beef", None), "Unknown GPU [dead:beef]");
        assert_eq!(gpu_name("10de", "0001", None), "NVIDIA GPU [10de:0001]");
        assert_eq!(gt_to_gen("garbage"), None);
        // zero-filled EDID with valid header must not divide by zero
        let mut b = vec![0u8; 128];
        b[..8].copy_from_slice(&[0, 255, 255, 255, 255, 255, 255, 0]);
        assert_eq!(parse_edid(&b), Some((String::new(), 0, 0, 0)));
    }
}
