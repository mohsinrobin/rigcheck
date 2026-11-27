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
    // AMD codename-only entries ("Phoenix1") carry no marketing name: map them to the Windows one.
    if ven == "1002" && !t.contains('[') {
        let l = t.trim().to_lowercase();
        if let Some((_, n)) = AMD_CODENAMES.iter().find(|(k, _)| l.starts_with(k)) {
            return n.to_string();
        }
    }
    // "TU117M [GeForce GTX 1650 Mobile / Max-Q]" -> bracket content
    let inner = match (t.find('['), t.rfind(']')) {
        (Some(a), Some(b)) if a < b => t[a + 1..b].trim().to_string(),
        _ => t,
    };
    // pci.ids sometimes already names the vendor ("Intel Arc Graphics"): never "Intel(R) Intel ...".
    if let Some(rest) = inner.strip_prefix("Intel ").filter(|_| ven == "8086") {
        return format!("Intel(R) {}", rest.replacen("Arc ", "Arc(TM) ", 1));
    }
    let vendor = prefix.trim().to_lowercase();
    if !vendor.is_empty() && inner.to_lowercase().starts_with(&vendor) {
        return inner;
    }
    let inner = if ven == "8086" { inner.replace("Iris ", "Iris(R) ") } else { inner };
    format!("{prefix}{inner}")
}

/// pci.ids codename -> Windows-like name (specific first; Hawk Point shares Phoenix ids).
const AMD_CODENAMES: [(&str, &str); 14] = [
    ("phoenix1", "AMD Radeon 780M Graphics"),
    ("phoenix2", "AMD Radeon 740M Graphics"),
    ("hawk point", "AMD Radeon 780M Graphics"),
    ("rembrandt", "AMD Radeon 680M"),
    ("raphael", "AMD Radeon(TM) Graphics"),
    ("granite ridge", "AMD Radeon(TM) Graphics"),
    ("barcelo", "AMD Radeon Vega Graphics"),
    ("cezanne", "AMD Radeon Vega Graphics"),
    ("lucienne", "AMD Radeon Vega Graphics"),
    ("renoir", "AMD Radeon Vega Graphics"),
    ("mendocino", "AMD Radeon 610M"),
    ("strix halo", "AMD Radeon 8060S Graphics"),
    ("strix", "AMD Radeon 890M Graphics"),
    ("krackan", "AMD Radeon 860M Graphics"),
];

/// Run `c`, return its stdout; None if it can't start, fails, or is still running after `limit` (then it is killed).
fn run_limited(mut c: std::process::Command, limit: std::time::Duration) -> Option<String> {
    use std::io::Read;
    let mut child = c.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn().ok()?;
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) if st.success() => break,
            Ok(Some(_)) | Err(_) => return None,
            Ok(None) if start.elapsed() >= limit => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    }
    let mut out = String::new();
    child.stdout.take()?.read_to_string(&mut out).ok()?;
    Some(out)
}

fn nvidia_smi_vram() ->Vec<(String, f64)> {
    let mut c = std::process::Command::new("nvidia-smi");
    c.args(["--query-gpu=pci.bus_id,memory.total", "--format=csv,noheader,nounits"]);
    let Some(out) = run_limited(c, std::time::Duration::from_secs(5)) else { return vec![] };
    out.lines()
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

/// "nvme0c0n1" is a multipath path node; the namespace itself is "nvme0n1".
fn is_nvme_path_node(n: &str) -> bool {
    let Some(r) = n.strip_prefix("nvme") else { return false };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let Some((a, rest)) = r.split_once('c') else { return false };
    let Some((c, d)) = rest.split_once('n') else { return false };
    digits(a) && digits(c) && digits(d)
}

/// Full model from udev (`E:ID_MODEL=`): sysfs `device/model` is cut at 16 chars on SATA.
fn udev_model(root: &Path, d: &Path) -> Option<String> {
    let dev = rd(&d.join("dev"));
    let (maj, min) = dev.split_once(':')?;
    let dir = root.join("run/udev/data");
    // fake trees use '_' for ':'
    let t = std::fs::read_to_string(dir.join(format!("b{maj}:{min}"))).or_else(|_| std::fs::read_to_string(dir.join(format!("b{maj}_{min}")))).ok()?;
    let m = t.lines().find_map(|l| l.strip_prefix("E:ID_MODEL="))?.replace('_', " ");
    let m = m.trim();
    (!m.is_empty()).then(|| m.to_string())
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
        if is_nvme_path_node(&n) {
            continue;
        }
        let model = if nvme { rd(&d.join("device/model")) } else { udev_model(root, &d).unwrap_or_else(|| rd(&d.join("device/model"))) };
        let fw = rd(&d.join(if nvme { "device/firmware_rev" } else { "device/rev" }));
        // Virtual / RAID volumes claim rotational=1 whatever is behind them.
        let ml = model.to_lowercase();
        let virt = n.starts_with("vd") || n.starts_with("xvd") || ["virtual", "logical volume", "perc", "smart array"].iter().any(|k| ml.contains(k));
        let pci = d.join("device/device");
        out.push(Disk {
            model: if model.is_empty() { n.clone() } else { model },
            size_gb: (sectors * 512.0 / (1u64 << 30) as f64).round(),
            bus: if nvme { "NVMe" } else if n.starts_with("sd") && link.contains("/ata") { "SATA" } else { "Unspecified" }.into(),
            firmware: fw,
            media: match (virt, rd(&d.join("queue/rotational")).as_str()) { (true, _) => "Unspecified", (_, "1") => "HDD", (_, "0") => "SSD", _ => "Unspecified" }.into(),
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
    let blocks = || (0..4).map(|i| &b[54 + 18 * i..72 + 18 * i]);
    let name = blocks()
        .find(|d| d[..3] == [0, 0, 0] && d[3] == 0xFC)
        .map(|d| String::from_utf8_lossy(&d[5..18]).split('\n').next().unwrap_or("").trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string())
        .unwrap_or_default();
    // The first block may be a descriptor (pixel clock 0): take the first real timing.
    let d = blocks().find(|d| d[0] != 0 || d[1] != 0).unwrap_or(&b[54..72]);
    let clk = u32::from(u16::from_le_bytes([d[0], d[1]])) * 10_000;
    let (ha, hb) = (u32::from(d[2]) | u32::from(d[4] & 0xF0) << 4, u32::from(d[3]) | u32::from(d[4] & 0x0F) << 8);
    let (va, vb) = (u32::from(d[5]) | u32::from(d[7] & 0xF0) << 4, u32::from(d[6]) | u32::from(d[7] & 0x0F) << 8);
    let total = (ha + hb) * (va + vb);
    // Interlaced (byte 17 bit 7): the EDID lists the lines of one field.
    let va = if d[17] & 0x80 != 0 { va * 2 } else { va };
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
        let (name, mut w, mut h, hz) = edid.unwrap_or_default();
        if w == 0 || h == 0 {
            let m = rd(&d.join("modes"));
            let (a, b) = m.lines().next().unwrap_or("").split_once('x').unwrap_or(("", ""));
            let b = b.split(|c: char| !c.is_ascii_digit()).next().unwrap_or("");
            (w, h) = (a.parse().unwrap_or(0), b.parse().unwrap_or(0));
        }
        if w == 0 || h == 0 {
            continue; // nothing usable: no "0 x 0" row
        }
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
        assert_eq!(dk("thinkpad_t480"), vec![dp("Micron 1100 MTFDDAV256TBN", 238.0, "SATA", "SSD", None, None)]);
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

    // ---- helpers for mutated trees ----
    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("rigcheck_dev_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
    fn put(root: &Path, rel: &str, b: &[u8]) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b).unwrap();
    }
    fn timing(clk10k: u16, ha: u32, hb: u32, va: u32, vb: u32, flags: u8) -> [u8; 18] {
        let mut d = [0u8; 18];
        d[..2].copy_from_slice(&clk10k.to_le_bytes());
        (d[2], d[3], d[4]) = (ha as u8, hb as u8, ((ha >> 4) & 0xF0) as u8 | (hb >> 8) as u8);
        (d[5], d[6], d[7]) = (va as u8, vb as u8, ((va >> 4) & 0xF0) as u8 | (vb >> 8) as u8);
        d[17] = flags;
        d
    }
    fn name_block(name: &[u8]) -> [u8; 18] {
        let mut d = [0u8; 18];
        d[3] = 0xFC;
        d[5..5 + name.len()].copy_from_slice(name);
        d
    }
    fn edid(blocks: [[u8; 18]; 4]) -> Vec<u8> {
        let mut b = vec![0u8; 128];
        b[..8].copy_from_slice(&[0, 255, 255, 255, 255, 255, 255, 0]);
        for (i, d) in blocks.iter().enumerate() {
            b[54 + 18 * i..72 + 18 * i].copy_from_slice(d);
        }
        b
    }
    fn screen(tag: &str, edid_bytes: &[u8], modes: &str) -> Vec<Display> {
        let r = tmp(tag);
        put(&r, "sys/class/drm/card0-HDMI-A-1/status", b"connected");
        put(&r, "sys/class/drm/card0-HDMI-A-1/edid", edid_bytes);
        put(&r, "sys/class/drm/card0-HDMI-A-1/modes", modes.as_bytes());
        let d = displays(&r);
        let _ = std::fs::remove_dir_all(&r);
        d
    }
    const NONE: [u8; 18] = [0; 18];

    #[test]
    fn edid_empty_and_no_modes_skips_connector() {
        assert!(screen("e1", &[], "").is_empty());
    }

    #[test]
    fn edid_descriptor_first_block_still_finds_timing() {
        let d = screen("e2", &edid([name_block(b"BenQ\n"), timing(14850, 1920, 280, 1080, 45, 0), NONE, NONE]), "");
        assert_eq!((d[0].width, d[0].height, d[0].hz), (1920, 1080, 60));
    }

    #[test]
    fn edid_zero_size_falls_back_to_modes() {
        let d = screen("e3", &edid([name_block(b"BenQ\n"), NONE, NONE, NONE]), "2560x1440\n1920x1080");
        assert_eq!((d[0].name.as_str(), d[0].width, d[0].height), ("BenQ", 2560, 1440));
        // all zero, no modes -> skipped
        assert!(screen("e3b", &edid([NONE; 4]), "").is_empty());
    }

    #[test]
    fn edid_interlaced_doubles_height_and_name_is_cleaned() {
        let d = screen("e4", &edid([timing(7425, 1920, 280, 540, 22, 0x80), name_block(b"AB\0\0\0\0\0\0\0\0\0\0\0"), NONE, NONE]), "");
        assert_eq!((d[0].width, d[0].height, d[0].name.as_str()), (1920, 1080, "AB"));
        let n = parse_edid(&edid([timing(14850, 1920, 280, 1080, 45, 0), name_block(b"  XY  \0\0\0\0\0\0\0"), NONE, NONE])).unwrap().0;
        assert_eq!(n, "XY");
    }

    #[test]
    fn codename_only_pci_ids_get_windows_names() {
        for (txt, want) in [
            ("Phoenix1", "AMD Radeon 780M Graphics"), ("Phoenix2", "AMD Radeon 740M Graphics"), ("Rembrandt", "AMD Radeon 680M"),
            ("Raphael", "AMD Radeon(TM) Graphics"), ("Granite Ridge", "AMD Radeon(TM) Graphics"), ("Barcelo", "AMD Radeon Vega Graphics"),
            ("Cezanne", "AMD Radeon Vega Graphics"), ("Lucienne", "AMD Radeon Vega Graphics"), ("Renoir", "AMD Radeon Vega Graphics"),
            ("Mendocino", "AMD Radeon 610M"), ("Strix", "AMD Radeon 890M Graphics"),
        ] {
            assert_eq!(gpu_name("1002", "15bf", Some(txt.into())), want, "{txt}");
        }
        assert_eq!(classify_gpu(&gpu_name("1002", "15bf", Some("Phoenix1".into()))).tier, classify_gpu("AMD Radeon 780M Graphics").tier);
        assert_eq!(classify_gpu(&gpu_name("1002", "164e", Some("Raphael".into()))).tier, 1);
        // unknown codename keeps the old behaviour
        assert_eq!(gpu_name("1002", "1", Some("Zzz".into())), "AMD Zzz");
    }

    #[test]
    fn intel_names_never_double() {
        let n = gpu_name("8086", "7d55", Some("Meteor Lake-P [Intel Arc Graphics]".into()));
        assert!(!n.contains("Intel(R) Intel"), "{n}");
        assert!(n.starts_with("Intel"), "{n}");
        assert_eq!(classify_gpu(&n).tier, 2);
        assert_eq!(gpu_name("8086", "9a49", Some("TigerLake-LP GT2 [Iris Xe Graphics]".into())), "Intel(R) Iris(R) Xe Graphics");
    }

    fn sata_root(tag: &str, udev: Option<&str>) -> PathBuf {
        let r = tmp(tag);
        put(&r, "sys/block/sda/size", b"1953525168");
        put(&r, "sys/block/sda/removable", b"0");
        put(&r, "sys/block/sda/queue/rotational", b"0");
        put(&r, "sys/block/sda/dev", b"8:0\n");
        put(&r, "sys/block/sda/device/model", b"Samsung SSD 870 \n");
        put(&r, "sys/block/sda.link", b"../devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda");
        if let Some(u) = udev {
            put(&r, "run/udev/data/b8_0", u.as_bytes());
        }
        r
    }

    #[test]
    fn sata_model_comes_from_udev_else_device_model() {
        let r = sata_root("m1", Some("S:disk/by-id/x\nE:ID_BUS=ata\nE:ID_MODEL=Samsung_SSD_870_EVO_1TB\nE:ID_REVISION=SVT02B6Q\n"));
        assert_eq!(disks(&r)[0].model, "Samsung SSD 870 EVO 1TB");
        let r2 = sata_root("m2", None);
        assert_eq!(disks(&r2)[0].model, "Samsung SSD 870");
        let _ = (std::fs::remove_dir_all(r), std::fs::remove_dir_all(r2));
    }

    #[test]
    fn nvme_multipath_nodes_and_virtual_disks() {
        let r = tmp("mp");
        for n in ["nvme0n1", "nvme0c0n1", "vda", "sda"] {
            put(&r, &format!("sys/block/{n}/size"), b"1000000");
            put(&r, &format!("sys/block/{n}/queue/rotational"), b"1");
            put(&r, &format!("sys/block/{n}/removable"), b"0");
        }
        put(&r, "sys/block/sda/device/model", b"LOGICAL VOLUME");
        let d = disks(&r);
        let names: Vec<&str> = d.iter().map(|x| x.model.as_str()).collect();
        assert!(!names.contains(&"nvme0c0n1"), "{names:?}");
        assert_eq!(d.len(), 3);
        assert!(d.iter().filter(|x| x.model != "nvme0n1").all(|x| x.media == "Unspecified"), "{:?}", d.iter().map(|x| (&x.model, &x.media)).collect::<Vec<_>>());
        assert_eq!(d.iter().find(|x| x.model == "nvme0n1").unwrap().media, "HDD");
        let _ = std::fs::remove_dir_all(r);
    }

    #[test]
    fn nvidia_smi_is_killed_after_the_limit() {
        use std::time::{Duration, Instant};
        #[cfg(windows)]
        let mut c = std::process::Command::new("ping");
        #[cfg(windows)]
        c.args(["-n", "8", "127.0.0.1"]);
        #[cfg(not(windows))]
        let mut c = std::process::Command::new("sleep");
        #[cfg(not(windows))]
        c.arg("8");
        let t = Instant::now();
        assert!(run_limited(c, Duration::from_millis(300)).is_none());
        assert!(t.elapsed() < Duration::from_secs(4));
    }
}
