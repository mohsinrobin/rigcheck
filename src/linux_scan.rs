//! Linux system/CPU/RAM/battery scanner. Pure std file reads under `root` ("/" in real use,
//! `tests/linux/<machine>` in tests). Missing or garbled files give None/empty, never a panic.
use crate::spec::*;
use std::path::Path;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::str::FromStr;

/// Trimmed file contents; invalid UTF-8 is replaced, not rejected. None if unreadable.
fn rd(root: &Path, rel: &str) -> Option<String> {
    fs::read(root.join(rel)).ok().map(|b| String::from_utf8_lossy(&b).trim().to_string())
}

fn num<T: FromStr>(root: &Path, rel: &str) -> Option<T> {
    rd(root, rel)?.parse().ok()
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// Days since 1970-01-01 -> (year, month, day). Hinnant's civil_from_days.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + (m <= 2) as i64, m, d)
}

fn now_utc() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let (y, m, d) = civil(secs / 86_400);
    let r = secs % 86_400;
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", r / 3600, r % 3600 / 60)
}

/// "512K" / "16M" / "32768K" -> KB.
fn size_kb(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(n) = s.strip_suffix('K') {
        n.parse().ok()
    } else if let Some(n) = s.strip_suffix('M') {
        n.parse::<u32>().ok()?.checked_mul(1024)
    } else {
        None
    }
}

pub fn scan_root(root: &Path) -> Spec {
    let dmi = |f: &str| rd(root, &format!("sys/class/dmi/id/{f}")).unwrap_or_default();
    let vendor = dmi("sys_vendor");
    let mut model = dmi("product_name");
    let version = dmi("product_version");
    // Lenovo keeps the machine-type code in product_name and the marketing name in product_version.
    if vendor.eq_ignore_ascii_case("lenovo") && !version.is_empty() {
        model = version;
    }
    let bios_date = {
        let raw = dmi("bios_date");
        let p: Vec<&str> = raw.split('/').collect();
        if p.len() == 3 && p[2].len() == 4 { format!("{}-{}-{}", p[2], p[0], p[1]) } else { raw }
    };
    let kernel = rd(root, "proc/sys/kernel/osrelease").unwrap_or_default();
    let pretty = rd(root, "etc/os-release")
        .and_then(|t| {
            t.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=").map(|v| v.trim().trim_matches(|c| c == '"' || c == '\'').to_string()))
        })
        .unwrap_or_default();
    let os = match (pretty.is_empty(), kernel.is_empty()) {
        (true, true) => String::new(),
        (false, true) => pretty,
        (p, _) => format!("{} (kernel {kernel})", if p { "Linux" } else { &pretty }),
    };

    let cpuinfo = rd(root, "proc/cpuinfo").unwrap_or_default();
    let (mut name, mut threads, mut hypervisor) = (String::new(), 0u32, false);
    let (mut phys, mut core_pairs) = ("0".to_string(), BTreeSet::new());
    for line in cpuinfo.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let v = v.trim();
        match k.trim() {
            "processor" => {
                threads += 1;
                phys = "0".into();
            }
            "model name" if name.is_empty() => name = v.to_string(),
            "physical id" => phys = v.to_string(),
            "core id" => {
                core_pairs.insert((phys.clone(), v.to_string()));
            }
            "flags" if v.split_whitespace().any(|f| f == "hypervisor") => hypervisor = true,
            _ => {}
        }
    }
    let khz_to_mhz = |rel: &str| num::<u32>(root, &format!("sys/devices/system/cpu/cpu0/cpufreq/{rel}")).map(|k| k / 1000);
    let (l2_kb, l3_kb) = cache_totals(root);
    let cpu = Cpu {
        name,
        cores: (!core_pairs.is_empty()).then(|| core_pairs.len() as u32),
        threads: (threads > 0).then_some(threads),
        base_mhz: khz_to_mhz("base_frequency"),
        max_mhz: khz_to_mhz("cpuinfo_max_freq"),
        l2_kb,
        l3_kb,
    };

    let tpm_dir = root.join("sys/class/tpm");
    let tpm_present = if tpm_dir.join("tpm0").exists() { Some(true) } else if tpm_dir.exists() { Some(false) } else { None };
    // 4 attribute bytes, then 1 data byte.
    let secure_boot = fs::read(root.join("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"))
        .ok()
        .and_then(|b| b.get(4).map(|v| *v == 1));
    let vendor_lc = vendor.to_ascii_lowercase();
    let is_virtual = hypervisor
        || kernel.to_ascii_lowercase().contains("microsoft")
        || ["qemu", "vmware", "innotek", "xen"].iter().any(|v| vendor_lc.starts_with(v))
        || model == "Virtual Machine";

    Spec {
        system: System {
            manufacturer: vendor,
            model,
            sku: dmi("product_sku"),
            os,
            bios_version: dmi("bios_version"),
            bios_date,
            secure_boot,
            tpm_present,
            is_virtual: Some(is_virtual),
            chassis_types: dmi("chassis_type").parse().ok().into_iter().collect(),
        },
        cpu,
        ram: ram(root),
        gpus: crate::linux_devices::gpus(root),
        disks: crate::linux_devices::disks(root),
        displays: crate::linux_devices::displays(root),
        // "never claim off": the timer being absent proves nothing (fstrim may run another way).
        trim_enabled: root.join("etc/systemd/system/timers.target.wants/fstrim.timer").exists().then_some(true),
        battery: battery(root),
        slots: Vec::new(),
        scanned_at: now_utc(),
        platform: "linux".into(),
        // Security/Speed on Linux: next phase (checked = false → pages say "not checked yet").
        ..Default::default()
    }
}

/// Total L2/L3 in KB, like Windows reports. Sums one size per distinct (level, shared_cpu_list)
/// over every cpu's cache dirs, so per-core L2, shared L3 and hybrid E-core clusters all work.
/// A cache without shared_cpu_list counts as private to its cpu.
fn cache_totals(root: &Path) -> (Option<u32>, Option<u32>) {
    let mut inst: BTreeMap<(u32, String), u32> = BTreeMap::new();
    let Ok(cpus) = fs::read_dir(root.join("sys/devices/system/cpu")) else { return (None, None) };
    for cpu in cpus.flatten() {
        let cname = cpu.file_name().to_string_lossy().into_owned();
        if !cname.strip_prefix("cpu").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
            continue;
        }
        let Ok(idxs) = fs::read_dir(cpu.path().join("cache")) else { continue };
        for idx in idxs.flatten() {
            let rel = format!("sys/devices/system/cpu/{cname}/cache/{}", idx.file_name().to_string_lossy());
            let level: Option<u32> = num(root, &format!("{rel}/level"));
            let kb = rd(root, &format!("{rel}/size")).and_then(|s| size_kb(&s));
            let (Some(level @ (2 | 3)), Some(kb)) = (level, kb) else { continue };
            if rd(root, &format!("{rel}/type")).is_some_and(|t| t.eq_ignore_ascii_case("instruction")) {
                continue;
            }
            let who = rd(root, &format!("{rel}/shared_cpu_list")).filter(|s| !s.is_empty()).unwrap_or(cname.clone());
            inst.insert((level, who), kb);
        }
    }
    let total = |l: u32| {
        let v: Vec<u32> = inst.iter().filter(|((lv, _), _)| *lv == l).map(|(_, kb)| *kb).collect();
        (!v.is_empty()).then(|| v.iter().sum())
    };
    (total(2), total(3))
}

fn ram(root: &Path) -> Ram {
    let mem_gb = |key: &str| {
        rd(root, "proc/meminfo")
            .and_then(|t| {
                t.lines().find_map(|l| {
                    let v = l.strip_prefix(key)?.strip_prefix(':')?;
                    v.split_whitespace().next()?.parse::<f64>().ok()
                })
            })
            .map(|kb| round1(kb / 1024.0 / 1024.0))
            .unwrap_or(0.0)
    };
    let mut r = Ram { total_gb: mem_gb("MemTotal"), free_gb: mem_gb("MemAvailable"), ..Ram::default() };
    // ':' is illegal in Windows filenames, so test trees use +dmi_id.
    let Some(udev) = rd(root, "run/udev/data/+dmi:id").or_else(|| rd(root, "run/udev/data/+dmi_id")) else { return r };
    let kv: HashMap<&str, &str> = udev.lines().filter_map(|l| l.strip_prefix("E:")?.split_once('=')).collect();
    r.slots = kv.get("MEMORY_ARRAY_NUM_DEVICES").and_then(|v| v.parse().ok());
    r.smbios_max_gb = kv.get("MEMORY_ARRAY_MAX_CAPACITY").and_then(|v| v.parse::<f64>().ok()).map(|b| b / 1_073_741_824.0);
    for i in 0..64 {
        let get = |f: &str| kv.get(format!("MEMORY_DEVICE_{i}_{f}").as_str()).copied().unwrap_or("");
        if get("PRESENT") == "0" || (get("PRESENT").is_empty() && get("SIZE").is_empty()) {
            continue;
        }
        let ddr = get("TYPE");
        let (form, form_code) = match get("FORM_FACTOR").to_ascii_lowercase().as_str() {
            "sodimm" => ("SODIMM", Some(12)),
            "dimm" => ("DIMM", Some(8)),
            "row of chips" => ("Row of chips", Some(10)),
            "chip" => ("Chip", Some(4)),
            "die" => ("Die", Some(15)),
            _ => (get("FORM_FACTOR"), None),
        };
        r.sticks.push(Stick {
            slot: format!("{} {}", get("BANK_LOCATOR"), get("LOCATOR")).trim().to_string(),
            maker: get("MANUFACTURER").to_string(),
            part: get("PART_NUMBER").to_string(),
            size_gb: get("SIZE").parse::<f64>().map_or(0.0, |b| b / 1_073_741_824.0),
            rated_mhz: get("SPEED_MTS").parse().ok(),
            configured_mhz: get("CONFIGURED_SPEED_MTS").parse().ok(),
            ddr: ddr.to_string(),
            form: form.to_string(),
            form_code,
            type_code: match ddr {
                "DDR3" => Some(24),
                "LPDDR3" => Some(29),
                "DDR4" => Some(26),
                "LPDDR4" => Some(30),
                "DDR5" => Some(34),
                "LPDDR5" => Some(35),
                _ => None,
            },
        });
    }
    r
}

/// First laptop battery (not a peripheral's, scope=Device). None if there isn't one or it reports no capacity.
fn battery(root: &Path) -> Option<Battery> {
    let mut names: Vec<String> = fs::read_dir(root.join("sys/class/power_supply")).ok()?.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    let n = names.into_iter().find(|n| {
        let p = |f: &str| rd(root, &format!("sys/class/power_supply/{n}/{f}")).unwrap_or_default();
        p("type").eq_ignore_ascii_case("battery") && !p("scope").eq_ignore_ascii_case("device")
    })?;
    let f = |k: &str| num::<u64>(root, &format!("sys/class/power_supply/{n}/{k}"));
    // µWh -> mWh, or µAh x µV -> mWh.
    let volt = f("voltage_min_design");
    let (f, volt) = (|k: &str| f(k).filter(|v| *v > 0), volt.filter(|v| *v > 0));
    let mwh = |energy: &str, charge: &str| {
        f(energy).map(|e| e / 1000).filter(|m| *m > 0).or_else(|| f(charge).zip(volt).and_then(|(c, v)| c.checked_mul(v)).map(|x| x / 1_000_000_000)).and_then(|m| u32::try_from(m).ok())
    };
    let (design_mwh, full_mwh) = (mwh("energy_full_design", "charge_full_design"), mwh("energy_full", "charge_full"));
    if design_mwh.is_none() && full_mwh.is_none() {
        return None;
    }
    Some(Battery { design_mwh, full_mwh, cycles: f("cycle_count").filter(|c| *c > 0).and_then(|c| u32::try_from(c).ok()) })
}

#[cfg(test)]
mod tests {
    /// Same laptop, two OSes: the advice must not depend on which OS scanned it.
    #[test]
    fn hp_same_verdicts_on_windows_and_linux() {
        use crate::advisor::{Analysis, analyze};
        let win = crate::spec::parse(include_str!("../tests/fixtures/2021_hp_pavilion_15_ec2.json")).unwrap();
        let lin = super::scan_root(std::path::Path::new("tests/linux/hp_pavilion_15_ec2_ubuntu"));
        let (a, b) = (analyze(&win), analyze(&lin));
        assert_eq!(a.max_ram.value, b.max_ram.value);
        let marks = |x: &Analysis| x.use_cases.iter().map(|u| (u.name, u.now, u.after)).collect::<Vec<_>>();
        assert_eq!(marks(&a), marks(&b));
        assert!(b.findings.iter().any(|f| f.title.contains("8 GB of 20 GB")));
    }

    use super::*;

    fn scan(name: &str) -> Spec {
        scan_root(Path::new(&format!("tests/linux/{name}")))
    }

    fn sticks(s: &Spec) -> Vec<(f64, &str, u32)> {
        s.ram.sticks.iter().map(|x| (x.size_gb, x.ddr.as_str(), x.form_code.unwrap())).collect()
    }

    #[test]
    fn hp_matches_windows_fixture() {
        let s = scan("hp_pavilion_15_ec2_ubuntu");
        let w = parse(include_str!("../tests/fixtures/2021_hp_pavilion_15_ec2.json")).unwrap();
        assert_eq!(s.platform, "linux");
        assert_eq!(s.system.manufacturer, "HP");
        assert_eq!(s.system.model, w.system.model);
        assert_eq!(s.system.chassis_types, w.system.chassis_types);
        assert_eq!(s.system.bios_version, "F.20");
        assert_eq!(s.system.bios_date, "2021-05-12");
        assert_eq!(s.system.os, "Ubuntu 24.04.1 LTS (kernel 6.8.0-45-generic)");
        assert_eq!((s.system.secure_boot, s.system.tpm_present, s.system.is_virtual), (Some(true), Some(true), Some(false)));
        assert_eq!((s.cpu.cores, s.cpu.threads), (w.cpu.cores, w.cpu.threads));
        assert_eq!((s.cpu.l2_kb, s.cpu.l3_kb), (w.cpu.l2_kb, w.cpu.l3_kb));
        assert_eq!(s.cpu.name, w.cpu.name);
        assert_eq!((s.ram.total_gb, s.ram.free_gb), (w.ram.total_gb, w.ram.free_gb));
        assert_eq!((s.ram.slots, s.ram.smbios_max_gb), (w.ram.slots, w.ram.smbios_max_gb));
        assert_eq!(s.ram.sticks.len(), 2);
        for (a, b) in s.ram.sticks.iter().zip(&w.ram.sticks) {
            assert_eq!(
                (&a.slot, &a.maker, &a.part, a.size_gb, a.rated_mhz, a.configured_mhz, &a.ddr, &a.form, a.form_code, a.type_code),
                (&b.slot, &b.maker, &b.part, b.size_gb, b.rated_mhz, b.configured_mhz, &b.ddr, &b.form, b.form_code, b.type_code)
            );
        }
        let b = s.battery.unwrap();
        assert_eq!((b.design_mwh, b.full_mwh, b.cycles), (Some(52500), Some(41268), None));
        assert_eq!(b.full_mwh, w.battery.unwrap().full_mwh);
        // devices come from linux_devices, wired into scan_root
        assert_eq!((s.gpus.len(), s.disks.len(), s.displays.len()), (2, 1, 1));
        assert_eq!(s.disks[0].pcie_gen, w.disks[0].pcie_gen);
        assert!(s.scanned_at.ends_with(" UTC") && s.scanned_at.len() == 20);
    }

    #[test]
    fn thinkpad_uses_product_version() {
        let s = scan("thinkpad_t480");
        assert_eq!((s.system.manufacturer.as_str(), s.system.model.as_str()), ("LENOVO", "ThinkPad T480"));
        assert_eq!(s.system.sku, "LENOVO_MT_20L5_BU_Think_FM_ThinkPad T480");
        assert_eq!((s.cpu.cores, s.cpu.threads), (Some(4), Some(8)));
        assert_eq!((s.cpu.base_mhz, s.cpu.max_mhz), (Some(1600), Some(3400)));
        assert_eq!((s.cpu.l2_kb, s.cpu.l3_kb), (Some(1024), Some(6144)));
        assert_eq!(s.ram.slots, Some(2));
        assert_eq!(s.ram.smbios_max_gb, Some(32.0));
        assert_eq!(sticks(&s), vec![(8.0, "DDR4", 12)]);
        assert_eq!(s.ram.sticks[0].rated_mhz, Some(2400));
        // first battery (BAT0) wins
        let b = s.battery.unwrap();
        assert_eq!((b.design_mwh, b.full_mwh, b.cycles), (Some(24000), Some(20100), Some(312)));
    }

    #[test]
    fn xps_lpddr4_row_of_chips() {
        let s = scan("xps13_9310");
        assert_eq!(s.system.manufacturer, "Dell Inc.");
        assert_eq!(s.system.chassis_types, vec![10]);
        assert_eq!(s.ram.slots, Some(1));
        assert_eq!(sticks(&s), vec![(16.0, "LPDDR4", 10)]);
        assert_eq!((s.ram.sticks[0].form.as_str(), s.ram.sticks[0].type_code), ("Row of chips", Some(30)));
        assert_eq!(s.battery.unwrap().design_mwh, Some(52000));
    }

    #[test]
    fn desktop_5600x() {
        let s = scan("desktop_5600x_rx6600");
        assert_eq!(s.system.chassis_types, vec![3]);
        assert_eq!((s.cpu.cores, s.cpu.threads), (Some(6), Some(12)));
        assert_eq!((s.cpu.l2_kb, s.cpu.l3_kb), (Some(3072), Some(32768)));
        assert_eq!((s.ram.total_gb, s.ram.slots, s.ram.smbios_max_gb), (31.3, Some(4), Some(128.0)));
        assert_eq!(sticks(&s), vec![(16.0, "DDR4", 8), (16.0, "DDR4", 8)]);
        assert_eq!(s.ram.sticks[1].slot, "BANK 2 DIMM_B1");
        assert_eq!(s.ram.sticks[0].configured_mhz, Some(3600));
        assert!(s.battery.is_none());
        assert_eq!(s.trim_enabled, None);
    }

    #[test]
    fn desktop_12700k_hybrid_and_secureboot_off() {
        let s = scan("desktop_12700k_rtx3060");
        assert_eq!((s.cpu.cores, s.cpu.threads), (Some(12), Some(20)));
        assert_eq!((s.cpu.l2_kb, s.cpu.l3_kb), (Some(8 * 1280 + 2048), Some(25600)));
        assert_eq!(sticks(&s), vec![(16.0, "DDR5", 8), (16.0, "DDR5", 8)]);
        assert_eq!(s.ram.sticks[0].type_code, Some(34));
        assert_eq!(s.system.secure_boot, Some(false));
        assert_eq!(s.system.tpm_present, Some(false));
        assert_eq!(s.system.os, "Debian GNU/Linux 12 (bookworm) (kernel 6.1.0-25-amd64)");
    }

    #[test]
    fn framework_charge_battery() {
        let s = scan("framework13_7840u");
        assert_eq!(s.system.manufacturer, "Framework");
        // product_version "AB" is only used for LENOVO
        assert_eq!(s.system.model, "Laptop 13 (AMD Ryzen 7040Series)");
        assert_eq!((s.cpu.cores, s.cpu.threads), (Some(8), Some(16)));
        assert_eq!(sticks(&s), vec![(16.0, "DDR5", 12), (16.0, "DDR5", 12)]);
        assert_eq!(s.ram.smbios_max_gb, Some(96.0));
        let b = s.battery.unwrap();
        assert_eq!((b.design_mwh, b.full_mwh, b.cycles), (Some(45276), Some(42157), Some(41)));
    }

    #[test]
    fn minipc_n100() {
        let s = scan("minipc_n100");
        assert_eq!(s.system.chassis_types, vec![35]);
        assert_eq!((s.cpu.cores, s.cpu.threads), (Some(4), Some(4)));
        assert_eq!((s.cpu.l2_kb, s.cpu.l3_kb), (Some(2048), Some(6144)));
        assert_eq!((s.ram.slots, sticks(&s)), (Some(1), vec![(16.0, "DDR5", 12)]));
    }

    #[test]
    fn sata_desktop_trim() {
        let s = scan("desktop_sata_hdd_usb");
        assert_eq!(s.trim_enabled, Some(true));
        assert_eq!((s.cpu.cores, s.cpu.threads), (Some(6), Some(6)));
        assert_eq!((s.cpu.l2_kb, s.cpu.l3_kb), (Some(1536), Some(9216)));
        assert_eq!((s.ram.slots, sticks(&s)), (Some(4), vec![(8.0, "DDR4", 8), (8.0, "DDR4", 8)]));
        assert_eq!(s.system.tpm_present, None);
    }

    #[test]
    fn no_udev_memory_gives_no_sticks() {
        let s = scan("no_udev_memory");
        assert!(s.ram.sticks.is_empty());
        assert_eq!(s.ram.slots, None);
        assert_eq!(s.ram.smbios_max_gb, None);
        assert_eq!(s.ram.total_gb, 15.5);
        assert_eq!(s.system.is_virtual, Some(false));
    }

    #[test]
    fn wsl_is_virtual_and_sparse() {
        let s = scan("wsl_vm");
        assert_eq!(s.system.is_virtual, Some(true));
        assert_eq!(s.system.manufacturer, "");
        assert_eq!(s.system.model, "");
        assert!(s.system.chassis_types.is_empty());
        assert_eq!(s.system.os, "Kali GNU/Linux Rolling (kernel 6.18.58.1-microsoft-standard-WSL2)");
        assert_eq!((s.cpu.cores, s.cpu.threads), (None, Some(4)));
        assert!(s.battery.is_none()); // BAT1 has only `capacity`
        assert_eq!((s.system.secure_boot, s.system.tpm_present), (None, None));
        assert_eq!(s.platform, "linux");
    }

    #[test]
    fn garbled_files_do_not_panic() {
        let root = std::env::temp_dir().join(format!("rigcheck_garbled_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let junk: &[u8] = &[0xff, 0xfe, 0x00, 0x80, b'=', b'\n', 0xc3];
        let put = |rel: &str, b: &[u8]| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b).unwrap();
        };
        for f in ["sys_vendor", "product_name", "product_version", "bios_date", "chassis_type"] {
            put(&format!("sys/class/dmi/id/{f}"), junk);
        }
        put("sys/class/dmi/id/bios_date", b"13/");
        put("etc/os-release", junk);
        put("proc/sys/kernel/osrelease", junk);
        put("proc/cpuinfo", b"processor\t: x\nmodel name\ncore id\t: \xff\nflags");
        put("proc/meminfo", b"MemTotal: lots kB\nMemAvailable:");
        put("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", &[6, 0]);
        put("sys/devices/system/cpu/cpu0/cpufreq/base_frequency", junk);
        put("sys/devices/system/cpu/cpu0/cache/index2/size", b"12Q");
        put("sys/devices/system/cpu/cpu0/cache/index2/level", b"2");
        put("run/udev/data/+dmi_id", b"E:MEMORY_ARRAY_NUM_DEVICES=two\nE:MEMORY_DEVICE_0_PRESENT=1\nE:MEMORY_DEVICE_0_SIZE=\xff\nE:MEMORY_DEVICE_1_FORM_FACTOR=\nnot a line");
        put("sys/class/power_supply/BAT0/type", b"Battery");
        put("sys/class/power_supply/BAT0/energy_full_design", junk);
        put("sys/class/power_supply/BAT0/charge_full_design", b"99");
        put("sys/class/power_supply/BAT0/cycle_count", b"-5");
        let s = scan_root(&root);
        assert_eq!(s.platform, "linux");
        assert_eq!(s.system.secure_boot, None);
        assert_eq!(s.ram.total_gb, 0.0);
        assert_eq!(s.cpu.l2_kb, None);
        let _ = std::fs::remove_dir_all(&root);
        // and a root that does not exist at all
        assert_eq!(scan_root(Path::new("tests/linux/__nope__")).platform, "linux");
    }

    pub(crate) fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap().flatten() {
            let t = to.join(e.file_name());
            if e.path().is_dir() { copy_tree(&e.path(), &t) } else { std::fs::copy(e.path(), t).unwrap(); }
        }
    }

    #[test]
    fn xps_without_udev_has_no_ram_upgrade_advice() {
        let r = std::env::temp_dir().join(format!("rigcheck_xps_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        copy_tree(Path::new("tests/linux/xps13_9310"), &r);
        std::fs::remove_file(r.join("run/udev/data/+dmi_id")).unwrap();
        let s = scan_root(&r);
        let _ = std::fs::remove_dir_all(&r);
        assert!(s.ram.sticks.is_empty());
        let a = crate::advisor::analyze(&s);
        assert!(a.use_cases.iter().all(|u| !u.reason.contains("upgrade RAM")), "{:?}", a.use_cases.iter().map(|u| &u.reason).collect::<Vec<_>>());
        assert!(a.use_cases.iter().all(|u| !u.reason.contains("15.5")));
        assert_eq!(crate::advisor::installed_ram(&s), 16.0);
    }

    #[test]
    fn battery_zero_values_and_overflow() {
        let root = std::env::temp_dir().join(format!("rigcheck_bat_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let put = |rel: &str, b: &str| {
            let p = root.join("sys/class/power_supply/BAT0").join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b).unwrap();
        };
        put("type", "Battery");
        put("energy_full_design", "0");
        put("energy_full", "0");
        put("charge_full_design", "4000000");
        put("charge_full", "3000000");
        put("voltage_min_design", "11400000");
        let b = battery(&root).unwrap();
        assert_eq!((b.design_mwh, b.full_mwh), (Some(45600), Some(34200)));
        put("charge_full_design", &u64::MAX.to_string());
        let b = battery(&root).unwrap(); // must not overflow-panic
        assert_eq!((b.design_mwh, b.full_mwh), (None, Some(34200)));
        let _ = std::fs::remove_dir_all(&root);
    }
}
