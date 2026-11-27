//! If/else rules: Spec + parts tables -> findings, limits, use-case verdicts, pages.
use crate::cpu_db::{classify_cpu, CpuFamily};
use crate::gpu_db::{classify_gpu, is_fallback_name};
use crate::knowledge::*;
use crate::spec::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Read from the machine itself.
    Hardware,
    /// The per-model table (e.g. HP Pavilion 15-ec2).
    ModelDb,
    /// CPU/GPU family tables (cpu_db / gpu_db).
    PartsDb,
    Estimate,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Hardware => "",
            Source::ModelDb => "from model database",
            Source::PartsDb => "from parts database",
            Source::Estimate => "estimate",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    Good,
    Limited,
    Upgrade,
    No,
}

impl Mark {
    pub fn icon(self) -> &'static str {
        match self {
            Mark::Good => "✅ Good",
            Mark::Limited => "⚠ Limited",
            Mark::Upgrade => "⬆ After upgrade",
            Mark::No => "❌ Not suitable",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub severity: Severity,
    /// Which page family it belongs to (the Upgrade plan only lists Hardware).
    pub kind: Kind,
    /// Hardware: the part ("RAM", "Storage"…). Security/Speed: the area ("Network", "Startup"…).
    pub part: &'static str,
    pub title: String,
    pub detail: String,
    pub action: String,
    pub buy: Vec<String>,
    pub alternatives: Vec<(String, String)>,
    pub dont_buy: Vec<String>,
    /// A Windows settings link the UI can open for this fix (e.g. "ms-settings:startupapps").
    pub settings: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Hardware,
    Security,
    Speed,
}

#[derive(Clone, Debug)]
pub struct Limit {
    pub value: String,
    pub source: Source,
}

#[derive(Clone, Debug)]
pub struct UseVerdict {
    pub name: &'static str,
    pub software: &'static str,
    pub now: Mark,
    pub after: Mark,
    pub reason: String,
    /// How this runs on Linux; Some only when the scan is from Linux.
    pub linux_note: Option<&'static str>,
}

#[derive(Clone, Debug)]
pub enum Block {
    Kv(String, String, Source),
    Note(Severity, String),
    Table(Vec<String>, Vec<Vec<String>>),
    /// A button that opens a settings page (label, URI like "ms-settings:startupapps" or "windowsdefender:").
    Settings(String, &'static str),
}

#[derive(Clone, Debug)]
pub struct Page {
    pub title: &'static str,
    pub warn: bool,
    pub blocks: Vec<Block>,
}

#[derive(Clone, Debug)]
#[cfg_attr(not(test), allow(dead_code))] // the UI reads pages; tests read the rest
pub struct Analysis {
    pub findings: Vec<Finding>,
    pub max_ram: Limit,
    pub use_cases: Vec<UseVerdict>,
    pub pages: Vec<Page>,
}

// ---------- lookups ----------

fn is_linux(s: &Spec) -> bool {
    s.platform == "linux"
}

/// VM or WSL: the hardware seen is the guest's, so buy/upgrade advice would be wrong.
fn is_vm(s: &Spec) -> bool {
    s.system.is_virtual == Some(true)
}

fn find<'a, T>(table: &'a [T], key: &str, pat: impl Fn(&T) -> &str) -> Option<&'a T> {
    let k = key.to_lowercase();
    table.iter().find(|t| k.contains(pat(t)))
}

fn machine(s: &Spec) -> Option<&'static MachineInfo> {
    find(MACHINES, &s.system.model, |m| m.pattern)
}

fn cpu(s: &Spec) -> Option<CpuFamily> {
    classify_cpu(&s.cpu.name)
}

const TIER_NAMES: [&str; 6] = ["", "Integrated", "Entry", "Mid-range", "Upper mid-range", "High-end"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Laptop,
    AllInOne,
    MiniPc,
    Desktop,
    Unknown,
}

/// From SMBIOS chassis type, never from "has a battery" (a USB UPS looks like one).
fn form(s: &Spec) -> Form {
    for c in &s.system.chassis_types {
        match c {
            8 | 9 | 10 | 14 | 30 | 31 | 32 => return Form::Laptop,
            13 => return Form::AllInOne,
            35 | 36 => return Form::MiniPc,
            3 | 4 | 5 | 6 | 7 | 15 | 16 | 17 | 23 | 24 => return Form::Desktop,
            _ => {}
        }
    }
    // Old scans without chassis data: the model table only knows laptops.
    if machine(s).is_some() {
        return Form::Laptop;
    }
    // Chassis said "Other"/"Unknown"/nothing: read the memory. Plain DIMMs mean a desktop;
    // SODIMM or soldered memory plus a battery means a laptop.
    let st = &s.ram.sticks;
    if !st.is_empty() && st.iter().all(|x| x.form.eq_ignore_ascii_case("DIMM") || x.form_code == Some(8)) {
        Form::Desktop
    } else if !st.is_empty() && s.battery.is_some() && st.iter().all(|x| stick_soldered(x) || x.form.eq_ignore_ascii_case("SODIMM") || x.form_code == Some(12)) {
        Form::Laptop
    } else {
        Form::Unknown
    }
}

/// "laptop", "mini PC", ... for the report.
pub fn form_name(s: &Spec) -> &'static str {
    form_word(form(s))
}

/// Low-profile / small-form-factor desktop chassis: a new card must fit.
fn low_profile(s: &Spec) -> bool {
    s.system.chassis_types.iter().any(|c| matches!(c, 4 | 15 | 16))
}

fn form_word(f: Form) -> &'static str {
    match f {
        Form::Laptop => "laptop",
        Form::AllInOne => "all-in-one",
        Form::MiniPc => "mini PC",
        Form::Desktop => "desktop",
        Form::Unknown => "machine",
    }
}

/// Laptop, all-in-one and mini PC: CPU and GPU are fixed (ponytail: some mini PCs have a socketed CPU).
/// A battery inside the machine (not a UPS on a desktop).
pub fn internal_battery(s: &Spec) -> bool {
    s.battery.is_some() && matches!(form(s), Form::Laptop | Form::Unknown)
}

fn parts_fixed(f: Form) -> bool {
    matches!(f, Form::Laptop | Form::AllInOne | Form::MiniPc)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Solder {
    No,
    Mixed,
    All,
    Unknown,
}

fn stick_soldered(st: &Stick) -> bool {
    // WMI FormFactor = SMBIOS form factor - 1: Chip 4, Row of chips 10, Die 15 (SODIMM is 12, DIMM 8).
    let (d, f) = (st.ddr.to_uppercase(), st.form.to_uppercase());
    d.starts_with("LPDDR") || matches!(f.as_str(), "CHIP" | "ROW OF CHIPS" | "DIE") || matches!(st.form_code, Some(4 | 10 | 15))
}

/// Soldered when sticks say so, or the CPU carries its own memory (Lunar Lake).
/// ponytail: Mixed (some soldered + a socketed stick) skips channel and buy advice,
/// only the socketed stick(s) count as upgradeable.
fn solder(s: &Spec) -> Solder {
    if cpu(s).is_some_and(|c| c.on_package_mem) {
        return Solder::All;
    }
    // No stick data (old systemd, no root): can't tell soldered from socketed, so promise nothing.
    if s.ram.sticks.is_empty() {
        return Solder::Unknown;
    }
    let n = s.ram.sticks.iter().filter(|x| stick_soldered(x)).count();
    if n == 0 {
        Solder::No
    } else if n == s.ram.sticks.len() {
        Solder::All
    } else {
        Solder::Mixed
    }
}

fn stick_maker(st: &Stick) -> String {
    if !st.maker.is_empty() && !st.maker.eq_ignore_ascii_case("unknown") {
        return st.maker.clone();
    }
    let p = st.part.to_lowercase();
    RAM_MAKERS.iter().find(|(pre, _)| p.starts_with(pre)).map_or("not available".into(), |(_, m)| m.to_string())
}

/// "HP Pavilion …", not "HP HP Pavilion …" when the model already names the maker.
pub fn machine_name(s: &Spec) -> String {
    let (mk, md) = (s.system.manufacturer.trim(), s.system.model.trim());
    if md.to_lowercase().starts_with(&mk.to_lowercase()) { md.to_string() } else { format!("{mk} {md}").trim().to_string() }
}

fn gb(x: f64) -> String {
    if x.fract().abs() < 0.05 { format!("{x:.0} GB") } else { format!("{x:.1} GB") }
}

fn opt<T: std::fmt::Display>(v: Option<T>, unit: &str) -> String {
    v.map_or("not available".into(), |v| format!("{v}{unit}"))
}

/// 512 KB below 1 MB, one decimal above (7.5 MB), whole numbers stay whole (16 MB).
fn cache_str(kb: Option<u32>) -> String {
    match kb {
        None => "not available".into(),
        Some(k) if k < 1024 => format!("{k} KB"),
        Some(k) => {
            let m = k as f64 / 1024.0;
            if m.fract().abs() < 0.05 { format!("{m:.0} MB") } else { format!("{m:.1} MB") }
        }
    }
}

pub fn installed_ram(s: &Spec) -> f64 {
    let sum: f64 = s.ram.sticks.iter().map(|x| x.size_gb).sum();
    if sum > 0.0 { sum } else { estimated_ram(s) }
}

/// No stick data: MemTotal is a bit below the installed size (firmware/iGPU reserve), so round up to the next even GB.
fn estimated_ram(s: &Spec) -> f64 {
    (s.ram.total_gb / 2.0).ceil() * 2.0
}

fn ram_is_estimate(s: &Spec) -> bool {
    s.ram.sticks.iter().all(|x| x.size_gb <= 0.0)
}

/// Model table → ModelDb; soldered → what's installed (Hardware); else min(SMBIOS, CPU) → Estimate.
fn max_ram_gb(s: &Spec) -> (Option<f64>, Source) {
    if let Some(m) = machine(s) {
        return (Some(m.ram_max_gb as f64), Source::ModelDb);
    }
    if solder(s) == Solder::All {
        return (Some(installed_ram(s)), Source::Hardware);
    }
    let c = cpu(s).map(|c| c.max_mem_gb as f64);
    // Firmware often reports a bogus 2048 GB; without a CPU limit to cross-check, stop at 128 GB.
    let v = match (s.ram.smbios_max_gb, c) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a.min(128.0)),
        (None, b) => b,
    };
    (v, Source::Estimate)
}

/// Total RAM after the best possible RAM upgrade.
/// ponytail: Mixed counts the soldered part + 32 GB per socketed slot (biggest common SODIMM), capped at max.
fn ram_target(s: &Spec) -> f64 {
    let now = installed_ram(s);
    let max = max_ram_gb(s).0;
    let t = match solder(s) {
        Solder::All | Solder::Unknown => now,
        Solder::No => max.unwrap_or(now),
        Solder::Mixed => {
            let sold: f64 = s.ram.sticks.iter().filter(|x| stick_soldered(x)).map(|x| x.size_gb).sum();
            let n = s.ram.sticks.iter().filter(|x| !stick_soldered(x)).count() as f64;
            max.map_or(now, |m| m.min(sold + n * 32.0))
        }
    };
    t.max(now)
}

// ---------- use cases ----------

/// `None` = the scan couldn't read it; that check is skipped, never failed.
#[derive(Clone, Copy)]
struct Caps {
    ram: f64,
    vram: Option<f64>,
    /// None = a GPU the tables don't know: the class check is skipped.
    tier: Option<u8>,
    cuda: bool,
    cores: Option<u32>,
    dgpu: bool,
    low_profile: bool,
}

/// Integrated GPUs share system RAM and Windows reports a tiny (or odd) VRAM figure,
/// so their VRAM counts as min(RAM / 2, 4 GB). Dedicated GPUs use the reported VRAM.
fn caps(s: &Spec) -> Caps {
    let ram = installed_ram(s);
    let shared = (ram / 2.0).min(4.0);
    let g: Vec<(Option<f64>, u8, bool)> = s.gpus.iter().map(|g| {
        let c = classify_gpu(&g.name);
        (if c.dedicated { g.vram_gb } else { Some(shared) }, c.tier, c.cuda)
    }).collect();
    Caps {
        ram,
        vram: g.iter().filter_map(|x| x.0).reduce(f64::max),
        tier: if s.gpus.iter().any(|g| !classify_gpu(&g.name).known) { None } else { Some(g.iter().map(|x| x.1).max().unwrap_or(1)) },
        cuda: g.iter().any(|x| x.2),
        cores: s.cpu.cores,
        dgpu: s.gpus.iter().any(|g| classify_gpu(&g.name).dedicated),
        low_profile: low_profile(s),
    }
}

/// Every way `c` falls short of `r`; empty = meets it.
fn shortfalls(c: &Caps, r: &Req) -> Vec<String> {
    let mut out = vec![];
    if c.ram < r.ram_gb - 0.5 {
        out.push(format!("RAM {} < {}", gb(c.ram), gb(r.ram_gb)));
    }
    let vram_ok = c.vram.is_none_or(|v| v >= r.vram_gb - 0.25) || r.or_ram_gb.is_some_and(|x| c.ram >= x - 0.5);
    if !vram_ok {
        let v = gb(c.vram.unwrap_or(0.0));
        match r.or_ram_gb {
            Some(x) => out.push(format!("VRAM {v} < {} (or RAM >= {})", gb(r.vram_gb), gb(x))),
            None => out.push(format!("VRAM {v} < {}", gb(r.vram_gb))),
        }
    }
    if let Some(t) = c.tier.filter(|&t| t < r.gpu_tier) {
        out.push(format!("GPU class {} < {}", TIER_NAMES[t as usize], TIER_NAMES[r.gpu_tier as usize]));
    }
    if r.cuda && !c.cuda {
        out.push("needs an NVIDIA GPU (CUDA)".into());
    }
    if let Some(n) = c.cores.filter(|&n| n < r.cores) {
        out.push(format!("CPU cores {n} < {}", r.cores));
    }
    out
}

const RAM_STEPS: [f64; 6] = [8.0, 16.0, 32.0, 64.0, 96.0, 128.0];

/// Smallest standard RAM size above `c.ram` (never above `up`) that makes `c` meet `r`.
fn smallest_ram(c: &Caps, up: f64, r: &Req) -> Option<f64> {
    let (mut c, now) = (*c, c.ram);
    RAM_STEPS.iter().copied().filter(|&t| t > now && t < up - 0.5).chain([up]).find(|&t| {
        c.ram = t;
        shortfalls(&c, r).is_empty()
    })
}

/// The upgrade that makes `now` meet `r`, or None if no allowed upgrade does.
/// RAM first (only if the machine can take more, and only up to the size the use case needs);
/// desktops may then add or swap a GPU, named with the VRAM/class the use case needs.
fn upgrade_for(now: &Caps, up_ram: f64, can_gpu: bool, r: &Req) -> Option<String> {
    if up_ram > now.ram {
        if let Some(t) = smallest_ram(now, up_ram, r) {
            return Some(format!("upgrade RAM to {}", gb(t)));
        }
    }
    if !can_gpu {
        return None;
    }
    let mut c = *now;
    c.ram = c.ram.max(up_ram);
    c.vram = Some(c.vram.unwrap_or(0.0).max(r.vram_gb));
    c.tier = c.tier.map(|t| t.max(r.gpu_tier));
    c.cuda |= r.cuda;
    if !shortfalls(&c, r).is_empty() {
        return None; // e.g. too few CPU cores: a GPU won't help
    }
    let mut parts = vec![];
    if now.ram < r.ram_gb - 0.5 {
        let with_gpu = Caps { ram: now.ram, ..c };
        parts.push(format!("upgrade RAM to {}", gb(smallest_ram(&with_gpu, c.ram, r).unwrap_or(c.ram))));
    }
    let class = if r.gpu_tier > 1 { format!(" ({} class or better)", TIER_NAMES[r.gpu_tier as usize].to_lowercase()) } else { String::new() };
    let nv = r.cuda && !now.cuda;
    let low = if now.low_profile { "; check it fits (low-profile case)" } else { "" };
    if now.dgpu {
        let vram = if r.vram_gb > 0.0 { format!(" that has ≥ {} VRAM", gb(r.vram_gb)) } else { String::new() };
        parts.push(format!("replace the GPU with {}{vram}{class}; check the power supply{low}", if nv { "an NVIDIA GPU" } else { "one" }));
    } else {
        let vram = if r.vram_gb > 0.0 { format!(" with ≥ {} VRAM", gb(r.vram_gb)) } else { String::new() };
        parts.push(format!("add a {}GPU{vram}{class}; check the power supply{low}", if nv { "NVIDIA " } else { "" }));
    }
    Some(parts.join(" + "))
}

fn use_cases(s: &Spec) -> Vec<UseVerdict> {
    let now = caps(s);
    let up_ram = if is_vm(s) { now.ram } else { ram_target(s).max(now.ram) };
    let f = form(s);
    let vm = is_vm(s);
    let mut fixed = String::new();
    if vm {
        // ponytail: in a VM nothing is upgradeable here, so "after" = "now"
    } else if solder(s) == Solder::All {
        fixed += "; RAM is soldered, can't be upgraded";
    }
    if parts_fixed(f) && !vm {
        fixed += &format!("; GPU/CPU can't be upgraded in this {}", form_word(f));
    }
    USE_CASES.iter().map(|uc| {
        let (rec, min) = (shortfalls(&now, &uc.rec), shortfalls(&now, &uc.min));
        let now_mark = if rec.is_empty() { Mark::Good } else if min.is_empty() { Mark::Limited } else { Mark::No };
        let can_gpu = f == Form::Desktop && !vm;
        let (after, reason) = if now_mark == Mark::Good {
            (Mark::Good, "Meets the recommended spec".to_string())
        } else if let Some(fx) = upgrade_for(&now, up_ram, can_gpu, &uc.rec) {
            (Mark::Upgrade, format!("{}; {fx} → recommended", rec.join(", ")))
        } else if now_mark == Mark::Limited {
            (Mark::Limited, format!("Below recommended: {}{fixed}", rec.join(", ")))
        } else if let Some(fx) = upgrade_for(&now, up_ram, can_gpu, &uc.min) {
            (Mark::Upgrade, format!("{}; {fx} → usable", min.join(", ")))
        } else {
            (Mark::No, format!("{}{fixed}", min.join(", ")))
        };
        UseVerdict { name: uc.name, software: uc.software, now: now_mark, after, reason, linux_note: is_linux(s).then_some(uc.linux) }
    }).collect()
}

// ---------- findings ----------

/// Word-boundary match of a name against `needle` (both lower case; the needle may be several
/// words that must match consecutive alphanumeric tokens of `hay`). "riot" is not "patriot".
/// ponytail: words under 4 letters must equal a token, up to 6 letters must start one, longer ones may sit
/// inside one ("wireguard" in "wireguardtunnel"). Misses a short product glued mid-word; add its full name.
pub(crate) fn has_word(hay: &str, needle: &str) -> bool {
    let toks: Vec<&str> = hay.split(|c: char| !c.is_alphanumeric()).filter(|t| !t.is_empty()).collect();
    let words: Vec<&str> = needle.split(|c: char| !c.is_alphanumeric()).filter(|t| !t.is_empty()).collect();
    if words.is_empty() || toks.len() < words.len() {
        return false;
    }
    toks.windows(words.len()).any(|w| {
        w.iter().zip(&words).all(|(t, n)| if n.len() < 4 { t == n } else if n.len() < 7 { t.starts_with(n) } else { t.contains(n) })
    })
}

pub(crate) fn finding(severity: Severity, part: &'static str, title: String) -> Finding {
    Finding { severity, kind: Kind::Hardware, part, title, detail: String::new(), action: String::new(), buy: vec![], alternatives: vec![], dont_buy: vec![], settings: None }
}

fn alts(list: &[Alt]) -> Vec<(String, String)> {
    list.iter().map(|a| (a.model.to_string(), a.meaning.to_string())).collect()
}

/// The stick's form for display: "Unknown" (code 0) says nothing, so it is dropped.
fn stick_form(x: &Stick) -> &str {
    if x.form.eq_ignore_ascii_case("unknown") { "" } else { x.form.as_str() }
}

/// The one DDR generation the CPU takes for socketed memory ("DDR4-2400 / LPDDR3-2133" -> DDR4); None if it names several or only LPDDR.
fn cpu_ddr(s: &Spec) -> Option<String> {
    let mut g: Vec<&str> = cpu(s)?.mem_type.split(" / ").filter(|x| !x.starts_with("LPDDR")).filter_map(|x| x.split('-').next()).collect();
    g.sort();
    g.dedup();
    if g.len() == 1 { Some(g[0].to_string()) } else { None }
}

/// "DDR4-3200 SODIMM (260-pin, 1.2 V)" from the model table, else built from the first socketed stick.
fn ram_type(s: &Spec) -> String {
    if let Some(m) = machine(s) {
        return m.ram_type.to_string();
    }
    let st = s.ram.sticks.iter().find(|x| !stick_soldered(x)).or(s.ram.sticks.first());
    let t = st.map_or(String::new(), |x| {
        // Stick doesn't say its DDR generation: take the CPU's if it names exactly one; else leave it out.
        let ddr = if x.ddr.is_empty() { cpu_ddr(s).unwrap_or_default() } else { x.ddr.clone() };
        let rate = x.rated_mhz.filter(|&r| r > 0 && !ddr.is_empty()).map_or(String::new(), |r| format!("-{r}"));
        format!("{ddr}{rate} {}", stick_form(x)).trim().to_string()
    });
    if t.is_empty() { cpu(s).map_or(String::new(), |c| c.mem_type.to_string()) } else { t }
}

/// "DDR4" / "DDR5" the board takes (never LPDDR: that's soldered).
fn ddr_gen(s: &Spec) -> Option<&'static str> {
    let t = ram_type(s).to_uppercase();
    if t.contains("LPDDR") {
        return None;
    }
    ["DDR5", "DDR4"].into_iter().find(|g| t.contains(g))
}

/// "SODIMM" (laptop-like) or "DIMM" (desktop). When the stick doesn't say, guess from the chassis.
fn form_kind(s: &Spec) -> Option<&'static str> {
    let t = ram_type(s).to_uppercase();
    if t.contains("SODIMM") {
        Some("SODIMM")
    } else if t.contains("DIMM") {
        Some("DIMM")
    } else {
        match form(s) {
            Form::Desktop => Some("DIMM"),
            Form::Laptop | Form::AllInOne | Form::MiniPc => Some("SODIMM"),
            Form::Unknown => None,
        }
    }
}

/// Speed the installed sticks run at (configured), else the lower of their rating and the CPU's DDR rating.
fn ram_speed(s: &Spec) -> Option<u32> {
    let socketed = || s.ram.sticks.iter().filter(|x| !stick_soldered(x));
    if let Some(c) = socketed().filter_map(|x| x.configured_mhz).filter(|&c| c > 0).max() {
        return Some(c);
    }
    let rated = socketed().filter_map(|x| x.rated_mhz).filter(|&r| r > 0).max();
    let cpu_speed = cpu(s).zip(ddr_gen(s)).and_then(|(c, g)| {
        c.mem_type.split(" / ").find_map(|seg| seg.strip_prefix(g)?.strip_prefix('-')?.parse::<u32>().ok())
    });
    match (rated, cpu_speed) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Buy list for one stick size; the machine's own model (if listed) comes first.
fn ram_alts(s: &Spec, size: f64) -> Vec<(String, String)> {
    let (Some(ddr), Some(form)) = (ddr_gen(s), form_kind(s)) else { return vec![] };
    let Some(g) = RAM_ALTS.iter().find(|g| g.ddr == ddr && g.form == form && (g.gb as f64 - size).abs() < 0.1) else { return vec![] };
    let mut v: Vec<(String, String)> = g.list.iter().map(|a| {
        let own = s.ram.sticks.iter().any(|x| x.part.trim().len() >= 6 && a.model.to_uppercase().contains(&x.part.trim().to_uppercase()));
        let meaning = if own { format!("{}; same model as a stick already in this machine, the safest dual-channel match", a.meaning) } else { a.meaning.to_string() };
        (a.model.to_string(), meaning)
    }).collect();
    v.sort_by_key(|(_, m)| !m.contains("same model as a stick"));
    v
}

fn ram_dont_buy(s: &Spec) -> Vec<String> {
    let mut v = vec![];
    match form_kind(s) {
        Some("SODIMM") => v.push("Desktop DIMM sticks: they don't fit".to_string()),
        Some(_) => v.push("Laptop SODIMM sticks: they don't fit".to_string()),
        None => {}
    }
    if let Some(g) = ddr_gen(s) {
        v.push(format!("Sticks of another DDR generation: they don't fit (this machine takes {g})"));
    }
    // Only where there is no XMP/EXPO to run faster sticks above the board's speed.
    if let Some(x) = ram_speed(s).filter(|_| parts_fixed(form(s))) {
        v.push(format!("Sticks faster than {x} MT/s: they will run at {x} anyway"));
    }
    v
}

/// sys/class/dmi/id had something (a VM or container often has nothing).
fn has_dmi(s: &Spec) -> bool {
    let y = &s.system;
    [&y.manufacturer, &y.model, &y.bios_version, &y.bios_date, &y.sku].iter().any(|x| !x.is_empty())
}

fn no_sticks_linux(s: &Spec) -> bool {
    is_linux(s) && s.ram.sticks.is_empty()
}

fn ram_findings(s: &Spec) -> Vec<Finding> {
    let total = installed_ram(s);
    let sold = solder(s);
    let mut out = vec![];
    // Linux without root can't read the sticks: no slot/channel/buy advice from guesses.
    if sold == Solder::Unknown {
        return out;
    }
    if sold == Solder::All {
        if total < 15.5 {
            let mut x = finding(Severity::Medium, "RAM", format!("Only {} RAM (soldered)", gb(total)));
            x.detail = "16 GB is the comfortable minimum for a browser, an IDE and a VM or two today.".into();
            x.action = "The RAM is soldered to the board: it can't be upgraded. Choose a machine with more RAM next time.".into();
            out.push(x);
        }
        return out;
    }
    if sold == Solder::Mixed {
        let mut x = finding(Severity::Info, "RAM", "Part of the RAM is soldered".into());
        x.detail = "Only the socketed stick(s) can be changed; the soldered part stays. Channel-mode and buy advice is skipped for this layout.".into();
        out.push(x);
        if total < 15.5 {
            let mut x = finding(Severity::Medium, "RAM", format!("Only {} RAM", gb(total)));
            x.action = "Replace the socketed stick with a bigger one (the soldered part can't change).".into();
            out.push(x);
        }
        return out;
    }
    let st = &s.ram.sticks;
    let slots = machine(s).map(|m| m.ram_slots).or(s.ram.slots).unwrap_or(st.len() as u32);
    let ty = ram_type(s);
    let max = max_ram_gb(s).0;
    let fits = |t: f64| max.is_none_or(|m| t <= m + 0.5);
    let mut f = None;
    let mut after = total; // RAM once the step below is done
    let mut stepped = false;
    if st.len() == 2 && (st[0].size_gb - st[1].size_gb).abs() > 0.1 {
        let (small, big) = (st[0].size_gb.min(st[1].size_gb), st[0].size_gb.max(st[1].size_gb));
        let mut x = finding(Severity::High, "RAM", format!("Flex mode: only {} of {} runs dual-channel", gb(2.0 * small), gb(small + big)));
        x.detail = "The sticks have different sizes, so the memory above the smaller stick runs single-channel at half bandwidth. An integrated GPU borrows system RAM, so graphics slow down too.".into();
        if fits(2.0 * big) {
            x.action = format!("Replace the {} stick with a {} one → {} fully dual-channel.", gb(small), gb(big), gb(2.0 * big));
            x.buy = vec![format!("1 × {} {ty}", gb(big))];
            f = Some((x, big));
            after = 2.0 * big;
        } else {
            x.action = format!("Doubling the {} stick would pass the {} maximum; use two equal sticks that add up to at most that.", gb(big), gb(max.unwrap_or(0.0)));
            f = Some((x, 0.0));
        }
    } else if st.len() == 1 && slots > 1 {
        let size = st[0].size_gb;
        let mut x = finding(Severity::High, "RAM", format!("Single channel: one stick, {} slot(s) empty", slots - 1));
        x.detail = "With one stick the CPU uses half its memory bandwidth.".into();
        if fits(2.0 * size) {
            x.action = format!("Add a matching {} stick → {} dual-channel.", gb(size), gb(2.0 * size));
            x.buy = vec![format!("1 × {} {ty}", gb(size))];
            f = Some((x, size));
            after = 2.0 * size;
        } else if size / 2.0 >= 4.0 {
            // Single big stick on a machine that can't take double: split it in two instead.
            let half = size / 2.0;
            x.action = format!("Adding another {} stick would pass the {} maximum. Replace it with 2 × {} → same {} but dual-channel.", gb(size), gb(max.unwrap_or(0.0)), gb(half), gb(size));
            x.buy = vec![format!("2 × {} {ty}", gb(half))];
            f = Some((x, half));
        } else {
            f = Some((x, 0.0));
        }
    }
    let had_channel_finding = f.is_some();
    stepped |= had_channel_finding;
    if let Some((mut x, size)) = f {
        x.alternatives = ram_alts(s, size);
        x.dont_buy = ram_dont_buy(s);
        out.push(x);
    }
    let free = slots.saturating_sub(st.len() as u32);
    let biggest = st.iter().map(|x| x.size_gb).fold(0.0, f64::max);
    if !had_channel_finding && free > 0 && biggest >= 4.0 {
        // Matching sticks, as many as fit under the maximum (a pair at most).
        let mut n = free.min(2);
        while n > 0 && !fits(total + n as f64 * biggest) {
            n -= 1;
        }
        if n > 0 {
            let mut x = finding(Severity::Info, "RAM", format!("{free} free RAM slot(s): room to add memory"));
            x.detail = format!("Supported maximum: {} (estimate from the board and CPU unless the model table says otherwise).", max.map_or("unknown".into(), gb));
            x.action = format!("Add {n} matching {} stick(s) → {}.", gb(biggest), gb(total + n as f64 * biggest));
            x.buy = vec![format!("{n} × {} {ty}", gb(biggest))];
            x.alternatives = ram_alts(s, biggest);
            x.dont_buy = ram_dont_buy(s);
            out.push(x);
            after = total + n as f64 * biggest;
            stepped = true;
        }
    }
    // One story: when a step above already adds RAM, "only N GB" builds on it instead of a second buy list.
    if total < 15.5 && after < 15.5 {
        let mut x = finding(Severity::Medium, "RAM", format!("Only {} RAM", gb(total)));
        x.detail = "16 GB is the comfortable minimum for a browser, an IDE and a VM or two today.".into();
        if stepped && after > total {
            x.action = format!("After the step above you'll have {}: still below 16 GB. Later, swap to sticks that add up to 16 GB or more.", gb(after));
        } else if fits(16.0) {
            x.action = "Upgrade to at least 16 GB (2 matching sticks).".into();
            x.buy = vec![if slots >= 2 { format!("2 × 8 GB {ty}") } else { format!("1 × 16 GB {ty}") }];
            x.alternatives = ram_alts(s, if slots >= 2 { 8.0 } else { 16.0 });
            x.dont_buy = ram_dont_buy(s);
        } else {
            x.action = "This machine can't take 16 GB; fill it to its maximum.".into();
        }
        out.push(x);
    }
    out
}

/// Same OEM firmware line: both start with the same 5 characters (HPS4N…).
fn same_oem(a: &str, b: &str) -> bool {
    matches!((a.get(..5), b.get(..5)), (Some(x), Some(y)) if x.eq_ignore_ascii_case(y))
}

/// (free, in use, total) M.2 slots the scan reported.
fn m2_slots(s: &Spec) -> (u32, u32, u32) {
    let m2: Vec<&SystemSlot> = s.slots.iter().filter(|x| x.kind == "M.2").collect();
    let n = |u: &str| m2.iter().filter(|x| x.usage == u).count() as u32;
    (n("available"), n("in use"), m2.len() as u32)
}

/// PCIe generation of the M.2 slot: model table, else the CPU's limit (mobile capped at 4:
/// laptop slots are Gen4 at best; ponytail: a Gen5 laptop slot is only seen via a Gen5 drive),
/// never below a link a drive already reports.
fn slot_gen(s: &Spec) -> Option<(u8, Source)> {
    if let Some(m) = machine(s) {
        return Some((m.m2_gen, Source::ModelDb));
    }
    let est = cpu(s).map(|c| if c.mobile { c.max_pcie_gen.min(4) } else { c.max_pcie_gen });
    let seen = s.disks.iter().filter_map(|d| d.pcie_gen).max();
    match (est, seen) {
        (None, None) => None,
        (e, sn) => Some((e.unwrap_or(0).max(sn.unwrap_or(0)), Source::Estimate)),
    }
}

/// M.2 NVMe options for a slot generation: drives newer than the slot run at its speed.
fn m2_alts(g: u8) -> Vec<(String, String)> {
    let slow = |a: &Alt| (a.model.to_string(), format!("{}. Runs at Gen{g} speed here", a.meaning));
    let mut v = vec![];
    match g {
        0..=3 => {
            v.extend(alts(M2_GEN3));
            v.extend(M2_GEN4.iter().take(3).map(slow));
        }
        4 => v.extend(alts(M2_GEN4)),
        _ => {
            v.extend(alts(&M2_GEN4[..3]));
            v.extend(alts(M2_GEN5));
        }
    }
    v
}

fn storage_findings(s: &Spec) -> Vec<Finding> {
    let m = machine(s);
    let slot = slot_gen(s);
    let (m2_free, _, m2_total) = m2_slots(s);
    let mut out = vec![];
    for d in &s.disks {
        if let Some(i) = find(SSDS, &d.model, |x| x.pattern) {
            if !i.dram {
                let mut x = finding(Severity::Low, "Storage", format!("{} is DRAM-less (HMB)", i.name));
                x.detail = "It borrows a little system RAM for its map table; fine for daily work, slower on very long copies.".into();
                out.push(x);
            }
            // Only for the drive's own OEM line: another maker's firmware isn't comparable.
            if let Some(fw) = i.latest_fw.filter(|fw| !d.firmware.eq_ignore_ascii_case(fw) && same_oem(&d.firmware, fw)) {
                let mut x = finding(Severity::Low, "Storage", format!("SSD firmware update available ({} → {fw})", d.firmware));
                x.action = if is_linux(s) { "fwupdmgr get-updates (or the maker's support page). Back up first." } else { "Get it from the PC maker's support page for this model. Back up first." }.into();
                out.push(x);
            }
        }
        // Slot generation is only certain from the model table; an estimate would raise false alarms.
        if let (Some(g), Some((sg, Source::ModelDb))) = (d.pcie_gen, slot) {
            if g < sg || d.pcie_lanes.is_some_and(|l| l < 4) {
                let mut x = finding(Severity::Medium, "Storage", format!("{} runs at Gen{g} x{}, slot supports Gen{sg} x4", d.model, opt(d.pcie_lanes, "")));
                x.action = "Reseat the drive; check BIOS for PCIe power-saving options.".into();
                out.push(x);
            }
        }
    }
    // ponytail: the scan doesn't say which disk holds Windows, so "all disks are hard disks" stands in for "system drive is one".
    if !s.disks.is_empty() && s.disks.iter().all(|d| d.media.eq_ignore_ascii_case("HDD")) {
        let os = if is_linux(s) { "The system" } else { "Windows" };
        let mut x = finding(Severity::High, "Storage", format!("{os} runs from a hard disk"));
        x.detail = "A hard disk makes boot and every app load slow. An SSD is the biggest speed-up you can buy for this machine.".into();
        x.action = format!("Add an SSD and move {} to it (clone the disk), or replace the hard disk.", if is_linux(s) { "the system" } else { "Windows" });
        x.buy = vec!["2.5\" SATA SSD, 250 GB or more".into()];
        x.alternatives = alts(SATA_SSD);
        if m2_total > 0 || m.is_some() {
            x.buy.push("or an M.2 NVMe SSD (an M.2 slot was found)".into());
            if let Some((g, _)) = slot {
                x.alternatives.extend(m2_alts(g).into_iter().take(3));
            }
        }
        x.dont_buy = vec!["A bigger hard disk: it doesn't fix the slowness".into(), "Hybrid (SSHD) drives: little gain".into()];
        out.push(x);
    }
    if s.trim_enabled == Some(false) {
        let mut x = finding(Severity::Medium, "Storage", "TRIM is off".into());
        x.detail = "Without TRIM the SSD slows down over time and wears faster.".into();
        x.action = if is_linux(s) { "sudo systemctl enable --now fstrim.timer" } else { "In an admin terminal: fsutil behavior set DisableDeleteNotify 0" }.into();
        out.push(x);
    }
    let mut dont = vec![];
    match slot {
        Some((0..=3, _)) => dont.push("Paying extra for Gen4/Gen5 speed: any NVMe drive runs at Gen3 here (~3.5 GB/s)".to_string()),
        Some((4, _)) => dont.push("Paying extra for Gen5 speed: any NVMe drive runs at Gen4 here (~7 GB/s)".to_string()),
        _ => {}
    }
    let mut x = finding(Severity::Info, "Storage", if m.is_some() { "More or faster storage" } else { "More or faster storage (estimate)" }.into());
    match m {
        Some(m) => {
            x.detail = format!("{} M.2 slot(s), all in use. Max {} TB, {}.", m.m2_slots, m.m2_max_tb, m.m2_form);
            x.action = "Replace the current drive with a 1-4 TB one and clone it (USB-NVMe enclosure), or add a SATA SSD in the 2.5\" bay.".into();
            x.buy = vec![format!("M.2 2280 NVMe SSD, single-sided, up to {} TB", m.m2_max_tb), "USB-NVMe enclosure (for cloning)".into()];
            dont.push("2230 / 2242 short drives: wrong length".into());
            dont.push("Double-sided drives: no room".into());
        }
        None => {
            if m2_total > 0 {
                x.detail = format!("{m2_total} M.2 slot(s) reported by the machine: {m2_free} free (estimate).");
            } else {
                x.detail = "Number of M.2 slots unknown for this machine.".into();
            }
            if m2_free > 0 {
                x.action = "Add an M.2 NVMe SSD in a free slot.".into();
                x.buy = vec!["M.2 2280 NVMe SSD".into()];
            } else if m2_total > 0 {
                x.action = "Replace the current drive with a bigger one and clone it (USB-NVMe enclosure), or add a SATA SSD if a bay is free.".into();
                x.buy = vec!["M.2 2280 NVMe SSD".into(), "USB-NVMe enclosure (for cloning)".into()];
            } else {
                x.action = "Open the case or check the service manual before buying: slot count and drive length vary.".into();
                x.buy = vec!["M.2 2280 NVMe SSD".into()];
            }
        }
    }
    if let Some((g, _)) = slot {
        x.alternatives = m2_alts(g);
    }
    x.dont_buy = dont;
    out.push(x);
    if let Some(bay) = m.and_then(|m| m.sata_bay) {
        let mut x = finding(Severity::Info, "Storage", "Extra drive in the 2.5\" bay".into());
        x.detail = bay.into();
        x.buy = vec!["2.5\" SATA SSD".into(), "2.5\" drive bracket + SATA cable for this model".into()];
        x.alternatives = alts(SATA_SSD);
        out.push(x);
    }
    out
}

/// An external battery (USB UPS) shows up as a battery on a machine that has none inside.
fn external_battery(s: &Spec) -> bool {
    matches!(form(s), Form::Desktop | Form::MiniPc | Form::AllInOne)
}

/// ACPI reports 0 and 0xFFFFFFFF (or close) for "unknown".
fn mwh(v: Option<u32>) -> Option<u32> {
    v.filter(|&x| x != 0 && x < 0xFFFF_FFF0)
}

/// (design mWh, its source, health %)
pub fn battery_health(s: &Spec) -> Option<(f64, Source, f64)> {
    if external_battery(s) {
        return None;
    }
    let b = s.battery.as_ref()?;
    let fu = mwh(b.full_mwh)?;
    if b.design_mwh.is_some() && mwh(b.design_mwh).is_none() {
        return None;
    }
    let full = fu as f64;
    let (design, src) = match (machine(s), b.design_mwh) {
        // Some firmware (HP) reports design == current; trust the model database then.
        (Some(m), d) if d.is_none() || d == Some(fu) => (m.battery_wh * 1000.0, Source::ModelDb),
        // design == full with no database entry: firmware likely misreports, don't claim 100%.
        (_, Some(d)) if d != fu => (d as f64, Source::Hardware),
        _ => return None,
    };
    Some((design, src, (full / design * 100.0).round().min(100.0)))
}

fn battery_findings(s: &Spec) -> Vec<Finding> {
    let Some((_, _, h)) = battery_health(s) else { return vec![] };
    let sev = if h < 65.0 { Severity::Medium } else { Severity::Info };
    let mut x = finding(sev, "Battery", format!("Battery health {h}%"));
    x.detail = if h < 65.0 { "Below 65%: worth replacing.".into() } else { "Normal wear. Replace when it drops below 65% or the battery swells.".into() };
    if let Some(m) = machine(s) {
        x.buy = vec![m.battery_parts.into()];
        x.action = m.battery_note.into();
    }
    x.dont_buy = vec!["No-name batteries without CE mark, protection circuit or 12-month warranty".into()];
    vec![x]
}

fn fixed_findings(s: &Spec) -> Vec<Finding> {
    let f = form(s);
    if f == Form::Desktop {
        let mut x = finding(Severity::Info, "CPU/GPU", "Graphics card and CPU can be upgraded".into());
        x.detail = "On a desktop the graphics card is a plug-in part: check the power supply (watts and PCIe connectors) and the case space first. A new CPU must fit the motherboard's socket.".into();
        return vec![x];
    }
    if !parts_fixed(f) {
        return vec![];
    }
    let mut x = finding(Severity::Info, "CPU/GPU", "CPU and GPU are soldered: they can't be upgraded".into());
    let ram = if matches!(solder(s), Solder::All | Solder::Unknown) { "" } else { "RAM, " };
    let bat = if f == Form::Laptop { ", battery" } else { "" };
    x.detail = format!("In this {} only {ram}storage{bat} can be replaced.", form_word(f));
    vec![x]
}

// ---------- pages ----------

/// Empty strings from the scan read as "not available", never as a blank.
fn or_na(v: String) -> String {
    if v.trim().is_empty() { "not available".into() } else { v }
}

fn kv(label: &str, value: impl Into<String>) -> Block {
    Block::Kv(label.into(), value.into(), Source::Hardware)
}

fn kvs(label: &str, value: impl Into<String>, src: Source) -> Block {
    Block::Kv(label.into(), value.into(), src)
}

fn notes(findings: &[Finding], part: &str) -> Vec<Block> {
    findings.iter().filter(|f| f.part == part).map(|f| {
        let text = if f.action.is_empty() { f.title.clone() } else { format!("{} — {}", f.title, f.action) };
        Block::Note(f.severity, text)
    }).collect()
}

fn warn(findings: &[Finding], part: &str) -> bool {
    findings.iter().any(|f| f.part == part && f.severity <= Severity::Medium)
}

fn yes_no(v: Option<bool>, yes: &str, no: &str) -> String {
    v.map_or("not available".into(), |b| if b { yes.into() } else { no.into() })
}

/// One Overview status line: counts by severity of one kind, coloured by the worst one.
fn status_line(name: &str, checked: bool, f: &[Finding], hint: &str) -> Block {
    if !checked {
        return Block::Note(Severity::Info, format!("{name}: Not checked — {hint}"));
    }
    let n = |v| f.iter().filter(|x| x.severity == v).count();
    let parts: Vec<String> = [(Severity::High, "High"), (Severity::Medium, "Medium"), (Severity::Low, "Low")]
        .iter().filter(|(v, _)| n(*v) > 0).map(|(v, l)| format!("{} {l}", n(*v))).collect();
    let worst = f.iter().map(|x| x.severity).min().unwrap_or(Severity::Info);
    if parts.is_empty() {
        Block::Note(Severity::Info, format!("{name}: No problems found"))
    } else {
        Block::Note(worst, format!("{name}: {} — {hint}", parts.join(" · ")))
    }
}

fn overview(s: &Spec, f: &[Finding], sec: &[Finding], spd: &[Finding]) -> Page {
    let sy = &s.system;
    let ram = match solder(s) {
        Solder::All => format!("{} installed (soldered)", gb(installed_ram(s))),
        _ if ram_is_estimate(s) => format!("{} installed (estimate)", gb(installed_ram(s))),
        _ => format!("{} installed", gb(installed_ram(s))),
    };
    let mut b = vec![
        kv("Machine", or_na(machine_name(s))),
        kv("Type", match form(s) { Form::Unknown => "unknown (no chassis type reported)", x => form_word(x) }),
        kv("SKU", or_na(sy.sku.clone())),
        kv("OS", sy.os.clone()),
        kv("BIOS", match (sy.bios_version.is_empty(), sy.bios_date.is_empty()) {
            (true, true) => "not available".into(),
            (false, true) => sy.bios_version.clone(),
            (true, false) => sy.bios_date.clone(),
            (false, false) => format!("{} ({})", sy.bios_version, sy.bios_date),
        }),
        kv("Secure Boot", yes_no(sy.secure_boot, "On", "Off")),
        kv("TPM", yes_no(sy.tpm_present, "Present", "Not found")),
        kv("CPU", s.cpu.name.clone()),
        kv("RAM", ram),
        kv("GPU", s.gpus.iter().map(|g| g.name.clone()).collect::<Vec<_>>().join(" + ")),
        kv("Storage", s.disks.iter().map(|d| format!("{} ({:.0} GB)", d.model, d.size_gb)).collect::<Vec<_>>().join(", ")),
    ];
    if is_vm(s) {
        b.insert(0, Block::Note(Severity::Info, "Running inside a virtual machine / WSL: the hardware below is what the VM sees, not the real PC".into()));
    }
    let mut st = vec![
        status_line("Hardware", true, f, "see the CPU, RAM, Storage and Upgrade plan pages"),
        status_line("Security", s.security.checked, sec, "open the Security page"),
        status_line("Speed", s.speed.checked, spd, "open the Speed page"),
    ];
    st.extend(s.scan_errors.iter().map(|e| Block::Note(Severity::Medium, e.clone())));
    b.splice(0..0, st);
    let top: Vec<&Finding> = f.iter().filter(|x| x.severity <= Severity::Medium).take(3).collect();
    if top.is_empty() && !is_vm(s) {
        b.push(Block::Note(Severity::Info, "No problems found.".into()));
    }
    b.extend(top.iter().map(|x| Block::Note(x.severity, x.title.clone())));
    Page { title: "Overview", warn: !top.is_empty(), blocks: b }
}

fn cpu_page(s: &Spec, f: &[Finding]) -> Page {
    let c = &s.cpu;
    let mut b = vec![kv("Name", c.name.clone()), kv("Cores / threads", format!("{} / {}", opt(c.cores, ""), opt(c.threads, "")))];
    b.push(kv("Base clock", opt(c.base_mhz, " MHz")));
    match cpu(s) {
        Some(i) => {
            b.push(kvs("Family", i.family, Source::PartsDb));
            b.push(kvs("Architecture", i.arch, Source::PartsDb));
            b.push(kvs("Year", i.year.to_string(), Source::PartsDb));
            b.push(kvs("Max PCIe generation", format!("Gen{}", i.max_pcie_gen), Source::PartsDb));
            b.push(kvs("Memory type", i.mem_type, Source::PartsDb));
            b.push(kvs("CPU max memory", format!("{} GB", i.max_mem_gb), Source::PartsDb));
        }
        None => b.push(Block::Note(Severity::Info, "This CPU is not in RigCheck's database yet: family and limits unknown.".into())),
    }
    b.push(kv("L2 / L3 cache", format!("{} / {}", cache_str(c.l2_kb), cache_str(c.l3_kb))));
    b.extend(notes(f, "CPU/GPU"));
    Page { title: "CPU", warn: false, blocks: b }
}

fn stick_type(x: &Stick) -> String {
    let t = format!("{} {}", x.ddr, stick_form(x)).trim().to_string();
    if t.is_empty() { "not available".into() } else { t }
}

fn ram_page(s: &Spec, f: &[Finding], max: &Limit) -> Page {
    let r = &s.ram;
    let (slots, src) = match machine(s) {
        Some(m) => (Some(m.ram_slots), Source::ModelDb),
        None => (r.slots, Source::Hardware),
    };
    let mode = match r.sticks.len() {
        2 if (r.sticks[0].size_gb - r.sticks[1].size_gb).abs() > 0.1 => "Flex (only partly dual-channel)",
        2 => "Dual-channel",
        1 => "Single-channel",
        _ => "not available",
    };
    let rows = r.sticks.iter().map(|x| vec![
        x.slot.clone(), gb(x.size_gb), stick_maker(x), x.part.clone(), stick_type(x),
        opt(x.rated_mhz, " MT/s"), opt(x.configured_mhz, " MT/s"),
    ]).collect();
    let mut b = vec![
        if ram_is_estimate(s) { kvs("Installed", gb(installed_ram(s)), Source::Estimate) } else { kv("Installed", gb(installed_ram(s))) },
        kv("Usable / free", format!("{} / {}", gb(r.total_gb), gb(r.free_gb))),
    ];
    match solder(s) {
        Solder::All => b.push(kv("Upgrade", "Soldered: can't be upgraded")),
        Solder::Mixed => b.push(kv("Upgrade", "Partly soldered: only the socketed stick(s) can be upgraded")),
        Solder::Unknown => b.push(kv("Upgrade", "Unknown: the RAM sticks could not be read")),
        Solder::No => b.push(kvs("Slots used", format!("{} of {}", r.sticks.len(), opt(slots, "")), src)),
    }
    b.push(Block::Table(["Slot", "Size", "Maker", "Part", "Type", "Rated", "Running"].map(String::from).to_vec(), rows));
    b.push(kv("Channel mode", mode));
    b.push(kvs("Max supported", max.value.clone(), max.source));
    // Soldered memory isn't bought, so "supported type" only matters when it can be replaced.
    if matches!(solder(s), Solder::No | Solder::Mixed) {
        b.push(kvs("Supported type", ram_type(s), if machine(s).is_some() { Source::ModelDb } else { Source::Hardware }));
    }
    if no_sticks_linux(s) {
        let hint = if !is_vm(s) && has_dmi(s) { "Stick details need root on this system: run sudo dmidecode -t memory" } else { "Stick details are not available on this system." };
        b.push(Block::Note(Severity::Info, hint.into()));
    }
    b.extend(notes(f, "RAM"));
    Page { title: "RAM", warn: warn(f, "RAM"), blocks: b }
}

fn gpu_page(s: &Spec) -> Page {
    let rows: Vec<Vec<String>> = s.gpus.iter().map(|g| {
        let c = classify_gpu(&g.name);
        vec![
            g.name.clone(),
            if c.dedicated { "Dedicated".into() } else { "Integrated".into() },
            opt(g.vram_gb.map(gb), ""),
            if is_fallback_name(&g.name) { "class unknown".into() } else { format!("{}{}{}", TIER_NAMES[c.tier as usize], if c.cuda { ", CUDA" } else { "" }, if c.known { "" } else { " (estimate)" }) },
            g.driver_version.clone(),
            if g.driver_date.is_empty() { "-".into() } else { g.driver_date.clone() },
        ]
    }).collect();
    let mut b = vec![Block::Table(["GPU", "Type", "VRAM", "Class", "Driver", "Driver date"].map(String::from).to_vec(), rows)];
    if s.gpus.iter().any(|g| !classify_gpu(&g.name).dedicated) {
        b.push(Block::Note(Severity::Info, "An integrated GPU borrows its memory from system RAM (the use-case checks count up to half the RAM, at most 4 GB).".into()));
    }
    Page { title: "GPU", warn: false, blocks: b }
}

fn storage_page(s: &Spec, f: &[Finding]) -> Page {
    let rows = s.disks.iter().map(|d| {
        let cache = find(SSDS, &d.model, |x| x.pattern).map_or("unknown".to_string(), |i| {
            format!("{}, {}", if i.dram { "DRAM" } else { "DRAM-less (HMB)" }, i.nand)
        });
        let link = match (d.pcie_gen, d.pcie_lanes) {
            (Some(g), Some(l)) => format!("Gen{g} x{l}"),
            _ => "-".into(),
        };
        vec![d.model.clone(), format!("{:.0} GB", d.size_gb), d.bus.clone(), link, cache, d.firmware.clone()]
    }).collect();
    let mut b = vec![
        Block::Table(["Drive", "Size", "Bus", "PCIe link", "Cache / NAND", "Firmware"].map(String::from).to_vec(), rows),
        kv("TRIM", yes_no(s.trim_enabled, "On", "Off")),
        kv("Drive health", if is_linux(s) { "needs root: sudo smartctl -a /dev/<disk>" } else { "needs admin (run as administrator to read wear and temperature)" }),
    ];
    match machine(s) {
        Some(m) => {
            b.push(kvs("M.2 slots", format!("{} × PCIe Gen{} NVMe, max {} TB", m.m2_slots, m.m2_gen, m.m2_max_tb), Source::ModelDb));
            b.push(kvs("M.2 size", m.m2_form, Source::ModelDb));
            b.push(kvs("2.5\" bay", m.sata_bay.unwrap_or("none"), Source::ModelDb));
        }
        None => {
            let (free, used, total) = m2_slots(s);
            if total > 0 {
                b.push(kvs("M.2 slots", format!("{total} reported: {free} available, {used} in use"), Source::Estimate));
            } else {
                b.push(kvs("M.2 slots", "unknown: open the case or check the service manual", Source::Estimate));
            }
            if let Some((g, _)) = slot_gen(s) {
                b.push(kvs("M.2 slot PCIe generation", format!("Gen{g} (CPU limit)"), Source::Estimate));
            }
        }
    }
    b.extend(notes(f, "Storage"));
    Page { title: "Storage", warn: warn(f, "Storage"), blocks: b }
}

fn battery_page(s: &Spec, f: &[Finding]) -> Page {
    let Some(bat) = &s.battery else {
        return Page { title: "Battery", warn: false, blocks: vec![Block::Note(Severity::Info, "No battery (desktop PC, or none detected).".into())] };
    };
    if external_battery(s) {
        let msg = format!("UPS or external battery detected ({}). It isn't part of this machine, so no battery health is judged.", form_word(form(s)));
        return Page { title: "Battery", warn: false, blocks: vec![Block::Note(Severity::Info, msg)] };
    }
    let mut b = vec![];
    match battery_health(s) {
        Some((design, src, h)) => {
            b.push(kvs("Design capacity", format!("{:.0} mWh", design), src));
            b.push(kv("Full charge now", opt(mwh(bat.full_mwh), " mWh")));
            b.push(kvs("Health", format!("{h}%"), src));
        }
        None if bat.design_mwh.is_some() && bat.design_mwh == bat.full_mwh && mwh(bat.full_mwh).is_some() => {
            b.push(kv("Full charge now", opt(bat.full_mwh, " mWh")));
            b.push(kv("Health", "not reliable: firmware reports design capacity = current capacity"));
        }
        None => b.push(kv("Health", "not available")),
    }
    b.push(kv("Charge cycles", opt(bat.cycles, "").replace("not available", "not reported by firmware")));
    if let Some(m) = machine(s) {
        b.push(kvs("Replacement", m.battery_parts, Source::ModelDb));
    }
    b.extend(notes(f, "Battery"));
    Page { title: "Battery", warn: warn(f, "Battery"), blocks: b }
}

fn display_page(s: &Spec) -> Page {
    let rows = s.displays.iter().map(|d| vec![
        d.name.clone(), format!("{} × {}", d.width, d.height), if d.hz <= 1 { "default".into() } else { format!("{} Hz", d.hz) }, opt(d.scale_pct, "%"),
    ]).collect();
    Page { title: "Display", warn: false, blocks: vec![Block::Table(["Display", "Resolution", "Refresh", "Scaling"].map(String::from).to_vec(), rows)] }
}

fn upgrade_page(f: &[Finding]) -> Page {
    let mut sorted: Vec<&Finding> = f.iter().collect();
    sorted.sort_by_key(|x| x.severity);
    let mut b = vec![];
    for x in sorted {
        b.push(Block::Note(x.severity, format!("{}: {}", x.part, x.title)));
        for (label, v) in [("Why", &x.detail), ("Do", &x.action)] {
            if !v.is_empty() {
                b.push(kv(label, v.clone()));
            }
        }
        if !x.buy.is_empty() {
            b.push(kv("Buy", x.buy.join("; ")));
        }
        if !x.alternatives.is_empty() {
            let rows = x.alternatives.iter().map(|(m, w)| vec![m.clone(), w.clone()]).collect();
            b.push(Block::Table(vec!["Option".into(), "What it means".into()], rows));
        }
        if !x.dont_buy.is_empty() {
            b.push(kv("Don't buy", x.dont_buy.join("; ")));
        }
    }
    let warn = f.iter().any(|x| x.severity <= Severity::Medium);
    Page { title: "Upgrade plan", warn, blocks: b }
}

fn use_case_page(u: &[UseVerdict]) -> Page {
    // The app wraps only the last column, so the Linux note goes inside "Why" (the HTML report has its own column).
    let rows = u.iter().map(|v| {
        let why = match v.linux_note {
            Some(n) => format!("{}\nOn Linux: {n}", v.reason),
            None => v.reason.clone(),
        };
        vec![v.name.into(), v.software.into(), v.now.icon().into(), v.after.icon().into(), why]
    }).collect();
    let head = ["Use case", "Typical software", "Now", "After upgrade", "Why"].map(String::from).to_vec();
    Page {
        title: "Use cases",
        warn: false,
        blocks: vec![
            Block::Note(Severity::Info, "✅ meets the recommended spec · ⚠ runs with limits · ⬆ good after the named upgrade · ❌ not suitable".into()),
            Block::Table(head, rows),
        ],
    }
}

pub fn analyze(s: &Spec) -> Analysis {
    let mut findings = vec![];
    if !is_vm(s) {
        findings.extend(ram_findings(s));
        findings.extend(storage_findings(s));
        findings.extend(battery_findings(s));
        findings.extend(fixed_findings(s));
    }
    let (max, src) = max_ram_gb(s);
    let soldered = machine(s).is_none() && solder(s) == Solder::All;
    let max_ram = Limit {
        value: max.map_or("unknown".into(), |m| if soldered { format!("{} (soldered)", gb(m)) } else { gb(m) }),
        source: src,
    };
    let use_cases = use_cases(s);
    let sec = crate::security::findings(s);
    let spd = crate::speed::findings(s);
    let security_page = crate::security::page(s, &sec);
    let speed_page = crate::speed::page(s, &spd, &findings);
    let pages = vec![
        overview(s, &findings, &sec, &spd),
        security_page,
        speed_page,
        cpu_page(s, &findings),
        ram_page(s, &findings, &max_ram),
        gpu_page(s),
        storage_page(s, &findings),
        battery_page(s, &findings),
        display_page(s),
        upgrade_page(&findings),
        use_case_page(&use_cases),
    ];
    findings.extend(sec);
    findings.extend(spd);
    Analysis { findings, max_ram, use_cases, pages }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn hp() -> Spec {
        parse(include_str!("../tests/fixtures/2021_hp_pavilion_15_ec2.json")).unwrap()
    }

    fn page<'a>(a: &'a Analysis, title: &str) -> &'a Page {
        a.pages.iter().find(|p| p.title == title).unwrap()
    }

    fn page_text(p: &Page) -> String {
        format!("{:?}", p.blocks)
    }

    #[test]
    fn overview_status_lines() {
        let mut s = hp();
        s.security.checked = false;
        s.speed.checked = true;
        s.scan_errors.push("Security scan: timed out after 60 s".into());
        let mk = |sev| { let mut f = ram_findings(&hp()).remove(0); f.severity = sev; f };
        let sec = vec![mk(Severity::High), mk(Severity::Medium), mk(Severity::Medium)];
        let t = page_text(&overview(&s, &[], &sec, &[]));
        assert!(t.contains("Hardware: No problems found"));
        assert!(t.contains("Security: Not checked"));
        assert!(t.contains("Speed: No problems found"));
        assert!(t.contains("Security scan: timed out after 60 s"));
        s.security.checked = true;
        let t = page_text(&overview(&s, &[], &sec, &[]));
        assert!(t.contains("Security: 1 High · 2 Medium"), "{t}");
        assert!(t.contains("Note(High, \"Security:"));
    }

    #[test]
    fn hp_flex_mode_high() {
        let a = analyze(&hp());
        assert!(a.findings.iter().any(|f| f.part == "RAM" && f.severity == Severity::High && f.title.contains("8 GB")));
    }

    #[test]
    fn hp_max_ram_32_db() {
        let a = analyze(&hp());
        assert_eq!(a.max_ram.value, "32 GB");
        assert_eq!(a.max_ram.source, Source::ModelDb);
    }

    #[test]
    fn hp_gen4_note() {
        let a = analyze(&hp());
        assert!(a.findings.iter().any(|f| f.dont_buy.iter().any(|d| d.contains("Gen3"))));
    }

    #[test]
    fn hp_use_cases() {
        let a = analyze(&hp());
        assert_eq!(a.use_cases.len(), 20);
        assert_eq!(a.use_cases[0].now, Mark::Good);
        assert_ne!(a.use_cases[5].now, Mark::Good);
        assert_eq!(a.use_cases[5].after, Mark::Upgrade);
        assert_eq!(a.use_cases[16].now, Mark::No);
        assert!(a.use_cases[16].reason.contains("VRAM"));
    }

    #[test]
    fn hp_battery_health_from_db() {
        let a = analyze(&hp());
        let t = page_text(page(&a, "Battery"));
        assert!(t.contains("79%"), "{t}");
        assert!(t.contains("L48495-005"));
    }

    #[test]
    fn no_battery_ok() {
        let mut s = hp();
        s.battery = None;
        let a = analyze(&s);
        assert!(page_text(page(&a, "Battery")).contains("No battery"));
    }

    #[test]
    fn unknown_model_falls_back() {
        let mut s = hp();
        s.system.model = "Foo 9000".into();
        let a = analyze(&s);
        assert_eq!(a.max_ram.source, Source::Estimate);
        assert!(page_text(page(&a, "Storage")).contains("unknown"));
    }

    #[test]
    fn single_stick_single_channel() {
        let mut s = hp();
        s.ram.sticks.remove(0);
        s.ram.slots = Some(2);
        let a = analyze(&s);
        assert!(a.findings.iter().any(|f| f.severity == Severity::High && f.title.contains("Single channel")));
    }

    #[test]
    fn missing_value_is_not_a_fail() {
        let mut s = hp();
        s.cpu.cores = None;
        assert_eq!(analyze(&s).use_cases[0].now, Mark::Good);
    }

    #[test]
    fn small_llm_never_worse_than_medium() {
        let rank = |m: Mark| match m { Mark::No => 0, Mark::Limited => 1, Mark::Upgrade => 2, Mark::Good => 3 };
        let u = analyze(&hp()).use_cases;
        assert!(rank(u[4].now) >= rank(u[5].now) && rank(u[4].after) >= rank(u[5].after));
    }

    #[test]
    fn unknown_laptop_design_eq_full_not_100() {
        let mut s = hp();
        s.system.model = "HP Laptop 15s-eq2xxx".into();
        let t = page_text(page(&analyze(&s), "Battery"));
        assert!(!t.contains("100%") && t.contains("not reliable"), "{t}");
    }

    #[test]
    fn machine_name_no_duplicate_maker() {
        assert_eq!(machine_name(&hp()), "HP Pavilion Gaming Laptop 15-ec2xxx");
        let mut s = hp();
        s.system.model = "XPS 15".into();
        s.system.manufacturer = "Dell Inc.".into();
        assert_eq!(machine_name(&s), "Dell Inc. XPS 15");
    }

    #[test]
    fn report_has_all_pages() {
        let s = hp();
        let a = analyze(&s);
        assert_eq!(a.pages.len(), 11);
    }

    // ---------- phase 2: synthetic fixtures ----------

    macro_rules! fx {
        ($f:expr) => {
            parse(include_str!(concat!("../tests/fixtures/", $f))).unwrap()
        };
    }

    fn uc<'a>(a: &'a Analysis, prefix: &str) -> &'a UseVerdict {
        a.use_cases.iter().find(|u| u.name.starts_with(prefix)).unwrap_or_else(|| panic!("no use case {prefix}"))
    }

    fn all_text(a: &Analysis) -> String {
        a.pages.iter().map(page_text).collect::<Vec<_>>().join("\n")
    }

    /// analyze() didn't panic and gave the 11 pages and 20 rows.
    fn basics(s: &Spec) -> Analysis {
        let a = analyze(s);
        assert_eq!(a.pages.len(), 11);
        assert_eq!(a.use_cases.len(), 20);
        a
    }

    fn ram_buy_advice(a: &Analysis) -> bool {
        a.findings.iter().any(|f| f.part == "RAM" && (!f.buy.is_empty() || !f.alternatives.is_empty()))
    }

    #[test]
    fn fx_2018_ultrabook() {
        let s = fx!("2018_i5_8250u_ultrabook.json");
        let a = basics(&s);
        let f = a.findings.iter().find(|f| f.severity == Severity::High && f.title.contains("Single channel")).expect("single channel");
        assert_eq!((a.max_ram.value.as_str(), a.max_ram.source), ("32 GB", Source::Estimate));
        let u = uc(&a, "Programming");
        assert_eq!((u.now, u.after), (Mark::Limited, Mark::Upgrade));
        // generic advice: DDR4 SODIMM 8 GB, machine's own speed, no HP text
        assert!(!f.alternatives.is_empty() && f.alternatives.iter().all(|(_, m)| m.contains("DDR4 SODIMM 8 GB")));
        let dont = f.dont_buy.join(" | ");
        assert!(dont.contains("Desktop DIMM") && dont.contains("2400") && !dont.contains("DDR5"), "{dont}");
        assert!(!all_text(&a).contains("single-sided"));
        let cpu = page_text(page(&a, "CPU"));
        assert!(cpu.contains("PartsDb") && cpu.contains("2017"), "{cpu}");
    }

    #[test]
    fn fx_2019_lpddr3_soldered() {
        let s = fx!("2019_i7_10510u_lpddr3.json");
        let a = basics(&s);
        assert!(!ram_buy_advice(&a));
        assert_ne!(uc(&a, "Android").after, Mark::Upgrade);
        assert!(a.use_cases.iter().all(|u| !u.reason.contains("upgrade RAM")));
        assert!(page_text(page(&a, "RAM")).contains("Soldered"));
        assert!(a.max_ram.value.contains("soldered") && a.max_ram.value.starts_with("16 GB"), "{}", a.max_ram.value);
        assert_eq!(a.max_ram.source, Source::Hardware);
    }

    #[test]
    fn fx_2020_4800h_rtx2060() {
        let a = basics(&fx!("2020_r7_4800h_rtx2060.json"));
        assert!(!a.findings.iter().any(|f| f.severity == Severity::High), "{:?}", a.findings);
        assert_eq!(uc(&a, "Cybersecurity").after, Mark::Upgrade);
    }

    #[test]
    fn fx_2021_lpddr4x_surface() {
        let a = basics(&fx!("2021_r5_4680u_lpddr4x.json"));
        assert_eq!(uc(&a, "Office").now, Mark::Good);
        let u = uc(&a, "Android");
        assert_eq!((u.now, u.after), (Mark::No, Mark::No));
        assert!(!ram_buy_advice(&a));
    }

    #[test]
    fn fx_2022_ddr5_two_nvme() {
        let a = basics(&fx!("2022_i7_12700h_ddr5_rtx3060.json"));
        assert!(!a.findings.iter().any(|f| f.dont_buy.iter().any(|d| d.contains("Gen3")) || f.title.contains("runs at Gen")));
        assert!(!a.findings.iter().any(|f| f.severity == Severity::Medium && f.part == "Storage"));
        for f in a.findings.iter().filter(|f| f.part == "RAM") {
            assert!(f.alternatives.iter().all(|(_, m)| m.contains("DDR5 SODIMM")));
            assert!(!f.dont_buy.join(" ").contains("DDR4"));
        }
    }

    #[test]
    fn fx_2023_ultra_155h_soldered() {
        let s = fx!("2023_ultra7_155h_lpddr5x.json");
        let a = basics(&s);
        assert!(page_text(page(&a, "RAM")).contains("Soldered"));
        assert!(!ram_buy_advice(&a));
        assert!(!crate::gpu_db::classify_gpu(&s.gpus[0].name).dedicated);
        assert!(page_text(page(&a, "GPU")).contains("Integrated"));
    }

    #[test]
    fn fx_2024_lunar_lake_on_package() {
        let s = fx!("2024_ultra7_258v.json");
        let a = basics(&s);
        assert!(page_text(page(&a, "RAM")).contains("Soldered"));
        assert!(a.max_ram.value.contains("soldered") && a.max_ram.value.starts_with("32 GB"));
        assert!(!ram_buy_advice(&a));
        // iGPU reports 16 GB "VRAM" (shared memory): never a reason for a light case to fail
        assert_ne!(uc(&a, "Office").now, Mark::No);
        assert!(page_text(page(&a, "GPU")).contains("Integrated"));
    }

    #[test]
    fn fx_2024_ryzen_ai_rtx4070() {
        let a = basics(&fx!("2024_ryzen_ai9_hx370_rtx4070.json"));
        assert_eq!(uc(&a, "AI image").now, Mark::Good);
        assert_eq!(uc(&a, "Local AI - medium").now, Mark::Good);
        assert!(!ram_buy_advice(&a));
    }

    #[test]
    fn fx_2019_desktop_ups() {
        let s = fx!("2019_desktop_i5_9400f_gtx1660s_ups.json");
        let a = basics(&s);
        let t = all_text(&a).to_lowercase();
        assert!(!t.contains("soldered") && !t.contains("in this laptop"), "{t}");
        assert!(page_text(page(&a, "Battery")).contains("UPS"));
        assert!(!a.findings.iter().any(|f| f.part == "Battery"));
        let u = uc(&a, "Video editing 4K");
        assert_eq!(u.after, Mark::Upgrade);
        assert!(u.reason.contains("replace the GPU") && u.reason.contains("VRAM") && u.reason.contains("power supply"), "{}", u.reason);
        let dont: Vec<String> = a.findings.iter().filter(|f| f.part == "RAM").flat_map(|f| f.dont_buy.clone()).collect();
        let dont = dont.join(" | ");
        assert!(dont.contains("SODIMM") && !dont.contains("Desktop DIMM"), "{dont}");
        assert!(!a.findings.iter().any(|f| f.severity == Severity::High));
    }

    #[test]
    fn fx_2023_desktop_4090() {
        let a = basics(&fx!("2023_desktop_r9_7950x_rtx4090.json"));
        let good = a.use_cases.iter().filter(|u| u.now == Mark::Good).count();
        assert!(good >= 19, "{good}: {:?}", a.use_cases.iter().filter(|u| u.now != Mark::Good).collect::<Vec<_>>());
        assert!(!page_text(page(&a, "Storage")).contains("Gen3"));
    }

    #[test]
    fn fx_2023_minipc() {
        let a = basics(&fx!("2023_minipc_r7_7840hs.json"));
        let u = uc(&a, "Video editing 4K");
        assert_eq!(u.after, Mark::No);
        assert!(u.reason.contains("can't be upgraded in this mini PC"), "{}", u.reason);
    }

    #[test]
    fn fx_2018_desktop_nulls() {
        let s = fx!("2018_desktop_i3_8100_nulls.json");
        let a = basics(&s);
        assert!(a.findings.iter().any(|f| f.severity == Severity::Medium && f.title == "Only 4 GB RAM"));
        assert!(a.findings.iter().any(|f| f.severity == Severity::High && f.title.contains("hard disk")));
        assert_ne!(uc(&a, "Office").now, Mark::No);
        let o = page_text(page(&a, "Overview"));
        assert!(o.contains("not available") && !o.contains("Not found"), "{o}");
    }

    // ---------- phase 2: rules ----------

    #[test]
    fn form_factor_from_chassis_not_battery() {
        let mut s = hp();
        s.system.chassis_types = vec![3];
        assert_eq!(form(&s), Form::Desktop); // has a battery, is still a desktop
        for (c, f) in [(31, Form::Laptop), (13, Form::AllInOne), (36, Form::MiniPc), (24, Form::Desktop), (99, Form::Laptop)] {
            s.system.chassis_types = vec![c];
            assert_eq!(form(&s), f, "chassis {c}"); // 99 unknown: HP model table says laptop
        }
        s.system.model = "Foo 9000".into();
        s.battery = None; // SODIMM + battery would now be inferred as a laptop
        assert_eq!(form(&s), Form::Unknown);
        s.system.chassis_types = vec![];
        let a = analyze(&s);
        assert!(!all_text(&a).contains("in this laptop"));
    }

    #[test]
    fn cache_sizes() {
        assert_eq!(cache_str(Some(512)), "512 KB");
        assert_eq!(cache_str(Some(7680)), "7.5 MB");
        assert_eq!(cache_str(Some(16384)), "16 MB");
        assert_eq!(cache_str(None), "not available");
    }

    #[test]
    fn single_big_stick_capped_at_max() {
        let mut s = fx!("2022_i7_12700h_ddr5_rtx3060.json");
        s.ram.sticks.remove(1);
        s.ram.sticks[0].size_gb = 32.0;
        let a = analyze(&s);
        let f = a.findings.iter().find(|f| f.title.contains("Single channel")).unwrap();
        assert!(f.action.contains("Add a matching 32 GB"), "{}", f.action); // 64 GB max: allowed
        s.ram.smbios_max_gb = Some(32.0);
        let f = analyze(&s).findings.into_iter().find(|f| f.title.contains("Single channel")).unwrap();
        assert!(!f.action.contains("Add a matching 32 GB") && f.buy[0].contains("2 × 16 GB"), "{f:?}");
    }

    #[test]
    fn unknown_cpu_is_noted() {
        let mut s = hp();
        s.system.model = "Foo 9000".into();
        s.cpu.name = "Foo CPU 9000".into();
        let a = analyze(&s);
        assert!(page_text(page(&a, "CPU")).contains("not in RigCheck's database yet"));
        assert_eq!(a.max_ram.source, Source::Estimate);
    }

    #[test]
    fn firmware_note_only_for_same_oem() {
        let mut s = hp();
        assert!(analyze(&s).findings.iter().any(|f| f.title.contains("firmware update")));
        s.disks[0].firmware = "5M2QEXF7".into();
        assert!(!analyze(&s).findings.iter().any(|f| f.title.contains("firmware update")));
    }

    // ---------- fix pass ----------

    fn ultra() -> Spec {
        fx!("2018_i5_8250u_ultrabook.json")
    }

    fn ram_text(a: &Analysis) -> String {
        a.findings.iter().filter(|f| f.part == "RAM").map(|f| format!("{f:?}")).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn fix1_no_contradictory_low_ram_advice() {
        // 8 GB + matching stick = 16 GB: the low-RAM finding must not tell them to buy again.
        let a = analyze(&ultra());
        assert!(a.findings.iter().any(|f| f.title.contains("Single channel")));
        assert!(!a.findings.iter().any(|f| f.title.starts_with("Only ")), "{}", ram_text(&a));
        // 4 GB + matching stick = 8 GB: still low, but one story: add the stick, no second buy list.
        let a = analyze(&fx!("2018_desktop_i3_8100_nulls.json"));
        let f = a.findings.iter().find(|f| f.title == "Only 4 GB RAM").expect("low ram");
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.buy.is_empty() && f.alternatives.is_empty() && !f.action.contains("2 matching"), "{f:?}");
        assert!(f.action.contains("8 GB"), "{}", f.action);
    }

    #[test]
    fn fix2_use_case_names_smallest_ram_target() {
        let a = analyze(&fx!("2018_desktop_i3_8100_nulls.json"));
        let u = uc(&a, "Office");
        assert!(u.reason.contains("upgrade RAM to 8 GB") && !u.reason.contains("64 GB"), "{}", u.reason);
    }

    #[test]
    fn fix2_smbios_max_clamped_for_unknown_cpu() {
        let mut s = hp();
        s.system.model = "Foo 9000".into();
        s.cpu.name = "Foo CPU 9000".into();
        s.ram.smbios_max_gb = Some(2048.0);
        let a = analyze(&s);
        assert_eq!((a.max_ram.value.as_str(), a.max_ram.source), ("128 GB", Source::Estimate));
        assert!(!all_text(&a).contains("2048"));
    }

    #[test]
    fn fix3_faster_sticks_note() {
        let mut s = fx!("2023_desktop_r9_7950x_rtx4090.json");
        s.ram.sticks.remove(1);
        s.ram.slots = Some(2);
        let a = analyze(&s);
        assert!(ram_buy_advice(&a));
        assert!(!all_text(&a).contains("will run at") && !ram_text(&a).contains("will run at"), "{}", ram_text(&a));
        // laptop: note stays, and uses the configured speed (never lower than the sticks run)
        let a = analyze(&hp());
        assert!(a.findings.iter().any(|f| f.dont_buy.iter().any(|d| d.contains("will run at 3200"))));
        let mut s = ultra();
        s.ram.sticks[0].rated_mhz = Some(3200);
        s.ram.sticks[0].configured_mhz = Some(2666);
        let t = ram_text(&analyze(&s));
        assert!(t.contains("will run at 2666") && !t.contains("will run at 2400"), "{t}");
    }

    #[test]
    fn fix4_unknown_ddr_no_garbage() {
        let a = analyze(&fx!("2024_ultra7_258v.json"));
        let t = page_text(page(&a, "RAM"));
        assert!(!t.contains("-8533") && !t.contains("Unknown"), "{t}");
        let mut s = ultra();
        s.ram.sticks[0].ddr = String::new();
        let a = analyze(&s);
        let f = a.findings.iter().find(|f| f.title.contains("Single channel")).unwrap();
        assert!(!f.buy[0].contains(" -") && f.buy[0].contains("DDR4-2400 SODIMM"), "{:?}", f.buy);
        assert!(!page_text(page(&a, "RAM")).contains("\"-"), "{}", page_text(page(&a, "RAM")));
        // form "Unknown" is never printed
        s.ram.sticks[0].form = "Unknown".into();
        let t = ram_text(&analyze(&s));
        assert!(!t.contains("Unknown") && !t.contains("\"-"), "{t}");
    }

    #[test]
    fn fix5_soldered_by_form_code() {
        let mut s = ultra();
        s.ram.sticks[0].form = String::new();
        s.ram.sticks[0].form_code = Some(10);
        let a = analyze(&s);
        assert!(!ram_buy_advice(&a), "{}", ram_text(&a));
        assert!(page_text(page(&a, "RAM")).contains("Soldered"));
        for (code, form) in [(4, "Chip"), (10, "Row of chips"), (15, "Die")] {
            let mut st = ultra().ram.sticks[0].clone();
            st.form = form.into();
            assert!(stick_soldered(&st), "{form}");
            st.form = String::new();
            st.form_code = Some(code);
            assert!(stick_soldered(&st), "{code}");
        }
        let mut st = ultra().ram.sticks[0].clone();
        st.form_code = Some(13); // WMI 13 = SMBIOS 14 (SRIMM), not soldered
        assert!(!stick_soldered(&st));
    }

    #[test]
    fn fix7_unknown_gpu_skips_tier_check() {
        let mut s = hp();
        s.gpus = vec![Gpu { name: "NVIDIA GeForce RTX 6090".into(), vram_gb: Some(16.0), ..Default::default() }];
        let a = analyze(&s);
        assert!(a.use_cases.iter().all(|u| !u.reason.contains("GPU class")), "{:?}", a.use_cases.iter().map(|u| &u.reason).collect::<Vec<_>>());
        assert!(page_text(page(&a, "GPU")).contains("(estimate)"));
        let a = analyze(&hp());
        assert!(!page_text(page(&a, "GPU")).contains("(estimate)"));
    }

    #[test]
    fn fix8_form_inferred_when_chassis_silent() {
        let mut s = fx!("2018_desktop_i3_8100_nulls.json");
        s.battery = Some(Battery { design_mwh: Some(1000), full_mwh: Some(900), cycles: None });
        for c in [vec![2], vec![1], vec![]] {
            s.system.chassis_types = c;
            assert_eq!(form(&s), Form::Desktop);
            let a = analyze(&s);
            assert!(a.findings.iter().any(|f| f.title.contains("Graphics card and CPU can be upgraded")));
            assert!(page_text(page(&a, "Battery")).contains("UPS"));
        }
        // SODIMM + battery = laptop; SODIMM without battery stays unknown
        let mut l = ultra();
        l.system.model = "Foo 9000".into();
        l.system.chassis_types = vec![2];
        assert_eq!(form(&l), Form::Laptop);
        l.battery = None;
        assert_eq!(form(&l), Form::Unknown);
    }

    #[test]
    fn fixa_replace_gpu_and_low_profile() {
        let a = analyze(&fx!("2019_desktop_i5_9400f_gtx1660s_ups.json"));
        let u = uc(&a, "Video editing 4K");
        assert!(u.reason.contains("replace the GPU with one") && !u.reason.contains("add a GPU"), "{}", u.reason);
        let mut s = fx!("2018_desktop_i3_8100_nulls.json");
        let adds = |s: &Spec| analyze(s).use_cases.into_iter().map(|u| u.reason).filter(|r| r.contains("add a ")).collect::<Vec<_>>();
        assert!(!adds(&s).is_empty() && adds(&s).iter().all(|r| !r.contains("low-profile")));
        s.system.chassis_types = vec![4];
        assert!(adds(&s).iter().all(|r| r.contains("check it fits (low-profile case)")));
        s.system.chassis_types = vec![16];
        assert!(adds(&s).iter().all(|r| r.contains("low-profile")));
    }

    #[test]
    fn fixb_battery_sanity() {
        let mut s = hp();
        for (d, f) in [(Some(0xFFFF_FFFF), Some(40000)), (Some(50000), Some(0)), (Some(0), Some(40000)), (Some(50000), Some(0xFFFF_FFFF))] {
            s.battery = Some(Battery { design_mwh: d, full_mwh: f, cycles: None });
            assert!(battery_health(&s).is_none(), "{d:?} {f:?}");
            let t = page_text(page(&analyze(&s), "Battery"));
            assert!(t.contains("not available") && !t.contains("4294967295"), "{t}");
        }
        // overshoot clamps to 100%
        s.system.model = "Foo 9000".into();
        s.battery = Some(Battery { design_mwh: Some(40000), full_mwh: Some(45000), cycles: None });
        assert_eq!(battery_health(&s).unwrap().2, 100.0);
        assert!(!page_text(page(&analyze(&s), "Battery")).contains("113"));
    }

    fn linux_hp() -> Spec {
        let mut s = hp();
        s.platform = "linux".into();
        s
    }

    #[test]
    fn empty_identity_fields_say_not_available() {
        let mut s = linux_hp();
        (s.system.manufacturer, s.system.model, s.system.sku) = (String::new(), String::new(), String::new());
        (s.system.bios_version, s.system.bios_date) = (String::new(), String::new());
        let t = page_text(page(&analyze(&s), "Overview"));
        assert!(!t.contains("\"()\"") && !t.contains("\"Machine\", \"\""), "{t}");
        assert!(t.contains("\"SKU\", \"not available\""), "{t}");
    }

    #[test]
    fn linux_use_case_column() {
        let a = analyze(&linux_hp());
        let Block::Table(h, rows) = page(&a, "Use cases").blocks.iter().find(|b| matches!(b, Block::Table(..))).unwrap() else { unreachable!() };
        // The app wraps only the last column, so the Linux note lives inside "Why".
        assert_eq!(h.last().unwrap(), "Why");
        assert!(rows.iter().all(|r| r.len() == h.len() && r.last().unwrap().contains("On Linux:")));
        assert!(uc(&a, "Civil engineering - BIM").linux_note.unwrap().contains("Windows-only"));
        let w = analyze(&hp());
        assert!(!page_text(page(&w, "Use cases")).contains("On Linux"));
        assert!(w.use_cases.iter().all(|u| u.linux_note.is_none()));
    }

    #[test]
    fn linux_wording() {
        let mut s = linux_hp();
        s.trim_enabled = Some(false);
        let a = analyze(&s);
        assert!(a.findings.iter().any(|f| f.action.contains("fstrim.timer")));
        assert!(a.findings.iter().any(|f| f.action.contains("fwupdmgr")));
        let t = format!("{}\n{:?}", all_text(&a), a.findings).to_lowercase();
        assert!(!t.contains("administrator") && !t.contains("admin terminal") && t.contains("smartctl"), "{t}");
        s.disks.iter_mut().for_each(|d| d.media = "HDD".into());
        assert!(analyze(&s).findings.iter().any(|f| f.title == "The system runs from a hard disk"));
        s.platform.clear();
        assert!(analyze(&s).findings.iter().any(|f| f.title == "Windows runs from a hard disk"));
    }

    #[test]
    fn linux_no_sticks() {
        let mut s = linux_hp();
        s.ram.sticks.clear();
        let a = analyze(&s);
        assert!(!a.findings.iter().any(|f| f.part == "RAM"));
        assert!(page_text(page(&a, "RAM")).contains("sudo dmidecode -t memory"));
    }

    #[test]
    fn virtual_machine_no_shopping() {
        let mut s = hp();
        s.system.is_virtual = Some(true);
        let a = analyze(&s);
        assert!(a.findings.iter().all(|f| f.buy.is_empty()), "{:?}", a.findings);
        assert!(a.findings.is_empty());
        assert!(a.use_cases.iter().all(|u| u.after == u.now));
        assert!(page_text(page(&a, "Overview")).contains("virtual machine"));
        assert_eq!(a.use_cases.len(), 20);
    }

    #[test]
    fn fixe_refresh_rate_default() {
        let mut s = hp();
        for hz in [0, 1] {
            s.displays[0].hz = hz;
            let t = page_text(page(&analyze(&s), "Display"));
            assert!(t.contains("default") && !t.contains(" Hz"), "{t}");
        }
        s.displays[0].hz = 60;
        assert!(page_text(page(&analyze(&s), "Display")).contains("60 Hz"));
    }

    fn stickless(total_kb: f64) -> Spec {
        let mut s = linux_hp();
        s.ram.sticks.clear();
        s.ram.slots = None;
        s.ram.smbios_max_gb = None;
        s.system.model = "Foo 9000".into();
        s.ram.total_gb = (total_kb / 1024.0 / 1024.0 * 10.0).round() / 10.0;
        s
    }

    #[test]
    fn stickless_ram_rounds_up_to_even_gb() {
        for (gb_in, want) in [(15.3, 16.0), (31.3, 32.0), (7.8, 8.0), (19.3, 20.0), (16.0, 16.0)] {
            let mut s = stickless(0.0);
            s.ram.total_gb = gb_in;
            assert_eq!(installed_ram(&s), want, "{gb_in}");
            assert_eq!(solder(&s), Solder::Unknown);
        }
    }

    #[test]
    fn stickless_16gb_programming_is_good() {
        let a = analyze(&stickless(16_017_000.0));
        let p = uc(&a, "Programming (CS student, web)");
        assert_eq!(p.now, Mark::Good, "{}", p.reason);
        assert!(a.use_cases.iter().all(|u| !u.reason.contains("15.3")));
        assert!(page_text(page(&a, "RAM")).contains("Estimate"));
    }

    #[test]
    fn stickless_never_suggests_ram_upgrade() {
        let mut s = stickless(8_000_000.0);
        s.system.chassis_types = vec![3]; // desktop: GPU path too
        for s in [s.clone(), stickless(8_000_000.0)] {
            let a = analyze(&s);
            assert!(a.use_cases.iter().all(|u| !u.reason.contains("upgrade RAM")), "{:?}", a.use_cases.iter().map(|u| &u.reason).collect::<Vec<_>>());
            assert!(a.findings.iter().all(|f| !f.action.contains("RAM") || f.part != "RAM"));
        }
        // RAM-only shortfall: after == now
        let a = analyze(&stickless(8_000_000.0));
        let p = uc(&a, "Android app development");
        assert_eq!(p.after, p.now);
    }

    #[test]
    fn dmidecode_hint_only_with_dmi_and_not_vm() {
        let mut s = linux_hp();
        s.ram.sticks.clear();
        assert!(page_text(page(&analyze(&s), "RAM")).contains("sudo dmidecode"));
        let mut v = s.clone();
        v.system.is_virtual = Some(true);
        assert!(!page_text(page(&analyze(&v), "RAM")).contains("dmidecode"));
        let mut n = s;
        (n.system.manufacturer, n.system.model, n.system.bios_version, n.system.bios_date, n.system.sku) = Default::default();
        assert!(!page_text(page(&analyze(&n), "RAM")).contains("dmidecode"));
    }

    #[test]
    fn gpu_blank_driver_date_is_dash_and_fallback_name_is_class_unknown() {
        let mut s = linux_hp();
        s.gpus = vec![Gpu { name: "AMD GPU [1002:744c]".into(), ..Default::default() }];
        let t = page_text(page(&analyze(&s), "GPU"));
        assert!(t.contains("class unknown"), "{t}");
        assert!(t.ends_with("\"-\"]])]") || t.contains("\"-\"]"), "{t}");
    }

    #[test]
    fn vram_within_quarter_gb_meets_requirement() {
        let c = Caps { ram: 32.0, vram: Some(3.8), tier: Some(3), cuda: true, cores: Some(8), dgpu: true, low_profile: false };
        let r = Req { ram_gb: 8.0, vram_gb: 4.0, gpu_tier: 1, cuda: false, cores: 4, or_ram_gb: None };
        assert!(shortfalls(&c, &r).is_empty(), "{:?}", shortfalls(&c, &r));
        let c2 = Caps { vram: Some(3.7), ..c };
        assert!(!shortfalls(&c2, &r).is_empty());
    }
}
