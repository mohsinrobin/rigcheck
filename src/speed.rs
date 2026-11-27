//! Speed page: rules over `Spec.speed` (and `Spec.software`). Read-only advice: what we saw, why it matters, how to fix.
use crate::advisor::{finding, Block, Finding, Kind, Page, Severity, Source};
use crate::spec::{Service, Spec, StartupItem};

const STARTUP_SETTINGS: &str = "ms-settings:startupapps";
const STORAGE_SETTINGS: &str = "ms-settings:storagesense";
const POWER_SETTINGS: &str = "ms-settings:powersleep";
const SERVICES_SETTINGS: &str = "services.msc";

/// Startup entries (lower-case match on name + command) that are usually updaters or launchers nobody needs at boot.
const HEAVY_STARTUP: &[(&str, &str)] = &[
    ("adobe", "Adobe updater/launcher"), ("googleupdate", "Google updater"), ("google update", "Google updater"),
    ("edgeupdate", "Edge updater"), ("steam", "Steam"), ("epicgames", "Epic Games launcher"), ("epic games", "Epic Games launcher"),
    ("eadesktop", "EA app"), ("ea app", "EA app"), ("ubisoft", "Ubisoft Connect"), ("uplay", "Ubisoft Connect"),
    ("discord", "Discord"), ("spotify", "Spotify"), ("teams", "Teams"), ("skype", "Skype"), ("zoom", "Zoom"),
    ("ccleaner", "CCleaner"), ("itunes", "iTunes helper"), ("razer", "Razer helper"), ("corsair", "Corsair helper"),
    ("icue", "Corsair helper"), ("logitech", "Logitech helper"), ("lghub", "Logitech helper"),
    ("lenovo", "Lenovo vendor tool"), ("dell", "Dell vendor tool"), ("asus", "ASUS vendor tool"), ("armoury", "ASUS vendor tool"),
    ("acer", "Acer vendor tool"), ("msi center", "MSI vendor tool"), ("dragon center", "MSI vendor tool"),
    ("hp ", "HP vendor tool"), ("hpsupport", "HP vendor tool"), ("omen", "HP vendor tool"),
];
/// Usually fine to leave on.
const FINE_STARTUP: &[&str] = &["onedrive"];

/// Third-party services that are often always-on without the user knowing (category, patterns on name + display + path).
const SERVICE_KINDS: &[(&str, &[&str])] = &[
    ("VPN client", &["vpn", "wireguard", "anyconnect", "forticlient"]),
    ("Remote access", &["teamviewer", "anydesk", "logmein", "splashtop", "vnc", "parsec", "rustdesk", "remote desktop helper"]),
    ("Updater", &["updater", "update service", "updateservice", "autoupdate", "gupdate", "armsvc"]),
    ("Vendor tool/telemetry", &["telemetry", "analytics", "lenovo", "dell", "asus", "acer", "razer", "corsair", "logitech", "hp ", "hpsa", "msi center", "dragon center"]),
    ("Game launcher", &["steam", "epic", "easyanticheat", "battleye", "vanguard", "ubisoft", "eabackground", "riot"]),
    ("Printer/scanner helper", &["epson", "canon", "brother", "printer", "scanner"]),
];

/// Power-plan families (kept as names: the scan maps GUIDs to these English names).
const HIGH_PLANS: &[&str] = &["high performance", "ultimate performance"];
const LAPTOP_CHASSIS: &[u32] = &[8, 9, 10, 14, 30, 31, 32];

fn sp(sev: Severity, part: &'static str, title: String, detail: &str, action: &str, settings: Option<&'static str>) -> Finding {
    let mut f = finding(sev, part, title);
    f.kind = Kind::Speed;
    f.detail = detail.into();
    f.action = action.into();
    f.settings = settings;
    f
}

fn enabled_startup(s: &Spec) -> Vec<&StartupItem> {
    s.software.startup.iter().filter(|i| i.enabled != Some(false)).collect()
}

fn startup_note(i: &StartupItem) -> &'static str {
    let t = format!("{} {}", i.name, i.command).to_lowercase();
    if FINE_STARTUP.iter().any(|p| t.contains(p)) {
        return "Usually fine";
    }
    HEAVY_STARTUP.iter().find(|(p, _)| t.contains(p)).map_or("", |(_, l)| l)
}

fn service_kind(v: &Service) -> Option<&'static str> {
    let t = format!("{} {} {}", v.name, v.display, v.path).to_lowercase();
    SERVICE_KINDS.iter().find(|(_, ps)| ps.iter().any(|p| t.contains(p))).map(|(k, _)| *k)
}

fn auto_third_party(s: &Spec) -> Vec<&Service> {
    s.software.services.iter().filter(|v| !v.microsoft && v.start_mode.eq_ignore_ascii_case("auto") && v.state.eq_ignore_ascii_case("running")).collect()
}

fn startup_table(s: &Spec) -> Block {
    Block::Table(
        vec!["Name".into(), "Where".into(), "Note".into()],
        enabled_startup(s).into_iter().map(|i| vec![i.name.clone(), i.location.clone(), startup_note(i).into()]).collect(),
    )
}

fn services_table(s: &Spec) -> Block {
    Block::Table(
        vec!["Service".into(), "Type".into()],
        auto_third_party(s).into_iter().filter_map(|v| service_kind(v).map(|k| vec![if v.display.is_empty() { v.name.clone() } else { v.display.clone() }, k.into()])).collect(),
    )
}

fn memory_table(s: &Spec) -> Block {
    Block::Table(vec!["Program".into(), "Memory".into()], s.speed.top_memory.iter().map(|p| vec![p.name.clone(), format!("{:.0} MB", p.value)]).collect())
}

/// All checks: the problems, and one line per check that ran and passed.
fn evaluate(s: &Spec) -> (Vec<Finding>, Vec<String>) {
    let mut out = vec![];
    let mut ok = vec![];
    let sp_ = &s.speed;
    if !sp_.checked {
        return (out, ok);
    }

    // Startup
    let on = enabled_startup(s);
    if s.software.startup.is_empty() {
        // nothing read: no verdict
    } else if on.len() > 5 {
        let heavy = on.iter().filter(|i| !matches!(startup_note(i), "" | "Usually fine")).count();
        let sev = if on.len() > 10 { Severity::Medium } else { Severity::Low };
        out.push(sp(sev, "Startup", format!("{} programs start with Windows ({heavy} look like updaters or launchers)", on.len()),
            "Every program that starts with Windows uses memory and disk while the PC is still booting, so sign-in takes longer and the PC feels busy for minutes.",
            "Settings, Apps, Startup: switch off what you don't need right away (launchers, updaters, chat apps). They still work when you open them.", Some(STARTUP_SETTINGS)));
    } else {
        ok.push(format!("Startup: {} programs start with Windows", on.len()));
    }

    // Services
    if !s.software.services.is_empty() {
        let known = auto_third_party(s).into_iter().filter(|v| service_kind(v).is_some()).count();
        if known >= 1 {
            let sev = if known >= 8 { Severity::Medium } else { Severity::Low };
            out.push(sp(sev, "Services", format!("{known} always-on background services from other vendors (VPN, remote access, updaters, launchers…)"),
                "These run all day even when you don't use the program, taking a little memory and CPU each, and some keep the disk or network busy.",
                "Only if you know what a service is: open Services, double-click it and set Startup type to Manual. Leave anything you don't recognise alone.", Some(SERVICES_SETTINGS)));
        } else {
            ok.push("Services: no unneeded third-party services running all the time".into());
        }
    }

    // Storage
    let mut vol_ok = true;
    for v in sp_.volumes.iter().filter(|v| v.size_gb > 0.0) {
        let pct = 100.0 * v.free_gb / v.size_gb;
        let name = if v.label.is_empty() { v.letter.clone() } else { format!("{} ({})", v.letter, v.label) };
        let t = format!("{name} is almost full: {:.0} GB free of {:.0} GB ({pct:.0}%)", v.free_gb, v.size_gb);
        if v.system && pct < 15.0 {
            vol_ok = false;
            let sev = if pct < 10.0 { Severity::High } else { Severity::Medium };
            out.push(sp(sev, "Storage", t, "Windows needs free space for updates, temporary files and the paging file. A nearly full system drive slows everything and can stop updates.",
                "Run Storage Sense, uninstall programs you don't use, and move big files (videos, games) to another drive.", Some(STORAGE_SETTINGS)));
        } else if !v.system && pct < 10.0 {
            vol_ok = false;
            out.push(sp(Severity::Low, "Storage", t, "A very full drive gets slower and has less room to work.", "Delete or move files you don't need, or use a bigger drive.", Some(STORAGE_SETTINGS)));
        }
    }
    if !sp_.volumes.is_empty() && vol_ok {
        ok.push("Storage: every drive has enough free space".into());
    }
    match sp_.temp_mb {
        Some(m) if m > 2000.0 => out.push(sp(Severity::Low, "Storage", format!("{:.1} GB of temporary files", m / 1024.0),
            "Old temporary files fill the system drive and slow cleanup tools and backups.", "Settings, System, Storage: turn on Storage Sense, or click Temporary files and remove them.", Some(STORAGE_SETTINGS))),
        Some(_) => ok.push("Storage: temporary files are small".into()),
        None => {}
    }
    if let Some(m) = sp_.downloads_mb.filter(|m| *m > 20000.0) {
        out.push(sp(Severity::Info, "Storage", format!("The Downloads folder holds {:.0} GB", m / 1024.0),
            "It isn't slowing the PC by itself, but it eats the free space Windows needs.", "Sort Downloads and delete or move what you no longer need.", Some(STORAGE_SETTINGS)));
    }

    // Memory
    let commit = match (sp_.commit_used_gb, sp_.commit_limit_gb) {
        (Some(u), Some(l)) if l > 0.0 => Some((u, l)),
        _ => None,
    };
    if let Some((u, l)) = commit {
        if u / l > 0.85 {
            out.push(sp(Severity::High, "Memory", format!("Windows is using the disk as extra RAM ({u:.1} of {l:.1} GB committed)"),
                "When programs ask for more memory than the RAM holds, Windows swaps data to the disk, which is far slower: everything stutters.",
                "Close programs and browser tabs you don't need (see the top memory users below). If it happens daily, you need more RAM.", None));
        } else {
            ok.push(format!("Memory: {u:.1} of {l:.1} GB committed"));
        }
    }
    if let Some(p) = sp_.ram_used_pct {
        if p > 85.0 {
            out.push(sp(Severity::Medium, "Memory", format!("{p:.0}% of the RAM is in use"),
                "With little free RAM, Windows has to drop cached data and swap to disk, so switching programs gets slow.",
                "Close what you don't use; check the top memory users below.", None));
        } else {
            ok.push(format!("Memory: {p:.0}% of the RAM in use"));
        }
    }

    // CPU & power
    let plan = sp_.power_plan.to_lowercase();
    let laptop = s.system.chassis_types.iter().any(|c| LAPTOP_CHASSIS.contains(c));
    if laptop && HIGH_PLANS.contains(&plan.as_str()) {
        out.push(sp(Severity::Medium, "CPU & power", format!("A laptop on the \"{}\" power plan", sp_.power_plan),
            "This keeps the CPU at full speed all the time: more heat, louder fans, a shorter battery life, and often slower speeds once it throttles.",
            "Settings, System, Power: choose Balanced.", Some(POWER_SETTINGS)));
    } else if plan == "power saver" && sp_.on_battery == Some(false) {
        out.push(sp(Severity::Low, "CPU & power", "Power saver plan while plugged in".into(),
            "Power saver limits the CPU speed to save energy, which makes the PC feel slow even though it is plugged in.", "Settings, System, Power: choose Balanced.", Some(POWER_SETTINGS)));
    } else if !plan.is_empty() {
        ok.push(format!("Power plan: {}", sp_.power_plan));
    }
    if let Some(p) = sp_.top_cpu.iter().find(|p| p.value > 25.0) {
        out.push(sp(Severity::Medium, "CPU & power", format!("{} is using {:.0}% of the CPU right now", p.name, p.value),
            "One busy program leaves less processor time for everything else.", "Check whether you need it running; close or restart it. If it keeps happening, update or reinstall it.", None));
    } else if !sp_.top_cpu.is_empty() {
        ok.push("CPU: no program is hogging the processor".into());
    }
    match sp_.uptime_days {
        Some(d) if d > 14.0 => out.push(sp(Severity::Low, "CPU & power", format!("Not restarted for {d:.0} days"),
            "Memory leaks and pending updates build up over time, and Windows gets sluggish.", "Restart the PC (Restart, not Shut down: Fast Startup keeps the old session).", Some(POWER_SETTINGS))),
        Some(_) => ok.push("Uptime: restarted recently".into()),
        None => {}
    }

    // Background
    let hdd = !s.disks.is_empty() && s.disks.iter().all(|d| d.media.eq_ignore_ascii_case("HDD"));
    if sp_.sysmain_running == Some(false) && hdd {
        out.push(sp(Severity::Low, "Background", "SysMain (Superfetch) is stopped on a hard disk".into(),
            "SysMain preloads your common programs into RAM; on a hard disk that noticeably shortens app start times.", "Open Services, double-click SysMain, set Startup type to Automatic and Start.", Some(SERVICES_SETTINGS)));
    } else if sp_.sysmain_running.is_some() {
        ok.push("Background: SysMain is fine".into());
    }
    (out, ok)
}

/// Speed findings (`kind = Kind::Speed`). Empty when `Spec.speed.checked` is false.
pub fn findings(s: &Spec) -> Vec<Finding> {
    evaluate(s).0
}

/// The "Speed" page: summary line, findings grouped by area, hardware causes (from `hw`, the
/// hardware findings: flex-mode RAM, HDD, TRIM…), then passed checks.
pub fn page(s: &Spec, f: &[Finding], hw: &[Finding]) -> Page {
    if !s.speed.checked {
        return Page { title: "Speed", warn: false, blocks: vec![Block::Note(Severity::Info, "Not checked on this system yet.".into())] };
    }
    let (_, passed) = evaluate(s);
    let n = |sev| f.iter().filter(|x| x.severity == sev).count();
    let mut summary = format!("{} High · {} Medium · {} Low", n(Severity::High), n(Severity::Medium), n(Severity::Low));
    if n(Severity::Info) > 0 {
        summary += &format!(" · {} Info", n(Severity::Info));
    }
    summary += &format!(" · {} checks passed", passed.len());
    let top = f.iter().map(|x| x.severity).min().unwrap_or(Severity::Info);
    let mut blocks = vec![Block::Note(if f.is_empty() { Severity::Info } else { top }, summary)];

    for area in ["Startup", "Services", "Storage", "Memory", "CPU & power", "Background"] {
        let mine: Vec<&Finding> = f.iter().filter(|x| x.part == area).collect();
        if mine.is_empty() && area != "Memory" {
            continue;
        }
        blocks.push(Block::Kv(area.into(), format!("{} finding(s)", mine.len()), Source::Hardware));
        for x in mine {
            blocks.push(Block::Note(x.severity, x.title.clone()));
            if !x.detail.is_empty() {
                blocks.push(Block::Kv("Why".into(), x.detail.clone(), Source::Hardware));
            }
            if !x.action.is_empty() {
                blocks.push(Block::Kv("Fix".into(), x.action.clone(), Source::Hardware));
            }
            if let Some(uri) = x.settings {
                blocks.push(Block::Settings(if uri == SERVICES_SETTINGS { "Open Services" } else { "Open Windows Settings" }.into(), uri));
            }
            match area {
                "Startup" => blocks.push(startup_table(s)),
                "Services" => blocks.push(services_table(s)),
                _ => {}
            }
        }
        if area == "Memory" && !s.speed.top_memory.is_empty() {
            blocks.push(Block::Note(Severity::Info, "Top memory users".into()));
            blocks.push(memory_table(s));
        }
    }

    let causes: Vec<&Finding> = hw.iter().filter(|x| x.kind == Kind::Hardware && (x.part == "RAM" || x.part == "Storage") && x.severity <= Severity::Medium).collect();
    if !causes.is_empty() {
        blocks.push(Block::Kv("Hardware causes".into(), "Settings can't fix these: they come from the parts in this PC.".into(), Source::Hardware));
        for x in causes {
            blocks.push(Block::Note(x.severity, x.title.clone()));
            if !x.detail.is_empty() {
                blocks.push(Block::Kv("Why".into(), x.detail.clone(), Source::Hardware));
            }
            blocks.push(Block::Kv("See".into(), format!("the {} page", x.part), Source::Hardware));
        }
    }

    if !passed.is_empty() {
        blocks.push(Block::Kv("Passed checks".into(), String::new(), Source::Hardware));
        blocks.extend(passed.into_iter().map(|p| Block::Note(Severity::Info, p)));
    }
    Page { title: "Speed", warn: f.iter().any(|x| x.severity <= Severity::Medium), blocks }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advisor::analyze;
    use serde::Deserialize;

    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Overlay {
        speed: crate::spec::Speed,
        software: crate::spec::Software,
    }

    fn spec(part: &str) -> Spec {
        let mut s = crate::spec::parse(include_str!("../tests/fixtures/2021_hp_pavilion_15_ec2.json")).unwrap();
        let o: Overlay = serde_json::from_str(part).unwrap();
        s.speed = o.speed;
        s.software = o.software;
        s
    }
    fn clean() -> Spec { spec(include_str!("../tests/speed/clean.json")) }
    fn bloated() -> Spec { spec(include_str!("../tests/speed/bloated_gaming_pc.json")) }
    fn has(f: &[Finding], part: &str, sev: Severity) -> bool { f.iter().any(|x| x.part == part && x.severity == sev) }
    fn text(p: &Page) -> String { format!("{:?}", p.blocks) }

    #[test]
    fn clean_has_no_findings() {
        let s = clean();
        let f = findings(&s);
        assert!(f.is_empty(), "{:?}", f.iter().map(|x| &x.title).collect::<Vec<_>>());
        let p = page(&s, &f, &[]);
        assert!(!p.warn && text(&p).contains("0 High · 0 Medium · 0 Low") && text(&p).contains("Passed checks"));
    }

    #[test]
    fn bloated_fires_everything() {
        let s = bloated();
        let f = findings(&s);
        assert!(has(&f, "Startup", Severity::Medium));
        assert!(has(&f, "Services", Severity::Medium));
        assert!(has(&f, "Storage", Severity::High)); // C: 4 % free
        assert!(has(&f, "Storage", Severity::Low)); // temp 6 GB
        assert!(has(&f, "Memory", Severity::High)); // commit 21.5/23.3
        assert!(has(&f, "CPU & power", Severity::Low)); // uptime 40 d
        assert!(f.iter().all(|x| x.kind == Kind::Speed));
        assert!(f.iter().all(|x| !x.detail.is_empty() && !x.action.is_empty()));
        let st = f.iter().find(|x| x.part == "Startup").unwrap();
        assert_eq!(st.settings, Some("ms-settings:startupapps"));
        assert!(st.title.starts_with("22 programs"), "{}", st.title); // 25 listed, 3 disabled
        let p = page(&s, &f, &[]);
        assert!(p.warn);
        let t = text(&p);
        assert!(t.contains("Steam") && t.contains("Discord") && t.contains("Top memory users"));
        assert!(t.contains("VPN client") && t.contains("Remote access"));
    }

    #[test]
    fn disabled_startup_items_are_not_counted() {
        let mut s = clean();
        for i in s.software.startup.iter_mut() {
            i.enabled = Some(false);
        }
        s.software.startup.extend((0..12).map(|n| StartupItem { name: format!("App{n}"), enabled: Some(false), ..Default::default() }));
        assert!(!findings(&s).iter().any(|x| x.part == "Startup"));
        s.software.startup.iter_mut().take(6).for_each(|i| i.enabled = None); // unknown counts as enabled
        let f = findings(&s);
        assert!(has(&f, "Startup", Severity::Low));
    }

    #[test]
    fn laptop_on_high_performance() {
        let s = spec(include_str!("../tests/speed/laptop_high_perf.json"));
        assert!(s.system.chassis_types.contains(&10));
        let f = findings(&s);
        assert!(has(&f, "CPU & power", Severity::Medium));
        assert_eq!(f.len(), 1, "{:?}", f.iter().map(|x| &x.title).collect::<Vec<_>>());
        // same plan on a desktop: fine
        let mut d = s.clone();
        d.system.chassis_types = vec![3];
        assert!(findings(&d).is_empty());
    }

    #[test]
    fn power_saver_and_busy_cpu_and_sysmain() {
        let mut s = clean();
        s.speed.power_plan = "Power saver".into();
        s.speed.on_battery = Some(false);
        s.speed.top_cpu = vec![crate::spec::ProcUsage { name: "miner".into(), value: 40.0 }];
        s.speed.sysmain_running = Some(false);
        s.disks[0].media = "HDD".into();
        let f = findings(&s);
        assert!(f.iter().any(|x| x.part == "CPU & power" && x.severity == Severity::Low && x.title.contains("Power saver")));
        assert!(f.iter().any(|x| x.part == "CPU & power" && x.severity == Severity::Medium && x.title.contains("miner")));
        assert!(has(&f, "Background", Severity::Low));
    }

    #[test]
    fn hardware_causes_listed() {
        let s = bloated();
        let hw: Vec<Finding> = analyze(&s).findings.into_iter().filter(|x| x.kind == Kind::Hardware).collect();
        let p = page(&s, &findings(&s), &hw);
        let t = text(&p);
        assert!(t.contains("Hardware causes") && t.contains("Flex mode") && t.contains("the RAM page"), "{t}");
        assert!(!text(&page(&s, &findings(&s), &[])).contains("Hardware causes"));
    }

    #[test]
    fn not_checked() {
        let mut s = clean();
        s.speed.checked = false;
        assert!(findings(&s).is_empty());
        let p = page(&s, &[], &[]);
        assert!(!p.warn && text(&p).contains("Not checked"));
    }
}
