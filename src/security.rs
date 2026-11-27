//! Security page: rules over `Spec.security` (and `Spec.software`). Read-only advice: what we saw, why it matters, how to fix.
use crate::advisor::{Block, Finding, Kind, Page, Severity, Source};
use crate::spec::{Listener, Spec};
use Severity::{High, Low, Medium};

/// Page order of the areas (`Finding.part`).
const AREAS: [&str; 8] = ["Protection", "Network", "Remote access", "Updates", "Encryption", "Hardening", "Accounts", "Drivers"];

/// (first port, last port, name, severity, why). Only flagged when listening on all interfaces.
const RISKY_PORTS: &[(u16, u16, &str, Severity, &str)] = &[
    (23, 23, "Telnet", High, "Telnet sends everything, passwords included, unencrypted."),
    (21, 21, "FTP", Medium, "FTP sends passwords unencrypted and is a common target for attackers."),
    (2375, 2375, "Docker API (no TLS)", High, "Anyone who can reach this port gets full control of Docker, which means full control of this PC."),
    (5900, 5903, "VNC remote screen", High, "VNC often has a weak or no password and gives full control of the screen."),
    (3306, 3306, "MySQL / MariaDB", Medium, "Databases should not be open to the network; attackers guess passwords or use known flaws."),
    (5432, 5432, "PostgreSQL", Medium, "Databases should not be open to the network; attackers guess passwords or use known flaws."),
    (1433, 1433, "SQL Server", Medium, "Databases should not be open to the network; attackers guess passwords or use known flaws."),
    (6379, 6379, "Redis", High, "Redis usually has no password and lets anyone read, change or wipe its data."),
    (27017, 27017, "MongoDB", Medium, "Databases should not be open to the network; attackers guess passwords or use known flaws."),
    (9200, 9200, "Elasticsearch", Medium, "Elasticsearch often has no login, so anyone on the network can read or delete its data."),
    (11434, 11434, "Ollama (local AI)", Medium, "Anyone on your network can use your AI models and GPU without logging in."),
    (8888, 8888, "Jupyter notebook", High, "Jupyter runs code on this PC; if its token is missing or guessed, whoever connects controls the PC."),
];
/// Dev-server ports: Low, one combined finding.
const DEV_PORTS: [u16; 4] = [3000, 5000, 8000, 8080];

/// (needle in lowercase program/service name, label).
const REMOTE_TOOLS: &[(&str, &str)] = &[
    ("anydesk", "AnyDesk"),
    ("teamviewer", "TeamViewer"),
    ("chrome remote desktop", "Chrome Remote Desktop"),
    ("chromoting", "Chrome Remote Desktop"),
    ("rustdesk", "RustDesk"),
    ("splashtop", "Splashtop"),
    ("realvnc", "RealVNC"),
    ("tightvnc", "TightVNC"),
    ("ultravnc", "UltraVNC"),
    ("screenconnect", "ScreenConnect / ConnectWise"),
    ("connectwise", "ScreenConnect / ConnectWise"),
    ("logmein", "LogMeIn"),
    ("parsec", "Parsec"),
    ("supremo", "Supremo"),
    ("zoho assist", "Zoho Assist"),
    ("remote utilities", "Remote Utilities"),
];

/// Windows 11 feature-update end of support (Home/Pro): (first build, label, date).
const WIN11_EOS: &[(u32, &str, &str)] = &[
    (22000, "Windows 11 21H2", "2023-10-10"),
    (22621, "Windows 11 22H2", "2024-10-08"),
    (22631, "Windows 11 23H2", "2025-11-11"),
    (26100, "Windows 11 24H2", "2026-10-13"),
    (26200, "Windows 11 25H2", "2027-10-12"),
];
const WIN10_EOS: &str = "2025-10-14";

struct Audit {
    found: Vec<Finding>,
    /// (area, check) that passed.
    passed: Vec<(&'static str, &'static str)>,
}

impl Audit {
    /// `problem`: Some(true) = problem, Some(false) = passed, None = unknown (neither).
    fn check(&mut self, area: &'static str, name: &'static str, problem: Option<bool>, make: impl FnOnce() -> Finding) {
        match problem {
            Some(true) => self.found.push(make()),
            Some(false) => self.passed.push((area, name)),
            None => {}
        }
    }
}

fn fnd(sev: Severity, part: &'static str, title: String, detail: &str, action: &str, settings: Option<&'static str>) -> Finding {
    let mut f = crate::advisor::finding(sev, part, title);
    f.kind = Kind::Security;
    f.detail = detail.into();
    f.action = action.into();
    f.settings = settings;
    f
}

/// Days since 1970-01-01 for the leading "YYYY-MM-DD" of `s`.
fn days(s: &str) -> Option<i64> {
    let (y, m, d) = (s.get(0..4)?.parse::<i64>().ok()?, s.get(5..7)?.parse::<i64>().ok()?, s.get(8..10)?.parse::<i64>().ok()?);
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    Some(era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468)
}

fn all_interfaces(l: &Listener) -> bool {
    matches!(l.address.as_str(), "0.0.0.0" | "::" | "*" | "[::]")
}

fn listener_text(ls: &[&Listener]) -> String {
    let mut v: Vec<String> = ls.iter().map(|l| if l.process.is_empty() { format!("port {}", l.port) } else { format!("port {} ({})", l.port, l.process) }).collect();
    v.dedup();
    v.join(", ")
}

fn audit(s: &Spec) -> Audit {
    let mut a = Audit { found: vec![], passed: vec![] };
    let x = &s.security;
    let today = days(&s.scanned_at);
    let public_off = x.firewall.iter().any(|p| p.name.eq_ignore_ascii_case("Public") && p.enabled == Some(false));
    let rdp_on = x.rdp_enabled == Some(true);
    let exposed: Vec<&Listener> = x.listening.iter().filter(|l| all_interfaces(l) && l.protocol != "UDP").collect();

    // ---- Network
    let before = a.found.len();
    for &(lo, hi, name, sev, why) in RISKY_PORTS {
        let hits: Vec<&Listener> = exposed.iter().copied().filter(|l| (lo..=hi).contains(&l.port)).collect();
        if !hits.is_empty() {
            a.found.push(fnd(sev, "Network", format!("{name} is open to your whole network: {}", listener_text(&hits)), why,
                "Set the program to listen on 127.0.0.1 (this PC only) in its settings, or close it when not in use. You can also block the port: Windows Security > Firewall & network protection > Advanced settings > Inbound Rules.",
                Some("windowsdefender:")));
        }
    }
    let rdp_hits: Vec<&Listener> = exposed.iter().copied().filter(|l| l.port == 3389).collect();
    if !rdp_hits.is_empty() && !rdp_on {
        a.found.push(fnd(Medium, "Network", format!("Remote Desktop port is open to your whole network: {}", listener_text(&rdp_hits)),
            "Remote Desktop is a favourite target for password guessing and ransomware.", "Turn Remote Desktop off unless you need it, or block port 3389 in the firewall.", Some("ms-settings:remotedesktop")));
    }
    let dev: Vec<&Listener> = exposed.iter().copied().filter(|l| DEV_PORTS.contains(&l.port)).collect();
    if !dev.is_empty() {
        a.found.push(fnd(Low, "Network", format!("Development servers reachable from your Wi-Fi/LAN: {}", listener_text(&dev)),
            "Anyone on the same Wi-Fi or office network can open these; dev servers are rarely hardened and may expose files or debug tools.",
            "Start the server bound to localhost (for example --host 127.0.0.1) unless you need other devices to reach it.", None));
    }
    let smb: Vec<&Listener> = exposed.iter().copied().filter(|l| matches!(l.port, 135 | 139 | 445)).collect();
    if public_off && !smb.is_empty() {
        a.found.push(fnd(Medium, "Network", format!("Windows file-sharing ports are open and the Public firewall is off: {}", listener_text(&smb)),
            "On café or hotel Wi-Fi, strangers can reach file sharing, which attackers use to spread malware.", "Turn the Public firewall on (see Protection).", Some("windowsdefender:")));
    }
    if !x.listening.is_empty() && a.found.len() == before {
        a.passed.push(("Network", "No risky ports open to the network"));
    }

    // ---- Protection
    for p in &x.firewall {
        if p.enabled == Some(false) {
            let sev = if p.name.eq_ignore_ascii_case("Public") { High } else { Medium };
            a.found.push(fnd(sev, "Protection", format!("Firewall is off for {} networks", p.name),
                "Without the firewall, other devices on that network can reach every program on this PC that listens for connections.",
                "Open Windows Security > Firewall & network protection, select the network and turn Microsoft Defender Firewall on.", Some("windowsdefender:")));
        }
    }
    if !x.firewall.is_empty() && !x.firewall.iter().any(|p| p.enabled == Some(false)) {
        a.passed.push(("Protection", "Firewall on for all networks"));
    }
    let third_party: Vec<&String> = x.av_products.iter().filter(|n| { let n = n.to_lowercase(); !n.contains("defender") && !n.contains("microsoft") }).collect();
    a.check("Protection", "Real-time protection on", x.defender_realtime.map(|r| !r && third_party.is_empty()), || {
        fnd(High, "Protection", "Windows Defender real-time protection is off and no other antivirus is active".into(),
            "Viruses and ransomware can run without anything stopping them.", "Open Windows Security > Virus & threat protection > Manage settings and turn Real-time protection on.", Some("windowsdefender:"))
    });
    let defender_active = x.defender_realtime == Some(true) && third_party.is_empty();
    a.check("Protection", "Virus definitions up to date", x.defender_signature_age_days.filter(|_| defender_active).map(|d| d > 7), || {
        fnd(Medium, "Protection", format!("Virus definitions are {} days old", x.defender_signature_age_days.unwrap_or(0)),
            "Out-of-date definitions miss new malware.", "Open Windows Security > Virus & threat protection > Protection updates > Check for updates (or run Windows Update).", Some("windowsdefender:"))
    });
    a.check("Protection", "Tamper protection on", x.defender_tamper.filter(|_| defender_active).map(|t| !t), || {
        fnd(Low, "Protection", "Defender tamper protection is off".into(), "Malware can switch off your antivirus if tamper protection is off.",
            "Windows Security > Virus & threat protection > Manage settings > Tamper Protection: On.", Some("windowsdefender:"))
    });
    a.check("Protection", "Only one antivirus installed", if x.av_products.is_empty() { None } else { Some(third_party.len() >= 2) }, || {
        fnd(Medium, "Protection", format!("{} antivirus programs installed: {}", third_party.len(), third_party.iter().map(|n| n.as_str()).collect::<Vec<_>>().join(", ")),
            "Two antivirus programs fight each other, slow the PC down and can leave gaps.", "Keep one and uninstall the others (Settings > Apps > Installed apps).", Some("ms-settings:appsfeatures"))
    });

    // ---- Encryption
    let laptop = s.system.chassis_types.iter().any(|c| [8, 9, 10, 14, 30, 31, 32].contains(c));
    match x.bitlocker_system.as_str() {
        "on" | "encrypting" => a.passed.push(("Encryption", "System drive encrypted")),
        "off" => a.found.push(fnd(if laptop { Medium } else { Low }, "Encryption", "System drive is not encrypted".into(),
            if laptop { "If this laptop is lost or stolen, anyone can read your files by taking out the drive." } else { "Anyone with physical access can read your files by taking out the drive." },
            "Turn on BitLocker (Windows Pro) or Device encryption in Settings > Privacy & security > Device encryption. Save the recovery key somewhere other than this PC.", Some("ms-settings:deviceencryption"))),
        "unsupported" => a.found.push(fnd(Low, "Encryption", "Drive encryption (BitLocker) is not available on this Windows edition".into(),
            "Without encryption, anyone with physical access can read your files by taking out the drive.",
            "Check Settings > Privacy & security > Device encryption; if it is missing, consider upgrading to Windows Pro or encrypting with a trusted tool.", Some("ms-settings:deviceencryption"))),
        _ => {}
    }

    // ---- Updates
    if let Some(d) = x.last_update_days {
        let sev = if d > 60 { Some(High) } else if d > 30 { Some(Medium) } else { None };
        match sev {
            Some(sev) => a.found.push(fnd(sev, "Updates", format!("Windows has not been updated for {d} days"), "Security fixes are released every month; without them known holes stay open.",
                "Settings > Windows Update > Check for updates, install, and restart.", Some("ms-settings:windowsupdate"))),
            None => a.passed.push(("Updates", "Windows updated in the last 30 days")),
        }
    }
    if let (Some(build), Some(today)) = (x.os_build, today) {
        let enterprise = ["enterprise", "education", "iot", "server"].iter().any(|k| x.os_edition.to_lowercase().contains(k));
        let (label, date) = if build < 22000 { ("Windows 10".to_string(), WIN10_EOS) } else {
            match WIN11_EOS.iter().rev().find(|e| build >= e.0) { Some(e) => (e.1.to_string(), e.2), None => ("".into(), "") }
        };
        if let Some(end) = days(date) {
            let left = end - today;
            let verb = if left < 0 { "support ended on" } else { "support ends on" };
            let sev = if left < 0 { Some(if enterprise { Low } else { High }) } else if left <= 60 { Some(Medium) } else { None };
            match sev {
                Some(sev) => a.found.push(fnd(sev, "Updates", format!("{label} {verb} {date}{}", if enterprise { " (check your edition: Enterprise/Education may have longer support)" } else { "" }),
                    "After end of support Microsoft stops fixing security holes, so new attacks keep working.",
                    if build < 22000 { "Upgrade to Windows 11 if this PC supports it (Settings > Windows Update), or plan a replacement; paid Extended Security Updates are the stop-gap." } else { "Install the latest Windows 11 feature update: Settings > Windows Update." },
                    Some("ms-settings:windowsupdate"))),
                None => a.passed.push(("Updates", "Windows version still supported")),
            }
        }
    }

    // ---- Remote access
    if rdp_on {
        let sev = if !rdp_hits.is_empty() && public_off { High } else { Medium };
        a.found.push(fnd(sev, "Remote access", "Remote Desktop is turned on".into(), "Remote Desktop lets anyone with your password sign in over the network; attackers scan the internet for it constantly.",
            "If you do not need it: Settings > System > Remote Desktop > Off. If you do, keep Windows updated, use a strong password and never forward port 3389 on your router.", Some("ms-settings:remotedesktop")));
    } else if x.rdp_enabled == Some(false) {
        a.passed.push(("Remote access", "Remote Desktop off"));
    }
    a.check("Remote access", "Remote Assistance off", x.remote_assistance.map(|r| r), || {
        fnd(Low, "Remote access", "Remote Assistance is allowed".into(), "It lets someone you invite take control of your PC; scammers abuse it with phone support tricks.",
            "System Properties > Remote > untick 'Allow Remote Assistance connections to this computer'.", Some("ms-settings:remotedesktop"))
    });
    let (mut tools, mut at_startup) = (Vec::<&str>::new(), false);
    for p in &s.software.programs {
        let n = p.name.to_lowercase();
        if let Some(t) = REMOTE_TOOLS.iter().find(|t| n.contains(t.0)) { tools.push(t.1); }
    }
    for sv in &s.software.services {
        let n = format!("{} {}", sv.name, sv.display).to_lowercase();
        if let Some(t) = REMOTE_TOOLS.iter().find(|t| n.contains(t.0)) {
            if sv.state.eq_ignore_ascii_case("Running") {
                tools.push(t.1);
                at_startup |= sv.start_mode.eq_ignore_ascii_case("Auto");
            }
        }
    }
    tools.sort();
    tools.dedup();
    if tools.is_empty() {
        a.passed.push(("Remote access", "No third-party remote-access tools"));
    } else {
        let sev = if at_startup || tools.len() >= 2 { Medium } else { Low };
        a.found.push(fnd(sev, "Remote access", format!("Remote-access tools found: {}", tools.join(", ")),
            "These let someone control this PC from elsewhere; if an account or access code leaks, so does your PC. Scammers also trick people into installing them.",
            "Uninstall any you do not use (Settings > Apps > Installed apps). Keep the rest updated, with a strong password and two-step sign-in, and unattended access off.", Some("ms-settings:appsfeatures")));
    }

    // ---- Hardening
    a.check("Hardening", "UAC on", x.uac_enabled.zip(x.uac_level).map(|(e, l)| !e || l == 0).or(x.uac_enabled.map(|e| !e)), || {
        fnd(High, "Hardening", "User Account Control (UAC) is off".into(), "Any program can change your system without asking, so malware gets admin rights silently.",
            "Search 'Change User Account Control settings' and move the slider to at least the second notch, then restart.", None)
    });
    a.check("Hardening", "SMBv1 off", x.smb1_enabled, || {
        fnd(High, "Hardening", "SMBv1 (old file-sharing protocol) is on".into(), "SMBv1 is what the WannaCry ransomware spread through.",
            "Run in an admin PowerShell: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol (or Windows Features > SMB 1.0 > untick), then restart.", None)
    });
    a.check("Hardening", "Memory integrity on", x.hvci.map(|v| !v), || {
        fnd(Low, "Hardening", "Memory integrity (core isolation) is off".into(), "It blocks malicious drivers from running in the heart of Windows.",
            "Windows Security > Device security > Core isolation details > Memory integrity: On (if a driver blocks it, update that driver).", Some("windowsdefender:"))
    });
    a.check("Hardening", "LSA protection on", x.lsa_protection.map(|v| !v), || {
        fnd(Low, "Hardening", "LSA protection is off".into(), "LSA holds your sign-in secrets; protecting it makes password theft harder.",
            "Windows Security > Device security > Core isolation details > Local Security Authority protection: On.", Some("windowsdefender:"))
    });
    a.check("Hardening", "PowerShell 2.0 removed", x.powershell_v2, || {
        fnd(Low, "Hardening", "PowerShell 2.0 is installed".into(), "It is an old version without modern protections that attackers use to dodge security tools.",
            "Run in an admin PowerShell: Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root", None)
    });
    a.check("Hardening", "AutoRun disabled", x.autorun_disabled.map(|v| !v), || {
        fnd(Low, "Hardening", "AutoRun is not disabled for USB sticks and discs".into(), "Malware on a plugged-in USB stick can start itself.",
            "Settings > Bluetooth & devices > AutoPlay > turn off 'Use AutoPlay for all media and devices'.", Some("ms-settings:autoplay"))
    });
    a.check("Hardening", "Secure Boot on", s.system.secure_boot.map(|v| !v), || {
        fnd(Medium, "Hardening", "Secure Boot is off".into(), "Without it, malware can hide in the startup process before Windows and antivirus load.",
            "Restart into the BIOS/UEFI setup and turn Secure Boot on (Windows must be installed in UEFI mode).", None)
    });
    a.check("Hardening", "TPM present", s.system.tpm_present.map(|v| !v), || {
        fnd(Low, "Hardening", "No TPM security chip found".into(), "The TPM protects encryption keys and sign-in; Windows 11 requires one.",
            "Check the BIOS/UEFI for 'fTPM', 'PTT' or 'Security Device' and enable it.", None)
    });

    // ---- Accounts
    if !x.users.is_empty() {
        let on = |u: &&crate::spec::UserAccount| u.enabled;
        let admin_acc = x.users.iter().find(|u| u.builtin && u.admin && u.enabled);
        let guest = x.users.iter().find(|u| u.builtin && !u.admin && u.enabled && !matches!(u.name.as_str(), "DefaultAccount" | "WDAGUtilityAccount"));
        let admins: Vec<&str> = x.users.iter().filter(on).filter(|u| u.admin).map(|u| u.name.as_str()).collect();
        let people: Vec<&str> = x.users.iter().filter(on).filter(|u| !u.builtin).map(|u| u.name.as_str()).collect();
        a.check("Accounts", "Built-in Administrator disabled", Some(admin_acc.is_some()), || {
            fnd(Medium, "Accounts", format!("The built-in Administrator account is enabled ({})", admin_acc.map(|u| u.name.as_str()).unwrap_or("")),
                "It is a well-known account name that attackers target, and it bypasses some protections.", "Disable it in an admin PowerShell: net user Administrator /active:no (use its local name).", Some("ms-settings:otherusers"))
        });
        a.check("Accounts", "Guest account disabled", Some(guest.is_some()), || {
            fnd(High, "Accounts", format!("The Guest account is enabled ({})", guest.map(|u| u.name.as_str()).unwrap_or("")),
                "A shared account without a password lets anyone use the PC.", "Disable it in an admin PowerShell: net user Guest /active:no (use its local name).", Some("ms-settings:otherusers"))
        });
        // ponytail: no "account without password" check: Windows sets PasswordRequired = false for
        // Microsoft-account/PIN users too, so without admin we can't tell. Add back with a reliable source.
        a.check("Accounts", "Few administrator accounts", Some(admins.len() > 2), || {
            fnd(Low, "Accounts", format!("{} enabled administrator accounts: {}", admins.len(), admins.join(", ")), "Every admin account is another way to take over the PC.",
                "Switch daily-use accounts to Standard: Settings > Accounts > Other users > Change account type.", Some("ms-settings:otherusers"))
        });
        if !people.is_empty() {
            a.found.push(fnd(Severity::Info, "Accounts", format!("Enabled accounts on this PC: {}", people.join(", ")), "An account you do not recognise could be someone else's way in.",
                "Check these are all yours or your staff's; remove the rest in Settings > Accounts > Other users.", Some("ms-settings:otherusers")));
        }
    }

    // ---- Drivers
    if let Some(today) = today.filter(|_| !x.drivers.is_empty()) {
        let mut old: Vec<_> = x.drivers.iter().filter(|d| ["display", "net", "bluetooth"].contains(&d.class.to_lowercase().as_str()))
            .filter_map(|d| days(&d.date).filter(|&t| today - t > 3 * 365).map(|t| (t, d))).collect();
        old.sort_by_key(|o| o.0);
        if old.is_empty() {
            a.passed.push(("Drivers", "Graphics, network and Bluetooth drivers under 3 years old"));
        } else {
            let list: Vec<String> = old.iter().take(10).map(|(_, d)| format!("{} ({}, {})", d.device, d.provider, d.date)).collect();
            let more = if old.len() > 10 { format!(" and {} more", old.len() - 10) } else { String::new() };
            a.found.push(fnd(Low, "Drivers", format!("{} graphics/network/Bluetooth drivers are over 3 years old: {}{more}", old.len(), list.join("; ")),
                "Old drivers can have unfixed security holes and bugs that updates would remove.",
                "Install the latest from Windows Update (Advanced options > Optional updates) or from the PC maker's support page.", Some("ms-settings:windowsupdate")));
        }
    }
    a
}

/// Security findings (`kind = Kind::Security`). Empty when `Spec.security.checked` is false.
pub fn findings(s: &Spec) -> Vec<Finding> {
    if !s.security.checked {
        return vec![];
    }
    audit(s).found
}

/// The "Security" page: summary line, findings grouped by area, then passed checks.
pub fn page(s: &Spec, f: &[Finding]) -> Page {
    if !s.security.checked {
        return Page { title: "Security", warn: false, blocks: vec![Block::Note(Severity::Info, "Not checked on this system yet.".into())] };
    }
    let passed = audit(s).passed;
    let n = |sev| f.iter().filter(|x| x.severity == sev).count();
    let top = if n(High) > 0 { High } else if n(Medium) > 0 { Medium } else if n(Low) > 0 { Low } else { Severity::Info };
    let mut blocks = vec![Block::Note(top, format!("{} High · {} Medium · {} Low · {} checks passed", n(High), n(Medium), n(Low), passed.len()))];
    for area in AREAS {
        let mut in_area: Vec<&Finding> = f.iter().filter(|x| x.part == area).collect();
        in_area.sort_by_key(|x| x.severity);
        for x in in_area {
            blocks.push(Block::Note(x.severity, format!("{area}: {}", x.title)));
            blocks.push(Block::Kv("Why".into(), x.detail.clone(), Source::Hardware));
            blocks.push(Block::Kv("Fix".into(), x.action.clone(), Source::Hardware));
            if let Some(uri) = x.settings {
                blocks.push(Block::Settings(format!("Open settings for {area}"), uri));
            }
        }
    }
    if !passed.is_empty() {
        blocks.push(Block::Table(vec!["Area".into(), "Passed check".into()], passed.iter().map(|(a, c)| vec![a.to_string(), c.to_string()]).collect()));
    }
    Page { title: "Security", warn: f.iter().any(|x| x.severity <= Severity::Medium), blocks }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::{parse, Security, Software};

    #[derive(serde::Deserialize)]
    struct PartFile {
        #[serde(default)]
        scanned_at: String,
        security: Security,
        #[serde(default)]
        software: Software,
    }

    /// Pavilion fixture (a laptop, chassis 10) with a synthetic security part laid over it.
    fn spec(name: &str) -> Spec {
        let mut s = parse(include_str!("../tests/fixtures/2021_hp_pavilion_15_ec2.json")).unwrap();
        let path = format!("{}/tests/security/{name}.json", env!("CARGO_MANIFEST_DIR"));
        let p: PartFile = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        s.scanned_at = p.scanned_at;
        s.security = p.security;
        s.software = p.software;
        s
    }

    fn sev(s: &Spec, needle: &str) -> Option<Severity> {
        findings(s).iter().find(|f| f.title.contains(needle)).map(|f| f.severity)
    }

    /// Windows reports PasswordRequired = false for Microsoft-account and PIN users too, so the flag
    /// can't tell us an account has no password (it flagged the owner's own account). Never claim it.
    #[test]
    fn password_required_flag_is_not_trusted() {
        let mut s = spec("clean_office");
        for u in &mut s.security.users {
            u.password_required = Some(false);
        }
        assert!(sev(&s, "no password").is_none());
    }

    #[test]
    fn clean_office_has_nothing_serious() {
        let s = spec("clean_office");
        let f = findings(&s);
        assert!(f.iter().all(|x| x.severity >= Severity::Low), "{:?}", f.iter().map(|x| &x.title).collect::<Vec<_>>());
        assert!(f.iter().all(|x| x.kind == Kind::Security && !x.detail.is_empty() && !x.action.is_empty()));
        let p = page(&s, &f);
        assert!(!p.warn);
        assert!(p.blocks.iter().any(|b| matches!(b, Block::Table(h, _) if h[0] == "Area")));
    }

    #[test]
    fn exposed_dev_laptop() {
        let s = spec("exposed_dev_laptop");
        assert_eq!(sev(&s, "Ollama"), Some(Medium));
        assert!(findings(&s).iter().any(|f| f.title.contains("Ollama") && f.title.contains("ollama")), "process shown");
        assert_eq!(sev(&s, "Docker API"), Some(High));
        assert_eq!(sev(&s, "Remote Desktop is turned on"), Some(High));
        assert_eq!(sev(&s, "Firewall is off for Public"), Some(High));
        assert_eq!(sev(&s, "Remote-access tools"), Some(Medium));
        assert_eq!(sev(&s, "Development servers"), Some(Low));
        assert_eq!(sev(&s, "Windows file-sharing"), Some(Medium));
        let f = findings(&s);
        assert!(f.iter().find(|x| x.title.contains("Remote-access")).unwrap().title.contains("AnyDesk"));
        assert!(page(&s, &f).warn);
    }

    #[test]
    fn localhost_listeners_are_fine() {
        let s = spec("clean_office");
        assert!(s.security.listening.iter().any(|l| l.port == 11434 && l.address == "127.0.0.1"));
        assert!(findings(&s).iter().all(|f| f.part != "Network"));
    }

    #[test]
    fn unpatched_win10() {
        let s = spec("unpatched_win10");
        assert_eq!(sev(&s, "Windows 10 support ended on 2025-10-14"), Some(High));
        assert_eq!(sev(&s, "not been updated for 200 days"), Some(High));
        assert_eq!(sev(&s, "SMBv1"), Some(High));
        assert_eq!(sev(&s, "UAC"), Some(High));
        assert_eq!(sev(&s, "Guest"), Some(High));
        let mut ent = s.clone();
        ent.security.os_edition = "Enterprise".into();
        assert_eq!(sev(&ent, "Windows 10 support ended"), Some(Low));
    }

    #[test]
    fn home_laptop_unencrypted() {
        let mut s = spec("home_laptop_unencrypted");
        assert_eq!(sev(&s, "System drive is not encrypted"), Some(Medium));
        s.system.chassis_types = vec![3];
        assert_eq!(sev(&s, "System drive is not encrypted"), Some(Low));
        s.security.bitlocker_system = "unsupported".into();
        assert_eq!(sev(&s, "(BitLocker) is not available"), Some(Low));
        assert_eq!(findings(&s).iter().find(|f| f.title.contains("BitLocker")).unwrap().settings, Some("ms-settings:deviceencryption"));
    }

    #[test]
    fn windows_11_end_of_support_uses_scan_date() {
        let mut s = spec("clean_office");
        s.scanned_at = "2026-11-27 10:00".into();
        s.security.os_build = Some(26200);
        assert_eq!(sev(&s, "Windows 11"), None);
        s.security.os_build = Some(26100);
        assert_eq!(sev(&s, "Windows 11 24H2 support ended on 2026-10-13"), Some(High));
        s.scanned_at = "2026-09-20 10:00".into(); // 23 days before
        assert_eq!(sev(&s, "Windows 11 24H2 support ends on"), Some(Medium));
    }

    #[test]
    fn not_checked_spec() {
        let s = parse(include_str!("../tests/fixtures/2021_hp_pavilion_15_ec2.json")).unwrap();
        assert!(findings(&s).is_empty());
        let p = page(&s, &[]);
        assert!(!p.warn && matches!(&p.blocks[0], Block::Note(_, t) if t.contains("Not checked")));
    }
}
