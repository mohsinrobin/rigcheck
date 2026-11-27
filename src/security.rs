//! Security page: rules over `Spec.security` (and `Spec.software`). Read-only advice: what we saw, why it matters, how to fix.
use crate::advisor::{has_word, Block, Finding, Kind, Page, Severity, Source};
use crate::spec::{Listener, Spec};
use Severity::{High, Low, Medium};

/// Page order of the areas (`Finding.part`).
const AREAS: [&str; 8] = ["Protection", "Network", "Remote access", "Updates", "Encryption", "Hardening", "Accounts", "Drivers"];

/// (first port, last port, name, severity, why). Only flagged when reachable from the network (not loopback).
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
const FIX_PORT: &str = "If no other PC needs it, make it listen on 127.0.0.1 or block the port in the firewall. To block it: Windows Security > Firewall & network protection > Advanced settings > Inbound Rules.";
/// Virtual adapters (VPN, VM, packet capture): their old drivers are not worth a finding.
const VIRTUAL_DRIVERS: &[&str] = &["tap", "npcap", "virtualbox", "vmware", "hyper v", "wireguard", "wintun", "tailscale", "openvpn", "zerotier"];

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

/// Anything but loopback (127.0.0.0/8, ::1) can be reached from the network: wildcard, LAN IPs, link-local IPv6.
fn reachable(l: &Listener) -> bool {
    use std::net::IpAddr;
    let a = l.address.trim().trim_matches(|c| c == '[' || c == ']');
    let a = a.split('%').next().unwrap_or(a); // zone id: fe80::1%12
    match a.parse::<IpAddr>() {
        Ok(IpAddr::V6(v)) => !v.to_ipv4_mapped().map_or(v.is_loopback(), |v4| v4.is_loopback()),
        Ok(ip) => !ip.is_loopback(),
        Err(_) => !a.is_empty(), // "*" and other wildcards
    }
}

fn is_microsoft_av(n: &str) -> bool {
    let n = n.to_lowercase();
    n.contains("defender") || n.contains("microsoft") || n.starts_with("windows")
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
    // A security suite (Norton, Bitdefender, ESET...) registers its own firewall and switches the Windows one off on purpose.
    let mut third_party: Vec<&String> = x.av_enabled.iter().filter(|n| !is_microsoft_av(n)).collect();
    third_party.sort();
    third_party.dedup();
    let handler: Option<&String> = x.firewall_products.iter().find(|n| !is_microsoft_av(n)).or(third_party.first().copied());
    let public_off = handler.is_none() && x.firewall.iter().any(|p| p.name.eq_ignore_ascii_case("Public") && p.enabled == Some(false));
    let fw_all_on = !x.firewall.is_empty() && x.firewall.iter().all(|p| p.enabled == Some(true));
    let rdp_on = x.rdp_enabled == Some(true);
    // ponytail: UDP is not scanned by design (the script lists TCP listeners only), so no UDP filter here.
    let exposed: Vec<&Listener> = x.listening.iter().filter(|l| reachable(l)).collect();
    // The Windows firewall blocks unrequested inbound connections by default: one level lower, and say so.
    let port_sev = |sev: Severity| if !fw_all_on { sev } else if sev == High { Medium } else if sev == Medium { Low } else { sev };
    let fw_note = if fw_all_on { " In practice the firewall blocks it unless a program added an allow rule." } else { "" };

    // ---- Network
    let before = a.found.len();
    for &(lo, hi, name, sev, why) in RISKY_PORTS {
        let hits: Vec<&Listener> = exposed.iter().copied().filter(|l| (lo..=hi).contains(&l.port)).collect();
        if !hits.is_empty() {
            a.found.push(fnd(port_sev(sev), "Network", format!("{name} is listening on your network: {}", listener_text(&hits)), &format!("{why}{fw_note}"),
                FIX_PORT, Some("windowsdefender:")));
        }
    }
    let rdp_hits: Vec<&Listener> = exposed.iter().copied().filter(|l| l.port == 3389).collect();
    if !rdp_hits.is_empty() && !rdp_on {
        a.found.push(fnd(port_sev(Medium), "Network", format!("The Remote Desktop port is listening on your network: {}", listener_text(&rdp_hits)),
            &format!("Remote Desktop is a favourite target for password guessing and ransomware.{fw_note}"), "Turn Remote Desktop off unless you need it, or block port 3389 in the firewall.", Some("ms-settings:remotedesktop")));
    }
    let dev: Vec<&Listener> = exposed.iter().copied().filter(|l| DEV_PORTS.contains(&l.port)).collect();
    if !dev.is_empty() {
        a.found.push(fnd(Low, "Network", format!("Development servers listening on your Wi-Fi/LAN: {}", listener_text(&dev)),
            &format!("Anyone on the same Wi-Fi or office network can open these; dev servers are rarely hardened and may expose files or debug tools.{fw_note}"),
            FIX_PORT, None));
    }
    let smb: Vec<&Listener> = exposed.iter().copied().filter(|l| matches!(l.port, 135 | 139 | 445)).collect();
    if public_off && !smb.is_empty() {
        a.found.push(fnd(Medium, "Network", format!("Windows file-sharing ports are listening and the Public firewall is off: {}", listener_text(&smb)),
            "On café or hotel Wi-Fi, strangers can reach file sharing, which attackers use to spread malware.", "Turn the Public firewall on (see Protection).", Some("windowsdefender:")));
    }
    if !x.listening.is_empty() && a.found.len() == before {
        a.passed.push(("Network", "No risky ports open to the network"));
    }

    // ---- Protection
    for p in &x.firewall {
        if p.enabled == Some(false) && handler.is_none() {
            let sev = if p.name.eq_ignore_ascii_case("Public") { High } else { Medium };
            a.found.push(fnd(sev, "Protection", format!("Firewall is off for {} networks", p.name),
                "Without the firewall, other devices on that network can reach every program on this PC that listens for connections.",
                "Open Windows Security > Firewall & network protection, select the network and turn Microsoft Defender Firewall on.", Some("windowsdefender:")));
        }
    }
    if let Some(h) = handler {
        let off: Vec<&str> = x.firewall.iter().filter(|p| p.enabled == Some(false)).map(|p| p.name.as_str()).collect();
        if !off.is_empty() {
            a.found.push(fnd(Severity::Info, "Protection", format!("Windows Firewall is off for {} networks; {h} may be handling this", off.join(", ")),
                "Security suites turn the Windows firewall off on purpose and run their own, so this is usually normal.",
                &format!("Check that the firewall in {h} is on. If you do not use its firewall, turn Microsoft Defender Firewall on in Windows Security."), Some("windowsdefender:")));
        }
    }
    if !x.firewall.is_empty() && !x.firewall.iter().any(|p| p.enabled == Some(false)) {
        a.passed.push(("Protection", "Firewall on for all networks"));
    }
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
    a.check("Protection", "Only one antivirus switched on", if x.av_products.is_empty() && x.av_enabled.is_empty() { None } else { Some(third_party.len() >= 2) }, || {
        fnd(Medium, "Protection", format!("{} antivirus programs are switched on: {}", third_party.len(), third_party.iter().map(|n| n.as_str()).collect::<Vec<_>>().join(", ")),
            "Two antivirus programs fight each other, slow the PC down and can leave gaps.", "Keep one and uninstall the others (Settings > Apps > Installed apps).", Some("ms-settings:appsfeatures"))
    });
    for p in x.av_outdated.iter().filter(|p| third_party.contains(p)) {
        a.found.push(fnd(Medium, "Protection", format!("{p} virus definitions are out of date"), "Out-of-date definitions miss new malware.",
            &format!("Open {p} and run its update; if it keeps failing, check its subscription."), None));
    }

    // ---- Encryption
    let laptop = s.system.chassis_types.iter().any(|c| [8, 9, 10, 14, 30, 31, 32].contains(c));
    match x.bitlocker_system.as_str() {
        "on" | "encrypting" => a.passed.push(("Encryption", "System drive encrypted")),
        "suspended" => a.found.push(fnd(Low, "Encryption", "System drive encryption is paused".into(),
            "While BitLocker is suspended the drive can be read without the key.",
            "Encryption is paused: this is normal during some updates, so resume it afterwards (Settings > Privacy & security > Device encryption, or BitLocker in Control Panel).", Some("ms-settings:deviceencryption"))),
        "decrypting" => a.found.push(fnd(Medium, "Encryption", "System drive encryption is being turned off".into(),
            "The drive is being decrypted, so your files will soon be readable by anyone who takes out the drive.",
            "If you did not start this, turn encryption back on in Settings > Privacy & security > Device encryption (or BitLocker in Control Panel).", Some("ms-settings:deviceencryption"))),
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
        let sev = if d > 75 { Some(High) } else if d > 45 { Some(Medium) } else { None };
        match sev {
            Some(sev) => a.found.push(fnd(sev, "Updates", format!("Windows has not been updated for {d} days"), "Security fixes are released every month; without them known holes stay open.",
                "Settings > Windows Update > Check for updates, install, and restart.", Some("ms-settings:windowsupdate"))),
            None => a.passed.push(("Updates", "Windows updated in the last 45 days")),
        }
    }
    let ed = x.os_edition.to_lowercase();
    // Server, LTSC and IoT editions follow their own lifecycle: never claim "Windows 10/11 ended" for them.
    let own_lifecycle = ["server", "iot", "ltsc"].iter().any(|k| ed.contains(k)) || ed == "enterprises" || ed == "enterprisesn";
    if let (Some(build), Some(today)) = (x.os_build.filter(|b| *b < 28000 || own_lifecycle), today) {
        let enterprise = !ed.contains("professionaleducation") && !ed.contains("pro education") && ["enterprise", "education"].iter().any(|k| ed.contains(k));
        if own_lifecycle {
            a.found.push(fnd(Low, "Updates", format!("Check your Windows edition ({}): its support dates differ from Windows 10/11 Home and Pro", x.os_edition),
                "Server, LTSC and IoT editions follow their own, usually longer, lifecycle, so we cannot say if yours is still supported.",
                "Look up your edition and version on Microsoft's Windows lifecycle page and plan the upgrade before its end date.", Some("ms-settings:windowsupdate")));
        } else {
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
        fnd(Severity::Info, "Remote access", "Remote Assistance is allowed (the Windows default)".into(), "It only works if you send an invitation, but scammers abuse it with phone support tricks.",
            "Never accept an invitation from someone who called you. To turn it off: System Properties > Remote > untick 'Allow Remote Assistance connections to this computer'.", Some("ms-settings:remotedesktop"))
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
    if s.software.programs.is_empty() && s.software.services.is_empty() {
        // no software list was read: no verdict
    } else if tools.is_empty() {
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
    if x.smb1_enabled == Some(true) {
        a.found.push(fnd(High, "Hardening", "SMBv1 (old file-sharing protocol) is on".into(), "SMBv1 is what the WannaCry ransomware spread through.",
            "Run in an admin PowerShell: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol (or Windows Features > SMB 1.0 > untick), then restart.", None));
    } else if x.smb1_client == Some(true) {
        a.found.push(fnd(Low, "Hardening", "The SMBv1 client (old file-sharing protocol) is installed".into(), "Only the client part is present, so nobody can connect to this PC with SMBv1, but it can still talk to old, insecure file servers.",
            "If you do not use very old NAS boxes or printers: run in an admin PowerShell: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol, then restart.", None));
    } else if x.smb1_enabled == Some(false) {
        a.passed.push(("Hardening", "SMBv1 off"));
    }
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
    // ponytail: no AutoRun check: USB AutoRun has been off by default since Windows 7.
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
        // The SID's last part says which account it is, on any Windows language: 500 Administrator, 501 Guest.
        let admin_acc = x.users.iter().find(|u| u.rid == Some(500) && u.enabled);
        let guest = x.users.iter().find(|u| u.rid == Some(501) && u.enabled);
        let admins: Vec<&str> = x.users.iter().filter(on).filter(|u| u.admin).map(|u| u.name.as_str()).collect();
        let people: Vec<&str> = x.users.iter().filter(on).filter(|u| !u.builtin && !matches!(u.rid, Some(500 | 501 | 503 | 504))).map(|u| u.name.as_str()).collect();
        a.check("Accounts", "Built-in Administrator disabled", Some(admin_acc.is_some()), || {
            fnd(Medium, "Accounts", format!("The built-in Administrator account is enabled ({})", admin_acc.map(|u| u.name.as_str()).unwrap_or("")),
                "It is a well-known account name that attackers target, and it bypasses some protections.",
                "First make sure another administrator account exists and you know its password; then disable it in an admin PowerShell: net user Administrator /active:no (use its local name).", Some("ms-settings:otherusers"))
        });
        a.check("Accounts", "Guest account disabled", Some(guest.is_some()), || {
            fnd(High, "Accounts", format!("The Guest account is enabled ({})", guest.map(|u| u.name.as_str()).unwrap_or("")),
                "A shared account without a password lets anyone use the PC.", "Disable it in an admin PowerShell: net user Guest /active:no (use its local name).", Some("ms-settings:otherusers"))
        });
        // ponytail: no "account without password" check: Windows sets PasswordRequired = false for
        // Microsoft-account/PIN users too, so without admin we can't tell. Add back with a reliable source.
        // admin flags are meaningless when the Administrators group could not be read: no verdict, not even "passed"
        a.check("Accounts", "Few administrator accounts", Some(admins.len() > 2).filter(|_| x.admins_known), || {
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
            .filter(|d| { let n = format!("{} {}", d.device, d.provider).to_lowercase(); !VIRTUAL_DRIVERS.iter().any(|v| has_word(&n, v)) })
            .filter_map(|d| days(&d.date).filter(|&t| today - t > 3 * 365).map(|t| (t, d))).collect();
        old.sort_by_key(|o| o.0);
        if old.is_empty() {
            a.passed.push(("Drivers", "Graphics, network and Bluetooth drivers under 3 years old"));
        } else {
            let list: Vec<String> = old.iter().take(10).map(|(_, d)| format!("{} ({}, {})", d.device, d.provider, d.date)).collect();
            let more = if old.len() > 10 { format!(" and {} more", old.len() - 10) } else { String::new() };
            a.found.push(fnd(Severity::Info, "Drivers", format!("{} graphics/network/Bluetooth drivers are over 3 years old: {}{more}", old.len(), list.join("; ")),
                "Old drivers can have unfixed security holes and bugs that updates would remove, but a driver that works is usually fine.",
                "Nothing urgent: check the PC maker's site if you have problems, or look under Windows Update > Advanced options > Optional updates.", Some("ms-settings:windowsupdate")));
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

    fn title(s: &Spec, needle: &str) -> Option<String> {
        findings(s).iter().find(|f| f.title.contains(needle)).map(|f| f.title.clone())
    }
    fn passed(s: &Spec, check: &str) -> bool {
        audit(s).passed.iter().any(|p| p.1.contains(check))
    }
    fn listener(port: u16, address: &str) -> Listener {
        Listener { port, address: address.into(), process: "x".into(), protocol: "TCP".into() }
    }

    #[test]
    fn healthy_default_win11_has_nothing_low_or_worse() {
        let s = spec("healthy_default_win11");
        let f = findings(&s);
        assert!(f.iter().all(|x| x.severity == Severity::Info), "{:?}", f.iter().map(|x| (&x.title, x.severity)).collect::<Vec<_>>());
        assert!(!page(&s, &f).warn);
    }

    #[test]
    fn third_party_firewall_suite_explains_windows_firewall_off() {
        let mut s = spec("exposed_dev_laptop");
        assert_eq!(sev(&s, "Firewall is off for Public"), Some(High));
        s.security.firewall_products = vec!["Norton Firewall".into()];
        assert!(findings(&s).iter().all(|f| !f.title.starts_with("Firewall is off")));
        assert_eq!(sev(&s, "Windows Firewall is off"), Some(Severity::Info));
        assert!(title(&s, "Windows Firewall is off").unwrap().contains("Norton Firewall may be handling this"));
        assert_eq!(sev(&s, "Windows file-sharing"), None);
        // an enabled third-party antivirus suite counts too
        s.security.firewall_products.clear();
        s.security.av_enabled = vec!["ESET Security".into()];
        assert_eq!(sev(&s, "Windows Firewall is off"), Some(Severity::Info));
    }

    #[test]
    fn guest_and_administrator_are_found_by_rid_even_if_admin_list_unreadable() {
        let mut s = spec("clean_office");
        s.security.admins_known = false;
        for u in &mut s.security.users {
            u.admin = false;
        }
        s.security.users[0].enabled = true; // Administrator, rid 500
        s.security.users[1].name = "Gast".into(); // localized Guest, rid 501, disabled
        s.security.users[2].name = "Guest".into(); // a normal user called Guest: rid 1001
        s.security.users[2].builtin = false;
        assert_eq!(sev(&s, "Guest account"), None);
        assert_eq!(sev(&s, "built-in Administrator account is enabled"), Some(Medium));
        s.security.users[1].enabled = true;
        assert_eq!(title(&s, "Guest account is enabled").as_deref(), Some("The Guest account is enabled (Gast)"));
        // a renamed built-in Administrator, with the admin flag unknown, is still the built-in one
        s.security.users[0].name = "Boss".into();
        assert!(title(&s, "built-in Administrator").unwrap().contains("Boss"));
    }

    #[test]
    fn unknown_admin_list_skips_the_admin_count_check() {
        let mut s = spec("clean_office");
        let mut u = s.security.users[2].clone();
        s.security.users.push(u.clone());
        u.name = "third".into();
        s.security.users.push(u);
        assert_eq!(sev(&s, "enabled administrator accounts"), Some(Low));
        s.security.admins_known = false;
        assert_eq!(sev(&s, "enabled administrator accounts"), None);
        assert!(!passed(&s, "Few administrator accounts"));
    }

    #[test]
    fn built_in_administrator_advice_warns_first() {
        let mut s = spec("clean_office");
        s.security.users[0].enabled = true;
        let f = findings(&s);
        let a = f.iter().find(|x| x.title.contains("built-in Administrator")).unwrap();
        assert!(a.action.starts_with("First make sure another administrator account exists and you know its password; then "), "{}", a.action);
    }

    #[test]
    fn remote_assistance_is_info_and_autorun_is_gone() {
        let mut s = spec("clean_office");
        s.security.remote_assistance = Some(true);
        s.security.autorun_disabled = Some(false);
        assert_eq!(sev(&s, "Remote Assistance"), Some(Severity::Info));
        assert_eq!(sev(&s, "AutoRun"), None);
        assert!(!passed(&s, "AutoRun"));
        s.security.autorun_disabled = Some(true);
        assert!(!passed(&s, "AutoRun"));
    }

    #[test]
    fn old_drivers_are_info_and_skip_virtual_adapters() {
        let mut s = spec("clean_office");
        let d = |device: &str, provider: &str| crate::spec::DriverInfo { device: device.into(), class: "Net".into(), provider: provider.into(), version: "1".into(), date: "2015-01-01".into() };
        s.security.drivers = vec![
            d("TAP-Windows Adapter V9", "TAP-Windows Provider"), d("Npcap Loopback Adapter", "Insecure.Com LLC."), d("VirtualBox Host-Only Ethernet Adapter", "Oracle"),
            d("VMware Virtual Ethernet Adapter for VMnet8", "VMware, Inc."), d("Wintun Userspace Tunnel", "WireGuard LLC"), d("Tailscale Tunnel", "Tailscale Inc."),
            d("ZeroTier Virtual Port", "ZeroTier, Inc."), d("Hyper-V Virtual Ethernet Adapter", "Microsoft"),
        ];
        assert_eq!(sev(&s, "drivers are over 3 years old"), None);
        assert!(passed(&s, "drivers under 3 years old"));
        s.security.drivers.push(d("Realtek PCIe GbE Family Controller", "Realtek"));
        assert_eq!(sev(&s, "drivers are over 3 years old"), Some(Severity::Info));
        let t = title(&s, "drivers are over 3 years old").unwrap();
        assert!(t.starts_with("1 graphics") && t.contains("Realtek") && !t.contains("TAP-Windows"), "{t}");
        let f = findings(&s);
        assert!(f.iter().find(|x| x.part == "Drivers").unwrap().action.contains("check the PC maker's site if you have problems"));
    }

    #[test]
    fn update_age_thresholds() {
        let mut s = spec("clean_office");
        for (d, want) in [(45, None), (46, Some(Medium)), (75, Some(Medium)), (76, Some(High))] {
            s.security.last_update_days = Some(d);
            assert_eq!(sev(&s, "has not been updated"), want, "{d} days");
        }
    }

    #[test]
    fn antivirus_state_decides_protection_and_conflicts() {
        let mut s = spec("clean_office");
        // two third-party products registered, but only one is switched on: no conflict
        s.security.av_products = vec!["Windows Defender".into(), "Avast".into(), "Norton".into()];
        s.security.av_enabled = vec!["Norton".into()];
        assert_eq!(sev(&s, "antivirus programs are"), None);
        // the same product twice is one product
        s.security.av_enabled = vec!["Norton".into(), "Norton".into()];
        assert_eq!(sev(&s, "antivirus programs are"), None);
        s.security.av_enabled = vec!["Norton".into(), "Avast".into()];
        assert_eq!(sev(&s, "2 antivirus programs"), Some(Medium));
        // Defender counts as Microsoft, not as a second suite
        s.security.av_enabled = vec!["Windows Defender".into(), "Norton".into()];
        assert_eq!(sev(&s, "antivirus programs are"), None);
        // third-party AV registered but switched off, Defender off too: High
        s.security.defender_realtime = Some(false);
        s.security.av_enabled = vec![];
        assert_eq!(sev(&s, "real-time protection is off"), Some(High));
        s.security.av_enabled = vec!["Norton".into()];
        assert_eq!(sev(&s, "real-time protection is off"), None);
        s.security.av_outdated = vec!["Norton".into()];
        assert_eq!(sev(&s, "Norton virus definitions are out of date"), Some(Medium));
    }

    #[test]
    fn listeners_reachable_unless_loopback() {
        let mut s = spec("clean_office");
        s.security.firewall.iter_mut().for_each(|p| p.enabled = Some(false));
        s.security.listening = vec![listener(6379, "192.168.0.5"), listener(2375, "fe80::1%12"), listener(3306, "127.0.0.5"), listener(5432, "::1")];
        assert_eq!(sev(&s, "Redis"), Some(High));
        assert_eq!(sev(&s, "Docker API"), Some(High));
        assert_eq!(sev(&s, "MySQL"), None);
        assert_eq!(sev(&s, "PostgreSQL"), None);
        s.security.listening = vec![listener(6379, "10.0.0.2"), listener(3000, "::ffff:192.168.1.4")];
        assert!(sev(&s, "Redis").is_some() && sev(&s, "Development servers").is_some());
    }

    #[test]
    fn port_wording_and_firewall_downgrade() {
        let mut s = spec("clean_office");
        s.security.listening = vec![listener(6379, "0.0.0.0"), listener(5432, "0.0.0.0")];
        // all firewall profiles on: one level lower, and it says the firewall helps
        assert_eq!(sev(&s, "Redis"), Some(Medium));
        assert_eq!(sev(&s, "PostgreSQL"), Some(Low));
        let f = findings(&s);
        let r = f.iter().find(|x| x.title.contains("Redis")).unwrap();
        assert!(r.title.contains("is listening on your network") && !r.title.contains("whole network"), "{}", r.title);
        assert!(r.detail.contains("the firewall blocks it unless a program added an allow rule"));
        assert!(r.action.contains("If no other PC needs it, make it listen on 127.0.0.1 or block the port in the firewall."), "{}", r.action);
        // one profile off: full severity, no reassurance
        s.security.firewall[2].enabled = Some(false);
        assert_eq!(sev(&s, "Redis"), Some(High));
        assert_eq!(sev(&s, "PostgreSQL"), Some(Medium));
        assert!(!findings(&s).iter().any(|x| x.detail.contains("the firewall blocks it")));
    }

    #[test]
    fn remote_tool_check_needs_software_data() {
        let mut s = spec("clean_office");
        s.software.programs.clear();
        s.software.services.clear();
        assert!(!passed(&s, "remote-access tools"));
        s.software.programs.push(crate::spec::Program { name: "7-Zip".into(), ..Default::default() });
        assert!(passed(&s, "remote-access tools"));
    }

    #[test]
    fn garbled_update_date_never_discards_the_part() {
        let x: Security = serde_json::from_str(r#"{"checked":true,"last_update_days":-3,"os_build":26200}"#).unwrap();
        assert!(x.checked && x.last_update_days == Some(0) && x.os_build == Some(26200));
        let mut s = spec("clean_office");
        s.security = x;
        assert_eq!(sev(&s, "has not been updated"), None);
    }

    #[test]
    fn null_lists_keep_the_rest() {
        let x: Security = serde_json::from_str(r#"{"checked":true,"listening":null,"firewall":null,"av_products":null,"users":null,"drivers":null,"os_build":26200}"#).unwrap();
        assert!(x.checked && x.listening.is_empty() && x.os_build == Some(26200) && x.admins_known);
        let w: Software = serde_json::from_str(r#"{"programs":null,"services":null,"startup":[{"name":"a"}]}"#).unwrap();
        assert!(w.programs.is_empty() && w.startup.len() == 1);
    }

    #[test]
    fn bitlocker_suspended_and_decrypting() {
        let mut s = spec("home_laptop_unencrypted");
        s.security.bitlocker_system = "suspended".into();
        assert_eq!(sev(&s, "encryption is paused"), Some(Low));
        s.security.bitlocker_system = "decrypting".into();
        assert_eq!(sev(&s, "being turned off"), Some(Medium));
        s.security.bitlocker_system = "encrypting".into();
        assert!(passed(&s, "System drive encrypted"));
    }

    #[test]
    fn smb1_client_only_is_low() {
        let mut s = spec("clean_office");
        s.security.smb1_client = Some(true);
        assert_eq!(sev(&s, "SMBv1"), Some(Low));
        s.security.smb1_enabled = Some(true);
        assert_eq!(sev(&s, "SMBv1"), Some(High));
    }

    #[test]
    fn editions() {
        let mut s = spec("unpatched_win10");
        s.security.os_edition = "ProfessionalEducation".into();
        assert_eq!(sev(&s, "Windows 10 support ended"), Some(High));
        s.security.os_edition = "Education".into();
        assert_eq!(sev(&s, "Windows 10 support ended"), Some(Low));
        for e in ["ServerStandard", "EnterpriseS", "IoTEnterprise", "IoTEnterpriseS"] {
            s.security.os_edition = e.into();
            assert_eq!(sev(&s, "Windows 10 support ended"), None, "{e}");
            assert_eq!(sev(&s, "Check your Windows edition"), Some(Low), "{e}");
        }
        s.security.os_edition = "Professional".into();
        s.security.os_build = Some(28000);
        assert!(findings(&s).iter().all(|f| f.part != "Updates" || f.title.contains("not been updated")), "no end-of-support claim");
        assert!(!passed(&s, "still supported"));
    }
}
