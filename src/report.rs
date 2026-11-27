//! Self-contained HTML report (inline CSS, no JS, no external resources).
use crate::advisor::{machine_name, Analysis, Block, Kind, Mark, Severity};
use crate::spec::Spec;

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o += "&amp;",
            '<' => o += "&lt;",
            '>' => o += "&gt;",
            '"' => o += "&quot;",
            '\'' => o += "&#39;",
            _ => o.push(c),
        }
    }
    o
}

const CSS: &str = r#":root{--bg:#f5f6f8;--card:#fff;--fg:#1c2330;--mute:#6b7585;--bd:#dfe3ea;--stripe:#f3f5f8;--hi:#c0392b;--hib:#fdecea;--me:#b9680a;--meb:#fff3e0;--lo:#5b6575;--lob:#eef0f3;--good:#1e7e45;--goodb:#e3f5ea;--lim:#8a6500;--limb:#fff4cc;--up:#1d5fb4;--upb:#e3eefc;--no:#b3261e;--nob:#fde7e5}
@media (prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1b212b;--fg:#e4e8ee;--mute:#929bab;--bd:#2c3441;--stripe:#202733;--hi:#ff8a7d;--hib:#3a1f1d;--me:#ffb866;--meb:#3a2a14;--lo:#aab2c0;--lob:#252c38;--good:#6fd69a;--goodb:#16331f;--lim:#f2cf66;--limb:#383014;--up:#7db4ff;--upb:#16294a;--no:#ff8a80;--nob:#3b1b19}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:960px;margin:0 auto;padding:24px 16px 48px}h1{margin:0;font-size:1.7rem}.sub{color:var(--mute);margin:4px 0 20px}
h2{font-size:1.2rem;margin:0 0 12px}section{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:18px;margin:16px 0}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:12px 14px;min-width:0}
.card b{display:block;font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;color:var(--mute)}.card span{overflow-wrap:anywhere}
.kv{display:grid;grid-template-columns:minmax(120px,max-content) 1fr;gap:6px 16px;margin:0 0 8px}.kv dt{color:var(--mute)}.kv dd{margin:0;overflow-wrap:anywhere}
.tag{font-size:.72rem;color:var(--mute);background:var(--lob);border-radius:4px;padding:1px 6px;margin-left:6px;white-space:nowrap}
.note{border-left:4px solid var(--lo);background:var(--lob);color:var(--fg);padding:8px 12px;border-radius:6px;margin:8px 0}
.note.high{border-color:var(--hi);background:var(--hib)}.note.medium{border-color:var(--me);background:var(--meb)}
.scroll{overflow-x:auto;margin:8px 0}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--bd);vertical-align:top}
th{font-size:.8rem;color:var(--mute)}tbody tr:nth-child(even){background:var(--stripe)}
.badge{display:inline-block;border-radius:999px;padding:1px 9px;font-size:.82rem;white-space:nowrap}
.good{color:var(--good);background:var(--goodb)}.limited{color:var(--lim);background:var(--limb)}.upgrade{color:var(--up);background:var(--upb)}.no{color:var(--no);background:var(--nob)}
details{margin-top:24px}summary{cursor:pointer;color:var(--mute)}pre{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:12px;overflow:auto;font-size:.8rem}"#;

fn badge(m: Mark) -> String {
    let (c, t) = match m {
        Mark::Good => ("good", "✅ Good"),
        Mark::Limited => ("limited", "⚠ Limited"),
        Mark::Upgrade => ("upgrade", "⬆ Upgrade"),
        Mark::No => ("no", "❌ No"),
    };
    format!("<span class=\"badge {c}\">{t}</span>")
}

fn note(sev: Severity, text: &str) -> String {
    let c = match sev {
        Severity::High => "high",
        Severity::Medium => "medium",
        _ => "",
    };
    format!("<div class=\"note {c}\">{}</div>", esc(text))
}

fn table(head: &[String], rows: &[Vec<String>]) -> String {
    let mut o = String::from("<div class=\"scroll\"><table><thead><tr>");
    for h in head {
        o += &format!("<th>{}</th>", esc(h));
    }
    o += "</tr></thead><tbody>";
    for r in rows {
        o += "<tr>";
        for c in r {
            o += &format!("<td>{}</td>", esc(c));
        }
        o += "</tr>";
    }
    o + "</tbody></table></div>"
}

fn use_cases(a: &Analysis) -> String {
    let linux = a.use_cases.iter().any(|u| u.linux_note.is_some());
    let mut o = format!("<div class=\"scroll\"><table><thead><tr><th>Work</th><th>Software</th><th>Now</th><th>After upgrade</th><th>Why</th>{}</tr></thead><tbody>", if linux { "<th>On Linux</th>" } else { "" });
    for u in &a.use_cases {
        let col = u.linux_note.map_or(String::new(), |n| format!("<td>{}</td>", esc(n)));
        o += &format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>{col}</tr>",
            esc(u.name), esc(u.software), badge(u.now), badge(u.after), esc(&u.reason)
        );
    }
    o + "</tbody></table></div>"
}

/// "1 High · 2 Medium" or "No problems found" (same wording as the Overview).
fn counts(a: &Analysis, kind: Kind) -> String {
    let p: Vec<String> = [(Severity::High, "High"), (Severity::Medium, "Medium"), (Severity::Low, "Low")]
        .iter()
        .filter_map(|(v, l)| {
            let n = a.findings.iter().filter(|f| f.kind == kind && f.severity == *v).count();
            (n > 0).then(|| format!("{n} {l}"))
        })
        .collect();
    if p.is_empty() { "No problems found".into() } else { p.join(" · ") }
}

fn cards(a: &Analysis, s: &Spec) -> String {
    let disks: Vec<String> = s.disks.iter().map(|d| format!("{} ({:.0} GB)", d.model, d.size_gb)).collect();
    let gpus: Vec<&str> = s.gpus.iter().map(|g| g.name.as_str()).collect();
    let cpu = match (s.cpu.cores, s.cpu.threads) {
        (Some(c), Some(t)) => format!("{} ({c}C/{t}T)", s.cpu.name),
        _ => s.cpu.name.clone(),
    };
    // Same numbers as the app pages: reuse the advisor, never recompute here.
    let battery = match (&s.battery, crate::advisor::battery_health(s)) {
        (None, _) => "none".into(),
        (Some(_), _) if !crate::advisor::internal_battery(s) => format!("UPS / external ({})", crate::advisor::form_name(s)),
        (Some(_), Some((_, _, h))) => format!("{h}% health"),
        (Some(_), None) => "present (health not reliable)".into(),
    };
    let ram = format!("{:.0} GB (max {})", crate::advisor::installed_ram(s), a.max_ram.value);
    let mut o = String::from("<div class=\"cards\">");
    for (k, v) in [
        ("CPU", cpu),
        ("RAM", ram),
        ("GPU", if gpus.is_empty() { "none found".into() } else { gpus.join(", ") }),
        ("Storage", if disks.is_empty() { "none found".into() } else { disks.join(", ") }),
        ("Battery", battery),
    ] {
        o += &format!("<div class=\"card\"><b>{k}</b><span>{}</span></div>", esc(&v));
    }
    for (k, ch, kind) in [("Security", s.security.checked, Kind::Security), ("Speed", s.speed.checked, Kind::Speed)] {
        let v = if ch { counts(a, kind) } else { "Not checked".into() };
        o += &format!("<div class=\"card\"><b>{k}</b><span>{}</span></div>", esc(&v));
    }
    o += "</div>";
    for f in a.findings.iter().filter(|f| f.severity <= Severity::Medium) {
        o += &note(f.severity, &format!("{}: {}", f.part, f.title));
    }
    o
}

/// What sharing the report reveals; also the tooltip of the raw-data checkbox.
pub const RAW_NOTE: &str = "The report always lists findings (which can name accounts, programs and open ports). Raw scan data adds the full machine scan.";

pub fn report_html(a: &Analysis, s: &Spec, raw_json: &str, scanned_at: &str) -> String {
    let name = esc(&machine_name(s));
    let mut o = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>RigCheck report - {name}</title><style>{CSS}</style></head><body><div class=\"wrap\"><h1>RigCheck report</h1><p class=\"sub\">{name} · scanned {}</p>",
        esc(scanned_at)
    );
    // Findings name accounts, programs and open ports, with or without the raw scan.
    if a.findings.iter().any(|f| f.kind == Kind::Security) {
        o += &note(Severity::Medium, "Contains security findings — share carefully");
    }
    o += &cards(a, s);
    for p in &a.pages {
        o += &format!("<section><h2>{}</h2>", esc(p.title));
        if p.title == "Use cases" {
            o += &use_cases(a);
        } else {
            let mut kv_open = false;
            for b in &p.blocks {
                if kv_open && !matches!(b, Block::Kv(..)) {
                    o += "</dl>";
                    kv_open = false;
                }
                match b {
                    Block::Kv(l, v, src) => {
                        if !kv_open {
                            o += "<dl class=\"kv\">";
                            kv_open = true;
                        }
                        let tag = if src.label().is_empty() { String::new() } else { format!("<span class=\"tag\">{}</span>", esc(src.label())) };
                        o += &format!("<dt>{}</dt><dd>{}{tag}</dd>", esc(l), esc(v));
                    }
                    Block::Note(sev, t) => o += &note(*sev, t),
                    Block::Table(h, r) => o += &table(h, r),
                    // A report can't open settings; name the page instead.
                    Block::Settings(label, _) => o += &format!("<p class=\"tag\">Settings: {}</p>", esc(label)),
                }
            }
            if kv_open {
                o += "</dl>";
            }
        }
        o += "</section>";
    }
    if raw_json.is_empty() {
        o += "<p class=\"sub\">Raw scan data not included</p>";
    } else {
        o += &format!("<details><summary>Raw scan data</summary><p class=\"note medium\">{RAW_NOTE}</p><pre>{}</pre></details>", esc(raw_json));
    }
    o += "</div></body></html>";
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advisor::analyze;
    use crate::spec::parse;

    const RAW: &str = include_str!("../tests/fixtures/2021_hp_pavilion_15_ec2.json");

    fn html_for(s: &Spec) -> String {
        report_html(&analyze(s), s, RAW, "2026-11-27 10:00")
    }

    #[test]
    fn ups_card_says_ups() {
        let raw = include_str!("../tests/fixtures/2019_desktop_i5_9400f_gtx1660s_ups.json");
        let s = parse(raw).unwrap();
        assert!(report_html(&analyze(&s), &s, raw, "x").contains("UPS / external"));
    }

    #[test]
    fn cards_match_advisor() {
        let h = html_for(&parse(RAW).unwrap());
        assert!(h.contains("79% health") && !h.contains("100% health"));
        assert!(h.contains("20 GB (max 32 GB)"));
    }

    #[test]
    fn titles_and_use_cases_present() {
        let s = parse(RAW).unwrap();
        let a = analyze(&s);
        let h = report_html(&a, &s, RAW, "now");
        for p in &a.pages {
            assert!(h.contains(&esc(p.title)), "{}", p.title);
        }
        assert_eq!(a.use_cases.len(), 20);
        for u in &a.use_cases {
            assert!(h.contains(&esc(u.name)), "{}", u.name);
        }
    }

    #[test]
    fn model_is_escaped() {
        let mut s = parse(RAW).unwrap();
        s.system.model = "<script>alert(1)</script>".into();
        let h = html_for(&s);
        assert!(h.contains("&lt;script&gt;"));
        assert!(!h.contains("<script"));
    }

    #[test]
    fn raw_json_theme_and_no_urls() {
        let h = html_for(&parse(RAW).unwrap());
        let d = h.split("<details>").nth(1).unwrap();
        assert!(d.contains(&esc(RAW)));
        assert!(h.contains("prefers-color-scheme"));
        assert!(!h.contains("http://") && !h.contains("https://"));
    }

    #[test]
    fn on_linux_column_only_on_linux() {
        let mut s = parse(RAW).unwrap();
        assert!(!html_for(&s).contains("On Linux"));
        s.platform = "linux".into();
        let h = html_for(&s);
        assert!(h.contains("On Linux") && h.contains("Windows-only"));
    }

    #[test]
    fn security_findings_get_a_share_carefully_line() {
        let mut s = parse(RAW).unwrap();
        assert!(!html_for(&s).contains("Contains security findings"));
        s.security.checked = true;
        s.security.defender_realtime = Some(false);
        let h = html_for(&s);
        let (head, rest) = h.split_once("Contains security findings — share carefully").expect("line present");
        assert!(head.contains("scanned") && !head.contains("<section>"), "under the header, before the cards");
        assert!(rest.contains("<div class=\"cards\">"));
    }

    #[test]
    fn raw_opt_in_and_cards() {
        let s = parse(RAW).unwrap();
        let a = analyze(&s);
        let off = report_html(&a, &s, "", "x");
        assert!(!off.contains("<details>") && off.contains("Raw scan data not included"));
        let on = html_for(&s);
        assert!(on.contains("Raw scan data adds the full machine scan.") && !on.contains("not included"));
        assert!(on.contains("The report always lists findings (which can name accounts, programs and open ports)."));
        assert!(on.contains("<b>Security</b>") && on.contains("<b>Speed</b>"));
        let mut s2 = s.clone();
        s2.security.checked = false;
        assert!(report_html(&analyze(&s2), &s2, "", "x").contains("<b>Security</b><span>Not checked"));
    }

    #[test]
    fn write_sample() {
        std::fs::write("target/report_sample.html", html_for(&parse(RAW).unwrap())).unwrap();
    }

    #[test]
    fn battery_card_names_the_form() {
        let mut s = parse(include_str!("../tests/fixtures/2023_minipc_r7_7840hs.json")).unwrap();
        s.battery = Some(crate::spec::Battery { design_mwh: Some(1000), full_mwh: Some(900), cycles: None });
        assert!(html_for(&s).contains("UPS / external (mini PC)"));
        s.system.chassis_types = vec![13];
        assert!(html_for(&s).contains("UPS / external (all-in-one)"));
        s.system.chassis_types = vec![3];
        assert!(html_for(&s).contains("UPS / external (desktop)"));
    }
}
