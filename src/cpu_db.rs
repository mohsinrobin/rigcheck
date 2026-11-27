//! CPU family lookup (2018+). Parses the raw `Win32_Processor.Name` into
//! vendor + generation + suffix with plain string code, then picks a family row.
//! Values are best-effort; fix a row here if it's wrong.

#[derive(Clone, Debug, PartialEq)]
pub struct CpuFamily {
    pub family: &'static str,
    pub arch: &'static str,
    pub year: u16,
    pub max_pcie_gen: u8,
    pub mem_type: &'static str,
    pub max_mem_gb: u32,
    pub mobile: bool,
    pub on_package_mem: bool,
}

#[allow(clippy::too_many_arguments)]
fn f(
    family: &'static str,
    arch: &'static str,
    year: u16,
    max_pcie_gen: u8,
    mem_type: &'static str,
    max_mem_gb: u32,
    mobile: bool,
    on_package_mem: bool,
) -> Option<CpuFamily> {
    Some(CpuFamily { family, arch, year, max_pcie_gen, mem_type, max_mem_gb, mobile, on_package_mem })
}

/// "8250u" -> ("8250", "u"); None when the token doesn't start with a digit.
fn split_num(t: &str) -> Option<(&str, &str)> {
    let end = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    if end == 0 { None } else { Some((&t[..end], &t[end..])) }
}

pub fn classify_cpu(name: &str) -> Option<CpuFamily> {
    let n = name.to_lowercase();
    // ponytail: Xeon/Threadripper/EPYC not covered (workstation/server), returns None
    if ["xeon", "threadripper", "epyc"].iter().any(|w| n.contains(w)) {
        return None;
    }
    let t: Vec<&str> = n.split_whitespace().collect();
    if n.contains("intel") {
        intel(&t)
    } else if n.contains("amd") {
        amd(&t)
    } else {
        None
    }
}

fn intel(t: &[&str]) -> Option<CpuFamily> {
    if let Some(i) = t.iter().position(|x| *x == "ultra") {
        let (d, s) = split_num(t.get(i + 2)?)?;
        return ultra(d, s);
    }
    for x in t {
        let b = x.as_bytes();
        if b.len() > 3 && b[0] == b'i' && matches!(b[1], b'3' | b'5' | b'7' | b'9') && b[2] == b'-' {
            return core_i(b[1], &x[3..]);
        }
    }
    // Core 5 120U style (non-Ultra)
    if let Some(i) = t.iter().position(|x| x.starts_with("core")) {
        if matches!(t.get(i + 1), Some(&"3" | &"5" | &"7")) {
            let (d, s) = split_num(t.get(i + 2)?)?;
            if d.len() == 3 {
                return if s.starts_with('u') || s.starts_with('h') {
                    // ponytail: unsure, verify (PCIe gen, max mem of Core 3/5/7 refresh parts)
                    f("Intel Core 3/5/7 mobile (Raptor Lake refresh)", "Raptor Lake, Intel 7", 2024, 4, "DDR5-5200 / DDR4-3200 / LPDDR5-6400", 64, true, false)
                } else {
                    // ponytail: unsure, verify
                    f("Intel Core 3/5/7 desktop (Raptor Lake refresh)", "Raptor Lake, Intel 7", 2024, 5, "DDR5-4800 / DDR4-3200", 128, false, false)
                };
            }
        }
    }
    for x in t {
        if let Some(r) = x.strip_prefix('n') {
            if let Some(f) = n_series(r) {
                return Some(f);
            }
        }
        // Pentium/Celeron G-series desktop
        if let Some(r) = x.strip_prefix('g') {
            if r.len() == 4 && t.iter().any(|w| w.starts_with("pentium") || w.starts_with("celeron")) {
                return match r.parse::<u32>().ok()? {
                    4000..=5799 => f("Intel Pentium/Celeron G desktop (Coffee Lake)", "Coffee Lake, 14 nm", 2018, 3, "DDR4-2400", 64, false, false),
                    5800..=6999 => f("Intel Pentium/Celeron G desktop (Comet Lake)", "Comet Lake, 14 nm", 2020, 3, "DDR4-2666", 128, false, false),
                    7000..=7999 => f("Intel Pentium/Celeron G desktop (Alder Lake)", "Alder Lake, Intel 7", 2022, 5, "DDR5-4800 / DDR4-3200", 128, false, false),
                    _ => None,
                };
            }
        }
    }
    None
}

/// Digits after the 'n' of N100 / N4020 / N305 style names.
fn n_series(d: &str) -> Option<CpuFamily> {
    if d.is_empty() || !d.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    match (d.len(), d.parse::<u32>().ok()?) {
        (2 | 3, _) => f("Intel N-series (Alder Lake-N / Twin Lake)", "Gracemont, Intel 7", 2023, 3, "DDR5-4800 / DDR4-3200 / LPDDR5-4800", 16, true, false), // ponytail: unsure, verify mobile flag (mini PCs too)
        (4, 4000..=4199 | 5000..=5099) => f("Intel Celeron/Pentium N (Gemini Lake)", "Goldmont Plus, 14 nm", 2017, 2, "DDR4-2400 / LPDDR4-2400", 8, true, false),
        (4, 4500..=4599 | 5100..=5199 | 6000..=6999) => f("Intel Celeron/Pentium N (Jasper Lake)", "Tremont, 10 nm", 2021, 3, "DDR4-2933 / LPDDR4X-2933", 16, true, false),
        _ => None,
    }
}

fn core_i(tier: u8, rest: &str) -> Option<CpuFamily> {
    if let Some(d) = rest.strip_prefix('n') {
        return n_series(d); // i3-N305
    }
    let (d, s) = split_num(rest)?;
    let g: u32 = match (d.len(), &d[..1]) {
        (4, "8" | "9") => d[..1].parse().ok()?,
        (4, "1") | (5, _) => d[..2].parse().ok()?,
        _ => return None,
    };
    let model: u32 = d.parse().ok()?;
    let mobile = s.starts_with(|c: char| "uyhpgn".contains(c));
    let i3 = tier == b'3';
    let hx = s.starts_with("hx");
    let up = s.starts_with('u') || s.starts_with('p') || d.len() == 4; // 12th+ U/P class
    match (g, mobile) {
        (8, false) => f("Intel Core 8th gen desktop (Coffee Lake)", "Coffee Lake, 14 nm", 2017, 3, if i3 { "DDR4-2400" } else { "DDR4-2666" }, 64, false, false),
        (8, true) if s.starts_with('u') && (model % 100 == 50 || model == 8130) => f("Intel Core 8th gen mobile (Kaby Lake R)", "Kaby Lake R, 14 nm", 2017, 3, "DDR4-2400 / LPDDR3-2133", 32, true, false),
        (8, true) if s.starts_with('u') => f("Intel Core 8th gen mobile (Whiskey Lake)", "Whiskey Lake, 14 nm", 2018, 3, "DDR4-2400 / LPDDR3-2133", 64, true, false),
        (8, true) if s.starts_with('y') => f("Intel Core 8th gen mobile Y (Amber Lake)", "Amber Lake, 14 nm", 2018, 3, "LPDDR3-1866", 16, true, false),
        (8, true) if s.starts_with('g') => f("Intel Core 8th gen mobile G (Kaby Lake G)", "Kaby Lake G, 14 nm", 2018, 3, "DDR4-2400", 64, true, false),
        (8, true) => f("Intel Core 8th gen mobile H (Coffee Lake-H)", "Coffee Lake, 14 nm", 2018, 3, "DDR4-2666", 64, true, false),
        (9, false) => f("Intel Core 9th gen desktop (Coffee Lake Refresh)", "Coffee Lake Refresh, 14 nm", 2018, 3, if i3 { "DDR4-2400" } else { "DDR4-2666" }, 64, false, false),
        (9, true) => f("Intel Core 9th gen mobile (Coffee Lake-H Refresh)", "Coffee Lake Refresh, 14 nm", 2019, 3, "DDR4-2666", 64, true, false),
        (10, false) => f("Intel Core 10th gen desktop (Comet Lake-S)", "Comet Lake, 14 nm", 2020, 3, if tier >= b'7' { "DDR4-2933" } else { "DDR4-2666" }, 128, false, false),
        (10, true) if d.len() == 4 => f("Intel Core 10th gen mobile (Ice Lake)", "Ice Lake, 10 nm", 2019, 3, "LPDDR4X-3733 / DDR4-3200", 64, true, false),
        (10, true) if s.starts_with('u') || s.starts_with('y') => f("Intel Core 10th gen mobile (Comet Lake-U)", "Comet Lake, 14 nm", 2019, 3, "DDR4-2666 / LPDDR3-2133", 64, true, false),
        (10, true) => f("Intel Core 10th gen mobile H (Comet Lake-H)", "Comet Lake, 14 nm", 2020, 3, "DDR4-2933", 64, true, false),
        (11, false) => f("Intel Core 11th gen desktop (Rocket Lake)", "Rocket Lake, 14 nm", 2021, 4, "DDR4-3200", 128, false, false),
        (11, true) if d.len() == 4 => f("Intel Core 11th gen mobile (Tiger Lake-U)", "Tiger Lake, 10 nm SuperFin", 2020, 4, "DDR4-3200 / LPDDR4X-4266", 64, true, false),
        (11, true) => f("Intel Core 11th gen mobile H (Tiger Lake-H)", "Tiger Lake, 10 nm SuperFin", 2021, 4, "DDR4-3200", 64, true, false),
        (12, false) => f("Intel Core 12th gen desktop (Alder Lake-S)", "Alder Lake, Intel 7", 2021, 5, "DDR5-4800 / DDR4-3200", 128, false, false),
        (12, true) if hx => f("Intel Core 12th gen mobile HX (Alder Lake-HX)", "Alder Lake, Intel 7", 2022, 5, "DDR5-4800 / DDR4-3200", 128, true, false),
        (12, true) if up => f("Intel Core 12th gen mobile U/P (Alder Lake)", "Alder Lake, Intel 7", 2022, 4, "DDR5-4800 / DDR4-3200 / LPDDR5-5200 / LPDDR4X-4267", 64, true, false),
        (12, true) => f("Intel Core 12th gen mobile H (Alder Lake-H)", "Alder Lake, Intel 7", 2022, 5, "DDR5-4800 / DDR4-3200 / LPDDR5-5200 / LPDDR4X-4267", 64, true, false),
        (13, false) => f("Intel Core 13th gen desktop (Raptor Lake-S)", "Raptor Lake, Intel 7", 2022, 5, "DDR5-5600 / DDR4-3200", 128, false, false),
        (13, true) if hx => f("Intel Core 13th gen mobile HX (Raptor Lake-HX)", "Raptor Lake, Intel 7", 2023, 5, "DDR5-5600 / DDR4-3200", 128, true, false),
        (13, true) if up => f("Intel Core 13th gen mobile U/P (Raptor Lake)", "Raptor Lake, Intel 7", 2023, 4, "DDR5-5200 / DDR4-3200 / LPDDR5-6400 / LPDDR4X-4267", 64, true, false),
        (13, true) => f("Intel Core 13th gen mobile H (Raptor Lake-H)", "Raptor Lake, Intel 7", 2023, 5, "DDR5-5200 / DDR4-3200 / LPDDR5-6400", 96, true, false), // ponytail: unsure, verify max mem
        (14, false) => f("Intel Core 14th gen desktop (Raptor Lake Refresh)", "Raptor Lake Refresh, Intel 7", 2023, 5, "DDR5-5600 / DDR4-3200", 192, false, false),
        (14, true) if hx => f("Intel Core 14th gen mobile HX (Raptor Lake-HX Refresh)", "Raptor Lake Refresh, Intel 7", 2024, 5, "DDR5-5600 / DDR4-3200", 192, true, false),
        (14, true) if up => f("Intel Core 14th gen mobile U/P (Raptor Lake)", "Raptor Lake, Intel 7", 2024, 4, "DDR5-5200 / DDR4-3200 / LPDDR5-6400 / LPDDR4X-4267", 64, true, false),
        (14, true) => f("Intel Core 14th gen mobile H (Raptor Lake-H Refresh)", "Raptor Lake Refresh, Intel 7", 2024, 5, "DDR5-5200 / DDR4-3200 / LPDDR5-6400", 96, true, false), // ponytail: unsure, verify
        _ => None,
    }
}

/// Core Ultra: d = 3-digit model (1xx Series 1, 2xx Series 2), s = suffix.
fn ultra(d: &str, s: &str) -> Option<CpuFamily> {
    if d.len() != 3 {
        return None;
    }
    let h = s.starts_with('h') && !s.starts_with("hx");
    let u = s.starts_with('u');
    match (d.as_bytes()[0], s) {
        (b'1', _) if h => f("Intel Core Ultra Series 1 H (Meteor Lake)", "Meteor Lake, Intel 4", 2023, 5, "DDR5-5600 / LPDDR5X-7467", 96, true, false),
        (b'1', _) => f("Intel Core Ultra Series 1 U (Meteor Lake)", "Meteor Lake, Intel 4", 2023, 4, "DDR5-5600 / LPDDR5X-7467", 64, true, false), // ponytail: unsure, verify PCIe gen
        (b'2', "v") => f("Intel Core Ultra Series 2 V (Lunar Lake)", "Lunar Lake, TSMC N3B", 2024, 5, "LPDDR5X-8533", 32, true, true), // ponytail: unsure, verify PCIe gen
        (b'2', _) if s.starts_with("hx") => f("Intel Core Ultra Series 2 HX (Arrow Lake-HX)", "Arrow Lake, TSMC N3B", 2025, 5, "DDR5-6400", 192, true, false),
        (b'2', _) if h => f("Intel Core Ultra Series 2 H (Arrow Lake-H)", "Arrow Lake, TSMC N3B", 2025, 5, "DDR5-6400 / LPDDR5X-8400", 96, true, false),
        (b'2', _) if u => f("Intel Core Ultra Series 2 U (Arrow Lake-U)", "Meteor Lake refresh, Intel 4", 2025, 4, "DDR5-5600 / LPDDR5X-7467", 64, true, false), // ponytail: unsure, verify
        (b'2', _) => f("Intel Core Ultra Series 2 desktop (Arrow Lake-S)", "Arrow Lake, TSMC N3B", 2024, 5, "DDR5-6400", 192, false, false),
        _ => None,
    }
}

fn amd(t: &[&str]) -> Option<CpuFamily> {
    let i = t.iter().position(|x| *x == "ryzen" || *x == "athlon")?;
    let rest = &t[i + 1..];
    if t[i] == "athlon" {
        return athlon(rest);
    }
    let three = |x: &&str| x.len() == 3 && x.chars().all(|c| c.is_ascii_digit());
    if rest.first() == Some(&"ai") {
        return if rest.iter().any(|x| x.starts_with("max")) {
            f("AMD Ryzen AI Max (Strix Halo)", "Zen 5, 4 nm", 2025, 4, "LPDDR5X-8000", 128, true, false)
        } else if rest.iter().any(three) {
            f("AMD Ryzen AI 300 (Strix Point / Krackan)", "Zen 5, 4 nm", 2024, 4, "LPDDR5X-8000 / DDR5-5600", 128, true, false) // ponytail: unsure, verify max mem (AMD may list 256)
        } else {
            None
        };
    }
    for x in rest {
        if let Some((d, s)) = split_num(x) {
            if d.len() == 4 {
                return ryzen(d, s);
            }
            if d.len() == 3 && s.is_empty() {
                // Ryzen 5 240 / 7 260: Hawk Point refresh
                return f("AMD Ryzen 200 mobile (Hawk Point refresh)", "Zen 4, 4 nm", 2025, 4, "DDR5-5600 / LPDDR5X-7500", 128, true, false); // ponytail: unsure, verify max mem
            }
        }
    }
    None
}

fn ryzen(d: &str, s: &str) -> Option<CpuFamily> {
    if s.starts_with('c') {
        return None; // Chromebook parts
    }
    let n: u32 = d.parse().ok()?;
    let mobile = s.starts_with('u') || s.starts_with('h');
    let hx = s.starts_with("hx");
    let apu = s.starts_with('g');
    match (n / 1000, mobile) {
        (2, false) if apu => f("AMD Ryzen 2000G desktop APU (Raven Ridge)", "Zen, 14 nm", 2018, 3, "DDR4-2933", 64, false, false),
        (2, false) => f("AMD Ryzen 2000 desktop (Pinnacle Ridge)", "Zen+, 12 nm", 2018, 3, "DDR4-2933", 64, false, false),
        (2, true) => f("AMD Ryzen 2000 mobile (Raven Ridge)", "Zen, 14 nm", 2018, 3, "DDR4-2400", 32, true, false),
        (3, false) if apu => f("AMD Ryzen 3000G desktop APU (Picasso)", "Zen+, 12 nm", 2019, 3, "DDR4-2933", 64, false, false),
        (3, false) => f("AMD Ryzen 3000 desktop (Matisse)", "Zen 2, 7 nm", 2019, 4, "DDR4-3200", 128, false, false),
        // ponytail: 3200U/3250U are really Zen (Dali), lumped in with Picasso
        (3, true) => f("AMD Ryzen 3000 mobile (Picasso)", "Zen+, 12 nm", 2019, 3, "DDR4-2400", 32, true, false),
        (4, false) => f("AMD Ryzen 4000 desktop (Renoir)", "Zen 2, 7 nm", 2020, 3, "DDR4-3200", 64, false, false),
        (4, true) => f("AMD Ryzen 4000 mobile (Renoir)", "Zen 2, 7 nm", 2020, 3, "DDR4-3200 / LPDDR4X-4266", 64, true, false),
        (5, false) if apu || (s.is_empty() && (n == 5500 || n == 5700)) => f("AMD Ryzen 5000G desktop (Cezanne)", "Zen 3, 7 nm", 2021, 3, "DDR4-3200", 64, false, false),
        (5, false) => f("AMD Ryzen 5000 desktop (Vermeer)", "Zen 3, 7 nm", 2020, 4, "DDR4-3200", 128, false, false),
        // 5300U/5500U/5700U are Zen 2 (Lucienne); 5x25/5x50/5400U/5600U/5800U are Zen 3
        (5, true) if s.starts_with('u') && n % 100 == 0 && matches!(n / 100 % 10, 3 | 5 | 7) => f("AMD Ryzen 5000 mobile U (Lucienne)", "Zen 2, 7 nm", 2021, 3, "DDR4-3200 / LPDDR4X-4266", 64, true, false),
        (5, true) => f("AMD Ryzen 5000 mobile (Cezanne / Barcelo)", "Zen 3, 7 nm", if s.starts_with('u') && n % 100 != 0 && n % 100 != 50 { 2022 } else { 2021 }, 3, "DDR4-3200 / LPDDR4X-4266", 64, true, false),
        (6, true) => f("AMD Ryzen 6000 mobile (Rembrandt)", "Zen 3+, 6 nm", 2022, 4, "DDR5-4800 / LPDDR5-6400", 64, true, false),
        (7, true) if hx => f("AMD Ryzen 7000 HX mobile (Dragon Range)", "Zen 4, 5 nm", 2023, 5, "DDR5-5200", 128, true, false),
        (7, true) => match n % 100 {
            // ponytail: unsure, verify Mendocino year/max mem (soldered LPDDR5 only)
            20 => f("AMD Ryzen 7020 mobile (Mendocino)", "Zen 2, 6 nm", 2022, 3, "LPDDR5-5500", 32, true, false),
            30 => f("AMD Ryzen 7030 mobile (Barcelo-R)", "Zen 3, 7 nm", 2023, 3, "DDR4-3200 / LPDDR4X-4266", 64, true, false),
            35 | 36 => f("AMD Ryzen 7035 mobile (Rembrandt-R)", "Zen 3+, 6 nm", 2023, 4, "DDR5-4800 / LPDDR5-6400", 64, true, false),
            _ => f("AMD Ryzen 7040 mobile (Phoenix)", "Zen 4, 4 nm", 2023, 4, "DDR5-5600 / LPDDR5X-7500", 128, true, false), // ponytail: unsure, verify max mem
        },
        (7, false) => f("AMD Ryzen 7000 desktop (Raphael)", "Zen 4, 5 nm", 2022, 5, "DDR5-5200", 128, false, false),
        (8, true) => f("AMD Ryzen 8040 mobile (Hawk Point)", "Zen 4, 4 nm", 2024, 4, "DDR5-5600 / LPDDR5X-7500", 128, true, false), // ponytail: unsure, verify max mem
        (8, false) => f("AMD Ryzen 8000G desktop APU (Phoenix)", "Zen 4, 4 nm", 2024, 4, "DDR5-5200", 128, false, false),
        (9, true) => f("AMD Ryzen 9000 HX mobile (Fire Range)", "Zen 5, 4 nm", 2025, 5, "DDR5-5600", 128, true, false),
        (9, false) => f("AMD Ryzen 9000 desktop (Granite Ridge)", "Zen 5, 4 nm", 2024, 5, "DDR5-5600", 128, false, false), // ponytail: unsure, verify max mem (AMD lists 192)
        _ => None,
    }
}

fn athlon(rest: &[&str]) -> Option<CpuFamily> {
    let (d, s) = rest.iter().find_map(|x| split_num(x).filter(|(d, _)| d.len() >= 3))?;
    if d.len() == 4 && d.starts_with('7') && s.starts_with('u') {
        // ponytail: unsure, verify
        f("AMD Athlon 7000 mobile (Mendocino)", "Zen 2, 6 nm", 2023, 3, "LPDDR5-5500", 32, true, false)
    } else if s.starts_with('u') || s.starts_with('e') {
        // ponytail: unsure, verify
        f("AMD Athlon mobile (Dali / Picasso)", "Zen / Zen+, 14 nm", 2019, 3, "DDR4-2400", 32, true, false)
    } else {
        // ponytail: unsure, verify
        f("AMD Athlon desktop (Raven Ridge / Dali)", "Zen, 14 nm", 2018, 3, "DDR4-2667", 32, false, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chk(name: &str, year: u16, pcie: u8, ddr: &str, mobile: bool) -> CpuFamily {
        let c = classify_cpu(name).unwrap_or_else(|| panic!("no match: {name}"));
        assert_eq!(c.year, year, "{name} year");
        assert_eq!(c.max_pcie_gen, pcie, "{name} pcie");
        assert!(c.mem_type.contains(ddr), "{name} mem {}", c.mem_type);
        assert_eq!(c.mobile, mobile, "{name} mobile");
        c
    }

    #[test]
    fn intel_8th_to_10th() {
        let c = chk("Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz", 2017, 3, "DDR4", true);
        assert_eq!(c.max_mem_gb, 32);
        assert!(c.family.contains("Kaby Lake R"));
        chk("Intel(R) Core(TM) i7-8565U CPU @ 1.80GHz", 2018, 3, "DDR4", true);
        chk("Intel(R) Core(TM) i7-10510U CPU @ 1.80GHz", 2019, 3, "DDR4", true);
        chk("Intel(R) Core(TM) i5-9400F CPU @ 2.90GHz", 2018, 3, "DDR4", false);
        chk("Intel(R) Core(TM) i3-8100 CPU @ 3.60GHz", 2017, 3, "DDR4-2400", false);
        chk("Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz", 2020, 3, "DDR4", true);
        chk("Intel(R) Core(TM) i7-1065G7 CPU @ 1.30GHz", 2019, 3, "DDR4", true);
    }

    #[test]
    fn intel_11th_to_14th() {
        chk("Intel(R) Core(TM) i7-1165G7 @ 2.80GHz", 2020, 4, "DDR4", true);
        chk("11th Gen Intel(R) Core(TM) i5-11400 @ 2.60GHz", 2021, 4, "DDR4", false);
        chk("12th Gen Intel(R) Core(TM) i7-12700H", 2022, 5, "DDR5", true);
        chk("12th Gen Intel(R) Core(TM) i7-1255U", 2022, 4, "DDR5", true);
        chk("13th Gen Intel(R) Core(TM) i9-13900K", 2022, 5, "DDR5", false);
        chk("13th Gen Intel(R) Core(TM) i7-13700HX", 2023, 5, "DDR5", true);
        chk("14th Gen Intel(R) Core(TM) i7-14700K", 2023, 5, "DDR5", false);
    }

    #[test]
    fn intel_ultra_and_core_numbered() {
        chk("Intel(R) Core(TM) Ultra 7 155H", 2023, 5, "DDR5", true);
        let c = chk("Intel(R) Core(TM) Ultra 7 258V", 2024, 5, "LPDDR5X", true);
        assert!(c.on_package_mem);
        let c = chk("Intel(R) Core(TM) Ultra 9 285K", 2024, 5, "DDR5", false);
        assert!(!c.on_package_mem);
        chk("Intel(R) Core(TM) Ultra 9 285HX", 2025, 5, "DDR5", true);
        chk("Intel(R) Core(TM) 5 120U", 2024, 4, "DDR5", true);
    }

    #[test]
    fn intel_low_end() {
        chk("Intel(R) N100", 2023, 3, "DDR5", true);
        chk("Intel(R) Celeron(R) N4020 CPU @ 1.10GHz", 2017, 2, "DDR4", true);
        chk("Intel(R) Pentium(R) CPU G5400 @ 3.70GHz", 2018, 3, "DDR4", false);
    }

    #[test]
    fn amd_mobile() {
        let c = chk("AMD Ryzen 5 5600H with Radeon Graphics", 2021, 3, "DDR4-3200", true);
        assert_eq!(c.max_mem_gb, 64);
        chk("AMD Ryzen 7 4800H with Radeon Graphics", 2020, 3, "DDR4", true);
        chk("AMD Ryzen 5 4680U with Radeon Graphics", 2020, 3, "DDR4", true);
        chk("AMD Ryzen 7 7840HS w/ Radeon 780M Graphics", 2023, 4, "DDR5", true);
        chk("AMD Ryzen 9 7945HX with Radeon Graphics", 2023, 5, "DDR5", true);
        chk("AMD Ryzen AI 9 HX 370 w/ Radeon 890M", 2024, 4, "DDR5", true);
        chk("AMD Ryzen AI Max+ 395 w/ Radeon 8060S", 2025, 4, "LPDDR5X", true);
        chk("AMD Athlon Silver 3050U with Radeon Graphics", 2019, 3, "DDR4", true);
    }

    #[test]
    fn amd_tricky_numbering() {
        assert!(chk("AMD Ryzen 5 5500U with Radeon Graphics", 2021, 3, "DDR4", true).arch.contains("Zen 2"));
        assert!(chk("AMD Ryzen 5 5625U with Radeon Graphics", 2022, 3, "DDR4", true).arch.contains("Zen 3"));
        let c = chk("AMD Ryzen 5 7520U with Radeon Graphics", 2022, 3, "DDR5", true);
        assert!(c.arch.contains("Zen 2"));
        assert!(chk("AMD Ryzen 7 7735HS with Radeon Graphics", 2023, 4, "DDR5", true).arch.contains("Zen 3+"));
        assert!(chk("AMD Ryzen 7 7730U with Radeon Graphics", 2023, 3, "DDR4", true).arch.contains("Zen 3"));
        assert!(chk("AMD Ryzen 5 6600H with Radeon Graphics", 2022, 4, "DDR5", true).arch.contains("Zen 3+"));
    }

    #[test]
    fn amd_desktop() {
        chk("AMD Ryzen 9 7950X 16-Core Processor", 2022, 5, "DDR5", false);
        chk("AMD Ryzen 5 3600 6-Core Processor", 2019, 4, "DDR4", false);
        chk("AMD Ryzen 7 5800X3D 8-Core Processor", 2020, 4, "DDR4", false);
        chk("AMD Ryzen 7 5700G with Radeon Graphics", 2021, 3, "DDR4", false);
        chk("AMD Ryzen 7 8700G w/ Radeon 780M Graphics", 2024, 4, "DDR5", false);
        chk("AMD Ryzen 7 9800X3D 8-Core Processor", 2024, 5, "DDR5", false);
        chk("AMD Ryzen 5 2600 Six-Core Processor", 2018, 3, "DDR4", false);
    }

    #[test]
    fn unknown_is_none() {
        assert_eq!(classify_cpu("Foo CPU 9000"), None);
        assert_eq!(classify_cpu("AMD Ryzen Threadripper 3970X 32-Core Processor"), None);
        assert_eq!(classify_cpu(""), None);
    }

    #[test]
    fn i3_8130u_is_kaby_lake_r() {
        let c = classify_cpu("Intel(R) Core(TM) i3-8130U CPU @ 2.20GHz").unwrap();
        assert!(c.family.contains("Kaby Lake R") && c.max_mem_gb == 32, "{c:?}");
        assert!(classify_cpu("Intel(R) Core(TM) i5-8265U CPU @ 1.60GHz").unwrap().family.contains("Whiskey Lake"));
    }
}
