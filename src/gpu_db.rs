//! GPU class table (2018+). Plain string parsing, no regex; names are the raw
//! `Win32_VideoController.Name`. Tables may contain mistakes; they are plain data.

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GpuClass {
    pub tier: u8,
    pub cuda: bool,
    pub dedicated: bool,
    pub family: &'static str,
    /// false = only a vendor fallback matched or the model number is outside the table's range: the tier is a guess.
    pub known: bool,
}

// Matching is by whole alphanumeric token (never substring prefixes), so
// "rtx 4060" / "rtx 4060 ti", "rx 7600" / "rx 7600 xt" all parse the same number.
//
// Laptop policy (NVIDIA "Laptop GPU"/Max-Q, AMD "M" suffix): a laptop x70 is
// capped at tier 3 and a laptop x80 at tier 4 (they perform like the desktop
// card one step down); x90 stays 5; everything at tier <= 3 is unchanged.
// Other debatable picks: GTX 1080 = 3 (rest of GTX 10 = 2), RX 6900/6950 = 5,
// RX 7700 XT = 4, Strix Halo iGPUs (8050S/8060S) = 3, Arc B3xx iGPU = 3.
// Laptop "S" suffix (RX 6600S/6700S/6800S/7600S/7700S) is dedicated: 6800S and 7700S
// drop one tier like the M parts (4 -> 3), the rest are 3 already. Workstation cards
// (Radeon Pro, Arc Pro B50/B60) are always dedicated, tier from the model number.
// `known` is false when only a vendor fallback matched or the model number is outside
// the table's range (RTX 6090, RX 10070, Arc C770): callers must not trust the tier.

fn toks(l: &str) -> Vec<&str> {
    l.split(|c: char| !c.is_ascii_alphanumeric()).filter(|t| !t.is_empty()).collect()
}

fn num(t: &str) -> Option<u32> {
    t.parse().ok()
}

/// "6600m" -> (6600, "m")
fn lead_num(t: &str) -> Option<(u32, &str)> {
    let end = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    Some((t[..end].parse().ok()?, &t[end..]))
}

fn nvidia(t: &[&str]) -> GpuClass {
    let g = |tier, family| GpuClass { tier, cuda: true, dedicated: true, family, known: true };
    let guess = |tier, family| GpuClass { tier, cuda: true, dedicated: true, family, known: false };
    let laptop = t.iter().any(|x| matches!(*x, "laptop" | "max" | "mobile"));
    let pos = |k: &str| t.iter().position(|x| *x == k);
    let first_num = |i: usize| t[i + 1..].iter().find_map(|x| num(x));
    if t.contains(&"titan") {
        return g(5, "NVIDIA Titan");
    }
    if let Some(i) = pos("quadro") {
        let (rtx, rest) = match t.get(i + 1) {
            Some(&"rtx") => (true, t.get(i + 2)),
            r => (false, r),
        };
        let n = rest.and_then(|x| lead_num(x.trim_start_matches(|c: char| c.is_ascii_alphabetic())));
        let n = n.map_or(0, |v| v.0);
        return if rtx {
            g(match n { 5000 => 4, 6000 | 8000 => 5, _ => 3 }, "NVIDIA Quadro RTX")
        } else {
            g(if n >= 6000 { 4 } else if n >= 3000 { 3 } else { 2 }, "NVIDIA Quadro")
        };
    }
    if let Some(i) = pos("rtx") {
        match t.get(i + 1) {
            // RTX A-series: a2000, a4000 ...
            Some(x) if x.starts_with('a') && num(&x[1..]).is_some() => {
                let n = num(&x[1..]).unwrap();
                let tier = if n <= 1000 { 2 } else if n <= 3000 { 3 } else if n <= 5000 { 4 } else { 5 };
                return g(tier, "NVIDIA RTX A-series");
            }
            Some(&"pro") => {
                let n = first_num(i).unwrap_or(0);
                return g(if n >= 5000 { 5 } else if n >= 4000 { 4 } else { 3 }, "NVIDIA RTX PRO");
            }
            _ => {}
        }
        if let Some(n) = first_num(i) {
            if t.contains(&"ada") {
                let tier = if n <= 1000 { 2 } else if n <= 2000 { 3 } else if n <= 4000 { 4 } else { 5 };
                return g(tier, "NVIDIA RTX Ada workstation");
            }
            if (2000..6000).contains(&n) {
                let d = n % 100;
                let base = match (n / 1000, d) {
                    (_, 0..=50) => 2,
                    (2, _) | (_, 60) => 3,
                    (_, 70) | (3, 80) => 4,
                    _ => 5,
                };
                let tier = match (laptop, d) {
                    (true, 70) => base.min(3),
                    (true, 80) => base.min(4),
                    _ => base,
                };
                let family = match (n / 1000, laptop) {
                    (2, false) => "NVIDIA GeForce RTX 20",
                    (2, true) => "NVIDIA GeForce RTX 20 laptop",
                    (3, false) => "NVIDIA GeForce RTX 30",
                    (3, true) => "NVIDIA GeForce RTX 30 laptop",
                    (4, false) => "NVIDIA GeForce RTX 40",
                    (4, true) => "NVIDIA GeForce RTX 40 laptop",
                    (_, false) => "NVIDIA GeForce RTX 50",
                    (_, true) => "NVIDIA GeForce RTX 50 laptop",
                };
                return g(tier, family);
            }
        }
    }
    if let Some(i) = pos("gtx") {
        if let Some(n) = first_num(i) {
            let family = match n / 100 {
                10 => "NVIDIA GeForce GTX 10",
                16 => "NVIDIA GeForce GTX 16",
                _ => "NVIDIA GeForce GTX",
            };
            let tier = if n == 1080 && !laptop { 3 } else { 2 };
            return if (7..=10).contains(&(n / 100)) || n / 100 == 16 { g(tier, family) } else { guess(tier, family) };
        }
    }
    if t.iter().any(|x| x.starts_with("mx") && num(&x[2..]).is_some()) {
        return g(2, "NVIDIA GeForce MX");
    }
    guess(2, "NVIDIA GPU")
}

/// Desktop tier from the RX model number (400/500 = 2, 5000 .. 9000 series).
fn rx_tier(n: u32) -> u8 {
    let h = n / 100 % 10;
    match n / 1000 {
        5 => if h <= 5 { 2 } else { 3 },
        6 => match h { 0..=5 => 2, 6 | 7 => 3, 8 => 4, _ => 5 },
        7 => match h { 0..=6 => 3, 7 | 8 => 4, _ => 5 },
        9 => if n < 9070 { 3 } else { 4 },
        _ => 2,
    }
}

fn amd(t: &[&str], l: &str) -> GpuClass {
    let g = |tier, dedicated, family| GpuClass { tier, cuda: false, dedicated, family, known: true };
    let guess = |tier, dedicated, family| GpuClass { tier, cuda: false, dedicated, family, known: false };
    if let Some(i) = t.iter().position(|x| *x == "rx") {
        if t.get(i + 1) == Some(&"vega") {
            // RX Vega 56/64 are cards; RX Vega 8/10/11 are Ryzen iGPUs.
            return if t.get(i + 2).and_then(|x| num(x)).unwrap_or(0) >= 56 {
                g(3, true, "AMD Radeon RX Vega")
            } else {
                g(1, false, "AMD Radeon Vega iGPU")
            };
        }
        if let Some((n, rest)) = t.get(i + 1).and_then(|x| lead_num(x)) {
            // "m" / "s" = laptop parts (RX 6800M, RX 7700S)
            if n >= 400 && (rest.is_empty() || rest == "m" || rest == "s") {
                let family = match n / 1000 {
                    0 => "AMD Radeon RX 400/500",
                    5 => "AMD Radeon RX 5000",
                    6 => "AMD Radeon RX 6000",
                    7 => "AMD Radeon RX 7000",
                    9 => "AMD Radeon RX 9000",
                    _ => "AMD Radeon RX",
                };
                let tier = rx_tier(n);
                let tier = if !rest.is_empty() && tier >= 4 { tier - 1 } else { tier };
                // RX 6800S / 7700S land on 3, 6600S / 6700S / 7600S are 3 already.
                return if matches!(n / 1000, 0 | 5 | 6 | 7 | 9) { g(tier, true, family) } else { guess(tier, true, family) };
            }
        }
    }
    // Workstation cards (Radeon Pro W6600, Pro 5500M): always dedicated; "Radeon(TM) Pro" has a "tm" token between.
    let t2: Vec<&str> = t.iter().copied().filter(|x| *x != "tm").collect();
    if t2.windows(2).any(|w| w == ["radeon", "pro"]) {
        let n = t.iter().find_map(|x| lead_num(x.trim_start_matches('w')).map(|v| v.0)).unwrap_or(0);
        return g(if n >= 4000 { rx_tier(n) } else { 3 }, true, "AMD Radeon Pro");
    }
    if l.contains("radeon vii") {
        return g(4, true, "AMD Radeon VII");
    }
    if t.contains(&"radeon") {
        // iGPUs: 780M, 890M, 8060S ...
        for x in t {
            if let Some((n, rest)) = lead_num(x) {
                if rest == "m" || rest == "s" {
                    return match n {
                        680 | 760 | 780 | 880 | 890 => g(2, false, "AMD Radeon iGPU (strong)"),
                        8050 | 8060 => g(3, false, "AMD Radeon iGPU (Strix Halo)"),
                        _ => g(1, false, "AMD Radeon iGPU"),
                    };
                }
            }
        }
    }
    if l.contains("radeon rx") {
        return guess(2, true, "AMD Radeon RX");
    }
    g(1, false, "AMD Radeon integrated")
}

fn intel(t: &[&str]) -> GpuClass {
    let g = |tier, dedicated, family| GpuClass { tier, cuda: false, dedicated, family, known: true };
    if t.contains(&"arc") {
        // Workstation cards ("Arc Pro B50", "Arc Pro A60") are always dedicated, B50/B60 are not iGPUs.
        if t.contains(&"pro") {
            let n = t.iter().find_map(|x| lead_num(x.trim_start_matches(['a', 'b'])).map(|v| v.0)).unwrap_or(0);
            let a_series = t.iter().any(|x| x.len() > 1 && x.starts_with('a') && x[1..].chars().all(|c| c.is_ascii_digit()));
            return g(if a_series && n <= 50 { 2 } else { 3 }, true, "Intel Arc Pro");
        }
        // Discrete: a310, a770, a370m, b580 (and Arc Pro a40/a60). Anything else
        // ("Arc Graphics", "Arc 140V") is a Meteor/Lunar Lake iGPU.
        for x in t {
            let (c, r) = x.split_at(x.len().min(1));
            if !(c == "a" || c == "b") {
                continue;
            }
            if let Some((n, rest)) = lead_num(r) {
                if (rest.is_empty() || rest == "m") && (40..1000).contains(&n) {
                    if c == "b" && n < 500 {
                        return g(3, false, "Intel Arc B iGPU");
                    }
                    let tier = match (c, n) {
                        ("b", _) => 3,
                        (_, 0..=399) => 2,
                        (_, _) if rest == "m" && n <= 570 => 2,
                        _ => 3,
                    };
                    return g(tier, true, if c == "a" { "Intel Arc A-series" } else { "Intel Arc B-series" });
                }
            }
        }
        // "Arc C770": a letter + 3 digits that is neither A nor B is a future card, not an iGPU.
        let future = t.iter().any(|x| x.len() >= 4 && x.starts_with(|c: char| c.is_ascii_alphabetic() && c != 'a' && c != 'b') && x[1..].chars().all(|c| c.is_ascii_digit()));
        return GpuClass { tier: 2, cuda: false, dedicated: future, family: if future { "Intel Arc (unknown model)" } else { "Intel Arc iGPU" }, known: !future };
    }
    g(1, false, "Intel integrated graphics")
}

/// "AMD GPU [1002:744c]": the name linux_devices makes when pci.ids has no entry, so nothing is known about the part.
pub fn is_fallback_name(name: &str) -> bool {
    let Some(ids) = name.strip_suffix(']').and_then(|n| n.rsplit_once(" GPU [")) else { return false };
    ids.1.split_once(':').is_some_and(|(a, b)| [a, b].iter().all(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit())))
}

pub fn classify_gpu(name: &str) -> GpuClass {
    let mut c = classify(name);
    c.known &= !is_fallback_name(name);
    c
}

fn classify(name: &str) -> GpuClass {
    let l = name.to_lowercase();
    let t = toks(&l);
    if l.contains("nvidia") || l.contains("geforce") || l.contains("quadro") || t.contains(&"rtx") || t.contains(&"gtx") {
        nvidia(&t)
    } else if l.contains("intel") {
        intel(&t)
    } else if l.contains("radeon") || l.contains("amd") {
        amd(&t, &l)
    } else {
        GpuClass { tier: 1, cuda: false, dedicated: false, family: "Unknown / basic display", known: true }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(name: &str) -> (u8, bool, bool) {
        let c = classify_gpu(name);
        (c.tier, c.cuda, c.dedicated)
    }

    #[test]
    fn nvidia() {
        assert_eq!(t("NVIDIA GeForce GTX 1650"), (2, true, true));
        assert_eq!(t("NVIDIA GeForce GTX 1650 Ti"), (2, true, true));
        assert_eq!(t("NVIDIA GeForce GTX 1660 SUPER"), (2, true, true));
        assert_eq!(t("NVIDIA GeForce MX150"), (2, true, true));
        assert_eq!(t("NVIDIA GeForce RTX 2060"), (3, true, true));
        assert_eq!(t("NVIDIA GeForce RTX 3050"), (2, true, true));
        assert_eq!(t("NVIDIA GeForce RTX 4060"), (3, true, true));
        assert_eq!(t("NVIDIA GeForce RTX 4060 Ti"), (3, true, true));
        assert_eq!(t("NVIDIA GeForce RTX 4070"), (4, true, true));
        assert_eq!(t("NVIDIA GeForce RTX 4070 Ti SUPER"), (4, true, true));
        assert_eq!(t("NVIDIA GeForce RTX 4070 Laptop GPU"), (3, true, true));
        assert_eq!(t("NVIDIA GeForce RTX 4090 Laptop GPU"), (5, true, true));
        assert_eq!(t("NVIDIA GeForce RTX 4090"), (5, true, true));
        assert_eq!(t("NVIDIA GeForce RTX 5080"), (5, true, true));
        assert_eq!(t("NVIDIA Quadro P620"), (2, true, true));
        assert_eq!(t("NVIDIA RTX A4000"), (4, true, true));
        assert_eq!(t("NVIDIA RTX 2000 Ada Generation"), (3, true, true));
    }

    #[test]
    fn amd() {
        assert_eq!(t("AMD Radeon(TM) Graphics"), (1, false, false));
        assert_eq!(t("AMD Radeon 780M Graphics"), (2, false, false));
        assert_eq!(t("AMD Radeon RX 7600"), (3, false, true));
        assert_eq!(t("AMD Radeon RX 7600 XT"), (3, false, true));
        assert_eq!(t("AMD Radeon RX 7700 XT"), (4, false, true));
        assert_eq!(t("AMD Radeon RX 7900 XTX"), (5, false, true));
        assert_eq!(t("AMD Radeon RX 6500 XT"), (2, false, true));
        assert_eq!(t("AMD Radeon RX 5700 XT"), (3, false, true));
        assert_eq!(t("AMD Radeon RX 9070 XT"), (4, false, true));
        assert_eq!(t("AMD Radeon(TM) RX Vega 11 Graphics"), (1, false, false));
    }

    #[test]
    fn intel_and_fallback() {
        assert_eq!(t("Intel(R) UHD Graphics 620"), (1, false, false));
        assert_eq!(t("Intel(R) Iris(R) Xe Graphics"), (1, false, false));
        assert_eq!(t("Intel(R) Arc(TM) A770 Graphics"), (3, false, true));
        assert_eq!(t("Intel(R) Arc(TM) A370M Graphics"), (2, false, true));
        assert_eq!(t("Intel(R) Arc(TM) Graphics"), (2, false, false));
        assert_eq!(t("Microsoft Basic Display Adapter"), (1, false, false));
        assert_eq!(t("Some Future GPU"), (1, false, false));
    }

    #[test]
    fn pci_ids_style_names() {
        // first model of a slash list wins; Mobile / Max-Q = laptop variant; Vega Series = iGPU tier 1
        assert_eq!(t("NVIDIA GeForce GTX 1650 Mobile / Max-Q"), (2, true, true));
        assert_eq!(t("NVIDIA GeForce RTX 3070 Mobile / Max-Q"), (3, true, true));
        assert_eq!(t("NVIDIA GeForce RTX 3060 Lite Hash Rate"), (3, true, true));
        assert_eq!(t("NVIDIA GeForce MX150"), (2, true, true));
        assert_eq!(t("AMD Radeon RX 6600/6600 XT/6600M"), (3, false, true));
        assert_eq!(t("AMD Radeon RX 6800M/6700M"), (3, false, true));
        assert_eq!(t("AMD Radeon Vega Series / Radeon Vega Mobile Series"), (1, false, false));
        assert_eq!(t("AMD Radeon 760M / 780M"), (2, false, false));
        assert_eq!(t("Intel(R) UHD Graphics"), (1, false, false));
        assert_eq!(t("Intel(R) Iris(R) Xe Graphics"), (1, false, false));
    }

    fn known(name: &str) -> bool {
        classify_gpu(name).known
    }

    #[test]
    fn laptop_amd_s_suffix_and_pro_are_dedicated() {
        for (n, tier) in [
            ("AMD Radeon RX 6700S", 3), ("AMD Radeon RX 6800S", 3), ("AMD Radeon RX 6600S", 3),
            ("AMD Radeon RX 7700S", 3), ("AMD Radeon RX 7600S", 3),
            ("AMD Radeon(TM) Pro W6600", 3), ("AMD Radeon Pro W7600", 3), ("AMD Radeon Pro 5500M", 2),
            ("Intel(R) Arc(TM) Pro B50 Graphics", 3), ("Intel(R) Arc(TM) Pro B60 Graphics", 3),
        ] {
            assert_eq!(t(n), (tier, false, true), "{n}");
            assert!(known(n), "{n}");
        }
        // Arc B3xx without "Pro" stays the Panther Lake iGPU
        assert_eq!(t("Intel(R) Arc(TM) B390 Graphics"), (3, false, false));
        assert_eq!(t("AMD Radeon(TM) 780M Graphics"), (2, false, false));
    }

    #[test]
    fn future_gpus_are_not_known() {
        for n in ["NVIDIA GeForce RTX 6090", "AMD Radeon RX 10070 XT", "Intel(R) Arc(TM) C770 Graphics", "NVIDIA Something"] {
            assert!(!known(n), "{n}");
        }
        for n in ["NVIDIA GeForce RTX 4090", "NVIDIA GeForce GTX 1650", "AMD Radeon RX 7600", "AMD Radeon RX 9070 XT", "Intel(R) Arc(TM) A770 Graphics",
                  "Intel(R) UHD Graphics 620", "Intel(R) Arc(TM) 140V GPU (16GB)", "AMD Radeon(TM) Graphics", "Microsoft Basic Display Adapter"] {
            assert!(known(n), "{n}");
        }
    }

    #[test]
    fn fallback_names_are_not_known() {
        for n in ["AMD GPU [1002:744c]", "Intel(R) GPU [8086:56a0]", "Unknown GPU [abcd:1234]", "NVIDIA GPU [10de:0001]"] {
            assert!(!known(n), "{n}");
        }
    }
}
