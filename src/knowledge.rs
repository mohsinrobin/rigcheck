//! Everything RigCheck "knows" that the hardware can't report. Add rows here to
//! teach it new machines/parts. Patterns are lower-case substrings.

pub struct SsdInfo {
    pub pattern: &'static str,
    pub name: &'static str,
    pub dram: bool,
    pub nand: &'static str,
    pub latest_fw: Option<&'static str>,
}

pub static SSDS: &[SsdInfo] = &[SsdInfo {
    pattern: "mzvlq",
    name: "Samsung PM991a (OEM)",
    dram: false,
    nand: "TLC",
    latest_fw: Some("HPS4NHAV"),
}];

/// Part-number prefix → maker, for sticks whose SMBIOS maker is "Unknown".
pub static RAM_MAKERS: &[(&str, &str)] = &[
    ("cms", "Corsair"),
    ("hma", "SK hynix"),
    ("m471", "Samsung"),
    ("ct", "Crucial"),
    ("kvr", "Kingston"),
    ("kf", "Kingston FURY"),
];

pub struct MachineInfo {
    pub pattern: &'static str,
    pub m2_slots: u8,
    pub m2_gen: u8,
    pub m2_max_tb: u32,
    pub m2_form: &'static str,
    pub sata_bay: Option<&'static str>,
    pub ram_slots: u32,
    pub ram_max_gb: u32,
    pub ram_type: &'static str,
    pub battery_wh: f64,
    pub battery_parts: &'static str,
    pub battery_note: &'static str,
}

pub static MACHINES: &[MachineInfo] = &[MachineInfo {
    pattern: "15-ec2",
    m2_slots: 1,
    m2_gen: 3,
    m2_max_tb: 4,
    m2_form: "M.2 2280, single-sided only (no room for chips on the back)",
    sata_bay: Some("2.5\" SATA bay on the board; M.2-only units usually ship without the bracket and SATA cable (see HP service manual, chapter 3)"),
    ram_slots: 2,
    ram_max_gb: 32,
    ram_type: "DDR4-3200 SODIMM (260-pin, 1.2 V)",
    battery_wh: 52.5,
    battery_parts: "PG03XL, HP spare L48495-005 (also sold as HSTNN-DB9G, L48430-AC1), 3-cell 52.5 Wh 11.55 V",
    battery_note: "Two connector variants exist: photograph the old battery's label and connector and match before buying",
}];

pub struct Alt {
    pub model: &'static str,
    pub meaning: &'static str,
}

/// One buy-list: sticks of this DDR generation x form x size. Meanings start with
/// "DDR4 SODIMM 16 GB, ..." so every row says what fits. Part numbers are real,
/// commonly sold modules (single stick, not kits) but the table is hand-typed:
/// ponytail: verify a part number against the maker's page before relying on it.
pub struct RamAlts {
    pub ddr: &'static str,
    pub form: &'static str,
    pub gb: u32,
    pub list: &'static [Alt],
}

const fn alt(model: &'static str, meaning: &'static str) -> Alt {
    Alt { model, meaning }
}

pub static RAM_ALTS: &[RamAlts] = &[
    RamAlts { ddr: "DDR4", form: "SODIMM", gb: 8, list: &[
        alt("Crucial CT8G4SFRA32A", "DDR4 SODIMM 8 GB, 3200 MT/s CL22; Micron's own brand, plain JEDEC, very compatible"),
        alt("Kingston ValueRAM KVR32S22S8/8", "DDR4 SODIMM 8 GB, 3200 MT/s CL22, single-rank; plain JEDEC"),
        alt("Samsung M471A1K43EB1-CWE", "DDR4 SODIMM 8 GB, 3200 MT/s CL22; OEM module many laptops ship with"),
        alt("SK hynix HMA81GS6DJR8N-XN", "DDR4 SODIMM 8 GB, 3200 MT/s CL22; OEM module"),
        alt("Corsair Vengeance CMSX8GX4M1A3200C22", "DDR4 SODIMM 8 GB, 3200 MT/s CL22, 1.2 V; retail module"),
    ] },
    RamAlts { ddr: "DDR4", form: "SODIMM", gb: 16, list: &[
        alt("Corsair Vengeance CMSX16GX4M1A3200C22", "DDR4 SODIMM 16 GB, 3200 MT/s CL22, 1.2 V; retail module"),
        alt("Crucial CT16G4SFRA32A", "DDR4 SODIMM 16 GB, 3200 MT/s CL22, 1.2 V; Micron's own brand, plain JEDEC, very compatible"),
        alt("Kingston ValueRAM KVR32S22D8/16", "DDR4 SODIMM 16 GB, 3200 MT/s CL22, dual-rank; plain JEDEC, very compatible"),
        alt("Kingston FURY Impact KF432S20IB/16", "DDR4 SODIMM 16 GB, 3200 MT/s CL20; slightly tighter timings, falls back to JEDEC if needed"),
        alt("Samsung M471A2K43EB1-CWE", "DDR4 SODIMM 16 GB, 3200 MT/s CL22; OEM module many laptops ship with"),
        alt("SK hynix HMAA2GS6CJR8N-XN", "DDR4 SODIMM 16 GB, 3200 MT/s CL22; OEM module"),
    ] },
    RamAlts { ddr: "DDR4", form: "SODIMM", gb: 32, list: &[
        alt("Crucial CT32G4SFD832A", "DDR4 SODIMM 32 GB, 3200 MT/s CL22, dual-rank; plain JEDEC, very compatible"),
        alt("Kingston ValueRAM KVR32S22D8/32", "DDR4 SODIMM 32 GB, 3200 MT/s CL22, dual-rank; plain JEDEC"),
        alt("Kingston FURY Impact KF432S20IB/32", "DDR4 SODIMM 32 GB, 3200 MT/s CL20; falls back to JEDEC if needed"),
        alt("Corsair Vengeance CMSX32GX4M1A3200C22", "DDR4 SODIMM 32 GB, 3200 MT/s CL22; retail module"),
        alt("Samsung M471A4G43AB1-CWE", "DDR4 SODIMM 32 GB, 3200 MT/s CL22, dual-rank; OEM module"),
    ] },
    RamAlts { ddr: "DDR4", form: "DIMM", gb: 8, list: &[
        alt("Crucial CT8G4DFRA32A", "DDR4 DIMM 8 GB, 3200 MT/s CL22; Micron's own brand, plain JEDEC, very compatible"),
        alt("Kingston ValueRAM KVR32N22S8/8", "DDR4 DIMM 8 GB, 3200 MT/s CL22, single-rank; plain JEDEC"),
        alt("Corsair Vengeance LPX CMK8GX4M1E3200C16", "DDR4 DIMM 8 GB, 3200 MT/s CL16; low-profile heatsink, XMP"),
        alt("G.Skill Ripjaws V F4-3200C16S-8GVGB", "DDR4 DIMM 8 GB, 3200 MT/s CL16; XMP, widely sold"),
        alt("Kingston FURY Beast KF432C16BB/8", "DDR4 DIMM 8 GB, 3200 MT/s CL16; XMP/plug-and-play"),
    ] },
    RamAlts { ddr: "DDR4", form: "DIMM", gb: 16, list: &[
        alt("Crucial CT16G4DFRA32A", "DDR4 DIMM 16 GB, 3200 MT/s CL22; Micron's own brand, plain JEDEC, very compatible"),
        alt("Kingston ValueRAM KVR32N22D8/16", "DDR4 DIMM 16 GB, 3200 MT/s CL22, dual-rank; plain JEDEC"),
        alt("Corsair Vengeance LPX CMK16GX4M1E3200C16", "DDR4 DIMM 16 GB, 3200 MT/s CL16; low-profile heatsink, XMP"),
        alt("G.Skill Ripjaws V F4-3200C16S-16GVK", "DDR4 DIMM 16 GB, 3200 MT/s CL16; XMP, widely sold"),
        alt("Kingston FURY Beast KF432C16BB/16", "DDR4 DIMM 16 GB, 3200 MT/s CL16; XMP/plug-and-play"),
    ] },
    RamAlts { ddr: "DDR4", form: "DIMM", gb: 32, list: &[
        alt("Crucial CT32G4DFD832A", "DDR4 DIMM 32 GB, 3200 MT/s CL22, dual-rank; plain JEDEC, very compatible"),
        alt("Kingston ValueRAM KVR32N22D8/32", "DDR4 DIMM 32 GB, 3200 MT/s CL22, dual-rank; plain JEDEC"),
        alt("Corsair Vengeance LPX CMK32GX4M1E3200C16", "DDR4 DIMM 32 GB, 3200 MT/s CL16; low-profile heatsink, XMP"),
        alt("G.Skill Ripjaws V F4-3200C16S-32GVK", "DDR4 DIMM 32 GB, 3200 MT/s CL16; XMP, widely sold"),
        alt("Kingston FURY Beast KF432C16BB/32", "DDR4 DIMM 32 GB, 3200 MT/s CL16; XMP/plug-and-play"),
    ] },
    RamAlts { ddr: "DDR5", form: "SODIMM", gb: 8, list: &[
        alt("Crucial CT8G48C40S5", "DDR5 SODIMM 8 GB, 4800 MT/s CL40; Micron's own brand, plain JEDEC"),
        alt("Kingston ValueRAM KVR48S40BS6-8", "DDR5 SODIMM 8 GB, 4800 MT/s CL40, single-rank; plain JEDEC"),
        alt("Samsung M425R1GB4BB0-CQK", "DDR5 SODIMM 8 GB, 4800 MT/s; OEM module"),
    ] },
    RamAlts { ddr: "DDR5", form: "SODIMM", gb: 16, list: &[
        alt("Crucial CT16G48C40S5", "DDR5 SODIMM 16 GB, 4800 MT/s CL40; Micron's own brand, plain JEDEC, very compatible"),
        alt("Crucial CT16G56C46S5", "DDR5 SODIMM 16 GB, 5600 MT/s CL46; runs slower if the CPU only supports 5200/4800"),
        alt("Kingston ValueRAM KVR48S40BS8-16", "DDR5 SODIMM 16 GB, 4800 MT/s CL40; plain JEDEC"),
        alt("Kingston FURY Impact KF548S38IB-16", "DDR5 SODIMM 16 GB, 4800 MT/s CL38; tighter timings"),
        alt("Samsung M425R2GA3BB0-CQK", "DDR5 SODIMM 16 GB, 4800 MT/s; OEM module"),
    ] },
    RamAlts { ddr: "DDR5", form: "SODIMM", gb: 32, list: &[
        alt("Crucial CT32G48C40S5", "DDR5 SODIMM 32 GB, 4800 MT/s CL40; plain JEDEC, very compatible"),
        alt("Crucial CT32G56C46S5", "DDR5 SODIMM 32 GB, 5600 MT/s CL46; runs slower if the CPU only supports 5200/4800"),
        alt("Kingston ValueRAM KVR48S40BD8-32", "DDR5 SODIMM 32 GB, 4800 MT/s CL40, dual-rank; plain JEDEC"),
        alt("Kingston FURY Impact KF556S40IB-32", "DDR5 SODIMM 32 GB, 5600 MT/s CL40"),
        alt("Samsung M425R4GA3BB0-CQK", "DDR5 SODIMM 32 GB, 4800 MT/s, dual-rank; OEM module"),
    ] },
    RamAlts { ddr: "DDR5", form: "DIMM", gb: 8, list: &[
        alt("Crucial CT8G48C40U5", "DDR5 DIMM 8 GB, 4800 MT/s CL40; Micron's own brand, plain JEDEC"),
        alt("Kingston ValueRAM KVR48U40BS6-8", "DDR5 DIMM 8 GB, 4800 MT/s CL40; plain JEDEC"),
        alt("Samsung M323R1GB4BB0-CQK", "DDR5 DIMM 8 GB, 4800 MT/s; OEM module"),
    ] },
    RamAlts { ddr: "DDR5", form: "DIMM", gb: 16, list: &[
        alt("Crucial CT16G48C40U5", "DDR5 DIMM 16 GB, 4800 MT/s CL40; plain JEDEC, very compatible"),
        alt("Crucial CT16G56C46U5", "DDR5 DIMM 16 GB, 5600 MT/s CL46"),
        alt("Kingston ValueRAM KVR48U40BS8-16", "DDR5 DIMM 16 GB, 4800 MT/s CL40; plain JEDEC"),
        alt("Kingston FURY Beast KF556C40BB-16", "DDR5 DIMM 16 GB, 5600 MT/s CL40; XMP/EXPO-ready"),
        alt("Corsair Vengeance CMK16GX5M1B5600C40", "DDR5 DIMM 16 GB, 5600 MT/s CL40; Intel XMP"),
    ] },
    RamAlts { ddr: "DDR5", form: "DIMM", gb: 32, list: &[
        alt("Crucial CT32G48C40U5", "DDR5 DIMM 32 GB, 4800 MT/s CL40; plain JEDEC, very compatible"),
        alt("Crucial CT32G56C46U5", "DDR5 DIMM 32 GB, 5600 MT/s CL46"),
        alt("Kingston ValueRAM KVR48U40BD8-32", "DDR5 DIMM 32 GB, 4800 MT/s CL40, dual-rank; plain JEDEC"),
        alt("Kingston FURY Beast KF556C40BB-32", "DDR5 DIMM 32 GB, 5600 MT/s CL40; XMP/EXPO-ready"),
        alt("Corsair Vengeance CMK32GX5M1B5600C40", "DDR5 DIMM 32 GB, 5600 MT/s CL40; Intel XMP"),
    ] },
];

/// M.2 NVMe drives by their own PCIe generation. A drive newer than the slot works
/// but runs at the slot's speed; advisor adds that note.
pub static M2_GEN3: &[Alt] = &[
    alt("Samsung 970 EVO Plus", "Gen3, TLC, own DRAM cache; steady on long copies"),
    alt("WD Blue SN570", "Gen3, TLC, DRAM-less (HMB); budget, fine for daily work"),
    alt("Crucial P3", "Gen3, QLC, DRAM-less; cheapest, slower on very long writes"),
    alt("Kingston KC2500", "Gen3, TLC, own DRAM cache; fast for Gen3"),
];

pub static M2_GEN4: &[Alt] = &[
    alt("WD Black SN7100", "Gen4, TLC, DRAM-less (HMB); efficient and cool"),
    alt("Samsung 990 EVO Plus", "Gen4, TLC, DRAM-less (HMB); good all-rounder"),
    alt("Samsung 990 Pro", "Gen4, TLC, own DRAM cache; one of the fastest Gen4 drives"),
    alt("Crucial P310 (2280 version)", "Gen4, QLC, DRAM-less; budget, slower on very long writes. Buy the 2280, not the 2230"),
    alt("Kingston NV3", "Gen4, DRAM-less; cheapest, NAND type varies by batch"),
];

pub static M2_GEN5: &[Alt] = &[
    alt("Crucial T700", "Gen5, TLC, own DRAM cache; very fast, runs hot: use a heatsink"),
    alt("Samsung 9100 Pro", "Gen5, TLC, own DRAM cache; very fast, runs hot: use a heatsink"),
    alt("WD Black SN8100", "Gen5, TLC, own DRAM cache; very fast, runs hot: use a heatsink"),
    alt("Corsair MP700 PRO", "Gen5, TLC, own DRAM cache; comes with a heatsink option"),
];

pub static SATA_SSD: &[Alt] = &[
    alt("Samsung 870 EVO", "2.5\" SATA, TLC with DRAM cache; very reliable, ~550 MB/s"),
    alt("Crucial MX500", "2.5\" SATA, TLC with DRAM cache; good value, ~550 MB/s"),
    alt("WD Blue SA510", "2.5\" SATA, TLC; good value, ~550 MB/s"),
    alt("Kingston A400", "2.5\" SATA; cheapest, DRAM-less, fine for replacing a hard disk"),
];

#[derive(Clone, Copy)]
pub struct Req {
    pub ram_gb: f64,
    pub vram_gb: f64,
    pub gpu_tier: u8,
    pub cuda: bool,
    pub cores: u32,
    /// Local-LLM cases: VRAM check also passes when RAM >= this.
    pub or_ram_gb: Option<f64>,
}

const fn req(ram_gb: f64, vram_gb: f64, gpu_tier: u8, cores: u32) -> Req {
    Req { ram_gb, vram_gb, gpu_tier, cuda: false, cores, or_ram_gb: None }
}
const fn llm(ram_gb: f64, vram_gb: f64, or_ram_gb: f64) -> Req {
    Req { ram_gb, vram_gb, gpu_tier: 1, cuda: false, cores: 4, or_ram_gb: Some(or_ram_gb) }
}
const fn cuda(mut r: Req) -> Req {
    r.cuda = true;
    r
}

pub struct UseCase {
    pub name: &'static str,
    pub software: &'static str,
    pub min: Req,
    pub rec: Req,
    /// How this runs on Linux.
    pub linux: &'static str,
}

// ponytail: starting numbers, tune freely; tests pin rows 1, 2, 6 and 17. Office wants 8 GB (min 4), Programming wants 4 cores (min 2): a 2018 quad-core is fine for it.
pub static USE_CASES: &[UseCase] = &[
    UseCase { name: "Office, BBA, business studies", software: "MS Office, browser, Zoom", min: req(4.0, 0.0, 1, 2), rec: req(8.0, 0.0, 1, 4), linux: "Windows-only (MS Office): use LibreOffice/OnlyOffice or Office on the web" },
    UseCase { name: "Programming (CS student, web)", software: "VS Code, Node, Python, Git", min: req(8.0, 0.0, 1, 2), rec: req(16.0, 0.0, 1, 4), linux: "native" },
    UseCase { name: "Android app development", software: "Android Studio + emulator", min: req(16.0, 0.0, 1, 4), rec: req(32.0, 0.0, 1, 6), linux: "native (Android Studio)" },
    UseCase { name: "Data science / ML (classic)", software: "Jupyter, pandas, scikit-learn", min: req(8.0, 0.0, 1, 4), rec: req(16.0, 0.0, 1, 6), linux: "native" },
    UseCase { name: "Local AI - small LLM (7-8B)", software: "Ollama, LM Studio", min: llm(8.0, 6.0, 16.0), rec: llm(16.0, 8.0, 32.0), linux: "native (Ollama, llama.cpp); CUDA needs the NVIDIA driver" },
    UseCase { name: "Local AI - medium LLM (13-14B)", software: "Ollama, LM Studio", min: llm(16.0, 10.0, 16.0), rec: llm(16.0, 12.0, 32.0), linux: "native (Ollama, llama.cpp); CUDA needs the NVIDIA driver" },
    UseCase { name: "Local AI - large LLM (30B+)", software: "Ollama, LM Studio", min: llm(32.0, 20.0, 32.0), rec: llm(64.0, 24.0, 64.0), linux: "native (Ollama, llama.cpp); CUDA needs the NVIDIA driver" },
    UseCase { name: "AI image generation", software: "Stable Diffusion, ComfyUI", min: cuda(req(16.0, 4.0, 2, 4)), rec: cuda(req(16.0, 8.0, 3, 6)), linux: "native (ComfyUI); best on NVIDIA" },
    UseCase { name: "Cybersecurity lab", software: "Kali VM, Burp, multiple VMs", min: req(16.0, 0.0, 1, 4), rec: req(32.0, 0.0, 1, 6), linux: "native" },
    UseCase { name: "DevOps / containers", software: "Docker, WSL2, local k8s", min: req(16.0, 0.0, 1, 4), rec: req(32.0, 0.0, 1, 6), linux: "native (Docker and Kubernetes run natively; WSL2 not needed)" },
    UseCase { name: "Civil engineering - CAD", software: "AutoCAD 2D/3D", min: req(8.0, 1.0, 1, 2), rec: req(16.0, 4.0, 2, 4), linux: "Windows-only: dual boot or VM; Linux alternative: FreeCAD, LibreCAD, DraftSight" },
    UseCase { name: "Civil engineering - BIM", software: "Revit", min: req(8.0, 0.0, 1, 4), rec: req(32.0, 4.0, 2, 6), linux: "Windows-only: dual boot or VM; no real Linux alternative" },
    UseCase { name: "Structural analysis", software: "ETABS, SAP2000, STAAD.Pro", min: req(8.0, 0.0, 1, 4), rec: req(16.0, 0.0, 1, 6), linux: "Windows-only: dual boot or VM" },
    UseCase { name: "Mechanical / 3D CAD", software: "SolidWorks, Fusion 360", min: req(16.0, 2.0, 2, 4), rec: req(32.0, 4.0, 3, 6), linux: "SolidWorks and Fusion 360 have no Linux version: dual boot; Linux alternatives: FreeCAD, Onshape (browser)" },
    UseCase { name: "Photo editing", software: "Photoshop, Lightroom", min: req(8.0, 0.0, 1, 4), rec: req(16.0, 2.0, 2, 6), linux: "Photoshop Windows-only; Linux: GIMP, Krita, darktable" },
    UseCase { name: "Video editing 1080p", software: "Premiere Pro, DaVinci Resolve", min: req(16.0, 2.0, 2, 4), rec: req(16.0, 4.0, 2, 6), linux: "DaVinci Resolve runs natively, but the free version on Linux lacks H.264/H.265 and AAC (Studio has them); Premiere Windows-only; Kdenlive native" },
    UseCase { name: "Video editing 4K", software: "Premiere Pro, DaVinci Resolve", min: req(16.0, 6.0, 3, 6), rec: req(32.0, 8.0, 3, 8), linux: "DaVinci Resolve runs natively, but the free version on Linux lacks H.264/H.265 and AAC (Studio has them); Premiere Windows-only; Kdenlive native" },
    UseCase { name: "3D modelling & rendering", software: "Blender", min: req(8.0, 2.0, 2, 4), rec: req(32.0, 8.0, 3, 6), linux: "native" },
    UseCase { name: "Gaming - esports titles", software: "Valorant, CS2, LoL", min: req(8.0, 2.0, 2, 4), rec: req(16.0, 4.0, 2, 6), linux: "CS2 and Dota 2 native; Valorant and LoL anti-cheat block Linux; others via Proton" },
    UseCase { name: "Gaming - modern AAA 1080p", software: "recent AAA titles", min: req(16.0, 4.0, 2, 6), rec: req(16.0, 8.0, 4, 6), linux: "many run via Steam Proton; check protondb.com" },
];
