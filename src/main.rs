#![windows_subsystem = "windows"]
mod advisor;
mod cpu_db;
mod gpu_db;
#[cfg_attr(windows, allow(dead_code))] // used by the Linux scan; tests run everywhere
mod linux_devices;
mod knowledge;
#[cfg_attr(windows, allow(dead_code))]
mod linux_scan;
mod report;
mod security;
mod speed;
mod spec;

use advisor::{Analysis, Block, Severity, analyze};
use eframe::egui::{self, Color32, RichText};
use spec::Spec;
use std::sync::mpsc::{Receiver, channel};

type ScanResult = Result<(Spec, String), String>;

#[derive(Default)]
struct App {
    /// spec, analysis, raw scan JSON
    result: Option<(Spec, Analysis, String)>,
    error: Option<String>,
    status: Option<String>,
    selected: usize,
    scanning: Option<Receiver<ScanResult>>,
    include_raw: bool,
}

fn sev_color(s: Severity) -> Color32 {
    match s {
        Severity::High => Color32::from_rgb(230, 80, 70),
        Severity::Medium => Color32::from_rgb(235, 150, 50),
        Severity::Low | Severity::Info => Color32::GRAY,
    }
}

fn render(ui: &mut egui::Ui, blocks: &[Block]) {
    for (i, b) in blocks.iter().enumerate() {
        match b {
            Block::Kv(l, v, src) => {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("{l}:")).strong());
                    ui.label(v);
                    if !src.label().is_empty() {
                        ui.label(RichText::new(format!("[{}]", src.label())).small().weak());
                    }
                });
            }
            Block::Note(sev, t) => {
                ui.add_space(4.0);
                ui.label(RichText::new(t).color(sev_color(*sev)).strong());
            }
            Block::Table(head, rows) => {
                ui.add_space(4.0);
                egui::Grid::new(("t", i)).striped(true).num_columns(head.len()).show(ui, |ui| {
                    for h in head {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for r in rows {
                        // Only the last column wraps; wrapping every column squeezes them all.
                        for (j, c) in r.iter().enumerate() {
                            let l = egui::Label::new(c);
                            ui.add(if j + 1 == r.len() { l.wrap() } else { l.extend() });
                        }
                        ui.end_row();
                    }
                });
                ui.add_space(4.0);
            }
            Block::Settings(label, uri) => {
                // Opens a Windows settings page; RigCheck itself never changes anything.
                if !cfg!(windows) && (uri.starts_with("ms-settings:") || uri.starts_with("windowsdefender:")) {
                    continue;
                }
                let btn = egui::Button::new(RichText::new(format!("⚙ {label}")).strong()).fill(ui.visuals().widgets.hovered.weak_bg_fill);
                if ui.add(btn).on_hover_text("Opens Windows settings — RigCheck doesn't change anything").clicked() {
                    open_uri(uri);
                }
            }
        }
    }
}

/// Opens a settings page or MMC snap-in. `uri` is always a static string from our own rules, never scan data.
/// Windows: `start` (via cmd) handles ms-settings:, windowsdefender: and services.msc alike; explorer cannot start services.msc.
fn open_uri(uri: &str) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("cmd").args(["/C", "start", ""]).arg(uri).creation_flags(0x0800_0000).spawn(); // no console flash
    }
    #[cfg(not(windows))]
    let _ = std::process::Command::new("xdg-open").arg(uri).spawn();
}

impl App {
    fn start_scan(&mut self, ctx: &egui::Context) {
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(spec::scan());
            ctx.request_repaint();
        });
        self.scanning = Some(rx);
        self.error = None;
        self.status = None;
    }

    fn save_report(&mut self) {
        let Some((s, a, raw)) = &self.result else { return };
        let Some(path) = rfd::FileDialog::new()
            .add_filter("HTML report", &["html"])
            .set_file_name("rigcheck-report.html")
            .save_file()
        else {
            return;
        };
        let path = if path.extension().is_none() { path.with_extension("html") } else { path };
        match std::fs::write(&path, report::report_html(a, s, if self.include_raw { raw } else { "" }, &s.scanned_at)) {
            Ok(()) => {
                // Open in the default browser; failing to open is not an error worth showing.
                let opener = if cfg!(windows) { "explorer" } else { "xdg-open" };
                let _ = std::process::Command::new(opener).arg(&path).spawn();
                self.status = Some(format!("Saved {}", path.display()));
            }
            Err(e) => self.error = Some(format!("Could not save report: {e}")),
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if let Some(rx) = &self.scanning {
            if let Ok(r) = rx.try_recv() {
                self.scanning = None;
                match r {
                    Ok((s, raw)) => {
                        let a = analyze(&s);
                        self.result = Some((s, a, raw));
                    }
                    Err(e) => self.error = Some(e),
                }
            }
        }
        let ctx = ui.ctx().clone();

        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let scanning = self.scanning.is_some();
                if ui.add_enabled(!scanning, egui::Button::new(RichText::new("Scan").size(16.0))).clicked() {
                    self.start_scan(&ctx);
                }
                if ui.add_enabled(self.result.is_some(), egui::Button::new(RichText::new("Save report").size(16.0))).clicked() {
                    self.save_report();
                }
                ui.checkbox(&mut self.include_raw, "Include raw scan data")
                    .on_hover_text(report::RAW_NOTE);
                if scanning {
                    ui.spinner();
                    ui.label("Scanning…");
                }
                if let Some((s, _, _)) = &self.result {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(advisor::machine_name(s)).strong());
                    });
                }
            });
            if let Some((s, _, _)) = &self.result {
                for e in &s.scan_errors {
                    ui.label(RichText::new(format!("⚠ {e}")).color(sev_color(Severity::Medium)));
                }
            }
            if let Some(e) = &self.error {
                ui.label(RichText::new(e).color(Color32::from_rgb(230, 80, 70)));
            }
            if let Some(st) = &self.status {
                ui.label(RichText::new(st).weak());
            }
            ui.add_space(6.0);
        });

        let Some((_, a, _)) = &self.result else {
            egui::CentralPanel::default().show(ui, |ui| {
                let msg = if self.scanning.is_some() { "Reading this machine… (about 10–15 seconds)" } else { "Press Scan to read this machine." };
                ui.centered_and_justified(|ui| ui.heading(msg));
            });
            return;
        };

        egui::Panel::left("pages").resizable(false).exact_size(170.0).show(ui, |ui| {
            ui.add_space(8.0);
            for (i, p) in a.pages.iter().enumerate() {
                let text = if p.warn { RichText::new(format!("{}  ⚠", p.title)).color(sev_color(Severity::Medium)) } else { RichText::new(p.title) };
                ui.selectable_value(&mut self.selected, i, text.size(15.0));
            }
        });

        egui::CentralPanel::default().show(ui, |ui| {
            let p = &a.pages[self.selected.min(a.pages.len() - 1)];
            ui.heading(p.title);
            ui.separator();
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| render(ui, &p.blocks));
        });
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_title("RigCheck").with_inner_size([1150.0, 760.0]),
        ..Default::default()
    };
    eframe::run_native("RigCheck", options, Box::new(|cc| {
        let mut app = App::default();
        app.start_scan(&cc.egui_ctx); // scan on launch; the button re-scans
        Ok(Box::new(app))
    }))
}
