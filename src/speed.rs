//! Speed page: rules over `Spec.speed` (and `Spec.software`). Read-only advice: what we saw, why it matters, how to fix.
use crate::advisor::{Block, Finding, Page, Severity};
use crate::spec::Spec;

/// Speed findings (`kind = Kind::Speed`). Empty when `Spec.speed.checked` is false.
pub fn findings(_s: &Spec) -> Vec<Finding> {
    // TODO(wave 1)
    vec![]
}

/// The "Speed" page: summary line, findings grouped by area, hardware causes (from `hw`, the
/// hardware findings: flex-mode RAM, HDD, TRIM…), then passed checks.
pub fn page(s: &Spec, f: &[Finding], _hw: &[Finding]) -> Page {
    if !s.speed.checked {
        return Page { title: "Speed", warn: false, blocks: vec![Block::Note(Severity::Info, "Not checked on this system yet.".into())] };
    }
    // TODO(wave 1)
    let warn = f.iter().any(|x| x.severity <= Severity::Medium);
    Page { title: "Speed", warn, blocks: vec![] }
}
