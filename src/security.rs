//! Security page: rules over `Spec.security` (and `Spec.software`). Read-only advice: what we saw, why it matters, how to fix.
use crate::advisor::{Block, Finding, Page, Severity};
use crate::spec::Spec;

/// Security findings (`kind = Kind::Security`). Empty when `Spec.security.checked` is false.
pub fn findings(_s: &Spec) -> Vec<Finding> {
    // TODO(wave 1)
    vec![]
}

/// The "Security" page: summary line, findings grouped by area, then passed checks.
pub fn page(s: &Spec, f: &[Finding]) -> Page {
    if !s.security.checked {
        return Page { title: "Security", warn: false, blocks: vec![Block::Note(Severity::Info, "Not checked on this system yet.".into())] };
    }
    // TODO(wave 1)
    let warn = f.iter().any(|x| x.severity <= Severity::Medium);
    Page { title: "Security", warn, blocks: vec![] }
}
