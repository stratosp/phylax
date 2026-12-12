//! Secure Boot state, read from the `SecureBoot` EFI variable instead of spawning
//! `mokutil` or `bootctl`.
//!
//! The variable file in efivarfs holds 4 bytes of attributes followed by the value;
//! a value byte of `1` means Secure Boot is enabled.

use std::fs;

use phylax_core::Status;
use phylax_core::roots::Roots;

use crate::{Check, CheckResult, Context, Reference};

const ID: &str = "secure-boot";
const TITLE: &str = "Secure Boot";
const EFI_GLOBAL_VAR: &str = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// The Secure Boot check.
#[derive(Debug, Clone, Copy)]
pub struct SecureBoot;

impl Check for SecureBoot {
    fn id(&self) -> &'static str {
        ID
    }

    fn title(&self) -> &'static str {
        TITLE
    }

    fn references(&self) -> &'static [Reference] {
        &[Reference::Ism("ISM-1745")]
    }

    fn run(&self, ctx: &Context) -> CheckResult {
        evaluate(&ctx.roots)
    }
}

/// Reports whether the machine booted with Secure Boot enabled.
fn evaluate(roots: &Roots) -> CheckResult {
    let efi_dir = roots.sys.join("firmware/efi");
    if !efi_dir.is_dir() {
        return result(
            Status::Info,
            "This computer starts in legacy BIOS mode, which has no Secure Boot.",
            "Legacy BIOS boot: Secure Boot is not available",
        );
    }

    let var = efi_dir.join("efivars").join(EFI_GLOBAL_VAR);
    match fs::read(&var) {
        Ok(bytes) => match bytes.get(4) {
            Some(1) => result(
                Status::Green,
                "Only software signed by trusted keys can run at startup.",
                "Secure Boot is enabled",
            ),
            Some(0) => result(
                Status::Amber,
                "Secure Boot is off, so any software can run at startup.",
                "Secure Boot is disabled",
            )
            .with_fix("Enrol your own keys (for example with sbctl) and enable Secure Boot in firmware settings"),
            _ => unknown(format!("Unexpected contents in {}", var.display())),
        },
        Err(e) => unknown(format!("Cannot read {}: {e}", var.display())),
    }
}

fn result(status: Status, summary: &str, detail: &str) -> CheckResult {
    CheckResult::new(ID, TITLE, status, summary, detail)
}

fn unknown(detail: String) -> CheckResult {
    CheckResult::unknown(&SecureBoot, detail)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use phylax_core::config::Config;

    use super::*;

    /// Runs the check, through the trait, against one fixture tree.
    fn run(case: &str) -> CheckResult {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/secure-boot")
            .join(case);
        SecureBoot.run(&Context::new(Roots::under(&base), Config::default()))
    }

    #[test]
    fn enabled_is_green() {
        let r = run("enabled");
        assert_eq!(r.status, Status::Green);
        assert_eq!(r.fix, None);
    }

    #[test]
    fn disabled_is_amber_with_fix() {
        let r = run("disabled");
        assert_eq!(r.status, Status::Amber);
        assert!(r.fix.is_some());
    }

    #[test]
    fn legacy_bios_is_info() {
        assert_eq!(run("legacy-bios").status, Status::Info);
    }

    #[test]
    fn missing_variable_is_unknown() {
        assert_eq!(run("missing-variable").status, Status::Unknown);
    }

    #[test]
    fn truncated_variable_is_unknown() {
        let r = run("unexpected-contents");
        assert_eq!(r.status, Status::Unknown);
        assert!(r.detail.contains("Unexpected contents"), "{}", r.detail);
    }

    #[test]
    fn every_outcome_has_a_summary_and_the_right_identity() {
        for case in [
            "enabled",
            "disabled",
            "legacy-bios",
            "missing-variable",
            "unexpected-contents",
        ] {
            let r = run(case);
            assert_ne!(r.summary, "", "{case}: no summary");
            assert_eq!((r.id, r.title), (ID, TITLE), "{case}");
        }
    }
}
