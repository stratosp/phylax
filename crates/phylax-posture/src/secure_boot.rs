//! Secure Boot state, read from the `SecureBoot` EFI variable instead of spawning
//! `mokutil` or `bootctl`.
//!
//! The variable file in efivarfs holds 4 bytes of attributes followed by the value;
//! a value byte of `1` means Secure Boot is enabled.

use std::fs;

use phylax_core::Status;
use phylax_core::roots::Roots;

use crate::CheckResult;

const ID: &str = "secure-boot";
const TITLE: &str = "Secure Boot";
const EFI_GLOBAL_VAR: &str = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// Reports whether the machine booted with Secure Boot enabled.
#[must_use]
pub fn check(roots: &Roots) -> CheckResult {
    let efi_dir = roots.sys.join("firmware/efi");
    if !efi_dir.is_dir() {
        return result(
            Status::Info,
            "Legacy BIOS boot: Secure Boot is not available".into(),
            None,
        );
    }

    let var = efi_dir.join("efivars").join(EFI_GLOBAL_VAR);
    match fs::read(&var) {
        Ok(bytes) => match bytes.get(4) {
            Some(1) => result(Status::Green, "Secure Boot is enabled".into(), None),
            Some(0) => result(
                Status::Amber,
                "Secure Boot is disabled".into(),
                Some("Enrol your own keys (for example with sbctl) and enable Secure Boot in firmware settings".into()),
            ),
            _ => result(
                Status::Unknown,
                format!("Unexpected contents in {}", var.display()),
                None,
            ),
        },
        Err(e) => result(
            Status::Unknown,
            format!("Cannot read {}: {e}", var.display()),
            None,
        ),
    }
}

fn result(status: Status, detail: String, fix: Option<String>) -> CheckResult {
    CheckResult {
        id: ID,
        title: TITLE,
        status,
        detail,
        fix,
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    /// Creates a unique temporary directory for one test.
    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("phylax-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_var(base: &Path, value: u8) {
        let dir = base.join("sys/firmware/efi/efivars");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(EFI_GLOBAL_VAR), [6, 0, 0, 0, value]).unwrap();
    }

    #[test]
    fn enabled_is_green() {
        let base = temp_root("sb-on");
        write_var(&base, 1);
        assert_eq!(check(&Roots::under(&base)).status, Status::Green);
    }

    #[test]
    fn disabled_is_amber_with_fix() {
        let base = temp_root("sb-off");
        write_var(&base, 0);
        let r = check(&Roots::under(&base));
        assert_eq!(r.status, Status::Amber);
        assert!(r.fix.is_some());
    }

    #[test]
    fn legacy_bios_is_info() {
        let base = temp_root("sb-bios");
        fs::create_dir_all(base.join("sys")).unwrap();
        assert_eq!(check(&Roots::under(&base)).status, Status::Info);
    }

    #[test]
    fn missing_variable_is_unknown() {
        let base = temp_root("sb-missing");
        fs::create_dir_all(base.join("sys/firmware/efi/efivars")).unwrap();
        assert_eq!(check(&Roots::under(&base)).status, Status::Unknown);
    }
}
