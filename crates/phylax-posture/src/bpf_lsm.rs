//! Whether the kernel has the BPF Linux Security Module active, which Phylax needs to
//! block writes (ADR 0003) rather than only alert. Read from `<sys>/kernel/security/lsm`.

use std::fmt::Write as _;
use std::{fs, io};

use phylax_core::Status;

use crate::{Check, CheckResult, Context, Reference};

const ID: &str = "bpf-lsm";
const TITLE: &str = "Blocking protection (BPF-LSM)";

/// The BPF-LSM posture check.
#[derive(Debug, Clone, Copy)]
pub struct BpfLsm;

impl Check for BpfLsm {
    fn id(&self) -> &'static str {
        ID
    }
    fn title(&self) -> &'static str {
        TITLE
    }
    fn references(&self) -> &'static [Reference] {
        &[
            Reference::Ism("ISM-1409"),
            Reference::AsdHardening("general"),
        ]
    }

    fn run(&self, ctx: &Context) -> CheckResult {
        CheckResult::from_outcome(self, evaluate(ctx))
    }
}

fn evaluate(ctx: &Context) -> Result<CheckResult, io::Error> {
    let path = ctx.roots.sys.join("kernel/security/lsm");
    let list = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(CheckResult::unknown(
                &BpfLsm,
                format!(
                    "{} does not exist; securityfs is not mounted.",
                    path.display()
                ),
            ));
        }
        Err(e) => return Err(e),
    };
    let active: Vec<&str> = list.trim().split(',').map(str::trim).collect();
    if active.contains(&"bpf") {
        return Ok(CheckResult::new(
            ID,
            TITLE,
            Status::Green,
            "Blocking protection available.",
            format!(
                "The kernel's active security modules include bpf: {}.",
                active.join(", ")
            ),
        ));
    }

    let mut detail = format!(
        "The kernel's active security modules are: {}. bpf is not among them.",
        list.trim()
    );
    // A missing or unreadable cmdline only means we cannot say why.
    let param = fs::read_to_string(ctx.roots.proc.join("cmdline"))
        .ok()
        .and_then(|cmdline| lsm_parameter(&cmdline));
    let mut fix = String::from("Add bpf to the kernel's list of security modules, then reboot. ");
    if let Some(value) = param {
        let _ = write!(
            detail,
            " The kernel was started with the boot parameter lsm={value}, which overrides the \
             kernel's built-in default and leaves bpf out."
        );
        fix.push_str(
            "Add bpf to the lsm= boot parameter (for example lsm=landlock,lockdown,yama,integrity,bpf) \
             in your boot loader's configuration: KERNEL_CMDLINE in /etc/default/limine for Limine, \
             GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub for GRUB (then regenerate its config).",
        );
    } else {
        fix.push_str(
            "Add lsm=<your current modules>,bpf to the kernel command line in your boot loader's \
             configuration (/etc/default/limine for Limine, /etc/default/grub for GRUB), or use a \
             kernel built with bpf in its default list.",
        );
    }
    Ok(CheckResult::new(
        ID,
        TITLE,
        Status::Red,
        "Blocking protection is off; Phylax will only alert.",
        detail,
    )
    .with_fix(fix))
}

/// The value of the last `lsm=` parameter on the kernel command line (the kernel lets a
/// later one win).
fn lsm_parameter(cmdline: &str) -> Option<String> {
    cmdline
        .split_whitespace()
        .filter_map(|word| word.strip_prefix("lsm="))
        .next_back()
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use phylax_core::config::Config;
    use phylax_core::roots::Roots;

    use super::*;

    fn run(case: &str) -> CheckResult {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/bpf-lsm")
            .join(case);
        BpfLsm.run(&Context::new(Roots::under(&base), Config::default()))
    }

    #[test]
    fn bpf_in_the_list_is_green() {
        let r = run("active");
        assert_eq!(r.status, Status::Green);
        assert_eq!(r.summary, "Blocking protection available.");
        assert_eq!(r.fix, None);
    }

    #[test]
    fn without_bpf_it_is_red() {
        let r = run("missing-bpf");
        assert_eq!(r.status, Status::Red);
        assert_eq!(
            r.summary,
            "Blocking protection is off; Phylax will only alert."
        );
        assert!(r.fix.is_some());
        assert!(!r.detail.contains("boot parameter"), "{}", r.detail);
    }

    #[test]
    fn an_lsm_boot_parameter_without_bpf_is_called_out() {
        let r = run("lsm-parameter");
        assert_eq!(r.status, Status::Red);
        assert!(r.detail.contains("lsm="), "{}", r.detail);
        assert!(r.detail.contains("overrides"), "{}", r.detail);
        let fix = r.fix.unwrap();
        assert!(fix.contains("/etc/default/limine"), "{fix}");
        assert!(fix.contains("/etc/default/grub"), "{fix}");
        assert!(fix.contains("bpf"), "{fix}");
    }

    #[test]
    fn only_the_exact_name_counts() {
        assert_eq!(run("similar-name").status, Status::Red);
    }

    #[test]
    fn a_missing_cmdline_is_not_an_error() {
        let r = run("no-cmdline");
        assert_eq!(r.status, Status::Red);
        assert!(!r.detail.contains("boot parameter"), "{}", r.detail);
    }

    #[test]
    fn missing_lsm_file_is_unknown() {
        let r = run("missing");
        assert_eq!(r.status, Status::Unknown);
        assert!(r.detail.contains("securityfs"), "{}", r.detail);
    }
}
