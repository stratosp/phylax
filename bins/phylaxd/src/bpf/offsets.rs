//! The kernel struct fields the BPF programs read, and how their offsets reach the programs.
//!
//! Each [`KernelField`] names a read-only global in `crates/phylax-bpf/src/main.rs`. The
//! loader looks the field up in the kernel's BTF ([`Btf::member_offset`]) and writes the
//! number into the global before the program is loaded. If any field cannot be found the
//! programs are not loaded at all: nothing ever runs with a guessed offset (ADR 0006).

use super::btf::{Btf, BtfError};

/// One kernel struct member the kernel-side programs need the offset of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelField {
    /// Name of the read-only global in the BPF object that receives the offset.
    pub global: &'static str,
    /// The kernel struct, without the `struct` keyword.
    pub strukt: &'static str,
    /// The member of that struct.
    pub member: &'static str,
}

/// Every offset the kernel side reads. Keep in step with the `OFF_*` globals in
/// `crates/phylax-bpf/src/main.rs`; a test compares the two.
pub const FIELDS: &[KernelField] = &[
    KernelField {
        global: "OFF_FILE_F_INODE",
        strukt: "file",
        member: "f_inode",
    },
    KernelField {
        global: "OFF_INODE_I_INO",
        strukt: "inode",
        member: "i_ino",
    },
];

/// A field that could not be resolved, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveError {
    /// The global that would have received the offset.
    pub global: &'static str,
    /// What went wrong in the BTF lookup.
    pub cause: BtfError,
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cannot resolve {}: {}", self.global, self.cause)
    }
}

impl std::error::Error for ResolveError {}

/// Looks up every field in `fields`, returning `(global, byte offset)` pairs.
///
/// # Errors
/// The first field that cannot be resolved; no partial result is returned.
pub fn resolve(
    btf: &Btf,
    fields: &[KernelField],
) -> Result<Vec<(&'static str, u32)>, ResolveError> {
    fields
        .iter()
        .map(|f| {
            btf.member_offset(f.strukt, f.member)
                .map(|offset| (f.global, offset))
                .map_err(|cause| ResolveError {
                    global: f.global,
                    cause,
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    /// The `OFF_*` globals declared by the kernel-side source.
    fn declared_globals() -> BTreeSet<String> {
        let source =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/phylax-bpf/src/main.rs");
        std::fs::read_to_string(source)
            .expect("kernel-side source is in the repository")
            .lines()
            .filter_map(|l| l.trim().strip_prefix("static OFF_"))
            .map(|rest| format!("OFF_{}", rest.split(':').next().unwrap_or("").trim()))
            .collect()
    }

    #[test]
    fn the_table_names_exactly_the_globals_the_kernel_side_declares() {
        let listed: BTreeSet<String> = FIELDS.iter().map(|f| f.global.to_owned()).collect();
        assert_eq!(listed, declared_globals());
    }

    #[test]
    fn globals_are_listed_once() {
        let names: BTreeSet<_> = FIELDS.iter().map(|f| f.global).collect();
        assert_eq!(names.len(), FIELDS.len());
    }
}
