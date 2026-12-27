//! The kernel struct fields the BPF programs read, and how their offsets reach the programs.
//!
//! Each [`KernelField`] names a read-only global in `crates/phylax-bpf/src/offsets.rs`. The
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
/// `crates/phylax-bpf/src/offsets.rs`; a test compares the two.
pub const FIELDS: &[KernelField] = &[
    KernelField {
        global: "OFF_FILE_F_INODE",
        strukt: "file",
        member: "f_inode",
    },
    KernelField {
        global: "OFF_FILE_F_MODE",
        strukt: "file",
        member: "f_mode",
    },
    KernelField {
        global: "OFF_FILE_F_PATH",
        strukt: "file",
        member: "f_path",
    },
    KernelField {
        global: "OFF_PATH_DENTRY",
        strukt: "path",
        member: "dentry",
    },
    KernelField {
        global: "OFF_DENTRY_D_PARENT",
        strukt: "dentry",
        member: "d_parent",
    },
    KernelField {
        global: "OFF_DENTRY_D_INODE",
        strukt: "dentry",
        member: "d_inode",
    },
    KernelField {
        global: "OFF_DENTRY_D_NAME",
        strukt: "dentry",
        member: "d_name",
    },
    KernelField {
        global: "OFF_QSTR_NAME",
        strukt: "qstr",
        member: "name",
    },
    KernelField {
        global: "OFF_QSTR_LEN",
        strukt: "qstr",
        member: "len",
    },
    KernelField {
        global: "OFF_INODE_I_INO",
        strukt: "inode",
        member: "i_ino",
    },
    KernelField {
        global: "OFF_INODE_I_SB",
        strukt: "inode",
        member: "i_sb",
    },
    KernelField {
        global: "OFF_INODE_I_GENERATION",
        strukt: "inode",
        member: "i_generation",
    },
    KernelField {
        global: "OFF_INODE_I_CTIME_SEC",
        strukt: "inode",
        member: "i_ctime_sec",
    },
    KernelField {
        global: "OFF_INODE_I_CTIME_NSEC",
        strukt: "inode",
        member: "i_ctime_nsec",
    },
    KernelField {
        global: "OFF_INODE_I_SIZE",
        strukt: "inode",
        member: "i_size",
    },
    KernelField {
        global: "OFF_SUPER_BLOCK_S_DEV",
        strukt: "super_block",
        member: "s_dev",
    },
    KernelField {
        global: "OFF_SUPER_BLOCK_S_MAGIC",
        strukt: "super_block",
        member: "s_magic",
    },
    KernelField {
        global: "OFF_TASK_STRUCT_MM",
        strukt: "task_struct",
        member: "mm",
    },
    KernelField {
        global: "OFF_MM_STRUCT_EXE_FILE",
        strukt: "mm_struct",
        member: "exe_file",
    },
    KernelField {
        global: "OFF_BINPRM_BUF",
        strukt: "linux_binprm",
        member: "buf",
    },
    KernelField {
        global: "OFF_BINPRM_ARGC",
        strukt: "linux_binprm",
        member: "argc",
    },
    KernelField {
        global: "OFF_BINPRM_FILE",
        strukt: "linux_binprm",
        member: "file",
    },
    KernelField {
        global: "OFF_BINPRM_INTERP",
        strukt: "linux_binprm",
        member: "interp",
    },
    KernelField {
        global: "OFF_BINPRM_FILENAME",
        strukt: "linux_binprm",
        member: "filename",
    },
    KernelField {
        global: "OFF_TASK_STRUCT_FILES",
        strukt: "task_struct",
        member: "files",
    },
    KernelField {
        global: "OFF_TASK_STRUCT_REAL_PARENT",
        strukt: "task_struct",
        member: "real_parent",
    },
    KernelField {
        global: "OFF_TASK_STRUCT_START_BOOTTIME",
        strukt: "task_struct",
        member: "start_boottime",
    },
    KernelField {
        global: "OFF_TASK_STRUCT_GROUP_LEADER",
        strukt: "task_struct",
        member: "group_leader",
    },
    KernelField {
        global: "OFF_FILES_STRUCT_FDT",
        strukt: "files_struct",
        member: "fdt",
    },
    KernelField {
        global: "OFF_FDTABLE_FD",
        strukt: "fdtable",
        member: "fd",
    },
    KernelField {
        global: "OFF_INODE_I_MODE",
        strukt: "inode",
        member: "i_mode",
    },
    KernelField {
        global: "OFF_INODE_I_RDEV",
        strukt: "inode",
        member: "i_rdev",
    },
    KernelField {
        global: "OFF_INODE_I_NLINK",
        strukt: "inode",
        member: "i_nlink",
    },
    KernelField {
        global: "OFF_INODE_I_UID",
        strukt: "inode",
        member: "i_uid",
    },
];

/// The btrfs fields that give a subvolume's device. They are in the `btrfs` module's BTF where
/// btrfs is a module, and are left at zero where the kernel has no btrfs at all.
pub const BTRFS_FIELDS: &[KernelField] = &[
    KernelField {
        global: "OFF_BTRFS_INODE_VFS_INODE",
        strukt: "btrfs_inode",
        member: "vfs_inode",
    },
    KernelField {
        global: "OFF_BTRFS_INODE_ROOT",
        strukt: "btrfs_inode",
        member: "root",
    },
    KernelField {
        global: "OFF_BTRFS_ROOT_ANON_DEV",
        strukt: "btrfs_root",
        member: "anon_dev",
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

    /// The `OFF_*` globals declared by the kernel-side source (the `globals!` list).
    fn declared_globals() -> BTreeSet<String> {
        let source =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/phylax-bpf/src/offsets.rs");
        std::fs::read_to_string(source)
            .expect("kernel-side source is in the repository")
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("OFF_") && l.ends_with(','))
            .map(|l| l.trim_end_matches(',').to_owned())
            .collect()
    }

    #[test]
    fn the_table_names_exactly_the_globals_the_kernel_side_declares() {
        let listed: BTreeSet<String> = FIELDS
            .iter()
            .chain(BTRFS_FIELDS)
            .map(|f| f.global.to_owned())
            .collect();
        assert_eq!(listed, declared_globals());
    }

    #[test]
    fn globals_are_listed_once() {
        let all = || FIELDS.iter().chain(BTRFS_FIELDS);
        let names: BTreeSet<_> = all().map(|f| f.global).collect();
        assert_eq!(names.len(), all().count());
    }
}
