//! Byte offsets of the kernel struct fields the programs read.
//!
//! `rustc` cannot emit CO-RE relocations (ADR 0006), so `phylaxd` looks each offset up in the
//! running kernel's BTF and writes it into these read-only globals before the object is loaded.
//! Every `OFF_*` static here must have a row in `bins/phylaxd/src/bpf/offsets.rs`; a test
//! there compares the two.
//!
//! Each global is `OFF_<STRUCT>_<MEMBER>` in upper case.

use core::ptr::read_volatile;

macro_rules! globals {
    ($($name:ident),+ $(,)?) => {
        $(
            // SAFETY: `no_mangle` only fixes the symbol name so the loader can find the
            // global; no other item in this object uses the name.
            #[unsafe(no_mangle)]
            pub static $name: u32 = 0;
        )+
    };
}

globals!(
    OFF_FILE_F_INODE,
    OFF_FILE_F_MODE,
    OFF_FILE_F_PATH,
    OFF_PATH_DENTRY,
    OFF_DENTRY_D_PARENT,
    OFF_DENTRY_D_INODE,
    OFF_DENTRY_D_NAME,
    OFF_QSTR_NAME,
    OFF_QSTR_LEN,
    OFF_INODE_I_INO,
    OFF_INODE_I_SB,
    OFF_INODE_I_GENERATION,
    OFF_INODE_I_CTIME_SEC,
    OFF_INODE_I_CTIME_NSEC,
    OFF_INODE_I_SIZE,
    OFF_SUPER_BLOCK_S_DEV,
    OFF_SUPER_BLOCK_S_MAGIC,
    OFF_BTRFS_INODE_VFS_INODE,
    OFF_BTRFS_INODE_ROOT,
    OFF_BTRFS_ROOT_ANON_DEV,
    OFF_TASK_STRUCT_MM,
    OFF_MM_STRUCT_EXE_FILE,
    OFF_BINPRM_BUF,
    OFF_BINPRM_ARGC,
    OFF_BINPRM_FILE,
    OFF_BINPRM_INTERP,
    OFF_BINPRM_FILENAME,
    OFF_TASK_STRUCT_FILES,
    OFF_TASK_STRUCT_START_BOOTTIME,
    OFF_TASK_STRUCT_GROUP_LEADER,
    OFF_TASK_STRUCT_REAL_PARENT,
    OFF_FILES_STRUCT_FDT,
    OFF_FDTABLE_FD,
    OFF_INODE_I_MODE,
    OFF_INODE_I_RDEV,
    OFF_INODE_I_NLINK,
    OFF_INODE_I_UID,
);

/// Reads one offset global. Volatile, so the compiler cannot fold the load-time zero into the
/// code.
#[inline(always)]
pub fn get(global: &u32) -> u64 {
    // SAFETY: `global` is a reference to a live static; the loader rewrites it before load
    // and the kernel freezes it, so a volatile read cannot race with a write.
    u64::from(unsafe { read_volatile(global) })
}
