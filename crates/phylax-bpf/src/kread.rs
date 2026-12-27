//! Reading kernel memory, and the identities built from it.
//!
//! Every read goes through `bpf_probe_read_kernel`, which checks the address and returns an
//! error instead of faulting, so a stale or wrong pointer can only make a read fail. A failed
//! read makes the caller give up on judging that operation (it is allowed); it never makes a
//! decision from partial data.

use aya_ebpf::helpers::bpf_probe_read_kernel_buf;
use phylax_bpf_abi::{BTRFS_SUPER_MAGIC, FileId};

use crate::offsets::{self as off, get};

/// Reads a `u64` at kernel address `addr`.
#[inline(always)]
pub fn u64_at(addr: u64) -> Option<u64> {
    if addr == 0 {
        return None;
    }
    // The destination is zeroed first so no path ever holds an undefined value: the compiler
    // may move a store of an undefined value anywhere, and then the verifier sees a read of a
    // register a call has clobbered.
    let mut buf = [0u8; 8];
    // SAFETY: bpf_probe_read_kernel validates `addr`; an invalid address is an `Err`.
    unsafe { bpf_probe_read_kernel_buf(addr as *const u8, &mut buf) }.ok()?;
    Some(u64::from_le_bytes(buf))
}

/// Reads a `u32` at kernel address `addr`.
#[inline(always)]
pub fn u32_at(addr: u64) -> Option<u32> {
    if addr == 0 {
        return None;
    }
    let mut buf = [0u8; 4];
    // SAFETY: bpf_probe_read_kernel validates `addr`; an invalid address is an `Err`.
    unsafe { bpf_probe_read_kernel_buf(addr as *const u8, &mut buf) }.ok()?;
    Some(u32::from_le_bytes(buf))
}

/// Reads a pointer-sized field `offset` bytes into the struct at `base`.
#[inline(always)]
pub fn ptr_field(base: u64, offset: &u32) -> Option<u64> {
    u64_at(base.checked_add(get(offset))?)
}

/// What a file is matched by.
#[derive(Clone, Copy)]
pub struct Identity {
    /// The device in the identity: `s_dev`, or on btrfs the subvolume's device.
    pub dev: u32,
    /// The super block's `s_dev`: the file system, whichever subvolume the file is in.
    pub fs: u32,
    /// Inode number.
    pub ino: u64,
}

/// The identity of an inode. `None` if a read fails, and for a btrfs inode if the loader had
/// no btrfs type information: `s_dev` alone would confuse one subvolume's files with
/// another's.
#[inline(always)]
pub fn identity(inode: u64) -> Option<Identity> {
    let sb = ptr_field(inode, &off::OFF_INODE_I_SB)?;
    let fs = u32_at(sb.checked_add(get(&off::OFF_SUPER_BLOCK_S_DEV))?)?;
    let ino = ptr_field(inode, &off::OFF_INODE_I_INO)?;
    let dev = if ptr_field(sb, &off::OFF_SUPER_BLOCK_S_MAGIC)? == BTRFS_SUPER_MAGIC {
        subvolume_dev(inode)?
    } else {
        fs
    };
    Some(Identity { dev, fs, ino })
}

/// `container_of(inode, struct btrfs_inode, vfs_inode)->root->anon_dev`: the device `stat`
/// reports for files of this subvolume.
#[inline(always)]
fn subvolume_dev(inode: u64) -> Option<u32> {
    let anon_dev = get(&off::OFF_BTRFS_ROOT_ANON_DEV);
    // Zero means the loader found no btrfs types; it is never the member's real offset.
    if anon_dev == 0 {
        return None;
    }
    let btrfs_inode = inode.checked_sub(get(&off::OFF_BTRFS_INODE_VFS_INODE))?;
    let root = ptr_field(btrfs_inode, &off::OFF_BTRFS_INODE_ROOT)?;
    u32_at(root.checked_add(anon_dev)?)
}

/// The dentry of an open file: `file->f_path.dentry`.
#[inline(always)]
pub fn file_dentry(file: u64) -> Option<u64> {
    let path = file.checked_add(get(&off::OFF_FILE_F_PATH))?;
    ptr_field(path, &off::OFF_PATH_DENTRY)
}

/// The dentry inside a `struct path *`.
#[inline(always)]
pub fn path_dentry(path: u64) -> Option<u64> {
    ptr_field(path, &off::OFF_PATH_DENTRY)
}

/// The inode a dentry points at (zero for a negative dentry).
#[inline(always)]
pub fn dentry_inode(dentry: u64) -> Option<u64> {
    ptr_field(dentry, &off::OFF_DENTRY_D_INODE)
}

/// The full identity of the file behind `inode`: device, inode, generation, change time and
/// size (ADR 0007 section 5). A read that fails leaves its field zero.
#[inline(always)]
pub fn file_id(inode: u64, dev: u32, ino: u64) -> FileId {
    let mut id = FileId::default();
    id.dev = dev;
    id.ino = ino;
    id.generation = u32_at(inode + get(&off::OFF_INODE_I_GENERATION)).unwrap_or(0);
    id.ctime_sec = u64_at(inode + get(&off::OFF_INODE_I_CTIME_SEC)).unwrap_or(0) as i64;
    // Since Linux 6.13 the top bit of the nanoseconds field says "the time was read" and flips
    // by itself; it is not part of the time.
    id.ctime_nsec = u32_at(inode + get(&off::OFF_INODE_I_CTIME_NSEC)).unwrap_or(0) & 0x7fff_ffff;
    id.size = u64_at(inode + get(&off::OFF_INODE_I_SIZE)).unwrap_or(0);
    id
}

/// The identity of the program the current task is running (`current->mm->exe_file`), or an
/// all-zero identity for kernel threads and when a read fails. It names the culprit for a task
/// that has no trust record or no recorded culprit.
#[inline(always)]
pub fn current_exe(task: u64) -> FileId {
    let exe = ptr_field(task, &off::OFF_TASK_STRUCT_MM)
        .and_then(|mm| ptr_field(mm, &off::OFF_MM_STRUCT_EXE_FILE))
        .and_then(|file| ptr_field(file, &off::OFF_FILE_F_INODE));
    let Some(inode) = exe else { return FileId::default() };
    let Some(id) = identity(inode) else { return FileId::default() };
    file_id(inode, id.dev, id.ino)
}

/// Is the open file at `fd[0]` of `task` a terminal (a character device with a tty major
/// number)? Used for the interactive-shell rule (ADR 0007 section 4).
#[inline(always)]
pub fn stdin_is_tty(task: u64) -> bool {
    let Some(files) = ptr_field(task, &off::OFF_TASK_STRUCT_FILES) else { return false };
    let Some(fdt) = ptr_field(files, &off::OFF_FILES_STRUCT_FDT) else { return false };
    let Some(fds) = ptr_field(fdt, &off::OFF_FDTABLE_FD) else { return false };
    let Some(file) = u64_at(fds) else { return false };
    let Some(inode) = ptr_field(file, &off::OFF_FILE_F_INODE) else { return false };
    let Some(mode) = u32_at(inode + get(&off::OFF_INODE_I_MODE)) else { return false };
    let Some(rdev) = u32_at(inode + get(&off::OFF_INODE_I_RDEV)) else { return false };
    // S_IFCHR, and the major number of a tty, the console or a pseudo-terminal slave.
    let major = rdev >> 20;
    (mode & 0o170_000) == 0o020_000 && (major == 4 || major == 5 || (136..=143).contains(&major))
}
