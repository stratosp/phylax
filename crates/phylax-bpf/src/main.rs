//! Phylax kernel-side programs: the BPF-LSM hooks that refuse untrusted writes to the blocked
//! tier (issue #66; ADR 0003, ADR 0006, ADR 0007).
//!
//! Each hook finds out whether the operation is about a watched location (`judge`) and, if so,
//! decides (`judge::decide`). Hooks that cannot be about a watched location return at once:
//! unwatched I/O costs a mode check, one device lookup and a few pointer reads.
//!
//! **No CO-RE.** `rustc` cannot emit BTF field relocations (ADR 0006), so struct offsets are
//! read from the kernel's BTF by `phylaxd` and written into the `OFF_*` globals in `offsets.rs`
//! before the object is loaded.
//!
//! **Fail open.** The programs detach when the loader exits (T08), and mode "off" (the map's
//! initial value) allows everything.
//!
//! Threat IDs: T02, T04 (hooks and identity matching), T08, T17 (event rate limit), T18 (events
//! carry identities and one file name, never contents).

#![no_std]
#![no_main]

mod judge;
mod kread;
mod maps;
mod offsets;
mod trust;

use aya_ebpf::{macros::lsm, programs::LsmContext};
use judge::{Hit, current_mode};
use phylax_bpf_abi::{hook, mode};

use crate::kread::{dentry_inode, file_dentry, path_dentry, ptr_field};
use crate::offsets::{self as off, get};

/// `FMODE_WRITE` in `file->f_mode`.
const FMODE_WRITE: u32 = 0x2;
/// `MAY_WRITE | MAY_APPEND` in a permission mask.
const MAY_WRITE_OR_APPEND: u32 = 0x2 | 0x8;

const NO_HIT: Hit = Hit {
    val: phylax_bpf_abi::WatchVal { id: 0, tier: 0, kind: 0, flags: 0, pad: 0 },
    dev: 0,
    ino: 0,
    depth: 0,
};

/// Makes sure the task has a trust record, then decides.
#[inline(always)]
fn judged(hook_id: u8, hit: &judge::Hit, dentry: u64) -> i32 {
    trust::ensure_record();
    judge::decide(hook_id, hit, dentry)
}

/// Judges an operation on an existing object.
#[inline(always)]
fn on_existing(hook_id: u8, dentry: u64, ancestors: bool) -> i32 {
    let mut hit = NO_HIT;
    if judge::existing(dentry, ancestors, &mut hit) {
        judged(hook_id, &hit, dentry)
    } else {
        0
    }
}

/// Judges the creation of a new name in `dir`.
#[inline(always)]
fn on_new(hook_id: u8, dir: u64, dentry: u64) -> i32 {
    let mut hit = NO_HIT;
    if judge::new_entry(dir, dentry, &mut hit) {
        judged(hook_id, &hit, dentry)
    } else {
        0
    }
}

/// `file_open` for writing: the file or the directory tree it lives in is watched.
#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    let file: u64 = ctx.arg(0);
    match kread::u32_at(file + get(&off::OFF_FILE_F_MODE)) {
        Some(f_mode) if f_mode & FMODE_WRITE != 0 => {}
        _ => return 0,
    }
    match file_dentry(file) {
        Some(dentry) => on_existing(hook::FILE_OPEN, dentry, false),
        None => 0,
    }
}

/// `file_permission` with a write bit: a write through a file descriptor opened before the
/// programs attached, or before the file was watched (T04). Reads cost one comparison.
#[lsm(hook = "file_permission")]
pub fn file_permission(ctx: LsmContext) -> i32 {
    let mask: u32 = ctx.arg(1);
    if mask & MAY_WRITE_OR_APPEND == 0 || current_mode() == mode::OFF {
        return 0;
    }
    let file: u64 = ctx.arg(0);
    let Some(inode) = ptr_field(file, &off::OFF_FILE_F_INODE) else { return 0 };
    let mut hit = NO_HIT;
    if judge::inode_only(inode, &mut hit) {
        judged(hook::FILE_PERMISSION, &hit, file_dentry(file).unwrap_or(0))
    } else {
        0
    }
}

/// `inode_create`: a new file in a watched directory, or a watched name that did not exist.
#[lsm(hook = "inode_create")]
pub fn inode_create(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_new(hook::INODE_CREATE, ctx.arg(0), ctx.arg(1))
}

/// [`inode_create`] on kernels that pass an `idmap` first (Linux 7.4 on).
#[lsm(hook = "inode_create")]
pub fn inode_create_idmap(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_new(hook::INODE_CREATE, ctx.arg(1), ctx.arg(2))
}

/// `inode_mkdir`: a new directory.
#[lsm(hook = "inode_mkdir")]
pub fn inode_mkdir(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_new(hook::INODE_MKDIR, ctx.arg(0), ctx.arg(1))
}

/// [`inode_mkdir`] on kernels that pass an `idmap` first (Linux 7.4 on).
#[lsm(hook = "inode_mkdir")]
pub fn inode_mkdir_idmap(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_new(hook::INODE_MKDIR, ctx.arg(1), ctx.arg(2))
}

/// `inode_mknod`: a new special file.
#[lsm(hook = "inode_mknod")]
pub fn inode_mknod(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_new(hook::INODE_MKNOD, ctx.arg(0), ctx.arg(1))
}

/// [`inode_mknod`] on kernels that pass an `idmap` first (Linux 7.4 on).
#[lsm(hook = "inode_mknod")]
pub fn inode_mknod_idmap(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_new(hook::INODE_MKNOD, ctx.arg(1), ctx.arg(2))
}

/// `inode_symlink`: a symlink planted in, or over, a watched location.
#[lsm(hook = "inode_symlink")]
pub fn inode_symlink(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    judge::note_link(ctx.arg(2));
    on_new(hook::INODE_SYMLINK, ctx.arg(0), ctx.arg(1))
}

/// [`inode_symlink`] on kernels that pass an `idmap` first (Linux 7.4 on).
#[lsm(hook = "inode_symlink")]
pub fn inode_symlink_idmap(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    judge::note_link(ctx.arg(3));
    on_new(hook::INODE_SYMLINK, ctx.arg(1), ctx.arg(2))
}

/// `inode_link`: a hard link; judged by the directory that gets the new name. (The link's
/// source is already protected: identity is by inode, so a write through any name is the same.)
#[lsm(hook = "inode_link")]
pub fn inode_link(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_new(hook::INODE_LINK, ctx.arg(1), ctx.arg(2))
}

/// [`inode_link`] on kernels that pass an `idmap` first (Linux 7.4 on).
#[lsm(hook = "inode_link")]
pub fn inode_link_idmap(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_new(hook::INODE_LINK, ctx.arg(2), ctx.arg(3))
}

/// `inode_rename`: out of, into, or over a watched location, and of an ancestor of one.
#[lsm(hook = "inode_rename")]
pub fn inode_rename(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    let old_dentry: u64 = ctx.arg(1);
    let new_dir: u64 = ctx.arg(2);
    let new_dentry: u64 = ctx.arg(3);
    let moved = on_existing(hook::INODE_RENAME, old_dentry, true);
    if moved != 0 {
        return moved;
    }
    let into = on_new(hook::INODE_RENAME, new_dir, new_dentry);
    if into != 0 {
        return into;
    }
    // The destination exists: rename over a watched file, or RENAME_EXCHANGE.
    if dentry_inode(new_dentry).is_some() {
        return on_existing(hook::INODE_RENAME, new_dentry, true);
    }
    0
}

/// `inode_unlink`: removing a watched file, a file in a watched directory, or an ancestor.
#[lsm(hook = "inode_unlink")]
pub fn inode_unlink(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_existing(hook::INODE_UNLINK, ctx.arg(1), true)
}

/// `inode_rmdir`: removing a watched directory, one inside it, or an ancestor.
#[lsm(hook = "inode_rmdir")]
pub fn inode_rmdir(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_existing(hook::INODE_RMDIR, ctx.arg(1), true)
}

/// `inode_setattr`: chmod, chown, timestamps, size.
#[lsm(hook = "inode_setattr")]
pub fn inode_setattr(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_existing(hook::INODE_SETATTR, ctx.arg(1), false)
}

/// `inode_setxattr`: extended attributes, including file capabilities.
#[lsm(hook = "inode_setxattr")]
pub fn inode_setxattr(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_existing(hook::INODE_SETXATTR, ctx.arg(1), false)
}

/// `inode_removexattr`: removing an extended attribute.
#[lsm(hook = "inode_removexattr")]
pub fn inode_removexattr(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_existing(hook::INODE_REMOVEXATTR, ctx.arg(1), false)
}

/// `inode_set_acl`: POSIX ACLs. Not present before Linux 6.2.
#[lsm(hook = "inode_set_acl")]
pub fn inode_set_acl(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_existing(hook::INODE_SET_ACL, ctx.arg(1), false)
}

/// `inode_remove_acl`: removing POSIX ACLs. Not present before Linux 6.2.
#[lsm(hook = "inode_remove_acl")]
pub fn inode_remove_acl(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    on_existing(hook::INODE_REMOVE_ACL, ctx.arg(1), false)
}

/// `path_truncate`: truncate by path.
#[lsm(hook = "path_truncate")]
pub fn path_truncate(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    let path: u64 = ctx.arg(0);
    match path_dentry(path) {
        Some(dentry) => on_existing(hook::PATH_TRUNCATE, dentry, false),
        None => 0,
    }
}

/// `file_truncate`: truncate by file descriptor. Not present on every kernel.
#[lsm(hook = "file_truncate")]
pub fn file_truncate(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    let file: u64 = ctx.arg(0);
    match file_dentry(file) {
        Some(dentry) => on_existing(hook::FILE_TRUNCATE, dentry, false),
        None => 0,
    }
}

/// `sb_mount`: mounting over a watched directory or an ancestor of one.
#[lsm(hook = "sb_mount")]
pub fn sb_mount(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    let path: u64 = ctx.arg(1);
    match path_dentry(path) {
        Some(dentry) => on_existing(hook::SB_MOUNT, dentry, true),
        None => 0,
    }
}

/// `move_mount`: moving a mount onto a watched directory or an ancestor of one.
#[lsm(hook = "move_mount")]
pub fn move_mount(ctx: LsmContext) -> i32 {
    if current_mode() == mode::OFF {
        return 0;
    }
    let path: u64 = ctx.arg(1);
    match path_dentry(path) {
        Some(dentry) => on_existing(hook::MOVE_MOUNT, dentry, true),
        None => 0,
    }
}

/// `task_alloc`: a new task starts as a copy of its parent's trust. Never fails a fork.
#[lsm(hook = "task_alloc")]
pub fn task_alloc(ctx: LsmContext) -> i32 {
    trust::on_alloc(ctx.arg(0));
    0
}

/// `task_free`: the trust record goes with the task.
#[lsm(hook = "task_free")]
pub fn task_free(ctx: LsmContext) -> i32 {
    trust::on_free(ctx.arg(0));
    0
}

/// `bprm_check_security`: judges each stage of an exec. It never refuses one: untrusted
/// programs run, they just cannot write the blocked tier.
#[lsm(hook = "bprm_check_security")]
pub fn bprm_check_security(ctx: LsmContext) -> i32 {
    trust::on_check(ctx.arg(0));
    0
}

/// `bprm_committed_creds`: the exec happened, so the state judged for it takes effect.
#[lsm(hook = "bprm_committed_creds")]
pub fn bprm_committed_creds(_ctx: LsmContext) -> i32 {
    trust::on_commit();
    0
}

/// `ptrace_access_check`: an untrusted task reaching into another process taints it.
#[lsm(hook = "ptrace_access_check")]
pub fn ptrace_access_check(ctx: LsmContext) -> i32 {
    trust::on_ptrace(ctx.arg(0), ctx.arg(1));
    0
}

// SAFETY: the kernel looks for the licence string in the section named `license`; the symbol
// is used by nothing else and the section holds only this constant.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // The verifier rejects any program with a path that does not end, so panics are
    // compiled out: there is no code that can reach here.
    loop {}
}
