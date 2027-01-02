//! The contract between the kernel-side BPF programs (`crates/phylax-bpf`) and `phylaxd`.
//!
//! Everything that crosses the kernel boundary is defined once, here: map keys and values,
//! the event record, the constants for modes, tiers and hooks, and the name hash. The kernel
//! side uses the `#[repr(C)]` structs directly; user space turns them into fixed byte arrays
//! with `to_bytes` and reads them back with `from_bytes`, because `aya` can only read map
//! entries of types it knows are plain bytes, and implementing that marker takes a block the
//! workspace forbids outside `crates/phylax-bpf` (AGENTS.md rule 4).
//!
//! Layouts are little-endian and have **explicit padding fields** that are always zero, so a
//! struct on the BPF stack is fully initialised (the verifier requires it for map keys) and
//! never leaks stack bytes into the ring buffer. The tests check every size and offset, so a
//! change here that breaks the layout fails the build instead of corrupting a map.
//!
//! This crate is `no_std` and has no dependencies. Threats T02 and T04 (the decisions these
//! types carry) and T18 (events hold identities and a file name, never contents).

#![no_std]

#[cfg(test)]
extern crate std;

/// Protection mode, stored in `CONFIG[CFG_MODE]`. Zero is "off" so a freshly created map
/// (before `phylaxd` has set anything) allows everything.
pub mod mode {
    /// Every hook returns allow at once.
    pub const OFF: u32 = 0;
    /// Decisions are made and reported, but nothing is refused ("would have refused").
    pub const AUDIT: u32 = 1;
    /// Untrusted writes are refused with `-EPERM`.
    pub const ENFORCE: u32 = 2;
}

/// Index of the mode in the `CONFIG` array.
pub const CFG_MODE: u32 = 0;
/// Index in `CONFIG` of the pacman window: non-zero while a package transaction is open (ADR 0007
/// section 7). Tasks flagged [`task_flag::PACMAN`] may write the blocked tier while it is.
pub const CFG_PACMAN: u32 = 1;
/// Number of entries in the `CONFIG` array.
pub const CFG_LEN: u32 = 4;

/// `super_block.s_magic` of btrfs. On btrfs the device in a file's identity is its
/// subvolume's (`btrfs_root.anon_dev`, what `stat` reports), not `s_dev`: every subvolume of a
/// file system has the same `s_dev` and numbers its inodes itself.
pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;

/// What `-EPERM` is, for the return value of a refusing hook.
pub const EPERM: i32 = 1;

/// Tiers, as stored in [`WatchVal::tier`]. The kernel side only decides the blocked tier.
pub mod tier {
    /// Alert-and-revert: handled in user space; never refused here.
    pub const ALERT: u8 = 1;
    /// Refused as it happens.
    pub const BLOCKED: u8 = 2;
}

/// What a watched identity is, as stored in [`WatchVal::kind`].
pub mod kind {
    /// A watched file.
    pub const FILE: u8 = 1;
    /// A watched directory; everything inside it (up to [`super::MAX_DEPTH`] levels) is watched.
    pub const DIR: u8 = 2;
    /// An existing directory above a watched path. Only renaming or removing it is judged
    /// (T04); the names that do not exist yet live in the `MISSING` map.
    pub const ANCESTOR: u8 = 3;
}

/// Bits of [`WatchVal::flags`].
pub mod flags {
    /// Refused even for trusted programs unless pacman writes (ADR 0007).
    pub const CRITICAL: u8 = 1;
}

/// How many parent directories the kernel climbs to find a watched directory.
pub const MAX_DEPTH: usize = 8;

/// Longest file name copied into an event, and hashed. Longer names keep their first
/// `NAME_MAX_BYTES` bytes and their full length.
pub const NAME_MAX_BYTES: usize = 63;

/// The hooks the programs attach to. The value is stored in [`Event::hook`].
pub mod hook {
    /// `file_open` with a write bit.
    pub const FILE_OPEN: u8 = 1;
    /// `file_permission` with a write bit (a write through an fd opened earlier).
    pub const FILE_PERMISSION: u8 = 2;
    /// `inode_create`.
    pub const INODE_CREATE: u8 = 3;
    /// `inode_mkdir`.
    pub const INODE_MKDIR: u8 = 4;
    /// `inode_mknod`.
    pub const INODE_MKNOD: u8 = 5;
    /// `inode_symlink`.
    pub const INODE_SYMLINK: u8 = 6;
    /// `inode_link`.
    pub const INODE_LINK: u8 = 7;
    /// `inode_rename`.
    pub const INODE_RENAME: u8 = 8;
    /// `inode_unlink`.
    pub const INODE_UNLINK: u8 = 9;
    /// `inode_rmdir`.
    pub const INODE_RMDIR: u8 = 10;
    /// `inode_setattr` (chmod, chown, timestamps, size).
    pub const INODE_SETATTR: u8 = 11;
    /// `inode_setxattr`.
    pub const INODE_SETXATTR: u8 = 12;
    /// `inode_removexattr`.
    pub const INODE_REMOVEXATTR: u8 = 13;
    /// `inode_set_acl`.
    pub const INODE_SET_ACL: u8 = 14;
    /// `inode_remove_acl`.
    pub const INODE_REMOVE_ACL: u8 = 15;
    /// `path_truncate`.
    pub const PATH_TRUNCATE: u8 = 16;
    /// `file_truncate`.
    pub const FILE_TRUNCATE: u8 = 17;
    /// `sb_mount`.
    pub const SB_MOUNT: u8 = 18;
    /// `move_mount`.
    pub const MOVE_MOUNT: u8 = 19;
    /// `task_alloc`: a new task inherits its parent's trust record.
    pub const TASK_ALLOC: u8 = 20;
    /// `task_free`: the record goes with the task.
    pub const TASK_FREE: u8 = 21;
    /// `bprm_check_security`: one stage of an exec is judged.
    pub const BPRM_CHECK_SECURITY: u8 = 22;
    /// `bprm_committed_creds`: the exec happened; the judged state becomes current.
    pub const BPRM_COMMITTED_CREDS: u8 = 23;
    /// `ptrace_access_check`: a tracer or memory writer taints its target.
    pub const PTRACE_ACCESS_CHECK: u8 = 24;

    /// Every hook with the name of the BPF program that implements it, which is also the
    /// kernel LSM hook name. `required` is false for hooks that older kernels lack.
    pub const ALL: &[(u8, &str, bool)] = &[
        (FILE_OPEN, "file_open", true),
        (FILE_PERMISSION, "file_permission", true),
        (INODE_CREATE, "inode_create", true),
        (INODE_MKDIR, "inode_mkdir", true),
        (INODE_MKNOD, "inode_mknod", true),
        (INODE_SYMLINK, "inode_symlink", true),
        (INODE_LINK, "inode_link", true),
        (INODE_RENAME, "inode_rename", true),
        (INODE_UNLINK, "inode_unlink", true),
        (INODE_RMDIR, "inode_rmdir", true),
        (INODE_SETATTR, "inode_setattr", true),
        (INODE_SETXATTR, "inode_setxattr", true),
        (INODE_REMOVEXATTR, "inode_removexattr", true),
        (INODE_SET_ACL, "inode_set_acl", false),
        (INODE_REMOVE_ACL, "inode_remove_acl", false),
        (PATH_TRUNCATE, "path_truncate", true),
        (FILE_TRUNCATE, "file_truncate", false),
        (SB_MOUNT, "sb_mount", true),
        (MOVE_MOUNT, "move_mount", true),
        (TASK_ALLOC, "task_alloc", true),
        (TASK_FREE, "task_free", true),
        (BPRM_CHECK_SECURITY, "bprm_check_security", true),
        (BPRM_COMMITTED_CREDS, "bprm_committed_creds", true),
        (PTRACE_ACCESS_CHECK, "ptrace_access_check", true),
    ];
}

/// What happened, as stored in [`Event::verdict`].
pub mod verdict {
    /// Refused with `-EPERM`.
    pub const REFUSED: u8 = 1;
    /// Allowed because an allow rule matched (and was consumed if it was single-use).
    pub const ALLOWED_BY_RULE: u8 = 2;
    /// Would have been refused, but the mode is audit.
    pub const AUDIT_WOULD_REFUSE: u8 = 3;
    /// Allowed because the writer descends from a package transaction that is open.
    pub const ALLOWED_PACMAN: u8 = 4;
}

/// Whether a task is trusted, in [`TaskState::trust`] (ADR 0007 section 1).
pub mod trust {
    /// No decision yet (a task that existed before the programs attached and was not seeded).
    /// Treated as untrusted for the blocked tier: fail closed.
    pub const UNKNOWN: u8 = 0;
    /// Every program in the chain is a package file, run the way the rules allow.
    pub const TRUSTED: u8 = 1;
    /// Something in the chain is not.
    pub const UNTRUSTED: u8 = 2;
}

/// Bits of [`TaskState::flags`].
pub mod task_flag {
    /// Descends from `pacman` run by a trusted chain.
    pub const PACMAN: u8 = 1;
    /// Descends from a broker (a service that writes on behalf of others).
    pub const BROKER: u8 = 2;
    /// Descends from a terminal emulator or login program: an interactive shell may be trusted.
    pub const TERMINAL: u8 = 4;
    /// This task is an interactive shell that was trusted by that rule.
    pub const INTERACTIVE: u8 = 8;
    /// A shebang script has been seen and not yet judged: [`TaskState::script`] names it.
    pub const SCRIPT_PENDING: u8 = 16;
    /// The pending script is in the trusted set.
    pub const SCRIPT_TRUSTED: u8 = 32;
    /// Something untrusted wrote into this process's memory or traced it (ADR 0007 case 23).
    pub const TAINTED: u8 = 64;
}

/// Bits of [`ExecVal::flags`]: what a trusted executable is.
pub mod exec_flag {
    /// A shell or interpreter: trusted only with a trusted script, or interactively.
    pub const INTERP: u32 = 1;
    /// `env`: passes the script it was started for to its next exec.
    pub const TRAMPOLINE: u32 = 2;
    /// A broker.
    pub const BROKER: u32 = 4;
    /// A terminal emulator or login program.
    pub const TERMINAL: u32 = 8;
    /// `pacman` and the programs it runs as part of a transaction.
    pub const PACMAN: u32 = 16;
}

/// What the culprit in a record or event is, in [`TaskState::culprit_kind`].
pub mod culprit_kind {
    /// No untrusted program (or not known).
    pub const NONE: u8 = 0;
    /// An executable that is not in the trusted set.
    pub const EXECUTABLE: u8 = 1;
    /// A shebang script that is not in the trusted set.
    pub const SCRIPT: u8 = 2;
    /// An interpreter run without a trusted script (`bash -c`, `python x.py`).
    pub const INTERPRETER: u8 = 3;
    /// A trusted broker, refused for what it was asked to write (ADR 0007 section 6.2).
    pub const BROKER: u8 = 4;
}

/// Key of `TRUSTED_EXEC`: the device and inode of a trusted executable. The same layout as
/// [`WatchKey`].
pub type ExecKey = WatchKey;

/// Value of `TRUSTED_EXEC`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct ExecVal {
    /// [`exec_flag`] bits.
    pub flags: u32,
    /// The inode generation the entry is for, or zero for "not recorded": user space cannot
    /// read `i_generation` safely, so entries from the package database carry zero and the
    /// kernel's own owner, mode and link-count checks stand in for it.
    pub generation: u32,
}

/// Key of `SEED`: a process that existed before the programs attached, identified by its thread
/// group id and its start time, so a reused pid does not match (T02).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct SeedKey {
    /// Thread group id.
    pub tgid: u32,
    /// Always zero.
    pub pad: u32,
    /// The leader's start time in clock ticks since boot (field 22 of `/proc/<pid>/stat`).
    pub start_ticks: u64,
}

/// The trust of one task (ADR 0007 section 1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct TaskState {
    /// [`trust`].
    pub trust: u8,
    /// [`task_flag`] bits.
    pub flags: u8,
    /// [`culprit_kind`].
    pub culprit_kind: u8,
    /// Always zero.
    pub pad: u8,
    /// Always zero.
    pub pad2: u32,
    /// The first untrusted program in the chain.
    pub culprit: FileId,
    /// The shebang script seen at the first stage of an exec, while
    /// [`task_flag::SCRIPT_PENDING`] is set.
    pub script: FileId,
}

/// Value of `TASKS`: the state in force, and the state an exec in progress will commit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct TaskRecord {
    /// In force.
    pub cur: TaskState,
    /// Being computed by `bprm_check_security`; becomes `cur` in `bprm_committed_creds`.
    pub next: TaskState,
}

/// A rule that is deleted by the kernel the first time it allows a write ("allow once").
pub const SINGLE_USE: i32 = 1;

/// A rule that never runs out ("always allow this app here").
pub const UNLIMITED_USES: i32 = i32::MAX;

/// Identity of a watched file or directory: the device and inode number. Key of `WATCH`.
///
/// Every `dev` in an identity (here, [`MissingKey`], [`FileId`], [`ExecKey`]) is
/// `super_block.s_dev`, except on btrfs, where it is the subvolume's device
/// (see [`BTRFS_SUPER_MAGIC`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct WatchKey {
    /// Device of the identity (see [`WatchKey`]).
    pub dev: u32,
    /// Always zero.
    pub pad: u32,
    /// `inode.i_ino`.
    pub ino: u64,
}

/// What the kernel needs to know about a watched identity. Value of `WATCH` and `MISSING`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct WatchVal {
    /// Identifies the watched location in allow rules and events. Assigned by `phylaxd`.
    pub id: u32,
    /// [`tier`].
    pub tier: u8,
    /// [`kind`].
    pub kind: u8,
    /// [`flags`].
    pub flags: u8,
    /// Always zero.
    pub pad: u8,
}

/// A watched name that does not exist yet: the directory's identity and the hash of the
/// name (see [`name_hash`]). Key of `MISSING`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct MissingKey {
    /// Device of the parent directory.
    pub dev: u32,
    /// Always zero.
    pub pad: u32,
    /// Inode number of the parent directory.
    pub ino: u64,
    /// [`name_hash`] of the name.
    pub name_hash: u64,
}

/// Identity of a program, used to say *who* an allow rule is for. The ctime and size change
/// when the file is modified in place, which a user cannot hide (ADR 0007, section 5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct FileId {
    /// Device of the identity (see [`WatchKey`]).
    pub dev: u32,
    /// `inode.i_generation`.
    pub generation: u32,
    /// `inode.i_ino`.
    pub ino: u64,
    /// `inode.i_ctime_sec`.
    pub ctime_sec: i64,
    /// `inode.i_ctime_nsec`.
    pub ctime_nsec: u32,
    /// Always zero.
    pub pad: u32,
    /// `inode.i_size`.
    pub size: u64,
}

/// Key of `ALLOW`: who may write where.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct AllowKey {
    /// The program the rule is for.
    pub file: FileId,
    /// [`WatchVal::id`] of the location.
    pub watch_id: u32,
    /// Always zero.
    pub pad: u32,
}

/// Value of `ALLOW`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct AllowVal {
    /// The user the rule is for.
    pub uid: u32,
    /// [`SINGLE_USE`] (the kernel deletes the rule when it uses it) or [`UNLIMITED_USES`].
    /// The BPF target has no atomic integers, so no other count can be kept safely.
    pub uses_left: i32,
    /// `CLOCK_MONOTONIC` nanoseconds after which the rule no longer matches; 0 means never.
    pub expires_ns: u64,
}

/// Key of the `RECENT` map that rate-limits events: one per program, location and hook per
/// second.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RecentKey {
    /// Device of the culprit program.
    pub dev: u32,
    /// [`WatchVal::id`] of the location.
    pub watch_id: u32,
    /// Inode of the culprit program.
    pub ino: u64,
    /// [`hook`].
    pub hook: u32,
    /// Always zero.
    pub pad: u32,
}

/// Value of `RECENT`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RecentVal {
    /// When an event was last sent, `CLOCK_MONOTONIC` nanoseconds.
    pub last_ns: u64,
    /// How often the decision was reached for this key, sent or not.
    pub attempts: u64,
}

impl RecentVal {
    /// Size of the byte image.
    pub const SIZE: usize = 16;

    /// Reads a value back from its byte image.
    #[must_use]
    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self {
            last_ns: u64::from_le_bytes(take(&bytes, 0)),
            attempts: u64::from_le_bytes(take(&bytes, 8)),
        }
    }
}

impl RecentKey {
    /// The byte image the kernel reads and writes.
    #[must_use]
    pub fn to_bytes(self) -> [u8; size_of::<Self>()] {
        let mut out = [0; size_of::<Self>()];
        put(&mut out, 0, self.dev.to_le_bytes());
        put(&mut out, 4, self.watch_id.to_le_bytes());
        put(&mut out, 8, self.ino.to_le_bytes());
        put(&mut out, 16, self.hook.to_le_bytes());
        out
    }
}

/// Bytes of a symlink's target looked at, including the closing NUL.
pub const LINK_TARGET_LEN: usize = EXEC_NAME_BYTES;

/// Whether a broker may make a link to this NUL-terminated target (ADR 0007 section 6.2;
/// threat T01): `/dev/null` (a mask), or an absolute path under a folder that packages ship
/// units and entries in, with no `..` segment. A target too long to see whole is not accepted.
#[must_use]
pub fn packaged_link_target(target: &[u8; LINK_TARGET_LEN]) -> bool {
    if target.starts_with(b"/dev/null\0") {
        return true;
    }
    if !(target.starts_with(b"/usr/lib/systemd/")
        || target.starts_with(b"/usr/share/")
        || target.starts_with(b"/lib/systemd/"))
    {
        return false;
    }
    // How much of `..` the current segment is: its dots so far, or 3 for any other name.
    let mut dots = 0u8;
    for (at, &byte) in target.iter().enumerate() {
        match byte {
            b'/' | 0 => {
                if dots == 2 {
                    return false;
                }
                if byte == 0 {
                    // The last byte is where a longer target is cut off.
                    return at < LINK_TARGET_LEN - 1;
                }
                dots = 0;
            }
            b'.' if dots < 2 => dots += 1,
            _ => dots = 3,
        }
    }
    false
}

/// Bytes of a program's path kept in `EXEC_NAMES`, including the closing NUL.
pub const EXEC_NAME_BYTES: usize = 256;

/// One refusal, allowed-by-rule or audit record in the ring buffer. It names identities and
/// one file name; never file contents (T18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Event {
    /// `CLOCK_MONOTONIC` nanoseconds.
    pub ts_ns: u64,
    /// Process id of the writer's thread.
    pub pid: u32,
    /// Thread group id (what users call the pid).
    pub tgid: u32,
    /// Real uid of the writer.
    pub uid: u32,
    /// [`hook`].
    pub hook: u8,
    /// [`verdict`].
    pub verdict: u8,
    /// [`tier`].
    pub tier: u8,
    /// [`flags`] of the watch entry.
    pub flags: u8,
    /// [`WatchVal::id`] of the location.
    pub watch_id: u32,
    /// Device of the target.
    pub target_dev: u32,
    /// Inode of the target (the directory, for a create).
    pub target_ino: u64,
    /// The program that made the request (see [`FileId`]); an allow rule for it is built
    /// from this record, so an approval names exactly what was refused.
    pub culprit: FileId,
    /// Bytes of `name` in use.
    pub name_len: u8,
    /// [`culprit_kind`] of `culprit`.
    pub culprit_kind: u8,
    /// How many directories lie between the watched one that matched and the target; zero
    /// for the target itself or a direct child.
    pub depth: u8,
    /// Always zero.
    pub pad1: [u8; 5],
    /// The first [`NAME_MAX_BYTES`] bytes of the file name, NUL padded.
    pub name: [u8; 64],
}

/// Converts the `st_dev` that `stat(2)` reports into the kernel's own `dev_t` encoding, which
/// the identities use. The two differ: the kernel packs 12 bits of major and 20 of minor,
/// `stat` uses glibc's wider format.
///
/// On btrfs this is the identity's device as it stands. Elsewhere the device comes from the
/// mount's entry in `/proc/self/mountinfo` (`phylaxd`'s `bpf::devs`), which is `s_dev` even
/// where `stat` reports something else.
#[must_use]
#[allow(
    clippy::cast_possible_truncation,
    reason = "the kernel's dev_t is 32 bits and the value is masked to fit"
)]
pub const fn kernel_dev(st_dev: u64) -> u32 {
    let major = ((st_dev >> 8) & 0xfff) | ((st_dev >> 32) & !0xfff);
    let minor = (st_dev & 0xff) | ((st_dev >> 12) & !0xff);
    ((major << 20) | (minor & 0xf_ffff)) as u32
}

/// FNV-1a start value for [`name_hash`].
pub const NAME_HASH_INIT: u64 = 0xcbf2_9ce4_8422_2325;
const NAME_HASH_PRIME: u64 = 0x0000_0100_0000_01b3;

/// One step of the name hash. The kernel side calls this byte by byte on the name it read.
#[must_use]
pub const fn name_hash_step(hash: u64, byte: u8) -> u64 {
    (hash ^ byte as u64).wrapping_mul(NAME_HASH_PRIME)
}

/// Last step: folds in the full length so two long names with the same first bytes differ.
#[must_use]
pub const fn name_hash_finish(hash: u64, full_len: u32) -> u64 {
    (hash ^ full_len as u64).wrapping_mul(NAME_HASH_PRIME)
}

/// The hash of a file name as the kernel side computes it: FNV-1a over the first
/// [`NAME_MAX_BYTES`] bytes, then the full length. Used for [`MissingKey::name_hash`].
#[must_use]
pub fn name_hash(name: &[u8]) -> u64 {
    let mut hash = NAME_HASH_INIT;
    for &byte in name.iter().take(NAME_MAX_BYTES) {
        hash = name_hash_step(hash, byte);
    }
    name_hash_finish(hash, u32::try_from(name.len()).unwrap_or(u32::MAX))
}

fn put<const N: usize>(out: &mut [u8], at: usize, bytes: [u8; N]) {
    out[at..at + N].copy_from_slice(&bytes);
}

fn take<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&bytes[at..at + N]);
    out
}

impl WatchKey {
    /// Size in bytes.
    pub const SIZE: usize = 16;
    /// The key for a device and inode.
    #[must_use]
    pub const fn new(dev: u32, ino: u64) -> Self {
        Self { dev, pad: 0, ino }
    }
    /// The little-endian byte image the kernel sees.
    #[must_use]
    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0; Self::SIZE];
        put(&mut out, 0, self.dev.to_le_bytes());
        put(&mut out, 8, self.ino.to_le_bytes());
        out
    }
    /// Reads a key back from its byte image.
    #[must_use]
    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self::new(
            u32::from_le_bytes(take(&bytes, 0)),
            u64::from_le_bytes(take(&bytes, 8)),
        )
    }
}

impl WatchVal {
    /// Size in bytes.
    pub const SIZE: usize = 8;
    /// The little-endian byte image the kernel sees.
    #[must_use]
    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0; Self::SIZE];
        put(&mut out, 0, self.id.to_le_bytes());
        out[4] = self.tier;
        out[5] = self.kind;
        out[6] = self.flags;
        out
    }
    /// Reads a value back from its byte image.
    #[must_use]
    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self {
            id: u32::from_le_bytes(take(&bytes, 0)),
            tier: bytes[4],
            kind: bytes[5],
            flags: bytes[6],
            pad: 0,
        }
    }
}

impl MissingKey {
    /// Size in bytes.
    pub const SIZE: usize = 24;
    /// The key for a parent directory and a name hash.
    #[must_use]
    pub const fn new(dev: u32, ino: u64, name_hash: u64) -> Self {
        Self {
            dev,
            pad: 0,
            ino,
            name_hash,
        }
    }
    /// The little-endian byte image the kernel sees.
    #[must_use]
    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0; Self::SIZE];
        put(&mut out, 0, self.dev.to_le_bytes());
        put(&mut out, 8, self.ino.to_le_bytes());
        put(&mut out, 16, self.name_hash.to_le_bytes());
        out
    }
}

impl FileId {
    /// Size in bytes.
    pub const SIZE: usize = 40;
    /// The little-endian byte image the kernel sees.
    #[must_use]
    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0; Self::SIZE];
        put(&mut out, 0, self.dev.to_le_bytes());
        put(&mut out, 4, self.generation.to_le_bytes());
        put(&mut out, 8, self.ino.to_le_bytes());
        put(&mut out, 16, self.ctime_sec.to_le_bytes());
        put(&mut out, 24, self.ctime_nsec.to_le_bytes());
        put(&mut out, 32, self.size.to_le_bytes());
        out
    }
}

impl FileId {
    /// Reads an identity back from its byte image.
    #[must_use]
    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self {
            dev: u32::from_le_bytes(take(&bytes, 0)),
            generation: u32::from_le_bytes(take(&bytes, 4)),
            ino: u64::from_le_bytes(take(&bytes, 8)),
            ctime_sec: i64::from_le_bytes(take(&bytes, 16)),
            ctime_nsec: u32::from_le_bytes(take(&bytes, 24)),
            pad: 0,
            size: u64::from_le_bytes(take(&bytes, 32)),
        }
    }
}

impl AllowKey {
    /// Size in bytes.
    pub const SIZE: usize = 48;
    /// The key for a program at a location. The inode generation is left out: user space,
    /// which loads stored approvals, cannot read it. The change time and size tell a reused
    /// inode number apart.
    #[must_use]
    pub const fn new(mut file: FileId, watch_id: u32) -> Self {
        file.generation = 0;
        Self {
            file,
            watch_id,
            pad: 0,
        }
    }
    /// The little-endian byte image the kernel sees.
    #[must_use]
    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0; Self::SIZE];
        out[..FileId::SIZE].copy_from_slice(&self.file.to_bytes());
        put(&mut out, 40, self.watch_id.to_le_bytes());
        out
    }
}

impl AllowVal {
    /// Size in bytes.
    pub const SIZE: usize = 16;
    /// The little-endian byte image the kernel sees.
    #[must_use]
    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0; Self::SIZE];
        put(&mut out, 0, self.uid.to_le_bytes());
        put(&mut out, 4, self.uses_left.to_le_bytes());
        put(&mut out, 8, self.expires_ns.to_le_bytes());
        out
    }
    /// Reads a value back from its byte image.
    #[must_use]
    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self {
            uid: u32::from_le_bytes(take(&bytes, 0)),
            uses_left: i32::from_le_bytes(take(&bytes, 4)),
            expires_ns: u64::from_le_bytes(take(&bytes, 8)),
        }
    }
}

impl ExecVal {
    /// Size in bytes.
    pub const SIZE: usize = 8;
    /// The little-endian byte image the kernel sees.
    #[must_use]
    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0; Self::SIZE];
        put(&mut out, 0, self.flags.to_le_bytes());
        put(&mut out, 4, self.generation.to_le_bytes());
        out
    }
}

impl SeedKey {
    /// Size in bytes.
    pub const SIZE: usize = 16;
    /// The key for a process.
    #[must_use]
    pub const fn new(tgid: u32, start_ticks: u64) -> Self {
        Self {
            tgid,
            pad: 0,
            start_ticks,
        }
    }
    /// The little-endian byte image the kernel sees.
    #[must_use]
    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0; Self::SIZE];
        put(&mut out, 0, self.tgid.to_le_bytes());
        put(&mut out, 8, self.start_ticks.to_le_bytes());
        out
    }
}

impl TaskState {
    /// Size in bytes.
    pub const SIZE: usize = 88;
    /// The little-endian byte image the kernel sees.
    #[must_use]
    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0; Self::SIZE];
        out[0] = self.trust;
        out[1] = self.flags;
        out[2] = self.culprit_kind;
        put(&mut out, 8, self.culprit.to_bytes());
        put(&mut out, 48, self.script.to_bytes());
        out
    }
    /// Reads a state back from its byte image.
    #[must_use]
    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self {
            trust: bytes[0],
            flags: bytes[1],
            culprit_kind: bytes[2],
            pad: 0,
            pad2: 0,
            culprit: FileId::from_bytes(take(&bytes, 8)),
            script: FileId::from_bytes(take(&bytes, 48)),
        }
    }
}

impl TaskRecord {
    /// Size in bytes.
    pub const SIZE: usize = 176;
    /// Reads a record back from its byte image.
    #[must_use]
    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self {
            cur: TaskState::from_bytes(take(&bytes, 0)),
            next: TaskState::from_bytes(take(&bytes, 88)),
        }
    }
}

impl Event {
    /// Size in bytes.
    pub const SIZE: usize = 152;
    /// Reads an event from the ring buffer's bytes; `None` if the length is wrong.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::SIZE {
            return None;
        }
        Some(Self {
            ts_ns: u64::from_le_bytes(take(bytes, 0)),
            pid: u32::from_le_bytes(take(bytes, 8)),
            tgid: u32::from_le_bytes(take(bytes, 12)),
            uid: u32::from_le_bytes(take(bytes, 16)),
            hook: bytes[20],
            verdict: bytes[21],
            tier: bytes[22],
            flags: bytes[23],
            watch_id: u32::from_le_bytes(take(bytes, 24)),
            target_dev: u32::from_le_bytes(take(bytes, 28)),
            target_ino: u64::from_le_bytes(take(bytes, 32)),
            culprit: FileId::from_bytes(take(bytes, 40)),
            name_len: bytes[80],
            culprit_kind: bytes[81],
            depth: bytes[82],
            pad1: [0; 5],
            name: take(bytes, 88),
        })
    }

    /// The file name in the event, lossily decoded.
    #[must_use]
    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..usize::from(self.name_len).min(self.name.len())]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn sizes_match_the_documented_layout() {
        assert_eq!(size_of::<WatchKey>(), WatchKey::SIZE);
        assert_eq!(size_of::<WatchVal>(), WatchVal::SIZE);
        assert_eq!(size_of::<MissingKey>(), MissingKey::SIZE);
        assert_eq!(size_of::<FileId>(), FileId::SIZE);
        assert_eq!(size_of::<AllowKey>(), AllowKey::SIZE);
        assert_eq!(size_of::<AllowVal>(), AllowVal::SIZE);
        assert_eq!(size_of::<RecentKey>(), 24);
        assert_eq!(size_of::<RecentVal>(), RecentVal::SIZE);
        assert_eq!(size_of::<Event>(), Event::SIZE);
        assert_eq!(size_of::<ExecVal>(), ExecVal::SIZE);
        assert_eq!(size_of::<SeedKey>(), SeedKey::SIZE);
        assert_eq!(size_of::<TaskState>(), TaskState::SIZE);
        assert_eq!(size_of::<TaskRecord>(), TaskRecord::SIZE);
    }

    #[test]
    fn offsets_match_the_byte_images() {
        assert_eq!(offset_of!(WatchKey, ino), 8);
        assert_eq!(
            (
                offset_of!(WatchVal, tier),
                offset_of!(WatchVal, kind),
                offset_of!(WatchVal, flags)
            ),
            (4, 5, 6)
        );
        assert_eq!(
            (
                offset_of!(MissingKey, ino),
                offset_of!(MissingKey, name_hash)
            ),
            (8, 16)
        );
        assert_eq!(
            (
                offset_of!(FileId, generation),
                offset_of!(FileId, ino),
                offset_of!(FileId, ctime_sec),
                offset_of!(FileId, ctime_nsec),
                offset_of!(FileId, size)
            ),
            (4, 8, 16, 24, 32)
        );
        assert_eq!(
            (offset_of!(AllowKey, file), offset_of!(AllowKey, watch_id)),
            (0, 40)
        );
        assert_eq!(
            (
                offset_of!(AllowVal, uses_left),
                offset_of!(AllowVal, expires_ns)
            ),
            (4, 8)
        );
        assert_eq!(
            (
                offset_of!(TaskState, culprit),
                offset_of!(TaskState, script),
                offset_of!(TaskRecord, next)
            ),
            (8, 48, 88)
        );
        assert_eq!(
            (
                offset_of!(SeedKey, start_ticks),
                offset_of!(ExecVal, generation)
            ),
            (8, 4)
        );
        assert_eq!(offset_of!(Event, culprit_kind), 81);
        assert_eq!(offset_of!(Event, depth), 82);
        assert_eq!(offset_of!(RecentVal, attempts), 8);
        assert_eq!(
            (offset_of!(RecentKey, watch_id), offset_of!(RecentKey, ino)),
            (4, 8)
        );
        assert_eq!(
            [
                offset_of!(Event, pid),
                offset_of!(Event, uid),
                offset_of!(Event, hook),
                offset_of!(Event, watch_id),
                offset_of!(Event, target_dev),
                offset_of!(Event, target_ino),
                offset_of!(Event, culprit),
                offset_of!(Event, name_len),
                offset_of!(Event, name),
            ],
            [8, 16, 20, 24, 28, 32, 40, 80, 88]
        );
    }

    #[test]
    fn byte_images_round_trip() {
        let key = WatchKey::new(0x0000_0103, 0xdead_beef_0000_0042);
        assert_eq!(WatchKey::from_bytes(key.to_bytes()), key);
        let val = WatchVal {
            id: 7,
            tier: tier::BLOCKED,
            kind: kind::DIR,
            flags: flags::CRITICAL,
            pad: 0,
        };
        assert_eq!(WatchVal::from_bytes(val.to_bytes()), val);
        let allow = AllowVal {
            uid: 1000,
            uses_left: -1,
            expires_ns: 123,
        };
        assert_eq!(AllowVal::from_bytes(allow.to_bytes()), allow);
        let file = FileId {
            dev: 1,
            generation: 2,
            ino: 3,
            ctime_sec: -4,
            ctime_nsec: 5,
            pad: 0,
            size: 6,
        };
        let bytes = AllowKey::new(file, 9).to_bytes();
        assert_eq!(&bytes[..4], &1u32.to_le_bytes());
        assert_eq!(&bytes[16..24], &(-4i64).to_le_bytes());
        assert_eq!(&bytes[40..44], &9u32.to_le_bytes());
        assert!(bytes[44..].iter().all(|&b| b == 0), "padding is zero");
    }

    #[test]
    fn an_event_reads_back_from_its_bytes() {
        let mut bytes = [0u8; Event::SIZE];
        bytes[0..8].copy_from_slice(&99u64.to_le_bytes());
        bytes[20] = hook::INODE_CREATE;
        bytes[21] = verdict::REFUSED;
        bytes[24..28].copy_from_slice(&5u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&7u32.to_le_bytes());
        bytes[80] = 4;
        bytes[88..92].copy_from_slice(b"evil");
        let event = Event::from_bytes(&bytes).unwrap();
        assert_eq!(
            (event.ts_ns, event.hook, event.verdict, event.watch_id),
            (99, hook::INODE_CREATE, verdict::REFUSED, 5)
        );
        assert_eq!(event.name_bytes(), b"evil");
        assert_eq!(event.culprit.dev, 7);
        assert_eq!(Event::from_bytes(&bytes[1..]), None);
    }

    #[test]
    fn the_name_hash_is_stable_and_length_sensitive() {
        // Fixed values: the kernel side must produce the same numbers, so these must not drift.
        assert_eq!(name_hash(b""), name_hash_finish(NAME_HASH_INIT, 0));
        assert_ne!(name_hash(b"autostart"), name_hash(b"autostar"));
        let long_a = [b'a'; 100];
        let long_b = {
            let mut b = [b'a'; 100];
            b[99] = b'b'; // differs only after the 63 bytes that are hashed byte by byte
            b
        };
        assert_eq!(
            name_hash(&long_a),
            name_hash(&long_b),
            "bytes past the limit are not hashed"
        );
        assert_ne!(
            name_hash(&long_a),
            name_hash(&long_a[..99]),
            "but the length is"
        );
        assert_eq!(name_hash(b"autostart"), 0x5c4c_40c7_8ed5_5b6d);
    }

    #[test]
    fn st_dev_is_converted_to_the_kernel_encoding() {
        // 8:1 is /dev/sda1: glibc 0x801, kernel (8 << 20) | 1.
        assert_eq!(kernel_dev(0x801), 0x0080_0001);
        // 259:2 (nvme0n1p2): glibc (259 << 8) | 2 = 0x10302.
        assert_eq!(kernel_dev(0x1_0302), (259 << 20) | 2);
        // A minor above 255: 0:300 (an anonymous btrfs device) is ((300 & !0xff) << 12) | 44.
        assert_eq!(kernel_dev((0x12cu64 & !0xff) << 12 | (0x12c & 0xff)), 300);
        assert_eq!(kernel_dev(0), 0);
    }

    #[test]
    fn hook_table_has_unique_ids_and_names() {
        for (i, a) in hook::ALL.iter().enumerate() {
            for b in &hook::ALL[i + 1..] {
                assert_ne!(a.0, b.0);
                assert_ne!(a.1, b.1);
            }
        }
        assert_eq!(hook::ALL.len(), 24);
    }

    #[test]
    fn task_state_round_trips_through_its_byte_image() {
        let id = |n: u64| FileId {
            dev: 7,
            generation: 3,
            ino: n,
            ctime_sec: -5,
            ctime_nsec: 9,
            pad: 0,
            size: 1234,
        };
        let state = TaskState {
            trust: trust::UNTRUSTED,
            flags: task_flag::TERMINAL | task_flag::SCRIPT_PENDING,
            culprit_kind: culprit_kind::SCRIPT,
            pad: 0,
            pad2: 0,
            culprit: id(11),
            script: id(22),
        };
        assert_eq!(TaskState::from_bytes(state.to_bytes()), state);
        let mut image = [0u8; TaskRecord::SIZE];
        image[..TaskState::SIZE].copy_from_slice(&state.to_bytes());
        let record = TaskRecord::from_bytes(image);
        assert_eq!(record.cur, state);
        assert_eq!(record.next, TaskState::default());
    }

    fn link(target: &str) -> bool {
        let mut buf = [0u8; LINK_TARGET_LEN];
        let n = target.len().min(LINK_TARGET_LEN - 1);
        buf[..n].copy_from_slice(&target.as_bytes()[..n]);
        packaged_link_target(&buf)
    }

    #[test]
    fn a_broker_may_only_link_to_what_packages_ship() {
        // T01: issue #81, ADR 0007 section 6.2.
        for ok in [
            "/usr/lib/systemd/system/a.service",
            "/usr/lib/systemd/user/pipewire.service",
            "/usr/share/applications/org.kde.konsole.desktop",
            "/lib/systemd/system/a.service",
            "/usr/share/..hidden/x",
            "/dev/null",
        ] {
            assert!(link(ok), "{ok}");
        }
        for bad in [
            "",
            "/tmp/x.service",
            "/home/alice/x.service",
            "x.service",
            "../../usr/lib/systemd/system/a.service",
            "usr/lib/systemd/system/a.service",
            "/usr/lib/systemd/../../../tmp/x.service",
            "/usr/share/..",
            "/usr/share",
            "/usr/local/share/x.desktop",
            "/dev/null/x",
            "/dev/nul",
            "/etc/systemd/system/local.service",
        ] {
            assert!(!link(bad), "{bad}");
        }
        let mut long = [b'a'; LINK_TARGET_LEN];
        long[..11].copy_from_slice(b"/usr/share/");
        long[LINK_TARGET_LEN - 1] = 0;
        assert!(!packaged_link_target(&long), "cut off");
    }
}
