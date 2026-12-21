//! Process-chain trust (ADR 0007 sections 1 to 4).
//!
//! Every task has a [`TaskRecord`] in `TASKS`, keyed by its `task_struct` address. `task_alloc`
//! gives a child a copy of its parent's state, `bprm_check_security` and
//! `bprm_committed_creds` update it at exec, and `task_free` deletes it, so the decision at a
//! write hook reads one record and never walks parents or `/proc` (T02). Names (`comm`,
//! `argv[0]`) are never read.
//!
//! Everything here is written for the verifier: records are changed in place through raw
//! pointers into the map value (a copy would not fit the 512-byte stack), functions that
//! return a record return a null pointer for "none" and never an `Option` of a struct (the
//! compiler leaves the payload of a `None` undefined and may still store it, which the
//! verifier rejects), and no hook can fail an exec or a fork.

use aya_ebpf::helpers::{bpf_get_current_pid_tgid, bpf_get_current_task};
use phylax_bpf_abi::{
    ExecKey, FileId, SeedKey, TaskRecord, TaskState, culprit_kind, exec_flag, task_flag, trust,
};

use crate::kread::{self, file_id, identity, ptr_field, u32_at, u64_at};
use crate::maps::{SCRATCH, SEED, TASKS, TRUSTED_EXEC};
use crate::offsets::{self as off, get};

/// `/proc/<pid>/stat` counts start times in clock ticks of 10 ms (`USER_HZ` is 100 on every
/// Linux), `task_struct.start_boottime` in nanoseconds.
const NS_PER_TICK: u64 = 10_000_000;

/// `PTRACE_MODE_ATTACH`: the mode bit of an access that can change the target.
const PTRACE_MODE_ATTACH: u32 = 0x02;

/// What `bprm_check_security` learned about the image being executed.
#[derive(Clone, Copy)]
struct Image {
    /// Its identity.
    id: FileId,
    /// `exec_flag` bits from `TRUSTED_EXEC`, zero if it is not listed.
    flags: u32,
    /// Listed, owned by root, not writable by group or others, and still linked (ADR 0007
    /// section 2).
    trusted: bool,
}

/// The address of the current `task_struct`.
#[inline(always)]
pub fn current_task() -> u64 {
    // SAFETY: a helper with no arguments; the value is only used as an address for probe
    // reads and as a map key.
    unsafe { bpf_get_current_task() }
}

/// Copies one identity field by field. Raw pointers, so nothing is built on the stack and no
/// `memcpy` is emitted.
#[inline(always)]
fn copy_id(dst: *mut FileId, src: *const FileId) {
    // SAFETY: both pointers point at live `FileId`s (a map value or a local) for this program
    // run; the fields are plain integers.
    unsafe {
        (*dst).dev = (*src).dev;
        (*dst).generation = (*src).generation;
        (*dst).ino = (*src).ino;
        (*dst).ctime_sec = (*src).ctime_sec;
        (*dst).ctime_nsec = (*src).ctime_nsec;
        (*dst).size = (*src).size;
    }
}

/// Copies a whole state field by field.
#[inline(always)]
fn copy_state(dst: *mut TaskState, src: *const TaskState) {
    // SAFETY: both pointers point at live `TaskState`s for this program run.
    unsafe {
        (*dst).trust = (*src).trust;
        (*dst).flags = (*src).flags;
        (*dst).culprit_kind = (*src).culprit_kind;
        copy_id(&raw mut (*dst).culprit, &raw const (*src).culprit);
        copy_id(&raw mut (*dst).script, &raw const (*src).script);
    }
}

/// Marks `state` untrusted, blaming `id` as `kind`, unless something earlier in the chain is
/// already blamed: the culprit is the first untrusted program, not the last.
#[inline(always)]
fn taint(state: *mut TaskState, kind: u8, id: *const FileId) {
    // SAFETY: `state` points into a map value, `id` at a live `FileId`.
    unsafe {
        if (*state).trust != trust::UNTRUSTED {
            (*state).trust = trust::UNTRUSTED;
            (*state).culprit_kind = kind;
            copy_id(&raw mut (*state).culprit, id);
        }
    }
}

/// The record of the current task, created on first use; null if it could not be created.
#[inline(always)]
pub fn current_record() -> *mut TaskRecord {
    let task = current_task();
    if let Some(found) = TASKS.get_ptr_mut(&task) {
        return found;
    }
    adopt(task);
    match TASKS.get_ptr_mut(&task) {
        Some(created) => created,
        None => core::ptr::null_mut(),
    }
}

/// Creates the record of a task that existed before the programs attached: its seed if
/// `phylaxd` gave it one, otherwise unknown (untrusted for the blocked tier).
#[inline(never)]
fn adopt(task: u64) {
    let record = scratch();
    if record.is_null() {
        return;
    }
    // SAFETY: `record` is this CPU's scratch slot, a live map value for this program run.
    let (cur, next) = unsafe { (&raw mut (*record).cur, &raw mut (*record).next) };
    clear_state(cur);
    clear_state(next);
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let started = ptr_field(task, &off::OFF_TASK_STRUCT_GROUP_LEADER)
        .and_then(|leader| u64_at(leader + get(&off::OFF_TASK_STRUCT_START_BOOTTIME)));
    if let Some(started) = started {
        let key = SeedKey::new(tgid, started / NS_PER_TICK);
        if let Some(seed) = SEED.get_ptr(&key) {
            copy_state(cur, seed);
            copy_state(next, seed);
        }
    }
    // SAFETY: as above; the helper copies the value out of the scratch slot.
    let _ = TASKS.insert(&task, unsafe { &*record }, 0);
}

/// This CPU's scratch record, or null. New records are built here and copied into `TASKS`: a
/// record on the stack would push the deepest call chain past the verifier's 512-byte limit.
#[inline(always)]
fn scratch() -> *mut TaskRecord {
    match SCRATCH.get_ptr_mut(0) {
        Some(slot) => slot,
        None => core::ptr::null_mut(),
    }
}

/// Sets every field of `state` to zero (unknown, no flags, no culprit).
#[inline(always)]
fn clear_state(state: *mut TaskState) {
    // SAFETY: `state` points into a live map value for this program run.
    unsafe {
        (*state).trust = trust::UNKNOWN;
        (*state).flags = 0;
        (*state).culprit_kind = culprit_kind::NONE;
        copy_id(&raw mut (*state).culprit, &raw const ZERO_ID);
        copy_id(&raw mut (*state).script, &raw const ZERO_ID);
    }
}

/// An all-zero identity.
static ZERO_ID: FileId = FileId {
    dev: 0,
    generation: 0,
    ino: 0,
    ctime_sec: 0,
    ctime_nsec: 0,
    pad: 0,
    size: 0,
};

/// `task_alloc`: the new task starts as a copy of its parent (the current task).
#[inline(never)]
pub fn on_alloc(child: u64) {
    let parent = current_record();
    // Built after `current_record`, which may itself use the scratch slot through `adopt`.
    let record = scratch();
    if record.is_null() {
        return;
    }
    // SAFETY: `record` is this CPU's scratch slot and `parent`, when not null, a live `TASKS`
    // value, both valid for this program run.
    unsafe {
        let (cur, next) = (&raw mut (*record).cur, &raw mut (*record).next);
        if parent.is_null() {
            clear_state(cur);
        } else {
            // The child starts from the parent's state in force; a script waiting for an `env`
            // exec belongs to that one exec, not to its children.
            copy_state(cur, &raw const (*parent).cur);
            (*cur).flags &= !(task_flag::SCRIPT_PENDING | task_flag::SCRIPT_TRUSTED);
        }
        copy_state(next, cur);
        let _ = TASKS.insert(&child, &*record, 0);
    }
}

/// `task_free`: the record goes with the task.
#[inline(always)]
pub fn on_free(task: u64) {
    let _ = TASKS.remove(&task);
}

/// Reads the image behind `bprm->file`. False if anything could not be read.
#[inline(never)]
fn read_image(bprm: u64, out: &mut Image) -> bool {
    let Some(file) = ptr_field(bprm, &off::OFF_BINPRM_FILE) else { return false };
    let Some(inode) = ptr_field(file, &off::OFF_FILE_F_INODE) else { return false };
    let Some((dev, ino)) = identity(inode) else { return false };
    out.id = file_id(inode, dev, ino);
    let uid = u32_at(inode + get(&off::OFF_INODE_I_UID));
    let mode = u32_at(inode + get(&off::OFF_INODE_I_MODE));
    let nlink = u32_at(inode + get(&off::OFF_INODE_I_NLINK));
    let (Some(uid), Some(mode), Some(nlink)) = (uid, mode, nlink) else { return false };
    let key = ExecKey::new(dev, ino);
    out.flags = 0;
    out.trusted = false;
    if let Some(listed) = TRUSTED_EXEC.get_ptr(&key) {
        // SAFETY: the pointer comes from a map lookup, valid for this program run.
        let (flags, generation) = unsafe { ((*listed).flags, (*listed).generation) };
        out.flags = flags;
        // Defence in depth against a stale map (ADR 0007 section 2): the kernel re-checks
        // that the file is root's, closed to group and others, still has a name (a deleted
        // or `memfd` executable has none), and is the generation that was listed, if one was.
        out.trusted = uid == 0
            && (mode & 0o022) == 0
            && nlink > 0
            && (generation == 0 || generation == out.id.generation);
    }
    true
}

/// Is the process an interactive shell the rule trusts: a terminal ancestor, no arguments, and
/// standard input a terminal?
#[inline(always)]
fn interactive(state: *const TaskState, bprm: u64) -> bool {
    // SAFETY: `state` points into a map value.
    let (flags, chain) = unsafe { ((*state).flags, (*state).trust) };
    if flags & task_flag::TERMINAL == 0 || chain != trust::TRUSTED {
        return false;
    }
    match u32_at(bprm + get(&off::OFF_BINPRM_ARGC)) {
        Some(1) => kread::stdin_is_tty(current_task()),
        _ => false,
    }
}

/// Applies the chain rule to the image that will actually run (ADR 0007 sections 3 and 4).
#[inline(never)]
fn judge_image(next: *mut TaskState, bprm: u64, image: &Image) {
    // SAFETY: `next` points into a map value for this program run.
    unsafe {
        let pending = (*next).flags & task_flag::SCRIPT_PENDING != 0;
        let script_trusted = (*next).flags & task_flag::SCRIPT_TRUSTED != 0;
        // A task nobody has judged cannot make its children trusted.
        if (*next).trust == trust::UNKNOWN {
            taint(next, culprit_kind::EXECUTABLE, &raw const image.id);
        }
        // The script, if one is waiting, is judged first: the culprit is the script.
        if pending && !script_trusted {
            taint(next, culprit_kind::SCRIPT, &raw const (*next).script);
        }
        if !image.trusted {
            taint(next, culprit_kind::EXECUTABLE, &raw const image.id);
        } else if image.flags & exec_flag::INTERP != 0 && !pending {
            // An interpreter with no script of its own (`bash -c`, `python x.py`, a pipe into
            // `sh`) can run anything; only an interactive shell is trusted.
            if interactive(next, bprm) {
                (*next).flags |= task_flag::INTERACTIVE;
            } else {
                taint(next, culprit_kind::INTERPRETER, &raw const image.id);
            }
        }
        // Only a chain that is still trusted can pass on what a trusted program grants.
        if (*next).trust == trust::TRUSTED {
            if image.flags & exec_flag::TERMINAL != 0 {
                (*next).flags |= task_flag::TERMINAL;
            }
            if image.flags & exec_flag::BROKER != 0 {
                (*next).flags |= task_flag::BROKER;
            }
            if image.flags & exec_flag::PACMAN != 0 {
                (*next).flags |= task_flag::PACMAN;
            }
        }
        // `env` hands the script it was started for to its next exec; everything else
        // consumes it.
        if !(pending && image.trusted && image.flags & exec_flag::TRAMPOLINE != 0) {
            (*next).flags &= !(task_flag::SCRIPT_PENDING | task_flag::SCRIPT_TRUSTED);
        }
    }
}

/// `bprm_check_security`: one stage of an exec. For `#!/bin/sh` the first stage has the script
/// as `bprm->file`, the second the interpreter, told apart by `bprm->interp` (which the script
/// handler repoints) differing from `bprm->filename`.
#[inline(never)]
pub fn on_check(bprm: u64) {
    let record = current_record();
    if record.is_null() {
        return;
    }
    let interp = u64_at(bprm + get(&off::OFF_BINPRM_INTERP));
    let filename = u64_at(bprm + get(&off::OFF_BINPRM_FILENAME));
    let later_stage = match (interp, filename) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    };
    // SAFETY: `record` is a live map value for this program run.
    let next = unsafe { &raw mut (*record).next };
    if !later_stage {
        // SAFETY: as above.
        copy_state(next, unsafe { &raw const (*record).cur });
    }
    let mut image = Image { id: FileId::default(), flags: 0, trusted: false };
    if !read_image(bprm, &mut image) {
        // Cannot tell what is being run: fail closed.
        taint(next, culprit_kind::EXECUTABLE, &raw const image.id);
        return;
    }
    let mut magic = [0u8; 2];
    // SAFETY: the helper copies `magic.len()` bytes from the kernel's `bprm->buf`; a bad
    // address is an `Err`.
    let read = unsafe {
        aya_ebpf::helpers::bpf_probe_read_kernel_buf(
            (bprm + get(&off::OFF_BINPRM_BUF)) as *const u8,
            &mut magic,
        )
    };
    if !later_stage && read.is_ok() && magic == *b"#!" {
        // The script stage: remember the script; the interpreter stage judges it.
        // SAFETY: `next` points into a map value.
        unsafe {
            copy_id(&raw mut (*next).script, &raw const image.id);
            (*next).flags &= !task_flag::SCRIPT_TRUSTED;
            (*next).flags |= task_flag::SCRIPT_PENDING;
            if image.trusted {
                (*next).flags |= task_flag::SCRIPT_TRUSTED;
            }
        }
        return;
    }
    judge_image(next, bprm, &image);
}

/// `bprm_committed_creds`: the exec happened; the state computed for it is now the task's.
#[inline(never)]
pub fn on_commit() {
    let record = current_record();
    if !record.is_null() {
        // SAFETY: `record` is a live map value for this program run.
        copy_state(unsafe { &raw mut (*record).cur }, unsafe { &raw const (*record).next });
    }
}

/// Taints the record of `task` with the tracer's culprit.
#[inline(always)]
fn taint_target(task: u64, culprit: *const FileId, kind: u8) {
    let Some(target) = TASKS.get_ptr_mut(&task) else { return };
    // SAFETY: `target` is a live map value for this program run.
    unsafe {
        taint(&raw mut (*target).cur, kind, culprit);
        taint(&raw mut (*target).next, kind, culprit);
        (*target).cur.flags |= task_flag::TAINTED;
        (*target).next.flags |= task_flag::TAINTED;
    }
}

/// `ptrace_access_check`: something that is not trusted reaching into another process (ptrace,
/// `/proc/<pid>/mem`, `process_vm_writev`) makes the target untrusted, along with the other
/// threads of its process (ADR 0007 case 23).
#[inline(never)]
pub fn on_ptrace(child: u64, mode: u32) {
    if mode & PTRACE_MODE_ATTACH == 0 {
        return;
    }
    let me = current_task();
    if child == me {
        return;
    }
    let tracer = current_record();
    let mut culprit = FileId::default();
    let mut kind = culprit_kind::EXECUTABLE;
    if tracer.is_null() {
        culprit = kread::current_exe(me);
    } else {
        // SAFETY: `tracer` is a live map value for this program run.
        unsafe {
            if (*tracer).cur.trust == trust::TRUSTED && (*tracer).cur.flags & task_flag::TAINTED == 0
            {
                return;
            }
            if (*tracer).cur.culprit_kind == culprit_kind::NONE {
                culprit = kread::current_exe(me);
            } else {
                copy_id(&raw mut culprit, &raw const (*tracer).cur.culprit);
                kind = (*tracer).cur.culprit_kind;
            }
        }
    }
    taint_target(child, &raw const culprit, kind);
    if let Some(leader) = ptr_field(child, &off::OFF_TASK_STRUCT_GROUP_LEADER)
        && leader != child
    {
        taint_target(leader, &raw const culprit, kind);
    }
}

/// How a write by the current task stands, for the decision. The low byte is the answer
/// ([`ALLOW_TRUSTED`], [`ALLOW_PACMAN`] or zero for "not allowed by trust"), the next byte the
/// `culprit_kind` to report. `culprit` is filled in when the answer is not [`ALLOW_TRUSTED`].
#[inline(never)]
pub fn standing(task: u64, pacman_window: bool, culprit: &mut FileId) -> u32 {
    let record = current_record();
    if record.is_null() {
        *culprit = kread::current_exe(task);
        return u32::from(culprit_kind::EXECUTABLE) << 8;
    }
    // SAFETY: `record` is a live map value for this program run.
    let (mut chain, mut flags) = unsafe { ((*record).cur.trust, (*record).cur.flags) };
    // The state's owner: this task, or its thread-group leader if that was tainted after this
    // thread was created.
    // SAFETY: `record` is a live map value for this program run.
    let mut owner: *const TaskState = unsafe { &raw const (*record).cur };
    if flags & task_flag::TAINTED == 0
        && let Some(leader) = ptr_field(task, &off::OFF_TASK_STRUCT_GROUP_LEADER)
        && leader != task
        && let Some(other) = TASKS.get_ptr(&leader)
    {
        // SAFETY: `other` is a live map value for this program run.
        unsafe {
            if (*other).cur.flags & task_flag::TAINTED != 0 {
                flags |= task_flag::TAINTED;
                owner = &raw const (*other).cur;
            }
        }
    }
    if flags & task_flag::TAINTED != 0 {
        chain = trust::UNTRUSTED;
    }
    // Kernel threads have no address space and are trusted (ADR 0007 section 3).
    if chain == trust::UNKNOWN && ptr_field(task, &off::OFF_TASK_STRUCT_MM) == Some(0) {
        chain = trust::TRUSTED;
    }
    if chain == trust::TRUSTED {
        return ALLOW_TRUSTED;
    }
    if pacman_window && flags & task_flag::PACMAN != 0 && flags & task_flag::TAINTED == 0 {
        *culprit = kread::current_exe(task);
        return ALLOW_PACMAN | (u32::from(culprit_kind::EXECUTABLE) << 8);
    }
    // SAFETY: `owner` points into a live map value for this program run.
    let recorded = unsafe { (*owner).culprit_kind };
    if recorded == culprit_kind::NONE {
        *culprit = kread::current_exe(task);
        u32::from(culprit_kind::EXECUTABLE) << 8
    } else {
        // SAFETY: as above.
        copy_id(culprit, unsafe { &raw const (*owner).culprit });
        u32::from(recorded) << 8
    }
}

/// [`standing`]: the task is trusted; allow without a report.
pub const ALLOW_TRUSTED: u32 = 1;
/// [`standing`]: the task descends from an open package transaction; allow and report.
pub const ALLOW_PACMAN: u32 = 2;
