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

use crate::kread::{self, Identity, file_id, identity, ptr_field, u32_at, u64_at};
use crate::maps::{EXEC_NAMES, NAME_SCRATCH, SCRATCH, SEED, TASKS, TRUSTED_EXEC};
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

/// Creates the current task's record if it has none. Hooks call this before
/// [`crate::judge::decide`] rather than from inside it: the walk up the parents needs its own
/// stack, and the two together pass the kernel's 512-byte limit.
#[inline(always)]
pub fn ensure_record() {
    let _ = current_record();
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

/// Creates the record of a task that existed before the programs attached: its seed if user
/// space gave it one, otherwise what [`derive`] finds by looking at its parents.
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
    let seed = started.and_then(|s| SEED.get_ptr(&SeedKey::new(tgid, s / NS_PER_TICK)));
    match seed {
        Some(seed) => copy_state(cur, seed),
        None => derive(task, record),
    }
    clear_state(next);
    copy_state(next, cur);
    // SAFETY: as above; the helper copies the value out of the scratch slot.
    let _ = TASKS.insert(&task, unsafe { &*record }, 0);
}

/// How many processes, the task's own included, [`derive`] looks at.
const MAX_ANCESTORS: u32 = 16;

/// What [`derive`] has found so far. It lives in the scratch slot, in the `next` state that is
/// overwritten afterwards: the verifier does not track what is in map memory, so the walk's
/// states do not multiply with every level (on the stack they pass its million-instruction
/// limit).
struct Walk {
    /// [`task_flag`] bits granted by the programs seen.
    flags: *mut u8,
    /// Level of the culprit plus one; zero for none.
    blamed: *mut u32,
    /// Level of an interpreter still waiting for a terminal above it, plus one; zero for none.
    unmet: *mut u32,
    /// Non-zero once the chain was followed to its end.
    done: *mut u32,
    /// The waiting interpreter.
    waiting: *mut FileId,
}

/// Volatile, so the compiler keeps these in the map and not in registers.
#[inline(always)]
fn load<T: Copy>(at: *const T) -> T {
    // SAFETY: every `Walk` pointer points into the live scratch slot.
    unsafe { core::ptr::read_volatile(at) }
}

/// See [`load`].
#[inline(always)]
fn store<T>(at: *mut T, value: T) {
    // SAFETY: as [`load`].
    unsafe { core::ptr::write_volatile(at, value) }
}

#[inline(always)]
fn walk_of(record: *mut TaskRecord) -> Walk {
    // SAFETY: `record` is this CPU's scratch slot, a live map value for this program run.
    unsafe {
        Walk {
            flags: &raw mut (*record).next.flags,
            blamed: &raw mut (*record).next.pad2,
            unmet: &raw mut (*record).next.culprit.ctime_nsec,
            done: &raw mut (*record).next.culprit.pad,
            waiting: &raw mut (*record).next.script,
        }
    }
}

/// The chain rule for a process nobody watched being started (ADR 0007 section 7 and the
/// addendum for #68): each program from this one up to the first process must be in the
/// trusted set. An interpreter (what it is running cannot be told) counts only with a
/// terminal on standard input and a terminal program above it. A parent that already has a
/// record stands for everything above it. A chain that cannot be followed to its end is not
/// trusted. The culprit is the untrusted program nearest the root, as at exec.
///
/// Parents that have exited are not seen: their children were handed to another process.
///
/// `record` is the scratch slot: the answer is built in `cur`.
#[inline(never)]
fn derive(task: u64, record: *mut TaskRecord) {
    let walk = walk_of(record);
    // The slot is reused, and copying a state leaves these alone: what an earlier walk on this
    // CPU found must not count for this one. `flags` and `waiting` are cleared by the caller.
    store(walk.blamed, 0);
    store(walk.unmet, 0);
    store(walk.done, 0);
    let mut at = task;
    for level in 0..MAX_ANCESTORS {
        at = step(at, record, level);
        if at == 0 {
            break;
        }
    }
    // SAFETY: `record` is this CPU's scratch slot, a live map value for this program run.
    let cur = unsafe { &raw mut (*record).cur };
    let unmet = load(walk.unmet);
    let mut blamed = load(walk.blamed);
    if unmet > blamed {
        blamed = unmet;
        // SAFETY: `cur` and `walk.waiting` point into the scratch slot.
        unsafe {
            (*cur).culprit_kind = culprit_kind::INTERPRETER;
            copy_id(&raw mut (*cur).culprit, walk.waiting);
        }
    }
    let flags = load(walk.flags);
    // SAFETY: `cur` points into the scratch slot.
    unsafe {
        if blamed != 0 {
            (*cur).trust = trust::UNTRUSTED;
            (*cur).flags = flags & task_flag::TAINTED;
        } else if load(walk.done) != 0 {
            (*cur).trust = trust::TRUSTED;
            (*cur).flags = flags;
        }
        // Otherwise unknown, which the decision treats as untrusted.
    }
}

/// Looks at one process of the chain and returns its parent, or zero to stop.
#[inline(never)]
fn step(at: u64, record: *mut TaskRecord, level: u32) -> u64 {
    let walk = walk_of(record);
    let Some(leader) = ptr_field(at, &off::OFF_TASK_STRUCT_GROUP_LEADER) else { return 0 };
    // No address space: a kernel thread, which is where every chain starts.
    if ptr_field(leader, &off::OFF_TASK_STRUCT_MM) == Some(0) {
        store(walk.done, 1);
        return 0;
    }
    if level > 0
        && let Some(known) = TASKS.get_ptr(&leader)
        && inherit(record, &walk, known, level)
    {
        return 0;
    }
    let mut image = Image { id: FileId::default(), flags: 0, trusted: false };
    if !read_exe(leader, &mut image) {
        return 0;
    }
    let mut flags = load(walk.flags);
    if image.flags & exec_flag::TERMINAL != 0 {
        flags |= task_flag::TERMINAL;
        store(walk.unmet, 0);
    }
    // Being a broker is about the program a process runs, not what its parents run.
    if level == 0 && image.flags & exec_flag::BROKER != 0 {
        flags |= task_flag::BROKER;
    }
    if image.flags & exec_flag::PACMAN != 0 {
        flags |= task_flag::PACMAN;
    }
    let interpreter = image.flags & exec_flag::INTERP != 0;
    if !image.trusted || (interpreter && !kread::stdin_is_tty(leader)) {
        let kind = if image.trusted {
            culprit_kind::INTERPRETER
        } else {
            culprit_kind::EXECUTABLE
        };
        store(walk.blamed, level + 1);
        // SAFETY: `record` is a live map value for this program run.
        unsafe {
            (*record).cur.culprit_kind = kind;
            copy_id(&raw mut (*record).cur.culprit, &raw const image.id);
        }
    } else if interpreter {
        if level == 0 {
            flags |= task_flag::INTERACTIVE;
        }
        store(walk.unmet, level + 1);
        copy_id(walk.waiting, &raw const image.id);
    }
    store(walk.flags, flags);
    ptr_field(leader, &off::OFF_TASK_STRUCT_REAL_PARENT).unwrap_or(0)
}

/// Takes over what an already recorded parent says. False if it says nothing (unknown).
#[inline(never)]
fn inherit(record: *mut TaskRecord, walk: &Walk, known: *const TaskRecord, level: u32) -> bool {
    // SAFETY: `known` is a live map value for this program run.
    let state = unsafe { &raw const (*known).cur };
    let (chain, theirs, kind) =
        // SAFETY: as above.
        unsafe { ((*state).trust, (*state).flags, (*state).culprit_kind) };
    if chain == trust::UNTRUSTED {
        store(walk.blamed, level + 1);
        store(walk.flags, load(walk.flags) | (theirs & task_flag::TAINTED));
        // SAFETY: `record` and `state` point into live map values.
        unsafe {
            (*record).cur.culprit_kind = kind;
            copy_id(&raw mut (*record).cur.culprit, &raw const (*state).culprit);
        }
    } else if chain == trust::TRUSTED {
        let granted = theirs & (task_flag::TERMINAL | task_flag::PACMAN);
        if theirs & task_flag::TERMINAL != 0 {
            store(walk.unmet, 0);
        }
        store(walk.flags, load(walk.flags) | granted);
    } else {
        return false;
    }
    store(walk.done, 1);
    true
}

/// Reads the program `task` is running. False if it cannot be read.
#[inline(never)]
fn read_exe(task: u64, out: &mut Image) -> bool {
    let inode = ptr_field(task, &off::OFF_TASK_STRUCT_MM)
        .and_then(|mm| ptr_field(mm, &off::OFF_MM_STRUCT_EXE_FILE))
        .and_then(|file| ptr_field(file, &off::OFF_FILE_F_INODE));
    match inode {
        Some(inode) => read_inode(inode, out),
        None => false,
    }
}

/// Whether the program in `inode` is trusted, and with what flags (ADR 0007 section 2).
#[inline(never)]
fn read_inode(inode: u64, out: &mut Image) -> bool {
    let Some(Identity { dev, ino, .. }) = identity(inode) else {
        return false;
    };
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

/// This CPU's scratch record, or null. New records are built here and copied into `TASKS`: a
/// record on the stack would push the deepest call chain past the verifier's 512-byte limit.
#[inline(always)]
fn scratch() -> *mut TaskRecord {
    match SCRATCH.get_ptr_mut(0) {
        Some(slot) => slot,
        None => core::ptr::null_mut(),
    }
}

/// Sets `state` to unknown, with no flags, culprit or script. Padding keeps what was there.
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
    read_inode(inode, out)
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
        // Being a broker is about the image that runs: `systemd` starts nearly everything.
        (*next).flags &= !task_flag::BROKER;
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
    // Zero for a failed read, not an `Option`: the compiler may leave the payload of a `None`
    // undefined and still compare it, which the verifier rejects.
    let interp = u64_at(bprm + get(&off::OFF_BINPRM_INTERP)).unwrap_or(0);
    let filename = u64_at(bprm + get(&off::OFF_BINPRM_FILENAME)).unwrap_or(0);
    let later_stage = interp != 0 && filename != 0 && interp != filename;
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
    // Whatever may be named in an event is named now; at a write it may have exited. That is
    // any program: a trusted one is stopped at a critical file. In the second stage of a
    // script `filename` still names the script, and `interp` names this image.
    remember_name(&raw const image.id, if later_stage { interp } else { filename });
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

/// Keeps the path at `at` as the name of the program `id`.
#[inline(never)]
fn remember_name(id: *const FileId, at: u64) {
    if at == 0 {
        return;
    }
    let Some(slot) = NAME_SCRATCH.get_ptr_mut(0) else { return };
    // SAFETY: this CPU's slot, a live map value for this program run.
    let buf = unsafe { &mut *slot };
    // SAFETY: the helper copies at most `buf.len()` bytes and stops at the NUL; a bad address
    // is an `Err`.
    if unsafe { aya_ebpf::helpers::bpf_probe_read_kernel_str_bytes(at as *const u8, buf) }.is_err()
    {
        return;
    }
    // SAFETY: `id` points at a live `FileId`.
    let key = unsafe { ExecKey::new((*id).dev, (*id).ino) };
    let _ = EXEC_NAMES.insert(&key, &*buf, 0);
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
///
/// A `critical` location is for the package manager alone: there a trusted chain is not enough.
/// Refusing it reports the writing program with [`culprit_kind::NONE`], which nothing else does.
#[inline(never)]
pub fn standing(task: u64, pacman_window: bool, critical: bool, culprit: &mut FileId) -> u32 {
    let record: *const TaskRecord = match TASKS.get_ptr(&task) {
        Some(found) => found,
        None => core::ptr::null(),
    };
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
    let kernel_thread = ptr_field(task, &off::OFF_TASK_STRUCT_MM) == Some(0);
    if chain == trust::UNKNOWN && kernel_thread {
        chain = trust::TRUSTED;
    }
    if chain == trust::TRUSTED && (!critical || kernel_thread) {
        return ALLOW_TRUSTED;
    }
    if pacman_window && flags & task_flag::PACMAN != 0 && flags & task_flag::TAINTED == 0 {
        *culprit = kread::current_exe(task);
        return ALLOW_PACMAN | (u32::from(culprit_kind::EXECUTABLE) << 8);
    }
    if chain == trust::TRUSTED {
        *culprit = kread::current_exe(task);
        return u32::from(culprit_kind::NONE) << 8;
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

/// Whether the program `task` runs writes on behalf of others (ADR 0007 section 6.2).
#[inline(always)]
pub fn is_broker(task: u64) -> bool {
    match TASKS.get_ptr(&task) {
        // SAFETY: the pointer comes from a map lookup, valid for this program run.
        Some(record) => unsafe { (*record).cur.flags & task_flag::BROKER != 0 },
        None => false,
    }
}

/// [`standing`]: the task is trusted; allow without a report.
pub const ALLOW_TRUSTED: u32 = 1;
/// [`standing`]: the task descends from an open package transaction; allow and report.
pub const ALLOW_PACMAN: u32 = 2;
