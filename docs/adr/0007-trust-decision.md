# 0007 — How the kernel decides who is trusted

## Context

ADR 0003 says a write is trusted only if nothing between it and the login session is an
untrusted interpreter, an unowned binary or an AUR program. ADR 0005 adds brokers (judged on
content), the pacman window (foreign scriptlets reviewed) and failing open. ADR 0006 settled
which hooks exist. None of them says how a BPF program, which cannot wait for user space and
cannot trust `/proc`, reaches that decision. This record does, using only data the kernel
hands the hook. It answers T01 to T04 and T06 of `docs/THREAT-MODEL.md`; T05 (the path list)
stays with the `core-paths` issue.

Kernel fields named below were looked up in the 6.18 kernel's BTF: `linux_binprm` has
`argc`, `buf`, `file`, `interp`, `p`; `inode` has `i_ino`, `i_generation`, `i_rdev`, the
ctime pair `i_ctime_sec` and `i_ctime_nsec`; `file` has `f_inode`, `f_mode`, `f_flags`.
Whether each can be read from each hook is part of the verification in section 9.

## Decision

### 1. Trust is a property of a task, set at exec and inherited

Each task has a small record in a task-local-storage map (`task_state`), created at
`task_alloc` as a copy of the parent's and updated at exec. The decision at a write hook
reads that record; it never walks parents or reads `/proc`.

```
struct task_state {
    u8  trust;                 // 0 unknown, 1 trusted, 2 untrusted
    u8  flags;                 // PACMAN | BROKER | TERMINAL | INTERACTIVE | SCRIPT_PENDING | SCRIPT_TRUSTED
    u16 culprit_kind;          // 0 none, 1 executable, 2 script, 3 interpreter without a script
    struct file_id culprit;    // first untrusted program in the chain (see section 5)
    struct file_id script;     // shebang script seen at the first exec stage, if SCRIPT_PENDING
}
struct file_id { u32 dev; u64 ino; u32 gen; i64 ctime_sec; u32 ctime_nsec; u64 size; }  // 40 bytes
```

(`file_id` is 40 bytes with padding, so a task record is about 100 bytes; a few thousand
tasks cost well under 1 MB.)

Consequences of storing it on the task:

- **T02:** names (`comm`, `argv[0]`) are never consulted. A parent that exits changes
  nothing, because the child already carries the state, and a reused PID is a different
  `task_struct`.
- Everything that exists before the programs attach has no record. `trust == 0` (unknown)
  is treated as **untrusted for the blocked and critical tiers** (fail closed, section 8),
  and `phylaxd` seeds the real values before enforcing (section 7).
- Threads created by `io_uring` workers are tasks created through `copy_process`, so they
  inherit through `task_alloc`; the bypass suite checks this.

### 2. What makes an executable trusted

An executable is trusted when **all** of these hold at the moment of exec (`bprm_check_security`):

1. its identity `(s_dev, i_ino, i_generation)` is in the map `trusted_exec`, which only
   `phylaxd` fills, with files from **sync-repository** packages that `pm-verify` found
   unmodified (foreign packages and unowned files are never added);
2. the inode is owned by root and not writable by group or others (`i_uid == 0` and
   `i_mode & 022 == 0`), checked again by the kernel as defence in depth against a stale map;
3. it still has a name (`i_nlink > 0`). A deleted or `memfd` executable is untrusted (T02);
   a `memfd` is also absent from the map because it lives on `shmem`.

The generation number matters: after a package is removed its inode number can be reused by
a file the user creates on the same filesystem. Entries for removed files are deleted after
every pacman transaction, and the root-ownership test stops a user-created file from
matching a stale entry in the meantime.

`trusted_exec` value flags: `INTERP` (shell or interpreter), `TRAMPOLINE` (`env`), `BROKER`,
`TERMINAL` (terminal emulators and session launchers), `PACMAN`. Sizes: a desktop has
15,000 to 40,000 such files; at roughly 64 bytes per entry that is 1 to 3 MB, charged to the
daemon's cgroup. `phylaxd` updates the map by difference, never by clearing it.

The flag lists are defaults shipped in `phylax-core` and extendable in the configuration
(`[trust] interpreters`, `terminals`, `brokers`); `phylaxd` resolves them to inodes from the
package database, so the kernel never sees a path.

### 3. The chain rule, at exec

`new.trust = trusted` only if the task's current state is trusted **and** the new image is
trusted; otherwise `untrusted`. The first untrusted program becomes the *culprit* and is kept
as the chain continues, so a refusal is attributed to the program the user actually ran, not
to the `cp` or `bash` it launched. An untrusted program that launches a trusted one stays
untrusted (malware running `cp`), and a trusted program that launches an untrusted one turns
untrusted (a launcher starting a downloaded executable).

Roots: PID 1 and kernel threads are trusted; everything else gets its state from the chain,
which for a desktop session means from `systemd` and the display manager, both package-owned.

### 4. Scripts and interpreters (T03)

`bprm_check_security` runs once per stage of an exec: for `#!/bin/sh` the first call has
`bprm->file` = the script, the second has it = `/bin/sh`. The program reads the first two
bytes of `bprm->buf`; `#!` means "script stage".

| Situation | Decision |
| --- | --- |
| Shebang script, script and interpreter both trusted | trusted |
| Shebang script that is not in `trusted_exec` (a downloaded `install.sh`) | untrusted; culprit is the **script** (kind 2) |
| `env` trampoline (`#!/usr/bin/env python3`) | `env` carries the pending script identity to its next exec, so the script is judged as above; `env python3 x.py` typed directly has no pending script and falls to the next row |
| Interpreter run directly (`bash -c`, `python x.py`, `perl -e`, `curl \| sh`) | untrusted; culprit is the interpreter (kind 3) |
| Interactive shell: interpreter with `argc == 1`, standard input a terminal, and the task's `TERMINAL` flag set (inherited from a terminal emulator, `login`, `sshd`, `sudo`, `su`, `tmux`) | trusted, flag `INTERACTIVE` |

The kernel cannot see which file `python x.py` will read, so such scripts are untrusted even
when package-owned (for example `python3 /usr/lib/foo/setup.py`). That is deliberate:
trusting "python" is trusting every Python script. Two consequences: a script run this way
can be allowed **once** but never "always" (the always-rule would name the interpreter), and
the cost shows up as occasional prompts, measured in audit mode (section 7) before
enforcing. Reading argv from the new image to resolve a script argument is a possible later
refinement (section 9) and does not change the model.

The interactive-shell row is a judgement call: without it every command a person types in a
terminal that writes the blocked tier (`sudo nano /etc/ssh/sshd_config`) prompts, and the
tool becomes unusable for administrators. The limit is documented: a command a user types or
pastes into their own terminal is the user's action. Malware cannot use the row, because the
`TERMINAL` flag is only set on a task whose own chain is trusted.

### 5. Allow rules (T06)

An approval creates a rule in `allow`: key `{culprit file_id, watch id}`, value
`{uid, uses_left, expires_ns}`. The culprit identity includes the file's **ctime** and size,
which a user cannot set; any in-place modification, rename or new hard link changes the
ctime, so the rule stops matching and the user is asked again. A replaced file has a new
inode and never matched. `phylaxd` also stores path, BLAKE3 and owner in the database when
the rule is created (it refuses to create it if the ctime moves while hashing) and checks
the hash again when it handles an event, because the kernel match is a proxy.

- "Allow once": `uses_left = 1`, short expiry (5 minutes). The kernel decrements atomically.
- "Always allow this app here": no expiry, scoped to one watched location, never offered when
  the culprit is an interpreter without a script (kind 3).
- Rules for in-place changed programs vanish on their own; `phylaxd` deletes dead entries.

### 6. Which writes the hooks judge, and the decision

The hook set is ADR 0006's. The decision procedure is the same for each:

```
decide(hook, target):
  if config.mode == OFF: allow
  watch = lookup(target)  // identity of the file, or of its directory and up to 8 parents; ancestors too
  if none or watch.tier is not BLOCKED/CRITICAL: allow           // alert tier is user space only
  st = task_state(current)
  if st.flags & PACMAN and txn.open and txn not expired: allow + event(pacman-write)
  if watch.critical: st.trust is treated as untrusted               // only pacman may write these
  if st.trust == trusted:
       if st.flags & BROKER: return broker(hook, st, target)        // section 6.2
       allow
  if allow rule matches (st.culprit, watch, uid, ctime): consume, allow + event(allowed)
  event(refused); return config.mode == AUDIT ? allow : -EPERM
```

**Critical** is a flag on some blocked entries (`ld.so.preload`, `sudoers`, `sudoers.d`,
`pam.d`, `sshd_config*`): ADR 0003 says they are blocked unless pacman writes them, so even
a trusted program (`visudo`, an editor under `sudo`) is refused and asks for approval.

**Watch map.** `watch` is a hash from `(s_dev, i_ino)` to `{tier, critical, kind}` with
`kind` one of `FILE`, `DIR`, `ANCESTOR`. It holds every watched file and directory and every
**existing ancestor directory** of a watched path, so renaming or removing `~/.config` is a
single lookup (T04). `missing(parent id, name hash)` lists watched names that do not exist
yet, so `mkdir ~/.config/autostart` by an untrusted task is refused before the directory is
enrolled. `phylaxd` fills both and keeps them current from inotify on the parents.
Size: under 4,096 entries per machine; one hash lookup, plus a bounded walk of at most 8
parents for files inside a watched directory.

#### 6.1 The bypass table (T04; input to the bypass suite)

| Technique | Hook that stops it | Notes |
| --- | --- | --- |
| Create a file or directory in a watched directory | `inode_create`, `inode_mkdir`, `inode_mknod`, `inode_symlink` | parent identity |
| Open an existing watched file for write, append or truncate | `file_open` (`f_mode` write bit) | |
| Write through an fd opened **before** the programs attached or before the file was watched | `file_permission` with the write bit | the only hook on the per-write path; its cost is a budget item (section 9) |
| `truncate` / `ftruncate` | `path_truncate`, `file_truncate`, `inode_setattr` (size) | |
| `chmod`, `chown`, timestamps | `inode_setattr` | making a dropped script executable |
| xattrs and ACLs, `setcap` | `inode_setxattr`, `inode_removexattr`, `inode_set_acl`, `inode_remove_acl` | |
| Rename into, out of, or over a watched path; `RENAME_EXCHANGE` | `inode_rename`, both directions | |
| Rename or remove an **ancestor** (`mv ~/.config ~/.config.old`, then recreate) | `inode_rename`, `inode_unlink`, `inode_rmdir` on `ANCESTOR` entries | |
| Hard link into a watched directory | `inode_link` (new directory) | the link source is already protected: identity is by inode, so a write through any name is the same `file_open` |
| Symlink planted in a watched directory, or over a watched directory | `inode_symlink`, and the rename/unlink of the directory | |
| `O_TMPFILE`, then `linkat` through `/proc/self/fd` | `inode_link` | `inode_tmpfile` cannot be attached (ADR 0006) |
| Write by another path to the same inode (bind mount, `/proc/self/fd`, other mount namespace) | identity is `(s_dev, i_ino)`, not a path | |
| Mount over a watched directory | `sb_mount`, `move_mount` | refused for untrusted tasks |
| `io_uring` | same VFS hooks; workers inherit state | tested, not assumed |
| Trusted process hijacked with `ptrace`, `process_vm_writev`, `/proc/<pid>/mem`, `pidfd_getfd` | `ptrace_access_check`: an untrusted task touching a trusted one turns the target **untrusted** (allowed, so debuggers still work) | new threat T36 |
| Untrusted library loaded into a trusted process (`LD_PRELOAD`, plug-ins) | not covered in M1; `mmap_file` is attachable | new threat T37, open |
| Trusted program tricked into following an attacker's symlink (confused deputy) | not covered; `protected_symlinks` helps in sticky directories | new threat T38, open |

#### 6.2 Brokers (T01)

A task that is trusted and carries `BROKER` (the systemd system and user managers, `crontab`,
`xdg-desktop-portal` and its backends, `dconf-service`, Plasma's autostart services; the
default list is finalised against real traffic in audit mode) writes on behalf of others, so
its chain says nothing about the requester. A broker whose chain is untrusted is refused like
any untrusted task (a `crontab` run from a downloaded script). Otherwise:

- **In the kernel, for symlinks.** `systemctl link` and `enable` make a symlink in a watched
  unit directory. `inode_symlink` receives the target string. It is accepted only if it is an
  absolute path with no `..` segment that begins with `/usr/lib/systemd/`, `/usr/share/`,
  `/lib/systemd/` or is `/dev/null`. Those trees are root-owned, so a non-root attacker
  cannot place a unit there; the kernel does not need to resolve the string to a package.
  `systemctl --user link /tmp/x.service` is refused here, before the entry exists.
- **In user space, for everything else.** A broker's other writes (a crontab file, an
  autostart `.desktop` from a portal) are allowed and reported (`broker-write`). `phylaxd`
  reads the new file with the safe parsers, checks that the program it would run is
  package-owned and from a sync repository, and asks `phylax-actiond` to revert at once if
  not. The target is a revert within one second. The exposure is bounded by when the entry
  takes effect: a cron line at the next minute, an autostart entry at the next login. The
  M1 tests measure this latency (T01).

Tracing the D-Bus requester is deferred after M1 as ADR 0005 says.

### 7. Start-up, updates and the pacman window

- **Order (so a restart does not lock the user out):** create maps; fill `watch`, `missing`
  and `trusted_exec`; attach with `config.mode = AUDIT`; **seed** `task_state` for every
  existing process; rescan until no task is unknown; then set `ENFORCE`. Seeding computes
  the same chain rule from `/proc/<pid>/exe` and the parent links using one Rust function.
  The function is exercised by the same table of cases (Appendix) as the kernel tests, so the
  two cannot drift. Task storage is written from user space through a pidfd.
- **Audit mode** records what would be refused without refusing. It is how rollout is
  measured (false positives) and is a documented operating mode.
- **New installs start in audit mode for seven days** (`[protection] initial_audit_days = 7`).
  Posture shows amber ("observing, not blocking yet") and `phylax status` says `audit`. At the
  end, `phylax-notify` offers "Turn on blocking" with the count and a short list of what
  would have been refused; it never switches on by itself, because a silent change from
  "nothing is blocked" to "things are blocked" is the worst first surprise. An administrator
  can enable blocking earlier (`phylax protect enable`), or set the days to 0. Upgrades from
  a version without blocking behave like new installs.
- **pacman:** a task with `PACMAN` is an exec of `pacman` by a **trusted** chain; the flag is
  inherited by every descendant whatever they exec. While `txn.open` (set by `phylaxd` after
  the T09 checks) and before `txn.expires_ns`, writes by `PACMAN` tasks are allowed and
  reported. User space decides afterwards (ADR 0005 decision 1): files listed in the package
  and sync-repository scriptlets are accepted; a foreign package's side effects are
  reverted and reviewed (T10). Outside the window, `PACMAN` tasks are judged like any other.
  An untrusted chain that runs `pacman` never gets the flag.
- **After each transaction** `phylaxd` adds new executables to `trusted_exec`, removes entries
  for removed files, and refreshes `watch`.

### 8. Failure behaviour

| Failure | Behaviour |
| --- | --- |
| Not a watched identity | allow (nothing to decide) |
| Task has no record, or storage cannot be allocated | untrusted for blocked and critical tiers: refuse, raise an event |
| `trusted_exec` miss | the program is untrusted |
| Ring buffer full | still refuse; count the drop in a per-CPU counter (T17) |
| Repeated attempts by one culprit on one location | one event per second per `(culprit, location)` through a small LRU map, with a counter (T17, T19) |
| Daemon stops or crashes | the programs detach; protection lapses until restart (T08, ADR 0005) |
| Any decision problem during seeding or upgrade | mode `AUDIT`, never a half-enforced state |

The tiers differ only in the unknown case: the alert tier is never decided in the kernel.

## Consequences

- `crates/phylax-bpf` gets these maps: `watch`, `missing`, `trusted_exec`, `task_state`,
  `allow`, a small `txn`/`config` array, the ring buffer, the `recent` LRU and a drop counter. The issues for
  hooks, trust, loader and events are written from sections 1 to 8.
- `phylax-core` needs a `Critical` flag on blocked paths (the `core-paths` issue) and a
  shared, pure `trust` function used by seeding and tests.
- **T02, T03, T06** move to Planned with a mechanism; **T04** has its table; **T01** has the
  two-stage broker design; **T05** stays open. New threats T36 to T38 are added.
- Prompts will appear for: scripts run through an interpreter, downloaded programs, and
  `Critical` paths edited by hand. Audit mode on the owner's machine decides whether the
  default lists need tuning before M1 exits.
- Interactive shells being trusted is the largest gap in return for usability; a hijacked
  terminal session is out of scope (a same-user attacker typing into the user's terminal can
  already do anything the user can).

## Status

Proposed. The owner accepted all six points at issue (shells, interpreter scripts, fail
closed with audit-first start-up, critical paths, two-stage brokers, T37 and T38 left open)
on 13 December 2026, with the audit-only first week added; the owner makes it final by
merging.

## 9. To verify in the issues that implement this

Each item is a gate in the named issue, with a test.

1. Reading `bprm->buf`, `bprm->argc`, stdin's character-device number and `i_generation`
   from `bprm_check_security`, and writing task storage in `task_alloc` and
   `bprm_committed_creds` (issue `bpf-trust`). If `argc` cannot be used, the interactive-shell
   row narrows or falls back to untrusted.
2. `i_generation` is stable and unique enough on ext4, btrfs and xfs (the filesystems CachyOS
   offers); where it is not, the file's ctime is part of the key for executables too.
3. Cost of `file_permission` on writes and of the 8-parent walk against the 2% budget from
   ADR 0006 (issue `bpf-hooks`).
4. The default broker, terminal and interpreter lists, tuned against audit-mode traffic
   (issues `brokers`, `exit-m1`).
5. Whether `bprm->p` can be read to resolve a script argument safely; only a refinement.
6. Which hooks are sleepable on the target kernels, where it affects reading user memory.

## Appendix — the cases both implementations must pass

The same table drives the Rust function and the kernel tests (task states as `T`/`U`).

| # | Chain (left starts first) | Write target | Expected |
| --- | --- | --- | --- |
| 1 | init → desktop session → editor (package ELF) | `~/.config/autostart/x.desktop` | allow |
| 2 | init → session → `~/Downloads/app` (unowned ELF) | same | refuse, culprit `app` |
| 3 | init → session → `~/Downloads/app` → `cp` | same | refuse, culprit `app` (not `cp`) |
| 4 | init → session → terminal → interactive `bash` (argc 1, tty) | same | allow |
| 5 | as 4 → `curl x \| sh` | same | refuse, culprit `sh` (kind 3) |
| 6 | as 4 → `bash -c '…'` | same | refuse, kind 3 |
| 7 | as 4 → `python3 ~/x.py` | same | refuse, kind 3, allow-once only |
| 8 | as 4 → `./install.sh` (unowned shebang script) | same | refuse, culprit the script (kind 2) |
| 9 | as 4 → `/usr/bin/foo` (package script via `#!/usr/bin/env python3`) | same | allow |
| 10 | untrusted chain → `sudo bash` | same | refuse (`TERMINAL` flag not set) |
| 11 | as 4 → `sudo nano /etc/ssh/sshd_config` | `sshd_config` (critical) | refuse, approval asked |
| 12 | `pacman` (trusted chain), window open → any descendant | any blocked path | allow + report |
| 13 | `pacman` run by an untrusted chain | any blocked path | refuse |
| 14 | `pacman`, window closed | any blocked path | judged normally |
| 15 | systemd user manager (broker, trusted) | symlink to `/tmp/x.service` | refuse in-line |
| 16 | systemd user manager | symlink to `/usr/lib/systemd/user/foo.service` | allow |
| 17 | `crontab` from an untrusted chain | `/var/spool/cron/user` | refuse |
| 18 | `crontab` from a trusted terminal, command not package-owned | same | allow, reported, reverted |
| 19 | `app` allowed always, then `app` modified in place | its allowed location | refuse (ctime changed) |
| 20 | `app` allowed once, two attempts | its allowed location | first allow, second refuse |
| 21 | process started before the programs attached, not yet seeded | any blocked path | refuse (unknown), then correct after seeding |
| 22 | unlinked trusted executable run through `/proc/self/fd` or `memfd` | any blocked path | refuse |
| 23 | untrusted task `ptrace`s a trusted editor, which then writes | any blocked path | refuse (target tainted) |

## Addendum (18 December 2026) — how the `bpf-trust` issue (#67) implements this

The gates in section 9 item 1 pass on kernel 6.18: `linux_binprm.buf`, `argc`, `file`, `interp`
and `filename`, `task_struct.files`, `start_boottime` and `group_leader`, `files_struct.fdt`,
`fdtable.fd` and the inode's `i_mode`, `i_rdev`, `i_nlink`, `i_uid` and `i_generation` all
resolve from BTF and are read with `bpf_probe_read_kernel`. Where the implementation differs
from the text above:

1. **The task record lives in a hash map, not task-local storage.** `aya` cannot declare a
   task-storage map and user space cannot seed one. `TASKS` is keyed by the `task_struct`
   address; `task_alloc` inserts a child with a copy of its parent's state and `task_free`
   deletes it, so a reused address starts empty and a pid never appears in the key (T02 holds
   as before). If the map is full the insert fails and the task has no record, which is
   untrusted for the blocked tier: it fails closed.
2. **Seeding is by `(tgid, start time)`.** A process that existed before the programs attached
   has no record. The `SEED` map, keyed by thread group id and the leader's start time in clock
   ticks (field 22 of `/proc/<pid>/stat`), gives it one the first time it needs a decision. A
   reused pid has a different start time. A record, once made, is never reseeded, so the daemon
   seeds before it leaves audit mode.
3. **Script stages are told apart by `bprm->interp != bprm->filename`.** The script handler
   repoints `interp` at the interpreter, so the second stage of `#!` and of `binfmt_misc` is
   recognised from kernel data alone; the script's identity is kept in the record from the first
   stage (`SCRIPT_PENDING`), and `env` hands it on to its next exec. Nothing stale can be
   mistaken for the second stage of a later exec.
4. **`trusted_exec` is keyed by `(dev, ino)`** with the generation in the value and zero meaning
   "not recorded": user space cannot read `i_generation` without `unsafe`. The kernel checks
   root ownership, `mode & 022 == 0`, a link count above zero and, when recorded, the
   generation. Entries from the package database carry zero.
5. **A tainted process taints all its threads.** `ptrace_access_check` with the attach bit
   (ptrace, `/proc/<pid>/mem`, `process_vm_writev`) by an untrusted task marks the target and its
   thread-group leader `TAINTED`; threads created later inherit the flag, and the decision also
   reads the leader's flag.
6. **Kernel threads** (no address space) with no record are trusted, as section 3 says.
7. **Not covered by tests here:** the interactive-shell row needs a pseudo-terminal, which the
   privileged tests cannot open without `unsafe`; the "not a terminal" half is tested, and the
   positive half is for audit-mode traffic on the owner's machine (section 9 item 4).
8. **The device in every identity is the super block's `s_dev`, taken from `mountinfo`.** On
   btrfs subvolumes, which CachyOS uses for `/` and `/home`, `stat` reports a per-subvolume
   device that the kernel programs never see, so a `trusted_exec` or `watch` entry built from
   `stat` would never match. `phylaxd` maps a path to the device of its mount in
   `/proc/self/mountinfo` (`bpf::devs::Mounts`); found by the privileged tests on the owner's
   machine.

## Addendum (23 December 2026): processes already running are judged in the kernel (#68)

Section 7 has `phylaxd` compute trust for existing processes from `/proc/<pid>/exe` and write it
into the kernel. It cannot: with the capabilities the daemon has, the kernel refuses
`/proc/<pid>/exe` for root's and other users' processes, and the capability that would allow it
(`CAP_SYS_PTRACE`) was rejected by the owner. So the kernel programs do it instead:

1. When a task with no record first needs one, the program walks `real_parent` from it towards
   the first process, at most 16 levels, and requires each program to be in `trusted_exec` with
   the usual owner, mode and link checks. A parent that already has a record stands for all
   above it. A chain that does not end within the limit, or cannot be read, is unknown.
2. What a running interpreter is executing cannot be told. It counts as trusted only with a
   terminal on standard input **and** a terminal program above it. This is stricter than the
   exec rule, which also accepts a trusted script.
3. A parent that exited before the walk is not seen, because its children were handed to
   another process. The `/proc` design had the same gap.
4. `trusted_exec` is filled **before** the programs attach, since a record is never computed
   twice.
5. There is no rescan and no second implementation of the rule in user space. `SEED` still
   overrides the walk and only the privileged tests use it.

## Addendum (24 December 2026): judging again after an upgrade (#68)

A program a package has just installed is listed only after the transaction window closes, so it
can run first: systemd re-executes itself during its own upgrade. It is then recorded as
untrusted, and everything it starts inherits that. After adding programs to `trusted_exec`,
`phylaxd` therefore deletes the records that are untrusted **only** because of one of them:

- the culprit is an executable with the same device, inode, change time and size as a file
  just verified, so a reused inode number does not match;
- the process was not tampered with (`TAINTED`), and the blame is not on a script or an
  interpreter.

The kernel then works the record out again as it does for processes running at start-up (the
addendum of 23 December), from what the process and its parents run now. This loosens "a record
is never computed twice", with these limits:

- A record names only the first untrusted program. If an unlisted program ran **under** one
  that was not yet listed, started something trusted and exited, that second thing is judged by
  what it runs now and can come out trusted. It needs a program to be running unlisted in the
  short time between an installation and the refresh.
- The walk is stricter than the exec rule for interpreters: a shell-script service started in
  that time stays untrusted until it is restarted.


## Addendum (27 December 2026): btrfs subvolumes (#129)

Item 8 above made `s_dev` the device in every identity. That is wrong on btrfs: the subvolumes
of one file system share `s_dev` but number their inodes themselves, so `(s_dev, inode)` names
several files. On the owner's machine `/var/log/wtmp` and `~/.config/autostart` were both inode
262, and a login record was reported as a write to the autostart folder. In enforce mode that
write would have been refused, and a root-owned file could have shared a trusted program's key.

1. **On btrfs the device in an identity is the subvolume's own** (`btrfs_root.anon_dev`), which
   is what `stat` reports. Elsewhere it stays `s_dev`. This covers every map keyed by an
   identity: `WATCH`, `MISSING`, `TRUSTED_EXEC`, `EXEC_NAMES`, `RECENT` and `ALLOW`.
2. **The quick filter (`WATCH_DEVS`) stays on `s_dev`**, so a subvolume created inside a watched
   folder is looked at, and the climb reads the device of each parent.
3. **The offsets come from the kernel's BTF**, or from `/sys/kernel/btf/btrfs` where btrfs is a
   module. The same untrusted-input rules apply to it (T22). If something is mounted from btrfs
   and neither has them, the programs are not loaded and protection is `fallback`.
4. **Not covered:** on a kernel where btrfs is a module that was not loaded when `phylaxd`
   started, a btrfs file system mounted later is not judged by the kernel programs until
   `phylaxd` restarts. Such a system has no btrfs root or home.

## Addendum (29 December 2026): one file, several names

`trusted_exec` is keyed by the file, but the flags come from its names, and one file can have
several (hard links: `fish`, `fish_indent`, `fish_key_reader`). The name listed last used to
win, which dropped `INTERP` from `fish`, so `fish -c` was trusted (T03). The kernel is not told
which name was used, so the names are now combined:

1. **The file is an interpreter if any of its names is.**
2. **It gets `TERMINAL`, `BROKER`, `PACMAN` or `TRAMPOLINE` only if every name gives it.** A
   multi-call binary must not hand one applet's permission to the others. The cost is that a
   program which also has a hard link under an unrecognised name, such as a versioned one,
   loses the permission and is judged more strictly.

## Addendum (1 January 2027): listing programs as pacman installs them (#137)

Judging again after the refresh (the addendum for #68) repairs a record only once the window has
closed. In enforce mode an upgraded program that runs before then is refused; systemd re-executes
itself from its install script. While a window is open, `phylaxd` therefore watches
`/var/log/pacman.log`. pacman writes a package's files, then its record, then its log line, and
only then runs its install script. On each line saying a package was installed, its programs are
checked and listed exactly as at the end of a transaction: a repository package, each file still
as recorded (T10). Processes already running one of them are judged again.

The log is only a hint. A line that lies makes `phylaxd` check an installed package, nothing
more. Early listing only adds; the refresh at the end settles removals.

Limits: nothing makes pacman wait, so a program that runs and writes within the few
milliseconds before it is listed is still refused once. A program a later step replaces is
listed again at the end. A custom `LogFile` in `pacman.conf` is not followed: upgrades are then
listed only at the end.

Rejected: trusting, in the kernel, whatever pacman writes during a window (new rules and no
signature check), and pausing blocking during repository updates (malware already present could
wait for one, T09).


## Addendum (1 January 2027): loading stored approvals (#68)

`phylaxd` reads the stored rules at start and on every refresh (`Reload()` asks for one) and
writes those that still apply into `ALLOW`.

- A rule applies while the program at its path still has the approved BLAKE3 hash. The kernel
  key is that file's identity and the watched location that holds the rule's path, so it covers
  the whole location, as section 5 says.
- The key leaves out the inode generation, which user space cannot read. Device, inode, change
  time and size remain.
- "Allow once" is marked used in the database when it is handed to the kernel, so a reload or a
  restart never gives it twice. If it is then not used within five minutes, or `phylaxd`
  restarts first, the person is asked again.
- An interpreter (by file name) is never allowed "always": the helper refuses it and the loader
  skips it (T06).
- The rule's user is the owner of the file. A write by another user, such as root writing into a
  home folder, does not match and is asked about again.

## Addendum (2 January 2027): `unblock-all` (#68, T07)

The helper checks polkit and calls the daemon's `UnblockAll`, which only the owner of the
helper's bus name may call. The daemon then keeps the kernel programs out of enforce until it
next starts, also if they were still loading when asked. They go to audit, not off: nothing is
refused and writes are still recorded. With no daemon running there is nothing attached, so the
helper reports success. If the daemon cannot do it, the helper says to stop the service.

The block comes back when `phylaxd` starts again, including a restart after a crash.

## Addendum (2 January 2027): brokers, links first (#81, T01)

Section 6.2 is built in two steps. This is the in-kernel one.

- `BROKER` describes the program a task runs and is not inherited. Section 1 copies the record
  to children, and `systemd` starts nearly everything, so an inherited mark would have judged
  most programs as brokers.
- A trusted broker's `symlink` into the blocked tier is judged by its target, as section 6.2
  says. Only brokers with an unbroken trusted chain reach this; others are refused already.
- A broker, like an interpreter, is never allowed "always": the rule would name the broker, and
  so cover whoever asks it.

Consequences: `systemctl enable` or `link` of a unit outside the shipped folders, a local one
in `/etc/systemd/system` or `/usr/local` included, is refused in enforce mode until approved,
also during a pacman window. Not yet built: judging the content of what a broker writes
(a crontab, an autostart entry) and reverting it.
