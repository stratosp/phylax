# 0006 — BPF-LSM hooks, privileges and toolchain

## Context

ADR 0003 decided to block untrusted writes with BPF-LSM and left four things unverified
(`docs/ARCHITECTURE.md` section 8): which hooks cover create, rename, open-for-write and
attribute changes; the minimum capabilities; whether the systemd sandbox still allows
`bpf()`; and how the kernel side is built. This record settles what could be checked in the
agent's cloud sandbox (Ubuntu 24.04, kernel 6.18.44, systemd 255, `bpf` active in
`/sys/kernel/security/lsm`) and lists what still needs a real machine. It feeds the M1
issues for `phylax-bpf`, the loader, and the packaging, and informs ADR 0007 (trust).

**What the sandbox could not do.** Loading any BPF program of type LSM or tracing (even
`return 0`) fails with `EPERM` before the verifier runs, although the process is root with
`CAP_BPF` and `CAP_PERFMON`, the kernel has `CONFIG_BPF_LSM=y`, and socket-filter, kprobe and
tracepoint programs load fine. The kernel reports "locked down from Kernel configuration"
(integrity mode) and is a Firecracker guest; I did not find the cause and did not try to
change the sandbox's settings. The proof of blocking and the capability minimisation were
therefore run by the owner on a real machine (Appendix B, results in Appendix C).

## Decision

### 1. Hooks

Every hook below exists as `bpf_lsm_<name>` in the 6.18 kernel's BTF
(`/sys/kernel/btf/vmlinux`, 280 hooks), which is the list of what a BPF-LSM program can
attach to. Arguments were read from the BTF, not from memory.

| Hook | Arguments | Use |
| --- | --- | --- |
| `file_open` | `file` | open for write (`f_mode & FMODE_WRITE`, `O_TRUNC`); also fires for the temporary file of `O_TMPFILE` |
| `inode_create` | `dir, dentry, mode` | new regular file in a watched directory |
| `inode_mkdir`, `inode_mknod` | `dir, dentry, mode[, dev]` | new directory or special file |
| `inode_symlink` | `dir, dentry, name` | a symlink planted in, or over, a watched location |
| `inode_link` | `old_dentry, dir, new_dentry` | hard link into a watched directory |
| `inode_rename` | `old_dir, old_dentry, new_dir, new_dentry` | move into or out of a watched directory, and rename of an **ancestor** of a watched path (T04): the program walks the dentry's parents (bounded) |
| `inode_unlink`, `inode_rmdir` | `dir, dentry` | removal, including an ancestor |
| `inode_setattr` | `idmap, dentry, iattr` | `chmod`, `chown`, truncate by size (`ia_valid`) |
| `path_truncate`, `file_truncate` | `path` / `file` | `truncate(2)` and `ftruncate(2)` |
| `inode_setxattr`, `inode_removexattr`, `inode_set_acl`, `inode_remove_acl` | `idmap, dentry, name, ...` | xattr and ACL changes |
| `bprm_check_security` | `bprm` | exec: which executable (and, for a script, which interpreter) is about to run |
| `bprm_committed_creds` | `bprm` | exec has committed: the safe place to set the new image's trust |
| `task_alloc` | `task, clone_flags` | `fork` and `clone`: inherit trust |
| `sb_mount`, `move_mount`, `sb_remount`, `sb_umount`, `sb_pivotroot` | | a mount placed over a watched directory hides it; refused for untrusted callers |

Notes:

- The `path_*` hooks (`path_link`, `path_rename`, `path_mkdir` and so on) give a `struct path`
  with the mount, which the `inode_*` hooks lack. They are an alternative, not an addition;
  ADR 0007 picks one set per operation. Use the `inode_*` set by default because it sees
  the same operation however the path was reached (bind mounts, `/proc/self/fd`, `openat`).
- **`inode_tmpfile` is not attachable** on this kernel. An `O_TMPFILE` file is therefore
  invisible until it is linked into a watched directory, at which point `inode_link` fires
  (the `linkat` through `/proc/self/fd`). Appendix B's list and ADR 0007's bypass table
  include this case.
- `security_inode_setattr` runs for `truncate`, so `inode_setattr` and `path_truncate`
  overlap; keep both and test the overlap.
- Match by **dentry and inode identity** (device and inode number, kept in a hash map),
  never by a path string (T04).

### 2. Privileges and systemd sandbox

Verified with `systemd-analyze` 255 here:

- `bpf` belongs to systemd's `@privileged` syscall group, which `phylaxd.service` removes
  (`SystemCallFilter=~@privileged @resources`). The unit must add it back, exactly as it
  already does for `fchown`: `SystemCallFilter=fchown bpf`. Nothing else in `@privileged` is
  needed for loading and attaching (aya uses `bpf()` only, plus reads of
  `/sys/kernel/btf/vmlinux`, which `ProtectKernelTunables=yes` leaves readable).
- With `CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_BPF CAP_PERFMON` and the syscall change,
  `systemd-analyze security` still reports **1.5 OK**, the same as today.
- `MemoryDenyWriteExecute=yes`, `PrivateDevices=yes`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK`
  and `PrivateNetwork=yes` do not conflict with loading BPF: the JIT runs in the kernel.
  `CAP_SYS_RESOURCE` (memlock) is not needed on kernels from 5.11, which account BPF memory
  to the memory cgroup (`MemoryMax=64M` therefore also bounds map memory; measure it).

**Verified on the owner's machine (Appendix C):** `CAP_BPF` + `CAP_PERFMON` (plus
`CAP_DAC_READ_SEARCH`, which the unit already has) are enough to load and attach an LSM
program; without `CAP_PERFMON` the load fails with `-EPERM`; `CAP_SYS_ADMIN` in place of
`CAP_BPF` also works but is not needed, so it must not be granted. The proposed
`CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_BPF CAP_PERFMON` is therefore the minimum.
Loading in a unit under the full sandbox (`MemoryDenyWriteExecute`, the syscall filter and so
on) has not been run yet; the `failopen` issue tests it.

### 3. Toolchain

Built and checked here (nothing installed into the repository):

| Piece | Version | Result |
| --- | --- | --- |
| Rust nightly | `nightly-2026-12-11` (rustc 1.102.0-nightly, LLVM 23.1.7) | installed with `rust-src` |
| `bpf-linker` | 0.13.0 | built with `--no-default-features --features llvm-23,no-llvm-linking`, linking rustc's own `libLLVM` (needs `RUSTFLAGS="-C link-arg=<sysroot>/lib/libLLVM.so.* -C link-arg=-Wl,-rpath,<sysroot>/lib"`); the default build wants a system LLVM 21 to 23 which Ubuntu 24.04 does not have |
| `aya-ebpf` | 0.3.0 | a program `#[lsm(hook = "file_open")]` built with `-Z build-std=core`, target `bpfel-unknown-none`, to a 976-byte object with a `lsm/file_open` section |
| `aya` (loader) | 0.16.0 | not exercised (cannot load here) |

Consequences for the project:

1. **MSRV.** `aya` 0.16.0 and `aya-ebpf` 0.3.0 declare `rust-version = "1.98.0"`; the
   workspace says 1.89. Using `aya` in `phylaxd` means raising the workspace
   `rust-version` to 1.98 (Arch ships current stable, which is 1.100 today).
   **Decided by the owner, 12 December 2026:** raise it to 1.98 in the `bpf-skel` issue, the
   first one that adds `aya`.
2. **Nightly only for the kernel side.** `crates/phylax-bpf` is not a workspace member and
   carries its own `rust-toolchain.toml` pinned to a dated nightly; the rest stays on stable.
3. **Packaging is the hard part.** A PKGBUILD must not download a toolchain during `build()`.
   Options for the BPF object: (a) pin a nightly through `rustup` in `prepare()` (network,
   not reproducible); (b) `RUSTC_BOOTSTRAP=1` with stable (works, but unsupported); (c) build
   in CI and ship the object (supply-chain cost: the object must be reproducible and signed);
   (d) write the kernel side in C. Option (d) is proven here: `clang` 18 with
   `-target bpf` compiled a CO-RE program whose field offsets libbpf relocated against the
   running kernel (`file->f_inode`, `inode->i_ino`, `file->f_mode`), needs only `clang` and
   `libbpf` from the official repositories, and aya can still load the object. It gives up
   "the kernel side is Rust" from ADR 0003.
4. **Open risk: CO-RE from Rust.** The C spike shows field offsets are relocated by libbpf.
   I could not confirm that `aya-ebpf` 0.3.0 emits equivalent relocations for reads of
   kernel structs (the crate has no `preserve_access_index` helper); without them the object
   would hard-code struct offsets for one kernel, which is unacceptable for a rolling distro.
   **Gate in the `bpf-skel` issue:** build a program that reads `file->f_inode->i_ino` from
   Rust and show the object carries BTF field relocations (`.BTF.ext`) that the loader
   resolves on two different kernels. If the gate fails, or a PKGBUILD that needs no network
   cannot be written, the kernel side becomes C (option d) and ADR 0003 decision 5 is amended.

**Decision (owner, 12 December 2026): the kernel side stays Rust**, as ADR 0003 says. The gate
above stays as a check, not as a switch: if `aya-ebpf` cannot emit CO-RE relocations, or no
offline PKGBUILD can be written, the `bpf-skel` issue reports back to the owner with the
options (a fix in `aya-ebpf` or `bpf-linker`, a dated nightly built in CI and shipped
signed, or C), and nothing changes language without a new decision.

### 4. Kernel range and budget

- BPF-LSM needs 5.7; the design also uses ring buffers (5.8), task-local storage (5.11),
  BPF links and BTF with CO-RE. Target the kernels Arch and CachyOS ship (6.x and 7.x, plus
  `linux-lts` 6.12) and refuse to load below 6.1 with a clear posture message. The floor is a
  judgement, not a measurement. The hook table was read from a 6.18 kernel's BTF and
  `file_open` was run on CachyOS 7.3.8; the other hooks are expected to match on 7.x but
  were not run there, so `bpf-hooks` re-checks each against the running kernel at start-up
  (a missing hook is a posture error, not a crash).
- **Overhead budget** (not measured, no way to load here): a hook that does not match a
  watched identity returns after one hash lookup. The `bpf-hooks` issue must show less than
  2% wall-clock regression on a workspace `cargo build` (a write-heavy workload) with the
  hooks loaded and no matching paths, and report the ring buffer and map memory.

## Consequences

- `dist/systemd/phylaxd.service` needs `bpf` added to the syscall allow-list and the two
  capabilities, in the `failopen` and `dist-m1` issues; this record is their source.
- The `bpf-skel` issue starts with the Rust CO-RE gate (Rust is decided; a failed gate goes
  back to the owner), and `bpf-hooks` implements the table
  above, adjusted by ADR 0007.
- The workspace MSRV rises to 1.98 when `aya` is first used.
- Threats: T04 (hook gaps) gets its hook table here; T02 and T03 need ADR 0007 (this record only
  confirms `bprm_*` and `task_alloc` are attachable); T08 (fail-open) relies on the programs
  not being pinned, which the loader issue tests on a real kernel.
- Still unmeasured: overhead, map and ring-buffer memory, behaviour under the full systemd
  sandbox, and every hook other than `file_open` on a 7.x kernel.

## Status

Proposed. The owner accepts it by merging. Open items for the issues that follow: the Rust
CO-RE gate and offline packaging (section 3), and the measurements listed above.

## Appendix A — what was run

- Hook list and arguments: a BTF parser over `/sys/kernel/btf/vmlinux`, filtered on
  `bpf_lsm_*` (280 hooks; `inode_tmpfile` absent).
- C spike (clang 18, libbpf 1.3.0): `SEC("lsm/file_open")` reading `file->f_inode->i_ino` and
  `file->f_mode` through `BPF_CORE_READ`. libbpf matched the structs against the kernel's
  BTF and patched the offsets (`f_inode` 32, `i_ino` 64, `f_mode` 4 here) before the kernel
  refused the load with `EPERM` (empty verifier log), the same as for a program that only
  returns `ret`. Raw `BPF_PROG_LOAD` for socket-filter, kprobe and tracepoint programs
  succeeded in the same process.
- Rust spike: the toolchain row of the table above.
- `systemd-analyze syscall-filter` (255) for the group of `bpf`;
  `systemd-analyze security --offline` on the current unit and on the unit with the changes.

## Appendix B — what the owner runs

On the target machine (`pacman -S clang libbpf`), as root. `lsm.bpf.c`:

```c
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)
struct inode { unsigned long i_ino; };
struct file { struct inode *f_inode; unsigned int f_mode; };
#pragma clang attribute pop

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
         __type(key, __u32); __type(value, __u64); } target SEC(".maps");

SEC("lsm/file_open")
int BPF_PROG(deny_open, struct file *file, int ret)
{
    __u32 k = 0;
    __u64 *ino = bpf_map_lookup_elem(&target, &k);
    if (ret || !ino) return ret;
    if (BPF_CORE_READ(file, f_inode, i_ino) == *ino && (BPF_CORE_READ(file, f_mode) & 0x2))
        return -1; /* -EPERM */
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
```

`load.c` opens `lsm.bpf.o`, stores the inode number of its first argument in the map,
attaches the program with `bpf_program__attach`, prints `attached`, sleeps for its second
argument and exits (exit closes the link, so the program detaches):

```c
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
int main(int argc, char **argv) {
    struct stat st; if (stat(argv[1], &st)) { perror("stat"); return 1; }
    struct bpf_object *o = bpf_object__open_file("lsm.bpf.o", NULL);
    if (libbpf_get_error(o) || bpf_object__load(o)) { fprintf(stderr, "load failed\n"); return 1; }
    __u32 k = 0; __u64 v = st.st_ino;
    bpf_map_update_elem(bpf_object__find_map_fd_by_name(o, "target"), &k, &v, 0);
    struct bpf_link *l = bpf_program__attach(bpf_object__find_program_by_name(o, "deny_open"));
    if (libbpf_get_error(l)) { fprintf(stderr, "attach failed\n"); return 1; }
    printf("attached\n"); fflush(stdout); sleep(atoi(argv[2])); return 0;
}
```

```sh
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c lsm.bpf.c -o lsm.bpf.o
gcc load.c -o load -lbpf
echo orig > t.txt
./load t.txt 8 &            # prints "attached"
echo more >> t.txt          # expect: Operation not permitted
cat t.txt                   # expect: orig (reads still work)
wait
echo more >> t.txt          # expect: succeeds (the program detached on exit)
```

Then repeat the `./load` line under `capsh --drop=...` (or `setpriv --bounding-set`) keeping
only `cap_bpf,cap_perfmon` and note whether it still loads and attaches; add `cap_sys_admin`
if not. Record the kernel (`uname -r`), `cat /sys/kernel/security/lsm`, and the outputs.

## Appendix C — owner's results (CachyOS, kernel 7.3.8-1-cachyos)

`/sys/kernel/security/lsm`: `capability,landlock,lockdown,yama,bpf`; lockdown `[none]`.

| Test | Result |
| --- | --- |
| Full root: write to the target file while attached | `Operation not permitted`; reads still worked (`orig`) |
| Same file after the loader exited | write succeeded: the program detaches on exit (fail-open, T08) |
| Bounding set `bpf`, `perfmon`, `dac_read_search` | `attached`; write refused |
| `bpf`, `dac_read_search` (no `perfmon`) | `BPF program load failed: -EPERM` |
| `sys_admin`, `dac_read_search` (no `bpf`) | `attached` |

A first attempt with only `bpf` and `perfmon` failed in `stat`, because root without
`CAP_DAC_READ_SEARCH` could not enter the owner's 0700 temporary directory; that is a flaw
in the test, not a finding.

## Addendum (13 December 2026) — results of the two gates in the `bpf-skel` issue

The owner decided the kernel side stays Rust, behind two gates. Both were run before any
skeleton code was written.

### Gate 1: CO-RE field relocations from Rust — **fails**

Built with the stable-channel check below and with nightly-2026-12-11, `aya-ebpf` 0.3.0,
`bpf-linker` 0.13.0: an LSM program that reads `file->f_inode->i_ino` through
`bpf_probe_read_kernel` on `#[repr(C)]` structs. The object's `.BTF.ext` has a CO-RE
relocation section (`core_relo_len`) of **0 bytes**, with default flags, with `debug = 2`,
and with `-C link-arg=--btf`. The field offsets are therefore constants written into the
program, correct for one kernel only (the C program compiled with clang in Appendix A had
relocation records, which libbpf patched for the running kernel). `rustc` has no
`preserve_access_index` equivalent (the string is absent from its driver), and
`aya-ebpf` 0.3.0 has no helper for it. The loader side is not the problem: `aya` applies
CO-RE records when they exist.

### Gate 2: build with no network during `build()` — **passes, with conditions**

On the stable toolchain (rustc 1.100.1, which ships its own LLVM 23 library, `rust-src`
component installed):

1. `RUSTC_BOOTSTRAP=1 cargo vendor --versioned-dirs --sync <sysroot>/lib/rustlib/src/rust/library/Cargo.toml vendor`
   in `prepare()` (network; vendors the crate's dependencies and the standard library's).
2. `RUSTC_BOOTSTRAP=1 cargo build --release --frozen --offline` with `-Z build-std=core`
   and target `bpfel-unknown-none` in `.cargo/config.toml` produced a 1.2 KB object.
3. `bpf-linker` 0.13.0 linked with `--no-default-features --features llvm-23,no-llvm-linking`
   and `RUSTFLAGS="-C link-arg=<sysroot>/lib/libLLVM.so.* -C link-arg=-Wl,-rpath,<sysroot>/lib"`
   built in about four minutes.

Conditions: `RUSTC_BOOTSTRAP=1` is an unsupported way to use unstable cargo options on
stable (Arch uses it for other packages); `bpf-linker` must be available as a build
dependency, and the build above is from crates.io, so a package or a second build step
is needed (whether Arch or the AUR already has one is for the owner to check:
`pacman -Ss bpf-linker`); the LLVM version of `bpf-linker` and `rustc` must match, which
they do when `bpf-linker` links `rustc`'s own library.

### Options for gate 1 (decision for the owner)

- **A. Rust, with offsets resolved at load time (recommended).** `phylaxd` reads the
  running kernel's BTF (`/sys/kernel/btf/vmlinux`), looks up the byte offset of each field the
  program reads (about 30: `file.f_inode`, `inode.i_ino`, `i_generation`, `i_uid`, `i_mode`,
  `i_nlink`, `i_sb`, ctime and size, `dentry.d_parent`, `d_inode`, `d_name`,
  `linux_binprm.argc`, `buf`, `file`, `iattr.ia_valid` and so on) and passes them to the
  program as read-only globals before load (`aya`'s `EbpfLoader::set_global`; verified to
  exist, not run here because LSM loads fail in the sandbox). It is CO-RE without
  libbpf's type relocation: field lookup by name only. Costs: `aya`'s `Btf` type does not
  expose struct members (its accessors are crate-private), so about 200 lines of BTF
  parsing in safe Rust with tests against a captured BTF fixture; no bitfields; renamed
  fields (for example `i_ctime` became `i_ctime_sec` and `i_ctime_nsec` in kernel 6.6) need
  a fallback list. Safe failure: if any field cannot be resolved, blocking is reported as
  unavailable with the missing field named, and the fallback mode runs; the program never
  loads with a guessed offset.
- **B. C kernel side** (proven end to end in Appendix A and C): real CO-RE from `clang`,
  no `bpf-linker`, no `RUSTC_BOOTSTRAP`; gives up "the kernel side is Rust" (ADR 0003
  decision 5).
- **C. Wait** for CO-RE support in `rustc` or `aya-ebpf`; no date.

**Recommendation: A.** It keeps the owner's decision, adds one small, testable module, and
its failure mode is "fall back and say why", not a wrong read. If audit mode on real
machines shows resolution is brittle, B is the planned way out.

### Decision (13 December 2026)

The owner chose **A**. Implemented in issue #65: `crates/phylax-bpf/src/main.rs` declares
`OFF_*` globals; `bins/phylaxd/src/bpf/btf.rs` reads the kernel BTF and finds member offsets
(about 300 lines with tests, including malformed-input tests); `offsets.rs` holds the field
table and a test that it matches the globals the kernel side declares; `loader.rs` writes them
with `EbpfLoader::override_global` (`set_global` is deprecated in aya 0.16) before load. The
parser refuses an ambiguous struct name, a bit-field, a bad file and a type loop, and names the
field it could not resolve. On the 6.18 BTF it resolves `file.f_inode` = 32 and `inode.i_ino` =
64, the values ADR 0007's appendix recorded.

`bpf-linker` is in Arch's `extra` repository (0.11.0-2) and in CachyOS's `cachyos-extra-v3`
(0.11.0-2.1), so the PKGBUILD takes it as a makedepend and no `cargo install` is needed. Gate 2
was run with 0.13.0; the Arch package is older. The `bpf` CI job builds in an Arch container
with the packaged `rust`, `rust-src` and `bpf-linker`, so a version or LLVM mismatch shows up
there and not on a user's machine.

Not verified in the agent's sandbox: that the program passes the verifier and counts opens.
LSM loads fail there before the verifier runs (Appendix A), so the smoke test skips; the owner
runs it on real hardware (`crates/phylax-bpf/README.md`).
