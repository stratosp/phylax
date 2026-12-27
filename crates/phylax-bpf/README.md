# phylax-bpf

The kernel-side programs: BPF-LSM hooks that block untrusted writes to startup locations
(ADR 0003, ADR 0006, ADR 0007). Written in Rust with `aya-ebpf`, built for `bpfel-unknown-none`.

This crate is **not a workspace member** (the root `Cargo.toml` excludes it), has its own
`Cargo.lock`, and is the only place `unsafe` is allowed. `scripts/check-unsafe.sh` enforces
that, and that every `unsafe` has a `// SAFETY:` comment.

Today it holds the skeleton from issue #65: one `file_open` program that counts opens of a
single inode. The real hooks arrive with #66 and #67.

## Build

Needs a stable `rustc`/`cargo` with the **rust-src** component, and **bpf-linker**. On Arch and
CachyOS:

```sh
sudo pacman -S rust rust-src bpf-linker     # with rustup: rustup component add rust-src
crates/phylax-bpf/build.sh                  # vendor (needs network), then build (offline)
```

The object is `crates/phylax-bpf/target/bpfel-unknown-none/release/phylax-bpf`. The package
installs it as `/usr/lib/phylax/phylax-bpf.o`.

`build.sh vendor` and `build.sh build` can be run separately; `build` never touches the network,
which is what the PKGBUILD's `build()` needs. The BPF target has no precompiled standard
library, so the build uses `-Z build-std=core` on a stable compiler through `RUSTC_BOOTSTRAP=1`.
That is not a supported interface of rustc; ADR 0006 explains why it is acceptable here and what
would replace it.

CI builds the object in an Arch container (`dist/ci/bpf.sh`) so the compiler, `rust-src` and
`bpf-linker` are the versions users get. `rustc` and `bpf-linker` must use the same LLVM
major version; a mismatch fails the link step with an LLVM error.

## Struct offsets: no CO-RE

`rustc` cannot emit BTF field relocations, so the program does not know where
`file->f_inode` is. Instead:

1. the program declares read-only globals named `OFF_<STRUCT>_<MEMBER>` (`static OFF_FILE_F_INODE`),
2. `phylaxd` reads the running kernel's BTF (`/sys/kernel/btf/vmlinux`), looks up each
   member's byte offset (`bins/phylaxd/src/bpf/btf.rs`), and writes it into the global before
   the object is loaded,
3. if any field cannot be found the object is not loaded: nothing runs with a guessed offset.

The list of fields is `FIELDS` in `bins/phylaxd/src/bpf/offsets.rs`; a unit test fails if it
and the `OFF_*` globals in `src/offsets.rs` disagree. **To read a new kernel field**, add a
entry to the `globals!` list in `src/offsets.rs` and a row in `FIELDS`, nothing else.

The btrfs fields are listed apart (`BTRFS_FIELDS`): where btrfs is a module they are in
`/sys/kernel/btf/btrfs`, and they stay zero on a kernel without btrfs. They give each
subvolume's device, because subvolumes share `s_dev` and repeat inode numbers (ADR 0007,
#129 addendum).

## Process-chain trust

`src/trust.rs` keeps one record per task in the `TASKS` map: `task_alloc` copies the parent's,
`bprm_check_security` and `bprm_committed_creds` update it at exec, `task_free` deletes it,
and `ptrace_access_check` taints a process an untrusted task reaches into. The write hooks read
that record in `judge::decide`. A process that already existed when the programs attached has
none, so the first time one is needed `derive` walks its `real_parent` chain (at most 16
levels) and applies the same rule to each program. `phylaxd` fills `TRUSTED_EXEC` (package
executables) before attaching; `SEED`, which overrides the walk, is used only by the tests.
The rules are ADR 0007 sections 1 to 4 and its #67 and #68 addenda.

Two things to know when changing it: records are edited in place through raw pointers (a
copy of a record does not fit the 512-byte stack), and functions return a null pointer or a
plain value rather than an `Option` of a struct, because the compiler leaves the payload of a
`None` undefined and may store it from a register a call has clobbered, which the verifier
rejects. The walk keeps its running results in map memory (on the stack its states pass the
verifier's million-instruction limit), and hooks create a missing record before calling
`judge::decide`, not inside it (together they pass the stack limit).

## What is reported

Each refusal (or, in audit mode, each would-be refusal) goes into the `EVENTS` ring buffer, at
most once a second for one program, location and hook. `RECENT` counts every attempt, sent or
not, and `EXEC_NAMES` keeps the path each program that may be blamed was started by, so it can
be named after it has exited. `phylaxd` (`bins/phylaxd/src/refusals.rs`) turns these into
events; see them with `phylax-monitor events --all`.

## Hook arguments

A program reads its hook's arguments by position, and the kernel does not check that. Linux 7.4
added an `idmap` as the first argument of `inode_create`, `mkdir`, `mknod`, `symlink` and `link`;
the programs then read the wrong argument and allowed every creation without any error. So each of
those has a second program (`<hook>_idmap`), and the loader (`bins/phylaxd/src/bpf/args.rs`)
picks one by the argument names in the kernel's BTF. A layout it does not know is not loaded. A
new hook, or a new argument read, needs its row there. **Run the privileged tests after a kernel
upgrade:** CI cannot.

## Privileged tests

`cargo test -p phylaxd bpf` includes tests that load the object, attach all hooks and exercise
them against a fixture tree: each hook refuses an untrusted writer, a write outside the watched
set is untouched, an allow rule lets exactly the approved write through, and the trust rules
hold for real child processes (copied, deleted and scripted programs, a tainted target). They **skip** unless
the object is built, the kernel has BTF, `bpf` is in `/sys/kernel/security/lsm`, and the test
runs as root. `PHYLAX_REQUIRE_BPF=1` turns a skip into a failure. The btrfs tests also need the fixture
tree on btrfs and the `btrfs` command; `PHYLAX_REQUIRE_BTRFS=1` turns their skip into a failure.
 `PHYLAX_TEST_DIR` chooses where
the fixture tree is made (it must be a real filesystem, not the sandbox's overlay). To run them:

```sh
crates/phylax-bpf/build.sh
sudo -E env "PATH=$PATH" PHYLAX_REQUIRE_BPF=1 cargo test -p phylaxd bpf
```

If the verifier rejects a program the failure message carries its log; paste it in the issue.

## Overhead

`scripts/bpf-bench.sh` times a write-heavy workload (a `cargo build` of this workspace is the
budget in ADR 0006: under 2%) with and without the hooks loaded, with the watched set pointed
at a directory the workload does not touch, which is the cost every unwatched write pays.

These tests read the host's `/sys/kernel/btf` and `/sys/kernel/security/lsm` and load a program
into the running kernel. That is the point of them, and an exception to "tests never read the
host's `/sys`" (AGENTS.md rule 7); they only read, and the program detaches when the test ends.

## Threats

T08 (the program detaches when its loader exits; fail open is deliberate), T22 (the BTF parser
treats its input as untrusted).
