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
and the `OFF_*` statics in `src/main.rs` disagree. **To read a new kernel field**, add a
`static OFF_…` here and a row in `FIELDS`, nothing else.

## Smoke test

`cargo test -p phylaxd bpf` includes a test that loads the object, attaches it and checks the
offsets by counting opens of one file. It **skips** unless all of these hold: the object is
built, the kernel has BTF, `bpf` is in `/sys/kernel/security/lsm`, and the test runs as root.
`PHYLAX_REQUIRE_BPF=1` turns a skip into a failure. To run it for real:

```sh
crates/phylax-bpf/build.sh
sudo -E env "PATH=$PATH" PHYLAX_REQUIRE_BPF=1 cargo test -p phylaxd bpf
```

These tests read the host's `/sys/kernel/btf` and `/sys/kernel/security/lsm` and load a program
into the running kernel. That is the point of them, and an exception to "tests never read the
host's `/sys`" (AGENTS.md rule 7); they only read, and the program detaches when the test ends.

## Threats

T08 (the program detaches when its loader exits; fail open is deliberate), T22 (the BTF parser
treats its input as untrusted).
