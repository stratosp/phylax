#!/usr/bin/env bash
# Builds the kernel-side object. See README.md for why it looks like this.
#
#   ./build.sh vendor   # needs network: fetches this crate's and the standard library's sources
#   ./build.sh build    # offline: builds target/bpfel-unknown-none/release/phylax-bpf
#   ./build.sh          # both
#
# Needs on PATH: a stable rustc and cargo with the rust-src component, and bpf-linker.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
target=bpfel-unknown-none

# Cargo's -Z flags are nightly-only. The BPF target ships no precompiled core library, so
# `-Z build-std=core` is unavoidable; RUSTC_BOOTSTRAP lets stable rustc accept it. This is
# how Arch builds rustc-adjacent packages, but it is not a supported interface (ADR 0006).
export RUSTC_BOOTSTRAP=1
# makepkg sets this; the object is always found under this crate's own target/.
unset CARGO_TARGET_DIR

sysroot=$(rustc --print sysroot)
std_manifest="$sysroot/lib/rustlib/src/rust/library/Cargo.toml"

# Vendored sources replace crates.io, so `build` never touches the network. Passed as
# --config flags so no cargo config file sits in the tree for host builds to pick up.
source_flags=(
    --config 'source.crates-io.replace-with="phylax-vendored"'
    --config 'source.phylax-vendored.directory="vendor"'
)

vendor() {
    if [ ! -f "$std_manifest" ]; then
        echo "rust-src is missing: install the rust-src component (Arch: pacman -S rust-src)" >&2
        exit 1
    fi
    # --sync adds the standard library's own dependencies (compiler_builtins and friends),
    # which -Z build-std needs. --versioned-dirs keeps two versions of one crate apart.
    cargo vendor --locked --versioned-dirs --sync "$std_manifest" vendor >/dev/null
}

build() {
    if ! command -v bpf-linker >/dev/null; then
        echo "bpf-linker is missing (Arch: pacman -S bpf-linker)" >&2
        exit 1
    fi
    # --btf: the maps are described in BTF, so the object needs it. -D warnings: the object
    # must build without warnings in CI.
    # The caller's compiler flags are for the machine building, not for the kernel's BPF
    # machine: a `-C target-cpu=native` (common in makepkg.conf) would reach bpf-linker as
    # an unknown CPU. So they are replaced, not added to.
    unset CARGO_ENCODED_RUSTFLAGS
    RUSTFLAGS="-C link-arg=--btf -D warnings" \
        cargo build --release --frozen --offline "${source_flags[@]}" \
        --target "$target" -Z build-std=core
    ls -l "target/$target/release/phylax-bpf"
}

case "${1:-all}" in
    vendor) vendor ;;
    build) build ;;
    all) vendor && build ;;
    *) echo "usage: $0 [vendor|build]" >&2; exit 2 ;;
esac
