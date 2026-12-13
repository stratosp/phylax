#!/usr/bin/env bash
# Builds the kernel-side BPF object in an archlinux container and checks what came out.
#
#   docker run --rm -v "$PWD:/src:ro" archlinux:latest bash /src/dist/ci/bpf.sh
#
# Issue #65. The build itself is crates/phylax-bpf/build.sh; this adds the toolchain and
# checks that the object has what the loader needs.
set -euo pipefail

pacman -Syu --noconfirm --needed rust rust-src bpf-linker binutils >/dev/null
rustc --version
bpf-linker --version

# Build from a writable copy: the checkout is mounted read-only.
cp -r /src /build
cd /build/crates/phylax-bpf
rm -rf target vendor
./build.sh vendor
./build.sh build

obj=target/bpfel-unknown-none/release/phylax-bpf
sections=$(readelf -S -W "$obj")
for want in 'lsm/file_open' 'license' '.rodata' 'maps' '.BTF' '.BTF.ext'; do
    grep -q " $want " <<<"$sections" || { echo "object has no $want section" >&2; exit 1; }
done
# The globals the loader fills in must be in .rodata (see bins/phylaxd/src/bpf/offsets.rs).
symbols=$(readelf -s -W "$obj")
for want in OFF_FILE_F_INODE OFF_INODE_I_INO WATCHED_INO OPENS; do
    grep -q " $want\$" <<<"$symbols" || { echo "object has no symbol $want" >&2; exit 1; }
done
echo "ok: $(stat -c %s "$obj") bytes"
