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
# As on a machine whose makepkg.conf optimises for its own CPU: the flags must not reach
# the BPF build.
RUSTFLAGS="-C target-cpu=native" ./build.sh build

obj=target/bpfel-unknown-none/release/phylax-bpf
sections=$(readelf -S -W "$obj")
for want in 'license' '.rodata' 'maps' '.BTF' '.BTF.ext'; do
    grep -q " $want " <<<"$sections" || { echo "object has no $want section" >&2; exit 1; }
done
# Every required hook in phylax-bpf-abi's table must be a program in the object (#66).
hooks=$(sed -n '/pub const ALL/,/];/p' ../phylax-bpf-abi/src/lib.rs \
    | sed -n 's/.*"\([a-z_]*\)", true),.*/\1/p')
[ -n "$hooks" ] || { echo "found no required hooks in phylax-bpf-abi" >&2; exit 1; }
for hook in $hooks; do
    grep -q " lsm/$hook " <<<"$sections" || { echo "object has no lsm/$hook section" >&2; exit 1; }
done
# Linux 7.4 passes an idmap first to the hooks that create files, so each has a second
# program (bins/phylaxd/src/bpf/args.rs).
programs=$(readelf -s -W "$obj")
for hook in inode_create inode_mkdir inode_mknod inode_symlink inode_link; do
    grep -qw "${hook}_idmap" <<<"$programs" || { echo "object has no ${hook}_idmap program" >&2; exit 1; }
done
# The globals the loader fills in must be in the object (see bins/phylaxd/src/bpf/offsets.rs),
# and so must the maps it opens (bins/phylaxd/src/bpf/hooks.rs).
symbols=$(readelf -s -W "$obj")
globals=$(grep -o '^    OFF_[A-Z_]*' src/offsets.rs | tr -d ' ')
[ -n "$globals" ] || { echo "found no OFF_ globals in src/offsets.rs" >&2; exit 1; }
for want in $globals CONFIG WATCH WATCH_DEVS MISSING ALLOW EVENTS COUNTERS; do
    grep -q " $want\$" <<<"$symbols" || { echo "object has no symbol $want" >&2; exit 1; }
done
echo "ok: $(stat -c %s "$obj") bytes, $(wc -w <<<"$hooks") required hooks"
