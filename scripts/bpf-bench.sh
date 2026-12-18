#!/usr/bin/env bash
# Overhead of the BPF-LSM hooks on a write-heavy workload (ADR 0006 budget: under 2% on a
# workspace `cargo build`). Needs root, the bpf LSM and a built object.
#
#   sudo -E env "PATH=$PATH" scripts/bpf-bench.sh [runs]
#
# Each run does a clean build of this workspace into a fresh target dir, once without the hooks
# and once with them loaded and enforcing, and prints the medians. The fixture's watched set is
# in a temporary directory the build never touches, so this measures what every unwatched
# write pays.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
runs=${1:-5}
work=$(mktemp -d)
trap 'touch "$work/stop" 2>/dev/null || true; [ -n "${holder:-}" ] && wait "$holder" 2>/dev/null || true; rm -rf "$work"' EXIT

build() {
    local t0 t1
    t0=$(date +%s.%N)
    CARGO_TARGET_DIR="$work/target" cargo build --workspace --quiet --offline 2>/dev/null \
        || CARGO_TARGET_DIR="$work/target" cargo build --workspace --quiet
    t1=$(date +%s.%N)
    rm -rf "$work/target"
    awk -v a="$t1" -v b="$t0" 'BEGIN {printf "%.3f\n", a - b}'
}

median() { sort -n | awk '{a[NR]=$1} END {print (NR%2) ? a[(NR+1)/2] : (a[NR/2]+a[NR/2+1])/2}'; }

cargo test -p phylaxd --no-run --quiet

echo "baseline ($runs runs)..."
base=$(for _ in $(seq "$runs"); do build; done | median)

echo "with hooks ($runs runs)..."
PHYLAX_REQUIRE_BPF=1 PHYLAX_BENCH_STOP="$work/stop" PHYLAX_BENCH_READY="$work/ready" \
    cargo test -p phylaxd hold_the_hooks_for_the_benchmark -- --ignored --nocapture &
holder=$!
for _ in $(seq 100); do [ -e "$work/ready" ] && break; sleep 0.2; done
[ -e "$work/ready" ] || { echo "the hooks did not load" >&2; exit 1; }
hooked=$(for _ in $(seq "$runs"); do build; done | median)
touch "$work/stop"
wait "$holder"; holder=

echo "baseline ${base}s, with hooks ${hooked}s"
awk -v a="$hooked" -v b="$base" 'BEGIN {printf "overhead: %.2f%% (budget 2%%)\n", (a - b) / b * 100}'
