#!/usr/bin/env bash
# The unsafe policy (AGENTS.md hard rule 4), as a CI check:
#   1. no Rust file outside crates/phylax-bpf contains `unsafe`;
#   2. every `unsafe` block, fn, impl or attribute in crates/phylax-bpf has a `// SAFETY:`
#      comment in the comment lines directly above it (or on the same line).
#
#   scripts/check-unsafe.sh [repository root]
set -euo pipefail

root=$(cd "${1:-$(dirname "${BASH_SOURCE[0]}")/..}" && pwd)
cd "$root"
status=0

# `unsafe` as a word in code; a comment or string that merely mentions it still matches, so
# rewrite it ("is unsafe" -> "is not safe") rather than adding exceptions here. Generated
# and vendored trees are skipped.
outside=$(grep -rnw --include='*.rs' 'unsafe' . \
    --exclude-dir=target --exclude-dir=vendor --exclude-dir=.git \
    | grep -v '^\./crates/phylax-bpf/' \
    | grep -v '^\./scripts/' || true)
if [ -n "$outside" ]; then
    echo "unsafe outside crates/phylax-bpf (forbidden by AGENTS.md rule 4):" >&2
    echo "$outside" >&2
    status=1
fi

while IFS= read -r file; do
    awk -v file="$file" '
        /^[[:space:]]*\/\// { if ($0 ~ /SAFETY:/) safe = 1; next }
        /^[[:space:]]*$/ { safe = 0; next }
        /^[[:space:]]*#\[/ { if ($0 !~ /unsafe\(/) next }
        {
            code = $0
            if (code ~ /(^|[^[:alnum:]_])unsafe([^[:alnum:]_]|$)/) {
                if (!safe && code !~ /\/\/ SAFETY:/) {
                    printf "%s:%d: unsafe without a SAFETY comment: %s\n", file, NR, code
                    bad = 1
                }
            }
            # Stacked attributes share the comment above the first one.
            if (code !~ /^[[:space:]]*#\[/) safe = 0
        }
        END { exit bad }
    ' "$file" || status=1
done < <(find crates/phylax-bpf/src -name '*.rs')

exit "$status"
