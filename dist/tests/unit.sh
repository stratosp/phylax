#!/usr/bin/env bash
# Checks dist/systemd/phylaxd.service and phylax-actiond.service: systemd accepts them, they
# have the required settings, and the syscalls the binaries really make pass their
# SystemCallFilter.
#
# Usage: dist/tests/unit.sh [path/to/phylaxd]   (needs systemd-analyze, strace)
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
dist=$(dirname "$here")
phylaxd=${1:-$(dirname "$dist")/target/debug/phylaxd}
unit=$dist/systemd/phylaxd.service
actiond=$(dirname "$phylaxd")/phylax-actiond
action_unit=$dist/systemd/phylax-actiond.service
status=0

fail() { echo "FAIL  $*" >&2; status=1; }
has() { grep -qxF "$1" "$unit" && echo "ok    $1" || fail "$unit lacks: $1"; }

[ -f "$unit" ] || { echo "FAIL: $unit is missing" >&2; exit 1; }
! grep -qi "draft" "$unit" || fail "the unit still says it is a draft"

for line in Type=dbus BusName=io.github.stratosp.Phylax1 StateDirectory=phylax \
    "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_BPF CAP_PERFMON" PrivateNetwork=yes NoNewPrivileges=yes \
    ProtectSystem=strict MemoryMax=64M Environment=MALLOC_MMAP_THRESHOLD_=131072; do
    has "$line"
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# systemd-analyze verify wants ExecStart to exist: point a copy at the built binary.
sed "s|^ExecStart=.*|ExecStart=$phylaxd|" "$unit" >"$work/phylaxd.service"
if out=$(systemd-analyze verify "$work/phylaxd.service" 2>&1); then
    echo "ok    systemd-analyze verify"
else
    fail "systemd-analyze verify: $out"
fi
if grep -i "unknown\|ignoring\|not a valid" <<<"$out"; then fail "systemd ignored a setting"; fi

# The notifier is a user unit.
notify=$(dirname "$phylaxd")/phylax-notify
sed "s|^ExecStart=.*|ExecStart=$notify|" "$dist/systemd/phylax-notify.service" >"$work/phylax-notify.service"
mkdir -m 700 "$work/runtime"
if out=$(XDG_RUNTIME_DIR=$work/runtime systemd-analyze --user verify "$work/phylax-notify.service" 2>&1) &&
    ! grep -i "unknown\|ignoring\|not a valid" <<<"$out"; then
    echo "ok    systemd-analyze --user verify"
else
    fail "systemd-analyze --user verify: $out"
fi

# Every syscall the daemon makes must be allowed by the unit's filter. Allowed set:
# @system-service minus @privileged and @resources.
mkdir "$work/state"
# A private session bus, so zbus never autolaunches one (strace would wait for it forever).
dbus-daemon --session --nofork --nopidfile \
    --address="unix:path=$work/bus" &
bus=$!
trap 'kill "$bus" 2>/dev/null || true; rm -rf "$work"' EXIT
for _ in $(seq 50); do [ -S "$work/bus" ] && break; sleep 0.1; done
export DBUS_SESSION_BUS_ADDRESS=unix:path=$work/bus
timeout 30 strace -f -qq -o "$work/trace" "$phylaxd" --session-bus --state-dir "$work/state" \
    --config "$work/none.toml" --interval-secs 3600 >/dev/null 2>&1 &
for _ in $(seq 100); do
    busctl --user --no-pager status io.github.stratosp.Phylax1 >/dev/null 2>&1 && break
    sleep 0.1
done
pkill -TERM -x phylaxd || true
wait %2 2>/dev/null || true
# expand GROUP: prints the syscalls in a group, following the groups nested inside it.
expand() {
    local line
    SYSTEMD_COLORS=0 systemd-analyze syscall-filter "$1" | sed -E 's/\x1b\[[0-9;]*m//g; s/^ +//' \
        | grep -vE '^(#|$)' | while read -r line; do
        case $line in
            "$1") ;;
            @*) expand "$line" ;;
            *) echo "$line" ;;
        esac
    done
}
expand @system-service | sort -u >"$work/allowed"
{ expand @privileged; expand @resources; } | sort -u >"$work/denied"
# Allowed means in @system-service, not in either denied group, or named on a later
# plain SystemCallFilter= line (systemd applies the lines in order).
extra=$(sed -nE 's/^SystemCallFilter=([a-z0-9_ ]+)$/\1/p' "$unit" | tr ' ' '\n' | grep -v '^@' || true)
{ comm -23 "$work/allowed" "$work/denied"; echo "$extra"; } | sort -u >"$work/effective"
sed -E 's/^[0-9]+ +//; s/\(.*//' "$work/trace" | grep -E '^[a-z0-9_]+$' | sort -u >"$work/used"
blocked=$(comm -23 "$work/used" "$work/effective" | tr '\n' ' ')
if [ -z "$blocked" ]; then
    echo "ok    every syscall the daemon makes passes the filter ($(wc -l <"$work/used") used)"
else
    fail "the filter would block: $blocked"
fi

# The same for the helper, which D-Bus starts and which exits by itself when idle.
unit=$action_unit
for line in Type=dbus BusName=io.github.stratosp.Phylax1.Action \
    "CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN CAP_DAC_READ_SEARCH" \
    PrivateNetwork=yes NoNewPrivileges=yes ProtectSystem=strict RestrictSUIDSGID=yes; do
    has "$line"
done
sed "s|^ExecStart=.*|ExecStart=$actiond|" "$unit" >"$work/phylax-actiond.service"
if out=$(systemd-analyze verify "$work/phylax-actiond.service" 2>&1); then
    echo "ok    systemd-analyze verify (helper)"
else
    fail "systemd-analyze verify: $out"
fi
if grep -i "unknown\|ignoring\|not a valid" <<<"$out"; then fail "systemd ignored a setting"; fi

# An event for the helper to revert, so that its child process is traced too: a new file in
# a user's home, owned by nobody's real account when this runs as root.
owner=$(id -u)
group=$(id -g)
[ "$owner" = 0 ] && owner=1000 group=1000
mkdir -p "$work/root/etc" "$work/root/home/u/.config/autostart"
echo "u:x:$owner:$group::/home/u:/bin/sh" >"$work/root/etc/passwd"
echo x >"$work/root/home/u/.config/autostart/x.desktop"
[ "$(id -u)" = 0 ] && chown -R "$owner:$group" "$work/root/home/u"
chmod 755 "$work" "$work/root" "$work/root/home"
# The daemon's run above left a state.db.
python3 - "$work/state/state.db" "$owner" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute(
    "INSERT INTO event (id, ts, kind, path, severity, summary, detail_json, state, uid) "
    "VALUES (1, 1, 'persistence', '/home/u/.config/autostart/x.desktop', 'low', 's', "
    "'{\"existed\":false}', 'new', ?)", (int(sys.argv[2]),))
db.commit()
PY
# RestrictSUIDSGID=yes, which the unit sets, makes openat2 fail with ENOSYS. Nothing here
# applies the unit, so strace does the same to the helper and the child it starts.
timeout 30 strace -f -qq -e inject=openat2:error=ENOSYS -o "$work/trace-action" "$actiond" --session-bus \
    --roots "$work/root" --state-dir "$work/state" --idle-secs 3 >/dev/null 2>&1 &
tracer=$!
for _ in $(seq 100); do
    busctl --user --no-pager status io.github.stratosp.Phylax1.Action >/dev/null 2>&1 && break
    sleep 0.1
done
busctl --user --no-pager call io.github.stratosp.Phylax1.Action \
    /io/github/stratosp/Phylax1/Action io.github.stratosp.Phylax1.Action Revert t 1 >/dev/null || fail "the helper did not revert"
wait "$tracer" || fail "the helper did not exit cleanly when idle"
[ ! -e "$work/root/home/u/.config/autostart/x.desktop" ] || fail "the file is still there"
extra=$(sed -nE 's/^SystemCallFilter=([a-z0-9_ ]+)$/\1/p' "$unit" | tr ' ' '\n' | grep -v '^@' || true)
{ comm -23 "$work/allowed" "$work/denied"; echo "$extra"; } | sort -u >"$work/effective"
sed -E 's/^[0-9]+ +//; s/\(.*//' "$work/trace-action" | grep -E '^[a-z0-9_]+$' | sort -u >"$work/used"
blocked=$(comm -23 "$work/used" "$work/effective" | tr '\n' ' ')
if [ -z "$blocked" ]; then
    echo "ok    every syscall the helper makes passes the filter ($(wc -l <"$work/used") used)"
else
    fail "the filter would block: $blocked"
fi

exit "$status"
