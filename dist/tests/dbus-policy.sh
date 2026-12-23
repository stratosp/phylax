#!/usr/bin/env bash
# Checks the system-bus policies in dist/dbus against a private dbus-daemon.
#
# Starts a throw-away bus that uses the shipped policy, runs the real `phylaxd` on it and
# calls the daemon as three users: root (owns the name), an ordinary user (read-only
# methods, and only their own events) and a member of `wheel` (may also refresh). Does the same for `phylax-actiond`,
# whose methods anyone may call but whose name only root may own. Needs root, dbus-daemon, busctl,
# useradd and both binaries built (cargo build -p phylaxd -p phylax-actiond).
#
# Usage: dist/tests/dbus-policy.sh [path/to/phylaxd]
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
dist=$(dirname "$here")
phylaxd=${1:-$(dirname "$dist")/target/debug/phylaxd}
policy=$dist/dbus/io.github.stratosp.Phylax1.conf
actiond=$(dirname "$phylaxd")/phylax-actiond
action_policy=$dist/dbus/io.github.stratosp.Phylax1.Action.conf

[ "$(id -u)" -eq 0 ] || { echo "must run as root (it creates two throw-away users)" >&2; exit 2; }
[ -f "$policy" ] || { echo "FAIL: $policy is missing" >&2; exit 1; }
[ -x "$phylaxd" ] || { echo "FAIL: $phylaxd is not built" >&2; exit 2; }
[ -f "$action_policy" ] || { echo "FAIL: $action_policy is missing" >&2; exit 1; }
[ -x "$actiond" ] || { echo "FAIL: $actiond is not built" >&2; exit 2; }

work=$(mktemp -d)
plain=phylaxt$$a
wheeler=phylaxt$$b
pids=()
cleanup() {
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    userdel "$plain" 2>/dev/null || true
    userdel "$wheeler" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT
chmod 755 "$work"

getent group wheel >/dev/null || groupadd wheel
useradd -M -N -s /usr/sbin/nologin "$plain"
useradd -M -N -G wheel -s /usr/sbin/nologin "$wheeler"

# A minimal system bus: the same defaults as Arch's system.conf (deny everything except the
# bus's own methods and replies), plus the policy under test.
cat >"$work/bus.conf" <<CONF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>unix:path=$work/bus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <deny own="*"/>
    <deny send_type="method_call"/>
    <allow send_type="signal"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
    <allow receive_type="method_call"/>
    <allow receive_type="method_return"/>
    <allow receive_type="error"/>
    <allow receive_type="signal"/>
    <allow send_destination="org.freedesktop.DBus"/>
  </policy>
  <include>$policy</include>
  <include>$action_policy</include>
</busconfig>
CONF

dbus-daemon --config-file="$work/bus.conf" --nofork --nopidfile &
pids+=($!)
for _ in $(seq 50); do [ -S "$work/bus" ] && break; sleep 0.1; done
[ -S "$work/bus" ] || { echo "FAIL: the test bus did not start" >&2; exit 1; }
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=$work/bus

mkdir -p "$work/state" "$work/etc"
"$phylaxd" --state-dir "$work/state" --config "$work/etc/none.toml" --interval-secs 3600 \
    2>"$work/phylaxd.log" &
pids+=($!)
for _ in $(seq 100); do
    busctl --address="$DBUS_SYSTEM_BUS_ADDRESS" --no-pager status io.github.stratosp.Phylax1 \
        >/dev/null 2>&1 && break
    sleep 0.1
done

status=0
# call USER MEMBER: prints "ok" or "denied", never aborts the script.
call() {
    local user=$1 member=$2 groups=${3:---clear-groups} out
    if [ "$groups" != --clear-groups ]; then groups=--groups=$groups; fi
    if out=$(setpriv --reuid="$(id -u "$user")" --regid="$(id -g "$user")" "$groups" busctl --address="$DBUS_SYSTEM_BUS_ADDRESS" --no-pager call \
        io.github.stratosp.Phylax1 /io/github/stratosp/Phylax1 \
        io.github.stratosp.Phylax1.Daemon "$member" 2>&1); then
        echo ok
    elif grep -q "Access denied\|AccessDenied" <<<"$out"; then
        echo denied
    else
        echo "error: $out"
    fi
}
expect() {
    local what=$1 want=$2 got=$3
    if [ "$got" = "$want" ]; then
        echo "ok    $what"
    else
        echo "FAIL  $what: wanted $want, got $got" >&2
        status=1
    fi
}

wheel_gid=$(getent group wheel | cut -d: -f3)
expect "root owns the name" ok "$(busctl --address="$DBUS_SYSTEM_BUS_ADDRESS" --no-pager status io.github.stratosp.Phylax1 >/dev/null 2>&1 && echo ok || echo no)"
expect "user can GetStatus" ok "$(call "$plain" GetStatus)"
expect "user can GetPosture" ok "$(call "$plain" GetPosture)"
expect "user cannot RefreshPosture" denied "$(call "$plain" RefreshPosture)"
expect "wheel can GetStatus" ok "$(call "$wheeler" GetStatus "$wheel_gid")"
expect "wheel can RefreshPosture" ok "$(call "$wheeler" RefreshPosture "$wheel_gid")"
expect "root can RefreshPosture" ok "$(call root RefreshPosture)"

# ListEvents with real users: each sees their own events, wheel also the system ones.
python3 - "$work/state/state.db" "$(id -u "$plain")" "$(id -u "$wheeler")" <<'PY'
import sqlite3, sys
db, plain, wheeler = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
with sqlite3.connect(db, timeout=10) as c:
    for path, uid in [("/t/plain", plain), ("/t/wheeler", wheeler), ("/t/system", 0)]:
        c.execute("INSERT INTO event (ts, kind, path, severity, summary, detail_json, state, uid,"
                  " blocked) VALUES (1, 'persistence', ?, 'low', 's', '{}', 'new', ?, 0)", (path, uid))
PY
# seen USER [GROUP]: the test paths ListEvents returns to them.
seen() {
    local user=$1 groups=${2:+--groups=$2}
    setpriv --reuid="$(id -u "$user")" --regid="$(id -g "$user")" "${groups:---clear-groups}" \
        busctl --address="$DBUS_SYSTEM_BUS_ADDRESS" --no-pager call \
        io.github.stratosp.Phylax1 /io/github/stratosp/Phylax1 \
        io.github.stratosp.Phylax1.Daemon ListEvents tu 0 0 2>&1 |
        grep -o '/t/[a-z]*' | sort | tr '\n' ' '
}
expect "user sees only their own events" "/t/plain " "$(seen "$plain")"
expect "wheel sees their own and system events" "/t/system /t/wheeler " "$(seen "$wheeler" "$wheel_gid")"
expect "root sees every event" "/t/plain /t/system /t/wheeler " "$(seen root)"

# The transaction window (T09): refused to a user by the bus, and to root unless it is
# pacman running a hook.
expect "user cannot BeginTransaction" denied "$(call "$plain" BeginTransaction)"
for member in BeginTransaction EndTransaction; do
    out=$(call root "$member")
    grep -q "pacman hook" <<<"$out" && out=refused
    expect "root that is not pacman is refused $member" refused "$out"
done

# Only phylax-actiond may tell the daemon to reload.
expect "user cannot Reload" denied "$(call "$plain" Reload)"
out=$(call root Reload)
grep -q "only phylax-actiond" <<<"$out" && out=refused
expect "root that is not the helper is refused Reload" refused "$out"

# An ordinary user must not be able to take the name over.
if setpriv --reuid="$(id -u "$plain")" --regid="$(id -g "$plain")" --clear-groups \
    busctl --address="$DBUS_SYSTEM_BUS_ADDRESS" --no-pager --user=false call \
    org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus RequestName su \
    io.github.stratosp.Phylax1 0 >/dev/null 2>&1; then
    echo "FAIL  an ordinary user could request the daemon's name" >&2
    status=1
else
    echo "ok    user cannot own the name"
fi

# phylax-actiond. First, while nobody owns its name, an ordinary user must be refused it.
action=io.github.stratosp.Phylax1.Action
if out=$(setpriv --reuid="$(id -u "$plain")" --regid="$(id -g "$plain")" --clear-groups \
    busctl --address="$DBUS_SYSTEM_BUS_ADDRESS" --no-pager call \
    org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus RequestName su \
    "$action" 0 2>&1); then
    echo "FAIL  an ordinary user could own the helper's name" >&2
    status=1
elif grep -q "not allowed\|Access denied\|AccessDenied" <<<"$out"; then
    echo "ok    user cannot own the helper's name"
else
    echo "FAIL  RequestName failed for another reason: $out" >&2
    status=1
fi

# A small system for the helper to revert things in.
root=$work/root
mkdir -p "$root/etc" "$root/home/$plain" "$root/var/spool/cron"
for u in "$plain" "$wheeler"; do
    echo "$u:x:$(id -u "$u"):$(id -g "$u")::/home/$u:/bin/sh"
done >"$root/etc/passwd"
echo "wheel:x:$(getent group wheel | cut -d: -f3):$wheeler" >"$root/etc/group"
chmod 755 "$root" "$root/home"
echo evil >"$root/home/$plain/.bashrc"
chown -R "$plain:$(id -gn "$plain")" "$root/home/$plain"
chmod 700 "$root/home/$plain"
# A user's crontab: owned by them, unreadable to others, in a directory only root writes.
echo evil >"$root/var/spool/cron/$plain"
chown "$plain:$(id -gn "$plain")" "$root/var/spool/cron/$plain"
chmod 600 "$root/var/spool/cron/$plain"
mkdir -p "$work/state/snapshots"
good=0123456789abcdef0123456789abcdef
echo good >"$work/state/snapshots/$good"
python3 - "$work/state/state.db" "$(id -u "$plain")" "$(id -g "$plain")" "$plain" "$good" <<'PY'
import json, sqlite3, sys
db, uid, gid, name, snapshot = sys.argv[1:]
with sqlite3.connect(db, timeout=10) as c:
    for event, path, owner in [(101, f"/home/{name}/.bashrc", int(uid)),
                               (102, f"/var/spool/cron/{name}", 0)]:
        detail = {"existed": True,
                  "previous": {"mode": 0o600, "uid": int(uid), "gid": int(gid)}}
        c.execute("INSERT INTO event (id, ts, kind, path, severity, summary, detail_json, state,"
                  " uid, blocked, prev_snapshot) VALUES (?, 1, 'persistence', ?, 'low', 's', ?,"
                  " 'new', ?, 0, ?)", (event, path, json.dumps(detail), owner, snapshot))
PY

# With no more capabilities than the unit grants (run as root, so setpriv can drop the rest).
setpriv --bounding-set=-all,+setuid,+setgid,+chown,+dac_read_search --inh-caps=-all -- \
    "$actiond" --roots "$root" --state-dir "$work/state" --idle-secs 60 2>"$work/actiond.log" &
pids+=($!)
for _ in $(seq 100); do
    busctl --address="$DBUS_SYSTEM_BUS_ADDRESS" --no-pager status "$action" >/dev/null 2>&1 && break
    sleep 0.1
done
# The call gets through the bus and the helper answers it: there is no such event.
out=$(setpriv --reuid="$(id -u "$plain")" --regid="$(id -g "$plain")" --clear-groups \
    busctl --address="$DBUS_SYSTEM_BUS_ADDRESS" --no-pager call \
    "$action" /io/github/stratosp/Phylax1/Action "$action" Revert t 999999 2>&1) || true
if grep -q "no such event" <<<"$out"; then
    echo "ok    user can call the helper"
else
    echo "FAIL  user calling the helper: $out" >&2
    status=1
fi

# revert USER ID [GROUP]: what the helper says.
revert() {
    local user=$1 id=$2 groups=${3:+--groups=$3} out
    if out=$(setpriv --reuid="$(id -u "$user")" --regid="$(id -g "$user")" "${groups:---clear-groups}" \
        busctl --address="$DBUS_SYSTEM_BUS_ADDRESS" --no-pager call \
        "$action" /io/github/stratosp/Phylax1/Action "$action" Revert t "$id" 2>&1); then
        echo ok
    elif grep -qi "not authorized" <<<"$out"; then
        echo refused
    elif grep -q "no such event" <<<"$out"; then
        echo unknown
    else
        echo "error: $out"
    fi
}
# T13: only the owner acts on a home event at once; others need polkit (absent here), and an
# ordinary user cannot even see a system event.
expect "another account cannot revert a user's event" refused "$(revert "$wheeler" 101 "$wheel_gid")"
expect "a user cannot revert a system event" unknown "$(revert "$plain" 102)"
# Allow always needs a password, even for one's own file, and polkit is absent here.
out=$(setpriv --reuid="$(id -u "$plain")" --regid="$(id -g "$plain")" --clear-groups \
    busctl --address="$DBUS_SYSTEM_BUS_ADDRESS" --no-pager call \
    "$action" /io/github/stratosp/Phylax1/Action "$action" Allow ts 101 once 2>&1) || true
grep -qi "not authorized" <<<"$out" && out=refused
expect "the owner cannot allow without polkit" refused "$out"
# unblock-all (T07): administrators, with polkit (absent here); root at once.
unblock() {
    local user=$1 groups=${2:+--groups=$2} out
    if out=$(setpriv --reuid="$(id -u "$user")" --regid="$(id -g "$user")" "${groups:---clear-groups}" \
        busctl --address="$DBUS_SYSTEM_BUS_ADDRESS" --no-pager call \
        "$action" /io/github/stratosp/Phylax1/Action "$action" UnblockAll 2>&1); then
        echo ok
    elif grep -qi "not authorized\|only an administrator" <<<"$out"; then
        echo refused
    else
        echo "error: $out"
    fi
}
expect "an ordinary user cannot unblock-all" refused "$(unblock "$plain")"
expect "wheel cannot unblock-all without polkit" refused "$(unblock "$wheeler" "$wheel_gid")"
expect "root can unblock-all" ok "$(unblock root)"
expect "the owner reverts their own event" ok "$(revert "$plain" 101)"
expect "wheel reverts a system event" ok "$(revert "$wheeler" 102 "$wheel_gid")"
for f in "$root/home/$plain/.bashrc" "$root/var/spool/cron/$plain"; do
    expect "restored with content, owner and mode: ${f#"$root"}" "good $plain 600" \
        "$(cat "$f") $(stat -c '%U %a' "$f")"
done

[ "$status" = 0 ] || cat "$work/actiond.log" >&2
exit "$status"
