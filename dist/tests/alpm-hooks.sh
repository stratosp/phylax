#!/usr/bin/env bash
# Runs real pacman transactions with Phylax's hooks (#63): pacman works with the daemon
# stopped (T07), and with it running the hooks open and close the window (T09) and a foreign
# package's scriptlet output is put up for review while its own files are not (T10).
#
# For a throwaway Arch container with Phylax installed: it installs packages and starts a
# system bus. dist/ci/package.sh runs it.
set -euo pipefail

[ -e /.dockerenv ] || [ -e /run/.containerenv ] || {
    echo "refusing to run outside a container" >&2
    exit 1
}
fail() { echo "FAIL  $*" >&2; [ -f "$work/phylaxd.log" ] && cat "$work/phylaxd.log" >&2; exit 1; }
ok() { echo "ok    $*"; }

work=$(mktemp -d)
daemon=
trap '[ -n "$daemon" ] && kill "$daemon" 2>/dev/null; rm -rf "$work"' EXIT

# A package made by hand (no makepkg needed): one startup unit it lists, and one that only
# its install script writes.
probe() { # <name>
    local root=$work/$1 unit='[Service]\nExecStart=/usr/bin/true\n'
    mkdir -p "$root/etc/systemd/system"
    printf '%b' "$unit" >"$root/etc/systemd/system/$1-listed.service"
    printf 'pkgname = %s\npkgver = 1-1\narch = any\nsize = 1\n' "$1" >"$root/.PKGINFO"
    printf 'post_install() { printf "%s" >/etc/systemd/system/%s-dropped.service; }\n' \
        "$unit" "$1" >"$root/.INSTALL"
    bsdtar -C "$root" --zstd -cf "$work/$1.pkg.tar.zst" .PKGINFO .INSTALL etc
    echo "$work/$1.pkg.tar.zst"
}

mkdir -p /run/dbus /var/lib/phylax
dbus-uuidgen --ensure
if ! busctl --no-pager list >/dev/null 2>&1; then
    dbus-daemon --system --fork
fi

# The daemon is stopped: the transaction must go through, with a warning from each hook.
out=$(pacman -U --noconfirm "$(probe phylax-stopped)" 2>&1) || fail "pacman failed: $out"
[ "$(grep -c 'the daemon is not running' <<<"$out")" = 2 ] || fail "expected two warnings: $out"
[ -f /etc/systemd/system/phylax-stopped-dropped.service ] || fail "the scriptlet did not run"
ok "pacman works with the daemon stopped"

mkdir "$work/state"
/usr/bin/phylaxd --state-dir "$work/state" >"$work/phylaxd.log" 2>&1 &
daemon=$!
for _ in $(seq 100); do
    busctl --no-pager status io.github.stratosp.Phylax1 >/dev/null 2>&1 && break
    sleep 0.2
done
busctl --no-pager status io.github.stratosp.Phylax1 >/dev/null || fail "the daemon did not start"

out=$(pacman -U --noconfirm "$(probe phylax-probe)" 2>&1) || fail "pacman failed: $out"
grep -q 'phylax-monitor: warning' <<<"$out" && fail "a hook was not accepted: $out"
grep -q 'transaction window opened' "$work/phylaxd.log" || fail "no window was opened"
grep -q 'transaction window closed' "$work/phylaxd.log" || fail "the window was not closed"
ok "pacman's hooks open and close the window"

events=$(busctl --no-pager call io.github.stratosp.Phylax1 /io/github/stratosp/Phylax1 \
    io.github.stratosp.Phylax1.Daemon ListEvents tu 0 100)
grep -q 'phylax-probe-dropped.service' <<<"$events" || fail "no event for the scriptlet: $events"
grep -q 'phylax-probe-listed.service' <<<"$events" && fail "event for a listed file: $events"
ok "the scriptlet's unit is put up for review, the listed one is not"

out=$(pacman -R --noconfirm phylax-probe 2>&1) || fail "pacman -R failed: $out"
grep -q 'phylax-monitor: warning' <<<"$out" && fail "a hook was not accepted: $out"
ok "removal goes through the window too"
