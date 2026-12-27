#!/usr/bin/env bash
# Builds the package from the checkout mounted at /src inside an archlinux container,
# lints it with namcap, installs it and starts the daemon on a real system bus.
#
#   docker run --rm -v "$PWD:/src:ro" archlinux:latest bash /src/dist/ci/package.sh
#
# It is the check for `makepkg` + `namcap` + "install and ask the daemon" in issue #19.
set -euo pipefail

pacman -Syu --noconfirm --needed base-devel git namcap dbus polkit cargo rust-src bpf-linker >/dev/null
git config --system --add safe.directory '*'

useradd -m builder
build=/home/builder/pkg
mkdir "$build"
# Build the commit under test, not whatever the default branch is.
sed 's|git+https://github.com/stratosp/phylax-monitor.git|git+file:///src|' /src/dist/PKGBUILD >"$build/PKGBUILD"
chown -R builder: "$build"
cd "$build"
runuser -u builder -- makepkg --noconfirm --nocheck --cleanbuild

echo "--- namcap"
pkg=$(ls ./phylax-monitor-git-[0-9]*.pkg.tar.zst)
namcap PKGBUILD | tee /tmp/namcap-pkgbuild
namcap "$pkg" | tee /tmp/namcap-package
if grep -h ' E: ' /tmp/namcap-pkgbuild /tmp/namcap-package; then
    echo "namcap reported errors" >&2
    exit 1
fi

echo "--- package contents"
bsdtar -tf "$pkg" | grep -E 'usr/bin|etc/|system|dbus-1'
pacman -U --noconfirm "$pkg" >/dev/null
# The example config is a tracked config file: pacman keeps local edits on upgrade.
pacman -Qii phylax-monitor-git | grep -q 'etc/phylax/phylax.toml'
pacman -Qii phylax-monitor-git | grep -E '^(Name|Version)'

echo "--- start the daemon on the system bus and ask it"
mkdir -p /run/dbus /var/lib/phylax
dbus-uuidgen --ensure
# In this container Arch's activation helper is root:root, so the bus (user dbus) could not
# run it. Give it the usual group so that D-Bus activation can be tested without systemd.
chown root:dbus /usr/lib/dbus-daemon-launch-helper
chmod 4750 /usr/lib/dbus-daemon-launch-helper
dbus-daemon --system --fork
# The unit cannot run without systemd as PID 1, so run what ExecStart runs.
/usr/bin/phylaxd --state-dir /var/lib/phylax &
daemon=$!
for _ in $(seq 50); do
    busctl --no-pager status io.github.stratosp.Phylax1 >/dev/null 2>&1 && break
    sleep 0.2
done
useradd -m tester
runuser -u tester -- phylax-monitor status

echo "--- D-Bus starts the helper when it is called"
# There is no event 1, so "no such event" is the helper itself answering.
out=$(runuser -u tester -- busctl --no-pager call io.github.stratosp.Phylax1.Action \
    /io/github/stratosp/Phylax1/Action io.github.stratosp.Phylax1.Action Revert t 1 2>&1) || true
grep -q "no such event" <<<"$out" || { echo "activation failed: $out" >&2; exit 1; }

echo "--- real pacman transactions with the hooks"
kill "$daemon"
wait "$daemon" || true
bash /src/dist/tests/alpm-hooks.sh
