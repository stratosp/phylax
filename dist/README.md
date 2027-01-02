# dist/

Everything that is installed outside the binaries.

| Path | Installed as |
| --- | --- |
| `systemd/phylaxd.service` | `/usr/lib/systemd/system/phylaxd.service` |
| `systemd/phylax-notify.service` | `/usr/lib/systemd/user/`, wanted by `graphical-session.target` |
| `dbus/io.github.stratosp.Phylax1.conf` | `/usr/share/dbus-1/system.d/` (system-bus policy) |
| `phylax.toml.example` | `/etc/phylax/phylax.toml` (a `backup=` file: local edits survive upgrades) |
| `PKGBUILD` | `phylax-monitor-git` package |
| `tests/` | checks for the files above; run in CI |
| `ci/package.sh` | builds and checks the package inside an Arch container |

## Build and install

```sh
cd dist && makepkg -si
sudo systemctl enable --now phylaxd
phylax-monitor status
```

## Check locally

```sh
cargo build -p phylaxd -p phylax-actiond -p phylax-notify
sudo env "PATH=$PATH" dist/tests/dbus-policy.sh   # needs dbus-daemon and busctl
dist/tests/unit.sh                                # needs systemd-analyze and strace
docker run --rm -v "$PWD:/src:ro" archlinux:latest bash /src/dist/ci/package.sh
```

## Who may call the daemon (M0)

Root owns the name. Any local user may call `GetStatus` and `GetPosture`; only members of
`wheel` may call `RefreshPosture`. polkit replaces the group check in M1.
