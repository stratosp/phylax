# Phylax

Lightweight desktop security for Arch Linux and CachyOS.

Phylax (Greek for *guardian*) watches the places malware uses to persist, checks AUR
packages before they build, runs ClamAV scans only when they are needed, and reports
your system's security posture. The always-on core daemon is designed to idle under
25 MB of RAM.

> **Status:** pre-alpha. The repository currently holds the project skeleton only.
> Nothing here is ready to install.

## What it does

| Module | What it gives you |
| --- | --- |
| Persistence monitor | An alert within about a second when something adds itself to run at boot or login (systemd units, autostart entries, shell rc files, `authorized_keys`, `ld.so.preload`), with one-click Allow or Revert |
| Supply-chain gate | `phylax pkgcheck` / `phylax aur`: static checks of a PKGBUILD and its install scripts before anything builds |
| Scan broker | ClamAV scans (CLI, Dolphin menu, USB drives, Downloads) with four modes from *off* to *resident*, so ClamAV's memory is only used when you choose |
| Posture checks | A traffic-light report: firewall, updates, Secure Boot, disk encryption, snapshots, open ports, SSH keys, Flatpak permissions |
| Behaviour sensor (optional) | eBPF-based behaviour rules using Kunai's event stream |

## Design principles

1. **Light to run.** Event-driven; heavy tools run only on demand.
2. **Integrate first.** Use ClamAV, clamonacc, firewalld/ufw, lynis, OpenSnitch and others
   through their native interfaces instead of rewriting them.
3. **Absorb only where it is cheaper.** Small in-process reads replace spawned tools when
   that saves a resident process or repeated fork/exec.
4. **Local-first.** The root daemon has no network access. Cloud lookups are opt-in.
5. **Least privilege.** A read-only watcher, and a separate helper that changes files
   only after polkit approval.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design.

## Building

Requires a stable Rust toolchain (see `rust-toolchain.toml`).

```sh
cargo build --workspace
cargo test --workspace
```

## Licence

GPL-3.0-or-later. See [`LICENSE`](LICENSE).
