# Phylax

A lightweight persistence monitor for Arch Linux and CachyOS desktops: BlockBlock for Linux.

Phylax (Greek for *guardian*) alerts you within about a second when something sets itself
up to run at boot or login, tells you whether pacman put it there, and lets you revert it
with one click. Around that core it checks your installed AUR packages against known-bad
lists, scans the files a suspicious entry would run, and reports a few Arch-specific
security settings. The always-on core daemon is designed to idle under 25 MB of RAM.

Phylax works alongside existing tools rather than replacing them: use
[ClamUI](https://flathub.org/apps/io.github.linx_systems.ClamUI) for everyday virus
scanning, and an AUR scanner such as aur-scanner or pkgwatch for checking packages before
they build.

> **Status:** pre-alpha. The repository currently holds the project skeleton only.
> Nothing here is ready to install.

## What it does

| Module | What it gives you |
| --- | --- |
| **Persistence monitor** (core) | An alert within about a second when something adds itself to run at boot or login (systemd units, autostart entries, shell rc files, `authorized_keys`, `ld.so.preload`), showing which package created it, with one-click Allow or Revert |
| Package trust | `phylax packages`: checks installed AUR packages against community lists of known-malicious packages, and shows verdicts from your AUR scanner |
| Targeted scans | ClamAV and YARA-X on the files a suspicious entry points at, with quarantine; ClamAV is never kept running |
| Posture checks | A traffic-light report: updates, blocklisted packages, AUR scanner present, Secure Boot, disk encryption, snapshots, open ports, SSH keys, Flatpak permissions |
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
