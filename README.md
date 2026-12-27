# phylax-monitor

The AUR package `phylax-git` is [a different project](https://github.com/jakeb-grant/phylax);
ours is `phylax-monitor-git` (ADR 0009).

A lightweight persistence monitor for Arch Linux and CachyOS desktops: BlockBlock for Linux.

Phylax (Greek for *guardian*) stops untrusted programs from setting themselves up to run
at boot or login. Updates through pacman and apps from the official repos go through
untouched; anything else is blocked and you're asked, in plain language, whether to allow
it. Around that core it checks your installed AUR packages against known-bad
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
| **Persistence monitor** (core) | Blocks untrusted writes to startup locations (systemd units, autostart entries, cron, `authorized_keys`, `ld.so.preload`, `sudoers`, `pam.d`) using BPF-LSM, and asks you; shell profiles and launchers get an alert with one-click Revert. Falls back to alert-and-revert if the kernel doesn't allow blocking |
| Package trust | `phylax-monitor packages`: checks installed AUR packages against community lists of known-malicious packages, and shows verdicts from your AUR scanner |
| Targeted scans | ClamAV, YARA-X and the daily Phylax detection feed on the files a suspicious entry points at, with quarantine; nothing is kept running between scans |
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
