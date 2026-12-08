# AGENTS.md — working on Phylax

Instructions for AI coding agents (and humans) contributing to this repository.
Read this file fully before changing anything.

## What this project is

Phylax is a lightweight persistence monitor for Arch Linux and CachyOS desktops, written
in Rust. Its core watches persistence locations and offers one-click revert; around that
it checks installed AUR packages against blocklists, scans the files its events point at
and reports Arch-specific posture. It deliberately does **not** duplicate ClamUI
(interactive scanning, security audit) or AUR scanners such as aur-scanner and pkgwatch
(pre-build checks): it integrates them (ADR 0002).

**`docs/ARCHITECTURE.md` is the source of truth for the design.** If a task conflicts
with it, stop and raise the conflict in the PR description
instead of improvising.

## Commands

```sh
cargo build --workspace
cargo fmt --all                                    # format
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check                                   # licences, advisories, sources
./target/debug/phylax posture                      # try the CLI
```

All of `fmt --check`, `clippy -D warnings`, `test` and `deny check` must pass before a
commit. CI runs the same commands.

## Repository map

| Path | Owns | Milestone |
| --- | --- | --- |
| `crates/phylax-dbus` | D-Bus names, interfaces, signals — the contract between processes | M0 (first) |
| `crates/phylax-core` | Config, event model, severities, rules engine | M0 |
| `crates/phylax-store` | SQLite schema, migrations, baseline, events | M0–M1 |
| `crates/phylax-posture` | One module per posture check | M0 |
| `crates/phylax-sensors` | inotify watcher, pacman transaction window, SUID sweep | M1 |
| `crates/phylax-pkgtrust` | AUR scanner integration, blocklist checks, package provenance | M1–M2 |
| `crates/phylax-scan` | Targeted scans: clamd/clamscan client, YARA-X, quarantine | M3 |
| `bins/phylaxd` | Always-on, read-only daemon | M0–M1 |
| `bins/phylax-actiond` | Privileged helper for allow/revert/quarantine (polkit-gated) | M1 |
| `bins/phylax-notify` | Session notifications and tray | M1 |
| `bins/phylax` | CLI | all |
| `bins/phylax-gui` | Slint dashboard | M4 |
| `rules/` | YAML rules: `persistence/`, `behaviour/` | M1+ |
| `dist/` | systemd units, polkit policy, alpm hooks, D-Bus service files, PKGBUILD | M0+ |
| `tests/fixtures/` | Malicious and benign samples used by tests | all |
| `docs/adr/` | Architecture decision records | all |

One agent should own one crate per task. Changes that cross crates go through
`phylax-dbus` or `phylax-core` types, never through ad-hoc shared state.

## Hard rules

1. **Resource budget.** `phylaxd` must idle under 25 MB RSS and near 0% CPU;
   `phylax-notify` under 10 MB. No polling loops: use inotify, D-Bus signals and
   systemd timers. Heavy tools (clamd, lynis, rkhunter) are never kept resident by default.
2. **No network in root processes.** `phylaxd` and `phylax-actiond` never open network
   sockets (the unit sets `PrivateNetwork=yes`). Network lookups (VirusTotal, AUR
   blocklists, OSV) live in the CLI/GUI, run as the user, and are opt-in.
3. **Read-only daemon.** `phylaxd` never writes outside `/var/lib/phylax`. Every change to
   the system goes through `phylax-actiond` after a polkit check.
4. **No `unsafe`.** `unsafe_code` is forbidden workspace-wide. If FFI is unavoidable,
   propose it in an ADR first.
5. **Licences.** Phylax is GPL-3.0-or-later. Never link GPL-2.0-only code (for example
   libclamav): talk to `clamd` over its socket. New dependencies must pass `cargo deny`
   and be justified in the PR description (what it does, its size, why not std).
6. **Integrate before absorbing.** Never rebuild what ClamUI or an AUR scanner already
   does (interactive scanning, security audit, PKGBUILD analysis); integrate it instead.
   Prefer the existing tool's native interface. Reimplement
   only where `docs/ARCHITECTURE.md` says "Absorb", or where you can show it removes a
   resident process or repeated fork/exec.
7. **Testable filesystem access.** Code that reads system paths takes its roots as a
   parameter (see `phylax_posture::Roots`) so tests point it at fixture directories.
   Tests never read or write the host's real `/etc`, `/sys`, `/var` or home directory.
8. **Tests first.** Add fixtures and failing tests before the implementation.
9. **Document public items.** `missing_docs` is on; every public item gets a doc comment.

## Workflow

- Branch per task: `m<milestone>/<short-name>`, for example `m0/posture-firewall`.
- Small PRs: one check, one module or one feature. Describe what changed, how it was
  tested, and any deviation from the architecture.
- Record decisions that change the architecture as a new file in `docs/adr/`.
- Never commit secrets, real malware samples or files from your own machine. Test
  "malware" is inert text (EICAR, fake persistence entries).

## Current status

- M0 in progress. Done: workspace skeleton, CI, Secure Boot posture check, `phylax posture`.
- Next M0 tasks: D-Bus interface in `phylax-dbus`; config model in `phylax-core`; store
  schema; remaining posture checks (system updated, disk encryption, snapshots, network
  listeners, SSH key passphrases, Flatpak permissions, companion tools present);
  `phylaxd` exporting `GetStatus` and `GetPosture`.
- Then M1, the headline feature: the persistence monitor (see `docs/ARCHITECTURE.md` §4A).
- Blocklist and AUR scanner posture checks arrive with M2, once their formats are verified.
