# 0009 — The project is phylax-monitor

## Context

The AUR package `phylax-git` belongs to another project,
[jakeb-grant/phylax](https://github.com/jakeb-grant/phylax), a polkit authentication agent
that installs `/usr/bin/phylax`. Its version was higher than ours, so `paru -Syu` replaced
a test install of this project with it (THREAT-MODEL.md T35).

## Decision

The project is **phylax-monitor**. Amends the distribution decision in ADR 0004: the
packages are `phylax-monitor-git` (from `main`), `phylax-monitor` and `phylax-monitor-bin`.

The command is `phylax-monitor` too: `/usr/bin/phylax` was the one file both projects
installed, so this package no longer conflicts with the other one.

Unchanged, because none of them is shared with the other project: the daemons `phylaxd` and
`phylax-actiond`, the crate names, the D-Bus names, the polkit actions, the unit names and the
paths under `/etc/phylax`, `/var/lib/phylax`, `/usr/lib/phylax` and `/usr/share/phylax`.
"Phylax" remains the short name in text.

## Open

- **Repository.** When `stratosp/phylax` is renamed to `stratosp/phylax-monitor`, update the
  URLs in `dist/PKGBUILD`, `Cargo.toml`, the unit files and the documentation. GitHub
  redirects the old ones until a new repository takes the old name.
