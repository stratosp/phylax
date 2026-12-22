# 0008 — Scriptlet trust needs a signature, not just a repository name

## Context

ADR 0005 (decision 1) trusts the side effects of a sync-repository package's scriptlets and
hooks, and not those of a foreign package, "foreign as in `pacman -Qm`". That test compares
names only. A malicious AUR package can take a repository package's name, and helpers such
as aurutils serve AUR builds from a local repository, which then lists them.

pacman records how it validated each package in `%VALIDATION%` in
`/var/lib/pacman/local/<name>-<version>/desc`. Observed values:

| Installed how | Recorded | Where observed |
| --- | --- | --- |
| Signed repository | `pgp` (some also `sha256`) | owner's CachyOS machine, all 1,412 repository packages |
| `makepkg` then `pacman -U` | `none` | owner's CachyOS machine; Arch container |
| Unsigned local repository, `SigLevel` `Optional TrustAll` or `Never` | `sha256` | Arch container, pacman 7.1.0 |

## Decision

A package's scriptlets and hooks are trusted only if a configured repository lists its name
**and** its record for that exact version includes `pgp`
(`SyncDatabases::scriptlets_trusted`). Anything else, including a missing or unreadable
record, is untrusted and takes the path ADR 0005 gives foreign packages.

"Foreign" keeps the meaning of `pacman -Qm` wherever it is shown to the user.

## Consequences

- A package from an unsigned third-party repository is now reviewed like an AUR package.
- A locally built package signed with a key the user added to pacman's keyring still passes.
  Adding that key is the user saying they trust it.
- pacman writes a package's record after extracting its files. While `pre_install` or
  `pre_upgrade` runs, the new version has no record yet (observed with pacman 7.1.0), so the
  transaction window (#62) must ask after installation, not while the scriptlet runs.

## Status

Accepted (2026-12-22, decided on #54). Amends ADR 0005 decision 1.
