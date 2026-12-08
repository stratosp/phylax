# 0001 — Licence: GPL-3.0-or-later

## Context

Phylax should be able to reuse free code where that lowers resource use or effort:
GPL-3 projects (OpenSnitch, possibly Kunai) and permissive ones (YARA-X, Kapitano).
ClamAV's libclamav is GPL-2.0-only, which cannot be combined with GPL-3 code in one
binary.

## Decision

License Phylax's own code as GPL-3.0-or-later. Use ClamAV only through `clamd`'s Unix
socket or by spawning `clamscan`, never by linking libclamav. `cargo deny` enforces the
allowed dependency licences.

## Consequences

- GPL-3 and permissive code can be copied in with attribution.
- Any GPL-2.0-only library is off-limits for linking.
- Distributors must provide source, which suits an open-source security tool.

## Status

Accepted (2026-12-08).
