# 0002 — Refocus on persistence monitoring; integrate ClamUI and AUR scanners

## Context

The original design had five modules, including a ClamAV scan broker with its own GUI flow
and a PKGBUILD analyser. A market check in December 2026 found:

- **ClamUI** (in Arch's official repos) already provides interactive, scheduled and
  on-access ClamAV scanning, quarantine, file-manager integration, a tray icon and a
  security-audit dashboard (firewall, SSH hardening, Lynis, chkrootkit).
- After the June 2026 AUR supply-chain attack, several maintained AUR scanners appeared
  (aur-scanner, pkgwatch, aurscan, aur-guard and others), hooking into paru and yay, along
  with community blocklists of known-malicious packages (aggregated by archcanary).
- No desktop tool continuously monitors persistence locations with revert. That exists
  only in enterprise products (for example Elastic's file-integrity rules).

## Decision

1. The persistence monitor is Phylax's headline feature and lands right after the skeleton.
2. Replace the PKGBUILD analyser with **package trust**: integrate an existing AUR scanner
   through its output, check installed foreign packages against community blocklists, and
   attribute persistence events to the owning package.
3. Replace the scan broker with **targeted scans**: ClamAV and YARA-X only on files that
   Phylax's events point at. Leave interactive, scheduled and on-access scanning to ClamUI.
4. Keep posture checks to the Arch-specific ones ClamUI does not cover.
5. Rename the crate `phylax-pkgcheck` to `phylax-pkgtrust`; drop `rules/pkgcheck/`.

## Consequences

- Smaller scope, faster to a useful release, clearly differentiated.
- Phylax depends on third-party projects for scanning UX and pre-build checks; their
  output formats become interfaces we must track.
- Phylax recommends ClamUI and an AUR scanner rather than competing with them.

## Status

Accepted (2026-12-08).
