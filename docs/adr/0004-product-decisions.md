# 0004 — Product decisions: audience, trust, approvals, first run, online features, distribution

## Context

On 8 December 2026 the owner worked through ten design questions. Question 2 (blocking) is
recorded in ADR 0003. This record covers the rest. Details live in `docs/ARCHITECTURE.md`
section 1a.

## Decisions

1. **Audience:** technical users first. Every alert leads with a plain-language summary
   line, with technical detail underneath, so less technical users can be served later
   without redesign.
3. **Trust policy:** auto-allow pacman and programs from the official repos; block and ask
   for untrusted interpreters, unowned binaries and AUR programs, judged on the whole
   process chain.
4. **Approvals:** Keep blocked, Revert and Quarantine are one click. Allow requires polkit
   authentication (`auth_self_keep` for the user's home folder, `auth_admin_keep` for system
   locations), with "Allow once" or "Always allow this app here".
5. **First run:** verify package-owned files against pacman's install-time checksums
   silently; put everything else on a short, pre-checked review list. "Re-verify my system"
   stays available.
6. **Watched locations:** two tiers. Core locations are blocked; high-churn locations
   (shell profiles, launchers, `~/.ssh/config`) get alert-and-revert. Any location can be
   promoted to blocked in settings.
7. **Accounts:** users handle their own home folder; members of `wheel` handle system
   locations; an admin can mark an account as managed so its approvals go to an admin.
   Blocked writes wait for the right person's next login.
8. **GUI toolkit:** Slint.
9. **Online features:** one first-run switch, on by default, covering blocklist updates,
   CIRCL known-file hash lookups and the Phylax detection feed. VirusTotal and MalwareBazaar
   (which need the user's own API key) live in Advanced settings. Files are never uploaded.
   All network access stays in user-level processes.
9b. **Detection feed (new milestone M3b):** a GitHub Actions pipeline builds one tested,
   Linux-filtered, signed bundle daily from YARA Forge, abuse.ch exports and selected ClamAV
   third-party signatures. Clients load it only during scans.
10. **Distribution:** AUR (`phylax-monitor`, `phylax-monitor-bin`; renamed by ADR 0009) first, then a proposal to the CachyOS
   repositories, with Arch `extra` as the long-term aim. Releases are signed, built by CI and
   reproducible where possible.

## Consequences

- M1 grows (blocking, first run, approvals, accounts); M3b is added.
- The detection feed needs a maintainer to triage false positives and to track source
  licences.
- Packaging must stay clean (standard paths, no vendored surprises) so a repository
  maintainer can adopt it.

## Status

Accepted (2026-12-08). Rule 3 amended by ADR 0005 (AUR scriptlets).
