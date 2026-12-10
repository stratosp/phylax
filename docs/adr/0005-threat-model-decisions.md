# 0005 — Decisions from the threat model: AUR scriptlets, failure mode, brokers, feed signing

## Context

The first threat model (`docs/THREAT-MODEL.md`, 10 December 2026) found four questions
the architecture had not answered, listed there as D1–D4. On 10 December 2026 the owner
accepted the recommendation for each. This record amends ADR 0003 (decision 3) and
ADR 0004 (rule 3).

## Decision

1. **AUR scriptlets are not trusted by being inside a pacman transaction (D1, T10).**
   Inside a transaction, writes to watched paths are trusted as before when they are
   files listed in the package being installed, from any repository, or side effects of
   a sync-repository package's scriptlets and hooks. Side effects of a **foreign**
   package's scriptlets (`.install`, or alpm hooks it ships; foreign as in `pacman -Qm`)
   are not trusted: they take the alert-and-revert path and raise a review prompt, with
   the package named as provenance.
2. **Blocking fails open when `phylaxd` stops (D2, T08).** The BPF-LSM programs are tied
   to the daemon's lifetime and are not pinned, so they detach when it exits. On that
   event `phylax-notify` alerts at once ("Protection is off"), systemd restarts the daemon
   (`Restart=on-failure`), and posture shows red until blocking is back. A stop requested
   by an administrator (`systemctl stop`) is logged and shown the same way.
3. **Writes by brokers are judged on content (D3, T01).** Phylax keeps a list of brokers:
   programs that write startup entries on another program's behalf (the systemd system and
   user managers, `crontab`, dconf, and Plasma's autostart services). A broker's write to
   the blocked tier is trusted only if the new entry points at a package-owned file
   (a unit, a symlink target, an `Exec=` program, a cron command). Otherwise it is
   refused like an untrusted write. Tracing the requesting process through D-Bus is
   deferred until after the M1 release.
4. **Feed signing is decided at M3b (D4, T30).** The two options stay open: Sigstore
   keyless signing tied to the build workflow's identity, or an Ed25519 key in a protected
   CI environment with a documented rotation. Either way the client pins what it trusts,
   rejects older or expired bundles, and keeps the previous bundle on failure.

## Consequences

- ADR 0004 rule 3 now reads "pacman, except side effects of AUR packages' scriptlets".
  AUR packages install normally; what their scriptlets write is reviewed.
- Failing open leaves a gap between a crash and the restart. It is visible (alert and red
  posture) and short, and it avoids a system where nobody can approve a write or run an
  update.
- `systemctl --user enable` of a unit shipped by a package raises no prompt;
  `systemctl --user link /tmp/x.service` is refused.
- M1 issues carry these acceptance criteria, each a test that cites its threat ID:
  - T10: a fixture package's scriptlet writes a unit into a watched path inside a
    transaction; the write is reverted and a review prompt raised. A file listed in that
    package, and a sync-repository package's scriptlet output, raise nothing.
  - T08: killing `phylaxd` detaches the programs, writes succeed, `phylax-notify` alerts
    within 5 seconds, and posture is red until the restart.
  - T01: from an untrusted script, `systemctl --user link` of a unit outside package-owned
    paths is refused; `systemctl --user enable` of a package-owned unit is allowed;
    `crontab` adding a command that is not package-owned is refused.

## Status

Accepted (2026-12-10). Amends ADR 0003 decision 3 and ADR 0004 rule 3.
