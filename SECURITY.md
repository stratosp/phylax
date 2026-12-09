# Security policy

Phylax is security software that runs with root privileges, so vulnerabilities in it
matter. Thank you for taking the time to report one responsibly.

## Supported versions

Phylax is pre-alpha and has no releases yet. Only the latest commit on `main` is
supported. Once releases exist, this table will list which versions receive fixes.

| Version | Supported |
| --- | --- |
| `main` (latest commit) | Yes |
| Anything older | No |

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for a security problem.**

Report it privately through GitHub:

1. Go to the repository's **Security** tab.
2. Choose **Report a vulnerability** (GitHub private vulnerability reporting).
3. Describe the issue, the affected component (for example `phylaxd`, `phylax-actiond`,
   the BPF-LSM programs or the D-Bus interface), how to reproduce it, and its impact.

Only the maintainer can see the report. If you cannot use GitHub's private reporting,
open a public issue that says only "Security contact requested", with no details, and
the maintainer will arrange a private channel.

## What to expect

| Step | Target |
| --- | --- |
| Acknowledge the report | within 7 days |
| Initial assessment and severity | within 14 days |
| Fix or mitigation for high or critical issues | as soon as practical, aiming for 30 days |
| Public disclosure | coordinated with you, after a fix is available |

Each fix includes a root-cause analysis, and where possible the whole class of bug is
fixed, not just the reported instance. Published advisories use GitHub Security
Advisories with a CWE identifier.

Phylax is maintained by one person in their own time, so these are targets, not
guarantees. You will be credited in the advisory unless you prefer otherwise.

## Scope

In scope:

- Privilege escalation, sandbox escape or code execution through `phylaxd`,
  `phylax-actiond`, the D-Bus interface, polkit rules or the BPF-LSM programs.
- Ways to bypass blocking, approve a blocked write without authentication, or tamper with
  the baseline, quarantine or detection-feed bundles.
- Parser bugs in anything Phylax reads (config, pacman records, Flatpak metadata, SSH key
  headers, detection-feed bundles) that cause crashes or misbehaviour.
- Secrets or credentials committed to this repository.
- Weaknesses in the build, CI or release pipeline.

Out of scope:

- Vulnerabilities in third-party tools Phylax integrates with (ClamAV, ClamUI, AUR
  scanners, Kunai, OpenSnitch). Please report those upstream.
- Attacks that require an attacker who already has root on the machine (see
  `docs/ARCHITECTURE.md` §5, "Limits").
- Missing hardening on your own system that Phylax merely reports.

## Safe harbour

Good-faith research that follows this policy, avoids privacy violations and data
destruction, and does not degrade other people's systems is welcome. The maintainer will
not pursue or support legal action over it.

## How this project protects itself

- Memory-safe Rust; `unsafe` is forbidden outside one documented crate (ADR 0003).
- Branch ruleset on `main`: pull requests and passing CI required; no force pushes or
  deletion.
- CI on every pull request: clippy with warnings as errors, tests, `cargo deny`
  (licences and RustSec advisories) and gitleaks secret scanning.
- GitHub secret scanning with push protection; Dependabot updates for Rust crates and
  SHA-pinned GitHub Actions.
- Weekly OpenSSF Scorecard analysis.
- Compliance self-assessment against ASD's Information security manual in
  `docs/compliance/`.
