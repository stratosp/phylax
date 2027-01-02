# Phylax threat model

| | |
| --- | --- |
| Version | 4 |
| Date | 13 December 2026 |
| Covers | Architecture as of `docs/ARCHITECTURE.md` and ADRs 0001–0004, milestones M0–M5 |
| Method | STRIDE per trust boundary, then per element; attacker capabilities stated first |
| Next review | M0 exit (see "Keeping it current") |

This document answers four questions: what Phylax protects, from whom, where the
boundaries are, and what stops each attack. Each threat has an ID (`T01`…) that issues, PRs
and tests can cite. The threat model is evidence for ISM-1238 and ISM-2039 in
`docs/compliance/ism-software-development.csv`.

Status in the tables uses: **In place** (code or settings exist), **Planned** (designed,
milestone shown), **Open** (needs a design decision or more work before that milestone),
**Accepted** (residual risk, with the reason).

## 1. What Phylax protects

| ID | Asset | Why it matters |
| --- | --- | --- |
| A1 | Startup and login locations (the watched paths in ARCHITECTURE §4A) | The core promise: untrusted code does not persist |
| A2 | Phylax's own trust state: baseline, allow rules, transaction window, `state.db` | Whoever can change it decides what is "trusted" |
| A3 | The user's decision: the prompt, its wording and the Allow path | A tricked approval defeats blocking |
| A4 | The system's ability to boot and update | A bad block can stop pacman or a login |
| A5 | Contents of user files, snapshots and quarantine | Phylax reads private files as root; they must not leak |
| A6 | Detection data: feed bundle, blocklists, rules | Poisoned data causes misses or false-positive storms |
| A7 | Phylax's code and releases | A compromised release is root on every user's machine |

## 2. Who attacks, and what they can do

| ID | Attacker | Capabilities assumed | In scope |
| --- | --- | --- | --- |
| X1 | Malware running as the desktop user | Runs any code as the user; uses user namespaces, D-Bus session and system bus, any program on the system | **Yes: primary adversary** |
| X2 | Malicious AUR package | Runs as the user during `makepkg`; runs as **root** in its `.install` scriptlet inside a pacman transaction | Yes |
| X3 | Another local account on the same machine | Its own uid; can call Phylax over the system bus | Yes |
| X4 | Network attacker | Intercepts or alters traffic between the CLI and feed, blocklist or lookup servers | Yes |
| X5 | Supply-chain attacker against Phylax | Compromised crate, GitHub Action, maintainer account, feed source, or text that steers an AI coding agent | Yes |
| X6 | Attacker who already has root or kernel code execution | Can unload BPF programs, edit `state.db`, stop services | **No** (ARCHITECTURE §5 "Limits"). Phylax aims to catch the step *to* root, not to survive it |
| X7 | Physical access, firmware, boot chain | Evil-maid, firmware implants | No. Secure Boot and LUKS posture checks only inform |

Assumptions: the kernel, systemd, D-Bus, polkit, pacman and the official Arch/CachyOS
repositories are trusted. The user is not assumed to read prompts carefully.

## 3. Trust boundaries

```
 Internet ──TB5──▶ phylax-monitor CLI / GUI (user) ──TB1──▶ D-Bus system bus ──▶ phylaxd (root)
   feed, blocklists,      │                          │  polkit                │
   CIRCL, VirusTotal      │ hand-off of lists        ▼                        │ loads, reads
                          └────────TB2────────▶ phylax-actiond (root) ◀───────┤ BPF maps
                                                     │ writes, reverts,       ▼
 pacman + alpm hooks (root) ──TB4──▶ transaction     │ quarantines     ── TB3 ── kernel:
                                     window          ▼                  BPF-LSM hooks
 Untrusted file contents ──TB6──▶ parsers and scanners      /var/lib/phylax, $HOME, /etc

 GitHub repo, CI, Dependabot, AI agents ──TB7──▶ release artefacts ──▶ users' machines
```

| Boundary | From → to | What crosses it |
| --- | --- | --- |
| TB1 | User session → root services | D-Bus method calls, signal subscriptions |
| TB2 | Any caller → `phylax-actiond` | Allow, revert, quarantine, restore, settings requests after polkit |
| TB3 | Kernel hook ↔ `phylaxd` | Allow rules (BPF maps) down; refused-write events up |
| TB4 | pacman → `phylaxd` | Transaction begin and end, package ownership |
| TB5 | Internet → user processes → root | Feed bundle, blocklists, lookup results; lists handed to `/var/lib/phylax/lists` |
| TB6 | Attacker-written files → code running as root | Unit files, `.desktop` files, shell profiles, executables being scanned |
| TB7 | Development → release | Source, dependencies, CI workflows, signing keys, AUR packages |

## 4. Threats

### 4.1 Blocking and the trust decision (TB3; M1)

| ID | STRIDE | Threat | Mitigation | Status |
| --- | --- | --- | --- | --- |
| T01 | E, T | **Write by proxy.** X1 asks a trusted broker to write for it, so the process chain at the hook belongs to the broker. For example, `systemctl --user link /tmp/x.service` (the systemd user manager writes the symlink), `crontab` (setuid helper), dconf or Plasma services over D-Bus | Keep a list of known brokers. Writes by a broker into the blocked tier are judged on **what** is written: a symlink or entry pointing at a file outside package-owned paths is refused. D-Bus caller tracing after the M1 release. M1 tests cover `systemctl --user link`, `enable` and `crontab` from an untrusted script | Designed: ADR 0005, ADR 0007 §6.2 (in-kernel symlink check, user-space revert for other writes) |
| T02 | S | **Process-chain spoofing.** `comm` or `argv[0]` faked; parent exits and PID is reused before user space reads `/proc`; program run from `memfd` or a deleted file | Decide trust in the BPF program from kernel data (`exe_file` inode and the ancestors' executables), not from names or `/proc` reads later. An executable with no path on disk, or a deleted one, is untrusted | Designed: ADR 0007 §1–§3 (task state set at exec, file identity with generation; kernel reads verified in `bpf-trust`). Implemented in #67: per-task records (hash map keyed by task address, removed in `task_free`), file identity from the exec hooks, kernel re-checks of owner, mode and link count; privileged tests cover a copied binary, a deleted executable, a process with an unlisted parent, a child of an untrusted parent and a tainted target. #68: processes older than the programs are judged by their parents' executables, read in the kernel (ADR 0007 addendum); a parent that had already exited is not seen. #68: a process blamed only on a program that a package installed and that is verified afterwards is judged again from what it and its parents run; tampered processes, scripts and interpreters keep their verdict (ADR 0007 addendum, which states the gap) |
| T03 | T | **Interpreter laundering.** Malware runs trusted `bash`, `python` or `perl` with `-c`, stdin or a script in `/tmp`, so every executable in the chain is package-owned | An interpreter is trusted only when its script argument is a package-owned file. `-c`, stdin and non-package scripts make the chain untrusted | Designed: ADR 0007 §4 (shebang identity, `env` carry; interpreters run directly are untrusted). Implemented in #67 with privileged tests for `sh -c`, `sh script`, a pipe into `sh`, an untrusted and a trusted shebang script, and `env` with and without a pending script |
| T04 | T | **Hook gaps.** Persistence written by a path the hooks miss: renaming a parent directory (`mv ~/.config ~/.config.old`, then recreate it), hard links, `truncate`, `chmod`/xattr changes, a symlink planted over a watched directory | Hook rename and unlink of **ancestors** of watched paths. Match on the resolved dentry at hook time. A bypass test suite (one fixture per technique) is an M1 exit criterion Loader (#68, part 1): the watch map is planned with every ancestor, the first missing name and each symlink on the way. | Designed: ADR 0007 §6.1 (technique-to-hook table); bypass suite is the exit test. #66 implements the hooks and resolves the dentry in the kernel (`inode_*`, `file_open`, `file_permission`, truncate, mount); privileged tests cover each hook Fallback mode (#59): the inotify watcher also watches every existing ancestor of a watched path, re-arms by path and inode when one is renamed away or recreated, and announces what a late-appearing directory already holds.. #68: the watched identities are rebuilt after file changes, transactions and `Reload()`, so a file replaced by rename is watched again; between the replacement and the rebuild a single watched file is not covered in the kernel. A kernel that moves a hook's arguments can turn a hook into a silent allow (seen with Linux 7.4 and file creation): the loader checks argument names in BTF and refuses a layout it does not know |
| T05 | T | **Unlisted locations.** Startup paths missing from §4A. Candidates verified in #51 (ARCHITECTURE §4A lists the sources); still unconfirmed and left out: `~/.config/mimeapps.list`, boot loader entries (the ESP mount point varies), and the other paths named in the #51 PR | Verify each against systemd, PAM, the shells and Plasma 6, and add it to a tier. ARCHITECTURE §8 still lists "full Plasma 6 autostart path list" (the paths read by `startplasma` and the autostart KCM are in) Loader (#68, part 1): a pattern is covered in the kernel only for the names that exist when the map is planned; new matching names are left to inotify. | Designed: `phylax-core` `paths.rs`; the unconfirmed paths are the owner's call |
| T06 | T | **Trust inherited by a swapped binary.** "Always allow this app here" is keyed on a path that the user can write (`~/.local/bin`, an AppImage), so X1 replaces the file and inherits the trust | Key allow rules on path **and** BLAKE3 hash **and** owner. A changed hash prompts again Allow (#75): the program is hashed again at approval time and a changed one is refused. A change found afterwards has no known writer, so it is accepted as content only, never as a rule. | Designed: ADR 0007 §5 (identity plus ctime in the kernel, BLAKE3 in user space). Store side done (#52): `allow_rule` is matched on path, content hash, owner, program and program hash together, and a `once` rule is spent by one atomic statement |
| T07 | D | **Bad block stops updates or login** (A4) | pacman auto-allow; blocked tier scoped to listed paths; `phylax-monitor unblock-all` (admin); documented recovery from a TTY or rescue shell. Hooks (#63): `phylax-monitor txn` always exits 0 and the hooks do not abort, so a stopped, refusing or missing daemon never fails a transaction (tested with real pacman in CI); a hung one delays each hook by at most 60 s. CLI and helper (#79): `unblock-all` (`wheel`, polkit) switches blocking off until the daemon restarts, with console and rescue steps in its `--help`. Nothing blocks yet; detaching is to be wired with the loader (#68), and until then the helper fails if the daemon says anything is blocking Loader (#68, part 2) attaches in audit mode only, so it refuses nothing. | Planned (M1) |
| T08 | D, E | **What happens when `phylaxd` dies** (crash, OOM at `MemoryMax=64M`, `systemctl stop`). If the programs stay loaded, nothing can approve writes; if they unload, protection lapses | Choose deliberately and test it. Fail open: programs are not pinned and detach with the daemon; `phylax-notify` alerts at once, systemd restarts the daemon, posture is red until blocking is back Loader (#68, part 2): nothing is pinned; the programs detach when `phylaxd` exits. Notifier (#77): `phylax-notify` watches the daemon’s bus name and says “Protection is off” when it goes, and what mode it is in when it returns. | Planned (M1): ADR 0005 |
| T36 | E | **Trusted process hijacked.** X1 uses `ptrace`, `process_vm_writev`, `/proc/<pid>/mem` or `pidfd_getfd` on a trusted process of the same user, which then writes the blocked tier with trusted state | `ptrace_access_check`: an untrusted task touching a trusted one turns the target untrusted (the access is allowed so debuggers keep working) | Designed: ADR 0007 §6.1 |
| T37 | E | **Untrusted library in a trusted process** (`LD_PRELOAD`, plug-ins loaded from user-writable directories) | Not covered in M1. `mmap_file` can taint a process that maps an executable file outside `trusted_exec`; deferred until audit mode shows the false-positive rate | **Open**: ADR 0007 §6.1 |
| T38 | E | **Confused deputy.** A trusted program follows an attacker-placed symlink in an unwatched directory and writes a watched file | Not covered by the hooks, which judge the task not the path walk. `fs.protected_symlinks` helps in sticky directories only | **Open**, residual: ADR 0007 |

### 4.2 Package trust and the transaction window (TB4; M1–M2)

| ID | STRIDE | Threat | Mitigation | Status |
| --- | --- | --- | --- | --- |
| T09 | E, S | **Forged transaction window.** X1 or X3 opens the window (`phylax-monitor txn begin`) so its own writes are auto-accepted | Only a root caller whose chain is pacman running an alpm hook can open the window (check the D-Bus caller's uid and chain). Auto-accept only files that pacman's database records for packages in that transaction. Close on `end` or a timeout. Other root writes during the window are judged normally Window (#62): the caller and its parent must run as the daemon's user (root), the parent must be called `pacman` and hold its lock; a user is stopped by the bus policy. **Not met:** the parent is checked by name, as its executable cannot be read without `CAP_SYS_PTRACE`, so another root process can pose as pacman. Alerts for system locations wait for the window to end (at most the timeout). | Planned (M1): add as acceptance criteria. Store side done (#52): the `txn` table records the opener uid and survives a restart, and `expire_txns` closes a window left open past its timeout; the caller check is still to do |
| T10 | E | **AUR scriptlets run as root inside a real transaction.** A malicious AUR package's `.install` script writes a systemd unit or `ld.so.preload`; under rule 3 of ADR 0004 this is trusted pacman activity Foreign detection (#54, `SyncDatabases`) reads the databases of the repositories `pacman.conf` names and compares names, as `pacman -Qm` does; an unreadable database makes its packages foreign. A name alone can be faked (aurutils, a reused repository name), so trust also needs a checked signature (#105, `scriptlets_trusted`). Remaining gap: a package signed with a key the user added to pacman's keyring. | Side effects of the scriptlets of a package that is foreign (`pacman -Qm`) or was installed without a signature check take the alert-and-revert path and a review prompt, with the package as provenance. Files listed in the package and signed sync-repository packages' scriptlets stay trusted Window (#62): after a transaction with an untrusted package's scripts or hooks, every change it does not list raises a review event naming them; with only signed repository scripts, such a change is quiet unless rules rate it high, and is not accepted. Reverting waits for #72 and #73. | Planned (M1): ADR 0005, 0008 |
| T11 | T | AUR `build()` writes persistence as the user | The chain includes `bash` running a non-package PKGBUILD, so it is untrusted (T03) and blocked | Planned (M1) |

### 4.3 D-Bus, polkit and the privileged helper (TB1, TB2; M0–M1)

| ID | STRIDE | Threat | Mitigation | Status |
| --- | --- | --- | --- | --- |
| T12 | S, E | **Caller identity race.** polkit checked against a PID that has been reused, so another process's privileges are used | polkit subject is the caller's **system bus name**, never a PID. D-Bus policy file restricts who may own the names Contract (#58): the caller table in `phylax-dbus` names the bus-name-based checks per method. Skeleton (#71): the caller's uid comes from the bus by their unique name, and the polkit subject is that name; only root may own the helper's name (tested). `ListEvents` (#61): the uid comes from the bus (`GetConnectionUnixUser`) for the sender's unique name. Allow (#75): polkit is asked about the caller's bus name; `Reload` is accepted only from the owner of the helper's name. | Planned (M1) |
| T13 | E, T | **One-click actions on someone else's files.** Keep blocked, Revert and Quarantine have no password (ADR 0004), so X3 reverts or quarantines another user's files | One-click actions are allowed only when the caller's uid owns the event (home folder) or is in `wheel` (system paths). Everything else goes through polkit Decision table (#71): owner or `wheel` as stated; an event the caller may not see looks like no event. The methods that act are #72 and #75. Revert and Keep blocked (#72): enforced as above, with polkit for anyone else; tested with real users on a system bus. Allow (#75) always asks polkit, except of root. | Planned (M1): add as acceptance criteria |
| T14 | T, E | **Symlink and path races in `phylax-actiond`.** Root restores or quarantines a path in a user-writable directory; X1 swaps in a symlink between check and use, so root overwrites or deletes an arbitrary file | D-Bus methods take **event IDs**, never paths. Resolve paths on directory handles, following no symlink and never leaving the base. In home folders, act with the owner's uid (a child process with dropped privileges) Contract (#58): every `Action` method takes an event id (`t`), never a path; the only string is the scope. Skeleton (#71): the helper has no capabilities and a read-only system; #72 opens only what it writes to. Revert (#72): parent directory held open (walked one name at a time with `O_NOFOLLOW`, because `RestrictSUIDSGID=yes` refuses `openat2`), path re-resolved before the change, home files changed by a child running as their owner. The helper now holds `CAP_SETUID`, `CAP_SETGID`, `CAP_CHOWN` and `CAP_DAC_READ_SEARCH` and can write `/etc`, `/home`, `/root` and the packaged unit folders: a compromised helper is as powerful as root there. | Planned (M1) |
| T15 | I | **Snapshots leak over D-Bus.** Events hold previous versions of `~/.bashrc` or `authorized_keys`; X3 reads them with `ListEvents` | Filter events and snapshots by caller uid; system events for `wheel` only; snapshot files mode 0600 under a 0700 directory Pipeline (#60): events carry the file owner's uid for filtering; earlier versions are kept under the daemon's state directory (0700/0600). `ListEvents` (#61): own events only, plus system events for `wheel`; no snapshot, hash or stored JSON in a reply (tested with three real users in `dbus-policy.sh`). Revert (#72): the copy of what it replaced or removed is a 0600 file in the same folder, returned by no method, and pruned with its event. | Planned (M1). Store side done (#52): every event, approval and rule query takes a `Viewer` and filters by uid; snapshots are 0600 files in a 0700 directory; the D-Bus layer still has to pass the right `Viewer` |
| T16 | I | **Arbitrary file read through the daemon.** `phylaxd` holds `CAP_DAC_READ_SEARCH`; a method that returns file contents by path would read `/etc/shadow` for anyone | No method returns file contents by path. Snapshots exist only for watched paths and are fetched by event ID Pipeline (#60): symlinks are never followed, and a file found under a home is read only if that home's user owns it; `EventRaised` carries only Phylax's own words. `ListEvents` (#61) returns names and Phylax's own description, never file contents. | Planned (M1). Store side done (#52): no method reads a file by path; a snapshot is fetched by event id through the same uid filter, and snapshot names are validated so a poisoned name cannot leave the directory |
| T17 | D | **Flooding.** Huge or rapid D-Bus calls, or a write storm on watched paths, exhaust the daemon (then T08 applies) | Bounded message sizes and queues; rate limits per caller; coalesce repeated events per program and path Contract (#58): `ListEvents` pages are capped at 500, every text field has a byte limit, and `sanitise_text` strips control and bidi characters from attacker-chosen names. Pipeline (#60): one unresolved event per path is updated by later writes instead of adding more. `ListEvents` (#61): pages clamped to 500 and a per-user rate limit (20 at once, 5 a second). | Planned (M1) Watcher (#59): at most 4096 distinct paths wait for the 300 ms debounce; further paths are dropped and counted, and the loss (or a kernel queue overflow) is reported so the consumer rescans.. #69: the kernel sends one record a second per program and location and counts the rest; the ring buffer is the only queue; repeats by one program on one path are one event, and at most 200 new ones are stored in an hour |
| T18 | I | Logs, errors or D-Bus replies contain file contents or secrets | AGENTS.md rule; PR checklist item; gitleaks in CI with `--redact` Pipeline (#60): logs carry counts and sanitised names, never file contents. Package verification (#55) hashes files in pieces and returns only a verdict, never contents. | In place (rule), Planned (tests) |

### 4.4 The prompt and the user (A3; M1, M4)

| ID | STRIDE | Threat | Mitigation | Status |
| --- | --- | --- | --- | --- |
| T19 | S, E | **Prompt fatigue.** Malware retries until the user clicks Allow | Allow needs polkit authentication; repeated attempts by one program coalesce into one prompt; the prompt states "not from any package" in plain words; silence keeps it blocked Allow (#75): simultaneous requests for one event by one user share one prompt, and an approval is void if the event changed while it was shown. Coalescing across repeated events and the wording of the prompt wait for #77. Notifier (#77): one notification per program, at most five new ones a minute before the rest share one, and a dismissed program stays quiet for ten minutes unless something more severe happens. | Planned (M1). #69: repeated attempts are one event with a count |
| T20 | S | **Lying labels.** Attacker-controlled text (`Name=` in a `.desktop` file, a unit's `Description=`) is shown as if Phylax vouched for it | The headline names the program path and its package (or "no package"); attacker text is shown only as quoted, labelled detail, with control characters and bidi overrides stripped Parsers (#56): `phylax_core::parse` keeps attacker text raw and apart from derived fields, and `sanitise_for_display` strips control, bidi and zero-width characters; the headline wording is still to do. Rules engine (#57): a rule's `reason` shows the path and program only as quoted, sanitised, shortened text. Pipeline (#60): attacker text in summaries is sanitised and quoted. Notifier (#77): the headline names the program path and its package or “no package”; paths and detail are cleaned, shortened and quoted, and markup is escaped. | Planned (M1, M4). #69: a refusal’s summary quotes the program path and names its package or says it has none; a program still unnamed is said to be unknown, and a command line is believed only if it names the very file the kernel blamed |
| T21 | S | **Fake Phylax prompts.** Same-user malware shows a look-alike notification or password dialog | Phylax never asks for a password itself, only through the system polkit agent. Documented in the user guide Notifier (#77): buttons only call `phylax-actiond`; the notifier reads no password. | Accepted: a same-user process can draw any window; this is a Linux desktop limit |

### 4.5 Parsing and scanning untrusted content (TB6; M1, M3)

| ID | STRIDE | Threat | Mitigation | Status |
| --- | --- | --- | --- | --- |
| T22 | E, D | **Parser bugs in root code.** Unit files, `.desktop` files and shell profiles are attacker-written and parsed by `phylaxd` | Safe Rust only; size limits before parsing; fuzz each root-side parser (`cargo fuzz`) before the M1 release. The kernel-BTF reader (`bins/phylaxd/src/bpf/btf.rs`, #65) is a root-side parser of a kernel-written file: bounds-checked, size-capped, no panics on malformed input, with tests for that; it joins the fuzz targets (#82). The pacman local-database reader (`crates/phylax-pkgtrust`, #53) parses `desc` and `files` lists that package authors control: line-streamed, per-line and per-file size caps, `..`/absolute/NUL entries refused, package directories that are symlinks or do not match their `desc` ignored, and a failed or hostile package never blinds the index; its parsers join the fuzz targets (#82) Unit and `.desktop` parsers (#56): files over 64 KiB and lines over 4 KiB are refused up front, no recursion, lossy UTF-8, and a random-byte test; they join the fuzz targets (#82). The sync-database reader (#54) caps file, unpacked size, zstd window and package count, keeps only entry names, and reports damaged or truncated archives; it joins the fuzz targets (#82). Rules engine (#57): rule files over 64 KiB, anchors and aliases, and deep or wide match expressions are refused; a bad rule is reported and skipped. The `mtree` reader (#55) bounds its size and line length, treats a cut-off list as no evidence, and never follows a link while hashing. | Planned (M1) |
| T23 | E | **Scanner exploits.** A crafted file exploits `clamscan` or YARA-X while running as root | Scans run in a separate sandboxed process (unprivileged dynamic user, no network, read-only, file passed as a descriptor); results only flag | Planned (M3) |
| T24 | D | **Quarantine breaks the system.** A false positive quarantines a needed file | Never quarantine package-owned files automatically; quarantine needs a user action; restore keeps owner, mode and path | Planned (M3) |

### 4.6 Online data (TB5; M2, M3, M3b)

| ID | STRIDE | Threat | Mitigation | Status |
| --- | --- | --- | --- | --- |
| T25 | T, S | **Poisoned or replayed feed bundle** | Signature checked against a key pinned in the client; version must increase and the bundle carries an expiry (no rollback); keep the previous bundle on any failure | Planned (M3b) |
| T26 | T | **Altered community blocklist** (often unsigned) | HTTPS only; size and format limits; a list entry can only **flag** a package, never remove anything | Planned (M2) |
| T27 | T, E | **List hand-off into root.** The CLI (user) gives lists to the daemon (root), so untrusted data crosses TB5 into root | Hand-off goes through `phylax-actiond` with format and size validation, written atomically, root-owned | Planned (M2) |
| T28 | D | **Mass false positive** from a bad feed rule | Clean-corpus test in the feed pipeline; feed hits only flag; a revoked bundle is honoured | Planned (M3b) |
| T29 | I | **Lookups reveal what is on the machine.** Hashes sent to CIRCL or VirusTotal | Behind the online-checks switch; only hashes of programs named by events, never documents; files never uploaded; described in the privacy notes | Planned (M3) |
| T30 | S, T | **Feed signing key or abuse.ch key stolen** from CI | Keys in a protected GitHub environment, used by one workflow; a rotation procedure; signing method (Sigstore keyless or a CI-held Ed25519 key) chosen at M3b | Planned (M3b): ADR 0005 |

### 4.7 Development and release (TB7; all milestones)

| ID | STRIDE | Threat | Mitigation | Status |
| --- | --- | --- | --- | --- |
| T31 | T | **Malicious or compromised crate** | `Cargo.lock` committed; `cargo deny` (advisories, licences, sources) on every PR and daily; Dependabot with a 3-day cooldown; new dependencies justified in the PR | In place |
| T32 | T | **Compromised GitHub Action** | Actions pinned to commit SHAs; `permissions: read-all` by default; `persist-credentials: false`; OpenSSF Scorecard weekly | In place |
| T33 | T, E | **AI agent steered by injected text.** Issue comments, web pages, dependency source or file contents tell a coding agent to weaken a check or add a backdoor | Agents take only owner-labelled `agent-ready` issues; AGENTS.md treats other text as data; agents cannot merge; required checks and owner review on every PR. To add: the PR template flags security-sensitive paths (`.github/`, `deny.toml`, `.gitleaks.toml`, `dist/polkit`, `dist/systemd`, `crates/phylax-bpf`) for line-by-line review | In place, plus one action |
| T34 | S, T | **Owner account takeover** | Two-factor authentication; ruleset with no bypass; secret scanning and push protection | In place. Signed commits: not required (Accepted until M5) |
| T35 | S, T | **Tampered or impersonated release.** A fake or same-named package on the AUR (an unrelated `phylax-git` replaced a test install through `paru -Syu`, December 2026), or altered release files | Signed CI releases and checksums (M5); our package is `phylax-monitor-git` and the command `phylax-monitor`; claim the release names on the AUR before announcing; publish the signing key fingerprint in README and SECURITY.md | Package renamed; the rest planned (M5) |

## 5. Owner decisions

Decided on 10 December 2026 and recorded in ADR 0005.

| ID | Question | Decision |
| --- | --- | --- |
| D1 | Should scriptlet writes by foreign (AUR) packages inside a pacman transaction stay trusted? (T10) | No: alert-and-revert with a review prompt. Files listed in the package and sync-repository scriptlets stay trusted |
| D2 | If `phylaxd` stops, fail open or closed? (T08) | Fail open, alert immediately, restart automatically |
| D3 | How to judge writes by brokers (systemd managers, `crontab`, dconf)? (T01) | By content: trusted only if the entry points at a package-owned file. D-Bus caller tracing after the M1 release |
| D4 | How is the M3b feed signed? (T30) | Chosen at M3b between Sigstore keyless and a CI-held Ed25519 key |

## 6. Out of scope and residual risk

- Root and kernel attackers (X6), physical and firmware attacks (X7).
- Malware that never persists: it runs only for the current session. The M5 behaviour
  sensor narrows this gap; it does not close it.
- Persistence through applications' own plug-ins (browser extensions, editor tasks, git
  hooks) until "Later" items in ARCHITECTURE §4B are built.
- Fake prompts drawn by same-user malware (T21).
- Hosts where `bpf` is not an active LSM: protection is alert-and-revert, which loses to
  persistence that runs at once (ADR 0003).

## 7. Keeping it current

- **Review** at every milestone exit, when a trust boundary or external interface is added
  or changed, after a security incident or advisory affecting Phylax, and when ASD
  publishes a new ISM edition. Record each review in the change log below (ISM-2039).
- **In PRs:** a change that adds an interface, a parser of untrusted input, a privileged
  operation or a network call updates this file in the same PR, citing threat IDs.
- **In tests:** M1 adds a bypass suite with one fixture per technique in T01–T05, T09,
  T13 and T14. The tests cite the threat ID.
- Threat IDs are never reused. A retired threat stays in the table, marked
  "Retired" with the reason.

## Change log

| Date | Version | Change |
| --- | --- | --- |
| 13 December 2026 | 4 | T05 moved to Designed: watched-path tables in `phylax-core` (#51), T05 candidates verified or listed as unconfirmed |
| 12 December 2026 | 3 | ADR 0007: T01 to T04 and T06 moved to Designed; T36 to T38 added (T37 and T38 open); T05 still open |
| 10 December 2026 | 2 | Owner decisions D1–D4 recorded (ADR 0005); T01, T08, T10 and T30 moved from Open to Planned |
| 10 December 2026 | 1 | First version, drafted before M1 blocking work |
