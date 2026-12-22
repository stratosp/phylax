# Phylax architecture

This file is the in-repo copy of the architecture. The working document (with the drawn
diagram and discussion) lives at
<https://claude.ai/artifact/NqJvWYiENJe4AyWQiZJQEi>. When the two disagree, update this
file in a PR and record the decision in `docs/adr/`.

## 1. Purpose and design goals

Phylax (Greek for *guardian*) is a lightweight persistence monitor for Arch and CachyOS
desktops: BlockBlock for Linux. It blocks untrusted programs from setting themselves up
to run at boot or login, lets pacman and trusted apps through, and asks you about the
rest in plain language. Around that core it adds an installed-package blocklist check, targeted scans of
flagged files and a few Arch-specific posture checks. The core daemon targets under 25 MB
of RAM.

The gap it fills: continuous persistence monitoring with revert exists only in enterprise
tools (for example Elastic's file-integrity rules), and no desktop tool does it. Scanning
GUIs and AUR package scanners are now well served, so Phylax integrates them instead of
competing (see ADR 0002).

### Landscape (December 2026)

| Need | Already served by | Phylax's role |
| --- | --- | --- |
| Interactive, scheduled and on-access ClamAV scanning | ClamUI (in Arch's official repos) | Recommend it; do not duplicate |
| Security audit (firewall, SSH hardening, Lynis, chkrootkit) | ClamUI's audit dashboard | Leave to ClamUI |
| Pre-build AUR package checks | aur-scanner, pkgwatch, aurscan and others | Integrate one through its paru/yay hook |
| Lists of known-malicious AUR packages | archcanary and the community lists it aggregates | Check installed packages against them |
| Continuous persistence monitoring with revert | Enterprise only; no desktop tool found | **Phylax's core** |

Older front-ends are fading: ClamTk no longer gets fixes and Kapitano was archived.

### Goals

1. **Light to run.** Event-driven, no polling loops. Heavy tools run only on demand.
2. **Integrate first.** Talk to existing tools over their native interfaces.
3. **Absorb where cheaper.** Replace a spawned tool with an in-process read when that
   removes a resident process or repeated fork/exec, and the licence allows.
4. **Local-first.** The root daemon makes no network calls; cloud lookups are opt-in and
   unprivileged.
5. **Desktop-native.** KDE Plasma first; GNOME through the same freedesktop standards.
6. **Safe by construction.** Rust, least privilege, hardened systemd units.

### Non-goals

Replacing the ClamAV engine; an interactive scanning GUI (ClamUI covers it); a PKGBUILD
analyser of its own (existing AUR scanners cover it); kernel modules; enterprise fleet
management; Windows or macOS; duplicating OpenSnitch or Lynis.

### Resource budget (targets, measured from M1)

| Component | Runs when | RAM target | CPU target |
| --- | --- | --- | --- |
| `phylaxd` | Always | < 25 MB RSS | ~0% idle |
| `phylax-notify` | While logged in | < 10 MB RSS | ~0% idle |
| `phylax` CLI | When invoked | not resident | seconds |
| `phylax-gui` | Only while open | < 80 MB RSS | idle when unfocused |
| Behaviour sensor | Only if enabled | < 40 MB RSS | < 2% |
| `clamscan` / `clamd` | Only during targeted scans | roughly 1–1.5 GB while loaded (estimate) | bursts |

## 1a. Design decisions (8 December 2026)

Recorded in ADR 0003 (blocking; hooks and toolchain in ADR 0006; the trust decision in ADR 0007) and ADR 0004 (everything else), amended by ADR 0005
(decisions from the threat model, `docs/THREAT-MODEL.md`).

| # | Question | Decision |
| --- | --- | --- |
| 1 | Who is it for | Technical users first; every alert leads with a plain-language line |
| 2 | Alert or block | **Block** with BPF-LSM; fall back to alert-and-revert when `bpf` is not an active LSM |
| 3 | What passes without asking | pacman (except what AUR packages' scriptlets write, which is reviewed: ADR 0005) and programs from the official repos; scripts, unowned binaries and AUR programs are blocked and asked about; critical system paths blocked unless pacman writes them |
| 4 | Approving | Keep blocked / Revert / Quarantine: one click. Allow: polkit password (`auth_self_keep` for home, `auth_admin_keep` for system), "Allow once" or "Always allow this app here" |
| 5 | First run | Package files verified against pacman checksums silently; everything else on a short, pre-checked review list; "Re-verify my system" later |
| 6 | What is watched | Core locations blocked; high-churn locations alert-and-revert; promotable in settings |
| 7 | Multiple accounts | Users handle their home folder, `wheel` handles system locations; "managed accounts" route approvals to an admin; blocked writes wait for the right person |
| 8 | GUI toolkit | Slint |
| 9 | Online features | One first-run switch, on by default: blocklists, CIRCL known-file lookups, Phylax detection feed. VirusTotal / MalwareBazaar in Advanced settings. Files never uploaded |
| 10 | Distribution | AUR (`phylax`, `phylax-bin`) → CachyOS repositories → Arch `extra` long-term; signed, CI-built, reproducible where possible |

### How blocking works

- **Kernel side:** BPF-LSM programs (crate `phylax-bpf`, aya) on the file-create, rename,
  open-for-write and attribute-change hooks, limited to the core watched paths. Arch's and
  CachyOS's default kernels list `bpf` in `CONFIG_LSM`; an `lsm=` boot parameter can
  override it, so `phylaxd` checks `/sys/kernel/security/lsm` at start-up.
- **Refuse, ask, retry:** the kernel cannot wait for a human, so an untrusted write is
  refused at once (`EPERM`). On approval, Phylax allows that program for that location and
  the program must retry.
- **Trust follows the process chain:** a write is trusted only if no process between it and
  the login session is an untrusted interpreter, an unowned binary or an AUR program. The
  kernel computes this at exec, stores it on the task and reads it at the write hook, from
  file identities and never from names or `/proc` (ADR 0007). Interactive shells started
  by a terminal or login are trusted; scripts run through an interpreter are not.
  A few system files (`ld.so.preload`, `sudoers`, `pam.d`, `sshd_config*`) are *critical*:
  only pacman writes them without a prompt.
- **pacman** transactions are allowed automatically and recorded with the owning package,
  except side effects of a foreign (AUR) package's scriptlets, which are reverted and
  reviewed (ADR 0005).
- **Brokers** (systemd managers, `crontab`, dconf, Plasma autostart services) write for
  other programs, so their writes are judged on content: trusted only if the new entry
  points at a package-owned file (ADR 0005).
- **Silence is safe:** unanswered prompts leave the write blocked.
- **Observe first:** a new install runs seven days in audit mode (nothing refused, would-be
  refusals counted), then offers to turn blocking on (ADR 0007).
- **Fails open:** the programs are not pinned, so they detach if `phylaxd` stops;
  `phylax-notify` alerts at once, systemd restarts the daemon and posture is red until
  blocking is back (ADR 0005).
- **Fallback:** without BPF-LSM, the same paths get inotify alert-and-revert and posture
  shows a red item explaining how to enable blocking.

### First run

1. Verify package-owned files in watched locations against pacman's install-time
   checksums (read pacman's records directly). Unmodified → baseline; modified → flagged.
2. Collect everything not owned by a package.
3. Pre-check each item: ClamAV + YARA-X on the program it runs, blocklists, CIRCL lookup
   (if online checks are on); attach a plain-language label.
4. Show a short review list: passing items pre-ticked, suspicious items highlighted and
   unticked.
5. Offer the single online-checks switch.

## 2. System overview

```
 Your session (runs as you)
 ┌───────────────┐  ┌───────────────┐  ┌───────────────┐
 │ phylax-notify │  │  phylax CLI   │  │  phylax-gui   │
 └───────┬───────┘  └───────┬───────┘  └───────┬───────┘
         │ requests and signals                 │
 ════════╧═════ D-Bus system bus · polkit ══════╧═══════════
         │                                     │ approved actions only
 Root services (systemd)                       ▼
 ┌──────────────────────────────────┐  ┌──────────────────┐
 │ phylaxd (always on, read-only,   │  │ phylax-actiond   │
 │ no network)                      │  │ on demand, exits │
 │  Persistence monitor (core)      │  │ when idle        │
 │  Package trust   Targeted scans  │  └────────┬─────────┘
 │  Posture checks  Rules + state   │──▶ /var/lib/phylax ◀┘
 │  Behaviour sensor (opt-in)       │
 └────────────────┬─────────────────┘
                  │ starts, stops and reads
 Existing tools   ▼
 ClamAV (clamscan, or clamd if running) · AUR blocklists (fetched by the CLI)
 Kunai (optional) · AUR scanner + alpm hooks · ClamUI, OpenSnitch
```

## 3. Integrate or absorb

| Function | Integrate (default) | Absorb option | Decision |
| --- | --- | --- | --- |
| Persistence monitor | nothing exists on desktops | inotify | **Build** |
| Interactive / scheduled / on-access scanning | ClamUI | — | Leave to ClamUI |
| Security audit (firewall, SSH, Lynis, chkrootkit) | ClamUI audit dashboard | — | Leave to ClamUI |
| Targeted signature scans | `clamd` socket if running, else `clamscan` | link libclamav | Integrate (no saving; GPLv2-only) |
| YARA rules | spawn `yara` | yara-x crate (BSD-3) | Absorb |
| Pre-build PKGBUILD checks | aur-scanner or pkgwatch via paru/yay hooks | own analyser | Integrate |
| Known-malicious package lists | community blocklists | — | Integrate (fetched by CLI) |
| Package ownership | `pacman -Qo` | index of owned files under watched paths | Absorb |
| Listening ports | `ss -tlnp` | parse `/proc/net/*` | Absorb |
| Secure Boot | `mokutil`/`bootctl` | read efivar | Absorb (done) |
| Disk encryption | `lsblk`/`cryptsetup` | read `/sys/block/dm-*/dm/uuid` | Absorb |
| Flatpak permissions | `flatpak info` | parse keyfiles | Absorb |
| Pending updates | `checkupdates`, from the CLI only (it downloads databases, so never in the root daemon) | libalpm | Integrate (later) |
| Behaviour telemetry | Kunai JSON events | own aya eBPF probes | Integrate first |
| App firewall | OpenSnitch status | — | Integrate |
| Notifications | `notify-send` | freedesktop D-Bus via zbus | Absorb |

Licence: GPL-3.0-or-later (ADR 0001). ClamAV stays compatible because it is used over a
socket or as a separate process.

## 4. Modules

### A. Persistence monitor — the core (M1)

Blocks untrusted writes to core startup locations as they happen (see 1a), and gives
alert-and-revert on high-churn locations.

The tables live in `crates/phylax-core/src/paths.rs` (`WatchedPaths`), and that file is the
source of truth; this section must match it (a test checks that every row appears here). `~` stands for root's home
and each ordinary user's (uid 1000 and up, home under `/home`). A path in two tiers takes the
stricter one; `[watch] exclude` wins over both. Matching is by path component on a resolved
path: `..`, `//` and `/proc` or `/dev/fd` paths are rejected, never normalised (T04).

- **Alert-and-revert tier** (people and installers edit these often): `~/.bashrc`,
  `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.zshenv`, `~/.zprofile`, `~/.zshrc`,
  `~/.zlogin`, `~/.xprofile`, `~/.config/fish/config.fish`, `~/.local/share/applications`,
  `~/.ssh/config`. Flatpak's generated launchers (under its `exports` directories) are
  excluded.
- **Blocked tier:** every path below, plus `/etc/ld.so.conf`, `/etc/ld.so.conf.d`,
  `/etc/modprobe.d` and `/etc/sudoers`.
- **Critical** (blocked tier; even trusted programs are refused unless pacman writes them,
  ADR 0007): `/etc/ld.so.preload`, `/etc/sudoers`, `/etc/sudoers.d`, `/etc/pam.d`,
  `/etc/ssh/sshd_config*`.

- **System paths:** `/etc/systemd/{system,user}`, `/usr/lib/systemd/{system,user}`,
  `/etc/systemd/{system,user}-generators`, `/usr/lib/systemd/{system,user}-generators`,
  `/etc/ld.so.preload`, `/etc/cron*`, `/var/spool/cron`, `/etc/sudoers.d`, `/etc/profile.d`,
  `/etc/environment`, `/etc/environment.d`, `/etc/pam.d`, `/etc/xdg/autostart`,
  `/etc/xdg/plasma-workspace/env`, `/etc/xprofile`, `/etc/udev/rules.d`,
  `/etc/modules-load.d`, `/etc/mkinitcpio.conf`, `/etc/mkinitcpio.conf.d`,
  `/etc/ssh/sshd_config*`.
- **Per-user paths (blocked):** `~/.config/systemd/user`, `~/.local/share/systemd/user`,
  `~/.config/autostart`, `~/.config/autostart-scripts`,
  `~/.config/plasma-workspace/{env,shutdown}`, `~/.config/environment.d`,
  `~/.config/fish/conf.d`, `~/.ssh/authorized_keys`.
- **Why these were added (T05).** Each was checked against upstream documentation or source on
  13 December 2026: systemd.unit(5) (`$XDG_DATA_HOME/systemd/user`), systemd.generator(5),
  environment.d(5) and pam_env(8) (`/etc/environment`, `/etc/environment.d`, and
  `LD_PRELOAD` can be set there), ld.so(8) (`/etc/ld.so.conf`), the zsh manual
  (`.zshenv`, `.zprofile`, `.zlogin`), the bash manual (`.bash_profile`, `.bash_login`),
  SDDM's `Xsession` script (`/etc/xprofile`, `~/.xprofile`), mkinitcpio.conf(5)
  (`/etc/mkinitcpio.conf.d`), and Plasma's `startplasma.cpp` and autostart KCM source
  (`plasma-workspace/env` in every config directory including `/etc/xdg`, `autostart-scripts`
  migrated to autostart entries at login, `plasma-workspace/shutdown`). Not added because it
  could not be confirmed: `~/.config/mimeapps.list` and boot loader entries (see the PR for
  #51 and T05).
- **Sweeps:** SUID/SGID after each pacman transaction and daily.

Pipeline:

1. inotify event (create, write, move, delete); missing directories watched via parent.
2. 300 ms debounce.
3. BLAKE3 hash compared with the baseline in `state.db`, and with what was last *seen* at
   the path (recording that accepts nothing). The seen copy is the "previous version" of
   step 6, and finds changes made while the daemon was down.
4. pacman-owned file changed inside a pacman transaction (alpm hooks call
   `phylax txn begin|end`) → auto-accept and log, recording the owning package. Changes to
   system locations made while the window is open are judged when it closes; those a
   transaction did not list are reviewed if an untrusted package's scripts or hooks were
   involved (ADR 0005, 0008).
5. Otherwise YAML rules assign severity (e.g. `ExecStart` into `/tmp`, `/dev/shm` or a
   hidden dir = high; any `ld.so.preload` change = critical; new `authorized_keys`
   entry = high; a unit with `Restart=always` created outside any package = high).
6. Event stored with the previous file version (text files ≤ 64 KB) and its provenance
   ("created by package X" / "created outside any package").
7. The program the entry would run is queued for a targeted scan (module C).
8. D-Bus signal → notification with Allow / Revert / Details.
9. Allow updates the baseline; Revert restores or quarantines.

This pipeline runs as written for the alert tier and in fallback mode. For the blocked
tier, the BPF-LSM hook makes the trust decision before the write lands; steps 3–9 then run
on the refused attempt, with Allow in place of Revert.

### B. Package trust (M2)

Phylax does not write its own PKGBUILD analyser.

- **Pre-build checks:** integrate an existing AUR scanner. aur-scanner (GPL-3.0) and
  pkgwatch (MIT, Rust) both hook into paru or yay. Phylax detects which is installed, shows
  its recent verdicts and recommends one if none is.
- **Installed-package blocklist check:** `phylax packages` compares `pacman -Qm` with
  community lists of known-malicious AUR packages, fetched by the CLI as the user (opt-in).
- **Provenance:** persistence events record the owning package and whether they happened
  inside a pacman transaction.
- **Later:** VS Code and Firefox extension checks; pip/npm via OSV.dev.

### C. Targeted scans (M3)

Interactive, scheduled and on-access scanning is ClamUI's job. Phylax scans only what its
own events point at and never keeps ClamAV resident.

- **What:** the program a new persistence entry would run (`ExecStart` target, autostart
  `Exec` line) and files installed by a blocklisted package.
- **How:** `clamd` over its socket when already running, otherwise a one-off `clamscan`;
  YARA-X rules in-process. `freshclam` keeps signatures updated.
- **Quarantine:** `/var/lib/phylax/quarantine` (mode 000), recording path, owner and hash.
- **Detection data:** ClamAV signatures plus the Phylax detection feed (M3b), loaded only
  during a scan.
- **Hash lookups:** CIRCL known-file lookup when online checks are on; VirusTotal or
  MalwareBazaar from Advanced settings with the user's own key. Files are never uploaded.

### C2. Phylax detection feed (M3b)

A GitHub Actions pipeline in a separate repository builds one bundle daily:

1. Pull YARA Forge rule packages, abuse.ch (MalwareBazaar/ThreatFox) hash exports using the
   project's build-server key, and selected ClamAV third-party signatures.
2. Keep Linux-relevant detections; record each item's licence.
3. Test against a corpus of clean Arch files; drop anything that matches.
4. Compile YARA-X rules and a compact hash list; sign the bundle; publish to GitHub Releases.

Clients fetch the bundle as the user (online checks on), verify the signature, keep the
previous bundle if anything fails, and load it only during scans.

### D. Posture checks (M0)

Only Arch-specific checks that ClamUI's audit dashboard does not cover.

| Check | Source | Red/amber when |
| --- | --- | --- |
| Blocklisted AUR packages | `pacman -Qm` vs community lists | listed package installed: red |
| System updated | `pacman.log` (last full upgrade) | > 7 days amber; > 30 red |
| AUR scanner hook | aur-scanner or pkgwatch installed | none: amber |
| Secure Boot | EFI variable | off: amber |
| Disk encryption | `/sys/block/dm-*` | root not LUKS: amber |
| Snapshots | Snapper/Timeshift | none or > 7 days: amber |
| Network listeners | `/proc/net` | non-loopback, not allow-listed: amber |
| SSH private keys | key headers | no passphrase: amber |
| Flatpak permissions | metadata, overrides | `filesystem=host`/`home`: amber |
| Companion tools | ClamUI, OpenSnitch installed | not installed: info |

### E. Behaviour sensor (M5, opt-in)

Kunai eBPF events + Sigma-style rules: execution from `/tmp`/`/dev/shm`; shell spawned
by a browser; connect-out within a minute of being written; unexpected reads of browser
cookie stores or `~/.ssh`.

## 5. Processes, IPC, storage, privileges

| Process | Runs as | Lifetime | Job |
| --- | --- | --- | --- |
| `phylaxd` | root, hardened, no network | always | sensors, rules, baseline, events, posture, targeted scans |
| `phylax-actiond` | root | D-Bus activated, exits after 60 s idle | allow, revert, quarantine, restore, settings |
| `phylax-notify` | user | user service | notifications, tray, daemon watchdog |
| `phylax` | user | per command | every feature; opt-in network (VirusTotal, AUR blocklists, OSV) |
| `phylax-gui` | user | while open | persistence events, posture, quarantine, settings |

- **D-Bus:** `io.github.stratosp.Phylax1` (daemon), `io.github.stratosp.Phylax1.Action`
  (helper); the contract lives in `crates/phylax-dbus`, which documents who may call what.
  - Daemon methods: `GetStatus`, `GetPosture`, `RefreshPosture` (M0); `ListEvents(since,
    limit)` (a user sees their own files' events, `wheel` also system events; page size
    at most 500), `BeginTransaction` / `EndTransaction` (root only, the alpm-hook window),
    `Reload` (`phylax-actiond` only) (M1); `Scan(paths)`, `ListQuarantine` (M3).
  - Daemon signals: `PostureChanged` (M0); `EventRaised(id, severity, summary)` and
    `ProtectionChanged(mode, reason)` with modes `blocking | fallback | off` (M1);
    `ScanFinished` (M3). Signals carry no paths or file contents.
  - Helper methods (`/io/github/stratosp/Phylax1/Action`): `Allow(event_id, scope)` with
    scope `once | always`, `Revert(event_id)`, `KeepBlocked(event_id)`, `UnblockAll()`.
    They take event ids, never paths (T14).
  - Errors: `NotAuthorized`, `UnknownEvent`, `AlreadyResolved`, `WindowNotOpen`,
    `InvalidArgument`, all under `io.github.stratosp.Phylax1.Error`.
- **polkit:** status readable by the active local user. Keep blocked, Revert and Quarantine
  are one click for the owner (or `wheel` for system locations); Allow needs `auth_self_keep`
  for a home folder and `auth_admin_keep` for a system location (ADR 0004 §4). Restore and
  settings need `auth_admin_keep`.
- **Storage:** `/etc/phylax/phylax.toml`; `/etc/phylax/rules.d/*.yaml` (shipped rules in
  `/usr/share/phylax/rules`); `/var/lib/phylax/state.db` (SQLite WAL, events kept 90 days);
  `/var/lib/phylax/snapshots/`; `/var/lib/phylax/quarantine/`; `/var/lib/phylax/lists/`
  (blocklists handed over by the CLI); journald; per-user `~/.config/phylax/`, API keys
  in the Secret Service.
- **Hardening (`phylaxd`):** `ProtectSystem=strict`, `ProtectHome=read-only`,
  `ReadWritePaths=/var/lib/phylax`, `PrivateNetwork=yes`, `NoNewPrivileges=yes`,
  `SystemCallFilter=@system-service` (must still allow `bpf()`), capabilities
  `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE` (to check that the transaction window is opened by
  pacman; it lets a compromised daemon act as unconfined root, see T09) plus `CAP_BPF` and `CAP_PERFMON` for the blocking programs (ADR 0006:
  `bpf` is in systemd's `@privileged` group, so the unit adds `bpf` back; the two capabilities
  are the verified minimum), `MemoryMax=64M`.
- **Limits:** a process that already has root can disable any user-space tool. The goal
  is to catch user-level malware and the moment it tries to persist or escalate.

## 6. Tech stack

Rust stable (2024 edition); tokio current-thread; zbus; inotify; blake3; rusqlite
(bundled); TOML config; YAML rules (pick a maintained crate — `serde_yaml` is archived);
yara-x; aya and aya-ebpf for BPF-LSM (`phylax-bpf`, the only crate allowed `unsafe`);
AUR scanner output read as JSON/SARIF (no PKGBUILD parser of our own); ksni tray; Slint
GUI; tracing + tracing-journald; cargo-deny.

## 7. Milestones

1. **M0 — skeleton and posture.** Workspace, `phylax-dbus`, config, store,
   `phylax status`, Arch-specific posture checks including whether BPF-LSM is active.
   *Exit:* `phylax posture` correct on a real machine; `phylaxd` idles under 15 MB.
2. **M1 — persistence monitor with blocking.** `phylax-bpf` hooks, process-chain trust,
   both tiers, inotify fallback, baseline and first-run review, transaction window with
   package provenance, `phylax-actiond` with polkit approvals and managed accounts,
   `phylax-notify`. *Exit:* fixtures written by an untrusted script are refused;
   `pacman -Syu` and a repo app's "start at login" toggle raise no prompt; with `bpf`
   removed from `lsm=`, the fallback alerts and reverts.
3. **M2 — package trust.** Blocklist check of installed packages; detection of an AUR
   scanner hook and display of its verdicts. *Exit:* a fixture package on a test blocklist
   turns the posture check red; scanner verdicts appear in `phylax packages`.
4. **M3 — targeted scans.** ClamAV and YARA-X on files referenced by events; quarantine;
   CIRCL lookups. *Exit:* an EICAR file referenced by a fake autostart entry is detected and
   quarantined; nothing ClamAV-related stays resident afterwards.
5. **M3b — Phylax detection feed.** Build pipeline (section 4 C2) and client fetch/verify.
   *Exit:* a signed bundle publishes daily with zero hits on the clean-file corpus; the
   client rejects a tampered bundle and keeps the previous one.
6. **M4 — GUI and tray (Slint).** *Exit:* every CLI action reachable; no memory when closed.
7. **M5 — behaviour sensor and release.** Kunai integration; signed CI releases; AUR
   `phylax` and `phylax-bin`; then a proposal to the CachyOS repositories. *Exit:* sensor
   within 40 MB / 2% over 24 hours; both AUR packages install cleanly in a fresh container.

## 8. Decisions and open items

Decided: name Phylax; GPL-3.0-or-later (ADR 0001); GitHub hosting (`stratosp/phylax`);
refocus on persistence monitoring (ADR 0002); blocking with BPF-LSM and the `phylax-bpf`
`unsafe` exception (ADR 0003); the remaining product decisions in section 1a (ADR 0004);
AUR scriptlets, failure mode and brokers from the threat model (ADR 0005). Detection-feed
signing method: decided at M3b (ADR 0005).

Open: which AUR scanner to recommend (support both aur-scanner and pkgwatch through their
output); relationship with ClamUI (companion with hand-off recommended); Kunai before own
eBPF for the behaviour sensor.

To verify: that the programs load under the unit's full sandbox; overhead and map memory
(ADR 0006; the hook list, capabilities, `bpf()` in the sandbox and blocking on a real machine
are settled there); whether the Rust kernel side gets CO-RE
relocations and builds without network (ADR 0006, gate in the `bpf-skel` issue); `bpf` in
`/sys/kernel/security/lsm` on target machines and how common `lsm=` overrides are; reading
the process chain at the hook without races; aur-scanner and pkgwatch output formats;
licences of detection-feed sources (YARA Forge per-rule licences, abuse.ch fair use,
third-party ClamAV signatures) and of the community blocklists; whether ClamUI can be opened
on a given file; Kunai licence and event format; a maintained YAML crate; `clamscan`
start-up time for one file; full Plasma 6 autostart path list; how CachyOS accepts new
packages.
