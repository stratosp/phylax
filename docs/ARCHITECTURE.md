# Phylax architecture

This file is the in-repo copy of the architecture. The working document (with the drawn
diagram and discussion) lives at
<https://claude.ai/artifact/NqJvWYiENJe4AyWQiZJQEi>. When the two disagree, update this
file in a PR and record the decision in `docs/adr/`.

## 1. Purpose and design goals

Phylax (Greek for *guardian*) is a lightweight persistence monitor for Arch and CachyOS
desktops: BlockBlock for Linux. It alerts within about a second when something sets
itself up to run at boot or login, knows which changes pacman made, and offers one-click
revert. Around that core it adds an installed-package blocklist check, targeted scans of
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
 Kunai (optional) · checkupdates · AUR scanner + alpm hooks · ClamUI, OpenSnitch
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
| Pending updates | `checkupdates` | libalpm | Integrate |
| Behaviour telemetry | Kunai JSON events | own aya eBPF probes | Integrate first |
| App firewall | OpenSnitch status | — | Integrate |
| Notifications | `notify-send` | freedesktop D-Bus via zbus | Absorb |

Licence: GPL-3.0-or-later (ADR 0001). ClamAV stays compatible because it is used over a
socket or as a separate process.

## 4. Modules

### A. Persistence monitor — the core (M1)

Alerts within about a second when something installs itself to run at boot or login;
one-click revert. Version 1 alerts and reverts; it does not block.

- **System paths:** `/etc/systemd/system`, `/etc/systemd/user`,
  `/usr/lib/systemd/{system,user}`, `/etc/ld.so.preload`, `/etc/cron*`,
  `/var/spool/cron`, `/etc/sudoers.d`, `/etc/profile.d`, `/etc/pam.d`,
  `/etc/xdg/autostart`, `/etc/udev/rules.d`, `/etc/modules-load.d`,
  `/etc/ssh/sshd_config*`.
- **Per-user paths:** `~/.config/systemd/user`, `~/.config/autostart`,
  `~/.config/plasma-workspace/{env,shutdown}`, `~/.bashrc`, `~/.zshrc`, `~/.profile`,
  `~/.config/fish/conf.d`, `~/.ssh/authorized_keys`, `~/.local/share/applications`,
  `~/.config/environment.d`.
- **Sweeps:** SUID/SGID after each pacman transaction and daily.

Pipeline:

1. inotify event (create, write, move, delete); missing directories watched via parent.
2. 300 ms debounce.
3. BLAKE3 hash compared with the baseline in `state.db`.
4. pacman-owned file changed inside a pacman transaction (alpm hooks call
   `phylax txn begin|end`) → auto-accept and log, recording the owning package.
5. Otherwise YAML rules assign severity (e.g. `ExecStart` into `/tmp`, `/dev/shm` or a
   hidden dir = high; any `ld.so.preload` change = critical; new `authorized_keys`
   entry = high; a unit with `Restart=always` created outside any package = high).
6. Event stored with the previous file version (text files ≤ 64 KB) and its provenance
   ("created by package X" / "created outside any package").
7. The program the entry would run is queued for a targeted scan (module C).
8. D-Bus signal → notification with Allow / Revert / Details.
9. Allow updates the baseline; Revert restores or quarantines.

Blocking before the write would need BPF-LSM (`bpf` in `lsm=`); later option.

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
- **VirusTotal:** opt-in hash lookup from the unprivileged CLI.

### D. Posture checks (M0)

Only Arch-specific checks that ClamUI's audit dashboard does not cover.

| Check | Source | Red/amber when |
| --- | --- | --- |
| Blocklisted AUR packages | `pacman -Qm` vs community lists | listed package installed: red |
| System updated | `pacman.log`; `checkupdates` | > 7 days amber; > 30 red |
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
  (helper). Methods `GetStatus`, `GetPosture`, `ListEvents`, `Scan(paths)`,
  `ListQuarantine`; signals `EventRaised`, `ScanFinished`, `PostureChanged`.
- **polkit:** status readable by the active local user; allow/revert/restore/settings
  need `auth_admin_keep`.
- **Storage:** `/etc/phylax/phylax.toml`; `/etc/phylax/rules.d/*.yaml` (shipped rules in
  `/usr/share/phylax/rules`); `/var/lib/phylax/state.db` (SQLite WAL, events kept 90 days);
  `/var/lib/phylax/snapshots/`; `/var/lib/phylax/quarantine/`; `/var/lib/phylax/lists/`
  (blocklists handed over by the CLI); journald; per-user `~/.config/phylax/`, API keys
  in the Secret Service.
- **Hardening (`phylaxd`):** `ProtectSystem=strict`, `ProtectHome=read-only`,
  `ReadWritePaths=/var/lib/phylax`, `PrivateNetwork=yes`, `NoNewPrivileges=yes`,
  `SystemCallFilter=@system-service`, capabilities `CAP_DAC_READ_SEARCH` only,
  `MemoryMax=64M`.
- **Limits:** a process that already has root can disable any user-space tool. The goal
  is to catch user-level malware and the moment it tries to persist or escalate.

## 6. Tech stack

Rust stable (2024 edition); tokio current-thread; zbus; inotify; blake3; rusqlite
(bundled); TOML config; YAML rules (pick a maintained crate — `serde_yaml` is archived);
yara-x; AUR scanner output read as JSON/SARIF (no PKGBUILD parser of our own); ksni tray;
Slint GUI (see open decisions); tracing + tracing-journald; cargo-deny.

## 7. Milestones

1. **M0 — skeleton and posture.** Workspace, `phylax-dbus`, config, store,
   `phylax status`, Arch-specific posture checks. *Exit:* `phylax posture` correct on a
   real machine; `phylaxd` idles under 15 MB.
2. **M1 — persistence monitor.** Watcher, rules, baseline, transaction window with package
   provenance, `phylax-actiond`, `phylax-notify`. *Exit:* all fixtures alert; `pacman -Syu`
   raises zero alerts; revert restores the exact previous file.
3. **M2 — package trust.** Blocklist check of installed packages; detection of an AUR
   scanner hook and display of its verdicts. *Exit:* a fixture package on a test blocklist
   turns the posture check red; scanner verdicts appear in `phylax packages`.
4. **M3 — targeted scans.** ClamAV and YARA-X on files referenced by events; quarantine.
   *Exit:* an EICAR file referenced by a fake autostart entry is detected and quarantined;
   nothing ClamAV-related stays resident afterwards.
5. **M4 — GUI and tray.** *Exit:* every CLI action reachable; no memory when closed.
6. **M5 — behaviour sensor and release.** *Exit:* within 40 MB / 2% over 24 hours.

## 8. Decisions and open items

Decided: name Phylax; GPL-3.0-or-later (ADR 0001); hosting on GitHub (`stratosp/phylax`);
refocus on persistence monitoring and integrate ClamUI and AUR scanners (ADR 0002).

Open: GUI toolkit (Slint recommended; Kirigami if a native Plasma look matters); which AUR
scanner to recommend (support both aur-scanner and pkgwatch through their output);
relationship with ClamUI (companion with hand-off recommended); Kunai before own eBPF.

To verify: aur-scanner and pkgwatch output formats and hook behaviour; licences and update
cadence of the community blocklists (redistribute or fetch only); whether ClamUI can be
opened on a given file; Kunai licence and event format; a maintained YAML crate;
`clamscan` start-up time for a single file; `bpf` in `/sys/kernel/security/lsm` on
CachyOS; full Plasma 6 autostart path list.
