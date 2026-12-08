# Phylax architecture

This file is the in-repo copy of the architecture. The working document (with the drawn
diagram and discussion) lives at
<https://claude.ai/artifact/NqJvWYiENJe4AyWQiZJQEi>. When the two disagree, update this
file in a PR and record the decision in `docs/adr/`.

## 1. Purpose and design goals

Phylax (Greek for *guardian*) is a modular desktop security tool for Arch and CachyOS. It
watches persistence locations, checks AUR packages before they build, brokers ClamAV scans
and reports system posture. The core daemon targets under 25 MB of RAM with ClamAV off.

The gap it fills: Linux has engines (ClamAV, YARA) and server tools (Falco, Wazuh, Kunai),
but no maintained desktop tool aimed at how workstations get compromised: poisoned
packages, autostart persistence, stolen keys, and Windows malware passing through shared
drives.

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

Replacing the ClamAV engine; kernel modules; enterprise fleet management; Windows or
macOS; duplicating OpenSnitch or Lynis.

### Resource budget (targets, measured from M1)

| Component | Runs when | RAM target | CPU target |
| --- | --- | --- | --- |
| `phylaxd` | Always | < 25 MB RSS | ~0% idle |
| `phylax-notify` | While logged in | < 10 MB RSS | ~0% idle |
| `phylax` CLI | When invoked | not resident | seconds |
| `phylax-gui` | Only while open | < 80 MB RSS | idle when unfocused |
| Behaviour sensor | Only if enabled | < 40 MB RSS | < 2% |
| `clamd` | Per scan mode | 0 when off; roughly 1–1.5 GB loaded (estimate) | bursts |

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
 │  Persistence monitor  Supply-    │  │ when idle        │
 │  Scan broker          chain gate │  └────────┬─────────┘
 │  Posture checks       Rules+state│──▶ /var/lib/phylax ◀┘
 │  Behaviour sensor (opt-in)       │
 └────────────────┬─────────────────┘
                  │ starts, stops and reads
 Existing tools   ▼
 ClamAV (clamd, clamscan, clamonacc) · lynis, rkhunter · Kunai (optional)
 firewalld/ufw · checkupdates, alpm hooks, paru · UDisks2, OpenSnitch
```

## 3. Integrate or absorb

| Function | Integrate (default) | Absorb option | Decision |
| --- | --- | --- | --- |
| Signature scanning | `clamd` socket; `clamscan` | link libclamav | Integrate (no memory saving; GPLv2-only) |
| On-access scanning | `clamonacc` | own fanotify handler | Integrate |
| YARA rules | spawn `yara` | yara-x crate (BSD-3) | Absorb |
| Package ownership | `pacman -Qo` | index of owned files under watched paths | Absorb |
| Listening ports | `ss -tlnp` | parse `/proc/net/*` | Absorb |
| Secure Boot | `mokutil`/`bootctl` | read efivar | Absorb (done) |
| Disk encryption | `lsblk`/`cryptsetup` | read `/sys/block/dm-*/dm/uuid` | Absorb |
| Flatpak permissions | `flatpak info` | parse keyfiles | Absorb |
| Pending updates | `checkupdates` | libalpm | Integrate |
| Firewall | firewalld D-Bus; ufw config + `nft -j` | netlink | Integrate |
| Rootkit/audit | `rkhunter`, `lynis` on demand | — | Integrate |
| Behaviour telemetry | Kunai JSON events | own aya eBPF probes | Integrate first |
| App firewall | OpenSnitch status | — | Integrate |
| USB mounts | UDisks2 signals | — | Integrate |
| Notifications | `notify-send` | freedesktop D-Bus via zbus | Absorb |
| Scan GUI flow | Kapitano (Unlicense) | reuse UX | Absorb ideas |
| Persistence monitor | nothing exists | inotify | Build |

Licence: GPL-3.0-or-later. ClamAV stays compatible because it is used over a socket.

## 4. Modules

### A. Persistence monitor (M1)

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
   `phylax txn begin|end`) → auto-accept and log.
5. Otherwise YAML rules assign severity (e.g. `ExecStart` into `/tmp`, `/dev/shm` or a
   hidden dir = high; any `ld.so.preload` change = critical; new `authorized_keys`
   entry = high).
6. Event stored with the previous file version (text files ≤ 64 KB).
7. D-Bus signal → notification with Allow / Revert / Details.
8. Allow updates the baseline; Revert restores or quarantines.

Blocking before the write would need BPF-LSM (`bpf` in `lsm=`); later option.

### B. Supply-chain gate (M2)

`phylax pkgcheck <dir|PKGBUILD>` → pass / review / stop with reasons and exit codes.

- tree-sitter-bash parsing of PKGBUILD, `.install` and patches.
- Rules: network fetches in `build()`/`package()`; `base64 -d | sh`; `eval` of fetched
  content; writes outside `$pkgdir`; `chmod u+s`; `systemctl enable` in install scripts;
  `SKIP` checksums on non-VCS sources; sources on raw IPs, paste sites, shorteners or
  chat CDNs; high-entropy strings.
- Optional AUR RPC metadata (opt-in, unprivileged).
- `phylax aur <pkg>` wrapper; paru pre-build hook if suitable (to verify).
- Later: VS Code/Firefox extensions, pip/npm, OSV.dev malicious-package lookups.

### C. Scan broker (M3)

| Mode | What runs | Memory |
| --- | --- | --- |
| Off | nothing | none |
| On-demand (default) | `clamscan` per request | only during a scan |
| Burst | `clamd.service` started via systemd, stopped after 10 idle minutes | during sessions |
| Resident | `clamd` + `clamonacc` on `~/Downloads` | constant |

Triggers: CLI, Dolphin service menu, Nautilus script, USB mount prompt, new files in
`~/Downloads`. YARA-X in-process. Quarantine in `/var/lib/phylax/quarantine` (mode 000).
VirusTotal hash lookup opt-in, unprivileged. `freshclam` keeps signatures updated.

### D. Posture checks (M0)

| Check | Source | Red/amber when |
| --- | --- | --- |
| Firewall active | firewalld D-Bus or ufw config | off: red |
| System updated | `pacman.log`; `checkupdates` | > 7 days amber; > 30 red |
| ClamAV signatures | DB timestamps | > 3 days amber |
| Secure Boot | EFI variable | off: amber |
| Disk encryption | `/sys/block/dm-*` | root not LUKS: amber |
| Snapshots | Snapper/Timeshift | none or > 7 days: amber |
| Network listeners | `/proc/net` | non-loopback, not allow-listed: amber |
| SSH private keys | key headers | no passphrase: amber |
| Flatpak permissions | metadata, overrides | `filesystem=host`/`home`: amber |
| OpenSnitch | service state | not installed: info |
| Lynis index | `lynis-report.dat` | shown, no colour |

### E. Behaviour sensor (M5, opt-in)

Kunai eBPF events + Sigma-style rules: execution from `/tmp`/`/dev/shm`; shell spawned
by a browser; connect-out within a minute of being written; unexpected reads of browser
cookie stores or `~/.ssh`.

## 5. Processes, IPC, storage, privileges

| Process | Runs as | Lifetime | Job |
| --- | --- | --- | --- |
| `phylaxd` | root, hardened, no network | always | sensors, rules, baseline, events, posture, scan scheduling |
| `phylax-actiond` | root | D-Bus activated, exits after 60 s idle | allow, revert, quarantine, restore, settings |
| `phylax-notify` | user | user service | notifications, tray, daemon watchdog |
| `phylax` | user | per command | every feature, opt-in network lookups |
| `phylax-gui` | user | while open | dashboard |

- **D-Bus:** `io.github.stratosp.Phylax1` (daemon), `io.github.stratosp.Phylax1.Action`
  (helper). Methods `GetStatus`, `GetPosture`, `ListEvents`, `Scan(paths, mode)`,
  `ListQuarantine`; signals `EventRaised`, `ScanFinished`, `PostureChanged`.
- **polkit:** status readable by the active local user; allow/revert/restore/settings
  need `auth_admin_keep`.
- **Storage:** `/etc/phylax/phylax.toml`; `/etc/phylax/rules.d/*.yaml` (shipped rules in
  `/usr/share/phylax/rules`); `/var/lib/phylax/state.db` (SQLite WAL, events kept 90 days);
  `/var/lib/phylax/snapshots/`; `/var/lib/phylax/quarantine/`; journald; per-user
  `~/.config/phylax/`, API keys in the Secret Service.
- **Hardening (`phylaxd`):** `ProtectSystem=strict`, `ProtectHome=read-only`,
  `ReadWritePaths=/var/lib/phylax`, `PrivateNetwork=yes`, `NoNewPrivileges=yes`,
  `SystemCallFilter=@system-service`, capabilities `CAP_DAC_READ_SEARCH` only,
  `MemoryMax=64M`.
- **Limits:** a process that already has root can disable any user-space tool. The goal
  is to catch user-level malware and the moment it tries to persist or escalate.

## 6. Tech stack

Rust stable (2024 edition); tokio current-thread; zbus; inotify; blake3; rusqlite
(bundled); TOML config; YAML rules (pick a maintained crate — `serde_yaml` is archived);
yara-x; tree-sitter-bash; ksni tray; Slint GUI; tracing + tracing-journald; cargo-deny.

## 7. Milestones

1. **M0 — skeleton and posture.** Workspace, `phylax-dbus`, config, store,
   `phylax status`, all posture checks. *Exit:* `phylax posture` correct on a real machine;
   `phylaxd` idles under 15 MB.
2. **M1 — persistence monitor.** Watcher, rules, baseline, transaction window,
   `phylax-actiond`, `phylax-notify`. *Exit:* all fixtures alert; `pacman -Syu` raises zero
   alerts; revert restores the exact previous file.
3. **M2 — supply-chain gate.** *Exit:* every malicious fixture flagged; < 5% "review" on
   popular AUR packages.
4. **M3 — scan broker.** *Exit:* EICAR caught in every mode; clamd unloaded after the
   Burst idle timeout.
5. **M4 — GUI and tray.** *Exit:* every CLI action reachable; no memory when closed.
6. **M5 — behaviour sensor and release.** *Exit:* within 40 MB / 2% over 24 hours.

## 8. Decisions and open items

Decided: name Phylax; GPL-3.0-or-later; hosting on GitHub (`stratosp/phylax`).
Recommended, not yet final: Slint for the GUI; Kunai before own eBPF; pip/npm out of v1.

To verify: paru pre-build hook; Kunai licence and event format; a maintained YAML crate;
real clamd memory use; `bpf` in `/sys/kernel/security/lsm` on CachyOS; full Plasma 6
autostart path list; Kapitano's language and what can be ported.
