# M0 exit test (issue #20) — checklist for your CachyOS machine

Everything here runs on your machine, as you. Nothing changes your system except
installing the package and starting the service (steps 1–2). Undo: step 10.

Time needed: about 20 minutes, plus a few minutes of idle time before step 6.

## 1. Build and install

```sh
git clone https://github.com/stratosp/phylax-monitor.git /tmp/phylax-build
cd /tmp/phylax-build/dist
makepkg -si
```

It needs `cargo` and `git` (makepkg offers to install them). It builds the latest `main`,
runs the tests, and installs `phylax-monitor-git`. The build takes a few minutes.

- [ ] `makepkg` finished and `pacman -Q phylax-monitor-git` prints a version.
- [ ] `/etc/phylax/phylax.toml` exists (`ls -l /etc/phylax/`).

## 2. Start the daemon

```sh
sudo systemctl enable --now phylaxd
systemctl status phylaxd --no-pager
journalctl -u phylaxd -b --no-pager | tail -20
```

- [ ] Status is `active (running)`, and the journal shows `posture checks ran at start-up`
  and `ready on the system bus`.

**If it does not start** (this is the part I could not test without systemd as PID 1):

```sh
systemctl show phylaxd -p Result -p ExecMainStatus -p ExecMainCode
journalctl -u phylaxd -b --no-pager | tail -40
sudo journalctl -k -b --no-pager | grep -iE 'seccomp|SIGSYS|audit.*phylaxd' | tail
```

- `Result=signal` / `SIGSYS` / `status=31` means the syscall filter killed it. Most likely
  suspect: `SystemCallFilter=fchown` placed after `~@privileged` in
  `/usr/lib/systemd/system/phylaxd.service`. Paste the output into the issue and I will fix it.
- `Failed to … own io.github.stratosp.Phylax1` means the D-Bus policy was not picked up:
  `sudo systemctl reload dbus` (or reboot) and retry.

## 3. `phylax-monitor status`

```sh
phylax-monitor status
echo "exit code: $?"
```

- [ ] First line says `Daemon: running (version 0.0.1, system bus)`.
- [ ] `Protection:` says **off** — expected. (Issue #20 says "expect `blocking`", but blocking is
  the M1 feature; the daemon reports `off` until then.)
- [ ] `Modules:` lists posture on; `Last posture run:` is recent.
- [ ] Exit code 0.

## 4. `phylax-monitor posture`: compare each check with reality

```sh
phylax-monitor posture
echo "exit code: $?"       # 0 = fine, 1 = a check is red, 3 = could not determine
```

Nine checks appear in this order. For each, run the "reality" command and tick the box if they
agree. If one is wrong, write down what Phylax said and what the real answer is.

| # | Phylax check | Reality check | Notes |
| --- | --- | --- | --- |
| 1 | Secure Boot | `mokutil --sb-state` or `bootctl status \| grep -i 'secure boot'` | |
| 2 | Blocking protection (BPF-LSM) | `cat /sys/kernel/security/lsm` | Green only if `bpf` is in the list. If red, the detail says whether an `lsm=` boot parameter is the cause: `cat /proc/cmdline`. |
| 3 | Disk encryption | `findmnt -no SOURCE /` then `lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINTS` | Green if a `crypt` device is in the chain under `/`. **btrfs-on-LUKS is the case I could not test on real hardware.** |
| 4 | System snapshots | `sudo snapper list` (or `ls /.snapshots`), or Timeshift's list | Age should match the newest snapshot. No snapper/timeshift installed gives `info`. |
| 5 | Network listeners | `sudo ss -tulpn` — ignore `127.0.0.1` and `::1` rows | Compare port, protocol and program. See the "unknown" note below. |
| 6 | SSH keys | `ls -l ~/.ssh` then, for each private key: `ssh-keygen -y -P "" -f ~/.ssh/KEY >/dev/null && echo UNPROTECTED \|\| echo protected` | A key that prints `UNPROTECTED` should be amber. (This prints no key material.) |
| 7 | Flatpak app access | `flatpak list --app --columns=application`, then `flatpak info --show-permissions APP \| grep -A3 '^\[Context\]'` and `flatpak override --show APP` | Amber should list exactly the apps with `home`, `~`, `host`, `host-os` or `host-etc` after overrides. **Per-user installs are the case I could not test on real hardware.** |
| 8 | Companion tools | `pacman -Q clamui opensnitch` and `flatpak list \| grep -i clamui` | Always `info`. |
| 9 | System updates | `grep 'starting full system upgrade' /var/log/pacman.log \| tail -1` | Days should match; amber after 7, red after 30. |

Known, expected differences (not bugs):

- **Listeners shown as `(unknown)`** for programs that run as your own user (a dev server, for
  example) are expected: the unit does not grant `CAP_SYS_PTRACE`, so root cannot read other
  users' process lists. Programs owned by root (sshd, cupsd) should be named. If you would like
  your own programs named too, say so and I will propose adding that capability.
- Timeshift snapshot ages can be off by under a day (its names carry no time zone).

Also try, once:

```sh
phylax-monitor posture --json | head -30      # machine-readable output
phylax-monitor --local posture                # runs the checks as you, without the daemon (listeners will show more "unknown")
```

## 5. Resource budget

Leave the machine alone for 5 minutes, then:

```sh
grep -E 'VmRSS|Threads' /proc/$(pidof phylaxd)/status
systemctl show phylaxd -p MemoryCurrent -p CPUUsageNSec
top -b -n1 -p $(pidof phylaxd) | tail -2
```

- [ ] `VmRSS` is **under 15 MB** (the issue's target; my release build measured about 6 MB).
- [ ] `%CPU` is 0.0.

## 6. Hardening score (optional, one line)

```sh
systemd-analyze security phylaxd --no-pager | tail -1
```

I measured 1.5 OK offline on systemd 255; yours may differ.

## 7. Who may call the daemon (optional, needs a second user)

Only if you have another account that is not in `wheel`:

```sh
sudo -u OTHERUSER phylax-monitor status     # should work
sudo -u OTHERUSER busctl call io.github.stratosp.Phylax1 /io/github/stratosp/Phylax1 \
  io.github.stratosp.Phylax1.Daemon RefreshPosture    # should say "Access denied"
```

## 8. Report back

Paste into a comment on #20:

1. The output of steps 3, 4 and 5 (the commands above).
2. A line per check: matches reality, or what is wrong.
3. Anything from step 2 if the service did not start cleanly.

Redact anything private. These are fine to leave: check names, statuses, port numbers,
program names, Flatpak app IDs. Probably redact: your username in paths, IP addresses.

## 9. What "done" means (from #20)

- [ ] Every check reports correctly, or a bug issue is opened for each that does not.
- [ ] `phylaxd` idles under 15 MB.
- [ ] `AGENTS.md` "Current status" says M0 is complete — **I will update that for you** once
  you paste the results, and tick #20 in the tracking issue #21.

## 10. Undo

```sh
sudo systemctl disable --now phylaxd
sudo pacman -Rns phylax-monitor-git  # keeps /etc/phylax/phylax.toml.pacsave if you edited it
rm -rf /tmp/phylax-build
```
