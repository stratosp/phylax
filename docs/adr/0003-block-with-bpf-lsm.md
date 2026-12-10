# 0003 — Block untrusted persistence writes with BPF-LSM

## Context

Alert-and-revert (inotify) wins against most persistence, because a startup entry usually
runs only at the next login or boot. It loses when something runs immediately
(`systemctl --user enable --now`, `/etc/ld.so.preload`). The owner wants the strongest
protection that stays hassle-free for non-technical users.

Arch's default kernel and the regular CachyOS kernel include `bpf` in `CONFIG_LSM`, so
BPF-LSM programs can attach without user configuration. An `lsm=` boot parameter can
override the built-in list (for example some Limine or AppArmor setups).

## Decision

1. `phylaxd` loads BPF-LSM programs on the file-create, rename, open-for-write and
   attribute-change hooks, scoped to the **blocked tier** of watched paths.
2. An untrusted write is refused immediately (`EPERM`). The user is notified; on approval,
   `phylax-actiond` adds an allow rule for that program and location, and the program
   retries. Unanswered prompts leave the write blocked.
3. Trust is evaluated on the whole process chain up to the login session:
   pacman transactions and programs from the official repos are trusted; untrusted
   interpreters, unowned binaries and AUR programs are not. Critical system paths
   (`ld.so.preload`, `sudoers`, `pam.d`, `sshd_config`) are blocked unless pacman writes them.
4. When `bpf` is not an active LSM, Phylax falls back to inotify alert-and-revert on the same
   paths and shows a red posture item explaining how to enable blocking.
5. Kernel-side programs live in a new crate, `crates/phylax-bpf`, built for the BPF target
   with `aya-ebpf`. **This crate is the only exception to the workspace-wide
   `unsafe_code = "forbid"` rule.** User-space loading uses `aya` from safe code in
   `phylaxd`. Every `unsafe` block in `phylax-bpf` must carry a `// SAFETY:` comment.

## Consequences

- Strongest protection: persistence by untrusted writers never lands.
- More complex M1: eBPF toolchain (bpf-linker), kernel-version testing, capability
  requirements (`CAP_BPF`, `CAP_PERFMON`, exact set to verify) and a systemd sandbox that
  still allows `bpf()`.
- Programs relying on a silent "start at login" write by an untrusted writer fail once,
  until approved.
- A bug in the hook could block legitimate writes; mitigated by pacman auto-allow, scoping
  to the blocked tier, and an emergency `phylax unblock-all` (admin only).

## Status

Accepted (2026-12-08). Decision 3 amended by ADR 0005 (AUR scriptlets, brokers); failure
mode set by ADR 0005.
