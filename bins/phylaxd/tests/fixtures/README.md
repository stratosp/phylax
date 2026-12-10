Fixture roots for the daemon tests. Each directory stands in for `/`: the hidden `--roots <dir>`
flag points the daemon's posture checks and configuration lookup at it. The EFI variable files
are inert test data (four attribute bytes followed by the value, here "Secure Boot enabled").

- `default`: Secure Boot enabled, no configuration file.
- `configured`: Secure Boot enabled; `phylax.toml` turns `behaviour` on and `package_trust` off.
- `no-posture`: `phylax.toml` switches the posture module off.
- `bad-config`: `phylax.toml` has a misspelt key.

Every fixture has `var/log/pacman.log` with a full upgrade dated 2999, so the system-updates check stays green however old the fixtures get (a log dated after the clock counts as just updated).

Every fixture has `sys/kernel/security/lsm` listing `bpf`, so the BPF-LSM check is green.

Every fixture has a root filesystem on a LUKS volume (`proc/self/mountinfo` and `sys/dev/block/253:0/dm/uuid`), so the disk-encryption check is green.

Every fixture has a Snapper snapshot (`.snapshots/1/info.xml`) dated 2999, so the snapshots check stays green as the fixtures age.

Every fixture has an empty `proc/net/tcp` (header only), so the network-listeners check is green.

Every fixture has an `etc/passwd` with only root and no SSH keys, so the SSH-keys check is green.
