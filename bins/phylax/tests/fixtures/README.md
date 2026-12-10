Fixture roots for the CLI tests. Each directory stands in for `/`; the hidden `--roots <dir>`
flag points the local posture run at it. The EFI variable files are inert test data (four
attribute bytes followed by the value). `with-config` has a valid `phylax.toml`; `bad-config`
has one with a misspelt key.

Every fixture has `var/log/pacman.log` with a full upgrade dated 2999, so the system-updates check stays green however old the fixtures get (a log dated after the clock counts as just updated).

Every fixture has `sys/kernel/security/lsm` listing `bpf`, so the BPF-LSM check is green.
