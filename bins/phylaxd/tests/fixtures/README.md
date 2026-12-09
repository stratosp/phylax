Fixture roots for the daemon tests. Each directory stands in for `/`: the hidden `--roots <dir>`
flag points the daemon's posture checks and configuration lookup at it. The EFI variable files
are inert test data (four attribute bytes followed by the value, here "Secure Boot enabled").

- `default`: Secure Boot enabled, no configuration file.
- `configured`: Secure Boot enabled; `phylax.toml` turns `behaviour` on and `package_trust` off.
- `no-posture`: `phylax.toml` switches the posture module off.
- `bad-config`: `phylax.toml` has a misspelt key.
