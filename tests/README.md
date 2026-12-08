# Tests

- `integration/` — end-to-end tests run in a systemd-nspawn container or throwaway VM,
  never against the host's real `/etc` or home directory.
- `fixtures/` — inert samples: EICAR, fake persistence entries, malicious-looking
  PKGBUILDs. Never commit real malware.

Unit tests live next to the code in each crate.
