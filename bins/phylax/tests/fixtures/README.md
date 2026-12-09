Fixture roots for the CLI tests. Each directory stands in for `/`; the hidden `--roots <dir>`
flag points the local posture run at it. The EFI variable files are inert test data (four
attribute bytes followed by the value). `with-config` has a valid `phylax.toml`; `bad-config`
has one with a misspelt key.
