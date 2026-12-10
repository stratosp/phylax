# SSH key fixtures

**Every key in this directory is a throwaway generated for these tests. None of them
protects anything.** The encrypted ones use the passphrase `phylax-test-only`. They are here
so the SSH-key check can tell protected keys from unprotected ones; they are allowlisted in
`.gitleaks.toml`. Never put a real key here.

They were generated with Python's `cryptography` package: Ed25519 in OpenSSH format, RSA 2048
in traditional PEM (`Proc-Type: 4,ENCRYPTED` when protected) and PKCS#8 (`BEGIN ENCRYPTED
PRIVATE KEY` when protected).
