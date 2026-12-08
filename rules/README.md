# Rules

YAML rules shipped with Phylax (installed to `/usr/share/phylax/rules`; local overrides
go in `/etc/phylax/rules.d`).

- `persistence/` — severities for changes in watched persistence paths (M1)
- `pkgcheck/` — PKGBUILD and install-script checks (M2)
- `behaviour/` — Sigma-style rules for the optional behaviour sensor (M5)

The rule format is defined in `crates/phylax-core` during M0/M1.
