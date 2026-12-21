# Rules

YAML rules shipped with Phylax (installed to `/usr/share/phylax/rules`; local overrides
go in `/etc/phylax/rules.d`).

- `persistence/` — severities for changes in watched persistence paths (M1)
- `behaviour/` — Sigma-style rules for the optional behaviour sensor (M5)

Phylax has no PKGBUILD rules of its own: pre-build checks come from an integrated AUR
scanner (ADR 0002).

The rule format is documented in `crates/phylax-core/src/rules/mod.rs` (`cargo doc -p
phylax-core --open`). A file holds a `rules:` list; each rule has an `id`, `title`,
`severity`, a plain-language `reason`, optional `applies_to` (tiers, path globs, critical) and
a `match` expression. A rule in `/etc/phylax/rules.d` with the id of a shipped rule replaces
it, and `enabled: false` switches it off. Rule files over 64 KiB, YAML anchors and aliases,
and deep or wide expressions are refused.
