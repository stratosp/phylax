## What and why

<!-- One or two sentences. Link the issue: Closes #N -->

## How it was tested

<!-- Commands run, fixtures added, positive and negative cases. -->

## Security review checklist

- [ ] No `unsafe` outside `crates/phylax-bpf`; any new `unsafe` there has a `// SAFETY:` comment
- [ ] No network access added to `phylaxd` or `phylax-actiond`; no writes outside `/var/lib/phylax` from `phylaxd`
- [ ] All external input (files, D-Bus calls, downloads) is validated, size-limited and has negative tests
- [ ] Logs and error messages contain no secrets, key material or file contents
- [ ] New dependencies are justified below and pass `cargo deny`
- [ ] Filesystem access goes through `Roots`; tests never touch the host's real paths
- [ ] Any security design decision is recorded in `docs/adr/`, and `docs/compliance/` is updated if a control's status changed

## New dependencies

<!-- Name, purpose, size, why not std. Or "None". -->
