# Adding a posture check

One check = one module, one fixture directory, one registry line. Work on one check per
branch (`m0/posture-<name>`) and keep the PR to `crates/phylax-posture`.

## 1. The module

Create `src/<name>.rs`:

```rust
//! One line saying what is checked and where the answer is read from.

use phylax_core::Status;

use crate::{Check, CheckResult, Context, Reference};

const ID: &str = "my-check"; // stable, kebab-case, unique
const TITLE: &str = "My check";

/// The my-check posture check.
#[derive(Debug, Clone, Copy)]
pub struct MyCheck;

impl Check for MyCheck {
    fn id(&self) -> &'static str { ID }
    fn title(&self) -> &'static str { TITLE }

    fn references(&self) -> &'static [Reference] {
        // ISM controls (checked against the vendored catalogue by a test), ASD hardening
        // sections and Essential Eight strategies this check supports. Use `&[]` only with a
        // comment saying why nothing applies.
        &[Reference::Ism("ISM-0459")]
    }

    fn run(&self, ctx: &Context) -> CheckResult {
        // Do the work in a function that returns Result, then map errors to Unknown.
        CheckResult::from_outcome(self, evaluate(ctx))
    }
}

fn evaluate(ctx: &Context) -> Result<CheckResult, std::io::Error> {
    let text = std::fs::read_to_string(ctx.roots.etc.join("some/file"))?;
    // ...
    Ok(CheckResult::new(ID, TITLE, Status::Green, "Plain-language line.", "Technical detail.")
        // .with_fix("What to do") for amber and red results
    )
}
```

Rules:

- **Read the system only through `ctx.roots`** (`etc`, `sys`, `proc`, `var`, `run`, `home`,
  `root_home`, `usr`, `root`). Never hard-code `/etc` and friends (AGENTS.md, hard rule 7).
- **Time comes from `ctx.now`**, never `SystemTime::now()`. Thresholds come from
  `ctx.config.posture`.
- **Never panic.** No `unwrap`, `expect` or indexing on data from the system. Return an
  error and let `CheckResult::from_outcome` turn it into `Status::Unknown`. (Release builds
  use `panic = "abort"`, so a panic would take the whole process down.)
- **Every result needs a `summary`**: one plain-language line a non-expert can act on
  (ADR 0004, decision 1). `detail` is for the technical explanation. Amber and red results
  should have a `fix`.
- **No spawning tools** when a file read does the job, and no network access.

## 2. The fixtures

Add one directory per case under `tests/fixtures/<id>/<case>/`. Each is a stand-in for `/`,
laid out like a real system (`etc/…`, `sys/…`, `home/…`), and the test points
`Roots::under(<dir>)` at it. Cover at least: the green case, each amber/red case, the
file missing, and malformed contents. Git does not keep empty directories, so put a
`.gitkeep` in one that must exist but be empty. Fixtures are inert text or tiny binaries,
never real malware or files from your own machine.

## 3. The tests (write them first)

Unit tests live at the bottom of the module and run the check through the trait:

```rust
fn run(case: &str) -> CheckResult {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/my-check")
        .join(case);
    MyCheck.run(&Context::new(Roots::under(&base), Config::default()))
}
```

For time-based checks, build the context and then set `ctx.now` and the `ctx.config`
thresholds explicitly. `src/secure_boot.rs` is the worked example.

## 4. The registry line

Add `pub mod my_check;` to `src/lib.rs` and append the check to `registry()`. The list is
the display order, so add yours where it belongs, not necessarily at the end:

```rust
vec![Box::new(secure_boot::SecureBoot), Box::new(my_check::MyCheck)]
```

Then run `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace` and `cargo deny check`.

## 5. The references

Every check declares what guidance it supports through `Check::references`. ISM IDs must
exist in `data/ism-controls.json`, the vendored extract of ASD's OSCAL catalogue; a test
fails otherwise. Choose the control by reading its statement (`phylax-posture` exposes
`references::ism_catalogue().statement("ISM-1745")`), not by title or memory. ASD's full catalogue is committed unmodified in `data/upstream/` with its SHA-256 pinned; the
binary embeds only the extract. To update after a quarterly ISM release, run
`scripts/vendor-ism-catalogue.py` on the new `ISM_catalog.json` and commit the result. Sections of ASD's Linux hardening guide and the
recommendation-to-check mapping live in `data/asd-linux-hardening.toml`.
