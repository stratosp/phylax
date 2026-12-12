//! Tests for the posture check framework: trait, context, registry and error mapping.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use phylax_core::Status;
use phylax_core::config::Config;
use phylax_core::roots::Roots;
use phylax_posture::{Check, CheckResult, Context, Reference, registry, run_all, run_checks};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn ctx_for(name: &str) -> Context {
    Context::new(Roots::under(&fixture(name)), Config::default())
}

/// A check that returns a fixed status and records nothing.
struct Fixed(&'static str, Status);

impl Check for Fixed {
    fn id(&self) -> &'static str {
        self.0
    }
    fn references(&self) -> &'static [Reference] {
        &[] // test double: supports no guidance
    }

    fn title(&self) -> &'static str {
        "Fixed"
    }
    fn run(&self, _ctx: &Context) -> CheckResult {
        CheckResult::new(self.0, "Fixed", self.1, "summary", "detail")
    }
}

/// A check whose internal work fails, mapped through `from_outcome`.
struct Failing;

impl Check for Failing {
    fn id(&self) -> &'static str {
        "failing"
    }
    fn references(&self) -> &'static [Reference] {
        &[] // test double: supports no guidance
    }

    fn title(&self) -> &'static str {
        "Failing"
    }
    fn run(&self, _ctx: &Context) -> CheckResult {
        let outcome: Result<CheckResult, String> = Err("disk on fire".into());
        CheckResult::from_outcome(self, outcome)
    }
}

/// A check that reports the injected clock, to prove `now` reaches checks.
struct ReadsClock;

impl Check for ReadsClock {
    fn id(&self) -> &'static str {
        "clock"
    }
    fn references(&self) -> &'static [Reference] {
        &[] // test double: supports no guidance
    }

    fn title(&self) -> &'static str {
        "Clock"
    }
    fn run(&self, ctx: &Context) -> CheckResult {
        let secs = ctx
            .now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        CheckResult::new("clock", "Clock", Status::Info, "clock", format!("{secs}"))
    }
}

#[test]
fn error_from_a_check_maps_to_unknown() {
    let r = Failing.run(&ctx_for("secure-boot/enabled"));
    assert_eq!(r.status, Status::Unknown);
    assert_eq!(r.id, "failing");
    assert_eq!(r.title, "Failing");
    assert!(r.detail.contains("disk on fire"), "{}", r.detail);
    assert_ne!(r.summary, "");
    assert_eq!(r.fix, None);
}

#[test]
fn ok_outcome_passes_through_unchanged() {
    let ok = CheckResult::new("x", "X", Status::Green, "fine", "all good");
    let r = CheckResult::from_outcome(&Fixed("x", Status::Green), Ok::<_, String>(ok.clone()));
    assert_eq!(r, ok);
}

#[test]
fn with_fix_sets_the_fix() {
    let r = CheckResult::new("x", "X", Status::Amber, "s", "d").with_fix("do this");
    assert_eq!(r.fix.as_deref(), Some("do this"));
}

#[test]
fn run_checks_keeps_registration_order() {
    let checks: Vec<Box<dyn Check>> = vec![
        Box::new(Fixed("b", Status::Green)),
        Box::new(Fixed("a", Status::Red)),
        Box::new(Failing),
    ];
    let results = run_checks(&checks, &ctx_for("secure-boot/enabled"));
    let ids: Vec<_> = results.iter().map(|r| r.id).collect();
    assert_eq!(ids, ["b", "a", "failing"]);
    assert_eq!(results[2].status, Status::Unknown);
}

#[test]
fn injected_clock_reaches_the_check() {
    let mut ctx = ctx_for("secure-boot/enabled");
    ctx.now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_234);
    let r = ReadsClock.run(&ctx);
    assert_eq!(r.detail, "1234");
}

#[test]
fn registry_ids_are_unique_and_start_with_secure_boot() {
    let reg = registry();
    let ids: Vec<_> = reg.iter().map(|c| c.id()).collect();
    assert_eq!(ids.first(), Some(&"secure-boot"));
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), ids.len(), "duplicate check ids: {ids:?}");
}

#[test]
fn run_all_returns_one_result_per_registered_check_in_order() {
    let ctx = ctx_for("secure-boot/enabled");
    let results = run_all(&ctx);
    let expected: Vec<_> = registry().iter().map(|c| c.id()).collect();
    let got: Vec<_> = results.iter().map(|r| r.id).collect();
    assert_eq!(got, expected);
    for r in &results {
        assert_ne!(r.summary, "", "{} has no summary", r.id);
    }
}

#[test]
fn every_registered_check_declares_a_reference() {
    // `references` is a required trait method, so a new check cannot skip it. An empty list
    // is allowed only with a comment in the check; none of the shipped checks need one.
    for check in registry() {
        assert!(
            !check.references().is_empty(),
            "{} supports no guidance; add a reference or justify an empty list",
            check.id()
        );
    }
}

#[test]
fn references_for_finds_a_check_by_id_and_is_empty_for_an_unknown_one() {
    assert_ne!(phylax_posture::references_for("secure-boot"), &[]);
    assert_eq!(phylax_posture::references_for("no-such-check"), &[]);
}
