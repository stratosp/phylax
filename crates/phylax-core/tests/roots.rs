//! Tests for `phylax_core::roots::Roots`.

use std::path::Path;

use phylax_core::roots::Roots;

#[test]
fn default_points_at_the_real_system_paths() {
    let r = Roots::default();
    assert_eq!(r.root, Path::new("/"));
    assert_eq!(r.sys, Path::new("/sys"));
    assert_eq!(r.proc, Path::new("/proc"));
    assert_eq!(r.etc, Path::new("/etc"));
    assert_eq!(r.var, Path::new("/var"));
    assert_eq!(r.run, Path::new("/run"));
    assert_eq!(r.home, Path::new("/home"));
    assert_eq!(r.root_home, Path::new("/root"));
    assert_eq!(r.usr, Path::new("/usr"));
}

#[test]
fn under_places_every_root_below_the_base() {
    let base = Path::new("/tmp/fixture");
    let r = Roots::under(base);
    assert_eq!(r.root, base);
    assert_eq!(r.sys, base.join("sys"));
    assert_eq!(r.proc, base.join("proc"));
    assert_eq!(r.etc, base.join("etc"));
    assert_eq!(r.var, base.join("var"));
    assert_eq!(r.run, base.join("run"));
    assert_eq!(r.home, base.join("home"));
    assert_eq!(r.root_home, base.join("root"));
    assert_eq!(r.usr, base.join("usr"));
}

#[test]
fn under_never_leaks_a_real_path() {
    let base = Path::new("/tmp/fixture");
    let r = Roots::under(base);
    for p in [
        &r.root,
        &r.sys,
        &r.proc,
        &r.etc,
        &r.var,
        &r.run,
        &r.home,
        &r.root_home,
        &r.usr,
    ] {
        assert!(
            p.starts_with(base),
            "{} escapes {}",
            p.display(),
            base.display()
        );
    }
}
