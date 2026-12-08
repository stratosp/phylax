//! Injectable filesystem roots.
//!
//! Code that reads system paths takes a [`Roots`] instead of hard-coding `/etc`, `/sys` and
//! so on, so tests can point it at a fixture directory (AGENTS.md, hard rule 7). Tests never
//! touch the host's real paths.

use std::path::{Path, PathBuf};

/// The directories Phylax reads system state from. [`Roots::default`] holds the real paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roots {
    /// The filesystem root, normally `/`.
    pub root: PathBuf,
    /// sysfs, normally `/sys`.
    pub sys: PathBuf,
    /// procfs, normally `/proc`.
    pub proc: PathBuf,
    /// System configuration, normally `/etc`.
    pub etc: PathBuf,
    /// Variable data, normally `/var`.
    pub var: PathBuf,
    /// Runtime data, normally `/run`.
    pub run: PathBuf,
    /// Parent of the users' home directories, normally `/home`.
    pub home: PathBuf,
    /// Home directory of root, normally `/root`.
    pub root_home: PathBuf,
    /// Vendor-supplied data, normally `/usr`.
    pub usr: PathBuf,
}

impl Default for Roots {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            sys: PathBuf::from("/sys"),
            proc: PathBuf::from("/proc"),
            etc: PathBuf::from("/etc"),
            var: PathBuf::from("/var"),
            run: PathBuf::from("/run"),
            home: PathBuf::from("/home"),
            root_home: PathBuf::from("/root"),
            usr: PathBuf::from("/usr"),
        }
    }
}

impl Roots {
    /// Roots that all live under one directory, laid out like a real system: `base/etc`,
    /// `base/sys`, `base/root` for root's home, and so on. Used by tests.
    #[must_use]
    pub fn under(base: &Path) -> Self {
        Self {
            root: base.to_path_buf(),
            sys: base.join("sys"),
            proc: base.join("proc"),
            etc: base.join("etc"),
            var: base.join("var"),
            run: base.join("run"),
            home: base.join("home"),
            root_home: base.join("root"),
            usr: base.join("usr"),
        }
    }
}
