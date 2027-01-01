//! Keeping the kernel maps true after start-up (issue #68; ADR 0007 section 7; T04, T10).
//!
//! Two things go stale. A watched file that is replaced (most editors save by renaming a new
//! file over the old one) gets a new inode, and a package transaction replaces programs. This
//! works out what to take out of the maps and what to put in; [`super::start`] applies it.

use std::collections::{BTreeMap, HashMap, HashSet};

use phylax_bpf_abi::{FileId, TaskState, culprit_kind, exec_flag, task_flag, trust};

/// What to bring up to date.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Refresh {
    /// Watched files or folders may have changed.
    Watch,
    /// pacman may have installed a package, with the window still open (issue #137).
    Installed,
    /// Packages may have changed, and with them watched files.
    All,
}

/// A package as installed: name and version.
pub type Package = (String, String);
/// Changes when a package is installed again, even at the same version.
pub type Stamp = (i64, i64, u64);
/// A program's identity and kernel flags.
pub type Program = ((u32, u64), u32);

/// A file as the kernel saw it: device, inode, change time (seconds and nanoseconds) and size.
pub type Identity = (u32, u64, i64, u32, u64);

/// The identity part of a kernel file id (the generation is left out: user space cannot read
/// it).
#[must_use]
pub fn identity(file: &FileId) -> Identity {
    (
        file.dev,
        file.ino,
        file.ctime_sec,
        file.ctime_nsec,
        file.size,
    )
}

/// Whether a process is untrusted only because of a program that has since been verified, so
/// it should be judged again. After an upgrade a new program can run before it is listed:
/// systemd re-executes itself during its own upgrade. A process that was tampered with, or
/// is blamed on a script or an interpreter, keeps its verdict.
#[must_use]
pub fn judge_again(state: &TaskState, verified: &HashSet<Identity>) -> bool {
    state.trust == trust::UNTRUSTED
        && state.culprit_kind == culprit_kind::EXECUTABLE
        && state.flags & task_flag::TAINTED == 0
        && verified.contains(&identity(&state.culprit))
}

/// What to do to the trusted set. Remove first: a new file may reuse an old inode number.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Delta {
    /// Identities no package has any more.
    pub remove: Vec<(u32, u64)>,
    /// Files to write: those of new or changed packages, and those that lost a name. The
    /// flags are what all the names of the file add up to.
    pub add: Vec<Program>,
}

/// The flags of a file known by two names. The kernel sees only the file, not the name it was
/// run by (hard links: `fish` and `fish_indent`), so another name must never add trust: it is
/// an interpreter if either name says so, and grants something only if both do.
pub(super) fn both_names(a: u32, b: u32) -> u32 {
    ((a | b) & exec_flag::INTERP) | (a & b & !exec_flag::INTERP)
}

/// Which programs were listed for which package.
#[derive(Debug, Default)]
pub struct Ledger {
    packages: HashMap<Package, (Stamp, Vec<Program>)>,
}

impl Ledger {
    /// Takes the packages that may be trusted now. `list` is asked for the programs of only
    /// those that are new or were installed again.
    pub fn update(
        &mut self,
        current: Vec<(Package, Stamp)>,
        mut list: impl FnMut(&Package) -> Vec<Program>,
    ) -> Delta {
        let mut delta = Delta::default();
        let mut next = HashMap::with_capacity(current.len());
        for (package, stamp) in current {
            let programs = match self.packages.remove(&package) {
                Some((old, programs)) if old == stamp => programs,
                old => {
                    // Listed again below; what is not is removed.
                    if let Some(old) = old {
                        self.packages.insert(package.clone(), old);
                    }
                    let programs = list(&package);
                    delta.add.extend_from_slice(&programs);
                    programs
                }
            };
            next.insert(package, (stamp, programs));
        }
        let mut kept: HashMap<(u32, u64), u32> = HashMap::new();
        for &(id, flags) in next.values().flat_map(|(_, programs)| programs) {
            kept.entry(id)
                .and_modify(|known| *known = both_names(*known, flags))
                .or_insert(flags);
        }
        // What is left in the old ledger was removed or installed again.
        for &(id, flags) in self.packages.values().flat_map(|(_, programs)| programs) {
            if kept.contains_key(&id) {
                // Another name keeps the file: its flags may be different without this one.
                delta.add.push((id, flags));
            } else {
                delta.remove.push(id);
            }
        }
        let mut written = HashSet::new();
        delta.add.retain_mut(|(id, flags)| {
            *flags = kept[id];
            written.insert(*id)
        });
        delta.remove.sort_unstable();
        delta.remove.dedup();
        self.packages = next;
        delta
    }

    /// How many programs are listed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.packages.values().map(|(_, p)| p.len()).sum()
    }
}

/// The keys of `old` that `new` no longer has.
pub fn gone<K: Ord + Clone, V>(old: &BTreeMap<K, V>, new: &BTreeMap<K, V>) -> Vec<K> {
    old.keys()
        .filter(|k| !new.contains_key(k))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(name: &str, version: &str) -> Package {
        (name.to_owned(), version.to_owned())
    }

    fn id(ino: u64) -> Program {
        ((1, ino), 0)
    }

    fn run(ledger: &mut Ledger, current: &[(&str, &str, u64, &[u64])]) -> (Delta, Vec<String>) {
        let mut asked = Vec::new();
        let list = current
            .iter()
            .map(|(n, v, s, _)| (package(n, v), (0, 0, *s)))
            .collect();
        let delta = ledger.update(list, |p| {
            asked.push(p.0.clone());
            let found = current.iter().find(|c| c.0 == p.0).unwrap();
            found.3.iter().map(|i| id(*i)).collect()
        });
        (delta, asked)
    }

    #[test]
    fn only_new_and_changed_packages_are_listed_again() {
        let mut ledger = Ledger::default();
        let (first, asked) = run(
            &mut ledger,
            &[("a", "1", 1, &[10]), ("b", "1", 1, &[20, 21])],
        );
        assert_eq!(first.add, [id(10), id(20), id(21)]);
        assert_eq!(first.remove, []);
        assert_eq!(asked, ["a", "b"]);

        let (same, asked) = run(
            &mut ledger,
            &[("a", "1", 1, &[10]), ("b", "1", 1, &[20, 21])],
        );
        assert_eq!(same, Delta::default());
        assert_eq!(asked, [""; 0]);
        assert_eq!(ledger.len(), 3);
    }

    #[test]
    fn an_upgrade_reinstall_or_removal_takes_the_old_programs_out() {
        // T10: what a package no longer has must not stay trusted.
        let mut ledger = Ledger::default();
        run(
            &mut ledger,
            &[
                ("a", "1", 1, &[10]),
                ("b", "1", 1, &[20]),
                ("c", "1", 1, &[30]),
            ],
        );
        // a is upgraded, b reinstalled at the same version, c removed.
        let (delta, asked) = run(&mut ledger, &[("a", "2", 2, &[11]), ("b", "1", 2, &[22])]);
        assert_eq!(asked, ["a", "b"]);
        assert_eq!(delta.add, [id(11), id(22)]);
        assert_eq!(delta.remove, [(1, 10), (1, 20), (1, 30)]);
    }

    #[test]
    fn an_inode_reused_by_another_package_is_not_removed() {
        let mut ledger = Ledger::default();
        run(&mut ledger, &[("a", "1", 1, &[10])]);
        let (delta, _) = run(&mut ledger, &[("z", "1", 1, &[10])]);
        assert_eq!(delta.remove, []);
        assert_eq!(delta.add, [id(10)]);
    }

    /// A package's name, stamp and programs as `(inode, flags)`.
    type Listed<'a> = (&'a str, u64, &'a [(u64, u32)]);

    /// What changes when these are the installed packages.
    fn listed(ledger: &mut Ledger, packages: &[Listed<'_>]) -> Delta {
        let current = packages
            .iter()
            .map(|(n, stamp, _)| (package(n, "1"), (0, 0, *stamp)))
            .collect();
        ledger.update(current, |p| {
            let found = packages.iter().find(|c| c.0 == p.0).unwrap();
            found.2.iter().map(|&(i, f)| ((1, i), f)).collect()
        })
    }

    #[test]
    fn another_name_for_an_interpreter_does_not_make_it_less_of_one() {
        // T03: `fish`, `fish_indent` and `fish_key_reader` are hard links to one file.
        let interp = exec_flag::INTERP;
        for names in [[interp, 0, 0], [0, 0, interp]] {
            let programs: Vec<(u64, u32)> = names.iter().map(|&f| (10, f)).collect();
            let delta = listed(&mut Ledger::default(), &[("fish", 1, &programs)]);
            assert_eq!(delta.add, [((1, 10), interp)]);
        }
    }

    #[test]
    fn what_a_name_grants_counts_only_if_every_name_of_the_file_grants_it() {
        // T02: a program run under one name must not get what another of its names would.
        let (terminal, interp) = (exec_flag::TERMINAL, exec_flag::INTERP);
        let delta = listed(
            &mut Ledger::default(),
            &[
                ("multicall", 1, &[(10, terminal), (10, interp)]),
                ("twice", 1, &[(20, terminal), (20, terminal)]),
            ],
        );
        assert_eq!(delta.add, [((1, 10), interp), ((1, 20), terminal)]);
    }

    #[test]
    fn names_in_other_packages_count_and_stop_counting_when_removed() {
        let interp = exec_flag::INTERP;
        let mut ledger = Ledger::default();
        listed(&mut ledger, &[("shell", 1, &[(10, interp)])]);
        // Listed later, on its own: what was already known still applies.
        let delta = listed(
            &mut ledger,
            &[("shell", 1, &[(10, interp)]), ("other", 1, &[(10, 0)])],
        );
        assert_eq!(delta.add, [((1, 10), interp)]);
        let delta = listed(&mut ledger, &[("other", 1, &[(10, 0)])]);
        assert_eq!((delta.add, delta.remove), (vec![((1, 10), 0)], vec![]));
    }

    #[test]
    fn only_a_process_blamed_on_a_program_now_verified_is_judged_again() {
        // T02, T10
        let culprit = FileId {
            dev: 1,
            ino: 10,
            ctime_sec: 5,
            ctime_nsec: 6,
            size: 7,
            ..FileId::default()
        };
        let blamed = TaskState {
            trust: trust::UNTRUSTED,
            culprit_kind: culprit_kind::EXECUTABLE,
            culprit,
            ..TaskState::default()
        };
        let verified = HashSet::from([identity(&culprit)]);
        assert!(judge_again(&blamed, &verified));

        assert!(!judge_again(&blamed, &HashSet::new()));
        let kept = [
            TaskState {
                flags: task_flag::TAINTED,
                ..blamed
            },
            TaskState {
                culprit_kind: culprit_kind::INTERPRETER,
                ..blamed
            },
            TaskState {
                culprit_kind: culprit_kind::SCRIPT,
                ..blamed
            },
            TaskState {
                trust: trust::TRUSTED,
                ..blamed
            },
            // The same inode number given to a later file.
            TaskState {
                culprit: FileId {
                    ctime_sec: 4,
                    ..culprit
                },
                ..blamed
            },
        ];
        for state in kept {
            assert!(!judge_again(&state, &verified), "{state:?}");
        }
    }

    #[test]
    fn gone_keys_are_those_only_the_old_map_has() {
        let old = BTreeMap::from([(1, 'a'), (2, 'b')]);
        let new = BTreeMap::from([(2, 'b'), (3, 'c')]);
        assert_eq!(gone(&old, &new), [1]);
    }
}
