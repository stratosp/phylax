//! Keeping the kernel maps true after start-up (issue #68; ADR 0007 section 7; T04, T10).
//!
//! Two things go stale. A watched file that is replaced (most editors save by renaming a new
//! file over the old one) gets a new inode, and a package transaction replaces programs. This
//! works out what to take out of the maps and what to put in; [`super::start`] applies it.

use std::collections::{BTreeMap, HashMap, HashSet};

/// What to bring up to date.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refresh {
    /// Watched files or folders may have changed.
    Watch,
    /// Packages may have changed, and with them watched files.
    All,
}

/// A package as installed: name and version.
pub type Package = (String, String);
/// Changes when a package is installed again, even at the same version.
pub type Stamp = (i64, i64, u64);
/// A program's identity and kernel flags.
pub type Program = ((u32, u64), u32);

/// What to do to the trusted set. Remove first: a new file may reuse an old inode number.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Delta {
    /// Identities no package has any more.
    pub remove: Vec<(u32, u64)>,
    /// Programs of new or changed packages.
    pub add: Vec<Program>,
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
        let kept: HashSet<(u32, u64)> = next
            .values()
            .flat_map(|(_, programs)| programs.iter().map(|(id, _)| *id))
            .collect();
        // What is left in the old ledger was removed or installed again.
        delta.remove = self
            .packages
            .values()
            .flat_map(|(_, programs)| programs.iter().map(|(id, _)| *id))
            .filter(|id| !kept.contains(id))
            .collect();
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

    #[test]
    fn gone_keys_are_those_only_the_old_map_has() {
        let old = BTreeMap::from([(1, 'a'), (2, 'b')]);
        let new = BTreeMap::from([(2, 'b'), (3, 'c')]);
        assert_eq!(gone(&old, &new), [1]);
    }
}
