//! Who may do what (ADR 0004 §4; threats T12, T13).
//!
//! Two questions, kept apart. [`Caller::may_see`]: does this event exist for the caller at
//! all (the visibility rule of the D-Bus contract)? Then [`decide`]: may they act at once,
//! or must polkit ask them for a password first?

use std::fs;

use phylax_core::roots::Roots;

/// The group that administers the machine.
const ADMIN_GROUP: &str = "wheel";

/// Who is calling, as established from their **system bus name**, never a PID (T12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    /// Their user id.
    pub uid: u32,
    /// Whether that user is in `wheel`.
    pub admin: bool,
}

impl Caller {
    /// Looks up whether `uid` is in `wheel`, from `<etc>/passwd` and `<etc>/group`. A file that
    /// cannot be read means "not an administrator".
    pub fn lookup(roots: &Roots, uid: u32) -> Self {
        let passwd = fs::read_to_string(roots.etc.join("passwd")).unwrap_or_default();
        let group = fs::read_to_string(roots.etc.join("group")).unwrap_or_default();
        Self {
            uid,
            admin: is_admin(&passwd, &group, uid),
        }
    }

    /// A user sees events about their own files; an administrator also sees system events and
    /// those of others (to approve for managed accounts).
    pub fn may_see(self, event_uid: Option<u32>) -> bool {
        self.uid == 0 || self.admin || event_uid == Some(self.uid)
    }
}

fn is_admin(passwd: &str, group: &str, uid: u32) -> bool {
    // passwd: name:x:uid:gid:…; several names may share a uid.
    let users: Vec<(&str, &str)> = passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.get(2)?.parse::<u32>().ok()? == uid).then(|| (f[0], *f.get(3).unwrap_or(&"")))
        })
        .collect();
    group.lines().any(|l| {
        let f: Vec<&str> = l.split(':').collect();
        let [name, _, gid, members] = f[..] else {
            return false;
        };
        name == ADMIN_GROUP
            && users
                .iter()
                .any(|(user, primary)| *primary == gid || members.split(',').any(|m| m == *user))
    })
}

/// What the caller wants to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// Let a blocked or reverted write through.
    Allow,
    /// Restore the earlier version.
    Revert,
    /// Leave it blocked and stop asking.
    KeepBlocked,
    /// Drop every allow rule.
    UnblockAll,
}

/// A polkit action, declared in `dist/polkit/io.github.stratosp.phylax.policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolkitAction {
    /// Allow a write to the caller's own files: their password.
    AllowHome,
    /// Allow a write to a system location: an administrator's password.
    AllowSystem,
    /// Act on something that is not the caller's: an administrator's password.
    ManageOthers,
    /// Drop every allow rule: an administrator's password, every time.
    UnblockAll,
}

impl PolkitAction {
    /// The action id.
    #[cfg_attr(not(test), allow(dead_code))] // used by the polkit client
    pub fn id(self) -> &'static str {
        match self {
            Self::AllowHome => "io.github.stratosp.phylax.allow-home",
            Self::AllowSystem => "io.github.stratosp.phylax.allow-system",
            Self::ManageOthers => "io.github.stratosp.phylax.manage-others",
            Self::UnblockAll => "io.github.stratosp.phylax.unblock-all",
        }
    }
}

/// How an operation is authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Go ahead without a prompt.
    OneClick,
    /// Ask polkit, with this action.
    NeedsPolkit(PolkitAction),
}

/// The decision table. `event_uid` owns the file the event is about: an ordinary user for a
/// home folder, and 0 or unknown for a system location.
pub fn decide(caller: Caller, operation: Operation, event_uid: Option<u32>) -> Decision {
    use Decision::{NeedsPolkit, OneClick};
    if caller.uid == 0 {
        return OneClick;
    }
    let home_owner = event_uid.filter(|&u| u != 0);
    let own = home_owner == Some(caller.uid);
    let system = home_owner.is_none();
    match operation {
        Operation::UnblockAll => NeedsPolkit(PolkitAction::UnblockAll),
        Operation::Allow if own => NeedsPolkit(PolkitAction::AllowHome),
        Operation::Allow if system => NeedsPolkit(PolkitAction::AllowSystem),
        Operation::Revert | Operation::KeepBlocked if own || (system && caller.admin) => OneClick,
        _ => NeedsPolkit(PolkitAction::ManageOthers),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: Caller = Caller {
        uid: 1000,
        admin: false,
    };
    const BOB: Caller = Caller {
        uid: 1001,
        admin: false,
    };
    const ADMIN: Caller = Caller {
        uid: 1002,
        admin: true,
    };
    const ROOT: Caller = Caller {
        uid: 0,
        admin: false,
    };
    const ALICES: Option<u32> = Some(1000);
    const SYSTEM: Option<u32> = Some(0);

    #[test]
    fn the_decision_table() {
        use Decision::{NeedsPolkit, OneClick};
        use Operation::{Allow, KeepBlocked, Revert};
        use PolkitAction::{AllowHome, AllowSystem, ManageOthers};
        let others = NeedsPolkit(ManageOthers);
        let table = [
            // caller, event, Allow, Revert/KeepBlocked
            (ALICE, ALICES, NeedsPolkit(AllowHome), OneClick),
            (BOB, ALICES, others, others),
            (ADMIN, ALICES, others, others),
            (ADMIN, SYSTEM, NeedsPolkit(AllowSystem), OneClick),
            (ADMIN, None, NeedsPolkit(AllowSystem), OneClick),
            (ALICE, SYSTEM, NeedsPolkit(AllowSystem), others),
            (ROOT, ALICES, OneClick, OneClick),
            (ROOT, SYSTEM, OneClick, OneClick),
        ];
        for (caller, event, allow, resolve) in table {
            assert_eq!(decide(caller, Allow, event), allow, "{caller:?} {event:?}");
            for op in [Revert, KeepBlocked] {
                assert_eq!(decide(caller, op, event), resolve, "{caller:?} {event:?}");
            }
        }
    }

    #[test]
    fn unblock_all_always_asks_for_a_password() {
        for caller in [ALICE, ADMIN] {
            assert_eq!(
                decide(caller, Operation::UnblockAll, None),
                Decision::NeedsPolkit(PolkitAction::UnblockAll)
            );
        }
    }

    #[test]
    fn only_the_owner_and_administrators_see_an_event() {
        assert!(ALICE.may_see(ALICES));
        assert!(!BOB.may_see(ALICES));
        assert!(!ALICE.may_see(SYSTEM));
        assert!(!ALICE.may_see(None));
        assert!(ADMIN.may_see(SYSTEM) && ADMIN.may_see(ALICES));
        assert!(ROOT.may_see(None));
    }

    #[test]
    fn wheel_membership_comes_from_either_file() {
        let passwd = "a:x:1000:1000::/home/a:/bin/sh\nb:x:1001:998::/home/b:/bin/sh\n\
                      c:x:1002:1002::/home/c:/bin/sh\n";
        let group = "wheel:x:998:a,zed\nusers:x:100:c\nbroken line\n";
        assert!(is_admin(passwd, group, 1000), "listed member");
        assert!(is_admin(passwd, group, 1001), "primary group");
        assert!(!is_admin(passwd, group, 1002));
        assert!(!is_admin(passwd, group, 4242));
        assert!(!is_admin("", group, 1000));
    }
}
