//! The people who use this computer, from `<etc>/passwd` and `<etc>/group`: their home
//! directories, and who administers the machine.
//!
//! Shared so that the posture checks, the persistence monitor, the daemon and the action
//! helper agree on who counts as a user and who as an administrator.

use std::fs;
use std::io;
use std::path::PathBuf;

use crate::roots::Roots;

/// One home directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Home {
    /// The path as the user knows it, for example `/home/alice`.
    pub shown: String,
    /// Where to read it from (under the test roots in tests).
    pub real: PathBuf,
}

/// Root's home, then the home of every ordinary user: uid 1000 and up, with a home under
/// `/home`. Homes elsewhere, or containing `.` or `..` parts, are skipped.
///
/// # Errors
/// If `<etc>/passwd` cannot be read.
pub fn homes(roots: &Roots) -> Result<(Home, Vec<Home>), io::Error> {
    let passwd = fs::read_to_string(roots.etc.join("passwd"))?;
    Ok(homes_from(&passwd, roots))
}

/// [`homes`] on passwd text already read.
#[must_use]
pub fn homes_from(passwd: &str, roots: &Roots) -> (Home, Vec<Home>) {
    let root = Home {
        shown: "/root".to_string(),
        real: roots.root_home.clone(),
    };
    let mut users: Vec<Home> = Vec::new();
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        let Some(uid) = fields.get(2).and_then(|u| u.parse::<u32>().ok()) else {
            continue;
        };
        if fields.len() < 6 || uid < 1000 {
            continue;
        }
        let shown = fields[5].trim_end_matches('/');
        let Some(rest) = shown.strip_prefix("/home/") else {
            continue;
        };
        if rest.is_empty()
            || rest
                .split('/')
                .any(|part| part == ".." || part == "." || part.is_empty())
        {
            continue;
        }
        if users.iter().any(|h| h.shown == shown) {
            continue;
        }
        users.push(Home {
            shown: shown.to_string(),
            real: roots.home.join(rest),
        });
    }
    (root, users)
}

/// The group that administers the machine.
const ADMIN_GROUP: &str = "wheel";

/// Whether `uid` is in `wheel`. A file that cannot be read means "not an administrator".
/// Only the two local files are read: an administrator defined elsewhere (LDAP,
/// systemd-homed) is not recognised.
#[must_use]
pub fn is_admin(roots: &Roots, uid: u32) -> bool {
    let passwd = fs::read_to_string(roots.etc.join("passwd")).unwrap_or_default();
    let group = fs::read_to_string(roots.etc.join("group")).unwrap_or_default();
    is_admin_in(&passwd, &group, uid)
}

fn is_admin_in(passwd: &str, group: &str, uid: u32) -> bool {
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

#[cfg(test)]
mod admin_tests {
    use super::*;

    #[test]
    fn wheel_membership_comes_from_either_file() {
        let passwd = "a:x:1000:1000::/home/a:/bin/sh\nb:x:1001:998::/home/b:/bin/sh\n\
                      c:x:1002:1002::/home/c:/bin/sh\n";
        let group = "wheel:x:998:a,zed\nusers:x:100:c\nbroken line\n";
        assert!(is_admin_in(passwd, group, 1000), "listed member");
        assert!(is_admin_in(passwd, group, 1001), "primary group");
        assert!(!is_admin_in(passwd, group, 1002));
        assert!(!is_admin_in(passwd, group, 4242));
        assert!(!is_admin_in("", group, 1000));
    }
}
