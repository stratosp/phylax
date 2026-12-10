//! The home directories of the people who use this computer, from `<etc>/passwd`.

use std::fs;
use std::io;
use std::path::PathBuf;

use crate::Context;

/// One home directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Home {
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
pub(crate) fn homes(ctx: &Context) -> Result<(Home, Vec<Home>), io::Error> {
    let passwd = fs::read_to_string(ctx.roots.etc.join("passwd"))?;
    let root = Home {
        shown: "/root".to_string(),
        real: ctx.roots.root_home.clone(),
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
            real: ctx.roots.home.join(rest),
        });
    }
    Ok((root, users))
}
