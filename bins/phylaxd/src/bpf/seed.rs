//! Identifying a running process the way the kernel programs do, so `phylaxd` can seed the trust
//! of processes that existed before the programs attached (ADR 0007 section 7).
//!
//! The kernel keys a seed by thread group id and the leader's start time in clock ticks (T02: a
//! reused pid has a different start time). The start time is field 22 of `/proc/<pid>/stat`.

use std::io;
use std::path::Path;

/// The start time (field 22, clock ticks since boot) from the text of a `/proc/<pid>/stat`.
///
/// The command name is field 2, in parentheses, and may itself contain spaces and parentheses,
/// so the fields are counted from the *last* `)`.
#[must_use]
pub fn start_ticks(stat: &str) -> Option<u64> {
    let after_comm = &stat[stat.rfind(')')? + 1..];
    // After the `)` the first field is 3 (`state`), so field 22 is the 20th.
    after_comm.split_whitespace().nth(19)?.parse().ok()
}

/// The start time of process `pid`, read from `proc_root/<pid>/stat`.
///
/// # Errors
/// The I/O error if the file cannot be read (the process may have exited), or
/// [`io::ErrorKind::InvalidData`] if it has no start time.
pub fn start_ticks_of(proc_root: &Path, pid: u32) -> io::Result<u64> {
    let stat = std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat"))?;
    start_ticks(&stat).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no start time"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "4242 (bash) S 1 4242 4242 34816 4242 4194304 1200 0 0 0 3 2 0 0 20 0 1 0 \
                        987654 12345678 900 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0";

    #[test]
    fn the_start_time_is_field_22() {
        assert_eq!(start_ticks(STAT), Some(987_654));
    }

    #[test]
    fn a_command_name_with_spaces_and_parentheses_does_not_shift_the_fields() {
        let stat = STAT.replace("(bash)", "(evil) S 1 (x y)");
        assert_eq!(start_ticks(&stat), Some(987_654));
    }

    #[test]
    fn short_or_garbled_lines_give_none() {
        assert_eq!(start_ticks(""), None);
        assert_eq!(start_ticks("1 (a) S 1 2 3"), None);
        assert_eq!(start_ticks(&STAT.replace("987654", "soon")), None);
    }

    #[test]
    fn reads_the_file_under_a_given_proc_root() {
        let dir = std::env::temp_dir().join(format!("phylax-seed-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("77")).unwrap();
        std::fs::write(dir.join("77/stat"), STAT).unwrap();
        assert_eq!(start_ticks_of(&dir, 77).unwrap(), 987_654);
        assert!(start_ticks_of(&dir, 78).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
