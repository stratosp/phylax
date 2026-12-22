//! What is at each watched path now (`seen`), and what was accepted (`baseline`).

use rusqlite::{OptionalExtension, params};

use crate::{Store, StoreError, to_sql_time};

/// The last content seen at a path. Recording it does not accept it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Hex BLAKE3 of the content.
    pub blake3: String,
    /// Snapshot of it, if it was text and small enough.
    pub snapshot: Option<String>,
    /// Its owner and mode, if known.
    pub meta: Option<FileMeta>,
}

/// Who owns a file and with which permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    /// Permission bits.
    pub mode: u32,
    /// Owning user.
    pub uid: u32,
    /// Owning group.
    pub gid: u32,
}

impl Store {
    /// What was last seen at `path`.
    ///
    /// # Errors
    /// An SQLite error if the query fails.
    pub fn seen(&self, path: &str) -> Result<Option<Seen>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT blake3, snapshot, mode, uid, gid FROM seen WHERE path = ?1",
                [path],
                |r| {
                    Ok(Seen {
                        blake3: r.get(0)?,
                        snapshot: r.get(1)?,
                        meta: match (r.get(2)?, r.get(3)?, r.get(4)?) {
                            (Some(mode), Some(uid), Some(gid)) => Some(FileMeta { mode, uid, gid }),
                            _ => None,
                        },
                    })
                },
            )
            .optional()?)
    }

    /// Records what is at `path` now.
    ///
    /// # Errors
    /// An SQLite error if the write fails.
    pub fn put_seen(&self, path: &str, seen: &Seen) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO seen (path, blake3, snapshot, mode, uid, gid) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                path,
                seen.blake3,
                seen.snapshot,
                seen.meta.map(|m| m.mode),
                seen.meta.map(|m| m.uid),
                seen.meta.map(|m| m.gid)
            ],
        )?;
        Ok(())
    }

    /// Forgets a path that no longer exists.
    ///
    /// # Errors
    /// An SQLite error if the delete fails.
    pub fn remove_seen(&self, path: &str) -> Result<(), StoreError> {
        self.conn
            .execute("DELETE FROM seen WHERE path = ?1", [path])?;
        Ok(())
    }

    /// Every path with something recorded.
    ///
    /// # Errors
    /// An SQLite error if the query fails.
    pub fn seen_paths(&self) -> Result<Vec<String>, StoreError> {
        let mut stmt = self.conn.prepare("SELECT path FROM seen ORDER BY path")?;
        let rows = stmt
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        Ok(rows)
    }

    /// The hash of the accepted content of `path`, if any was accepted.
    ///
    /// # Errors
    /// An SQLite error if the query fails.
    pub fn baseline_hash(&self, path: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn
            .query_row("SELECT blake3 FROM baseline WHERE path = ?1", [path], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// Accepts content at a path: by pacman, by the first run, or by a person.
    ///
    /// # Errors
    /// An SQLite error if the write fails.
    pub fn accept_baseline(
        &self,
        path: &str,
        blake3: &str,
        owner_pkg: Option<&str>,
        tier: &str,
        at: u64,
        by: &str,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO baseline (path, blake3, owner_pkg, tier, accepted_at, \
             accepted_by) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![path, blake3, owner_pkg, tier, to_sql_time(at), by],
        )?;
        Ok(())
    }
}
