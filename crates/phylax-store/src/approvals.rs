//! Pending approvals (blocked writes waiting for the right login) and the pacman
//! transaction window.

use rusqlite::{OptionalExtension, params};

use crate::{Store, StoreError, Viewer, from_sql_time, to_sql_time, uid_from_sql};

/// A blocked write waiting for a person to decide (ADR 0004 §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApproval {
    /// Row id.
    pub id: i64,
    /// The event that was blocked.
    pub event_id: i64,
    /// Who must decide.
    pub uid: u32,
    /// Unix seconds.
    pub created_at: u64,
}

/// One pacman transaction window (T09).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Txn {
    /// Row id.
    pub id: i64,
    /// Unix seconds.
    pub opened_at: u64,
    /// `None` while the window is open.
    pub closed_at: Option<u64>,
    /// The uid that opened it.
    pub opener_uid: u32,
}

impl Store {
    /// Queues an approval for `uid` about a blocked event and returns its id.
    ///
    /// # Errors
    /// An SQLite error, including when `event_id` does not exist.
    pub fn add_pending(&self, event_id: i64, uid: u32, now: u64) -> Result<i64, StoreError> {
        self.conn.execute(
            "INSERT INTO pending_approval (event_id, uid, created_at) VALUES (?1, ?2, ?3)",
            params![event_id, i64::from(uid), to_sql_time(now)],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Approvals still waiting that `viewer` may see, oldest first.
    ///
    /// # Errors
    /// An SQLite error if the query fails.
    pub fn list_pending(&self, viewer: Viewer) -> Result<Vec<PendingApproval>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, event_id, uid, created_at FROM pending_approval \
             WHERE resolved_at IS NULL AND (?1 IS NULL OR uid = ?1) ORDER BY id",
        )?;
        let rows = stmt
            .query_map([viewer.uid()], |r| {
                Ok(PendingApproval {
                    id: r.get(0)?,
                    event_id: r.get(1)?,
                    uid: uid_from_sql(r.get(2)?),
                    created_at: from_sql_time(r.get(3)?),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Records the decision on a waiting approval. Only the person it is for (or
    /// [`Viewer::All`]) can resolve it, and only once. Returns whether it was resolved.
    ///
    /// # Errors
    /// An SQLite error if the update fails.
    pub fn resolve_pending(
        &self,
        id: i64,
        viewer: Viewer,
        resolution: &str,
        now: u64,
    ) -> Result<bool, StoreError> {
        Ok(self.conn.execute(
            "UPDATE pending_approval SET resolved_at = ?3, resolution = ?4 \
             WHERE id = ?1 AND resolved_at IS NULL AND (?2 IS NULL OR uid = ?2)",
            params![id, viewer.uid(), to_sql_time(now), resolution],
        )? == 1)
    }

    /// Opens a transaction window and returns its id.
    ///
    /// # Errors
    /// An SQLite error if the insert fails.
    pub fn open_txn(&self, opener_uid: u32, now: u64) -> Result<i64, StoreError> {
        self.conn.execute(
            "INSERT INTO txn (opened_at, opener_uid) VALUES (?1, ?2)",
            params![to_sql_time(now), i64::from(opener_uid)],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Closes a window. Returns whether it was open.
    ///
    /// # Errors
    /// An SQLite error if the update fails.
    pub fn close_txn(&self, id: i64, now: u64) -> Result<bool, StoreError> {
        Ok(self.conn.execute(
            "UPDATE txn SET closed_at = ?2 WHERE id = ?1 AND closed_at IS NULL",
            params![id, to_sql_time(now)],
        )? == 1)
    }

    /// The newest window that is still open, if any. Read after a restart to resume it.
    ///
    /// # Errors
    /// An SQLite error if the query fails.
    pub fn current_txn(&self) -> Result<Option<Txn>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, opened_at, closed_at, opener_uid FROM txn \
                 WHERE closed_at IS NULL ORDER BY id DESC LIMIT 1",
                [],
                |r| {
                    Ok(Txn {
                        id: r.get(0)?,
                        opened_at: from_sql_time(r.get(1)?),
                        closed_at: r.get::<_, Option<i64>>(2)?.map(from_sql_time),
                        opener_uid: uid_from_sql(r.get(3)?),
                    })
                },
            )
            .optional()?)
    }

    /// Closes every window that has been open for `max_age_secs` or longer (T09: a window
    /// closes on `end` or on a timeout). Returns how many it closed.
    ///
    /// # Errors
    /// An SQLite error if the update fails.
    pub fn expire_txns(&self, now: u64, max_age_secs: u64) -> Result<usize, StoreError> {
        Ok(self.conn.execute(
            "UPDATE txn SET closed_at = ?1 WHERE closed_at IS NULL AND opened_at <= ?2",
            params![
                to_sql_time(now),
                to_sql_time(now.saturating_sub(max_age_secs))
            ],
        )?)
    }
}
