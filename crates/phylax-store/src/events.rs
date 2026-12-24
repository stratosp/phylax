//! Events: what the monitor saw, with who wrote it, who owns it and what became of it.

use rusqlite::{OptionalExtension, Row, params};

use crate::snapshots::Snapshots;
use crate::{Store, StoreError, Viewer, from_sql_time, to_sql_time, uid_from_sql};

/// Events older than this are pruned: 90 days.
pub const EVENT_RETENTION_SECS: u64 = 90 * 24 * 3600;

/// The most events one query returns.
const MAX_LIMIT: usize = 1000;
/// Rows returned when the query does not say.
const DEFAULT_LIMIT: usize = 100;

/// An event as recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEvent {
    /// Unix seconds.
    pub ts: u64,
    /// What kind of event, for example `persistence`.
    pub kind: String,
    /// The path concerned.
    pub path: String,
    /// `info`, `low`, `medium`, `high` or `critical`.
    pub severity: String,
    /// One plain-language line.
    pub summary: String,
    /// Extra structured detail, as JSON.
    pub detail_json: String,
    /// `new`, `allowed`, `reverted`, `quarantined`, ...
    pub state: String,
    /// Whose file it is (root's uid for system files); `None` if unknown.
    pub uid: Option<u32>,
    /// Path of the writing program, if known.
    pub program: Option<String>,
    /// The package that owns the file, if any.
    pub package: Option<String>,
    /// `blocked` or `alert`, if known.
    pub tier: Option<String>,
    /// True if the write was refused in the kernel, false if it was detected afterwards.
    pub blocked: bool,
    /// File name (under the snapshots directory) of the stored earlier version, if any.
    pub prev_snapshot: Option<String>,
}

/// A stored event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Row id.
    pub id: i64,
    /// The recorded data.
    pub record: NewEvent,
}

/// Filters for [`Store::list_events`]. Results are newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventQuery {
    /// Only events at or after this time (Unix seconds).
    pub since: Option<u64>,
    /// Only events in this state.
    pub state: Option<String>,
    /// At most this many; 0 means the default (100), and the most ever returned is 1000.
    pub limit: usize,
}

impl Default for EventQuery {
    fn default() -> Self {
        Self {
            since: None,
            state: None,
            limit: DEFAULT_LIMIT,
        }
    }
}

const COLUMNS: &str = "id, ts, kind, path, severity, summary, detail_json, state, uid, program, \
                       package, tier, blocked, prev_snapshot";

fn from_row(r: &Row<'_>) -> rusqlite::Result<Event> {
    Ok(Event {
        id: r.get(0)?,
        record: NewEvent {
            ts: from_sql_time(r.get(1)?),
            kind: r.get(2)?,
            path: r.get(3)?,
            severity: r.get(4)?,
            summary: r.get(5)?,
            detail_json: r.get(6)?,
            state: r.get(7)?,
            uid: r.get::<_, Option<i64>>(8)?.map(uid_from_sql),
            program: r.get(9)?,
            package: r.get(10)?,
            tier: r.get(11)?,
            blocked: r.get::<_, i64>(12)? != 0,
            prev_snapshot: r.get(13)?,
        },
    })
}

impl Store {
    /// Records an event and returns its id.
    ///
    /// # Errors
    /// An SQLite error if the insert fails.
    pub fn record_event(&self, e: &NewEvent) -> Result<i64, StoreError> {
        self.conn.execute(
            "INSERT INTO event (ts, kind, path, severity, summary, detail_json, state, uid, \
             program, package, tier, blocked, prev_snapshot) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                to_sql_time(e.ts),
                e.kind,
                e.path,
                e.severity,
                e.summary,
                e.detail_json,
                e.state,
                e.uid.map(i64::from),
                e.program,
                e.package,
                e.tier,
                i64::from(e.blocked),
                e.prev_snapshot,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// One event, if it exists and `viewer` may see it.
    ///
    /// # Errors
    /// An SQLite error if the query fails.
    pub fn get_event(&self, id: i64, viewer: Viewer) -> Result<Option<Event>, StoreError> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {COLUMNS} FROM event WHERE id = ?1 AND (?2 IS NULL OR uid = ?2)"),
                params![id, viewer.uid()],
                from_row,
            )
            .optional()?)
    }

    /// The events `viewer` may see that match `query`, newest first.
    ///
    /// # Errors
    /// An SQLite error if the query fails.
    pub fn list_events(
        &self,
        viewer: Viewer,
        query: &EventQuery,
    ) -> Result<Vec<Event>, StoreError> {
        let limit = match query.limit {
            0 => DEFAULT_LIMIT,
            n => n.min(MAX_LIMIT),
        };
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM event \
             WHERE (?1 IS NULL OR uid = ?1) AND ts >= ?2 AND (?3 IS NULL OR state = ?3) \
             ORDER BY ts DESC, id DESC LIMIT ?4"
        ))?;
        let rows = stmt
            .query_map(
                params![
                    viewer.uid(),
                    query.since.map_or(0, to_sql_time),
                    query.state,
                    i64::try_from(limit).unwrap_or(i64::MAX)
                ],
                from_row,
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// The newest event for `path` still in state `new`, so that a repeated write by the same
    /// program updates it instead of adding another (T17).
    ///
    /// # Errors
    /// An SQLite error if the query fails.
    pub fn open_event(
        &self,
        path: &str,
        program: Option<&str>,
    ) -> Result<Option<Event>, StoreError> {
        Ok(self
            .conn
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM event WHERE path = ?1 AND state = 'new' \
                     AND program IS ?2 ORDER BY id DESC LIMIT 1"
                ),
                params![path, program],
                from_row,
            )
            .optional()?)
    }

    /// Replaces what an unresolved event says after another write. Its earlier snapshot is
    /// kept: it is the version to go back to. Returns whether an unresolved event had this id.
    ///
    /// # Errors
    /// An SQLite error if the update fails.
    pub fn update_open_event(&self, id: i64, e: &NewEvent) -> Result<bool, StoreError> {
        Ok(self.conn.execute(
            "UPDATE event SET ts = ?2, severity = ?3, summary = ?4, detail_json = ?5, \
             package = ?6 WHERE id = ?1 AND state = 'new'",
            params![
                id,
                to_sql_time(e.ts),
                e.severity,
                e.summary,
                e.detail_json,
                e.package
            ],
        )? == 1)
    }

    /// Replaces what an event says, if it is still in the state `e` gives it: how repeats are
    /// added to an event, whether it waits for a decision or only records. Returns whether
    /// there was such an event.
    ///
    /// # Errors
    /// An SQLite error if the update fails.
    pub fn update_event_in_state(&self, id: i64, e: &NewEvent) -> Result<bool, StoreError> {
        Ok(self.conn.execute(
            "UPDATE event SET ts = ?2, summary = ?3, detail_json = ?4 \
             WHERE id = ?1 AND state = ?5",
            params![id, to_sql_time(e.ts), e.summary, e.detail_json, e.state],
        )? == 1)
    }

    /// Moves an unresolved event to `state`. Returns whether it did: an unknown event, or
    /// one already resolved, is left alone, and nothing goes back to `new`.
    ///
    /// # Errors
    /// An SQLite error if the update fails.
    pub fn set_event_state(&self, id: i64, state: &str) -> Result<bool, StoreError> {
        Ok(self.conn.execute(
            "UPDATE event SET state = ?2 WHERE id = ?1 AND state = 'new' AND ?2 <> 'new'",
            params![id, state],
        )? == 1)
    }

    /// Marks an event reverted and records the copy kept of what was replaced or removed.
    ///
    /// # Errors
    /// An SQLite error if the update fails.
    pub fn set_reverted(&self, id: i64, removed: Option<&str>) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE event SET state = 'reverted', removed_snapshot = ?2 WHERE id = ?1",
            params![id, removed],
        )?;
        Ok(())
    }

    /// The name of the copy [`Store::set_reverted`] recorded.
    ///
    /// # Errors
    /// An SQLite error if the query fails.
    pub fn removed_copy(&self, id: i64) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT removed_snapshot FROM event WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .flatten())
    }

    /// Deletes events older than [`EVENT_RETENTION_SECS`] before `now`, with their pending
    /// approvals and their snapshot files. Returns how many events were deleted.
    ///
    /// # Errors
    /// An SQLite error, or [`StoreError::Io`] if a snapshot file cannot be removed (a file that
    /// is already gone is fine).
    pub fn prune_events(&self, now: u64, snapshots: &Snapshots) -> Result<usize, StoreError> {
        let cutoff = to_sql_time(now.saturating_sub(EVENT_RETENTION_SECS));
        let names: Vec<String> = self
            .conn
            .prepare(
                "SELECT prev_snapshot FROM event WHERE ts < ?1 AND prev_snapshot IS NOT NULL \
                 UNION ALL \
                 SELECT removed_snapshot FROM event \
                 WHERE ts < ?1 AND removed_snapshot IS NOT NULL",
            )?
            .query_map([cutoff], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        let deleted = self
            .conn
            .execute("DELETE FROM event WHERE ts < ?1", [cutoff])?;
        for name in names {
            // A name that is not one this crate wrote is ignored, never joined to a path.
            snapshots.remove(&name)?;
        }
        Ok(deleted)
    }

    /// The previous version of the file an event concerns, if one was stored and `viewer` may
    /// see the event. Snapshots are fetched by event id only, never by path (T15, T16).
    ///
    /// # Errors
    /// An SQLite error, or [`StoreError::Io`] if the snapshot file cannot be read.
    pub fn read_snapshot(
        &self,
        snapshots: &Snapshots,
        event_id: i64,
        viewer: Viewer,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(event) = self.get_event(event_id, viewer)? else {
            return Ok(None);
        };
        match event.record.prev_snapshot {
            Some(name) => Ok(snapshots.read(&name)?),
            None => Ok(None),
        }
    }
}
