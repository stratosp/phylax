//! SQLite state for Phylax: baseline hashes, events and posture history, stored in
//! `/var/lib/phylax/state.db` (WAL mode).
//!
//! Milestone: M0 (schema, migrations, posture history), M1 (baseline and events). The
//! baseline and event tables exist from schema v1 so later migrations stay small.
//!
//! This crate knows nothing about posture checks: callers convert their results into
//! [`ResultRow`]s.

use std::fmt;
use std::path::Path;

use rusqlite::{Connection, params};

mod migrate;

/// The schema version this build of the crate creates and understands.
pub const SCHEMA_VERSION: u32 = 1;

/// How long a connection waits for a lock held by another connection, in milliseconds.
const BUSY_TIMEOUT_MS: u32 = 5000;

/// One posture check result, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultRow {
    /// Stable check identifier, for example `secure-boot`. Unique within a run.
    pub check_id: String,
    /// Lowercase status: `green`, `amber`, `red`, `info` or `unknown`.
    pub status: String,
    /// One plain-language line.
    pub summary: String,
    /// The technical explanation.
    pub detail: String,
    /// What to do about it, if anything.
    pub fix: Option<String>,
}

/// Why a store operation failed.
#[derive(Debug)]
pub enum StoreError {
    /// SQLite reported an error.
    Sqlite(rusqlite::Error),
    /// The database was written by a newer Phylax than this one.
    SchemaTooNew {
        /// The schema version found in the database.
        found: u32,
        /// The newest schema version this build understands.
        supported: u32,
    },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "database error: {e}"),
            Self::SchemaTooNew { found, supported } => write!(
                f,
                "database has schema version {found}, but this Phylax only understands up to \
                 version {supported}; upgrade Phylax"
            ),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(e) => Some(e),
            Self::SchemaTooNew { .. } => None,
        }
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

/// An open, migrated state database.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Opens the database at `path`, creating the file if needed, and migrates it to the
    /// current schema.
    ///
    /// The connection uses WAL mode, enforces foreign keys and waits up to five seconds for
    /// locks. SQLite adds `-wal` and `-shm` files next to the database; nothing else is
    /// written, and missing parent directories are not created.
    ///
    /// # Errors
    ///
    /// [`StoreError::SchemaTooNew`] if the database was written by a newer Phylax, or an SQLite
    /// error if the file cannot be opened or a migration fails.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let mut conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.busy_timeout(std::time::Duration::from_millis(u64::from(BUSY_TIMEOUT_MS)))?;
        migrate::run(&mut conn)?;
        Ok(Self { conn })
    }

    /// The schema version of the open database.
    ///
    /// # Errors
    ///
    /// An SQLite error if the pragma cannot be read.
    pub fn schema_version(&self) -> Result<u32, StoreError> {
        Ok(migrate::current(&self.conn)?)
    }

    /// Whether foreign-key enforcement is on for this connection.
    ///
    /// # Errors
    ///
    /// An SQLite error if the pragma cannot be read.
    pub fn foreign_keys_enabled(&self) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .pragma_query_value(None, "foreign_keys", |r| r.get::<_, i64>(0))?
            == 1)
    }

    /// Records one posture run that started at `started_at` (Unix seconds) and returns its
    /// id. The run and all its rows are written in one transaction: if any row fails (for
    /// example a repeated `check_id`) nothing is stored.
    ///
    /// # Errors
    ///
    /// An SQLite error if the transaction fails.
    pub fn record_posture(
        &mut self,
        started_at: u64,
        rows: &[ResultRow],
    ) -> Result<i64, StoreError> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO posture_run (started_at) VALUES (?1)",
            params![to_sql_time(started_at)],
        )?;
        let run_id = tx.last_insert_rowid();
        {
            let mut insert = tx.prepare(
                "INSERT INTO posture_result (run_id, check_id, status, summary, detail, fix) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for r in rows {
                insert.execute(params![
                    run_id, r.check_id, r.status, r.summary, r.detail, r.fix
                ])?;
            }
        }
        tx.commit()?;
        Ok(run_id)
    }

    /// The most recent posture run: its start time (Unix seconds) and its rows in the order
    /// they were recorded. `None` if no run has been recorded.
    ///
    /// # Errors
    ///
    /// An SQLite error if the query fails.
    pub fn latest_posture(&self) -> Result<Option<(u64, Vec<ResultRow>)>, StoreError> {
        let latest = self.conn.query_row(
            "SELECT id, started_at FROM posture_run ORDER BY id DESC LIMIT 1",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        );
        let (run_id, started_at) = match latest {
            Ok(found) => found,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let mut stmt = self.conn.prepare(
            "SELECT check_id, status, summary, detail, fix FROM posture_result \
             WHERE run_id = ?1 ORDER BY rowid",
        )?;
        let rows = stmt
            .query_map([run_id], |r| {
                Ok(ResultRow {
                    check_id: r.get(0)?,
                    status: r.get(1)?,
                    summary: r.get(2)?,
                    detail: r.get(3)?,
                    fix: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some((from_sql_time(started_at), rows)))
    }

    /// Deletes all but the newest `keep_runs` posture runs, with their results. Returns how
    /// many runs were deleted.
    ///
    /// # Errors
    ///
    /// An SQLite error if the delete fails.
    pub fn prune_posture(&mut self, keep_runs: usize) -> Result<usize, StoreError> {
        let keep = i64::try_from(keep_runs).unwrap_or(i64::MAX);
        Ok(self.conn.execute(
            "DELETE FROM posture_run WHERE id NOT IN \
             (SELECT id FROM posture_run ORDER BY id DESC LIMIT ?1)",
            [keep],
        )?)
    }
}

/// SQLite integers are signed; clamp times rather than wrapping.
fn to_sql_time(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

fn from_sql_time(t: i64) -> u64 {
    u64::try_from(t).unwrap_or(0)
}
