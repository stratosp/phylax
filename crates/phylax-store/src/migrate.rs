//! Schema migrations keyed on `PRAGMA user_version`.
//!
//! Migrations are SQL files embedded in the binary. Migration `N` (1-based) takes the
//! database from version `N - 1` to `N`; each one runs in its own transaction together with
//! the `user_version` bump, so a failure leaves the database at the previous version.

use rusqlite::Connection;

#[cfg(test)]
use crate::SCHEMA_VERSION;
use crate::StoreError;

/// The embedded migrations, oldest first. Append only; never edit a released migration.
pub(crate) const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/0001_init.sql"),
    include_str!("../migrations/0002_m1.sql"),
    include_str!("../migrations/0003_seen.sql"),
    include_str!("../migrations/0004_revert.sql"),
];

/// Reads the database's schema version.
pub(crate) fn current(conn: &Connection) -> rusqlite::Result<u32> {
    conn.pragma_query_value(None, "user_version", |r| r.get(0))
}

/// Brings the database up to date with [`MIGRATIONS`].
///
/// # Errors
///
/// [`StoreError::SchemaTooNew`] if the database was written by a newer Phylax, or the SQLite
/// error of a failing migration (which is rolled back).
pub(crate) fn run(conn: &mut Connection) -> Result<(), StoreError> {
    run_with(conn, MIGRATIONS)
}

/// [`run`] with an explicit migration list, so tests can supply a failing one.
pub(crate) fn run_with(conn: &mut Connection, migrations: &[&str]) -> Result<(), StoreError> {
    let supported = u32::try_from(migrations.len()).expect("migration count fits in u32");
    let found = current(conn)?;
    if found > supported {
        return Err(StoreError::SchemaTooNew { found, supported });
    }
    for (version, sql) in (1..=supported).zip(migrations).skip(found as usize) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", version)?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory() -> Connection {
        Connection::open_in_memory().unwrap()
    }

    fn table_exists(conn: &Connection, name: &str) -> bool {
        conn.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1",
            [name],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
            == 1
    }

    #[test]
    fn applies_every_migration_in_order() {
        let mut conn = memory();
        run_with(&mut conn, &["CREATE TABLE a (x);", "CREATE TABLE b (y);"]).unwrap();
        assert_eq!(current(&conn).unwrap(), 2);
        assert!(table_exists(&conn, "a") && table_exists(&conn, "b"));
    }

    #[test]
    fn only_applies_migrations_newer_than_the_database() {
        let mut conn = memory();
        run_with(&mut conn, &["CREATE TABLE a (x);"]).unwrap();
        // Re-running migration 1 would fail on CREATE TABLE; only migration 2 may run.
        run_with(&mut conn, &["CREATE TABLE a (x);", "CREATE TABLE b (y);"]).unwrap();
        assert_eq!(current(&conn).unwrap(), 2);
    }

    #[test]
    fn a_failing_migration_rolls_back_and_keeps_the_previous_version() {
        let mut conn = memory();
        let err = run_with(
            &mut conn,
            &[
                "CREATE TABLE a (x);",
                "CREATE TABLE b (y); THIS IS NOT SQL;",
            ],
        )
        .unwrap_err();
        assert!(matches!(err, StoreError::Sqlite(_)), "{err:?}");
        assert_eq!(current(&conn).unwrap(), 1, "migration 1 stays applied");
        assert!(table_exists(&conn, "a"));
        assert!(
            !table_exists(&conn, "b"),
            "half of migration 2 was rolled back"
        );
    }

    #[test]
    fn schema_version_constant_matches_the_shipped_migrations() {
        assert_eq!(SCHEMA_VERSION as usize, MIGRATIONS.len());
    }
}
