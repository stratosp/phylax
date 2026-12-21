//! Allow rules: "always allow" and "allow once" decisions (T06).
//!
//! A rule is keyed on the path, the content hash, the file's owner, the writing program and
//! the program's hash, all together. If the file or the program is replaced, the rule no
//! longer matches and the person is asked again.

use rusqlite::{OptionalExtension, Row, params};

use crate::{Store, StoreError, Viewer, from_sql_time, to_sql_time, uid_from_sql};

/// How long a rule lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// One operation: spent by the first match.
    Once,
    /// Until removed.
    Always,
}

impl Scope {
    /// The name stored in the database.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Always => "always",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "once" => Some(Self::Once),
            "always" => Some(Self::Always),
            _ => None,
        }
    }
}

/// What a rule matches. Every field must be equal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowKey {
    /// The watched path.
    pub path: String,
    /// Hex BLAKE3 of the content that was approved.
    pub blake3: String,
    /// Uid of the file's owner.
    pub owner_uid: u32,
    /// Executable path of the writing program.
    pub program: String,
    /// Hex BLAKE3 of that executable.
    pub program_blake3: String,
}

/// A rule to add.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAllowRule {
    /// What it matches.
    pub key: AllowKey,
    /// How long it lasts.
    pub scope: Scope,
    /// Who approved it.
    pub created_by_uid: u32,
    /// Unix seconds.
    pub created_at: u64,
}

/// A stored rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowRule {
    /// Row id.
    pub id: i64,
    /// What it matches.
    pub key: AllowKey,
    /// How long it lasts.
    pub scope: Scope,
    /// Who approved it.
    pub created_by_uid: u32,
    /// Unix seconds.
    pub created_at: u64,
    /// When a `once` rule was spent; `None` if unused or `always`.
    pub used_at: Option<u64>,
}

const COLUMNS: &str = "id, path, blake3, owner_uid, program, program_blake3, scope, \
                       created_by_uid, created_at, used_at";

const MATCH: &str = "path = ?1 AND blake3 = ?2 AND owner_uid = ?3 AND program = ?4 \
                     AND program_blake3 = ?5";

fn from_row(r: &Row<'_>) -> rusqlite::Result<AllowRule> {
    let scope: String = r.get(6)?;
    Ok(AllowRule {
        id: r.get(0)?,
        key: AllowKey {
            path: r.get(1)?,
            blake3: r.get(2)?,
            owner_uid: uid_from_sql(r.get(3)?),
            program: r.get(4)?,
            program_blake3: r.get(5)?,
        },
        // The CHECK constraint makes anything else impossible; treat it as the narrower scope.
        scope: Scope::parse(&scope).unwrap_or(Scope::Once),
        created_by_uid: uid_from_sql(r.get(7)?),
        created_at: from_sql_time(r.get(8)?),
        used_at: r.get::<_, Option<i64>>(9)?.map(from_sql_time),
    })
}

impl Store {
    /// Adds a rule and returns its id. Adding an `always` rule that already exists returns the
    /// existing rule's id; `once` rules may repeat (creating then writing a file is two
    /// operations).
    ///
    /// # Errors
    /// An SQLite error if the insert fails.
    pub fn add_allow_rule(&self, rule: &NewAllowRule) -> Result<i64, StoreError> {
        let k = &rule.key;
        let verb = if rule.scope == Scope::Always {
            "INSERT OR IGNORE"
        } else {
            "INSERT"
        };
        self.conn.execute(
            &format!(
                "{verb} INTO allow_rule (path, blake3, owner_uid, program, program_blake3, scope, \
                 created_by_uid, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
            ),
            params![
                k.path,
                k.blake3,
                i64::from(k.owner_uid),
                k.program,
                k.program_blake3,
                rule.scope.as_str(),
                i64::from(rule.created_by_uid),
                to_sql_time(rule.created_at),
            ],
        )?;
        if rule.scope == Scope::Once {
            return Ok(self.conn.last_insert_rowid());
        }
        Ok(self.conn.query_row(
            &format!("SELECT id FROM allow_rule WHERE {MATCH} AND scope = 'always'"),
            params![
                k.path,
                k.blake3,
                i64::from(k.owner_uid),
                k.program,
                k.program_blake3
            ],
            |r| r.get(0),
        )?)
    }

    /// The rule that would allow this write, without spending it: an `always` rule, else an
    /// unused `once` rule.
    ///
    /// # Errors
    /// An SQLite error if the query fails.
    pub fn find_allow_rule(&self, key: &AllowKey) -> Result<Option<AllowRule>, StoreError> {
        Ok(self
            .conn
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM allow_rule WHERE {MATCH} \
                     AND (scope = 'always' OR used_at IS NULL) \
                     ORDER BY scope = 'always' DESC, id LIMIT 1"
                ),
                params![
                    key.path,
                    key.blake3,
                    i64::from(key.owner_uid),
                    key.program,
                    key.program_blake3
                ],
                from_row,
            )
            .optional()?)
    }

    /// Finds the rule that allows this write and spends it if it is a `once` rule. An
    /// `always` rule is preferred, so a `once` rule is not wasted. The spend is one SQL
    /// statement, so two callers cannot both consume the same rule.
    ///
    /// # Errors
    /// An SQLite error if the query fails.
    pub fn consume_allow_rule(
        &self,
        key: &AllowKey,
        now: u64,
    ) -> Result<Option<AllowRule>, StoreError> {
        let p = |extra: Option<i64>| -> Vec<rusqlite::types::Value> {
            let mut v: Vec<rusqlite::types::Value> = vec![
                key.path.clone().into(),
                key.blake3.clone().into(),
                i64::from(key.owner_uid).into(),
                key.program.clone().into(),
                key.program_blake3.clone().into(),
            ];
            v.extend(extra.map(Into::into));
            v
        };
        let always = self
            .conn
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM allow_rule WHERE {MATCH} AND scope = 'always' LIMIT 1"
                ),
                rusqlite::params_from_iter(p(None)),
                from_row,
            )
            .optional()?;
        if always.is_some() {
            return Ok(always);
        }
        Ok(self
            .conn
            .query_row(
                &format!(
                    "UPDATE allow_rule SET used_at = ?6 WHERE id = ( \
                       SELECT id FROM allow_rule WHERE {MATCH} AND scope = 'once' \
                       AND used_at IS NULL ORDER BY id LIMIT 1) RETURNING {COLUMNS}"
                ),
                rusqlite::params_from_iter(p(Some(to_sql_time(now)))),
                from_row,
            )
            .optional()?)
    }

    /// Every rule `viewer` may see (those whose owner is the viewer), oldest first, spent
    /// `once` rules included so the history is auditable.
    ///
    /// # Errors
    /// An SQLite error if the query fails.
    pub fn list_allow_rules(&self, viewer: Viewer) -> Result<Vec<AllowRule>, StoreError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM allow_rule WHERE (?1 IS NULL OR owner_uid = ?1) ORDER BY id"
        ))?;
        Ok(stmt
            .query_map([viewer.uid()], from_row)?
            .collect::<Result<Vec<_>, _>>()?)
    }

    /// Removes a rule. Returns whether it existed.
    ///
    /// # Errors
    /// An SQLite error if the delete fails.
    pub fn delete_allow_rule(&self, id: i64) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .execute("DELETE FROM allow_rule WHERE id = ?1", [id])?
            == 1)
    }
}
