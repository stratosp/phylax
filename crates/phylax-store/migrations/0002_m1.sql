-- Schema v2: what the M1 persistence monitor needs (#52).
--
-- Applied on top of v1 without touching existing rows: the new `event` columns are added
-- with ALTER TABLE, so events recorded by v1 keep their data and read back with unknown
-- provenance (`uid` NULL, `blocked` 0).

-- Who owns the file, who wrote it, which package ships it, and what became of the write.
ALTER TABLE event ADD COLUMN uid           INTEGER;               -- owner of the file; NULL = unknown (v1 rows)
ALTER TABLE event ADD COLUMN program       TEXT;                  -- path of the writer, NULL = unknown
ALTER TABLE event ADD COLUMN package       TEXT;                  -- owning package, NULL = none
ALTER TABLE event ADD COLUMN tier          TEXT;                  -- blocked | alert, NULL = unknown
ALTER TABLE event ADD COLUMN blocked       INTEGER NOT NULL DEFAULT 0;  -- 1 = refused in the kernel
ALTER TABLE event ADD COLUMN prev_snapshot TEXT;                  -- file name under snapshots/, NULL = none

CREATE INDEX event_uid_ts ON event (uid, ts);

-- "Always allow" and "allow once" decisions. A rule is keyed on the path, the hash of the
-- file's content, its owner AND the writing program with its hash, so replacing either the
-- file or the program does not inherit the trust (T06).
CREATE TABLE allow_rule (
    id             INTEGER PRIMARY KEY,
    path           TEXT    NOT NULL,
    blake3         TEXT    NOT NULL,   -- hex BLAKE3 of the content that was allowed
    owner_uid      INTEGER NOT NULL,
    program        TEXT    NOT NULL,   -- executable path of the writer
    program_blake3 TEXT    NOT NULL,   -- hex BLAKE3 of that executable
    scope          TEXT    NOT NULL CHECK (scope IN ('once', 'always')),
    created_by_uid INTEGER NOT NULL,
    created_at     INTEGER NOT NULL,   -- Unix seconds
    used_at        INTEGER             -- when a `once` rule was spent; NULL = unused
);

CREATE INDEX allow_rule_path ON allow_rule (path);
-- Two identical `always` rules mean nothing; `once` rules may repeat (create then write).
CREATE UNIQUE INDEX allow_rule_always ON allow_rule (path, blake3, owner_uid, program, program_blake3)
    WHERE scope = 'always';

-- Blocked writes waiting for the person who owns the file to log in and decide (ADR 0004 §7).
CREATE TABLE pending_approval (
    id          INTEGER PRIMARY KEY,
    event_id    INTEGER NOT NULL REFERENCES event (id) ON DELETE CASCADE,
    uid         INTEGER NOT NULL,      -- who must decide
    created_at  INTEGER NOT NULL,
    resolved_at INTEGER,               -- NULL = still waiting
    resolution  TEXT                   -- allowed | denied | ...
);

CREATE INDEX pending_approval_uid ON pending_approval (uid) WHERE resolved_at IS NULL;

-- The pacman transaction window, so it survives a daemon restart and can be audited (T09).
CREATE TABLE txn (
    id         INTEGER PRIMARY KEY,
    opened_at  INTEGER NOT NULL,
    closed_at  INTEGER,                -- NULL = open
    opener_uid INTEGER NOT NULL
);
