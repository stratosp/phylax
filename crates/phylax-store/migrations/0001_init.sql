-- Schema v1.
--
-- posture_run / posture_result: history of posture check runs (used from M0).
-- baseline / event: the persistence monitor's state (created now, used from M1, so later
-- migrations stay small).

CREATE TABLE posture_run (
    id         INTEGER PRIMARY KEY,
    started_at INTEGER NOT NULL            -- Unix seconds
);

CREATE TABLE posture_result (
    run_id   INTEGER NOT NULL REFERENCES posture_run (id) ON DELETE CASCADE,
    check_id TEXT    NOT NULL,
    status   TEXT    NOT NULL,             -- green | amber | red | info | unknown
    summary  TEXT    NOT NULL,
    detail   TEXT    NOT NULL,
    fix      TEXT,                         -- NULL when there is nothing to do
    PRIMARY KEY (run_id, check_id)
);

CREATE TABLE baseline (
    path        TEXT PRIMARY KEY,
    blake3      TEXT    NOT NULL,          -- hex BLAKE3 of the accepted content
    owner_pkg   TEXT,                      -- NULL when no package owns the file
    tier        TEXT    NOT NULL,          -- blocked | alert
    accepted_at INTEGER NOT NULL,          -- Unix seconds
    accepted_by TEXT    NOT NULL           -- pacman | first-run | user:<name>
);

CREATE TABLE event (
    id          INTEGER PRIMARY KEY,
    ts          INTEGER NOT NULL,          -- Unix seconds
    kind        TEXT    NOT NULL,
    path        TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    summary     TEXT    NOT NULL,
    detail_json TEXT    NOT NULL,
    state       TEXT    NOT NULL           -- new | allowed | reverted | quarantined | ...
);

CREATE INDEX event_ts ON event (ts);
