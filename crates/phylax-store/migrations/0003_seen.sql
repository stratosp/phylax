-- Schema v3: what the event pipeline last saw at each watched path (#60).
--
-- Not the same as `baseline`, which holds what was *accepted*. `seen` is only what was there
-- last, so that an unchanged file raises nothing and the next change has an earlier version to
-- keep. Recording something here never makes it trusted.
CREATE TABLE seen (
    path     TEXT PRIMARY KEY,
    blake3   TEXT NOT NULL,   -- hex BLAKE3 of the content
    snapshot TEXT             -- file name under snapshots/, NULL = not text or too large
);
