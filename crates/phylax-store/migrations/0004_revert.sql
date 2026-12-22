-- Schema v4: what Revert needs (#72).
--
-- Who owned the file last seen and with which mode, so that an earlier version can be put back
-- as it was; and the name of the copy Revert keeps of what it replaced or removed.
ALTER TABLE seen ADD COLUMN mode INTEGER;               -- NULL = unknown (rows from v3)
ALTER TABLE seen ADD COLUMN uid  INTEGER;
ALTER TABLE seen ADD COLUMN gid  INTEGER;
ALTER TABLE event ADD COLUMN removed_snapshot TEXT;     -- file name under snapshots/, NULL = none
