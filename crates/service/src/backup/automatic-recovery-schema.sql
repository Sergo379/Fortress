CREATE TABLE IF NOT EXISTS automatic_recovery_policies (
    directory TEXT PRIMARY KEY, revision INTEGER NOT NULL, mode TEXT NOT NULL,
    root_identity TEXT, object_identity TEXT, session TEXT,
    claimed INTEGER NOT NULL DEFAULT 0, job TEXT, result TEXT NOT NULL,
    armed_utc INTEGER NOT NULL
) STRICT;
