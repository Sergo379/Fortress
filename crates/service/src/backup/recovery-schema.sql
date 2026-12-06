ALTER TABLE directories ADD COLUMN name TEXT NOT NULL DEFAULT '';
CREATE INDEX snapshots_created ON snapshots(created_utc_ms,id);
CREATE INDEX versions_date ON file_versions(backed_up_utc_ms,id) WHERE visible=1;
CREATE INDEX versions_path ON file_versions(replace(path,char(92),'/'),backed_up_utc_ms,id) WHERE visible=1;
CREATE INDEX snapshot_entries_path ON snapshot_entries(snapshot_id,replace(path,char(92),'/'));
CREATE TABLE recovery_jobs (
    id TEXT PRIMARY KEY, source TEXT NOT NULL, directory_id TEXT NOT NULL,
    base TEXT NOT NULL, base_identity TEXT NOT NULL, policy TEXT NOT NULL, rate INTEGER NOT NULL,
    created INTEGER NOT NULL, finished INTEGER, state TEXT NOT NULL, message TEXT,
    total_bytes INTEGER NOT NULL, cancel INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE recovery_entries (
    job TEXT NOT NULL REFERENCES recovery_jobs(id) ON DELETE CASCADE,
    item INTEGER NOT NULL, source_path TEXT NOT NULL, destination TEXT NOT NULL,
    version_id TEXT REFERENCES file_versions(id) ON DELETE SET NULL,
    version_label TEXT, object_id TEXT REFERENCES storage_objects(id) ON DELETE SET NULL,
    original_id TEXT REFERENCES storage_objects(id), expected TEXT, prepared TEXT,
    anchor TEXT NOT NULL, anchor_identity TEXT NOT NULL,
    modified INTEGER NOT NULL, readonly INTEGER NOT NULL, length INTEGER NOT NULL,
    processed_bytes INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL, conflict TEXT, message TEXT,
    PRIMARY KEY(job,item)
) STRICT, WITHOUT ROWID;
CREATE INDEX recovery_entries_version ON recovery_entries(version_id);
CREATE INDEX recovery_entries_object ON recovery_entries(object_id);
CREATE INDEX recovery_entries_original ON recovery_entries(original_id);
CREATE INDEX recovery_jobs_state ON recovery_jobs(state,id);
CREATE VIEW leased_recovery_entries AS
    SELECT e.object_id,e.version_id,j.source
    FROM recovery_entries e JOIN recovery_jobs j ON j.id=e.job
    WHERE e.state NOT IN ('unavailable','conflict','skipped')
      AND (j.state IN ('pending','preparing','in_progress','verifying','recovery_required')
       OR (j.state='planned' AND j.created>=unixepoch('now','subsec')*1000-600000));
