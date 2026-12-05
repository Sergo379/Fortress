CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY, applied_utc_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE vault_state (
    id INTEGER PRIMARY KEY CHECK(id=1), key_check BLOB NOT NULL CHECK(length(key_check)=32)
) STRICT;
CREATE TABLE directories (
    id TEXT PRIMARY KEY, active INTEGER NOT NULL CHECK(active IN (0, 1))
) STRICT;
CREATE TABLE backup_policies (
    scope TEXT PRIMARY KEY, settings TEXT NOT NULL
) STRICT;
CREATE TABLE backup_jobs (
    id TEXT PRIMARY KEY, directory_id TEXT REFERENCES directories(id), kind TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending','running','completed','partial','failed','interrupted','unchanged')),
    created_utc_ms INTEGER NOT NULL, finished_utc_ms INTEGER, snapshot_id TEXT,
    processed_files INTEGER NOT NULL DEFAULT 0, total_files INTEGER NOT NULL DEFAULT 0,
    message TEXT
) STRICT;
CREATE TABLE storage_objects (
    id TEXT PRIMARY KEY, token TEXT NOT NULL, sha256 BLOB NOT NULL CHECK(length(sha256)=32),
    length INTEGER NOT NULL CHECK(length>=0), physical INTEGER NOT NULL CHECK(physical>=0),
    format INTEGER NOT NULL DEFAULT 1 CHECK(format=1), compression INTEGER NOT NULL CHECK(compression BETWEEN 0 AND 10),
    state TEXT NOT NULL CHECK(state IN ('pending','ready','missing','damaged','orphan','deleting'))
) STRICT;
CREATE UNIQUE INDEX ready_content ON storage_objects(token) WHERE state='ready';
CREATE TABLE pending_operations (
    object_id TEXT PRIMARY KEY REFERENCES storage_objects(id) ON DELETE CASCADE,
    job_id TEXT REFERENCES backup_jobs(id), operation TEXT NOT NULL CHECK(operation IN ('publish','delete'))
) STRICT;
CREATE TABLE tracked_files (
    id TEXT PRIMARY KEY, directory_id TEXT NOT NULL REFERENCES directories(id), identity TEXT NOT NULL
) STRICT;
CREATE TABLE file_versions (
    id TEXT PRIMARY KEY, tracked_id TEXT NOT NULL REFERENCES tracked_files(id),
    object_id TEXT NOT NULL REFERENCES storage_objects(id), job_id TEXT NOT NULL REFERENCES backup_jobs(id),
    path TEXT NOT NULL, modified_utc_ns INTEGER NOT NULL, change_stamp INTEGER NOT NULL,
    backed_up_utc_ms INTEGER NOT NULL, readonly INTEGER NOT NULL CHECK(readonly IN (0,1)),
    protected INTEGER NOT NULL DEFAULT 0 CHECK(protected IN (0,1)),
    visible INTEGER NOT NULL DEFAULT 0 CHECK(visible IN (0,1))
) STRICT;
CREATE INDEX versions_object ON file_versions(object_id);
CREATE INDEX versions_tracked ON file_versions(tracked_id, backed_up_utc_ms DESC);
CREATE TABLE snapshots (
    id TEXT PRIMARY KEY, directory_id TEXT NOT NULL REFERENCES directories(id),
    job_id TEXT NOT NULL UNIQUE REFERENCES backup_jobs(id), kind TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending','running','completed','partial','failed')),
    created_utc_ms INTEGER NOT NULL, files INTEGER NOT NULL DEFAULT 0, changed INTEGER NOT NULL DEFAULT 0,
    skipped INTEGER NOT NULL DEFAULT 0, logical INTEGER NOT NULL DEFAULT 0,
    physical_added INTEGER NOT NULL DEFAULT 0, integrity TEXT NOT NULL DEFAULT 'unchecked',
    pinned INTEGER NOT NULL DEFAULT 0 CHECK(pinned IN (0,1)), manifest BLOB
) STRICT;
CREATE INDEX snapshots_directory ON snapshots(directory_id, id DESC);
CREATE TABLE snapshot_entries (
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    path TEXT NOT NULL, version_id TEXT REFERENCES file_versions(id),
    PRIMARY KEY(snapshot_id,path)
) STRICT, WITHOUT ROWID;
CREATE INDEX entry_version ON snapshot_entries(version_id);
CREATE TABLE integrity_checks (
    id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES backup_jobs(id),
    target TEXT NOT NULL, checked_utc_ms INTEGER NOT NULL, checked INTEGER NOT NULL,
    damaged INTEGER NOT NULL, missing INTEGER NOT NULL
) STRICT;
