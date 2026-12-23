use std::io;
use std::path::Path;
use std::time::Duration;

use fortress_core::{BackupJobId, DirectoryId, SnapshotId, VersionId};
use fortress_ipc::BackupPolicy;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::{Value, json};

use super::filesystem::{Mark, now};
use super::objects::{Keys, Object, invalid};

pub type Result<T> = io::Result<T>;
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(3);

pub fn sql(error: rusqlite::Error) -> io::Error {
    if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) {
        io::Error::new(io::ErrorKind::StorageFull, error)
    } else {
        io::Error::other(error)
    }
}

pub fn natural(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    u64::try_from(row.get::<_, i64>(index)?).map_err(|_| rusqlite::Error::InvalidQuery)
}

pub fn integer(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| invalid("SQLite integer overflow"))
}

pub fn open(root: &Path, migrate: bool) -> Result<Connection> {
    for name in ["metadata.db", "metadata.db-wal", "metadata.db-shm"] {
        match std::fs::symlink_metadata(root.join(name)) {
            Ok(metadata) if crate::is_link(&metadata) || !metadata.is_file() => {
                return Err(invalid("SQLite sidecar path"));
            }
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    let mut db = Connection::open_with_flags(
        root.join("metadata.db"),
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(sql)?;
    db.busy_timeout(BUSY_TIMEOUT).map_err(sql)?;
    db.execute_batch(
        "PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA cache_size=-2048;
        PRAGMA synchronous=FULL; PRAGMA temp_store=FILE; PRAGMA temp.cache_size=-2048;
        PRAGMA temp.max_page_count=262144;
        PRAGMA wal_autocheckpoint=256;",
    )
    .map_err(sql)?;
    super::browser::register(&db)?;
    if migrate {
        let mode: String = db
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
            .map_err(sql)?;
        if mode != "wal" {
            return Err(io::Error::other("local SQLite WAL could not be enabled"));
        }
        let version: u32 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(sql)?;
        if version == 0 {
            let tx = db.transaction().map_err(sql)?;
            tx.execute_batch(include_str!("schema.sql")).map_err(sql)?;
            tx.execute("INSERT INTO schema_migrations VALUES (1,?1)", [now()])
                .map_err(sql)?;
            tx.pragma_update(None, "user_version", 1).map_err(sql)?;
            tx.commit().map_err(sql)?;
        } else if !(1..=4).contains(&version) {
            return Err(invalid("unsupported database schema version"));
        }
        if version < 2 {
            let tx = db.transaction().map_err(sql)?;
            tx.execute_batch(include_str!("recovery-schema.sql"))
                .map_err(sql)?;
            tx.execute("INSERT INTO schema_migrations VALUES (2,?1)", [now()])
                .map_err(sql)?;
            tx.pragma_update(None, "user_version", 2).map_err(sql)?;
            tx.commit().map_err(sql)?;
        }
        if version < 3 {
            let tx = db.transaction().map_err(sql)?;
            tx.execute_batch(include_str!("../risk/schema.sql"))
                .map_err(sql)?;
            tx.execute("INSERT INTO schema_migrations VALUES (3,?1)", [now()])
                .map_err(sql)?;
            tx.pragma_update(None, "user_version", 3).map_err(sql)?;
            tx.commit().map_err(sql)?;
        }
        if version < 4 {
            let tx = db.transaction().map_err(sql)?;
            tx.execute_batch(include_str!("management-schema.sql"))
                .map_err(sql)?;
            tx.execute("INSERT INTO schema_migrations VALUES (4,?1)", [now()])
                .map_err(sql)?;
            tx.pragma_update(None, "user_version", 4).map_err(sql)?;
            tx.commit().map_err(sql)?;
        }
        let check: String = db
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
            .map_err(sql)?;
        let invalid_fk: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
                [],
                |row| row.get(0),
            )
            .map_err(sql)?;
        if check != "ok" || invalid_fk {
            return Err(invalid("SQLite integrity check failed"));
        }
        // The derived index is additive. Older readers continue to open the
        // catalog and their entry writes maintain it through SQLite triggers.
        let totals: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema
            WHERE type='table' AND name='recovery_totals')",
                [],
                |row| row.get(0),
            )
            .map_err(sql)?;
        if !totals {
            let tx = db.transaction().map_err(sql)?;
            tx.execute_batch(include_str!("recovery-totals.sql"))
                .map_err(sql)?;
            tx.commit().map_err(sql)?;
        }
        db.execute_batch(include_str!("automatic-recovery-schema.sql"))
            .map_err(sql)?;
        #[cfg(windows)]
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS version_windows_access (
            version_id TEXT PRIMARY KEY REFERENCES file_versions(id) ON DELETE CASCADE,
            descriptor TEXT NOT NULL CHECK(length(descriptor) BETWEEN 1 AND 8192),
            tag BLOB NOT NULL CHECK(length(tag)=32)
        ) STRICT",
        )
        .map_err(sql)?;
    }
    Ok(db)
}

// Kept outside the snapshot manifest to preserve authentication of existing
// catalogs and allow older binaries to keep reading their format.
#[cfg(windows)]
fn access_tag(keys: &Keys, version: &str, descriptor: &str) -> [u8; 32] {
    let mut hasher = keys.mac();
    hasher.update(b"windows-file-access-v1\0");
    hasher.update(&(version.len() as u64).to_le_bytes());
    hasher.update(version.as_bytes());
    hasher.update(descriptor.as_bytes());
    *hasher.finalize().as_bytes()
}

#[cfg(windows)]
pub fn save_access(db: &Connection, keys: &Keys, version: &str, descriptor: &str) -> Result<()> {
    db.execute(
        "INSERT INTO version_windows_access VALUES(?1,?2,?3)",
        params![
            version,
            descriptor,
            access_tag(keys, version, descriptor).as_slice()
        ],
    )
    .map_err(sql)?;
    Ok(())
}

#[cfg(windows)]
pub fn windows_access(db: &Connection, keys: &Keys, version: &str) -> Result<Option<String>> {
    let row: Option<(String, Vec<u8>)> = db
        .query_row(
            "SELECT CASE WHEN length(CAST(descriptor AS BLOB))<=8192 THEN descriptor END, tag
        FROM version_windows_access WHERE version_id=?1",
            [version],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sql)?;
    row.map(|(descriptor, tag)| {
        if access_tag(keys, version, &descriptor).as_slice() != tag {
            return Err(invalid("Windows file access authentication"));
        }
        Ok(descriptor)
    })
    .transpose()
}

pub fn sync_directories(
    db: &mut Connection,
    ids: impl IntoIterator<Item = DirectoryId>,
) -> Result<()> {
    let tx = db.transaction().map_err(sql)?;
    tx.execute("UPDATE directories SET active=0 WHERE active=1", [])
        .map_err(sql)?;
    for id in ids {
        tx.execute(
            "INSERT INTO directories(id,active) VALUES(?1,1) ON CONFLICT(id) DO UPDATE SET active=1",
            [id.to_string()],
        )
        .map_err(sql)?;
    }
    tx.commit().map_err(sql)
}

pub fn validate_key(db: &Connection, keys: &Keys) -> Result<()> {
    let check = key_id(keys);
    let stored = existing_key_id(db)?;
    if let Some(stored) = stored {
        if stored != check {
            return Err(invalid("vault key authentication"));
        }
    } else {
        let initialized: bool = db
            .query_row("SELECT EXISTS(SELECT 1 FROM storage_objects)", [], |row| {
                row.get(0)
            })
            .map_err(sql)?;
        if initialized {
            return Err(invalid("vault key check is missing"));
        }
        db.execute("INSERT INTO vault_state VALUES(1,?1)", [check.as_slice()])
            .map_err(sql)?;
    }
    Ok(())
}

pub fn key_id(keys: &Keys) -> [u8; 32] {
    let mut hasher = keys.mac();
    hasher.update(b"Fortress v1 vault key check");
    *hasher.finalize().as_bytes()
}

pub fn existing_key_id(db: &Connection) -> Result<Option<[u8; 32]>> {
    db.query_row("SELECT key_check FROM vault_state WHERE id=1", [], |row| {
        let bytes: Vec<u8> = row.get(0)?;
        bytes.try_into().map_err(|_| rusqlite::Error::InvalidQuery)
    })
    .optional()
    .map_err(sql)
}

pub fn policy(db: &Connection, directory: Option<DirectoryId>) -> Result<BackupPolicy> {
    let scope = directory.map_or_else(|| "global".to_owned(), |id| id.to_string());
    let body: Option<String> = db.query_row(
        "SELECT settings FROM backup_policies WHERE scope IN (?1,'global') ORDER BY scope=?1 DESC LIMIT 1",
        [scope], |row| row.get(0)).optional().map_err(sql)?;
    let policy: BackupPolicy = match body {
        Some(body) => serde_json::from_str(&body).map_err(io::Error::other)?,
        None => BackupPolicy::default(),
    };
    if !policy.valid() {
        return Err(invalid("stored policy"));
    }
    Ok(policy)
}

pub fn set_policy(
    db: &Connection,
    directory: Option<DirectoryId>,
    value: &BackupPolicy,
) -> Result<()> {
    if !value.valid() {
        return Err(invalid("invalid backup policy"));
    }
    let scope = directory.map_or_else(|| "global".to_owned(), |id| id.to_string());
    let body = serde_json::to_string(value).map_err(io::Error::other)?;
    db.execute("INSERT INTO backup_policies VALUES(?1,?2) ON CONFLICT(scope) DO UPDATE SET settings=excluded.settings", params![scope, body]).map_err(sql)?;
    Ok(())
}

pub fn start_job(
    db: &Connection,
    job: BackupJobId,
    directory: Option<DirectoryId>,
    kind: &str,
) -> Result<()> {
    db.execute("INSERT INTO backup_jobs(id,directory_id,kind,state,created_utc_ms) VALUES(?1,?2,?3,'pending',?4)",
        params![job.to_string(), directory.map(|id| id.to_string()), kind, now()]).map_err(sql)?;
    Ok(())
}

pub fn finish_job(
    db: &Connection,
    job: BackupJobId,
    state: &str,
    message: Option<&str>,
) -> Result<()> {
    db.execute(
        "UPDATE backup_jobs SET state=?2, message=?3, finished_utc_ms=?4 WHERE id=?1",
        params![job.to_string(), state, message, now()],
    )
    .map_err(sql)?;
    Ok(())
}

pub fn job_status(db: &Connection, id: BackupJobId) -> Result<Value> {
    db.query_row("SELECT id,directory_id,kind,state,created_utc_ms,finished_utc_ms,snapshot_id,processed_files,total_files,message FROM backup_jobs WHERE id=?1",
        [id.to_string()], job_row).map_err(sql)
}

pub fn jobs(db: &Connection, after: Option<BackupJobId>, limit: u16) -> Result<Value> {
    let mut stmt = db.prepare_cached(
        "SELECT id,directory_id,kind,state,created_utc_ms,finished_utc_ms,snapshot_id,processed_files,total_files,message \
        FROM backup_jobs WHERE (?1 IS NULL OR id<?1) ORDER BY id DESC LIMIT ?2").map_err(sql)?;
    let values = stmt
        .query_map(
            params![after.map(|after| after.to_string()), limit],
            job_row,
        )
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    Ok(page(values, limit))
}

fn job_row(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_,String>(0)?, "directory": row.get::<_,Option<String>>(1)?,
        "kind": row.get::<_,String>(2)?, "state": row.get::<_,String>(3)?,
        "created_utc_ms": row.get::<_,i64>(4)?, "finished_utc_ms": row.get::<_,Option<i64>>(5)?,
        "snapshot": row.get::<_,Option<String>>(6)?, "processed": row.get::<_,i64>(7)?,
        "total": row.get::<_,i64>(8)?, "message": row.get::<_,Option<String>>(9)?
    }))
}

pub fn snap_status(db: &Connection, id: SnapshotId) -> Result<Value> {
    db.query_row(
        "SELECT id,directory_id,kind,state,created_utc_ms,files,changed,skipped,logical,physical_added,integrity,pinned,risk_suspect FROM snapshots WHERE id=?1",
        [id.to_string()], snap_row).map_err(sql)
}

pub fn snaps(
    db: &Connection,
    directory: Option<DirectoryId>,
    after: Option<SnapshotId>,
    limit: u16,
) -> Result<Value> {
    let mut stmt = db.prepare_cached(
        "SELECT id,directory_id,kind,state,created_utc_ms,files,changed,skipped,logical,physical_added,integrity,pinned,risk_suspect FROM snapshots \
        WHERE (?1 IS NULL OR directory_id=?1) AND (?2 IS NULL OR id<?2) ORDER BY id DESC LIMIT ?3").map_err(sql)?;
    let values = stmt
        .query_map(
            params![
                directory.map(|id| id.to_string()),
                after.map(|id| id.to_string()),
                limit
            ],
            snap_row,
        )
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    Ok(page(values, limit))
}

fn page(rows: Vec<Value>, limit: u16) -> Value {
    let cursor = if rows.len() == usize::from(limit) {
        rows.last().and_then(|row| row.get("id"))
    } else {
        None
    };
    json!({"items": rows, "next_before": cursor})
}

fn snap_row(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_,String>(0)?, "directory": row.get::<_,String>(1)?,
        "kind": row.get::<_,String>(2)?, "state": row.get::<_,String>(3)?,
        "created_utc_ms": row.get::<_,i64>(4)?, "files": row.get::<_,i64>(5)?,
        "changed": row.get::<_,i64>(6)?, "skipped": row.get::<_,i64>(7)?,
        "logical_bytes": row.get::<_,i64>(8)?, "added_bytes": row.get::<_,i64>(9)?,
        "integrity": row.get::<_,String>(10)?, "pinned": row.get::<_,bool>(11)?,
        "risk_suspect":row.get::<_,bool>(12)?
    }))
}

pub fn overview(db: &Connection) -> Result<Value> {
    db.query_row(
        "SELECT (SELECT count(*) FROM snapshots WHERE state IN ('completed','partial')),
                (SELECT coalesce(sum(physical),0) FROM storage_objects)",
        [],
        |row| Ok(json!({"snapshots":row.get::<_,i64>(0)?, "physical_object_bytes":row.get::<_,i64>(1)?})),
    ).map_err(sql)
}

pub fn status(db: &Connection, orphan_names: u64) -> Result<Value> {
    let mut value = db.query_row(
        "SELECT sqlite_version(), (SELECT count(*) FROM snapshots WHERE state IN ('completed','partial')),
         (SELECT count(*) FROM storage_objects), (SELECT coalesce(sum(physical),0) FROM storage_objects),
         (SELECT count(*) FROM storage_objects WHERE state IN ('missing','damaged')),
         (SELECT count(*) FROM pending_operations),
         (SELECT count(*) FROM storage_objects WHERE state='orphan'),
         (SELECT count(*) FROM integrity_checks),
         (SELECT coalesce(sum(s.logical),0) FROM snapshots s WHERE state IN ('completed','partial'))",
        [], |row| Ok(json!({"sqlite": row.get::<_,String>(0)?, "snapshots":row.get::<_,i64>(1)?,
            "objects":row.get::<_,i64>(2)?, "physical_object_bytes":row.get::<_,i64>(3)?,
            "damaged_or_missing":row.get::<_,i64>(4)?, "pending_operations":row.get::<_,i64>(5)?,
            "orphan_objects":row.get::<_,i64>(6)?, "checks":row.get::<_,i64>(7)?,
            "logical_snapshot_bytes":row.get::<_,i64>(8)?, "unknown_files_at_start":orphan_names}))).map_err(sql)?;
    let (unique, stored, payload): (i64, i64, i64) = db
        .query_row(
            "SELECT coalesce(sum(o.length),0),coalesce(sum(o.physical),0),
            coalesce(sum(o.physical-49-(1+(o.physical-49)/65556)*20),0)
         FROM storage_objects o WHERE EXISTS(
            SELECT 1 FROM file_versions v JOIN snapshot_entries e ON e.version_id=v.id
            WHERE v.object_id=o.id)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(sql)?;
    value["unique_referenced_bytes"] = json!(unique);
    value["referenced_container_bytes"] = json!(stored);
    value["referenced_payload_bytes"] = json!(payload);
    Ok(value)
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, Serialize)]
pub struct FileRef {
    pub version: String,
    pub tracked: String,
    pub identity: String,
    pub object: String,
    pub sha: Vec<u8>,
    pub length: u64,
    pub physical: u64,
    pub compression: i8,
    pub modified: i64,
    pub changed: i64,
    pub backed_up: i64,
    pub readonly: bool,
}

impl FileRef {
    pub fn matches(&self, mark: &Mark) -> bool {
        self.identity == mark.identity
            && self.modified == mark.modified
            && self.changed == mark.changed
            && self.length == mark.length
            && self.readonly == mark.readonly
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Entry {
    pub path: String,
    pub file: Option<FileRef>,
}

pub fn visit_entries(
    db: &Connection,
    snapshot: &str,
    mut visit: impl FnMut(Entry) -> Result<()>,
) -> Result<()> {
    let mut stmt = db.prepare_cached(
        "SELECT CASE WHEN length(CAST(e.path AS BLOB)) BETWEEN 1 AND 32768 THEN e.path END,
                CASE WHEN length(CAST(e.version_id AS BLOB))<=64 THEN e.version_id END,
                CASE WHEN length(CAST(v.tracked_id AS BLOB))<=64 THEN v.tracked_id END,
                CASE WHEN length(CAST(f.identity AS BLOB))<=256 THEN f.identity END,
                CASE WHEN length(CAST(o.id AS BLOB))<=64 THEN o.id END,
                CASE WHEN length(o.sha256)=32 THEN o.sha256 END,
                o.length,o.physical,o.compression,v.modified_utc_ns,
                v.change_stamp,v.backed_up_utc_ms,v.readonly,e.version_id IS NOT NULL
         FROM snapshot_entries e LEFT JOIN file_versions v ON v.id=e.version_id
         LEFT JOIN tracked_files f ON f.id=v.tracked_id LEFT JOIN storage_objects o ON o.id=v.object_id
         WHERE e.snapshot_id=?1 ORDER BY e.path").map_err(sql)?;
    let rows = stmt
        .query_map([snapshot], |row| {
            let file = if row.get::<_, bool>(13)? {
                Some(FileRef {
                    version: row.get(1)?,
                    tracked: row.get(2)?,
                    identity: row.get(3)?,
                    object: row.get(4)?,
                    sha: row.get(5)?,
                    length: natural(row, 6)?,
                    physical: natural(row, 7)?,
                    compression: row.get(8)?,
                    modified: row.get(9)?,
                    changed: row.get(10)?,
                    backed_up: row.get(11)?,
                    readonly: row.get(12)?,
                })
            } else {
                None
            };
            Ok(Entry {
                path: row.get(0)?,
                file,
            })
        })
        .map_err(sql)?;
    let mut budget = crate::inventory::Budget::default();
    for row in rows {
        let entry = row.map_err(|error| match error {
            rusqlite::Error::InvalidColumnType(..) => invalid("manifest entry metadata"),
            _ => sql(error),
        })?;
        budget
            .add(entry.path.len())
            .map_err(|_| invalid("manifest limits"))?;
        visit(entry)?;
    }
    Ok(())
}

pub struct Manifest(blake3::Hasher);

impl Manifest {
    pub fn new(keys: &Keys, id: &str, directory: &str) -> Self {
        let mut hash = keys.mac();
        hash.update(b"snapshot-v1\0");
        hash.update(id.as_bytes());
        hash.update(directory.as_bytes());
        Self(hash)
    }

    pub fn add(&mut self, entry: &Entry) -> Result<()> {
        let value = serde_json::to_vec(entry).map_err(io::Error::other)?;
        self.0.update(&(value.len() as u64).to_le_bytes());
        self.0.update(&value);
        Ok(())
    }

    pub fn finish(self) -> [u8; 32] {
        *self.0.finalize().as_bytes()
    }
}

// A visitor may stage records privately. Its output must never become visible
// before this function returns successfully.
pub fn read_manifest(
    db: &Connection,
    keys: &Keys,
    id: &str,
    mut visit: impl FnMut(Entry) -> Result<()>,
) -> Result<DirectoryId> {
    let mut header = db
        .prepare_cached(
            "SELECT directory_id,
        CASE WHEN length(manifest)=32 THEN manifest END FROM snapshots
        WHERE id=?1 AND state IN ('completed','partial')",
        )
        .map_err(sql)?;
    // Keep the header cursor open while reading entries so both reads see the
    // same SQLite snapshot even on an autocommit connection.
    let mut rows = header.query([id]).map_err(sql)?;
    let row = rows.next().map_err(sql)?.ok_or(io::ErrorKind::NotFound)?;
    let directory: String = row.get(0).map_err(sql)?;
    let saved: Option<Vec<u8>> = row.get(1).map_err(sql)?;
    let saved = saved.ok_or_else(|| invalid("snapshot manifest authentication"))?;
    let mut manifest = Manifest::new(keys, id, &directory);
    visit_entries(db, id, |entry| {
        manifest.add(&entry)?;
        visit(entry)
    })?;
    if manifest.finish().as_slice() != saved {
        return Err(invalid("snapshot manifest authentication"));
    }
    directory
        .parse()
        .map_err(|_| invalid("snapshot directory ID"))
}

#[cfg(test)]
pub fn load_manifest(db: &Connection, keys: &Keys, id: &str) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    read_manifest(db, keys, id, |entry| {
        entries.push(entry);
        Ok(())
    })?;
    Ok(entries)
}

pub fn newest(db: &Connection, directory: DirectoryId) -> Result<Option<String>> {
    db.query_row("SELECT id FROM snapshots WHERE directory_id=?1 AND state IN ('completed','partial') ORDER BY id DESC LIMIT 1",
        [directory.to_string()], |row| row.get(0)).optional().map_err(sql)
}

pub fn find_object(db: &Connection, token: &str) -> Result<Option<Object>> {
    db.query_row("SELECT id,token,sha256,length,physical,compression FROM storage_objects WHERE token=?1 AND state='ready'",
        [token], object_row).optional().map_err(sql)
}

pub fn object(db: &Connection, id: &str) -> Result<Object> {
    db.query_row(
        "SELECT id,token,sha256,length,physical,compression FROM storage_objects WHERE id=?1",
        [id],
        object_row,
    )
    .map_err(sql)
}

fn object_row(row: &Row<'_>) -> rusqlite::Result<Object> {
    let sha: Vec<u8> = row.get(2)?;
    let sha = sha.try_into().map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(Object {
        id: row.get(0)?,
        token: row.get(1)?,
        sha,
        length: natural(row, 3)?,
        physical: natural(row, 4)?,
        compression: row.get(5)?,
    })
}

pub fn pending(db: &mut Connection, object: &Object, job: BackupJobId, quota: u64) -> Result<()> {
    let tx = db
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    reserve_object(&tx, object, Some(job), quota)?;
    tx.commit().map_err(sql)
}

pub fn reserve_object(
    tx: &rusqlite::Transaction<'_>,
    object: &Object,
    job: Option<BackupJobId>,
    quota: u64,
) -> Result<()> {
    if quota != 0 && object.physical > quota.saturating_sub(used(tx)?) {
        return Err(io::Error::new(io::ErrorKind::StorageFull, "storage quota"));
    }
    tx.execute("INSERT INTO storage_objects(id,token,sha256,length,physical,compression,state) VALUES(?1,?2,?3,?4,?5,?6,'pending')",
        params![object.id,object.token,object.sha.as_slice(),integer(object.length)?,integer(object.physical)?,object.compression]).map_err(sql)?;
    tx.execute(
        "INSERT INTO pending_operations VALUES(?1,?2,'publish')",
        params![object.id, job.map(|id| id.to_string())],
    )
    .map_err(sql)?;
    Ok(())
}

pub fn ready(db: &mut Connection, id: &str) -> Result<()> {
    let tx = db.transaction().map_err(sql)?;
    tx.execute("UPDATE storage_objects SET state='ready' WHERE id=?1", [id])
        .map_err(sql)?;
    tx.execute(
        "DELETE FROM pending_operations WHERE object_id=?1 AND operation='publish'",
        [id],
    )
    .map_err(sql)?;
    tx.commit().map_err(sql)
}

pub fn mark_object(db: &Connection, id: &str, state: &str) -> Result<()> {
    db.execute(
        "UPDATE storage_objects SET state=?2 WHERE id=?1",
        params![id, state],
    )
    .map_err(sql)?;
    if matches!(state, "damaged" | "missing") {
        db.execute(
            "UPDATE snapshots SET integrity='damaged' WHERE id IN (
            SELECT e.snapshot_id FROM snapshot_entries e JOIN file_versions v ON v.id=e.version_id
            WHERE v.object_id=?1)",
            [id],
        )
        .map_err(sql)?;
    }
    Ok(())
}

pub fn used(db: &Connection) -> Result<u64> {
    db.query_row(
        "SELECT coalesce(sum(physical),0) FROM storage_objects",
        [],
        |row| natural(row, 0),
    )
    .map_err(sql)
}

pub fn pin(db: &Connection, id: SnapshotId, value: bool) -> Result<()> {
    let rows = db
        .execute(
            "UPDATE snapshots SET pinned=?2 WHERE id=?1 AND state IN ('completed','partial')",
            params![id.to_string(), value],
        )
        .map_err(sql)?;
    if rows == 0 {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(())
}

pub fn protect(db: &Connection, id: VersionId, value: bool) -> Result<()> {
    let rows = db
        .execute(
            "UPDATE file_versions SET protected=?2 WHERE id=?1 AND visible=1",
            params![id.to_string(), value],
        )
        .map_err(sql)?;
    if rows == 0 {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(())
}
