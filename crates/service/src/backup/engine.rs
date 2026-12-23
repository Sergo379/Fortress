use std::collections::HashSet;
use std::io;
use std::path::Path;

use fortress_core::{BackupJobId, FileId, SnapshotId, VersionId};
use fortress_ipc::BackupPolicy;
use rusqlite::{Connection, OptionalExtension, params};

use crate::settings::SavedDirectory;

use super::database::{self as db, Entry, FileRef, sql};
use super::filesystem::{self as fs, Gate, Mark, now};
use super::objects::{self, Object, Store};

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Fault {
    #[default]
    None,
    #[cfg(test)]
    Staged,
    #[cfg(test)]
    Registered,
    #[cfg(test)]
    Published,
    #[cfg(test)]
    BeforeCommit,
}

impl Fault {
    fn check(self, step: &str) -> io::Result<()> {
        #[cfg(test)]
        if matches!(
            (self, step),
            (Self::Staged, "staged")
                | (Self::Registered, "registered")
                | (Self::Published, "published")
                | (Self::BeforeCommit, "before_commit")
        ) {
            return Err(io::Error::other("injected backup interruption"));
        }
        let _ = (self, step);
        Ok(())
    }
}

#[derive(Default)]
pub struct Changes {
    pub full: bool,
    pub paths: HashSet<String>,
    pub removed: HashSet<String>,
}

pub struct Request<'a> {
    pub directory: &'a SavedDirectory,
    pub job: BackupJobId,
    pub kind: &'a str,
    pub changes: Changes,
    pub policy: &'a BackupPolicy,
    pub fault: Fault,
}

pub fn capture(
    db: &mut Connection,
    store: &Store,
    gate: &Gate,
    request: Request<'_>,
) -> io::Result<()> {
    let id = request.directory.id;
    let directory = id.to_string();
    let job = request.job.to_string();
    let snapshot = SnapshotId::new().to_string();
    let prior = db::newest(db, id)?;
    let scratch = crate::inventory::workspace()?;
    stage_previous(&scratch, db, store, prior.as_deref(), gate)?;
    let kind = if prior.is_none() {
        "initial"
    } else {
        request.kind
    };
    db.execute("INSERT INTO snapshots(id,directory_id,job_id,kind,state,created_utc_ms) VALUES(?1,?2,?3,?4,'running',?5)",
        params![snapshot,directory,job,kind,now()]).map_err(sql)?;
    let scanned = fs::scan(&scratch, request.directory, &store.root, gate)?;
    db.execute(
        "UPDATE backup_jobs SET total_files=?2 WHERE id=?1",
        params![job, scanned.count as i64],
    )
    .map_err(sql)?;
    let mut skipped = scanned.skipped;
    let mut changed = scratch
        .query_row(
            "SELECT count(*) FROM previous p WHERE p.identity IS NOT NULL
        AND NOT EXISTS(SELECT 1 FROM inventory i WHERE i.path=p.path)",
            [],
            |row| db::natural(row, 0),
        )
        .map_err(sql)?;
    let mut files = 0_u64;
    let mut logical = 0_u64;
    let mut physical = 0_u64;
    let mut manifest = db::Manifest::new(&store.keys, &snapshot, &directory);
    let mut used = db::used(db)?;
    let work = scratch.unchecked_transaction().map_err(sql)?;
    work.execute_batch(
        "CREATE TEMP TABLE captured(path TEXT PRIMARY KEY, version TEXT,
        tracked TEXT, identity TEXT, object TEXT, modified INTEGER, changed INTEGER,
        backed_up INTEGER, readonly INTEGER, windows_access TEXT) WITHOUT ROWID;",
    )
    .map_err(sql)?;
    {
        let mut scan = work
            .prepare(
                "SELECT i.path,i.directory,p.payload FROM inventory i
            LEFT JOIN previous p ON p.path=i.path ORDER BY i.path",
            )
            .map_err(sql)?;
        let mut rows = scan.query([]).map_err(sql)?;
        let mut put = work
            .prepare("INSERT INTO captured VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)")
            .map_err(sql)?;
        let context = CaptureContext {
            store,
            gate,
            request: &request,
            root: &scanned.root,
            scratch: &work,
        };
        let mut processed = 0;
        while let Some(row) = rows.next().map_err(sql)? {
            gate.check()?;
            let path: String = row.get(0).map_err(sql)?;
            let is_directory: bool = row.get(1).map_err(sql)?;
            let prior: Option<FileRef> = row
                .get::<_, Option<String>>(2)
                .map_err(sql)?
                .map(|value| serde_json::from_str(&value))
                .transpose()
                .map_err(io::Error::other)?;
            let (file, access) = if is_directory {
                (None, None)
            } else {
                let plan = FilePlan {
                    path: &path,
                    prior: prior.as_ref(),
                };
                let mut result = capture_file(db, &context, &plan, &mut used);
                if matches!(&result, Err(CaptureError::Source(error)) if error.kind() == io::ErrorKind::WouldBlock)
                {
                    gate.check()?;
                    result = capture_file(db, &context, &plan, &mut used);
                }
                match result {
                    Ok((file, bytes, access)) => {
                        files += 1;
                        logical = logical
                            .checked_add(file.length)
                            .ok_or_else(|| objects::invalid("snapshot size overflow"))?;
                        physical = physical
                            .checked_add(bytes)
                            .ok_or_else(|| objects::invalid("physical size overflow"))?;
                        (Some(file), access)
                    }
                    Err(CaptureError::Source(error))
                        if error.kind() != io::ErrorKind::Interrupted =>
                    {
                        skipped += 1;
                        (None, None)
                    }
                    Err(error) => return Err(error.into_io()),
                }
            };
            if is_directory || file.is_some() {
                let new = file
                    .as_ref()
                    .filter(|file| prior.as_ref().is_none_or(|old| old.version != file.version));
                changed += u64::from(new.is_some());
                put.execute(params![
                    path,
                    file.as_ref().map(|f| &f.version),
                    new.map(|f| &f.tracked),
                    new.map(|f| &f.identity),
                    new.map(|f| &f.object),
                    new.map(|f| f.modified),
                    new.map(|f| f.changed),
                    new.map(|f| f.backed_up),
                    new.map(|f| f.readonly),
                    access
                ])
                .map_err(sql)?;
                manifest.add(&Entry { path, file })?;
            }
            processed += 1;
            if processed % 256 == 0 {
                db.execute(
                    "UPDATE backup_jobs SET processed_files=?2 WHERE id=?1",
                    params![job, processed],
                )
                .map_err(sql)?;
            }
        }
    }
    work.commit().map_err(sql)?;
    #[cfg(test)]
    crate::inventory::report_workspace("backup", &scratch);
    let same = prior.is_some()
        && skipped == 0
        && changed == 0
        && scratch
            .query_row(
                "SELECT (SELECT count(*) FROM previous)=(SELECT count(*) FROM captured)
          AND NOT EXISTS(SELECT 1 FROM captured c LEFT JOIN previous p ON p.path=c.path
            WHERE p.path IS NULL OR (p.identity IS NULL)!=(c.version IS NULL))",
                [],
                |row| row.get::<_, bool>(0),
            )
            .map_err(sql)?;
    gate.check()?;
    let tx = db.transaction().map_err(sql)?;
    if same {
        tx.execute("DELETE FROM snapshots WHERE id=?1", [&snapshot])
            .map_err(sql)?;
        db::finish_job(&tx, request.job, "unchanged", None)?;
        tx.commit().map_err(sql)?;
        return Ok(());
    }
    {
        let mut staged = scratch
            .prepare(
                "SELECT path,version,tracked,identity,object,modified,changed,backed_up,readonly,windows_access
            FROM captured ORDER BY path",
            )
            .map_err(sql)?;
        let mut rows = staged.query([]).map_err(sql)?;
        let mut insert = tx
            .prepare_cached(
                "INSERT INTO snapshot_entries(snapshot_id,path,version_id) VALUES(?1,?2,?3)",
            )
            .map_err(sql)?;
        let mut track = tx
            .prepare_cached("INSERT INTO tracked_files VALUES(?1,?2,?3) ON CONFLICT(id) DO NOTHING")
            .map_err(sql)?;
        let mut version = tx.prepare_cached(
                    "INSERT INTO file_versions(id,tracked_id,object_id,job_id,path,modified_utc_ns,change_stamp,backed_up_utc_ms,readonly,visible)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,1)",
        ).map_err(sql)?;
        while let Some(row) = rows.next().map_err(sql)? {
            gate.check()?;
            let path: String = row.get(0).map_err(sql)?;
            let version_id: Option<String> = row.get(1).map_err(sql)?;
            if let Some(tracked) = row.get::<_, Option<String>>(2).map_err(sql)? {
                track
                    .execute(params![
                        tracked,
                        directory,
                        row.get::<_, String>(3).map_err(sql)?
                    ])
                    .map_err(sql)?;
                version
                    .execute(params![
                        version_id,
                        tracked,
                        row.get::<_, String>(4).map_err(sql)?,
                        job,
                        path,
                        row.get::<_, i64>(5).map_err(sql)?,
                        row.get::<_, i64>(6).map_err(sql)?,
                        row.get::<_, i64>(7).map_err(sql)?,
                        row.get::<_, bool>(8).map_err(sql)?
                    ])
                    .map_err(sql)?;
                #[cfg(windows)]
                if let (Some(version), Some(access)) = (
                    version_id.as_deref(),
                    row.get::<_, Option<String>>(9).map_err(sql)?,
                ) {
                    db::save_access(&tx, &store.keys, version, &access)?;
                }
            }
            insert
                .execute(params![snapshot, path, version_id])
                .map_err(sql)?;
        }
    }
    let state = if skipped == 0 { "completed" } else { "partial" };
    tx.execute("UPDATE snapshots SET state=?2,files=?3,changed=?4,skipped=?5,logical=?6,physical_added=?7,manifest=?8 WHERE id=?1",
        params![snapshot,state,db::integer(files)?,db::integer(changed)?,db::integer(skipped)?,db::integer(logical)?,db::integer(physical)?,manifest.finish().as_slice()]).map_err(sql)?;
    crate::risk::repository::mark_snapshot(&tx, &snapshot, id)?;
    tx.execute(
        "UPDATE backup_jobs SET snapshot_id=?2,processed_files=total_files WHERE id=?1",
        params![job, snapshot],
    )
    .map_err(sql)?;
    db::finish_job(&tx, request.job, state, None)?;
    request.fault.check("before_commit")?;
    tx.commit().map_err(sql)
}

fn stage_previous(
    scratch: &Connection,
    db: &Connection,
    store: &Store,
    prior: Option<&str>,
    gate: &Gate,
) -> io::Result<()> {
    let tx = scratch.unchecked_transaction().map_err(sql)?;
    tx.execute_batch("CREATE TEMP TABLE previous(path TEXT PRIMARY KEY, identity TEXT, tracked TEXT, payload TEXT) WITHOUT ROWID;
        CREATE INDEX previous_identity ON previous(identity) WHERE identity IS NOT NULL;").map_err(sql)?;
    if let Some(prior) = prior {
        let mut put = tx
            .prepare("INSERT INTO previous VALUES(?1,?2,?3,?4)")
            .map_err(sql)?;
        db::read_manifest(db, &store.keys, prior, |entry| {
            gate.check()?;
            let file = entry.file.as_ref();
            let payload = file
                .map(serde_json::to_string)
                .transpose()
                .map_err(io::Error::other)?;
            put.execute(params![
                entry.path,
                file.map(|f| &f.identity),
                file.map(|f| &f.tracked),
                payload
            ])
            .map_err(sql)?;
            Ok(())
        })?;
    }
    tx.commit().map_err(sql)
}

struct FilePlan<'a> {
    path: &'a str,
    prior: Option<&'a FileRef>,
}

struct CaptureContext<'a> {
    store: &'a Store,
    gate: &'a Gate,
    request: &'a Request<'a>,
    root: &'a Path,
    scratch: &'a Connection,
}

enum CaptureError {
    Source(io::Error),
    Store(io::Error),
}

impl CaptureError {
    fn into_io(self) -> io::Error {
        match self {
            Self::Source(error) | Self::Store(error) => error,
        }
    }
}

fn capture_file(
    db: &mut Connection,
    context: &CaptureContext<'_>,
    plan: &FilePlan<'_>,
    used: &mut u64,
) -> Result<(FileRef, u64, Option<String>), CaptureError> {
    use CaptureError::{Source, Store as Failure};
    let CaptureContext {
        store,
        gate,
        request,
        root,
        scratch,
    } = *context;
    let relative = Path::new(plan.path);
    let mut file = fs::native::read_source(root, relative).map_err(Source)?;
    let mark = fs::mark(&file).map_err(Source)?;
    #[cfg(windows)]
    let access = fortress_platform_windows::access::capture(&file).ok();
    #[cfg(not(windows))]
    let access = None;
    let same_identity = plan.prior.filter(|file| {
        file.identity == mark.identity && !request.changes.removed.contains(plan.path)
    });
    #[cfg(windows)]
    let unchanged_access = match same_identity {
        Some(prior) => {
            db::windows_access(db, &store.keys, &prior.version).map_err(Failure)? == access
        }
        None => false,
    };
    #[cfg(not(windows))]
    let unchanged_access = true;
    if let Some(prior) = same_identity
        && unchanged_access
        && !request.changes.full
        && !request.changes.paths.contains(plan.path)
        && prior.matches(&mark)
    {
        let state: String = db
            .query_row(
                "SELECT state FROM storage_objects WHERE id=?1",
                [&prior.object],
                |row| row.get(0),
            )
            .map_err(sql)
            .map_err(Failure)?;
        if state == "ready" {
            let path = store.path(&prior.object).map_err(Failure)?;
            match std::fs::symlink_metadata(path) {
                Ok(metadata)
                    if metadata.is_file()
                        && !crate::is_link(&metadata)
                        && metadata.len() == prior.physical =>
                {
                    fs::restate(root, relative, &file, &mark).map_err(Source)?;
                    return Ok((prior.clone(), 0, None));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    db::mark_object(db, &prior.object, "missing").map_err(Failure)?;
                }
                Err(error) => return Err(Failure(error)),
                Ok(_) => db::mark_object(db, &prior.object, "damaged").map_err(Failure)?,
            }
        }
    }
    let mut object = store
        .inventory(&mut file, &mark, request.policy.compression_level, gate)
        .map_err(Source)?;
    let dedup = db::find_object(db, &object.token).map_err(Failure)?;
    let reused = match dedup {
        Some(existing) if object.sha == existing.sha && object.length == existing.length => {
            match store.verify(&existing, gate) {
                Ok(()) => Some(existing),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    return Err(Failure(error));
                }
                Err(error) => {
                    let state = if error.kind() == io::ErrorKind::NotFound {
                        "missing"
                    } else {
                        "damaged"
                    };
                    db::mark_object(db, &existing.id, state).map_err(Failure)?;
                    None
                }
            }
        }
        Some(_) => return Err(Failure(objects::invalid("deduplication token collision"))),
        None => None,
    };
    let (object, allocated) = if let Some(existing) = reused {
        fs::restate(root, relative, &file, &mark).map_err(Source)?;
        (existing, 0)
    } else {
        let allowance = (request.policy.quota_bytes != 0)
            .then(|| request.policy.quota_bytes.saturating_sub(*used));
        store
            .stage(&mut file, &mark, &mut object, gate, allowance)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::WouldBlock {
                    Source(error)
                } else {
                    Failure(error)
                }
            })?;
        if let Err(error) = fs::restate(root, relative, &file, &mark) {
            if let Ok(path) = store.staged(&object.id) {
                let _ = std::fs::remove_file(path);
            }
            return Err(Source(error));
        }
        request.fault.check("staged").map_err(Failure)?;
        if let Err(error) = db::pending(db, &object, request.job, request.policy.quota_bytes) {
            if let Ok(path) = store.staged(&object.id) {
                let _ = std::fs::remove_file(path);
            }
            return Err(Failure(error));
        }
        request.fault.check("registered").map_err(Failure)?;
        store.publish(&object.id).map_err(Failure)?;
        request.fault.check("published").map_err(Failure)?;
        db::ready(db, &object.id).map_err(Failure)?;
        *used = used.saturating_add(object.physical);
        let physical = object.physical;
        (object, physical)
    };
    if let Some(prior) = same_identity
        && unchanged_access
        && prior.object == object.id
        && prior.matches(&mark)
    {
        return Ok((prior.clone(), allocated, None));
    }
    let tracked = if let Some(prior) = same_identity {
        Some(prior.tracked.clone())
    } else {
        scratch
            .prepare_cached(
                "SELECT tracked FROM previous p WHERE identity=?1 AND path!=?2
            AND NOT EXISTS(SELECT 1 FROM inventory i WHERE i.path=p.path)
            AND (SELECT count(*) FROM (SELECT 1 FROM previous WHERE identity=?1 LIMIT 2))=1",
            )
            .map_err(sql)
            .map_err(Failure)?
            .query_row(params![mark.identity, plan.path], |row| row.get(0))
            .optional()
            .map_err(sql)
            .map_err(Failure)?
    };
    Ok((new_version(&mark, tracked, object), allocated, access))
}

fn new_version(mark: &Mark, tracked: Option<String>, object: Object) -> FileRef {
    let tracked = tracked.unwrap_or_else(|| FileId::new().to_string());
    let version = VersionId::new().to_string();
    let backed_up = now();
    FileRef {
        version,
        tracked,
        identity: mark.identity.clone(),
        object: object.id,
        sha: object.sha.to_vec(),
        length: object.length,
        physical: object.physical,
        compression: object.compression,
        modified: mark.modified,
        changed: mark.changed,
        backed_up,
        readonly: mark.readonly,
    }
}
