use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;

use fortress_core::{BackupJobId, FileId, SnapshotId, VersionId};
use fortress_ipc::BackupPolicy;
use rusqlite::{Connection, params};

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
    let snapshot = SnapshotId::new().to_string();
    let prior = db::newest(db, id)?;
    let old = match prior.as_deref() {
        Some(snapshot) => db::load_manifest(db, &store.keys, snapshot)?,
        None => Vec::new(),
    };
    let by_path: HashMap<_, _> = old
        .iter()
        .filter_map(|entry| Some((entry.path.as_str(), entry.file.as_ref()?)))
        .collect();
    let mut by_identity = HashMap::new();
    for entry in &old {
        if let Some(file) = &entry.file {
            by_identity
                .entry(file.identity.as_str())
                .and_modify(|value| *value = None)
                .or_insert(Some((entry.path.as_str(), file)));
        }
    }
    let kind = if prior.is_none() {
        "initial"
    } else {
        request.kind
    };
    db.execute("INSERT INTO snapshots(id,directory_id,job_id,kind,state,created_utc_ms) VALUES(?1,?2,?3,?4,'running',?5)",
        params![snapshot,id.to_string(),request.job.to_string(),kind,now()]).map_err(sql)?;
    let scanned = fs::scan(request.directory, &store.root, gate)?;
    let current_paths: HashSet<&str> = scanned
        .paths
        .iter()
        .map(|(path, _, _)| path.as_str())
        .collect();
    db.execute(
        "UPDATE backup_jobs SET total_files=?2 WHERE id=?1",
        params![request.job.to_string(), scanned.paths.len() as i64],
    )
    .map_err(sql)?;
    let mut skipped = scanned.skipped;
    let mut changed = by_path
        .keys()
        .filter(|path| !current_paths.contains(**path))
        .count() as u64;
    let mut files = 0_u64;
    let mut logical = 0_u64;
    let mut physical = 0_u64;
    let mut entries = Vec::with_capacity(scanned.paths.len());
    let mut used = db::used(db)?;
    for (index, (path, relative, directory)) in scanned.paths.iter().enumerate() {
        gate.check()?;
        if *directory {
            entries.push(Entry {
                path: path.clone(),
                file: None,
            });
            continue;
        }
        let prior = by_path.get(path.as_str()).copied();
        let mut retries = 0;
        let file = loop {
            let result = capture_file(
                db,
                &CaptureContext {
                    store,
                    gate,
                    request: &request,
                    root: &scanned.root,
                },
                &FilePlan {
                    path,
                    relative,
                    prior,
                    by_identity: &by_identity,
                    current_paths: &current_paths,
                },
                &mut used,
            );
            match result {
                Ok(value) => break Some(value),
                Err(CaptureError::Source(error))
                    if error.kind() == io::ErrorKind::WouldBlock && retries < 1 =>
                {
                    retries += 1;
                    gate.check()?;
                }
                Err(CaptureError::Source(error)) if error.kind() != io::ErrorKind::Interrupted => {
                    skipped += 1;
                    break None;
                }
                Err(error) => return Err(error.into_io()),
            }
        };
        if let Some((value, bytes)) = file {
            files += 1;
            logical = logical
                .checked_add(value.length)
                .ok_or_else(|| objects::invalid("snapshot size overflow"))?;
            physical = physical
                .checked_add(bytes)
                .ok_or_else(|| objects::invalid("physical size overflow"))?;
            if prior.is_none_or(|old| old.version != value.version) {
                changed += 1;
            }
            entries.push(Entry {
                path: path.clone(),
                file: Some(value),
            });
        }
        if index.is_multiple_of(32) {
            db.execute(
                "UPDATE backup_jobs SET processed_files=?2 WHERE id=?1",
                params![request.job.to_string(), index as i64 + 1],
            )
            .map_err(sql)?;
        }
    }
    let same = prior.is_some() && skipped == 0 && entries == old;
    let tx = db.transaction().map_err(sql)?;
    if same {
        tx.execute("DELETE FROM snapshots WHERE id=?1", [&snapshot])
            .map_err(sql)?;
        db::finish_job(&tx, request.job, "unchanged", None)?;
        tx.commit().map_err(sql)?;
        return Ok(());
    }
    let manifest = db::manifest(&store.keys, &snapshot, &id.to_string(), &entries)?;
    {
        let mut insert = tx
            .prepare_cached(
                "INSERT INTO snapshot_entries(snapshot_id,path,version_id) VALUES(?1,?2,?3)",
            )
            .map_err(sql)?;
        for entry in &entries {
            if let Some(file) = &entry.file
                && by_path
                    .get(entry.path.as_str())
                    .is_none_or(|prior| prior.version != file.version)
            {
                tx.execute(
                    "INSERT INTO tracked_files VALUES(?1,?2,?3) ON CONFLICT(id) DO NOTHING",
                    params![file.tracked, id.to_string(), file.identity],
                )
                .map_err(sql)?;
                tx.execute(
                    "INSERT INTO file_versions(id,tracked_id,object_id,job_id,path,modified_utc_ns,change_stamp,backed_up_utc_ms,readonly,visible)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,1)",
                    params![file.version,file.tracked,file.object,request.job.to_string(),entry.path,file.modified,file.changed,file.backed_up,file.readonly],
                ).map_err(sql)?;
            }
            insert
                .execute(params![
                    snapshot,
                    entry.path,
                    entry.file.as_ref().map(|file| &file.version)
                ])
                .map_err(sql)?;
        }
    }
    let state = if skipped == 0 { "completed" } else { "partial" };
    tx.execute("UPDATE snapshots SET state=?2,files=?3,changed=?4,skipped=?5,logical=?6,physical_added=?7,manifest=?8 WHERE id=?1",
        params![snapshot,state,db::integer(files)?,db::integer(changed)?,db::integer(skipped)?,db::integer(logical)?,db::integer(physical)?,manifest]).map_err(sql)?;
    crate::risk::repository::mark_snapshot(&tx, &snapshot, id)?;
    tx.execute(
        "UPDATE backup_jobs SET snapshot_id=?2,processed_files=total_files WHERE id=?1",
        params![request.job.to_string(), snapshot],
    )
    .map_err(sql)?;
    db::finish_job(&tx, request.job, state, None)?;
    request.fault.check("before_commit")?;
    tx.commit().map_err(sql)
}

struct FilePlan<'a> {
    path: &'a str,
    relative: &'a Path,
    prior: Option<&'a FileRef>,
    by_identity: &'a HashMap<&'a str, Option<(&'a str, &'a FileRef)>>,
    current_paths: &'a HashSet<&'a str>,
}

struct CaptureContext<'a> {
    store: &'a Store,
    gate: &'a Gate,
    request: &'a Request<'a>,
    root: &'a Path,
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
) -> Result<(FileRef, u64), CaptureError> {
    use CaptureError::{Source, Store as Failure};
    let CaptureContext {
        store,
        gate,
        request,
        root,
    } = *context;
    let relative = plan.relative;
    let mut file = fs::native::read_source(root, relative).map_err(Source)?;
    let mark = fs::mark(&file).map_err(Source)?;
    let same_identity = plan.prior.filter(|file| {
        file.identity == mark.identity && !request.changes.removed.contains(plan.path)
    });
    let moved = plan
        .by_identity
        .get(mark.identity.as_str())
        .copied()
        .flatten()
        .filter(|(old_path, _)| *old_path != plan.path && !plan.current_paths.contains(*old_path));
    let tracked = same_identity.or_else(|| moved.map(|(_, previous)| previous));
    if let Some(prior) = same_identity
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
                    return Ok((prior.clone(), 0));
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
        && prior.object == object.id
        && prior.matches(&mark)
    {
        return Ok((prior.clone(), allocated));
    }
    Ok((new_version(&mark, tracked, object), allocated))
}

fn new_version(mark: &Mark, prior: Option<&FileRef>, object: Object) -> FileRef {
    let tracked = prior.map_or_else(|| FileId::new().to_string(), |prior| prior.tracked.clone());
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
