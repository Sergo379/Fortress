use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use fortress_core::{DirectoryId, SnapshotId};
use fortress_ipc::{ConflictPolicy, RestoreRequest, RestoreSource};
use rusqlite::{Connection, OptionalExtension, params};

use super::{Authority, Directory, Mark, PlanningProgress, db, existing, mark, now, sql};
use crate::backup::{
    filesystem::Gate,
    objects::{Store, invalid},
};
use crate::settings::{SavedDirectory, overlaps};

pub const PLAN_MS: i64 = 10 * 60 * 1000;
const MAX_PLANS: u32 = 8;
const MAX_SELECTIONS: usize = 64;
const INLINE_ENTRIES: i64 = 4096;

pub fn needs_worker(conn: &Connection, source: &RestoreSource) -> io::Result<bool> {
    let RestoreSource::Snapshot { id, .. } = source else {
        return Ok(false);
    };
    conn.query_row(
        "SELECT count(*)>?2 FROM (
        SELECT 1 FROM snapshot_entries WHERE snapshot_id=?1 LIMIT (?2+1))",
        params![id.to_string(), INLINE_ENTRIES],
        |row| row.get(0),
    )
    .map_err(sql)
}

pub fn enqueue(
    conn: &mut Connection,
    store: &Store,
    roots: &[SavedDirectory],
    state_root: &Path,
    request: &RestoreRequest,
    authority: &Authority,
) -> io::Result<String> {
    let RestoreSource::Snapshot { id, paths } = &request.source else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    validate_paths(paths)?;
    relative(request.subdirectory.as_deref().unwrap_or(""))?;
    let source = serialized(&request.source)?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    ensure_capacity(&tx)?;
    let origin: String = tx
        .query_row(
            "SELECT directory_id FROM snapshots
        WHERE id=?1 AND state IN ('completed','partial')",
            [id.to_string()],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?
        .ok_or(io::ErrorKind::NotFound)?;
    let directory = request.destination.unwrap_or(
        origin
            .parse()
            .map_err(|_| invalid("snapshot directory ID"))?,
    );
    let path = destination(roots, directory, state_root, &store.root)?;
    let root = Directory::open(&path)?;
    authority.create(&root, false)?;
    let identity = root.identity()?;
    let rate = rate(&tx, request, directory)?;
    let job = SnapshotId::new().to_string();
    tx.execute("INSERT INTO recovery_jobs(id,source,directory_id,base,base_identity,policy,rate,created,state,total_bytes)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'planning',0)", params![job,source,directory.to_string(),
        path.to_str().ok_or(io::ErrorKind::InvalidInput)?,identity,policy(request.policy),db::integer(rate)?,now()]).map_err(sql)?;
    tx.commit().map_err(sql)?;
    Ok(job)
}

fn serialized(source: &RestoreSource) -> io::Result<String> {
    let value = serde_json::to_string(source).map_err(io::Error::other)?;
    if value.len() > 8192 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(value)
}

fn policy(policy: ConflictPolicy) -> &'static str {
    match policy {
        ConflictPolicy::Skip => "skip",
        ConflictPolicy::Rename => "rename",
        ConflictPolicy::Overwrite => "overwrite",
        ConflictPolicy::PreserveBoth => "preserve_both",
        ConflictPolicy::FailOnConflict => "fail_on_conflict",
    }
}

fn rate(conn: &Connection, request: &RestoreRequest, directory: DirectoryId) -> io::Result<u64> {
    let rate = match request.bytes_per_second {
        Some(rate) => rate,
        None => db::policy(conn, Some(directory))?.bytes_per_second,
    };
    if rate != 0 && rate < 16_384 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(rate)
}

fn ensure_capacity(conn: &Connection) -> io::Result<()> {
    expire(conn)?;
    let active: u32 = conn
        .query_row(
            "SELECT count(*) FROM recovery_jobs WHERE state IN
        ('planning','planned','pending','preparing','in_progress','verifying')",
            [],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if active >= MAX_PLANS {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(())
}

pub(super) fn expire(conn: &Connection) -> io::Result<()> {
    let timestamp = now();
    conn.execute(
        "UPDATE recovery_jobs SET state='expired',finished=?1 WHERE state='planned' AND created<?2",
        params![timestamp, timestamp - PLAN_MS],
    )
    .map_err(sql)?;
    conn.execute(
        "DELETE FROM recovery_entries WHERE job IN (SELECT id FROM recovery_jobs
        WHERE state='expired')",
        [],
    )
    .map_err(sql)?;
    Ok(())
}

fn validate_paths(paths: &[String]) -> io::Result<()> {
    if paths.len() > MAX_SELECTIONS {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for path in paths {
        if relative(path)?.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct Build<'a> {
    pub id: &'a str,
    pub gate: &'a Gate,
    pub progress: &'a PlanningProgress,
}

fn step(background: Option<Build<'_>>) -> io::Result<()> {
    if let Some(build) = background {
        build.gate.check()?;
        build.progress.step();
    }
    Ok(())
}

pub struct Job {
    pub id: String,
    pub directory: DirectoryId,
    pub base: PathBuf,
    pub base_identity: String,
    pub policy: String,
    pub rate: u64,
}

struct Source {
    path: String,
    version: Option<String>,
    object: Option<String>,
    modified: i64,
    readonly: bool,
    length: u64,
}

enum Sources<'a> {
    Snapshot { id: String, paths: &'a [String] },
    Single(Source),
}

impl Sources<'_> {
    fn visit(
        self,
        conn: &Connection,
        background: Option<Build<'_>>,
        mut visit: impl FnMut(Source) -> io::Result<()>,
    ) -> io::Result<()> {
        match self {
            Self::Single(source) => visit(source),
            Self::Snapshot { id, paths } => db::visit_entries(conn, &id, |mut entry| {
                step(background)?;
                entry.path = entry.path.replace('\\', "/");
                if paths.is_empty()
                    || paths.iter().any(|selected| {
                        entry.path == *selected
                            || entry
                                .path
                                .strip_prefix(selected)
                                .is_some_and(|rest| rest.starts_with('/'))
                    })
                {
                    visit(Source::from_entry(entry))?;
                }
                Ok(())
            }),
        }
    }
}

impl Source {
    fn from_entry(entry: db::Entry) -> Self {
        let path = entry.path;
        if let Some(file) = entry.file {
            Self {
                path,
                version: Some(file.version),
                object: Some(file.object),
                modified: file.modified,
                readonly: file.readonly,
                length: file.length,
            }
        } else {
            Self {
                path,
                version: None,
                object: None,
                modified: 0,
                readonly: false,
                length: 0,
            }
        }
    }
}

pub struct Item {
    pub index: i64,
    pub destination: String,
    pub object: Option<String>,
    #[cfg(windows)]
    pub version: Option<String>,
    pub expected: Option<Mark>,
    pub prepared: Option<String>,
    pub anchor: String,
    pub anchor_identity: String,
    pub modified: i64,
    pub readonly: bool,
    pub state: String,
}

struct Inspection {
    target: String,
    expected: Option<Mark>,
    anchor: String,
    anchor_identity: String,
    state: &'static str,
    conflict: Option<&'static str>,
}

#[cfg(any(windows, test))]
pub fn plan(
    conn: &mut Connection,
    store: &Store,
    roots: &[SavedDirectory],
    state_root: &Path,
    request: RestoreRequest,
    background: Option<Build<'_>>,
) -> io::Result<String> {
    plan_with_access(
        conn,
        store,
        roots,
        state_root,
        request,
        background,
        &Authority::Owner,
    )
}

pub(super) fn plan_with_access(
    conn: &mut Connection,
    store: &Store,
    roots: &[SavedDirectory],
    state_root: &Path,
    request: RestoreRequest,
    background: Option<Build<'_>>,
    authority: &Authority,
) -> io::Result<String> {
    let subdirectory = request.subdirectory.as_deref().unwrap_or("");
    relative(subdirectory)?;
    let read = conn.transaction().map_err(sql)?;
    let serialized = serialized(&request.source)?;
    let (origin, sources) = sources(&read, store, &request.source, background)?;
    let directory = request.destination.unwrap_or(origin);
    let base_path = destination(roots, directory, state_root, &store.root)?;
    let base = Directory::open(&base_path)?;
    authority.create(&base, false)?;
    let base_identity = base.identity()?;
    let rate = rate(&read, &request, directory)?;
    let id = background.map_or_else(
        || SnapshotId::new().to_string(),
        |build| build.id.to_owned(),
    );
    let policy = policy(request.policy);
    read.execute_batch(
        "CREATE TEMP TABLE plan_destinations(key TEXT PRIMARY KEY) WITHOUT ROWID;
        CREATE TEMP TABLE plan_items(item INTEGER PRIMARY KEY, source_path TEXT, destination TEXT,
        version TEXT, object TEXT, expected TEXT, anchor TEXT, anchor_identity TEXT,
        modified INTEGER, readonly INTEGER, length INTEGER, state TEXT, conflict TEXT);",
    )
    .map_err(sql)?;
    let mut total = 0_u64;
    let mut count = 0_i64;
    {
        let mut destination_exists = read
            .prepare("SELECT 1 FROM plan_destinations WHERE key=?1")
            .map_err(sql)?;
        let mut destination_insert = read
            .prepare("INSERT OR IGNORE INTO plan_destinations VALUES(?1)")
            .map_err(sql)?;
        let mut put = read
            .prepare("INSERT INTO plan_items VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)")
            .map_err(sql)?;
        let mut stage = |source: Source| -> io::Result<()> {
            let target = if subdirectory.is_empty() {
                source.path.clone()
            } else if source.path.is_empty() {
                subdirectory.to_owned()
            } else {
                format!("{subdirectory}/{}", source.path)
            };
            let mut info = inspect(
                &base,
                &target,
                source.object.is_none(),
                request.policy,
                &id,
                |key| destination_exists.exists([key]).map_err(sql),
            )?;
            if destination_insert
                .execute([path_key(&info.target)])
                .map_err(sql)?
                == 0
            {
                info.state = "conflict";
                info.conflict = Some("duplicate_destination");
            }
            if let Some(object) = &source.object
                && super::available(&read, object)
                    .and_then(|obj| {
                        let path = store.path(&obj.id)?;
                        let stat = std::fs::symlink_metadata(path)?;
                        if !stat.is_file() || crate::is_link(&stat) || stat.len() != obj.physical {
                            return Err(invalid("object container metadata"));
                        }
                        Ok(())
                    })
                    .is_err()
            {
                info.state = "unavailable";
            }
            total = total
                .checked_add(source.length)
                .ok_or_else(|| invalid("recovery total"))?;
            let expected = info
                .expected
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(io::Error::other)?;
            put.execute(params![
                count,
                source.path,
                info.target,
                source.version,
                source.object,
                expected,
                info.anchor,
                info.anchor_identity,
                source.modified,
                source.readonly,
                db::integer(source.length)?,
                info.state,
                info.conflict
            ])
            .map_err(sql)?;
            count += 1;
            Ok(())
        };
        sources.visit(&read, background, &mut stage)?;
        if !subdirectory.is_empty() {
            // Inspect an empty snapshot's requested destination directory too.
            let empty = read
                .query_row("SELECT NOT EXISTS(SELECT 1 FROM plan_items)", [], |row| {
                    row.get::<_, bool>(0)
                })
                .map_err(sql)?;
            if empty {
                stage(Source::from_entry(db::Entry {
                    path: String::new(),
                    file: None,
                }))?;
            }
        }
    }
    read.commit().map_err(sql)?;
    #[cfg(test)]
    crate::inventory::report_workspace("plan", conn);
    if let Some(build) = background {
        build.gate.check()?;
    }
    let timestamp = now();
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    if let RestoreSource::Snapshot { id, .. } = &request.source {
        let exists = tx
            .prepare_cached(
                "SELECT 1 FROM snapshots WHERE id=?1 AND state IN ('completed','partial')",
            )
            .map_err(sql)?
            .exists([id.to_string()])
            .map_err(sql)?;
        if !exists {
            return Err(io::ErrorKind::NotFound.into());
        }
    }
    let base_path = base_path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    if background.is_some() {
        if tx.execute("UPDATE recovery_jobs SET state='planned',created=?2,total_bytes=?3
            WHERE id=?1 AND state='planning' AND cancel=0 AND directory_id=?4 AND base=?5 AND base_identity=?6",
            params![id,timestamp,db::integer(total)?,directory.to_string(),base_path,base_identity]).map_err(sql)? != 1
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    } else {
        ensure_capacity(&tx)?;
        tx.execute("INSERT INTO recovery_jobs(id,source,directory_id,base,base_identity,policy,rate,created,state,total_bytes)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'planned',?9)", params![id,serialized,directory.to_string(),
            base_path,base_identity,policy,db::integer(rate)?,timestamp,db::integer(total)?]).map_err(sql)?;
    }
    tx.execute("INSERT INTO recovery_entries(job,item,source_path,destination,version_id,version_label,
            object_id,expected,anchor,anchor_identity,modified,readonly,length,state,conflict)
        SELECT ?1,p.item,p.source_path,p.destination,v.id,p.version,o.id,p.expected,p.anchor,
            p.anchor_identity,p.modified,p.readonly,p.length,
            CASE WHEN p.state='planned' AND ((p.object IS NOT NULL AND o.state IS NOT 'ready')
                OR (p.version IS NOT NULL AND v.id IS NULL)) THEN 'unavailable' ELSE p.state END,p.conflict
        FROM plan_items p LEFT JOIN file_versions v ON v.id=p.version
        LEFT JOIN storage_objects o ON o.id=p.object ORDER BY p.item", [&id]).map_err(sql)?;
    tx.commit().map_err(sql)?;
    let _ = conn.execute_batch("DROP TABLE plan_items; DROP TABLE plan_destinations;");
    Ok(id)
}

fn sources<'a>(
    conn: &Connection,
    store: &Store,
    source: &'a RestoreSource,
    background: Option<Build<'_>>,
) -> io::Result<(DirectoryId, Sources<'a>)> {
    match source {
        RestoreSource::Snapshot { id, paths } => {
            validate_paths(paths)?;
            let id = id.to_string();
            if let Some(build) = background {
                let entries = conn
                    .query_row(
                        "SELECT count(*) FROM snapshot_entries WHERE snapshot_id=?1",
                        [&id],
                        |row| db::natural(row, 0),
                    )
                    .map_err(sql)?;
                build.progress.begin(entries);
            }
            let directory = db::read_manifest(conn, &store.keys, &id, |_| step(background))?;
            let mut find = conn
                .prepare_cached(
                    "SELECT 1 FROM snapshot_entries
                WHERE snapshot_id=?1 AND replace(path,char(92),'/')=?2",
                )
                .map_err(sql)?;
            for path in paths {
                if !find.exists(params![id, path]).map_err(sql)? {
                    return Err(io::ErrorKind::NotFound.into());
                }
            }
            Ok((directory, Sources::Snapshot { id, paths }))
        }
        RestoreSource::Version { id } => {
            let id = id.to_string();
            let value = conn.query_row("SELECT f.directory_id,replace(v.path,char(92),'/'),v.object_id,v.modified_utc_ns,v.readonly,o.length
                FROM file_versions v JOIN tracked_files f ON f.id=v.tracked_id JOIN storage_objects o ON o.id=v.object_id
                WHERE v.id=?1 AND v.visible=1", [&id], |row| {
                    Ok((row.get::<_,String>(0)?, Source { path:row.get(1)?, version:Some(id.clone()), object:row.get(2)?,
                        modified:row.get(3)?,readonly:row.get(4)?,length:db::natural(row,5)? }))
                }).optional().map_err(sql)?.ok_or(io::ErrorKind::NotFound)?;
            let linked: Option<String> = conn
                .query_row(
                    "SELECT snapshot_id FROM snapshot_entries WHERE version_id=?1
                ORDER BY snapshot_id DESC LIMIT 1",
                    [&id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql)?;
            if let Some(snapshot) = linked {
                db::read_manifest(conn, &store.keys, &snapshot, |_| Ok(()))?;
            }
            Ok((
                value
                    .0
                    .parse()
                    .map_err(|_| invalid("version directory ID"))?,
                Sources::Single(value.1),
            ))
        }
        RestoreSource::Original { job, item } => {
            let original = conn.query_row("SELECT j.directory_id,e.destination,e.original_id,e.expected,o.length
                FROM recovery_entries e JOIN recovery_jobs j ON j.id=e.job
                JOIN storage_objects o ON o.id=e.original_id WHERE e.job=?1 AND e.item=?2 AND o.state='ready'",
                params![job.to_string(),item], |row| {
                    let mark: String = row.get(3)?;
                    let mark: Mark = serde_json::from_str(&mark).map_err(|_| rusqlite::Error::InvalidQuery)?;
                    let object: String = row.get(2)?;
                    Ok((row.get::<_,String>(0)?, Source { path:row.get(1)?,version:None,object:Some(object),
                        modified:mark.modified,readonly:mark.readonly,length:db::natural(row,4)? }))
                }).optional().map_err(sql)?.ok_or(io::ErrorKind::NotFound)?;
            Ok((
                original
                    .0
                    .parse()
                    .map_err(|_| invalid("original directory ID"))?,
                Sources::Single(original.1),
            ))
        }
    }
}

fn inspect(
    base: &Directory,
    target: &str,
    directory: bool,
    policy: ConflictPolicy,
    id: &str,
    mut destination_exists: impl FnMut(String) -> io::Result<bool>,
) -> io::Result<Inspection> {
    let components = relative(target)?;
    let (leaf, parents) = components.split_last().ok_or(io::ErrorKind::InvalidInput)?;
    let mut parent = base.try_clone()?;
    let mut opened = 0;
    for part in parents {
        match parent.child(OsStr::new(part), false) {
            Ok(next) => {
                parent = next;
                opened += 1;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => {
                return Ok(Inspection {
                    target: target.into(),
                    expected: None,
                    anchor: parents[..opened].join("/"),
                    anchor_identity: parent.identity()?,
                    state: "conflict",
                    conflict: Some(if error.kind() == io::ErrorKind::PermissionDenied {
                        "unsafe_parent"
                    } else {
                        "unavailable_parent"
                    }),
                });
            }
        }
    }
    let mut inspection = Inspection {
        target: target.into(),
        expected: None,
        anchor: parents[..opened].join("/"),
        anchor_identity: parent.identity()?,
        state: "planned",
        conflict: None,
    };
    if opened < parents.len() {
        return Ok(inspection);
    }
    if directory {
        match parent.child(OsStr::new(leaf), false) {
            Ok(_) => inspection.state = "directory_exists",
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {
                inspection.state = "conflict";
                inspection.conflict = Some("unavailable_directory");
            }
        }
        return Ok(inspection);
    }
    let file = match existing(&parent, OsStr::new(leaf)) {
        Ok(Some(file)) => file,
        Ok(None) => return Ok(inspection),
        Err(_) => {
            inspection.state = "conflict";
            inspection.conflict = Some("unavailable_target");
            return Ok(inspection);
        }
    };
    inspection.conflict = Some("file_exists");
    match policy {
        ConflictPolicy::Skip => inspection.state = "skipped",
        ConflictPolicy::FailOnConflict => inspection.state = "conflict",
        ConflictPolicy::Overwrite => inspection.expected = Some(mark(&file)?),
        ConflictPolicy::Rename | ConflictPolicy::PreserveBoth => {
            let prefix = if parents.is_empty() {
                String::new()
            } else {
                format!("{}/", parents.join("/"))
            };
            for i in 0..32 {
                let suffix = if policy == ConflictPolicy::Rename {
                    format!(".restored-{i}")
                } else {
                    format!(".restored-{}-{i}", &id[..8])
                };
                let alternative = if leaf.len() + suffix.len() <= 250 {
                    format!("{leaf}{suffix}")
                } else {
                    format!("fortress-{id}{suffix}")
                };
                let full = format!("{prefix}{alternative}");
                if !destination_exists(path_key(&full))?
                    && matches!(existing(&parent, OsStr::new(&alternative)), Ok(None))
                {
                    inspection.target = full;
                    return Ok(inspection);
                }
            }
            inspection.state = "conflict";
            inspection.conflict = Some("rename_limit");
        }
    }
    Ok(inspection)
}

fn path_key(path: &str) -> String {
    if cfg!(windows) {
        path.to_lowercase()
    } else {
        path.to_owned()
    }
}

pub fn relative(input: &str) -> io::Result<Vec<&str>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    if input.len() > 16_384 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let names: Vec<_> = input.split('/').take(129).collect();
    if names.len() > 128 || names.iter().any(|name| !name_valid(name)) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(names)
}

fn name_valid(name: &str) -> bool {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['\\', '\0'])
        || super::is_temporary_name(OsStr::new(name))
    {
        return false;
    }
    if !cfg!(windows) {
        return name.len() <= 255;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let reserved = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || (stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT")))
    .is_some_and(|tail| {
        matches!(
            tail,
            "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        )
    });
    !reserved
        && !name.ends_with([' ', '.'])
        && !name.chars().any(|character| {
            character < ' ' || matches!(character, '<' | '>' | ':' | '"' | '|' | '?' | '*')
        })
        && name.encode_utf16().count() <= 255
        && !name
            .chars()
            .any(|ch| ch < ' ' || matches!(ch, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
}

pub fn destination(
    roots: &[SavedDirectory],
    id: DirectoryId,
    state: &Path,
    vault: &Path,
) -> io::Result<PathBuf> {
    let target = roots
        .iter()
        .find(|root| root.id == id)
        .ok_or(io::ErrorKind::PermissionDenied)?;
    let path = PathBuf::from(&target.options.path);
    if overlaps(&path, state) || overlaps(&path, vault) || path.parent().is_none() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(target_os = "linux")]
    if [
        "/etc", "/proc", "/sys", "/dev", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/run",
    ]
    .iter()
    .any(|root| path.starts_with(root))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(windows)]
    if [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ]
    .into_iter()
    .filter_map(std::env::var_os)
    .any(|root| overlaps(&path, Path::new(&root)))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(path)
}

pub fn load_job(conn: &Connection, id: &str) -> io::Result<Job> {
    conn.query_row(
        "SELECT id,directory_id,base,base_identity,policy,rate FROM recovery_jobs WHERE id=?1",
        [id],
        |row| {
            Ok(Job {
                id: row.get(0)?,
                directory: row
                    .get::<_, String>(1)?
                    .parse()
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
                base: PathBuf::from(row.get::<_, String>(2)?),
                base_identity: row.get(3)?,
                policy: row.get(4)?,
                rate: db::natural(row, 5)?,
            })
        },
    )
    .map_err(sql)
}

pub fn next_item(conn: &Connection, id: &str, after: i64) -> io::Result<Option<Item>> {
    conn.prepare_cached("SELECT item,destination,object_id,expected,prepared,anchor,anchor_identity,modified,readonly,state,version_id
        FROM recovery_entries WHERE job=?1 AND item>?2 ORDER BY item LIMIT 1").map_err(sql)?
        .query_row(params![id,after], |row| {
        let expected = row.get::<_,Option<String>>(3)?.as_deref().map(serde_json::from_str).transpose()
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        Ok(Item { index:row.get(0)?,destination:row.get(1)?,object:row.get(2)?,expected,prepared:row.get(4)?,
                #[cfg(windows)]
                version:row.get(10)?,
            anchor:row.get(5)?,anchor_identity:row.get(6)?,modified:row.get(7)?,readonly:row.get(8)?,state:row.get(9)? })
    }).optional().map_err(sql)
}
