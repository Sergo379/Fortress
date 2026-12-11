use std::collections::HashSet;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use fortress_core::{DirectoryId, SnapshotId};
use fortress_ipc::{ConflictPolicy, RestoreRequest, RestoreSource};
use rusqlite::{Connection, OptionalExtension, params};

use super::{Directory, Mark, db, existing, mark, now, sql};
use crate::backup::objects::{Store, invalid};
use crate::settings::{SavedDirectory, overlaps};

pub const PLAN_MS: i64 = 10 * 60 * 1000;
const MAX_PLANS: u32 = 8;
const MAX_SELECTIONS: usize = 64;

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

pub fn plan(
    conn: &mut Connection,
    store: &Store,
    roots: &[SavedDirectory],
    state_root: &Path,
    request: RestoreRequest,
) -> io::Result<String> {
    let subdirectory = request.subdirectory.as_deref().unwrap_or("");
    relative(subdirectory)?;
    let (origin, mut sources) = sources(conn, store, &request.source)?;
    if sources.is_empty() && !subdirectory.is_empty() {
        sources.push(Source::from_entry(db::Entry {
            path: String::new(),
            file: None,
        }));
    }
    let directory = request.destination.unwrap_or(origin);
    let base_path = destination(roots, directory, state_root, &store.root)?;
    let base = Directory::open(&base_path)?;
    let base_identity = base.identity()?;
    let rate = request
        .bytes_per_second
        .unwrap_or(db::policy(conn, Some(directory))?.bytes_per_second);
    if rate != 0 && rate < 16_384 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let serialized = serde_json::to_string(&request.source).map_err(io::Error::other)?;
    if serialized.len() > 8192 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let id = SnapshotId::new().to_string();
    let policy = match request.policy {
        ConflictPolicy::Skip => "skip",
        ConflictPolicy::Rename => "rename",
        ConflictPolicy::Overwrite => "overwrite",
        ConflictPolicy::PreserveBoth => "preserve_both",
        ConflictPolicy::FailOnConflict => "fail_on_conflict",
    };
    let timestamp = now();
    conn.execute(
        "UPDATE recovery_jobs SET state='expired',finished=?1 WHERE state='planned' AND created<?2",
        params![timestamp, timestamp - PLAN_MS],
    )
    .map_err(sql)?;
    let mut items = Vec::with_capacity(sources.len());
    let mut destinations = HashSet::new();
    let mut total = 0_u64;
    for source in sources {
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
            &destinations,
        )?;
        if !destinations.insert(path_key(&info.target)) {
            info.state = "conflict";
            info.conflict = Some("duplicate_destination");
        }
        if let Some(object) = &source.object
            && super::available(conn, object)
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
        items.push((source, info));
    }
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    let active: u32 = tx.query_row("SELECT count(*) FROM recovery_jobs WHERE state IN ('planned','pending','preparing','in_progress','verifying')",
        [], |row| row.get(0)).map_err(sql)?;
    if active >= MAX_PLANS {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    tx.execute("INSERT INTO recovery_jobs(id,source,directory_id,base,base_identity,policy,rate,created,state,total_bytes)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'planned',?9)", params![id,serialized,directory.to_string(),
        base_path.to_str().ok_or(io::ErrorKind::InvalidInput)?,base_identity,policy,db::integer(rate)?,timestamp,
        db::integer(total)?]).map_err(sql)?;
    {
        let mut write = tx.prepare_cached("INSERT INTO recovery_entries(job,item,source_path,destination,version_id,version_label,
            object_id,expected,anchor,anchor_identity,modified,readonly,length,state,conflict)
            VALUES(?1,?2,?3,?4,?5,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)").map_err(sql)?;
        for (index, (source, mut info)) in items.into_iter().enumerate() {
            if let Some(object) = &source.object
                && info.state == "planned"
                && super::available(&tx, object).is_err()
            {
                info.state = "unavailable";
            }
            let expected = info
                .expected
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(io::Error::other)?;
            write
                .execute(params![
                    id,
                    index as i64,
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
        }
    }
    tx.commit().map_err(sql)?;
    Ok(id)
}

fn sources(
    conn: &Connection,
    store: &Store,
    source: &RestoreSource,
) -> io::Result<(DirectoryId, Vec<Source>)> {
    match source {
        RestoreSource::Snapshot { id, paths } => {
            if paths.len() > MAX_SELECTIONS {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            for path in paths {
                if relative(path)?.is_empty() {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
            }
            let id = id.to_string();
            let raw: String = conn.query_row("SELECT directory_id FROM snapshots WHERE id=?1 AND state IN ('completed','partial')",
                [&id], |row| row.get(0)).optional().map_err(sql)?.ok_or(io::ErrorKind::NotFound)?;
            let directory = raw.parse().map_err(|_| invalid("snapshot directory ID"))?;
            let mut entries = db::load_manifest(conn, &store.keys, &id)?;
            for entry in &mut entries {
                entry.path = entry.path.replace('\\', "/");
            }
            if paths
                .iter()
                .any(|path| !entries.iter().any(|entry| entry.path == *path))
            {
                return Err(io::ErrorKind::NotFound.into());
            }
            let chosen = entries
                .into_iter()
                .filter(|entry| {
                    paths.is_empty()
                        || paths.iter().any(|selected| {
                            entry.path == *selected
                                || entry
                                    .path
                                    .strip_prefix(selected)
                                    .is_some_and(|rest| rest.starts_with('/'))
                        })
                })
                .map(Source::from_entry)
                .collect();
            Ok((directory, chosen))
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
                db::load_manifest(conn, &store.keys, &snapshot)?;
            }
            Ok((
                value
                    .0
                    .parse()
                    .map_err(|_| invalid("version directory ID"))?,
                vec![value.1],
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
                vec![original.1],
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
    destinations: &HashSet<String>,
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
                if !destinations.contains(&path_key(&full))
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
    conn.query_row("SELECT item,destination,object_id,expected,prepared,anchor,anchor_identity,modified,readonly,state
        FROM recovery_entries WHERE job=?1 AND item>?2 ORDER BY item LIMIT 1", params![id,after], |row| {
        let expected = row.get::<_,Option<String>>(3)?.as_deref().map(serde_json::from_str).transpose()
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        Ok(Item { index:row.get(0)?,destination:row.get(1)?,object:row.get(2)?,expected,prepared:row.get(4)?,
            anchor:row.get(5)?,anchor_identity:row.get(6)?,modified:row.get(7)?,readonly:row.get(8)?,state:row.get(9)? })
    }).optional().map_err(sql)
}
