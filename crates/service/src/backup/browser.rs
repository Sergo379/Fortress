use std::io;

use fortress_ipc::{FileFilter, Page, RecoveryCommand, SnapshotFilter};
use rusqlite::{Connection, Row, params};
use serde_json::{Value, json};

use super::database::sql;
use super::objects::hex;

const ITEM_BUDGET: usize = 55 * 1024;

pub fn query(db: &Connection, command: &RecoveryCommand) -> io::Result<Value> {
    match command {
        RecoveryCommand::Snapshots(filter) => snapshots(db, filter),
        RecoveryCommand::Browse { id, parent, page } => {
            let id = id.to_string();
            let prefix = if parent.is_empty() {
                if !db.query_row("SELECT EXISTS(SELECT 1 FROM snapshots WHERE id=?1 AND state IN ('completed','partial'))", [&id], |row| row.get::<_,bool>(0)).map_err(sql)? {
                    return Err(io::ErrorKind::NotFound.into());
                }
                String::new()
            } else {
                valid_text(parent)?;
                if !db.query_row("SELECT EXISTS(SELECT 1 FROM snapshot_entries WHERE snapshot_id=?1 AND replace(path,char(92),'/')=?2 AND version_id IS NULL)", params![id,parent], |row| row.get::<_,bool>(0)).map_err(sql)? {
                    return Err(io::ErrorKind::NotFound.into());
                }
                format!("{parent}/")
            };
            select(db, "
                SELECT replace(e.path,char(92),'/') AS logical_path,v.id,v.tracked_id,o.length,v.modified_utc_ns,
                       coalesce(v.backed_up_utc_ms,s.created_utc_ms),o.state
                FROM snapshot_entries e JOIN snapshots s ON s.id=e.snapshot_id
                LEFT JOIN file_versions v ON v.id=e.version_id
                LEFT JOIN storage_objects o ON o.id=v.object_id
                WHERE e.snapshot_id=?1 AND replace(e.path,char(92),'/')>=?2 AND replace(e.path,char(92),'/')<?3
                AND length(logical_path)>length(?2) AND instr(substr(logical_path,length(?2)+1),'/')=0
                ORDER BY logical_path LIMIT ?4 OFFSET ?5", params![id,prefix,upper(&prefix),limit(page)?,page.offset], page, directory_entry)
        }
        RecoveryCommand::Search(filter) => versions(db, filter),
        RecoveryCommand::Versions { id, page } => versions(db, &FileFilter {
            file: Some(*id),
            page: page.clone(),
            ..FileFilter::default()
        }),
        RecoveryCommand::References { id, page } => select(db, "
            SELECT s.id,s.created_utc_ms,replace(e.path,char(92),'/') FROM snapshot_entries e JOIN snapshots s ON s.id=e.snapshot_id
            WHERE e.version_id=?1 AND s.state IN ('completed','partial') ORDER BY s.id DESC,e.path LIMIT ?2 OFFSET ?3",
            params![id.to_string(),limit(page)?,page.offset], page, |row| Ok(json!({
                "snapshot":row.get::<_,String>(0)?, "created_utc_ms":row.get::<_,i64>(1)?,
                "path":row.get::<_,String>(2)?
            }))),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

fn upper(prefix: &str) -> String {
    if let Some(parent) = prefix.strip_suffix('/') {
        format!("{parent}0")
    } else {
        char::MAX.to_string()
    }
}

fn directory_entry(row: &Row<'_>) -> rusqlite::Result<Value> {
    let path: String = row.get(0)?;
    let version: Option<String> = row.get(1)?;
    let state: Option<String> = row.get(6)?;
    Ok(json!({
        "name": leaf(&path), "path":path, "type":if version.is_some() { "file" } else { "directory" },
        "version_id":version, "file_id":row.get::<_,Option<String>>(2)?, "size":row.get::<_,Option<i64>>(3)?,
        "modified_utc_ns":row.get::<_,Option<i64>>(4)?, "backed_up_utc_ms":row.get::<_,i64>(5)?,
        "available":version.is_none() || state.as_deref()==Some("ready"),
        "integrity":object_integrity(state.as_deref())
    }))
}

fn snapshots(db: &Connection, filter: &SnapshotFilter) -> io::Result<Value> {
    validate_dates(filter.earliest, filter.latest)?;
    if let Some(kind) = &filter.kind {
        valid_text(kind)?;
    }
    if let Some(state) = &filter.state {
        valid_text(state)?;
    }
    let direction = if filter.ascending { "ASC" } else { "DESC" };
    let statement = format!("
        SELECT s.id,s.directory_id,d.name,s.kind,s.state,s.created_utc_ms,s.files,s.skipped,
               s.logical,s.physical_added,s.integrity,s.pinned,
               (SELECT count(*) FROM snapshot_entries e WHERE e.snapshot_id=s.id AND e.version_id IS NULL),
               EXISTS(SELECT 1 FROM snapshot_entries e JOIN file_versions v ON v.id=e.version_id
                   WHERE e.snapshot_id=s.id AND v.protected=1)
                OR EXISTS(SELECT 1 FROM incident_points p WHERE p.snapshot=s.id AND p.leased=1),
               s.risk_suspect
        FROM snapshots s JOIN directories d ON d.id=s.directory_id
        WHERE (?1 IS NULL OR s.id=?1) AND (?2 IS NULL OR s.directory_id=?2)
        AND (?3 IS NULL OR s.created_utc_ms>=?3) AND (?4 IS NULL OR s.created_utc_ms<=?4)
        AND (?5 IS NULL OR s.kind=?5) AND (?6 IS NULL OR s.state=?6)
        ORDER BY s.created_utc_ms {direction},s.id {direction} LIMIT ?7 OFFSET ?8");
    select(
        db,
        &statement,
        params![
            filter.id.map(|id| id.to_string()),
            filter.directory.map(|id| id.to_string()),
            filter.earliest,
            filter.latest,
            filter.kind,
            filter.state,
            limit(&filter.page)?,
            filter.page.offset
        ],
        &filter.page,
        |row| {
            let pinned: bool = row.get(11)?;
            Ok(json!({
                "id":row.get::<_,String>(0)?, "directory":row.get::<_,String>(1)?, "directory_name":row.get::<_,String>(2)?,
                "kind":row.get::<_,String>(3)?, "state":row.get::<_,String>(4)?, "created_utc_ms":row.get::<_,i64>(5)?,
                "files":row.get::<_,i64>(6)?, "skipped":row.get::<_,i64>(7)?, "logical_bytes":row.get::<_,i64>(8)?,
                "added_bytes":row.get::<_,i64>(9)?, "integrity":row.get::<_,String>(10)?, "pinned":pinned,
                "directories":row.get::<_,i64>(12)?, "protected":pinned || row.get::<_,bool>(13)?,
                "risk_suspect":row.get::<_,bool>(14)?
            }))
        },
    )
}

fn versions(db: &Connection, filter: &FileFilter) -> io::Result<Value> {
    validate_dates(filter.earliest, filter.latest)?;
    for value in [&filter.name, &filter.contains, &filter.path]
        .into_iter()
        .flatten()
    {
        valid_text(value)?;
    }
    // Historical paths within points are searched as well as the version's original path.
    // leaf_name is read only from SQLite metadata; the object store is never traversed.
    select(db, "
        WITH related AS (
            SELECT v.id, v.tracked_id, f.directory_id, replace(v.path,char(92),'/') AS path, v.backed_up_utc_ms,
                   o.length, o.sha256, o.state, v.protected,
                   (SELECT count(*) FROM snapshot_entries e WHERE e.version_id=v.id) AS points,
                   f.identity,
                   EXISTS(SELECT 1 FROM snapshots s WHERE s.job_id=v.job_id AND s.risk_suspect=1) AS risk_suspect
            FROM file_versions v JOIN tracked_files f ON f.id=v.tracked_id JOIN storage_objects o ON o.id=v.object_id
            WHERE v.visible=1 AND (?1 IS NULL OR v.tracked_id=?1) AND (?2 IS NULL OR f.directory_id=?2)
            AND (?3 IS NULL OR v.backed_up_utc_ms>=?3) AND (?4 IS NULL OR v.backed_up_utc_ms<=?4)
        )
        SELECT r.* FROM related r
        WHERE ((?5 IS NULL OR r.path=?5) AND (?6 IS NULL OR fortress_leaf(r.path)=?6)
            AND (?7 IS NULL OR instr(fortress_leaf(r.path),?7)>0))
        OR EXISTS(SELECT 1 FROM snapshot_entries e WHERE e.version_id=r.id
            AND (?5 IS NULL OR replace(e.path,char(92),'/')=?5) AND (?6 IS NULL OR fortress_leaf(replace(e.path,char(92),'/'))=?6)
            AND (?7 IS NULL OR instr(fortress_leaf(replace(e.path,char(92),'/')),?7)>0))
        ORDER BY backed_up_utc_ms DESC,id DESC LIMIT ?8 OFFSET ?9",
        params![filter.file.map(|id| id.to_string()),filter.directory.map(|id| id.to_string()),filter.earliest,
            filter.latest,filter.path,filter.name,filter.contains,limit(&filter.page)?,filter.page.offset],
        &filter.page, |row| {
            let state: String = row.get(7)?;
            let path: String = row.get(3)?;
            Ok(json!({
                "id":row.get::<_,String>(0)?, "file_id":row.get::<_,String>(1)?, "directory":row.get::<_,String>(2)?,
                "name":leaf(&path), "path":path, "backed_up_utc_ms":row.get::<_,i64>(4)?,
                "size":row.get::<_,i64>(5)?, "sha256":hex(&row.get::<_,Vec<u8>>(6)?),
                "object_state":state, "integrity":object_integrity(Some(&state)), "available":state=="ready",
                "protected":row.get::<_,bool>(8)?, "snapshot_count":row.get::<_,i64>(9)?,
                "identity_basis":if row.get::<_,String>(10)?.is_empty() { "unknown" } else { "platform_inferred" },
                "risk_suspect":row.get::<_,bool>(11)?
            }))
        })
}

pub fn register(db: &Connection) -> io::Result<()> {
    use rusqlite::functions::FunctionFlags;
    db.create_scalar_function(
        "fortress_leaf",
        1,
        FunctionFlags::SQLITE_DETERMINISTIC | FunctionFlags::SQLITE_INNOCUOUS,
        |ctx| Ok(leaf(ctx.get_raw(0).as_str()?).to_owned()),
    )
    .map_err(sql)
}

fn leaf(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn object_integrity(state: Option<&str>) -> &str {
    match state {
        Some("ready") => "authenticated_at_publication",
        Some("missing") => "missing",
        Some("damaged") => "damaged",
        Some(_) => "unavailable",
        None => "not_applicable",
    }
}

pub fn limit(page: &Page) -> io::Result<u16> {
    match page.limit.unwrap_or(50) {
        limit @ 1..=100 if page.offset <= 1_000_000 => Ok(limit + 1),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

pub fn select(
    db: &Connection,
    statement: &str,
    parameters: impl rusqlite::Params,
    page: &Page,
    mut read: impl FnMut(&Row<'_>) -> rusqlite::Result<Value>,
) -> io::Result<Value> {
    let ceiling = usize::from(limit(page)? - 1);
    let mut stmt = db.prepare_cached(statement).map_err(sql)?;
    let mut rows = stmt.query(parameters).map_err(sql)?;
    let mut size = 0;
    let mut items = Vec::new();
    let mut next = None;
    while let Some(row) = rows.next().map_err(sql)? {
        let item = read(row).map_err(sql)?;
        size += serde_json::to_vec(&item).map_err(io::Error::other)?.len() + 1;
        if items.len() >= ceiling || (size > ITEM_BUDGET && !items.is_empty()) {
            next = Some(page.offset + items.len() as u32);
            break;
        }
        if size > ITEM_BUDGET {
            return Err(io::ErrorKind::InvalidData.into());
        }
        items.push(item);
    }
    Ok(json!({"items":items,"next_offset":next}))
}

fn valid_text(value: &str) -> io::Result<()> {
    if value.is_empty() || value.len() > 32_768 || value.contains('\0') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

fn validate_dates(earliest: Option<i64>, latest: Option<i64>) -> io::Result<()> {
    if earliest
        .zip(latest)
        .is_some_and(|(first, last)| first > last)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}
