use std::fs;
use std::io;

use fortress_core::{BackupJobId, DirectoryId, IntegrityCheckId};
use fortress_ipc::VerifyTarget;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use super::database::{self as db, sql};
use super::filesystem::{Gate, now};
use super::objects::{Store, invalid, parse_id};

const BATCH: usize = 128;
const MAX_PRUNE: usize = 100;

pub fn recover(db: &mut Connection, store: &Store, gate: &Gate) -> io::Result<u64> {
    let tx = db.transaction().map_err(sql)?;
    tx.execute("UPDATE backup_jobs SET state='interrupted',finished_utc_ms=?1,message='SERVICE_INTERRUPTED' WHERE state IN ('pending','running')", [now()]).map_err(sql)?;
    tx.execute(
        "UPDATE snapshots SET state='failed' WHERE state IN ('pending','running')",
        [],
    )
    .map_err(sql)?;
    tx.commit().map_err(sql)?;
    let mut last = String::new();
    loop {
        gate.check()?;
        let page = identifiers(
            db,
            "SELECT object_id FROM pending_operations WHERE object_id>?1 ORDER BY object_id LIMIT 128",
            &last,
        )?;
        if page.is_empty() {
            break;
        }
        for id in page {
            last.clone_from(&id);
            let operation: String = db
                .query_row(
                    "SELECT operation FROM pending_operations WHERE object_id=?1",
                    [&id],
                    |row| row.get(0),
                )
                .map_err(sql)?;
            if operation == "delete" {
                delete_object(db, store, &id)?;
            } else {
                let object = db::object(db, &id)?;
                match store.verify(&object, gate) {
                    Ok(()) => {
                        let original: bool = db.query_row(
                            "SELECT EXISTS(SELECT 1 FROM recovery_entries WHERE original_id=?1)",
                            [&id], |row| row.get(0)).map_err(sql)?;
                        db::mark_object(db, &id, if original { "ready" } else { "orphan" })?;
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        if store.staged(&id)?.exists() {
                            // A recognized interrupted staging file is retained.
                            db::mark_object(db, &id, "orphan")?;
                        } else {
                            db::mark_object(db, &id, "missing")?;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => return Err(error),
                    Err(_) => db::mark_object(db, &id, "damaged")?,
                }
                db.execute("DELETE FROM pending_operations WHERE object_id=?1", [&id])
                    .map_err(sql)?;
            }
        }
    }
    db.execute("UPDATE storage_objects SET state='orphan' WHERE state='ready'
        AND NOT EXISTS (SELECT 1 FROM file_versions v JOIN snapshot_entries e ON e.version_id=v.id WHERE v.object_id=storage_objects.id)
        AND NOT EXISTS (SELECT 1 FROM file_versions v WHERE v.object_id=storage_objects.id AND v.visible=1)
        AND NOT EXISTS (SELECT 1 FROM recovery_entries e WHERE e.original_id=storage_objects.id)
        AND NOT EXISTS (SELECT 1 FROM leased_recovery_entries e WHERE e.object_id=storage_objects.id)", []).map_err(sql)?;
    let mut cursor = String::new();
    loop {
        gate.check()?;
        let ids = identifiers(
            db,
            "SELECT id FROM storage_objects WHERE id>?1 AND state IN ('ready','damaged') ORDER BY id LIMIT 128",
            &cursor,
        )?;
        if ids.is_empty() {
            break;
        }
        for id in ids {
            cursor.clone_from(&id);
            match fs::symlink_metadata(store.path(&id)?) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    db::mark_object(db, &id, "missing")?
                }
                Ok(metadata) if crate::is_link(&metadata) || !metadata.is_file() => {
                    db::mark_object(db, &id, "damaged")?
                }
                _ => {}
            }
        }
    }
    let mut unknown = 0;
    for (folder, suffix) in [("objects", ""), ("staging", ".part")] {
        for entry in fs::read_dir(store.root.join(folder))? {
            gate.check()?;
            let name = entry?.file_name();
            let known = name
                .to_str()
                .and_then(|name| name.strip_suffix(suffix))
                .and_then(|name| {
                    parse_id(name).ok()?;
                    Some(db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM storage_objects WHERE id=?1)",
                        [name],
                        |row| row.get::<_, bool>(0),
                    ))
                })
                .transpose()
                .map_err(sql)?
                .unwrap_or(false);
            if !known {
                unknown += 1;
            }
        }
    }
    Ok(unknown)
}

fn identifiers(db: &Connection, query: &str, arg: &str) -> io::Result<Vec<String>> {
    let mut stmt = db.prepare_cached(query).map_err(sql)?;
    stmt.query_map([arg], |row| row.get(0))
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)
}

pub fn verify(
    db: &Connection,
    store: &Store,
    job: BackupJobId,
    target: VerifyTarget,
    gate: &Gate,
) -> io::Result<()> {
    let target_label = match &target {
        VerifyTarget::Store => "store".to_owned(),
        VerifyTarget::Snapshot(id) => id.to_string(),
        VerifyTarget::Object(id) => id.clone(),
    };
    let mut checked = 0_u64;
    let mut missing = 0_u64;
    let mut damaged = 0_u64;
    let mut examine = |id: &str| -> io::Result<()> {
        let object = db::object(db, id)?;
        checked += 1;
        match store.verify(&object, gate) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => return Err(error),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing += 1;
                db::mark_object(db, id, "missing")?;
            }
            Err(_) => {
                damaged += 1;
                db::mark_object(db, id, "damaged")?;
            }
        }
        Ok(())
    };
    match target {
        VerifyTarget::Object(id) => examine(&id)?,
        VerifyTarget::Snapshot(id) => {
            let id = id.to_string();
            match db::read_manifest(db, &store.keys, &id, |_| gate.check()) {
                Ok(_) => {
                    let mut stmt = db
                        .prepare_cached(
                            "SELECT DISTINCT v.object_id
                        FROM snapshot_entries e JOIN file_versions v ON v.id=e.version_id
                        WHERE e.snapshot_id=?1 ORDER BY v.object_id",
                        )
                        .map_err(sql)?;
                    let mut rows = stmt.query([&id]).map_err(sql)?;
                    while let Some(row) = rows.next().map_err(sql)? {
                        gate.check()?;
                        examine(
                            row.get_ref(0)
                                .and_then(|value| {
                                    value.as_str().map_err(|_| rusqlite::Error::InvalidQuery)
                                })
                                .map_err(sql)?,
                        )?;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::InvalidData => damaged += 1,
                Err(error) => return Err(error),
            }
            db.execute(
                "UPDATE snapshots SET integrity=?2 WHERE id=?1",
                params![
                    id,
                    if missing + damaged == 0 {
                        "verified"
                    } else {
                        "damaged"
                    }
                ],
            )
            .map_err(sql)?;
        }
        VerifyTarget::Store => {
            let mut cursor = String::new();
            loop {
                let ids = identifiers(
                    db,
                    "SELECT id FROM storage_objects WHERE id>?1 AND state IN ('ready','damaged','missing') ORDER BY id LIMIT 128",
                    &cursor,
                )?;
                if ids.is_empty() {
                    break;
                }
                for id in ids {
                    gate.check()?;
                    examine(&id)?;
                    cursor = id;
                }
            }
            let mut cursor = String::new();
            loop {
                let ids = identifiers(
                    db,
                    "SELECT id FROM snapshots WHERE id>?1 AND state IN ('completed','partial') ORDER BY id LIMIT 128",
                    &cursor,
                )?;
                if ids.is_empty() {
                    break;
                }
                for id in ids {
                    gate.check()?;
                    if let Err(error) = db::read_manifest(db, &store.keys, &id, |_| gate.check()) {
                        if error.kind() != io::ErrorKind::InvalidData {
                            return Err(error);
                        }
                        damaged += 1;
                        db.execute(
                            "UPDATE snapshots SET integrity='damaged' WHERE id=?1",
                            [&id],
                        )
                        .map_err(sql)?;
                    } else {
                        db.execute("UPDATE snapshots SET integrity=CASE WHEN EXISTS (
                            SELECT 1 FROM snapshot_entries e JOIN file_versions v ON e.version_id=v.id
                              JOIN storage_objects o ON o.id=v.object_id
                            WHERE e.snapshot_id=?1 AND o.state!='ready')
                            THEN 'damaged' ELSE 'verified' END WHERE id=?1", [&id]).map_err(sql)?;
                    }
                    cursor = id;
                }
            }
        }
    }
    db.execute(
        "INSERT INTO integrity_checks VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![
            IntegrityCheckId::new().to_string(),
            job.to_string(),
            target_label,
            now(),
            db::integer(checked)?,
            db::integer(damaged)?,
            db::integer(missing)?
        ],
    )
    .map_err(sql)?;
    db::finish_job(
        db,
        job,
        if missing + damaged == 0 {
            "completed"
        } else {
            "partial"
        },
        (missing + damaged != 0).then_some("INTEGRITY_ERRORS"),
    )
}

pub fn last_check(db: &Connection) -> io::Result<Option<i64>> {
    db.query_row(
        "SELECT max(checked_utc_ms) FROM integrity_checks WHERE target='store'",
        [],
        |row| row.get(0),
    )
    .map_err(sql)
}

pub fn check_summary(db: &Connection) -> io::Result<Option<Value>> {
    db.query_row("SELECT id,target,checked_utc_ms,checked,damaged,missing FROM integrity_checks ORDER BY checked_utc_ms DESC,id DESC LIMIT 1",
        [], |row| Ok(json!({"id":row.get::<_,String>(0)?, "target":row.get::<_,String>(1)?, "utc_ms":row.get::<_,i64>(2)?,
            "objects_checked": row.get::<_,i64>(3)?, "damaged": row.get::<_,i64>(4)?, "missing": row.get::<_,i64>(5)?})))
        .optional().map_err(sql)
}

fn candidates(db: &Connection, automatic: bool) -> io::Result<Vec<String>> {
    let mut directories = db
        .prepare("SELECT id FROM directories ORDER BY id")
        .map_err(sql)?;
    let mut rows = directories.query([]).map_err(sql)?;
    let mut selected = Vec::new();
    while let Some(directory) = rows.next().map_err(sql)? {
        let id: String = directory.get(0).map_err(sql)?;
        let typed: DirectoryId = id.parse().map_err(io::Error::other)?;
        let policy = db::policy(db, Some(typed))?;
        if automatic && !policy.auto_prune {
            continue;
        }
        let cutoff = now().saturating_sub(i64::from(policy.keep_days) * 86_400_000);
        let latest_good: Option<String> = db.query_row("SELECT id FROM snapshots WHERE directory_id=?1 AND state='completed' AND integrity!='damaged' AND risk_suspect=0
            ORDER BY id DESC LIMIT 1", [&id], |row| row.get(0)).optional().map_err(sql)?;
        let mut stmt = db.prepare_cached("SELECT id,created_utc_ms,pinned,
            EXISTS(SELECT 1 FROM snapshot_entries e JOIN file_versions v ON v.id=e.version_id WHERE e.snapshot_id=s.id AND v.protected=1)
            OR EXISTS(SELECT 1 FROM leased_recovery_entries r WHERE json_extract(r.source,'$.id')=s.id)
            OR EXISTS(SELECT 1 FROM recovery_jobs j WHERE j.state='planning' AND j.cancel=0
                AND json_extract(j.source,'$.id')=s.id)
            OR EXISTS(SELECT 1 FROM incident_points p WHERE p.snapshot=s.id AND p.leased=1)
            FROM snapshots s WHERE directory_id=?1 AND state IN ('completed','partial') ORDER BY id DESC").map_err(sql)?;
        let mut versions = stmt.query([id]).map_err(sql)?;
        let mut rank = 0;
        while let Some(row) = versions.next().map_err(sql)? {
            rank += 1;
            let snapshot: String = row.get(0).map_err(sql)?;
            let created: i64 = row.get(1).map_err(sql)?;
            let pinned: bool = row.get(2).map_err(sql)?;
            let protected: bool = row.get(3).map_err(sql)?;
            if rank > policy.keep_minimum
                && !pinned
                && !protected
                && latest_good.as_ref() != Some(&snapshot)
                && (rank > policy.keep_maximum || (policy.keep_days != 0 && created < cutoff))
            {
                selected.push(snapshot);
                if selected.len() == MAX_PRUNE {
                    return Ok(selected);
                }
            }
        }
    }
    Ok(selected)
}

const GARBAGE: &str = "
    SELECT id,physical FROM storage_objects o WHERE o.state IN ('ready','orphan')
    AND NOT EXISTS(SELECT 1 FROM file_versions v WHERE v.object_id=o.id)
    AND NOT EXISTS(SELECT 1 FROM recovery_entries e WHERE e.original_id=o.id)
    AND NOT EXISTS(SELECT 1 FROM leased_recovery_entries e WHERE e.object_id=o.id)
    AND NOT EXISTS(SELECT 1 FROM pending_operations p WHERE p.object_id=o.id) ORDER BY id LIMIT 128";

pub fn preview(db: &Connection) -> io::Result<Value> {
    let selected = candidates(db, false)?;
    let already_unreferenced = garbage(db)?;
    let filter = serde_json::to_string(&selected).map_err(io::Error::other)?;
    let (objects, bytes): (i64, i64) = db.query_row(
        "WITH selected AS (SELECT value AS id FROM json_each(?1)),
         expired AS (SELECT v.id FROM file_versions v WHERE protected=0
           AND NOT EXISTS (SELECT 1 FROM leased_recovery_entries r WHERE r.version_id=v.id)
           AND NOT EXISTS (SELECT 1 FROM snapshot_entries e WHERE e.version_id=v.id
             AND NOT EXISTS(SELECT 1 FROM selected s WHERE s.id=e.snapshot_id))
           AND (v.visible=0 OR EXISTS(SELECT 1 FROM file_versions newer
               JOIN storage_objects good ON good.id=newer.object_id AND good.state='ready'
               WHERE newer.tracked_id=v.tracked_id AND newer.visible=1 AND newer.id>v.id))
           AND NOT EXISTS(SELECT 1 FROM backup_jobs j WHERE j.id=v.job_id AND j.state IN ('pending','running'))),
         projected AS (SELECT o.physical FROM storage_objects o WHERE o.state IN ('ready','orphan')
           AND NOT EXISTS(SELECT 1 FROM recovery_entries r WHERE r.original_id=o.id)
           AND NOT EXISTS(SELECT 1 FROM leased_recovery_entries r WHERE r.object_id=o.id)
           AND NOT EXISTS(SELECT 1 FROM file_versions v WHERE v.object_id=o.id AND v.id NOT IN (SELECT id FROM expired))
           AND NOT EXISTS(SELECT 1 FROM pending_operations p WHERE p.object_id=o.id) ORDER BY o.id LIMIT 128)
         SELECT count(*),coalesce(sum(physical),0) FROM projected",
        [&filter], |row| Ok((row.get(0)?,row.get(1)?))).map_err(sql)?;
    Ok(
        json!({"snapshots": selected, "known_unreferenced_objects": already_unreferenced.len(),
        "known_unreferenced_bytes": already_unreferenced.iter().map(|(_, bytes)| bytes).sum::<u64>(),
        "projected_objects":objects,"projected_object_bytes":bytes,
        "batch_limit":MAX_PRUNE}),
    )
}

pub fn prune(
    db: &mut Connection,
    store: &Store,
    gate: &Gate,
    automatic: bool,
) -> io::Result<Value> {
    if automatic && candidates(db, true)?.is_empty() {
        return Ok(json!({"snapshots_removed":0,"objects_removed":0}));
    }
    // Verify the reference graphs before any destructive operation. The worker
    // is the only publisher and collector; no new manifest can race this pass.
    let mut cursor = String::new();
    loop {
        let ids = identifiers(
            db,
            "SELECT id FROM snapshots WHERE id>?1 AND state IN ('completed','partial') ORDER BY id LIMIT 128",
            &cursor,
        )?;
        if ids.is_empty() {
            break;
        }
        for id in ids {
            gate.check()?;
            db::read_manifest(db, &store.keys, &id, |_| gate.check())?;
            cursor = id;
        }
    }
    let mut removed = 0;
    {
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(sql)?;
        // Policies, pins and recovery/incident leases may have changed while
        // reading the manifests. Re-evaluate under the publication lock.
        let selected = candidates(&tx, automatic)?;
        if automatic && selected.is_empty() {
            return Ok(json!({"snapshots_removed":0,"objects_removed":0}));
        }
        for id in selected {
            removed += tx
                .execute("DELETE FROM snapshots WHERE id=?1", [&id])
                .map_err(sql)?;
            tx.execute(
                "UPDATE backup_jobs SET snapshot_id=NULL WHERE snapshot_id=?1",
                [&id],
            )
            .map_err(sql)?;
        }
        tx.execute("DELETE FROM file_versions AS v WHERE protected=0 AND NOT EXISTS(
            SELECT 1 FROM snapshot_entries e WHERE e.version_id=v.id)
            AND NOT EXISTS(SELECT 1 FROM leased_recovery_entries r WHERE r.version_id=v.id)
            AND (v.visible=0 OR EXISTS(SELECT 1 FROM file_versions newer
                JOIN storage_objects good ON good.id=newer.object_id AND good.state='ready'
                WHERE newer.tracked_id=v.tracked_id AND newer.visible=1 AND newer.id>v.id))
            AND NOT EXISTS(SELECT 1 FROM backup_jobs j WHERE j.id=v.job_id AND j.state IN ('pending','running'))", []).map_err(sql)?;
        tx.commit().map_err(sql)?;
    }
    let mut count = 0;
    let mut bytes = 0;
    let garbage = garbage(db)?;
    for (id, physical) in garbage {
        gate.check()?;
        if !store.path(&id)?.is_file() {
            continue;
        }
        let tx = db.transaction().map_err(sql)?;
        let marked = tx
            .execute(
                "UPDATE storage_objects SET state='deleting' WHERE id=?1
             AND NOT EXISTS(SELECT 1 FROM file_versions WHERE object_id=?1)
             AND NOT EXISTS(SELECT 1 FROM recovery_entries WHERE original_id=?1)
             AND NOT EXISTS(SELECT 1 FROM leased_recovery_entries WHERE object_id=?1)",
                [&id],
            )
            .map_err(sql)?;
        if marked == 0 {
            continue;
        }
        tx.execute(
            "INSERT INTO pending_operations VALUES(?1,NULL,'delete')",
            [&id],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        delete_object(db, store, &id)?;
        count += 1;
        bytes += physical;
    }
    Ok(
        json!({"snapshots_removed": removed, "objects_removed":count,"object_bytes_reclaimed":bytes}),
    )
}

fn garbage(db: &Connection) -> io::Result<Vec<(String, u64)>> {
    let mut stmt = db.prepare_cached(GARBAGE).map_err(sql)?;
    let rows = stmt
        .query_map([], |row| Ok((row.get(0)?, db::natural(row, 1)?)))
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    debug_assert!(rows.len() <= BATCH);
    Ok(rows)
}

fn delete_object(db: &mut Connection, store: &Store, id: &str) -> io::Result<()> {
    let unsafe_delete: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM file_versions WHERE object_id=?1)
            OR EXISTS(SELECT 1 FROM recovery_entries WHERE original_id=?1)
            OR EXISTS(SELECT 1 FROM leased_recovery_entries WHERE object_id=?1) OR NOT EXISTS(
            SELECT 1 FROM pending_operations WHERE object_id=?1 AND operation='delete')",
            [id],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if unsafe_delete {
        return Err(invalid("object still referenced"));
    }
    let path = store.path(id)?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) if !metadata.is_file() || crate::is_link(&metadata) => {
            return Err(invalid("unrecognized deletion target"));
        }
        Ok(_) => fs::remove_file(&path)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    #[cfg(target_os = "linux")]
    fs::File::open(store.root.join("objects"))?.sync_all()?;
    db.execute(
        "DELETE FROM storage_objects WHERE id=?1 AND state='deleting'",
        [id],
    )
    .map_err(sql)?;
    Ok(())
}
