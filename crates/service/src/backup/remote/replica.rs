use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use fortress_core::SnapshotId;
use fortress_ipc::{Page, SftpProfile};
use rusqlite::{Connection, OpenFlags, backup::StepResult};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::sftp;
use crate::backup::{
    Backup,
    database::{self, sql},
    filesystem::{self, Gate},
    key_recovery,
    objects::{self, Keys, Store, hex, invalid, parse_id},
    protect_root,
};
use crate::{Stop, settings::SavedDirectory};

const CATALOG_FILE: &str = "catalog.enc";
const COMMIT_LIMIT: u64 = 4096;
const MAX_CATALOG_BYTES: u64 = 1 << 40;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Point {
    pub format: u16,
    pub point: SnapshotId,
    pub vault: String,
    pub utc_ms: i64,
    pub objects: u64,
    pub catalog_bytes: u64,
    pub catalog_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Commitment {
    point: Point,
    tag: String,
}

pub struct Stage {
    dir: PathBuf,
}

impl Stage {
    fn open(dir: PathBuf, stale_ok: bool) -> io::Result<Self> {
        if stale_ok {
            match fs::symlink_metadata(&dir) {
                Ok(meta) if meta.is_dir() && !crate::is_link(&meta) => {
                    filesystem::private_directory(&dir)?;
                    fs::remove_dir_all(&dir)?;
                }
                Ok(_) => return Err(io::ErrorKind::PermissionDenied.into()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        if dir.exists() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        filesystem::private_directory(&dir)?;
        Ok(Self { dir })
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn snapshot(from: &Connection, output: &Path, gate: &Gate) -> io::Result<Connection> {
    drop(filesystem::create_file(output)?);
    let mut target = Connection::open_with_flags(
        output,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(sql)?;
    {
        let snapshot = rusqlite::backup::Backup::new(from, &mut target).map_err(sql)?;
        let mut waits = 0;
        loop {
            gate.check()?;
            match snapshot.step(256).map_err(sql)? {
                StepResult::Done => break,
                StepResult::More => waits = 0,
                StepResult::Busy | StepResult::Locked if waits < 20 => {
                    std::thread::park_timeout(std::time::Duration::from_millis(10));
                    waits += 1;
                }
                _ => return Err(io::ErrorKind::WouldBlock.into()),
            }
        }
    }
    target
        .execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;
            PRAGMA cache_size=-2048; PRAGMA temp_store=FILE; PRAGMA temp.cache_size=-2048;",
        )
        .map_err(sql)?;
    Ok(target)
}

fn verify_catalog(db: &Connection, keys: &Keys, gate: &Gate) -> io::Result<()> {
    gate.check()?;
    let integrity: String = db
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .map_err(sql)?;
    if integrity != "ok"
        || db
            .prepare("PRAGMA foreign_key_check")
            .map_err(sql)?
            .exists([])
            .map_err(sql)?
    {
        return Err(invalid("remote catalog consistency"));
    }
    let mut list = db
        .prepare("SELECT id FROM snapshots WHERE state IN ('completed','partial') ORDER BY id")
        .map_err(sql)?;
    let mut rows = list.query([]).map_err(sql)?;
    while let Some(row) = rows.next().map_err(sql)? {
        gate.check()?;
        let id: String = row.get(0).map_err(sql)?;
        database::read_manifest(db, keys, &id, |_| gate.check())?;
    }
    Ok(())
}

fn objects_of(
    db: &Connection,
    mut visit: impl FnMut(objects::Object) -> io::Result<()>,
) -> io::Result<u64> {
    let mut statement = db.prepare(
        "SELECT DISTINCT v.object_id FROM file_versions v
         WHERE v.visible=1 OR EXISTS (SELECT 1 FROM snapshot_entries e JOIN snapshots s ON s.id=e.snapshot_id
            WHERE e.version_id=v.id AND s.state IN ('completed','partial'))
         ORDER BY v.object_id",
    ).map_err(sql)?;
    let mut rows = statement.query([]).map_err(sql)?;
    let mut count = 0;
    while let Some(row) = rows.next().map_err(sql)? {
        let id: String = row.get(0).map_err(sql)?;
        let object = database::object(db, &id)?;
        visit(object)?;
        count += 1;
    }
    Ok(count)
}

fn prepare(backup: &Backup, point: SnapshotId, gate: &Gate) -> io::Result<(Stage, Point)> {
    let root = backup.vault_path().join("remote-work");
    filesystem::private_directory(&root)?;
    let stage = Stage::open(root.join("active"), true)?;
    let pin = stage.dir.join("objects");
    filesystem::private_directory(&pin)?;
    let plain = stage.dir.join("metadata.db");
    let db;
    let objects;
    {
        // Keep the local prune/capture lock only while taking a SQLite snapshot and pinning file identities.
        let _writer = backup
            .mutate
            .try_lock()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let from = database::open(backup.vault_path(), false)?;
        db = snapshot(&from, &plain, gate)?;
        let completed: i64 = db
            .query_row(
                "SELECT count(*) FROM snapshots WHERE state IN ('completed','partial')",
                [],
                |row| row.get(0),
            )
            .map_err(sql)?;
        if completed == 0 {
            return Err(io::ErrorKind::NotFound.into());
        }
        // Local restore plans refer to this machine's destination anchors.
        db.execute("DELETE FROM recovery_jobs", []).map_err(sql)?;
        objects = objects_of(&db, |object| {
            gate.check()?;
            let source = backup.store.path(&object.id)?;
            if filesystem::safe_file(&source)?.metadata()?.len() != object.physical {
                return Err(invalid("local encrypted object length"));
            }
            fs::hard_link(&source, pin.join(object.id))
        })?;
    }
    verify_catalog(&db, &backup.store.keys, gate)?;
    drop(db);
    let sealed = stage.dir.join(CATALOG_FILE);
    objects::seal_catalog(
        &backup.store.keys,
        filesystem::safe_file(&plain)?,
        filesystem::create_file(&sealed)?,
        gate,
    )?;
    let size = fs::metadata(&sealed)?.len();
    let digest = sftp::copy_digest(filesystem::safe_file(&sealed)?, io::sink(), size, gate)?;
    Ok((
        stage,
        Point {
            format: 1,
            point,
            vault: hex(&database::key_id(&backup.store.keys)),
            utc_ms: filesystem::now(),
            objects,
            catalog_bytes: size,
            catalog_sha256: digest,
        },
    ))
}

fn encode(keys: &Keys, point: &Point) -> io::Result<Vec<u8>> {
    let key = keys.remote_key(b"commitment");
    let message = serde_json::to_vec(point)?;
    let tag = blake3::keyed_hash(&key, &message).to_hex().to_string();
    Ok(serde_json::to_vec(&Commitment {
        point: point.clone(),
        tag,
    })?)
}

fn decode(keys: &Keys, bytes: &[u8], id: SnapshotId) -> io::Result<Point> {
    let body: Commitment = serde_json::from_slice(bytes)?;
    let key = keys.remote_key(b"commitment");
    let mac = blake3::keyed_hash(&key, &serde_json::to_vec(&body.point)?);
    if mac != blake3::Hash::from_bytes(parse_id(&body.tag)?)
        || body.point.format != 1
        || body.point.point != id
        || body.point.vault != hex(&database::key_id(keys))
        || body.point.catalog_bytes == 0
        || body.point.catalog_bytes > MAX_CATALOG_BYTES
    {
        return Err(invalid("remote point authentication"));
    }
    parse_id(&body.point.catalog_sha256)?;
    Ok(body.point)
}

pub fn sync(
    backup: &Backup,
    profile: &SftpProfile,
    password: &[u8],
    gate: &Gate,
    progress: impl Fn(u64, u64, u64),
) -> sftp::Result<(Point, u64, u64)> {
    gate.check().map_err(|_| "REMOTE_INTERRUPTED")?;
    let mut transfer = sftp::Connection::open(profile, password)?;
    let point = SnapshotId::new();
    let local = gate.unpaced();
    let (stage, point) = prepare(backup, point, &local).map_err(|e| {
        sftp::code(
            &e,
            match e.kind() {
                io::ErrorKind::WouldBlock => "REMOTE_LOCAL_BUSY",
                io::ErrorKind::NotFound => "REMOTE_NO_COMPLETE_BACKUP",
                _ => "REMOTE_SNAPSHOT_FAILED",
            },
        )
    })?;
    transfer.namespace(&point.vault, true)?;
    let db = database::open(&stage.dir, false).map_err(|_| "REMOTE_CATALOG_OPEN_FAILED")?;
    let mut sent: u64 = 0;
    let mut objects_sent: u64 = 0;
    let mut done: u64 = 0;
    let mut failure = None;
    let id = point.point.to_string();
    progress(0, point.objects, 0);
    let result = objects_of(&db, |object| {
        let path = stage.dir.join("objects").join(&object.id);
        let (verified, hash) = backup
            .store
            .open_verified_ciphertext(&object, &path, &local)?;
        let published = transfer.publish(
            &format!("objects/{}", object.id),
            verified,
            object.physical,
            &hash,
            &id,
            gate,
        );
        match published {
            Ok(true) => {
                sent = sent.saturating_add(object.physical);
                objects_sent += 1;
            }
            Ok(false) => {}
            Err(reason) => {
                failure = Some(reason);
                return Err(io::Error::other(reason));
            }
        }
        done += 1;
        progress(done, point.objects, sent);
        Ok(())
    });
    result.map_err(|e| failure.unwrap_or_else(|| sftp::code(&e, "REMOTE_LOCAL_OBJECT_INVALID")))?;
    let file = filesystem::safe_file(&stage.dir.join(CATALOG_FILE))
        .map_err(|_| "REMOTE_CATALOG_OPEN_FAILED")?;
    if transfer.publish(
        &format!("points/{id}.cat"),
        file,
        point.catalog_bytes,
        &point.catalog_sha256,
        &id,
        gate,
    )? {
        sent = sent.saturating_add(point.catalog_bytes);
    }
    let commit = encode(&backup.store.keys, &point).map_err(|_| "REMOTE_COMMITMENT_FAILED")?;
    let hash = hex(&Sha256::digest(&commit));
    transfer.publish(
        &format!("points/{id}.commit"),
        &*commit,
        commit.len() as u64,
        &hash,
        &id,
        gate,
    )?;
    Ok((
        point,
        sent.saturating_add(commit.len() as u64),
        objects_sent,
    ))
}

pub fn list(
    backup: &Backup,
    profile: &SftpProfile,
    password: &[u8],
    page: &Page,
    gate: &Gate,
) -> sftp::Result<Value> {
    let limit = usize::from(page.limit.unwrap_or(24));
    if !(1..=64).contains(&limit) || page.offset > 10_000 {
        return Err("REMOTE_INVALID_PAGE");
    }
    let mut transfer = sftp::Connection::open(profile, password)?;
    transfer.namespace(&hex(&database::key_id(&backup.store.keys)), false)?;
    let end = page.offset as usize + limit + 1;
    let mut ids = std::collections::BinaryHeap::new();
    transfer.points(gate, |name, stat| {
        let Some(id) = name
            .strip_suffix(".commit")
            .filter(|name| name.parse::<SnapshotId>().is_ok())
        else {
            return;
        };
        if stat.is_file() {
            ids.push(std::cmp::Reverse(id.to_owned()));
            if ids.len() > end {
                ids.pop();
            }
        }
    })?;
    let mut values = Vec::new();
    let keys = &backup.store.keys;
    let has_next = ids.len() == end;
    for std::cmp::Reverse(id) in ids
        .into_sorted_vec()
        .into_iter()
        .skip(page.offset as usize)
        .take(limit)
    {
        gate.check().map_err(|_| "REMOTE_INTERRUPTED")?;
        let id: SnapshotId = id.parse().map_err(|_| "REMOTE_INVALID_POINT")?;
        let body = transfer.read_small(&format!("points/{id}.commit"), COMMIT_LIMIT);
        match body.ok().and_then(|body| decode(keys, &body, id).ok()) {
            Some(point) => values.push(json!({"point":point,"state":"authenticated_commitment"})),
            None => values.push(json!({"point":{"point":id},"state":"unverified"})),
        }
    }
    let next = has_next.then_some(page.offset + limit as u32);
    Ok(json!({"items":values,"next_offset":next}))
}

pub(super) struct Retrieval<'a> {
    pub point: SnapshotId,
    pub envelope: &'a Path,
    pub passphrase: &'a [u8],
    pub destination: &'a Path,
    pub directories: &'a [SavedDirectory],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RetrieveProgress {
    Catalog,
    Objects { verified: u64, total: u64 },
    Publishing,
}

pub(super) fn retrieve(
    profile: &SftpProfile,
    password: &[u8],
    request: Retrieval<'_>,
    stop: &Stop,
    mut report: impl FnMut(RetrieveProgress),
) -> io::Result<()> {
    let Retrieval {
        point,
        envelope,
        passphrase,
        destination,
        directories,
    } = request;
    if !destination.is_absolute()
        || destination
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if destination.exists() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    report(RetrieveProgress::Catalog);
    let source = file_key(envelope, passphrase)?;
    let keys = Keys::derive(&source);
    let mut transfer = sftp::Connection::open(profile, password).map_err(io::Error::other)?;
    transfer
        .namespace(&hex(&database::key_id(&keys)), false)
        .map_err(io::Error::other)?;
    let receipt = transfer
        .read_small(&format!("points/{point}.commit"), COMMIT_LIMIT)
        .map_err(io::Error::other)?;
    let receipt = decode(&keys, &receipt, point)?;
    let gate = Gate::new(stop.clone(), profile.bytes_per_second);
    let parent = destination.parent().ok_or(io::ErrorKind::InvalidInput)?;
    crate::settings::verify_components(parent)?;
    crate::backup::validate_location(destination, directories)?;
    let work = Stage::open(parent.join(format!(".fortress-restore-{point}")), false)?;
    let vault = work.dir.join("vault");
    let vault = protect_root(&vault, directories)?;
    filesystem::private_directory(&vault.join("objects"))?;
    filesystem::private_directory(&vault.join("staging"))?;
    let sealed = work.dir.join(CATALOG_FILE);
    let fetched = transfer
        .download(
            &format!("points/{point}.cat"),
            filesystem::create_file(&sealed)?,
            receipt.catalog_bytes,
            &gate,
        )
        .map_err(io::Error::other)?;
    if fetched != receipt.catalog_sha256 {
        return Err(invalid("remote catalog checksum"));
    }
    objects::open_catalog(
        &keys,
        filesystem::safe_file(&sealed)?,
        &mut filesystem::create_file(&vault.join("metadata.db"))?,
        &gate,
    )?;
    let db = database::open(&vault, true)?;
    if database::existing_key_id(&db)? != Some(database::key_id(&keys)) {
        return Err(invalid("remote vault identifier"));
    }
    verify_catalog(&db, &keys, &gate)?;
    let store = Store {
        root: vault.clone(),
        keys,
    };
    let mut verified = 0;
    report(RetrieveProgress::Objects {
        verified,
        total: receipt.objects,
    });
    let count = objects_of(&db, |object| {
        let path = store.path(&object.id)?;
        transfer
            .download(
                &format!("objects/{}", object.id),
                filesystem::create_file(&path)?,
                object.physical,
                &gate,
            )
            .map_err(io::Error::other)?;
        store.verify(&object, &gate)?;
        verified += 1;
        report(RetrieveProgress::Objects {
            verified,
            total: receipt.objects,
        });
        Ok(())
    })?;
    if count != receipt.objects {
        return Err(invalid("remote point object inventory"));
    }
    drop(db);
    objects::write_master(&vault, &source)?;
    // Publish the filled vault only after all encrypted objects and metadata were verified.
    if destination.exists() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    gate.check()?;
    report(RetrieveProgress::Publishing);
    filesystem::native::publish_directory(&vault, destination)?;
    Ok(())
}

fn file_key(path: &Path, passphrase: &[u8]) -> io::Result<zeroize::Zeroizing<[u8; 32]>> {
    let mut bytes = Vec::new();
    filesystem::safe_file(path)?
        .take(129)
        .read_to_end(&mut bytes)?;
    let key_id = bytes
        .get(8..40)
        .and_then(|value| value.try_into().ok())
        .ok_or_else(|| invalid("key envelope"))?;
    key_recovery::decode(key_id, &bytes, passphrase)
}

pub(super) fn relocate(
    source: &Path,
    destination: &Path,
    directories: &[SavedDirectory],
    stop: &Stop,
) -> io::Result<()> {
    if !source.is_absolute()
        || !destination.is_absolute()
        || source == destination
        || destination.exists()
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    crate::settings::verify_components(source)?;
    let source = fs::canonicalize(source)?;
    let parent = destination.parent().ok_or(io::ErrorKind::InvalidInput)?;
    crate::settings::verify_components(parent)?;
    let actual =
        fs::canonicalize(parent)?.join(destination.file_name().ok_or(io::ErrorKind::InvalidInput)?);
    if crate::settings::overlaps(&source, &actual) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    super::super::validate_location(&actual, directories)?;
    filesystem::native::ensure_local(parent)?;
    let _lock = super::super::lock_vault(&source)?;
    let key = objects::read_master(&source)?;
    let store = Store {
        root: source.clone(),
        keys: Keys::derive(&key),
    };
    let input = database::open(&source, false)?;
    if database::existing_key_id(&input)? != Some(database::key_id(&store.keys)) {
        return Err(invalid("local vault key"));
    }
    let active:bool=input.query_row("SELECT EXISTS(SELECT 1 FROM pending_operations)
        OR EXISTS(SELECT 1 FROM backup_jobs WHERE state IN ('pending','running'))
        OR EXISTS(SELECT 1 FROM recovery_jobs WHERE state IN ('planning','pending','preparing','in_progress','verifying','recovery_required'))",
        [], |row|row.get(0)).map_err(sql)?;
    if active {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    let (data, pages, page_size): (u64, u64, u64) = input
        .query_row(
            "SELECT coalesce((SELECT sum(physical) FROM storage_objects WHERE state='ready'),0),
        page_count,page_size FROM pragma_page_count(),pragma_page_size()",
            [],
            |row| {
                Ok((
                    database::natural(row, 0)?,
                    database::natural(row, 1)?,
                    database::natural(row, 2)?,
                ))
            },
        )
        .map_err(sql)?;
    if filesystem::native::available_bytes(parent)?
        < data.saturating_add(pages.saturating_mul(page_size))
    {
        return Err(io::ErrorKind::StorageFull.into());
    }
    let stage = Stage::open(
        parent.join(format!(".fortress-move-{}", SnapshotId::new())),
        false,
    )?;
    let vault = stage.dir.join("vault");
    let vault = protect_root(&vault, directories)?;
    filesystem::private_directory(&vault.join("objects"))?;
    filesystem::private_directory(&vault.join("staging"))?;
    let gate = Gate::new(stop.clone(), 0);
    let db = snapshot(&input, &vault.join("metadata.db"), &gate)?;
    verify_catalog(&db, &store.keys, &gate)?;
    let mut ready = db
        .prepare("SELECT id FROM storage_objects WHERE state='ready'")
        .map_err(sql)?;
    let mut rows = ready.query([]).map_err(sql)?;
    let copied = Store {
        root: vault.clone(),
        keys: Keys::derive(&key),
    };
    while let Some(row) = rows.next().map_err(sql)? {
        gate.check()?;
        let id: String = row.get(0).map_err(sql)?;
        let object = database::object(&db, &id)?;
        let mut output = filesystem::create_file(&copied.path(&id)?)?;
        sftp::copy_digest(
            filesystem::safe_file(&store.path(&id)?)?,
            &mut output,
            object.physical,
            &gate,
        )?;
        output.sync_all()?;
        drop(output);
        copied.verify(&object, &gate)?;
    }
    drop(rows);
    drop(ready);
    drop(db);
    objects::write_master(&vault, &key)?;
    let validation = database::open(&vault, true)?;
    database::validate_key(&validation, &copied.keys)?;
    drop(validation);
    gate.check()?;
    filesystem::native::publish_directory(&vault, &actual)
}
