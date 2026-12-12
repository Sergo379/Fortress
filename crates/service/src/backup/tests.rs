use std::fs::{self as disk, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use fortress_core::{BackupJobId, DirectoryId};
use fortress_ipc::{BackupMode, BackupPolicy, DirectoryOptions, VerifyTarget};
use rusqlite::Connection;

use super::{
    database as db,
    engine::{self, Changes, Fault},
    event_due,
    filesystem::{self as fs, Gate},
    maintenance, objects, periodic_due,
};
use crate::{Stop, settings::SavedDirectory};

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("fortress-backup-test-{}", DirectoryId::new()));
        disk::create_dir(&root).unwrap();
        Self(root)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        if self.0.parent() == Some(std::env::temp_dir().as_path())
            && self
                .0
                .file_name()
                .is_some_and(|value| value.to_string_lossy().starts_with("fortress-backup-test-"))
        {
            let _ = disk::remove_dir_all(&self.0);
        }
    }
}

pub(super) struct Harness {
    pub db: Connection,
    pub store: objects::Store,
    pub source: PathBuf,
    pub directory: SavedDirectory,
    pub gate: Gate,
    _temp: Temp,
}

impl Harness {
    pub fn new() -> Self {
        let temp = Temp::new();
        let source = temp.0.join("source");
        let root = temp.0.join("vault");
        disk::create_dir(&source).unwrap();
        fs::private_directory(&root).unwrap();
        objects::validate_layout(&root).unwrap();
        let store = objects::Store::open(root).unwrap();
        let mut db = db::open(&store.root, true).unwrap();
        db::validate_key(&db, &store.keys).unwrap();
        let directory = SavedDirectory {
            id: DirectoryId::new(),
            options: DirectoryOptions {
                path: source.to_str().unwrap().to_owned(),
                name: "backup fixture".into(),
                recursive: true,
                exclusions: Vec::new(),
                profile: Default::default(),
                debounce_ms: 200,
            },
            paused: false,
        };
        db::sync_directories(&mut db, [directory.id]).unwrap();
        Self {
            db,
            store,
            source,
            directory,
            gate: Gate::new(Stop::new().unwrap(), 0),
            _temp: temp,
        }
    }

    pub fn capture(
        &mut self,
        policy: &BackupPolicy,
        changes: Changes,
        fault: Fault,
    ) -> (BackupJobId, io::Result<()>) {
        let job = BackupJobId::new();
        db::start_job(&self.db, job, Some(self.directory.id), "manual").unwrap();
        let result = engine::capture(
            &mut self.db,
            &self.store,
            &self.gate,
            engine::Request {
                directory: &self.directory,
                job,
                kind: "manual",
                changes,
                policy,
                fault,
            },
        );
        (job, result)
    }

    pub fn snapshot(&self) -> String {
        db::newest(&self.db, self.directory.id).unwrap().unwrap()
    }
    pub fn entries(&self) -> Vec<db::Entry> {
        db::load_manifest(&self.db, &self.store.keys, &self.snapshot()).unwrap()
    }

    fn count(&self, query: &str) -> u32 {
        self.db.query_row(query, [], |row| row.get(0)).unwrap()
    }
}

#[test]
fn unpublished_large_catalog_is_rejected_and_another_point_remains_readable() {
    let mut h = Harness::new();
    disk::write(h.source.join("preserved.txt"), b"original fixture").unwrap();
    h.capture(&BackupPolicy::default(), Changes::default(), Fault::None)
        .1
        .unwrap();
    let preserved = h.snapshot();
    let job = BackupJobId::new();
    db::start_job(&h.db, job, Some(h.directory.id), "manual").unwrap();
    let invalid = fortress_core::SnapshotId::new().to_string();
    h.db.execute(
        "INSERT INTO snapshots(id,directory_id,job_id,kind,state,created_utc_ms) VALUES(?1,?2,?3,'manual','running',0)",
        rusqlite::params![invalid, h.directory.id.to_string(), job.to_string()],
    ).unwrap();
    h.db.execute(
        "WITH RECURSIVE rows(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM rows WHERE n<?2)
         INSERT INTO snapshot_entries(snapshot_id,path) SELECT ?1,printf('fixture-%05d',n) FROM rows",
        rusqlite::params![invalid, 16_385],
    ).unwrap();
    assert_eq!(
        db::load_manifest(&h.db, &h.store.keys, &invalid)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    h.db.execute(
        "UPDATE snapshots SET state='completed',manifest=zeroblob(32) WHERE id=?1",
        [&invalid],
    )
    .unwrap();
    assert_eq!(
        db::load_manifest(&h.db, &h.store.keys, &invalid)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    h.db.execute("DELETE FROM snapshots WHERE id=?1", [&invalid])
        .unwrap();
    assert_eq!(h.snapshot(), preserved);
    assert_eq!(h.entries()[0].path, "preserved.txt");
}

#[test]
fn manifest_detects_a_missing_entry_and_sqlite_rejects_a_duplicate_path() {
    let mut h = Harness::new();
    disk::write(h.source.join("first.txt"), b"first").unwrap();
    disk::write(h.source.join("second.txt"), b"second").unwrap();
    h.capture(&BackupPolicy::default(), Changes::default(), Fault::None)
        .1
        .unwrap();
    let point = h.snapshot();
    let repeated =
        h.db.execute(
            "INSERT INTO snapshot_entries
        SELECT * FROM snapshot_entries WHERE snapshot_id=?1 AND path='first.txt'",
            [&point],
        )
        .unwrap_err();
    assert_eq!(
        repeated.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ConstraintViolation)
    );
    h.db.execute(
        "DELETE FROM snapshot_entries WHERE snapshot_id=?1 AND path='second.txt'",
        [&point],
    )
    .unwrap();
    let error = db::read_manifest(&h.db, &h.store.keys, &point, |_| Ok(())).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn initial_incremental_versions_renames_deletion_and_deduplication() {
    let mut h = Harness::new();
    disk::create_dir(h.source.join("папка")).unwrap();
    disk::create_dir(h.source.join("empty-directory")).unwrap();
    disk::write(h.source.join("папка/zero"), []).unwrap();
    disk::write(h.source.join("a"), b"original").unwrap();
    disk::write(h.source.join("b"), b"original").unwrap();
    h.capture(&BackupPolicy::default(), Changes::default(), Fault::None)
        .1
        .unwrap();
    let first = h.snapshot();
    let old_entries = h.entries();
    assert_eq!(old_entries.len(), 5);
    let old_a = old_entries
        .iter()
        .find(|item| item.path == "a")
        .unwrap()
        .file
        .as_ref()
        .unwrap();
    let old_b = old_entries
        .iter()
        .find(|item| item.path == "b")
        .unwrap()
        .file
        .as_ref()
        .unwrap();
    assert_eq!(old_a.object, old_b.object);
    assert_ne!(old_a.tracked, old_b.tracked);
    assert_eq!(h.count("SELECT count(*) FROM storage_objects"), 2);
    disk::rename(h.source.join("a"), h.source.join("moved")).unwrap();
    disk::remove_file(h.source.join("b")).unwrap();
    disk::write(h.source.join("moved"), b"changed").unwrap();
    h.capture(&BackupPolicy::default(), Changes::default(), Fault::None)
        .1
        .unwrap();
    assert_ne!(h.snapshot(), first);
    let entries = h.entries();
    assert!(
        !entries
            .iter()
            .any(|entry| entry.path == "b" || entry.path == "a")
    );
    let moved = entries
        .iter()
        .find(|entry| entry.path == "moved")
        .unwrap()
        .file
        .as_ref()
        .unwrap();
    assert_eq!(moved.tracked, old_a.tracked);
    assert_ne!(moved.version, old_a.version);
    assert_ne!(moved.object, old_a.object);
    assert_eq!(
        db::load_manifest(&h.db, &h.store.keys, &first).unwrap(),
        old_entries
    );
    let (job, result) = h.capture(&BackupPolicy::default(), Changes::default(), Fault::None);
    result.unwrap();
    assert_eq!(db::job_status(&h.db, job).unwrap()["state"], "unchanged");
}

#[test]
fn crash_between_files_and_sql_never_publishes_an_unfinished_snapshot() {
    for fault in [
        Fault::Staged,
        Fault::Registered,
        Fault::Published,
        Fault::BeforeCommit,
    ] {
        let mut h = Harness::new();
        disk::write(h.source.join("file"), b"first").unwrap();
        let (job, result) = h.capture(&BackupPolicy::default(), Changes::default(), fault);
        assert!(result.is_err(), "{fault:?}");
        assert!(db::newest(&h.db, h.directory.id).unwrap().is_none());
        h.db = db::open(&h.store.root, true).unwrap();
        let unknown = maintenance::recover(&mut h.db, &h.store, &h.gate).unwrap();
        assert_eq!(db::job_status(&h.db, job).unwrap()["state"], "interrupted");
        assert_eq!(h.count("SELECT count(*) FROM pending_operations"), 0);
        assert_eq!(unknown, u64::from(fault == Fault::Staged));
        h.capture(&BackupPolicy::default(), Changes::default(), Fault::None)
            .1
            .unwrap();
        assert_eq!(h.entries().len(), 1);
    }
}

#[test]
fn quota_error_preserves_the_previous_snapshot() {
    let mut h = Harness::new();
    disk::write(h.source.join("file"), b"before").unwrap();
    let mut policy = BackupPolicy::default();
    h.capture(&policy, Changes::default(), Fault::None)
        .1
        .unwrap();
    let snapshot = h.snapshot();
    policy.quota_bytes = db::used(&h.db).unwrap() + 1;
    disk::write(h.source.join("file"), b"after update").unwrap();
    let (_, result) = h.capture(&policy, Changes::default(), Fault::None);
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::StorageFull);
    assert_eq!(h.snapshot(), snapshot);
    assert_eq!(
        h.count("SELECT count(*) FROM storage_objects WHERE state='ready'"),
        1
    );
    assert_eq!(
        disk::read_dir(h.store.root.join("staging"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn prune_protects_pins_and_objects_shared_across_retained_versions() {
    let mut h = Harness::new();
    disk::write(h.source.join("file"), b"older unique").unwrap();
    let policy = BackupPolicy {
        keep_minimum: 1,
        keep_maximum: 1,
        ..BackupPolicy::default()
    };
    db::set_policy(&h.db, Some(h.directory.id), &policy).unwrap();
    h.capture(&policy, Changes::default(), Fault::None)
        .1
        .unwrap();
    let first = h.snapshot();
    db::pin(&h.db, first.parse().unwrap(), true).unwrap();
    disk::write(h.source.join("file"), b"new content shared").unwrap();
    disk::write(h.source.join("second"), b"new content shared").unwrap();
    h.capture(&policy, Changes::default(), Fault::None)
        .1
        .unwrap();
    let result = maintenance::prune(&mut h.db, &h.store, &h.gate, false).unwrap();
    assert_eq!(result["snapshots_removed"], 0);
    db::pin(&h.db, first.parse().unwrap(), false).unwrap();
    let preview = maintenance::preview(&h.db).unwrap();
    assert_eq!(preview["snapshots"][0], first);
    let result = maintenance::prune(&mut h.db, &h.store, &h.gate, false).unwrap();
    assert_eq!(result["snapshots_removed"], 1);
    assert_eq!(result["objects_removed"], 1);
    let files = h.entries();
    assert_eq!(
        files[0].file.as_ref().unwrap().object,
        files[1].file.as_ref().unwrap().object
    );
    assert_eq!(h.count("SELECT count(*) FROM storage_objects"), 1);
}

#[test]
fn integrity_marks_a_missing_object_and_damaged_manifest() {
    let mut h = Harness::new();
    disk::write(h.source.join("file"), b"before").unwrap();
    h.capture(&BackupPolicy::default(), Changes::default(), Fault::None)
        .1
        .unwrap();
    let snapshot: fortress_core::SnapshotId = h.snapshot().parse().unwrap();
    let entries = h.entries();
    let object_id = &entries[0].file.as_ref().unwrap().object;
    disk::remove_file(h.store.path(object_id).unwrap()).unwrap();
    let job = BackupJobId::new();
    db::start_job(&h.db, job, None, "verify").unwrap();
    maintenance::verify(
        &h.db,
        &h.store,
        job,
        VerifyTarget::Snapshot(snapshot),
        &h.gate,
    )
    .unwrap();
    assert_eq!(
        maintenance::check_summary(&h.db).unwrap().unwrap()["missing"],
        1
    );
    assert_eq!(
        db::snap_status(&h.db, snapshot).unwrap()["integrity"],
        "damaged"
    );
    h.db.execute("UPDATE snapshot_entries SET path='changed'", [])
        .unwrap();
    assert!(db::load_manifest(&h.db, &h.store.keys, &snapshot.to_string()).is_err());
}

#[test]
fn corrupted_cipher_frames_and_truncation_are_rejected() {
    let mut h = Harness::new();
    let data: Vec<u8> = (0..200_000).map(|index| (index % 251) as u8).collect();
    disk::write(h.source.join("binary"), &data).unwrap();
    h.capture(
        &BackupPolicy {
            compression_level: 0,
            ..Default::default()
        },
        Changes::default(),
        Fault::None,
    )
    .1
    .unwrap();
    let entries = h.entries();
    let object = db::object(&h.db, &entries[0].file.as_ref().unwrap().object).unwrap();
    h.store.verify(&object, &h.gate).unwrap();
    let path = h.store.path(&object.id).unwrap();
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut byte = [0];
    file.seek(SeekFrom::Start(65_600)).unwrap();
    file.read_exact(&mut byte).unwrap();
    byte[0] ^= 0xa5;
    file.seek(SeekFrom::Start(65_600)).unwrap();
    file.write_all(&byte).unwrap();
    assert!(h.store.verify(&object, &h.gate).is_err());
    file.set_len(object.physical - 1).unwrap();
    assert!(h.store.verify(&object, &h.gate).is_err());
}

#[test]
fn event_debounce_is_capped_and_periodic_timing_is_utc() {
    let t = Instant::now();
    let p = BackupPolicy {
        mode: BackupMode::Scheduled,
        utc_minute: 120,
        ..Default::default()
    };
    assert_eq!(
        event_due(t, t + Duration::from_secs(10), &p),
        t + Duration::from_secs(15)
    );
    assert_eq!(
        event_due(t, t + Duration::from_secs(90), &p),
        t + Duration::from_secs(60)
    );
    assert_eq!(periodic_due(7_200_001, 0, &p), Some(7_200_000));
    assert_eq!(periodic_due(7_200_001, 7_200_000, &p), Some(93_600_000));
}

#[test]
fn overlapping_storage_is_rejected_without_creating_files() {
    let h = Harness::new();
    let nested = h.source.join("must-not-exist");
    assert!(super::protect_root(&nested, std::slice::from_ref(&h.directory)).is_err());
    assert!(!nested.exists());
}

#[test]
fn streaming_restore_compares_the_original_and_rejects_a_wrong_key() {
    let mut h = Harness::new();
    let large = h.source.join("large");
    let mut file = disk::File::create(&large).unwrap();
    for index in 0..128_u8 {
        file.write_all(&[index; 65_536]).unwrap();
    }
    drop(file);
    h.capture(&BackupPolicy::default(), Changes::default(), Fault::None)
        .1
        .unwrap();
    let entries = h.entries();
    let object = db::object(&h.db, &entries[0].file.as_ref().unwrap().object).unwrap();
    assert_eq!(object.length, 8 * 1024 * 1024);
    assert!(object.physical < object.length);
    let input = h.store.path(&object.id).unwrap();
    let restored = h._temp.0.join("restored");
    h.store
        .verify_at(
            &object,
            &input,
            disk::File::create(&restored).unwrap(),
            &h.gate,
        )
        .unwrap();
    let compare = |path| {
        use sha2::{Digest, Sha256};
        let mut bytes = disk::File::open(path).unwrap();
        let mut hash = Sha256::new();
        let mut chunk = [0; 65_536];
        loop {
            let count = bytes.read(&mut chunk).unwrap();
            if count == 0 {
                break;
            }
            hash.update(&chunk[..count]);
        }
        hash.finalize()
    };
    assert_eq!(compare(large), compare(restored));
    let wrong = objects::Store {
        root: h.store.root.clone(),
        keys: objects::Keys::derive(&[0xaa; 32]),
    };
    assert!(wrong.verify(&object, &h.gate).is_err());
    assert!(db::validate_key(&h.db, &wrong.keys).is_err());
}

#[test]
fn changing_a_file_during_capture_is_detected() {
    let h = Harness::new();
    let path = h.source.join("file");
    disk::write(&path, b"first").unwrap();
    let root = disk::canonicalize(&h.source).unwrap();
    let mut source = fs::native::read_source(&root, std::path::Path::new("file")).unwrap();
    let mark = fs::mark(&source).unwrap();
    let mut object = h.store.inventory(&mut source, &mark, 0, &h.gate).unwrap();
    disk::write(&path, b"second version").unwrap();
    let error = h
        .store
        .stage(&mut source, &mark, &mut object, &h.gate, None)
        .unwrap_err();
    assert!(matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::InvalidData
    ));
    assert!(!h.store.staged(&object.id).unwrap().exists());
}

#[test]
fn header_and_segment_reordering_are_rejected_and_object_ids_do_not_repeat() {
    let mut h = Harness::new();
    let file = h.source.join("f");
    disk::write(file, [0x45; 140_000]).unwrap();
    h.capture(
        &BackupPolicy {
            compression_level: 0,
            ..Default::default()
        },
        Changes::default(),
        Fault::None,
    )
    .1
    .unwrap();
    let contents = h.entries();
    let object = db::object(&h.db, &contents[0].file.as_ref().unwrap().object).unwrap();
    let path = h.store.path(&object.id).unwrap();
    let original = disk::read(&path).unwrap();
    let mut reordered = original.clone();
    const FRAME: usize = 65_536 + 16 + 4;
    let head = 49;
    reordered[head..head + FRAME].copy_from_slice(&original[head + FRAME..head + 2 * FRAME]);
    reordered[head + FRAME..head + 2 * FRAME].copy_from_slice(&original[head..head + FRAME]);
    disk::write(&path, &reordered).unwrap();
    assert!(h.store.verify(&object, &h.gate).is_err());
    let mut changed = original;
    changed[48] = 1;
    disk::write(&path, changed).unwrap();
    assert!(h.store.verify(&object, &h.gate).is_err());

    let root = disk::canonicalize(&h.source).unwrap();
    let mut source = fs::native::read_source(&root, std::path::Path::new("f")).unwrap();
    let mark = fs::mark(&source).unwrap();
    let mut ids = std::collections::HashSet::new();
    for _ in 0..24 {
        source.rewind().unwrap();
        let object = h.store.inventory(&mut source, &mark, 0, &h.gate).unwrap();
        assert!(ids.insert(object.id));
    }
}

#[cfg(windows)]
#[test]
fn sharing_violation_creates_a_partial_snapshot_and_keeps_other_files() {
    use std::os::windows::fs::OpenOptionsExt;
    let mut h = Harness::new();
    disk::write(h.source.join("available"), b"hello").unwrap();
    let locked = h.source.join("exclusive");
    disk::write(&locked, b"not readable while held").unwrap();
    let _exclusive = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(locked)
        .unwrap();
    let (job, result) = h.capture(&BackupPolicy::default(), Changes::default(), Fault::None);
    result.unwrap();
    assert_eq!(db::job_status(&h.db, job).unwrap()["state"], "partial");
    assert_eq!(h.entries().len(), 1);
    assert_eq!(h.entries()[0].path, "available");
}

#[test]
fn recreating_the_same_path_keeps_the_deleted_files_track() {
    let mut h = Harness::new();
    let path = h.source.join("recreated");
    disk::write(&path, b"old").unwrap();
    h.capture(&BackupPolicy::default(), Changes::default(), Fault::None)
        .1
        .unwrap();
    let first = h.snapshot();
    let old = h.entries()[0].file.as_ref().unwrap().tracked.clone();
    disk::remove_file(&path).unwrap();
    disk::write(path, b"new").unwrap();
    let mut changes = Changes::default();
    changes.removed.insert("recreated".to_owned());
    h.capture(&BackupPolicy::default(), changes, Fault::None)
        .1
        .unwrap();
    assert_ne!(h.entries()[0].file.as_ref().unwrap().tracked, old);
    assert!(db::load_manifest(&h.db, &h.store.keys, &first).is_ok());
}

#[test]
fn interrupted_gc_is_idempotent_on_either_side_of_file_removal() {
    for already_removed in [false, true] {
        let mut h = Harness::new();
        disk::write(h.source.join("f"), b"garbage").unwrap();
        h.capture(&BackupPolicy::default(), Changes::default(), Fault::None)
            .1
            .unwrap();
        let identity = h.entries()[0].file.as_ref().unwrap().object.clone();
        let tx = h.db.transaction().unwrap();
        tx.execute("DELETE FROM snapshots", []).unwrap();
        tx.execute("DELETE FROM file_versions", []).unwrap();
        tx.execute(
            "UPDATE storage_objects SET state='deleting' WHERE id=?1",
            [&identity],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO pending_operations VALUES(?1,NULL,'delete')",
            [&identity],
        )
        .unwrap();
        tx.commit().unwrap();
        let path = h.store.path(&identity).unwrap();
        if already_removed {
            disk::remove_file(&path).unwrap();
        }
        maintenance::recover(&mut h.db, &h.store, &h.gate).unwrap();
        assert!(!path.exists());
        assert_eq!(h.count("SELECT count(*) FROM storage_objects"), 0);
        assert_eq!(h.count("SELECT count(*) FROM pending_operations"), 0);
    }
}

#[test]
fn a_missing_reused_object_is_recreated_without_rewriting_its_old_reference() {
    let mut h = Harness::new();
    disk::write(h.source.join("unchanged"), b"same source").unwrap();
    h.capture(&BackupPolicy::default(), Changes::default(), Fault::None)
        .1
        .unwrap();
    let before: fortress_core::SnapshotId = h.snapshot().parse().unwrap();
    let missing = h.entries()[0].file.as_ref().unwrap().object.clone();
    disk::remove_file(h.store.path(&missing).unwrap()).unwrap();
    h.capture(&BackupPolicy::default(), Changes::default(), Fault::None)
        .1
        .unwrap();
    let entries = h.entries();
    let replacement = &entries[0].file.as_ref().unwrap().object;
    assert_ne!(*replacement, missing);
    h.store
        .verify(&db::object(&h.db, replacement).unwrap(), &h.gate)
        .unwrap();
    assert_eq!(
        db::snap_status(&h.db, before).unwrap()["integrity"],
        "damaged"
    );
}
