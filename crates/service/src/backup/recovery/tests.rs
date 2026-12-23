use std::{
    fs, io,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

use fortress_core::{DirectoryId, SnapshotId};
use fortress_ipc::{
    BackupPolicy, ConflictPolicy, FileFilter, Page, RecoveryCommand, RestoreRequest, RestoreSource,
    SnapshotFilter,
};
use sha2::{Digest, Sha256};

use super::*;
use crate::backup::{
    engine::{Changes, Fault as CaptureFault},
    filesystem, key_recovery, maintenance, objects,
    tests::Harness,
};

fn backup(h: &mut Harness) -> SnapshotId {
    h.capture(
        &BackupPolicy::default(),
        Changes {
            full: true,
            ..Changes::default()
        },
        CaptureFault::None,
    )
    .1
    .unwrap();
    h.snapshot().parse().unwrap()
}

fn restore_source(snapshot: SnapshotId, paths: &[&str]) -> RestoreSource {
    RestoreSource::Snapshot {
        id: snapshot,
        paths: paths.iter().map(|path| path.to_string()).collect(),
    }
}

fn plan(h: &mut Harness, source: RestoreSource, policy: ConflictPolicy, into: Option<&str>) -> Job {
    let plan = planner::plan(
        &mut h.db,
        &h.store,
        std::slice::from_ref(&h.directory),
        &h.source.with_file_name("state"),
        RestoreRequest {
            source,
            destination: None,
            subdirectory: into.map(str::to_owned),
            policy,
            bytes_per_second: None,
        },
        None,
    )
    .unwrap();
    planner::load_job(&h.db, &plan).unwrap()
}

fn item(h: &Harness, plan: &Job) -> Item {
    planner::next_item(&h.db, &plan.id, -1).unwrap().unwrap()
}

fn execute(h: &Harness, plan: &Job) -> io::Result<()> {
    for index in 0.. {
        let Some(item) = planner::next_item(&h.db, &plan.id, index - 1)? else {
            break;
        };
        if item.state == "planned" {
            execute_item(&h.db, &h.store, plan, &item, &h.gate, Fault::None)?;
        }
    }
    Ok(())
}

#[test]
fn unfinished_background_plan_has_no_entries_and_is_interrupted_on_reopen() {
    let mut h = Harness::new();
    fs::write(h.source.join("archived.txt"), b"retained before planning").unwrap();
    let point = backup(&mut h);
    let state = h.source.with_file_name("state");
    let roots = std::slice::from_ref(&h.directory);
    let request = RestoreRequest {
        source: restore_source(point, &[]),
        destination: None,
        subdirectory: Some("unconfirmed".into()),
        policy: ConflictPolicy::FailOnConflict,
        bytes_per_second: None,
    };
    let job = planner::enqueue(
        &mut h.db,
        &h.store,
        roots,
        &state,
        &request,
        &Authority::Owner,
    )
    .unwrap();
    let rejected = Arc::new(AtomicBool::new(true));
    let gate = Gate::new(Stop::new().unwrap(), 0).cancellable(rejected);
    let error = planner::plan(
        &mut h.db,
        &h.store,
        roots,
        &state,
        request,
        Some(planner::Build {
            id: &job,
            gate: &gate,
            progress: &PlanningProgress::default(),
        }),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert!(planner::next_item(&h.db, &job, -1).unwrap().is_none());
    reconcile(&h.db, &h.store, roots, &h.gate).unwrap();
    let result = status(&h.db, &job, &Page::default()).unwrap();
    assert_eq!(result["job"]["state"], "interrupted");
    assert_eq!(result["job"]["message"], "SERVICE_INTERRUPTED");
    assert!(!h.source.join("unconfirmed").exists());
    assert_eq!(h.entries()[0].path, "archived.txt");
}

#[test]
fn recovery_totals_backfill_an_old_catalog_and_follow_durable_changes() {
    let mut h = Harness::new();
    let bytes = b"fixture payload";
    fs::write(h.source.join("archived.txt"), bytes).unwrap();
    let snapshot = backup(&mut h);
    let ready = plan(
        &mut h,
        restore_source(snapshot, &[]),
        ConflictPolicy::FailOnConflict,
        Some("output"),
    );
    let before = status(&h.db, &ready.id, &Page::default()).unwrap();
    assert_eq!(before["job"]["planned_files"], 1);
    assert_eq!(before["job"]["restored_files"], 0);
    h.db.execute_batch(
        "DROP TRIGGER recovery_totals_insert; DROP TRIGGER recovery_totals_update;
        DROP TRIGGER recovery_totals_delete; DROP TABLE recovery_totals;",
    )
    .unwrap();
    h.db = db::open(&h.store.root, true).unwrap();
    assert_eq!(status(&h.db, &ready.id, &Page::default()).unwrap(), before);
    execute(&h, &ready).unwrap();
    let completed = status(&h.db, &ready.id, &Page::default()).unwrap();
    assert_eq!(completed["job"]["restored_files"], 1);
    assert_eq!(completed["job"]["processed_entries"], 1);
    assert_eq!(completed["job"]["published_bytes"], bytes.len() as u64);
    assert_eq!(completed["job"]["processed_bytes"], bytes.len() as u64);
    h.db.execute("DELETE FROM recovery_entries WHERE job=?1", [&ready.id])
        .unwrap();
    let cleared = status(&h.db, &ready.id, &Page::default()).unwrap();
    assert_eq!(cleared["job"]["restored_files"], 0);
    assert_eq!(cleared["job"]["planned_files"], 0);
}

#[test]
fn path_decoder_rejects_ambiguous_or_out_of_scope_components() {
    for input in [
        "./note.txt",
        "../note.txt",
        "dir/../note.txt",
        "/note.txt",
        "dir//note.txt",
        "dir\\note.txt",
        "dir/\0note",
    ] {
        assert!(planner::relative(input).is_err());
    }
    assert!(planner::relative(&"x/".repeat(129)).is_err());
    assert!(planner::relative(&"x".repeat(16_385)).is_err());
    assert_eq!(
        planner::relative("архив/файл.txt").unwrap(),
        ["архив", "файл.txt"]
    );

    #[cfg(windows)]
    for name in [
        "name:content",
        "C:note.txt",
        "x?y",
        "file*",
        "name ",
        "name.",
        "NUL.txt",
        "COM¹.txt",
        "control\u{1f}",
    ] {
        assert!(planner::relative(name).is_err());
    }
    #[cfg(target_os = "linux")]
    assert_eq!(planner::relative("name:content").unwrap(), ["name:content"]);
}

#[test]
fn sealed_catalog_reader_rejects_mutation_and_truncation_in_a_private_fixture() {
    let h = Harness::new();
    let catalog = h.source.join("sample.cat");
    let plain = h.source.join("sample.db");
    let changed = h.source.join("damaged.cat");
    let target = h.source.join("unpublished.part");
    fs::write(&plain, b"synthetic catalog contents").unwrap();
    objects::seal_catalog(
        &h.store.keys,
        filesystem::safe_file(&plain).unwrap(),
        filesystem::create_file(&catalog).unwrap(),
        &h.gate,
    )
    .unwrap();
    let sealed = fs::read(&catalog).unwrap();
    let mut destination = filesystem::create_file(&target).unwrap();
    objects::open_catalog(
        &h.store.keys,
        filesystem::safe_file(&catalog).unwrap(),
        &mut destination,
        &h.gate,
    )
    .unwrap();
    drop(destination);
    assert_eq!(fs::read(&target).unwrap(), b"synthetic catalog contents");

    let reject = |bytes: &[u8]| {
        fs::write(&changed, bytes).unwrap();
        assert!(
            objects::open_catalog(
                &h.store.keys,
                filesystem::safe_file(&changed).unwrap(),
                &mut fs::File::options()
                    .write(true)
                    .truncate(true)
                    .open(&target)
                    .unwrap(),
                &h.gate,
            )
            .is_err()
        );
    };
    let mut mutated = sealed.clone();
    for (index, original) in sealed.iter().copied().enumerate() {
        mutated[index] ^= 1;
        reject(&mutated);
        mutated[index] = original;
        reject(&sealed[..index]);
    }
}

#[test]
fn browses_filters_pages_and_finds_deleted_history() {
    let mut h = Harness::new();
    directory_names(&h.db, std::slice::from_ref(&h.directory)).unwrap();
    fs::create_dir_all(h.source.join("nested/пусто")).unwrap();
    fs::write(h.source.join("nested/файл.txt"), b"before").unwrap();
    let first = backup(&mut h);
    fs::write(h.source.join("nested/файл.txt"), b"after").unwrap();
    let second = backup(&mut h);
    fs::remove_file(h.source.join("nested/файл.txt")).unwrap();
    let _third = backup(&mut h);
    let filter = SnapshotFilter {
        directory: Some(h.directory.id),
        state: Some("completed".into()),
        ascending: true,
        page: Page {
            offset: 0,
            limit: Some(1),
        },
        ..SnapshotFilter::default()
    };
    let list = browser::query(&h.db, &RecoveryCommand::Snapshots(filter)).unwrap();
    assert_eq!(list["items"][0]["id"], first.to_string());
    assert_eq!(list["items"][0]["directory_name"], "backup fixture");
    assert_eq!(list["next_offset"], 1);
    let result = browser::query(
        &h.db,
        &RecoveryCommand::Browse {
            id: second,
            parent: "nested".into(),
            page: Page::default(),
        },
    )
    .unwrap();
    assert_eq!(result["items"].as_array().unwrap().len(), 2);
    let empty = browser::query(
        &h.db,
        &RecoveryCommand::Browse {
            id: second,
            parent: "nested/пусто".into(),
            page: Page::default(),
        },
    )
    .unwrap();
    assert!(empty["items"].as_array().unwrap().is_empty());
    let matches = browser::query(
        &h.db,
        &RecoveryCommand::Search(FileFilter {
            contains: Some("файл".into()),
            ..FileFilter::default()
        }),
    )
    .unwrap();
    assert_eq!(matches["items"].as_array().unwrap().len(), 2);
    let id = matches["items"][0]["file_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let history = browser::query(
        &h.db,
        &RecoveryCommand::Versions {
            id,
            page: Page::default(),
        },
    )
    .unwrap();
    assert_eq!(history["items"].as_array().unwrap().len(), 2);
    let version = history["items"][1]["id"].as_str().unwrap().parse().unwrap();
    let refs = browser::query(
        &h.db,
        &RecoveryCommand::References {
            id: version,
            page: Page::default(),
        },
    )
    .unwrap();
    assert_eq!(refs["items"][0]["snapshot"], first.to_string());
    let job = plan(
        &mut h,
        RestoreSource::Version { id: version },
        ConflictPolicy::Skip,
        None,
    );
    execute(&h, &job).unwrap();
    assert_eq!(
        fs::read(h.source.join("nested/файл.txt")).unwrap(),
        b"before"
    );
}

#[test]
fn selective_and_full_restore_on_disk_preserves_unselected_and_newer_files() {
    let mut h = Harness::new();
    fs::create_dir_all(h.source.join("вложенный/empty")).unwrap();
    fs::write(h.source.join("вложенный/large"), vec![41; 8 * 1024 * 1024]).unwrap();
    fs::write(h.source.join("zero"), []).unwrap();
    fs::write(h.source.join("untouched"), b"original").unwrap();
    let snapshot = backup(&mut h);
    let hash = Sha256::digest(fs::read(h.source.join("вложенный/large")).unwrap());
    fs::remove_dir_all(h.source.join("вложенный")).unwrap();
    fs::remove_file(h.source.join("zero")).unwrap();
    fs::write(h.source.join("untouched"), b"changed").unwrap();
    fs::write(h.source.join("new"), b"newer").unwrap();
    let plan1 = plan(
        &mut h,
        restore_source(snapshot, &["вложенный", "zero"]),
        ConflictPolicy::Skip,
        None,
    );
    assert!(!h.source.join("zero").exists());
    execute(&h, &plan1).unwrap();
    assert_eq!(
        Sha256::digest(fs::read(h.source.join("вложенный/large")).unwrap()),
        hash
    );
    assert!(h.source.join("вложенный/empty").is_dir());
    assert_eq!(fs::metadata(h.source.join("zero")).unwrap().len(), 0);
    assert_eq!(fs::read(h.source.join("untouched")).unwrap(), b"changed");
    let everything = plan(
        &mut h,
        restore_source(snapshot, &[]),
        ConflictPolicy::Skip,
        Some("alternate"),
    );
    execute(&h, &everything).unwrap();
    assert!(h.source.join("alternate/вложенный/empty").is_dir());
    assert_eq!(
        fs::read(h.source.join("alternate/untouched")).unwrap(),
        b"original"
    );
    assert_eq!(fs::read(h.source.join("new")).unwrap(), b"newer");
}

#[test]
fn skip_rename_preserve_both_and_authorized_overwrite_save_original() {
    let mut h = Harness::new();
    fs::write(h.source.join("file"), b"saved").unwrap();
    let snapshot = backup(&mut h);
    fs::write(h.source.join("file"), b"later").unwrap();
    for policy in [
        ConflictPolicy::Skip,
        ConflictPolicy::FailOnConflict,
        ConflictPolicy::Rename,
        ConflictPolicy::PreserveBoth,
    ] {
        let job = plan(&mut h, restore_source(snapshot, &[]), policy, None);
        let stage = item(&h, &job);
        execute(&h, &job).unwrap();
        match policy {
            ConflictPolicy::Skip => assert_eq!(stage.state, "skipped"),
            ConflictPolicy::FailOnConflict => assert_eq!(stage.state, "conflict"),
            _ => assert_eq!(
                fs::read(h.source.join(stage.destination)).unwrap(),
                b"saved"
            ),
        }
        assert_eq!(fs::read(h.source.join("file")).unwrap(), b"later");
    }
    let overwrite = plan(
        &mut h,
        restore_source(snapshot, &[]),
        ConflictPolicy::Overwrite,
        None,
    );
    execute(&h, &overwrite).unwrap();
    assert_eq!(fs::read(h.source.join("file")).unwrap(), b"saved");
    let rollback = plan(
        &mut h,
        RestoreSource::Original {
            job: overwrite.id.parse().unwrap(),
            item: 0,
        },
        ConflictPolicy::Overwrite,
        None,
    );
    execute(&h, &rollback).unwrap();
    assert_eq!(fs::read(h.source.join("file")).unwrap(), b"later");
}

#[test]
fn overwrite_requires_an_original_and_unchanged_target() {
    let mut h = Harness::new();
    fs::write(h.source.join("file"), b"archive").unwrap();
    let snapshot = backup(&mut h);
    fs::write(h.source.join("file"), b"original").unwrap();
    let job = plan(
        &mut h,
        restore_source(snapshot, &[]),
        ConflictPolicy::Overwrite,
        None,
    );
    let policy = BackupPolicy {
        quota_bytes: db::used(&h.db).unwrap() + 1,
        ..BackupPolicy::default()
    };
    db::set_policy(&h.db, None, &policy).unwrap();
    assert_eq!(
        execute(&h, &job).unwrap_err().kind(),
        io::ErrorKind::StorageFull
    );
    assert_eq!(fs::read(h.source.join("file")).unwrap(), b"original");
    let job = plan(
        &mut h,
        restore_source(snapshot, &[]),
        ConflictPolicy::Overwrite,
        None,
    );
    fs::write(h.source.join("file"), b"updated by user following plan").unwrap();
    assert_eq!(
        execute(&h, &job).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(
        fs::read(h.source.join("file")).unwrap(),
        b"updated by user following plan"
    );
}

#[test]
fn corrupted_or_absent_payload_never_replaces_a_local_file() {
    let mut h = Harness::new();
    fs::write(h.source.join("file"), b"archive").unwrap();
    let snapshot = backup(&mut h);
    let reference = h.entries()[0].file.as_ref().unwrap().object.clone();
    let path = h.store.path(&reference).unwrap();
    fs::write(h.source.join("file"), b"live").unwrap();
    let mut bytes = fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 0x80;
    fs::write(&path, &bytes).unwrap();
    let corrupt = plan(
        &mut h,
        restore_source(snapshot, &[]),
        ConflictPolicy::Overwrite,
        None,
    );
    assert_eq!(
        execute(&h, &corrupt).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(fs::read(h.source.join("file")).unwrap(), b"live");
    fs::remove_file(path).unwrap();
    let absent = plan(
        &mut h,
        restore_source(snapshot, &[]),
        ConflictPolicy::Overwrite,
        None,
    );
    assert_eq!(item(&h, &absent).state, "unavailable");
}

#[test]
fn scope_and_substituted_parent_are_rejected() {
    let mut h = Harness::new();
    fs::create_dir(h.source.join("sub")).unwrap();
    fs::write(h.source.join("sub/file"), b"archive").unwrap();
    let snapshot = backup(&mut h);
    assert!(relative("../outside").is_err());
    assert!(relative("inside/../outside").is_err());
    assert!(relative("inside\\outside").is_err());
    assert!(
        planner::destination(
            std::slice::from_ref(&h.directory),
            DirectoryId::new(),
            Path::new("state"),
            &h.store.root
        )
        .is_err()
    );
    fs::remove_file(h.source.join("sub/file")).unwrap();
    let job = plan(
        &mut h,
        restore_source(snapshot, &["sub/file"]),
        ConflictPolicy::Skip,
        None,
    );
    fs::rename(h.source.join("sub"), h.source.join("moved")).unwrap();
    fs::create_dir(h.source.join("sub")).unwrap();
    assert_eq!(
        execute(&h, &job).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(!h.source.join("sub/file").exists());
}

#[test]
fn restores_a_long_unicode_path_and_readonly_metadata() {
    let mut h = Harness::new();
    let folder = [
        "каталог".repeat(7),
        "directory".repeat(7),
        "levels".repeat(10),
        "nested".repeat(9),
    ]
    .join("/");
    fs::create_dir_all(h.source.join(&folder)).unwrap();
    let name = format!("{folder}/{}-файл.txt", "very-long-name-".repeat(3));
    let source = h.source.join(&name);
    assert!(source.as_os_str().len() > 260);
    fs::write(&source, b"readonly content").unwrap();
    let writable = fs::metadata(&source).unwrap().permissions();
    let mut permissions = writable.clone();
    permissions.set_readonly(true);
    fs::set_permissions(&source, permissions).unwrap();
    let modified = fs::metadata(&source).unwrap().modified().unwrap();
    let snapshot = backup(&mut h);
    let job = plan(
        &mut h,
        restore_source(snapshot, &[&name]),
        ConflictPolicy::Skip,
        Some("other"),
    );
    execute(&h, &job).unwrap();
    let target = h.source.join("other").join(&name);
    let metadata = fs::metadata(&target).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"readonly content");
    assert!(metadata.permissions().readonly());
    assert_eq!(metadata.modified().unwrap(), modified);
    #[cfg(windows)]
    for path in [source, target] {
        fs::set_permissions(path, writable.clone()).unwrap();
    }
}

#[test]
fn metadata_migration_keeps_a_previous_store_identifier() {
    let h = Harness::new();
    let old = h.source.with_file_name("version-1-vault");
    filesystem::private_directory(&old).unwrap();
    objects::validate_layout(&old).unwrap();
    let store = objects::Store::open(old.clone()).unwrap();
    let version_one = rusqlite::Connection::open(old.join("metadata.db")).unwrap();
    version_one
        .execute_batch(include_str!("../schema.sql"))
        .unwrap();
    version_one
        .execute("INSERT INTO schema_migrations VALUES(1,1)", [])
        .unwrap();
    version_one.pragma_update(None, "user_version", 1).unwrap();
    db::validate_key(&version_one, &store.keys).unwrap();
    let saved = db::existing_key_id(&version_one).unwrap();
    drop(version_one);
    let migrated = db::open(&old, true).unwrap();
    assert_eq!(db::existing_key_id(&migrated).unwrap(), saved);
    assert_eq!(
        migrated
            .query_row("PRAGMA user_version", [], |row| row.get::<_, u32>(0))
            .unwrap(),
        4
    );
    assert_eq!(
        migrated
            .query_row("SELECT count(*) FROM schema_migrations", [], |row| row
                .get::<_, u32>(0))
            .unwrap(),
        4
    );
}

#[test]
fn plan_leases_protect_snapshot_during_prune() {
    let mut h = Harness::new();
    fs::write(h.source.join("file"), b"old").unwrap();
    let early = backup(&mut h);
    fs::write(h.source.join("file"), b"new").unwrap();
    backup(&mut h);
    let job = plan(
        &mut h,
        restore_source(early, &[]),
        ConflictPolicy::Rename,
        None,
    );
    let policy = BackupPolicy {
        keep_minimum: 1,
        keep_maximum: 1,
        ..BackupPolicy::default()
    };
    db::set_policy(&h.db, None, &policy).unwrap();
    assert!(
        maintenance::preview(&h.db).unwrap()["snapshots"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    execute(&h, &job).unwrap();
    finish(&h.db, &job.id, None, None).unwrap();
    assert_eq!(
        maintenance::preview(&h.db).unwrap()["snapshots"][0],
        early.to_string()
    );
}

#[test]
fn interrupted_staging_and_publication_are_reconciled_without_blind_rollback() {
    for fault in [
        Fault::Temporary,
        Fault::Original,
        Fault::BeforePublish,
        Fault::AfterPublish,
    ] {
        let mut h = Harness::new();
        fs::write(h.source.join("file"), b"archive").unwrap();
        let snapshot = backup(&mut h);
        fs::write(h.source.join("file"), b"live").unwrap();
        let job = plan(
            &mut h,
            restore_source(snapshot, &[]),
            ConflictPolicy::Overwrite,
            None,
        );
        assert_eq!(
            execute_item(&h.db, &h.store, &job, &item(&h, &job), &h.gate, fault)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        reconcile(&h.db, &h.store, std::slice::from_ref(&h.directory), &h.gate).unwrap();
        let after = status(&h.db, &job.id, &Page::default()).unwrap();
        if fault == Fault::AfterPublish {
            assert_eq!(after["job"]["state"], "completed");
            assert_eq!(fs::read(h.source.join("file")).unwrap(), b"archive");
        } else {
            assert_eq!(after["job"]["state"], "cancelled");
            assert_eq!(fs::read(h.source.join("file")).unwrap(), b"live");
        }
        assert!(!h.source.join(temporary_name(&job.id, 0)).exists());
    }
}

#[test]
fn cancellation_cleans_a_staged_file_without_writing_the_destination() {
    let mut h = Harness::new();
    fs::write(h.source.join("file"), vec![4; 1024 * 1024]).unwrap();
    let snapshot = backup(&mut h);
    fs::remove_file(h.source.join("file")).unwrap();
    let job = plan(
        &mut h,
        restore_source(snapshot, &[]),
        ConflictPolicy::Skip,
        None,
    );
    let gate = Gate::new(Stop::new().unwrap(), 0).cancellable(Arc::new(AtomicBool::new(true)));
    assert_eq!(
        execute_item(&h.db, &h.store, &job, &item(&h, &job), &gate, Fault::None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Interrupted
    );
    assert!(!h.source.join("file").exists());
    assert!(!h.source.join(temporary_name(&job.id, 0)).exists());
}

#[test]
fn portable_key_opens_a_copied_store_and_restores_verified_bytes() {
    let mut h = Harness::new();
    fs::write(h.source.join("file"), b"independent recovery fixture").unwrap();
    let snapshot = backup(&mut h);
    let id = db::existing_key_id(&h.db).unwrap().unwrap();
    let mut passphrase = zeroize::Zeroizing::new([0_u8; 32]);
    getrandom::fill(passphrase.as_mut()).unwrap();
    let cipher = key_recovery::export_key(&h.store.root, id, passphrase.as_ref()).unwrap();
    let copy = h.source.with_file_name("independent-vault");
    filesystem::private_directory(&copy).unwrap();
    objects::validate_layout(&copy).unwrap();
    h.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    fs::copy(h.store.root.join("metadata.db"), copy.join("metadata.db")).unwrap();
    for object in fs::read_dir(h.store.root.join("objects")).unwrap() {
        let object = object.unwrap();
        fs::copy(object.path(), copy.join("objects").join(object.file_name())).unwrap();
    }
    assert!(objects::Store::open(copy.clone()).is_err());
    assert!(key_recovery::import_key(&copy, id, &cipher, b"wrong recovery passphrase").is_err());
    let mut damaged = cipher;
    damaged[122] ^= 1;
    assert!(key_recovery::import_key(&copy, id, &damaged, passphrase.as_ref()).is_err());
    let mut excessive = cipher;
    excessive[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(key_recovery::import_key(&copy, id, &excessive, passphrase.as_ref()).is_err());
    assert!(key_recovery::import_key(&copy, [0; 32], &cipher, passphrase.as_ref()).is_err());
    assert!(!copy.join("master.key").exists());
    key_recovery::import_key(&copy, id, &cipher, passphrase.as_ref()).unwrap();
    let wrapped = fs::read(copy.join("master.key")).unwrap();
    assert!(key_recovery::import_key(&copy, id, &damaged, passphrase.as_ref()).is_err());
    assert_eq!(fs::read(copy.join("master.key")).unwrap(), wrapped);
    h.db = db::open(&copy, true).unwrap();
    h.store = objects::Store::open(copy).unwrap();
    db::validate_key(&h.db, &h.store.keys).unwrap();
    let expected = Sha256::digest(fs::read(h.source.join("file")).unwrap());
    fs::remove_file(h.source.join("file")).unwrap();
    let job = plan(
        &mut h,
        restore_source(snapshot, &[]),
        ConflictPolicy::Skip,
        None,
    );
    execute(&h, &job).unwrap();
    assert_eq!(
        Sha256::digest(fs::read(h.source.join("file")).unwrap()),
        expected
    );
}

#[test]
#[ignore = "Run individually in release to measure the Argon2id working set"]
fn profile_key_exports_and_imports() {
    let h = Harness::new();
    let target = h.source.with_file_name("profile-import");
    filesystem::private_directory(&target).unwrap();
    let id = db::existing_key_id(&h.db).unwrap().unwrap();
    let mut secret = zeroize::Zeroizing::new([0_u8; 32]);
    getrandom::fill(secret.as_mut()).unwrap();
    println!("KEY_PROFILE_READY");
    std::thread::sleep(Duration::from_millis(500));
    let start = std::time::Instant::now();
    let encoded = key_recovery::export_key(&h.store.root, id, secret.as_ref()).unwrap();
    println!(
        "KEY_PROFILE_EXPORT_MS={:.3}",
        start.elapsed().as_secs_f64() * 1000.0
    );
    let start = std::time::Instant::now();
    key_recovery::import_key(&target, id, &encoded, secret.as_ref()).unwrap();
    println!(
        "KEY_PROFILE_IMPORT_MS={:.3}",
        start.elapsed().as_secs_f64() * 1000.0
    );
    std::thread::sleep(Duration::from_millis(350));
}
