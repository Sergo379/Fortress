use super::*;
use crate::backup::{
    engine::{Changes, Fault},
    key_recovery, objects,
    tests::Harness,
};
use fortress_core::DirectoryId;
use fortress_ipc::{BackupPolicy, ConflictPolicy, RecoveryCommand, RestoreRequest, RestoreSource};
use sha2::{Digest, Sha256};
use std::{fs, thread};

#[derive(Deserialize)]
struct TestAccount {
    profile: SftpProfile,
    password: fortress_ipc::Password,
}

#[test]
#[ignore = "requires the isolated SFTP fixture started by scripts/test-sftp-fixture.py"]
fn remote_sftp_incremental_then_independent_recovery() {
    sftp_round_trip(0);
}

#[test]
#[ignore = "100,000-file loopback SFTP replica with incremental upload and independent recovery"]
fn stage92_large_sftp_catalog() {
    sftp_round_trip(99_998);
}

fn sftp_round_trip(extra: usize) {
    let file = std::env::var_os("FORTRESS_SFTP_TEST_FIXTURE").expect("loopback SFTP fixture path");
    let account: TestAccount = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(account.profile.host, "127.0.0.1");
    sftp::Connection::open(&account.profile, account.password.bytes())
        .expect("pinned loopback connection");
    assert_eq!(
        sftp::Connection::open(&account.profile, b"incorrect").err(),
        Some("REMOTE_AUTHENTICATION_FAILED")
    );
    let mut wrong = account.profile.clone();
    wrong.host_key_sha256 = "00".repeat(32);
    assert_eq!(
        sftp::Connection::open(&wrong, account.password.bytes()).err(),
        Some("REMOTE_HOST_KEY_MISMATCH")
    );

    let mut h = Harness::new();
    fs::write(h.source.join("selected.txt"), b"fortress receipt one").unwrap();
    fs::write(h.source.join("neighbour.txt"), b"neighbour unaffected").unwrap();
    for index in 0..extra {
        fs::write(
            h.source.join(format!("f{index:06}.txt")),
            b"shared remote fixture",
        )
        .unwrap();
    }
    let policy = BackupPolicy::default();
    h.capture(&policy, Changes::default(), Fault::None)
        .1
        .unwrap();
    let stop = Stop::new().unwrap();
    let backup = Backup::open(&h.store.root, std::slice::from_ref(&h.directory), &stop).unwrap();
    let gate = Gate::new(stop.clone(), 0);
    let start = Instant::now();
    let (_, full_bytes, initial) = replica::sync(
        &backup,
        &account.profile,
        account.password.bytes(),
        &gate,
        |_, _, _| {},
    )
    .unwrap();
    let initial_ms = start.elapsed().as_millis();
    assert_eq!(initial, if extra == 0 { 2 } else { 3 });
    let original = b"fortress second version";
    fs::write(h.source.join("selected.txt"), original).unwrap();
    h.capture(&policy, Changes::default(), Fault::None)
        .1
        .unwrap();
    let source: SnapshotId = h.snapshot().parse().unwrap();
    let start = Instant::now();
    let (receipt, delta_bytes, uploaded) = replica::sync(
        &backup,
        &account.profile,
        account.password.bytes(),
        &gate,
        |_, _, _| {},
    )
    .unwrap();
    let delta_ms = start.elapsed().as_millis();
    assert_eq!(uploaded, 1);
    let artifacts = Path::new(&file)
        .parent()
        .unwrap()
        .join("sftp-root/replicas")
        .join(&receipt.vault);
    let incomplete = SnapshotId::new();
    fs::write(
        artifacts.join("points").join(format!("{incomplete}.cat")),
        b"incomplete",
    )
    .unwrap();
    let points = replica::list(
        &backup,
        &account.profile,
        account.password.bytes(),
        &Page::default(),
        &gate,
    )
    .unwrap();
    assert_eq!(points["items"].as_array().unwrap().len(), 2);
    assert!(
        points["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["state"] == "authenticated_commitment")
    );

    let passphrase = Zeroizing::new(format!("Recovery fixture only {}", DirectoryId::new()));
    let envelope = h.source.parent().unwrap().join("fixture.fortress-key");
    let key = key_recovery::export_key(
        &h.store.root,
        crate::backup::database::key_id(&h.store.keys),
        passphrase.as_bytes(),
    )
    .unwrap();
    std::io::Write::write_all(&mut filesystem::create_file(&envelope).unwrap(), &key).unwrap();
    let new_root = h.source.parent().unwrap().join("independent-vault");
    let new_destination = h.source.parent().unwrap().join("destination");
    fs::create_dir(&new_destination).unwrap();
    fs::write(
        new_destination.join("neighbour.txt"),
        b"keep this existing file",
    )
    .unwrap();
    let mut directory = h.directory.clone();
    directory.id = DirectoryId::new();
    directory.options.path = new_destination.to_string_lossy().into_owned();
    let before = Instant::now();
    let mut progress = Vec::new();
    replica::retrieve(
        &account.profile,
        account.password.bytes(),
        replica::Retrieval {
            point: receipt.point,
            envelope: &envelope,
            passphrase: passphrase.as_bytes(),
            destination: &new_root,
            directories: std::slice::from_ref(&directory),
        },
        &stop,
        |update| progress.push(update),
    )
    .unwrap();
    assert_eq!(progress.first(), Some(&replica::RetrieveProgress::Catalog));
    assert_eq!(
        progress.last(),
        Some(&replica::RetrieveProgress::Publishing)
    );
    assert!(progress.contains(&replica::RetrieveProgress::Objects {
        verified: receipt.objects,
        total: receipt.objects,
    }));
    let retrieve_ms = before.elapsed().as_millis();
    let downloaded = crate::backup::database::open(&new_root, false).unwrap();
    let entries: i64 = downloaded
        .query_row(
            "SELECT count(*) FROM snapshot_entries WHERE snapshot_id=?1",
            [source.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(entries, extra as i64 + 2);
    drop(downloaded);
    let independent_stop = Stop::new().unwrap();
    let fresh = Backup::open(
        &new_root,
        std::slice::from_ref(&directory),
        &independent_stop,
    )
    .unwrap();
    let state = h.source.parent().unwrap().join("destination-state");
    fs::create_dir(&state).unwrap();
    let journal = Journal::open(&state).unwrap();
    let response = fresh
        .recovery_command(
            RecoveryCommand::Plan(RestoreRequest {
                source: RestoreSource::Snapshot {
                    id: source,
                    paths: vec!["selected.txt".into()],
                },
                destination: Some(directory.id),
                subdirectory: None,
                policy: ConflictPolicy::Skip,
                bytes_per_second: None,
            }),
            true,
            &state,
        )
        .unwrap();
    let Payload::Backup(response) = response else {
        panic!("restore plan")
    };
    let job = response["job"]["id"].as_str().unwrap().parse().unwrap();
    let complete = thread::scope(|threads| {
        let thread = threads.spawn(|| fresh.run_recovery(&state, &independent_stop, &journal));
        let end = Instant::now() + Duration::from_secs(15);
        let mut started = false;
        let completed = loop {
            let response = fresh.recovery_command(
                RecoveryCommand::Status {
                    job,
                    page: Page::default(),
                },
                true,
                &state,
            );
            if let Ok(Payload::Backup(data)) = response {
                if data["job"]["state"] == "completed" {
                    break true;
                }
                if !started && data["job"]["state"] == "planned" {
                    started = fresh
                        .recovery_command(RecoveryCommand::Start { plan: job }, true, &state)
                        .is_ok();
                }
            }
            if Instant::now() >= end {
                break false;
            }
            thread::sleep(Duration::from_millis(100));
        };
        independent_stop.signal();
        fresh.recovery.notify();
        thread.join().unwrap().unwrap();
        completed
    });
    assert!(complete);
    let restored = fs::read(new_destination.join("selected.txt")).unwrap();
    let digest = Sha256::digest(&restored);
    assert_eq!(digest, Sha256::digest(original));
    assert_eq!(
        fs::read(new_destination.join("neighbour.txt")).unwrap(),
        b"keep this existing file"
    );
    let objects = artifacts.join("objects");
    let catalog = artifacts
        .join("points")
        .join(format!("{}.cat", receipt.point));
    let mut encrypted = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&catalog)
        .unwrap();
    use std::io::{Read, Seek, SeekFrom, Write};
    let offset = encrypted.seek(SeekFrom::End(-1)).unwrap();
    let mut tail = [0];
    encrypted.read_exact(&mut tail).unwrap();
    encrypted.seek(SeekFrom::Start(offset)).unwrap();
    encrypted.write_all(&[tail[0] ^ 1]).unwrap();
    let rejected = h.source.parent().unwrap().join("rejected-vault");
    let try_retrieve = || {
        replica::retrieve(
            &account.profile,
            account.password.bytes(),
            replica::Retrieval {
                point: receipt.point,
                envelope: &envelope,
                passphrase: passphrase.as_bytes(),
                destination: &rejected,
                directories: std::slice::from_ref(&directory),
            },
            &stop,
            |_| {},
        )
    };
    assert!(try_retrieve().is_err());
    assert!(!rejected.exists());
    encrypted.seek(SeekFrom::Start(offset)).unwrap();
    encrypted.write_all(&tail).unwrap();
    drop(encrypted);
    let first = fs::read_dir(&objects)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let hidden = artifacts.join("temporarily-absent-object");
    fs::rename(&first, &hidden).unwrap();
    assert!(try_retrieve().is_err());
    assert!(!rejected.exists());
    fs::rename(&hidden, &first).unwrap();
    for object in fs::read_dir(objects).unwrap() {
        fs::write(object.unwrap().path(), b"tampered ciphertext").unwrap();
    }
    assert!(try_retrieve().is_err());
    assert!(!rejected.exists());
    println!(
        "initial_objects={initial} initial_bytes={full_bytes} initial_ms={initial_ms} incremental_objects={uploaded} incremental_bytes={delta_bytes} incremental_ms={delta_ms} retrieve_ms={retrieve_ms} sha256={}",
        objects::hex(&digest)
    );
}

#[test]
#[ignore = "requires the isolated SFTP fixture started by scripts/test-sftp-fixture.py"]
fn remote_queue_persists_and_retries_after_disk_full_and_disconnect() {
    let file = std::env::var_os("FORTRESS_SFTP_TEST_FIXTURE").expect("loopback SFTP fixture path");
    let account: TestAccount = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(account.profile.host, "127.0.0.1");
    let mut h = Harness::new();
    let policy = BackupPolicy::default();
    h.capture(&policy, Changes::default(), Fault::None)
        .1
        .unwrap();
    let stop = Stop::new().unwrap();
    let backup = Backup::open(&h.store.root, std::slice::from_ref(&h.directory), &stop).unwrap();
    let state = h.source.parent().unwrap().join("queue-state");
    fs::create_dir(&state).unwrap();
    let journal = Journal::open(&state).unwrap();
    let vault = objects::hex(&crate::backup::database::key_id(&backup.store.keys));
    let fixture = Path::new(&file).parent().unwrap();
    let fault = fixture.join(format!("fault-{vault}"));
    let points = fixture
        .join("sftp-root/replicas")
        .join(&vault)
        .join("points");
    let commits = || {
        fs::read_dir(&points)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|ext| ext == "commit")
            })
            .count()
    };
    let details = |remote: &Remote| {
        let Payload::Admin(data) = remote
            .handle(RemoteCommand::Details, None, &journal)
            .unwrap()
        else {
            panic!("missing remote state")
        };
        data
    };
    let wait = |remote: &Remote, predicate: &dyn Fn(&Value) -> bool| {
        let deadline = Instant::now() + Duration::from_secs(35);
        loop {
            let state = details(remote);
            if predicate(&state) {
                return state;
            }
            if Instant::now() >= deadline {
                remote.close();
                panic!("remote job did not reach expected state: {state}");
            }
            thread::sleep(Duration::from_millis(30));
        }
    };
    let remote = Remote::open(&state).unwrap();
    remote
        .handle(
            RemoteCommand::Configure {
                expected: 0,
                profile: Box::new(account.profile.clone()),
                password: Some(account.password),
            },
            Some(&backup),
            &journal,
        )
        .unwrap();
    fs::write(&fault, "full").unwrap();
    remote.handle(RemoteCommand::Sync, None, &journal).unwrap();
    let next = thread::scope(|threads| {
        let worker = threads.spawn(|| remote.run(&backup, &stop, &journal));
        let failed = wait(&remote, &|data| data["state"] == "retry_wait");
        remote.close();
        worker.join().unwrap().unwrap();
        assert_eq!(failed["last_error"], "REMOTE_STORAGE_FULL");
        assert_eq!(commits(), 0);
        failed["next_attempt_utc_ms"].clone()
    });
    drop(remote);
    let remote = Remote::open(&state).unwrap();
    assert_eq!(details(&remote)["next_attempt_utc_ms"], next);
    assert!(details(&remote)["profile"].is_object());
    assert!(details(&remote).get("password").is_none());
    remote.handle(RemoteCommand::Sync, None, &journal).unwrap();
    assert_eq!(details(&remote)["next_attempt_utc_ms"], next);
    fs::write(&fault, "drop").unwrap();
    thread::scope(|threads| {
        let worker = threads.spawn(|| remote.run(&backup, &stop, &journal));
        let failed = wait(&remote, &|data| {
            data["state"] == "retry_wait" && data["errors"] == 2
        });
        let no_commit = commits() == 0;
        let local = h.capture(&policy, Changes::default(), Fault::None).1;
        fs::remove_file(&fault).unwrap();
        let completed = wait(&remote, &|data| data["state"] == "completed");
        remote.close();
        worker.join().unwrap().unwrap();
        assert!(no_commit);
        local.unwrap();
        assert!(failed["next_attempt_utc_ms"].as_i64().unwrap() > next.as_i64().unwrap());
        assert_eq!(completed["errors"], 0);
        assert!(completed["last_point"].is_object());
        assert_eq!(commits(), 1);
        println!(
            "sftp_full=REMOTE_STORAGE_FULL, sftp_disconnect={}, committed_points={}",
            failed["last_error"],
            commits()
        );
    });
}

#[test]
fn offline_vault_relocation_preserves_source_and_verifies_contents() {
    let mut h = Harness::new();
    fs::write(h.source.join("archive.txt"), b"relocation fixture").unwrap();
    h.capture(&BackupPolicy::default(), Changes::default(), Fault::None)
        .1
        .unwrap();
    let expected = h.entries()[0].file.as_ref().unwrap().object.clone();
    let destination = h.source.parent().unwrap().join("new-vault");
    let stop = Stop::new().unwrap();
    replica::relocate(
        &h.store.root,
        &destination,
        std::slice::from_ref(&h.directory),
        &stop,
    )
    .unwrap();
    assert!(h.store.path(&expected).unwrap().is_file());
    let copied = Backup::open(&destination, std::slice::from_ref(&h.directory), &stop).unwrap();
    let db = copied.db.lock().unwrap();
    let object = crate::backup::database::object(&db, &expected).unwrap();
    let mut restored = Vec::new();
    copied
        .store
        .restore(&object, &mut restored, &h.gate)
        .unwrap();
    assert_eq!(
        Sha256::digest(&restored),
        Sha256::digest(b"relocation fixture")
    );
    let target = h.source.parent().unwrap().join("interrupted-vault");
    stop.signal();
    assert!(replica::relocate(&h.store.root, &target, &[], &stop).is_err());
    assert!(!target.exists());
}
