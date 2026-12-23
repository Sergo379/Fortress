#![cfg(any(windows, target_os = "linux"))]
#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
#[cfg(windows)]
use std::io::Read;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command as Process, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use fortress_core::{DirectoryId, MonitoringState, ProtectionProfile, ServiceState};
use fortress_ipc::{
    AdminCommand, Client, Command, DirectoryOptions, DirectoryStatus, Password, Payload, Request,
};

#[cfg(windows)]
#[path = "lifecycle/profile.rs"]
mod profile;

struct Fixture {
    root: PathBuf,
    endpoint: String,
    password: Password,
}

#[cfg(windows)]
#[test]
#[ignore = "writes and verifies isolated Windows recovery copies"]
fn stage95_native_damaged_copy_preserves_the_original() {
    use fortress_ipc::{
        BackupCommand, ConflictPolicy, DamageCondition, Page, RecoveryCommand, RecoveryMode,
        RestoreRequest, RestoreSource, RiskCommand,
    };
    use sha2::{Digest, Sha256};
    use std::os::windows::fs::OpenOptionsExt;

    let fixture = Fixture::new();
    let binary = std::env::var_os("FORTRESS_TEST_SERVICE_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_fortress-service")));
    let service = fixture.start_binary(&binary, true, &[]);
    let client = fixture.administrator();
    let good = b"%PDF-1.7\nFortress synthetic reference bytes for a bounded test.\nSecond synthetic line ending in EOF.\n";
    let backup = |command| {
        let Payload::Backup(value) = client.request(command).unwrap() else {
            panic!("missing backup payload")
        };
        value
    };
    for (name, condition) in [
        ("zero", DamageCondition::ZeroFill),
        ("structure", DamageCondition::StructureMismatch),
        ("truncation", DamageCondition::SevereTruncation),
        ("locked", DamageCondition::ZeroFill),
        ("replacement", DamageCondition::ZeroFill),
    ] {
        let dir = fixture.root.join(name);
        fs::create_dir(&dir).unwrap();
        let path = dir.join("reference.pdf");
        fs::write(&path, good).unwrap();
        let root = add(&client, &dir, true, Vec::new());
        watching(&client, root);
        let snapshot: fortress_core::SnapshotId = until(Duration::from_secs(15), || {
            backup(Command::Backup(BackupCommand::Snapshots {
                directory: Some(root),
                after: None,
                limit: 8,
            }))["items"]
                .as_array()?
                .iter()
                .find(|row| row["state"] == "completed" && row["files"] == 1)?["id"]
                .as_str()?
                .parse()
                .ok()
        });
        let set = |revision, mode| {
            backup(Command::Recovery(RecoveryCommand::SetPolicy {
                directory: root,
                expected_revision: revision,
                mode,
            }))
        };
        let query = || {
            backup(Command::Recovery(RecoveryCommand::Policy {
                directory: root,
            }))
        };
        let observed = || {
            let Payload::Risk(status) = client
                .request(Command::Risk(RiskCommand::Directory { id: root }))
                .unwrap()
            else {
                panic!("missing risk status")
            };
            status["telemetry"]["accepted"].as_u64().unwrap_or(0)
        };
        let outcome = || {
            until(Duration::from_secs(18), || {
                let value = query();
                (!matches!(
                    value["result"].as_str(),
                    Some("AUTO_RECOVERY_ARMED" | "AUTO_RECOVERY_PENDING" | "AUTO_RECOVERY_RUNNING")
                ))
                .then_some(value)
            })
        };
        set(
            0,
            RecoveryMode::RecoverDamagedCopy {
                file: "reference.pdf".into(),
                snapshot,
                condition,
            },
        );
        thread::sleep(Duration::from_millis(60));
        if name == "zero" {
            let mut edited = good.to_vec();
            edited[20] = b'X';
            OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .write_all(&edited)
                .unwrap();
            let result = outcome();
            println!("STAGE951_ORDINARY={result}");
            assert_eq!(result["result"], "AUTO_RECOVERY_NO_DAMAGE");
            assert_eq!(fs::read(&path).unwrap(), edited);
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        }
        let mut damaged = match condition {
            DamageCondition::ZeroFill => vec![0; good.len()],
            DamageCondition::SevereTruncation => good[..10].to_vec(),
            DamageCondition::StructureMismatch => {
                let mut bytes = good.to_vec();
                bytes[..5].copy_from_slice(b"BAD!!");
                bytes
            }
        };
        match name {
            "truncation" => OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(10)
                .unwrap(),
            "replacement" => {
                let before = observed();
                OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .write_all(&damaged)
                    .unwrap();
                until(Duration::from_secs(5), || {
                    (observed() > before).then_some(())
                });
                fs::rename(&path, dir.join("previous-object.pdf")).unwrap();
                damaged = b"concurrent legitimate file".to_vec();
                fs::write(&path, &damaged).unwrap();
            }
            _ => {
                let before = observed();
                OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .write_all(&damaged)
                    .unwrap();
                if name == "locked" {
                    until(Duration::from_secs(5), || {
                        (observed() > before).then_some(())
                    });
                    let locked = OpenOptions::new()
                        .read(true)
                        .share_mode(0)
                        .open(&path)
                        .unwrap();
                    let result = outcome();
                    println!("STAGE951_LOCKED={result}");
                    assert_eq!(result["job"], serde_json::Value::Null);
                    drop(locked);
                    assert_eq!(fs::read(&path).unwrap(), damaged);
                    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
                    continue;
                }
            }
        }
        let result = if name == "zero" {
            until(Duration::from_secs(18), || {
                let value = query();
                (!matches!(
                    value["result"].as_str(),
                    Some(
                        "AUTO_RECOVERY_ARMED"
                            | "AUTO_RECOVERY_NO_DAMAGE"
                            | "AUTO_RECOVERY_PENDING"
                            | "AUTO_RECOVERY_RUNNING"
                    )
                ))
                .then_some(value)
            })
        } else {
            outcome()
        };
        println!("STAGE951_CASE {name} {result}");
        assert_eq!(fs::read(&path).unwrap(), damaged);
        if name == "replacement" {
            assert_ne!(result["result"], "AUTO_RECOVERY_COPY_READY");
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
            continue;
        }
        assert_eq!(result["result"], "AUTO_RECOVERY_COPY_READY", "{result}");
        let destination = result["job"]["entries"]["items"][0]["target_path"]
            .as_str()
            .unwrap();
        assert_ne!(destination, "reference.pdf");
        let copy = fs::read(dir.join(destination)).unwrap();
        let digest = Sha256::digest(&copy);
        assert_eq!(digest, Sha256::digest(good));
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        println!("STAGE951_SHA256 {name} {hex}");

        if name == "zero" {
            for bytes in [good.as_slice(), damaged.as_slice()] {
                OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .write_all(bytes)
                    .unwrap();
            }
            thread::sleep(Duration::from_millis(1800));
            assert_eq!(query()["job"]["job"]["id"], result["job"]["job"]["id"]);
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
            assert_eq!(fs::read(&path).unwrap(), damaged);
            let execute = |source, policy, subdirectory| {
                let planned = backup(Command::Recovery(RecoveryCommand::Plan(RestoreRequest {
                    source,
                    destination: Some(root),
                    subdirectory,
                    policy,
                    bytes_per_second: None,
                })));
                let job = planned["job"]["id"].as_str().unwrap().parse().unwrap();
                client
                    .request(Command::Recovery(RecoveryCommand::Start { plan: job }))
                    .unwrap();
                until(Duration::from_secs(12), || {
                    let status = backup(Command::Recovery(RecoveryCommand::Status {
                        job,
                        page: Page::default(),
                    }));
                    (status["job"]["state"] == "completed").then_some(status)
                });
                job
            };
            let restored = execute(
                RestoreSource::Snapshot {
                    id: snapshot,
                    paths: vec!["reference.pdf".into()],
                },
                ConflictPolicy::Overwrite,
                None,
            );
            assert_eq!(Sha256::digest(fs::read(&path).unwrap()), digest);
            execute(
                RestoreSource::Original {
                    job: restored,
                    item: 0,
                },
                ConflictPolicy::FailOnConflict,
                Some("saved-original".into()),
            );
            assert_eq!(
                fs::read(dir.join("saved-original/reference.pdf")).unwrap(),
                damaged
            );
            println!("STAGE951_MANUAL_PRESERVED=true");
        }
    }
    service.stop();
}

#[cfg(windows)]
#[test]
#[ignore = "runs real automatic file publication on an isolated local NTFS fixture"]
fn stage95_native_missing_file_policy_is_one_shot() {
    use fortress_ipc::{BackupCommand, Page, RecoveryCommand, RecoveryMode};
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    let source = fixture.root.join("stage95-files");
    fs::create_dir(&source).unwrap();
    let selected = source.join("required.txt");
    let neighbor = source.join("neighbor.txt");
    let required = b"stage 9.5 protected fixture\n";
    fs::write(&selected, required).unwrap();
    fs::write(&neighbor, b"independent fixture").unwrap();
    let binary = std::env::var_os("FORTRESS_TEST_SERVICE_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_fortress-service")));
    let service = fixture.start_binary(&binary, true, &[]);
    let client = fixture.administrator();
    let root = add(&client, &source, true, Vec::new());
    watching(&client, root);
    let snapshot = until(Duration::from_secs(15), || {
        let Payload::Backup(data) = client
            .request(Command::Backup(BackupCommand::Snapshots {
                directory: Some(root),
                after: None,
                limit: 8,
            }))
            .ok()?
        else {
            return None;
        };
        data["items"]
            .as_array()?
            .iter()
            .find(|entry| entry["state"] == "completed" && entry["files"] == 2)?["id"]
            .as_str()?
            .parse()
            .ok()
    });
    let policy = |client: &Client| {
        let Payload::Backup(data) = client
            .request(Command::Recovery(RecoveryCommand::Policy {
                directory: root,
            }))
            .unwrap()
        else {
            panic!("missing policy")
        };
        data
    };
    let set = |expected_revision, mode| {
        Command::Recovery(RecoveryCommand::SetPolicy {
            directory: root,
            expected_revision,
            mode,
        })
    };
    let mode = RecoveryMode::RestoreMissing {
        file: "required.txt".into(),
        snapshot,
    };
    assert_eq!(policy(&client)["policy"]["mode"], "observe");
    assert!(
        Client::new(fixture.endpoint.clone())
            .request(set(0, mode.clone()))
            .is_err()
    );
    let invalid = RecoveryMode::RestoreMissing {
        file: "../neighbor.txt".into(),
        snapshot,
    };
    assert!(client.request(set(0, invalid)).is_err());
    client.request(set(0, mode.clone())).unwrap();
    assert!(client.request(set(0, RecoveryMode::Observe)).is_err());
    thread::sleep(Duration::from_millis(40));
    fs::remove_file(&selected).unwrap();
    let outcome = until(Duration::from_secs(15), || {
        let data = policy(&client);
        (!matches!(
            data["result"].as_str(),
            Some("AUTO_RECOVERY_ARMED" | "AUTO_RECOVERY_PENDING" | "AUTO_RECOVERY_RUNNING")
        ))
        .then_some(data)
    });
    println!("STAGE95_AUTOMATIC_OUTCOME={outcome}");
    assert_eq!(outcome["result"], "AUTO_RECOVERY_COMPLETED");
    assert_eq!(
        Sha256::digest(fs::read(&selected).unwrap()),
        Sha256::digest(required)
    );
    assert_eq!(fs::read(&neighbor).unwrap(), b"independent fixture");
    fs::remove_file(&selected).unwrap();
    thread::sleep(Duration::from_millis(1_900));
    assert!(!selected.exists());
    assert_eq!(
        policy(&client)["job"]["job"]["id"],
        outcome["job"]["job"]["id"]
    );
    let Payload::Backup(jobs) = client
        .request(Command::Recovery(RecoveryCommand::Jobs(Page::default())))
        .unwrap()
    else {
        panic!("missing jobs")
    };
    assert_eq!(jobs["items"].as_array().unwrap().len(), 1);
    service.stop();
    let service = fixture.start_binary(&binary, true, &[]);
    let client = fixture.administrator();
    watching(&client, root);
    assert!(!selected.exists());
    assert_eq!(policy(&client)["result"], "AUTO_RECOVERY_COMPLETED");
    client.request(set(1, RecoveryMode::Confirm)).unwrap();
    assert_eq!(policy(&client)["policy"]["mode"], "confirm");
    let digest: String = Sha256::digest(required)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!("STAGE95_AUTO_SHA256={digest}");
    service.stop();
}

#[cfg(windows)]
#[test]
#[ignore = "checks automatic recovery refusals on isolated NTFS fixture files"]
fn stage95_native_refusals_keep_current_data() {
    use fortress_ipc::{BackupCommand, RecoveryCommand, RecoveryMode};
    let fixture = Fixture::new();
    let binary = std::env::var_os("FORTRESS_TEST_SERVICE_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_fortress-service")));
    let service = fixture.start_binary(&binary, true, &[]);
    let client = fixture.administrator();
    let original = b"approved source data";
    let new_data = b"new local work must survive";
    for (name, expected) in [
        ("conflict", "AUTO_RECOVERY_INCOMPLETE"),
        ("revocation", "AUTO_RECOVERY_OBSERVE"),
        ("corrupt", "RECOVERY_INTEGRITY_FAILED"),
        ("restart", "AUTO_RECOVERY_ARMED"),
    ] {
        let source = fixture.root.join(name);
        fs::create_dir(&source).unwrap();
        let file = source.join("approved.txt");
        fs::write(&file, [original.as_slice(), name.as_bytes()].concat()).unwrap();
        let root = add(&client, &source, true, Vec::new());
        watching(&client, root);
        let snapshot: fortress_core::SnapshotId = until(Duration::from_secs(15), || {
            let Payload::Backup(value) = client
                .request(Command::Backup(BackupCommand::Snapshots {
                    directory: Some(root),
                    after: None,
                    limit: 8,
                }))
                .ok()?
            else {
                return None;
            };
            value["items"]
                .as_array()?
                .iter()
                .find(|row| row["state"] == "completed" && row["files"] == 1)?["id"]
                .as_str()?
                .parse()
                .ok()
        });
        let set = |revision, mode| {
            Command::Recovery(RecoveryCommand::SetPolicy {
                directory: root,
                expected_revision: revision,
                mode,
            })
        };
        let query = |client: &Client| {
            let Payload::Backup(value) = client
                .request(Command::Recovery(RecoveryCommand::Policy {
                    directory: root,
                }))
                .unwrap()
            else {
                panic!("missing policy status")
            };
            value
        };
        client
            .request(set(
                0,
                RecoveryMode::RestoreMissing {
                    file: "approved.txt".into(),
                    snapshot,
                },
            ))
            .unwrap();
        thread::sleep(Duration::from_millis(40));
        if name == "corrupt" {
            let storage = fixture.root.join("state/storage");
            let catalog = rusqlite::Connection::open(storage.join("metadata.db")).unwrap();
            let object: String = catalog
                .query_row(
                    "SELECT v.object_id FROM snapshot_entries e
                JOIN file_versions v ON v.id=e.version_id WHERE e.snapshot_id=?1",
                    [snapshot.to_string()],
                    |row| row.get(0),
                )
                .unwrap();
            let object = storage.join("objects").join(object);
            let mut damaged = fs::read(&object).unwrap();
            damaged[0] ^= 1;
            fs::write(object, damaged).unwrap();
        }
        if name == "restart" {
            assert_eq!(query(&client)["result"], expected);
            service.stop();
            let service = fixture.start_binary(&binary, true, &[]);
            let client = fixture.administrator();
            watching(&client, root);
            assert_eq!(query(&client)["result"], "AUTO_RECOVERY_SESSION_EXPIRED");
            fs::remove_file(&file).unwrap();
            thread::sleep(Duration::from_millis(1_900));
            assert!(!file.exists());
            println!("STAGE95_REFUSAL restart AUTO_RECOVERY_SESSION_EXPIRED");
            service.stop();
            return;
        }
        fs::remove_file(&file).unwrap();
        match name {
            "conflict" => fs::write(&file, new_data).unwrap(),
            "revocation" => {
                client.request(set(1, RecoveryMode::Observe)).unwrap();
            }
            _ => (),
        }
        let observed = until(Duration::from_secs(15), || {
            let info = query(&client);
            (!matches!(
                info["result"].as_str(),
                Some("AUTO_RECOVERY_ARMED" | "AUTO_RECOVERY_PENDING" | "AUTO_RECOVERY_RUNNING")
            ))
            .then_some(info)
        });
        println!("STAGE95_REFUSAL {name} {observed}");
        assert_eq!(observed["result"], expected);
        if name == "conflict" {
            assert_eq!(fs::read(&file).unwrap(), new_data);
        } else {
            assert!(!file.exists());
        }
    }
}

fn fixture_password() -> Password {
    let mut random = zeroize::Zeroizing::new([0_u8; 16]);
    getrandom::fill(random.as_mut()).unwrap();
    Password::new(format!("{:032x}", u128::from_le_bytes(*random)))
}

#[test]
fn risk_persists_an_incident_and_protects_the_previous_point_during_retention() {
    use fortress_ipc::{
        BackupCommand, BackupMode, BackupPolicy, DecisionThresholds, DetectionPolicy, Page,
        ReviewOutcome, RiskCommand,
    };
    let fixture = Fixture::new();
    let source = fixture.root.join("risk-fixture");
    fs::create_dir(&source).unwrap();
    for index in 0..36 {
        fs::write(
            source.join(format!("synthetic-{index}.txt")),
            format!("test document {index}"),
        )
        .unwrap();
    }
    let service = fixture.start(true);
    let client = fixture.administrator();
    let request = |command| match client.request(command).unwrap() {
        Payload::Backup(value) | Payload::Risk(value) => value,
        response => panic!("unexpected {response:?}"),
    };
    let risk = |command| request(Command::Risk(command));
    let backup = |command| request(Command::Backup(command));
    let settings = DetectionPolicy {
        mode: Some(ProtectionProfile::Active),
        thresholds: [22, 42, 80],
        decision_thresholds: DecisionThresholds {
            incident: 22,
            notify: 42,
            preserve: 42,
            contain: 80,
        },
        ..DetectionPolicy::default()
    };
    #[cfg(windows)]
    assert_eq!(
        client
            .exchange(
                Request::new(Command::Risk(RiskCommand::Update {
                    directory: None,
                    policy: settings.clone()
                })),
                false
            )
            .unwrap_err()
            .code,
        "ACCESS_DENIED"
    );
    let policy_revision = risk(RiskCommand::Update {
        directory: None,
        policy: settings,
    })["version"]
        .clone();
    backup(BackupCommand::SetPolicy {
        directory: None,
        policy: BackupPolicy {
            mode: BackupMode::Manual,
            keep_minimum: 1,
            keep_maximum: 1,
            ..BackupPolicy::default()
        },
    });
    let directory = add(&client, &source, true, Vec::new());
    watching(&client, directory);
    let baseline = until(Duration::from_secs(12), || {
        let list = backup(BackupCommand::Snapshots {
            directory: Some(directory),
            after: None,
            limit: 20,
        });
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|point| point["state"] == "completed")
            .map(|point| point["id"].clone())
    });
    for index in 0..30 {
        fs::remove_file(source.join(format!("synthetic-{index}.txt"))).unwrap();
    }
    let id = until(Duration::from_secs(10), || {
        let list = risk(RiskCommand::Incidents {
            active: true,
            page: Page::default(),
        });
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["state"] == "open")
            .map(|item| item["id"].as_str().unwrap().parse().unwrap())
    });
    let info = risk(RiskCommand::Incident { id });
    assert_eq!(info["recovery_review"]["automatic_recovery"], false);
    assert_eq!(
        risk(RiskCommand::RefuseRecovery { id })["recovery_decision"],
        "refused"
    );
    assert_eq!(
        risk(RiskCommand::Incident { id })["recovery_review"]["state"],
        "refused"
    );
    assert_eq!(info["policy_version"], policy_revision);
    assert_eq!(info["decision"]["prevention_available"], false);
    let versions = risk(RiskCommand::Versions {
        id,
        page: Page::default(),
    });
    assert!(
        versions["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["snapshot"] == baseline && item["retention_protected"] == true)
    );
    assert!(!source.join("synthetic-1.txt").exists());
    let started = backup(BackupCommand::Create { directory })["job"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    until(Duration::from_secs(12), || {
        (backup(BackupCommand::Job { id: started })["state"] == "completed").then_some(())
    });
    let recent = backup(BackupCommand::Snapshots {
        directory: Some(directory),
        after: None,
        limit: 20,
    });
    assert_eq!(recent["items"][0]["risk_suspect"], true);
    let cleanup = backup(BackupCommand::Prune { dry_run: false })["job"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    until(Duration::from_secs(12), || {
        (backup(BackupCommand::Job { id: cleanup })["state"] == "completed").then_some(())
    });
    assert!(
        backup(BackupCommand::Snapshots {
            directory: Some(directory),
            after: None,
            limit: 20
        })["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == baseline)
    );
    service.stop();
    let service = fixture.start(true);
    let client = fixture.administrator();
    let risk = |command| match client.request(Command::Risk(command)).unwrap() {
        Payload::Risk(value) => value,
        response => panic!("unexpected response {response:?}"),
    };
    assert_eq!(risk(RiskCommand::Incident { id })["state"], "open");
    assert_eq!(
        risk(RiskCommand::Resolve {
            id,
            outcome: ReviewOutcome::Reviewed
        })["state"],
        "resolved"
    );
    assert!(source.join("synthetic-35.txt").exists());
    assert!(!source.join("synthetic-1.txt").exists());
    service.stop();
}

#[test]
fn recovery_ipc_checks_control_and_restores_selected_files() {
    use fortress_ipc::{
        BackupCommand, BackupMode, BackupPolicy, ConflictPolicy, Page, RecoveryCommand,
        RestoreRequest, RestoreSource,
    };
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    let source = fixture.root.join("source");
    let other = fixture.root.join("alternative");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&other).unwrap();
    fs::write(source.join("файл.txt"), b"archived bytes").unwrap();
    fs::write(source.join("other.txt"), b"unselected").unwrap();
    let service = fixture.start(true);
    let client = fixture.administrator();
    let request = |command| match client.request(command).unwrap() {
        Payload::Backup(value) => value,
        reply => panic!("unexpected: {reply:?}"),
    };
    request(Command::Backup(BackupCommand::SetPolicy {
        directory: None,
        policy: BackupPolicy {
            mode: BackupMode::Manual,
            ..BackupPolicy::default()
        },
    }));
    let watched = add(&client, &source, true, Vec::new());
    let alternative = add(&client, &other, true, Vec::new());
    let snapshot = until(Duration::from_secs(10), || {
        let list = request(Command::Backup(BackupCommand::Snapshots {
            directory: Some(watched),
            after: None,
            limit: 10,
        }));
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["state"] == "completed")
            .map(|value| value["id"].as_str().unwrap().parse().unwrap())
    });
    let query = Command::Recovery(RecoveryCommand::Browse {
        id: snapshot,
        parent: String::new(),
        page: Page::default(),
    });
    #[cfg(windows)]
    assert_eq!(
        client
            .exchange(Request::new(query.clone()), false)
            .unwrap_err()
            .code,
        "ACCESS_DENIED"
    );
    assert_eq!(request(query)["items"].as_array().unwrap().len(), 2);
    let plan = request(Command::Recovery(RecoveryCommand::Plan(RestoreRequest {
        source: RestoreSource::Snapshot {
            id: snapshot,
            paths: vec!["файл.txt".to_owned()],
        },
        destination: Some(alternative),
        subdirectory: None,
        policy: ConflictPolicy::Skip,
        bytes_per_second: None,
    })));
    assert_eq!(plan["job"]["state"], "planned");
    assert!(!other.join("файл.txt").exists());
    let id = plan["job"]["id"].as_str().unwrap().parse().unwrap();
    request(Command::Recovery(RecoveryCommand::Start { plan: id }));
    let final_job = until(Duration::from_secs(10), || {
        let value = request(Command::Recovery(RecoveryCommand::Status {
            job: id,
            page: Page::default(),
        }));
        (!matches!(
            value["job"]["state"].as_str().unwrap(),
            "pending" | "preparing" | "in_progress" | "verifying"
        ))
        .then_some(value)
    });
    assert_eq!(final_job["job"]["state"], "completed", "{final_job}");
    assert_eq!(
        Sha256::digest(fs::read(other.join("файл.txt")).unwrap()),
        Sha256::digest(b"archived bytes")
    );
    assert!(!other.join("other.txt").exists());
    assert_eq!(fs::read(source.join("other.txt")).unwrap(), b"unselected");
    service.stop();
}

#[test]
fn restart_reconciles_a_killed_recovery_worker_without_publishing_staging_bytes() {
    use fortress_ipc::{
        BackupCommand, ConflictPolicy, Page, RecoveryCommand, RestoreRequest, RestoreSource,
    };
    let fixture = Fixture::new();
    let source = fixture.root.join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("large.bin"), vec![9; 2 * 1024 * 1024]).unwrap();
    let mut service = fixture.start(true);
    let client = fixture.administrator();
    let request = |command| match client.request(command).unwrap() {
        Payload::Backup(value) => value,
        reply => panic!("unexpected: {reply:?}"),
    };
    let directory = add(&client, &source, true, Vec::new());
    let snapshot = until(Duration::from_secs(10), || {
        let list = request(Command::Backup(BackupCommand::Snapshots {
            directory: Some(directory),
            after: None,
            limit: 5,
        }));
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["state"] == "completed")
            .map(|value| value["id"].as_str().unwrap().parse().unwrap())
    });
    let plan = request(Command::Recovery(RecoveryCommand::Plan(RestoreRequest {
        source: RestoreSource::Snapshot {
            id: snapshot,
            paths: vec!["large.bin".to_owned()],
        },
        destination: None,
        subdirectory: Some("interrupted".into()),
        policy: ConflictPolicy::Skip,
        bytes_per_second: Some(65_536),
    })));
    let id = plan["job"]["id"].as_str().unwrap().parse().unwrap();
    request(Command::Recovery(RecoveryCommand::Start { plan: id }));
    let temp = source.join(format!("interrupted/.fortress-recover-{id}-0.part"));
    until(Duration::from_secs(5), || {
        fs::metadata(&temp).ok().filter(|file| file.len() > 0)
    });
    let mut child = service.0.take().unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    let service = fixture.start(true);
    let state = request(Command::Recovery(RecoveryCommand::Status {
        job: id,
        page: Page::default(),
    }));
    assert_eq!(state["job"]["state"], "cancelled", "{state}");
    assert!(!source.join("interrupted/large.bin").exists());
    assert!(!temp.exists());
    service.stop();
}

#[test]
fn gui_reads_filtered_journal_and_checks_session_on_the_control_channel() {
    use fortress_ipc::JournalFilter;

    let fixture = Fixture::new();
    let source = fixture.root.join("gui-fixture");
    fs::create_dir(&source).unwrap();
    let service = fixture.start(true);
    let client = fixture.administrator();
    let directory = add(&client, &source, true, Vec::new());
    watching(&client, directory);

    let status = || Command::Admin(AdminCommand::SessionStatus);
    assert!(matches!(client.request(status()).unwrap(), Payload::Done));
    let filter = JournalFilter {
        directory: Some(directory),
        search: Some("directory".into()),
        page: fortress_ipc::Page {
            offset: 0,
            limit: Some(1),
        },
        ..JournalFilter::default()
    };
    let read = || Command::Journal(filter.clone());
    #[cfg(windows)]
    assert_eq!(
        client
            .exchange(Request::new(read()), false)
            .unwrap_err()
            .code,
        "ACCESS_DENIED"
    );
    let Payload::Journal(data) = client.request(read()).unwrap() else {
        panic!("expected a filtered journal result")
    };
    let items = data["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["directory"], directory.to_string());
    assert_eq!(items[0]["category"], "monitoring");
    assert!(
        matches!(client.request(Command::DirectoryDashboard).unwrap(),
        Payload::DirectoryDashboard(rows) if rows.len() == 1 && rows[0].summary.id == directory)
    );
    client
        .request(Command::Admin(AdminCommand::Logout))
        .unwrap();
    assert_eq!(
        client.request(status()).unwrap_err().code,
        "ADMIN_SESSION_INVALID"
    );
    service.stop();
}

#[test]
fn configuration_preview_conflicts_rollback_and_secret_exclusion() {
    use fortress_ipc::{Configuration, ConfigurationCommand as Config, Page};

    let fixture = Fixture::new();
    let service = fixture.start(true);
    let reader = Client::new(fixture.endpoint.clone());
    let read = || Command::Configuration(Config::Read { directory: None });
    assert_eq!(
        reader.request(read()).unwrap_err().code,
        "ADMIN_SESSION_REQUIRED"
    );
    let client = fixture.administrator();
    let data = |cmd| match client.request(Command::Configuration(cmd)).unwrap() {
        Payload::Admin(data) => data,
        reply => panic!("unexpected {reply:?}"),
    };
    let initial = data(Config::Read { directory: None });
    let mut config: Configuration =
        serde_json::from_value(initial["configuration"].clone()).unwrap();
    let expected = initial["expected"].as_str().unwrap().to_owned();
    config.settings.backup.keep_days += 1;
    let preview = data(Config::Preview {
        directory: None,
        configuration: Box::new(config.clone()),
    });
    assert_eq!(preview["changed"], true);
    assert_eq!(data(Config::Read { directory: None }), initial);
    let apply = || Config::Apply {
        directory: None,
        expected: expected.clone(),
        configuration: Box::new(config.clone()),
    };
    assert_eq!(data(apply())["revision"], 1);
    assert_eq!(
        client
            .request(Command::Configuration(apply()))
            .unwrap_err()
            .code,
        "CONFIGURATION_CONFLICT"
    );
    let current = data(Config::Read { directory: None });
    let mut rejected = config.clone();
    rejected
        .settings
        .detection
        .response
        .allow_automatic_recovery = true;
    assert_eq!(
        client
            .request(Command::Configuration(Config::Preview {
                directory: None,
                configuration: Box::new(rejected)
            }))
            .unwrap_err()
            .code,
        "INVALID_CONFIGURATION"
    );
    let mut rejected = config.clone();
    rejected.settings.detection.weights[0] = 1;
    assert_eq!(
        client
            .request(Command::Configuration(Config::Preview {
                directory: None,
                configuration: Box::new(rejected)
            }))
            .unwrap_err()
            .code,
        "INVALID_CONFIGURATION"
    );
    let rollback = data(Config::PreviewRollback {
        directory: None,
        revision: 0,
    });
    assert_eq!(rollback["after"], initial["configuration"]);
    assert_eq!(
        data(Config::Rollback {
            directory: None,
            expected: current["expected"].as_str().unwrap().into(),
            revision: 0
        })["revision"],
        2
    );
    assert_eq!(
        data(Config::Read { directory: None })["configuration"],
        initial["configuration"]
    );
    let history = data(Config::History {
        directory: None,
        page: Page::default(),
    });
    assert_eq!(history["items"].as_array().unwrap().len(), 2);
    let exported = initial["configuration"].to_string();
    for secret in [
        "password",
        "verifier",
        "session_token",
        "credentials",
        "master_key",
    ] {
        assert!(!exported.contains(secret));
    }
    service.stop();
    let service = fixture.start(true);
    assert!(
        matches!(fixture.administrator().request(read()).unwrap(),Payload::Admin(data) if data["revision"]==2)
    );
    service.stop();
}

#[test]
fn scoped_configuration_rollback_restores_inheritance() {
    use fortress_ipc::{Configuration, ConfigurationCommand as Config};
    let fixture = Fixture::new();
    let source = fixture.root.join("inherited");
    fs::create_dir(&source).unwrap();
    let service = fixture.start(true);
    let client = fixture.administrator();
    let directory = Some(add(&client, &source, false, Vec::new()));
    let request = |cmd| match client.request(Command::Configuration(cmd)).unwrap() {
        Payload::Admin(data) => data,
        reply => panic!("unexpected {reply:?}"),
    };
    let scoped = request(Config::Read { directory });
    let global = request(Config::Read { directory: None });
    assert_ne!(scoped["expected"], global["expected"]);
    assert_eq!(scoped["overrides"]["backup"], false);
    let mut local: Configuration = serde_json::from_value(scoped["configuration"].clone()).unwrap();
    local.settings.backup.keep_days += 1;
    let apply = |directory, state: &serde_json::Value, configuration| {
        request(Config::Apply {
            directory,
            expected: state["expected"].as_str().unwrap().to_owned(),
            configuration: Box::new(configuration),
        })
    };
    assert_eq!(
        apply(directory, &scoped, local.clone())["overrides"]["backup"],
        true
    );
    apply(None, &global, local.clone());
    let scoped = request(Config::Read { directory });
    let preview = request(Config::PreviewRollback {
        directory,
        revision: 0,
    });
    assert_eq!(preview["before"], preview["after"]);
    assert_eq!(preview["changed"], true);
    assert_eq!(preview["after_overrides"]["backup"], false);
    let rolled = request(Config::Rollback {
        directory,
        expected: scoped["expected"].as_str().unwrap().into(),
        revision: 0,
    });
    assert_eq!(rolled["overrides"]["backup"], false);
    local.settings.backup.keep_days += 1;
    apply(
        None,
        &request(Config::Read { directory: None }),
        local.clone(),
    );
    assert_eq!(
        request(Config::Read { directory })["configuration"]["settings"]["backup"]["keep_days"],
        local.settings.backup.keep_days
    );
    service.stop();
}

#[test]
#[ignore = "requires the isolated SFTP fixture started by scripts/test-sftp-fixture.py"]
fn sftp_ipc_resumes_after_service_exits_during_transfer() {
    use fortress_ipc::{BackupCommand, RemoteCommand, SftpProfile};
    let path = std::env::var_os("FORTRESS_SFTP_TEST_FIXTURE").expect("loopback SFTP fixture path");
    #[derive(serde::Deserialize)]
    struct Account {
        profile: SftpProfile,
        password: Password,
    }
    let Account {
        mut profile,
        password,
    } = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(profile.host, "127.0.0.1");
    profile.bytes_per_second = 131_072;

    let fixture = Fixture::new();
    let source = fixture.root.join("remote-input");
    fs::create_dir(&source).unwrap();
    let mut data = vec![0; 512 * 1024];
    getrandom::fill(&mut data).unwrap();
    fs::write(source.join("data.bin"), data).unwrap();
    let mut service = fixture.start(true);
    let client = fixture.administrator();
    let directory = add(&client, &source, false, Vec::new());
    watching(&client, directory);
    until(Duration::from_secs(12), || {
        let Payload::Backup(data) = client
            .request(Command::Backup(BackupCommand::DirectorySummary {
                directory,
            }))
            .ok()?
        else {
            return None;
        };
        data["last_complete_utc_ms"].is_number().then_some(())
    });
    let remote = |client: &Client, cmd| client.request(Command::Remote(cmd));
    assert_eq!(
        remote(&Client::new(fixture.endpoint.clone()), RemoteCommand::Sync)
            .unwrap_err()
            .code,
        "ADMIN_SESSION_REQUIRED"
    );
    remote(
        &client,
        RemoteCommand::Configure {
            expected: 0,
            profile: Box::new(profile.clone()),
            password: Some(password),
        },
    )
    .unwrap();
    remote(&client, RemoteCommand::Sync).unwrap();
    let details = |client: &Client| match remote(client, RemoteCommand::Details).unwrap() {
        Payload::Admin(value) => value,
        response => panic!("unexpected response: {response:?}"),
    };
    let warm = until(Duration::from_secs(10), || {
        let data = details(&client);
        (data["state"] == "transferring" && data["total_objects"] == 1).then_some(data)
    });
    assert!(warm["last_point"].is_null());
    let child = service.0.as_mut().unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    drop(service);

    let service = fixture.start(true);
    assert_eq!(
        remote(&client, RemoteCommand::Details).unwrap_err().code,
        "ADMIN_SESSION_INVALID"
    );
    let client = fixture.administrator();
    let ready = Instant::now();
    let completed = until(Duration::from_secs(35), || {
        let data = details(&client);
        (data["state"] == "completed").then_some(data)
    });
    assert_eq!(
        completed["profile"]["bytes_per_second"],
        profile.bytes_per_second
    );
    assert_eq!(completed["revision"], 1);
    assert_eq!(completed["objects_sent"], 1);
    assert!(completed["last_point"].is_object());
    println!(
        "service_restart_remote_ms={} bytes={}",
        ready.elapsed().as_millis(),
        completed["bytes"]
    );
    service.stop();
}

impl Fixture {
    fn administrator(&self) -> Client {
        let mut client = Client::new(self.endpoint.clone());
        if let Payload::Admin(value) = client
            .request(Command::Admin(AdminCommand::Status))
            .unwrap()
            && value["enrolled"] == false
        {
            client
                .request(Command::Admin(AdminCommand::Enroll(self.password.clone())))
                .unwrap();
        }
        let Payload::Session(token) = client
            .request(Command::Admin(AdminCommand::Login(self.password.clone())))
            .unwrap()
        else {
            panic!("missing session")
        };
        client.set_session(token);
        client
    }

    fn new() -> Self {
        let id = DirectoryId::new();
        let root = std::env::temp_dir().join(format!("fortress-v2-{id}"));
        fs::create_dir(&root).unwrap();
        #[cfg(windows)]
        let endpoint = format!("test-{id}");
        #[cfg(target_os = "linux")]
        let endpoint = root.join("ipc.sock").to_str().unwrap().to_owned();
        Self {
            root,
            endpoint,
            password: fixture_password(),
        }
    }

    fn start(&self, allow_owner: bool) -> Service {
        self.start_with(allow_owner, &[])
    }

    fn start_with(&self, allow_owner: bool, args: &[&str]) -> Service {
        self.start_binary(
            Path::new(env!("CARGO_BIN_EXE_fortress-service")),
            allow_owner,
            args,
        )
    }

    fn start_binary(&self, binary: &Path, allow_owner: bool, args: &[&str]) -> Service {
        let output = self.root.join("stdout.log");
        let errors = self.root.join("stderr.log");
        let mut command = Process::new(binary);
        command
            .args(["run", "--state-dir"])
            .arg(self.root.join("state"))
            .args(["--endpoint", &self.endpoint, "--stop-on-eof"]);
        if allow_owner {
            command.arg("--owner-control");
        }
        command.args(args);
        let child = command
            .stdin(Stdio::piped())
            .stdout(File::create(&output).unwrap())
            .stderr(File::create(&errors).unwrap())
            .spawn()
            .unwrap();
        let mut service = Service(Some(child));
        let client = Client::new(self.endpoint.clone());
        until(Duration::from_secs(8), || {
            if let Some(status) = service.0.as_mut().unwrap().try_wait().unwrap() {
                panic!(
                    "service exited {status}: {}",
                    fs::read_to_string(&errors).unwrap_or_default()
                );
            }
            client.request(Command::Status).is_ok().then_some(())
        });
        service
    }
}

#[cfg(windows)]
#[test]
fn unavailable_minifilter_does_not_stop_monitoring_or_grant_enforcement() {
    let fixture = Fixture::new();
    let root = fixture.root.join("kernel-audit-scope");
    fs::create_dir(&root).unwrap();
    let service = fixture.start(true);
    let client = fixture.administrator();
    let id = add(&client, &root, false, Vec::new());
    watching(&client, id);
    service.stop();

    let service = fixture.start_with(true, &["--kernel-audit", &id.to_string()]);
    let client = fixture.administrator();
    until(Duration::from_secs(8), || {
        let Payload::ProtectionCapabilities(caps) =
            client.request(Command::ProtectionCapabilities).ok()?
        else {
            return None;
        };
        assert!(!caps.kernel_backend_connected && !caps.automatic_recovery);
        assert!(caps.preventive_operations.is_empty());
        assert!(caps.kernel_audit.minifilter_counts.is_none());
        assert!(caps.kernel_audit.minifilter_sample.is_none());
        (caps.kernel_audit.state == "unavailable").then_some(())
    });
    watching(&client, id);
    fs::write(root.join("still-observed.txt"), b"fixture").unwrap();
    until(Duration::from_secs(5), || {
        (details(&client, id).counters.created > 0).then_some(())
    });
    client.request(Command::Pause { id }).unwrap();
    let Payload::ProtectionCapabilities(caps) =
        client.request(Command::ProtectionCapabilities).unwrap()
    else {
        panic!("missing capabilities")
    };
    assert_eq!(caps.kernel_audit.state, "stopped");
    assert!(caps.kernel_audit.minifilter_sample.is_none());
    service.stop();
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let temp = std::env::temp_dir();
        if self.root.parent() == Some(temp.as_path())
            && self
                .root
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("fortress-v2-"))
        {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

struct Service(Option<Child>);

impl Service {
    fn stop(mut self) {
        let child = self.0.as_mut().unwrap();
        drop(child.stdin.take());
        let status = until(Duration::from_secs(8), || child.try_wait().unwrap());
        assert!(status.success(), "{status}");
        self.0 = None;
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            drop(child.stdin.take());
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(3) {
                if child.try_wait().is_ok_and(|result| result.is_some()) {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[track_caller]
fn until<T>(timeout: Duration, mut evaluate: impl FnMut() -> Option<T>) -> T {
    let started = Instant::now();
    loop {
        if let Some(value) = evaluate() {
            return value;
        }
        assert!(
            started.elapsed() < timeout,
            "deadline exceeded after {timeout:?}"
        );
        thread::sleep(Duration::from_millis(35));
    }
}

fn add(client: &Client, path: &Path, recursive: bool, exclusions: Vec<String>) -> DirectoryId {
    let options = DirectoryOptions {
        path: path.to_str().unwrap().to_owned(),
        name: "Защита".into(),
        recursive,
        exclusions,
        profile: ProtectionProfile::Observe,
        debounce_ms: 40,
    };
    match client.request(Command::Add(options)).unwrap() {
        Payload::Added { id } => id,
        response => panic!("unexpected response {response:?}"),
    }
}

fn details(client: &Client, id: DirectoryId) -> DirectoryStatus {
    match client.request(Command::Directory { id }).unwrap() {
        Payload::Directory(details) => *details,
        response => panic!("unexpected response {response:?}"),
    }
}

fn watching(client: &Client, id: DirectoryId) {
    until(Duration::from_secs(10), || {
        (details(client, id).summary.state == MonitoringState::Watching).then_some(())
    });
}

#[test]
fn directories_are_independent_persist_and_recover_after_unavailability() {
    let fixture = Fixture::new();
    let first = fixture
        .root
        .join("long-".repeat(13))
        .join("path-".repeat(13))
        .join("test-".repeat(13))
        .join("node-".repeat(13))
        .join("данные");
    let second = fixture.root.join("second");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir(&second).unwrap();
    let mut service = fixture.start(true);
    let client = fixture.administrator();
    let a = add(&client, &first, true, vec!["ignored".into()]);
    let b = add(&client, &second, false, Vec::new());
    watching(&client, a);
    watching(&client, b);

    let old_path = details(&client, a).options.path;
    assert_eq!(
        client
            .request(Command::RenameDirectory {
                id: a,
                name: "   ".into(),
            })
            .unwrap_err()
            .code,
        "CONFIG_INVALID_OPTIONS"
    );
    assert_eq!(
        client
            .request(Command::RenameDirectory {
                id: a,
                name: "  Рабочие файлы  ".into(),
            })
            .unwrap(),
        Payload::Done
    );
    let directory = details(&client, a);
    assert_eq!(directory.summary.name, "Рабочие файлы");
    assert_eq!(directory.options.path, old_path);
    assert_eq!(directory.summary.state, MonitoringState::Watching);

    let folder = first.join("nested");
    fs::create_dir(&folder).unwrap();
    until(Duration::from_secs(8), || {
        (details(&client, a).indexed_entries == 1).then_some(())
    });
    let original = folder.join("первый.txt");
    let renamed = folder.join("второй.txt");
    let moved = first.join("перенос.txt");
    fs::write(&original, b"one").unwrap();
    until(Duration::from_secs(8), || {
        let info = details(&client, a);
        (info.counters.created >= 2 && info.indexed_entries == 2).then_some(())
    });
    let before_modify = details(&client, a).counters.modified;
    OpenOptions::new()
        .append(true)
        .open(&original)
        .unwrap()
        .write_all(b"two")
        .unwrap();
    until(Duration::from_secs(8), || {
        (details(&client, a).counters.modified > before_modify).then_some(())
    });
    fs::rename(&original, &renamed).unwrap();
    until(Duration::from_secs(8), || {
        (details(&client, a).counters.renamed >= 1).then_some(())
    });
    let before_move = details(&client, a).counters;
    fs::rename(&renamed, &moved).unwrap();
    until(Duration::from_secs(8), || {
        let info = details(&client, a);
        let counters = info.counters;
        let native_move = counters.renamed > before_move.renamed
            || (counters.removed > before_move.removed && counters.created > before_move.created);
        let recovered = counters.rescans > before_move.rescans;
        (info.indexed_entries == 2 && (native_move || recovered)).then_some(())
    });
    let before_remove = details(&client, a).counters.removed;
    fs::remove_file(&moved).unwrap();
    fs::remove_dir(&folder).unwrap();
    until(Duration::from_secs(8), || {
        let info = details(&client, a);
        (info.counters.removed >= before_remove + 2 && info.indexed_entries == 0).then_some(())
    });

    fs::create_dir(first.join("ignored")).unwrap();
    fs::write(first.join("ignored/hidden.txt"), b"excluded").unwrap();
    thread::sleep(Duration::from_millis(250));
    assert_eq!(details(&client, a).indexed_entries, 0);

    assert_eq!(
        client.request(Command::Pause { id: a }).unwrap(),
        Payload::Done
    );
    assert_eq!(details(&client, a).summary.state, MonitoringState::Paused);
    let paused = details(&client, a).counters;
    fs::write(first.join("paused.txt"), b"unchanged counters").unwrap();
    fs::write(second.join("active.txt"), b"other watcher").unwrap();
    until(Duration::from_secs(8), || {
        (details(&client, b).counters.created > 0).then_some(())
    });
    assert_eq!(details(&client, a).counters.created, paused.created);
    assert_eq!(
        client.request(Command::Resume { id: a }).unwrap(),
        Payload::Done
    );
    watching(&client, a);
    assert_eq!(details(&client, a).indexed_entries, 1);

    let parked = fixture.root.join("parked");
    fs::rename(&second, &parked).unwrap();
    until(Duration::from_secs(8), || {
        (details(&client, b).summary.state == MonitoringState::Unavailable).then_some(())
    });
    assert_eq!(details(&client, a).summary.state, MonitoringState::Watching);
    match client.request(Command::Status).unwrap() {
        Payload::Status(status) => assert_eq!(status.state, ServiceState::Degraded),
        response => panic!("unexpected response {response:?}"),
    }
    fs::rename(&parked, &second).unwrap();
    watching(&client, b);
    assert!(details(&client, b).counters.rescans > 0);

    assert_eq!(
        client.request(Command::Pause { id: a }).unwrap(),
        Payload::Done
    );
    service.stop();
    service = fixture.start(true);
    let client = fixture.administrator();
    let directory = details(&client, a);
    assert_eq!(directory.summary.state, MonitoringState::Paused);
    assert_eq!(directory.summary.name, "Рабочие файлы");
    assert_eq!(directory.options.path, old_path);
    watching(&client, b);
    assert_eq!(
        client.request(Command::Remove { id: b }).unwrap(),
        Payload::Done
    );
    assert!(second.join("active.txt").is_file());
    assert_eq!(
        client
            .request(Command::Directory { id: b })
            .unwrap_err()
            .code,
        "DIRECTORY_NOT_FOUND"
    );
    service.stop();

    let settings = fs::read_to_string(fixture.root.join("state/directories.json")).unwrap();
    assert!(settings.contains(&a.to_string()));
    assert!(!settings.contains(&b.to_string()));
    assert!(
        fs::read_to_string(fixture.root.join("state/logs/service.log"))
            .unwrap()
            .contains("code=SERVICE_STOPPED")
    );
}

#[test]
fn multiple_ipc_clients_and_version_validation() {
    let fixture = Fixture::new();
    let service = fixture.start(true);
    thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    assert!(matches!(
                        Client::new(fixture.endpoint.clone())
                            .request(Command::Status)
                            .unwrap(),
                        Payload::Status(_)
                    ));
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
    });
    let client = Client::new(fixture.endpoint.clone());
    let mut request = Request::new(Command::Status);
    request.protocol_version = 1;
    assert_eq!(
        client.exchange(request, false).unwrap_err().code,
        "PROTOCOL_VERSION_MISMATCH"
    );

    #[cfg(windows)]
    {
        use fortress_platform_windows::pipe;
        let request = Request::new(Command::Pause {
            id: DirectoryId::new(),
        });
        assert_eq!(
            client.exchange(request, false).unwrap_err().code,
            "ACCESS_DENIED"
        );
        let mut raw =
            pipe::Client::connect(&fixture.endpoint, false, Duration::from_secs(2)).unwrap();
        raw.write_all(b"\x01\0\0\0?").unwrap();
        let mut header = [0; 4];
        raw.read_exact(&mut header).unwrap();
        let mut response = vec![0; u32::from_le_bytes(header) as usize];
        raw.read_exact(&mut response).unwrap();
        assert!(String::from_utf8_lossy(&response).contains("INVALID_REQUEST"));
        raw.write_all(&[0]).unwrap();
        drop(raw);
        assert!(client.request(Command::Diagnostics).is_ok());
    }
    service.stop();
}

#[cfg(windows)]
#[test]
fn the_query_pipe_works_without_owner_control() {
    let fixture = Fixture::new();
    let service = fixture.start(false);
    let client = Client::new(fixture.endpoint.clone());
    assert!(client.request(Command::Status).is_ok());
    let mutation = Request::new(Command::Remove {
        id: DirectoryId::new(),
    });
    assert_eq!(
        client.exchange(mutation, false).unwrap_err().code,
        "ACCESS_DENIED"
    );
    service.stop();
}

#[test]
fn corrupt_settings_are_preserved_and_fail_startup() {
    let fixture = Fixture::new();
    fixture.start(true).stop();
    let configuration = fixture.root.join("state/directories.json");
    let contents = b"{bad-json";
    fs::write(&configuration, contents).unwrap();
    let process = Process::new(env!("CARGO_BIN_EXE_fortress-service"))
        .args(["run", "--state-dir"])
        .arg(fixture.root.join("state"))
        .args(["--endpoint", &fixture.endpoint, "--stop-on-eof"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!process.status.success());
    assert!(String::from_utf8_lossy(&process.stderr).contains("CONFIG_CORRUPT"));
    assert_eq!(fs::read(configuration).unwrap(), contents);
}

#[test]
fn links_are_not_traversed_and_cannot_be_configured_as_roots() {
    let fixture = Fixture::new();
    let first = fixture.root.join("watch");
    let outside = fixture.root.join("outside");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("outside.txt"), b"outside watch").unwrap();
    let link = first.join("link");

    #[cfg(target_os = "linux")]
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    #[cfg(windows)]
    if std::os::windows::fs::symlink_dir(&outside, &link).is_err() {
        let status = Process::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command",
                "$ErrorActionPreference='Stop'; New-Item -ItemType Junction -Path $env:FORTRESS_TEST_LINK -Target $env:FORTRESS_TEST_TARGET | Out-Null"])
            .env("FORTRESS_TEST_LINK", &link).env("FORTRESS_TEST_TARGET", &outside).status().unwrap();
        assert!(status.success(), "unable to create a fixture junction");
    }
    let service = fixture.start(true);
    let client = fixture.administrator();
    let id = add(&client, &first, true, Vec::new());
    watching(&client, id);
    assert_eq!(details(&client, id).indexed_entries, 1);
    fs::write(outside.join("other.txt"), b"outside watch").unwrap();
    thread::sleep(Duration::from_millis(200));
    assert_eq!(details(&client, id).counters.created, 0);
    let result = client.request(Command::Add(DirectoryOptions {
        path: link.to_str().unwrap().to_owned(),
        name: "link".into(),
        recursive: true,
        exclusions: Vec::new(),
        profile: ProtectionProfile::Observe,
        debounce_ms: 0,
    }));
    assert_eq!(result.unwrap_err().code, "CONFIG_INVALID_ROOT");
    service.stop();
    #[cfg(windows)]
    fs::remove_dir(&link).unwrap();
    #[cfg(target_os = "linux")]
    fs::remove_file(&link).unwrap();
}

#[test]
fn backup_ipc_preserves_authority_queries_during_jobs_and_joins_on_stop() {
    use fortress_ipc::{BackupCommand, BackupMode, BackupPolicy};
    let fixture = Fixture::new();
    let source = fixture.root.join("source-backup");
    fs::create_dir(&source).unwrap();
    let mut service = fixture.start(true);
    let client = fixture.administrator();
    let backup = |command| match client.request(Command::Backup(command)).unwrap() {
        Payload::Backup(value) => value,
        other => panic!("unexpected reply {other:?}"),
    };
    let directory = add(&client, &source, true, Vec::new());
    until(Duration::from_secs(10), || {
        let result = backup(BackupCommand::Snapshots {
            directory: Some(directory),
            after: None,
            limit: 10,
        });
        result["items"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["state"] == "completed"))
            .then_some(())
    });
    #[cfg(windows)]
    assert_eq!(
        client
            .exchange(Request::new(Command::Backup(BackupCommand::Status)), false)
            .unwrap_err()
            .code,
        "ACCESS_DENIED"
    );

    let policy = BackupPolicy {
        mode: BackupMode::Manual,
        bytes_per_second: 128 * 1024,
        ..Default::default()
    };
    backup(BackupCommand::SetPolicy {
        directory: Some(directory),
        policy: policy.clone(),
    });
    File::create(source.join("large"))
        .unwrap()
        .set_len(8 * 1024 * 1024)
        .unwrap();
    let job = backup(BackupCommand::Create { directory })["job"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    until(Duration::from_secs(10), || {
        (backup(BackupCommand::Job { id: job })["state"] == "running").then_some(())
    });
    assert!(matches!(
        client.request(Command::Status).unwrap(),
        Payload::Status(_)
    ));
    assert!(backup(BackupCommand::Status)["snapshots"].as_u64().unwrap() >= 1);
    service.stop();
    service = fixture.start(true);
    assert_eq!(
        client
            .request(Command::Admin(AdminCommand::Logout))
            .unwrap_err()
            .code,
        "ADMIN_SESSION_INVALID"
    );
    let client = fixture.administrator();
    let backup = |command| match client.request(Command::Backup(command)).unwrap() {
        Payload::Backup(value) => value,
        other => panic!("unexpected reply {other:?}"),
    };
    assert_eq!(
        backup(BackupCommand::Job { id: job })["state"],
        "interrupted"
    );
    assert_eq!(
        backup(BackupCommand::Policy {
            directory: Some(directory)
        })["policy"]["mode"],
        "manual"
    );
    assert_eq!(backup(BackupCommand::Status)["snapshots"], 1);
    fs::remove_file(source.join("large")).unwrap();
    let events = BackupPolicy {
        mode: BackupMode::Event,
        debounce_seconds: 1,
        max_delay_seconds: 3,
        ..BackupPolicy::default()
    };
    backup(BackupCommand::SetPolicy {
        directory: Some(directory),
        policy: events,
    });
    fs::write(source.join("from-event.txt"), b"tracked event").unwrap();
    until(Duration::from_secs(12), || {
        let snapshots = backup(BackupCommand::Snapshots {
            directory: Some(directory),
            after: None,
            limit: 10,
        });
        snapshots["items"]
            .as_array()
            .is_some_and(|items| {
                items.iter().any(|item| {
                    item["kind"] == "event_driven"
                        && item["state"] == "completed"
                        && item["files"] == 1
                })
            })
            .then_some(())
    });
    service.stop();
}

#[test]
fn administrative_password_change_revokes_token_and_denials_are_audited() {
    let fixture = Fixture::new();
    let service = fixture.start(true);
    let mut client = fixture.administrator();
    let unprivileged = Client::new(fixture.endpoint.clone());
    assert_eq!(
        unprivileged
            .request(Command::Admin(AdminCommand::SetIdle { seconds: 120 }))
            .unwrap_err()
            .code,
        "ADMIN_SESSION_REQUIRED"
    );
    let replacement = fixture_password();
    assert_eq!(
        client
            .request(Command::Admin(AdminCommand::Change(replacement.clone())))
            .unwrap(),
        Payload::Done
    );
    assert_eq!(
        client
            .request(Command::Admin(AdminCommand::Logout))
            .unwrap_err()
            .code,
        "ADMIN_SESSION_INVALID"
    );
    let Payload::Session(session) = client
        .request(Command::Admin(AdminCommand::Login(replacement.clone())))
        .unwrap()
    else {
        panic!("missing new session")
    };
    client.set_session(session);
    assert_eq!(
        client
            .request(Command::Admin(AdminCommand::Logout))
            .unwrap(),
        Payload::Done
    );
    for _ in 0..5 {
        assert_eq!(
            client
                .request(Command::Admin(AdminCommand::Login(Password::new(
                    "bad".into()
                ))))
                .unwrap_err()
                .code,
            "ADMIN_LOGIN_DENIED"
        );
    }
    assert_eq!(
        client
            .request(Command::Admin(AdminCommand::Login(replacement.clone())))
            .unwrap_err()
            .code,
        "ADMIN_RATE_LIMITED"
    );
    let log = fs::read_to_string(fixture.root.join("state/logs/service.log")).unwrap();
    assert!(log.contains("ADMIN_SESSION_REQUIRED") && log.contains("ADMIN_PASSWORD_CHANGED"));
    assert!(!log.contains(std::str::from_utf8(replacement.bytes()).unwrap()));
    service.stop();
}

#[test]
fn maintenance_and_trust_are_scoped_and_integrity_failure_degrades_management() {
    use fortress_ipc::TrustedOperation;

    let fixture = Fixture::new();
    let source = fixture.root.join("scope");
    fs::create_dir(&source).unwrap();
    let service = fixture.start(true);
    let client = fixture.administrator();
    let directory = add(&client, &source, false, Vec::new());
    watching(&client, directory);
    let request = |action| client.request(Command::Admin(action)).unwrap();
    assert_eq!(
        request(AdminCommand::MaintenanceScoped {
            directory,
            seconds: 30,
            operation: TrustedOperation::Modify,
            reason: "Fixture maintenance window".into(),
        }),
        Payload::Done
    );
    let Payload::Admin(status) = request(AdminCommand::Status) else {
        panic!("missing admin status")
    };
    assert_eq!(status["maintenance"][0]["directory"], directory.to_string());
    let Payload::Admin(rules) = request(AdminCommand::MaintenanceRules) else {
        panic!("missing maintenance rules")
    };
    assert_eq!(rules["items"][0]["operation"], "modify");
    assert_eq!(rules["items"][0]["reason"], "Fixture maintenance window");
    assert_eq!(rules["items"][0]["effective"], false);
    fs::write(source.join("audit.txt"), b"fixture").unwrap();
    until(Duration::from_secs(4), || {
        (details(&client, directory).counters.created > 0).then_some(())
    });
    assert_eq!(
        request(AdminCommand::EndMaintenance { directory }),
        Payload::Done
    );
    let Payload::Admin(rules) = request(AdminCommand::MaintenanceRules) else {
        panic!("missing maintenance rules")
    };
    assert_eq!(rules["items"], serde_json::json!([]));

    let path = fixture.root.join("synthetic-program.exe");
    fs::write(&path, b"bytes for an executable identity test").unwrap();
    let Payload::Admin(grant) = request(AdminCommand::Trust {
        directory,
        executable: path.to_str().unwrap().to_owned(),
        operation: TrustedOperation::Modify,
        seconds: 60,
    }) else {
        panic!("missing trust record")
    };
    let id = grant["id"].as_str().unwrap().parse().unwrap();
    let Payload::Admin(verified) = request(AdminCommand::VerifyTrust { id }) else {
        panic!("missing verification")
    };
    assert_eq!(verified["identity_verified"], true);
    assert_eq!(verified["effective"], false);
    fs::write(&path, b"changed bytes").unwrap();
    let Payload::Admin(verified) = request(AdminCommand::VerifyTrust { id }) else {
        panic!("missing verification")
    };
    assert_eq!(verified["identity_verified"], false);
    service.stop();

    fs::write(
        fixture.root.join("state/admin/service.sha256"),
        b"malformed",
    )
    .unwrap();
    let service = fixture.start(true);
    let Payload::ProtectionCapabilities(capabilities) =
        client.request(Command::ProtectionCapabilities).unwrap()
    else {
        panic!("missing capabilities")
    };
    assert_eq!(capabilities.executable_integrity, "failed");
    assert!(capabilities.preventive_operations.is_empty() && !capabilities.automatic_recovery);
    assert_eq!(
        client
            .request(Command::Pause { id: directory })
            .unwrap_err()
            .code,
        "MANAGEMENT_UNAVAILABLE"
    );
    watching(&client, directory);
    service.stop();

    use sha2::{Digest, Sha256};
    let bytes = fs::read(env!("CARGO_BIN_EXE_fortress-service")).unwrap();
    let hash = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    fs::write(fixture.root.join("state/admin/service.sha256"), hash).unwrap();
    let service = fixture.start(true);
    let Payload::ProtectionCapabilities(capabilities) =
        client.request(Command::ProtectionCapabilities).unwrap()
    else {
        panic!("missing capabilities")
    };
    assert_eq!(
        capabilities.executable_integrity,
        "verified",
        "{}",
        fs::read_to_string(fixture.root.join("stderr.log")).unwrap()
    );
    assert!(capabilities.administrative_auth_available);
    service.stop();
}
