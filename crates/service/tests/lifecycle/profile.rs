use std::time::Instant;

use fortress_ipc::{
    BackupCommand, ConflictPolicy, Page, RecoveryCommand, RestoreRequest, RestoreSource,
    RiskCommand,
};
use serde_json::{Value, json};

use super::*;

#[path = "risk_windows.rs"]
mod risk_windows;

fn counters(pid: u32, volume: char) -> Value {
    let script = format!(
        "$p=Get-Process -Id {pid}; $m=Get-CimInstance Win32_Process -Filter 'ProcessId={pid}'; \
         $disk=Get-CimInstance Win32_PerfRawData_PerfDisk_LogicalDisk -Filter 'Name=''{volume}:'''; \
         @{{cpu=$p.CPU; ws=$p.WorkingSet64; peak_ws=$p.PeakWorkingSet64; \
         private=$p.PrivateMemorySize64; threads=$p.Threads.Count; handles=$p.HandleCount; read=$m.ReadTransferCount; write=$m.WriteTransferCount; \
         disk_read=$disk.DiskReadBytesPersec; disk_write=$disk.DiskWriteBytesPersec; \
         cpus=[Environment]::ProcessorCount}} | ConvertTo-Json -Compress"
    );
    let child = until(
        Duration::from_secs(8),
        || match std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
        {
            Ok(child) => Some(child),
            Err(error) if error.raw_os_error() == Some(32) => {
                thread::sleep(Duration::from_millis(150));
                None
            }
            Err(error) => panic!("Windows process counters unavailable: {error}"),
        },
    );
    assert!(
        child.status.success(),
        "Windows process counters unavailable: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    serde_json::from_slice(&child.stdout).unwrap()
}

fn phase(name: &str, pid: u32, volume: char, work: impl FnOnce()) {
    let before = counters(pid, volume);
    let start = Instant::now();
    work();
    let elapsed = start.elapsed().as_secs_f64();
    let after = counters(pid, volume);
    let difference = |key: &str| {
        after[key]
            .as_u64()
            .zip(before[key].as_u64())
            .map(|(end, start)| end.saturating_sub(start))
    };
    let cpu = after["cpu"].as_f64().unwrap_or(0.0) - before["cpu"].as_f64().unwrap_or(0.0);
    println!(
        "STAGE6_PROFILE={}",
        json!({
            "phase":name,"elapsed_s":elapsed,"cpu_s":cpu,"cpu_percent_estimate":cpu*100.0/(elapsed*after["cpus"].as_f64().unwrap()),
            "ws_bytes":after["ws"],"peak_ws_bytes":after["peak_ws"],"private_bytes":after["private"],
            "threads":after["threads"],"handles":after["handles"],
        "read_transfer_bytes":difference("read"),"write_transfer_bytes":difference("write"),
        "volume_read_bytes":difference("disk_read"),"volume_write_bytes":difference("disk_write")
        })
    );
}

fn store_result(client: &Client, command: BackupCommand) -> Value {
    let Payload::Backup(value) = client.request(Command::Backup(command)).unwrap() else {
        panic!("missing backup payload")
    };
    value
}

fn capture_snapshot(client: &Client, directory: DirectoryId) -> fortress_core::SnapshotId {
    let result = backup_job(
        client,
        BackupCommand::Create { directory },
        Duration::from_secs(300),
    );
    assert_eq!(result["state"], "completed", "{result}");
    result["snapshot"].as_str().unwrap().parse().unwrap()
}

fn backup_job(client: &Client, command: BackupCommand, timeout: Duration) -> Value {
    let job = store_result(client, command)["job"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    until(timeout, || {
        let status = store_result(client, BackupCommand::Job { id: job });
        (!matches!(status["state"].as_str(), Some("pending" | "running"))).then_some(status)
    })
}

fn restore_file(
    client: &Client,
    snapshot: fortress_core::SnapshotId,
    source: &str,
    directory: DirectoryId,
    target: &Path,
) {
    let request = |cmd| match client.request(Command::Recovery(cmd)).unwrap() {
        Payload::Backup(data) => data,
        reply => panic!("missing recovery result: {reply:?}"),
    };
    let plan = request(RecoveryCommand::Plan(RestoreRequest {
        source: RestoreSource::Snapshot {
            id: snapshot,
            paths: vec![source.into()],
        },
        destination: Some(directory),
        subdirectory: Some("verified".into()),
        policy: ConflictPolicy::FailOnConflict,
        bytes_per_second: None,
    }));
    let id = plan["job"]["id"].as_str().unwrap().parse().unwrap();
    request(RecoveryCommand::Start { plan: id });
    let result = until(Duration::from_secs(300), || {
        let result = request(RecoveryCommand::Status {
            job: id,
            page: Page::default(),
        });
        matches!(
            result["job"]["state"].as_str(),
            Some("completed" | "partial" | "failed" | "interrupted")
        )
        .then_some(result)
    });
    assert_eq!(result["job"]["state"], "completed", "{result}");
    assert!(target.join("verified").join(source).is_file());
}

fn volume_of(path: &Path) -> char {
    use std::path::{Component, Prefix};
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        panic!("missing Windows fixture drive")
    };
    match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => char::from(letter),
        _ => panic!("fixture needs a local disk"),
    }
}

#[test]
#[ignore = "measures release service resources under paired Windows conditions"]
fn stage912_service_resources() {
    let binary = std::env::var_os("FORTRESS_TEST_SERVICE_BINARY").expect("supply release service");
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.fortress-test/stage912");
    assert!(
        std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .starts_with(workspace.canonicalize().unwrap())
    );
    let fixture = Fixture::new();
    let source = fixture.root.join("workload");
    let destination = fixture.root.join("output");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&destination).unwrap();
    for i in 0..256 {
        fs::write(
            source.join(format!("fixture-{i:03}.txt")),
            b"fixed initial version\n",
        )
        .unwrap();
    }
    let service = fixture.start_binary(Path::new(&binary), true, &[]);
    let client = fixture.administrator();
    store_result(
        &client,
        BackupCommand::SetPolicy {
            directory: None,
            policy: fortress_ipc::BackupPolicy {
                mode: fortress_ipc::BackupMode::Manual,
                ..Default::default()
            },
        },
    );
    let first = add(&client, &source, true, Vec::new());
    let second = add(&client, &destination, true, Vec::new());
    watching(&client, first);
    watching(&client, second);
    until(Duration::from_secs(15), || {
        let points = store_result(
            &client,
            BackupCommand::Snapshots {
                directory: Some(first),
                after: None,
                limit: 5,
            },
        );
        points["items"]
            .as_array()?
            .iter()
            .any(|point| point["state"] == "completed" && point["files"] == 256)
            .then_some(())
    });
    let volume = volume_of(&source);
    let pid = service.0.as_ref().unwrap().id();
    thread::sleep(Duration::from_secs(6));
    phase("stage912-idle-before", pid, volume, || {
        thread::sleep(Duration::from_secs(15))
    });
    phase("stage912-observed-load", pid, volume, || {
        for burst in 0..10 {
            for i in 0..64 {
                fs::write(
                    source.join(format!("fixture-{i:03}.txt")),
                    format!("synthetic edit {burst}-{i}\n"),
                )
                .unwrap();
                fs::write(
                    destination.join(format!("copy-{i:03}.txt")),
                    b"generated output",
                )
                .unwrap();
            }
            thread::sleep(Duration::from_secs(1));
        }
    });
    thread::sleep(Duration::from_secs(6));
    phase("stage912-idle-after", pid, volume, || {
        thread::sleep(Duration::from_secs(15))
    });
    let Payload::Risk(metrics) = client
        .request(Command::Risk(RiskCommand::Diagnostics))
        .unwrap()
    else {
        panic!("missing risk diagnostics");
    };
    for id in [first, second] {
        let state = details(&client, id);
        assert_eq!(state.summary.state, MonitoringState::Watching);
        assert!(state.counters.processed > 0);
    }
    println!(
        "RISK_912_RESOURCES={}",
        json!({"writes":1280,"queue_high_water":metrics["queue_high_water"],
        "risk_queue_lost":metrics["risk_queue_lost"],"gap_signals":metrics["gap_signals"],
        "maximum_queue_ms":metrics["maximum_queue_ms"],"maximum_evaluation_us":metrics["maximum_evaluation_us"],
        "content_bytes":metrics["content_bytes"],"ring_bytes":metrics["ring_bytes"]})
    );
    service.stop();
}

#[test]
#[ignore = "runs the built-in Windows ZIP extraction with the production watcher"]
fn stage912_real_archive_extraction() {
    let binary = std::env::var_os("FORTRESS_TEST_SERVICE_BINARY").expect("supply release service");
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.fortress-test/stage912");
    assert!(
        std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .starts_with(workspace.canonicalize().unwrap())
    );
    let fixture = Fixture::new();
    let packages = fixture.root.join("package-source");
    let destination = fixture.root.join("package-output");
    fs::create_dir(&packages).unwrap();
    fs::create_dir(&destination).unwrap();
    for i in 0..36 {
        fs::write(
            packages.join(format!("sample-{i:03}.txt")),
            b"isolated zip document\n",
        )
        .unwrap();
    }
    let archive = fixture.root.join("sample.zip");
    let powershell = |script| {
        let result = Process::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("FORTRESS_TEST_ARCHIVE_IN", &packages)
            .env("FORTRESS_TEST_ARCHIVE_OUT", &destination)
            .env("FORTRESS_TEST_ARCHIVE_PATH", &archive)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    powershell(
        "$ErrorActionPreference='Stop'; Compress-Archive -LiteralPath $env:FORTRESS_TEST_ARCHIVE_IN -DestinationPath $env:FORTRESS_TEST_ARCHIVE_PATH",
    );
    let service = fixture.start_binary(Path::new(&binary), true, &[]);
    let client = fixture.administrator();
    let root = add(&client, &destination, true, Vec::new());
    watching(&client, root);
    powershell(
        "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::ExtractToDirectory($env:FORTRESS_TEST_ARCHIVE_PATH,$env:FORTRESS_TEST_ARCHIVE_OUT)",
    );
    until(Duration::from_secs(10), || {
        (details(&client, root).indexed_entries == 37).then_some(())
    });
    let limit = Instant::now() + Duration::from_secs(4);
    while Instant::now() < limit {
        let Payload::Risk(value) = client
            .request(Command::Risk(RiskCommand::Directory { id: root }))
            .unwrap()
        else {
            panic!("missing directory assessment");
        };
        assert_eq!(value["assessment"]["incident_candidate"], false, "{value}");
        if let Some(id) = value["incident"].as_str() {
            let Payload::Risk(recorded) = client
                .request(Command::Risk(RiskCommand::Incident {
                    id: id.parse().unwrap(),
                }))
                .unwrap()
            else {
                panic!("missing gap investigation");
            };
            assert_eq!(recorded["state"], "investigating", "{recorded}");
            assert_eq!(
                recorded["evidence"]["assessment"]["incident_candidate"], false,
                "{recorded}"
            );
        }
        thread::sleep(Duration::from_millis(250));
    }
    let observed = details(&client, root);
    assert_eq!(observed.summary.state, MonitoringState::Watching);
    assert_eq!(
        fs::read(destination.join("package-source/sample-035.txt")).unwrap(),
        b"isolated zip document\n"
    );
    println!(
        "RISK_912_ZIP={}",
        json!({"files":36,"indexed":observed.indexed_entries,"watcher":observed.counters})
    );
    service.stop();
}

#[test]
#[ignore = "native Windows acceptance with an isolated state directory and unique IPC endpoint"]
fn diploma_windows_driverless() {
    use fortress_ipc::{BackupMode, BackupPolicy, VerifyTarget};
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    let source = fixture.root.join("source");
    let destination = fixture.root.join("destination");
    fs::create_dir_all(source.join("tree/nested")).unwrap();
    fs::create_dir(&destination).unwrap();
    let old = [
        ("version.txt", &b"version before change"[..]),
        ("tree/remove.txt", &b"content removed"[..]),
        ("tree/nested/move.txt", &b"content moved"[..]),
    ];
    for (name, content) in old {
        fs::write(source.join(name), content).unwrap();
    }
    let binary = std::env::var_os("FORTRESS_TEST_SERVICE_BINARY");
    let start = || match &binary {
        Some(path) => fixture.start_binary(Path::new(path), true, &[]),
        None => fixture.start(true),
    };
    let service = start();
    let client = fixture.administrator();
    let Payload::ProtectionCapabilities(caps) =
        client.request(Command::ProtectionCapabilities).unwrap()
    else {
        panic!("missing capabilities")
    };
    assert!(
        !caps.kernel_backend_connected && !caps.process_attribution && !caps.automatic_recovery
    );
    assert_eq!(caps.audit_backend, "read_directory_changes");
    assert_eq!(caps.kernel_audit.state, "disabled");
    let policy = BackupPolicy {
        mode: BackupMode::Manual,
        ..Default::default()
    };
    store_result(
        &client,
        BackupCommand::SetPolicy {
            directory: None,
            policy: policy.clone(),
        },
    );
    let watched = add(&client, &source, true, vec!["excluded".into()]);
    let target = add(&client, &destination, true, Vec::new());
    watching(&client, watched);
    watching(&client, target);
    let initial = until(Duration::from_secs(15), || {
        store_result(
            &client,
            BackupCommand::Snapshots {
                directory: Some(watched),
                after: None,
                limit: 8,
            },
        )["items"]
            .as_array()?
            .iter()
            .find(|row| row["state"] == "completed" && row["files"] == 3)
            .map(|row| row["id"].as_str().unwrap().parse().unwrap())
    });
    let before = details(&client, watched).counters;
    let wait_for = |label, predicate: &dyn Fn(fortress_ipc::Counters) -> bool| {
        let limit = Instant::now() + Duration::from_secs(8);
        loop {
            let after = details(&client, watched).counters;
            if predicate(after) {
                break after;
            }
            assert!(Instant::now() < limit, "{label}: {before:?} → {after:?}");
            thread::sleep(Duration::from_millis(100));
        }
    };
    fs::write(source.join("version.txt"), b"a later version").unwrap();
    wait_for("modify", &|after| after.modified > before.modified);
    fs::remove_file(source.join("tree/remove.txt")).unwrap();
    wait_for("remove", &|after| after.removed > before.removed);
    fs::rename(
        source.join("tree/nested/move.txt"),
        source.join("tree/nested/renamed.txt"),
    )
    .unwrap();
    let rename = wait_for("rename", &|after| after.renamed > before.renamed);
    fs::rename(
        source.join("tree/nested/renamed.txt"),
        source.join("moved.txt"),
    )
    .unwrap();
    let moved = wait_for("move", &|after| {
        after.renamed > rename.renamed
            || (after.removed > rename.removed && after.created > rename.created)
    });
    fs::write(source.join("created.txt"), b"new content").unwrap();
    let events = wait_for("create", &|after| after.created > moved.created);
    let next = capture_snapshot(&client, watched);
    assert_ne!(initial, next);
    let recover = |command| match client.request(Command::Recovery(command)).unwrap() {
        Payload::Backup(data) => data,
        reply => panic!("unexpected recovery reply {reply:?}"),
    };
    let history = recover(RecoveryCommand::Browse {
        id: next,
        parent: String::new(),
        page: Page::default(),
    });
    let file: fortress_core::FileId = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["path"] == "version.txt")
        .unwrap()["file_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let versions = recover(RecoveryCommand::Versions {
        id: file,
        page: Page::default(),
    });
    assert_eq!(versions["items"].as_array().unwrap().len(), 2, "{versions}");
    let denied = Client::new(fixture.endpoint.clone())
        .exchange(
            Request::new(Command::Backup(BackupCommand::Create {
                directory: watched,
            })),
            false,
        )
        .unwrap_err();
    assert_eq!(denied.code, "ACCESS_DENIED");

    let mut sha_matches = 0;
    for (folder, point, selection, expected) in [
        ("single", initial, vec!["version.txt"], vec![old[0]]),
        (
            "multiple",
            initial,
            vec!["version.txt", "tree/remove.txt"],
            vec![old[0], old[1]],
        ),
        ("directory", initial, vec!["tree"], vec![old[1], old[2]]),
        (
            "latest",
            next,
            vec!["version.txt", "moved.txt", "created.txt"],
            vec![
                ("version.txt", &b"a later version"[..]),
                ("moved.txt", old[2].1),
                ("created.txt", &b"new content"[..]),
            ],
        ),
    ] {
        let plan = recover(RecoveryCommand::Plan(RestoreRequest {
            source: RestoreSource::Snapshot {
                id: point,
                paths: selection.into_iter().map(str::to_owned).collect(),
            },
            destination: Some(target),
            subdirectory: Some(folder.into()),
            policy: ConflictPolicy::FailOnConflict,
            bytes_per_second: None,
        }));
        let id = plan["job"]["id"].as_str().unwrap().parse().unwrap();
        recover(RecoveryCommand::Start { plan: id });
        let result = until(Duration::from_secs(15), || {
            let value = recover(RecoveryCommand::Status {
                job: id,
                page: Page::default(),
            });
            matches!(
                value["job"]["state"].as_str(),
                Some("completed" | "partial" | "failed" | "interrupted")
            )
            .then_some(value)
        });
        assert_eq!(result["job"]["state"], "completed", "{result}");
        for (name, bytes) in expected {
            assert_eq!(
                Sha256::digest(fs::read(destination.join(folder).join(name)).unwrap()),
                Sha256::digest(bytes)
            );
            sha_matches += 1;
        }
        watching(&client, target);
    }
    assert!(!destination.join("directory/version.txt").exists());
    assert_eq!(
        backup_job(
            &client,
            BackupCommand::Verify {
                target: VerifyTarget::Store
            },
            Duration::from_secs(15)
        )["state"],
        "completed"
    );
    let service_pid = service.0.as_ref().unwrap().id();
    phase(
        "driverless-idle-10s",
        service_pid,
        volume_of(&source),
        || thread::sleep(Duration::from_secs(10)),
    );
    service.stop();
    fs::write(source.join("offline.txt"), b"written while stopped").unwrap();
    let service = start();
    let renewed = fixture.administrator();
    watching(&renewed, watched);
    watching(&renewed, target);
    assert_eq!(details(&renewed, watched).options.exclusions, ["excluded"]);
    assert_eq!(
        store_result(&renewed, BackupCommand::Policy { directory: None })["policy"],
        json!(policy)
    );
    let expected_index: usize = ["", "tree", "tree/nested"]
        .into_iter()
        .map(|folder| fs::read_dir(source.join(folder)).unwrap().count())
        .sum();
    assert_eq!(expected_index, 6);
    assert_eq!(details(&renewed, watched).indexed_entries, expected_index);
    let offline = capture_snapshot(&renewed, watched);
    restore_file(&renewed, offline, "offline.txt", target, &destination);
    assert_eq!(
        Sha256::digest(fs::read(destination.join("verified/offline.txt")).unwrap()),
        Sha256::digest(b"written while stopped")
    );
    service.stop();
    stage9_vault_check(&fixture.root);
    println!(
        "DIPLOMA_WINDOWS={}",
        json!({"sha256_matches":sha_matches+1,"monitor_events":events,"roots":2,
        "version_history":2,"restart_indexed":expected_index,"ipc_without_session":denied.code,"source":"read_directory_changes",
        "driver_connected":false,"automatic_recovery":false,"sqlite_quick_check":"ok"})
    );
}

#[test]
#[ignore = "native large-tree benchmark; run serially on a local disk"]
fn stage92_catalog_profile() {
    let baseline = std::env::var_os("FORTRESS_STAGE92_BASELINE").is_some();
    let counts: &[usize] = if baseline {
        &[1_000, 10_000, 16_384, 16_385]
    } else {
        &[1_000, 10_000, 16_384, 16_385, 50_000, 100_000]
    };
    for &count in counts {
        let fixture = Fixture::new();
        let source = fixture.root.join("catalog");
        fs::create_dir(&source).unwrap();
        for index in 0..count {
            fs::write(source.join(format!("f{index:06}.txt")), b"fixture\n").unwrap();
        }
        let service = fixture.start(true);
        let client = fixture.administrator();
        phase(
            &format!("catalog-{count}"),
            service.0.as_ref().unwrap().id(),
            volume_of(&source),
            || {
                let directory = add(&client, &source, true, Vec::new());
                let job = until(Duration::from_secs(300), || {
                    let result = store_result(
                        &client,
                        BackupCommand::Jobs {
                            after: None,
                            limit: 4,
                        },
                    );
                    result["items"]
                        .as_array()?
                        .iter()
                        .find(|job| !matches!(job["state"].as_str(), Some("pending" | "running")))
                        .cloned()
                });
                let expected = if baseline && count > 16_384 {
                    "failed"
                } else {
                    "completed"
                };
                assert_eq!(job["state"], expected, "{job}");
                if expected == "failed" {
                    assert_eq!(job["message"], "BACKUP_INVENTORY_LIMIT");
                } else {
                    let points = store_result(
                        &client,
                        BackupCommand::Snapshots {
                            directory: Some(directory),
                            after: None,
                            limit: 4,
                        },
                    );
                    let point = &points["items"][0];
                    assert_eq!(point["files"], count as u64, "{point}");
                    assert_eq!(point["skipped"], 0, "{point}");
                }
                println!(
                    "STAGE92_BOUNDARY count={count} job={job} monitor={:?}",
                    details(&client, directory).summary.state
                );
            },
        );
    }
}

#[test]
#[ignore = "100,000-file local capture and SHA-256 verification of selected and complete restores"]
fn stage92_full_restore() {
    full_restore(false);
}

#[cfg(windows)]
#[test]
#[ignore = "100,000-file restore with monitoring active on the dedicated Windows VM"]
fn stage93_full_restore_while_watching() {
    full_restore(true);
}

#[test]
#[ignore = "provisions a synthetic root in the isolated Windows SCM audit fixture"]
fn stage93_scm_audit_fixture() {
    assert!(
        std::env::var("COMPUTERNAME").is_ok_and(|name| name.eq_ignore_ascii_case("FORTRESS-WIN"))
    );
    let root = PathBuf::from(
        std::env::var_os("FORTRESS_TEST_SCM_AUDIT_ROOT").expect("dedicated SCM audit root"),
    );
    let second = std::env::var_os("FORTRESS_TEST_SCM_AUDIT_SECOND_ROOT").map(PathBuf::from);
    for path in std::iter::once(&root).chain(second.iter()) {
        let fixture_id = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("scm-audit-"))
            .and_then(|id| id.parse::<DirectoryId>().ok());
        assert!(
            path.is_absolute()
                && path.is_dir()
                && path.parent().and_then(Path::parent).is_none()
                && fixture_id.is_some()
                && volume_of(path) != 'C'
        );
    }
    let mut client = Client::new(fortress_ipc::default_endpoint());
    let Payload::Admin(admin) = client
        .request(Command::Admin(AdminCommand::Status))
        .unwrap()
    else {
        panic!("missing admin status for the SCM audit fixture");
    };
    assert_eq!(admin["enrolled"], false, "expected isolated service state");
    let vault_mode = std::env::var_os("FORTRESS_TEST_SCM_VAULT_WORKSPACE").is_some();
    let password = if vault_mode {
        scm_fixture_password()
    } else {
        fixture_password()
    };
    client
        .request(Command::Admin(AdminCommand::Enroll(password.clone())))
        .unwrap();
    let Payload::Session(session) = client
        .request(Command::Admin(AdminCommand::Login(password)))
        .unwrap()
    else {
        panic!("could not authorize the SCM audit fixture");
    };
    client.set_session(session);
    if vault_mode {
        store_result(
            &client,
            BackupCommand::SetPolicy {
                directory: None,
                policy: fortress_ipc::BackupPolicy {
                    mode: fortress_ipc::BackupMode::Manual,
                    keep_minimum: 1,
                    keep_maximum: 1,
                    ..Default::default()
                },
            },
        );
    }
    let id = add(&client, &root, true, Vec::new());
    watching(&client, id);
    let second_id = second.as_ref().map(|path| {
        assert_ne!(path, &root);
        let id = add(&client, path, vault_mode, Vec::new());
        watching(&client, id);
        id
    });
    let Payload::ProtectionCapabilities(capabilities) =
        client.request(Command::ProtectionCapabilities).unwrap()
    else {
        panic!("missing SCM protection capabilities");
    };
    assert!(!capabilities.automatic_recovery);
    client
        .request(Command::Admin(AdminCommand::Logout))
        .unwrap();
    println!("STAGE93_SCM_AUDIT_ROOT={id}");
    if let Some(id) = second_id {
        println!("STAGE93_SCM_AUDIT_SECOND_ROOT={id}");
    }
}

fn scm_fixture_password() -> Password {
    let mut input = zeroize::Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut input).unwrap();
    let value = input.trim();
    assert!(value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit()));
    Password::new(value.to_owned())
}

#[test]
#[ignore = "uses the isolated Windows SCM state and its two active Minifilter scopes"]
fn stage93_scm_vault_while_auditing() {
    use fortress_ipc::VerifyTarget;
    use fortress_platform_windows::vault::{identity, verify_private_directory};
    use sha2::{Digest, Sha256};
    use std::io::{Seek, SeekFrom};

    assert!(
        std::env::var("COMPUTERNAME").is_ok_and(|name| name.eq_ignore_ascii_case("FORTRESS-WIN"))
    );
    let workspace = PathBuf::from(std::env::var_os("FORTRESS_TEST_SCM_VAULT_WORKSPACE").unwrap());
    assert_eq!(workspace.parent(), Some(Path::new(r"C:\FortressTest")));
    assert!(
        workspace
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("scm-audit-"))
            .is_some_and(|id| id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
    );
    let origin: DirectoryId = std::env::var("FORTRESS_TEST_SCM_VAULT_ORIGIN")
        .unwrap()
        .parse()
        .unwrap();
    let destination: DirectoryId = std::env::var("FORTRESS_TEST_SCM_VAULT_DESTINATION")
        .unwrap()
        .parse()
        .unwrap();
    let mut client = Client::new(fortress_ipc::default_endpoint());
    let verify = BackupCommand::Verify {
        target: VerifyTarget::Store,
    };
    assert_eq!(
        client
            .exchange(Request::new(Command::Backup(verify.clone())), false)
            .unwrap_err()
            .code,
        "ACCESS_DENIED"
    );
    let Payload::Session(session) = client
        .request(Command::Admin(AdminCommand::Login(scm_fixture_password())))
        .unwrap()
    else {
        panic!("missing SCM fixture session");
    };
    client.set_session(session);
    let source = PathBuf::from(details(&client, origin).options.path);
    let target = PathBuf::from(details(&client, destination).options.path);
    assert_ne!(source, target);
    for root in [&source, &target] {
        assert_eq!(
            std::fs::canonicalize(root).unwrap().file_name(),
            root.file_name()
        );
        assert!(root.parent().and_then(Path::parent).is_none() && volume_of(root) != 'C');
        assert!(
            root.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix("scm-audit-"))
                .and_then(|id| id.parse::<DirectoryId>().ok())
                .is_some()
        );
    }
    let read_audit = || {
        let Payload::ProtectionCapabilities(status) =
            client.request(Command::ProtectionCapabilities).unwrap()
        else {
            panic!("missing SCM capabilities");
        };
        assert!(!status.automatic_recovery && status.vault_available && status.recovery_available);
        (status.kernel_audit.state == "sampled").then_some(status.kernel_audit)
    };
    let mut audit_peak = 0;
    until(Duration::from_secs(12), &read_audit);
    watching(&client, origin);
    watching(&client, destination);
    let name = "two-versions.txt";
    let path = source.join(name);
    let first = b"alpha SCM fixture content\n";
    let second = b"bravo SCM fixture content\n";
    assert_eq!(first.len(), second.len());
    let mark = || identity(&File::open(&path).unwrap()).unwrap();
    fs::write(&path, first).unwrap();
    fs::write(source.join("deleted.txt"), b"archived only\n").unwrap();
    let mark_one = mark();
    let old = capture_snapshot(&client, origin);
    assert_eq!(mark(), mark_one);
    assert_eq!(
        store_result(
            &client,
            BackupCommand::Pin {
                id: old,
                pinned: true
            }
        )["pinned"],
        true
    );
    thread::sleep(Duration::from_millis(30));
    fs::write(&path, second).unwrap();
    fs::remove_file(source.join("deleted.txt")).unwrap();
    let mark_two = mark();
    assert_eq!(mark_one.0, mark_two.0);
    assert_ne!(mark_one.1, mark_two.1);
    let new = capture_snapshot(&client, origin);
    assert_eq!(mark(), mark_two);
    assert_ne!(old, new);

    let db = rusqlite::Connection::open_with_flags(
        workspace.join("state/storage/metadata.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.busy_timeout(Duration::from_secs(3)).unwrap();
    let stored = |point: fortress_core::SnapshotId| -> (String, i64, Vec<u8>, String) {
        db.query_row(
            "SELECT t.identity, v.change_stamp, o.sha256, o.id FROM snapshot_entries e \
            JOIN file_versions v ON v.id=e.version_id JOIN tracked_files t ON t.id=v.tracked_id \
            JOIN storage_objects o ON o.id=v.object_id WHERE e.snapshot_id=?1 AND e.path=?2",
            [point.to_string(), name.to_owned()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap()
    };
    let saved_first = stored(old);
    let saved_second = stored(new);
    assert_eq!((&saved_first.0, saved_first.1), (&mark_one.0, mark_one.1));
    assert_eq!((&saved_second.0, saved_second.1), (&mark_two.0, mark_two.1));
    assert_eq!(saved_first.2, Sha256::digest(first).to_vec());
    assert_eq!(saved_second.2, Sha256::digest(second).to_vec());
    assert_ne!(saved_first.3, saved_second.3);

    let verify_store = || backup_job(&client, verify.clone(), Duration::from_secs(12));
    assert_eq!(verify_store()["state"], "completed");
    let clean = store_result(&client, BackupCommand::Status)["last_check"].clone();
    assert!(clean["objects_checked"].as_u64().unwrap() >= 3);
    assert_eq!(clean["damaged"], 0);
    assert_eq!(clean["missing"], 0);
    let pruning = backup_job(
        &client,
        BackupCommand::Prune { dry_run: false },
        Duration::from_secs(12),
    );
    assert_eq!(pruning["state"], "completed", "{pruning}");
    restore_file(&client, old, name, destination, &target);
    restore_file(&client, old, "deleted.txt", destination, &target);
    let restored = target.join("verified").join(name);
    assert_eq!(
        Sha256::digest(fs::read(&restored).unwrap()),
        Sha256::digest(first)
    );
    assert_eq!(
        Sha256::digest(fs::read(target.join("verified/deleted.txt")).unwrap()),
        Sha256::digest(b"archived only\n")
    );
    fs::remove_file(&restored).unwrap();
    restore_file(&client, new, name, destination, &target);
    assert_eq!(
        Sha256::digest(fs::read(&restored).unwrap()),
        Sha256::digest(second)
    );
    let post_prune = store_result(&client, BackupCommand::Snapshot { id: old });
    assert_eq!(post_prune["pinned"], true);

    let storage = workspace.join("state/storage");
    verify_private_directory(&storage.join("objects")).unwrap();
    assert!(
        saved_second.3.len() == 64 && saved_second.3.bytes().all(|byte| byte.is_ascii_hexdigit())
    );
    let object_path = storage.join("objects").join(&saved_second.3);
    let mut object = OpenOptions::new()
        .read(true)
        .write(true)
        .open(object_path)
        .unwrap();
    assert!(object.metadata().unwrap().len() > 100);
    object.seek(SeekFrom::End(-1)).unwrap();
    let mut final_byte = [0];
    object.read_exact(&mut final_byte).unwrap();
    let change = |file: &mut File, byte| {
        file.seek(SeekFrom::End(-1)).unwrap();
        file.write_all(&[byte]).unwrap();
        file.sync_all().unwrap();
    };
    change(&mut object, final_byte[0] ^ 0x01);
    let rejected = verify_store();
    let damaged = store_result(&client, BackupCommand::Status)["last_check"].clone();
    change(&mut object, final_byte[0]);
    drop(object);
    assert_eq!(rejected["state"], "partial");
    assert_eq!(damaged["damaged"], 1);
    assert_eq!(
        store_result(&client, BackupCommand::Snapshot { id: new })["integrity"],
        "damaged"
    );
    assert_eq!(
        store_result(&client, BackupCommand::Snapshot { id: old })["integrity"],
        "verified"
    );
    stage9_vault_check(&workspace);
    assert_eq!(
        db.query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
    until(Duration::from_secs(8), || {
        for index in 0..4 {
            fs::write(
                source.join(format!("scm-success-probe-{index}.txt")),
                b"audit and vault active",
            )
            .unwrap();
        }
        let status = read_audit()?;
        let sample = status.minifilter_sample?;
        audit_peak = audit_peak.max(sample.records_with_file_id.unwrap_or_default());
        (audit_peak > 0).then_some(())
    });
    watching(&client, origin);
    watching(&client, destination);
    println!(
        "STAGE93_SCM_VAULT={}",
        json!({"sha256_matches":3,"version_stamps_distinct":true,"same_file_identity":true,
        "verified_objects":clean["objects_checked"],"damaged_detected":damaged["damaged"],"pruned_pin_retained":true,
        "sqlite_integrity":"ok","unauthorized_verify":"ACCESS_DENIED","audit_records_with_file_id":audit_peak,
        "watchers":"watching","automatic_recovery":false})
    );
}

fn full_restore(watch_destination: bool) {
    use sha2::{Digest, Sha256};

    const COUNT: usize = 100_000;
    let fixture = Fixture::new();
    let source = fixture.root.join("mixed");
    let target = fixture.root.join("target");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&target).unwrap();
    let nested = format!(
        "каталог/{}/{}/данные",
        "long-".repeat(17),
        "path-".repeat(17)
    );
    fs::create_dir_all(source.join(&nested)).unwrap();
    fs::create_dir(source.join("empty-directory")).unwrap();
    let path = |index: usize| {
        if index >= COUNT - 4 {
            format!("{nested}/файл-{index}.txt")
        } else {
            format!("f{index:06}.txt")
        }
    };
    let contents = |index: usize| {
        if index.is_multiple_of(1024) {
            Vec::new()
        } else if index.is_multiple_of(2053) || index >= COUNT - 4 {
            format!("synthetic unique object {index}\n").into_bytes()
        } else {
            b"repeated content\n".to_vec()
        }
    };
    for index in 0..COUNT {
        fs::write(source.join(path(index)), contents(index)).unwrap();
    }
    let service = if watch_destination {
        match std::env::var_os("FORTRESS_TEST_SERVICE_BINARY") {
            Some(binary) => fixture.start_binary(Path::new(&binary), true, &[]),
            None => fixture.start(true),
        }
    } else {
        fixture.start(true)
    };
    let client = fixture.administrator();
    let pid = service.0.as_ref().unwrap().id();
    let volume = volume_of(&source);
    store_result(
        &client,
        BackupCommand::SetPolicy {
            directory: None,
            policy: fortress_ipc::BackupPolicy {
                mode: fortress_ipc::BackupMode::Manual,
                ..Default::default()
            },
        },
    );
    let mut origin = None;
    let mut snapshot = None;
    phase("mixed-catalog-and-watch", pid, volume, || {
        let id = add(&client, &source, true, Vec::new());
        let point = until(Duration::from_secs(300), || {
            let value = store_result(
                &client,
                BackupCommand::Snapshots {
                    directory: Some(id),
                    after: None,
                    limit: 1,
                },
            );
            value["items"]
                .as_array()?
                .iter()
                .find(|point| !matches!(point["state"].as_str(), Some("pending" | "running")))
                .cloned()
        });
        assert_eq!(point["state"], "completed", "{point}");
        assert_eq!(point["files"], COUNT as u64, "{point}");
        assert_eq!(point["skipped"], 0, "{point}");
        watching(&client, id);
        origin = Some(id);
        snapshot = Some(point["id"].as_str().unwrap().parse().unwrap());
    });
    let origin = origin.unwrap();
    let snapshot = snapshot.unwrap();
    let destination = add(&client, &target, true, Vec::new());
    watching(&client, destination);
    if !watch_destination {
        client.request(Command::Pause { id: destination }).unwrap();
    }
    let recovery = |cmd| match client.request(Command::Recovery(cmd)).unwrap() {
        Payload::Backup(data) => data,
        reply => panic!("missing recovery result: {reply:?}"),
    };
    for offset in [1, 50_001, 99_951] {
        let page = recovery(RecoveryCommand::Browse {
            id: snapshot,
            parent: String::new(),
            page: Page {
                offset,
                limit: Some(32),
            },
        });
        assert_eq!(
            page["items"][0]["path"],
            path(offset as usize - 1),
            "{page}"
        );
        assert_eq!(page["next_offset"], offset + 32, "{page}");
    }
    let page = recovery(RecoveryCommand::Browse {
        id: snapshot,
        parent: nested.clone(),
        page: Page::default(),
    });
    assert_eq!(page["items"].as_array().unwrap().len(), 4);
    let selected = [0, COUNT / 2, COUNT - 1];
    for (label, indices) in [("selected", selected.as_slice()), ("complete", &[][..])] {
        if indices.is_empty() {
            fs::write(source.join(path(2)), b"second point only\n").unwrap();
            let incremental = capture_snapshot(&client, origin);
            let point = store_result(&client, BackupCommand::Snapshot { id: incremental });
            assert_eq!(point["files"], COUNT as u64, "{point}");
            assert_eq!(point["changed"], 1, "{point}");
            for index in 0..COUNT {
                fs::remove_file(source.join(path(index))).unwrap();
            }
        }
        phase(&format!("mixed-{label}-restore"), pid, volume, || {
            let planning_started = Instant::now();
            let plan = recovery(RecoveryCommand::Plan(RestoreRequest {
                source: RestoreSource::Snapshot {
                    id: snapshot,
                    paths: indices.iter().map(|&index| path(index)).collect(),
                },
                destination: Some(destination),
                subdirectory: Some(label.into()),
                policy: ConflictPolicy::FailOnConflict,
                bytes_per_second: None,
            }));
            let reply_ms = planning_started.elapsed().as_millis();
            let job = plan["job"]["id"].as_str().unwrap().parse().unwrap();
            assert_eq!(plan["job"]["state"], "planning", "{plan}");
            assert!(
                client
                    .request(Command::Recovery(RecoveryCommand::Start { plan: job }))
                    .is_err()
            );
            let plan = until(Duration::from_secs(180), || {
                let result = recovery(RecoveryCommand::Status {
                    job,
                    page: Page {
                        offset: 0,
                        limit: Some(1),
                    },
                });
                if result["job"]["state"] == "planning" {
                    thread::sleep(Duration::from_millis(100));
                    None
                } else {
                    Some(result)
                }
            });
            assert_eq!(plan["job"]["state"], "planned", "{plan}");
            println!(
                "STAGE92_PLAN label={label} reply_ms={reply_ms} ready_ms={}",
                planning_started.elapsed().as_millis()
            );
            let expected_count = if indices.is_empty() {
                COUNT
            } else {
                indices.len()
            } as u64;
            assert_eq!(plan["job"]["planned_files"], expected_count, "{plan}");
            assert!(target.join(label).read_dir().is_err());
            if watch_destination {
                watching(&client, destination);
            }
            recovery(RecoveryCommand::Start { plan: job });
            let mut previous_step = 0;
            let mut retries = 0;
            let mut consecutive = 0;
            let mut max_ipc_ms = 0;
            let result = until(Duration::from_secs(2700), || {
                let poll = Instant::now();
                let response = client.request(Command::Recovery(RecoveryCommand::Status {
                    job,
                    page: Page {
                        offset: 0,
                        limit: Some(1),
                    },
                }));
                let result = match response {
                    Ok(Payload::Backup(data)) => {
                        consecutive = 0;
                        max_ipc_ms = max_ipc_ms.max(poll.elapsed().as_millis());
                        data
                    }
                    Err(error) if error.code == "TRANSPORT_UNAVAILABLE" && consecutive < 3 => {
                        retries += 1;
                        consecutive += 1;
                        thread::sleep(Duration::from_secs(1));
                        return None;
                    }
                    reply => panic!("restore status unavailable: {reply:?}"),
                };
                let restored = result["job"]["restored_files"].as_u64().unwrap();
                if restored / 10_000 > previous_step {
                    if watch_destination {
                        let monitor = details(&client, destination).summary.state;
                        assert_ne!(monitor, MonitoringState::Paused);
                        println!(
                            "STAGE93_DESTINATION label={label} files={restored} monitor={monitor:?}"
                        );
                    }
                    println!("STAGE92_RESTORE label={label} files={restored}");
                    previous_step = restored / 10_000;
                }
                if matches!(
                    result["job"]["state"].as_str(),
                    Some("pending" | "preparing" | "in_progress" | "verifying")
                ) {
                    thread::sleep(Duration::from_millis(900));
                    None
                } else {
                    Some(result)
                }
            });
            assert_eq!(result["job"]["state"], "completed", "{result}");
            assert_eq!(result["job"]["restored_files"], expected_count, "{result}");
            println!(
                "STAGE92_STATUS label={label} transport_retries={retries} max_successful_ms={max_ipc_ms}"
            );
        });
        let verify = |index| {
            let relative = path(index);
            let saved = fs::read(target.join(label).join(&relative)).unwrap();
            assert_eq!(
                Sha256::digest(saved),
                Sha256::digest(contents(index)),
                "{relative}"
            );
        };
        if indices.is_empty() {
            for index in 0..COUNT {
                verify(index);
            }
            assert!(target.join(label).join("empty-directory").is_dir());
            assert_eq!(fs::read_dir(target.join(label)).unwrap().count(), COUNT - 2);
            assert_eq!(
                fs::read_dir(target.join(label).join(&nested))
                    .unwrap()
                    .count(),
                4
            );
        } else {
            for &index in indices {
                verify(index);
            }
            assert!(!target.join(label).join(path(1)).exists());
        }
    }
    assert_eq!(
        details(&client, origin).summary.state,
        MonitoringState::Watching
    );
    if watch_destination {
        watching(&client, destination);
    }
    service.stop();
    stage9_vault_check(&fixture.root);
}

#[test]
#[ignore = "requires the previous Fortress release built from ea7cd197 for bidirectional compatibility"]
fn stage92_previous_binary() {
    use sha2::{Digest, Sha256};
    let previous =
        std::env::var_os("FORTRESS_STAGE92_PREVIOUS_SERVICE").expect("previous release path");
    let fixture = Fixture::new();
    let input = fixture.root.join("legacy");
    let output = fixture.root.join("new-restore");
    let legacy_output = fixture.root.join("legacy-restore");
    fs::create_dir(&input).unwrap();
    fs::create_dir(&output).unwrap();
    fs::create_dir(&legacy_output).unwrap();
    let first = b"legacy point fixture";
    let second = b"new point fixture";
    fs::write(input.join("saved.txt"), first).unwrap();
    let service = fixture.start_binary(Path::new(&previous), true, &[]);
    let client = fixture.administrator();
    let origin = add(&client, &input, true, Vec::new());
    let point = closed_snapshot(&client, origin);
    service.stop();

    let service = fixture.start(true);
    let client = fixture.administrator();
    let destination = add(&client, &output, true, Vec::new());
    restore_file(&client, point, "saved.txt", destination, &output);
    assert_eq!(
        Sha256::digest(fs::read(output.join("verified/saved.txt")).unwrap()),
        Sha256::digest(first)
    );
    fs::write(input.join("saved.txt"), second).unwrap();
    let converted = capture_snapshot(&client, origin);
    service.stop();

    let service = fixture.start_binary(Path::new(&previous), true, &[]);
    let client = fixture.administrator();
    let destination = add(&client, &legacy_output, true, Vec::new());
    restore_file(&client, converted, "saved.txt", destination, &legacy_output);
    assert_eq!(
        Sha256::digest(fs::read(legacy_output.join("verified/saved.txt")).unwrap()),
        Sha256::digest(second)
    );
    service.stop();
    stage9_vault_check(&fixture.root);
}

#[test]
#[ignore = "native burst, lost notifications, and convergence on the Windows fixture"]
fn stage92_native_rescan() {
    use fortress_ipc::{BackupMode, BackupPolicy};
    use sha2::{Digest, Sha256};
    let fixture = Fixture::new();
    let source = fixture.root.join("observed");
    let target = fixture.root.join("restored");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&target).unwrap();
    let original = b"stable before burst";
    let changed = b"fresh after burst";
    fs::write(source.join("document.txt"), original).unwrap();
    let service = fixture.start(true);
    let client = fixture.administrator();
    store_result(
        &client,
        BackupCommand::SetPolicy {
            directory: None,
            policy: BackupPolicy {
                mode: BackupMode::Manual,
                ..Default::default()
            },
        },
    );
    let origin = add(&client, &source, true, Vec::new());
    let saved = closed_snapshot(&client, origin);
    let destination = add(&client, &target, true, Vec::new());
    watching(&client, origin);
    for round in 0..3 {
        thread::scope(|scope| {
            for worker in 0..8 {
                let source = &source;
                scope.spawn(move || {
                    let suffix = "x".repeat(160);
                    for number in 0..800 {
                        let path = source.join(format!("burst-{worker}-{number:04}-{suffix}"));
                        fs::write(&path, b"transient fixture").unwrap();
                        fs::remove_file(path).unwrap();
                    }
                });
            }
        });
        let status = details(&client, origin);
        println!(
            "STAGE92_BURST round={} state={:?} native_gaps={} dropped={}",
            round + 1,
            status.summary.state,
            status.counters.native_gaps,
            status.counters.dropped
        );
        if status.counters.native_gaps + status.counters.dropped > 0 {
            break;
        }
    }
    fs::write(source.join("document.txt"), changed).unwrap();
    fs::write(source.join("remaining.txt"), b"present at convergence").unwrap();
    let deadline = Instant::now() + Duration::from_secs(45);
    let status = loop {
        let status = details(&client, origin);
        if status.summary.state == MonitoringState::Watching
            && status.indexed_entries == 2
            && status.counters.rescans > 0
            && status.counters.native_gaps + status.counters.dropped > 0
        {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "watch did not converge: {status:?}"
        );
        thread::sleep(Duration::from_millis(35));
    };
    println!(
        "STAGE92_RESCAN {}",
        serde_json::to_string(&status.counters).unwrap()
    );
    let renewed = capture_snapshot(&client, origin);
    restore_file(&client, saved, "document.txt", destination, &target);
    assert_eq!(
        Sha256::digest(fs::read(target.join("verified/document.txt")).unwrap()),
        Sha256::digest(original)
    );
    restore_file(&client, renewed, "remaining.txt", destination, &target);
    assert_eq!(
        Sha256::digest(fs::read(target.join("verified/remaining.txt")).unwrap()),
        Sha256::digest(b"present at convergence")
    );
    assert_eq!(fs::read(source.join("document.txt")).unwrap(), changed);
    service.stop();
    stage9_vault_check(&fixture.root);
}

#[test]
#[ignore = "stop the isolated Windows service during a backup above the previous limit"]
fn stage92_interrupted_large_capture() {
    use fortress_ipc::{BackupMode, BackupPolicy};
    let fixture = Fixture::new();
    let source = fixture.root.join("interrupted");
    let target = fixture.root.join("retained");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&target).unwrap();
    let bytes = b"previous point";
    fs::write(source.join("prior.txt"), bytes).unwrap();
    let mut service = fixture.start(true);
    let client = fixture.administrator();
    store_result(
        &client,
        BackupCommand::SetPolicy {
            directory: None,
            policy: BackupPolicy {
                mode: BackupMode::Manual,
                ..Default::default()
            },
        },
    );
    let origin = add(&client, &source, true, Vec::new());
    let before = closed_snapshot(&client, origin);
    for index in 0..16_385 {
        fs::write(
            source.join(format!("f{index:06}.txt")),
            b"remaining fixture",
        )
        .unwrap();
    }
    let job = store_result(&client, BackupCommand::Create { directory: origin })["job"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    until(Duration::from_secs(25), || {
        let status = store_result(&client, BackupCommand::Job { id: job });
        (status["state"] == "running" && status["processed"].as_u64()? > 0).then_some(())
    });
    let child = service.0.as_mut().unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    drop(service);
    let service = fixture.start(true);
    let client = fixture.administrator();
    let status = store_result(&client, BackupCommand::Job { id: job });
    assert_eq!(status["state"], "interrupted", "{status}");
    assert!(status["snapshot"].is_null(), "{status}");
    let destination = add(&client, &target, true, Vec::new());
    restore_file(&client, before, "prior.txt", destination, &target);
    assert_eq!(fs::read(target.join("verified/prior.txt")).unwrap(), bytes);
    let recovered = capture_snapshot(&client, origin);
    assert_ne!(recovered, before);
    service.stop();
    stage9_vault_check(&fixture.root);
}

#[test]
#[ignore = "Windows IPC progress, cancellation, authorization and single-use confirmation of large plans"]
fn stage92_plan_control() {
    use fortress_ipc::{BackupMode, BackupPolicy};
    const COUNT: usize = 24_000;
    let fixture = Fixture::new();
    let source = fixture.root.join("planning-source");
    let target = fixture.root.join("planning-destination");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&target).unwrap();
    for index in 0..COUNT {
        fs::write(
            source.join(format!("f{index:06}.txt")),
            b"protected fixture",
        )
        .unwrap();
    }
    let mut service = fixture.start(true);
    let mut client = fixture.administrator();
    store_result(
        &client,
        BackupCommand::SetPolicy {
            directory: None,
            policy: BackupPolicy {
                mode: BackupMode::Manual,
                ..Default::default()
            },
        },
    );
    let origin = add(&client, &source, true, Vec::new());
    let output = add(&client, &target, true, Vec::new());
    client.request(Command::Pause { id: output }).unwrap();
    let point = until(Duration::from_secs(300), || {
        let values = store_result(
            &client,
            BackupCommand::Snapshots {
                directory: Some(origin),
                after: None,
                limit: 1,
            },
        );
        let point = values["items"].as_array()?.first()?;
        (point["state"] == "completed").then(|| point["id"].as_str().unwrap().parse().unwrap())
    });
    let new_plan = |client: &Client, paths| {
        let Payload::Backup(result) = client
            .request(Command::Recovery(RecoveryCommand::Plan(RestoreRequest {
                source: RestoreSource::Snapshot { id: point, paths },
                destination: Some(output),
                subdirectory: Some("confirmed".into()),
                policy: ConflictPolicy::FailOnConflict,
                bytes_per_second: None,
            })))
            .unwrap()
        else {
            panic!("expected a recovery plan")
        };
        assert_eq!(result["job"]["state"], "planning");
        assert!(result["job"]["planning"]["total_steps"].is_number());
        result["job"]["id"].as_str().unwrap().parse().unwrap()
    };
    let status = |client: &Client, job| {
        let Payload::Backup(result) = client
            .request(Command::Recovery(RecoveryCommand::Status {
                job,
                page: Page {
                    offset: 0,
                    limit: Some(1),
                },
            }))
            .unwrap()
        else {
            panic!("expected recovery status")
        };
        result
    };
    let cancelled = new_plan(&client, Vec::new());
    assert!(
        client
            .request(Command::Recovery(RecoveryCommand::Start {
                plan: cancelled
            }))
            .is_err()
    );
    let progress = until(Duration::from_secs(20), || {
        let result = status(&client, cancelled);
        if result["job"]["state"] == "planning" {
            assert!(result["entries"]["items"].as_array().unwrap().is_empty());
        }
        let steps = &result["job"]["planning"];
        (steps["processed_steps"].as_u64()? > 0).then(|| steps.clone())
    });
    assert_eq!(progress["total_steps"], 2 * COUNT as u64);
    assert!(progress["processed_steps"].as_u64().unwrap() <= 2 * COUNT as u64);
    client
        .request(Command::Recovery(RecoveryCommand::Cancel {
            job: cancelled,
        }))
        .unwrap();
    assert_eq!(status(&client, cancelled)["job"]["state"], "cancelled");
    assert!(!target.join("confirmed").exists());

    let interrupted = new_plan(&client, Vec::new());
    until(Duration::from_secs(20), || {
        (status(&client, interrupted)["job"]["planning"]["processed_steps"].as_u64()? > 0)
            .then_some(())
    });
    let child = service.0.as_mut().unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    drop(service);
    service = fixture.start(true);
    client = fixture.administrator();
    assert_eq!(status(&client, interrupted)["job"]["state"], "interrupted");
    assert!(!target.join("confirmed").exists());

    let ready = new_plan(&client, vec!["f000001.txt".into()]);
    until(Duration::from_secs(30), || {
        (status(&client, ready)["job"]["state"] == "planned").then_some(())
    });
    assert!(!target.join("confirmed").exists());
    client
        .request(Command::Admin(AdminCommand::Logout))
        .unwrap();
    assert!(
        client
            .request(Command::Recovery(RecoveryCommand::Start { plan: ready }))
            .is_err()
    );
    client = fixture.administrator();
    client
        .request(Command::Recovery(RecoveryCommand::Start { plan: ready }))
        .unwrap();
    assert!(
        client
            .request(Command::Recovery(RecoveryCommand::Start { plan: ready }))
            .is_err()
    );
    until(Duration::from_secs(20), || {
        (status(&client, ready)["job"]["state"] == "completed").then_some(())
    });
    assert_eq!(
        fs::read(target.join("confirmed/f000001.txt")).unwrap(),
        b"protected fixture"
    );
    println!("STAGE92_PLAN_CONTROL {progress}");
    service.stop();
    assert!(
        fs::read_dir(fixture.root.join("state/sqlite-temp"))
            .unwrap()
            .next()
            .is_none()
    );
    stage9_vault_check(&fixture.root);
}

#[test]
#[ignore = "compare the native watcher and risk budgets on the same Windows host"]
fn stage91_native_profile() {
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    let source = fixture.root.join("risk-91");
    let ordinary = fixture.root.join("ordinary-91");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&ordinary).unwrap();
    let original = [0x4a; 96];
    fs::write(source.join("opaque.bin"), original).unwrap();
    for index in 0..8 {
        fs::write(ordinary.join(format!("document-{index}.txt")), b"baseline").unwrap();
    }
    let service = fixture.start(true);
    let client = fixture.administrator();
    let id = add(&client, &source, true, Vec::new());
    let ordinary_id = add(&client, &ordinary, true, Vec::new());
    watching(&client, id);
    watching(&client, ordinary_id);
    let snapshot = until(Duration::from_secs(15), || {
        let points = store_result(
            &client,
            BackupCommand::Snapshots {
                directory: Some(id),
                after: None,
                limit: 4,
            },
        );
        points["items"]
            .as_array()?
            .iter()
            .find(|point| point["state"] == "completed")?["id"]
            .as_str()?
            .parse()
            .ok()
    });
    let volume = volume_of(&source);
    let pid = service.0.as_ref().unwrap().id();
    let risk = |command| match client.request(Command::Risk(command)).unwrap() {
        Payload::Risk(data) => data,
        other => panic!("unexpected risk reply: {other:?}"),
    };
    let active_incidents = || {
        risk(RiskCommand::Incidents {
            active: true,
            page: Page::default(),
        })
    };
    phase("stage91_idle", pid, volume, || {
        thread::sleep(Duration::from_secs(3))
    });
    phase("stage91_ordinary_edits", pid, volume, || {
        for index in 0..8 {
            fs::write(ordinary.join(format!("document-{index}.txt")), b"approved").unwrap();
            thread::sleep(Duration::from_millis(100));
        }
        thread::sleep(Duration::from_secs(2));
    });
    let before_change = active_incidents();
    let ordinary_incidents = before_change["items"].as_array().unwrap();
    let ordinary_explanation = risk(RiskCommand::Directory { id: ordinary_id });
    println!(
        "STAGE91_ORDINARY={}",
        json!({"incidents":ordinary_incidents.len(),"evidence":ordinary_explanation})
    );
    let mut latency = None;
    let mut affected = None;
    let mut reason = None;
    phase("stage91_verified_content_change", pid, volume, || {
        let began = Instant::now();
        let mut current = OpenOptions::new()
            .write(true)
            .open(source.join("opaque.bin"))
            .unwrap();
        current.write_all(&[0; 96]).unwrap();
        current.sync_all().unwrap();
        drop(current);
        while began.elapsed() < Duration::from_secs(5) {
            let status = active_incidents();
            if latency.is_none()
                && let Some(item) = status["items"].as_array().and_then(|items| {
                    items
                        .iter()
                        .find(|item| ordinary_incidents.iter().all(|old| old["id"] != item["id"]))
                })
            {
                let incident = item["id"].as_str().unwrap().parse().unwrap();
                let details = risk(RiskCommand::Incident { id: incident });
                assert_eq!(details["decision"]["prevention_available"], false);
                assert_eq!(details["recovery_review"]["automatic_recovery"], false);
                latency = Some(began.elapsed().as_millis());
                affected = Some(1);
                let tagged = risk(RiskCommand::Directory { id });
                reason = Some(tagged["assessment"]["incident_signals"].clone());
                let history = risk(RiskCommand::History {
                    id: incident,
                    page: Page::default(),
                });
                assert!(
                    history["items"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|row| row["code"] == "INCIDENT_DETECTED")
                );
                if let Some(cli) = std::env::var_os("FORTRESS_STAGE91_TEST_CLI") {
                    let reply = Process::new(cli)
                        .args([
                            "--endpoint",
                            &fixture.endpoint,
                            "--json",
                            "risk",
                            "explain",
                            &id.to_string(),
                        ])
                        .output()
                        .unwrap();
                    assert!(
                        reply.status.success(),
                        "{}",
                        String::from_utf8_lossy(&reply.stderr)
                    );
                    let Payload::Risk(visible) = serde_json::from_slice(&reply.stdout).unwrap()
                    else {
                        panic!("expected a risk explanation from the CLI");
                    };
                    assert_eq!(
                        visible["assessment"]["incident_signals"],
                        tagged["assessment"]["incident_signals"]
                    );
                }
            }
            thread::sleep(Duration::from_millis(80));
        }
    });
    let evidence = risk(RiskCommand::Directory { id });
    assert!(
        evidence["assessment"]["windows"][2]["modifies"]
            .as_u64()
            .unwrap()
            >= 1
    );
    if std::env::var_os("FORTRESS_STAGE91_EXPECT_CONTENT").is_some() {
        assert!(latency.is_some(), "{evidence}");
        assert!(ordinary_incidents.is_empty(), "{ordinary_explanation}");
        assert!(
            reason
                .as_ref()
                .and_then(Value::as_array)
                .is_some_and(|signals| signals
                    .iter()
                    .any(|signal| signal == "RISK_VERIFIED_ZERO_FILL"))
        );
    }
    let stats = risk(RiskCommand::Diagnostics);
    println!(
        "STAGE91_NATIVE={}",
        json!({"detected_ms":latency,"affected":affected,"signals":reason,
        "telemetry":evidence["telemetry"],"diagnostics":stats,"sample":evidence["content"]})
    );
    restore_file(&client, snapshot, "opaque.bin", id, &source);
    let recovered = fs::read(source.join("verified/opaque.bin")).unwrap();
    assert_eq!(Sha256::digest(recovered), Sha256::digest(original));
    assert_eq!(fs::read(source.join("opaque.bin")).unwrap(), [0; 96]);
    if std::env::var_os("FORTRESS_STAGE91_GUI_PROBE").is_some() {
        println!("STAGE91_GUI_ENDPOINT={}", fixture.endpoint);
        thread::sleep(Duration::from_secs(90));
    }
    service.stop();
    stage9_vault_check(&fixture.root);
}

fn risk_data(client: &Client, command: RiskCommand) -> Value {
    match client.request(Command::Risk(command)).unwrap() {
        Payload::Risk(value) => value,
        other => panic!("expected a risk response: {other:?}"),
    }
}

fn closed_snapshot(client: &Client, directory: DirectoryId) -> fortress_core::SnapshotId {
    until(Duration::from_secs(15), || {
        let points = store_result(
            client,
            BackupCommand::Snapshots {
                directory: Some(directory),
                after: None,
                limit: 4,
            },
        );
        points["items"]
            .as_array()?
            .iter()
            .find(|point| point["state"] == "completed")?["id"]
            .as_str()?
            .parse()
            .ok()
    })
}

fn hold_zeroed_fixture(path: &Path) -> File {
    use std::os::windows::fs::OpenOptionsExt;
    let mut writer = OpenOptions::new().write(true).open(path).unwrap();
    writer.write_all(&[0; 96]).unwrap();
    writer.sync_all().unwrap();
    drop(writer);
    OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(path)
        .unwrap()
}

fn wait_for_retry(client: &Client, id: DirectoryId) -> Value {
    until(Duration::from_secs(8), || {
        let row = risk_data(client, RiskCommand::Directory { id });
        (row["analysis"]["retry_pending"].as_u64().unwrap_or(0) > 0).then_some(row)
    })
}

#[test]
#[ignore = "exercise deferred version checks under a live Windows watcher and concurrent jobs"]
fn stage911_native_retry_under_load() {
    use fortress_ipc::{BackupMode, BackupPolicy, RemoteCommand};
    let fixture = Fixture::new();
    let protected = fixture.root.join("retry-source");
    let workload = fixture.root.join("retry-workload");
    let output = fixture.root.join("retry-restore");
    for path in [&protected, &workload, &output] {
        fs::create_dir(path).unwrap();
    }
    let victim = protected.join("opaque.bin");
    let original = [0x42; 96];
    fs::write(&victim, original).unwrap();
    let mut random = vec![0; 4 * 1024 * 1024];
    getrandom::fill(&mut random).unwrap();
    fs::write(workload.join("restore.bin"), &random).unwrap();
    let service = fixture.start(true);
    let client = fixture.administrator();
    store_result(
        &client,
        BackupCommand::SetPolicy {
            directory: None,
            policy: BackupPolicy {
                mode: BackupMode::Manual,
                ..BackupPolicy::default()
            },
        },
    );
    let source = add(&client, &protected, true, Vec::new());
    let load = add(&client, &workload, true, Vec::new());
    let target = add(&client, &output, true, Vec::new());
    watching(&client, source);
    watching(&client, load);
    watching(&client, target);
    let retained = closed_snapshot(&client, source);
    let sample = closed_snapshot(&client, load);
    let remote = configure_loopback(&client, 512 * 1024);
    if remote {
        remote_operation(&client, RemoteCommand::Sync);
        until(Duration::from_secs(15), || {
            (remote_operation(&client, RemoteCommand::Details)["state"] == "transferring")
                .then_some(())
        });
    }
    let pid = service.0.as_ref().unwrap().id();
    phase(
        "stage911_retry_and_concurrent_jobs",
        pid,
        volume_of(&protected),
        || {
            thread::scope(|threads| {
                let changes = threads.spawn(|| {
                    for index in 0..2_000 {
                        fs::write(
                            workload.join(format!("generated-{index:04}.txt")),
                            b"isolated workload",
                        )
                        .unwrap();
                    }
                    capture_snapshot(&client, load)
                });
                let restoration =
                    threads.spawn(|| restore_file(&client, sample, "restore.bin", target, &output));
                let began = Instant::now();
                let lock = hold_zeroed_fixture(&victim);
                let before = wait_for_retry(&client, source);
                assert_eq!(before["analysis"]["last_reason"], "CONTENT_READ_BUSY");
                assert!(before["incident"].is_null());
                assert_eq!(before["decision"]["investigation"], true);
                drop(lock);
                let detected = until(Duration::from_secs(9), || {
                    let row = risk_data(&client, RiskCommand::Directory { id: source });
                    row["incident"].is_string().then_some(row)
                });
                assert_eq!(detected["analysis"]["counters"]["retry_completed"], 1);
                assert_eq!(detected["analysis"]["retry_pending"], 0);
                assert_eq!(detected["decision"]["prevention_available"], false);
                assert!(
                    detected["assessment"]["incident_signals"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|code| code == "RISK_VERIFIED_ZERO_FILL")
                );
                if let Some(cli) = std::env::var_os("FORTRESS_STAGE91_TEST_CLI") {
                    let reply = Process::new(cli)
                        .args([
                            "--endpoint",
                            &fixture.endpoint,
                            "--json",
                            "risk",
                            "explain",
                            &source.to_string(),
                        ])
                        .output()
                        .unwrap();
                    assert!(
                        reply.status.success(),
                        "{}",
                        String::from_utf8_lossy(&reply.stderr)
                    );
                    let Payload::Risk(data) = serde_json::from_slice(&reply.stdout).unwrap() else {
                        panic!("expected risk explanation")
                    };
                    assert_eq!(data["analysis"]["counters"]["retry_completed"], 1);
                }
                println!(
                    "STAGE911_RETRY={}",
                    json!({"detected_ms":began.elapsed().as_millis(),"before":before["analysis"],"after":detected["analysis"],"telemetry":detected["telemetry"],"remote":remote})
                );
                changes.join().unwrap();
                restoration.join().unwrap();
            });
        },
    );
    if remote {
        until(Duration::from_secs(60), || {
            let result = remote_operation(&client, RemoteCommand::Details);
            assert!(result["last_error"].is_null(), "{}", result["last_error"]);
            (result["state"] == "completed" && result["last_point"].is_object()).then_some(())
        });
    }
    restore_file(&client, retained, "opaque.bin", target, &output);
    assert_eq!(
        fs::read(output.join("verified/opaque.bin")).unwrap(),
        original
    );
    assert_eq!(
        fs::read(output.join("verified/restore.bin")).unwrap(),
        random
    );
    assert_eq!(fs::read(victim).unwrap(), [0; 96]);
    service.stop();
    stage9_vault_check(&fixture.root);
}

#[test]
#[ignore = "kill the isolated Windows service with a deferred content observation"]
fn stage911_restart_during_pending_analysis() {
    let fixture = Fixture::new();
    let source = fixture.root.join("restart-risk");
    fs::create_dir(&source).unwrap();
    let file = source.join("record.bin");
    fs::write(&file, [0x33; 96]).unwrap();
    let mut service = fixture.start(true);
    let client = fixture.administrator();
    let id = add(&client, &source, true, Vec::new());
    watching(&client, id);
    let snapshot = closed_snapshot(&client, id);
    let lock = hold_zeroed_fixture(&file);
    assert_eq!(
        wait_for_retry(&client, id)["analysis"]["last_reason"],
        "CONTENT_READ_BUSY"
    );
    let process = service.0.as_mut().unwrap();
    process.kill().unwrap();
    process.wait().unwrap();
    drop(service);
    drop(lock);
    let service = fixture.start(true);
    let client = fixture.administrator();
    let status = risk_data(&client, RiskCommand::Diagnostics);
    assert_eq!(status["analysis_restart_gap"], true);
    let result = until(Duration::from_secs(7), || {
        match client.request(Command::Risk(RiskCommand::Directory { id })) {
            Ok(Payload::Risk(data)) => Some(data),
            _ => None,
        }
    });
    assert_eq!(
        result["analysis"]["last_reason"],
        "RISK_ANALYSIS_RESTART_GAP"
    );
    assert_eq!(result["analysis"]["pending"], 0);
    assert!(result["incident"].is_null());
    let filter = fortress_ipc::JournalFilter {
        search: Some("RISK_ANALYSIS_RESTART_GAP".into()),
        ..Default::default()
    };
    let Payload::Journal(journal) = client.request(Command::Journal(filter)).unwrap() else {
        panic!("missing recovery journal")
    };
    assert!(
        journal["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["code"] == "RISK_ANALYSIS_RESTART_GAP")
    );
    restore_file(&client, snapshot, "record.bin", id, &source);
    assert_eq!(
        fs::read(source.join("verified/record.bin")).unwrap(),
        [0x33; 96]
    );
    if std::env::var_os("FORTRESS_STAGE911_GUI_PROBE").is_some() {
        println!("STAGE911_GUI_ENDPOINT={}", fixture.endpoint);
        thread::sleep(Duration::from_secs(75));
    }
    service.stop();
    stage9_vault_check(&fixture.root);
}

fn stage9_vault_check(root: &Path) {
    let db = rusqlite::Connection::open_with_flags(
        root.join("state/storage/metadata.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    assert_eq!(
        db.query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
    assert!(
        !db.prepare("PRAGMA foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap()
    );
    let pending: i64 = db
        .query_row("SELECT count(*) FROM pending_operations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(pending, 0);
    for (kind, query) in [
        (
            "snapshot",
            "EXPLAIN QUERY PLAN SELECT id FROM snapshots WHERE directory_id=?1 ORDER BY id DESC LIMIT 32",
        ),
        (
            "versions",
            "EXPLAIN QUERY PLAN SELECT id FROM file_versions WHERE tracked_id=?1 ORDER BY backed_up_utc_ms DESC LIMIT 32",
        ),
    ] {
        let mut plan = db.prepare(query).unwrap();
        let accesses = plan
            .query_map(["synthetic-id"], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        println!("STAGE9_QUERY_PLAN={kind} {accesses:?}");
    }
    println!(
        "STAGE9_VAULT={}",
        json!({"metadata_bytes":fs::metadata(root.join("state/storage/metadata.db")).unwrap().len(),
        "wal_bytes":fs::metadata(root.join("state/storage/metadata.db-wal")).map_or(0, |stat| stat.len()),
        "page_count":db.query_row("PRAGMA page_count", [], |row| row.get::<_,i64>(0)).unwrap(),
        "objects":db.query_row("SELECT count(*) FROM storage_objects WHERE state='ready'", [], |row| row.get::<_,i64>(0)).unwrap()})
    );
}

fn remote_operation(client: &Client, command: fortress_ipc::RemoteCommand) -> Value {
    let Payload::Admin(value) = client.request(Command::Remote(command)).unwrap() else {
        panic!("missing remote state")
    };
    value
}

fn configure_loopback(client: &Client, rate: u64) -> bool {
    use fortress_ipc::{RemoteCommand, SftpProfile};
    #[derive(serde::Deserialize)]
    struct Account {
        profile: SftpProfile,
        password: Password,
    }
    let Some(path) = std::env::var_os("FORTRESS_SFTP_TEST_FIXTURE") else {
        return false;
    };
    let Account {
        mut profile,
        password,
    } = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(profile.host, "127.0.0.1");
    profile.bytes_per_second = rate;
    remote_operation(
        client,
        RemoteCommand::Configure {
            expected: 0,
            profile: Box::new(profile),
            password: Some(password),
        },
    );
    true
}

#[test]
#[ignore = "run in release for bounded stage 9 catalog, watcher, and large-file profiling"]
fn stage9_load_profile() {
    use fortress_ipc::{BackupMode, BackupPolicy, RemoteCommand};
    use sha2::{Digest, Sha256};
    let fixture = Fixture::new();
    let input = fixture.root.join("load-input");
    let output = fixture.root.join("load-output");
    fs::create_dir(&input).unwrap();
    fs::create_dir(&output).unwrap();
    let service = fixture.start(true);
    let pid = service.0.as_ref().unwrap().id();
    let volume = volume_of(&fixture.root);
    let client = fixture.administrator();
    let mut policy = BackupPolicy {
        mode: BackupMode::Manual,
        ..BackupPolicy::default()
    };
    store_result(
        &client,
        BackupCommand::SetPolicy {
            directory: None,
            policy: policy.clone(),
        },
    );
    let source = add(&client, &input, true, Vec::new());
    watching(&client, source);
    phase("stage9_one_directory_idle", pid, volume, || {
        thread::sleep(Duration::from_secs(2))
    });
    let initial = details(&client, source).counters.created;
    let latency = Instant::now();
    let event_file = input.join("latency.txt");
    fs::write(&event_file, b"synthetic notification").unwrap();
    while details(&client, source).counters.created <= initial {
        assert!(latency.elapsed() < Duration::from_secs(3));
        thread::sleep(Duration::from_millis(5));
    }
    println!("STAGE9_WATCH_LATENCY_MS={}", latency.elapsed().as_millis());
    fs::remove_file(event_file).unwrap();
    let destination = add(&client, &output, true, Vec::new());
    let mut other_sources = Vec::new();
    for index in 2..16 {
        let folder = fixture.root.join(format!("scope-{index:02}"));
        fs::create_dir(&folder).unwrap();
        let id = add(&client, &folder, true, Vec::new());
        watching(&client, id);
        other_sources.push((folder, id));
    }
    let Payload::Diagnostics(diag) = client.request(Command::Diagnostics).unwrap() else {
        panic!("missing diagnostics")
    };
    assert_eq!(diag.service.active_count, 16);
    phase("stage9_sixteen_directories_idle", pid, volume, || {
        thread::sleep(Duration::from_secs(2))
    });

    let mut previous = 0;
    let mut snapshot = None;
    for limit in [100, 1000, 10_000] {
        let name = format!("stage9_capture_{limit}");
        let begin = Instant::now();
        for index in previous..limit {
            let block = [b'a' + (index % 7) as u8; 4096];
            fs::write(input.join(format!("sample-{index:06}.txt")), block).unwrap();
        }
        println!(
            "STAGE9_CREATE={} elapsed_ms={}",
            limit,
            begin.elapsed().as_millis()
        );
        phase(&name, pid, volume, || {
            snapshot = Some(capture_snapshot(&client, source));
        });
        let complete = store_result(
            &client,
            BackupCommand::Snapshot {
                id: snapshot.unwrap(),
            },
        );
        assert_eq!(complete["files"], limit);
        assert_eq!(complete["logical_bytes"], limit * 4096);
        previous = limit;
    }
    let snapshot = snapshot.unwrap();
    phase("stage9_catalog_queries", pid, volume, || {
        let pages: Vec<_> = [0, 100, 450, 900].into_iter().map(|offset| {
            let timer = Instant::now();
            let response = client.request(Command::Recovery(RecoveryCommand::Browse {id:snapshot,
                parent:String::new(),page:Page {offset,limit:Some(32)}})).unwrap();
            assert!(matches!(response,Payload::Backup(ref data) if data["items"].as_array().is_some_and(|items| items.len() == 32)));
            timer.elapsed().as_micros()
        }).collect();
        let summary_ms = |command: BackupCommand| {
            let timer = Instant::now();
            for _ in 0..12 {
                store_result(&client, command.clone());
            }
            timer.elapsed().as_micros() / 12
        };
        let overview = store_result(&client, BackupCommand::Overview);
        let full = store_result(&client, BackupCommand::Status);
        for key in ["snapshots", "physical_object_bytes"] {
            assert_eq!(overview[key], full[key]);
        }
        println!(
            "STAGE9_CATALOG={} status_us={} overview_us={} page_us={pages:?}",
            previous,
            summary_ms(BackupCommand::Status),
            summary_ms(BackupCommand::Overview)
        );
    });
    fs::write(output.join("neighbour.txt"), b"unaltered marker").unwrap();
    let mutate = || {
        for index in 0..100 {
            fs::write(
                input.join(format!("sample-{index:06}.txt")),
                b"second synthetic version",
            )
            .unwrap();
        }
        for index in 100..200 {
            fs::remove_file(input.join(format!("sample-{index:06}.txt"))).unwrap();
        }
        capture_snapshot(&client, source)
    };
    phase("stage9_concurrent_capture_and_restore", pid, volume, || {
        let remote = configure_loopback(&client, 2 * 1024 * 1024);
        if remote {
            remote_operation(&client, RemoteCommand::Sync);
            until(Duration::from_secs(25), || {
                let data = remote_operation(&client, RemoteCommand::Details);
                (data["state"] == "transferring" && data["total_objects"].as_u64().unwrap_or(0) > 0)
                    .then_some(())
            });
        }
        thread::scope(|threads| {
            let changed = threads.spawn(mutate);
            restore_file(&client, snapshot, "sample-000000.txt", destination, &output);
            changed.join().unwrap();
        });
        if remote {
            let completed = until(Duration::from_secs(180), || {
                let data = remote_operation(&client, RemoteCommand::Details);
                assert!(data["last_error"].is_null(), "{}", data["last_error"]);
                (data["state"] == "completed").then_some(data)
            });
            assert!(completed["last_point"].is_object());
            println!("STAGE9_PARALLEL_SFTP_BYTES={}", completed["bytes"]);
        }
    });
    assert_eq!(
        fs::read(output.join("verified/sample-000000.txt")).unwrap(),
        vec![b'a'; 4096]
    );
    assert_eq!(
        fs::read(output.join("neighbour.txt")).unwrap(),
        b"unaltered marker"
    );

    if let Ok(mib) = std::env::var("FORTRESS_STAGE9_LARGE_MIB") {
        let mib: usize = mib.parse().unwrap();
        assert!((1..=2048).contains(&mib));
        policy.compression_level = 0;
        store_result(
            &client,
            BackupCommand::SetPolicy {
                directory: Some(source),
                policy,
            },
        );
        let path = input.join("large.bin");
        let mut large = File::create(&path).unwrap();
        let chunk = vec![0x96; 1024 * 1024];
        let mut checksum = Sha256::new();
        for _ in 0..mib {
            large.write_all(&chunk).unwrap();
            checksum.update(&chunk);
        }
        drop(large);
        phase("stage9_large_capture_restore", pid, volume, || {
            let snapshot = capture_snapshot(&client, source);
            restore_file(&client, snapshot, "large.bin", destination, &output);
        });
        let mut restored = File::open(output.join("verified/large.bin")).unwrap();
        let mut actual = Sha256::new();
        let mut buffer = vec![0; 1024 * 1024];
        loop {
            let n = restored.read(&mut buffer).unwrap();
            if n == 0 {
                break;
            }
            actual.update(&buffer[..n]);
        }
        assert_eq!(actual.finalize(), checksum.finalize());
        println!("STAGE9_LARGE_MIB={mib}");
    }
    if std::env::var("FORTRESS_STAGE9_LOAD_100K").as_deref() == Ok("1") {
        phase("stage9_100k_across_fifteen_sources", pid, volume, || {
            let mut total: usize = 10_000;
            let roots = other_sources.len();
            for (index, (folder, id)) in other_sources.into_iter().enumerate() {
                let count = (100_000 - total).div_ceil(roots - index);
                for file in 0..count {
                    fs::write(
                        folder.join(format!("page-{file:05}.txt")),
                        b"synthetic sample",
                    )
                    .unwrap();
                }
                let point = capture_snapshot(&client, id);
                let saved = store_result(&client, BackupCommand::Snapshot { id: point });
                assert_eq!(saved["files"], count);
                total += count;
            }
            assert_eq!(total, 100_000);
            println!("STAGE9_GENERATED_ACROSS_ROOTS={total}");
        });
    }
    let Payload::Diagnostics(diag) = client.request(Command::Diagnostics).unwrap() else {
        panic!("missing diagnostics")
    };
    println!(
        "STAGE9_QUEUE={}",
        json!({"depth":diag.queue_depth,"capacity":diag.queue_capacity,"high_water":diag.queue_high_water,"lost":diag.counters.dropped,"native_gaps":diag.counters.native_gaps})
    );
    stage9_vault_check(&fixture.root);
    service.stop();
}

#[test]
#[ignore = "requires the dedicated clean installed SCM instance created by check-windows-installation.ps1"]
fn stage96_installed_vault() {
    use std::io::BufRead;

    use fortress_ipc::{BackupMode, BackupPolicy, RecoveryMode, VerifyTarget};
    use sha2::{Digest, Sha256};

    let runs = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.fortress-test/stage96")
        .canonicalize()
        .unwrap();
    let root = PathBuf::from(std::env::var_os("FORTRESS_STAGE96_SCM_FIXTURE").unwrap())
        .canonicalize()
        .unwrap();
    let run = root.parent().unwrap();
    assert_eq!(run.parent(), Some(runs.as_path()));
    for (directory, prefix) in [(run, "scm-"), (root.as_path(), "acceptance-")] {
        let name = directory.file_name().unwrap().to_str().unwrap();
        let suffix = name.strip_prefix(prefix).expect("test fixture name");
        let legacy = suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit());
        let dated = prefix == "scm-"
            && suffix.split('-').map(str::len).eq([8, 6, 3])
            && suffix
                .bytes()
                .all(|byte| byte == b'-' || byte.is_ascii_digit());
        assert!(legacy || dated);
    }
    assert_eq!(fs::read(root.join("fixture")).unwrap(), b"FORTRESS-STAGE96");
    let phase = std::env::var("FORTRESS_STAGE96_SCM_PHASE").unwrap();
    let access_acceptance = std::env::var_os("FORTRESS_STAGE96_SCM_ACCESS").is_some();
    let disk_record = root.join("snapshot.json");
    let source = root.join("source");
    let selected = source.join("sample.txt");
    let neighbor = source.join("neighbor.txt");
    let known = b"Fortress v0.9.0 Windows installation fixture\n";
    let neighbor_bytes = b"Independent synthetic file\n";
    let password = std::io::stdin().lock().lines().next().unwrap().unwrap();
    let password = Password::new(password);
    let mut client = Client::new(fortress_ipc::default_endpoint());
    let Payload::Admin(status) = client
        .request(Command::Admin(AdminCommand::Status))
        .unwrap()
    else {
        panic!("admin status missing")
    };
    if phase == "seed" {
        assert_eq!(
            status["enrolled"], false,
            "expected newly initialized test state"
        );
        client
            .request(Command::Admin(AdminCommand::Enroll(password.clone())))
            .unwrap();
    }
    let Payload::Session(session) = client
        .request(Command::Admin(AdminCommand::Login(password)))
        .unwrap()
    else {
        panic!("installed service rejected administrative authorization")
    };
    client.set_session(session);
    let policy = BackupPolicy {
        mode: BackupMode::Manual,
        ..Default::default()
    };
    if phase == "seed" {
        fs::write(&selected, b"synthetic initial version").unwrap();
        fs::write(&neighbor, neighbor_bytes).unwrap();
        if access_acceptance {
            fs::write(source.join("damage.txt"), known).unwrap();
        }
        let watched = add(&client, &source, false, Vec::new());
        watching(&client, watched);
        closed_snapshot(&client, watched);
        until(Duration::from_secs(10), || {
            let change = BackupCommand::SetPolicy {
                directory: Some(watched),
                policy: policy.clone(),
            };
            match client.request(Command::Backup(change)) {
                Ok(Payload::Backup(_)) => Some(()),
                Err(error) if error.code == "BACKUP_BUSY" => None,
                reply => panic!("installed service could not set the backup policy: {reply:?}"),
            }
        });
        fs::write(&selected, known).unwrap();
        let point = capture_snapshot(&client, watched);
        fs::write(
            disk_record,
            json!({"source":watched, "snapshot":point}).to_string(),
        )
        .unwrap();
        println!("STAGE96_INSTALLED seed snapshot={point}");
    } else {
        assert!(matches!(phase.as_str(), "upgrade" | "reinstall"));
        let record: Value = serde_json::from_slice(&fs::read(disk_record).unwrap()).unwrap();
        let watched = serde_json::from_value(record["source"].clone()).unwrap();
        let point = serde_json::from_value(record["snapshot"].clone()).unwrap();
        watching(&client, watched);
        assert_eq!(
            store_result(
                &client,
                BackupCommand::Policy {
                    directory: Some(watched)
                }
            )["policy"],
            json!(policy)
        );
        assert_eq!(
            backup_job(
                &client,
                BackupCommand::Verify {
                    target: VerifyTarget::Snapshot(point)
                },
                Duration::from_secs(15)
            )["state"],
            "completed"
        );
        if access_acceptance && phase == "upgrade" {
            verify_installed_windows_access(&client, &root, watched, known);
            client
                .request(Command::Admin(AdminCommand::Logout))
                .unwrap();
            return;
        }
        let denied = client
            .request(Command::Recovery(RecoveryCommand::Plan(RestoreRequest {
                source: RestoreSource::Snapshot {
                    id: point,
                    paths: vec!["sample.txt".into()],
                },
                destination: Some(watched),
                subdirectory: Some("verified".into()),
                policy: ConflictPolicy::FailOnConflict,
                bytes_per_second: None,
            })))
            .expect_err("interactive administrator has a different logon from LocalService");
        assert_eq!(denied.code, "RECOVERY_ACCESS_DENIED");
        assert!(!source.join("verified").exists());
        assert_eq!(fs::read(&selected).unwrap(), known);
        println!("STAGE96_INSTALLED {phase} manual_plan={}", denied.code);
        if phase == "upgrade" {
            println!("STAGE96_INSTALLED upgrade verified_snapshot={point}");
            client
                .request(Command::Admin(AdminCommand::Logout))
                .unwrap();
            return;
        }

        let recovery = |command| match client.request(Command::Recovery(command)).unwrap() {
            Payload::Backup(data) => data,
            reply => panic!("unexpected recovery reply: {reply:?}"),
        };
        let observation =
            || match client.request(Command::Risk(RiskCommand::Directory { id: watched })) {
                Ok(Payload::Risk(data)) => Some(data),
                Err(error) if error.code == "RISK_RECORD_NOT_FOUND" => None,
                reply => panic!("unexpected telemetry reply: {reply:?}"),
            };
        assert_eq!(fs::read(&neighbor).unwrap(), neighbor_bytes);
        fs::write(&neighbor, neighbor_bytes).unwrap();
        let deadline = Instant::now() + Duration::from_secs(75);
        loop {
            let state = observation();
            if let Some(status) = state.as_ref()
                && status["assessment"]["incomplete"] == false
                && status["analysis"]["pending"] == 0
                && status["telemetry"]["population"] == 2
                && status["telemetry"]["gaps"] == status["telemetry"]["reconciled"]
                && status["assessment"]["windows"][1]["removes"] == 0
            {
                println!("STAGE96_INSTALLED recovery_ready={status}");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "recovery readiness timed out: {state:?}"
            );
            thread::sleep(Duration::from_secs(1));
        }
        let read_policy = || recovery(RecoveryCommand::Policy { directory: watched });
        let set_policy = |mode| {
            recovery(RecoveryCommand::SetPolicy {
                directory: watched,
                expected_revision: read_policy()["revision"].as_i64().unwrap(),
                mode,
            })
        };
        assert_eq!(read_policy()["policy"]["mode"], "observe");
        set_policy(RecoveryMode::RestoreMissing {
            file: "sample.txt".into(),
            snapshot: point,
        });
        assert_eq!(read_policy()["result"], "AUTO_RECOVERY_ARMED");
        // Let observations from opening the test file during policy validation settle.
        // Content candidates are retained for 10 seconds even when pending is zero.
        thread::sleep(Duration::from_secs(11));
        let settled = until(Duration::from_secs(5), || {
            let status = observation()?;
            (status["assessment"]["incomplete"] == false
                && status["analysis"]["pending"] == 0
                && status["last_event_age_ms"]
                    .as_u64()
                    .is_none_or(|age| age >= 10_000))
            .then_some(status)
        });
        println!("STAGE96_INSTALLED recovery_settled={settled}");
        fs::remove_file(&selected).unwrap();
        let outcome = until(Duration::from_secs(15), || {
            let data = read_policy();
            (!matches!(
                data["result"].as_str(),
                Some("AUTO_RECOVERY_ARMED" | "AUTO_RECOVERY_PENDING" | "AUTO_RECOVERY_RUNNING")
            ))
            .then_some(data)
        });
        println!("STAGE96_INSTALLED {phase} automatic_result={outcome}");
        if let Some(status) = observation() {
            println!("STAGE96_INSTALLED recovery_observation={status}");
        }
        set_policy(RecoveryMode::Observe);
        assert_eq!(read_policy()["policy"]["mode"], "observe");
        assert_eq!(outcome["result"], "AUTO_RECOVERY_COMPLETED");
        assert_eq!(fs::read(&neighbor).unwrap(), neighbor_bytes);
        let sha = Sha256::digest(known);
        assert_eq!(Sha256::digest(fs::read(&selected).unwrap()), sha);
        let digest = sha
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        println!("STAGE96_INSTALLED {phase} snapshot={point} sha256={digest}");
    }
    client
        .request(Command::Admin(AdminCommand::Logout))
        .unwrap();
}

fn verify_installed_windows_access(
    client: &Client,
    fixture: &Path,
    directory: DirectoryId,
    known: &[u8],
) {
    use fortress_ipc::{DamageCondition, RecoveryMode};
    use sha2::{Digest, Sha256};

    let source = fixture.join("source");
    let capture = backup_job(
        client,
        BackupCommand::Create { directory },
        Duration::from_secs(20),
    );
    let snapshot = match capture["state"].as_str() {
        Some("completed") => capture["snapshot"].as_str().unwrap().parse().unwrap(),
        // An earlier acceptance attempt may already have captured the same ACLs.
        Some("unchanged") => closed_snapshot(client, directory),
        _ => panic!("installed acceptance could not capture the source: {capture}"),
    };
    let denied_path = fixture.join("denied");
    let Payload::DirectoryDashboard(directories) =
        client.request(Command::DirectoryDashboard).unwrap()
    else {
        panic!("missing directory dashboard")
    };
    let denied = directories
        .iter()
        .find(|item| Path::new(&item.options.path) == denied_path)
        .map_or_else(
            || add(client, &denied_path, false, Vec::new()),
            |item| item.summary.id,
        );
    watching(client, denied);
    let request = Command::Recovery(RecoveryCommand::Plan(RestoreRequest {
        source: RestoreSource::Snapshot {
            id: snapshot,
            paths: vec!["sample.txt".into()],
        },
        destination: Some(denied),
        subdirectory: None,
        policy: ConflictPolicy::FailOnConflict,
        bytes_per_second: None,
    }));
    assert_eq!(
        client
            .request(request)
            .expect_err("operator may only read the denied root")
            .code,
        "RECOVERY_ACCESS_DENIED"
    );
    assert!(!fixture.join("denied/sample.txt").exists());
    if !source.join("verified/restricted.txt").exists() {
        restore_file(client, snapshot, "restricted.txt", directory, &source);
    }
    assert_eq!(
        fs::read(source.join("verified/restricted.txt")).unwrap(),
        b"Restricted synthetic source"
    );

    let recovery = |command| match client.request(Command::Recovery(command)).unwrap() {
        Payload::Backup(data) => data,
        reply => panic!("unexpected recovery reply: {reply:?}"),
    };
    let policy = || recovery(RecoveryCommand::Policy { directory });
    let set = |mode| {
        recovery(RecoveryCommand::SetPolicy {
            directory,
            expected_revision: policy()["revision"].as_i64().unwrap(),
            mode,
        })
    };
    let wait_for_quiet = || {
        let deadline = Instant::now() + Duration::from_secs(75);
        loop {
            let reply = client
                .request(Command::Risk(RiskCommand::Directory { id: directory }))
                .unwrap();
            let Payload::Risk(status) = reply else {
                panic!("telemetry response required")
            };
            if status["assessment"]["incomplete"] == false
                && status["analysis"]["pending"] == 0
                && status["telemetry"]["population"].is_number()
                && status["telemetry"]["gaps"] == status["telemetry"]["reconciled"]
                && status["last_event_age_ms"]
                    .as_u64()
                    .is_none_or(|age| age >= 11_000)
                && status["assessment"]["windows"][1]["removes"] == 0
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "incomplete recovery observation: {status}"
            );
            thread::sleep(Duration::from_secs(1));
        }
    };
    let result = |expected| {
        let outcome = until(Duration::from_secs(20), || {
            let status = policy();
            (!matches!(
                status["result"].as_str(),
                Some(
                    "AUTO_RECOVERY_ARMED"
                        | "AUTO_RECOVERY_PENDING"
                        | "AUTO_RECOVERY_RUNNING"
                        | "AUTO_RECOVERY_NO_DAMAGE"
                )
            ))
            .then_some(status)
        });
        set(RecoveryMode::Observe);
        assert_eq!(outcome["result"], expected, "{outcome}");
        outcome
    };
    wait_for_quiet();
    set(RecoveryMode::RestoreMissing {
        file: "sample.txt".into(),
        snapshot,
    });
    thread::sleep(Duration::from_millis(200));
    wait_for_quiet();
    fs::remove_file(source.join("sample.txt")).unwrap();
    result("AUTO_RECOVERY_COMPLETED");
    let hash = Sha256::digest(known);
    assert_eq!(
        Sha256::digest(fs::read(source.join("sample.txt")).unwrap()),
        hash
    );

    wait_for_quiet();
    set(RecoveryMode::RecoverDamagedCopy {
        file: "damage.txt".into(),
        snapshot,
        condition: DamageCondition::ZeroFill,
    });
    thread::sleep(Duration::from_millis(200));
    wait_for_quiet();
    let zeros = vec![0; known.len()];
    OpenOptions::new()
        .write(true)
        .open(source.join("damage.txt"))
        .unwrap()
        .write_all(&zeros)
        .unwrap();
    let copy = result("AUTO_RECOVERY_COPY_READY");
    let copied = copy["job"]["entries"]["items"][0]["target_path"]
        .as_str()
        .unwrap();
    assert_eq!(Sha256::digest(fs::read(source.join(copied)).unwrap()), hash);
    assert_eq!(fs::read(source.join("damage.txt")).unwrap(), zeros);
    assert_eq!(policy()["policy"]["mode"], "observe");
    let sha256 = hash
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let record = json!({"snapshot":snapshot,"directory":directory,"source":source,
        "missing":"sample.txt","copy":copied,"sha256":sha256,"denied_destination":"RECOVERY_ACCESS_DENIED"});
    fs::write(fixture.join("access-result.json"), record.to_string()).unwrap();
    println!("STAGE96_INSTALLED_ACCESS {record}");
}

#[test]
#[ignore = "native Windows periodic backup and SHA-256 recovery on isolated synthetic data"]
fn stage96_scheduled_backup() {
    use fortress_ipc::{BackupMode, BackupPolicy};
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new();
    let input = fixture.root.join("interval-source");
    let output = fixture.root.join("interval-destination");
    fs::create_dir(&input).unwrap();
    fs::create_dir(&output).unwrap();
    for index in 0..64 {
        fs::write(input.join(format!("{index:02}.dat")), [index; 16_384]).unwrap();
    }
    let binary = std::env::var_os("FORTRESS_TEST_SERVICE_BINARY").expect("supply Release service");
    let service = fixture.start_binary(Path::new(&binary), true, &[]);
    let pid = service.0.as_ref().unwrap().id();
    let client = fixture.administrator();
    let interval = BackupPolicy {
        mode: BackupMode::Interval,
        interval_seconds: 5,
        ..BackupPolicy::default()
    };
    store_result(
        &client,
        BackupCommand::SetPolicy {
            directory: None,
            policy: interval,
        },
    );
    let source = add(&client, &input, false, Vec::new());
    let destination = add(&client, &output, false, Vec::new());
    let initial = closed_snapshot(&client, source);
    watching(&client, source);
    watching(&client, destination);
    let changed = b"new synthetic version after the initial backup";
    fs::write(input.join("00.dat"), changed).unwrap();

    let volume = volume_of(&fixture.root);
    let mut point = initial;
    phase("interval-backup-including-wait", pid, volume, || {
        point = until(Duration::from_secs(20), || {
            let snapshots = store_result(
                &client,
                BackupCommand::Snapshots {
                    directory: Some(source),
                    after: None,
                    limit: 8,
                },
            );
            snapshots["items"]
                .as_array()?
                .iter()
                .find(|row| row["state"] == "completed" && row["kind"] == "scheduled")?["id"]
                .as_str()?
                .parse()
                .ok()
        });
    });
    assert_ne!(initial, point);
    let jobs = store_result(
        &client,
        BackupCommand::Jobs {
            after: None,
            limit: 16,
        },
    );
    let point_text = point.to_string();
    let capture = jobs["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["snapshot"] == point_text && row["state"] == "completed")
        .expect("scheduled point belongs to a completed backup job");
    let capture_ms =
        capture["finished_utc_ms"].as_i64().unwrap() - capture["created_utc_ms"].as_i64().unwrap();
    phase("restore-one-file", pid, volume, || {
        restore_file(&client, point, "00.dat", destination, &output);
    });
    let expected = Sha256::digest(changed);
    assert_eq!(
        Sha256::digest(fs::read(output.join("verified/00.dat")).unwrap()),
        expected
    );
    let digest = expected
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    println!("STAGE96_SCHEDULED point={point} capture_ms={capture_ms} sha256={digest}");
    service.stop();
}

#[test]
#[ignore = "set FORTRESS_STAGE9_SOAK_SECONDS for a bounded isolated soak test"]
fn stage9_soak() {
    use fortress_ipc::{BackupMode, BackupPolicy, RemoteCommand};
    let seconds: u64 = std::env::var("FORTRESS_STAGE9_SOAK_SECONDS")
        .unwrap_or_else(|_| "90".into())
        .parse()
        .unwrap();
    assert!((15..=259_200).contains(&seconds));
    let interval = Duration::from_secs(if seconds <= 300 { 10 } else { 60 });
    let fixture = Fixture::new();
    let input = fixture.root.join("periodic-source");
    let output = fixture.root.join("periodic-output");
    fs::create_dir(&input).unwrap();
    fs::create_dir(&output).unwrap();
    let service = fixture.start(true);
    let pid = service.0.as_ref().unwrap().id();
    let volume = volume_of(&fixture.root);
    let mut client = fixture.administrator();
    let policy = BackupPolicy {
        mode: BackupMode::Manual,
        keep_minimum: 2,
        keep_maximum: 16,
        auto_prune: true,
        ..BackupPolicy::default()
    };
    store_result(
        &client,
        BackupCommand::SetPolicy {
            directory: None,
            policy,
        },
    );
    let source = add(&client, &input, false, Vec::new());
    let destination = add(&client, &output, true, Vec::new());
    watching(&client, source);
    watching(&client, destination);
    let remote = configure_loopback(&client, 0);
    let began = Instant::now();
    let mut cycle = 0;
    while began.elapsed() < Duration::from_secs(seconds) {
        let started = Instant::now();
        let bytes = format!("Fortress isolated soak, version {cycle}");
        fs::write(input.join("current.txt"), &bytes).unwrap();
        let point = capture_snapshot(&client, source);
        if cycle != 0 {
            fs::remove_file(output.join("verified/current.txt")).unwrap();
        }
        restore_file(&client, point, "current.txt", destination, &output);
        assert_eq!(
            fs::read(output.join("verified/current.txt")).unwrap(),
            bytes.as_bytes()
        );
        if remote && (seconds <= 300 || cycle % 12 == 0) {
            remote_operation(&client, RemoteCommand::Sync);
            until(Duration::from_secs(30), || {
                let state = remote_operation(&client, RemoteCommand::Details);
                assert!(state["last_error"].is_null(), "{}", state["last_error"]);
                (state["state"] == "completed").then_some(())
            });
        }
        let os = counters(pid, volume);
        let Payload::Diagnostics(diag) = client.request(Command::Diagnostics).unwrap() else {
            panic!("missing diagnostics")
        };
        println!(
            "STAGE9_SOAK={}",
            json!({"cycle":cycle,"elapsed_s":began.elapsed().as_secs(),"cycle_ms":started.elapsed().as_millis(),
            "ws":os["ws"],"private":os["private"],"threads":os["threads"],"handles":os["handles"],
            "depth":diag.queue_depth,"high_water":diag.queue_high_water,"lost":diag.counters.dropped})
        );
        cycle += 1;
        // Refresh the session for schedules spanning its 30-minute absolute maximum age.
        if cycle % 15 == 0 {
            client
                .request(Command::Admin(AdminCommand::Logout))
                .unwrap();
            client = fixture.administrator();
        }
        thread::sleep(
            interval
                .saturating_sub(started.elapsed())
                .min(Duration::from_secs(seconds).saturating_sub(began.elapsed())),
        );
    }
    assert!(cycle > 0);
    stage9_vault_check(&fixture.root);
    service.stop();
}

#[test]
#[ignore = "run in release on Windows to sample native service resources"]
fn stage6_profile() {
    let fixture = Fixture::new();
    let source = fixture.root.join("profile");
    fs::create_dir(&source).unwrap();
    use std::path::{Component, Prefix};
    let Some(Component::Prefix(prefix)) = source.components().next() else {
        panic!("missing Windows fixture drive")
    };
    let volume = match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => char::from(letter),
        _ => panic!("fixture needs a local disk"),
    };
    let data = vec![0x57_u8; 32 * 1024];
    let generate = |offset: usize, count: usize| {
        for index in offset..offset + count {
            fs::write(source.join(format!("{index}.txt")), &data).unwrap();
        }
    };
    let baseline = Instant::now();
    generate(0, 128);
    println!(
        "STAGE6_PROFILE={}",
        json!({"phase":"no_service_create_128","elapsed_s":baseline.elapsed().as_secs_f64()})
    );

    let service = fixture.start(true);
    let pid = service.0.as_ref().unwrap().id();
    phase("empty_service_idle", pid, volume, || {
        thread::sleep(Duration::from_secs(3))
    });
    let mut client = None;
    phase("admin_enrollment_and_login", pid, volume, || {
        client = Some(fixture.administrator())
    });
    let client = client.unwrap();
    let directory = add(&client, &source, true, Vec::new());
    watching(&client, directory);
    let request = |command| {
        let response = client.request(command).unwrap();
        match response {
            Payload::Backup(value) | Payload::Risk(value) => value,
            other => panic!("{other:?}"),
        }
    };
    let backup_now = || {
        let job = request(Command::Backup(BackupCommand::Create { directory }))["job"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        until(Duration::from_secs(20), || {
            let state = request(Command::Backup(BackupCommand::Job { id: job }));
            matches!(state["state"].as_str(), Some("completed" | "unchanged")).then_some(())
        });
    };
    backup_now();
    phase("protected_root_idle", pid, volume, || {
        thread::sleep(Duration::from_secs(3))
    });
    phase("observed_create_128_and_backup", pid, volume, || {
        generate(128, 128);
        backup_now();
    });
    phase("content_sampling_and_ordinary_resize", pid, volume, || {
        let prior = request(Command::Risk(RiskCommand::Diagnostics))["inspections"]
            .as_u64()
            .unwrap();
        for index in 128..180 {
            fs::write(source.join(format!("{index}.txt")), &data[..4096]).unwrap();
        }
        until(Duration::from_secs(8), || {
            let state = request(Command::Risk(RiskCommand::Directory { id: directory }));
            let inspections = request(Command::Risk(RiskCommand::Diagnostics))["inspections"]
                .as_u64()
                .unwrap();
            (inspections > prior
                && state["assessment"]["windows"][1]["changed_sizes"]
                    .as_u64()
                    .unwrap_or(0)
                    > 0)
            .then_some(())
        });
    });
    let mut incident = None;
    phase("incident_from_synthetic_removals", pid, volume, || {
        for index in 32..102 {
            fs::remove_file(source.join(format!("{index}.txt"))).unwrap();
        }
        incident = Some(until(Duration::from_secs(15), || {
            let risk = request(Command::Risk(RiskCommand::Directory { id: directory }));
            let id = risk["incident"].as_str()?.parse().ok()?;
            let review = request(Command::Risk(RiskCommand::Incident { id }));
            matches!(review["state"].as_str(), Some("open" | "awaiting_decision")).then_some(id)
        }));
    });
    let incident = incident.unwrap();
    let mut offset = 0;
    let snapshot = loop {
        let versions = request(Command::Risk(RiskCommand::Versions {
            id: incident,
            page: Page {
                offset,
                limit: Some(100),
            },
        }));
        if let Some(entry) = versions["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["relation"] == "previous")
        {
            break entry["snapshot"].as_str().unwrap().parse().unwrap();
        }
        offset = versions["next_offset"]
            .as_u64()
            .expect("incident has no retained previous snapshot") as u32;
    };
    phase("manual_restore_and_verify", pid, volume, || {
        use sha2::{Digest, Sha256};
        let plan = request(Command::Recovery(RecoveryCommand::Plan(RestoreRequest {
            source: RestoreSource::Snapshot {
                id: snapshot,
                paths: vec!["32.txt".to_owned()],
            },
            destination: None,
            subdirectory: None,
            policy: ConflictPolicy::Skip,
            bytes_per_second: None,
        })));
        let job = plan["job"]["id"].as_str().unwrap().parse().unwrap();
        request(Command::Recovery(RecoveryCommand::StartForIncident {
            plan: job,
            incident,
        }));
        assert_eq!(
            request(Command::Risk(RiskCommand::Incident { id: incident }))["recovery_review"]["state"],
            "manual_approved"
        );
        until(Duration::from_secs(10), || {
            let result = request(Command::Recovery(RecoveryCommand::Status {
                job,
                page: Page::default(),
            }));
            (result["job"]["state"] == "completed").then_some(())
        });
        assert_eq!(
            Sha256::digest(fs::read(source.join("32.txt")).unwrap()),
            Sha256::digest(&data)
        );
    });
    service.stop();
}

#[test]
#[ignore = "compare real benign Git and compiler workloads on an isolated Windows fixture"]
fn stage6_benign_workloads() {
    let fixture = Fixture::new();
    let repo = fixture.root.join("repo");
    let build = fixture.root.join("build");
    fs::create_dir(&repo).unwrap();
    fs::create_dir(&build).unwrap();
    let git = |args: &[&str]| {
        assert!(
            std::process::Command::new("git")
                .current_dir(&repo)
                .args([
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                    "-c",
                    "core.hooksPath=NUL",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    };
    git(&["init", "--initial-branch=main", "--quiet"]);
    let populate = |line: &str| {
        for i in 1..=24 {
            fs::write(repo.join(format!("fixture-{i}.txt")), format!("{line} {i}")).unwrap();
        }
        git(&["add", "--", "."]);
        git(&["commit", "-qm", line]);
    };
    populate("branch main");
    git(&["switch", "--quiet", "-c", "alternate"]);
    populate("alternate branch fixture text");
    git(&["switch", "--quiet", "main"]);
    let program = build.join("fixture.rs");
    fs::write(
        &program,
        r#"fn main() { println!("Synthetic Fortress build fixture"); }"#,
    )
    .unwrap();

    let service = fixture.start(true);
    let client = fixture.administrator();
    let repo_id = add(&client, &repo, true, vec![".git".into()]);
    let build_id = add(&client, &build, true, Vec::new());
    watching(&client, repo_id);
    watching(&client, build_id);
    let timer = Instant::now();
    git(&["switch", "--quiet", "alternate"]);
    let branch_switch_ms = timer.elapsed().as_secs_f64() * 1000.0;
    let timer = Instant::now();
    let rustc = std::env::var_os("RUSTC")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("USERPROFILE").unwrap()).join(".cargo/bin/rustc.exe")
        });
    let compilation = std::process::Command::new(rustc)
        .args(["--crate-name", "fortress_stage6_fixture", "--out-dir"])
        .arg(&build)
        .arg(&program)
        .status()
        .unwrap();
    assert!(compilation.success());
    let compile_ms = timer.elapsed().as_secs_f64() * 1000.0;
    let latest = |id| {
        until(Duration::from_secs(5), || {
            let Payload::Risk(info) = client
                .request(Command::Risk(RiskCommand::Directory { id }))
                .ok()?
            else {
                return None;
            };
            let events = &info["assessment"]["windows"][1];
            (["creates", "modifies", "removes", "renames"]
                .iter()
                .any(|key| events[*key].as_u64().unwrap_or(0) > 0))
            .then_some(info)
        })
    };
    let git = latest(repo_id);
    let build = latest(build_id);
    let mut max_scores = [0; 2];
    let mut incidents = [false; 2];
    let observation = Instant::now();
    while observation.elapsed() < Duration::from_secs(3) {
        for (index, id) in [repo_id, build_id].into_iter().enumerate() {
            let value = latest(id);
            max_scores[index] =
                max_scores[index].max(value["assessment"]["score"].as_u64().unwrap());
            incidents[index] |= value["incident"].is_string();
        }
        thread::sleep(Duration::from_millis(80));
    }
    println!(
        "STAGE6_BENIGN={}",
        json!({
            "branch_switch_ms":branch_switch_ms,"compile_ms":compile_ms,
            "branch_switch_score":git["assessment"]["score"],"compile_score":build["assessment"]["score"],
            "branch_switch_telemetry":git["telemetry"],"compiler_telemetry":build["telemetry"],
            "peak_git_and_compile":max_scores,"incidents_git_and_compile":incidents
        })
    );
    service.stop();
}
