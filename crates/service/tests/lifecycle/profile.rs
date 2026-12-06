use std::time::Instant;

use fortress_ipc::{
    BackupCommand, ConflictPolicy, Page, RecoveryCommand, RestoreRequest, RestoreSource,
    RiskCommand,
};
use serde_json::{Value, json};

use super::*;

fn counters(pid: u32, volume: char) -> Value {
    let script = format!(
        "$p=Get-Process -Id {pid}; $m=Get-CimInstance Win32_Process -Filter 'ProcessId={pid}'; \
         $disk=Get-CimInstance Win32_PerfRawData_PerfDisk_LogicalDisk -Filter 'Name=''{volume}:'''; \
         @{{cpu=$p.CPU; ws=$p.WorkingSet64; peak_ws=$p.PeakWorkingSet64; \
         private=$p.PrivateMemorySize64; read=$m.ReadTransferCount; write=$m.WriteTransferCount; \
         disk_read=$disk.DiskReadBytesPersec; disk_write=$disk.DiskWriteBytesPersec; \
         cpus=[Environment]::ProcessorCount}} | ConvertTo-Json -Compress"
    );
    let child = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .unwrap();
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
        "read_transfer_bytes":difference("read"),"write_transfer_bytes":difference("write"),
        "volume_read_bytes":difference("disk_read"),"volume_write_bytes":difference("disk_write")
        })
    );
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
