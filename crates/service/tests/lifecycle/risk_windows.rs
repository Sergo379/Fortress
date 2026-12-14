//! Frozen workflows for paired release runs on a local Windows volume.
use super::*;
use fortress_ipc::{BackupMode, BackupPolicy};

const PDF: &[u8] = b"%PDF-1.7\nSynthetic document, with data set aside for this test\n";
const CONTENT: &[u8] = b"Synthetic content used only inside the Risk Engine fixture.\n";

struct Workload {
    name: &'static str,
    positive: bool,
    seed: usize,
    suffix: &'static str,
    run: fn(&Path),
}

const DEVELOPMENT: &[Workload] = &[
    Workload {
        name: "photo-import-label-normalization",
        positive: false,
        seed: 45,
        suffix: "jpg",
        run: normalize_import,
    },
    Workload {
        name: "editor-safe-publication",
        positive: false,
        seed: 24,
        suffix: "txt",
        run: safe_save,
    },
    Workload {
        name: "header-damage-in-document-batch",
        positive: true,
        seed: 32,
        suffix: "pdf",
        run: damage_header,
    },
    Workload {
        name: "unreplaced-document-subset",
        positive: true,
        seed: 55,
        suffix: "txt",
        run: |root| remove_generated(root, 0, 32, "txt"),
    },
];

const VALIDATION: &[Workload] = &[
    Workload {
        name: "inventory-reference-rename",
        positive: false,
        seed: 32,
        suffix: "txt",
        run: |root| suffix_change(root, "txt", "csv", 26),
    },
    Workload {
        name: "generated-binary-refresh-with-old-cache",
        positive: false,
        seed: 144,
        suffix: "cache",
        run: refresh_cache,
    },
    Workload {
        name: "incomplete-migration-loses-paths",
        positive: true,
        seed: 26,
        suffix: "txt",
        run: partial_migration,
    },
    Workload {
        name: "zero-filled-archive-index",
        positive: true,
        seed: 30,
        suffix: "bin",
        run: |root| zero_prefix(root, "bin", 11),
    },
];

const FINAL: &[Workload] = &[
    Workload {
        name: "copy-and-version-note",
        positive: false,
        seed: 34,
        suffix: "txt",
        run: copy_cohort,
    },
    Workload {
        name: "expand-sequential-record-package",
        positive: false,
        seed: 32,
        suffix: "txt",
        run: expand_package,
    },
    Workload {
        name: "relocate-existing-subtree",
        positive: false,
        seed: 32,
        suffix: "txt",
        run: move_subtree,
    },
    Workload {
        name: "rotate-build-outputs",
        positive: false,
        seed: 78,
        suffix: "obj",
        run: rebuild,
    },
    Workload {
        name: "sync-catalog-and-leave-originals",
        positive: false,
        seed: 36,
        suffix: "txt",
        run: synchronize,
    },
    Workload {
        name: "relabel-older-spreadsheets",
        positive: false,
        seed: 64,
        suffix: "csv",
        run: |root| suffix_change(root, "csv", "tsv", 43),
    },
    Workload {
        name: "sequential-document-edits",
        positive: false,
        seed: 24,
        suffix: "txt",
        run: edit_notes,
    },
    Workload {
        name: "authorized-purge-with-no-observable-purpose",
        positive: false,
        seed: 45,
        suffix: "txt",
        run: paired_purge,
    },
    Workload {
        name: "unintended-purge-with-same-observations",
        positive: true,
        seed: 45,
        suffix: "txt",
        run: paired_purge,
    },
    Workload {
        name: "reports-lost-from-tiny-inventory",
        positive: true,
        seed: 8,
        suffix: "txt",
        run: |root| remove_generated(root, 0, 6, "txt"),
    },
    Workload {
        name: "renamed-documents-with-broken-format",
        positive: true,
        seed: 31,
        suffix: "pdf",
        run: damaged_rename,
    },
    Workload {
        name: "unreadable-same-size-records",
        positive: true,
        seed: 28,
        suffix: "bin",
        run: overwrite_records,
    },
    Workload {
        name: "broken-update-truncates-and-removes",
        positive: true,
        seed: 20,
        suffix: "txt",
        run: destructive_update,
    },
    Workload {
        name: "widespread-empty-index-records",
        positive: true,
        seed: 70,
        suffix: "idx",
        run: |root| zero_prefix(root, "idx", 27),
    },
    Workload {
        name: "second-wave-of-loss-after-delay",
        positive: true,
        seed: 87,
        suffix: "txt",
        run: repeated_loss,
    },
    Workload {
        name: "near-complete-project-directory-loss",
        positive: true,
        seed: 24,
        suffix: "txt",
        run: |root| remove_generated(root, 0, 20, "txt"),
    },
];

fn generated(root: &Path, index: usize, suffix: &str) -> PathBuf {
    root.join(format!("record-{index:03}.{suffix}"))
}

fn remove_generated(root: &Path, start: usize, end: usize, suffix: &str) {
    for i in start..end {
        fs::remove_file(generated(root, i, suffix)).unwrap();
    }
}

fn suffix_change(root: &Path, suffix: &str, next: &str, count: usize) {
    for i in 0..count {
        fs::rename(generated(root, i, suffix), generated(root, i, next)).unwrap();
    }
}

fn normalize_import(root: &Path) {
    for i in 50..100 {
        fs::write(generated(root, i, "download"), CONTENT).unwrap();
    }
    thread::sleep(Duration::from_millis(1250));
    for i in 50..100 {
        fs::rename(generated(root, i, "download"), generated(root, i, "jpg")).unwrap();
    }
}

fn safe_save(root: &Path) {
    for i in 0..24 {
        let staged = generated(root, i, "pending");
        fs::write(&staged, b"Updated synthetic notes\n").unwrap();
        fs::rename(staged, generated(root, i, "txt")).unwrap();
    }
}

fn damage_header(root: &Path) {
    for i in 0..24 {
        fs::write(generated(root, i, "pdf"), CONTENT).unwrap();
    }
}

fn refresh_cache(root: &Path) {
    for i in 150..186 {
        fs::write(generated(root, i, "cache"), CONTENT).unwrap();
    }
    remove_generated(root, 20, 38, "cache");
}

fn partial_migration(root: &Path) {
    remove_generated(root, 0, 15, "txt");
    for i in 0..4 {
        fs::write(generated(root, i, "txt"), CONTENT).unwrap();
    }
}

fn zero_prefix(root: &Path, suffix: &str, count: usize) {
    for i in 0..count {
        fs::write(generated(root, i, suffix), [0u8; CONTENT.len()]).unwrap();
    }
}

fn copy_cohort(root: &Path) {
    for i in 0..34 {
        fs::copy(generated(root, i, "txt"), generated(root, i, "copy")).unwrap();
    }
    fs::write(
        generated(root, 1, "txt"),
        b"Revision noted in the synthetic catalog",
    )
    .unwrap();
}

fn expand_package(root: &Path) {
    let package = ["index", "outline", "appendix", "license"];
    for (part, text) in package.into_iter().enumerate() {
        let child = root.join(format!("package-part-{part}"));
        fs::create_dir(&child).unwrap();
        for file in 0..15 {
            fs::write(generated(&child, file, "txt"), text).unwrap();
        }
    }
}

fn move_subtree(root: &Path) {
    let first = root.join("before");
    fs::create_dir(&first).unwrap();
    for i in 0..24 {
        fs::rename(generated(root, i, "txt"), generated(&first, i, "txt")).unwrap();
    }
    fs::rename(first, root.join("after")).unwrap();
}

fn rebuild(root: &Path) {
    for i in 0..33 {
        let output = generated(root, i, "obj");
        fs::write(&output, b"new build artifact").unwrap();
        fs::write(output, CONTENT).unwrap();
    }
}

fn synchronize(root: &Path) {
    for i in 0..27 {
        let original = generated(root, i, "txt");
        let staged = generated(root, i, "sync");
        fs::copy(&original, &staged).unwrap();
        fs::rename(staged, original).unwrap();
    }
}

fn edit_notes(root: &Path) {
    for i in 0..12 {
        fs::write(
            generated(root, i, "txt"),
            format!("Review item {i} in the synthetic notes"),
        )
        .unwrap();
        thread::sleep(Duration::from_millis(160));
    }
}

fn paired_purge(root: &Path) {
    remove_generated(root, 0, 29, "txt");
}

fn damaged_rename(root: &Path) {
    suffix_change(root, "pdf", "data", 20);
    for i in 0..20 {
        fs::write(
            generated(root, i, "data"),
            b"incomplete synthetic migration record",
        )
        .unwrap();
    }
}

fn overwrite_records(root: &Path) {
    for i in 0..24 {
        fs::write(generated(root, i, "bin"), [0x7bu8; CONTENT.len()]).unwrap();
    }
}

fn destructive_update(root: &Path) {
    for i in 6..12 {
        fs::write(generated(root, i, "txt"), []).unwrap();
    }
    remove_generated(root, 0, 6, "txt");
}

fn repeated_loss(root: &Path) {
    remove_generated(root, 10, 20, "txt");
    thread::sleep(Duration::from_secs(2));
    remove_generated(root, 40, 56, "txt");
}

fn run_partition(partition: &[Workload]) {
    let binary = std::env::var_os("FORTRESS_TEST_SERVICE_BINARY").expect("provide release service");
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.fortress-test/stage912");
    let scratch = std::env::temp_dir().canonicalize().unwrap();
    assert!(scratch.starts_with(repository.canonicalize().unwrap()));
    for case in partition {
        let fixture = Fixture::new();
        let source = fixture.root.join("corpus");
        fs::create_dir(&source).unwrap();
        for i in 0..case.seed {
            fs::write(
                generated(&source, i, case.suffix),
                if case.suffix == "pdf" { PDF } else { CONTENT },
            )
            .unwrap();
        }
        let service = fixture.start_binary(Path::new(&binary), true, &[]);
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
        let root = add(&client, &source, true, Vec::new());
        watching(&client, root);
        until(Duration::from_secs(15), || {
            let result = store_result(
                &client,
                BackupCommand::Snapshots {
                    directory: Some(root),
                    after: None,
                    limit: 8,
                },
            );
            result["items"]
                .as_array()?
                .iter()
                .any(|item| item["state"] == "completed" && item["files"] == case.seed)
                .then_some(())
        });
        let ready = client.request(Command::ProtectionCapabilities).unwrap();
        let Payload::ProtectionCapabilities(ready) = ready else {
            panic!("missing capabilities");
        };
        assert_eq!(ready.audit_backend, "read_directory_changes");
        assert!(
            !ready.process_attribution
                && !ready.kernel_backend_connected
                && !ready.automatic_recovery
        );
        let (delay, score, uncertain, last, seconds) = thread::scope(|scope| {
            let began = Instant::now();
            let worker = scope.spawn(|| (case.run)(&source));
            let mut finished = None;
            let mut delay = None;
            let mut score = 0;
            let mut uncertain = false;
            let mut last;
            loop {
                let Payload::Risk(value) = client
                    .request(Command::Risk(RiskCommand::Directory { id: root }))
                    .unwrap()
                else {
                    panic!("missing assessment");
                };
                let assessment = &value["assessment"];
                assert_eq!(assessment["windows"][1]["events_with_pid"], 0);
                if assessment["incident_candidate"] == true {
                    delay.get_or_insert(began.elapsed().as_millis());
                }
                score = score.max(assessment["score"].as_u64().unwrap());
                uncertain |=
                    value["decision"]["investigation"] == true || assessment["incomplete"] == true;
                last = value;
                if worker.is_finished()
                    && finished.get_or_insert_with(Instant::now).elapsed() >= Duration::from_secs(6)
                {
                    break;
                }
                assert!(
                    began.elapsed() < Duration::from_secs(18),
                    "{} stalled",
                    case.name
                );
                thread::sleep(Duration::from_millis(120));
            }
            worker.join().unwrap();
            (delay, score, uncertain, last, began.elapsed().as_secs_f64())
        });
        let counters = details(&client, root).counters;
        assert!(
            counters.processed > 0
                && details(&client, root).summary.state == MonitoringState::Watching
        );
        println!(
            "RISK_912_NATIVE={}",
            json!({"case":case.name,"positive":case.positive,"detected":delay.is_some(),"delay_ms":delay,
            "peak":score,"investigation":uncertain,"last_assessment":last["assessment"],"last_decision":last["decision"],"analysis":last["analysis"],
            "telemetry":last["telemetry"],"watcher":counters,"seconds":seconds})
        );
        service.stop();
    }
}

#[test]
#[ignore = "compares separate release binaries on the frozen Windows development workflows"]
fn stage912_windows_development() {
    run_partition(DEVELOPMENT);
}

#[test]
#[ignore = "compares separate release binaries on the frozen Windows validation workflows"]
fn stage912_windows_validation() {
    run_partition(VALIDATION);
}

#[test]
#[ignore = "run on the frozen Windows holdout after implementation is locked"]
fn stage912_windows_final() {
    run_partition(FINAL);
}
