use super::model::{Assessment, AssessmentInput, ContentSignal, Model, Observation};
use super::{content, policy, repository};
use fortress_core::{DirectoryId, FileOperation, ObjectKind};
use fortress_ipc::{AnalysisDepth, DetectionPolicy, Page, ReviewOutcome};
use rusqlite::{Connection, params};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

mod evaluation;

fn event(tick: u64, fingerprint: u64, operation: FileOperation) -> Observation {
    Observation {
        tick,
        utc: tick as i64,
        fingerprint,
        operation,
        object: ObjectKind::File,
        extension_changed: false,
        moved: false,
        size_changed: Some(false),
        truncated: false,
        nonempty: true,
        attributed: false,
        known_before: false,
    }
}

fn evaluate(model: &mut Model, policy: &DetectionPolicy, tick: u64, population: u64) -> Assessment {
    model.assess(AssessmentInput {
        directory: DirectoryId::new(),
        now: tick,
        utc: tick as i64,
        population: Some(population),
        incomplete: false,
        other_roots: 0,
        content: None,
        policy,
        version: 1,
        incident: false,
    })
}

#[test]
fn one_repeated_file_keeps_low_risk_and_pid_unavailable() {
    let policy = DetectionPolicy::default();
    let mut model = Model::new(&policy);
    for i in 0..100 {
        model.record(&event(i, 0, FileOperation::Modify));
    }
    let assessment = evaluate(&mut model, &policy, 110, 120);
    assert_eq!(assessment.windows[0].estimated_unique, 1);
    assert_eq!(assessment.evidence[4].normalized_bp, None);
    assert!(assessment.score < policy.thresholds[0]);
}

#[test]
fn extension_burst_remains_visible_without_claiming_confirmed_content_damage() {
    let policy = DetectionPolicy::default();
    let mut model = Model::new(&policy);
    for path in 1..=48 {
        model.record(&event(100 + path, path, FileOperation::Create));
    }
    for path in 1..=48 {
        let mut rename = event(200 + path * 10, path, FileOperation::Rename);
        rename.extension_changed = true;
        model.record(&rename);
    }
    let audit = evaluate(&mut model, &policy, 700, 140);
    assert_eq!(audit.windows[1].extension_changes, 48);
    assert!(audit.names_only);
    assert!(!audit.incident_candidate);
    assert!(audit.incident_signals.iter().all(Option::is_none));
    assert_eq!(audit.evidence[4].normalized_bp, None);
    let mut with_content = model.assess(AssessmentInput {
        directory: DirectoryId::new(),
        now: 725,
        utc: 725,
        population: Some(140),
        incomplete: false,
        other_roots: 0,
        content: Some(ContentSignal::Prefix(10_000)),
        policy: &policy,
        version: 1,
        incident: false,
    });
    assert!(
        with_content
            .incident_signals
            .contains(&Some("RISK_VERIFIED_PREFIX_REGRESSION"))
    );
    assert!(
        !policy::decide(
            &mut with_content,
            false,
            None,
            fortress_core::ProtectionProfile::Strict,
            &policy
        )
        .prevention_available
    );
}

#[test]
fn sequential_content_can_register_an_incident_below_the_action_thresholds() {
    let policy = DetectionPolicy::default();
    let mut model = Model::new(&policy);
    model.record(&event(100, 9, FileOperation::Modify));
    assert!(evaluate(&mut model, &policy, 110, 40).next_analysis);
    let mut score = model.assess(AssessmentInput {
        directory: DirectoryId::new(),
        now: 300,
        utc: 300,
        population: Some(40),
        incomplete: false,
        other_roots: 0,
        content: Some(ContentSignal::Prefix(10_000)),
        policy: &policy,
        version: 1,
        incident: false,
    });
    let decision = policy::decide(
        &mut score,
        false,
        None,
        fortress_core::ProtectionProfile::Active,
        &policy,
    );
    assert!(decision.register_incident && decision.investigation);
    assert!(score.score < policy.decision_thresholds.incident);
    assert!(!decision.notify && !decision.protect_previous && !decision.prevention_available);
    assert!(
        score
            .incident_signals
            .contains(&Some("RISK_VERIFIED_PREFIX_REGRESSION"))
    );
}

#[test]
fn recreated_paths_are_not_counted_as_unreplaced_files() {
    let policy = DetectionPolicy::default();
    let mut model = Model::new(&policy);
    for id in 1..=13 {
        model.record(&event(100 + id, id, FileOperation::Remove));
        model.record(&event(140 + id, id, FileOperation::Create));
    }
    let output = serde_json::to_value(evaluate(&mut model, &policy, 2000, 36)).unwrap();
    assert_eq!(output["sequence"]["unreplaced_short"], 0);
    assert_eq!(output["sequence"]["paired_replacements"], 13);
    assert_eq!(output["incident_candidate"], false);
}

#[test]
fn a_rename_replacement_does_not_cancel_loss_at_another_path() {
    let policy = DetectionPolicy::default();
    let mut model = Model::new(&policy);
    for id in 1..=5 {
        model.record(&event(100 + id, id, FileOperation::Remove));
        if id == 1 {
            let mut replacement = event(150, id, FileOperation::Rename);
            replacement.extension_changed = true;
            model.record(&replacement);
        }
    }
    let result = evaluate(&mut model, &policy, 2000, 4);
    assert!(result.incident_candidate);
    let output = serde_json::to_value(result).unwrap();
    assert_eq!(output["sequence"]["paired_replacements"], 1);
    assert_eq!(output["sequence"]["settled_short"], 4);
}

#[test]
fn old_removal_does_not_settle_fresh_replacements() {
    let policy = DetectionPolicy::default();
    let mut model = Model::new(&policy);
    model.record(&event(100, 60, FileOperation::Remove));
    for id in 1..=23 {
        model.record(&event(4000, id, FileOperation::Remove));
    }
    let loss = Some("RISK_UNREPLACED_PATH_LOSS");
    let during = evaluate(&mut model, &policy, 4100, 80);
    assert!(!during.incident_signals.contains(&loss));
    let mature = evaluate(&mut model, &policy, 5501, 80);
    assert!(mature.incident_signals.contains(&loss));
}

#[test]
fn transient_zero_length_saves_do_not_accumulate_as_permanent_truncations() {
    let policy = DetectionPolicy::default();
    let mut model = Model::new(&policy);
    for id in 1..=4 {
        let mut empty = event(id * 100, id, FileOperation::Modify);
        empty.truncated = true;
        empty.nonempty = false;
        empty.size_changed = Some(true);
        model.record(&empty);
        if id <= 2 {
            let mut missing_size = event(id * 100 + 10, id, FileOperation::Modify);
            missing_size.nonempty = false;
            missing_size.size_changed = None;
            model.record(&missing_size);
        } else {
            model.record(&event(id * 100 + 10, id, FileOperation::Modify));
        }
    }
    let reason = Some("RISK_MULTIPLE_TRUNCATIONS");
    assert!(
        !evaluate(&mut model, &policy, 700, 50)
            .incident_signals
            .contains(&reason)
    );
    assert!(
        evaluate(&mut model, &policy, 1000, 50)
            .incident_signals
            .contains(&reason)
    );
    model.record(&event(1010, 1, FileOperation::Modify));
    assert!(
        !evaluate(&mut model, &policy, 1020, 50)
            .incident_signals
            .contains(&reason)
    );
}

#[test]
fn mixed_truncation_and_loss_uses_known_inventory_and_distinct_paths() {
    let policy = DetectionPolicy::default();
    let mut model = Model::new(&policy);
    let mut empty = event(100, 1, FileOperation::Modify);
    empty.truncated = true;
    empty.nonempty = false;
    model.record(&empty);
    model.record(&event(200, 2, FileOperation::Remove));
    model.record(&event(300, 3, FileOperation::Remove));
    let reason = Some("RISK_LOSS_AND_TRUNCATION_SHARE");
    assert!(
        !evaluate(&mut model, &policy, 1200, 9)
            .incident_signals
            .contains(&reason)
    );
    assert!(
        evaluate(&mut model, &policy, 1900, 9)
            .incident_signals
            .contains(&reason)
    );
    assert!(
        !evaluate(&mut model, &policy, 1900, 900)
            .incident_signals
            .contains(&reason)
    );
    model.record(&event(1910, 1, FileOperation::Modify));
    assert!(
        !evaluate(&mut model, &policy, 2000, 9)
            .incident_signals
            .contains(&reason)
    );
}

#[test]
fn opaque_zero_fill_requires_a_complete_comparable_verified_previous_version() {
    let original = [0x4a; 96];
    let zeros = [0; 96];
    let inspect = |current: &[u8], complete, previous| {
        content::analyze("unknown", current, complete, previous).signal()
    };
    assert_eq!(
        inspect(&zeros, true, Some(&original)),
        Some(ContentSignal::VerifiedZeroFill)
    );
    assert_eq!(inspect(&zeros, true, Some(&zeros)), None);
    assert_eq!(inspect(&zeros, false, Some(&original)), None);
    assert_eq!(inspect(&zeros, true, Some(&original[..80])), None);
    assert_eq!(inspect(&zeros, true, None), None);
    assert_eq!(inspect(&zeros[..15], true, Some(&original[..15])), None);
    assert_eq!(
        inspect(&zeros[..16], true, Some(&original[..16])),
        Some(ContentSignal::VerifiedZeroFill)
    );
    assert_eq!(inspect(&[0x7b; 96], true, Some(&original)), None);
}

#[test]
fn deletion_score_waits_for_atomic_replacement_without_hiding_confirmed_loss() {
    let policy = DetectionPolicy::default();
    let cohort = || {
        let mut model = Model::new(&policy);
        for id in 1..=32 {
            model.record(&event(100, id, FileOperation::Remove));
        }
        model
    };
    let mut replacing = cohort();
    let pending = evaluate(&mut replacing, &policy, 350, 160);
    assert!(pending.score >= policy.decision_thresholds.incident);
    assert!(pending.awaiting_replacement && !pending.incident_candidate);
    for id in 1..=32 {
        replacing.record(&event(750, id, FileOperation::Create));
    }
    let replaced = evaluate(&mut replacing, &policy, 850, 160);
    assert!(!replaced.awaiting_replacement && !replaced.incident_candidate);
    let mut missing = cohort();
    let loss = evaluate(&mut missing, &policy, 1601, 160);
    assert!(!loss.awaiting_replacement && loss.incident_candidate);
}

#[test]
fn initial_writes_to_new_files_remain_visible_without_an_edit_burst() {
    let policy = DetectionPolicy::default();
    let mut model = Model::new(&policy);
    for i in 0..90 {
        model.record(&event(i * 10, i, FileOperation::Create));
        let mut write = event(i * 10 + 1, i, FileOperation::Modify);
        write.size_changed = Some(true);
        model.record(&write);
    }
    let score = evaluate(&mut model, &policy, 910, 300);
    assert_eq!(score.windows[1].creates, 90);
    assert_eq!(score.windows[1].modifies, 90);
    assert_eq!(score.score, 0);
}

#[test]
fn windows_expire_on_monotonic_time_and_bound_distinct_memory() {
    let policy = DetectionPolicy::default();
    let mut model = Model::new(&policy);
    for i in 1..=120 {
        let mut value = event(i * 100, i, FileOperation::Remove);
        value.utc = 9_000_000 - (i as i64) * 1_000_000;
        model.record(&value);
    }
    let assessed = evaluate(&mut model, &policy, 12_000, 255);
    assert!(assessed.windows[0].removes < 20);
    assert!(assessed.windows[1].removes > 90);
    assert_eq!(assessed.windows[2].removes, 120);
    assert!(assessed.score >= policy.thresholds[1]);
    assert!(Model::memory_bytes(policy.model) < 32 * 1024);
    assert_eq!(model.windows(120_000)[2].removes, 0);
    assert_eq!(model.windows(86_500_000)[4].removes, 0);
}

#[test]
fn incomplete_evidence_does_not_inflate_score() {
    let policy = DetectionPolicy::legacy();
    let mut model = Model::new(&policy);
    for i in 0..64 {
        model.record(&event(5_000, i, FileOperation::Remove));
    }
    let assessment = model.assess(AssessmentInput {
        directory: DirectoryId::new(),
        now: 5_001,
        utc: 99_000,
        population: None,
        incomplete: true,
        other_roots: 0,
        content: None,
        policy: &policy,
        version: 17,
        incident: false,
    });
    assert!(assessment.incomplete);
    assert!(assessment.coverage <= 55 && assessment.score <= assessment.coverage);
    assert_eq!(assessment.evidence[1].normalized_bp, None);
    assert_eq!(assessment.policy_version, 17);
    assert!(assessment.next_analysis);
    use super::model::Level;
    for (score, level) in [
        (29, Level::Normal),
        (30, Level::Suspicious),
        (59, Level::Suspicious),
        (60, Level::High),
        (79, Level::High),
        (80, Level::Critical),
    ] {
        assert_eq!(Level::classify(score, policy.thresholds), level);
    }
}

#[test]
fn short_score_dips_do_not_clear_a_high_level() {
    let policy = DetectionPolicy::default();
    let mut model = Model::new(&policy);
    for index in 0..100 {
        model.record(&event(index * 97, index, FileOperation::Remove));
    }
    assert!(evaluate(&mut model, &policy, 10_000, 180).score >= policy.thresholds[1]);
    let phase = evaluate(&mut model, &policy, 31_000, 180);
    assert_eq!(phase.score, 0);
    assert_eq!(phase.level, super::model::Level::High);
    assert_eq!(
        evaluate(&mut model, &policy, 33_001, 180).level,
        super::model::Level::Normal
    );
}

#[test]
fn intake_is_bounded_and_reconciliation_does_not_erase_loss_counters() {
    use crate::settings::SavedDirectory;
    use fortress_core::{FileChange, FileEvent, RelativePath};
    use fortress_ipc::DirectoryOptions;
    let id = DirectoryId::new();
    let saved = SavedDirectory {
        id,
        options: DirectoryOptions {
            path: "fixture-root".into(),
            name: "fixture".into(),
            recursive: true,
            exclusions: Vec::new(),
            profile: Default::default(),
            debounce_ms: 200,
        },
        paused: false,
    };
    let signal = super::Signals::new(&[saved]);
    let change = FileEvent::observed(
        id,
        FileChange::Created(RelativePath::new("test.txt".into()).unwrap()),
    );
    for _ in 0..super::CAPACITY {
        signal.raw(id);
        assert!(signal.event(&change));
    }
    signal.raw(id);
    assert!(!signal.event(&change));
    signal.gap(id);
    signal.known(id, 1, true);
    let state = signal.input.lock().unwrap();
    assert_eq!(state.events.len(), super::CAPACITY);
    let counts = &state.stats[&id];
    assert_eq!(counts.raw, super::CAPACITY as u64 + 1);
    assert_eq!(counts.lost, 1);
    assert_eq!(counts.reconciled, counts.gaps);
    #[cfg(windows)]
    {
        let before = counts.recovery_observation();
        drop(state);
        assert!(
            signal
                .with_recovery_observation(id, before, || Ok(()))
                .is_ok()
        );
        signal.gap(id);
        signal.known(id, 1, true);
        let denied: std::io::Result<()> =
            signal.with_recovery_observation(id, before, || panic!("stale proof must not publish"));
        assert_eq!(
            denied.unwrap_err().to_string(),
            "AUTO_RECOVERY_OBSERVATION_CHANGED"
        );
    }
}

fn png() -> [u8; 24] {
    *b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x01\0\0\0\x01"
}

#[test]
fn content_checks_prefixes_but_entropy_alone_is_neutral() {
    assert_eq!(
        content::analyze("text", b"synthetic text", true, None).feature_bp,
        Some(0)
    );
    let zip = [
        b'P', b'K', 5, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(
        content::analyze("zip", &zip, true, None).feature_bp,
        Some(0)
    );
    let bytes = (0..=255).collect::<Vec<u8>>();
    let unknown = content::analyze("unknown", &bytes, true, Some(b"older test file"));
    assert_eq!(unknown.entropy_milli, Some(8000));
    assert_eq!(unknown.feature_bp, None);
    assert_eq!(
        content::analyze("png", b"damaged test header", true, Some(&png())).feature_bp,
        Some(10_000)
    );
    assert_eq!(
        content::analyze("text", &[b'a', 0xe2, 0x82], false, None).feature_bp,
        Some(0)
    );
}

struct DirectoryFixture(PathBuf);
impl DirectoryFixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("fortress-risk-test-{}", DirectoryId::new()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for DirectoryFixture {
    fn drop(&mut self) {
        if self.0.parent() == Some(std::env::temp_dir().as_path())
            && self
                .0
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("fortress-risk-test-"))
        {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

#[test]
fn content_io_is_bounded_and_rejects_unstable_missing_or_cancelled_samples() {
    let fixture = DirectoryFixture::new();
    let file = fixture.0.join("fixture.txt");
    fs::write(&file, vec![b'a'; 16384]).unwrap();
    let stop = crate::Stop::new().unwrap();
    let root = fs::canonicalize(&fixture.0).unwrap();
    let sample = || content::Sample {
        root: &root,
        relative: Path::new("fixture.txt"),
        limit: 1024,
        until: Instant::now() + Duration::from_secs(2),
        stop: &stop,
        previous: None,
        expected: None,
    };
    let result = content::inspect(sample());
    assert_eq!(result.bytes, 1024, "{result:?}");
    let unstable = content::inspect_with(sample(), || {
        fs::write(&file, b"second synthetic frame").unwrap()
    });
    assert_eq!(unstable.code, "CONTENT_CHANGED_DURING_READ");
    fs::remove_file(&file).unwrap();
    assert_eq!(content::inspect(sample()).code, "CONTENT_UNAVAILABLE");
    stop.signal();
    assert_eq!(
        content::inspect(sample()).code,
        "CONTENT_BUDGET_OR_CANCELLED"
    );
}

#[cfg(windows)]
#[test]
fn an_observed_version_never_confirms_a_later_write_rename_or_replacement() {
    use crate::backup::filesystem::{mark, native};

    let fixture = DirectoryFixture::new();
    let root = fs::canonicalize(&fixture.0).unwrap();
    let name = Path::new("version.bin");
    let path = root.join(name);
    let stop = crate::Stop::new().unwrap();
    let prior = [51; 96];
    fs::write(&path, prior).unwrap();
    let original = native::read_source(&root, name).unwrap();
    let reference = crate::backup::RiskReference {
        bytes: zeroize::Zeroizing::new(prior.to_vec()),
        identity: mark(&original).unwrap().identity,
    };
    drop(original);
    let capture = || {
        let file = native::read_source(&root, name).unwrap();
        let identity = mark(&file).unwrap();
        (
            native::watch_version(&identity.identity, identity.changed).unwrap(),
            identity.length,
        )
    };
    let inspect = |version| {
        content::inspect(content::Sample {
            root: &root,
            relative: name,
            limit: 1024,
            until: Instant::now() + Duration::from_secs(3),
            stop: &stop,
            previous: Some(&reference),
            expected: Some(version),
        })
    };
    fs::write(&path, [0; 96]).unwrap();
    let first = capture();
    assert_eq!(
        inspect(first).signal(),
        Some(ContentSignal::VerifiedZeroFill)
    );
    fs::write(&path, [91; 96]).unwrap();
    assert_eq!(inspect(first).code, "CONTENT_OBSERVED_VERSION_UNAVAILABLE");
    let second = capture();
    fs::rename(&path, root.join("relocated.bin")).unwrap();
    assert_eq!(inspect(second).code, "CONTENT_UNAVAILABLE");
    fs::write(&path, [0; 96]).unwrap();
    assert_eq!(inspect(second).code, "CONTENT_OBSERVED_VERSION_UNAVAILABLE");
    let replacement = capture();
    assert_eq!(
        inspect(replacement).code,
        "CONTENT_REFERENCE_OBJECT_CHANGED"
    );
    assert!(inspect(replacement).signal().is_none());
    fs::remove_file(&path).unwrap();
    assert_eq!(inspect(replacement).code, "CONTENT_UNAVAILABLE");
}

#[test]
fn analysis_session_marker_distinguishes_interrupted_and_clean_shutdowns() {
    let db = catalog();
    assert!(!repository::begin_analysis_session(&db).unwrap());
    assert!(repository::begin_analysis_session(&db).unwrap());
    repository::finish_analysis_session(&db).unwrap();
    assert!(!repository::begin_analysis_session(&db).unwrap());
}

fn catalog() -> Connection {
    initialize_catalog(Connection::open_in_memory().unwrap())
}

fn initialize_catalog(conn: Connection) -> Connection {
    conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    conn.execute_batch(include_str!("../backup/schema.sql"))
        .unwrap();
    conn.execute_batch(include_str!("../backup/recovery-schema.sql"))
        .unwrap();
    conn.execute_batch(include_str!("schema.sql")).unwrap();
    conn
}

fn point(conn: &Connection, directory: DirectoryId, utc: i64) -> String {
    let job = fortress_core::BackupJobId::new().to_string();
    let snapshot = fortress_core::SnapshotId::new().to_string();
    conn.execute(
        "INSERT OR IGNORE INTO directories(id,active) VALUES(?1,1)",
        [directory.to_string()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO backup_jobs(id,directory_id,kind,state,created_utc_ms)
        VALUES(?1,?2,'test','completed',?3)",
        params![job, directory.to_string(), utc],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO snapshots(id,directory_id,job_id,kind,state,created_utc_ms)
        VALUES(?1,?2,?3,'test','completed',?4)",
        params![snapshot, directory.to_string(), job, utc],
    )
    .unwrap();
    snapshot
}

fn elevated(directory: DirectoryId, policy: &DetectionPolicy) -> Assessment {
    let mut model = Model::new(policy);
    for i in 0..100 {
        model.record(&event(1000 + 95 * i, i, FileOperation::Remove));
    }
    model.assess(AssessmentInput {
        directory,
        now: 10_500,
        utc: 10_500,
        population: Some(180),
        incomplete: false,
        other_roots: 1,
        content: Some(ContentSignal::Prefix(10_000)),
        policy,
        version: 1,
        incident: false,
    })
}

#[test]
fn incident_registration_and_lease_roll_back_together_then_audit_resolution() {
    let conn = catalog();
    let directory = DirectoryId::new();
    let before = point(&conn, directory, 500);
    let later = point(&conn, directory, 2_000);
    let policy = DetectionPolicy::default();
    let mut score = elevated(directory, &policy);
    let decision = policy::decide(
        &mut score,
        false,
        None,
        fortress_core::ProtectionProfile::Active,
        &policy,
    );
    assert!(score.score >= policy.thresholds[2] && !decision.prevention_available);
    let register = || {
        repository::register(
            &conn,
            repository::Registration {
                score: &score,
                policy: &policy,
                decision: &decision,
                gap: false,
                reconciled: false,
                content: &[],
            },
        )
    };
    conn.execute_batch("CREATE TRIGGER reject_lease BEFORE INSERT ON incident_points BEGIN SELECT RAISE(ABORT,'fixture'); END").unwrap();
    assert!(register().is_err());
    assert!(
        repository::list(&conn, false, &Page::default()).unwrap()["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    conn.execute_batch("DROP TRIGGER reject_lease").unwrap();
    let created = register().unwrap();
    assert!(created.leased);
    assert_eq!(register().unwrap().id, created.id);
    let id = created.id.parse().unwrap();
    let info = repository::info(&conn, id).unwrap();
    assert_eq!(info["state"], "awaiting_decision");
    assert_eq!(
        info["recovery_review"]["state"],
        "expired_waiting_for_manual_decision"
    );
    assert_eq!(info["recovery_review"]["automatic_recovery"], false);
    let preflight = &info["recovery_review"]["automatic_preflight"];
    assert_eq!(preflight["eligible"], false);
    assert_eq!(preflight["held_candidate"], true);
    assert!(
        preflight["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|code| code == "NO_VERIFIED_CONTAINMENT")
    );
    assert_eq!(info["decision"]["enforcement"]["eligible"], false);
    let mut later_policy = policy.clone();
    later_policy.response.allow_automatic_recovery = true;
    assert!(repository::update(&conn, Some(directory), &later_policy, 10_700).is_err());
    let first_policy = repository::info(&conn, id).unwrap();
    assert_eq!(
        first_policy["recovery_review"]["automatic_preflight"]["allowed_by_policy"],
        false
    );
    let versions = repository::versions(&conn, id, &Page::default()).unwrap();
    assert!(
        versions["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["snapshot"] == before && row["retention_protected"] == true)
    );
    assert!(
        versions["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["snapshot"] == later && row["relation"] == "later")
    );
    let page = repository::actions(
        &conn,
        id,
        &Page {
            limit: Some(2),
            offset: 0,
        },
    )
    .unwrap();
    assert_eq!(page["next_offset"], 2);
    repository::resolve(&conn, id, ReviewOutcome::Reviewed, 11_000).unwrap();
    assert!(repository::resolve(&conn, id, ReviewOutcome::Reviewed, 11_001).is_err());
    assert_eq!(repository::info(&conn, id).unwrap()["state"], "resolved");
    assert_eq!(
        conn.query_row("SELECT sum(leased) FROM incident_points", [], |row| row
            .get::<_, u32>(0))
            .unwrap(),
        0
    );
}

#[test]
fn policy_override_and_gap_are_separate_from_evidence_of_attack() {
    let conn = catalog();
    let directory = DirectoryId::new();
    let invalid = DetectionPolicy {
        weights: [10; 7],
        ..DetectionPolicy::default()
    };
    assert!(repository::update(&conn, None, &invalid, 20).is_err());
    let global = DetectionPolicy {
        analysis: AnalysisDepth::Fast,
        ..DetectionPolicy::default()
    };
    let inherited = repository::update(&conn, None, &global, 30).unwrap();
    assert_eq!(
        repository::effective(&conn, Some(directory)).unwrap().0,
        inherited
    );
    let policy = DetectionPolicy::default();
    let overridden = repository::update(&conn, Some(directory), &policy, 31).unwrap();
    assert!(overridden > inherited);
    assert_eq!(
        repository::effective(&conn, Some(directory)).unwrap().1,
        policy
    );
    let mut model = Model::new(&policy);
    let mut score = model.assess(AssessmentInput {
        directory,
        now: 90,
        utc: 90,
        population: None,
        incomplete: true,
        other_roots: 0,
        content: None,
        policy: &policy,
        version: overridden,
        incident: false,
    });
    let decision = policy::decide(
        &mut score,
        true,
        None,
        fortress_core::ProtectionProfile::Observe,
        &policy,
    );
    assert!(decision.protect_previous && decision.investigation && !decision.prevention_available);
    let gap = repository::register(
        &conn,
        repository::Registration {
            score: &score,
            policy: &policy,
            decision: &decision,
            gap: true,
            reconciled: false,
            content: &[],
        },
    )
    .unwrap();
    let id = gap.id.parse().unwrap();
    assert!(repository::resolve(&conn, id, ReviewOutcome::Reviewed, 100).is_err());
    repository::register(
        &conn,
        repository::Registration {
            score: &score,
            policy: &policy,
            decision: &decision,
            gap: false,
            reconciled: true,
            content: &[],
        },
    )
    .unwrap();
    let incident = repository::info(&conn, id).unwrap();
    assert_eq!(incident["state"], "investigating");
    assert_eq!(incident["incomplete"], true);
    assert_eq!(incident["peak_score"], 0);
    repository::resolve(&conn, id, ReviewOutcome::Reviewed, 120).unwrap();
}

#[test]
fn an_incomplete_critical_window_is_retained_for_investigation() {
    let conn = catalog();
    let directory = DirectoryId::new();
    let policy = DetectionPolicy {
        thresholds: [10, 20, 30],
        ..DetectionPolicy::default()
    };
    let version = repository::update(&conn, Some(directory), &policy, 10).unwrap();
    let mut model = Model::new(&policy);
    for id in 1..=40 {
        let mut changed = event(100 + id, id, FileOperation::Modify);
        changed.size_changed = Some(true);
        model.record(&changed);
    }
    let mut score = model.assess(AssessmentInput {
        directory,
        now: 300,
        utc: 300,
        population: None,
        incomplete: true,
        other_roots: 0,
        content: Some(ContentSignal::Prefix(10_000)),
        policy: &policy,
        version,
        incident: false,
    });
    assert_eq!(score.level, super::model::Level::Critical);
    let decision = policy::decide(
        &mut score,
        true,
        None,
        fortress_core::ProtectionProfile::Active,
        &policy,
    );
    assert!(decision.register_incident && decision.protect_previous);
    assert!(!decision.candidate_review && !decision.mark_later && !decision.prevention_available);
    let entry = repository::register(
        &conn,
        repository::Registration {
            score: &score,
            policy: &policy,
            decision: &decision,
            gap: true,
            reconciled: false,
            content: &[],
        },
    )
    .unwrap();
    let info = repository::info(&conn, entry.id.parse().unwrap()).unwrap();
    assert_eq!(info["state"], "investigating");
    assert_eq!(info["decision"]["confidence"], "insufficient");
    assert_eq!(
        info["recovery_review"]["automatic_preflight"]["eligible"],
        false
    );
}

#[test]
fn a_verified_sample_does_not_hide_content_queue_loss() {
    let policy = DetectionPolicy::default();
    let directory = DirectoryId::new();
    let mut analysis = super::Analysis::default();
    for fingerprint in 0..10 {
        analysis.invalidate(
            fingerprint,
            Some(super::Candidate::new(
                "sample.bin",
                fingerprint,
                None,
                10_500,
                10_500,
                true,
            )),
            10_500,
        );
    }
    let status = analysis.status(10_500);
    assert!(status.incomplete && status.counters.overflow > 0);
    let mut score = elevated(directory, &policy);
    let numeric_score = score.score;
    let decision = policy::decide(
        &mut score,
        false,
        Some(&status),
        fortress_core::ProtectionProfile::Active,
        &policy,
    );
    assert_eq!(score.score, numeric_score);
    assert!(score.incident_candidate && score.incomplete && decision.verified_content_sample);
    assert!(!decision.telemetry_incomplete && !decision.candidate_review);
    let conn = catalog();
    point(&conn, directory, 500);
    let id = repository::register(
        &conn,
        repository::Registration {
            score: &score,
            policy: &policy,
            decision: &decision,
            gap: false,
            reconciled: false,
            content: &[],
        },
    )
    .unwrap()
    .id
    .parse()
    .unwrap();
    let info = repository::info(&conn, id).unwrap();
    assert_eq!(info["state"], "investigating");
    assert_eq!(info["decision"]["confidence"], "insufficient");
    assert_eq!(
        info["decision"]["content_analysis_reason"],
        "CONTENT_QUEUE_SATURATED"
    );
    assert_eq!(info["decision"]["verified_content_sample"], true);
    let preflight = &info["recovery_review"]["automatic_preflight"];
    assert_eq!(preflight["eligible"], false);
    assert!(
        preflight["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|code| code == "INCOMPLETE_CONTENT_ANALYSIS")
    );

    let mut later = elevated(directory, &policy);
    later.utc += 1_000;
    let decision = policy::decide(
        &mut later,
        false,
        None,
        fortress_core::ProtectionProfile::Active,
        &policy,
    );
    repository::register(
        &conn,
        repository::Registration {
            score: &later,
            policy: &policy,
            decision: &decision,
            gap: false,
            reconciled: false,
            content: &[],
        },
    )
    .unwrap();
    let info = repository::info(&conn, id).unwrap();
    assert_eq!(info["incomplete"], true);
    assert_eq!(info["decision"]["confidence"], "insufficient");
    assert!(
        info["recovery_review"]["automatic_preflight"]["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|code| code == "INCOMPLETE_INCIDENT_OBSERVATION")
    );
}

#[test]
fn incident_review_follows_the_threshold_and_survives_reopening_the_catalog() {
    let root = DirectoryFixture::new();
    let file = root.0.join("catalog.sqlite");
    let conn = initialize_catalog(Connection::open(&file).unwrap());
    let mut policy = DetectionPolicy::default();
    policy.response.minimum_score = 90;
    for (score_value, expected) in [
        (89, "open"),
        (90, "awaiting_decision"),
        (91, "awaiting_decision"),
    ] {
        let directory = DirectoryId::new();
        point(&conn, directory, 500);
        let version = repository::update(&conn, Some(directory), &policy, 1_000).unwrap();
        let mut score = elevated(directory, &policy);
        score.score = score_value;
        score.policy_version = version;
        let decision = policy::decide(
            &mut score,
            false,
            None,
            fortress_core::ProtectionProfile::Active,
            &policy,
        );
        let id = repository::register(
            &conn,
            repository::Registration {
                score: &score,
                policy: &policy,
                decision: &decision,
                gap: false,
                reconciled: false,
                content: &[],
            },
        )
        .unwrap()
        .id
        .parse()
        .unwrap();
        for db in [&conn, &Connection::open(&file).unwrap()] {
            let info = repository::info(db, id).unwrap();
            assert_eq!(info["state"], expected);
            assert_eq!(info["decision"]["candidate_review"], score_value >= 90);
            assert_eq!(
                info["recovery_review"]["deadline_utc"].is_number(),
                score_value >= 90
            );
        }
        if score_value == 90 {
            let mut stricter = policy.clone();
            stricter.response.minimum_score = 91;
            repository::update(&conn, Some(directory), &stricter, 12_000).unwrap();
            // A risk tick holding the previous revision must not reinstate the review.
            repository::register(
                &conn,
                repository::Registration {
                    score: &score,
                    policy: &policy,
                    decision: &decision,
                    gap: false,
                    reconciled: false,
                    content: &[],
                },
            )
            .unwrap();
            let reopened = Connection::open(&file).unwrap();
            let info = repository::info(&reopened, id).unwrap();
            assert_eq!(info["state"], "open");
            assert_eq!(info["decision"]["candidate_review"], false);
            assert!(info["recovery_review"]["deadline_utc"].is_null());
        }
    }
}
