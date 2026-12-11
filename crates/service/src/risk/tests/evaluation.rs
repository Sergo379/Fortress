//! Fixed, in-memory traces. The replay never performs filesystem operations.
use fortress_ipc::{AnalysisDepth, DetectionPolicy, RiskModel};
use serde_json::{Value, json};

use super::{AssessmentInput, DirectoryId, FileOperation, Model, content, event, png};
use crate::risk::model::Observation;

mod holdout_v3;
mod stage91;

#[derive(Clone, Copy)]
enum Shape {
    RepeatedEdit,
    Copy,
    Build,
    Mixed,
    Rename,
    Cleanup,
    Image,
    Parallel,
    Backup,
    Restore,
    RemovalBurst,
    ChangedSize,
    BadHeader,
    CrossRoot,
    Sustained,
    Sparse,
    TinyBadHeader,
    InitialWrites,
    StandardMoves,
    ExtensionMigration,
    InterruptedDownload,
    RepeatedRemove,
    DirectoryRemoval,
    OverwriteBatch,
    SpreadAcrossMinutes,
    MissingTelemetry,
    UnreadableContent,
    MixedTurnover,
    PairedReplacement,
    SmallFolder,
    KnownImageHeaders,
    RepeatedCorruption,
    RenameAndCorrupt,
    WorkspaceRebuild,
    SmallGroups,
    BurstAfterIdle,
    SameSizeCorrupt,
    LargePopulation,
    FormatRecovery,
    NestedRelocation,
    AttributedRemoval,
    PartialBackup,
    DistinctBursts,
    DatabaseCompaction,
    RestoreOverExisting,
    HiddenFolderCleanup,
    FormatConversion,
    RemoveAndRecreate,
    BrokenArchive,
    ShortWrite,
    QuietCrossRoot,
}
struct Case(&'static str, bool, Shape, u16);
use Shape::*;

const CALIBRATION: &[Case] = &[
    Case("edit-one-fixture", false, RepeatedEdit, 27),
    Case("copy-generated-batch", false, Copy, 72),
    Case("temporary-cleanup-small", false, Cleanup, 7),
    Case("image-edits-small", false, Image, 14),
    Case("deleted-fixtures-early", true, RemovalBurst, 37),
    Case("bad-prefix-cohort-early", true, BadHeader, 31),
    Case("concurrent-root-changes-early", true, CrossRoot, 27),
    Case("sparse-cohort-early", true, Sparse, 9),
];

const HOLDOUT: &[Case] = &[
    Case("normal-edit", false, Image, 3),
    Case("same-file-save-loop", false, RepeatedEdit, 112),
    Case("copy-many", false, Copy, 190),
    Case("safe-archive-extraction-trace", false, Copy, 128),
    Case("test-compile-trace", false, Build, 119),
    Case("test-git-switch-trace", false, Mixed, 57),
    Case("bulk-same-extension-rename", false, Rename, 144),
    Case("clean-temp-fixtures", false, Cleanup, 18),
    Case("compressed-image-edits", false, Image, 30),
    Case("parallel-benign-roots", false, Parallel, 58),
    Case("fortress-backup-read-only", false, Backup, 33),
    Case("fortress-new-file-recovery", false, Restore, 39),
    Case("many-fixture-removals", true, RemovalBurst, 63),
    Case("many-unexpected-size-changes", true, ChangedSize, 54),
    Case("many-inconsistent-format-prefixes", true, BadHeader, 41),
    Case("related-activity-two-roots", true, CrossRoot, 52),
    Case("sustained-destructive-sequence", true, Sustained, 100),
    Case("weak-low-volume-evidence", true, Sparse, 8),
    Case("one-inconsistent-prefix", true, TinyBadHeader, 1),
];

const CALIBRATION_V2: &[Case] = &[
    Case("binary-copy-initial-writes", false, InitialWrites, 123),
    Case("same-format-relocation", false, StandardMoves, 110),
    Case(
        "mass-legitimate-extension-migration",
        false,
        ExtensionMigration,
        100,
    ),
    Case(
        "interrupted-download-temporaries",
        false,
        InterruptedDownload,
        31,
    ),
    Case(
        "repeated-remove-notices-one-path",
        false,
        RepeatedRemove,
        45,
    ),
    Case("single-parent-directory-removal", true, DirectoryRemoval, 1),
    Case(
        "unexpected-overwrites-without-size-change",
        true,
        OverwriteBatch,
        78,
    ),
    Case(
        "loss-distributed-across-minutes",
        true,
        SpreadAcrossMinutes,
        60,
    ),
    Case(
        "deletion-across-notification-gap",
        true,
        MissingTelemetry,
        90,
    ),
    Case(
        "writes-with-unreadable-contents",
        true,
        UnreadableContent,
        70,
    ),
];

const VALIDATION_V2: &[Case] = &[
    Case(
        "archive-unpack-with-destination-cleanup",
        false,
        MixedTurnover,
        150,
    ),
    Case("atomic-editor-replacements", false, PairedReplacement, 73),
    Case("sudden-loss-in-small-directory", true, SmallFolder, 10),
    Case(
        "image-transcoding-with-valid-prefixes",
        false,
        KnownImageHeaders,
        126,
    ),
    Case(
        "persistent-corruption-of-one-document",
        true,
        RepeatedCorruption,
        95,
    ),
    Case(
        "format-change-and-output-corruption",
        true,
        RenameAndCorrupt,
        70,
    ),
    Case("workspace-clean-and-rebuild", false, WorkspaceRebuild, 144),
    Case("clustered-small-cohorts-of-loss", true, SmallGroups, 68),
    Case(
        "unexpected-displacement-after-long-idle",
        true,
        BurstAfterIdle,
        51,
    ),
    Case("same-size-structural-loss", true, SameSizeCorrupt, 58),
    Case(
        "high-volume-legitimate-cache-trimming",
        false,
        LargePopulation,
        80,
    ),
    Case("repair-invalid-format-to-valid", false, FormatRecovery, 100),
];

const FINAL_V2: &[Case] = &[
    Case("nested-folder-reorganization", false, NestedRelocation, 20),
    Case(
        "subject-attributed-file-displacement",
        true,
        AttributedRemoval,
        41,
    ),
    Case("interrupted-read-only-backup", false, PartialBackup, 64),
    Case("separate-targeted-bursts", true, DistinctBursts, 76),
    Case(
        "database-compaction-replacements",
        false,
        DatabaseCompaction,
        11,
    ),
    Case(
        "authorized-recovery-over-existing-files",
        false,
        RestoreOverExisting,
        47,
    ),
    Case(
        "cleanup-of-generated-hidden-files",
        false,
        HiddenFolderCleanup,
        35,
    ),
    Case(
        "conversion-to-new-format-with-old-cleanup",
        false,
        FormatConversion,
        94,
    ),
    Case(
        "remove-then-recreate-empty-substitutes",
        true,
        RemoveAndRecreate,
        109,
    ),
    Case(
        "archive-prefix-corruption-across-documents",
        true,
        BrokenArchive,
        93,
    ),
    Case("truncate-single-file-to-zero", true, ShortWrite, 1),
    Case(
        "low-rate-related-deletions-in-two-roots",
        true,
        QuietCrossRoot,
        41,
    ),
];

fn trace(case: &Case, tier: AnalysisDepth, minimum: u16) -> Value {
    replay(
        case,
        DetectionPolicy {
            analysis: tier,
            minimum_files: minimum,
            ..DetectionPolicy::legacy()
        },
    )
}

fn replay(case: &Case, policy: DetectionPolicy) -> Value {
    historical_trace(case, &policy, 500)
}

fn historical_trace(case: &Case, policy: &DetectionPolicy, quiet_ms: u64) -> Value {
    let Case(name, positive, shape, count) = *case;
    let mut queue = Vec::new();
    for index in 0..u64::from(count) {
        let root =
            usize::from(matches!(shape, Parallel | CrossRoot | QuietCrossRoot) && index % 2 == 1);
        let tick = match shape {
            Sustained => index * 155,
            Sparse => index * 920,
            SpreadAcrossMinutes => index * 3450,
            SmallGroups => index / 8 * 2000 + index % 8 * 15,
            BurstAfterIdle => 61_000 + index * 18,
            DistinctBursts => index / 18 * 4500 + index % 18 * 110,
            QuietCrossRoot => index * 405,
            _ => index * 15,
        };
        let op = match shape {
            Copy | Restore | Backup => FileOperation::Create,
            Rename => FileOperation::Rename,
            Cleanup | RemovalBurst => FileOperation::Remove,
            Mixed if index % 3 == 0 => FileOperation::Remove,
            Build | Mixed if index % 3 == 1 => FileOperation::Create,
            Sustained | CrossRoot if index % 3 == 0 => FileOperation::Remove,
            InitialWrites if index % 2 == 0 => FileOperation::Create,
            StandardMoves | NestedRelocation | ExtensionMigration => FileOperation::Rename,
            RenameAndCorrupt if index % 2 == 0 => FileOperation::Rename,
            InterruptedDownload if index % 3 == 0 => FileOperation::Create,
            InterruptedDownload if index % 3 == 2 => FileOperation::Remove,
            RepeatedRemove | DirectoryRemoval | SpreadAcrossMinutes | MissingTelemetry
            | SmallFolder | SmallGroups | BurstAfterIdle | LargePopulation | AttributedRemoval
            | DistinctBursts | HiddenFolderCleanup | QuietCrossRoot => FileOperation::Remove,
            MixedTurnover | PairedReplacement | WorkspaceRebuild | FormatConversion
            | DatabaseCompaction
                if index % 3 == 1 =>
            {
                FileOperation::Create
            }
            MixedTurnover | PairedReplacement | WorkspaceRebuild | FormatConversion
            | DatabaseCompaction
                if index % 3 == 0 =>
            {
                FileOperation::Remove
            }
            RemoveAndRecreate if index < u64::from(count) / 2 => FileOperation::Remove,
            RemoveAndRecreate => FileOperation::Create,
            _ => FileOperation::Modify,
        };
        if matches!(shape, Backup | PartialBackup) {
            continue;
        }
        let fingerprint = if matches!(shape, RepeatedEdit | RepeatedRemove | RepeatedCorruption) {
            0
        } else if matches!(
            shape,
            InitialWrites | PairedReplacement | DatabaseCompaction
        ) {
            index / if matches!(shape, InitialWrites) { 2 } else { 3 }
        } else if matches!(shape, RemoveAndRecreate) {
            index % (u64::from(count) / 2)
        } else {
            index
        };
        let mut event = event(tick, fingerprint, op);
        event.size_changed = Some(matches!(
            shape,
            Image
                | ChangedSize
                | BadHeader
                | TinyBadHeader
                | Sustained
                | CrossRoot
                | InitialWrites
                | BrokenArchive
                | UnreadableContent
                | ShortWrite
                | KnownImageHeaders
                | FormatRecovery
                | RestoreOverExisting
        ));
        event.extension_changed =
            matches!(shape, ExtensionMigration | RenameAndCorrupt) && op == FileOperation::Rename;
        event.moved = matches!(shape, StandardMoves | NestedRelocation);
        event.attributed = matches!(shape, AttributedRemoval);
        event.truncated = matches!(shape, ShortWrite);
        if matches!(shape, DirectoryRemoval | NestedRelocation) {
            event.object = fortress_core::ObjectKind::Directory;
        }
        queue.push((tick, root, event));
    }
    let population = match shape {
        SmallFolder => 14,
        LargePopulation => 8000,
        _ => 185,
    };
    evaluate(
        &Trace {
            name,
            positive,
            queue,
            population: [population; 2],
            gap: matches!(shape, MissingTelemetry),
            diagnostics: false,
        },
        policy,
        quiet_ms,
        |_, _| match shape {
            BadHeader | TinyBadHeader | RepeatedCorruption | RenameAndCorrupt | SameSizeCorrupt => {
                content::analyze("png", b"synthetic invalid header", true, Some(&png()))
            }
            BrokenArchive => content::analyze(
                "zip",
                b"synthetic invalid header",
                true,
                Some(b"PK\x05\x06"),
            ),
            Image | KnownImageHeaders | FormatRecovery => {
                content::analyze("png", &png(), true, None)
            }
            UnreadableContent => content::analyze("unknown", &[], false, None),
            _ => content::analyze("text", b"generated ordinary text fixture", true, None),
        },
    )
}

struct Trace<'a> {
    name: &'a str,
    positive: bool,
    queue: Vec<(u64, usize, Observation)>,
    population: [u64; 2],
    gap: bool,
    diagnostics: bool,
}

fn evaluate(
    trace: &Trace<'_>,
    policy: &DetectionPolicy,
    quiet_ms: u64,
    sample: impl Fn(usize, u64) -> content::Report,
) -> Value {
    let Trace {
        name,
        positive,
        queue,
        population,
        gap,
        diagnostics,
    } = trace;
    let ids = [DirectoryId::new(), DirectoryId::new()];
    let mut roots = [Model::new(policy), Model::new(policy)];
    let mut content_bytes = 0_u32;
    let mut context = [false; 2];
    let mut sampled = [None; 2];
    let mut available = [None; 2];
    let mut detection = None;
    let mut best = 0;
    let mut reasons = None;
    let mut affected_at_detection = None;
    let mut peak_observation = None;
    let mut transitions = Vec::new();
    let mut last_state = None;
    let mut analysis_requested = false;
    let end = queue.last().map_or(0, |(tick, _, _)| *tick) + quiet_ms;
    let mut current = 0;
    let mut evaluations = 0;
    for tick in (0..=end).step_by(125) {
        while let Some((when, root, event)) = queue.get(current) {
            if *when > tick {
                break;
            }
            roots[*root].record(event);
            if event.operation == FileOperation::Modify {
                available[*root] = Some(event.fingerprint);
            }
            current += 1;
        }
        for root in 0..2 {
            let assessed = roots[root].assess(AssessmentInput {
                directory: ids[root],
                now: tick,
                utc: tick as i64,
                population: Some(population[root]),
                incomplete: *gap,
                other_roots: usize::from(context[1 - root]),
                content: sampled[root],
                policy,
                version: 1,
                incident: false,
            });
            evaluations += 1;
            context[root] = assessed.contextual;
            if assessed.score > best || (*diagnostics && peak_observation.is_none()) {
                best = assessed.score;
                if *diagnostics {
                    peak_observation = Some(json!({"tick":tick,"root":root,"assessment":assessed}));
                }
            }
            analysis_requested |= assessed.next_analysis;
            let crossed = if policy.model == RiskModel::Sequential {
                assessed.incident_candidate
            } else {
                assessed.score >= policy.thresholds[0]
            };
            if crossed && detection.is_none() {
                detection.get_or_insert(tick);
                reasons = Some(assessed.incident_signals);
                affected_at_detection = Some(affected_paths(&queue[..current]));
            }
            if *diagnostics && root == 0 {
                let state = (assessed.score, assessed.awaiting_replacement, crossed);
                if last_state != Some(state) {
                    transitions.push(json!([tick, state.0, state.1, state.2]));
                    last_state = Some(state);
                }
            }
            if assessed.next_analysis
                && sampled[root].is_none()
                && let Some(fingerprint) = available[root]
            {
                let report = sample(root, fingerprint);
                content_bytes += report.bytes as u32;
                sampled[root] = report.signal();
            }
        }
    }
    json!({"case":name,"positive":positive,"detected":detection.is_some(),"peak":best,"delay_ms":detection,
        "affected_at_detection":affected_at_detection,"analysis_requested":analysis_requested,
        "sample_bytes":content_bytes,"evaluations":evaluations,"signals":reasons,
        "peak_observation":peak_observation,"transitions":transitions})
}

fn affected_paths(events: &[(u64, usize, Observation)]) -> usize {
    events
        .iter()
        .filter(|(_, _, event)| event.operation != FileOperation::Create)
        .map(|(_, root, event)| (*root, event.fingerprint))
        .collect::<std::collections::HashSet<_>>()
        .len()
}

fn metrics(cases: &[Case], tier: AnalysisDepth, minimum: u16) -> Value {
    summarize(cases, &DetectionPolicy::legacy(), tier, minimum, |case| {
        trace(case, tier, minimum)
    })
}

fn summarize<T>(
    cases: &[T],
    policy: &DetectionPolicy,
    tier: AnalysisDepth,
    minimum: u16,
    evaluate: impl Fn(&T) -> Value,
) -> Value {
    let began = std::time::Instant::now();
    let rows = cases.iter().map(evaluate).collect::<Vec<_>>();
    let (mut tp, mut tn, mut fp, mut fn_) = (0, 0, 0, 0);
    let mut detection_delays = Vec::new();
    let mut samples = 0;
    for row in &rows {
        match (
            row["positive"].as_bool().unwrap(),
            row["detected"].as_bool().unwrap(),
        ) {
            (true, true) => {
                tp += 1;
                detection_delays.push(row["delay_ms"].as_u64().unwrap());
            }
            (false, false) => tn += 1,
            (false, true) => fp += 1,
            (true, false) => fn_ += 1,
        }
        samples += row["sample_bytes"].as_u64().unwrap_or(0);
    }
    detection_delays.sort_unstable();
    let fraction = |a: i32, b: i32| {
        if b == 0 {
            None
        } else {
            Some(f64::from(a) / f64::from(b))
        }
    };
    let delay = detection_delays.get(detection_delays.len() / 2).copied();
    json!({"analysis":tier,"minimum_files":minimum,"tp":tp,"tn":tn,"fp":fp,"fn":fn_,
        "precision":fraction(tp,tp+fp),"recall":fraction(tp,tp+fn_),"f1":fraction(2*tp,2*tp+fp+fn_),
        "fpr":fraction(fp,fp+tn),"fnr":fraction(fn_,fn_+tp),"tp_delay_median_ms":delay,
        "tp_delay_max_ms":detection_delays.last(),"sample_bytes":samples,"wall_us":began.elapsed().as_micros() as u64,
        "ring_bytes_two_roots":2*Model::memory_bytes(policy.model),"cases":rows})
}

#[test]
#[ignore = "replay in release and record results without tuning on the final set"]
fn detection_study_v2() {
    let evaluate = |cases: &[Case], policy: &DetectionPolicy| {
        summarize(
            cases,
            policy,
            policy.analysis,
            policy.minimum_files,
            |case| replay(case, policy.clone()),
        )
    };
    let compare = |cases: &[Case]| {
        json!({
            "legacy": evaluate(cases, &DetectionPolicy::legacy()),
            "calibrated": evaluate(cases, &DetectionPolicy::calibrated())
        })
    };
    println!(
        "EVALUATION_V2_JSON={}",
        json!({
            "original_calibration":compare(CALIBRATION), "calibration":compare(CALIBRATION_V2),
            "validation":compare(VALIDATION_V2), "final":compare(FINAL_V2), "regression_stage5":compare(HOLDOUT),
            "distinct_named_scenarios":CALIBRATION.len()+CALIBRATION_V2.len()+VALIDATION_V2.len()+FINAL_V2.len()+HOLDOUT.len()
        })
    );
}

#[test]
#[ignore = "run once on the frozen final v3 set after selecting model parameters"]
fn detection_study_v3() {
    let policies = [
        DetectionPolicy::legacy(),
        DetectionPolicy::calibrated(),
        DetectionPolicy::default(),
    ];
    let regression = |cases: &[Case]| {
        policies.each_ref().map(|policy| {
            summarize(
                cases,
                policy,
                policy.analysis,
                policy.minimum_files,
                |case| historical_trace(case, policy, 2000),
            )
        })
    };
    let final_results = policies
        .each_ref()
        .map(|policy| evaluate_scenarios(holdout_v3::FINAL, policy));
    println!(
        "EVALUATION_V3_JSON={}",
        json!({
            "models":["0.5.0", "0.6.0", "0.6.1"],
            "historical_calibration":regression(CALIBRATION_V2), "historical_validation":regression(VALIDATION_V2),
            "regression_stage5":regression(HOLDOUT), "regression_stage6":regression(FINAL_V2),
            "final":final_results, "quiet_tail_ms":2000, "final_cases":holdout_v3::FINAL.len()
        })
    );
}

fn evaluate_scenarios(cases: &[holdout_v3::Scenario], policy: &DetectionPolicy) -> Value {
    use holdout_v3::Prefix;
    summarize(
        cases,
        policy,
        policy.analysis,
        policy.minimum_files,
        |case| {
            evaluate(
                &Trace {
                    name: case.name,
                    positive: case.positive,
                    queue: case.events(),
                    population: case.size,
                    gap: case.gap,
                    diagnostics: std::env::var_os("FORTRESS_RISK_TRACE").is_some(),
                },
                policy,
                2000,
                |_, _| match case.prefix {
                    Prefix::Valid => content::analyze("png", &png(), true, Some(&png())),
                    Prefix::BrokenWithValidBefore => {
                        content::analyze("png", b"invalid synthetic prefix", true, Some(&png()))
                    }
                    Prefix::UnknownBefore => {
                        content::analyze("png", b"invalid synthetic prefix", true, None)
                    }
                    Prefix::Unavailable => content::analyze("unknown", &[], false, None),
                },
            )
        },
    )
}

#[test]
#[ignore = "run in release to evaluate the independent stage 9 corpus"]
fn stage9_risk_evaluation() {
    println!(
        "STAGE9_RISK_JSON={}",
        evaluate_scenarios(holdout_v3::STAGE9_FINAL, &DetectionPolicy::default())
    );
}

#[test]
#[ignore = "run independently in release to record a reproducible evaluation"]
fn detection_study() {
    let calibration = [12, 8, 16].map(|minimum| metrics(CALIBRATION, AnalysisDepth::Full, minimum));
    let mut selected = 0;
    for index in 1..calibration.len() {
        if calibration[index]["f1"].as_f64().unwrap_or(0.0)
            > calibration[selected]["f1"].as_f64().unwrap_or(0.0)
        {
            selected = index;
        }
    }
    let threshold = calibration[selected]["minimum_files"].as_u64().unwrap() as u16;
    let result = [
        AnalysisDepth::Fast,
        AnalysisDepth::Context,
        AnalysisDepth::Full,
    ]
    .map(|tier| metrics(HOLDOUT, tier, threshold));
    println!(
        "EVALUATION_JSON={}",
        json!({"calibration":calibration,"selected":threshold,"holdout":result,
        "unit":"scenario","decision":"score crosses suspicious at least once","policy_revision":1})
    );
}

#[test]
#[ignore = "run in release to profile a fixed-size incident catalog"]
fn incident_listing_study() {
    use fortress_ipc::Page;
    let mut conn = super::catalog();
    let tx = conn.transaction().unwrap();
    for index in 0..512_i64 {
        tx.execute(
            "INSERT INTO incidents(id,first_utc,updated_utc,state,level,peak,coverage,incomplete,
            affected,revision,policy,evidence,recommendation,result,resolved_utc)
            VALUES(?1,?2,?2,'resolved','suspicious',40,70,0,12,1,'{}','{}','{}','\"reviewed\"',?2)",
            rusqlite::params![fortress_core::IncidentId::new().to_string(), index],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    let begun = std::time::Instant::now();
    let mut pages = 0;
    let mut returned = 0;
    for _ in 0..25 {
        let mut offset = 0;
        loop {
            let response = super::repository::list(
                &conn,
                false,
                &Page {
                    offset,
                    limit: Some(100),
                },
            )
            .unwrap();
            pages += 1;
            returned += response["items"].as_array().unwrap().len();
            let Some(next) = response["next_offset"].as_u64() else {
                break;
            };
            offset = next as u32;
        }
    }
    assert_eq!(returned, 512 * 25);
    println!(
        "INCIDENT_LIST_JSON={}",
        json!({"rows":512,"pages":pages,"records":returned,
        "wall_ms":begun.elapsed().as_secs_f64()*1000.0})
    );
}
