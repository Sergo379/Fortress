//! Fixed, in-memory traces. The replay never performs filesystem operations.
use fortress_ipc::{AnalysisDepth, DetectionPolicy};
use serde_json::{Value, json};

use super::{AssessmentInput, DirectoryId, FileOperation, Model, content, event, png};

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

fn trace(case: &Case, tier: AnalysisDepth, minimum: u16) -> Value {
    let Case(name, positive, shape, count) = *case;
    let policy = DetectionPolicy {
        analysis: tier,
        minimum_files: minimum,
        ..DetectionPolicy::default()
    };
    let base = DirectoryId::new();
    let second = DirectoryId::new();
    let mut roots = [Model::new(&policy), Model::new(&policy)];
    let mut queue = Vec::new();
    let mut content_bytes = 0_u32;
    let mut context = [false; 2];
    let mut sampled = [None; 2];
    let mut available = [false; 2];
    let mut detection = None;
    let mut best = 0;
    for index in 0..u64::from(count) {
        let root = usize::from(matches!(shape, Parallel | CrossRoot) && index % 2 == 1);
        let tick = match shape {
            Sustained => index * 155,
            Sparse => index * 920,
            _ => index * 15,
        };
        let op = match shape {
            Copy | Restore | Backup => FileOperation::Create,
            Rename => FileOperation::Rename,
            Cleanup | RemovalBurst => FileOperation::Remove,
            Mixed if index % 3 == 0 => FileOperation::Remove,
            Build | Mixed if index % 3 == 1 => FileOperation::Create,
            Sustained | CrossRoot if index % 3 == 0 => FileOperation::Remove,
            _ => FileOperation::Modify,
        };
        if matches!(shape, Backup) {
            continue;
        }
        let fingerprint = if matches!(shape, RepeatedEdit) {
            0
        } else {
            index
        };
        let mut event = event(tick, fingerprint, op);
        event.size_changed = Some(matches!(
            shape,
            Image | ChangedSize | BadHeader | TinyBadHeader | Sustained | CrossRoot
        ));
        queue.push((tick, root, event));
    }
    let end = queue.last().map_or(0, |(tick, _, _)| *tick) + 500;
    let mut current = 0;
    let mut evaluations = 0;
    for tick in (0..=end).step_by(125) {
        while let Some((when, root, event)) = queue.get(current) {
            if *when > tick {
                break;
            }
            roots[*root].record(event);
            available[*root] |= event.operation == FileOperation::Modify;
            current += 1;
        }
        for root in 0..2 {
            let assessed = roots[root].assess(AssessmentInput {
                directory: [base, second][root],
                now: tick,
                utc: tick as i64,
                population: Some(185),
                incomplete: false,
                other_roots: usize::from(context[1 - root]),
                content: sampled[root],
                policy: &policy,
                version: 1,
                incident: false,
            });
            evaluations += 1;
            context[root] = assessed.contextual;
            best = best.max(assessed.score);
            if assessed.score >= policy.thresholds[0] {
                detection.get_or_insert(tick);
            }
            if assessed.next_analysis && sampled[root].is_none() && available[root] {
                let report = match shape {
                    BadHeader | TinyBadHeader => {
                        content::analyze("png", b"synthetic invalid header", true, Some(&png()))
                    }
                    Image => content::analyze("png", &png(), true, None),
                    _ => content::analyze("text", b"generated ordinary text fixture", true, None),
                };
                content_bytes += report.bytes as u32;
                sampled[root] = report.feature_bp;
            }
        }
    }
    json!({"case":name,"positive":positive,"detected":detection.is_some(),"peak":best,"delay_ms":detection,
        "sample_bytes":content_bytes,"evaluations":evaluations})
}

fn metrics(cases: &[Case], tier: AnalysisDepth, minimum: u16) -> Value {
    let began = std::time::Instant::now();
    let rows = cases
        .iter()
        .map(|case| trace(case, tier, minimum))
        .collect::<Vec<_>>();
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
        "ring_bytes_two_roots":2*Model::memory_bytes(),"cases":rows})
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
