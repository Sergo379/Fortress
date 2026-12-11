//! Version 4 corpus. All traces are normalized metadata in memory.
use super::{Trace, evaluate};
use crate::risk::content;
use fortress_core::{FileOperation, ObjectKind};
use fortress_ipc::DetectionPolicy;
use serde_json::{Value, json};

#[derive(Clone, Copy)]
enum Signal {
    New,
    Edit,
    Resize,
    Empty,
    Remove,
    Move,
    Extension,
    RemoveDirectory,
}

#[derive(Clone, Copy)]
enum Sample {
    Missing,
    Text,
    Pdf,
    BrokenPdf,
    UnknownPdf,
    Opaque,
    ZeroFromBackup,
    ZeroWithoutBackup,
}

impl Sample {
    fn report(self) -> content::Report {
        let previous = [0x4a; 96];
        match self {
            Self::Missing => content::analyze("unknown", &[], false, None),
            Self::Text => content::analyze("text", b"updated project notes", true, Some(b"notes")),
            Self::Pdf => content::analyze("pdf", b"%PDF-1.7 new", true, Some(b"%PDF-1.5 original")),
            Self::BrokenPdf => {
                content::analyze("pdf", b"invalid fixture", true, Some(b"%PDF-1.5 original"))
            }
            Self::UnknownPdf => content::analyze("pdf", b"invalid fixture", true, None),
            Self::Opaque => content::analyze("unknown", &[0x7b; 96], true, Some(&previous)),
            Self::ZeroFromBackup => content::analyze("unknown", &[0; 96], true, Some(&previous)),
            Self::ZeroWithoutBackup => content::analyze("unknown", &[0; 96], true, None),
        }
    }
}

// A run uses a reusable path span. Runs sharing a path span can repair or
// replace previous paths. Different spans represent independent cohorts.
#[derive(Clone, Copy)]
struct Run(Signal, usize, u64, u64, u64, u64);

struct Recipe {
    name: &'static str,
    family: &'static str,
    positive: bool,
    sample: Sample,
    ambiguous: bool,
    gap: bool,
    runs: &'static [Run],
}

use Sample::*;
use Signal::*;

macro_rules! recipe {
    ($name:literal, $family:literal, $positive:literal, $sample:ident, $gap:literal, $ambiguous:literal;
     $(($kind:ident, $root:literal, $start:literal, $cadence:literal, $count:literal, $path:literal)),+ $(,)?) => {
        Recipe {
            name: $name, family: $family, positive: $positive, sample: $sample,
            gap: $gap, ambiguous: $ambiguous,
            runs: &[$(Run($kind, $root, $start, $cadence, $count, $path)),+],
        }
    };
}

const DEVELOPMENT: &[Recipe] = &[
    recipe!("notes-with-editor-journal", "edit", false, Text, false, false; (Edit,0,400,590,5,1),(New,0,300,70,3,20),(Remove,0,480,70,3,20)),
    recipe!("photo-crop-and-export", "edit", false, Opaque, false, false; (Resize,0,500,475,9,1),(New,1,510,125,16,30),(Resize,1,550,125,16,30)),
    recipe!("binary-append-and-index", "edit", false, Opaque, false, false; (Resize,0,600,900,4,4),(Edit,0,650,900,4,4),(New,0,410,0,1,80)),
    recipe!("compile-in-staging", "build", false, Missing, false, false; (New,0,400,18,56,100),(Resize,0,420,18,56,100),(Move,0,3100,34,18,100)),
    recipe!("install-project-dependencies", "build", false, Text, false, false; (New,0,700,36,65,100),(Resize,0,712,36,65,100),(Move,0,850,58,24,100)),
    recipe!("patch-project-assets", "build", false, Text, false, false; (Remove,0,420,130,12,1),(New,0,580,130,12,1),(Edit,0,670,130,12,1),(New,1,400,31,20,140)),
    recipe!("expand-archive-into-new-tree", "organize", false, Missing, false, false; (New,1,420,20,48,100),(Resize,1,428,20,48,100)),
    recipe!("batch-renumber-photos", "organize", false, Opaque, false, false; (Move,0,400,26,50,1),(Edit,1,500,531,3,1)),
    recipe!("move-directories-and-copy-manifests", "organize", false, Text, false, false; (Move,0,400,565,5,1),(New,1,480,75,30,100),(Edit,1,560,760,4,2)),
    recipe!("sync-while-editing", "concurrent", false, Text, false, false; (Edit,0,400,388,12,1),(New,1,410,36,50,100),(Resize,1,440,36,50,100)),
    recipe!("log-rotation-and-client-cache", "concurrent", false, Text, false, false; (Empty,0,440,0,1,1),(Resize,0,520,0,1,1),(New,1,415,50,30,100),(Remove,1,650,50,30,100)),
    recipe!("authorized-zero-initialized-artifacts", "cleanup", false, ZeroWithoutBackup, false, false; (New,0,400,110,20,100),(Resize,0,419,110,20,100),(RemoveDirectory,1,1100,0,1,2)),
    recipe!("family-picture-prefix-regression", "structure", true, BrokenPdf, false, false; (Edit,0,410,235,13,1),(Edit,1,1500,1200,5,1)),
    recipe!("opaque-files-zeroed-in-place", "structure", true, ZeroFromBackup, false, false; (Edit,0,420,85,9,1),(New,1,450,100,7,100)),
    recipe!("unknown-input-structures", "structure", true, UnknownPdf, false, false; (Edit,0,460,235,10,1),(New,1,450,70,17,100)),
    recipe!("small-catalog-loss-with-empty-document", "small-root", true, Missing, false, false; (Empty,0,420,0,1,1),(Remove,0,680,140,4,2)),
    recipe!("several-empty-reports", "small-root", true, Text, false, false; (Empty,0,400,140,4,1),(Edit,1,700,412,5,1)),
    recipe!("replacement-does-not-offset-other-losses", "loss", true, Missing, false, false; (Remove,0,420,95,28,1),(New,0,580,95,16,100),(Resize,1,630,213,8,2)),
    recipe!("staggered-loss-across-cycles", "loss", true, Missing, false, false; (Remove,0,600,520,10,1),(Remove,0,17400,700,10,30),(Remove,0,31000,475,8,50)),
    recipe!("lost-index-and-resized-sources", "loss", true, Opaque, false, false; (Resize,0,430,175,30,12),(Remove,0,1900,175,15,60)),
    recipe!("overlapping-review-and-format-damage", "concurrent", true, BrokenPdf, false, false; (Edit,0,860,450,8,8),(Move,1,420,70,32,1),(New,1,500,120,14,100)),
    recipe!("loss-while-other-root-builds", "concurrent", true, Missing, false, false; (Remove,0,500,150,32,1),(New,1,420,42,35,100),(Resize,1,502,42,35,100)),
    recipe!("two-root-out-of-format-migration", "concurrent", true, UnknownPdf, false, false; (Extension,0,420,110,31,1),(Resize,1,650,185,20,1)),
    recipe!("verified-history-despite-gap", "gap", true, BrokenPdf, true, false; (Resize,0,420,100,11,1),(Edit,1,750,610,7,9)),
    recipe!("operator-purges-on-a-schedule", "ambiguity", false, Missing, false, true; (Remove,0,460,120,32,1)),
    recipe!("unexpected-purge-with-same-observations", "ambiguity", true, Missing, false, true; (Remove,0,460,120,32,1)),
];

const VALIDATION: &[Recipe] = &[
    recipe!("office-sync-and-version-rotation", "edit", false, Pdf, false, false; (Remove,0,400,176,18,1),(New,0,700,176,18,1),(Edit,1,1500,1700,4,5)),
    recipe!("publish-archive-with-old-index", "build", false, Text, false, false; (New,0,420,110,15,100),(Resize,0,460,110,15,100),(Move,1,700,410,9,2)),
    recipe!("copy-then-rename-videos", "organize", false, Opaque, false, false; (New,0,700,60,44,100),(Resize,0,750,60,44,100),(Move,0,4000,105,24,100)),
    recipe!("parallel-export-with-notification-gap", "gap", false, Missing, true, false; (New,0,420,29,35,100),(Move,1,520,120,26,1)),
    recipe!("binary-history-difference-competing-writes", "structure", true, ZeroFromBackup, false, false; (Edit,0,420,240,19,1),(Edit,1,630,560,8,1)),
    recipe!("damaged-head-and-empty-output", "small-root", true, BrokenPdf, false, false; (Resize,0,420,540,4,1),(Empty,0,1000,0,1,5),(Remove,0,2200,80,3,7)),
    recipe!("displaced-catalog-with-gap", "gap", true, Missing, true, false; (Remove,0,450,109,31,1),(Move,1,480,180,16,1)),
    recipe!("sporadic-loss-with-new-content", "loss", true, Missing, false, false; (Remove,0,500,1380,8,1),(New,1,700,230,27,130),(Remove,0,20000,640,12,30)),
    recipe!("planned-retirement-across-roots", "ambiguity", false, Missing, false, true; (Remove,0,400,230,17,1),(Remove,1,1820,235,17,1)),
    recipe!("unplanned-retirement-across-roots", "ambiguity", true, Missing, false, true; (Remove,0,400,230,17,1),(Remove,1,1820,235,17,1)),
];

const FINAL: &[Recipe] = &[
    recipe!("research-workspace-autosave-and-preview", "edit", false, Text, false, false; (Edit,0,450,660,6,1),(New,1,600,75,22,120),(Resize,1,630,75,22,120),(Remove,1,900,75,22,120)),
    recipe!("switch-branch-with-line-ending-normalization", "build", false, Text, false, false; (Remove,0,410,58,24,1),(New,0,980,58,24,1),(Resize,0,950,100,28,55)),
    recipe!("dependency-cache-and-source-generator", "build", false, Missing, false, false; (New,1,410,31,63,100),(Resize,1,430,31,63,100),(Move,0,595,125,29,1),(New,0,710,178,13,100)),
    recipe!("repaginate-pdfs-and-index-new-export", "edit", false, Pdf, false, false; (Resize,0,450,174,22,1),(New,1,850,230,18,100),(Edit,1,880,230,18,100)),
    recipe!("pack-old-folders-for-archive", "organize", false, Text, false, false; (New,1,450,550,7,150),(Resize,1,500,550,7,150),(Move,0,490,612,7,5)),
    recipe!("normalize-extensions-after-import", "organize", false, Pdf, false, false; (New,0,450,41,32,100),(Extension,0,510,41,32,100),(Resize,1,610,290,12,6)),
    recipe!("staging-cleanup-with-known-notification-gap", "gap", false, Missing, true, false; (New,0,405,100,39,100),(Remove,0,730,100,39,100),(Edit,1,550,210,15,1)),
    recipe!("loss-between-storage-rollovers", "loss", true, Missing, false, false; (Remove,0,440,132,16,1),(New,1,600,125,28,100),(Remove,0,14500,270,13,30)),
    recipe!("small-roots-lose-a-required-set", "small-root", true, Opaque, false, false; (Empty,0,440,0,1,2),(Remove,0,500,325,5,3),(Resize,1,550,530,6,1)),
    recipe!("separate-roots-empty-shared-assets", "concurrent", true, Missing, false, false; (Empty,0,1600,830,5,1),(Empty,1,410,711,4,3),(New,1,780,240,11,100)),
    recipe!("corrupt-export-in-place-unknown-origin", "structure", true, UnknownPdf, false, false; (Resize,0,450,121,18,1),(Edit,1,460,410,9,20)),
    recipe!("opaque-database-pages-with-verified-history", "structure", true, ZeroFromBackup, false, false; (Edit,0,540,233,12,1),(Resize,1,760,311,11,1)),
    recipe!("series-of-partial-losses-with-uncertain-extent", "gap", true, Missing, true, false; (Remove,0,700,620,12,1),(Remove,0,15900,520,13,24),(Edit,1,850,620,16,3)),
    recipe!("independent-rename-and-size-regression", "concurrent", true, BrokenPdf, false, false; (Resize,0,500,423,7,1),(Move,1,450,55,35,5),(New,1,740,140,20,100)),
    recipe!("scheduled-project-expiry", "ambiguity", false, Missing, false, true; (Remove,0,470,270,40,1),(New,1,620,245,29,100)),
    recipe!("unexpected-project-expiry", "ambiguity", true, Missing, false, true; (Remove,0,470,270,40,1),(New,1,620,245,29,100)),
];

// Small roots, large roots, parallel activity, quiet periods, differing
// retention of initial writes, and unobserved size are crossed with workflows.
// Variants from one workflow stay in the same partition.
struct Setting {
    population: [u64; 2],
    stride: u64,
    clock: u64,
    background: &'static [Run],
    size_unknown: bool,
}

const SETTINGS: &[Setting] = &[
    Setting {
        population: [18, 96],
        stride: 2,
        clock: 100,
        background: &[],
        size_unknown: false,
    },
    Setting {
        population: [64, 32],
        stride: 3,
        clock: 100,
        background: &[Run(Edit, 1, 250, 540, 5, 400)],
        size_unknown: false,
    },
    Setting {
        population: [145, 60],
        stride: 5,
        clock: 116,
        background: &[
            Run(New, 1, 180, 80, 20, 400),
            Run(Resize, 1, 207, 80, 20, 400),
        ],
        size_unknown: false,
    },
    Setting {
        population: [550, 220],
        stride: 7,
        clock: 82,
        background: &[Run(Move, 1, 1000, 200, 14, 400)],
        size_unknown: false,
    },
    Setting {
        population: [8_000, 300],
        stride: 17,
        clock: 128,
        background: &[Run(Edit, 0, 200, 725, 8, 400)],
        size_unknown: true,
    },
    Setting {
        population: [260, 20],
        stride: 13,
        clock: 97,
        background: &[
            Run(New, 0, 1450, 62, 12, 400),
            Run(Remove, 0, 1600, 62, 12, 400),
        ],
        size_unknown: false,
    },
    Setting {
        population: [320, 1200],
        stride: 19,
        clock: 143,
        background: &[
            Run(Edit, 1, 300, 1860, 5, 400),
            Run(Move, 0, 4000, 280, 8, 440),
        ],
        size_unknown: false,
    },
    Setting {
        population: [5200, 1000],
        stride: 11,
        clock: 75,
        background: &[
            Run(New, 1, 250, 40, 90, 400),
            Run(Resize, 1, 270, 40, 90, 400),
        ],
        size_unknown: true,
    },
    Setting {
        population: [210, 260],
        stride: 23,
        clock: 112,
        background: &[
            Run(New, 0, 700, 95, 19, 400),
            Run(Move, 0, 4150, 95, 19, 400),
        ],
        size_unknown: false,
    },
    Setting {
        population: [96, 190],
        stride: 29,
        clock: 166,
        background: &[
            Run(Edit, 1, 400, 3250, 13, 400),
            Run(Move, 1, 14000, 335, 9, 470),
        ],
        size_unknown: false,
    },
];

impl Recipe {
    fn run(&self, setting: &Setting, variant: usize, policy: &DetectionPolicy) -> Value {
        let mut queue = Vec::new();
        for &Run(signal, root, start, cadence, count, first) in
            self.runs.iter().chain(setting.background)
        {
            for index in 0..count {
                let tick = (start + cadence * index) * setting.clock / 100;
                let operation = match signal {
                    New => FileOperation::Create,
                    Edit | Resize | Empty => FileOperation::Modify,
                    Remove | RemoveDirectory => FileOperation::Remove,
                    Move | Extension => FileOperation::Rename,
                };
                let mut observed = super::event(tick, (first + index) * setting.stride, operation);
                observed.known_before = !matches!(signal, New);
                observed.size_changed =
                    (!setting.size_unknown).then_some(matches!(signal, Resize | Empty));
                observed.truncated = !setting.size_unknown && matches!(signal, Empty);
                observed.moved = matches!(signal, Move);
                observed.extension_changed = matches!(signal, Extension);
                if matches!(signal, RemoveDirectory) {
                    observed.object = ObjectKind::Directory;
                }
                queue.push((tick, root, observed));
            }
        }
        queue.sort_by_key(|row| row.0);
        let population = std::array::from_fn(|root| {
            let mut existing = std::collections::HashSet::new();
            let mut created = std::collections::HashSet::new();
            for (_, candidate_root, event) in &queue {
                if *candidate_root == root {
                    if event.operation == FileOperation::Create {
                        created.insert(event.fingerprint);
                    } else if !created.contains(&event.fingerprint)
                        && event.object == ObjectKind::File
                    {
                        existing.insert(event.fingerprint);
                    }
                }
            }
            setting.population[root].max(existing.len() as u64)
        });
        let title = format!("{}-{variant}", self.name);
        let trace = Trace {
            name: &title,
            positive: self.positive,
            queue,
            population,
            gap: self.gap,
            diagnostics: false,
        };
        let mut result = evaluate(&trace, policy, 2000, |root, fingerprint| {
            if root == 0 && fingerprint / setting.stride < 100 {
                self.sample.report()
            } else {
                Text.report()
            }
        });
        result["family"] = json!(self.family);
        result["workflow"] = json!(self.name);
        result["ambiguous"] = json!(self.ambiguous);
        result["observation_gap"] = json!(self.gap);
        result["duration_ms"] = json!(trace.queue.last().unwrap().0 - trace.queue[0].0);
        result["delay_ms"] = json!(
            result["delay_ms"]
                .as_u64()
                .map(|tick| tick.saturating_sub(trace.queue[0].0))
        );
        result
    }
}

fn run(partition: &[Recipe]) {
    let policy = DetectionPolicy::default();
    // Emit individual rows so aggregation can keep workflow families together.
    for recipe in partition {
        for (variant, setting) in SETTINGS.iter().enumerate() {
            println!("RISK_V4_ROW={}", recipe.run(setting, variant, &policy));
        }
    }
}

#[test]
fn stage91_corpus_manifest() {
    use std::collections::HashSet;
    let partitions = [DEVELOPMENT, VALIDATION, FINAL];
    let mut names = HashSet::new();
    for (partition, expected) in partitions.into_iter().zip([13, 5, 8]) {
        assert_eq!(partition.len(), expected * 2);
        assert_eq!(
            partition.iter().filter(|recipe| recipe.positive).count(),
            expected
        );
        assert!(partition.iter().all(|recipe| names.insert(recipe.name)));
        assert_eq!(
            partition.iter().filter(|recipe| recipe.ambiguous).count(),
            2
        );
    }
    assert_eq!(SETTINGS.len() * names.len(), 520);
}

#[test]
#[ignore = "run in release against the frozen development partition"]
fn stage91_development() {
    run(DEVELOPMENT);
}

#[test]
#[ignore = "run in release after development and before the final evaluation"]
fn stage91_validation() {
    run(VALIDATION);
}

#[test]
#[ignore = "open only after freezing model changes"]
fn stage91_final() {
    run(FINAL);
}
