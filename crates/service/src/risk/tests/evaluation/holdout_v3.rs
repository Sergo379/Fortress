//! Frozen scenarios for comparing all three audit releases. All actions are
//! simulated normalized metadata and never modify a real filesystem.
use fortress_core::FileOperation;

use super::super::event;
use crate::risk::model::Observation;

#[derive(Clone, Copy)]
pub(super) enum Change {
    Create,
    Save,
    Resize,
    Truncate,
    Delete,
    Rename,
    RenameExtension,
}

#[derive(Clone, Copy)]
pub(super) enum Prefix {
    Unavailable,
    Valid,
    BrokenWithValidBefore,
    UnknownBefore,
}

struct Run(u8, Change, u64, u64, u16, u64);

pub(super) struct Scenario {
    pub name: &'static str,
    pub positive: bool,
    pub size: [u64; 2],
    pub prefix: Prefix,
    pub gap: bool,
    runs: &'static [Run],
}

impl Scenario {
    pub(super) fn events(&self) -> Vec<(u64, usize, Observation)> {
        let mut rows = Vec::new();
        for &Run(root, change, start, interval, count, first) in self.runs {
            for index in 0..u64::from(count) {
                let tick = start + interval * index;
                let operation = match change {
                    Change::Create => FileOperation::Create,
                    Change::Save | Change::Resize | Change::Truncate => FileOperation::Modify,
                    Change::Delete => FileOperation::Remove,
                    Change::Rename | Change::RenameExtension => FileOperation::Rename,
                };
                let mut observed = event(tick, first + index, operation);
                observed.known_before = !matches!(change, Change::Create);
                observed.size_changed = Some(matches!(change, Change::Resize | Change::Truncate));
                observed.truncated = matches!(change, Change::Truncate);
                observed.extension_changed = matches!(change, Change::RenameExtension);
                rows.push((tick, usize::from(root), observed));
            }
        }
        rows.sort_by_key(|row| row.0);
        rows
    }
}

use Change::*;
use Prefix::*;

macro_rules! scenario {
    ($label:literal, $positive:literal, [$a:literal, $b:literal], $prefix:ident, $gap:literal,
     $(($root:literal, $change:ident, $start:literal, $interval:literal, $count:literal, $first:literal)),+ $(,)?) => {
        Scenario { name: $label, positive: $positive, size: [$a, $b], prefix: $prefix, gap: $gap,
        runs: &[$(Run($root, $change, $start, $interval, $count, $first)),+] }
    };
}

// Fixed stage 9 evaluation cases. Targeted regressions and calibration use other traces.
pub(super) const STAGE9_FINAL: &[Scenario] = &[
    scenario!(
        "document-edit-with-temporary-saves",
        false,
        [165, 10],
        Valid,
        false,
        (0, Save, 0, 410, 9, 1),
        (0, Create, 100, 45, 12, 900),
        (0, Delete, 600, 45, 12, 900)
    ),
    scenario!(
        "office-review-atomic-saves",
        false,
        [58, 22],
        Valid,
        false,
        (0, Delete, 0, 78, 19, 21),
        (0, Create, 80, 78, 19, 21)
    ),
    scenario!(
        "compiler-regenerates-outputs",
        false,
        [490, 24],
        Valid,
        false,
        (0, Delete, 0, 12, 33, 201),
        (0, Create, 500, 12, 33, 201)
    ),
    scenario!(
        "version-control-checkout",
        false,
        [320, 15],
        Unavailable,
        false,
        (0, Rename, 0, 23, 16, 12),
        (0, Create, 125, 21, 25, 450),
        (0, Delete, 250, 47, 11, 100)
    ),
    scenario!(
        "archive-to-new-folder",
        false,
        [200, 0],
        Unavailable,
        false,
        (0, Create, 0, 12, 96, 1100),
        (0, Resize, 2, 12, 96, 1100)
    ),
    scenario!(
        "copy-to-another-root",
        false,
        [600, 90],
        Valid,
        false,
        (1, Create, 0, 27, 70, 21),
        (1, Resize, 3, 27, 70, 21)
    ),
    scenario!(
        "directory-move-between-roots",
        false,
        [210, 45],
        Valid,
        false,
        (0, Rename, 0, 32, 39, 6),
        (1, Create, 16, 32, 39, 340)
    ),
    scenario!(
        "batch-rename-same-extension",
        false,
        [135, 0],
        Valid,
        false,
        (0, Rename, 0, 25, 75, 31)
    ),
    scenario!(
        "scheduled-cache-expiry",
        false,
        [570, 1],
        Unavailable,
        false,
        (0, Delete, 0, 78, 29, 57)
    ),
    scenario!(
        "sync-and-replace-kept-files",
        false,
        [290, 100],
        Valid,
        false,
        (0, Delete, 260, 70, 23, 45),
        (0, Create, 920, 70, 23, 45),
        (1, Create, 965, 70, 18, 590)
    ),
    scenario!(
        "short-lived-test-output",
        false,
        [50, 0],
        Unavailable,
        false,
        (0, Create, 0, 21, 40, 150),
        (0, Resize, 10, 21, 40, 150),
        (0, Delete, 600, 21, 40, 150)
    ),
    scenario!(
        "rotate-and-continue-single-journal",
        false,
        [110, 0],
        Valid,
        false,
        (0, Truncate, 0, 0, 1, 4),
        (0, Save, 200, 150, 5, 4)
    ),
    scenario!(
        "mass-unexpected-rewrites",
        true,
        [120, 0],
        Unavailable,
        false,
        (0, Resize, 0, 42, 38, 2)
    ),
    scenario!(
        "mass-unreplaced-deletions",
        true,
        [90, 0],
        Unavailable,
        false,
        (0, Delete, 0, 31, 27, 4)
    ),
    scenario!(
        "batch-unexpected-extension-change",
        true,
        [180, 0],
        UnknownBefore,
        false,
        (0, RenameExtension, 0, 25, 55, 11)
    ),
    scenario!(
        "rewritten-structured-documents",
        true,
        [250, 0],
        BrokenWithValidBefore,
        false,
        (0, Save, 0, 85, 31, 8)
    ),
    scenario!(
        "truncation-across-documents",
        true,
        [95, 1],
        Unavailable,
        false,
        (0, Truncate, 0, 160, 11, 15)
    ),
    scenario!(
        "sequential-resizes-and-loss",
        true,
        [640, 0],
        Unavailable,
        false,
        (0, Resize, 0, 225, 48, 201),
        (0, Delete, 1600, 290, 23, 10)
    ),
    scenario!(
        "loss-over-notification-gap",
        true,
        [260, 100],
        Unavailable,
        true,
        (0, Delete, 0, 60, 40, 12),
        (1, Delete, 900, 110, 23, 200)
    ),
    scenario!(
        "three-spaced-loss-cohorts",
        true,
        [310, 0],
        Unavailable,
        false,
        (0, Delete, 0, 170, 8, 5),
        (0, Delete, 12500, 210, 9, 30),
        (0, Delete, 24600, 180, 8, 70)
    ),
    scenario!(
        "two-roots-structural-damage",
        true,
        [155, 187],
        BrokenWithValidBefore,
        false,
        (0, Resize, 440, 105, 18, 7),
        (1, Resize, 600, 85, 19, 40)
    ),
    scenario!(
        "slow-low-volume-deletion",
        true,
        [950, 0],
        Unavailable,
        false,
        (0, Delete, 0, 8300, 6, 111)
    ),
    scenario!(
        "same-length-unverifiable-edits",
        true,
        [120, 0],
        Unavailable,
        false,
        (0, Save, 0, 78, 38, 20)
    ),
    scenario!(
        "corrupt-prefix-without-verified-original",
        true,
        [35, 0],
        UnknownBefore,
        false,
        (0, Save, 0, 88, 10, 9)
    ),
];

pub(super) const FINAL: &[Scenario] = &[
    scenario!(
        "office-autosave-and-atomic-replace",
        false,
        [40, 60],
        Valid,
        false,
        (0, Save, 0, 600, 7, 4),
        (0, Delete, 170, 30, 9, 20),
        (0, Create, 210, 30, 9, 20)
    ),
    scenario!(
        "video-cache-clean-after-export",
        false,
        [420, 200],
        Valid,
        false,
        (0, Create, 0, 22, 26, 100),
        (0, Delete, 2300, 15, 25, 5),
        (0, Save, 2800, 150, 5, 12)
    ),
    scenario!(
        "binary-unpack-and-first-writes",
        false,
        [200, 0],
        Unavailable,
        false,
        (0, Create, 0, 20, 87, 12),
        (0, Resize, 5, 20, 87, 12)
    ),
    scenario!(
        "independent-import-and-editor",
        false,
        [175, 190],
        Valid,
        false,
        (0, Create, 0, 16, 50, 16),
        (1, Resize, 200, 90, 36, 7)
    ),
    scenario!(
        "thumbnail-cache-rebuilt-under-same-names",
        false,
        [285, 40],
        Valid,
        false,
        (0, Delete, 0, 24, 31, 91),
        (0, Create, 45, 24, 31, 91),
        (0, Resize, 65, 24, 31, 91)
    ),
    scenario!(
        "camera-import-uses-new-names",
        false,
        [245, 77],
        Valid,
        false,
        (0, Rename, 0, 35, 60, 40),
        (0, Create, 150, 45, 55, 220)
    ),
    scenario!(
        "deliberate-single-log-rotation",
        false,
        [33, 87],
        Unavailable,
        false,
        (0, Truncate, 0, 0, 1, 51),
        (0, Save, 350, 0, 1, 51)
    ),
    scenario!(
        "legitimate-migration-with-format-changes",
        false,
        [370, 80],
        Valid,
        false,
        (0, RenameExtension, 0, 26, 42, 18),
        (0, Resize, 2000, 25, 22, 18)
    ),
    scenario!(
        "scheduled-archival-of-generated-documents",
        false,
        [310, 195],
        Valid,
        false,
        (0, Delete, 0, 300, 12, 30),
        (1, Create, 60, 310, 12, 500)
    ),
    scenario!(
        "build-directory-partial-cleanup",
        false,
        [600, 250],
        Unavailable,
        false,
        (0, Delete, 0, 33, 22, 60),
        (0, Create, 1900, 16, 145, 300)
    ),
    scenario!(
        "synthetic-backup-reader-idle",
        false,
        [88, 92],
        Unavailable,
        false,
        (1, Save, 405, 2200, 2, 15)
    ),
    scenario!(
        "parallel-filesystem-overflow-during-import",
        false,
        [800, 600],
        Valid,
        true,
        (0, Create, 0, 10, 105, 75),
        (1, Save, 300, 25, 54, 15)
    ),
    scenario!(
        "zero-length-replacement-of-several-documents",
        true,
        [84, 60],
        Valid,
        false,
        (0, Truncate, 0, 190, 5, 17),
        (0, Save, 2000, 140, 4, 17)
    ),
    scenario!(
        "one-archive-now-invalid-against-backup",
        true,
        [79, 70],
        BrokenWithValidBefore,
        false,
        (0, Resize, 850, 0, 1, 42)
    ),
    scenario!(
        "many-same-size-invalid-payloads",
        true,
        [285, 60],
        BrokenWithValidBefore,
        false,
        (0, Save, 0, 31, 40, 90)
    ),
    scenario!(
        "mixed-remove-and-create-with-disjoint-paths",
        true,
        [70, 130],
        Unavailable,
        false,
        (0, Delete, 0, 70, 29, 17),
        (0, Create, 19, 70, 30, 200)
    ),
    scenario!(
        "unexpected-late-loss-after-idle",
        true,
        [35, 45],
        Unavailable,
        false,
        (0, Delete, 18500, 115, 16, 11)
    ),
    scenario!(
        "separated-cohorts-of-unreplaced-deletions",
        true,
        [78, 40],
        Unavailable,
        false,
        (0, Delete, 0, 320, 12, 21),
        (0, Delete, 14000, 400, 14, 37)
    ),
    scenario!(
        "corruption-then-extension-shift",
        true,
        [260, 20],
        BrokenWithValidBefore,
        false,
        (0, Resize, 0, 140, 13, 120),
        (0, RenameExtension, 65, 140, 13, 120)
    ),
    scenario!(
        "sparse-unsampled-loss",
        true,
        [410, 500],
        Unavailable,
        false,
        (0, Delete, 0, 4900, 8, 88)
    ),
    scenario!(
        "weak-unaligned-corruption-in-two-roots",
        true,
        [220, 180],
        UnknownBefore,
        false,
        (0, Resize, 0, 770, 7, 120),
        (1, Save, 2000, 330, 11, 40)
    ),
    scenario!(
        "burst-of-deletes-with-unknown-stream-gap",
        true,
        [140, 66],
        Unavailable,
        true,
        (0, Delete, 0, 44, 55, 29)
    ),
    scenario!(
        "new-empty-files-cover-deleted-working-set",
        true,
        [130, 90],
        Unavailable,
        false,
        (0, Delete, 0, 72, 30, 7),
        (0, Create, 8200, 72, 30, 7)
    ),
    scenario!(
        "burst-from-different-signed-in-roots-with-valid-prefixes",
        true,
        [56, 89],
        Valid,
        false,
        (0, Resize, 0, 111, 37, 12),
        (1, Truncate, 600, 100, 4, 45)
    ),
];
