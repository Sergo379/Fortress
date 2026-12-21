use fortress_core::{DirectoryId, FileId, IncidentId, SnapshotId, VersionId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Page {
    pub offset: u32,
    pub limit: Option<u16>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SnapshotFilter {
    pub id: Option<SnapshotId>,
    pub directory: Option<DirectoryId>,
    pub earliest: Option<i64>,
    pub latest: Option<i64>,
    pub kind: Option<String>,
    pub state: Option<String>,
    pub ascending: bool,
    pub page: Page,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileFilter {
    pub name: Option<String>,
    pub contains: Option<String>,
    pub path: Option<String>,
    pub directory: Option<DirectoryId>,
    pub file: Option<FileId>,
    pub earliest: Option<i64>,
    pub latest: Option<i64>,
    pub page: Page,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    #[default]
    Skip,
    Rename,
    Overwrite,
    PreserveBoth,
    FailOnConflict,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RestoreSource {
    Snapshot { id: SnapshotId, paths: Vec<String> },
    Version { id: VersionId },
    Original { job: SnapshotId, item: u32 },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreRequest {
    pub source: RestoreSource,
    pub destination: Option<DirectoryId>,
    pub subdirectory: Option<String>,
    pub policy: ConflictPolicy,
    pub bytes_per_second: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecoveryMode {
    #[default]
    Observe,
    Confirm,
    RestoreMissing {
        file: String,
        snapshot: SnapshotId,
    },
    RecoverDamagedCopy {
        file: String,
        snapshot: SnapshotId,
        condition: DamageCondition,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DamageCondition {
    ZeroFill,
    SevereTruncation,
    StructureMismatch,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "type",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum RecoveryCommand {
    Snapshots(SnapshotFilter),
    Browse {
        id: SnapshotId,
        parent: String,
        page: Page,
    },
    Search(FileFilter),
    Versions {
        id: FileId,
        page: Page,
    },
    References {
        id: VersionId,
        page: Page,
    },
    Plan(RestoreRequest),
    Start {
        plan: SnapshotId,
    },
    StartForIncident {
        plan: SnapshotId,
        incident: IncidentId,
    },
    Jobs(Page),
    Status {
        job: SnapshotId,
        page: Page,
    },
    Cancel {
        job: SnapshotId,
    },
    Policy {
        directory: DirectoryId,
    },
    SetPolicy {
        directory: DirectoryId,
        expected_revision: i64,
        mode: RecoveryMode,
    },
}

impl RecoveryCommand {
    pub fn needs_peer(&self) -> bool {
        matches!(
            self,
            Self::Plan(_) | Self::Start { .. } | Self::StartForIncident { .. }
        )
    }
}
