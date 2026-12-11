use fortress_core::{BackupJobId, DirectoryId, SnapshotId, VersionId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "type",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum BackupCommand {
    Status,
    Overview,
    DirectorySummary {
        directory: DirectoryId,
    },
    Create {
        directory: DirectoryId,
    },
    Jobs {
        after: Option<BackupJobId>,
        limit: u16,
    },
    Job {
        id: BackupJobId,
    },
    Snapshots {
        directory: Option<DirectoryId>,
        after: Option<SnapshotId>,
        limit: u16,
    },
    Snapshot {
        id: SnapshotId,
    },
    Policy {
        directory: Option<DirectoryId>,
    },
    SetPolicy {
        directory: Option<DirectoryId>,
        policy: BackupPolicy,
    },
    Verify {
        target: VerifyTarget,
    },
    Prune {
        dry_run: bool,
    },
    Pin {
        id: SnapshotId,
        pinned: bool,
    },
    Protect {
        id: VersionId,
        protected: bool,
    },
}

impl BackupCommand {
    pub const fn mutates(&self) -> bool {
        matches!(
            self,
            Self::Create { .. }
                | Self::SetPolicy { .. }
                | Self::Verify { .. }
                | Self::Prune { dry_run: false }
                | Self::Pin { .. }
                | Self::Protect { .. }
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum VerifyTarget {
    Store,
    Snapshot(SnapshotId),
    Object(String),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupMode {
    Manual,
    Event,
    Interval,
    Scheduled,
    Combined,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct BackupPolicy {
    pub mode: BackupMode,
    pub debounce_seconds: u32,
    pub max_delay_seconds: u32,
    pub interval_seconds: u32,
    pub utc_minute: u16,
    pub keep_days: u32,
    pub keep_minimum: u32,
    pub keep_maximum: u32,
    pub quota_bytes: u64,
    pub compression_level: i8,
    pub bytes_per_second: u64,
    pub verify_interval_seconds: u32,
    pub auto_prune: bool,
}

impl Default for BackupPolicy {
    fn default() -> Self {
        Self {
            mode: BackupMode::Combined,
            debounce_seconds: 5,
            max_delay_seconds: 60,
            interval_seconds: 1800,
            utc_minute: 120,
            keep_days: 90,
            keep_minimum: 10,
            keep_maximum: 90,
            quota_bytes: 0,
            compression_level: 1,
            bytes_per_second: 0,
            verify_interval_seconds: 604800,
            auto_prune: false,
        }
    }
}

impl BackupPolicy {
    pub fn valid(&self) -> bool {
        (1..=3600).contains(&self.debounce_seconds)
            && (self.debounce_seconds..=86400).contains(&self.max_delay_seconds)
            && (1..=31_536_000).contains(&self.interval_seconds)
            && self.utc_minute < 1440
            && self.keep_days <= 36500
            && (1..=10_000).contains(&self.keep_minimum)
            && (self.keep_minimum..=10_000).contains(&self.keep_maximum)
            && i64::try_from(self.quota_bytes).is_ok()
            && (0..=10).contains(&self.compression_level)
            && (self.bytes_per_second == 0 || self.bytes_per_second >= 16_384)
            && self.verify_interval_seconds <= 31_536_000
    }
}
