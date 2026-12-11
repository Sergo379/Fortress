use fortress_core::DirectoryId;
use serde::{Deserialize, Serialize};

use crate::{BackupPolicy, DetectionPolicy, Page, Password};

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedSettings {
    pub backup: BackupPolicy,
    pub detection: DetectionPolicy,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub format: u16,
    pub settings: ManagedSettings,
}

impl Configuration {
    pub const FORMAT: u16 = 1;

    pub fn valid(&self) -> bool {
        self.format == Self::FORMAT
            && self.settings.backup.valid()
            && self.settings.detection.valid()
            && !self.settings.detection.response.allow_automatic_recovery
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "type",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ConfigurationCommand {
    Read {
        directory: Option<DirectoryId>,
    },
    History {
        directory: Option<DirectoryId>,
        page: Page,
    },
    Preview {
        directory: Option<DirectoryId>,
        configuration: Box<Configuration>,
    },
    Apply {
        directory: Option<DirectoryId>,
        expected: String,
        configuration: Box<Configuration>,
    },
    PreviewRollback {
        directory: Option<DirectoryId>,
        revision: i64,
    },
    Rollback {
        directory: Option<DirectoryId>,
        expected: String,
        revision: i64,
    },
    Storage,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SftpProfile {
    pub label: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub directory: String,
    /// SHA-256 of the SSH public host key in hexadecimal, verified independently.
    pub host_key_sha256: String,
    pub timeout_seconds: u16,
    /// Zero allows unlimited throughput.
    pub bytes_per_second: u64,
    /// Zero enables manual synchronization only.
    pub interval_seconds: u32,
    pub retry_seconds: u16,
    pub maximum_retry_seconds: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "type",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum RemoteCommand {
    Status,
    Details,
    Configure {
        expected: i64,
        profile: Box<SftpProfile>,
        password: Option<Password>,
    },
    Remove {
        expected: i64,
    },
    Test,
    Sync,
    Pause,
    Resume,
    History(Page),
    Points(Page),
    ListRemote(Page),
}

impl RemoteCommand {
    pub(crate) const fn sends_password(&self) -> bool {
        matches!(
            self,
            Self::Configure {
                password: Some(_),
                ..
            }
        )
    }
}
