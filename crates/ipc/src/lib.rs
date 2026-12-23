#![forbid(unsafe_code)]

mod admin;
mod backup;
mod management;
mod recovery;
mod risk;
mod transport;

pub use admin::{
    AdminCommand, ClientIdentity, Password, Peer, ProcessInstance, SessionToken, TrustedOperation,
};
pub use backup::{BackupCommand, BackupMode, BackupPolicy, VerifyTarget};
pub use management::{
    Configuration, ConfigurationCommand, ManagedSettings, RemoteCommand, SftpProfile,
};
pub use recovery::*;
pub use risk::*;

use fortress_core::{
    Capabilities, DirectoryId, MessageCode, MonitoringState, ProtectionProfile, ServiceState,
};
use serde::{Deserialize, Serialize};

pub use transport::{Client, Listener, default_endpoint};

pub const PROTOCOL_VERSION: u16 = 8;
pub const PRODUCT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DISCONNECTED_CODE: MessageCode = MessageCode::TransportUnavailable;
pub const MAX_MESSAGE: usize = 64 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub protocol_version: u16,
    pub command: Command,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionToken>,
}

impl Request {
    pub fn new(command: Command) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            command,
            session: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "type",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Command {
    Status,
    Version,
    List,
    DirectoryDashboard,
    Directory { id: DirectoryId },
    Diagnostics,
    ProtectionCapabilities,
    Journal(JournalFilter),
    Remote(RemoteCommand),
    Configuration(ConfigurationCommand),
    Admin(AdminCommand),
    Add(DirectoryOptions),
    RenameDirectory { id: DirectoryId, name: String },
    Remove { id: DirectoryId },
    Pause { id: DirectoryId },
    Resume { id: DirectoryId },
    Backup(BackupCommand),
    Recovery(RecoveryCommand),
    Risk(RiskCommand),
}

impl Command {
    pub const fn changes_settings(&self) -> bool {
        if let Self::Backup(command) = self {
            return command.mutates();
        }
        if let Self::Risk(command) = self {
            return command.mutates();
        }
        matches!(
            self,
            Self::Add(_)
                | Self::RenameDirectory { .. }
                | Self::Remove { .. }
                | Self::Pause { .. }
                | Self::Resume { .. }
        )
    }

    pub const fn requires_control(&self) -> bool {
        matches!(
            self,
            Self::Backup(_)
                | Self::Recovery(_)
                | Self::Risk(_)
                | Self::Admin(_)
                | Self::Journal(_)
                | Self::Configuration(_)
                | Self::Remote(_)
        ) || self.changes_settings()
    }

    pub fn requires_admin(&self) -> bool {
        match self {
            Self::Admin(command) => !matches!(
                command,
                AdminCommand::Status | AdminCommand::Enroll(_) | AdminCommand::Login(_)
            ),
            Self::Configuration(_) => true,
            Self::Remote(command) => !matches!(command, RemoteCommand::Status),
            Self::Recovery(command) => matches!(
                command,
                RecoveryCommand::Start { .. }
                    | RecoveryCommand::StartForIncident { .. }
                    | RecoveryCommand::Cancel { .. }
                    | RecoveryCommand::SetPolicy { .. }
            ),
            Self::Backup(command) => matches!(
                command,
                BackupCommand::SetPolicy { .. }
                    | BackupCommand::Prune { dry_run: false }
                    | BackupCommand::Pin { .. }
                    | BackupCommand::Protect { .. }
            ),
            _ => self.changes_settings(),
        }
    }

    pub fn refreshes_admin_session(&self) -> bool {
        self.requires_admin()
            && !matches!(
                self,
                Self::Admin(
                    AdminCommand::SessionStatus
                        | AdminCommand::SessionDetails
                        | AdminCommand::TrustedRules
                        | AdminCommand::MaintenanceRules
                ) | Self::Configuration(
                    ConfigurationCommand::Read { .. }
                        | ConfigurationCommand::Storage
                        | ConfigurationCommand::History { .. }
                ) | Self::Remote(
                    RemoteCommand::Details | RemoteCommand::History(_) | RemoteCommand::Points(_)
                )
            )
    }

    pub(crate) fn sends_password(&self) -> bool {
        matches!(self, Self::Admin(command) if command.sends_password())
            || matches!(self, Self::Remote(command) if command.sends_password())
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct JournalFilter {
    pub page: Page,
    pub search: Option<String>,
    pub category: Option<String>,
    pub level: Option<String>,
    pub directory: Option<DirectoryId>,
    pub earliest: Option<u64>,
    pub latest: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryOptions {
    pub path: String,
    pub name: String,
    pub recursive: bool,
    pub exclusions: Vec<String>,
    pub profile: ProtectionProfile,
    pub debounce_ms: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ServiceStatus {
    pub state: ServiceState,
    pub capabilities: Capabilities,
    pub directory_count: usize,
    pub active_count: usize,
    pub last_error: Option<ReplyError>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProtectionCapabilities {
    pub platform: String,
    pub monitoring: bool,
    pub process_attribution: bool,
    pub preventive_operations: Vec<String>,
    pub audit_backend: String,
    pub audit_backend_active: bool,
    pub kernel_backend: String,
    pub kernel_backend_connected: bool,
    #[serde(default)]
    pub kernel_audit: KernelAuditStatus,
    pub vault_available: bool,
    pub recovery_available: bool,
    pub administrative_auth_available: bool,
    pub executable_integrity: String,
    pub response_mode: String,
    pub automatic_recovery: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct KernelAuditStatus {
    pub directory: Option<DirectoryId>,
    pub state: String,
    pub native_error: Option<i32>,
    pub opened: u64,
    pub overflow: u64,
    /// Write opens, writes, size changes, renames, disposition changes and moves outside.
    pub minifilter_counts: Option<[u64; 6]>,
    /// Details from the last bounded Windows sample. Absent in older replies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minifilter_sample: Option<MinifilterSample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minifilter_scope_set: Option<Box<MinifilterScopeSet>>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct MinifilterScopeSet {
    /// Retained observations by root. Loss counters belong to the whole sample.
    pub roots: Vec<MinifilterRootSample>,
    /// Selected roots whose configuration does not allow native audit.
    pub skipped: Vec<DirectoryId>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MinifilterRootSample {
    pub directory: DirectoryId,
    pub observed_operations: [u64; 6],
    pub records_with_requestor: u64,
    pub records_with_file_id: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MinifilterSample {
    pub observed_records: u64,
    pub records_with_requestor: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub records_with_file_id: Option<u64>,
    pub dropped: u64,
    pub evicted: u64,
    pub reader_missed: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DirectorySummary {
    pub id: DirectoryId,
    pub name: String,
    pub state: MonitoringState,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DirectoryStatus {
    pub summary: DirectorySummary,
    pub options: DirectoryOptions,
    pub started_unix_ms: Option<u64>,
    pub last_error: Option<ReplyError>,
    pub counters: Counters,
    pub indexed_entries: usize,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Counters {
    pub created: u64,
    pub modified: u64,
    pub removed: u64,
    pub renamed: u64,
    pub processed: u64,
    pub coalesced: u64,
    pub dropped: u64,
    pub native_gaps: u64,
    pub rescans: u64,
    pub recovered_changes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Diagnostics {
    pub service: ServiceStatus,
    #[serde(default)]
    pub uptime_seconds: u64,
    pub counters: Counters,
    pub queue_capacity: usize,
    pub queue_depth: usize,
    pub queue_high_water: usize,
    pub max_directories: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Payload {
    Status(ServiceStatus),
    ProtectionCapabilities(ProtectionCapabilities),
    Admin(serde_json::Value),
    Journal(serde_json::Value),
    Session(SessionToken),
    Version(String),
    Directories(Vec<DirectorySummary>),
    Directory(Box<DirectoryStatus>),
    DirectoryDashboard(Vec<DirectoryStatus>),
    Diagnostics(Diagnostics),
    Added { id: DirectoryId },
    Done,
    Backup(serde_json::Value),
    Risk(serde_json::Value),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ReplyError {
    pub code: String,
    pub os_error: Option<i32>,
}

impl ReplyError {
    pub fn code(code: &str) -> Self {
        Self {
            code: code.to_owned(),
            os_error: None,
        }
    }

    pub fn io(code: &str, error: &std::io::Error) -> Self {
        Self {
            code: code.to_owned(),
            os_error: error.raw_os_error(),
        }
    }

    pub fn monitor(error: &fortress_core::Error) -> Self {
        Self {
            code: error.code.as_str().to_owned(),
            os_error: error.raw_os_error(),
        }
    }
}

impl std::fmt::Display for ReplyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.code)?;
        if let Some(error) = self.os_error {
            write!(formatter, " (OS {error})")?;
        }
        Ok(())
    }
}

impl std::error::Error for ReplyError {}

#[derive(Debug, Deserialize, Serialize)]
pub struct Response {
    pub protocol_version: u16,
    pub result: Result<Payload, ReplyError>,
}

pub fn dispatch(
    request: Request,
    authorized: bool,
    handler: impl FnOnce(Command) -> Result<Payload, ReplyError>,
) -> Result<Payload, ReplyError> {
    if request.protocol_version != PROTOCOL_VERSION {
        return Err(ReplyError::code("PROTOCOL_VERSION_MISMATCH"));
    }
    if request.command.requires_control() && !authorized {
        return Err(ReplyError::code("ACCESS_DENIED"));
    }
    handler(request.command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_v8_kernel_audit_accepts_an_older_status_without_sample_details() {
        let status: KernelAuditStatus = serde_json::from_value(serde_json::json!({
            "directory": null,
            "state": "sampled",
            "native_error": null,
            "opened": 1,
            "overflow": 0,
            "minifilter_counts": [1, 0, 0, 0, 0, 0]
        }))
        .unwrap();
        assert_eq!(status.minifilter_counts, Some([1, 0, 0, 0, 0, 0]));
        assert!(status.minifilter_sample.is_none());
        assert!(
            serde_json::to_value(status)
                .unwrap()
                .get("minifilter_sample")
                .is_none()
        );

        let older_sample: MinifilterSample = serde_json::from_value(serde_json::json!({
            "observed_records": 3,
            "records_with_requestor": 3,
            "dropped": 0,
            "evicted": 0,
            "reader_missed": 0
        }))
        .unwrap();
        assert_eq!(older_sample.observed_records, 3);
        assert!(older_sample.records_with_file_id.is_none());
    }

    #[test]
    fn status_requires_the_negotiated_protocol_version() {
        let mut request = Request::new(Command::Status);
        assert_eq!(
            dispatch(request.clone(), false, |_| Ok(Payload::Done)),
            Ok(Payload::Done)
        );
        request.protocol_version = 0;
        assert_eq!(
            dispatch(request, true, |_| panic!("wrong protocol reached handler"))
                .unwrap_err()
                .code,
            "PROTOCOL_VERSION_MISMATCH"
        );
    }

    #[test]
    fn authorization_is_checked_before_mutation() {
        let request = Request::new(Command::Pause {
            id: DirectoryId::new(),
        });
        assert_eq!(
            dispatch(request, false, |_| panic!("unauthorized mutation"))
                .unwrap_err()
                .code,
            "ACCESS_DENIED"
        );
    }
}
