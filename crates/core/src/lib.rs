#![forbid(unsafe_code)]

mod config;
mod diagnostics;
mod events;
mod platform;

pub use events::{BackupJobId, FileId, IntegrityCheckId, SnapshotId, VersionId};

pub use config::{
    AppConfig, ConfigError, DirectoryConfig, Locale, ProtectionPolicy, ProtectionProfile,
    ValidatedConfig,
};
pub use diagnostics::{Error, LogLevel, LogRecord, MessageCode};
pub use events::{
    DirectoryId, EventId, EventSource, FileChange, FileEvent, FileOperation, FileVersion,
    IncidentId, ObjectKind, RelativePath, RiskLevel,
};
pub use platform::{
    Capabilities, DirectoryMonitor, MonitorGap, MonitorUpdate, MonitoringState, PlatformAdapter,
    ServiceState,
};
