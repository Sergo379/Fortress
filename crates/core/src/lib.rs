#![forbid(unsafe_code)]

mod config;
mod diagnostics;
mod events;
mod platform;

pub use config::{
    AppConfig, ConfigError, DirectoryConfig, Locale, ProtectionPolicy, ProtectionProfile,
    ValidatedConfig,
};
pub use diagnostics::{Error, LogLevel, LogRecord, MessageCode};
pub use events::{
    DirectoryId, EventId, FileChange, FileEvent, FileOperation, IncidentId, RelativePath, RiskLevel,
};
pub use platform::{
    Capabilities, DirectoryMonitor, MonitorUpdate, MonitoringState, PlatformAdapter,
};
