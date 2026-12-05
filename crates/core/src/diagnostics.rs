use std::fmt;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{DirectoryId, EventId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageCode {
    ConfigInvalidRoot,
    ConfigDuplicateId,
    ConfigOverlappingRoots,
    InvalidRelativePath,
    PlatformUnavailable,
    MonitorOpenFailed,
    MonitorReadFailed,
    MonitorRescanRequired,
    MonitorWatching,
    FileCreated,
    FileModified,
    FileRemoved,
    FileRenamed,
    ServiceReady,
    TransportUnavailable,
    ProtocolVersionMismatch,
    InvalidArguments,
}

impl MessageCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfigInvalidRoot => "CONFIG_INVALID_ROOT",
            Self::ConfigDuplicateId => "CONFIG_DUPLICATE_ID",
            Self::ConfigOverlappingRoots => "CONFIG_OVERLAPPING_ROOTS",
            Self::InvalidRelativePath => "INVALID_RELATIVE_PATH",
            Self::PlatformUnavailable => "PLATFORM_UNAVAILABLE",
            Self::MonitorOpenFailed => "MONITOR_OPEN_FAILED",
            Self::MonitorReadFailed => "MONITOR_READ_FAILED",
            Self::MonitorRescanRequired => "MONITOR_RESCAN_REQUIRED",
            Self::MonitorWatching => "MONITOR_WATCHING",
            Self::FileCreated => "FILE_CREATED",
            Self::FileModified => "FILE_MODIFIED",
            Self::FileRemoved => "FILE_REMOVED",
            Self::FileRenamed => "FILE_RENAMED",
            Self::ServiceReady => "SERVICE_READY",
            Self::TransportUnavailable => "TRANSPORT_UNAVAILABLE",
            Self::ProtocolVersionMismatch => "PROTOCOL_VERSION_MISMATCH",
            Self::InvalidArguments => "INVALID_ARGUMENTS",
        }
    }
}

impl fmt::Display for MessageCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug)]
pub struct Error {
    pub code: MessageCode,
    source: Option<io::Error>,
}

impl Error {
    pub const fn new(code: MessageCode) -> Self {
        Self { code, source: None }
    }

    pub fn io(code: MessageCode, source: io::Error) -> Self {
        Self {
            code,
            source: Some(source),
        }
    }

    pub fn raw_os_error(&self) -> Option<i32> {
        self.source.as_ref().and_then(io::Error::raw_os_error)
    }
}

impl From<crate::ConfigError> for Error {
    fn from(error: crate::ConfigError) -> Self {
        Self::new(error.code())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.code)?;
        if let Some(source) = &self.source {
            write!(formatter, " ({source})")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|source| source as _)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

#[derive(Debug)]
pub struct LogRecord {
    pub level: LogLevel,
    pub code: MessageCode,
    pub directory_id: Option<DirectoryId>,
    pub event_id: Option<EventId>,
    pub os_error: Option<i32>,
    timestamp: SystemTime,
}

impl LogRecord {
    pub fn new(level: LogLevel, code: MessageCode) -> Self {
        Self {
            level,
            code,
            directory_id: None,
            event_id: None,
            os_error: None,
            timestamp: SystemTime::now(),
        }
    }
}

impl fmt::Display for LogRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let unix_ms = self
            .timestamp
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let level = match self.level {
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
        };
        write!(
            formatter,
            "unix_ms={unix_ms} level={level} code={}",
            self.code
        )?;
        if let Some(directory_id) = self.directory_id {
            write!(formatter, " directory_id={directory_id}")?;
        }
        if let Some(event_id) = self.event_id {
            write!(formatter, " event_id={event_id}")?;
        }
        if let Some(os_error) = self.os_error {
            write!(formatter, " os_error={os_error}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_machine_readable_fields_and_native_error_number() {
        let error = Error::io(
            MessageCode::MonitorOpenFailed,
            io::Error::from_raw_os_error(5),
        );
        let mut record = LogRecord::new(LogLevel::Error, error.code);
        record.os_error = error.raw_os_error();
        let entry = record.to_string();
        assert!(entry.starts_with("unix_ms="));
        assert!(entry.ends_with("level=ERROR code=MONITOR_OPEN_FAILED os_error=5"));
    }
}
