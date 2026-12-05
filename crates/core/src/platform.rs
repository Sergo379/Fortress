use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{DirectoryConfig, DirectoryId, Error, FileEvent};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitoringState {
    Inactive,
    Starting,
    Watching,
    Paused,
    RescanRequired,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Starting,
    Running,
    Stopping,
    Stopped,
    Degraded,
    Failed,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Capabilities {
    pub file_notifications: bool,
    pub process_attribution: bool,
    pub preventive_blocking: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MonitorUpdate {
    File(FileEvent),
    RescanRequired(DirectoryId),
}

pub trait DirectoryMonitor {
    /// Waits for an update, or returns None when the deadline expires.
    /// A None timeout waits indefinitely.
    fn next(&mut self, timeout: Option<Duration>) -> Result<Option<MonitorUpdate>, Error>;
}

pub trait PlatformAdapter {
    fn capabilities(&self) -> Capabilities;
    fn watch(&self, directory: &DirectoryConfig) -> Result<Box<dyn DirectoryMonitor>, Error>;
}
