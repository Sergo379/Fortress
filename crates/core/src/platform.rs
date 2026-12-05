use std::time::Duration;

use crate::{DirectoryConfig, DirectoryId, Error, FileEvent};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MonitoringState {
    Inactive,
    Watching,
    RescanRequired,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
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
