#![cfg(target_os = "linux")]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod fanotify;
mod inotify;
mod native;
pub mod recovery;
pub mod socket;
pub mod vault;

use fortress_core::{
    Capabilities, DirectoryConfig, DirectoryMonitor, Error, MessageCode, PlatformAdapter,
};

pub use native::{Stop, is_link, path_starts_with};

pub fn read_directory(
    path: &std::path::Path,
) -> std::io::Result<(std::fs::File, std::fs::ReadDir)> {
    use std::os::fd::AsRawFd;
    let directory = inotify::open_without_links(path)?;
    let entries = std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))?;
    Ok((directory, entries))
}

pub struct LinuxAdapter;

impl LinuxAdapter {
    pub fn watch_interruptible(
        &self,
        directory: &DirectoryConfig,
        stop: Stop,
    ) -> Result<Box<dyn DirectoryMonitor>, Error> {
        Ok(Box::new(inotify::Monitor::open(directory, stop)?))
    }
}

impl PlatformAdapter for LinuxAdapter {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            file_notifications: true,
            ..Capabilities::default()
        }
    }

    fn watch(&self, directory: &DirectoryConfig) -> Result<Box<dyn DirectoryMonitor>, Error> {
        let stop = Stop::new().map_err(|error| Error::io(MessageCode::MonitorOpenFailed, error))?;
        self.watch_interruptible(directory, stop)
    }
}
