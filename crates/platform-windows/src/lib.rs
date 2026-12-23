#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod access;
pub mod minifilter;
mod monitor;
mod native;
pub mod pipe;
mod process_sequence;
pub mod recovery;
pub mod scm;
pub mod vault;

pub use native::{Reconcile, Stop, is_link, path_starts_with};

use fortress_core::{Capabilities, DirectoryConfig, DirectoryMonitor, Error, PlatformAdapter};

pub struct WindowsAdapter;

impl WindowsAdapter {
    pub fn watch_interruptible(
        &self,
        directory: &DirectoryConfig,
        stop: Stop,
    ) -> Result<Box<dyn DirectoryMonitor>, Error> {
        self.watch_with_reconciliation(directory, stop, None)
    }

    pub fn watch_with_reconciliation(
        &self,
        directory: &DirectoryConfig,
        stop: Stop,
        reconcile: Option<Reconcile>,
    ) -> Result<Box<dyn DirectoryMonitor>, Error> {
        Ok(Box::new(monitor::WindowsMonitor::open_interruptible(
            directory, stop, reconcile,
        )?))
    }
}

impl PlatformAdapter for WindowsAdapter {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            file_notifications: true,
            ..Capabilities::default()
        }
    }

    fn watch(&self, directory: &DirectoryConfig) -> Result<Box<dyn DirectoryMonitor>, Error> {
        Ok(Box::new(monitor::WindowsMonitor::open(directory)?))
    }
}
