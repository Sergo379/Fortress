#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn)]

mod monitor;

use fortress_core::{Capabilities, DirectoryConfig, DirectoryMonitor, Error, PlatformAdapter};

pub struct WindowsAdapter;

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
