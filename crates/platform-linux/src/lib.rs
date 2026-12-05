#![forbid(unsafe_code)]

use fortress_core::{
    Capabilities, DirectoryConfig, DirectoryMonitor, Error, MessageCode, PlatformAdapter,
};

/// Declares the current implementation status until a Linux monitor is available.
pub struct LinuxAdapter;

impl PlatformAdapter for LinuxAdapter {
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    fn watch(&self, _: &DirectoryConfig) -> Result<Box<dyn DirectoryMonitor>, Error> {
        Err(Error::new(MessageCode::PlatformUnavailable))
    }
}
