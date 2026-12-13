use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr::null;
use std::sync::Arc;
use std::time::Duration;

use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForSingleObject,
};

#[derive(Clone)]
pub struct Stop(Arc<OwnedHandle>);

impl Stop {
    pub fn new() -> io::Result<Self> {
        Ok(Self(Arc::new(event()?)))
    }

    pub fn signal(&self) {
        // SAFETY: the owned event stays alive across this call and is manual-reset.
        unsafe { SetEvent(self.handle()) };
    }

    pub fn wait(&self, duration: Option<Duration>) -> io::Result<bool> {
        // SAFETY: the owned event stays alive for the wait.
        match unsafe { WaitForSingleObject(self.handle(), wait_millis(duration)) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub(crate) fn handle(&self) -> std::os::windows::io::RawHandle {
        self.0.as_raw_handle()
    }
}

pub(crate) fn event() -> io::Result<OwnedHandle> {
    create_event(true)
}

#[derive(Clone)]
pub struct Reconcile(Arc<OwnedHandle>);

impl Reconcile {
    pub fn new() -> io::Result<Self> {
        Ok(Self(Arc::new(create_event(false)?)))
    }

    pub fn request(&self) -> io::Result<()> {
        // SAFETY: the owned event stays alive across this call. The monitor's
        // wait consumes the signal and repeated requests are coalesced.
        if unsafe { SetEvent(self.handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn handle(&self) -> RawHandle {
        self.0.as_raw_handle()
    }
}

fn create_event(manual_reset: bool) -> io::Result<OwnedHandle> {
    // SAFETY: unnamed and initially nonsignaled, with optional pointers null.
    let handle = unsafe { CreateEventW(null(), i32::from(manual_reset), 0, null()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: success transfers ownership of exactly one event handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

pub(crate) fn wait_millis(duration: Option<Duration>) -> u32 {
    duration.map_or(INFINITE, |duration| {
        duration
            .as_nanos()
            .div_ceil(1_000_000)
            .min(u128::from(INFINITE - 1)) as u32
    })
}

pub fn is_link(metadata: &std::fs::Metadata) -> bool {
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

pub fn path_starts_with(path: &Path, prefix: &Path) -> bool {
    let mut components = path.components();
    prefix.components().all(|prefix| {
        components.next().is_some_and(|component| {
            let left: Vec<_> = component.as_os_str().encode_wide().collect();
            let right: Vec<_> = prefix.as_os_str().encode_wide().collect();
            // SAFETY: both slices are initialized UTF-16 buffers with explicit lengths.
            let comparison = unsafe {
                CompareStringOrdinal(
                    left.as_ptr(),
                    left.len() as i32,
                    right.as_ptr(),
                    right.len() as i32,
                    1,
                )
            };
            comparison == CSTR_EQUAL
        })
    })
}
