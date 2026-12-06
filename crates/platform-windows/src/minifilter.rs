//! SDK client for the audit-only Filter Manager protocol.
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Storage::InstallableFileSystems::{
    FilterConnectCommunicationPort, FilterSendMessage,
};

use crate::recovery::Directory;

const PORT: &str = r"\FortressAuditV1";
const VERSION: u32 = 1;
const SCOPE_CHARS: usize = 512;
const COUNT: usize = 6;

#[repr(C)]
struct Header {
    version: u32,
    command: u32,
    bytes: u32,
}

impl Header {
    fn new<T>(command: u32) -> Self {
        Self {
            version: VERSION,
            command,
            bytes: size_of::<T>() as u32,
        }
    }
}

#[repr(C)]
struct Scope {
    header: Header,
    lifetime: u32,
    path_chars: u16,
    path: [u16; SCOPE_CHARS],
    padding: u16,
}

#[repr(C)]
#[derive(Default)]
struct Counters {
    version: u32,
    bytes: u32,
    scope_valid: u32,
    audit_only: u32,
    completed: [u64; COUNT],
}

fn result(status: i32) -> io::Result<()> {
    if status >= 0 {
        Ok(())
    } else if (status as u32 >> 16) & 0x1fff == 7 {
        Err(io::Error::from_raw_os_error(status & 0xffff))
    } else {
        Err(io::Error::other(format!(
            "Filter Manager HRESULT 0x{:08x}",
            status as u32
        )))
    }
}

fn read(port: &OwnedHandle) -> io::Result<Counters> {
    let request = Header::new::<Header>(3);
    let mut response = Counters::default();
    let mut returned = 0;
    // SAFETY: all buffers describe their exact C size and remain valid until the synchronous call returns.
    result(unsafe {
        FilterSendMessage(
            port.as_raw_handle(),
            (&raw const request).cast(),
            request.bytes,
            (&raw mut response).cast(),
            size_of::<Counters>() as u32,
            &mut returned,
        )
    })?;
    if returned != size_of::<Counters>() as u32
        || response.bytes != returned
        || response.version != VERSION
        || response.audit_only != 1
        || response.scope_valid > 1
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(response)
}

/// Fortress calls this synchronous operation in a deadline-bounded child process.
pub fn sample(root: &Path) -> io::Result<[u64; COUNT]> {
    crate::vault::ensure_local(root)?;
    let directory = Directory::open(root)?;
    let name = directory.nt_name()?;
    let port_name: Vec<_> = PORT.encode_utf16().chain([0]).collect();
    let hello = Header::new::<Header>(1);
    let mut port = null_mut();
    // SAFETY: the name is a terminated UTF-16 constant, hello lives until return, and port is writable.
    result(unsafe {
        FilterConnectCommunicationPort(
            port_name.as_ptr(),
            0,
            (&raw const hello).cast(),
            hello.bytes as u16,
            null(),
            &mut port,
        )
    })?;
    if port.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: a successful connection transferred ownership of this port handle.
    let port = unsafe { OwnedHandle::from_raw_handle(port) };
    let before = read(&port)?;
    let mut scope = Scope {
        header: Header::new::<Scope>(2),
        lifetime: 3,
        path_chars: name.len() as u16,
        path: [0; SCOPE_CHARS],
        padding: 0,
    };
    scope.path[..name.len()].copy_from_slice(&name);
    let mut returned = 0;
    // SAFETY: the entire C request, including explicit padding, is initialized and lives through the call.
    result(unsafe {
        FilterSendMessage(
            port.as_raw_handle(),
            (&raw const scope).cast(),
            scope.header.bytes,
            null_mut(),
            0,
            &mut returned,
        )
    })?;
    std::thread::sleep(Duration::from_millis(600));
    let after = read(&port)?;
    if after.scope_valid != 1 {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut counts = [0; COUNT];
    for (index, value) in counts.iter_mut().enumerate() {
        *value = after.completed[index]
            .checked_sub(before.completed[index])
            .ok_or(io::ErrorKind::InvalidData)?;
    }
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_layout_matches_the_driver_header() {
        assert_eq!(size_of::<Header>(), 12);
        assert_eq!(size_of::<Scope>(), 1044);
        assert_eq!(std::mem::offset_of!(Scope, path), 18);
        assert_eq!(size_of::<Counters>(), 64);
        assert_eq!(
            result(0x80070002_u32 as i32).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
