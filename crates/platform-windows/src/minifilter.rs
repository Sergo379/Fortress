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

const PORT: &str = r"\FortressAuditV3";
const VERSION: u32 = 3;
const SCOPE_CHARS: usize = 512;
pub const MAX_SCOPES: usize = 16;
const COUNT: usize = 6;
const RING_CAPACITY: u64 = 128;
const BATCH_CAPACITY: usize = 16;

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
    reserved: u16,
}

#[repr(C)]
struct ScopeRoot {
    path_chars: u16,
    flags: u16,
    path: [u16; SCOPE_CHARS],
}

#[repr(C)]
struct ScopeSet {
    header: Header,
    lifetime: u32,
    count: u32,
    roots: [ScopeRoot; MAX_SCOPES],
}

#[repr(C)]
#[derive(Default)]
struct Counters {
    version: u32,
    bytes: u32,
    scope_valid: u32,
    audit_only: u32,
    generation: u64,
    last_sequence: u64,
    dropped: u64,
    evicted: u64,
    completed: [u64; COUNT],
}

#[repr(C)]
struct ReadRequest {
    header: Header,
    reserved: u32,
    generation: u64,
    after_sequence: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Event {
    sequence: u64,
    completed_at_100ns: u64,
    requestor_pid: u64,
    requestor_created_100ns: u64,
    operation: u32,
    flags: u32,
    volume_serial: u64,
    file_id: [u8; 16],
}

#[repr(C)]
#[derive(Default)]
struct Batch {
    version: u32,
    bytes: u32,
    count: u32,
    reserved: u32,
    generation: u64,
    first_available: u64,
    last_sequence: u64,
    events: [Event; BATCH_CAPACITY],
}

impl Batch {
    fn validate(
        &self,
        request: &ReadRequest,
        minimum_sequence: u64,
        scopes: usize,
    ) -> io::Result<&[Event]> {
        if self.version != VERSION
            || self.bytes as usize != size_of::<Self>()
            || self.reserved != 0
            || self.generation != request.generation
            || self.last_sequence < minimum_sequence.max(request.after_sequence)
            || self.last_sequence == u64::MAX
            || self.first_available != self.last_sequence.saturating_sub(RING_CAPACITY) + 1
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let first = (request.after_sequence + 1).max(self.first_available);
        let count = (self.last_sequence + 1 - first).min(BATCH_CAPACITY as u64);
        if u64::from(self.count) != count {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let events = &self.events[..self.count as usize];
        for (index, event) in events.iter().enumerate() {
            if !event.valid_scope_flags(scopes)
                || event.sequence != first + index as u64
                || (event.requestor_pid == 0) != (event.requestor_created_100ns == 0)
                || (event.volume_serial == 0) != (event.file_id == [0; 16])
                || (index > 0 && event.completed_at_100ns < events[index - 1].completed_at_100ns)
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(events)
    }
}

impl Event {
    fn source(self) -> usize {
        ((self.flags >> 8) & 0xff) as usize
    }

    fn destination(self) -> usize {
        ((self.flags >> 16) & 0xff) as usize
    }

    fn valid_scope_flags(self, scopes: usize) -> bool {
        if scopes == 0 {
            return match self.operation {
                0 => matches!(self.flags, 0 | 2 | 4),
                3 => matches!(self.flags, 0 | 1),
                1 | 2 | 4 | 5 => self.flags == 0,
                _ => false,
            };
        }
        let (source, destination) = (self.source(), self.destination());
        if self.flags >> 24 != 0 || source > scopes || destination > scopes {
            return false;
        }
        match (self.operation, self.flags & 0xff) {
            (0, 0 | 2 | 4) | (1 | 2 | 4 | 5, 0) => source > 0 && destination == 0,
            (3, 0) => source > 0 && source == destination,
            (3, 1) => source > 0 && destination == 0,
            (3, 8) => source == 0 && destination > 0,
            (3, 16) => source > 0 && destination > 0 && source != destination,
            _ => false,
        }
    }
}

#[derive(Debug)]
pub struct AuditSample {
    pub completed: [u64; COUNT],
    pub observed_records: u64,
    pub records_with_requestor: u64,
    pub records_with_file_id: u64,
    pub dropped: u64,
    pub evicted: u64,
    pub reader_missed: u64,
}

pub struct AuditScope<'a> {
    pub path: &'a Path,
    pub recursive: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ScopeSample {
    pub observed_operations: [u64; COUNT],
    pub records_with_requestor: u64,
    pub records_with_file_id: u64,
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
        || (response.scope_valid == 1 && response.generation == 0)
        || response.last_sequence == u64::MAX
        || response.evicted != response.last_sequence.saturating_sub(RING_CAPACITY)
        || response
            .completed
            .iter()
            .try_fold(0_u64, |sum, count| sum.checked_add(*count))
            != Some(response.last_sequence)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(response)
}

fn read_batch(port: &OwnedHandle, request: &ReadRequest) -> io::Result<Batch> {
    let mut response = Batch::default();
    let mut returned = 0;
    // SAFETY: the initialized, fixed-size C buffers live through this synchronous call.
    result(unsafe {
        FilterSendMessage(
            port.as_raw_handle(),
            (request as *const ReadRequest).cast(),
            request.header.bytes,
            (&raw mut response).cast(),
            size_of::<Batch>() as u32,
            &mut returned,
        )
    })?;
    if returned as usize != size_of::<Batch>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(response)
}

fn collect(
    port: &OwnedHandle,
    snapshot: Counters,
    scopes: &mut [ScopeSample],
) -> io::Result<AuditSample> {
    let mut sample = AuditSample {
        completed: snapshot.completed,
        observed_records: 0,
        records_with_requestor: 0,
        records_with_file_id: 0,
        dropped: snapshot.dropped,
        evicted: snapshot.evicted,
        reader_missed: 0,
    };
    let mut request = ReadRequest {
        header: Header::new::<ReadRequest>(5),
        reserved: 0,
        generation: snapshot.generation,
        after_sequence: snapshot.evicted,
    };
    let mut minimum_sequence = snapshot.last_sequence;
    for _ in 0..RING_CAPACITY / BATCH_CAPACITY as u64 {
        if request.after_sequence >= snapshot.last_sequence {
            break;
        }
        let batch = read_batch(port, &request)?;
        for event in batch.validate(&request, minimum_sequence, scopes.len())? {
            if event.sequence > snapshot.last_sequence {
                break;
            }
            sample.observed_records += 1;
            sample.records_with_requestor += u64::from(event.requestor_pid != 0);
            sample.records_with_file_id += u64::from(event.volume_serial != 0);
            if !scopes.is_empty() {
                let owner = if event.source() == 0 {
                    event.destination()
                } else {
                    event.source()
                };
                let scope = &mut scopes[owner - 1];
                scope.observed_operations[event.operation as usize] += 1;
                scope.records_with_requestor += u64::from(event.requestor_pid != 0);
                scope.records_with_file_id += u64::from(event.volume_serial != 0);
            }
        }
        minimum_sequence = batch.last_sequence;
        request.after_sequence = (request.after_sequence + u64::from(batch.count))
            .max(batch.first_available - 1 + u64::from(batch.count));
    }
    sample.reader_missed = snapshot.last_sequence - snapshot.evicted - sample.observed_records;
    Ok(sample)
}

fn connect() -> io::Result<OwnedHandle> {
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
    Ok(unsafe { OwnedHandle::from_raw_handle(port) })
}

fn sample_message<T>(request: &T, scopes: &mut [ScopeSample]) -> io::Result<AuditSample> {
    let port = connect()?;
    let mut returned = 0;
    // SAFETY: the callers supply initialized C wire structures without padding.
    // Both the request and port remain live until the synchronous call returns.
    result(unsafe {
        FilterSendMessage(
            port.as_raw_handle(),
            (request as *const T).cast(),
            size_of::<T>() as u32,
            null_mut(),
            0,
            &mut returned,
        )
    })?;
    if returned != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    std::thread::sleep(Duration::from_millis(600));
    let after = read(&port)?;
    if after.scope_valid != 1 {
        return Err(io::ErrorKind::TimedOut.into());
    }
    collect(&port, after, scopes)
}

/// Fortress calls this synchronous operation in a deadline-bounded child process.
pub fn sample(root: &Path) -> io::Result<AuditSample> {
    crate::vault::ensure_local(root)?;
    let directory = Directory::open(root)?;
    let name = directory.nt_name()?;
    let mut scope = Scope {
        header: Header::new::<Scope>(2),
        lifetime: 3,
        path_chars: name.len() as u16,
        path: [0; SCOPE_CHARS],
        reserved: 0,
    };
    scope.path[..name.len()].copy_from_slice(&name);
    sample_message(&scope, &mut [])
}

/// Pins the roots and their ancestors through the sample so a configured path
/// cannot be replaced with a different directory during the window.
pub fn sample_scopes(scopes: &[AuditScope<'_>]) -> io::Result<(AuditSample, Vec<ScopeSample>)> {
    if scopes.is_empty() || scopes.len() > MAX_SCOPES {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut request = ScopeSet {
        header: Header::new::<ScopeSet>(6),
        lifetime: 3,
        count: scopes.len() as u32,
        roots: std::array::from_fn(|_| ScopeRoot {
            path_chars: 0,
            flags: 0,
            path: [0; SCOPE_CHARS],
        }),
    };
    let mut pinned = Vec::with_capacity(scopes.len());
    for (scope, root) in scopes.iter().zip(&mut request.roots) {
        crate::vault::ensure_local(scope.path)?;
        let directory = Directory::open(scope.path)?;
        let name = directory.nt_name()?;
        root.path_chars = name.len() as u16;
        root.flags = u16::from(scope.recursive);
        root.path[..name.len()].copy_from_slice(&name);
        pinned.push(directory);
    }
    let mut samples = vec![ScopeSample::default(); scopes.len()];
    let total = sample_message(&request, &mut samples)?;
    Ok((total, samples))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_layout_matches_the_driver_header() {
        assert_eq!(size_of::<Header>(), 12);
        assert_eq!(size_of::<Scope>(), 1044);
        assert_eq!(size_of::<ScopeRoot>(), 1028);
        assert_eq!(size_of::<ScopeSet>(), 16468);
        assert_eq!(std::mem::offset_of!(Scope, path), 18);
        assert_eq!(size_of::<Counters>(), 96);
        assert_eq!(size_of::<ReadRequest>(), 32);
        assert_eq!(size_of::<Event>(), 64);
        assert_eq!(std::mem::offset_of!(Event, volume_serial), 40);
        assert_eq!(size_of::<Batch>(), 1064);
        assert_eq!(
            result(0x80070002_u32 as i32).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn batch_validation_accounts_for_eviction_and_requires_consistent_records() {
        let request = ReadRequest {
            header: Header::new::<ReadRequest>(5),
            reserved: 0,
            generation: 4,
            after_sequence: 1,
        };
        let mut batch = Batch {
            version: VERSION,
            bytes: size_of::<Batch>() as u32,
            count: BATCH_CAPACITY as u32,
            generation: 4,
            first_available: 3,
            last_sequence: 130,
            ..Batch::default()
        };
        for (index, event) in batch.events.iter_mut().enumerate() {
            event.sequence = 3 + index as u64;
        }
        assert_eq!(
            batch.validate(&request, 129, 0).unwrap().len(),
            BATCH_CAPACITY
        );
        batch.events[0].requestor_pid = 123;
        assert!(batch.validate(&request, 129, 0).is_err());
        batch.events[0].requestor_created_100ns = 1;
        batch.events[1].flags = 1;
        assert!(batch.validate(&request, 129, 0).is_err());
        batch.events[1].operation = 3;
        assert!(batch.validate(&request, 131, 0).is_err());
        batch.events[1].volume_serial = 7;
        assert!(batch.validate(&request, 130, 0).is_err());
        batch.events[1].file_id[0] = 1;
        assert!(batch.validate(&request, 130, 0).is_ok());
        batch.events[1].sequence += 1;
        assert!(batch.validate(&request, 130, 0).is_err());
    }

    #[test]
    fn root_set_tags_distinguish_rename_move_in_and_move_between() {
        let flags =
            |kind: u32, source: u32, destination: u32| kind | (source << 8) | (destination << 16);
        let rename = |flags| Event {
            operation: 3,
            flags,
            ..Event::default()
        };
        assert!(rename(flags(0, 1, 1)).valid_scope_flags(2));
        assert!(rename(flags(8, 0, 2)).valid_scope_flags(2));
        assert!(rename(flags(16, 1, 2)).valid_scope_flags(2));
        assert!(!rename(flags(16, 2, 2)).valid_scope_flags(2));
        assert!(!rename(flags(8, 0, 3)).valid_scope_flags(2));
        assert!(!rename(flags(16, 1, 2)).valid_scope_flags(0));
    }
}
