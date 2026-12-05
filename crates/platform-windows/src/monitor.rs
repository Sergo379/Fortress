use std::cell::UnsafeCell;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::slice;
use std::time::{Duration, Instant};

use fortress_core::{
    DirectoryConfig, DirectoryId, DirectoryMonitor, Error, FileChange, FileEvent, MessageCode,
    MonitorUpdate, RelativePath,
};
use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, ERROR_NOTIFY_ENUM_DIR, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_DIR_NAME,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, ReadDirectoryChangesW,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};

const BUFFER_WORDS: usize = 4 * 1024;
const BUFFER_BYTES: usize = BUFFER_WORDS * size_of::<u32>();
const RECORD_HEADER_BYTES: usize = 12;

// Windows may write to this allocation between submission and completion. The heap
// addresses stay stable when the monitor moves, and Rust reads them only after completion.
struct ReadMemory {
    buffer: UnsafeCell<[u32; BUFFER_WORDS]>,
    overlapped: UnsafeCell<OVERLAPPED>,
}

pub(super) struct WindowsMonitor {
    directory: OwnedHandle,
    completion: OwnedHandle,
    memory: Box<ReadMemory>,
    directory_id: DirectoryId,
    recursive: bool,
    pending: bool,
    updates: VecDeque<MonitorUpdate>,
}

impl WindowsMonitor {
    pub(super) fn open(config: &DirectoryConfig) -> Result<Self, Error> {
        if !config.root.is_absolute() {
            return Err(Error::new(MessageCode::ConfigInvalidRoot));
        }
        let mut path: Vec<_> = config.root.as_os_str().encode_wide().collect();
        if path.contains(&0) {
            return Err(Error::new(MessageCode::ConfigInvalidRoot));
        }
        path.push(0);

        // SAFETY: path is a live, NUL-terminated UTF-16 string. Optional pointers are null.
        let directory = unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                null_mut(),
            )
        };
        if directory == INVALID_HANDLE_VALUE {
            return Err(Error::io(
                MessageCode::MonitorOpenFailed,
                io::Error::last_os_error(),
            ));
        }
        // SAFETY: CreateFileW transferred ownership of a handle on success.
        let directory = unsafe { OwnedHandle::from_raw_handle(directory) };

        // SAFETY: both optional pointers are null. The event is manual-reset and initially clear.
        let completion = unsafe { CreateEventW(null(), 1, 0, null()) };
        if completion.is_null() {
            return Err(Error::io(
                MessageCode::MonitorOpenFailed,
                io::Error::last_os_error(),
            ));
        }
        // SAFETY: CreateEventW transferred ownership of a handle on success.
        let completion = unsafe { OwnedHandle::from_raw_handle(completion) };

        let mut monitor = Self {
            directory,
            completion,
            memory: Box::new(ReadMemory {
                buffer: UnsafeCell::new([0; BUFFER_WORDS]),
                overlapped: UnsafeCell::new(OVERLAPPED::default()),
            }),
            directory_id: config.id,
            recursive: config.recursive,
            pending: false,
            updates: VecDeque::new(),
        };
        monitor.arm()?;
        Ok(monitor)
    }

    fn arm(&mut self) -> Result<(), Error> {
        debug_assert!(!self.pending);
        let overlapped = OVERLAPPED {
            hEvent: self.completion.as_raw_handle(),
            ..Default::default()
        };
        // SAFETY: no request owns these locations at this point. The DWORD-aligned
        // buffer, OVERLAPPED and both handles live until the operation finishes.
        let result = unsafe {
            self.memory.overlapped.get().write(overlapped);
            ReadDirectoryChangesW(
                self.directory.as_raw_handle(),
                self.memory.buffer.get().cast(),
                BUFFER_BYTES as u32,
                self.recursive.into(),
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_DIR_NAME
                    | FILE_NOTIFY_CHANGE_LAST_WRITE
                    | FILE_NOTIFY_CHANGE_SIZE,
                null_mut(),
                self.memory.overlapped.get(),
                None,
            )
        };
        if result == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(Error::io(MessageCode::MonitorReadFailed, error));
            }
        }
        self.pending = true;
        Ok(())
    }

    fn collect(&mut self) -> Result<(), Error> {
        debug_assert!(self.pending);
        let mut bytes = 0;
        // SAFETY: the manual-reset event signaled completion of our sole request.
        // The OVERLAPPED and directory are those used for that request.
        let result = unsafe {
            GetOverlappedResult(
                self.directory.as_raw_handle(),
                self.memory.overlapped.get(),
                &mut bytes,
                1,
            )
        };
        self.pending = false;
        if result == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_NOTIFY_ENUM_DIR as i32) {
                return Err(Error::io(MessageCode::MonitorReadFailed, error));
            }
            self.updates
                .push_back(MonitorUpdate::RescanRequired(self.directory_id));
            return Ok(());
        }

        let bytes = bytes as usize;
        if bytes == 0 || bytes > BUFFER_BYTES {
            self.updates
                .push_back(MonitorUpdate::RescanRequired(self.directory_id));
            return Ok(());
        }
        // SAFETY: the completed operation no longer writes to the buffer. The byte
        // count is bounded by the allocation and the slice ends before the next arm.
        let buffer = unsafe { slice::from_raw_parts(self.memory.buffer.get().cast::<u8>(), bytes) };
        self.updates = decode_batch(buffer, self.directory_id);
        Ok(())
    }
}

impl DirectoryMonitor for WindowsMonitor {
    fn next(&mut self, timeout: Option<Duration>) -> Result<Option<MonitorUpdate>, Error> {
        let started = Instant::now();
        loop {
            if let Some(update) = self.updates.pop_front() {
                return Ok(Some(update));
            }
            if !self.pending {
                self.arm()?;
            }
            let wait_ms = timeout.map_or(INFINITE, |duration| {
                duration
                    .saturating_sub(started.elapsed())
                    .as_nanos()
                    .div_ceil(1_000_000)
                    .min(u128::from(INFINITE - 1)) as u32
            });
            // SAFETY: completion remains alive for the duration of this wait.
            match unsafe { WaitForSingleObject(self.completion.as_raw_handle(), wait_ms) } {
                WAIT_OBJECT_0 => {
                    self.collect()?;
                    self.arm()?;
                }
                WAIT_TIMEOUT => {
                    if timeout.is_some_and(|duration| started.elapsed() >= duration) {
                        return Ok(None);
                    }
                }
                _ => {
                    return Err(Error::io(
                        MessageCode::MonitorReadFailed,
                        io::Error::last_os_error(),
                    ));
                }
            }
        }
    }
}

impl Drop for WindowsMonitor {
    fn drop(&mut self) {
        if self.pending {
            let mut bytes = 0;
            // SAFETY: this is the sole pending request, with a valid manual-reset
            // event and live storage. CancelIoEx only requests cancellation. Waiting
            // for completion keeps the allocation and both handles alive until Windows
            // releases them, including a request that completed before cancellation.
            unsafe {
                CancelIoEx(self.directory.as_raw_handle(), self.memory.overlapped.get());
                GetOverlappedResult(
                    self.directory.as_raw_handle(),
                    self.memory.overlapped.get(),
                    &mut bytes,
                    1,
                );
            }
        }
    }
}

fn decode_batch(mut buffer: &[u8], directory_id: DirectoryId) -> VecDeque<MonitorUpdate> {
    let mut updates = VecDeque::new();
    let mut rename_from = None;
    let rescan = MonitorUpdate::RescanRequired(directory_id);

    loop {
        let Some((next, action, path)) = decode_record(buffer) else {
            return VecDeque::from([rescan]);
        };
        if action != FILE_ACTION_RENAMED_NEW_NAME && rename_from.take().is_some() {
            updates.push_back(rescan.clone());
        }
        let change = match action {
            FILE_ACTION_ADDED => Some(FileChange::Created(path)),
            FILE_ACTION_MODIFIED => Some(FileChange::Modified(path)),
            FILE_ACTION_REMOVED => Some(FileChange::Removed(path)),
            FILE_ACTION_RENAMED_OLD_NAME => {
                rename_from = Some(path);
                None
            }
            FILE_ACTION_RENAMED_NEW_NAME => match rename_from.take() {
                Some(from) => Some(FileChange::Renamed { from, to: path }),
                None => {
                    updates.push_back(rescan.clone());
                    None
                }
            },
            _ => return VecDeque::from([rescan]),
        };
        if let Some(change) = change {
            updates.push_back(MonitorUpdate::File(FileEvent::observed(
                directory_id,
                change,
            )));
        }
        if next == 0 {
            break;
        }
        buffer = &buffer[next..];
    }
    if rename_from.is_some() {
        updates.push_back(rescan);
    }
    updates
}

fn decode_record(buffer: &[u8]) -> Option<(usize, u32, RelativePath)> {
    let next = u32::from_le_bytes(buffer.get(..4)?.try_into().ok()?) as usize;
    let action = u32::from_le_bytes(buffer.get(4..8)?.try_into().ok()?);
    let name_bytes = u32::from_le_bytes(buffer.get(8..12)?.try_into().ok()?) as usize;
    let name_end = RECORD_HEADER_BYTES.checked_add(name_bytes)?;
    if next != 0 && (!next.is_multiple_of(4) || next < name_end || next >= buffer.len()) {
        return None;
    }
    let (code_units, trailing) = buffer.get(RECORD_HEADER_BYTES..name_end)?.as_chunks::<2>();
    if !trailing.is_empty() {
        return None;
    }
    let name: Vec<_> = code_units.iter().copied().map(u16::from_le_bytes).collect();
    if name.contains(&0) {
        return None;
    }
    let path = RelativePath::new(OsString::from_wide(&name).into()).ok()?;
    Some((next, action, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(next: u32, action: u32, name: u16) -> Vec<u8> {
        [
            next.to_le_bytes(),
            action.to_le_bytes(),
            2_u32.to_le_bytes(),
            [name.to_le_bytes()[0], name.to_le_bytes()[1], 0, 0],
        ]
        .concat()
    }

    #[test]
    fn truncated_and_unpaired_records_request_a_rescan() {
        let id = DirectoryId::new();
        for buffer in [
            vec![0; 7],
            record(16, FILE_ACTION_ADDED, u16::from(b'a')),
            record(0, FILE_ACTION_RENAMED_OLD_NAME, u16::from(b'a')),
            record(0, FILE_ACTION_RENAMED_NEW_NAME, u16::from(b'b')),
        ] {
            assert_eq!(
                decode_batch(&buffer, id),
                [MonitorUpdate::RescanRequired(id)]
            );
        }
    }

    #[test]
    fn paired_names_make_one_rename() {
        let mut batch = record(16, FILE_ACTION_RENAMED_OLD_NAME, u16::from(b'a'));
        batch.extend(record(0, FILE_ACTION_RENAMED_NEW_NAME, u16::from(b'b')));
        let updates = decode_batch(&batch, DirectoryId::new());
        assert_eq!(updates.len(), 1);
        match &updates[0] {
            MonitorUpdate::File(event) => assert_eq!(
                event.change,
                FileChange::Renamed {
                    from: RelativePath::new("a".into()).unwrap(),
                    to: RelativePath::new("b".into()).unwrap(),
                }
            ),
            update => panic!("unexpected update: {update:?}"),
        }
    }
}
