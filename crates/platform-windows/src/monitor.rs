use std::cell::UnsafeCell;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::slice;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fortress_core::{
    DirectoryConfig, DirectoryId, DirectoryMonitor, Error, EventSource, FileChange, FileEvent,
    FileVersion, MessageCode, MonitorGap, MonitorUpdate, ObjectKind, RelativePath,
};
use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, ERROR_NOTIFY_ENUM_DIR, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_DIR_NAME,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SECURITY,
    FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_EXTENDED_INFORMATION, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, ReadDirectoryChangesExW,
    ReadDirectoryNotifyExtendedInformation,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::WaitForMultipleObjects;

use crate::native::{Reconcile, Stop, event, is_link, path_starts_with, wait_millis};

const BUFFER_WORDS: usize = 2048;
const BUFFER_BYTES: usize = BUFFER_WORDS * size_of::<u64>();
const HEADER_BYTES: usize = std::mem::offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, FileName);
const ATTR_OFFSET: usize = std::mem::offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, FileAttributes);
const SIZE_OFFSET: usize = std::mem::offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, FileSize);
const MODIFIED_OFFSET: usize =
    std::mem::offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, LastModificationTime);
const FILE_ID_OFFSET: usize = std::mem::offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, FileId);
const CREATION_OFFSET: usize = std::mem::offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, CreationTime);
const CHANGE_OFFSET: usize = std::mem::offset_of!(FILE_NOTIFY_EXTENDED_INFORMATION, LastChangeTime);

// Windows writes to stable heap storage until completion. Rust only reads it after completion.
struct ReadMemory {
    buffer: UnsafeCell<[u64; BUFFER_WORDS]>,
    overlapped: UnsafeCell<OVERLAPPED>,
}

struct Watch {
    directory: OwnedHandle,
    completion: OwnedHandle,
    memory: Box<ReadMemory>,
    id: DirectoryId,
    recursive: bool,
    filter: u32,
    pending: bool,
}

impl Watch {
    fn open(path: &Path, id: DirectoryId, recursive: bool, filter: u32) -> Result<Self, Error> {
        let metadata = std::fs::symlink_metadata(path).map_err(open_error)?;
        if is_link(&metadata) || !metadata.is_dir() {
            return Err(Error::new(MessageCode::ConfigInvalidRoot));
        }
        let mut wide: Vec<_> = path.as_os_str().encode_wide().collect();
        if !path.is_absolute() || wide.contains(&0) {
            return Err(Error::new(MessageCode::ConfigInvalidRoot));
        }
        wide.push(0);
        // SAFETY: wide is NUL-terminated and optional pointers are null.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(open_error(io::Error::last_os_error()));
        }
        // SAFETY: CreateFileW transferred one valid handle.
        let directory = unsafe { OwnedHandle::from_raw_handle(handle) };
        let mut watch = Self {
            directory,
            completion: event().map_err(open_error)?,
            memory: Box::new(ReadMemory {
                buffer: UnsafeCell::new([0; BUFFER_WORDS]),
                overlapped: UnsafeCell::new(OVERLAPPED::default()),
            }),
            id,
            recursive,
            filter,
            pending: false,
        };
        watch.arm()?;
        Ok(watch)
    }

    fn arm(&mut self) -> Result<(), Error> {
        debug_assert!(!self.pending);
        // SAFETY: both allocations and handles live until GetOverlappedResult finishes.
        let result = unsafe {
            self.memory.overlapped.get().write(OVERLAPPED {
                hEvent: self.completion.as_raw_handle(),
                ..Default::default()
            });
            ReadDirectoryChangesExW(
                self.directory.as_raw_handle(),
                self.memory.buffer.get().cast(),
                BUFFER_BYTES as u32,
                self.recursive.into(),
                self.filter,
                null_mut(),
                self.memory.overlapped.get(),
                None,
                ReadDirectoryNotifyExtendedInformation,
            )
        };
        if result == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(read_error(error));
            }
        }
        self.pending = true;
        Ok(())
    }

    fn collect(&mut self) -> Result<VecDeque<MonitorUpdate>, Error> {
        let mut bytes = 0;
        // SAFETY: this uses the sole submitted OVERLAPPED and the event has completed.
        let result = unsafe {
            GetOverlappedResult(
                self.directory.as_raw_handle(),
                self.memory.overlapped.get(),
                &mut bytes,
                1,
            )
        };
        self.pending = false;
        let gap = if result == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_NOTIFY_ENUM_DIR as i32) {
                return Err(read_error(error));
            }
            Some(MonitorGap::KernelOverflow)
        } else if bytes == 0 {
            Some(MonitorGap::KernelOverflow)
        } else if bytes as usize > BUFFER_BYTES {
            Some(MonitorGap::MalformedBatch)
        } else {
            None
        };
        let updates = if let Some(cause) = gap {
            VecDeque::from([MonitorUpdate::RescanRequired(self.id, cause)])
        } else {
            // SAFETY: I/O completed and the byte length fits the initialized allocation.
            let buffer = unsafe {
                slice::from_raw_parts(self.memory.buffer.get().cast::<u8>(), bytes as usize)
            };
            decode_batch(buffer, self.id)
        };
        self.arm()?;
        Ok(updates)
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        if self.pending {
            let mut bytes = 0;
            // SAFETY: cancellation is asynchronous. Wait before releasing all associated storage.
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

pub(super) struct WindowsMonitor {
    watch: Watch,
    parent: Option<Watch>,
    root: PathBuf,
    stop: Stop,
    reconcile: Option<Reconcile>,
    updates: VecDeque<MonitorUpdate>,
}

impl WindowsMonitor {
    pub(super) fn open(config: &DirectoryConfig) -> Result<Self, Error> {
        Self::open_interruptible(config, Stop::new().map_err(open_error)?, None)
    }

    pub(super) fn open_interruptible(
        config: &DirectoryConfig,
        stop: Stop,
        reconcile: Option<Reconcile>,
    ) -> Result<Self, Error> {
        let watch = Watch::open(
            &config.root,
            config.id,
            config.recursive,
            FILE_NOTIFY_CHANGE_FILE_NAME
                | FILE_NOTIFY_CHANGE_DIR_NAME
                | FILE_NOTIFY_CHANGE_LAST_WRITE
                | FILE_NOTIFY_CHANGE_SIZE,
        )?;
        let parent = config.root.parent().and_then(|path| {
            Watch::open(
                path,
                config.id,
                false,
                FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_SECURITY,
            )
            .ok()
        });
        Ok(Self {
            watch,
            parent,
            root: config.root.clone(),
            stop,
            reconcile,
            updates: VecDeque::new(),
        })
    }
}

impl DirectoryMonitor for WindowsMonitor {
    fn next(&mut self, timeout: Option<Duration>) -> Result<Option<MonitorUpdate>, Error> {
        let started = Instant::now();
        loop {
            if let Some(update) = self.updates.pop_front() {
                return Ok(Some(update));
            }
            let mut handles = [
                self.stop.handle(),
                self.watch.completion.as_raw_handle(),
                null_mut(),
                null_mut(),
            ];
            let mut count = match &self.parent {
                Some(parent) => {
                    handles[2] = parent.completion.as_raw_handle();
                    3
                }
                None => 2,
            };
            if let Some(signal) = &self.reconcile {
                handles.copy_within(1..count, 2);
                handles[1] = signal.handle();
                count += 1;
            }
            let file_ready = WAIT_OBJECT_0 + 1 + u32::from(self.reconcile.is_some());
            let millis =
                wait_millis(timeout.map(|duration| duration.saturating_sub(started.elapsed())));
            // SAFETY: all listed handles remain open while waiting.
            match unsafe { WaitForMultipleObjects(count as u32, handles.as_ptr(), 0, millis) } {
                WAIT_OBJECT_0 => return Ok(None),
                value if value == WAIT_OBJECT_0 + 1 && self.reconcile.is_some() => {
                    return Ok(Some(MonitorUpdate::RescanRequired(
                        self.watch.id,
                        MonitorGap::AuditTelemetryLost,
                    )));
                }
                value if value == file_ready => self.updates = self.watch.collect()?,
                value if value == file_ready + 1 => {
                    let parent = self
                        .parent
                        .as_mut()
                        .expect("the last handle is the parent watch");
                    let updates = parent.collect()?;
                    if updates
                        .iter()
                        .any(|update| root_changed(update, &self.root))
                    {
                        return Err(read_error(io::Error::new(
                            io::ErrorKind::NotFound,
                            "watched root moved or became inaccessible",
                        )));
                    }
                }
                WAIT_TIMEOUT => return Ok(None),
                _ => return Err(read_error(io::Error::last_os_error())),
            }
        }
    }
}

fn root_changed(update: &MonitorUpdate, root: &Path) -> bool {
    let Some(name) = root.file_name().map(Path::new) else {
        return false;
    };
    match update {
        MonitorUpdate::File(event) => match &event.change {
            FileChange::Removed(path) | FileChange::Renamed { from: path, .. } => {
                path_starts_with(path.as_path(), name)
            }
            FileChange::Modified(path) => {
                path_starts_with(path.as_path(), name) && !accessible(root)
            }
            _ => false,
        },
        MonitorUpdate::RescanRequired(..) => !accessible(root),
    }
}

fn accessible(root: &Path) -> bool {
    std::fs::symlink_metadata(root).is_ok_and(|metadata| metadata.is_dir() && !is_link(&metadata))
        && std::fs::read_dir(root).is_ok()
}

fn open_error(error: io::Error) -> Error {
    Error::io(MessageCode::MonitorOpenFailed, error)
}
fn read_error(error: io::Error) -> Error {
    Error::io(MessageCode::MonitorReadFailed, error)
}

fn decode_batch(mut buffer: &[u8], directory_id: DirectoryId) -> VecDeque<MonitorUpdate> {
    let mut updates = VecDeque::new();
    let mut from = None;
    let rescan = MonitorUpdate::RescanRequired(directory_id, MonitorGap::UnpairedRename);
    let malformed = MonitorUpdate::RescanRequired(directory_id, MonitorGap::MalformedBatch);

    loop {
        let Some(record) = Record::decode(buffer) else {
            return VecDeque::from([malformed]);
        };
        let Record {
            next,
            action,
            path,
            attributes,
            size,
            modified_at,
            version,
        } = record;
        if action != FILE_ACTION_RENAMED_NEW_NAME && from.take().is_some() {
            updates.push_back(rescan.clone());
        }
        let change = match action {
            FILE_ACTION_ADDED => Some(FileChange::Created(path)),
            FILE_ACTION_MODIFIED => Some(FileChange::Modified(path)),
            FILE_ACTION_REMOVED => Some(FileChange::Removed(path)),
            FILE_ACTION_RENAMED_OLD_NAME => {
                from = Some((path, version));
                None
            }
            FILE_ACTION_RENAMED_NEW_NAME => match from.take() {
                Some((from, prior))
                    if prior.zip(version).is_none_or(|(a, b)| {
                        a.file_id == b.file_id && a.creation_token == b.creation_token
                    }) =>
                {
                    Some(FileChange::Renamed { from, to: path })
                }
                _ => {
                    updates.push_back(rescan.clone());
                    None
                }
            },
            _ => return VecDeque::from([malformed]),
        };
        if let Some(change) = change {
            let mut event = FileEvent::observed(directory_id, change);
            event.source = EventSource::WindowsDirectoryChanges;
            event.is_link = attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
            event.object = if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                ObjectKind::Directory
            } else if attributes != 0 && !event.is_link {
                ObjectKind::File
            } else {
                ObjectKind::Unknown
            };
            event.file_size = size.filter(|_| event.object == ObjectKind::File);
            event.modified_at = modified_at;
            event.version = version.filter(|_| event.object == ObjectKind::File);
            updates.push_back(MonitorUpdate::File(event));
        }
        if next == 0 {
            break;
        }
        buffer = &buffer[next..];
    }
    if from.is_some() {
        updates.push_back(rescan);
    }
    updates
}

struct Record {
    next: usize,
    action: u32,
    path: RelativePath,
    attributes: u32,
    size: Option<u64>,
    modified_at: Option<SystemTime>,
    version: Option<FileVersion>,
}

impl Record {
    fn decode(buffer: &[u8]) -> Option<Self> {
        fn number(buffer: &[u8], offset: usize) -> Option<u32> {
            Some(u32::from_le_bytes(
                buffer.get(offset..offset + 4)?.try_into().ok()?,
            ))
        }
        let next = number(buffer, 0)? as usize;
        let name_end = HEADER_BYTES.checked_add(number(buffer, HEADER_BYTES - 4)? as usize)?;
        if next != 0 && (!next.is_multiple_of(4) || next < name_end || next >= buffer.len()) {
            return None;
        }
        let (units, rest) = buffer.get(HEADER_BYTES..name_end)?.as_chunks::<2>();
        let name: Vec<_> = units.iter().copied().map(u16::from_le_bytes).collect();
        if !rest.is_empty() || name.contains(&0) {
            return None;
        }
        let wide = |offset| buffer.get(offset..offset + 8)?.try_into().ok();
        let file_id = u64::from_le_bytes(wide(FILE_ID_OFFSET)?);
        let creation_token = i64::from_le_bytes(wide(CREATION_OFFSET)?);
        let change_token = i64::from_le_bytes(wide(CHANGE_OFFSET)?);
        Some(Self {
            next,
            action: number(buffer, 4)?,
            path: RelativePath::new(OsString::from_wide(&name).into()).ok()?,
            attributes: number(buffer, ATTR_OFFSET)?,
            size: u64::try_from(i64::from_le_bytes(
                buffer.get(SIZE_OFFSET..SIZE_OFFSET + 8)?.try_into().ok()?,
            ))
            .ok(),
            modified_at: file_time(u64::from_le_bytes(
                buffer
                    .get(MODIFIED_OFFSET..MODIFIED_OFFSET + 8)?
                    .try_into()
                    .ok()?,
            )),
            version: (file_id != 0 && creation_token > 0 && change_token > 0).then_some(
                FileVersion {
                    file_id,
                    creation_token,
                    change_token,
                },
            ),
        })
    }
}

fn file_time(ticks: u64) -> Option<SystemTime> {
    const UNIX_TICKS: u64 = 116_444_736_000_000_000;
    if ticks == 0 {
        return None;
    }
    let ticks_from_epoch = ticks.abs_diff(UNIX_TICKS);
    let delta = Duration::new(
        ticks_from_epoch / 10_000_000,
        (ticks_from_epoch % 10_000_000) as u32 * 100,
    );
    if ticks >= UNIX_TICKS {
        UNIX_EPOCH.checked_add(delta)
    } else {
        UNIX_EPOCH.checked_sub(delta)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(next: u32, action: u32, name: u16) -> Vec<u8> {
        let mut bytes = vec![0; HEADER_BYTES + 4];
        bytes[..4].copy_from_slice(&next.to_le_bytes());
        bytes[4..8].copy_from_slice(&action.to_le_bytes());
        bytes[HEADER_BYTES - 4..HEADER_BYTES].copy_from_slice(&2_u32.to_le_bytes());
        bytes[HEADER_BYTES..HEADER_BYTES + 2].copy_from_slice(&name.to_le_bytes());
        bytes
    }

    #[test]
    fn truncated_and_unpaired_records_request_a_rescan() {
        let id = DirectoryId::new();
        for (index, buffer) in [
            vec![0; 7],
            record(
                (HEADER_BYTES + 4) as u32,
                FILE_ACTION_ADDED,
                u16::from(b'a'),
            ),
            record(0, FILE_ACTION_RENAMED_OLD_NAME, u16::from(b'a')),
            record(0, FILE_ACTION_RENAMED_NEW_NAME, u16::from(b'b')),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                decode_batch(&buffer, id),
                [MonitorUpdate::RescanRequired(
                    id,
                    if index < 2 {
                        MonitorGap::MalformedBatch
                    } else {
                        MonitorGap::UnpairedRename
                    }
                )]
            );
        }
    }

    #[test]
    fn paired_names_make_one_rename() {
        let mut batch = record(
            (HEADER_BYTES + 4) as u32,
            FILE_ACTION_RENAMED_OLD_NAME,
            u16::from(b'a'),
        );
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

    #[test]
    fn a_rename_with_two_known_file_ids_requires_the_same_object() {
        let encode = |next, action, name, file_id: u64, changed: i64| {
            let mut bytes = record(next, action, name);
            bytes[ATTR_OFFSET..ATTR_OFFSET + 4].copy_from_slice(&0x80_u32.to_le_bytes());
            bytes[FILE_ID_OFFSET..FILE_ID_OFFSET + 8].copy_from_slice(&file_id.to_le_bytes());
            bytes[CREATION_OFFSET..CREATION_OFFSET + 8].copy_from_slice(&1_i64.to_le_bytes());
            bytes[CHANGE_OFFSET..CHANGE_OFFSET + 8].copy_from_slice(&changed.to_le_bytes());
            bytes
        };
        let old = encode(
            (HEADER_BYTES + 4) as u32,
            FILE_ACTION_RENAMED_OLD_NAME,
            97,
            7,
            2,
        );
        let mut same = old.clone();
        same.extend(encode(0, FILE_ACTION_RENAMED_NEW_NAME, 98, 7, 3));
        let mut different = old;
        different.extend(encode(0, FILE_ACTION_RENAMED_NEW_NAME, 98, 8, 3));
        let id = DirectoryId::new();
        let actual = decode_batch(&same, id);
        assert!(
            matches!(&actual[0], MonitorUpdate::File(event) if event.version.is_some_and(|v| v.file_id == 7 && v.change_token == 3))
        );
        assert_eq!(
            decode_batch(&different, id),
            [MonitorUpdate::RescanRequired(
                id,
                MonitorGap::UnpairedRename
            )]
        );
    }
}
