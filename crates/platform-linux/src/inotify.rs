use std::collections::{HashMap, VecDeque};
use std::ffi::{CString, OsString};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use fortress_core::{
    DirectoryConfig, DirectoryId, DirectoryMonitor, Error, EventSource, FileChange, FileEvent,
    MessageCode, MonitorGap, MonitorUpdate, ObjectKind, RelativePath,
};

use crate::native::{Ready, Stop};

const MAX_WATCHES: usize = 4096;
const BUFFER_SIZE: usize = 16 * 1024;
const MASK: u32 = libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_MODIFY
    | libc::IN_CLOSE_WRITE
    | libc::IN_ATTRIB
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF
    | libc::IN_ONLYDIR;

pub(crate) struct Monitor {
    fd: File,
    paths: HashMap<i32, PathBuf>,
    root: PathBuf,
    id: DirectoryId,
    recursive: bool,
    stop: Stop,
    updates: VecDeque<MonitorUpdate>,
}

impl Monitor {
    pub(crate) fn open(config: &DirectoryConfig, stop: Stop) -> Result<Self, Error> {
        // SAFETY: on success inotify transfers one owned descriptor.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(open_error(io::Error::last_os_error()));
        }
        // SAFETY: inotify_init1 succeeded and no other object owns fd.
        let fd = unsafe { File::from_raw_fd(fd) };
        let mut watch = Self {
            fd,
            paths: HashMap::new(),
            root: config.root.clone(),
            id: config.id,
            recursive: config.recursive,
            stop,
            updates: VecDeque::new(),
        };
        watch.add_tree(Path::new("")).map_err(open_error)?;
        Ok(watch)
    }

    fn add_tree(&mut self, relative: &Path) -> io::Result<()> {
        let mut remaining = vec![relative.to_owned()];
        while let Some(relative) = remaining.pop() {
            if self.stop.wait(Some(Duration::ZERO))? {
                return Err(io::Error::other("watch setup cancelled"));
            }
            if self.paths.len() >= MAX_WATCHES {
                return Err(io::Error::other("inotify watch budget exhausted"));
            }
            let directory = match open_without_links(&self.root.join(&relative)) {
                Ok(directory) => directory,
                Err(error)
                    if !relative.as_os_str().is_empty()
                        && error.kind() == io::ErrorKind::NotFound =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            let handle_path = format!("/proc/self/fd/{}", directory.as_raw_fd());
            let c_path = CString::new(handle_path.as_str()).expect("numeric proc path");
            // SAFETY: self.fd is inotify, c_path is NUL-terminated and directory stays
            // open so the proc link identifies the no-follow directory opened above.
            let key =
                unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), c_path.as_ptr(), MASK) };
            if key < 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some(existing) = self.paths.get(&key) {
                if existing != &relative {
                    return Err(io::Error::other(
                        "directory inode has multiple watched paths",
                    ));
                }
                continue;
            }
            if self.recursive {
                for child in fs::read_dir(handle_path)? {
                    let child = child?;
                    if child.file_type()?.is_dir() {
                        if remaining.len() + self.paths.len() >= MAX_WATCHES {
                            return Err(io::Error::other("inotify watch budget exhausted"));
                        }
                        let child = relative.join(child.file_name());
                        if child.as_os_str().len() > 32_768 {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                        remaining.push(child);
                    }
                }
            }
            self.paths.insert(key, relative);
        }
        Ok(())
    }

    fn parse(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let Some(records) = decode(bytes) else {
            self.rescan(MonitorGap::MalformedBatch);
            return Ok(());
        };
        let mut moved_in = HashMap::new();
        for (index, record) in records.iter().enumerate() {
            if record.mask & libc::IN_MOVED_TO != 0 && record.cookie != 0 {
                moved_in.insert(record.cookie, index);
            }
        }
        let mut paired = vec![false; records.len()];
        for (index, record) in records.iter().enumerate() {
            if paired[index] {
                continue;
            }
            if record.mask & libc::IN_Q_OVERFLOW != 0 {
                self.rescan(MonitorGap::KernelOverflow);
                break;
            }
            let Some(base) = self.paths.get(&record.key).cloned() else {
                continue;
            };
            if record.mask
                & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF | libc::IN_UNMOUNT | libc::IN_IGNORED)
                != 0
                && base.as_os_str().is_empty()
            {
                return Err(read_error(io::Error::new(
                    io::ErrorKind::NotFound,
                    "watched root moved or vanished",
                )));
            }
            if record.mask & (libc::IN_DELETE_SELF | libc::IN_IGNORED) != 0 {
                self.paths.remove(&record.key);
                continue;
            }
            if record.name.is_empty() {
                if base.as_os_str().is_empty() && record.mask & libc::IN_ATTRIB != 0 {
                    open_without_links(&self.root).map_err(read_error)?;
                }
                continue;
            }
            let Some(path) = self.relative(&base, record.name) else {
                break;
            };
            let directory = record.mask & libc::IN_ISDIR != 0;
            let kind = if directory {
                ObjectKind::Directory
            } else {
                ObjectKind::Unknown
            };
            let change = if record.mask & libc::IN_MOVED_FROM != 0 {
                if let Some(&target) = moved_in.get(&record.cookie) {
                    let target_record = &records[target];
                    if let Some(base) = self.paths.get(&target_record.key).cloned() {
                        let Some(to) = self.relative(&base, target_record.name) else {
                            break;
                        };
                        paired[target] = true;
                        if directory {
                            self.rescan(MonitorGap::WatchTreeChanged);
                        }
                        FileChange::Renamed { from: path, to }
                    } else {
                        if directory {
                            self.rescan(MonitorGap::WatchTreeChanged);
                        }
                        FileChange::Removed(path)
                    }
                } else {
                    if directory {
                        self.rescan(MonitorGap::WatchTreeChanged);
                    }
                    FileChange::Removed(path)
                }
            } else if record.mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0 {
                if self.recursive && directory && self.add_tree(path.as_path()).is_err() {
                    self.rescan(MonitorGap::WatchTreeChanged);
                }
                FileChange::Created(path)
            } else if record.mask & libc::IN_DELETE != 0 {
                FileChange::Removed(path)
            } else {
                FileChange::Modified(path)
            };
            let mut event = FileEvent::observed(self.id, change);
            event.source = EventSource::LinuxInotify;
            event.object = kind;
            self.updates.push_back(MonitorUpdate::File(event));
        }
        // A rebuild follows the delivered events so structural events survive the signal.
        if let Some(cause) = self.updates.iter().rev().find_map(|update| match update {
            MonitorUpdate::RescanRequired(_, cause) => Some(*cause),
            _ => None,
        }) {
            self.updates
                .retain(|update| matches!(update, MonitorUpdate::File(_)));
            self.rescan(cause);
        }
        Ok(())
    }

    fn relative(&mut self, base: &Path, name: &[u8]) -> Option<RelativePath> {
        if name.contains(&b'/') || name == b"." || name == b".." {
            self.rescan(MonitorGap::MalformedBatch);
            return None;
        }
        match RelativePath::new(base.join(OsString::from_vec(name.to_vec()))) {
            Ok(path) => Some(path),
            Err(_) => {
                self.rescan(MonitorGap::MalformedBatch);
                None
            }
        }
    }

    fn rescan(&mut self, cause: MonitorGap) {
        self.updates
            .push_back(MonitorUpdate::RescanRequired(self.id, cause));
    }
}

impl DirectoryMonitor for Monitor {
    fn next(&mut self, timeout: Option<Duration>) -> Result<Option<MonitorUpdate>, Error> {
        let started = Instant::now();
        loop {
            if let Some(update) = self.updates.pop_front() {
                return Ok(Some(update));
            }
            let remaining = timeout.map(|limit| limit.saturating_sub(started.elapsed()));
            if !matches!(
                self.stop
                    .wait_with(Some(self.fd.as_raw_fd()), remaining)
                    .map_err(read_error)?,
                Ready::Io
            ) {
                return Ok(None);
            }
            let mut bytes = [0_u8; BUFFER_SIZE];
            match self.fd.read(&mut bytes) {
                Ok(0) => return Err(read_error(io::ErrorKind::UnexpectedEof.into())),
                Ok(count) => self.parse(&bytes[..count])?,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(read_error(error)),
            }
        }
    }
}

pub(crate) fn open_without_links(path: &Path) -> io::Result<File> {
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut directory = File::open("/")?;
    for component in path.components().skip(1) {
        let Component::Normal(component) = component else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let name = CString::new(component.as_bytes())?;
        // SAFETY: directory stays alive and each component is a terminated single name.
        let child = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        };
        if child < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat transferred ownership of one descriptor.
        directory = unsafe { File::from_raw_fd(child) };
    }
    Ok(directory)
}

fn open_error(error: io::Error) -> Error {
    Error::io(MessageCode::MonitorOpenFailed, error)
}
fn read_error(error: io::Error) -> Error {
    Error::io(MessageCode::MonitorReadFailed, error)
}

struct Record<'a> {
    key: i32,
    mask: u32,
    cookie: u32,
    name: &'a [u8],
}

fn decode(mut bytes: &[u8]) -> Option<Vec<Record<'_>>> {
    let mut records = Vec::new();
    while !bytes.is_empty() {
        let (header, rest) = bytes.split_at_checked(size_of::<libc::inotify_event>())?;
        let name_length = u32::from_ne_bytes(header[12..16].try_into().ok()?) as usize;
        let (name, next) = rest.split_at_checked(name_length)?;
        let name = if name.is_empty() {
            name
        } else {
            &name[..name.iter().position(|byte| *byte == 0)?]
        };
        records.push(Record {
            key: i32::from_ne_bytes(header[..4].try_into().ok()?),
            mask: u32::from_ne_bytes(header[4..8].try_into().ok()?),
            cookie: u32::from_ne_bytes(header[8..12].try_into().ok()?),
            name,
        });
        bytes = next;
    }
    Some(records)
}
