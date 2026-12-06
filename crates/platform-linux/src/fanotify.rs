//! A dedicated permission-event group for one explicitly selected lab directory.
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::{Stop, inotify, native::Ready};

const HEADER: usize = size_of::<libc::fanotify_event_metadata>();
const VERSION: u8 = 3;

#[derive(Clone, Copy, Debug, Default)]
pub struct Statistics {
    pub notifications: u64,
    pub allowed: u64,
    pub denied: u64,
    pub overflows: u64,
}

pub struct Audit {
    group: File,
    _directory: File,
    rule: Option<DenyOpen>,
}

struct DenyOpen {
    file: File,
    identity: (u64, u64),
    until: Instant,
}

impl Audit {
    pub fn open(root: &Path, test_file: Option<(&str, Duration)>) -> io::Result<Self> {
        Self::mark(root, test_file, true)
    }

    pub fn open_notifications(root: &Path) -> io::Result<Self> {
        Self::mark(root, None, false)
    }

    fn mark(
        root: &Path,
        test_file: Option<(&str, Duration)>,
        permission: bool,
    ) -> io::Result<Self> {
        let directory = inotify::open_without_links(root)?;
        crate::vault::ensure_local(root)?;
        let path = format!("/proc/self/fd/{}", directory.as_raw_fd());
        let rule = test_file
            .map(|(name, duration)| -> io::Result<DenyOpen> {
                use std::os::unix::fs::OpenOptionsExt;
                let root = directory.metadata()?;
                if root.uid() != crate::socket::current_uid() || root.mode() & 0o077 != 0 {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                if !matches!(
                    Path::new(name).components().collect::<Vec<_>>().as_slice(),
                    [std::path::Component::Normal(_)]
                ) || duration.is_zero()
                    || duration > Duration::from_secs(30)
                {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(Path::new(&path).join(name))?;
                let metadata = file.metadata()?;
                if !metadata.is_file() || metadata.nlink() != 1 {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                Ok(DenyOpen {
                    file,
                    identity: (metadata.dev(), metadata.ino()),
                    until: Instant::now() + duration,
                })
            })
            .transpose()?;
        let (class, event) = if permission {
            (libc::FAN_CLASS_CONTENT, libc::FAN_OPEN_PERM)
        } else {
            (libc::FAN_CLASS_NOTIF, libc::FAN_OPEN)
        };
        // SAFETY: flags select a documented fanotify group and event descriptors.
        let fd = unsafe {
            libc::fanotify_init(
                libc::FAN_CLOEXEC | libc::FAN_NONBLOCK | class,
                (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful system call transferred one new descriptor.
        let group = unsafe { File::from_raw_fd(fd) };
        let path = std::ffi::CString::new(path).map_err(io::Error::other)?;
        // SAFETY: path names the already-open directory via its live /proc fd.
        if unsafe {
            libc::fanotify_mark(
                fd,
                libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR,
                event | libc::FAN_EVENT_ON_CHILD,
                libc::AT_FDCWD,
                path.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            group,
            _directory: directory,
            rule,
        })
    }

    /// Consumes the group. Closing it on cancellation or error releases outstanding permissions.
    pub fn run(self, stop: &Stop) -> io::Result<Statistics> {
        self.run_observed(stop, |_| {})
    }

    pub fn run_observed(
        mut self,
        stop: &Stop,
        mut update: impl FnMut(Statistics),
    ) -> io::Result<Statistics> {
        let mut stats = Statistics::default();
        let mut buffer = [0_u8; HEADER * 32];
        while let Ready::Io = stop.wait_with(Some(self.group.as_raw_fd()), None)? {
            let count = match self.group.read(&mut buffer) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(count) => count,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            self.respond(&buffer[..count], &mut stats)?;
            update(stats);
        }
        Ok(stats)
    }

    fn respond(&mut self, bytes: &[u8], stats: &mut Statistics) -> io::Result<()> {
        // No info records are requested in this group. Take ownership of each
        // event fd before performing any fallible work on the batch.
        let mut events = Vec::with_capacity(bytes.len() / HEADER);
        let mut remainder = bytes;
        while let Some(header) = remainder.get(..HEADER) {
            // SAFETY: a complete initialized C header is present. The byte slice need not be aligned.
            let event = unsafe {
                header
                    .as_ptr()
                    .cast::<libc::fanotify_event_metadata>()
                    .read_unaligned()
            };
            let file = (event.fd >= 0).then(|| {
                // SAFETY: each nonnegative event descriptor is transferred by the kernel once.
                unsafe { File::from_raw_fd(event.fd) }
            });
            events.push((event, file));
            if event.event_len as usize != HEADER {
                return Err(io::ErrorKind::InvalidData.into());
            }
            remainder = &remainder[HEADER..];
        }
        if !remainder.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        for (event, file) in events {
            if event.vers != VERSION || event.metadata_len as usize != HEADER {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if event.mask & libc::FAN_Q_OVERFLOW != 0 {
                stats.overflows += 1;
                self.rule = None;
            }
            let Some(file) = file else {
                continue;
            };
            if event.mask & libc::FAN_OPEN_PERM == 0 {
                if event.mask & libc::FAN_OPEN != 0 {
                    stats.notifications += 1;
                }
                continue;
            }
            let denied = self.rule.as_ref().is_some_and(|rule| {
                let now = Instant::now();
                event.pid as u32 != std::process::id()
                    && now < rule.until
                    && rule.file.metadata().is_ok_and(|meta| meta.nlink() == 1)
                    && file.metadata().is_ok_and(|meta| {
                        meta.is_file()
                            && meta.nlink() == 1
                            && (meta.dev(), meta.ino()) == rule.identity
                    })
                    && now.elapsed() < Duration::from_millis(10)
                    && Instant::now() < rule.until
            });
            let decision = if denied {
                libc::FAN_DENY
            } else {
                libc::FAN_ALLOW
            };
            let mut response = [0; 8];
            response[..4].copy_from_slice(&file.as_raw_fd().to_ne_bytes());
            response[4..].copy_from_slice(&decision.to_ne_bytes());
            // fanotify accepts a complete response struct in one write.
            if self.group.write(&response)? != response.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            if denied {
                stats.denied += 1;
            } else {
                stats.allowed += 1;
            }
        }
        Ok(())
    }
}
