use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::native::{Ready, Stop};

pub struct Listener {
    listener: UnixListener,
    path: PathBuf,
    stop: Stop,
}

impl Listener {
    pub fn bind(path: &Path, stop: Stop) -> io::Result<Self> {
        let parent = path
            .parent()
            .filter(|_| path.is_absolute())
            .ok_or(io::ErrorKind::InvalidInput)?;
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir() || metadata.uid() != current_uid() || metadata.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socket parent must be owned by the service and non-writable to other users",
            ));
        }
        let listener = UnixListener::bind(path)?;
        let listener = Self {
            listener,
            path: path.to_owned(),
            stop,
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
        listener.listener.set_nonblocking(true)?;
        Ok(listener)
    }

    pub fn accept(&self, timeout: Duration) -> io::Result<Option<Connection>> {
        loop {
            match self.stop.wait_with(Some(self.listener.as_raw_fd()), None)? {
                Ready::Stopped => return Ok(None),
                Ready::Io => match self.listener.accept() {
                    Ok((stream, _)) => return Ok(Some(Connection::new(stream, timeout))),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(error) => return Err(error),
                },
                Ready::Timeout => unreachable!("listener waits indefinitely"),
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub fn current_uid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no pointer contract.
    unsafe { libc::geteuid() }
}

pub struct Connection {
    stream: UnixStream,
    deadline: Instant,
}

impl Connection {
    pub fn extend_deadline(&mut self, timeout: Duration) {
        self.deadline = Instant::now() + timeout;
    }

    fn new(stream: UnixStream, timeout: Duration) -> Self {
        Self {
            stream,
            deadline: Instant::now() + timeout,
        }
    }

    pub fn connect(path: &Path, timeout: Duration) -> io::Result<Self> {
        // A nonblocking AF_UNIX connect either establishes the local connection
        // immediately or fails with EAGAIN when the peer's queue is full.
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;
        // SAFETY: socket returns a new descriptor on success.
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: socket transferred ownership of one descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: sockaddr_un consists of a numeric family and a fixed byte array.
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let name = path.as_os_str().as_bytes();
        if !path.is_absolute() || name.contains(&0) || name.len() >= address.sun_path.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (slot, byte) in address.sun_path.iter_mut().zip(name) {
            *slot = *byte as libc::c_char;
        }
        let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + name.len() + 1;
        // SAFETY: address is initialized with the family and a terminated pathname.
        if unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const address).cast(),
                length as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let stream = UnixStream::from(fd);
        stream.set_nonblocking(false)?;
        Ok(Self::new(stream, timeout))
    }

    pub fn peer_uid(&self) -> io::Result<u32> {
        Ok(self.credentials()?.uid)
    }

    pub fn client_identity(&self) -> io::Result<([u32; 3], u32, u64)> {
        let peer = self.credentials()?;
        let pid = u32::try_from(peer.pid).map_err(io::Error::other)?;
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        // The comm field is parenthesized and may itself contain spaces or ')'.
        let started = stat
            .rsplit_once(')')
            .and_then(|(_, fields)| fields.split_whitespace().nth(19))
            .and_then(|value| value.parse().ok())
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(([peer.uid, peer.gid, 0], pid, started))
    }

    pub fn verify_server(&self, path: &Path) -> io::Result<()> {
        let uid = self.peer_uid()?;
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let metadata = fs::symlink_metadata(parent)?;
        let socket = fs::symlink_metadata(path)?;
        use std::os::unix::fs::FileTypeExt;
        let system = path == Path::new("/run/fortress/fortress.sock")
            && fs::symlink_metadata("/run")
                .is_ok_and(|run| run.is_dir() && run.uid() == 0 && run.mode() & 0o022 == 0);
        if metadata.is_dir()
            && metadata.uid() == uid
            && metadata.mode() & 0o022 == 0
            && socket.file_type().is_socket()
            && socket.uid() == uid
            && (system || uid == current_uid())
        {
            Ok(())
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    fn credentials(&self) -> io::Result<libc::ucred> {
        let mut credentials = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut length = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: credentials owns the output buffer and length describes it.
        let result = unsafe {
            libc::getsockopt(
                self.stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut credentials).cast(),
                &mut length,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        if length as usize != size_of::<libc::ucred>() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(credentials)
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Connection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buffer)
    }
}

impl Write for Connection {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
