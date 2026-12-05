use std::io;
use std::net::Shutdown;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct Stop(Arc<(UnixStream, UnixStream)>);

impl Stop {
    pub fn new() -> io::Result<Self> {
        Ok(Self(Arc::new(UnixStream::pair()?)))
    }

    pub fn signal(&self) {
        let _ = self.0.0.shutdown(Shutdown::Write);
    }

    pub fn wait(&self, timeout: Option<Duration>) -> io::Result<bool> {
        Ok(matches!(self.wait_with(None, timeout)?, Ready::Stopped))
    }

    pub(crate) fn wait_with(
        &self,
        fd: Option<RawFd>,
        timeout: Option<Duration>,
    ) -> io::Result<Ready> {
        let started = Instant::now();
        let mut fds = [
            libc::pollfd {
                fd: self.0.1.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: fd.unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            let milliseconds = timeout.map_or(-1, |timeout| {
                timeout
                    .saturating_sub(started.elapsed())
                    .as_nanos()
                    .div_ceil(1_000_000)
                    .min(i32::MAX as u128) as i32
            });
            // SAFETY: the poll array is live and its size matches the passed count.
            match unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, milliseconds) } {
                -1 => {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
                0 => return Ok(Ready::Timeout),
                _ if fds[0].revents != 0 => return Ok(Ready::Stopped),
                _ => return Ok(Ready::Io),
            }
        }
    }
}

pub(crate) enum Ready {
    Io,
    Stopped,
    Timeout,
}

pub fn is_link(metadata: &std::fs::Metadata) -> bool {
    metadata.is_symlink()
}

pub fn path_starts_with(path: &Path, prefix: &Path) -> bool {
    path.starts_with(prefix)
}
