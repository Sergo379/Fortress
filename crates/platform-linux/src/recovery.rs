use std::ffi::{CString, OsStr};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::{
    fd::{AsRawFd, FromRawFd},
    unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
};
use std::path::{Component, Path};

pub struct Directory(File);

pub fn file_identity(file: &File) -> io::Result<String> {
    super::vault::identity(file).map(|(id, _)| id)
}

impl Directory {
    pub fn try_clone(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        let mut directory = Self(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open("/")?,
        );
        if !path.is_absolute() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        for part in path.components() {
            match part {
                Component::RootDir => {}
                Component::Normal(name) => directory = directory.child(name, false)?,
                _ => return Err(io::ErrorKind::InvalidInput.into()),
            }
        }
        Ok(directory)
    }

    pub fn child(&self, name: &OsStr, create: bool) -> io::Result<Self> {
        let name = component(name)?;
        if create {
            // SAFETY: the descriptor and pathname are valid and address one child.
            if unsafe { libc::mkdirat(self.0.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
            } else {
                self.0.sync_all()?;
            }
        }
        self.open_at(&name, libc::O_RDONLY | libc::O_DIRECTORY)
            .map(Self)
    }

    pub fn identity(&self) -> io::Result<String> {
        super::vault::identity(&self.0).map(|(id, _)| id)
    }

    pub fn private_owner(&self) -> io::Result<bool> {
        let metadata = self.0.metadata()?;
        Ok(metadata.uid() == super::socket::current_uid() && metadata.mode() & 0o022 == 0)
    }

    pub fn existing(&self, name: &OsStr) -> io::Result<File> {
        let file = self.open_at(&component(name)?, libc::O_RDONLY | libc::O_NONBLOCK)?;
        if !file.metadata()?.is_file() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(file)
    }

    pub fn temporary(&self, name: &OsStr) -> io::Result<File> {
        self.open_at(
            &component(name)?,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
        )
    }

    pub fn publish(
        &self,
        temporary: &OsStr,
        destination: &OsStr,
        replace: bool,
        _: &File,
    ) -> io::Result<()> {
        let (temporary, destination) = (component(temporary)?, component(destination)?);
        let descriptor = self.0.as_raw_fd();
        let flags = if replace { 0 } else { libc::RENAME_NOREPLACE };
        // SAFETY: both names are single components relative to the same live descriptor.
        if unsafe {
            libc::renameat2(
                descriptor,
                temporary.as_ptr(),
                descriptor,
                destination.as_ptr(),
                flags,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        self.0.sync_all()
    }

    pub fn discard(&self, name: &OsStr, identity: &str) -> io::Result<()> {
        let file = self.existing(name)?;
        if super::vault::identity(&file)?.0 != identity {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let name = component(name)?;
        // SAFETY: unlinkat does not dereference a symbolic link and the directory is pinned.
        if unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.0.sync_all()
    }

    fn open_at(&self, name: &CString, flags: i32) -> io::Result<File> {
        // SAFETY: openat borrows the descriptor and name and returns an owned descriptor.
        let fd = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was created above and is exclusively owned.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

fn component(name: &OsStr) -> io::Result<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    CString::new(bytes).map_err(|_| io::ErrorKind::InvalidInput.into())
}
