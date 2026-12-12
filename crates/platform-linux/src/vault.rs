use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::{
    ffi::OsStrExt,
    fs::{DirBuilderExt, MetadataExt},
};
use std::path::Path;

pub fn available_bytes(path: &Path) -> io::Result<u64> {
    disk_space(path).map(|(available, _)| available)
}

pub fn disk_space(path: &Path) -> io::Result<(u64, u64)> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: path is NUL-terminated and info has space for one statvfs result.
    if unsafe { libc::statvfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statvfs initialized the output on success.
    let info = unsafe { info.assume_init() };
    let bytes =
        |blocks| u64::try_from(u128::from(blocks) * u128::from(info.f_frsize)).unwrap_or(u64::MAX);
    Ok((bytes(info.f_bavail), bytes(info.f_blocks)))
}

pub fn create_private_directory(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)
}

pub fn ensure_local(path: &Path) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the path is terminated and the output has space for one statfs result.
    if unsafe { libc::statfs(path.as_ptr(), filesystem.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statfs initialized the output on success.
    let kind = unsafe { filesystem.assume_init() }.f_type as u64 & 0xffff_ffff;
    // NFS, SMB/CIFS, 9p, FUSE and Ceph do not provide a local-vault guarantee.
    if matches!(
        kind,
        0x6969 | 0x517b | 0xff53_4d42 | 0x0102_1997 | 0x6573_5546 | 0x00c3_6400
    ) {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "local vault volume required",
        ))
    } else {
        Ok(())
    }
}

pub fn publish(source: &Path, destination: &Path) -> io::Result<()> {
    fs::hard_link(source, destination)?;
    File::open(destination.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()?;
    fs::remove_file(source)?;
    File::open(source.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
}

pub fn publish_directory(source: &Path, destination: &Path) -> io::Result<()> {
    let old = CString::new(source.as_os_str().as_bytes())?;
    let new = CString::new(destination.as_os_str().as_bytes())?;
    // SAFETY: both path arguments are NUL-terminated and live throughout renameat2.
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            old.as_ptr(),
            libc::AT_FDCWD,
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    File::open(destination.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
}

pub fn read_source(root: &Path, relative: &Path) -> io::Result<File> {
    let path = root.join(relative);
    let directory =
        crate::inotify::open_without_links(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    let name = CString::new(
        path.file_name()
            .ok_or(io::ErrorKind::InvalidInput)?
            .as_bytes(),
    )?;
    // SAFETY: the parent descriptor and terminated name stay live throughout the call.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_NOFOLLOW | libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat transferred one descriptor on success.
    let file = unsafe { File::from_raw_fd(fd) };
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

pub fn identity(file: &File) -> io::Result<(String, i64)> {
    let metadata = file.metadata()?;
    let birth = metadata
        .created()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok());
    let ctime = metadata
        .ctime()
        .saturating_mul(1_000_000_000)
        .saturating_add(metadata.ctime_nsec());
    Ok((
        format!(
            "{}:{}:{}",
            metadata.dev(),
            metadata.ino(),
            birth.map_or(0, |time| time.as_nanos())
        ),
        ctime,
    ))
}

pub fn watch_version(_identity: &str, _change_token: i64) -> Option<fortress_core::FileVersion> {
    // Inotify notifications do not carry a comparable descriptor version.
    None
}

pub fn source_busy(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
}
