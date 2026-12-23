use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::{
    ffi::OsStrExt,
    fs::OpenOptionsExt,
    io::{AsRawHandle, FromRawHandle},
};
use std::path::{Component, Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
    FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, FileRenameInformationEx, NtCreateFile,
    NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, LocalFree, RtlNtStatusToDosError, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY,
    FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_DATA, FileDispositionInfo, GetFileInformationByHandle, READ_CONTROL, ReOpenFile,
    SYNCHRONIZE, SetFileInformationByHandle, WRITE_DAC,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

pub struct Directory {
    file: File,
    // Every ancestor stays open without delete sharing until the operation ends.
    ancestors: Vec<File>,
}

impl Directory {
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
            ancestors: self
                .ancestors
                .iter()
                .map(File::try_clone)
                .collect::<io::Result<_>>()?,
        })
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        let mut parts = path.components();
        let Some(Component::Prefix(prefix)) = parts.next() else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        if !matches!(
            prefix.kind(),
            std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)
        ) || !matches!(parts.next(), Some(Component::RootDir))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut drive = PathBuf::from(prefix.as_os_str());
        drive.push("\\");
        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(drive)?;
        let mut directory = Self {
            file,
            ancestors: Vec::new(),
        };
        for part in parts {
            let Component::Normal(name) = part else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            let file = directory.open_at(
                name,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN,
                FILE_DIRECTORY_FILE,
                false,
            )?;
            directory.ancestors.push(directory.file);
            directory.file = file;
        }
        Ok(directory)
    }

    pub fn child(&self, name: &OsStr, create: bool) -> io::Result<Self> {
        let mut ancestors = self
            .ancestors
            .iter()
            .map(File::try_clone)
            .collect::<io::Result<Vec<_>>>()?;
        ancestors.push(self.file.try_clone()?);
        let file = self.open_at(
            name,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            if create { FILE_OPEN_IF } else { FILE_OPEN },
            FILE_DIRECTORY_FILE,
            false,
        )?;
        Ok(Self { file, ancestors })
    }

    pub fn identity(&self) -> io::Result<String> {
        file_identity(&self.file)
    }

    pub fn check_create(
        &self,
        token: &crate::access::ClientToken,
        directory: bool,
    ) -> io::Result<()> {
        // SAFETY: the anchored handle refers to the existing directory, and a
        // successful reopen transfers a new handle with permission to query its ACL.
        let raw = unsafe {
            ReOpenFile(
                self.file.as_raw_handle(),
                READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_FLAG_BACKUP_SEMANTICS,
            )
        };
        if raw == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let handle = unsafe { File::from_raw_handle(raw) };
        token.check_file(
            &handle,
            if directory {
                FILE_ADD_SUBDIRECTORY
            } else {
                FILE_ADD_FILE
            },
        )
    }

    pub fn check_replace(file: &File, token: &crate::access::ClientToken) -> io::Result<()> {
        token.check_file(file, FILE_WRITE_DATA | DELETE)
    }

    pub(crate) fn nt_name(&self) -> io::Result<Vec<u16>> {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_NT,
        };
        let mut name = vec![0; 512];
        // SAFETY: the directory handle and writable UTF-16 buffer live through the call.
        let count = unsafe {
            GetFinalPathNameByHandleW(
                self.file.as_raw_handle(),
                name.as_mut_ptr(),
                name.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_NT,
            )
        } as usize;
        if count == 0 {
            return Err(io::Error::last_os_error());
        }
        if count >= name.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        name.truncate(count);
        Ok(name)
    }

    pub fn existing(&self, name: &OsStr) -> io::Result<File> {
        self.open_at(
            name,
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
            false,
        )
    }

    /// Keep a read handle that excludes ordinary write and delete opens until it is dropped.
    pub fn stable_existing(&self, name: &OsStr) -> io::Result<File> {
        self.open_at(
            name,
            GENERIC_READ,
            FILE_SHARE_READ,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
            false,
        )
    }

    pub fn temporary(&self, name: &OsStr) -> io::Result<File> {
        self.open_at(
            name,
            GENERIC_READ | GENERIC_WRITE | DELETE | WRITE_DAC,
            0,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE,
            true,
        )
    }

    pub fn publish(
        &self,
        _: &OsStr,
        destination: &OsStr,
        replace: bool,
        temporary: &File,
    ) -> io::Result<()> {
        let name = component(destination)?;
        let start = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
        let bytes = start + name.len() * 2;
        let mut buffer = vec![0_usize; bytes.div_ceil(size_of::<usize>())];
        let mut status = IO_STATUS_BLOCK::default();
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: buffer alignment is sufficient for FILE_RENAME_INFO. The variable-length
        // name occupies exactly the reserved tail and both file handles remain open.
        let result = unsafe {
            (*info).Anonymous.Flags = if replace { 3 } else { 0 };
            (*info).RootDirectory = self.file.as_raw_handle();
            (*info).FileNameLength = (name.len() * 2) as u32;
            let destination = buffer.as_mut_ptr().cast::<u8>().add(start).cast::<u16>();
            std::ptr::copy_nonoverlapping(name.as_ptr(), destination, name.len());
            NtSetInformationFile(
                temporary.as_raw_handle(),
                &mut status,
                info.cast(),
                bytes as u32,
                FileRenameInformationEx,
            )
        };
        status_result(result)
    }

    pub fn discard(&self, name: &OsStr, identity: &str) -> io::Result<()> {
        let file = self.open_at(
            name,
            GENERIC_READ | DELETE,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
            false,
        )?;
        if file_identity(&file)? != identity {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: the validated handle and fixed-size disposition remain live.
        if unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                (&raw const disposition).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn open_at(
        &self,
        name: &OsStr,
        access: u32,
        share: u32,
        mode: u32,
        options: u32,
        private: bool,
    ) -> io::Result<File> {
        let mut name = component(name)?;
        let length = (name.len() * 2) as u16;
        let mut name = UNICODE_STRING {
            Length: length,
            MaximumLength: length,
            Buffer: name.as_mut_ptr(),
        };
        let mut descriptor = null_mut();
        if private {
            let policy: Vec<u16> = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)"
                .encode_utf16()
                .chain([0])
                .collect();
            // SAFETY: the SDDL is NUL-terminated and the descriptor is an out pointer.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    policy.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let attributes = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: self.file.as_raw_handle(),
            ObjectName: &mut name,
            Attributes: 0x40 | 0x1000, // OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE
            SecurityDescriptor: descriptor.cast(),
            SecurityQualityOfService: null(),
        };
        let mut raw = null_mut();
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: the parent and all pointed-to inputs live until this synchronous open ends.
        let result = unsafe {
            let result = NtCreateFile(
                &mut raw,
                access | SYNCHRONIZE,
                &attributes,
                &mut status,
                null(),
                0,
                share,
                mode,
                options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
                null(),
                0,
            );
            if !descriptor.is_null() {
                LocalFree(descriptor);
            }
            result
        };
        status_result(result)?;
        // SAFETY: success transferred an owned handle.
        let file = unsafe { File::from_raw_handle(raw) };
        if crate::is_link(&file.metadata()?) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(file)
    }
}

fn component(name: &OsStr) -> io::Result<Vec<u16>> {
    let name: Vec<_> = name.encode_wide().collect();
    if name.is_empty()
        || name.len() > 255
        || name == [46]
        || name == [46, 46]
        || name.iter().any(|value| matches!(*value, 0 | 47 | 58 | 92))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(name)
}

fn status_result(status: i32) -> io::Result<()> {
    if status >= 0 {
        return Ok(());
    }
    // SAFETY: this call only translates a numeric NTSTATUS.
    Err(io::Error::from_raw_os_error(
        unsafe { RtlNtStatusToDosError(status) } as i32,
    ))
}

pub fn file_identity(file: &File) -> io::Result<String> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the borrowed handle and output buffer remain valid during the query.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(format!(
        "{}:{}:{}",
        info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;

    #[test]
    fn no_replace_publication_keeps_a_concurrently_created_destination() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!(
            "fortress-publish-{}",
            fortress_core::DirectoryId::new()
        ));
        std::fs::create_dir(&path).unwrap();
        let directory = Directory::open(&path).unwrap();
        let stage = OsStr::new("stage.part");
        let destination = OsStr::new("result.bin");
        let mut handle = directory.temporary(stage).unwrap();
        handle.write_all(b"restored bytes").unwrap();
        std::fs::write(path.join(destination), b"concurrent local bytes").unwrap();
        assert!(
            directory
                .publish(stage, destination, false, &handle)
                .is_err()
        );
        assert_eq!(
            std::fs::read(path.join(destination)).unwrap(),
            b"concurrent local bytes"
        );
        std::fs::remove_file(path.join(destination)).unwrap();
        directory
            .publish(stage, destination, false, &handle)
            .unwrap();
        drop(handle);
        assert_eq!(
            std::fs::read(path.join(destination)).unwrap(),
            b"restored bytes"
        );
        drop(directory);
        std::fs::remove_file(path.join(destination)).unwrap();
        std::fs::remove_dir(path).unwrap();
    }

    #[test]
    fn native_share_guard_refuses_writes_to_one_fixture_and_releases_on_close() {
        let path = std::env::temp_dir().join(format!(
            "fortress-share-{}",
            fortress_core::DirectoryId::new()
        ));
        std::fs::create_dir(&path).unwrap();
        let target = path.join("selected.txt");
        let neighbor = path.join("neighbor.txt");
        std::fs::write(&target, b"protected fixture").unwrap();
        std::fs::write(&neighbor, b"control fixture").unwrap();
        let root = Directory::open(&path).unwrap();
        // Deny new write/delete opens only for this file while this handle lives.
        let held = root
            .open_at(
                OsStr::new("selected.txt"),
                GENERIC_READ,
                FILE_SHARE_READ,
                FILE_OPEN,
                FILE_NON_DIRECTORY_FILE,
                false,
            )
            .unwrap();
        let write = || OpenOptions::new().append(true).open(&target);
        assert_eq!(
            write().unwrap_err().raw_os_error(),
            Some(ERROR_SHARING_VIOLATION as i32)
        );
        assert_eq!(
            std::fs::rename(&target, path.join("renamed.txt"))
                .unwrap_err()
                .raw_os_error(),
            Some(ERROR_SHARING_VIOLATION as i32)
        );
        std::fs::write(&neighbor, b"updated").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"protected fixture");
        drop(held);
        assert!(write().is_ok());
        drop(root);
        std::fs::remove_file(target).unwrap();
        std::fs::remove_file(neighbor).unwrap();
        std::fs::remove_dir(path).unwrap();
    }
}
