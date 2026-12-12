use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::{
    ffi::{OsStrExt, OsStringExt},
    fs::OpenOptionsExt,
    io::AsRawHandle,
};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::{
    Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    },
    Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
    DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, FILE_BASIC_INFO, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_NAME_NORMALIZED, FileBasicInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    GetFinalPathNameByHandleW, MOVEFILE_WRITE_THROUGH, MoveFileExW, VOLUME_NAME_DOS,
};

fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let path: Vec<_> = path.as_os_str().encode_wide().collect();
    if path.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(path.into_iter().chain([0]).collect())
}

pub fn available_bytes(path: &Path) -> io::Result<u64> {
    disk_space(path).map(|(available, _)| available)
}

pub fn disk_space(path: &Path) -> io::Result<(u64, u64)> {
    let path = wide(path)?;
    let mut available = 0;
    let mut total = 0;
    // SAFETY: path is terminated and both outputs are writable for the duration of the call.
    let success = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut available,
            &mut total,
            null_mut(),
        )
    };
    if success == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok((available, total))
    }
}

pub fn create_private_directory(path: &Path) -> io::Result<()> {
    let path = wide(path)?;
    let descriptor: Vec<_> = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"
        .encode_utf16()
        .chain([0])
        .collect();
    let mut security = null_mut();
    // SAFETY: the SDDL is terminated and Windows writes a LocalAlloc pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.as_ptr(),
            SDDL_REVISION_1,
            &mut security,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security,
        bInheritHandle: 0,
    };
    // SAFETY: all input pointers remain live for creation.
    let result = unsafe { CreateDirectoryW(path.as_ptr(), &attributes) };
    let error = (result == 0).then(io::Error::last_os_error);
    // SAFETY: the conversion allocated security with LocalAlloc.
    unsafe { LocalFree(security) };
    error.map_or(Ok(()), Err)
}

pub fn verify_private_directory(path: &Path) -> io::Result<()> {
    let path = wide(path)?;
    let mut security = null_mut();
    // SAFETY: the path is terminated. Windows allocates the descriptor on success.
    let error = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut security,
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let mut sddl = null_mut();
    let mut length = 0;
    // SAFETY: the inspected descriptor remains alive until conversion ends.
    let converted = unsafe {
        let converted = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            security,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut sddl,
            &mut length,
        );
        LocalFree(security);
        converted
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: conversion supplies a UTF-16 buffer with its length including the terminator.
    let text = unsafe {
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(sddl, length as usize));
        LocalFree(sddl.cast());
        text
    };
    let (flags, _) = text
        .split_once('(')
        .ok_or(io::ErrorKind::PermissionDenied)?;
    let entries = text.matches('(').count();
    if entries != 3
        || !flags.starts_with("D:P")
        || ["(A;OICI;FA;;;SY)", "(A;OICI;FA;;;BA)", "(A;OICI;FA;;;OW)"]
            .iter()
            .any(|entry| !text.contains(entry))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "vault directory ACL differs from Fortress private ACL",
        ));
    }
    Ok(())
}

pub fn ensure_local(path: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumePathNameW};
    let path = wide(path)?;
    let mut volume = [0; 1024];
    // SAFETY: the path is terminated and the volume buffer is writable for its full length.
    if unsafe { GetVolumePathNameW(path.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: GetVolumePathNameW initialized a terminated Windows volume path.
    let kind = unsafe { GetDriveTypeW(volume.as_ptr()) };
    if matches!(kind, 2 | 3 | 6) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "local vault volume required",
        ))
    }
}

pub fn publish(source: &Path, destination: &Path) -> io::Result<()> {
    let (source, destination) = (wide(source)?, wide(destination)?);
    // SAFETY: paths are terminated and remain live. Existing objects are never replaced.
    if unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn publish_directory(source: &Path, destination: &Path) -> io::Result<()> {
    publish(source, destination)
}

pub fn seal_key(input: &[u8]) -> io::Result<Vec<u8>> {
    dpapi(input, true)
}

pub fn unseal_key(input: &[u8], key: &mut [u8; 32]) -> io::Result<()> {
    let mut output = dpapi(input, false)?;
    let result = if output.len() == key.len() {
        key.copy_from_slice(&output);
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    };
    output.fill(0);
    std::hint::black_box(&output);
    result
}

fn dpapi(input: &[u8], seal: bool) -> io::Result<Vec<u8>> {
    let length = u32::try_from(input.len()).map_err(io::Error::other)?;
    let input = CRYPT_INTEGER_BLOB {
        cbData: length,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the input is borrowed read-only. Optional parameters are null.
    // Success transfers a LocalAlloc output buffer to this function.
    let result = unsafe {
        if seal {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: DPAPI allocated cbData bytes and the pointer remains exclusively owned.
    let bytes = unsafe {
        let buffer = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let bytes = buffer.to_vec();
        if !seal {
            buffer.fill(0);
            std::hint::black_box(buffer);
        }
        LocalFree(output.pbData.cast());
        bytes
    };
    Ok(bytes)
}

pub fn read_source(root: &Path, relative: &Path) -> io::Result<File> {
    let expected = root.join(relative);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&expected)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || crate::is_link(&metadata) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut path = vec![0_u16; 512];
    loop {
        // SAFETY: file remains open and path has the supplied mutable capacity.
        let count = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                path.as_mut_ptr(),
                path.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        } as usize;
        if count == 0 {
            return Err(io::Error::last_os_error());
        }
        if count >= path.len() {
            if count > 32_768 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            path.resize(count + 1, 0);
            continue;
        }
        let actual = PathBuf::from(std::ffi::OsString::from_wide(&path[..count]));
        if !crate::path_starts_with(&actual, &expected)
            || !crate::path_starts_with(&expected, &actual)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        return Ok(file);
    }
}

pub fn identity(file: &File) -> io::Result<(String, i64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let mut basic = FILE_BASIC_INFO::default();
    // SAFETY: the handle and both output buffers remain valid for the calls.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileBasicInfo,
                (&raw mut basic).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )
        } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((
        format!(
            "{}:{}:{}:{}",
            info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow, basic.CreationTime
        ),
        basic.ChangeTime,
    ))
}

pub fn watch_version(identity: &str, change_token: i64) -> Option<fortress_core::FileVersion> {
    let mut parts = identity.split(':');
    let _volume = parts.next()?.parse::<u32>().ok()?;
    let high = parts.next()?.parse::<u32>().ok()?;
    let low = parts.next()?.parse::<u32>().ok()?;
    let creation_token = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(fortress_core::FileVersion {
        file_id: (u64::from(high) << 32) | u64::from(low),
        creation_token,
        change_token,
    })
}

pub fn source_busy(error: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION};
    error.raw_os_error().is_some_and(|code| {
        code == ERROR_SHARING_VIOLATION as i32 || code == ERROR_LOCK_VIOLATION as i32
    })
}
