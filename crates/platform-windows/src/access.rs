use std::fs::File;
use std::io;
use std::os::windows::{
    fs::MetadataExt,
    io::{AsRawHandle, OwnedHandle},
};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, AccessCheck, DACL_SECURITY_INFORMATION, GENERIC_MAPPING,
    GROUP_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorDacl, GetSecurityDescriptorSacl,
    IsWellKnownSid, LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PRIVILEGE_SET,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, WinCreatorGroupSid,
    WinCreatorOwnerRightsSid, WinCreatorOwnerSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_ATTRIBUTE_ENCRYPTED, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE,
};

pub const MAX_DESCRIPTOR: usize = 8192;
const ACCESS_INFORMATION: u32 = OWNER_SECURITY_INFORMATION
    | GROUP_SECURITY_INFORMATION
    | DACL_SECURITY_INFORMATION
    | LABEL_SECURITY_INFORMATION;

pub struct ClientToken(pub(crate) OwnedHandle);

struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn read(file: &File) -> io::Result<Self> {
        let mut descriptor = null_mut();
        // SAFETY: the file handle and descriptor output are live. Windows allocates
        // the descriptor with LocalAlloc. SID and ACL outputs are not needed.
        let error = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                ACCESS_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        Ok(Self(descriptor))
    }

    fn parse(value: &str) -> io::Result<Self> {
        if value.len() > MAX_DESCRIPTOR || value.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Windows access descriptor length or terminator",
            ));
        }
        let wide: Vec<_> = value.encode_utf16().chain([0]).collect();
        let mut descriptor = null_mut();
        // SAFETY: the SDDL is NUL-terminated and the output receives a LocalAlloc pointer.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    fn dacl(&self) -> io::Result<*mut ACL> {
        let mut present = 0;
        let mut acl = null_mut();
        let mut defaulted = 0;
        // SAFETY: the descriptor and output variables remain live. The ACL is borrowed.
        if unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut acl, &mut defaulted) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || acl.is_null() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(acl)
    }

    fn file_dacl(&self) -> io::Result<*mut ACL> {
        let mut present = 0;
        let mut label = null_mut();
        let mut defaulted = 0;
        // SAFETY: all outputs point into live storage and the descriptor owns the borrowed ACL.
        if unsafe { GetSecurityDescriptorSacl(self.0, &mut present, &mut label, &mut defaulted) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        // Explicit integrity labels require a separate preservation policy.
        if present != 0 && !label.is_null() && unsafe { (*label).AceCount } != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let acl = self.dacl()?;
        // SAFETY: the ACL and each ACE returned by GetAce remain owned by the descriptor.
        for index in 0..u32::from(unsafe { (*acl).AceCount }) {
            let mut ace = null_mut();
            if unsafe { GetAce(acl, index, &mut ace) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let header = unsafe { &*ace.cast::<ACE_HEADER>() };
            // Ordinary allow and deny ACEs have the same layout. Reject ACEs whose
            // meaning depends on object types, a conditional expression or ownership.
            if !matches!(header.AceType, 0 | 1) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let sid = unsafe {
                (&raw const (*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart)
                    .cast_mut()
                    .cast()
            };
            if [
                WinCreatorOwnerSid,
                WinCreatorGroupSid,
                WinCreatorOwnerRightsSid,
            ]
            .into_iter()
            .any(|kind| unsafe { IsWellKnownSid(sid, kind) } != 0)
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        Ok(acl)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: both constructors transfer one LocalAlloc security descriptor.
        unsafe { LocalFree(self.0) };
    }
}

impl ClientToken {
    fn check(&self, descriptor: &Descriptor, access: u32) -> io::Result<()> {
        let mapping = GENERIC_MAPPING {
            GenericRead: FILE_GENERIC_READ,
            GenericWrite: FILE_GENERIC_WRITE,
            GenericExecute: FILE_GENERIC_EXECUTE,
            GenericAll: FILE_ALL_ACCESS,
        };
        let mut privileges = PRIVILEGE_SET::default();
        let mut length = size_of::<PRIVILEGE_SET>() as u32;
        let mut granted = 0;
        let mut allowed = 0;
        // SAFETY: the query-only identification token and descriptor remain valid.
        // The fixed buffer is sized as reported to Windows. No privilege is enabled.
        if unsafe {
            AccessCheck(
                descriptor.0,
                self.0.as_raw_handle(),
                access,
                &mapping,
                &mut privileges,
                &mut length,
                &mut granted,
                &mut allowed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if allowed == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    pub fn check_file(&self, file: &File, access: u32) -> io::Result<()> {
        self.check(&Descriptor::read(file)?, access)
    }

    pub fn read_saved(&self, value: &str) -> io::Result<()> {
        self.check(&Descriptor::parse(value)?, FILE_GENERIC_READ)
    }
}

pub fn capture(file: &File) -> io::Result<String> {
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_ENCRYPTED != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let descriptor = Descriptor::read(file)?;
    descriptor.file_dacl()?;
    let mut output = null_mut();
    let mut len = 0;
    // SAFETY: descriptor lives through conversion and Windows allocates the output.
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut output,
            &mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Windows supplies the buffer length. Strip a terminator if it is
    // included in that count.
    let value = unsafe {
        let value = if len != 0 && len as usize <= MAX_DESCRIPTOR {
            let wide = std::slice::from_raw_parts(output, len as usize);
            let end = wide
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(wide.len());
            String::from_utf16(&wide[..end]).ok()
        } else {
            None
        };
        LocalFree(output.cast());
        value
    };
    value.ok_or_else(|| io::ErrorKind::InvalidData.into())
}

pub fn matches(file: &File, saved: &str) -> io::Result<bool> {
    let actual = Descriptor::read(file)?;
    let expected = Descriptor::parse(saved)?;
    let actual_acl = actual.file_dacl()?;
    let expected_acl = expected.file_dacl()?;
    // SAFETY: each validated ACL is borrowed from its live descriptor. The
    // inherited flag can change when publishing the same ACEs as a protected DACL.
    unsafe {
        if (*actual_acl).AceCount != (*expected_acl).AceCount {
            return Ok(false);
        }
        for index in 0..u32::from((*actual_acl).AceCount) {
            let mut left = null_mut();
            let mut right = null_mut();
            if GetAce(actual_acl, index, &mut left) == 0
                || GetAce(expected_acl, index, &mut right) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let header = &*left.cast::<ACE_HEADER>();
            let other = &*right.cast::<ACE_HEADER>();
            if header.AceSize != other.AceSize
                || header.AceType != other.AceType
                || (header.AceFlags & !0x10) != (other.AceFlags & !0x10)
            {
                return Ok(false);
            }
            let length = usize::from(header.AceSize);
            let left = std::slice::from_raw_parts(left.cast::<u8>(), length);
            let right = std::slice::from_raw_parts(right.cast::<u8>(), length);
            if left[size_of::<ACE_HEADER>()..] != right[size_of::<ACE_HEADER>()..] {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

pub fn apply(file: &File, saved: &str) -> io::Result<()> {
    let descriptor = Descriptor::parse(saved)?;
    let acl = descriptor.file_dacl()?;
    // SAFETY: the file handle and borrowed ACL both live through the call. Install
    // the exact effective DACL and prevent the destination parent from adding grants.
    let error = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null_mut(),
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    Ok(())
}
