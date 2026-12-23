use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_READ_DATA,
    FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT, SYNCHRONIZE, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::WaitForMultipleObjects;

use crate::native::{Stop, event, wait_millis};

const PIPE_BUFFER: u32 = 8192;
const CLIENT_RIGHTS: u32 = FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE;

pub enum ProcessInstance {
    StartTime(u64),
    Sequence(u64),
}

pub struct Listener {
    handle: OwnedHandle,
    stop: Stop,
}

impl Listener {
    pub fn bind(
        instance: &str,
        control: bool,
        owner_control: bool,
        stop: Stop,
    ) -> io::Result<Self> {
        let name = name(instance, control)?;
        let mut sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{})", crate::scm::SID);
        if owner_control {
            sddl.push_str("(A;;GA;;;OW)");
        }
        if !control {
            // Grant only data access and synchronization. FILE_CREATE_PIPE_INSTANCE is
            // the same bit as FILE_APPEND_DATA, which generic write would grant.
            // CreateFileW also asks for read attributes when opening the pipe.
            sddl.push_str("(A;;0x0012008b;;;AU)");
        }
        let wide: Vec<_> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = null_mut();
        // SAFETY: wide is terminated and the output pointer is valid.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if converted == 0 {
            return Err(io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        // SAFETY: descriptor lives through creation. Remote clients are refused.
        let raw = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUFFER,
                PIPE_BUFFER,
                1000,
                &attributes,
            )
        };
        let error = (raw == INVALID_HANDLE_VALUE).then(io::Error::last_os_error);
        // SAFETY: SDDL conversion allocated this descriptor with LocalAlloc.
        unsafe { LocalFree(descriptor) };
        if let Some(error) = error {
            return Err(error);
        }
        // SAFETY: CreateNamedPipeW transferred one valid handle.
        Ok(Self {
            handle: unsafe { OwnedHandle::from_raw_handle(raw) },
            stop,
        })
    }

    pub fn accept(&self, timeout: Duration) -> io::Result<Connection<'_>> {
        let handle = self.handle.as_raw_handle();
        perform(handle, Some(&self.stop), None, |overlapped| {
            // SAFETY: OVERLAPPED remains alive until the request completes.
            let result = unsafe { ConnectNamedPipe(handle, overlapped) };
            if result == 0
                && io::Error::last_os_error().raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32)
            {
                return Ok(true);
            }
            submitted(result)
        })
        .inspect_err(|_| {
            // SAFETY: the connect operation has completed or has been cancelled.
            unsafe { DisconnectNamedPipe(handle) };
        })?;
        Ok(Connection {
            io: PipeIo {
                handle,
                stop: Some(&self.stop),
                deadline: Instant::now() + timeout,
            },
        })
    }
}

pub struct Connection<'a> {
    io: PipeIo<'a>,
}

impl Connection<'_> {
    pub fn extend_deadline(&mut self, timeout: Duration) {
        self.io.deadline = Instant::now() + timeout;
    }

    pub fn client_token(&self) -> Option<crate::access::ClientToken> {
        use windows_sys::Win32::Security::{RevertToSelf, TOKEN_QUERY};
        use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
        use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
        let mut client = null_mut();
        // SAFETY: a complete request has been read from this connected pipe.
        if unsafe { ImpersonateNamedPipeClient(self.io.handle) } == 0 {
            return None;
        }
        // SAFETY: the output is valid and the thread pseudo-handle is live.
        let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut client) };
        // SAFETY: restore the thread's security context before processing data.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
        if opened == 0 {
            return None;
        }
        // SAFETY: OpenThreadToken transferred ownership of the token.
        Some(crate::access::ClientToken(unsafe {
            OwnedHandle::from_raw_handle(client)
        }))
    }

    fn client_principal(&self) -> Option<[u32; 3]> {
        token_principal(&self.client_token()?.0)
    }

    pub fn service_account(&self) -> bool {
        self.client_principal().is_some_and(|client| {
            current_token().as_ref().and_then(token_principal) == Some(client)
        })
    }

    pub fn client_identity(&self) -> Option<([u32; 3], u32, ProcessInstance)> {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
        use windows_sys::Win32::System::Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        let principal = self.client_principal()?;
        let mut pid = 0;
        // SAFETY: the pipe is connected and the PID output is a live u32.
        if unsafe { GetNamedPipeClientProcessId(self.io.handle, &mut pid) } == 0 {
            return None;
        }
        // SAFETY: requests only query access. OpenProcess owns the result on success.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            if io::Error::last_os_error().raw_os_error() != Some(ERROR_ACCESS_DENIED as i32) {
                return None;
            }
            let sequence = crate::process_sequence::process_sequence(pid)?;
            return Some((principal, pid, ProcessInstance::Sequence(sequence)));
        }
        // SAFETY: OpenProcess transferred ownership.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        let [mut birth, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
        // SAFETY: the handle and four output buffers remain live during the query.
        if unsafe {
            GetProcessTimes(
                handle.as_raw_handle(),
                &mut birth,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        } == 0
        {
            return None;
        }
        Some((
            principal,
            pid,
            ProcessInstance::StartTime(
                u64::from(birth.dwHighDateTime) << 32 | u64::from(birth.dwLowDateTime),
            ),
        ))
    }
}

fn current_token() -> Option<OwnedHandle> {
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = null_mut();
    // SAFETY: the process pseudo-handle is live and the output pointer is valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    // SAFETY: OpenProcessToken transferred ownership.
    Some(unsafe { OwnedHandle::from_raw_handle(token) })
}

fn token_principal(token: &OwnedHandle) -> Option<[u32; 3]> {
    use windows_sys::Win32::Security::{
        GetTokenInformation, IsTokenRestricted, TOKEN_STATISTICS, TokenElevationType,
        TokenStatistics,
    };
    let mut statistics = TOKEN_STATISTICS::default();
    let mut elevation = 0_u32;
    let mut length = 0;
    // SAFETY: each buffer is sized for the requested token information class.
    let ok = unsafe {
        IsTokenRestricted(token.as_raw_handle()) == 0
            && GetTokenInformation(
                token.as_raw_handle(),
                TokenStatistics,
                (&raw mut statistics).cast(),
                size_of::<TOKEN_STATISTICS>() as u32,
                &mut length,
            ) != 0
            && GetTokenInformation(
                token.as_raw_handle(),
                TokenElevationType,
                (&raw mut elevation).cast(),
                size_of::<u32>() as u32,
                &mut length,
            ) != 0
    };
    ok.then_some([
        statistics.AuthenticationId.HighPart as u32,
        statistics.AuthenticationId.LowPart,
        elevation,
    ])
}

impl Read for Connection<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.io.read(buffer)
    }
}

impl Write for Connection<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.io.write(buffer)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Connection<'_> {
    fn drop(&mut self) {
        // SAFETY: the connection borrows the live listener; every operation has been drained.
        unsafe { DisconnectNamedPipe(self.io.handle) };
    }
}

pub struct Client {
    handle: OwnedHandle,
    deadline: Instant,
}

impl Client {
    pub fn connect(instance: &str, control: bool, timeout: Duration) -> io::Result<Self> {
        Self::open(instance, control, timeout, false)
    }

    pub fn connect_verified(instance: &str, timeout: Duration) -> io::Result<Self> {
        let client = Self::open(instance, true, timeout, true)?;
        if !client.trusted_owner(instance == "system") {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(client)
    }

    fn open(instance: &str, control: bool, timeout: Duration, verify: bool) -> io::Result<Self> {
        use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
        let name = name(instance, control)?;
        let deadline = Instant::now() + timeout;
        loop {
            // SAFETY: name is NUL-terminated. The server only needs data access on this handle.
            let raw = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    CLIENT_RIGHTS | if verify { READ_CONTROL } else { 0 },
                    0,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    null_mut(),
                )
            };
            if raw != INVALID_HANDLE_VALUE {
                // SAFETY: successful CreateFileW transferred one valid handle.
                return Ok(Self {
                    handle: unsafe { OwnedHandle::from_raw_handle(raw) },
                    deadline,
                });
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
                return Err(error);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // SAFETY: name stays live and NUL-terminated through the bounded wait.
            if unsafe { WaitNamedPipeW(name.as_ptr(), wait_millis(Some(remaining))) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }

    fn trusted_owner(&self, system: bool) -> bool {
        use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
        use windows_sys::Win32::Security::{
            EqualSid, GetTokenInformation, IsWellKnownSid, OWNER_SECURITY_INFORMATION, TOKEN_USER,
            TokenUser, WinBuiltinAdministratorsSid, WinLocalServiceSid, WinLocalSystemSid,
        };
        let (mut owner, mut descriptor) = (null_mut(), null_mut());
        // SAFETY: the pipe was opened with READ_CONTROL and only owner output is requested.
        if unsafe {
            GetSecurityInfo(
                self.handle.as_raw_handle(),
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        } != 0
        {
            return false;
        }
        // SAFETY: owner is a SID in the allocated descriptor and remains live here.
        let trusted = !owner.is_null()
            && unsafe {
                IsWellKnownSid(owner, WinLocalSystemSid) != 0
                    || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
                    || (system
                        && IsWellKnownSid(owner, WinLocalServiceSid) != 0
                        && self.is_running_service())
                    || (!system
                        && current_token().is_some_and(|token| {
                            let mut buffer = [0_usize; 32];
                            let mut size = 0;
                            GetTokenInformation(
                                token.as_raw_handle(),
                                TokenUser,
                                buffer.as_mut_ptr().cast(),
                                size_of_val(&buffer) as u32,
                                &mut size,
                            ) != 0
                                && EqualSid(owner, (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid)
                                    != 0
                        }))
            };
        // SAFETY: GetSecurityInfo allocated the descriptor with LocalAlloc.
        unsafe { LocalFree(descriptor) };
        trusted
    }

    fn is_running_service(&self) -> bool {
        use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
        let mut server = 0;
        // SAFETY: the connected client handle and the writable PID output are live.
        let connected =
            unsafe { GetNamedPipeServerProcessId(self.handle.as_raw_handle(), &mut server) } != 0;
        connected && crate::scm::running_pid() == Some(server)
    }

    fn io(&self) -> PipeIo<'_> {
        PipeIo {
            handle: self.handle.as_raw_handle(),
            stop: None,
            deadline: self.deadline,
        }
    }
}

impl Read for Client {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.io().read(buffer)
    }
}

impl Write for Client {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.io().write(buffer)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct PipeIo<'a> {
    handle: RawHandle,
    stop: Option<&'a Stop>,
    deadline: Instant,
}

impl PipeIo<'_> {
    fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = u32::try_from(buffer.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let result = perform(self.handle, self.stop, Some(self.deadline), |overlapped| {
            // SAFETY: the borrowed buffer and OVERLAPPED stay valid until perform returns.
            submitted(unsafe {
                ReadFile(
                    self.handle,
                    buffer.as_mut_ptr(),
                    length,
                    null_mut(),
                    overlapped,
                )
            })
        });
        match result {
            Err(error)
                if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32)
                    || error.raw_os_error() == Some(ERROR_NO_DATA as i32) =>
            {
                Ok(0)
            }
            result => result.map(|bytes| bytes as usize),
        }
    }

    fn write(&self, buffer: &[u8]) -> io::Result<usize> {
        let length = u32::try_from(buffer.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        perform(self.handle, self.stop, Some(self.deadline), |overlapped| {
            // SAFETY: the borrowed buffer and OVERLAPPED stay valid until perform returns.
            submitted(unsafe {
                WriteFile(self.handle, buffer.as_ptr(), length, null_mut(), overlapped)
            })
        })
        .map(|bytes| bytes as usize)
    }
}

fn submitted(result: i32) -> io::Result<bool> {
    if result != 0 {
        return Ok(false);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
        Ok(false)
    } else {
        Err(error)
    }
}

// The submitter returns true only for a pipe connected before ConnectNamedPipe.
fn perform(
    handle: RawHandle,
    stop: Option<&Stop>,
    deadline: Option<Instant>,
    submit: impl FnOnce(*mut OVERLAPPED) -> io::Result<bool>,
) -> io::Result<u32> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let done = event()?;
    let mut operation = OVERLAPPED {
        hEvent: done.as_raw_handle(),
        ..Default::default()
    };
    let operation = &raw mut operation;
    if submit(operation)? {
        return Ok(0);
    }
    let handles = [done.as_raw_handle(), stop.map_or(null_mut(), Stop::handle)];
    let millis =
        wait_millis(deadline.map(|deadline| deadline.saturating_duration_since(Instant::now())));
    // SAFETY: all passed handles are owned by this operation or borrowed for the wait.
    let wait = unsafe {
        WaitForMultipleObjects(
            if stop.is_some() { 2 } else { 1 },
            handles.as_ptr(),
            0,
            millis,
        )
    };
    let mut bytes = 0;
    if wait != WAIT_OBJECT_0 {
        let error = match wait {
            WAIT_TIMEOUT => io::ErrorKind::TimedOut.into(),
            value if value == WAIT_OBJECT_0 + 1 => io::Error::other("local listener stopped"),
            _ => io::Error::last_os_error(),
        };
        // SAFETY: wait for final completion even when cancellation loses the race.
        unsafe {
            CancelIoEx(handle, operation);
            GetOverlappedResult(handle, operation, &mut bytes, 1);
        }
        return Err(error);
    }
    // SAFETY: completion event is signalled, allocation and handle are still live.
    if unsafe { GetOverlappedResult(handle, operation, &mut bytes, 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(bytes)
}

fn name(instance: &str, control: bool) -> io::Result<Vec<u16>> {
    if instance.is_empty()
        || instance.len() > 64
        || !instance
            .bytes()
            .all(|character| character.is_ascii_alphanumeric() || character == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid pipe instance",
        ));
    }
    let role = if control { "control" } else { "query" };
    Ok(format!(r"\\.\pipe\fortress-v2-{instance}-{role}")
        .encode_utf16()
        .chain([0])
        .collect())
}
