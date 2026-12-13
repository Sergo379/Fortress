use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::slice;

use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

// Windows SDK winternl.h. The class is available from Windows 11 build 26100.4770.
const SYSTEM_BASIC_PROCESS_INFORMATION: i32 = 252;
const INITIAL_BUFFER: usize = 16 * 1024;
const MAX_BUFFER: usize = 1024 * 1024;

#[repr(C)]
struct BasicProcessInformation {
    next_entry_offset: u32,
    pid: usize,
    parent_pid: usize,
    sequence: u64,
    image_name: UNICODE_STRING,
}

type QuerySystemInformation =
    unsafe extern "system" fn(i32, *mut c_void, u32, *mut u32) -> NTSTATUS;
type SystemExport = unsafe extern "system" fn() -> isize;

pub(crate) fn process_sequence(pid: u32) -> Option<u64> {
    // SAFETY: ntdll is loaded for the lifetime of the process. The resolved export
    // uses the system calling convention and the prototype from winternl.h.
    let query: QuerySystemInformation = unsafe {
        let module = GetModuleHandleW(windows_sys::w!("ntdll.dll"));
        if module.is_null() {
            return None;
        }
        std::mem::transmute::<SystemExport, QuerySystemInformation>(GetProcAddress(
            module,
            c"NtQuerySystemInformation".as_ptr().cast(),
        )?)
    };
    let mut buffer = vec![0_u64; INITIAL_BUFFER / size_of::<u64>()];
    loop {
        let capacity = size_of_val(buffer.as_slice());
        let mut returned = 0;
        // SAFETY: the buffer and length output are writable throughout the synchronous
        // call. Returned name pointers are never used and the snapshot is dropped here.
        let status = unsafe {
            query(
                SYSTEM_BASIC_PROCESS_INFORMATION,
                buffer.as_mut_ptr().cast(),
                capacity as u32,
                &mut returned,
            )
        };
        match status {
            0 => {
                if returned as usize > capacity {
                    return None;
                }
                // SAFETY: the aligned allocation is initialized and `returned` was
                // checked against its byte size. This view borrows the live buffer.
                let rows =
                    unsafe { slice::from_raw_parts(buffer.as_ptr().cast(), returned as usize) };
                return find_sequence(rows, pid);
            }
            STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL => {
                let required = (returned as usize).max(capacity * 2);
                if required > MAX_BUFFER {
                    return None;
                }
                buffer.resize(required.div_ceil(size_of::<u64>()), 0);
            }
            _ => return None,
        }
    }
}

fn find_sequence(mut buffer: &[u8], pid: u32) -> Option<u64> {
    const HEADER: usize = size_of::<BasicProcessInformation>();
    const PID: usize = offset_of!(BasicProcessInformation, pid);
    const SEQUENCE: usize = offset_of!(BasicProcessInformation, sequence);
    loop {
        let header = buffer.get(..HEADER)?;
        let next = u32::from_ne_bytes(header[..4].try_into().ok()?) as usize;
        if next != 0 && (next < HEADER || next > buffer.len() - HEADER) {
            return None;
        }
        let candidate =
            usize::from_ne_bytes(header[PID..PID + size_of::<usize>()].try_into().ok()?);
        if candidate == pid as usize {
            let sequence = u64::from_ne_bytes(header[SEQUENCE..SEQUENCE + 8].try_into().ok()?);
            return (sequence != 0).then_some(sequence);
        }
        if next == 0 {
            return None;
        }
        buffer = &buffer[next..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_os_process_sequence_from_bounded_rows() {
        const HEADER: usize = size_of::<BasicProcessInformation>();
        const PID: usize = offset_of!(BasicProcessInformation, pid);
        const SEQUENCE: usize = offset_of!(BasicProcessInformation, sequence);
        let mut rows = [0; HEADER * 2];
        rows[..4].copy_from_slice(&(HEADER as u32).to_ne_bytes());
        rows[HEADER + PID..HEADER + PID + size_of::<usize>()]
            .copy_from_slice(&42_usize.to_ne_bytes());
        rows[HEADER + SEQUENCE..HEADER + SEQUENCE + 8].copy_from_slice(&91_u64.to_ne_bytes());
        assert_eq!(find_sequence(&rows, 42), Some(91));
        assert_eq!(find_sequence(&rows, 43), None);
        assert_eq!(find_sequence(&rows[..rows.len() - 1], 42), None);
        rows[..4].copy_from_slice(&1_u32.to_ne_bytes());
        assert_eq!(find_sequence(&rows, 42), None);
    }
}
