//! Block cross-process handle and thread opens with injection/tampering rights (P3.2).

use crate::nt::{self, ObjectAttributes, Original, Status};
use crate::Guard;
use sbx_core::security::{
    is_dangerous_thread_access, should_block_open_process, should_block_open_thread,
};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Threading::{GetCurrentProcessId, GetProcessIdOfThread};

#[repr(C)]
struct ClientId {
    unique_process: HANDLE,
    unique_thread: HANDLE,
}

type OpenProcess =
    unsafe extern "system" fn(*mut HANDLE, u32, *const ObjectAttributes, *const ClientId) -> Status;
type OpenThread =
    unsafe extern "system" fn(*mut HANDLE, u32, *const ObjectAttributes, *const ClientId) -> Status;

static OPEN_PROCESS: Original<OpenProcess> = Original::empty();
static OPEN_THREAD: Original<OpenThread> = Original::empty();

pub unsafe fn install() -> Result<(), String> {
    OPEN_PROCESS.hook("ntdll.dll", "NtOpenProcess", open_process)?;
    OPEN_THREAD.hook("ntdll.dll", "NtOpenThread", open_thread)
}

unsafe extern "system" fn open_process(
    handle: *mut HANDLE,
    access: u32,
    oa: *const ObjectAttributes,
    client_id: *const ClientId,
) -> Status {
    let call = || OPEN_PROCESS.get()(handle, access, oa, client_id);
    let Some(_guard) = Guard::enter() else { return call() };
    if !client_id.is_null() {
        let target_pid = (*client_id).unique_process as usize as u32;
        if should_block_open_process(GetCurrentProcessId(), target_pid, access) {
            return nt::ACCESS_DENIED;
        }
    }
    call()
}

unsafe extern "system" fn open_thread(
    handle: *mut HANDLE,
    access: u32,
    oa: *const ObjectAttributes,
    client_id: *const ClientId,
) -> Status {
    const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
    let call = || OPEN_THREAD.get()(handle, access, oa, client_id);
    let Some(_guard) = Guard::enter() else { return call() };
    if !client_id.is_null() && is_dangerous_thread_access(access) {
        let self_pid = GetCurrentProcessId();
        let known_pid = (*client_id).unique_process as usize as u32;
        if known_pid != 0 {
            if should_block_open_thread(self_pid, known_pid, access) {
                return nt::ACCESS_DENIED;
            }
        } else {
            // Win32 OpenThread passes unique_process = 0; resolve owner PID read-only.
            let mut ro: HANDLE = std::ptr::null_mut();
            let status = OPEN_THREAD.get()(&mut ro, THREAD_QUERY_LIMITED_INFORMATION, oa, client_id);
            if status >= 0 && !ro.is_null() {
                let owner_pid = GetProcessIdOfThread(ro);
                CloseHandle(ro);
                if should_block_open_thread(self_pid, owner_pid, access) {
                    return nt::ACCESS_DENIED;
                }
            }
        }
    }
    call()
}
