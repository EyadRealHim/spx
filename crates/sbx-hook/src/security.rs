//! Block cross-process handle opens with injection/tampering rights (P3.2).

use crate::nt::{self, ObjectAttributes, Original, Status};
use crate::Guard;
use sbx_core::security::should_block_open_process;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Threading::GetCurrentProcessId;

#[repr(C)]
struct ClientId {
    unique_process: HANDLE,
    unique_thread: HANDLE,
}

type OpenProcess =
    unsafe extern "system" fn(*mut HANDLE, u32, *const ObjectAttributes, *const ClientId) -> Status;

static OPEN_PROCESS: Original<OpenProcess> = Original::empty();

pub unsafe fn install() -> Result<(), String> {
    OPEN_PROCESS.hook("ntdll.dll", "NtOpenProcess", open_process)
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
