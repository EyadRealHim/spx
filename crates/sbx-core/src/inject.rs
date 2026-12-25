//! Load the hook DLL into a freshly created, suspended process.

use std::ffi::c_void;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    CreateRemoteThread, GetExitCodeThread, IsWow64Process, WaitForSingleObject,
};

/// `dll` must be a NUL-terminated UTF-16 path.
///
/// # Safety
/// `process` must be a process handle with full access.
pub unsafe fn inject(process: HANDLE, dll: &[u16]) -> Result<(), &'static str> {
    let mut wow64 = 0;
    if IsWow64Process(process, &mut wow64) == 0 || wow64 != 0 {
        return Err("32-bit programs are not supported yet");
    }
    let bytes = std::mem::size_of_val(dll);
    let remote = VirtualAllocEx(process, std::ptr::null(), bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if remote.is_null() {
        return Err("could not allocate memory in the process");
    }
    let result = load(process, remote, dll, bytes);
    VirtualFreeEx(process, remote, 0, MEM_RELEASE);
    result
}

unsafe fn load(process: HANDLE, remote: *mut c_void, dll: &[u16], bytes: usize) -> Result<(), &'static str> {
    if WriteProcessMemory(process, remote, dll.as_ptr().cast(), bytes, std::ptr::null_mut()) == 0 {
        return Err("could not write to the process");
    }
    // kernel32 sits at the same address in every process of the same bitness.
    let kernel32 = GetModuleHandleA(c"kernel32.dll".as_ptr().cast());
    let load_library =
        GetProcAddress(kernel32, c"LoadLibraryW".as_ptr().cast()).ok_or("LoadLibraryW not found")?;
    let start: unsafe extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(load_library);
    let thread =
        CreateRemoteThread(process, std::ptr::null(), 0, Some(start), remote, 0, std::ptr::null_mut());
    if thread.is_null() {
        return Err("could not start the loader thread");
    }
    let mut module = 0;
    let ok = WaitForSingleObject(thread, 30_000) == WAIT_OBJECT_0
        && GetExitCodeThread(thread, &mut module) != 0
        && module != 0;
    CloseHandle(thread);
    if ok {
        Ok(())
    } else {
        Err("the hook DLL failed to load")
    }
}
