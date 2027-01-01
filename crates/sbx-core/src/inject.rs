//! Load the matching hook DLL into a freshly created, suspended process
//! (64-bit `sbx_hook.dll` or 32-bit `sbx_hook32.dll`).

use crate::pe::{self, Arch};
use std::ffi::c_void;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_BAD_LENGTH, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, CreateRemoteThread, GetExitCodeThread, GetProcessId, IsWow64Process, TerminateProcess,
    WaitForSingleObject, PROCESS_INFORMATION, STARTUPINFOW,
};

const ERROR_PARTIAL_COPY: u32 = 299;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Detect the target process's architecture (`X64` or `X86`).
///
/// # Safety
/// `process` must be a valid handle with `PROCESS_QUERY_INFORMATION` or
/// `PROCESS_QUERY_LIMITED_INFORMATION`.
pub unsafe fn target_arch(process: HANDLE) -> Result<Arch, &'static str> {
    let mut wow64 = 0;
    if IsWow64Process(process, &mut wow64) == 0 {
        return Err("could not determine target process architecture");
    }
    Ok(Arch::from_wow64(wow64 != 0))
}

/// Inject a same-architecture hook DLL (NUL-terminated UTF-16 path).
///
/// # Safety
/// `process` must be a process handle with full access.
pub unsafe fn inject(process: HANDLE, dll: &[u16]) -> Result<(), &'static str> {
    match Arch::current() {
        Arch::X64 => inject_pair(process, Some(dll), None),
        Arch::X86 => inject_pair(process, None, Some(dll)),
    }
}

/// Inject whichever hook DLL (`dll_64` or `dll_32`) matches the target
/// process's architecture. Supports both same-architecture and cross-bitness
/// (e.g. 64-bit launcher into a 32-bit WoW64 process) injection.
///
/// # Safety
/// `process` must be a process handle with full access.
pub unsafe fn inject_pair(
    process: HANDLE,
    dll_64: Option<&[u16]>,
    dll_32: Option<&[u16]>,
) -> Result<(), &'static str> {
    let target = target_arch(process)?;
    let dll = pe::select_hook_dll(target, dll_64, dll_32)?;
    let bytes = std::mem::size_of_val(dll);
    let remote = VirtualAllocEx(process, std::ptr::null(), bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if remote.is_null() {
        return Err("could not allocate memory in the process");
    }
    let result = if target == Arch::current() {
        load_with_local_load_library(process, remote, dll, bytes)
    } else {
        load_cross_arch(process, remote, dll, bytes, target)
    };
    VirtualFreeEx(process, remote, 0, MEM_RELEASE);
    result
}

unsafe fn load_with_local_load_library(
    process: HANDLE,
    remote: *mut c_void,
    dll: &[u16],
    bytes: usize,
) -> Result<(), &'static str> {
    // kernel32 sits at the same address in every process of the same bitness.
    let kernel32 = GetModuleHandleA(c"kernel32.dll".as_ptr().cast());
    let load_library =
        GetProcAddress(kernel32, c"LoadLibraryW".as_ptr().cast()).ok_or("LoadLibraryW not found")?;
    let start: unsafe extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(load_library);
    write_and_run_loader(process, remote, dll, bytes, start)
}

unsafe fn load_cross_arch(
    process: HANDLE,
    remote: *mut c_void,
    dll: &[u16],
    bytes: usize,
    target: Arch,
) -> Result<(), &'static str> {
    let pid = GetProcessId(process);
    if pid == 0 {
        return Err("could not read target process ID");
    }
    let addr = match find_remote_module_base(pid, "kernel32.dll", target) {
        Ok(base) => {
            let rva = resolve_remote_export_rva(process, base, target, "LoadLibraryW")?;
            base.checked_add(rva as usize).ok_or("LoadLibraryW address overflow")?
        }
        Err((ERROR_PARTIAL_COPY, _)) if target == Arch::X86 => cached_wow64_load_library()?,
        Err((_, msg)) => return Err(msg),
    };
    let start: unsafe extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(addr);
    write_and_run_loader(process, remote, dll, bytes, start)
}

/// Resolve 32-bit `kernel32.dll!LoadLibraryW` once per process using a brief
/// hidden `SysWOW64\cmd.exe` probe. Windows KnownDlls maps 32-bit `kernel32.dll`
/// at the same base address across all WoW64 processes for the current boot, so
/// the real target never needs to be resumed unhooked.
unsafe fn cached_wow64_load_library() -> Result<usize, &'static str> {
    static ADDR: OnceLock<Result<usize, &'static str>> = OnceLock::new();
    *ADDR.get_or_init(|| probe_wow64_load_library())
}

unsafe fn probe_wow64_load_library() -> Result<usize, &'static str> {
    let mut cmd: Vec<u16> =
        "C:\\Windows\\SysWOW64\\cmd.exe /c ping -n 2 127.0.0.1 >nul\0".encode_utf16().collect();
    let mut si: STARTUPINFOW = std::mem::zeroed();
    si.cb = size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
    if CreateProcessW(
        std::ptr::null(),
        cmd.as_mut_ptr(),
        std::ptr::null(),
        std::ptr::null(),
        0,
        CREATE_NO_WINDOW,
        std::ptr::null(),
        std::ptr::null(),
        &si,
        &mut pi,
    ) == 0
    {
        return Err("could not launch WoW64 probe process");
    }
    let mut result = Err("could not resolve 32-bit kernel32.dll!LoadLibraryW");
    for _ in 0..50 {
        if let Ok(base) = find_remote_module_base(pi.dwProcessId, "kernel32.dll", Arch::X86) {
            if let Ok(rva) = resolve_remote_export_rva(pi.hProcess, base, Arch::X86, "LoadLibraryW") {
                if let Some(addr) = base.checked_add(rva as usize) {
                    result = Ok(addr);
                    break;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    result
}

unsafe fn write_and_run_loader(
    process: HANDLE,
    remote: *mut c_void,
    dll: &[u16],
    bytes: usize,
    start: unsafe extern "system" fn(*mut c_void) -> u32,
) -> Result<(), &'static str> {
    if WriteProcessMemory(process, remote, dll.as_ptr().cast(), bytes, std::ptr::null_mut()) == 0 {
        return Err("could not write to the process");
    }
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

unsafe fn find_remote_module_base(
    pid: u32,
    wanted: &str,
    target: Arch,
) -> Result<usize, (u32, &'static str)> {
    let flags = TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32;
    let mut snapshot = INVALID_HANDLE_VALUE;
    let mut last_err = 0u32;
    for _ in 0..20 {
        snapshot = CreateToolhelp32Snapshot(flags, pid);
        if snapshot != INVALID_HANDLE_VALUE {
            break;
        }
        last_err = GetLastError();
        if last_err != ERROR_BAD_LENGTH {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    if snapshot == INVALID_HANDLE_VALUE {
        return Err((last_err, "could not enumerate modules in the target process"));
    }
    let mut entry: MODULEENTRY32W = std::mem::zeroed();
    entry.dwSize = size_of::<MODULEENTRY32W>() as u32;
    let mut found = None;
    let mut more = Module32FirstW(snapshot, &mut entry);
    while more != 0 {
        let len = entry.szModule.iter().position(|&c| c == 0).unwrap_or(entry.szModule.len());
        let name = String::from_utf16_lossy(&entry.szModule[..len]);
        if name.eq_ignore_ascii_case(wanted) {
            let base = entry.modBaseAddr as usize;
            let matches_arch = match target {
                Arch::X86 => base <= u32::MAX as usize,
                Arch::X64 => base > u32::MAX as usize || cfg!(target_pointer_width = "64"),
            };
            if matches_arch {
                found = Some(base);
                break;
            }
        }
        more = Module32NextW(snapshot, &mut entry);
    }
    CloseHandle(snapshot);
    found.ok_or((0, "could not locate target kernel32.dll base address"))
}

unsafe fn resolve_remote_export_rva(
    process: HANDLE,
    module_base: usize,
    expected_arch: Arch,
    symbol: &str,
) -> Result<u32, &'static str> {
    let mut header = vec![0u8; 4096];
    let mut read = 0usize;
    if ReadProcessMemory(
        process,
        module_base as *const c_void,
        header.as_mut_ptr().cast(),
        header.len(),
        &mut read,
    ) == 0
        || read == 0
    {
        return Err("could not read target module PE header");
    }
    header.truncate(read);
    let (arch, export_dir) =
        pe::parse_export_directory(&header).ok_or("could not parse target module export directory")?;
    if arch != expected_arch {
        return Err("target module architecture mismatch");
    }
    let export_addr =
        module_base.checked_add(export_dir.rva as usize).ok_or("target export directory address overflow")?;
    let mut section = vec![0u8; export_dir.size as usize];
    let mut sec_read = 0usize;
    if ReadProcessMemory(
        process,
        export_addr as *const c_void,
        section.as_mut_ptr().cast(),
        section.len(),
        &mut sec_read,
    ) == 0
        || sec_read < 40
    {
        return Err("could not read target module export table");
    }
    section.truncate(sec_read);
    pe::find_export_rva(&section, export_dir.rva, symbol)
        .ok_or("could not find LoadLibraryW in target kernel32.dll")
}
