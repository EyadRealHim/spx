//! Child processes get the DLL too.

use crate::nt::Original;
use crate::{state, Guard};
use std::ffi::c_void;
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, SetLastError, ERROR_ACCESS_DENIED, HANDLE};
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsTokenRestricted,
    TokenIntegrityLevel, TokenIsAppContainer, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows_sys::Win32::System::SystemServices::SECURITY_MANDATORY_MEDIUM_RID;
use windows_sys::Win32::System::Threading::{
    OpenProcessToken, ResumeThread, TerminateProcess, CREATE_SUSPENDED, PROCESS_INFORMATION,
};

/// All of `CreateProcess{,AsUser}{A,W}` end up here.
type CreateProcessInternal = unsafe extern "system" fn(
    HANDLE,
    *const u16,
    *mut u16,
    *const c_void,
    *const c_void,
    i32,
    u32,
    *const c_void,
    *const u16,
    *const c_void,
    *mut PROCESS_INFORMATION,
    *mut HANDLE,
) -> i32;

static CREATE_PROCESS: Original<CreateProcessInternal> = Original::empty();

pub unsafe fn install() -> Result<(), String> {
    CREATE_PROCESS.hook("kernelbase.dll", "CreateProcessInternalW", create_process)
}

unsafe extern "system" fn create_process(
    token: HANDLE,
    application: *const u16,
    command_line: *mut u16,
    process_attributes: *const c_void,
    thread_attributes: *const c_void,
    inherit: i32,
    flags: u32,
    environment: *const c_void,
    directory: *const u16,
    startup: *const c_void,
    info: *mut PROCESS_INFORMATION,
    new_token: *mut HANDLE,
) -> i32 {
    let (app_buf, dir_buf) = {
        let _guard = Guard::enter();
        let dir_str = read_wide_z(directory);
        let cwd = dir_str.or_else(|| std::env::current_dir().ok().map(|p| p.to_string_lossy().into_owned()));
        let app_buf = resolve_box_exe(application, command_line, cwd.as_deref());
        let dir_buf = resolve_box_dir(directory);
        (app_buf, dir_buf)
    };
    let app_ptr = app_buf.as_ref().map_or(application, |b| b.as_ptr());
    let dir_ptr = dir_buf.as_ref().map_or(directory, |b| b.as_ptr());
    let ok = CREATE_PROCESS.get()(
        token,
        app_ptr,
        command_line,
        process_attributes,
        thread_attributes,
        inherit,
        flags | CREATE_SUSPENDED,
        environment,
        dir_ptr,
        startup,
        info,
        new_token,
    );
    if ok == 0 {
        let err = GetLastError();
        let command = if command_line.is_null() { application } else { command_line };
        let _guard = Guard::enter();
        log(&format!("CreateProcess failed (err={err}, flags={flags:#x})"), command);
        SetLastError(err);
        return ok;
    }
    let command = if command_line.is_null() { application } else { command_line };
    let injected = {
        let _guard = Guard::enter();
        if let Some(reason) = sandbox_reason((*info).hProcess, token) {
            // Windows already restricts its writes, and hooking ntdll here
            // collides with Chromium's own sandbox init (blank tabs).
            log(&format!("left to Windows' sandbox ({reason})"), command);
            Ok(())
        } else {
            log("injecting", command);
            let st = state();
            sbx_core::inject::inject_pair((*info).hProcess, st.dll_64.as_deref(), st.dll_32.as_deref())
                .inspect(|()| log("injected", command))
        }
    };
    if let Err(e) = injected {
        // Never let a child run outside the box.
        let what = format!("blocked a child process: {e}");
        eprintln!("sbx: {what}");
        log(&what, command);
        TerminateProcess((*info).hProcess, 1);
        CloseHandle((*info).hThread);
        CloseHandle((*info).hProcess);
        *info = std::mem::zeroed();
        SetLastError(ERROR_ACCESS_DENIED);
        return 0;
    }
    if flags & CREATE_SUSPENDED == 0 {
        ResumeThread((*info).hThread);
    }
    ok
}

/// Is the process already restricted by Windows (below medium integrity,
/// restricted token, or AppContainer)? If so, Windows restricts its writes
/// and injecting `sbx_hook.dll` breaks Chromium's own sandbox init.
/// If the token cannot be read, fail closed and return `None`.
unsafe fn sandbox_reason(process: HANDLE, passed_token: HANDLE) -> Option<&'static str> {
    let mut token: HANDLE = std::ptr::null_mut();
    if OpenProcessToken(process, TOKEN_QUERY, &mut token) != 0 {
        let reason = token_sandbox_reason(token);
        CloseHandle(token);
        if reason.is_some() {
            return reason;
        }
    }
    if !passed_token.is_null() {
        return token_sandbox_reason(passed_token);
    }
    None
}

unsafe fn token_sandbox_reason(token: HANDLE) -> Option<&'static str> {
    // 1. Below medium integrity level.
    let mut buffer = [0u64; 16];
    let mut length = 0;
    if GetTokenInformation(
        token,
        TokenIntegrityLevel,
        buffer.as_mut_ptr().cast(),
        size_of_val(&buffer) as u32,
        &mut length,
    ) != 0
    {
        let sid = (*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        let count = *GetSidSubAuthorityCount(sid);
        if count > 0 && *GetSidSubAuthority(sid, u32::from(count) - 1) < SECURITY_MANDATORY_MEDIUM_RID as u32
        {
            return Some("low IL");
        }
    }
    // 2. Restricted token (e.g. Chromium renderer/utility sandbox).
    if IsTokenRestricted(token) != 0 {
        return Some("restricted token");
    }
    // 3. AppContainer / LPAC sandbox.
    let mut app_container: u32 = 0;
    let mut ac_len = 0;
    if GetTokenInformation(
        token,
        TokenIsAppContainer,
        std::ptr::from_mut(&mut app_container).cast(),
        size_of_val(&app_container) as u32,
        &mut ac_len,
    ) != 0
        && app_container != 0
    {
        return Some("app container");
    }
    None
}

/// Note what happened to a child in the box's log. Programs with windows often
/// have no console, so the log is what gets seen.
unsafe fn log(what: &str, command: *const u16) {
    // Long enough to show the program and its `--type=`.
    let mut len = 0;
    while !command.is_null() && len < 300 && *command.add(len) != 0 {
        len += 1;
    }
    let command = if command.is_null() {
        String::new()
    } else {
        String::from_utf16_lossy(std::slice::from_raw_parts(command, len))
    };
    // Our own write, so it must not be redirected or refused.
    let _guard = Guard::enter();
    let path = format!(r"{}\sbx.log", state().layout.root);
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let line = format!("sbx: {what}: {command}\n");
        let _ = std::io::Write::write_all(&mut file, line.as_bytes());
    }
}

unsafe fn read_wide_z(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0;
    while len < 32768 && *ptr.add(len) != 0 {
        len += 1;
    }
    Some(String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len)))
}

unsafe fn resolve_box_exe(
    application: *const u16,
    command_line: *const u16,
    base_dir: Option<&str>,
) -> Option<Vec<u16>> {
    let raw = if !application.is_null() {
        read_wide_z(application)?
    } else {
        let line = read_wide_z(command_line)?;
        sbx_core::first_token(&line).to_string()
    };
    let layout = &state().layout;
    let v = sbx_core::resolve_in_box(layout, &raw, base_dir)?;
    let shadow = layout.shadow(&v);
    let candidate = if Path::new(&shadow).is_file() {
        Some(shadow)
    } else if !raw.to_ascii_lowercase().ends_with(".exe") {
        let with_exe = format!("{shadow}.exe");
        Path::new(&with_exe).is_file().then_some(with_exe)
    } else {
        None
    }?;
    Some(candidate.encode_utf16().chain([0]).collect())
}

unsafe fn resolve_box_dir(directory: *const u16) -> Option<Vec<u16>> {
    let raw = read_wide_z(directory)?;
    let layout = &state().layout;
    let v = sbx_core::resolve_in_box(layout, &raw, None)?;
    let shadow = layout.shadow(&v);
    Path::new(&shadow).is_dir().then(|| shadow.encode_utf16().chain([0]).collect())
}
