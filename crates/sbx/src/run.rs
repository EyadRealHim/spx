//! Start a program suspended, contain it in a job, inject the hook DLL.

use sbx_core::Handoff;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CreateRestrictedToken, DuplicateTokenEx, FreeSid, GetSidLengthRequired,
    SecurityImpersonation, SetTokenInformation, TokenIntegrityLevel, TokenPrimary, DISABLE_MAX_PRIVILEGE,
    SID_AND_ATTRIBUTES, SID_IDENTIFIER_AUTHORITY, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken,
    ResumeThread, TerminateProcess, WaitForSingleObject, CREATE_SUSPENDED, INFINITE, PROCESS_INFORMATION,
    STARTUPINFOW,
};

use sbx_core::pe::{self, Arch};

const DLL_64: &str = pe::HOOK_DLL_64;
const DLL_32: &str = pe::HOOK_DLL_32;

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

/// Quote one argument the way the C runtime expects to parse it.
fn quote(arg: &str, out: &mut String) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut slashes = 0;
    for c in arg.chars() {
        if c == '\\' {
            slashes += 1;
            continue;
        }
        // Backslashes are only special in front of a quote.
        let n = if c == '"' { slashes * 2 + 1 } else { slashes };
        out.extend(std::iter::repeat_n('\\', n));
        slashes = 0;
        out.push(c);
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
}

fn last_error(what: &str) -> String {
    format!("{what} failed: {}", std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32))
}

/// Copy one hook DLL into the box and return its canonical NUL-terminated path.
fn install_one_dll(
    root: &Path,
    name: &str,
    expected: Arch,
    required: bool,
) -> Result<Option<Vec<u16>>, String> {
    let source = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name(name);
    if !source.exists() {
        return if required { Err(format!("cannot find {}", source.display())) } else { Ok(None) };
    }
    let bytes = std::fs::read(&source).map_err(|e| format!("cannot read {}: {e}", source.display()))?;
    if let Some(actual) = pe::parse_pe_arch(&bytes) {
        if actual != expected {
            return Err(format!(
                "{} has wrong architecture (expected {}, found {})",
                source.display(),
                expected.as_str(),
                actual.as_str()
            ));
        }
    }
    let dest = root.join(name);
    // A running box has the DLL locked; that is fine if it is the same build.
    if std::fs::read(&dest).ok().as_ref() != Some(&bytes) {
        std::fs::write(&dest, bytes)
            .map_err(|e| format!("cannot update {} (box running?): {e}", dest.display()))?;
    }
    // The long, canonical form is what the DLL compares paths against.
    let full = std::fs::canonicalize(&dest).map_err(|e| e.to_string())?;
    let full = full.to_string_lossy();
    let full = full.strip_prefix(r"\\?\").unwrap_or(&full);
    if full.as_bytes().get(1) != Some(&b':') {
        return Err("boxes must be on a local drive".into());
    }
    Ok(Some(wide(OsStr::new(full))))
}

/// Put copies of the hook DLLs in the box (`sbx_hook.dll` required for x64,
/// `sbx_hook32.dll` optional for 32-bit WoW64 processes).
type HookDllPaths = (Option<Vec<u16>>, Option<Vec<u16>>);

fn install_dlls(root: &Path) -> Result<HookDllPaths, String> {
    let dll_64 = install_one_dll(root, DLL_64, Arch::X64, true)?;
    let dll_32 = install_one_dll(root, DLL_32, Arch::X86, false)?;
    Ok((dll_64, dll_32))
}

/// A job that kills everything in the box when `sbx` goes away.
unsafe fn create_job() -> Result<HANDLE, String> {
    let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
    if job.is_null() {
        return Err(last_error("creating the job"));
    }
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if SetInformationJobObject(
        job,
        JobObjectExtendedLimitInformation,
        std::ptr::from_ref(&limits).cast(),
        size_of_val(&limits) as u32,
    ) == 0
    {
        return Err(last_error("setting job limits"));
    }
    // Do not set JobObjectBasicUIRestrictions here: on Windows it causes
    // CreateProcessInternalW to fail with ERROR_NOT_SUPPORTED (50) for
    // Chromium's sandboxed renderer and StorageService child processes.
    Ok(job)
}

unsafe fn active_processes(job: HANDLE) -> u32 {
    let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = std::mem::zeroed();
    let ok = QueryInformationJobObject(
        job,
        JobObjectBasicAccountingInformation,
        std::ptr::from_mut(&mut info).cast(),
        size_of_val(&info) as u32,
        std::ptr::null_mut(),
    );
    if ok == 0 {
        0
    } else {
        info.ActiveProcesses
    }
}

/// Is any process with this (lower case) file name running?
fn is_running(name: &str) -> Result<bool, String> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(last_error("listing processes"));
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot, &mut entry);
        let mut found = false;
        while more != 0 && !found {
            let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
            found = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase() == name;
            more = Process32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
        Ok(found)
    }
}

/// A profile folder per box and browser. It is never created on the real disk,
/// so no browser outside the box can be using it.
fn own_profile(root: &Path, browser: &str) -> Result<String, String> {
    let local = std::env::var("LOCALAPPDATA").map_err(|_| "LOCALAPPDATA is not set")?;
    let name = root.file_name().ok_or("bad box path")?.to_string_lossy();
    Ok(format!(r"--user-data-dir={local}\sbx\profiles\{name}\{browser}"))
}

/// Create a primary token lowered to Low Mandatory Integrity Level (S-1-16-4096).
/// When used with `CreateProcessAsUserW`, the Windows kernel itself denies writes
/// to Medium-IL files, folders, and registry keys even if user-mode hooks are bypassed.
/// Lower an existing token's Mandatory Integrity Level to Low (S-1-16-4096).
unsafe fn set_token_low_il(token: HANDLE) -> Result<(), String> {
    const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
    let authority = SID_IDENTIFIER_AUTHORITY { Value: [0, 0, 0, 0, 0, 16] };
    let mut sid: *mut std::ffi::c_void = std::ptr::null_mut();
    if AllocateAndInitializeSid(
        &authority,
        1,
        sbx_core::security::LOW_INTEGRITY_RID,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        &mut sid,
    ) == 0
    {
        return Err(last_error("creating low-integrity SID"));
    }
    let tml =
        TOKEN_MANDATORY_LABEL { Label: SID_AND_ATTRIBUTES { Sid: sid, Attributes: SE_GROUP_INTEGRITY } };
    let size = size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetSidLengthRequired(1);
    let ok = SetTokenInformation(token, TokenIntegrityLevel, std::ptr::from_ref(&tml).cast(), size);
    FreeSid(sid);
    if ok == 0 {
        return Err(last_error("setting low integrity level"));
    }
    Ok(())
}

/// Lower a suspended child process's primary token to Low IL in place (works
/// for non-admin users without `SeAssignPrimaryTokenPrivilege`).
unsafe fn lower_process_to_low_il(process: HANDLE) -> Result<(), String> {
    let mut token: HANDLE = std::ptr::null_mut();
    if OpenProcessToken(process, TOKEN_ADJUST_DEFAULT | TOKEN_QUERY, &mut token) == 0 {
        return Err(last_error("opening child process token"));
    }
    let res = set_token_low_il(token);
    CloseHandle(token);
    res
}

unsafe fn create_low_il_token() -> Result<HANDLE, String> {
    let mut current: HANDLE = std::ptr::null_mut();
    if OpenProcessToken(
        GetCurrentProcess(),
        TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
        &mut current,
    ) == 0
    {
        return Err(last_error("opening process token"));
    }
    let mut low_token: HANDLE = std::ptr::null_mut();
    let dup_ok = DuplicateTokenEx(
        current,
        TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
        std::ptr::null(),
        SecurityImpersonation,
        TokenPrimary,
        &mut low_token,
    );
    CloseHandle(current);
    if dup_ok == 0 {
        return Err(last_error("duplicating token"));
    }

    // Strip all non-essential privileges (leaving SeChangeNotifyPrivilege) so the
    // process runs with both a restricted token and Low Mandatory Integrity Level.
    let mut restricted: HANDLE = std::ptr::null_mut();
    let res_ok = CreateRestrictedToken(
        low_token,
        DISABLE_MAX_PRIVILEGE,
        0,
        std::ptr::null(),
        0,
        std::ptr::null(),
        0,
        std::ptr::null(),
        &mut restricted,
    );
    CloseHandle(low_token);
    if res_ok == 0 {
        return Err(last_error("creating restricted token"));
    }
    let low_token = restricted;

    if let Err(e) = set_token_low_il(low_token) {
        CloseHandle(low_token);
        return Err(e);
    }
    Ok(low_token)
}

/// Label only the box's writable shadow directories (`drive` and `deleted`) as
/// Low Mandatory Integrity Level (`(OI)(CI)L`, inherited by new files/subfolders)
/// so a `--low-il` process can save inside its own box while `sbx.conf`, the
/// box root, and the hook DLLs stay protected at Medium IL.
fn label_writable_box_low_il(root: &Path) -> Result<(), String> {
    for sub in ["drive", "deleted"] {
        let dir = root.join(sub);
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        let out = std::process::Command::new("icacls")
            .arg(&dir)
            .args(["/setintegritylevel", "(OI)(CI)L", "/Q"])
            .output()
            .map_err(|e| format!("cannot run icacls on {}: {e}", dir.display()))?;
        if !out.status.success() {
            return Err(format!(
                "icacls failed for {}: {}",
                dir.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    Ok(())
}

pub fn run(root: &Path, program: &str, args: &[&str], low_il: bool) -> Result<u32, String> {
    let mut args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    match sbx_core::handoff(program, &args.iter().map(String::as_str).collect::<Vec<_>>()) {
        Some(Handoff::OwnProfile(name)) => {
            args.insert(0, own_profile(root, &name)?);
            eprintln!("sbx: {name} uses a separate profile kept in this box");
        }
        Some(Handoff::MustNotRun(name)) if is_running(&name)? => {
            return Err(format!(
                "not started: {name} is already running, and a new launch would open in that copy, \
                 outside the box.\nClose every {name} and try again."
            ));
        }
        _ => {}
    }
    let (dll_64, dll_32) = install_dlls(root)?;
    let mut line = String::new();
    quote(program, &mut line);
    for arg in &args {
        line.push(' ');
        quote(arg, &mut line);
    }
    let mut line = wide(OsStr::new(&line));
    let app = {
        let layout = sbx_core::BoxLayout::new(&root.to_string_lossy());
        let cwd = std::env::current_dir().ok().map(|p| p.to_string_lossy().into_owned());
        sbx_core::resolve_in_box(&layout, program, cwd.as_deref()).and_then(|v| {
            let shadow = layout.shadow(&v);
            if Path::new(&shadow).is_file() {
                Some(wide(OsStr::new(&shadow)))
            } else if !program.to_ascii_lowercase().ends_with(".exe") {
                let with_exe = format!("{shadow}.exe");
                Path::new(&with_exe).is_file().then(|| wide(OsStr::new(&with_exe)))
            } else {
                None
            }
        })
    };
    let app_ptr = app.as_ref().map_or(std::ptr::null(), |b| b.as_ptr());
    // The hook DLL records what it did with each child process here.
    let log = root.join("sbx.log");
    let _ = std::fs::remove_file(&log);

    unsafe {
        let job = create_job()?;
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = size_of::<STARTUPINFOW>() as u32;
        let mut process: PROCESS_INFORMATION = std::mem::zeroed();
        let mut lowered_after_spawn = false;
        let started = if low_il {
            label_writable_box_low_il(root)?;
            eprintln!("sbx: running with Low Integrity token (kernel-enforced write restrictions)");
            let token = create_low_il_token()?;
            let ok = CreateProcessAsUserW(
                token,
                app_ptr,
                line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                CREATE_SUSPENDED,
                std::ptr::null(),
                std::ptr::null(),
                &startup,
                &mut process,
            );
            let err = if ok == 0 { GetLastError() } else { 0 };
            CloseHandle(token);
            if ok != 0 {
                ok
            } else if err == 1314
            /* ERROR_PRIVILEGE_NOT_HELD */
            {
                lowered_after_spawn = true;
                CreateProcessW(
                    app_ptr,
                    line.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1,
                    CREATE_SUSPENDED,
                    std::ptr::null(),
                    std::ptr::null(),
                    &startup,
                    &mut process,
                )
            } else {
                0
            }
        } else {
            CreateProcessW(
                app_ptr,
                line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                CREATE_SUSPENDED,
                std::ptr::null(),
                std::ptr::null(),
                &startup,
                &mut process,
            )
        };
        if started == 0 {
            return Err(last_error(&format!("starting '{program}'")));
        }

        // If anything goes wrong the program must not run unboxed.
        let contained = if AssignProcessToJobObject(job, process.hProcess) == 0 {
            Err(last_error("adding the program to the job"))
        } else if low_il {
            // Inject before lowering the token so network/IPC/config hooks
            // (sbx.conf, \Device\Afd, privileged named pipes) are active alongside
            // the kernel-enforced Low-IL write boundary.
            if lowered_after_spawn {
                sbx_core::inject::inject_pair(process.hProcess, dll_64.as_deref(), dll_32.as_deref())
                    .map_err(str::to_string)
                    .and_then(|()| lower_process_to_low_il(process.hProcess))
            } else {
                sbx_core::inject::inject_pair(process.hProcess, dll_64.as_deref(), dll_32.as_deref())
                    .map_err(str::to_string)
            }
        } else {
            sbx_core::inject::inject_pair(process.hProcess, dll_64.as_deref(), dll_32.as_deref())
                .map_err(str::to_string)
        };
        if let Err(e) = contained {
            TerminateProcess(process.hProcess, 1);
            return Err(e);
        }
        ResumeThread(process.hThread);
        WaitForSingleObject(process.hProcess, INFINITE);
        let mut code = 1;
        GetExitCodeProcess(process.hProcess, &mut code);
        // Children may outlive the first program.
        while active_processes(job) > 0 {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        CloseHandle(job);
        if let Ok(children) = std::fs::read_to_string(&log) {
            for line in children.lines().filter(|l| l.starts_with("sbx: blocked")) {
                eprintln!("{line}");
            }
        }
        if code != 0 {
            eprintln!("sbx: the program exited with code {code:#x}");
        }
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quoted(arg: &str) -> String {
        let mut out = String::new();
        quote(arg, &mut out);
        out
    }

    #[test]
    fn quotes_plain_and_special_args_for_windows_crt() {
        assert_eq!(quoted("simple"), "simple");
        assert_eq!(quoted(r"C:\Tools\app.exe"), r"C:\Tools\app.exe");
        assert_eq!(quoted(""), "\"\"");
        assert_eq!(quoted("two words"), "\"two words\"");
        assert_eq!(quoted("a\tb"), "\"a\tb\"");
        assert_eq!(quoted(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quoted(r"C:\My Dir\"), r#""C:\My Dir\\""#);
        assert_eq!(quoted(r#"a\\"b"#), r#""a\\\\\"b""#);
        assert_eq!(quoted(r"a\b c"), r#""a\b c""#);
    }
}
