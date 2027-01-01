//! `sbx_hook.dll`: injected into sandboxed programs.
//!
//! User-mode hooks on ntdll. This redirects well-behaved programs; it is not a
//! security boundary (direct system calls go around it).
#![cfg(windows)]
#![allow(clippy::too_many_arguments)]

mod files;
mod listing;
mod nt;
mod process;
mod registry;
mod security;

use sbx_core::config::{BoxConfig, CONFIG_FILE};
use sbx_core::pe::{self, Arch};
use sbx_core::BoxLayout;
use std::ffi::c_void;
use std::os::windows::ffi::OsStringExt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{GetLastError, SetLastError, HINSTANCE};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows_sys::Win32::System::Threading::{TlsAlloc, TlsGetValue, TlsSetValue, TLS_OUT_OF_INDEXES};

pub(crate) struct State {
    pub layout: BoxLayout,
    pub config: BoxConfig,
    /// NUL-terminated path of the 64-bit hook DLL, if available in the box.
    pub dll_64: Option<Vec<u16>>,
    /// NUL-terminated path of the 32-bit hook DLL, if available in the box.
    pub dll_32: Option<Vec<u16>>,
}

static STATE: OnceLock<State> = OnceLock::new();
static TLS: AtomicU32 = AtomicU32::new(TLS_OUT_OF_INDEXES);

pub(crate) fn state() -> &'static State {
    // Set before any hook is enabled.
    STATE.get().expect("sbx state")
}

/// Marks this thread as running sandbox code, so the file operations we do
/// ourselves are not redirected again. Also keeps the thread's last error.
pub(crate) struct Guard(u32);

impl Guard {
    pub fn enter() -> Option<Guard> {
        let index = TLS.load(Ordering::Relaxed);
        unsafe {
            let error = GetLastError();
            let busy = !TlsGetValue(index).is_null();
            if !busy {
                TlsSetValue(index, std::ptr::without_provenance_mut(1));
            }
            SetLastError(error);
            // Not `then_some`: that would build and drop a Guard when busy,
            // clearing the flag of the outer call.
            (!busy).then(|| Guard(index))
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        unsafe {
            let error = GetLastError();
            TlsSetValue(self.0, std::ptr::null());
            SetLastError(error);
        }
    }
}

unsafe fn attach(module: HINSTANCE) -> Result<(), String> {
    let mut buf = vec![0u16; 32768];
    let len = GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) as usize;
    if len == 0 || len >= buf.len() {
        return Err("no module path".into());
    }
    let path = std::ffi::OsString::from_wide(&buf[..len]).into_string().map_err(|_| "bad module path")?;
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    let (root, _) = path.rsplit_once('\\').ok_or("bad module path")?;
    let current_dll: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let other_arch = match Arch::current() {
        Arch::X64 => Arch::X86,
        Arch::X86 => Arch::X64,
    };
    let other_path = pe::hook_dll_for_root(root, other_arch);
    let other_dll =
        std::path::Path::new(&other_path).is_file().then(|| other_path.encode_utf16().chain([0]).collect());
    let (dll_64, dll_32) = match Arch::current() {
        Arch::X64 => (Some(current_dll), other_dll),
        Arch::X86 => (other_dll, Some(current_dll)),
    };
    let cfg_path = format!(r"{root}\{CONFIG_FILE}");
    let config = std::fs::read_to_string(&cfg_path).map(|s| BoxConfig::parse(&s)).unwrap_or_default();
    STATE
        .set(State { layout: BoxLayout::new(root), config, dll_64, dll_32 })
        .map_err(|_| "attached twice")?;

    let index = TlsAlloc();
    if index == TLS_OUT_OF_INDEXES {
        return Err("no TLS slot".into());
    }
    TLS.store(index, Ordering::Relaxed);

    files::install()?;
    listing::install()?;
    registry::install()?;
    process::install()?;
    security::install()?;
    minhook::MinHook::enable_all_hooks().map_err(|e| format!("enable hooks: {e:?}"))
}

/// Append a single diagnostic refusal line to `<box>\sbx.log`.
///
/// Caller MUST already hold a `Guard` so this append is not redirected or recursed.
pub(crate) fn log_refusal(kind: &str, detail: &str) {
    let Some(st) = STATE.get() else { return };
    let path = format!(r"{}\sbx.log", st.layout.root);
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let line = format!("sbx: denied ({kind}): {detail}\n");
        let _ = std::io::Write::write_all(&mut file, line.as_bytes());
    }
}

/// # Safety
/// Called by the Windows loader.
#[no_mangle]
pub unsafe extern "system" fn DllMain(module: HINSTANCE, reason: u32, _reserved: *mut c_void) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        // Returning FALSE makes the launcher kill the program: fail closed.
        if let Err(e) = attach(module) {
            eprintln!("sbx: {e}");
            return 0;
        }
    }
    1
}
