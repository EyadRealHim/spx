//! Folder listings that show the real folder and the box's folder as one.

use crate::files::{handle_vpath, is_hidden};
use crate::nt::{self, IoStatusBlock, Original, Status, UnicodeString};
use crate::{state, Guard};
use sbx_core::dirinfo::{self, Record};
use sbx_core::config::FilePolicy;
use sbx_core::{InBox, VPath};
use std::collections::HashMap;
use std::ffi::c_void;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, SYNCHRONIZE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcessId, GetProcessId, SetEvent};

type QueryDirectory = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    *const c_void,
    *const c_void,
    *mut IoStatusBlock,
    *mut u8,
    u32,
    u32,
    u8,
    *const UnicodeString,
    u8,
) -> Status;
type QueryDirectoryEx = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    *const c_void,
    *const c_void,
    *mut IoStatusBlock,
    *mut u8,
    u32,
    u32,
    u32,
    *const UnicodeString,
) -> Status;
type Close = unsafe extern "system" fn(HANDLE) -> Status;
type DuplicateObject =
    unsafe extern "system" fn(HANDLE, HANDLE, HANDLE, *mut HANDLE, u32, u32, u32) -> Status;

static QUERY_DIRECTORY: Original<QueryDirectory> = Original::empty();
static QUERY_DIRECTORY_EX: Original<QueryDirectoryEx> = Original::empty();
static CLOSE: Original<Close> = Original::empty();
static DUPLICATE_OBJECT: Original<DuplicateObject> = Original::empty();

pub unsafe fn install() -> Result<(), String> {
    QUERY_DIRECTORY.hook("ntdll.dll", "NtQueryDirectoryFile", query_directory)?;
    let _ = QUERY_DIRECTORY_EX.hook("ntdll.dll", "NtQueryDirectoryFileEx", query_directory_ex);
    CLOSE.hook("ntdll.dll", "NtClose", close)?;
    DUPLICATE_OBJECT.hook("ntdll.dll", "NtDuplicateObject", duplicate_object)
}

/// State of one folder handle that is being listed.
struct Listing {
    /// `None`: nothing differs from the real folder, let Windows answer.
    merged: Option<Vec<Record>>,
    position: usize,
    pattern: Vec<u16>,
    class: u32,
    started: bool,
}

static LISTINGS: Mutex<Option<HashMap<usize, Listing>>> = Mutex::new(None);
static TRACKED: AtomicUsize = AtomicUsize::new(0);

/// Read a whole folder through the unhooked system call.
unsafe fn read_folder(path: &str, class: u32, pattern: &[u16]) -> Vec<Record> {
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let handle = CreateFileW(
        wide.as_ptr(),
        FILE_LIST_DIRECTORY | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        std::ptr::null(),
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        std::ptr::null_mut(),
    );
    let mut out = Vec::new();
    if handle == INVALID_HANDLE_VALUE {
        return out;
    }
    let length = (pattern.len() * 2) as u16;
    let filter = UnicodeString { length, maximum_length: length, buffer: pattern.as_ptr() };
    let filter: *const UnicodeString = if pattern.is_empty() { std::ptr::null() } else { &filter };
    let mut buffer = vec![0u64; 8192];
    let mut restart = 1;
    loop {
        let mut iosb = IoStatusBlock { status: 0, information: 0 };
        let status = QUERY_DIRECTORY.get()(
            handle,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            &mut iosb,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            class,
            0,
            filter,
            restart,
        );
        if status < 0 || iosb.information == 0 {
            break;
        }
        let bytes = std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), iosb.information);
        out.extend(dirinfo::parse(bytes, class));
        restart = 0;
    }
    CloseHandle(handle);
    out
}

/// The folder as the program should see it.
unsafe fn merged_folder(v: &VPath, class: u32, pattern: &[u16]) -> Vec<Record> {
    let boxed = read_folder(&state().layout.shadow(v), class, pattern);
    let real = if is_hidden(v) {
        Vec::new()
    } else {
        read_folder(&format!("{}:\\{}", v.drive, v.rest), class, pattern)
    };
    dirinfo::merge(boxed, real, |name| {
        let child = v.child(name);
        is_hidden(&child) || state().config.policy(&child) == FilePolicy::Block
    })
}

pub unsafe fn is_empty(v: &VPath) -> bool {
    // Class 12 (names only) is enough.
    merged_folder(v, 12, &[]).iter().all(|r| r.name == "." || r.name == "..")
}

/// Does the box change anything about this folder?
fn differs(v: &VPath, inside: &InBox) -> bool {
    let layout = &state().layout;
    if let InBox::Mirrored(_) = inside {
        return true;
    }
    let marker = layout.whiteout(v);
    let markers = marker.trim_end_matches(sbx_core::WHITEOUT_SUFFIX);
    Path::new(&layout.shadow(v)).is_dir()
        || Path::new(markers).is_dir()
        || state().config.may_block_in(v)
}

/// `None` means "not ours, call the original".
unsafe fn answer(
    handle: HANDLE,
    event: HANDLE,
    iosb: *mut IoStatusBlock,
    out: *mut u8,
    length: u32,
    class: u32,
    single: bool,
    pattern: *const UnicodeString,
    restart: bool,
) -> Option<Status> {
    dirinfo::layout(class)?;
    let mut guard = LISTINGS.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    let listing = map.entry(handle as usize).or_insert_with(|| {
        TRACKED.fetch_add(1, Ordering::SeqCst);
        let pattern = if pattern.is_null() || (*pattern).buffer.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts((*pattern).buffer, usize::from((*pattern).length / 2)).to_vec()
        };
        let merged = match handle_vpath(handle) {
            Some((v, inside)) if inside != InBox::Internal && differs(&v, &inside) => {
                Some(merged_folder(&v, class, &pattern))
            }
            _ => None,
        };
        Listing { merged, position: 0, pattern, class, started: false }
    });
    listing.merged.as_ref()?;
    if (restart && listing.started) || listing.class != class {
        let (v, _) = handle_vpath(handle)?;
        listing.merged = Some(merged_folder(&v, class, &listing.pattern));
        listing.position = 0;
        listing.class = class;
    }

    let records = listing.merged.as_deref()?;
    let (status, written) = if listing.position >= records.len() {
        (if listing.started { nt::NO_MORE_FILES } else { nt::NO_SUCH_FILE }, 0)
    } else {
        let out = std::slice::from_raw_parts_mut(out, length as usize);
        match dirinfo::pack(&records[listing.position..], out, single) {
            (0, _) => (nt::BUFFER_OVERFLOW, 0),
            (used, written) => {
                listing.position += used;
                (nt::SUCCESS, written)
            }
        }
    };
    listing.started = true;
    if !iosb.is_null() {
        (*iosb).status = status as u32 as usize;
        (*iosb).information = written;
    }
    if !event.is_null() {
        SetEvent(event);
    }
    Some(status)
}

unsafe extern "system" fn query_directory(
    handle: HANDLE,
    event: HANDLE,
    apc: *const c_void,
    context: *const c_void,
    iosb: *mut IoStatusBlock,
    out: *mut u8,
    length: u32,
    class: u32,
    single: u8,
    pattern: *const UnicodeString,
    restart: u8,
) -> Status {
    let call = || {
        QUERY_DIRECTORY.get()(handle, event, apc, context, iosb, out, length, class, single, pattern, restart)
    };
    let Some(_guard) = Guard::enter() else { return call() };
    if !apc.is_null() {
        return call();
    }
    answer(handle, event, iosb, out, length, class, single != 0, pattern, restart != 0).unwrap_or_else(call)
}

unsafe extern "system" fn query_directory_ex(
    handle: HANDLE,
    event: HANDLE,
    apc: *const c_void,
    context: *const c_void,
    iosb: *mut IoStatusBlock,
    out: *mut u8,
    length: u32,
    class: u32,
    flags: u32,
    pattern: *const UnicodeString,
) -> Status {
    const RESTART_SCAN: u32 = 1;
    const RETURN_SINGLE_ENTRY: u32 = 2;
    let call =
        || QUERY_DIRECTORY_EX.get()(handle, event, apc, context, iosb, out, length, class, flags, pattern);
    let Some(_guard) = Guard::enter() else { return call() };
    if !apc.is_null() {
        return call();
    }
    let single = flags & RETURN_SINGLE_ENTRY != 0;
    let restart = flags & RESTART_SCAN != 0;
    answer(handle, event, iosb, out, length, class, single, pattern, restart).unwrap_or_else(call)
}

unsafe fn drop_listing(handle: HANDLE) {
    if TRACKED.load(Ordering::SeqCst) != 0 {
        if let Some(_guard) = Guard::enter() {
            let mut guard = LISTINGS.lock().unwrap_or_else(|e| e.into_inner());
            if guard.as_mut().and_then(|m| m.remove(&(handle as usize))).is_some() {
                TRACKED.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
}

unsafe fn process_pid(process: HANDLE) -> u32 {
    if process as isize == -1 {
        GetCurrentProcessId()
    } else if process.is_null() {
        0
    } else {
        GetProcessId(process)
    }
}

unsafe fn is_current_process(process: HANDLE) -> bool {
    process as isize == -1 || (!process.is_null() && GetProcessId(process) == GetCurrentProcessId())
}

unsafe extern "system" fn close(handle: HANDLE) -> Status {
    drop_listing(handle);
    CLOSE.get()(handle)
}

unsafe extern "system" fn duplicate_object(
    source_process: HANDLE,
    source_handle: HANDLE,
    target_process: HANDLE,
    target_handle: *mut HANDLE,
    desired_access: u32,
    handle_attributes: u32,
    options: u32,
) -> Status {
    use sbx_core::security::{should_block_duplicate_object, DUPLICATE_CLOSE_SOURCE};
    let self_pid = GetCurrentProcessId();
    let src_pid = process_pid(source_process);
    let dst_pid = process_pid(target_process);
    if should_block_duplicate_object(self_pid, src_pid, dst_pid, options) {
        return nt::ACCESS_DENIED;
    }
    // Drop before forwarding: DUPLICATE_CLOSE_SOURCE closes the source handle
    // inside the kernel, and another thread could reuse its numeric value.
    if options & DUPLICATE_CLOSE_SOURCE != 0
        && !source_handle.is_null()
        && TRACKED.load(Ordering::SeqCst) != 0
        && is_current_process(source_process)
    {
        drop_listing(source_handle);
    }
    DUPLICATE_OBJECT.get()(
        source_process,
        source_handle,
        target_process,
        target_handle,
        desired_access,
        handle_attributes,
        options,
    )
}
