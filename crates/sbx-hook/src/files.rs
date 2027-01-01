//! Copy-on-write redirection of the file system.

use crate::nt::{self, IoStatusBlock, ObjectAttributes, Original, Redirected, Status};
use crate::{listing, state, Guard};
use sbx_core::config::FilePolicy;
use sbx_core::nt::{self as flags, may_create, wants_write};
use sbx_core::{classify, InBox, NtTarget, VPath};
use std::ffi::c_void;
use std::path::Path;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CopyFileW, FindClose, FindFirstFileW, GetFileType, GetFinalPathNameByHandleW, GetLongPathNameW,
    FILE_TYPE_DISK, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

type CreateFile = unsafe extern "system" fn(
    *mut HANDLE,
    u32,
    *const ObjectAttributes,
    *mut IoStatusBlock,
    *const i64,
    u32,
    u32,
    u32,
    u32,
    *const c_void,
    u32,
) -> Status;
type OpenFile = unsafe extern "system" fn(
    *mut HANDLE,
    u32,
    *const ObjectAttributes,
    *mut IoStatusBlock,
    u32,
    u32,
) -> Status;
type QueryAttributes = unsafe extern "system" fn(*const ObjectAttributes, *mut c_void) -> Status;
type QueryByName =
    unsafe extern "system" fn(*const ObjectAttributes, *mut IoStatusBlock, *mut c_void, u32, u32) -> Status;
type DeleteFile = unsafe extern "system" fn(*const ObjectAttributes) -> Status;
type SetInformation = unsafe extern "system" fn(HANDLE, *mut IoStatusBlock, *const u8, u32, u32) -> Status;
type FsControl = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    *const c_void,
    *const c_void,
    *mut IoStatusBlock,
    u32,
    *const c_void,
    u32,
    *mut c_void,
    u32,
) -> Status;

static CREATE_FILE: Original<CreateFile> = Original::empty();
static OPEN_FILE: Original<OpenFile> = Original::empty();
static QUERY_ATTRIBUTES: Original<QueryAttributes> = Original::empty();
static QUERY_FULL_ATTRIBUTES: Original<QueryAttributes> = Original::empty();
static QUERY_BY_NAME: Original<QueryByName> = Original::empty();
static DELETE_FILE: Original<DeleteFile> = Original::empty();
static SET_INFORMATION: Original<SetInformation> = Original::empty();
static FS_CONTROL: Original<FsControl> = Original::empty();

pub unsafe fn install() -> Result<(), String> {
    CREATE_FILE.hook("ntdll.dll", "NtCreateFile", create_file)?;
    OPEN_FILE.hook("ntdll.dll", "NtOpenFile", open_file)?;
    QUERY_ATTRIBUTES.hook("ntdll.dll", "NtQueryAttributesFile", query_attributes)?;
    QUERY_FULL_ATTRIBUTES.hook("ntdll.dll", "NtQueryFullAttributesFile", query_full_attributes)?;
    DELETE_FILE.hook("ntdll.dll", "NtDeleteFile", delete_file)?;
    SET_INFORMATION.hook("ntdll.dll", "NtSetInformationFile", set_information)?;
    FS_CONTROL.hook("ntdll.dll", "NtFsControlFile", fs_control)?;
    // Only on newer Windows versions.
    let _ = QUERY_BY_NAME.hook("ntdll.dll", "NtQueryInformationByName", query_by_name);
    Ok(())
}

// ---- the box's view of the disk --------------------------------------------

/// Is the real file at `v` hidden by a deletion made inside the box?
pub fn is_hidden(v: &VPath) -> bool {
    state().layout.whiteouts_covering(v).iter().any(|m| Path::new(m).is_file())
}

fn host_exists(v: &VPath) -> bool {
    !is_hidden(v) && Path::new(&v.win32()).symlink_metadata().is_ok()
}

/// Does the program see a folder at `v`?
fn is_visible_dir(v: &VPath) -> bool {
    let shadow = state().layout.shadow(v);
    let shadow = Path::new(&shadow);
    shadow.is_dir() || (!shadow.exists() && !is_hidden(v) && Path::new(&v.win32()).is_dir())
}

fn mark_deleted(v: &VPath) {
    let marker = state().layout.whiteout(v);
    if let Some((dir, _)) = marker.rsplit_once('\\') {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::File::create(&marker) {
        eprintln!("sbx: could not record a deletion: {e}");
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

unsafe fn long_path(path: &str) -> Option<String> {
    let input = wide(path);
    let mut buf = vec![0u16; 32768];
    let len = GetLongPathNameW(input.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// Expand a single path component that contains `~` using `FindFirstFileW`,
/// returning the entry's real long file name if found.
unsafe fn find_long_component(parent_win32: &str, name: &str) -> Option<String> {
    let pattern = format!(r"{}\{name}", parent_win32.trim_end_matches('\\'));
    let input = wide(&pattern);
    let mut data: WIN32_FIND_DATAW = std::mem::zeroed();
    let handle = FindFirstFileW(input.as_ptr(), &mut data);
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }
    FindClose(handle);
    let len = data.cFileName.iter().position(|&c| c == 0).unwrap_or(data.cFileName.len());
    Some(String::from_utf16_lossy(&data.cFileName[..len]))
}

/// Expand Windows 8.3 short names (e.g. `PROGRA~1`) component-by-component so
/// the box treats the short and long spellings of a path as the same file.
unsafe fn normalize_short_name(v: VPath) -> VPath {
    if !v.rest.contains('~') {
        return v;
    }
    let layout = &state().layout;
    let mut cur = VPath::new(v.drive, "");
    for part in v.rest.split('\\') {
        if part.is_empty() {
            continue;
        }
        let next = if part.contains('~') {
            // Shadow wins over real: a folder's shadow copy can have a different
            // NTFS 8.3 short name than its real counterpart (and collide with a
            // sibling directory on the real disk).
            find_long_component(&layout.shadow(&cur), part)
                .or_else(|| find_long_component(&cur.win32(), part))
                .or_else(|| {
                    let cand = cur.child(part);
                    long_path(&cand.win32())
                        .and_then(|long| long.rsplit_once('\\').map(|(_, leaf)| leaf.to_string()))
                })
                .unwrap_or_else(|| part.to_string())
        } else {
            part.to_string()
        };
        cur = cur.child(&next);
    }
    cur.stream = v.stream;
    cur
}

/// Give the box its own version of the real file or folder at `v`.
unsafe fn copy_up(v: &VPath) -> Result<(), Status> {
    let layout = &state().layout;
    let (real, shadow) = (v.win32(), layout.shadow(v));
    if Path::new(&shadow).exists() {
        return Ok(());
    }
    if Path::new(&real).is_dir() {
        return std::fs::create_dir_all(&shadow).map_err(|_| nt::ACCESS_DENIED);
    }
    if let Some((dir, _)) = shadow.rsplit_once('\\') {
        std::fs::create_dir_all(dir).map_err(|_| nt::ACCESS_DENIED)?;
    }
    // Fails if another process copied it first, which is fine.
    if CopyFileW(wide(&real).as_ptr(), wide(&shadow).as_ptr(), 1) == 0 && !Path::new(&shadow).exists() {
        return Err(nt::ACCESS_DENIED);
    }
    Ok(())
}

/// Copy everything the program can see below `v`, needed before renaming a folder.
unsafe fn copy_tree(v: &VPath, depth: u32) -> Result<(), Status> {
    copy_up(v)?;
    let real = v.win32();
    // Never follow junctions, and never copy the box into itself.
    let is_plain_dir = std::fs::symlink_metadata(&real).is_ok_and(|m| m.is_dir());
    if depth > 64 || !is_plain_dir || is_hidden(v) || state().layout.locate(v) != InBox::No {
        return Ok(());
    }
    for entry in std::fs::read_dir(&real).map_err(|_| nt::ACCESS_DENIED)? {
        let name = entry.map_err(|_| nt::ACCESS_DENIED)?.file_name();
        let child = v.child(&name.to_string_lossy());
        if !is_hidden(&child) {
            copy_tree(&child, depth + 1)?;
        }
    }
    Ok(())
}

// ---- deciding where an open should go ---------------------------------------

type QueryObject = unsafe extern "system" fn(HANDLE, u32, *mut u8, u32, *mut u32) -> Status;

/// Is `handle` a file or device? Anything else, such as an object directory,
/// would let a relative name reach any file. `false` if it cannot be told.
unsafe fn is_file_object(handle: HANDLE) -> bool {
    const OBJECT_TYPE_INFORMATION: u32 = 2;
    static QUERY_OBJECT: OnceLock<Option<QueryObject>> = OnceLock::new();
    let query = QUERY_OBJECT.get_or_init(|| {
        let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        let address = GetProcAddress(ntdll, c"NtQueryObject".as_ptr().cast())?;
        Some(std::mem::transmute::<unsafe extern "system" fn() -> isize, QueryObject>(address))
    });
    let Some(query) = query else { return false };
    // Starts with the type name. u64 storage keeps it aligned.
    let mut buffer = [0u64; 128];
    let mut needed = 0;
    let status = query(
        handle,
        OBJECT_TYPE_INFORMATION,
        buffer.as_mut_ptr().cast(),
        std::mem::size_of_val(&buffer) as u32,
        &mut needed,
    );
    status >= 0 && nt::read_unicode(buffer.as_ptr().cast()) == "File"
}

/// The full NT path of an open handle, if it is a file or folder.
/// `Err` means it is one but its path cannot be determined.
pub unsafe fn handle_path(handle: HANDLE) -> Result<Option<String>, ()> {
    if GetFileType(handle) != FILE_TYPE_DISK {
        return Ok(None);
    }
    let mut buf = vec![0u16; 32768];
    let len = GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) as usize;
    if len == 0 || len >= buf.len() {
        return Err(());
    }
    Ok(Some(String::from_utf16_lossy(&buf[..len])))
}

/// The real path an open handle stands for, and whether it is inside the box.
pub unsafe fn handle_vpath(handle: HANDLE) -> Option<(VPath, InBox)> {
    let path = handle_path(handle).ok()??;
    let NtTarget::Drive(v) = classify(&path) else { return None };
    Some(match state().layout.locate(&v) {
        InBox::Mirrored(m) => (m.clone(), InBox::Mirrored(m)),
        other => (v, other),
    })
}

enum Plan {
    /// Pass the program's own arguments through.
    AsIs,
    /// Open this path instead. `vpath` is what the program thinks it opened.
    At {
        path: String,
        vpath: VPath,
    },
    Fail(Status),
}

unsafe fn plan(oa: *const ObjectAttributes, access: u32, disposition: u32, options: u32) -> Plan {
    if oa.is_null() {
        return Plan::AsIs;
    }
    let write = wants_write(access, disposition, options);
    let name = nt::read_unicode((*oa).object_name);
    let relative = !(*oa).root_directory.is_null();
    if options & flags::FILE_OPEN_BY_FILE_ID != 0 {
        return if write { Plan::Fail(nt::ACCESS_DENIED) } else { Plan::AsIs };
    }
    // Refuse reads too, or `block` rules could be read around.
    if relative && !is_file_object((*oa).root_directory) {
        crate::log_refusal("non-file-root", &name);
        return Plan::Fail(nt::ACCESS_DENIED);
    }
    let full = if relative {
        match handle_path((*oa).root_directory) {
            Ok(Some(root)) if name.is_empty() => root,
            Ok(Some(root)) if name.starts_with(':') => root + &name,
            Ok(Some(root)) => format!("{}\\{name}", root.trim_end_matches('\\')),
            Ok(None) => return Plan::AsIs,
            Err(()) if write => return Plan::Fail(nt::ACCESS_DENIED),
            Err(()) => return Plan::AsIs,
        }
    } else {
        name
    };

    if sbx_core::security::is_blocked_ipc_pipe(&full) {
        crate::log_refusal("ipc-pipe", &full);
        return Plan::Fail(nt::ACCESS_DENIED);
    }
    if state().config.block_network && sbx_core::security::is_network_device(&full) {
        crate::log_refusal("network-device", &full);
        return Plan::Fail(nt::ACCESS_DENIED);
    }

    let v = match classify(&full) {
        NtTarget::Drive(v) => v,
        NtTarget::Network if state().config.block_network => return Plan::Fail(nt::ACCESS_DENIED),
        NtTarget::Network | NtTarget::RawVolume if write => {
            crate::log_refusal("raw-or-network-write", &full);
            return Plan::Fail(nt::ACCESS_DENIED);
        }
        NtTarget::Invalid => return Plan::Fail(nt::NAME_INVALID),
        _ => return Plan::AsIs,
    };
    let layout = &state().layout;
    let (v, mirrored) = match layout.locate(&v) {
        InBox::No => (normalize_short_name(v), false),
        InBox::Mirrored(m) => (normalize_short_name(m), true),
        InBox::Internal if write => return Plan::Fail(nt::ACCESS_DENIED),
        InBox::Internal => return Plan::AsIs,
    };
    match state().config.policy(&v) {
        FilePolicy::Block => return Plan::Fail(nt::ACCESS_DENIED),
        FilePolicy::PassThrough => return Plan::AsIs,
        FilePolicy::Redirect => {}
    }

    // A trailing backslash means "must be a folder"; keep it.
    let slash = if full.ends_with('\\') && !v.rest.is_empty() { "\\" } else { "" };
    let root_slash = if v.rest.is_empty() { "\\" } else { "" };
    let shadow = layout.shadow(&v);
    let in_box =
        || Plan::At { path: format!(r"\??\{shadow}{root_slash}{}{slash}", v.stream), vpath: v.clone() };
    let real = || {
        if relative || mirrored {
            Plan::At { path: format!(r"\??\{}{}{slash}", v.win32(), v.stream), vpath: v.clone() }
        } else {
            Plan::AsIs
        }
    };

    if Path::new(&shadow).symlink_metadata().is_ok() {
        return in_box();
    }
    if host_exists(&v) {
        if !write {
            return real();
        }
        if disposition == flags::FILE_CREATE && v.stream.is_empty() {
            return Plan::Fail(nt::NAME_COLLISION);
        }
        return match copy_up(&v) {
            Ok(()) => in_box(),
            Err(status) => Plan::Fail(status),
        };
    }
    // Nothing there, either really or from the program's point of view.
    if !write && !is_hidden(&v) {
        return real();
    }
    let parent = v.parent();
    if !parent.as_ref().is_none_or(is_visible_dir) {
        return Plan::Fail(nt::PATH_NOT_FOUND);
    }
    if !may_create(disposition) {
        return Plan::Fail(nt::NAME_NOT_FOUND);
    }
    if let Some(p) = parent {
        if std::fs::create_dir_all(layout.shadow(&p)).is_err() {
            return Plan::Fail(nt::ACCESS_DENIED);
        }
    }
    in_box()
}

/// Run `call` with the attributes the plan asks for.
unsafe fn follow(
    plan: &Plan,
    oa: *const ObjectAttributes,
    call: impl FnOnce(*const ObjectAttributes) -> Status,
) -> Status {
    match plan {
        Plan::AsIs => call(oa),
        Plan::At { path, .. } => match Redirected::new(oa, path) {
            Some(r) => call(&r.attributes),
            None => nt::NAME_INVALID,
        },
        Plan::Fail(status) => *status,
    }
}

/// A file opened "delete on close" disappears later, so record it now.
fn after_open(plan: &Plan, options: u32, status: Status) {
    if let Plan::At { vpath, .. } = plan {
        if status >= 0 && options & flags::FILE_DELETE_ON_CLOSE != 0 && host_exists(vpath) {
            mark_deleted(vpath);
        }
    }
}

// ---- hooks -------------------------------------------------------------------

unsafe extern "system" fn create_file(
    handle: *mut HANDLE,
    access: u32,
    oa: *const ObjectAttributes,
    iosb: *mut IoStatusBlock,
    allocation: *const i64,
    attributes: u32,
    share: u32,
    disposition: u32,
    options: u32,
    ea: *const c_void,
    ea_length: u32,
) -> Status {
    let call = |oa| {
        CREATE_FILE.get()(
            handle,
            access,
            oa,
            iosb,
            allocation,
            attributes,
            share,
            disposition,
            options,
            ea,
            ea_length,
        )
    };
    let Some(_guard) = Guard::enter() else { return call(oa) };
    let plan = plan(oa, access, disposition, options);
    let status = follow(&plan, oa, call);
    after_open(&plan, options, status);
    status
}

unsafe extern "system" fn open_file(
    handle: *mut HANDLE,
    access: u32,
    oa: *const ObjectAttributes,
    iosb: *mut IoStatusBlock,
    share: u32,
    options: u32,
) -> Status {
    let call = |oa| OPEN_FILE.get()(handle, access, oa, iosb, share, options);
    let Some(_guard) = Guard::enter() else { return call(oa) };
    let plan = plan(oa, access, flags::FILE_OPEN, options);
    let status = follow(&plan, oa, call);
    after_open(&plan, options, status);
    status
}

const READ_ATTRIBUTES: u32 = 0x80;

unsafe extern "system" fn query_attributes(oa: *const ObjectAttributes, info: *mut c_void) -> Status {
    let call = |oa| QUERY_ATTRIBUTES.get()(oa, info);
    let Some(_guard) = Guard::enter() else { return call(oa) };
    follow(&plan(oa, READ_ATTRIBUTES, flags::FILE_OPEN, 0), oa, call)
}

unsafe extern "system" fn query_full_attributes(oa: *const ObjectAttributes, info: *mut c_void) -> Status {
    let call = |oa| QUERY_FULL_ATTRIBUTES.get()(oa, info);
    let Some(_guard) = Guard::enter() else { return call(oa) };
    follow(&plan(oa, READ_ATTRIBUTES, flags::FILE_OPEN, 0), oa, call)
}

unsafe extern "system" fn query_by_name(
    oa: *const ObjectAttributes,
    iosb: *mut IoStatusBlock,
    info: *mut c_void,
    length: u32,
    class: u32,
) -> Status {
    let call = |oa| QUERY_BY_NAME.get()(oa, iosb, info, length, class);
    let Some(_guard) = Guard::enter() else { return call(oa) };
    follow(&plan(oa, READ_ATTRIBUTES, flags::FILE_OPEN, 0), oa, call)
}

unsafe extern "system" fn delete_file(oa: *const ObjectAttributes) -> Status {
    let call = |oa| DELETE_FILE.get()(oa);
    let Some(_guard) = Guard::enter() else { return call(oa) };
    let plan = plan(oa, 0x0001_0000, flags::FILE_OPEN, 0);
    let status = follow(&plan, oa, call);
    after_open(&plan, flags::FILE_DELETE_ON_CLOSE, status);
    status
}

const DISPOSITION: u32 = 13;
const DISPOSITION_EX: u32 = 64;
const RENAME: u32 = 10;
const RENAME_EX: u32 = 65;
const LINK: u32 = 11;
const LINK_EX: u32 = 72;

unsafe extern "system" fn set_information(
    handle: HANDLE,
    iosb: *mut IoStatusBlock,
    info: *const u8,
    length: u32,
    class: u32,
) -> Status {
    let call = || SET_INFORMATION.get()(handle, iosb, info, length, class);
    if !matches!(class, DISPOSITION | DISPOSITION_EX | RENAME | RENAME_EX | LINK | LINK_EX) {
        return call();
    }
    let Some(_guard) = Guard::enter() else { return call() };
    match class {
        // A hard link into the box would let later writes change the real file.
        LINK | LINK_EX => nt::ACCESS_DENIED,
        RENAME | RENAME_EX => rename(handle, iosb, info, length, class),
        _ => {
            if matches!(handle_path(handle), Ok(None)) {
                return call();
            }
            let Some((v, InBox::Mirrored(_))) = handle_vpath(handle) else { return nt::ACCESS_DENIED };
            let delete = length > 0 && !info.is_null() && *info & 1 != 0;
            if !delete {
                return call();
            }
            if is_visible_dir(&v) && !listing::is_empty(&v) {
                return nt::DIRECTORY_NOT_EMPTY;
            }
            let status = call();
            if status >= 0 && host_exists(&v) {
                mark_deleted(&v);
            }
            status
        }
    }
}

/// `FILE_RENAME_INFORMATION`: flags @0, root handle @ptr, name length @2*ptr, name @2*ptr+4.
/// (x64: 8/16/20, x86: 4/8/12.)
unsafe fn rename(
    handle: HANDLE,
    iosb: *mut IoStatusBlock,
    info: *const u8,
    length: u32,
    class: u32,
) -> Status {
    let abi = sbx_core::nt::RenameInfoLayout::current();
    if info.is_null() || (length as usize) < abi.name_offset {
        return nt::ACCESS_DENIED;
    }
    let Some((source, InBox::Mirrored(_))) = handle_vpath(handle) else { return nt::ACCESS_DENIED };
    let replace = *info & 1 != 0;
    let root = std::ptr::read_unaligned(info.add(abi.root_offset).cast::<HANDLE>());
    let name_length = std::ptr::read_unaligned(info.add(abi.name_length_offset).cast::<u32>()) as usize;
    if abi.name_offset.checked_add(name_length).is_none_or(|end| end > length as usize) {
        return nt::ACCESS_DENIED;
    }
    let name: Vec<u16> = (0..name_length / 2)
        .map(|i| std::ptr::read_unaligned(info.add(abi.name_offset + i * 2).cast::<u16>()))
        .collect();
    let name = String::from_utf16_lossy(&name);
    let full = if !root.is_null() {
        match handle_path(root) {
            Ok(Some(r)) => format!("{}\\{name}", r.trim_end_matches('\\')),
            _ => return nt::ACCESS_DENIED,
        }
    } else if name.starts_with('\\') {
        name
    } else {
        // A bare name renames within the same folder.
        let Some(parent) = source.parent() else { return nt::ACCESS_DENIED };
        format!(r"\??\{}\{name}", parent.win32().trim_end_matches('\\'))
    };

    let layout = &state().layout;
    let NtTarget::Drive(target) = classify(&full) else { return nt::ACCESS_DENIED };
    let target = match layout.locate(&target) {
        InBox::No => normalize_short_name(target),
        InBox::Mirrored(m) => normalize_short_name(m),
        InBox::Internal => return nt::ACCESS_DENIED,
    };
    if state().config.policy(&source) == FilePolicy::Block
        || state().config.policy(&target) == FilePolicy::Block
    {
        return nt::ACCESS_DENIED;
    }
    let same = source.win32().to_lowercase() == target.win32().to_lowercase();
    let target_shadow = layout.shadow(&target);
    if !same && !replace && (Path::new(&target_shadow).exists() || host_exists(&target)) {
        return nt::NAME_COLLISION;
    }
    if let Some(parent) = target.parent() {
        if !is_visible_dir(&parent) {
            return nt::PATH_NOT_FOUND;
        }
        if std::fs::create_dir_all(layout.shadow(&parent)).is_err() {
            return nt::ACCESS_DENIED;
        }
    }
    if Path::new(&layout.shadow(&source)).is_dir() {
        if let Err(status) = copy_tree(&source, 0) {
            return status;
        }
    }

    let new_name: Vec<u16> = format!(r"\??\{target_shadow}{}", target.stream).encode_utf16().collect();
    let bytes = abi.name_offset + new_name.len() * 2;
    // u64 storage keeps the structure aligned.
    let mut buffer = vec![0u64; bytes.div_ceil(8) + 1];
    let out = buffer.as_mut_ptr().cast::<u8>();
    std::ptr::copy_nonoverlapping(info, out, 4);
    std::ptr::write_unaligned(out.add(abi.name_length_offset).cast::<u32>(), (new_name.len() * 2) as u32);
    std::ptr::copy_nonoverlapping(
        new_name.as_ptr().cast::<u8>(),
        out.add(abi.name_offset),
        new_name.len() * 2,
    );
    let status = SET_INFORMATION.get()(handle, iosb, out, bytes.max(abi.name_offset + 4) as u32, class);
    if status >= 0 && !same {
        if host_exists(&source) {
            mark_deleted(&source);
        }
        // Whatever really is at the target must not come back later.
        if host_exists(&target) {
            mark_deleted(&target);
        }
    }
    status
}

unsafe extern "system" fn fs_control(
    handle: HANDLE,
    event: HANDLE,
    apc: *const c_void,
    context: *const c_void,
    iosb: *mut IoStatusBlock,
    code: u32,
    input: *const c_void,
    input_length: u32,
    output: *mut c_void,
    output_length: u32,
) -> Status {
    // Creating junctions or symlinks could point a box path at the real disk.
    const SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const SET_REPARSE_POINT_EX: u32 = 0x0009_040C;
    if matches!(code, SET_REPARSE_POINT | SET_REPARSE_POINT_EX) {
        return nt::ACCESS_DENIED;
    }
    FS_CONTROL.get()(handle, event, apc, context, iosb, code, input, input_length, output, output_length)
}
