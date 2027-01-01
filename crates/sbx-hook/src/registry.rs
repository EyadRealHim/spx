//! Copy-on-write registry redirection (P2.6 step 2).
//!
//! Reads check the box's shadow key first, then fall through to the real host
//! registry. Creates and writes go into a box-private shadow subtree under
//! `\REGISTRY\USER\<sid>\Software\sbx\boxes\<box>\keys\...`.
//! Mutations targeting any non-mirrored handle fail closed with `ACCESS_DENIED`.

use crate::nt::{self, ObjectAttributes, Original, Redirected, Status, UnicodeString};
use crate::{state, Guard};
use sbx_core::registry::{box_root_for_sid, format_sid, normalize_nt_key, wants_write, InReg, RegLayout};
use std::ffi::c_void;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetSidIdentifierAuthority, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenUser,
    TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

type CreateKey = unsafe extern "system" fn(
    *mut HANDLE,
    u32,
    *const ObjectAttributes,
    u32,
    *const UnicodeString,
    u32,
    *mut u32,
) -> Status;
type OpenKey = unsafe extern "system" fn(*mut HANDLE, u32, *const ObjectAttributes) -> Status;
type OpenKeyEx = unsafe extern "system" fn(*mut HANDLE, u32, *const ObjectAttributes, u32) -> Status;
type QueryKey = unsafe extern "system" fn(HANDLE, u32, *mut u8, u32, *mut u32) -> Status;
type SetValue =
    unsafe extern "system" fn(HANDLE, *const UnicodeString, u32, u32, *const c_void, u32) -> Status;
type QueryValue =
    unsafe extern "system" fn(HANDLE, *const UnicodeString, u32, *mut c_void, u32, *mut u32) -> Status;
type DeleteKey = unsafe extern "system" fn(HANDLE) -> Status;
type KeyName = unsafe extern "system" fn(HANDLE, *const UnicodeString) -> Status;
type CreateKeyTransacted = unsafe extern "system" fn(
    *mut HANDLE,
    u32,
    *const ObjectAttributes,
    u32,
    *const UnicodeString,
    u32,
    HANDLE,
    *mut u32,
) -> Status;
type OpenKeyTransacted =
    unsafe extern "system" fn(*mut HANDLE, u32, *const ObjectAttributes, HANDLE) -> Status;
type OpenKeyTransactedEx =
    unsafe extern "system" fn(*mut HANDLE, u32, *const ObjectAttributes, u32, HANDLE) -> Status;

static CREATE_KEY: Original<CreateKey> = Original::empty();
static OPEN_KEY: Original<OpenKey> = Original::empty();
static OPEN_KEY_EX: Original<OpenKeyEx> = Original::empty();
static SET_VALUE: Original<SetValue> = Original::empty();
static QUERY_VALUE: Original<QueryValue> = Original::empty();
static DELETE_KEY: Original<DeleteKey> = Original::empty();
static DELETE_VALUE: Original<KeyName> = Original::empty();
static RENAME_KEY: Original<KeyName> = Original::empty();
static CREATE_KEY_TX: Original<CreateKeyTransacted> = Original::empty();
static OPEN_KEY_TX: Original<OpenKeyTransacted> = Original::empty();
static OPEN_KEY_TX_EX: Original<OpenKeyTransactedEx> = Original::empty();

static REG_LAYOUT: OnceLock<Option<RegLayout>> = OnceLock::new();
static QUERY_KEY_FN: OnceLock<Option<QueryKey>> = OnceLock::new();

pub unsafe fn install() -> Result<(), String> {
    CREATE_KEY.hook("ntdll.dll", "NtCreateKey", create_key)?;
    OPEN_KEY.hook("ntdll.dll", "NtOpenKey", open_key)?;
    let _ = OPEN_KEY_EX.hook("ntdll.dll", "NtOpenKeyEx", open_key_ex);
    SET_VALUE.hook("ntdll.dll", "NtSetValueKey", set_value)?;
    QUERY_VALUE.hook("ntdll.dll", "NtQueryValueKey", query_value)?;
    DELETE_KEY.hook("ntdll.dll", "NtDeleteKey", delete_key)?;
    DELETE_VALUE.hook("ntdll.dll", "NtDeleteValueKey", delete_value)?;
    let _ = CREATE_KEY_TX.hook("ntdll.dll", "NtCreateKeyTransacted", create_key_transacted);
    let _ = OPEN_KEY_TX.hook("ntdll.dll", "NtOpenKeyTransacted", open_key_transacted);
    let _ = OPEN_KEY_TX_EX.hook("ntdll.dll", "NtOpenKeyTransactedEx", open_key_transacted_ex);
    RENAME_KEY.hook("ntdll.dll", "NtRenameKey", rename_key)
}

unsafe fn query_key_fn() -> Option<QueryKey> {
    *QUERY_KEY_FN.get_or_init(|| {
        let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        let addr = GetProcAddress(ntdll, c"NtQueryKey".as_ptr().cast())?;
        Some(std::mem::transmute::<unsafe extern "system" fn() -> isize, QueryKey>(addr))
    })
}

unsafe fn current_user_sid() -> Option<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
        return None;
    }
    let mut buf = [0u64; 32];
    let mut len = 0u32;
    let ok = GetTokenInformation(
        token,
        TokenUser,
        buf.as_mut_ptr().cast(),
        std::mem::size_of_val(&buf) as u32,
        &mut len,
    );
    CloseHandle(token);
    if ok == 0 {
        return None;
    }
    let user = &*(buf.as_ptr().cast::<TOKEN_USER>());
    let sid = user.User.Sid;
    let auth = (*GetSidIdentifierAuthority(sid)).Value;
    let count = usize::from(*GetSidSubAuthorityCount(sid));
    let mut subs = Vec::with_capacity(count);
    for i in 0..count {
        subs.push(*GetSidSubAuthority(sid, i as u32));
    }
    Some(format_sid(1, auth, &subs))
}

unsafe fn reg_layout() -> Option<&'static RegLayout> {
    REG_LAYOUT
        .get_or_init(|| {
            let sid = current_user_sid()?;
            let box_name = state().layout.root.rsplit('\\').next()?;
            let root = box_root_for_sid(&sid, box_name)?;
            Some(RegLayout::new(&root))
        })
        .as_ref()
}

unsafe fn key_path(handle: HANDLE) -> Option<String> {
    const KEY_NAME_INFORMATION: u32 = 3;
    let qk = query_key_fn()?;
    let mut buf = vec![0u8; 4096];
    let mut needed = 0u32;
    let status = qk(handle, KEY_NAME_INFORMATION, buf.as_mut_ptr(), buf.len() as u32, &mut needed);
    if status < 0 || buf.len() < 4 {
        return None;
    }
    let name_bytes = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if 4 + name_bytes > buf.len() {
        return None;
    }
    let wide: Vec<u16> =
        buf[4..4 + name_bytes].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    Some(String::from_utf16_lossy(&wide))
}

unsafe fn resolve_oa(oa: *const ObjectAttributes) -> Option<String> {
    if oa.is_null() {
        return None;
    }
    let name = nt::read_unicode((*oa).object_name);
    let raw = if !(*oa).root_directory.is_null() {
        let root = key_path((*oa).root_directory)?;
        if name.is_empty() {
            root
        } else {
            format!("{}\\{name}", root.trim_end_matches('\\'))
        }
    } else {
        name
    };
    normalize_nt_key(&raw)
}

unsafe fn key_in_reg(handle: HANDLE) -> Option<InReg> {
    let layout = reg_layout()?;
    let path = key_path(handle)?;
    Some(layout.locate(&path))
}

/// Ensure every intermediate parent key below `\REGISTRY\USER\<sid>` exists.
unsafe fn ensure_parents(shadow_path: &str) -> Result<(), Status> {
    const KEY_CREATE_SUB_KEY: u32 = 0x0004;
    const KEY_READ: u32 = 0x0002_0019;
    let Some((parent, _)) = shadow_path.rsplit_once('\\') else { return Ok(()) };
    let parts: Vec<&str> = parent.split('\\').filter(|p| !p.is_empty()).collect();
    // Skip `\REGISTRY\USER\<sid>` (first 3 parts).
    if parts.len() <= 3 {
        return Ok(());
    }
    let mut cur = format!(r"\{}\{}\{}", parts[0], parts[1], parts[2]);
    let base_oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: std::ptr::null_mut(),
        object_name: std::ptr::null(),
        attributes: 0x0000_0040, // OBJ_CASE_INSENSITIVE
        security_descriptor: std::ptr::null(),
        security_qos: std::ptr::null(),
    };
    for part in &parts[3..] {
        cur.push('\\');
        cur.push_str(part);
        let Some(redir) = Redirected::new(&base_oa, &cur) else { return Err(nt::NAME_INVALID) };
        let mut h: HANDLE = std::ptr::null_mut();
        let mut disp = 0u32;
        let status = CREATE_KEY.get()(
            &mut h,
            KEY_CREATE_SUB_KEY | KEY_READ,
            &redir.attributes,
            0,
            std::ptr::null(),
            0,
            &mut disp,
        );
        if status < 0 {
            return Err(status);
        }
        if !h.is_null() {
            CloseHandle(h);
        }
    }
    Ok(())
}

unsafe fn base_object_attributes() -> ObjectAttributes {
    ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: std::ptr::null_mut(),
        object_name: std::ptr::null(),
        attributes: 0x0000_0040, // OBJ_CASE_INSENSITIVE
        security_descriptor: std::ptr::null(),
        security_qos: std::ptr::null(),
    }
}

unsafe fn is_key_deleted(layout: &RegLayout, full: &str) -> bool {
    let base = base_object_attributes();
    for marker in layout.deleted_key_ancestors(full) {
        let Some(redir) = Redirected::new(&base, &marker) else { continue };
        let mut h: HANDLE = std::ptr::null_mut();
        let status = OPEN_KEY.get()(&mut h, 0x0002_0019 /* KEY_READ */, &redir.attributes);
        if status >= 0 && !h.is_null() {
            CloseHandle(h);
            return true;
        }
    }
    false
}

unsafe fn mark_deleted_key(layout: &RegLayout, real: &str) {
    let Some(marker) = layout.deleted_key(real) else { return };
    if ensure_parents(&marker).is_err() {
        return;
    }
    let base = base_object_attributes();
    let Some(redir) = Redirected::new(&base, &marker) else { return };
    let mut h: HANDLE = std::ptr::null_mut();
    let mut disp = 0u32;
    let status =
        CREATE_KEY.get()(&mut h, 0x0002_0019 | 0x0004, &redir.attributes, 0, std::ptr::null(), 0, &mut disp);
    if status >= 0 && !h.is_null() {
        CloseHandle(h);
    }
}

unsafe fn clear_deleted_key(layout: &RegLayout, full: &str) {
    let Some(marker) = layout.deleted_key(full) else { return };
    let base = base_object_attributes();
    let Some(redir) = Redirected::new(&base, &marker) else { return };
    let mut h: HANDLE = std::ptr::null_mut();
    let status = OPEN_KEY.get()(&mut h, 0x0001_0000 /* DELETE */, &redir.attributes);
    if status >= 0 && !h.is_null() {
        let _ = DELETE_KEY.get()(h);
        CloseHandle(h);
    }
}

unsafe extern "system" fn create_key(
    handle: *mut HANDLE,
    access: u32,
    oa: *const ObjectAttributes,
    title: u32,
    class: *const UnicodeString,
    options: u32,
    disposition: *mut u32,
) -> Status {
    let call = |oa| CREATE_KEY.get()(handle, access, oa, title, class, options, disposition);
    let Some(_guard) = Guard::enter() else { return call(oa) };
    let Some(layout) = reg_layout() else { return nt::ACCESS_DENIED };
    let Some(full) = resolve_oa(oa) else { return call(oa) };
    match layout.locate(&full) {
        InReg::Internal => nt::ACCESS_DENIED,
        InReg::Mirrored(_) => call(oa),
        InReg::Outside => {
            let Some(shadow) = layout.shadow(&full) else { return nt::ACCESS_DENIED };
            if let Err(status) = ensure_parents(&shadow) {
                return status;
            }
            clear_deleted_key(layout, &full);
            let Some(redir) = Redirected::new(oa, &shadow) else { return nt::NAME_INVALID };
            CREATE_KEY.get()(handle, access, &redir.attributes, title, class, options, disposition)
        }
    }
}

unsafe fn open_key_with(
    handle: *mut HANDLE,
    access: u32,
    oa: *const ObjectAttributes,
    options: Option<u32>,
) -> Status {
    let call = |oa| match options {
        Some(opts) => OPEN_KEY_EX.get()(handle, access, oa, opts),
        None => OPEN_KEY.get()(handle, access, oa),
    };
    let Some(_guard) = Guard::enter() else { return call(oa) };
    let Some(layout) = reg_layout() else { return call(oa) };
    let Some(full) = resolve_oa(oa) else { return call(oa) };
    let write = wants_write(access);
    match layout.locate(&full) {
        InReg::Internal if write => nt::ACCESS_DENIED,
        InReg::Internal => call(oa),
        InReg::Mirrored(real) => {
            let status = call(oa);
            if status != nt::NAME_NOT_FOUND || is_key_deleted(layout, &real) {
                return status;
            }
            let base = base_object_attributes();
            let Some(host_redir) = Redirected::new(&base, &real) else { return status };
            if !write {
                return call(&host_redir.attributes);
            }
            let mut probe: HANDLE = std::ptr::null_mut();
            let exists = OPEN_KEY.get()(&mut probe, 0x0002_0019 /* KEY_READ */, &host_redir.attributes);
            if exists >= 0 && !probe.is_null() {
                CloseHandle(probe);
            } else {
                return nt::NAME_NOT_FOUND;
            }
            let Some(shadow) = layout.shadow(&real) else { return nt::ACCESS_DENIED };
            if let Err(e) = ensure_parents(&shadow) {
                return e;
            }
            let Some(shadow_redir) = Redirected::new(&base, &shadow) else { return nt::NAME_INVALID };
            let mut disp = 0u32;
            CREATE_KEY.get()(
                handle,
                access,
                &shadow_redir.attributes,
                0,
                std::ptr::null(),
                options.unwrap_or(0),
                &mut disp,
            )
        }
        InReg::Outside => {
            let Some(shadow) = layout.shadow(&full) else { return call(oa) };
            let Some(redir) = Redirected::new(oa, &shadow) else { return nt::NAME_INVALID };
            let status = call(&redir.attributes);
            if status != nt::NAME_NOT_FOUND {
                return status;
            }
            if is_key_deleted(layout, &full) {
                return nt::NAME_NOT_FOUND;
            }
            if !write {
                return call(oa);
            }
            // Write-open on an existing host key: create an empty shadow key so
            // subsequent value writes stay inside the box.
            let mut probe: HANDLE = std::ptr::null_mut();
            let exists = OPEN_KEY.get()(&mut probe, 0x0002_0019 /* KEY_READ */, oa);
            if exists >= 0 && !probe.is_null() {
                CloseHandle(probe);
            } else if exists == nt::NAME_NOT_FOUND {
                return nt::NAME_NOT_FOUND;
            }
            if let Err(e) = ensure_parents(&shadow) {
                return e;
            }
            let mut disp = 0u32;
            CREATE_KEY.get()(
                handle,
                access,
                &redir.attributes,
                0,
                std::ptr::null(),
                options.unwrap_or(0),
                &mut disp,
            )
        }
    }
}

unsafe extern "system" fn open_key(handle: *mut HANDLE, access: u32, oa: *const ObjectAttributes) -> Status {
    open_key_with(handle, access, oa, None)
}

unsafe extern "system" fn open_key_ex(
    handle: *mut HANDLE,
    access: u32,
    oa: *const ObjectAttributes,
    options: u32,
) -> Status {
    open_key_with(handle, access, oa, Some(options))
}

unsafe extern "system" fn set_value(
    handle: HANDLE,
    name: *const UnicodeString,
    title: u32,
    kind: u32,
    data: *const c_void,
    length: u32,
) -> Status {
    let Some(_guard) = Guard::enter() else {
        return SET_VALUE.get()(handle, name, title, kind, data, length);
    };
    match key_in_reg(handle) {
        Some(InReg::Mirrored(_)) => SET_VALUE.get()(handle, name, title, kind, data, length),
        _ => nt::ACCESS_DENIED,
    }
}

unsafe extern "system" fn query_value(
    handle: HANDLE,
    name: *const UnicodeString,
    info_class: u32,
    info: *mut c_void,
    length: u32,
    result_length: *mut u32,
) -> Status {
    let call = |h| QUERY_VALUE.get()(h, name, info_class, info, length, result_length);
    let Some(_guard) = Guard::enter() else { return call(handle) };
    let status = call(handle);
    if status != nt::NAME_NOT_FOUND {
        return status;
    }
    let Some(layout) = reg_layout() else { return status };
    let Some(InReg::Mirrored(real)) = key_in_reg(handle) else { return status };
    if is_key_deleted(layout, &real) {
        return status;
    }
    let base = base_object_attributes();
    let Some(redir) = Redirected::new(&base, &real) else { return status };
    let mut host_h: HANDLE = std::ptr::null_mut();
    let open_status = OPEN_KEY.get()(&mut host_h, 0x0002_0019 /* KEY_READ */, &redir.attributes);
    if open_status < 0 || host_h.is_null() {
        return status;
    }
    let host_status = call(host_h);
    CloseHandle(host_h);
    host_status
}

unsafe extern "system" fn delete_key(handle: HANDLE) -> Status {
    let Some(_guard) = Guard::enter() else { return DELETE_KEY.get()(handle) };
    match key_in_reg(handle) {
        Some(InReg::Mirrored(real)) => {
            if let Some(layout) = reg_layout() {
                mark_deleted_key(layout, &real);
            }
            DELETE_KEY.get()(handle)
        }
        _ => nt::ACCESS_DENIED,
    }
}

unsafe extern "system" fn delete_value(handle: HANDLE, name: *const UnicodeString) -> Status {
    let Some(_guard) = Guard::enter() else { return DELETE_VALUE.get()(handle, name) };
    match key_in_reg(handle) {
        Some(InReg::Mirrored(_)) => DELETE_VALUE.get()(handle, name),
        _ => nt::ACCESS_DENIED,
    }
}

unsafe extern "system" fn rename_key(handle: HANDLE, new_name: *const UnicodeString) -> Status {
    let Some(_guard) = Guard::enter() else { return RENAME_KEY.get()(handle, new_name) };
    match key_in_reg(handle) {
        Some(InReg::Mirrored(_)) => RENAME_KEY.get()(handle, new_name),
        _ => nt::ACCESS_DENIED,
    }
}

// ---- M3.2: refuse transacted registry (TxR) calls fail-closed ----------------

unsafe extern "system" fn create_key_transacted(
    _handle: *mut HANDLE,
    _access: u32,
    _oa: *const ObjectAttributes,
    _title: u32,
    _class: *const UnicodeString,
    _options: u32,
    _tx: HANDLE,
    _disposition: *mut u32,
) -> Status {
    if let Some(_g) = Guard::enter() {
        crate::log_refusal("txr-registry", "NtCreateKeyTransacted");
    }
    nt::ACCESS_DENIED
}

unsafe extern "system" fn open_key_transacted(
    _handle: *mut HANDLE,
    _access: u32,
    _oa: *const ObjectAttributes,
    _tx: HANDLE,
) -> Status {
    if let Some(_g) = Guard::enter() {
        crate::log_refusal("txr-registry", "NtOpenKeyTransacted");
    }
    nt::ACCESS_DENIED
}

unsafe extern "system" fn open_key_transacted_ex(
    _handle: *mut HANDLE,
    _access: u32,
    _oa: *const ObjectAttributes,
    _options: u32,
    _tx: HANDLE,
) -> Status {
    if let Some(_g) = Guard::enter() {
        crate::log_refusal("txr-registry", "NtOpenKeyTransactedEx");
    }
    nt::ACCESS_DENIED
}
