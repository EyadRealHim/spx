//! The parts of the NT API that are hooked, and the machinery to hook them.

use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};
use windows_sys::Win32::Foundation::HANDLE;

pub type Status = i32;

pub const SUCCESS: Status = 0;
pub const NO_MORE_FILES: Status = 0x8000_0006_u32 as i32;
pub const BUFFER_OVERFLOW: Status = 0x8000_0005_u32 as i32;
pub const NO_SUCH_FILE: Status = 0xC000_000F_u32 as i32;
pub const ACCESS_DENIED: Status = 0xC000_0022_u32 as i32;
pub const NAME_INVALID: Status = 0xC000_0033_u32 as i32;
pub const NAME_NOT_FOUND: Status = 0xC000_0034_u32 as i32;
pub const NAME_COLLISION: Status = 0xC000_0035_u32 as i32;
pub const PATH_NOT_FOUND: Status = 0xC000_003A_u32 as i32;
pub const DIRECTORY_NOT_EMPTY: Status = 0xC000_0101_u32 as i32;

#[repr(C)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *const u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ObjectAttributes {
    pub length: u32,
    pub root_directory: HANDLE,
    pub object_name: *const UnicodeString,
    pub attributes: u32,
    pub security_descriptor: *const c_void,
    pub security_qos: *const c_void,
}

#[repr(C)]
pub struct IoStatusBlock {
    pub status: usize,
    pub information: usize,
}

/// # Safety
/// `s` is null or points to a valid counted string.
pub unsafe fn read_unicode(s: *const UnicodeString) -> String {
    if s.is_null() || (*s).buffer.is_null() {
        return String::new();
    }
    String::from_utf16_lossy(std::slice::from_raw_parts((*s).buffer, usize::from((*s).length / 2)))
}

/// An absolute-path `OBJECT_ATTRIBUTES` that owns its string.
pub struct Redirected {
    pub attributes: ObjectAttributes,
    _name: Box<UnicodeString>,
    _buffer: Vec<u16>,
}

impl Redirected {
    /// # Safety
    /// `original` must be valid.
    pub unsafe fn new(original: *const ObjectAttributes, path: &str) -> Option<Self> {
        let buffer: Vec<u16> = path.encode_utf16().collect();
        let length = u16::try_from(buffer.len() * 2).ok()?;
        let name = Box::new(UnicodeString { length, maximum_length: length, buffer: buffer.as_ptr() });
        let mut attributes = *original;
        attributes.root_directory = std::ptr::null_mut();
        attributes.object_name = &*name;
        Some(Redirected { attributes, _name: name, _buffer: buffer })
    }
}

/// Holds the trampoline to an original function.
pub struct Original<F>(AtomicUsize, std::marker::PhantomData<F>);

impl<F: Copy> Original<F> {
    pub const fn empty() -> Self {
        Original(AtomicUsize::new(0), std::marker::PhantomData)
    }

    pub fn get(&self) -> F {
        let address = self.0.load(Ordering::Relaxed);
        assert!(address != 0, "hook not installed");
        // SAFETY: `F` is the function pointer type of the hooked function.
        unsafe { std::mem::transmute_copy(&address) }
    }

    /// # Safety
    /// `detour` must have the same signature as the named function and as `F`.
    pub unsafe fn hook(&self, module: &str, name: &str, detour: F) -> Result<(), String> {
        let detour: *mut c_void = std::mem::transmute_copy(&detour);
        let original = minhook::MinHook::create_hook_api(module, name, detour)
            .map_err(|e| format!("hook {name}: {e:?}"))?;
        self.0.store(original as usize, Ordering::Relaxed);
        Ok(())
    }
}
