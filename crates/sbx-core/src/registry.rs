//! Pure-Rust rules for registry virtualization (P2.6).
//!
//! Maps real NT registry paths such as:
//! - `\REGISTRY\MACHINE\SOFTWARE\Foo`
//! - `\REGISTRY\USER\S-1-5-21-...\Software\Bar`
//!   into a box-private shadow subtree under the user's own hive, e.g.:
//! - `\REGISTRY\USER\S-1-5-21-...\Software\sbx\boxes\<box>\MACHINE\SOFTWARE\Foo`
//! - `\REGISTRY\USER\S-1-5-21-...\Software\sbx\boxes\<box>\USER\S-1-5-21-...\Software\Bar`
//!
//! No Win32 APIs here so everything is unit-testable on any platform.

/// NT registry prefix (case-insensitive).
pub const NT_REGISTRY_PREFIX: &str = r"\REGISTRY\";

/// Registry access mask bits that can mutate a key or its values.
pub const KEY_SET_VALUE: u32 = 0x0002;
pub const KEY_CREATE_SUB_KEY: u32 = 0x0004;
pub const KEY_CREATE_LINK: u32 = 0x0020;
pub const DELETE: u32 = 0x0001_0000;
pub const WRITE_DAC: u32 = 0x0004_0000;
pub const WRITE_OWNER: u32 = 0x0008_0000;
pub const GENERIC_ALL: u32 = 0x1000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;

pub const WRITE_ACCESS: u32 = KEY_SET_VALUE
    | KEY_CREATE_SUB_KEY
    | KEY_CREATE_LINK
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_ALL
    | GENERIC_WRITE;

/// Does `access` request permission to modify a registry key or its values?
pub fn wants_write(access: u32) -> bool {
    access & WRITE_ACCESS != 0
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &s[prefix.len()..])
}

/// Normalize redundant backslashes and drop a trailing backslash from an NT registry path.
/// Returns `None` if the path does not start with `\REGISTRY\`.
pub fn normalize_nt_key(path: &str) -> Option<String> {
    let tail = strip_prefix_ci(path, NT_REGISTRY_PREFIX)?;
    let mut parts: Vec<&str> = Vec::new();
    for part in tail.split('\\') {
        if !part.is_empty() {
            parts.push(part);
        }
    }
    if parts.is_empty() {
        return Some(r"\REGISTRY".to_string());
    }
    Some(format!(r"\REGISTRY\{}", parts.join("\\")))
}

/// How an NT registry path relates to a box's virtual registry root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InReg {
    /// A normal host registry key outside the box.
    Outside,
    /// Inside this box's shadow hive: maps back to this real NT key path.
    Mirrored(String),
    /// The box root itself or bookkeeping subtree (must not be altered directly).
    Internal,
}

/// Layout of a box's virtual registry root.
///
/// `root` is a normalized NT registry key path without a trailing backslash,
/// e.g. `\REGISTRY\USER\S-1-5-21-1000\Software\sbx\boxes\demo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegLayout {
    pub root: String,
}

impl RegLayout {
    pub fn new(root: &str) -> Self {
        let normalized = normalize_nt_key(root).unwrap_or_else(|| root.trim_end_matches('\\').to_string());
        RegLayout { root: normalized }
    }

    /// Map a real NT registry key path (e.g. `\REGISTRY\MACHINE\SOFTWARE\App`)
    /// to its shadow path inside this box. Returns `None` if `nt_path` is not a
    /// valid `\REGISTRY\...` key path.
    pub fn shadow(&self, nt_path: &str) -> Option<String> {
        let norm = normalize_nt_key(nt_path)?;
        let tail = strip_prefix_ci(&norm, NT_REGISTRY_PREFIX)?;
        if tail.is_empty() {
            return None;
        }
        Some(format!(r"{}\keys\{tail}", self.root))
    }

    /// Marker key path recording that a real host key was deleted inside the box.
    pub fn deleted_key(&self, nt_path: &str) -> Option<String> {
        let norm = normalize_nt_key(nt_path)?;
        let tail = strip_prefix_ci(&norm, NT_REGISTRY_PREFIX)?;
        if tail.is_empty() {
            return None;
        }
        Some(format!(r"{}\deleted\{tail}", self.root))
    }

    /// Marker paths for `nt_path` and every ancestor key below `\REGISTRY\`.
    /// Deleting a parent key hides all of its descendants inside the box.
    pub fn deleted_key_ancestors(&self, nt_path: &str) -> Vec<String> {
        let Some(norm) = normalize_nt_key(nt_path) else { return Vec::new() };
        let Some(tail) = strip_prefix_ci(&norm, NT_REGISTRY_PREFIX) else { return Vec::new() };
        let parts: Vec<&str> = tail.split('\\').filter(|p| !p.is_empty()).collect();
        let mut out = Vec::with_capacity(parts.len());
        for len in (1..=parts.len()).rev() {
            out.push(format!(r"{}\deleted\{}", self.root, parts[..len].join("\\")));
        }
        out
    }

    /// Classify how an NT registry key path relates to this box.
    pub fn locate(&self, nt_path: &str) -> InReg {
        let Some(norm) = normalize_nt_key(nt_path) else {
            return InReg::Outside;
        };
        let Some(tail) = strip_prefix_ci(&norm, &self.root) else {
            return InReg::Outside;
        };
        if tail.is_empty() {
            return InReg::Internal;
        }
        let Some(rest) = tail.strip_prefix('\\') else {
            // Sibling box whose name shares this box's prefix (e.g. `demo2`).
            return InReg::Outside;
        };
        if let Some(mirrored) = strip_prefix_ci(rest, r"keys\") {
            if !mirrored.is_empty() {
                return InReg::Mirrored(format!(r"\REGISTRY\{mirrored}"));
            }
        }
        InReg::Internal
    }
}

/// Format a Windows binary SID into its canonical `S-<rev>-<auth>-<sub...>` form.
pub fn format_sid(revision: u8, authority: [u8; 6], sub_authorities: &[u32]) -> String {
    let auth = u64::from_be_bytes([
        0,
        0,
        authority[0],
        authority[1],
        authority[2],
        authority[3],
        authority[4],
        authority[5],
    ]);
    let mut out = format!("S-{revision}-{auth}");
    for sub in sub_authorities {
        out.push('-');
        out.push_str(&sub.to_string());
    }
    out
}

/// Build the per-box virtual registry root NT path under the current user's hive.
pub fn box_root_for_sid(sid: &str, box_name: &str) -> Option<String> {
    if sid.is_empty() || box_name.is_empty() || box_name.contains(['\\', '/']) {
        return None;
    }
    Some(format!(r"\REGISTRY\USER\{sid}\Software\sbx\boxes\{box_name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = r"\REGISTRY\USER\S-1-5-21-1000\Software\sbx\boxes\demo";

    #[test]
    fn normalizes_nt_registry_paths() {
        assert_eq!(
            normalize_nt_key(r"\registry\machine\\SOFTWARE\Acme\"),
            Some(r"\REGISTRY\machine\SOFTWARE\Acme".to_string())
        );
        assert_eq!(normalize_nt_key(r"\REGISTRY\"), Some(r"\REGISTRY".to_string()));
        assert_eq!(normalize_nt_key(r"HKCU\Software\Acme"), None);
        assert_eq!(normalize_nt_key(""), None);
    }

    #[test]
    fn shadows_and_locates_keys() {
        let reg = RegLayout::new(&format!(r"{ROOT}\"));
        let host = r"\REGISTRY\MACHINE\SOFTWARE\Acme\Settings";
        let shadow = reg.shadow(host).expect("shadow path");
        assert_eq!(shadow, format!(r"{ROOT}\keys\MACHINE\SOFTWARE\Acme\Settings"));
        assert_eq!(
            reg.locate(&shadow),
            InReg::Mirrored(r"\REGISTRY\MACHINE\SOFTWARE\Acme\Settings".to_string())
        );
        assert_eq!(reg.locate(host), InReg::Outside);
    }

    #[test]
    fn isolates_internal_and_sibling_boxes() {
        let reg = RegLayout::new(ROOT);
        assert_eq!(reg.locate(ROOT), InReg::Internal);
        assert_eq!(reg.locate(&format!(r"{ROOT}\keys")), InReg::Internal);
        assert_eq!(reg.locate(&format!(r"{ROOT}\deleted\MACHINE\SOFTWARE\Acme")), InReg::Internal);
        // A sibling box whose name starts with `demo` must not be confused with `demo`.
        assert_eq!(reg.locate(&format!(r"{ROOT}2\keys\MACHINE\SOFTWARE\Acme")), InReg::Outside);
    }

    #[test]
    fn classifies_write_access_bits() {
        const KEY_READ: u32 = 0x0002_0019;
        const KEY_QUERY_VALUE: u32 = 0x0001;
        assert!(!wants_write(KEY_READ));
        assert!(!wants_write(KEY_QUERY_VALUE));
        assert!(wants_write(KEY_SET_VALUE));
        assert!(wants_write(KEY_CREATE_SUB_KEY));
        assert!(wants_write(DELETE));
        assert!(wants_write(GENERIC_WRITE));
        assert!(wants_write(GENERIC_ALL));
    }

    #[test]
    fn rejects_non_registry_paths_for_shadow() {
        let reg = RegLayout::new(ROOT);
        assert_eq!(reg.shadow(r"\??\C:\Windows"), None);
        assert_eq!(reg.shadow(r"\REGISTRY\"), None);
        assert_eq!(reg.locate(r"\??\C:\Windows"), InReg::Outside);
    }

    #[test]
    fn formats_sid_and_builds_box_root() {
        let sid = format_sid(1, [0, 0, 0, 0, 0, 5], &[21, 100, 200, 300, 1001]);
        assert_eq!(sid, "S-1-5-21-100-200-300-1001");
        assert_eq!(
            box_root_for_sid(&sid, "demo"),
            Some(r"\REGISTRY\USER\S-1-5-21-100-200-300-1001\Software\sbx\boxes\demo".to_string())
        );
        assert_eq!(box_root_for_sid(&sid, r"bad\name"), None);
        assert_eq!(box_root_for_sid("", "demo"), None);
    }

    #[test]
    fn maps_deleted_key_markers() {
        let reg = RegLayout::new(ROOT);
        let host = r"\REGISTRY\USER\S-1-5-21-1000\Software\Acme";
        let marker = reg.deleted_key(host).expect("deleted marker");
        assert_eq!(marker, format!(r"{ROOT}\deleted\USER\S-1-5-21-1000\Software\Acme"));
        assert_eq!(reg.locate(&marker), InReg::Internal);
        assert_eq!(reg.deleted_key(r"\REGISTRY\"), None);
        assert_eq!(reg.deleted_key(r"HKCU\Software\Acme"), None);
    }

    #[test]
    fn deleted_key_ancestors_cover_parents() {
        let reg = RegLayout::new(ROOT);
        let host = r"\REGISTRY\USER\S-1-5-21-1000\Software\Acme\Sub";
        let anc = reg.deleted_key_ancestors(host);
        assert_eq!(anc[0], format!(r"{ROOT}\deleted\USER\S-1-5-21-1000\Software\Acme\Sub"));
        assert_eq!(anc[1], format!(r"{ROOT}\deleted\USER\S-1-5-21-1000\Software\Acme"));
        assert_eq!(anc.last().unwrap(), &format!(r"{ROOT}\deleted\USER"));
        assert!(reg.deleted_key_ancestors(r"HKCU\Software\Acme").is_empty());
    }

    #[test]
    fn handles_case_mixed_paths_and_minimal_sid() {
        let reg = RegLayout::new(&ROOT.to_ascii_lowercase());
        let upper = r"\REGISTRY\MACHINE\SOFTWARE\ACME\DEEP\KEY\";
        let shadow = reg.shadow(upper).expect("shadow");
        assert_eq!(
            reg.locate(&shadow.to_ascii_lowercase()),
            InReg::Mirrored(r"\REGISTRY\machine\software\acme\deep\key".to_string())
        );
        assert_eq!(format_sid(1, [0, 0, 0, 0, 0, 0], &[]), "S-1-0");
    }

    #[test]
    fn handles_wow64_and_deep_whiteout_ancestors() {
        let reg = RegLayout::new(ROOT);
        let host = r"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\Acme\App\Settings";
        let shadow = reg.shadow(host).expect("wow64 shadow");
        assert_eq!(reg.locate(&shadow), InReg::Mirrored(host.to_string()));
        let anc = reg.deleted_key_ancestors(host);
        assert_eq!(anc.len(), 6);
        assert_eq!(anc[0], format!(r"{ROOT}\deleted\MACHINE\SOFTWARE\WOW6432Node\Acme\App\Settings"));
        assert_eq!(anc[5], format!(r"{ROOT}\deleted\MACHINE"));
    }
}
