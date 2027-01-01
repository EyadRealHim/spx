//! Wire protocol and pure-Rust policy evaluator for the `SbxFlt` kernel
//! minifilter driver (P3.4).
//!
//! Sharing the policy decision logic in `sbx-core` keeps the kernel-mode
//! enforcement plan aligned with the existing user-mode `BoxLayout`,
//! `BoxConfig`, and `nt::wants_write` rules.

use crate::config::{BoxConfig, FilePolicy};
use crate::{classify, nt, BoxLayout, InBox, NtTarget};

/// Four-byte magic prefix for every `SbxFlt` IPC message.
pub const PROTO_MAGIC: [u8; 4] = *b"SBXF";
/// Current wire protocol version.
pub const PROTO_VERSION: u16 = 1;
/// Filter communication port name registered by `SbxFlt.sys`.
pub const FILTER_PORT_NAME: &str = r"\SbxFltPort";
/// Maximum UTF-16 path length carried in a single message (including room for NT prefixes).
pub const MAX_PATH_CHARS: usize = 512;

/// Fixed byte header size: magic (4) + version (2) + op (1) + reserved (1) +
/// pid (4) + desired_access (4) + disposition (4) + options (4) + path_len_bytes (4).
pub const REQ_HEADER_LEN: usize = 28;
/// Fixed response header size: magic (4) + version (2) + action (1) + reserved (1) + path_len_bytes (4).
pub const RESP_HEADER_LEN: usize = 12;

/// Kernel filesystem operation forwarded over `\SbxFltPort`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FilterOp {
    CreateOrOpen = 1,
    SetInformation = 2,
    Delete = 3,
}

impl FilterOp {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(FilterOp::CreateOrOpen),
            2 => Some(FilterOp::SetInformation),
            3 => Some(FilterOp::Delete),
            _ => None,
        }
    }
}

/// Decision returned by user-mode policy evaluation to `SbxFlt.sys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FilterAction {
    /// Let the original host operation proceed untouched.
    Allow = 0,
    /// Complete the IRP with `STATUS_ACCESS_DENIED`.
    Deny = 1,
    /// Reparse/redirect the request to `redirect_path`.
    Redirect = 2,
}

impl FilterAction {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(FilterAction::Allow),
            1 => Some(FilterAction::Deny),
            2 => Some(FilterAction::Redirect),
            _ => None,
        }
    }
}

/// Request sent from `SbxFlt.sys` to the `sbx` user-mode broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRequest {
    pub op: FilterOp,
    pub pid: u32,
    pub desired_access: u32,
    pub disposition: u32,
    pub options: u32,
    /// NT object path such as `\??\C:\Users\me\file.txt`.
    pub path: String,
}

impl PolicyRequest {
    /// Encode to little-endian wire bytes. Fails if `path` exceeds [`MAX_PATH_CHARS`].
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        let units: Vec<u16> = self.path.encode_utf16().collect();
        if units.len() > MAX_PATH_CHARS {
            return Err("request path exceeds MAX_PATH_CHARS");
        }
        let path_bytes = (units.len() * 2) as u32;
        let mut out = Vec::with_capacity(REQ_HEADER_LEN + path_bytes as usize);
        out.extend_from_slice(&PROTO_MAGIC);
        out.extend_from_slice(&PROTO_VERSION.to_le_bytes());
        out.push(self.op as u8);
        out.push(0);
        out.extend_from_slice(&self.pid.to_le_bytes());
        out.extend_from_slice(&self.desired_access.to_le_bytes());
        out.extend_from_slice(&self.disposition.to_le_bytes());
        out.extend_from_slice(&self.options.to_le_bytes());
        out.extend_from_slice(&path_bytes.to_le_bytes());
        for u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
        Ok(out)
    }

    /// Decode and validate little-endian wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < REQ_HEADER_LEN {
            return Err("request too short");
        }
        if bytes[0..4] != PROTO_MAGIC {
            return Err("bad request magic");
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != PROTO_VERSION {
            return Err("unsupported protocol version");
        }
        let op = FilterOp::from_u8(bytes[6]).ok_or("unknown filter op")?;
        let pid = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let desired_access = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let disposition = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let options = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let path_bytes = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]) as usize;
        if !path_bytes.is_multiple_of(2) || path_bytes / 2 > MAX_PATH_CHARS {
            return Err("invalid request path length");
        }
        let end = REQ_HEADER_LEN.checked_add(path_bytes).ok_or("request path length overflow")?;
        if bytes.len() < end {
            return Err("truncated request path");
        }
        let units: Vec<u16> =
            bytes[REQ_HEADER_LEN..end].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        let path = String::from_utf16_lossy(&units);
        Ok(PolicyRequest { op, pid, desired_access, disposition, options, path })
    }
}

/// Response returned from the `sbx` user-mode broker to `SbxFlt.sys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyResponse {
    pub action: FilterAction,
    /// Optional target NT path when `action == FilterAction::Redirect`.
    pub redirect_path: Option<String>,
}

impl PolicyResponse {
    pub fn allow() -> Self {
        PolicyResponse { action: FilterAction::Allow, redirect_path: None }
    }

    pub fn deny() -> Self {
        PolicyResponse { action: FilterAction::Deny, redirect_path: None }
    }

    pub fn redirect(nt_path: String) -> Self {
        PolicyResponse { action: FilterAction::Redirect, redirect_path: Some(nt_path) }
    }

    /// Encode to little-endian wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        let units: Vec<u16> = self.redirect_path.as_deref().unwrap_or("").encode_utf16().collect();
        if units.len() > MAX_PATH_CHARS {
            return Err("redirect path exceeds MAX_PATH_CHARS");
        }
        let path_bytes = (units.len() * 2) as u32;
        let mut out = Vec::with_capacity(RESP_HEADER_LEN + path_bytes as usize);
        out.extend_from_slice(&PROTO_MAGIC);
        out.extend_from_slice(&PROTO_VERSION.to_le_bytes());
        out.push(self.action as u8);
        out.push(0);
        out.extend_from_slice(&path_bytes.to_le_bytes());
        for u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
        Ok(out)
    }

    /// Decode and validate little-endian wire bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < RESP_HEADER_LEN {
            return Err("response too short");
        }
        if bytes[0..4] != PROTO_MAGIC {
            return Err("bad response magic");
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != PROTO_VERSION {
            return Err("unsupported protocol version");
        }
        let action = FilterAction::from_u8(bytes[6]).ok_or("unknown filter action")?;
        let path_bytes = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        if !path_bytes.is_multiple_of(2) || path_bytes / 2 > MAX_PATH_CHARS {
            return Err("invalid response path length");
        }
        let end = RESP_HEADER_LEN.checked_add(path_bytes).ok_or("response path length overflow")?;
        if bytes.len() < end {
            return Err("truncated response path");
        }
        let redirect_path = if path_bytes == 0 {
            None
        } else {
            let units: Vec<u16> = bytes[RESP_HEADER_LEN..end]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            Some(String::from_utf16_lossy(&units))
        };
        Ok(PolicyResponse { action, redirect_path })
    }
}

/// Convert a user-supplied Win32 path (`C:\...`, `\\server\share\...`) or an
/// already-prefixed NT path (`\??\...`, `\Device\...`) into NT object form.
pub fn normalize_to_nt(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with(r"\??\")
        || trimmed.starts_with(r"\Device\")
        || trimmed.starts_with(r"\DosDevices\")
        || trimmed.starts_with(r"\SystemRoot")
    {
        return trimmed.to_string();
    }
    if let Some(unc) = trimmed.strip_prefix(r"\\?\UNC\") {
        return format!(r"\??\UNC\{unc}");
    }
    if let Some(dos) = trimmed.strip_prefix(r"\\?\") {
        return format!(r"\??\{dos}");
    }
    if let Some(unc) = trimmed.strip_prefix(r"\\") {
        return format!(r"\??\UNC\{unc}");
    }
    format!(r"\??\{trimmed}")
}

/// Evaluate a kernel minifilter request against a box's layout and config.
///
/// Enforces fail-closed semantics for raw volumes, path traversal, internal box
/// bookkeeping paths, blocked rules, and network shares when `block_network` is set.
pub fn evaluate_request(layout: &BoxLayout, config: &BoxConfig, req: &PolicyRequest) -> PolicyResponse {
    let is_write = match req.op {
        FilterOp::CreateOrOpen => nt::wants_write(req.desired_access, req.disposition, req.options),
        FilterOp::SetInformation | FilterOp::Delete => true,
    };

    let target = match classify(&req.path) {
        NtTarget::Drive(v) => v,
        NtTarget::Network => {
            return if config.block_network || is_write {
                PolicyResponse::deny()
            } else {
                PolicyResponse::allow()
            };
        }
        NtTarget::RawVolume => {
            return if is_write { PolicyResponse::deny() } else { PolicyResponse::allow() };
        }
        NtTarget::Invalid => return PolicyResponse::deny(),
        NtTarget::Other => return PolicyResponse::allow(),
    };

    let logical = match layout.locate(&target) {
        InBox::No => target,
        InBox::Mirrored(m) => m,
        InBox::Internal => {
            return if is_write { PolicyResponse::deny() } else { PolicyResponse::allow() };
        }
    };

    match config.policy(&logical) {
        FilePolicy::Block => PolicyResponse::deny(),
        FilePolicy::PassThrough => PolicyResponse::allow(),
        FilePolicy::Redirect => {
            if is_write {
                let shadow = format!(r"\??\{}{}", layout.shadow(&logical), logical.stream);
                PolicyResponse::redirect(shadow)
            } else {
                PolicyResponse::allow()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip_and_validation() {
        let req = PolicyRequest {
            op: FilterOp::CreateOrOpen,
            pid: 4242,
            desired_access: 0x4000_0000,
            disposition: nt::FILE_OVERWRITE_IF,
            options: 0x20,
            path: r"\??\C:\Users\me\secret.txt".to_string(),
        };
        let encoded = req.encode().unwrap();
        assert_eq!(PolicyRequest::decode(&encoded).unwrap(), req);

        assert!(PolicyRequest::decode(&[]).is_err());
        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'X';
        assert!(PolicyRequest::decode(&bad_magic).is_err());
        let mut bad_ver = encoded.clone();
        bad_ver[4] = 99;
        assert!(PolicyRequest::decode(&bad_ver).is_err());
        let mut bad_op = encoded.clone();
        bad_op[6] = 250;
        assert!(PolicyRequest::decode(&bad_op).is_err());
        assert!(PolicyRequest::decode(&encoded[..encoded.len() - 1]).is_err());

        let too_long = PolicyRequest { path: "a".repeat(MAX_PATH_CHARS + 1), ..req };
        assert!(too_long.encode().is_err());
    }

    #[test]
    fn response_round_trip_and_validation() {
        for resp in [
            PolicyResponse::allow(),
            PolicyResponse::deny(),
            PolicyResponse::redirect(r"\??\C:\boxes\a\drive\C\doc.txt".to_string()),
        ] {
            let encoded = resp.encode().unwrap();
            assert_eq!(PolicyResponse::decode(&encoded).unwrap(), resp);
        }
        assert!(PolicyResponse::decode(&[0u8; 4]).is_err());
        let mut bad_action = PolicyResponse::allow().encode().unwrap();
        bad_action[6] = 9;
        assert!(PolicyResponse::decode(&bad_action).is_err());
    }

    #[test]
    fn evaluates_redirect_block_passthrough_and_internal_rules() {
        let layout = BoxLayout::new(r"C:\boxes\demo");
        let cfg = BoxConfig::parse(
            "block = C:\\Secrets\n\
             passthrough = C:\\Shared\n\
             network = block\n",
        );

        let make_req = |op, access, disp, path: &str| PolicyRequest {
            op,
            pid: 100,
            desired_access: access,
            disposition: disp,
            options: 0,
            path: path.to_string(),
        };

        // Normal write redirects to shadow.
        assert_eq!(
            evaluate_request(
                &layout,
                &cfg,
                &make_req(FilterOp::CreateOrOpen, 0x4000_0000, nt::FILE_OPEN_IF, r"\??\C:\Temp\a.txt")
            ),
            PolicyResponse::redirect(r"\??\C:\boxes\demo\drive\C\Temp\a.txt".to_string())
        );
        // Normal read is allowed (copy-on-read check happens in user-mode / driver cache).
        assert_eq!(
            evaluate_request(
                &layout,
                &cfg,
                &make_req(FilterOp::CreateOrOpen, 0x8000_0000, nt::FILE_OPEN, r"\??\C:\Temp\a.txt")
            ),
            PolicyResponse::allow()
        );
        // Block wins on both read and write.
        assert_eq!(
            evaluate_request(
                &layout,
                &cfg,
                &make_req(FilterOp::CreateOrOpen, 0x8000_0000, nt::FILE_OPEN, r"\??\C:\Secrets\key.pem")
            ),
            PolicyResponse::deny()
        );
        // Passthrough bypasses redirection even on write.
        assert_eq!(
            evaluate_request(
                &layout,
                &cfg,
                &make_req(FilterOp::CreateOrOpen, 0x4000_0000, nt::FILE_OPEN, r"\??\C:\Shared\cache.bin")
            ),
            PolicyResponse::allow()
        );
        // Internal box bookkeeping writes are denied.
        assert_eq!(
            evaluate_request(
                &layout,
                &cfg,
                &make_req(FilterOp::Delete, 0x0001_0000, nt::FILE_OPEN, r"\??\C:\boxes\demo\sbx_hook.dll")
            ),
            PolicyResponse::deny()
        );
        // Network read denied when network = block.
        assert_eq!(
            evaluate_request(
                &layout,
                &cfg,
                &make_req(FilterOp::CreateOrOpen, 0x8000_0000, nt::FILE_OPEN, r"\??\UNC\srv\share\f")
            ),
            PolicyResponse::deny()
        );
        // Raw volume and traversal writes denied.
        assert_eq!(
            evaluate_request(
                &layout,
                &cfg,
                &make_req(FilterOp::CreateOrOpen, 0x4000_0000, nt::FILE_OPEN, r"\Device\HarddiskVolume2\x")
            ),
            PolicyResponse::deny()
        );
        assert_eq!(
            evaluate_request(
                &layout,
                &cfg,
                &make_req(FilterOp::SetInformation, 0, nt::FILE_OPEN, r"\??\C:\a\..\..\b")
            ),
            PolicyResponse::deny()
        );
    }

    #[test]
    fn allows_network_read_when_network_enabled_but_denies_write() {
        let layout = BoxLayout::new(r"C:\boxes\net");
        let cfg = BoxConfig::default();
        let read = PolicyRequest {
            op: FilterOp::CreateOrOpen,
            pid: 1,
            desired_access: 0x8000_0000,
            disposition: nt::FILE_OPEN,
            options: 0,
            path: r"\??\UNC\srv\share\readme.txt".to_string(),
        };
        let write = PolicyRequest { desired_access: 0x4000_0000, ..read.clone() };
        assert_eq!(evaluate_request(&layout, &cfg, &read), PolicyResponse::allow());
        assert_eq!(evaluate_request(&layout, &cfg, &write), PolicyResponse::deny());
    }

    #[test]
    fn normalizes_win32_unc_and_nt_paths() {
        assert_eq!(normalize_to_nt(r"C:\Temp\a.txt"), r"\??\C:\Temp\a.txt");
        assert_eq!(normalize_to_nt(r"\\server\share\f.txt"), r"\??\UNC\server\share\f.txt");
        assert_eq!(normalize_to_nt(r"\\?\UNC\server\share\f.txt"), r"\??\UNC\server\share\f.txt");
        assert_eq!(normalize_to_nt(r"\\?\C:\Temp\a.txt"), r"\??\C:\Temp\a.txt");
        assert_eq!(normalize_to_nt(r"\??\C:\already.txt"), r"\??\C:\already.txt");
        assert_eq!(normalize_to_nt(r"\Device\HarddiskVolume2\x"), r"\Device\HarddiskVolume2\x");
    }
}
