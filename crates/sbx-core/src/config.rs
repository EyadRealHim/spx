//! Per-box configuration (`sbx.conf`) for blocked and pass-through paths (P4.1).
//!
//! Format (one rule per line; `#` starts a comment):
//! ```text
//! block = C:\Secrets
//! passthrough = C:\SharedCache
//! ```
//! Matching is case-insensitive with directory-boundary checks.
//! `block` always takes precedence over `passthrough`.

use crate::VPath;

/// Default filename inside a box root directory.
pub const CONFIG_FILE: &str = "sbx.conf";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePolicy {
    /// Normal copy-on-write redirection into the box.
    Redirect,
    /// Refuse both reads and writes with `ACCESS_DENIED`.
    Block,
    /// Bypass the box and access the real host path directly.
    PassThrough,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BoxConfig {
    pub block: Vec<String>,
    pub passthrough: Vec<String>,
}

fn normalize_prefix(raw: &str) -> Option<String> {
    let s = raw.trim().trim_matches('"').trim_end_matches(['\\', '/']);
    let b = s.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return None;
    }
    let drive = (b[0] as char).to_ascii_uppercase();
    let rest = s[2..].replace('/', "\\");
    let rest = rest.trim_matches('\\');
    if rest.is_empty() {
        Some(format!("{drive}:\\"))
    } else {
        Some(format!("{drive}:\\{rest}"))
    }
}

fn matches_prefix(path: &str, prefix: &str) -> bool {
    let Some(head) = path.get(..prefix.len()) else { return false };
    if !head.eq_ignore_ascii_case(prefix) {
        return false;
    }
    if prefix.ends_with('\\') {
        return true;
    }
    matches!(path.as_bytes().get(prefix.len()), None | Some(b'\\'))
}

impl BoxConfig {
    /// Parse `sbx.conf` contents. Unknown or malformed lines are ignored safely.
    pub fn parse(text: &str) -> Self {
        let mut cfg = BoxConfig::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, val)) = line.split_once('=') else { continue };
            let Some(prefix) = normalize_prefix(val) else { continue };
            match key.trim().to_ascii_lowercase().as_str() {
                "block" => cfg.block.push(prefix),
                "passthrough" | "pass-through" | "open" => cfg.passthrough.push(prefix),
                _ => {}
            }
        }
        cfg
    }

    /// Determine the policy for a logical drive path. `block` wins over `passthrough`.
    pub fn policy(&self, v: &VPath) -> FilePolicy {
        let full = v.win32();
        if self.block.iter().any(|p| matches_prefix(&full, p)) {
            return FilePolicy::Block;
        }
        if self.passthrough.iter().any(|p| matches_prefix(&full, p)) {
            return FilePolicy::PassThrough;
        }
        FilePolicy::Redirect
    }

    /// True if `v` itself or a direct/nested child path under `v` matches a `block` rule.
    pub fn may_block_in(&self, v: &VPath) -> bool {
        let dir = v.win32();
        self.block.iter().any(|p| {
            matches_prefix(&dir, p) || {
                let d = dir.trim_end_matches('\\');
                p.len() > d.len()
                    && p.get(..d.len()).is_some_and(|h| h.eq_ignore_ascii_case(d))
                    && p.as_bytes().get(d.len()) == Some(&b'\\')
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_block_and_passthrough_rules() {
        let cfg = BoxConfig::parse(
            r#"
            # comment line
            block = "c:/Secrets/"
            passthrough = D:\Shared\Cache
            ignored_key = C:\Foo
            bad_path = not-a-drive
            "#,
        );
        assert_eq!(cfg.block, vec![r"C:\Secrets"]);
        assert_eq!(cfg.passthrough, vec![r"D:\Shared\Cache"]);
    }

    #[test]
    fn enforces_directory_boundaries_and_block_precedence() {
        let cfg = BoxConfig::parse(
            r#"
            block = C:\Secrets
            passthrough = C:\Shared
            passthrough = C:\Secrets\AllowAttempt
            "#,
        );
        assert_eq!(cfg.policy(&VPath::new('C', r"Secrets")), FilePolicy::Block);
        assert_eq!(cfg.policy(&VPath::new('C', r"secrets\key.pem")), FilePolicy::Block);
        assert_eq!(cfg.policy(&VPath::new('C', r"Secrets\AllowAttempt\a.txt")), FilePolicy::Block);
        // Sibling sharing a name prefix must NOT match.
        assert_eq!(cfg.policy(&VPath::new('C', r"SecretsOther\a.txt")), FilePolicy::Redirect);
        assert_eq!(cfg.policy(&VPath::new('C', r"Shared\cache.bin")), FilePolicy::PassThrough);
        assert_eq!(cfg.policy(&VPath::new('C', r"Shared2\cache.bin")), FilePolicy::Redirect);
        assert_eq!(cfg.policy(&VPath::new('C', r"Work\doc.txt")), FilePolicy::Redirect);
        assert!(cfg.may_block_in(&VPath::new('C', "")));
        assert!(cfg.may_block_in(&VPath::new('C', r"Secrets")));
        assert!(!cfg.may_block_in(&VPath::new('C', r"Work")));
    }
}
