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
    pub block_network: bool,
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
    if rest.split('\\').any(|seg| seg == "..") {
        return None;
    }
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
            let k = key.trim().to_ascii_lowercase();
            if k == "network" {
                match val.trim().to_ascii_lowercase().as_str() {
                    "block" | "deny" | "off" => cfg.block_network = true,
                    "allow" | "on" => cfg.block_network = false,
                    _ => {}
                }
                continue;
            }
            let Some(prefix) = normalize_prefix(val) else { continue };
            match k.as_str() {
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

    /// Validate and normalize a CLI rule (`block`, `passthrough`, or `network`).
    pub fn validate_rule(kind: &str, raw_val: &str) -> Result<(&'static str, String), String> {
        let k = kind.trim().to_ascii_lowercase();
        if k == "network" {
            return match raw_val.trim().to_ascii_lowercase().as_str() {
                "block" | "deny" | "off" => Ok(("network", "block".to_string())),
                "allow" | "on" => Ok(("network", "allow".to_string())),
                other => Err(format!("unknown network mode '{other}' (expected 'block' or 'allow')")),
            };
        }
        let canonical = match k.as_str() {
            "block" => "block",
            "passthrough" | "pass-through" | "open" => "passthrough",
            other => {
                return Err(format!(
                    "unknown config rule '{other}' (expected 'block', 'passthrough', or 'network')"
                ))
            }
        };
        let prefix = normalize_prefix(raw_val)
            .ok_or_else(|| format!("expected a drive path like C:\\Folder, got '{raw_val}'"))?;
        Ok((canonical, prefix))
    }

    /// Check whether this normalized rule is already present (case-insensitively).
    pub fn has_rule(&self, kind: &str, prefix: &str) -> bool {
        let list = if kind == "block" { &self.block } else { &self.passthrough };
        list.iter().any(|p| p.eq_ignore_ascii_case(prefix))
    }

    /// Remove a normalized `block` or `passthrough` rule (case-insensitively).
    /// Returns `true` if a rule was removed.
    pub fn remove_rule(&mut self, kind: &str, prefix: &str) -> bool {
        let list = if kind == "block" { &mut self.block } else { &mut self.passthrough };
        let before = list.len();
        list.retain(|p| !p.eq_ignore_ascii_case(prefix));
        list.len() < before
    }

    /// Serialize this configuration back to `sbx.conf` format.
    pub fn to_conf(&self) -> String {
        let mut out = String::new();
        for p in &self.block {
            out.push_str(&format!("block = {p}\n"));
        }
        for p in &self.passthrough {
            out.push_str(&format!("passthrough = {p}\n"));
        }
        if self.block_network {
            out.push_str("network = block\n");
        }
        out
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

    #[test]
    fn validates_and_deduplicates_rules() {
        let (k, p) = BoxConfig::validate_rule("PASS-THROUGH", r"c:/Shared/").unwrap();
        assert_eq!((k, p.as_str()), ("passthrough", r"C:\Shared"));
        assert!(BoxConfig::validate_rule("deny", r"C:\Foo").is_err());
        assert!(BoxConfig::validate_rule("block", "relative/path").is_err());
        let root_ok = BoxConfig::validate_rule("block", "D:/").unwrap();
        assert_eq!(root_ok, ("block", r"D:\".to_string()));

        let cfg = BoxConfig::parse(r"passthrough = c:\shared");
        assert!(cfg.has_rule("passthrough", r"C:\Shared"));
        assert!(!cfg.has_rule("block", r"C:\Shared"));
    }

    #[test]
    fn parses_and_validates_network_rules() {
        assert_eq!(BoxConfig::validate_rule("network", "BLOCK").unwrap(), ("network", "block".into()));
        assert_eq!(BoxConfig::validate_rule("network", "allow").unwrap(), ("network", "allow".into()));
        assert!(BoxConfig::validate_rule("network", "maybe").is_err());

        let blocked = BoxConfig::parse("network = block");
        assert!(blocked.block_network);
        let allowed = BoxConfig::parse("network = block\nnetwork = allow");
        assert!(!allowed.block_network);
    }

    #[test]
    fn handles_spaces_aliases_and_malformed_config_lines() {
        let cfg = BoxConfig::parse(
            r#"
            # leading comment
            block = "C:\Program Files\Secret App\"
            open = "D:/Shared Data/"
            network = deny
            =
            block =
            network =
            network = unknown_value
            "#,
        );
        assert!(cfg.block_network);
        assert_eq!(cfg.policy(&VPath::new('C', r"program files\secret app\db.sqlite")), FilePolicy::Block);
        assert_eq!(cfg.policy(&VPath::new('D', r"shared data\cache.bin")), FilePolicy::PassThrough);
        assert!(cfg.may_block_in(&VPath::new('C', r"Program Files")));
        assert!(!cfg.may_block_in(&VPath::new('C', r"Program Files (x86)")));

        assert!(!BoxConfig::parse("network = off\nnetwork = on").block_network);
        assert!(BoxConfig::parse("network = off").block_network);
    }

    #[test]
    fn rule_precedence_and_deep_nesting() {
        let cfg = BoxConfig::parse(
            r#"
            passthrough = C:\Work
            block = C:\Work\Secrets
            passthrough = C:\Work\Secrets\Inner
            "#,
        );
        assert_eq!(cfg.policy(&VPath::new('C', r"Work\readme.txt")), FilePolicy::PassThrough);
        assert_eq!(cfg.policy(&VPath::new('C', r"Work\Secrets\a.key")), FilePolicy::Block);
        assert_eq!(cfg.policy(&VPath::new('C', r"Work\Secrets\Inner\b.txt")), FilePolicy::Block);
        assert_eq!(cfg.policy(&VPath::new('C', r"WorkOther\x.txt")), FilePolicy::Redirect);

        assert!(BoxConfig::validate_rule("block", "").is_err());
        assert!(BoxConfig::validate_rule("block", r"relative\path").is_err());
        assert!(BoxConfig::validate_rule("passthrough", r"C:\a\..\b").is_err());
        assert!(BoxConfig::validate_rule("unknown", r"C:\a").is_err());
        assert!(BoxConfig::validate_rule("network", "bogus").is_err());
    }

    #[test]
    fn removes_single_rule_without_touching_others() {
        let mut cfg = BoxConfig::parse("block = C:\\A\nblock = C:\\B\npassthrough = D:\\Share\n");
        assert!(cfg.remove_rule("block", r"c:\a"));
        assert!(!cfg.remove_rule("block", r"C:\Missing"));
        assert!(!cfg.has_rule("block", r"C:\A"));
        assert!(cfg.has_rule("block", r"C:\B"));
        assert!(cfg.has_rule("passthrough", r"D:\Share"));
    }

    #[test]
    fn round_trips_config_through_to_conf() {
        let cfg = BoxConfig::parse("block = C:\\Secret\npassthrough = D:\\Open\nnetwork = block\n");
        let reparsed = BoxConfig::parse(&cfg.to_conf());
        assert_eq!(reparsed, cfg);
    }
}
