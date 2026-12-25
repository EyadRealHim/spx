//! Pure-Rust policy broker state machine for the `SbxFlt` minifilter (P3.4).
//!
//! Tracks active sandboxed PIDs (including child inheritance), maps each PID
//! to its box's `BoxLayout` and `BoxConfig`, and dispatches raw wire messages
//! formatted according to [`crate::driver_proto`].

use crate::config::BoxConfig;
use crate::driver_proto::{evaluate_request, PolicyRequest, PolicyResponse};
use crate::BoxLayout;
use std::collections::HashMap;
use std::sync::Arc;

/// Shared immutable policy for one running box instance.
#[derive(Debug, Clone)]
pub struct BoxSession {
    pub name: String,
    pub layout: BoxLayout,
    pub config: BoxConfig,
}

/// In-memory PID-to-box dispatcher used by the `\SbxFltPort` user-mode broker.
#[derive(Debug, Default)]
pub struct BrokerState {
    pids: HashMap<u32, Arc<BoxSession>>,
}

impl BrokerState {
    pub fn new() -> Self {
        BrokerState { pids: HashMap::new() }
    }

    /// Attach a root process `pid` to a box session.
    pub fn register_process(&mut self, pid: u32, name: String, layout: BoxLayout, config: BoxConfig) {
        self.pids.insert(pid, Arc::new(BoxSession { name, layout, config }));
    }

    /// Inherit the parent's box session for a newly spawned child process.
    /// Returns `true` if `parent_pid` was tracked and `child_pid` was attached.
    pub fn register_child(&mut self, parent_pid: u32, child_pid: u32) -> bool {
        let Some(session) = self.pids.get(&parent_pid).cloned() else {
            return false;
        };
        self.pids.insert(child_pid, session);
        true
    }

    /// Remove a single exited process without affecting its children or siblings.
    pub fn unregister_process(&mut self, pid: u32) -> bool {
        self.pids.remove(&pid).is_some()
    }

    /// Number of currently tracked sandboxed PIDs.
    pub fn tracked_count(&self) -> usize {
        self.pids.len()
    }

    /// Look up the box session associated with `pid`, if any.
    pub fn session_for(&self, pid: u32) -> Option<&BoxSession> {
        self.pids.get(&pid).map(Arc::as_ref)
    }

    /// Evaluate a decoded [`PolicyRequest`]. Untracked host PIDs are allowed;
    /// tracked PIDs are evaluated against their box's layout and config.
    pub fn evaluate(&self, req: &PolicyRequest) -> PolicyResponse {
        let Some(session) = self.pids.get(&req.pid) else {
            return PolicyResponse::allow();
        };
        evaluate_request(&session.layout, &session.config, req)
    }

    /// Decode a raw wire request from `SbxFlt.sys`, evaluate it, and encode the
    /// reply bytes. Corrupt/malformed packets fail closed with `Deny`.
    pub fn handle_wire_message(&self, raw_request: &[u8]) -> Vec<u8> {
        let response = match PolicyRequest::decode(raw_request) {
            Ok(req) => self.evaluate(&req),
            Err(_) => PolicyResponse::deny(),
        };
        response
            .encode()
            .unwrap_or_else(|_| PolicyResponse::deny().encode().expect("deny encodes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver_proto::{FilterAction, FilterOp};
    use crate::nt;

    fn req(op: FilterOp, pid: u32, access: u32, disp: u32, path: &str) -> PolicyRequest {
        PolicyRequest {
            op,
            pid,
            desired_access: access,
            disposition: disp,
            options: 0,
            path: path.to_string(),
        }
    }

    #[test]
    fn untracked_pid_is_allowed_and_tracked_pid_is_redirected() {
        let mut broker = BrokerState::new();
        broker.register_process(
            1000,
            "alpha".to_string(),
            BoxLayout::new(r"C:\boxes\alpha"),
            BoxConfig::default(),
        );
        assert_eq!(broker.tracked_count(), 1);
        assert_eq!(broker.session_for(1000).map(|s| s.name.as_str()), Some("alpha"));
        assert!(broker.session_for(9999).is_none());

        // Host PID 9999 passes through untouched even on write.
        let host_write = req(FilterOp::CreateOrOpen, 9999, 0x4000_0000, nt::FILE_OPEN_IF, r"\??\C:\Temp\h.txt");
        assert_eq!(broker.evaluate(&host_write), PolicyResponse::allow());

        // Sandboxed PID 1000 redirects to alpha's shadow.
        let box_write = req(FilterOp::CreateOrOpen, 1000, 0x4000_0000, nt::FILE_OPEN_IF, r"\??\C:\Temp\b.txt");
        assert_eq!(
            broker.evaluate(&box_write),
            PolicyResponse::redirect(r"\??\C:\boxes\alpha\drive\C\Temp\b.txt".to_string())
        );
    }

    #[test]
    fn child_inherits_box_and_survives_parent_exit() {
        let mut broker = BrokerState::new();
        broker.register_process(
            100,
            "work".to_string(),
            BoxLayout::new(r"C:\boxes\work"),
            BoxConfig::parse("block = C:\\Private\n"),
        );
        assert!(!broker.register_child(999, 200));
        assert!(broker.register_child(100, 200));
        assert!(broker.register_child(200, 300));
        assert_eq!(broker.tracked_count(), 3);

        // Parent exits; child 200 and grandchild 300 stay isolated.
        assert!(broker.unregister_process(100));
        assert!(!broker.unregister_process(100));
        assert_eq!(broker.tracked_count(), 2);

        let denied = req(FilterOp::CreateOrOpen, 300, 0x8000_0000, nt::FILE_OPEN, r"\??\C:\Private\secret.kdbx");
        assert_eq!(broker.evaluate(&denied), PolicyResponse::deny());
    }

    #[test]
    fn isolates_multiple_boxes_with_distinct_rules() {
        let mut broker = BrokerState::new();
        broker.register_process(
            10,
            "offline".to_string(),
            BoxLayout::new(r"C:\boxes\offline"),
            BoxConfig::parse("network = block\npassthrough = C:\\Public\n"),
        );
        broker.register_process(
            20,
            "online".to_string(),
            BoxLayout::new(r"C:\boxes\online"),
            BoxConfig::parse("network = allow\nblock = C:\\Public\n"),
        );

        let unc_read = req(FilterOp::CreateOrOpen, 10, 0x8000_0000, nt::FILE_OPEN, r"\??\UNC\srv\share\a");
        assert_eq!(broker.evaluate(&unc_read), PolicyResponse::deny());
        assert_eq!(
            broker.evaluate(&PolicyRequest { pid: 20, ..unc_read.clone() }),
            PolicyResponse::allow()
        );

        let pub_write = req(FilterOp::CreateOrOpen, 10, 0x4000_0000, nt::FILE_OPEN, r"\??\C:\Public\ok.txt");
        assert_eq!(broker.evaluate(&pub_write), PolicyResponse::allow());
        assert_eq!(
            broker.evaluate(&PolicyRequest { pid: 20, ..pub_write }),
            PolicyResponse::deny()
        );
    }

    #[test]
    fn wire_dispatch_round_trips_and_fails_closed_on_corrupt_packets() {
        let mut broker = BrokerState::new();
        broker.register_process(
            55,
            "demo".to_string(),
            BoxLayout::new(r"C:\boxes\demo"),
            BoxConfig::default(),
        );

        let raw_ok = req(
            FilterOp::CreateOrOpen,
            55,
            0x4000_0000,
            nt::FILE_OVERWRITE_IF,
            r"\??\C:\dir\file.txt:Zone.Identifier",
        )
        .encode()
        .unwrap();
        let reply_bytes = broker.handle_wire_message(&raw_ok);
        let reply = PolicyResponse::decode(&reply_bytes).unwrap();
        assert_eq!(reply.action, FilterAction::Redirect);
        assert_eq!(
            reply.redirect_path.as_deref(),
            Some(r"\??\C:\boxes\demo\drive\C\dir\file.txt:Zone.Identifier")
        );

        // Malformed / truncated packets must fail closed with Deny.
        for bad in [b"".as_slice(), b"NOPE".as_slice(), &raw_ok[..10]] {
            let deny_bytes = broker.handle_wire_message(bad);
            assert_eq!(PolicyResponse::decode(&deny_bytes).unwrap(), PolicyResponse::deny());
        }
    }

    #[test]
    fn delete_and_set_info_treat_internal_paths_as_denied() {
        let mut broker = BrokerState::new();
        broker.register_process(
            77,
            "b".to_string(),
            BoxLayout::new(r"C:\boxes\b"),
            BoxConfig::default(),
        );
        let del_internal = req(FilterOp::Delete, 77, 0x0001_0000, nt::FILE_OPEN, r"\??\C:\boxes\b\sbx.conf");
        assert_eq!(broker.evaluate(&del_internal), PolicyResponse::deny());

        let del_host = req(FilterOp::Delete, 77, 0x0001_0000, nt::FILE_OPEN, r"\??\C:\Temp\old.txt");
        assert_eq!(
            broker.evaluate(&del_host),
            PolicyResponse::redirect(r"\??\C:\boxes\b\drive\C\Temp\old.txt".to_string())
        );
    }
}
