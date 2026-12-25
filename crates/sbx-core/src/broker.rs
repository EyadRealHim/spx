//! Pure-Rust policy broker state machine for the `SbxFlt` minifilter (P3.4).
//!
//! Tracks active sandboxed PIDs (including child inheritance), maps each PID
//! to its box's `BoxLayout` and `BoxConfig`, and dispatches raw wire messages
//! formatted according to [`crate::driver_proto`].

use crate::config::BoxConfig;
use crate::driver_proto::{
    evaluate_request, FilterAction, PolicyRequest, PolicyResponse, MAX_PATH_CHARS, REQ_HEADER_LEN,
};
use crate::BoxLayout;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// Point-in-time snapshot of [`BrokerState`] policy decisions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BrokerStatsSnapshot {
    pub allowed: u64,
    pub denied: u64,
    pub redirected: u64,
    pub malformed: u64,
}

impl BrokerStatsSnapshot {
    pub fn total(&self) -> u64 {
        self.allowed + self.denied + self.redirected + self.malformed
    }
}

#[derive(Debug, Default)]
struct BrokerStats {
    allowed: AtomicU64,
    denied: AtomicU64,
    redirected: AtomicU64,
    malformed: AtomicU64,
}

impl BrokerStats {
    fn record_action(&self, action: FilterAction) {
        match action {
            FilterAction::Allow => self.allowed.fetch_add(1, Ordering::Relaxed),
            FilterAction::Deny => self.denied.fetch_add(1, Ordering::Relaxed),
            FilterAction::Redirect => self.redirected.fetch_add(1, Ordering::Relaxed),
        };
    }

    fn record_malformed(&self) {
        self.malformed.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> BrokerStatsSnapshot {
        BrokerStatsSnapshot {
            allowed: self.allowed.load(Ordering::Relaxed),
            denied: self.denied.load(Ordering::Relaxed),
            redirected: self.redirected.load(Ordering::Relaxed),
            malformed: self.malformed.load(Ordering::Relaxed),
        }
    }

    fn reset(&self) {
        self.allowed.store(0, Ordering::Relaxed);
        self.denied.store(0, Ordering::Relaxed);
        self.redirected.store(0, Ordering::Relaxed);
        self.malformed.store(0, Ordering::Relaxed);
    }
}

/// Maximum framed broker message size in bytes.
pub const MAX_FRAME_BYTES: usize = REQ_HEADER_LEN + MAX_PATH_CHARS * 2;

/// Thread-safe handle to a [`BrokerState`] shared across worker threads.
pub type SharedBroker = Arc<RwLock<BrokerState>>;

/// Write one length-prefixed (`u32` LE) frame to `writer`.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame exceeds MAX_FRAME_BYTES"));
    }
    writer.write_all(&(payload.len() as u32).to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Read one length-prefixed (`u32` LE) frame from `reader`.
/// Returns `Ok(None)` on clean EOF before the length header.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "incoming frame exceeds MAX_FRAME_BYTES"));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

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
    stats: BrokerStats,
}

impl BrokerState {
    pub fn new() -> Self {
        BrokerState { pids: HashMap::new(), stats: BrokerStats::default() }
    }

    /// Return a snapshot of decision counts recorded by this broker.
    pub fn stats(&self) -> BrokerStatsSnapshot {
        self.stats.snapshot()
    }

    /// Zero all decision counters.
    pub fn reset_stats(&self) {
        self.stats.reset();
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
        let resp = match self.pids.get(&req.pid) {
            Some(session) => evaluate_request(&session.layout, &session.config, req),
            None => PolicyResponse::allow(),
        };
        self.stats.record_action(resp.action);
        resp
    }

    /// Decode a raw wire request from `SbxFlt.sys`, evaluate it, and encode the
    /// reply bytes. Corrupt/malformed packets fail closed with `Deny`.
    pub fn handle_wire_message(&self, raw_request: &[u8]) -> Vec<u8> {
        let response = match PolicyRequest::decode(raw_request) {
            Ok(req) => self.evaluate(&req),
            Err(_) => {
                self.stats.record_malformed();
                PolicyResponse::deny()
            }
        };
        response
            .encode()
            .unwrap_or_else(|_| PolicyResponse::deny().encode().expect("deny encodes"))
    }

    /// Process length-prefixed requests from `reader` and write framed replies
    /// to `writer` until clean EOF. Returns the number of requests handled.
    pub fn serve_stream<R: Read, W: Write>(&self, reader: &mut R, writer: &mut W) -> io::Result<usize> {
        let mut handled = 0usize;
        while let Some(payload) = read_frame(reader)? {
            let reply = self.handle_wire_message(&payload);
            write_frame(writer, &reply)?;
            handled += 1;
        }
        Ok(handled)
    }
}

/// Create a new thread-safe [`SharedBroker`].
pub fn shared_broker() -> SharedBroker {
    Arc::new(RwLock::new(BrokerState::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver_proto::FilterOp;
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

    #[test]
    fn framed_stream_handles_multiple_requests_and_corrupt_payload() {
        let mut broker = BrokerState::new();
        broker.register_process(
            42,
            "stream".to_string(),
            BoxLayout::new(r"C:\boxes\stream"),
            BoxConfig::parse("block = C:\\Denied\n"),
        );

        let mut inbound = Vec::new();
        let r1 = req(FilterOp::CreateOrOpen, 42, 0x4000_0000, nt::FILE_OPEN_IF, r"\??\C:\Temp\ok.txt")
            .encode()
            .unwrap();
        let r2 = req(FilterOp::CreateOrOpen, 42, 0x8000_0000, nt::FILE_OPEN, r"\??\C:\Denied\x")
            .encode()
            .unwrap();
        let r3 = b"GARBAGE".to_vec();
        write_frame(&mut inbound, &r1).unwrap();
        write_frame(&mut inbound, &r2).unwrap();
        write_frame(&mut inbound, &r3).unwrap();

        let mut reader = io::Cursor::new(inbound);
        let mut outbound = Vec::new();
        let count = broker.serve_stream(&mut reader, &mut outbound).unwrap();
        assert_eq!(count, 3);

        let mut resp_reader = io::Cursor::new(outbound);
        let p1 = PolicyResponse::decode(&read_frame(&mut resp_reader).unwrap().unwrap()).unwrap();
        let p2 = PolicyResponse::decode(&read_frame(&mut resp_reader).unwrap().unwrap()).unwrap();
        let p3 = PolicyResponse::decode(&read_frame(&mut resp_reader).unwrap().unwrap()).unwrap();
        assert!(read_frame(&mut resp_reader).unwrap().is_none());

        assert_eq!(p1, PolicyResponse::redirect(r"\??\C:\boxes\stream\drive\C\Temp\ok.txt".to_string()));
        assert_eq!(p2, PolicyResponse::deny());
        assert_eq!(p3, PolicyResponse::deny());
    }

    #[test]
    fn framed_transport_rejects_oversized_and_truncated_frames() {
        let mut sink = Vec::new();
        let huge = vec![0u8; MAX_FRAME_BYTES + 1];
        assert_eq!(write_frame(&mut sink, &huge).unwrap_err().kind(), io::ErrorKind::InvalidData);

        let bad_len = ((MAX_FRAME_BYTES + 1) as u32).to_le_bytes();
        let mut r = io::Cursor::new(bad_len.to_vec());
        assert_eq!(read_frame(&mut r).unwrap_err().kind(), io::ErrorKind::InvalidData);

        // Claims 10 bytes, only 3 available -> UnexpectedEof.
        let mut trunc = 10u32.to_le_bytes().to_vec();
        trunc.extend_from_slice(&[1, 2, 3]);
        let mut r2 = io::Cursor::new(trunc);
        assert_eq!(read_frame(&mut r2).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn shared_broker_is_safe_under_concurrent_reads_and_writes() {
        let shared = shared_broker();
        shared.write().unwrap().register_process(
            1,
            "conc".to_string(),
            BoxLayout::new(r"C:\boxes\conc"),
            BoxConfig::default(),
        );
        let mut handles = Vec::new();
        for tid in 0..4u32 {
            let b = Arc::clone(&shared);
            handles.push(std::thread::spawn(move || {
                let child = 100 + tid;
                assert!(b.write().unwrap().register_child(1, child));
                for i in 0..20 {
                    let r = req(
                        FilterOp::CreateOrOpen,
                        child,
                        0x4000_0000,
                        nt::FILE_OPEN_IF,
                        &format!(r"\??\C:\Work\f_{tid}_{i}.txt"),
                    );
                    let resp = b.read().unwrap().evaluate(&r);
                    assert_eq!(resp.action, FilterAction::Redirect);
                }
                assert!(b.write().unwrap().unregister_process(child));
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let b = shared.read().unwrap();
        assert_eq!(b.tracked_count(), 1);
        assert_eq!(b.stats().redirected, 80);
        assert_eq!(b.stats().total(), 80);
    }

    #[test]
    fn stats_track_decisions_malformed_and_reset() {
        let mut broker = BrokerState::new();
        broker.register_process(
            9,
            "stats".to_string(),
            BoxLayout::new(r"C:\boxes\stats"),
            BoxConfig::parse("block = C:\\No\n"),
        );

        let allow_host = req(FilterOp::CreateOrOpen, 999, 0x8000_0000, nt::FILE_OPEN, r"\??\C:\a");
        let redirect_w = req(FilterOp::CreateOrOpen, 9, 0x4000_0000, nt::FILE_OPEN_IF, r"\??\C:\w");
        let deny_block = req(FilterOp::CreateOrOpen, 9, 0x8000_0000, nt::FILE_OPEN, r"\??\C:\No\s");
        assert_eq!(broker.evaluate(&allow_host).action, FilterAction::Allow);
        assert_eq!(broker.evaluate(&redirect_w).action, FilterAction::Redirect);
        assert_eq!(broker.evaluate(&deny_block).action, FilterAction::Deny);
        let _ = broker.handle_wire_message(b"BAD");

        assert_eq!(
            broker.stats(),
            BrokerStatsSnapshot { allowed: 1, denied: 1, redirected: 1, malformed: 1 }
        );
        assert_eq!(broker.stats().total(), 4);

        broker.reset_stats();
        assert_eq!(broker.stats(), BrokerStatsSnapshot::default());
        assert_eq!(broker.stats().total(), 0);
    }
}
