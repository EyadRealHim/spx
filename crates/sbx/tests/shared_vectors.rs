//! M4.4: Rust runner executing the exact same `driver/vectors.txt` used by the C
//! runner (`driver/test_policy_core.c`) against `sbx_core::driver_proto::evaluate_request`.

use sbx_core::config::BoxConfig;
use sbx_core::driver_proto::{evaluate_request, normalize_to_nt, FilterAction, FilterOp, PolicyRequest};
use sbx_core::BoxLayout;
use std::fs;
use std::path::PathBuf;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_OPEN: u32 = 1;

#[test]
fn rust_matches_all_shared_c_vectors() {
    let vec_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(r"..\..\driver\vectors.txt");
    let text = fs::read_to_string(&vec_path).expect("read driver/vectors.txt");

    let layout = BoxLayout::new(r"C:\Boxes\b1");
    let mut checked = 0usize;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        assert_eq!(parts.len(), 4, "malformed vector line: {line}");
        let block_net = parts[0] == "1";
        let path = parts[1];
        let op_s = parts[2];
        let expected = parts[3];

        let cfg_text = format!(
            "block = C:\\Secret\nblock = C:\\Shared\\Locked\npassthrough = C:\\Shared\nnetwork = {}\n",
            if block_net { "block" } else { "allow" }
        );
        let cfg = BoxConfig::parse(&cfg_text);

        let (op, access) = match op_s {
            "read" => (FilterOp::CreateOrOpen, GENERIC_READ),
            "write" => (FilterOp::CreateOrOpen, GENERIC_WRITE),
            "delete" => (FilterOp::Delete, 0),
            "setinfo" => (FilterOp::SetInformation, 0),
            other => panic!("unknown op in vectors.txt: {other}"),
        };

        let nt_path = normalize_to_nt(path);
        let req = PolicyRequest { op, pid: 1, desired_access: access, disposition: FILE_OPEN, options: 0, path: nt_path };
        let resp = evaluate_request(&layout, &cfg, &req);
        let got = match resp.action {
            FilterAction::Allow => "allow",
            FilterAction::Deny => "deny",
            FilterAction::Redirect => "redirect",
        };
        assert_eq!(got, expected, "vector mismatch: {line} (got={got})");
        checked += 1;
    }

    assert!(checked >= 20, "expected at least 20 shared vectors, ran {checked}");
}
