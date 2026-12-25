//! Resilience, mutation-fuzzing, concurrency, and recovery tests for `sbx`.
#![cfg(windows)]

use sbx_core::broker::{read_frame, shared_broker, write_frame, BrokerState, MAX_FRAME_BYTES};
use sbx_core::config::BoxConfig;
use sbx_core::driver_proto::{FilterAction, FilterOp, PolicyRequest, PolicyResponse, MAX_PATH_CHARS};
use sbx_core::nt;
use sbx_core::pe;
use sbx_core::BoxLayout;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Tiny deterministic PRNG (xorshift64) so fuzz tests are reproducible with zero deps.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }
}

fn sbx_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sbx"))
}

fn unique_temp(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn run_sbx(home: &PathBuf, args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(sbx_exe()).args(args).env("SBX_HOME", home).output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn corrupt_and_hostile_sbx_conf_fails_safely() {
    let base = unique_temp("sbx-res-conf");
    let home = base.join("boxes");
    let box_dir = home.join("dirty");
    fs::create_dir_all(box_dir.join("drive")).unwrap();

    // Mix valid rules with garbage, traversal attempts, comments, and missing trailing newline.
    let hostile = "\
        # comment line\r\n\
        \r\n\
        not_a_rule_at_all\n\
        block = C:\\..\\Windows\n\
        unknown_key = C:\\Foo\n\
        network = maybe\n\
        BLOCK = \"C:\\Secrets\"\n\
        passthrough = c:/shared/\n\
        block = C:\\Secrets\\..\\Escape\n\
        network = block";
    fs::write(box_dir.join("sbx.conf"), hostile).unwrap();

    let (code, out, err) = run_sbx(&home, &["status", "dirty"]);
    assert_eq!(code, Some(0), "status crashed on hostile conf: {err}");
    assert!(out.contains("config: 1 block, 1 passthrough"), "unexpected rule counts:\n{out}");
    assert!(out.contains("network: blocked"), "expected network: blocked:\n{out}");

    let (code, out, _) = run_sbx(&home, &["policy", "dirty", r"C:\secrets\k.pem", "read"]);
    assert_eq!(code, Some(0));
    assert_eq!(out.trim(), "deny");

    let (code, out, _) = run_sbx(&home, &["policy", "dirty", r"C:\Shared\ok.bin", "write"]);
    assert_eq!(code, Some(0));
    assert_eq!(out.trim(), "allow");

    let (code, out, _) = run_sbx(&home, &["policy", "dirty", r"\\srv\share\f", "read"]);
    assert_eq!(code, Some(0));
    assert_eq!(out.trim(), "deny");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn driver_proto_mutation_fuzz_never_panics_and_fails_closed() {
    let mut broker = BrokerState::new();
    broker.register_process(
        7,
        "fuzz".to_string(),
        BoxLayout::new(r"C:\boxes\fuzz"),
        BoxConfig::default(),
    );
    let seed = PolicyRequest {
        op: FilterOp::CreateOrOpen,
        pid: 7,
        desired_access: 0x4000_0000,
        disposition: nt::FILE_OPEN_IF,
        options: 0,
        path: r"\??\C:\Work\sample.txt".to_string(),
    }
    .encode()
    .unwrap();

    let mut rng = Rng(0x5EED_CAFE_BABE_1234);
    let mut expected_malformed = 0u64;

    // 1. Random garbage packets of varying lengths.
    for _ in 0..1000 {
        let len = (rng.next_u64() as usize) % (MAX_PATH_CHARS + 64);
        let buf = rng.next_bytes(len);
        let is_valid = PolicyRequest::decode(&buf).is_ok();
        let reply_bytes = broker.handle_wire_message(&buf);
        let reply = PolicyResponse::decode(&reply_bytes).expect("broker must always emit valid reply");
        if !is_valid {
            assert_eq!(reply.action, FilterAction::Deny, "invalid packet must fail closed");
            expected_malformed += 1;
        }
    }

    // 2. Single/multi-bit mutations and truncations of a valid packet.
    for _ in 0..1000 {
        let mut mutated = seed.clone();
        let mode = rng.next_u64() % 3;
        if mode == 0 {
            let new_len = (rng.next_u64() as usize) % mutated.len();
            mutated.truncate(new_len);
        } else {
            let flips = 1 + ((rng.next_u64() as usize) % 4);
            for _ in 0..flips {
                let idx = (rng.next_u64() as usize) % mutated.len();
                mutated[idx] ^= (1u8 << (rng.next_u64() % 8)) | 0x01;
            }
        }
        let is_valid = PolicyRequest::decode(&mutated).is_ok();
        let reply_bytes = broker.handle_wire_message(&mutated);
        let reply = PolicyResponse::decode(&reply_bytes).expect("broker must always emit valid reply");
        if !is_valid {
            assert_eq!(reply.action, FilterAction::Deny);
            expected_malformed += 1;
        }
    }

    assert_eq!(broker.stats().malformed, expected_malformed);
    assert_eq!(broker.stats().total(), 2000);
}

#[test]
fn pe_parser_fuzz_never_panics_on_random_or_truncated_buffers() {
    let mut rng = Rng(0xDEAD_BEEF_1337_0001);
    for _ in 0..1500 {
        let len = (rng.next_u64() as usize) % 512;
        let mut buf = rng.next_bytes(len);
        // Periodically give buffers a valid MZ header to reach deeper branches.
        if buf.len() >= 2 && rng.next_u64() % 3 == 0 {
            buf[0] = b'M';
            buf[1] = b'Z';
        }
        let _ = pe::parse_pe_arch(&buf);
        let _ = pe::parse_export_directory(&buf);
        let base_rva = rng.next_u64() as u32;
        let _ = pe::find_export_rva(&buf, base_rva, "LoadLibraryW");
    }
}

#[test]
fn framed_stream_handles_zero_length_and_mixed_frames_without_desync() {
    let mut broker = BrokerState::new();
    broker.register_process(
        50,
        "frame".to_string(),
        BoxLayout::new(r"C:\boxes\frame"),
        BoxConfig::default(),
    );

    let mut inbound = Vec::new();
    // Zero-length frame -> malformed -> Deny.
    write_frame(&mut inbound, &[]).unwrap();
    // Valid write frame -> Redirect.
    let valid = PolicyRequest {
        op: FilterOp::CreateOrOpen,
        pid: 50,
        desired_access: 0x4000_0000,
        disposition: nt::FILE_OPEN_IF,
        options: 0,
        path: r"\??\C:\data\ok.txt".to_string(),
    }
    .encode()
    .unwrap();
    write_frame(&mut inbound, &valid).unwrap();
    // Random corrupt frame -> malformed -> Deny.
    write_frame(&mut inbound, b"SBXF\x99\x00bad").unwrap();

    let mut reader = io::Cursor::new(inbound);
    let mut outbound = Vec::new();
    let handled = broker.serve_stream(&mut reader, &mut outbound).unwrap();
    assert_eq!(handled, 3);
    assert_eq!(broker.stats().malformed, 2);
    assert_eq!(broker.stats().redirected, 1);

    let mut rr = io::Cursor::new(outbound);
    let r1 = PolicyResponse::decode(&read_frame(&mut rr).unwrap().unwrap()).unwrap();
    let r2 = PolicyResponse::decode(&read_frame(&mut rr).unwrap().unwrap()).unwrap();
    let r3 = PolicyResponse::decode(&read_frame(&mut rr).unwrap().unwrap()).unwrap();
    assert!(read_frame(&mut rr).unwrap().is_none());
    assert_eq!(r1.action, FilterAction::Deny);
    assert_eq!(r2.action, FilterAction::Redirect);
    assert_eq!(r3.action, FilterAction::Deny);

    // Oversized length header is rejected cleanly.
    let bad_hdr = ((MAX_FRAME_BYTES as u32) + 100).to_le_bytes().to_vec();
    let mut bad_r = io::Cursor::new(bad_hdr);
    let mut sink = Vec::new();
    assert_eq!(broker.serve_stream(&mut bad_r, &mut sink).unwrap_err().kind(), io::ErrorKind::InvalidData);
}

#[test]
fn shared_broker_high_concurrency_stress_conserves_stats_and_pids() {
    let shared = shared_broker();
    let threads = 8u32;
    let iters = 50u32;
    let mut handles = Vec::new();

    for tid in 0..threads {
        let b = Arc::clone(&shared);
        handles.push(std::thread::spawn(move || {
            let root_pid = 10_000 + tid * 10;
            let child_pid = root_pid + 1;
            let grand_pid = root_pid + 2;
            {
                let mut w = b.write().unwrap();
                w.register_process(
                    root_pid,
                    format!("box_{tid}"),
                    BoxLayout::new(&format!(r"C:\boxes\box_{tid}")),
                    BoxConfig::parse("block = C:\\No\n"),
                );
                assert!(w.register_child(root_pid, child_pid));
                assert!(w.register_child(child_pid, grand_pid));
            }

            for i in 0..iters {
                let guard = b.read().unwrap();
                let r = match i % 4 {
                    0 => PolicyRequest {
                        op: FilterOp::CreateOrOpen,
                        pid: grand_pid,
                        desired_access: 0x4000_0000,
                        disposition: nt::FILE_OPEN_IF,
                        options: 0,
                        path: format!(r"\??\C:\Work\t{tid}_{i}.txt"),
                    },
                    1 => PolicyRequest {
                        op: FilterOp::CreateOrOpen,
                        pid: child_pid,
                        desired_access: 0x8000_0000,
                        disposition: nt::FILE_OPEN,
                        options: 0,
                        path: r"\??\C:\No\secret".to_string(),
                    },
                    2 => PolicyRequest {
                        op: FilterOp::CreateOrOpen,
                        pid: 999_999, // untracked host PID
                        desired_access: 0x8000_0000,
                        disposition: nt::FILE_OPEN,
                        options: 0,
                        path: r"\??\C:\Host\readme.txt".to_string(),
                    },
                    _ => {
                        let _ = guard.handle_wire_message(b"CORRUPT");
                        continue;
                    }
                };
                let _ = guard.evaluate(&r);
            }

            let mut w = b.write().unwrap();
            assert!(w.unregister_process(root_pid));
            assert!(w.unregister_process(child_pid));
            assert!(w.unregister_process(grand_pid));
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let b = shared.read().unwrap();
    assert_eq!(b.tracked_count(), 0, "leaked PID entries after shutdown");
    assert_eq!(b.stats().total(), u64::from(threads * iters));
}

#[test]
fn multi_box_lifecycle_and_nonzero_exit_containment() {
    let base = unique_temp("sbx-res-life");
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    let target = host.join("from_crash.txt");
    let rec = base.join("rec.txt");

    // Box A: run a batch script that writes a file and exits with non-zero code 42
    // (avoids `cmd.exe /c` backslash-escaped quote parsing quirks).
    let bat = base.join("crash.cmd");
    fs::write(&bat, format!("@echo off\r\necho crashed-payload> \"{}\"\r\nexit /b 42\r\n", target.display())).unwrap();
    let (code, out, err) = run_sbx(&home, &["run", "res_a", r"C:\Windows\System32\cmd.exe", "/c", bat.to_str().unwrap()]);
    assert_eq!(code, Some(42), "expected exit code 42 to propagate from boxed process: {out}{err}");
    assert!(!target.exists(), "crashing boxed process leaked file to host");

    // Box B: independent box with different rules.
    assert_eq!(run_sbx(&home, &["config", "res_b", "block", r"C:\OnlyB"]).0, Some(0));

    // Recover refuses overwrite without --force, succeeds with --force.
    fs::write(&rec, "existing").unwrap();
    let (code, _, err) = run_sbx(&home, &["recover", "res_a", target.to_str().unwrap(), rec.to_str().unwrap()]);
    assert_ne!(code, Some(0));
    assert!(err.contains("--force"), "expected --force hint, got: {err}");
    let (code, _, _) =
        run_sbx(&home, &["recover", "res_a", target.to_str().unwrap(), rec.to_str().unwrap(), "--force"]);
    assert_eq!(code, Some(0));
    assert_eq!(fs::read_to_string(&rec).unwrap().trim(), "crashed-payload");

    // Deleting Box A must leave Box B completely intact.
    assert_eq!(run_sbx(&home, &["delete", "res_a"]).0, Some(0));
    let (code, out, _) = run_sbx(&home, &["policy", "res_b", r"C:\OnlyB\f.txt", "read"]);
    assert_eq!(code, Some(0));
    assert_eq!(out.trim(), "deny");

    // Invalid box names are rejected cleanly without touching disk.
    for bad in ["../escape", "bad/name", "has space"] {
        let (code, _, _) = run_sbx(&home, &["status", bad]);
        assert_ne!(code, Some(0), "invalid box name '{bad}' should fail");
    }

    let _ = run_sbx(&home, &["delete", "res_b"]);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn recover_handles_missing_box_and_missing_file_cleanly() {
    let base = unique_temp("sbx-res-rec");
    let home = base.join("boxes");
    fs::create_dir_all(&home).unwrap();
    let dest = base.join("should_not_exist.txt");

    let (code, _, err) = run_sbx(&home, &["recover", "nope", r"C:\Temp\a.txt", dest.to_str().unwrap()]);
    assert_ne!(code, Some(0));
    assert!(err.contains("no box called"), "unexpected error: {err}");
    assert!(!dest.exists());

    assert_eq!(run_sbx(&home, &["config", "empty", "block", r"C:\Secret"]).0, Some(0));
    let (code, _, err) = run_sbx(&home, &["recover", "empty", r"C:\Temp\missing.txt", dest.to_str().unwrap()]);
    assert_ne!(code, Some(0));
    assert!(err.contains("has no file"), "unexpected error: {err}");
    assert!(!dest.exists());

    let _ = fs::remove_dir_all(&base);
}
