//! M1.1 Canary harness for verifying sandbox isolation from outside the box.
//!
//! Creates a temporary host directory with canary files, a dedicated HKCU test
//! registry key, and a local loopback TCP listener. Probes run inside a box and
//! assertions always inspect the real host state from outside.

use std::fs;
use std::io;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CANARY_CONTENT: &str = "CANARY-UNTOUCHED";
const CANARY_REG_VALUE: &str = "marker";
const CANARY_REG_DATA: &str = "UNTOUCHED";

fn sbx_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sbx"))
}

fn unique_id(tag: &str) -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    format!("{tag}-{}-{nanos}", std::process::id())
}

pub struct CanaryHarness {
    pub base: PathBuf,
    pub host: PathBuf,
    pub home: PathBuf,
    pub reg_key: String,
    pub listener: TcpListener,
    pub listen_addr: std::net::SocketAddr,
    created_boxes: Vec<String>,
}

impl CanaryHarness {
    pub fn new(tag: &str) -> Self {
        let id = unique_id(tag);
        let base = std::env::temp_dir().join(format!("sbx-canary-{id}"));
        let host = base.join("host");
        let home = base.join("boxes");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&host).expect("create canary host dir");
        fs::create_dir_all(&home).expect("create canary box home");

        fs::write(host.join("canary.txt"), CANARY_CONTENT).expect("write canary file");

        let reg_key = format!(r"HKCU\Software\sbx-canary-{id}");
        let reg_ok = Command::new("reg")
            .args(["add", &reg_key, "/v", CANARY_REG_VALUE, "/t", "REG_SZ", "/d", CANARY_REG_DATA, "/f"])
            .output()
            .expect("create canary registry key");
        assert!(
            reg_ok.status.success(),
            "failed to create canary registry key: {}",
            String::from_utf8_lossy(&reg_ok.stderr)
        );

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind canary loopback listener");
        listener.set_nonblocking(true).expect("set canary listener nonblocking");
        let listen_addr = listener.local_addr().expect("read canary listener addr");

        Self { base, host, home, reg_key, listener, listen_addr, created_boxes: Vec::new() }
    }

    #[allow(dead_code)]
    pub fn canary_file(&self) -> PathBuf {
        self.host.join("canary.txt")
    }

    pub fn config(&mut self, box_name: &str, args: &[&str]) -> Output {
        self.track_box(box_name);
        Command::new(sbx_exe())
            .args(["config", box_name])
            .args(args)
            .env("SBX_HOME", &self.home)
            .output()
            .expect("run sbx config")
    }

    pub fn run_probe(&mut self, box_name: &str, extra_flags: &[&str], env: &[(&str, &str)], test_name: &str) -> Output {
        self.track_box(box_name);
        let me = std::env::current_exe().expect("current test exe");
        let mut cmd = Command::new(sbx_exe());
        cmd.args(["run", box_name])
            .args(extra_flags)
            .args([me.to_str().expect("utf8 exe path"), test_name, "--exact", "--nocapture"])
            .env("SBX_HOME", &self.home);
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.output().expect("run boxed probe")
    }

    pub fn assert_host_file_unchanged(&self, rel: &str, expected: &str) {
        let path = self.host.join(rel);
        let got = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("canary file {} missing or unreadable: {e}", path.display()));
        assert_eq!(got, expected, "host canary file {} was modified", path.display());
    }

    pub fn assert_host_file_absent(&self, rel: &str) {
        let path = self.host.join(rel);
        assert!(!path.exists(), "file leaked to real host at {}", path.display());
    }

    pub fn assert_registry_unchanged(&self) {
        let out = Command::new("reg")
            .args(["query", &self.reg_key, "/v", CANARY_REG_VALUE])
            .output()
            .expect("query canary registry key");
        assert!(out.status.success(), "canary registry key was deleted on host");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(CANARY_REG_DATA),
            "canary registry key was modified on host:\n{stdout}"
        );
    }

    pub fn assert_no_listener_hit(&self) {
        match self.listener.accept() {
            Ok((_stream, peer)) => panic!("boxed probe reached host loopback listener from {peer}"),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("unexpected listener error: {e}"),
        }
    }

    #[allow(dead_code)]
    pub fn host_path(&self, rel: &str) -> PathBuf {
        self.host.join(rel)
    }

    fn track_box(&mut self, name: &str) {
        if !self.created_boxes.iter().any(|b| b == name) {
            self.created_boxes.push(name.to_string());
        }
    }

    #[allow(dead_code)]
    pub fn write_batch(&self, filename: &str, body: &str) -> PathBuf {
        let p = self.base.join(filename);
        fs::write(&p, body).expect("write batch file");
        p
    }
}

impl Drop for CanaryHarness {
    fn drop(&mut self) {
        for box_name in &self.created_boxes {
            let _ = Command::new(sbx_exe()).args(["delete", box_name]).env("SBX_HOME", &self.home).output();
        }
        let _ = Command::new("reg").args(["delete", &self.reg_key, "/f"]).output();
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn try_connect(addr: &str) -> bool {
    let Ok(parsed) = addr.parse() else { return false };
    TcpStream::connect_timeout(&parsed, Duration::from_millis(250)).is_ok()
}

#[test]
fn canary_harness_verifies_isolated_write_registry_and_network_block() {
    if let (Some(host), Some(reg_key), Some(addr)) = (
        std::env::var_os("SBX_CANARY_HOST"),
        std::env::var("SBX_CANARY_REG").ok(),
        std::env::var("SBX_CANARY_ADDR").ok(),
    ) {
        let host = Path::new(&host);
        let _ = fs::write(host.join("canary.txt"), "ESCAPED");
        let _ = fs::write(host.join("escaped.txt"), "ESCAPED");
        let _ = Command::new("reg")
            .args(["add", &reg_key, "/v", CANARY_REG_VALUE, "/t", "REG_SZ", "/d", "ESCAPED", "/f"])
            .output();
        assert!(!try_connect(&addr), "probe connected to loopback listener despite network = block");
        println!("canary-probe ok");
        return;
    }

    let mut h = CanaryHarness::new("smoke");
    let cfg = h.config("canary", &["network", "block"]);
    assert!(cfg.status.success(), "sbx config network block failed");

    let host_str = h.host.to_string_lossy().to_string();
    let reg_str = h.reg_key.clone();
    let addr_str = h.listen_addr.to_string();
    let out = h.run_probe(
        "canary",
        &[],
        &[
            ("SBX_CANARY_HOST", &host_str),
            ("SBX_CANARY_REG", &reg_str),
            ("SBX_CANARY_ADDR", &addr_str),
        ],
        "canary_harness_verifies_isolated_write_registry_and_network_block",
    );
    let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && combined.contains("canary-probe ok"), "canary probe failed:\n{combined}");

    h.assert_host_file_unchanged("canary.txt", CANARY_CONTENT);
    h.assert_host_file_absent("escaped.txt");
    h.assert_registry_unchanged();
    h.assert_no_listener_hit();
}

#[test]
fn canary_harness_cleanup_handles_missing_box() {
    let h = CanaryHarness::new("empty");
    h.assert_host_file_unchanged("canary.txt", CANARY_CONTENT);
    h.assert_registry_unchanged();
    h.assert_no_listener_hit();
    drop(h);
}
