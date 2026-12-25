//! End-to-end CLI tests for `sbx policy <box> <path> [read|write|delete|setinfo]`,
//! exercising `BrokerState`, `driver_proto` wire encoding/decoding, and `sbx.conf`.
#![cfg(windows)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn sbx_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sbx"))
}

fn run_sbx(home: &PathBuf, args: &[&str]) -> (bool, String, String) {
    let out = Command::new(sbx_exe()).args(args).env("SBX_HOME", home).output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn policy_cli_evaluates_rules_wire_protocol_and_errors() {
    let base = std::env::temp_dir().join(format!("sbx-policy-cli-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");

    // Configure a box with block, passthrough, and network = block.
    assert!(run_sbx(&home, &["config", "pol", "block", r"C:\Secrets"]).0);
    assert!(run_sbx(&home, &["config", "pol", "passthrough", r"C:\Shared"]).0);
    assert!(run_sbx(&home, &["config", "pol", "network", "block"]).0);

    // 1. Default op (read) on a normal path -> allow.
    let (ok, out, _) = run_sbx(&home, &["policy", "pol", r"C:\Temp\doc.txt"]);
    assert!(ok && out.trim() == "allow", "expected allow, got: {out}");

    // 2. Write on a normal path -> redirect into box shadow.
    let (ok, out, _) = run_sbx(&home, &["policy", "pol", r"C:\Temp\doc.txt", "write"]);
    assert!(ok, "write policy failed");
    assert!(
        out.trim().starts_with(r"redirect \??\") && out.trim().ends_with(r"\pol\drive\C\Temp\doc.txt"),
        "unexpected redirect target: {out}"
    );

    // 3. Block overrides both read and write.
    for op in ["read", "write", "delete", "setinfo"] {
        let (ok, out, _) = run_sbx(&home, &["policy", "pol", r"C:\Secrets\key.pem", op]);
        assert!(ok && out.trim() == "deny", "expected deny for {op}, got: {out}");
    }

    // 4. Passthrough bypasses redirection on write.
    let (ok, out, _) = run_sbx(&home, &["policy", "pol", r"C:\Shared\cache.bin", "write"]);
    assert!(ok && out.trim() == "allow", "expected allow for passthrough write, got: {out}");

    // 5. Internal box file cannot be deleted or modified.
    let box_conf = home.join("pol").join("sbx.conf");
    let (ok, out, _) = run_sbx(&home, &["policy", "pol", box_conf.to_str().unwrap(), "delete"]);
    assert!(ok && out.trim() == "deny", "expected deny on internal sbx.conf delete, got: {out}");

    // 6. Network UNC read denied when network = block; allowed when network = allow (write still denied).
    let (ok, out, _) = run_sbx(&home, &["policy", "pol", r"\\server\share\a.txt", "read"]);
    assert!(ok && out.trim() == "deny", "expected deny on UNC read with network=block, got: {out}");
    assert!(run_sbx(&home, &["config", "pol", "network", "allow"]).0);
    let (ok, out, _) = run_sbx(&home, &["policy", "pol", r"\\server\share\a.txt", "read"]);
    assert!(ok && out.trim() == "allow", "expected allow on UNC read with network=allow, got: {out}");
    let (ok, out, _) = run_sbx(&home, &["policy", "pol", r"\\server\share\a.txt", "write"]);
    assert!(ok && out.trim() == "deny", "expected deny on UNC write even with network=allow, got: {out}");

    // 7. Raw volume and traversal writes denied.
    let (ok, out, _) = run_sbx(&home, &["policy", "pol", r"\Device\HarddiskVolume2\x", "write"]);
    assert!(ok && out.trim() == "deny", "expected deny on raw volume write, got: {out}");
    let (ok, out, _) = run_sbx(&home, &["policy", "pol", r"C:\a\..\..\b", "setinfo"]);
    assert!(ok && out.trim() == "deny", "expected deny on traversal setinfo, got: {out}");

    // 8. Invalid op returns an error.
    let (ok, _, err) = run_sbx(&home, &["policy", "pol", r"C:\Temp\a.txt", "bogus"]);
    assert!(!ok && err.contains("unknown policy op"), "expected error for bogus op, got: {err}");

    let _ = run_sbx(&home, &["delete", "pol"]);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn policy_cli_rejects_missing_box() {
    let base = std::env::temp_dir().join(format!("sbx-policy-missing-{}", std::process::id()));
    let _ = fs::create_dir_all(&base);
    let (ok, _, err) = run_sbx(&base, &["policy", "does-not-exist", r"C:\Temp\a.txt", "read"]);
    let _ = fs::remove_dir_all(&base);
    assert!(!ok && err.contains("no box called"), "expected missing box error, got: {err}");
}

#[test]
fn doctor_reports_minifilter_protocol_version() {
    let base = std::env::temp_dir().join(format!("sbx-policy-doc-{}", std::process::id()));
    let _ = fs::create_dir_all(&base);
    let (ok, out, err) = run_sbx(&base, &["doctor"]);
    let _ = fs::remove_dir_all(&base);
    assert!(ok, "doctor failed: {err}");
    assert!(
        out.contains("minifilter proto: SBXF v1 (\\SbxFltPort)"),
        "missing minifilter proto line in:\n{out}"
    );
}

#[test]
fn driver_build_script_parses_without_errors() {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(r"..\..\driver\build.ps1");
    assert!(script.exists(), "missing driver/build.ps1 at {}", script.display());
    let ps = format!(
        "$errors = $null; $tokens = $null; \
         [void][System.Management.Automation.Language.Parser]::ParseFile('{}', [ref]$tokens, [ref]$errors); \
         if ($errors.Count -gt 0) {{ $errors | ForEach-Object {{ Write-Error $_.ToString() }}; exit 1 }}",
        script.to_string_lossy().replace('\'', "''")
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "driver/build.ps1 parse errors:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn driver_c_protocol_matches_rust_constants() {
    use sbx_core::driver_proto::{FilterAction, FilterOp, FILTER_PORT_NAME, MAX_PATH_CHARS, PROTO_MAGIC, PROTO_VERSION};

    let c_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(r"..\..\driver\SbxFlt.c");
    let c = fs::read_to_string(&c_path).expect("missing driver/SbxFlt.c");

    let expected_magic = format!("0x{:08X}u", u32::from_le_bytes(PROTO_MAGIC));
    assert!(c.contains(&expected_magic), "SBXFLT_PROTO_MAGIC drift: expected {expected_magic}");
    assert!(
        c.contains(&format!("SBXFLT_PROTO_VERSION    {PROTO_VERSION}")),
        "SBXFLT_PROTO_VERSION drift"
    );
    assert!(
        c.contains(&format!("SBXFLT_MAX_PATH_CHARS   {MAX_PATH_CHARS}")),
        "SBXFLT_MAX_PATH_CHARS drift"
    );
    let escaped_port = FILTER_PORT_NAME.replace('\\', "\\\\");
    assert!(
        c.contains(&format!("L\"{escaped_port}\"")),
        "SBXFLT_PORT_NAME drift: expected L\"{escaped_port}\""
    );
    assert!(c.contains(&format!("SbxOpCreateOrOpen   = {}", FilterOp::CreateOrOpen as u8)));
    assert!(c.contains(&format!("SbxOpSetInformation = {}", FilterOp::SetInformation as u8)));
    assert!(c.contains(&format!("SbxOpDelete         = {}", FilterOp::Delete as u8)));
    assert!(c.contains(&format!("SbxActionAllow    = {}", FilterAction::Allow as u8)));
    assert!(c.contains(&format!("SbxActionDeny     = {}", FilterAction::Deny as u8)));
    assert!(c.contains(&format!("SbxActionRedirect = {}", FilterAction::Redirect as u8)));
}
