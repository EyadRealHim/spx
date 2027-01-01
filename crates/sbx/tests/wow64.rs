//! Integration tests for P2.5: 32-bit (WoW64) hook DLL selection, PE validation,
//! and cross-architecture isolation.
#![cfg(windows)]

use sbx_core::pe::{self, Arch};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn doctor_reports_both_hook_dll_architectures() {
    let sbx_exe = PathBuf::from(env!("CARGO_BIN_EXE_sbx"));
    let base = std::env::temp_dir().join(format!("sbx-wow64-doc-{}", std::process::id()));
    let _ = fs::create_dir_all(&base);
    let out = Command::new(&sbx_exe).arg("doctor").env("SBX_HOME", &base).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let _ = fs::remove_dir_all(&base);

    assert!(out.status.success(), "doctor failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("hook dll (x64):"), "missing x64 status in:\n{stdout}");
    assert!(stdout.contains("hook dll (x86):"), "missing x86 status in:\n{stdout}");
}

#[test]
fn launcher_pe_arch_matches_current_target() {
    let sbx_exe = PathBuf::from(env!("CARGO_BIN_EXE_sbx"));
    let bytes = fs::read(&sbx_exe).unwrap();
    assert_eq!(pe::parse_pe_arch(&bytes), Some(Arch::current()));

    let dll64 = sbx_exe.with_file_name(pe::HOOK_DLL_64);
    if dll64.exists() {
        let dll_bytes = fs::read(&dll64).unwrap();
        assert_eq!(pe::parse_pe_arch(&dll_bytes), Some(Arch::X64));
    }
    let dll32 = sbx_exe.with_file_name(pe::HOOK_DLL_32);
    if dll32.exists() {
        let dll_bytes = fs::read(&dll32).unwrap();
        assert_eq!(pe::parse_pe_arch(&dll_bytes), Some(Arch::X86));
    }
}

#[test]
fn syswow64_cmd_is_isolated_or_fails_closed() {
    let wow_cmd = PathBuf::from(r"C:\Windows\SysWOW64\cmd.exe");
    if !wow_cmd.exists() {
        eprintln!("sbx wow64 test: skipping (SysWOW64 cmd.exe not found)");
        return;
    }

    let sbx_exe = PathBuf::from(env!("CARGO_BIN_EXE_sbx"));
    let has_dll32 = sbx_exe.with_file_name(pe::HOOK_DLL_32).exists();

    let base = std::env::temp_dir().join(format!("sbx-wow64-e2e-{}", std::process::id()));
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    let keep = host.join("keep.txt");
    let created = host.join("from_32bit.txt");
    fs::write(&keep, "original").unwrap();

    let renamed_src = host.join("rename_me.txt");
    let renamed_dst = host.join("renamed_by_32bit.txt");
    fs::write(&renamed_src, "before-rename").unwrap();
    let batch = base.join("wow64_test.cmd");
    let script = format!(
        "@echo off\r\necho wow64_edit> \"{}\"\r\necho wow64_new> \"{}\"\r\nmove /y \"{}\" \"{}\"\r\n",
        keep.display(),
        created.display(),
        renamed_src.display(),
        renamed_dst.display()
    );
    fs::write(&batch, script).unwrap();
    let run = Command::new(&sbx_exe)
        .args(["run", "wow64", wow_cmd.to_str().unwrap(), "/c", batch.to_str().unwrap()])
        .env("SBX_HOME", &home)
        .output()
        .unwrap();
    let combined =
        format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));

    // Real host must NEVER be modified whether sbx_hook32.dll is present or not.
    assert_eq!(fs::read_to_string(&keep).unwrap(), "original", "32-bit process modified real keep.txt");
    assert!(!created.exists(), "32-bit process created real from_32bit.txt");
    assert_eq!(
        fs::read_to_string(&renamed_src).unwrap(),
        "before-rename",
        "32-bit rename touched real rename_me.txt"
    );
    assert!(!renamed_dst.exists(), "32-bit rename leaked renamed_by_32bit.txt to host");

    if has_dll32 {
        assert!(run.status.success(), "32-bit run failed:\n{combined}");
        let listed = Command::new(&sbx_exe).args(["files", "wow64"]).env("SBX_HOME", &home).output().unwrap();
        let files_out = String::from_utf8_lossy(&listed.stdout);
        assert!(
            files_out.lines().any(|l| l.starts_with("modified") && l.ends_with("keep.txt")),
            "modified keep.txt missing from:\n{files_out}"
        );
        assert!(
            files_out.lines().any(|l| l.starts_with("new") && l.ends_with("from_32bit.txt")),
            "new from_32bit.txt missing from:\n{files_out}"
        );
        assert!(
            files_out.lines().any(|l| l.starts_with("new") && l.ends_with("renamed_by_32bit.txt")),
            "new renamed_by_32bit.txt missing from:\n{files_out}"
        );
        assert!(
            files_out.lines().any(|l| l.starts_with("deleted") && l.ends_with("rename_me.txt")),
            "deleted rename_me.txt missing from:\n{files_out}"
        );
    } else {
        assert!(!run.status.success(), "expected fail-closed when sbx_hook32.dll is absent");
        assert!(
            combined.contains("sbx_hook32.dll"),
            "expected actionable sbx_hook32.dll error, got:\n{combined}"
        );
    }

    let _ = Command::new(&sbx_exe).args(["delete", "wow64"]).env("SBX_HOME", &home).status();
    let _ = fs::remove_dir_all(&base);
}
