//! Deep, adversarial edge-case tests for sbx on real Windows.
//! Targets dispositions, DELETE_ON_CLOSE, case-insensitivity, deep tree renames,
//! hidden-child rmdir, large CoW files, Unicode names, create_new after whiteout,
//! nested job objects (Thorium regression guard), and sbx CLI lifecycle commands.
#![cfg(windows)]

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;

fn sbx_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sbx"))
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    v.sort();
    v
}

/// Helper: run a named test function inside a fresh box, returning (host, home, base, output).
fn run_in_box(
    box_name: &str,
    test_fn: &str,
    env_var: &str,
    setup: impl FnOnce(&Path),
) -> (PathBuf, PathBuf, PathBuf, String) {
    let base = std::env::temp_dir().join(format!("sbx-adv-{box_name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    setup(&host);

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args(["run", box_name, me.to_str().unwrap(), test_fn, "--exact", "--nocapture"])
        .env("SBX_HOME", &home)
        .env(env_var, &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success(), "{test_fn} failed (exit {:?}):\n{out}", run.status.code());
    (host, home, base, out)
}

fn cleanup_box(box_name: &str, home: &Path, base: &Path) {
    let _ = Command::new(sbx_exe()).args(["delete", box_name]).env("SBX_HOME", home).status();
    let _ = fs::remove_dir_all(base);
}

#[test]
fn file_dispositions_and_delete_on_close() {
    if let Some(dir) = std::env::var_os("SBX_ADV_DISP") {
        let dir = Path::new(&dir);
        let mut f = Vec::new();

        // CREATE_NEW on existing host file must fail with AlreadyExists.
        let r = OpenOptions::new().write(true).create_new(true).open(dir.join("existing.txt"));
        if r.as_ref().err().map(std::io::Error::kind) != Some(ErrorKind::AlreadyExists) {
            f.push(format!("create_new on existing host file: expected AlreadyExists, got {r:?}"));
        }

        // TRUNCATE_EXISTING on host file must CoW and shrink to 0 inside box.
        let trunc = OpenOptions::new().write(true).truncate(true).open(dir.join("trunc.txt"));
        match trunc {
            Ok(mut file) => {
                let _ = file.flush();
                drop(file);
                let got = fs::read_to_string(dir.join("trunc.txt"));
                if got.as_deref().ok() != Some("") {
                    f.push(format!("truncate left unexpected content: {got:?}"));
                }
            }
            Err(e) => f.push(format!("truncate existing failed: {e}")),
        }

        // FILE_FLAG_DELETE_ON_CLOSE on a real host file must hide it inside box on close.
        let doc = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .open(dir.join("doc.txt"));
        match doc {
            Ok(file) => {
                drop(file);
                if dir.join("doc.txt").exists() {
                    f.push("doc.txt still visible after FILE_FLAG_DELETE_ON_CLOSE".into());
                }
                if names(dir).contains(&"doc.txt".to_string()) {
                    f.push("doc.txt still in dir listing after FILE_FLAG_DELETE_ON_CLOSE".into());
                }
            }
            Err(e) => f.push(format!("open with FILE_FLAG_DELETE_ON_CLOSE failed: {e}")),
        }

        // create_new(true) on a whiteout (deleted host file) MUST succeed.
        if let Err(e) = fs::remove_file(dir.join("reborn.txt")) {
            f.push(format!("remove reborn.txt failed: {e}"));
        } else {
            match OpenOptions::new().write(true).create_new(true).open(dir.join("reborn.txt")) {
                Ok(mut file) => {
                    let _ = file.write_all(b"phoenix");
                    drop(file);
                    let got = fs::read_to_string(dir.join("reborn.txt"));
                    if got.as_deref().ok() != Some("phoenix") {
                        f.push(format!("reborn mismatch: {got:?}"));
                    }
                }
                Err(e) => f.push(format!("create_new after whiteout failed: {e}")),
            }
        }

        assert!(f.is_empty(), "disposition probe:\n{}", f.join("\n"));
        println!("disp ok");
        return;
    }

    let (host, home, base, out) =
        run_in_box("disp", "file_dispositions_and_delete_on_close", "SBX_ADV_DISP", |h| {
            fs::write(h.join("existing.txt"), "orig-existing").unwrap();
            fs::write(h.join("trunc.txt"), "orig-trunc").unwrap();
            fs::write(h.join("doc.txt"), "orig-doc").unwrap();
            fs::write(h.join("reborn.txt"), "orig-reborn").unwrap();
        });
    assert!(out.contains("disp ok"), "{out}");
    assert_eq!(fs::read_to_string(host.join("existing.txt")).unwrap(), "orig-existing");
    assert_eq!(fs::read_to_string(host.join("trunc.txt")).unwrap(), "orig-trunc");
    assert_eq!(fs::read_to_string(host.join("doc.txt")).unwrap(), "orig-doc");
    assert_eq!(fs::read_to_string(host.join("reborn.txt")).unwrap(), "orig-reborn");
    cleanup_box("disp", &home, &base);
}

#[test]
fn deep_tree_rename_and_hidden_child_rmdir() {
    if let Some(dir) = std::env::var_os("SBX_ADV_TREE") {
        let dir = Path::new(&dir);
        let mut f = Vec::new();

        // Rename nested tree a\b\c\deep.txt -> z\b\c\deep.txt.
        if let Err(e) = fs::rename(dir.join("a"), dir.join("z")) {
            f.push(format!("deep rename a->z failed: {e}"));
        } else {
            if dir.join("a").exists() {
                f.push("old dir 'a' still exists after rename".into());
            }
            let got = fs::read_to_string(dir.join(r"z\b\c\deep.txt"));
            if got.as_deref().ok() != Some("deep-payload") {
                f.push(format!("renamed deep file mismatch: {got:?}"));
            }
        }

        // Remove the sole real host file in 'partial', then non-recursive remove_dir must succeed.
        let partial = dir.join("partial");
        if let Err(e) = fs::remove_file(partial.join("only.txt")) {
            f.push(format!("remove partial\\only.txt failed: {e}"));
        } else if let Err(e) = fs::remove_dir(&partial) {
            f.push(format!("non-recursive remove_dir(partial) after whiteout failed: {e}"));
        } else if partial.exists() {
            f.push("partial still visible after remove_dir".into());
        }

        assert!(f.is_empty(), "tree probe:\n{}", f.join("\n"));
        println!("tree ok");
        return;
    }

    let (host, home, base, out) =
        run_in_box("tree", "deep_tree_rename_and_hidden_child_rmdir", "SBX_ADV_TREE", |h| {
            fs::create_dir_all(h.join(r"a\b\c")).unwrap();
            fs::write(h.join(r"a\b\c\deep.txt"), "deep-payload").unwrap();
            fs::create_dir_all(h.join("partial")).unwrap();
            fs::write(h.join(r"partial\only.txt"), "host-only").unwrap();
        });
    assert!(out.contains("tree ok"), "{out}");
    assert_eq!(fs::read_to_string(host.join(r"a\b\c\deep.txt")).unwrap(), "deep-payload");
    assert!(!host.join("z").exists());
    assert_eq!(fs::read_to_string(host.join(r"partial\only.txt")).unwrap(), "host-only");
    cleanup_box("tree", &home, &base);
}

#[test]
fn case_insensitivity_unicode_and_large_cow() {
    if let Some(dir) = std::env::var_os("SBX_ADV_DATA") {
        let dir = Path::new(&dir);
        let mut f = Vec::new();

        // Case-insensitivity: same logical file must not produce duplicates in dir listing.
        let _ = fs::write(dir.join("MixedCase.txt"), "one");
        let _ = fs::write(dir.join("MIXEDCASE.TXT"), "two");
        let got_case = fs::read_to_string(dir.join("mixedcase.txt"));
        if got_case.as_deref().ok() != Some("two") {
            f.push(format!("case-insensitive readback mismatch: {got_case:?}"));
        }
        let matches =
            names(dir).into_iter().filter(|n| n.eq_ignore_ascii_case("mixedcase.txt")).count();
        if matches != 1 {
            f.push(format!("expected 1 mixedcase.txt entry, found {matches}"));
        }

        // Unicode filename round-trip.
        let uni = dir.join("café_日本語.txt");
        match fs::write(&uni, "héllo 世界") {
            Ok(()) => {
                let got = fs::read_to_string(&uni);
                if got.as_deref().ok() != Some("héllo 世界") {
                    f.push(format!("unicode readback mismatch: {got:?}"));
                }
                if !names(dir).contains(&"café_日本語.txt".to_string()) {
                    f.push("unicode filename missing from dir listing".into());
                }
            }
            Err(e) => f.push(format!("unicode write failed: {e}")),
        }

        // Large file CoW (2 MiB): mutate 1 byte near end, check prefix + tail.
        let big = dir.join("big.bin");
        match OpenOptions::new().read(true).write(true).open(&big) {
            Ok(mut file) => {
                let mut prefix = [0u8; 64];
                if file.read_exact(&mut prefix).is_err() || !prefix.iter().all(|&b| b == 0xAA) {
                    f.push("big.bin prefix corrupted before write".into());
                }
                let _ = file.seek(SeekFrom::Start(2 * 1024 * 1024 - 1));
                let _ = file.write_all(&[0x55]);
                drop(file);
                let bytes = fs::read(&big).unwrap_or_default();
                if bytes.len() != 2 * 1024 * 1024 {
                    f.push(format!("big.bin size changed: {}", bytes.len()));
                } else if bytes[0] != 0xAA || bytes[bytes.len() - 1] != 0x55 {
                    f.push(format!("big.bin bytes mismatch: first={} last={}", bytes[0], bytes[bytes.len() - 1]));
                }
            }
            Err(e) => f.push(format!("open big.bin failed: {e}")),
        }

        assert!(f.is_empty(), "data probe:\n{}", f.join("\n"));
        println!("data ok");
        return;
    }

    let (host, home, base, out) =
        run_in_box("data", "case_insensitivity_unicode_and_large_cow", "SBX_ADV_DATA", |h| {
            fs::write(h.join("big.bin"), vec![0xAAu8; 2 * 1024 * 1024]).unwrap();
        });
    assert!(out.contains("data ok"), "{out}");
    let host_big = fs::read(host.join("big.bin")).unwrap();
    assert_eq!(host_big.len(), 2 * 1024 * 1024);
    assert!(host_big.iter().all(|&b| b == 0xAA), "real big.bin was modified");
    assert!(!host.join("café_日本語.txt").exists());
    cleanup_box("data", &home, &base);
}

#[test]
fn cli_list_recover_modified_and_delete() {
    if let Some(dir) = std::env::var_os("SBX_ADV_CLI") {
        fs::write(Path::new(&dir).join("target.txt"), "modified-content").unwrap();
        println!("cli probe ok");
        return;
    }

    let (host, home, base, out) =
        run_in_box("cli", "cli_list_recover_modified_and_delete", "SBX_ADV_CLI", |h| {
            fs::write(h.join("target.txt"), "original-content").unwrap();
        });
    assert!(out.contains("cli probe ok"), "{out}");

    // sbx list must show "cli".
    let list = Command::new(sbx_exe()).args(["list"]).env("SBX_HOME", &home).output().unwrap();
    assert!(list.status.success());
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(list_out.lines().any(|l| l.trim() == "cli"), "box 'cli' missing from list:\n{list_out}");

    // Recover the modified file and verify both recovered and real host bytes.
    let recovered = base.join("recovered_target.txt");
    let rec = Command::new(sbx_exe())
        .args(["recover", "cli", host.join("target.txt").to_str().unwrap(), recovered.to_str().unwrap()])
        .env("SBX_HOME", &home)
        .status()
        .unwrap();
    assert!(rec.success());
    assert_eq!(fs::read_to_string(&recovered).unwrap(), "modified-content");
    assert_eq!(fs::read_to_string(host.join("target.txt")).unwrap(), "original-content");

    // Delete box and confirm sbx list no longer shows it.
    let del = Command::new(sbx_exe()).args(["delete", "cli"]).env("SBX_HOME", &home).status().unwrap();
    assert!(del.success());
    let list_after = Command::new(sbx_exe()).args(["list"]).env("SBX_HOME", &home).output().unwrap();
    let after_out = String::from_utf8_lossy(&list_after.stdout);
    assert!(!after_out.lines().any(|l| l.trim() == "cli"), "box 'cli' still listed after delete:\n{after_out}");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn nested_job_object_child_works() {
    // Regression guard for the Thorium blank-tab bug (JobObjectBasicUIRestrictions
    // causing ERROR_NOT_SUPPORTED (50) on Chromium's sandboxed child processes).
    if std::env::var_os("SBX_ADV_JOB").is_some() {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, SetInformationJobObject,
            JobObjectExtendedLimitInformation, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        use windows_sys::Win32::System::Threading::{
            CreateProcessW, GetExitCodeProcess, ResumeThread, WaitForSingleObject, CREATE_SUSPENDED,
            INFINITE, PROCESS_INFORMATION, STARTUPINFOW,
        };

        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            assert!(!job.is_null(), "CreateJobObjectW failed inside box");
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            assert!(
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    std::ptr::from_ref(&limits).cast(),
                    std::mem::size_of_val(&limits) as u32,
                ) != 0,
                "SetInformationJobObject failed inside box"
            );

            let mut cmd: Vec<u16> = "cmd.exe /c exit 0\0".encode_utf16().collect();
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            assert!(
                CreateProcessW(
                    std::ptr::null(),
                    cmd.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    CREATE_SUSPENDED,
                    std::ptr::null(),
                    std::ptr::null(),
                    &si,
                    &mut pi,
                ) != 0,
                "CreateProcessW failed inside box"
            );
            assert!(
                AssignProcessToJobObject(job, pi.hProcess) != 0,
                "AssignProcessToJobObject (nested job) failed inside box"
            );
            ResumeThread(pi.hThread);
            WaitForSingleObject(pi.hProcess, INFINITE);
            let mut code = 1;
            GetExitCodeProcess(pi.hProcess, &mut code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CloseHandle(job);
            assert_eq!(code, 0, "nested-job child exited with {code}");
        }
        println!("nested-job ok");
        return;
    }

    let (_, home, base, out) =
        run_in_box("job", "nested_job_object_child_works", "SBX_ADV_JOB", |_| {});
    assert!(out.contains("nested-job ok"), "{out}");
    cleanup_box("job", &home, &base);
}
