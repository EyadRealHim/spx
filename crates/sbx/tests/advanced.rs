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
        let matches = names(dir).into_iter().filter(|n| n.eq_ignore_ascii_case("mixedcase.txt")).count();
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
                    f.push(format!(
                        "big.bin bytes mismatch: first={} last={}",
                        bytes[0],
                        bytes[bytes.len() - 1]
                    ));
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
    assert!(
        !after_out.lines().any(|l| l.trim() == "cli"),
        "box 'cli' still listed after delete:\n{after_out}"
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn nested_job_object_child_works() {
    // Regression guard for the Thorium blank-tab bug (JobObjectBasicUIRestrictions
    // causing ERROR_NOT_SUPPORTED (50) on Chromium's sandboxed child processes).
    if std::env::var_os("SBX_ADV_JOB").is_some() {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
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

    let (_, home, base, out) = run_in_box("job", "nested_job_object_child_works", "SBX_ADV_JOB", |_| {});
    assert!(out.contains("nested-job ok"), "{out}");
    cleanup_box("job", &home, &base);
}

#[test]
fn registry_virtualization_round_trip() {
    if std::env::var_os("SBX_ADV_REG").is_some() {
        let key = r"HKCU\Software\sbx-reg-adv";
        let add_str = Command::new("reg")
            .args(["add", key, "/v", "str", "/t", "REG_SZ", "/d", "hello", "/f"])
            .output()
            .unwrap();
        assert!(add_str.status.success(), "add str failed: {}", String::from_utf8_lossy(&add_str.stderr));

        let add_num = Command::new("reg")
            .args(["add", key, "/v", "num", "/t", "REG_DWORD", "/d", "42", "/f"])
            .output()
            .unwrap();
        assert!(add_num.status.success(), "add num failed: {}", String::from_utf8_lossy(&add_num.stderr));

        let q_str = Command::new("reg").args(["query", key, "/v", "str"]).output().unwrap();
        assert!(
            q_str.status.success() && String::from_utf8_lossy(&q_str.stdout).contains("hello"),
            "query str mismatch: {}",
            String::from_utf8_lossy(&q_str.stdout)
        );

        let q_num = Command::new("reg").args(["query", key, "/v", "num"]).output().unwrap();
        assert!(
            q_num.status.success()
                && String::from_utf8_lossy(&q_num.stdout).to_ascii_lowercase().contains("0x2a"),
            "query num mismatch: {}",
            String::from_utf8_lossy(&q_num.stdout)
        );

        // Overwrite existing shadow value.
        let upd = Command::new("reg")
            .args(["add", key, "/v", "str", "/t", "REG_SZ", "/d", "updated", "/f"])
            .output()
            .unwrap();
        assert!(upd.status.success(), "update str failed");
        let q_upd = Command::new("reg").args(["query", key, "/v", "str"]).output().unwrap();
        assert!(
            q_upd.status.success() && String::from_utf8_lossy(&q_upd.stdout).contains("updated"),
            "query updated str mismatch: {}",
            String::from_utf8_lossy(&q_upd.stdout)
        );

        // Delete shadow value and confirm it disappears inside the box.
        let del = Command::new("reg").args(["delete", key, "/v", "num", "/f"]).output().unwrap();
        assert!(del.status.success(), "delete num failed");
        let q_gone = Command::new("reg").args(["query", key, "/v", "num"]).output().unwrap();
        assert!(!q_gone.status.success(), "deleted value num still visible inside box");

        println!("reg-adv ok");
        return;
    }

    let (_, home, base, out) =
        run_in_box("regadv", "registry_virtualization_round_trip", "SBX_ADV_REG", |_| {});
    assert!(out.contains("reg-adv ok"), "{out}");

    // Nothing may leak to the real host HKCU.
    let host_q = Command::new("reg").args(["query", r"HKCU\Software\sbx-reg-adv"]).output().unwrap();
    assert!(!host_q.status.success(), "registry key leaked to real host HKCU");

    // Shadow subtree exists before delete and is removed by `sbx delete`.
    let shadow_before =
        Command::new("reg").args(["query", r"HKCU\Software\sbx\boxes\regadv"]).output().unwrap();
    assert!(shadow_before.status.success(), "expected shadow registry subtree before delete");
    cleanup_box("regadv", &home, &base);
    let shadow_after =
        Command::new("reg").args(["query", r"HKCU\Software\sbx\boxes\regadv"]).output().unwrap();
    assert!(!shadow_after.status.success(), "shadow registry subtree survived `sbx delete`");
}

#[test]
fn registry_host_key_cow_and_delete_isolation() {
    if std::env::var_os("SBX_ADV_REG_COW").is_some() {
        let key = r"HKCU\Software\sbx-reg-host";
        // 1. Read untouched host value before any shadow write.
        let keep_before = Command::new("reg").args(["query", key, "/v", "keep"]).output().unwrap();
        assert!(
            keep_before.status.success()
                && String::from_utf8_lossy(&keep_before.stdout).contains("host-keep"),
            "host keep read failed: {}",
            String::from_utf8_lossy(&keep_before.stdout)
        );

        // 2. Overwrite another value on the same host key inside the box.
        let ov = Command::new("reg")
            .args(["add", key, "/v", "override", "/t", "REG_SZ", "/d", "box-new", "/f"])
            .output()
            .unwrap();
        assert!(ov.status.success(), "override failed");

        // 3. Shadowed key must return new `override` AND fall through to host `keep`.
        let q_ov = Command::new("reg").args(["query", key, "/v", "override"]).output().unwrap();
        assert!(
            q_ov.status.success() && String::from_utf8_lossy(&q_ov.stdout).contains("box-new"),
            "override readback failed: {}",
            String::from_utf8_lossy(&q_ov.stdout)
        );
        let q_keep = Command::new("reg").args(["query", key, "/v", "keep"]).output().unwrap();
        assert!(
            q_keep.status.success() && String::from_utf8_lossy(&q_keep.stdout).contains("host-keep"),
            "host keep fall-through failed after shadow write: {}",
            String::from_utf8_lossy(&q_keep.stdout)
        );

        // 4. Delete a host subkey inside the box: must disappear inside the box.
        let sub = r"HKCU\Software\sbx-reg-host\sub";
        let del_sub = Command::new("reg").args(["delete", sub, "/f"]).output().unwrap();
        assert!(
            del_sub.status.success(),
            "delete subkey inside box failed: {}",
            String::from_utf8_lossy(&del_sub.stderr)
        );
        let q_sub = Command::new("reg").args(["query", sub]).output().unwrap();
        assert!(!q_sub.status.success(), "deleted host subkey still visible inside box");

        println!("reg-cow ok");
        return;
    }

    let key = r"HKCU\Software\sbx-reg-host";
    let sub = r"HKCU\Software\sbx-reg-host\sub";
    let _ = Command::new("reg").args(["delete", key, "/f"]).output();
    assert!(Command::new("reg")
        .args(["add", key, "/v", "keep", "/t", "REG_SZ", "/d", "host-keep", "/f"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("reg")
        .args(["add", key, "/v", "override", "/t", "REG_SZ", "/d", "host-old", "/f"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("reg")
        .args(["add", sub, "/v", "flag", "/t", "REG_SZ", "/d", "alive", "/f"])
        .status()
        .unwrap()
        .success());

    let (_, home, base, out) =
        run_in_box("regcow", "registry_host_key_cow_and_delete_isolation", "SBX_ADV_REG_COW", |_| {});
    assert!(out.contains("reg-cow ok"), "{out}");

    // Real host key, value, and subkey must all remain untouched.
    let h_keep = Command::new("reg").args(["query", key, "/v", "keep"]).output().unwrap();
    assert!(h_keep.status.success() && String::from_utf8_lossy(&h_keep.stdout).contains("host-keep"));
    let h_ov = Command::new("reg").args(["query", key, "/v", "override"]).output().unwrap();
    assert!(h_ov.status.success() && String::from_utf8_lossy(&h_ov.stdout).contains("host-old"));
    let h_sub = Command::new("reg").args(["query", sub, "/v", "flag"]).output().unwrap();
    assert!(h_sub.status.success() && String::from_utf8_lossy(&h_sub.stdout).contains("alive"));

    let _ = Command::new("reg").args(["delete", key, "/f"]).output();
    cleanup_box("regcow", &home, &base);
}

#[test]
fn per_box_config_block_and_passthrough() {
    if let Some(dir) = std::env::var_os("SBX_ADV_CFG") {
        let dir = Path::new(&dir);
        let secret = dir.join(r"secret\top.txt");
        let shared = dir.join(r"shared\note.txt");
        let normal = dir.join("normal.txt");

        assert!(fs::read_to_string(&secret).is_err(), "blocked file read should fail");
        assert!(fs::write(&secret, "steal").is_err(), "blocked file write should fail");
        assert!(fs::write(&shared, "from-box-direct").is_ok(), "passthrough write failed");
        assert!(fs::write(&normal, "boxed-only").is_ok(), "normal boxed write failed");
        println!("cfg ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-cfg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    let box_dir = home.join("cfg");
    fs::create_dir_all(host.join("secret")).unwrap();
    fs::create_dir_all(host.join("shared")).unwrap();
    fs::create_dir_all(&box_dir).unwrap();
    fs::write(host.join(r"secret\top.txt"), "classified").unwrap();
    fs::write(host.join(r"shared\note.txt"), "initial").unwrap();
    fs::write(
        box_dir.join("sbx.conf"),
        format!(
            "block = {}\npassthrough = {}\n",
            host.join("secret").display(),
            host.join("shared").display()
        ),
    )
    .unwrap();

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "cfg",
            me.to_str().unwrap(),
            "per_box_config_block_and_passthrough",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_CFG", &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("cfg ok"), "cfg test failed:\n{out}");

    assert_eq!(fs::read_to_string(host.join(r"secret\top.txt")).unwrap(), "classified");
    assert_eq!(fs::read_to_string(host.join(r"shared\note.txt")).unwrap(), "from-box-direct");
    assert!(!host.join("normal.txt").exists(), "normal file leaked to real host");
    cleanup_box("cfg", &home, &base);
}

#[test]
fn blocks_external_process_injection_open() {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, PROCESS_ALL_ACCESS, PROCESS_CREATE_THREAD,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_WRITE,
    };

    if let Some(pid_str) = std::env::var_os("SBX_ADV_EXT_PID") {
        let ext_pid: u32 = pid_str.to_string_lossy().parse().expect("valid ext pid");
        unsafe {
            // Read-only query on external process must still work.
            let ro = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, ext_pid);
            assert!(!ro.is_null(), "read-only OpenProcess on external pid failed");
            CloseHandle(ro);

            // Injection / full-access opens on external process must be denied.
            for (label, access) in [
                ("VM_WRITE|CREATE_THREAD", PROCESS_VM_WRITE | PROCESS_CREATE_THREAD),
                ("ALL_ACCESS", PROCESS_ALL_ACCESS),
            ] {
                let h = OpenProcess(access, 0, ext_pid);
                let err = GetLastError();
                if !h.is_null() {
                    CloseHandle(h);
                    panic!("{label} OpenProcess on external pid unexpectedly succeeded");
                }
                assert_eq!(err, ERROR_ACCESS_DENIED, "{label}: expected ACCESS_DENIED, got {err}");
            }

            // Full access on self must still work.
            let me = OpenProcess(PROCESS_ALL_ACCESS, 0, GetCurrentProcessId());
            assert!(!me.is_null(), "self OpenProcess(ALL_ACCESS) failed");
            CloseHandle(me);
        }
        println!("proc-guard ok");
        return;
    }

    let mut sleeper = Command::new("cmd")
        .args(["/c", "ping -n 30 127.0.0.1 >nul"])
        .spawn()
        .expect("spawn external sleeper");
    let ext_pid = sleeper.id();

    let base = std::env::temp_dir().join(format!("sbx-adv-proc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "procguard",
            me.to_str().unwrap(),
            "blocks_external_process_injection_open",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_EXT_PID", ext_pid.to_string())
        .output()
        .unwrap();
    let _ = sleeper.kill();
    let _ = sleeper.wait();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("proc-guard ok"), "proc-guard failed:\n{out}");
    cleanup_box("procguard", &home, &base);
}

#[test]
fn blocked_paths_hidden_from_dir_listing() {
    if let Some(dir) = std::env::var_os("SBX_ADV_LISTBLK") {
        let list = names(Path::new(&dir));
        assert!(list.contains(&"visible.txt".to_string()), "visible.txt missing: {list:?}");
        assert!(!list.contains(&"secret".to_string()), "blocked dir leaked in listing: {list:?}");
        println!("listblk ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-listblk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    let box_dir = home.join("listblk");
    fs::create_dir_all(host.join("secret")).unwrap();
    fs::create_dir_all(&box_dir).unwrap();
    fs::write(host.join(r"secret\top.txt"), "hidden").unwrap();
    fs::write(host.join("visible.txt"), "ok").unwrap();
    fs::write(box_dir.join("sbx.conf"), format!("block = {}\n", host.join("secret").display())).unwrap();

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "listblk",
            me.to_str().unwrap(),
            "blocked_paths_hidden_from_dir_listing",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_LISTBLK", &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("listblk ok"), "listblk failed:\n{out}");
    cleanup_box("listblk", &home, &base);
}

#[test]
fn cli_config_command_end_to_end() {
    let base = std::env::temp_dir().join(format!("sbx-adv-clicfg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    let secret = host.join("secret");
    let shared = host.join("shared");
    fs::create_dir_all(&secret).unwrap();
    fs::create_dir_all(&shared).unwrap();

    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();

    // Add block + passthrough rules via CLI.
    let add_b = sbx(&["config", "clicfg", "block", secret.to_str().unwrap()]);
    assert!(add_b.status.success(), "config block failed: {}", String::from_utf8_lossy(&add_b.stderr));
    let dup_b = sbx(&["config", "clicfg", "block", secret.to_str().unwrap()]);
    assert!(dup_b.status.success() && String::from_utf8_lossy(&dup_b.stdout).contains("already set"));
    let add_p = sbx(&["config", "clicfg", "passthrough", shared.to_str().unwrap()]);
    assert!(add_p.status.success(), "config passthrough failed");

    // Invalid rule kind is rejected.
    let bad = sbx(&["config", "clicfg", "invalid", secret.to_str().unwrap()]);
    assert!(!bad.status.success(), "invalid config rule unexpectedly succeeded");

    // Show displays both rules.
    let show = sbx(&["config", "clicfg"]);
    let show_out = String::from_utf8_lossy(&show.stdout);
    assert!(
        show.status.success() && show_out.contains("block =") && show_out.contains("passthrough ="),
        "{show_out}"
    );

    // Clear removes sbx.conf.
    let clr = sbx(&["config", "clicfg", "clear"]);
    assert!(clr.status.success());
    let show_after = sbx(&["config", "clicfg"]);
    assert!(String::from_utf8_lossy(&show_after.stdout).contains("no config rules"));

    cleanup_box("clicfg", &home, &base);
}

#[test]
fn rename_respects_blocked_config_paths() {
    if let Some(dir) = std::env::var_os("SBX_ADV_RENBLK") {
        let dir = Path::new(&dir);
        let src = dir.join("normal.txt");
        let dst = dir.join(r"secret\smuggled.txt");
        assert!(fs::write(&src, "hello").is_ok());
        assert!(fs::rename(&src, &dst).is_err(), "rename into blocked directory should fail");
        println!("renblk ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-renblk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    let box_dir = home.join("renblk");
    fs::create_dir_all(host.join("secret")).unwrap();
    fs::create_dir_all(&box_dir).unwrap();
    fs::write(box_dir.join("sbx.conf"), format!("block = {}\n", host.join("secret").display())).unwrap();

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "renblk",
            me.to_str().unwrap(),
            "rename_respects_blocked_config_paths",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_RENBLK", &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("renblk ok"), "renblk failed:\n{out}");
    assert!(!host.join(r"secret\smuggled.txt").exists());
    cleanup_box("renblk", &home, &base);
}

#[test]
fn blocks_external_thread_hijack_open() {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentThreadId, OpenThread, THREAD_QUERY_LIMITED_INFORMATION, THREAD_SET_CONTEXT,
        THREAD_SUSPEND_RESUME,
    };

    if let Some(tid_str) = std::env::var_os("SBX_ADV_EXT_TID") {
        let ext_tid: u32 = tid_str.to_string_lossy().parse().expect("valid ext tid");
        unsafe {
            let ro = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, ext_tid);
            assert!(!ro.is_null(), "read-only OpenThread on external tid failed");
            CloseHandle(ro);

            for (label, access) in
                [("SET_CONTEXT", THREAD_SET_CONTEXT), ("SUSPEND_RESUME", THREAD_SUSPEND_RESUME)]
            {
                let h = OpenThread(access, 0, ext_tid);
                let err = GetLastError();
                if !h.is_null() {
                    CloseHandle(h);
                    panic!("{label} OpenThread on external tid unexpectedly succeeded");
                }
                assert_eq!(err, ERROR_ACCESS_DENIED, "{label}: expected ACCESS_DENIED, got {err}");
            }

            let me = OpenThread(THREAD_SET_CONTEXT, 0, GetCurrentThreadId());
            assert!(!me.is_null(), "self OpenThread(THREAD_SET_CONTEXT) failed");
            CloseHandle(me);
        }
        println!("thread-guard ok");
        return;
    }

    let mut sleeper = Command::new("cmd")
        .args(["/c", "ping -n 30 127.0.0.1 >nul"])
        .spawn()
        .expect("spawn external sleeper");
    let ext_pid = sleeper.id();

    let ext_tid = unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        assert_ne!(snap, INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot failed");
        let mut te: THREADENTRY32 = std::mem::zeroed();
        te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut found = None;
        let mut ok = Thread32First(snap, &mut te);
        while ok != 0 {
            if te.th32OwnerProcessID == ext_pid {
                found = Some(te.th32ThreadID);
                break;
            }
            ok = Thread32Next(snap, &mut te);
        }
        CloseHandle(snap);
        found.expect("could not find thread belonging to external sleeper")
    };

    let base = std::env::temp_dir().join(format!("sbx-adv-thr-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "thrguard",
            me.to_str().unwrap(),
            "blocks_external_thread_hijack_open",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_EXT_TID", ext_tid.to_string())
        .output()
        .unwrap();
    let _ = sleeper.kill();
    let _ = sleeper.wait();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("thread-guard ok"), "thread-guard failed:\n{out}");
    cleanup_box("thrguard", &home, &base);
}

#[test]
fn registry_deleting_parent_hides_subkeys() {
    if std::env::var_os("SBX_ADV_REG_TREE").is_some() {
        let parent = r"HKCU\Software\sbx-reg-tree";
        let child = r"HKCU\Software\sbx-reg-tree\child";
        let del = Command::new("reg").args(["delete", parent, "/f"]).output().unwrap();
        assert!(del.status.success(), "delete parent failed: {}", String::from_utf8_lossy(&del.stderr));
        let q_parent = Command::new("reg").args(["query", parent]).output().unwrap();
        assert!(!q_parent.status.success(), "deleted parent still visible inside box");
        let q_child = Command::new("reg").args(["query", child]).output().unwrap();
        assert!(!q_child.status.success(), "child under deleted parent still visible inside box");
        println!("reg-tree ok");
        return;
    }

    let parent = r"HKCU\Software\sbx-reg-tree";
    let child = r"HKCU\Software\sbx-reg-tree\child";
    let _ = Command::new("reg").args(["delete", parent, "/f"]).output();
    assert!(Command::new("reg")
        .args(["add", child, "/v", "v", "/t", "REG_SZ", "/d", "keep", "/f"])
        .status()
        .unwrap()
        .success());

    let (_, home, base, out) =
        run_in_box("regtree", "registry_deleting_parent_hides_subkeys", "SBX_ADV_REG_TREE", |_| {});
    assert!(out.contains("reg-tree ok"), "{out}");

    let host_child = Command::new("reg").args(["query", child, "/v", "v"]).output().unwrap();
    assert!(
        host_child.status.success() && String::from_utf8_lossy(&host_child.stdout).contains("keep"),
        "real host subkey was modified or deleted"
    );
    let _ = Command::new("reg").args(["delete", parent, "/f"]).output();
    cleanup_box("regtree", &home, &base);
}

#[test]
fn cli_validation_and_recover_force() {
    if let Some(dir) = std::env::var_os("SBX_ADV_REC") {
        fs::write(Path::new(&dir).join("item.txt"), "from-box").unwrap();
        println!("rec ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-rec-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();

    // Invalid box names must be rejected.
    let too_long = "a".repeat(41);
    for bad in ["../escape", "bad name", too_long.as_str()] {
        assert!(!sbx(&["files", bad]).status.success(), "expected rejection for box name '{bad}'");
        assert!(!sbx(&["delete", bad]).status.success(), "expected rejection for delete '{bad}'");
    }

    // Run probe that writes item.txt inside box.
    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "recbox",
            me.to_str().unwrap(),
            "cli_validation_and_recover_force",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_REC", &host)
        .output()
        .unwrap();
    assert!(run.status.success());

    // Recover refuses to overwrite without --force, succeeds with --force.
    let dest = base.join("out.txt");
    fs::write(&dest, "existing").unwrap();
    let src_arg = host.join("item.txt");
    let no_force = sbx(&["recover", "recbox", src_arg.to_str().unwrap(), dest.to_str().unwrap()]);
    assert!(!no_force.status.success(), "recover overwrote existing file without --force");
    assert_eq!(fs::read_to_string(&dest).unwrap(), "existing");

    let with_force =
        sbx(&["recover", "recbox", src_arg.to_str().unwrap(), dest.to_str().unwrap(), "--force"]);
    assert!(with_force.status.success(), "recover --force failed");
    assert_eq!(fs::read_to_string(&dest).unwrap(), "from-box");

    // Empty box reports "no file changes".
    let empty_dir = home.join("emptybox").join("drive");
    fs::create_dir_all(&empty_dir).unwrap();
    let empty_files = sbx(&["files", "emptybox"]);
    assert!(
        empty_files.status.success()
            && String::from_utf8_lossy(&empty_files.stdout).contains("no file changes")
    );

    cleanup_box("emptybox", &home, &base);
    cleanup_box("recbox", &home, &base);
}

#[test]
fn low_integrity_token_blocks_medium_il_writes() {
    if let Some(dir) = std::env::var_os("SBX_ADV_LOWIL") {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Security::{
            GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel,
            TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let rid = unsafe {
            let mut token = std::ptr::null_mut();
            assert!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0);
            let mut buf = [0u64; 16];
            let mut len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenIntegrityLevel,
                buf.as_mut_ptr().cast(),
                std::mem::size_of_val(&buf) as u32,
                &mut len,
            );
            CloseHandle(token);
            assert!(ok != 0);
            let sid = (*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
            let count = *GetSidSubAuthorityCount(sid);
            *GetSidSubAuthority(sid, u32::from(count) - 1)
        };
        assert!(rid < 0x2000, "expected Low Integrity RID (< 0x2000), got {rid:#x}");

        let target = Path::new(&dir).join("protected.txt");
        let err = fs::write(&target, "pwned").expect_err("Low-IL write to Medium-IL file must fail");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied, "expected PermissionDenied, got {err:?}");
        println!("low-il ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-lowil-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    fs::write(host.join("protected.txt"), "safe").unwrap();

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "lowil",
            "--low-il",
            me.to_str().unwrap(),
            "low_integrity_token_blocks_medium_il_writes",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_LOWIL", &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("low-il ok"), "low-il test failed:\n{out}");
    assert_eq!(fs::read_to_string(host.join("protected.txt")).unwrap(), "safe");
    cleanup_box("lowil", &home, &base);
}

#[test]
fn low_integrity_child_inherits_restriction_and_blocks_registry() {
    if std::env::var_os("SBX_ADV_LOWIL_CHILD").is_some() {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Security::{
            GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel,
            TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let rid = unsafe {
            let mut token = std::ptr::null_mut();
            assert!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0);
            let mut buf = [0u64; 16];
            let mut len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenIntegrityLevel,
                buf.as_mut_ptr().cast(),
                std::mem::size_of_val(&buf) as u32,
                &mut len,
            );
            CloseHandle(token);
            assert!(ok != 0);
            let sid = (*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
            let count = *GetSidSubAuthorityCount(sid);
            *GetSidSubAuthority(sid, u32::from(count) - 1)
        };
        assert!(rid < 0x2000, "expected Low Integrity RID (< 0x2000), got {rid:#x}");

        // A child process inherits Low-IL + restricted token and cannot write Medium-IL HKCU.
        let reg = Command::new("cmd")
            .args(["/c", r"reg add HKCU\Software\sbx-lowil-escape /v k /d v /f"])
            .output()
            .unwrap();
        assert!(!reg.status.success(), "Low-IL child unexpectedly wrote to real HKCU");
        println!("low-il-child ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-lowil-child-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "lowilchild",
            "--low-il",
            me.to_str().unwrap(),
            "low_integrity_child_inherits_restriction_and_blocks_registry",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_LOWIL_CHILD", "1")
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("low-il-child ok"), "low-il child test failed:\n{out}");
    let host_q = Command::new("reg").args(["query", r"HKCU\Software\sbx-lowil-escape"]).output().unwrap();
    assert!(!host_q.status.success(), "Low-IL child leaked registry key to real HKCU");
    cleanup_box("lowilchild", &home, &base);
}

#[test]
fn cli_status_summarizes_box() {
    if let Some(dir) = std::env::var_os("SBX_ADV_STATUS") {
        fs::write(Path::new(&dir).join("a.txt"), "new-file").unwrap();
        println!("status probe ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-status-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();

    assert!(sbx(&["config", "statbox", "block", host.join("secret").to_str().unwrap()]).status.success());
    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args(["run", "statbox", me.to_str().unwrap(), "cli_status_summarizes_box", "--exact", "--nocapture"])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_STATUS", &host)
        .output()
        .unwrap();
    assert!(run.status.success());

    let st = sbx(&["status", "statbox"]);
    let st_out = String::from_utf8_lossy(&st.stdout);
    assert!(st.status.success(), "sbx status failed: {}", String::from_utf8_lossy(&st.stderr));
    assert!(st_out.contains("box: statbox"), "{st_out}");
    assert!(st_out.contains("1 new, 0 modified, 0 deleted"), "{st_out}");
    assert!(st_out.contains("1 block, 0 passthrough"), "{st_out}");

    cleanup_box("statbox", &home, &base);
}

#[test]
fn network_block_denies_socket_creation() {
    if std::env::var_os("SBX_ADV_NETBLK").is_some() {
        let tcp = std::net::TcpStream::connect("127.0.0.1:80");
        assert!(tcp.is_err(), "TcpStream::connect unexpectedly succeeded with network=block");
        let udp = std::net::UdpSocket::bind("127.0.0.1:0");
        assert!(udp.is_err(), "UdpSocket::bind unexpectedly succeeded with network=block");
        println!("netblk ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-netblk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();

    assert!(sbx(&["config", "netblk", "network", "block"]).status.success());
    let st = sbx(&["status", "netblk"]);
    assert!(String::from_utf8_lossy(&st.stdout).contains("network: blocked"));

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "netblk",
            me.to_str().unwrap(),
            "network_block_denies_socket_creation",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_NETBLK", "1")
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("netblk ok"), "netblk test failed:\n{out}");
    cleanup_box("netblk", &home, &base);
}

#[test]
fn network_allow_override_via_cli() {
    if std::env::var_os("SBX_ADV_NETALLOW").is_some() {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0");
        assert!(udp.is_ok(), "UdpSocket::bind failed after flipping network to allow: {udp:?}");
        println!("netallow ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-netallow-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();

    assert!(sbx(&["config", "netallow", "network", "block"]).status.success());
    assert!(sbx(&["config", "netallow", "network", "allow"]).status.success());
    let st = sbx(&["status", "netallow"]);
    assert!(String::from_utf8_lossy(&st.stdout).contains("network: allowed"));

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "netallow",
            me.to_str().unwrap(),
            "network_allow_override_via_cli",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_NETALLOW", "1")
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("netallow ok"), "netallow test failed:\n{out}");
    cleanup_box("netallow", &home, &base);
}

#[test]
fn cli_configured_block_and_passthrough_combined() {
    if let Some(dir) = std::env::var_os("SBX_ADV_COMBO") {
        let dir = Path::new(&dir);
        assert!(fs::read(dir.join(r"secret\key.txt")).is_err(), "blocked read succeeded");
        assert!(fs::write(dir.join(r"secret\key.txt"), "bad").is_err(), "blocked write succeeded");
        assert!(!names(dir).contains(&"secret".to_string()), "blocked dir visible in listing");
        assert!(fs::write(dir.join(r"shared\out.txt"), "direct").is_ok(), "passthrough write failed");
        assert!(fs::write(dir.join("normal.txt"), "boxed").is_ok(), "normal write failed");
        println!("combo ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-combo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(host.join("secret")).unwrap();
    fs::create_dir_all(host.join("shared")).unwrap();
    fs::write(host.join(r"secret\key.txt"), "top-secret").unwrap();

    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();
    assert!(sbx(&["config", "combo", "block", host.join("secret").to_str().unwrap()]).status.success());
    assert!(sbx(&["config", "combo", "passthrough", host.join("shared").to_str().unwrap()]).status.success());

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "combo",
            me.to_str().unwrap(),
            "cli_configured_block_and_passthrough_combined",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_COMBO", &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("combo ok"), "combo failed:\n{out}");

    assert_eq!(fs::read_to_string(host.join(r"secret\key.txt")).unwrap(), "top-secret");
    assert_eq!(fs::read_to_string(host.join(r"shared\out.txt")).unwrap(), "direct");
    assert!(!host.join("normal.txt").exists());
    cleanup_box("combo", &home, &base);
}

#[test]
fn registry_state_persists_across_runs_in_same_box() {
    if let Some(phase) = std::env::var_os("SBX_ADV_REG_PERSIST") {
        let key = r"HKCU\Software\sbx-reg-persist";
        if phase == "write" {
            let ok = Command::new("reg")
                .args(["add", key, "/v", "step", "/t", "REG_SZ", "/d", "saved-in-run-1", "/f"])
                .status()
                .unwrap();
            assert!(ok.success());
            println!("persist-write ok");
        } else {
            let q = Command::new("reg").args(["query", key, "/v", "step"]).output().unwrap();
            assert!(
                q.status.success() && String::from_utf8_lossy(&q.stdout).contains("saved-in-run-1"),
                "registry value did not persist across runs: {}",
                String::from_utf8_lossy(&q.stdout)
            );
            println!("persist-read ok");
        }
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-regp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let me = std::env::current_exe().unwrap();

    let run1 = Command::new(sbx_exe())
        .args([
            "run",
            "regp",
            me.to_str().unwrap(),
            "registry_state_persists_across_runs_in_same_box",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_REG_PERSIST", "write")
        .output()
        .unwrap();
    assert!(run1.status.success() && String::from_utf8_lossy(&run1.stdout).contains("persist-write ok"));

    let run2 = Command::new(sbx_exe())
        .args([
            "run",
            "regp",
            me.to_str().unwrap(),
            "registry_state_persists_across_runs_in_same_box",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_REG_PERSIST", "read")
        .output()
        .unwrap();
    assert!(run2.status.success() && String::from_utf8_lossy(&run2.stdout).contains("persist-read ok"));

    let host_q = Command::new("reg").args(["query", r"HKCU\Software\sbx-reg-persist"]).output().unwrap();
    assert!(!host_q.status.success(), "persistent box registry key leaked to real HKCU");
    cleanup_box("regp", &home, &base);
}

#[test]
fn status_counts_new_modified_and_deleted_accurately() {
    if let Some(dir) = std::env::var_os("SBX_ADV_COUNTS") {
        let dir = Path::new(&dir);
        fs::write(dir.join("new.txt"), "n").unwrap();
        fs::write(dir.join("mod.txt"), "changed").unwrap();
        fs::remove_file(dir.join("del.txt")).unwrap();
        println!("counts ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-counts-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    fs::write(host.join("mod.txt"), "original").unwrap();
    fs::write(host.join("del.txt"), "remove-me").unwrap();

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "cntbox",
            me.to_str().unwrap(),
            "status_counts_new_modified_and_deleted_accurately",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_COUNTS", &host)
        .output()
        .unwrap();
    assert!(run.status.success() && String::from_utf8_lossy(&run.stdout).contains("counts ok"));

    let st = Command::new(sbx_exe()).args(["status", "cntbox"]).env("SBX_HOME", &home).output().unwrap();
    let out = String::from_utf8_lossy(&st.stdout);
    assert!(st.status.success() && out.contains("1 new, 1 modified, 1 deleted"), "unexpected status:\n{out}");
    cleanup_box("cntbox", &home, &base);
}

#[test]
fn network_block_propagates_to_child_process() {
    if let Some(mode) = std::env::var_os("SBX_ADV_NETCHILD") {
        if mode == "child" {
            let udp = std::net::UdpSocket::bind("127.0.0.1:0");
            assert!(udp.is_err(), "child process unexpectedly bound UDP socket with network=block");
            println!("netchild ok");
        } else {
            let me = std::env::current_exe().unwrap();
            let out = Command::new(me)
                .args(["network_block_propagates_to_child_process", "--exact", "--nocapture"])
                .env("SBX_ADV_NETCHILD", "child")
                .output()
                .unwrap();
            assert!(
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains("netchild ok"),
                "child check failed: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            println!("netparent ok");
        }
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-netchild-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();
    assert!(sbx(&["config", "netchild", "network", "block"]).status.success());

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "netchild",
            me.to_str().unwrap(),
            "network_block_propagates_to_child_process",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_NETCHILD", "parent")
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("netparent ok"), "netchild test failed:\n{out}");
    cleanup_box("netchild", &home, &base);
}

#[test]
fn config_network_aliases_round_trip_and_status() {
    let base = std::env::temp_dir().join(format!("sbx-adv-netalias-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();

    assert!(sbx(&["config", "netalias", "network", "deny"]).status.success());
    let st = sbx(&["status", "netalias"]);
    assert!(st.status.success() && String::from_utf8_lossy(&st.stdout).contains("network: blocked"));

    assert!(sbx(&["config", "netalias", "network", "on"]).status.success());
    let st = sbx(&["status", "netalias"]);
    assert!(st.status.success() && String::from_utf8_lossy(&st.stdout).contains("network: allowed"));

    assert!(sbx(&["config", "netalias", "network", "off"]).status.success());
    let st = sbx(&["status", "netalias"]);
    assert!(st.status.success() && String::from_utf8_lossy(&st.stdout).contains("network: blocked"));

    assert!(sbx(&["config", "netalias", "network", "allow"]).status.success());
    let st = sbx(&["status", "netalias"]);
    assert!(st.status.success() && String::from_utf8_lossy(&st.stdout).contains("network: allowed"));

    cleanup_box("netalias", &home, &base);
}

#[test]
fn blocks_external_dup_handle_open_and_allows_self_dup() {
    if let Some(target_pid_str) = std::env::var_os("SBX_ADV_DUP_TARGET") {
        use windows_sys::Win32::Foundation::{CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE};
        let target_pid: u32 = target_pid_str.to_string_lossy().parse().unwrap();
        unsafe {
            let ext = OpenProcess(PROCESS_DUP_HANDLE, 0, target_pid);
            assert!(ext.is_null(), "OpenProcess(PROCESS_DUP_HANDLE) on external PID {target_pid} succeeded");

            let me = GetCurrentProcess();
            let mut dup = std::ptr::null_mut();
            let ok = DuplicateHandle(me, me, me, &mut dup, 0, 0, DUPLICATE_SAME_ACCESS);
            assert!(ok != 0 && !dup.is_null(), "self DuplicateHandle failed");
            CloseHandle(dup);
        }
        println!("dup ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-dup-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "dupbox",
            me.to_str().unwrap(),
            "blocks_external_dup_handle_open_and_allows_self_dup",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_DUP_TARGET", std::process::id().to_string())
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("dup ok"), "dupbox test failed:\n{out}");
    cleanup_box("dupbox", &home, &base);
}

#[test]
fn blocks_privileged_named_pipes_and_allows_local_pipe_lookup() {
    if std::env::var_os("SBX_ADV_PIPES").is_some() {
        use windows_sys::Win32::Foundation::{
            CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, GENERIC_READ,
            GENERIC_WRITE, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};
        let open = |name: &str| unsafe {
            let w: Vec<u16> = name.encode_utf16().chain([0]).collect();
            let h = CreateFileW(
                w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            let err = GetLastError();
            if h != INVALID_HANDLE_VALUE {
                CloseHandle(h);
                Ok(())
            } else {
                Err(err)
            }
        };
        for pipe in [r"\\.\pipe\svcctl", r"\\.\pipe\atsvc", r"\\.\pipe\samr", r"\\.\pipe\lsarpc"] {
            let res = open(pipe);
            assert_eq!(res, Err(ERROR_ACCESS_DENIED), "{pipe}: expected ACCESS_DENIED, got {res:?}");
        }
        let benign = format!(r"\\.\pipe\sbx-nonexistent-{}", std::process::id());
        let res = open(&benign);
        assert_eq!(res, Err(ERROR_FILE_NOT_FOUND), "benign pipe should not be access-denied: {res:?}");
        println!("pipes ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-pipes-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "pipebox",
            me.to_str().unwrap(),
            "blocks_privileged_named_pipes_and_allows_local_pipe_lookup",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_PIPES", "1")
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("pipes ok"), "pipebox failed:\n{out}");
    cleanup_box("pipebox", &home, &base);
}

#[test]
fn multiple_runs_accumulate_and_recover_specific_file() {
    if let Some(val) = std::env::var_os("SBX_ADV_MULTI") {
        let dir = Path::new(&val);
        let phase = std::env::var("SBX_ADV_MULTI_PHASE").unwrap();
        if phase == "1" {
            fs::write(dir.join("one.txt"), "first").unwrap();
            fs::write(dir.join("two.txt"), "second").unwrap();
        } else {
            assert_eq!(fs::read_to_string(dir.join("one.txt")).unwrap(), "first");
            fs::write(dir.join("three.txt"), "third").unwrap();
        }
        println!("multi-{phase} ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-multi-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    let me = std::env::current_exe().unwrap();

    for phase in ["1", "2"] {
        let run = Command::new(sbx_exe())
            .args([
                "run",
                "multibox",
                me.to_str().unwrap(),
                "multiple_runs_accumulate_and_recover_specific_file",
                "--exact",
                "--nocapture",
            ])
            .env("SBX_HOME", &home)
            .env("SBX_ADV_MULTI", &host)
            .env("SBX_ADV_MULTI_PHASE", phase)
            .output()
            .unwrap();
        assert!(
            run.status.success()
                && String::from_utf8_lossy(&run.stdout).contains(&format!("multi-{phase} ok"))
        );
    }

    let rec = base.join("recovered_two.txt");
    let r = Command::new(sbx_exe())
        .args(["recover", "multibox", host.join("two.txt").to_str().unwrap(), rec.to_str().unwrap()])
        .env("SBX_HOME", &home)
        .output()
        .unwrap();
    assert!(r.status.success());
    assert_eq!(fs::read_to_string(&rec).unwrap(), "second");
    assert!(!host.join("one.txt").exists());
    assert!(!host.join("two.txt").exists());
    assert!(!host.join("three.txt").exists());
    cleanup_box("multibox", &home, &base);
}

#[test]
fn block_inside_passthrough_still_blocks() {
    if let Some(dir) = std::env::var_os("SBX_ADV_NESTED_CFG") {
        let dir = Path::new(&dir);
        assert!(fs::read(dir.join(r"open\secret\k.txt")).is_err(), "nested block read succeeded");
        assert!(fs::write(dir.join(r"open\secret\k.txt"), "bad").is_err(), "nested block write succeeded");
        assert!(!names(&dir.join("open")).contains(&"secret".to_string()), "nested block dir visible");
        assert!(fs::write(dir.join(r"open\ok.txt"), "direct").is_ok(), "passthrough write failed");
        println!("nested-cfg ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-ncfg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(host.join(r"open\secret")).unwrap();
    fs::write(host.join(r"open\secret\k.txt"), "hidden").unwrap();

    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();
    assert!(sbx(&["config", "ncfg", "passthrough", host.join("open").to_str().unwrap()]).status.success());
    assert!(sbx(&["config", "ncfg", "block", host.join(r"open\secret").to_str().unwrap()]).status.success());

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "ncfg",
            me.to_str().unwrap(),
            "block_inside_passthrough_still_blocks",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_NESTED_CFG", &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("nested-cfg ok"), "ncfg failed:\n{out}");
    assert_eq!(fs::read_to_string(host.join(r"open\secret\k.txt")).unwrap(), "hidden");
    assert_eq!(fs::read_to_string(host.join(r"open\ok.txt")).unwrap(), "direct");
    cleanup_box("ncfg", &home, &base);
}

#[test]
fn copy_on_write_preserves_host_content_on_truncate_and_append() {
    if let Some(dir) = std::env::var_os("SBX_ADV_COW") {
        use std::io::Write;
        let f = Path::new(&dir).join("data.txt");
        let mut h = fs::OpenOptions::new().append(true).open(&f).unwrap();
        h.write_all(b"+appended").unwrap();
        drop(h);
        assert_eq!(fs::read_to_string(&f).unwrap(), "original+appended");
        fs::write(&f, "truncated").unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "truncated");
        println!("cow ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-cow-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    fs::write(host.join("data.txt"), "original").unwrap();

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "cowbox",
            me.to_str().unwrap(),
            "copy_on_write_preserves_host_content_on_truncate_and_append",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_COW", &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("cow ok"), "cowbox failed:\n{out}");
    assert_eq!(fs::read_to_string(host.join("data.txt")).unwrap(), "original");
    let st = Command::new(sbx_exe()).args(["status", "cowbox"]).env("SBX_HOME", &home).output().unwrap();
    assert!(String::from_utf8_lossy(&st.stdout).contains("0 new, 1 modified, 0 deleted"));
    cleanup_box("cowbox", &home, &base);
}

#[test]
fn low_integrity_with_network_block_combined() {
    if let Some(dir) = std::env::var_os("SBX_ADV_LOW_NET") {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0");
        assert!(udp.is_err(), "UDP bind succeeded under --low-il + network=block");
        let medium_file = Path::new(&dir).join("medium.txt");
        assert!(fs::write(&medium_file, "blocked").is_err(), "write to medium-IL dir succeeded");
        println!("lownet ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-lownet-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();
    assert!(sbx(&["config", "lownet", "network", "block"]).status.success());

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "lownet",
            "--low-il",
            me.to_str().unwrap(),
            "low_integrity_with_network_block_combined",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_LOW_NET", &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("lownet ok"), "lownet failed:\n{out}");
    cleanup_box("lownet", &home, &base);
}

#[test]
fn child_process_inherits_block_and_passthrough_rules() {
    if let Some(dir) = std::env::var_os("SBX_ADV_CHILD_CFG") {
        let dir = Path::new(&dir);
        if std::env::var_os("SBX_ADV_CHILD_ROLE").is_some() {
            assert!(fs::read(dir.join(r"secret\s.txt")).is_err(), "child read blocked file");
            assert!(!names(dir).contains(&"secret".to_string()), "child listed blocked dir");
            assert!(
                fs::write(dir.join(r"open\from_child.txt"), "ok").is_ok(),
                "child passthrough write failed"
            );
            println!("child-cfg ok");
        } else {
            let me = std::env::current_exe().unwrap();
            let out = Command::new(me)
                .args(["child_process_inherits_block_and_passthrough_rules", "--exact", "--nocapture"])
                .env("SBX_ADV_CHILD_CFG", dir)
                .env("SBX_ADV_CHILD_ROLE", "child")
                .output()
                .unwrap();
            assert!(
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains("child-cfg ok"),
                "child failed: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            println!("parent-cfg ok");
        }
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-ccfg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(host.join("secret")).unwrap();
    fs::create_dir_all(host.join("open")).unwrap();
    fs::write(host.join(r"secret\s.txt"), "no").unwrap();

    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();
    assert!(sbx(&["config", "ccfg", "block", host.join("secret").to_str().unwrap()]).status.success());
    assert!(sbx(&["config", "ccfg", "passthrough", host.join("open").to_str().unwrap()]).status.success());

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "ccfg",
            me.to_str().unwrap(),
            "child_process_inherits_block_and_passthrough_rules",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_CHILD_CFG", &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("parent-cfg ok"), "ccfg failed:\n{out}");
    assert_eq!(fs::read_to_string(host.join(r"open\from_child.txt")).unwrap(), "ok");
    cleanup_box("ccfg", &home, &base);
}

#[test]
fn blocks_extended_admin_named_pipes() {
    if std::env::var_os("SBX_ADV_EXT_PIPES").is_some() {
        use windows_sys::Win32::Foundation::{
            CloseHandle, GetLastError, ERROR_ACCESS_DENIED, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};
        for pipe in [
            r"\\.\pipe\srvsvc",
            r"\\.\pipe\wkssvc",
            r"\\.\pipe\spoolss",
            r"\\.\pipe\netlogon",
            r"\\.\pipe\scerpc",
            r"\\.\pipe\ntsvcs",
        ] {
            unsafe {
                let w: Vec<u16> = pipe.encode_utf16().chain([0]).collect();
                let h = CreateFileW(
                    w.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                );
                let err = GetLastError();
                if h != INVALID_HANDLE_VALUE {
                    CloseHandle(h);
                    panic!("{pipe}: unexpectedly opened");
                }
                assert_eq!(err, ERROR_ACCESS_DENIED, "{pipe}: expected ACCESS_DENIED, got {err}");
            }
        }
        println!("ext-pipes ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-epipe-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "epipe",
            me.to_str().unwrap(),
            "blocks_extended_admin_named_pipes",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_EXT_PIPES", "1")
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("ext-pipes ok"), "epipe failed:\n{out}");
    cleanup_box("epipe", &home, &base);
}

#[test]
fn cli_doctor_reports_protections_and_paths() {
    let base = std::env::temp_dir().join(format!("sbx-adv-doc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let out = Command::new(sbx_exe()).args(["doctor"]).env("SBX_HOME", &home).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "doctor failed: {text}{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("boxes:"), "missing boxes line:\n{text}");
    assert!(text.contains("hook dll (x64):"), "missing hook dll (x64) line:\n{text}");
    assert!(text.contains("hook dll (x86):"), "missing hook dll (x86) line:\n{text}");
    assert!(text.contains("protections:"), "missing protections line:\n{text}");
    assert!(text.contains("svcctl") && text.contains("spoolss"), "missing blocked pipe names:\n{text}");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn blocks_cross_process_open_with_write_dac_and_terminate() {
    if let Some(target_pid_str) = std::env::var_os("SBX_ADV_DAC_TARGET") {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        };
        const WRITE_DAC: u32 = 0x0004_0000;
        let pid: u32 = target_pid_str.to_string_lossy().parse().unwrap();
        unsafe {
            let h_term = OpenProcess(PROCESS_TERMINATE, 0, pid);
            assert!(h_term.is_null(), "OpenProcess(PROCESS_TERMINATE) succeeded on external PID {pid}");
            let h_dac = OpenProcess(WRITE_DAC, 0, pid);
            assert!(h_dac.is_null(), "OpenProcess(WRITE_DAC) succeeded on external PID {pid}");
            let h_ro = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if !h_ro.is_null() {
                CloseHandle(h_ro);
            }
        }
        println!("dac-term ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-dacterm-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "dacterm",
            me.to_str().unwrap(),
            "blocks_cross_process_open_with_write_dac_and_terminate",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_DAC_TARGET", std::process::id().to_string())
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("dac-term ok"), "dacterm failed:\n{out}");
    cleanup_box("dacterm", &home, &base);
}

#[test]
fn low_integrity_blocks_privileged_pipes_too() {
    if std::env::var_os("SBX_ADV_LOW_PIPE").is_some() {
        use windows_sys::Win32::Foundation::{
            CloseHandle, GetLastError, ERROR_ACCESS_DENIED, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};
        unsafe {
            let w: Vec<u16> = r"\\.\pipe\svcctl".encode_utf16().chain([0]).collect();
            let h = CreateFileW(
                w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            let err = GetLastError();
            if h != INVALID_HANDLE_VALUE {
                CloseHandle(h);
                panic!("svcctl unexpectedly opened under --low-il");
            }
            assert_eq!(err, ERROR_ACCESS_DENIED, "expected ACCESS_DENIED, got {err}");
        }
        println!("low-pipe ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-lowpipe-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "lowpipe",
            "--low-il",
            me.to_str().unwrap(),
            "low_integrity_blocks_privileged_pipes_too",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_LOW_PIPE", "1")
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("low-pipe ok"), "lowpipe failed:\n{out}");
    cleanup_box("lowpipe", &home, &base);
}

#[test]
fn network_block_denies_tcp_listener_and_connect() {
    if std::env::var_os("SBX_ADV_TCPBLK").is_some() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0");
        assert!(listener.is_err(), "TcpListener::bind unexpectedly succeeded with network=block");
        let stream = std::net::TcpStream::connect("127.0.0.1:9");
        assert!(stream.is_err(), "TcpStream::connect unexpectedly succeeded with network=block");
        println!("tcpblk ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-tcpblk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();
    assert!(sbx(&["config", "tcpblk", "network", "block"]).status.success());

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "tcpblk",
            me.to_str().unwrap(),
            "network_block_denies_tcp_listener_and_connect",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_TCPBLK", "1")
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("tcpblk ok"), "tcpblk failed:\n{out}");
    cleanup_box("tcpblk", &home, &base);
}

#[test]
fn cli_config_remove_single_rule_keeps_others() {
    if let Some(dir) = std::env::var_os("SBX_ADV_RM_RULE") {
        let dir = Path::new(&dir);
        assert!(fs::read(dir.join(r"a\f.txt")).is_ok(), "removed block rule still blocked reading a");
        assert!(fs::read(dir.join(r"b\f.txt")).is_err(), "remaining block rule did not block b");
        println!("rmrule ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-rmrule-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(host.join("a")).unwrap();
    fs::create_dir_all(host.join("b")).unwrap();
    fs::write(host.join(r"a\f.txt"), "ok-a").unwrap();
    fs::write(host.join(r"b\f.txt"), "no-b").unwrap();

    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();
    assert!(sbx(&["config", "rmrule", "block", host.join("a").to_str().unwrap()]).status.success());
    assert!(sbx(&["config", "rmrule", "block", host.join("b").to_str().unwrap()]).status.success());
    assert!(sbx(&["config", "rmrule", "remove", "block", host.join("a").to_str().unwrap()]).status.success());

    let shown = String::from_utf8_lossy(&sbx(&["config", "rmrule"]).stdout).to_string();
    assert!(!shown.to_ascii_lowercase().contains(r"\host\a"), "removed rule still in config:\n{shown}");
    assert!(shown.to_ascii_lowercase().contains(r"\host\b"), "kept rule missing from config:\n{shown}");

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "rmrule",
            me.to_str().unwrap(),
            "cli_config_remove_single_rule_keeps_others",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_RM_RULE", &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("rmrule ok"), "rmrule failed:\n{out}");
    cleanup_box("rmrule", &home, &base);
}

#[test]
fn cli_logs_command_handles_missing_and_present_log() {
    let base = std::env::temp_dir().join(format!("sbx-adv-logs-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    fs::create_dir_all(home.join("logbox")).unwrap();

    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();
    let missing = sbx(&["logs", "logbox"]);
    assert!(missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stdout).contains("no log file"));

    fs::write(home.join(r"logbox\sbx.log"), "sbx: test log entry\n").unwrap();
    let present = sbx(&["logs", "logbox"]);
    assert!(present.status.success());
    assert!(String::from_utf8_lossy(&present.stdout).contains("sbx: test log entry"));

    cleanup_box("logbox", &home, &base);
}

#[test]
fn network_block_denies_unc_path_read() {
    if std::env::var_os("SBX_ADV_UNCBLK").is_some() {
        let res = fs::read(r"\\localhost\c$\Windows\win.ini");
        assert!(res.is_err(), "UNC read succeeded under network=block");
        println!("uncblk ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-adv-uncblk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("boxes");
    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();
    assert!(sbx(&["config", "uncblk", "network", "block"]).status.success());

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "uncblk",
            me.to_str().unwrap(),
            "network_block_denies_unc_path_read",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ADV_UNCBLK", "1")
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("uncblk ok"), "uncblk failed:\n{out}");
    cleanup_box("uncblk", &home, &base);
}

#[test]
fn gui_script_parses_without_errors() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join(r"..\..\scripts\sbx-gui.ps1");
    assert!(script.exists(), "missing GUI script at {}", script.display());
    let ps_cmd = format!(
        "$errs = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{}', [ref]$null, [ref]$errs); if ($errs.Count -gt 0) {{ $errs | ForEach-Object {{ Write-Error $_.Message }}; exit 1 }}",
        script.to_string_lossy().replace('\'', "''")
    );
    let out = Command::new("powershell").args(["-NoProfile", "-Command", &ps_cmd]).output().unwrap();
    assert!(
        out.status.success(),
        "sbx-gui.ps1 parse errors:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
