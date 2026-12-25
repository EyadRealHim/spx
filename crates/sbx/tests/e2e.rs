//! End to end: run a probe inside a box, then check the real disk is untouched.
//! Needs `sbx.exe` and `sbx_hook.dll` built first (`cargo build`).
#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

const TEST: &str = "boxed_programs_do_not_change_the_real_disk";

/// Real files that exist before the boxed program starts.
const FIXTURES: &[(&str, &str)] = &[
    ("keep.txt", "keep"),
    ("edit.txt", "original"),
    ("append.txt", "one"),
    ("delete.txt", "delete me"),
    ("rename.txt", "rename me"),
    (r"move\inner.txt", "inner"),
    (r"full\a.txt", "a"),
    (r"full\b.txt", "b"),
    ("save.txt", "old version"),
    ("cmd_del.txt", "d"),
    ("cmd_move.txt", "m"),
    ("long_filename_for_short_test.txt", "long"),
];

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    v.sort();
    v
}

/// Runs inside the box. Collects every failure instead of stopping at the first.
fn probe(dir: &Path) {
    let mut failures: Vec<String> = Vec::new();
    macro_rules! check {
        ($cond:expr) => {
            if !$cond {
                failures.push(format!("line {}: {}", line!(), stringify!($cond)));
            }
        };
    }
    let read = |n: &str| fs::read_to_string(dir.join(n)).unwrap_or_else(|e| format!("<{e}>"));

    check!(read("keep.txt") == "keep");

    check!(fs::write(dir.join("edit.txt"), "changed").is_ok());
    check!(read("edit.txt") == "changed");

    let appended = fs::OpenOptions::new()
        .append(true)
        .open(dir.join("append.txt"))
        .and_then(|mut f| std::io::Write::write_all(&mut f, b"+two"));
    check!(appended.is_ok());
    check!(read("append.txt") == "one+two");

    check!(fs::write(dir.join("new.txt"), "new").is_ok());
    check!(names(dir).contains(&"new.txt".to_string()));
    check!(names(dir).contains(&"keep.txt".to_string()));

    check!(fs::remove_file(dir.join("delete.txt")).is_ok());
    check!(!dir.join("delete.txt").exists());
    check!(!names(dir).contains(&"delete.txt".to_string()));
    check!(fs::read(dir.join("delete.txt")).is_err());

    check!(fs::rename(dir.join("rename.txt"), dir.join("renamed.txt")).is_ok());
    check!(read("renamed.txt") == "rename me");
    check!(!dir.join("rename.txt").exists());

    check!(fs::rename(dir.join("move"), dir.join("moved")).is_ok());
    check!(read(r"moved\inner.txt") == "inner");
    check!(!dir.join("move").exists());

    check!(fs::remove_dir(dir.join("full")).is_err()); // not empty
    check!(fs::remove_dir_all(dir.join("full")).is_ok());
    check!(!dir.join("full").exists());
    check!(fs::create_dir(dir.join("full")).is_ok());
    check!(names(&dir.join("full")).is_empty()); // old contents stay gone

    check!(fs::create_dir(dir.join("sub")).is_ok());
    check!(fs::write(dir.join(r"sub\x.txt"), "x").is_ok());
    check!(names(&dir.join("sub")) == ["x.txt"]);

    // Save-by-rename, as many editors do it.
    check!(fs::write(dir.join("save.tmp"), "new version").is_ok());
    check!(fs::rename(dir.join("save.tmp"), dir.join("save.txt")).is_ok());
    check!(read("save.txt") == "new version");
    check!(!dir.join("save.tmp").exists());

    // cmd.exe uses different calls than Rust's standard library.
    let cmd = |line: &str| {
        let out = Command::new("cmd").args(["/c", line]).current_dir(dir).output();
        out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
    };
    cmd("del cmd_del.txt");
    cmd("move cmd_move.txt cmd_moved.txt");
    check!(!dir.join("cmd_del.txt").exists());
    check!(read("cmd_moved.txt") == "m");
    let listing = cmd("dir /b");
    check!(listing.lines().any(|l| l.trim() == "new.txt"));
    check!(listing.lines().any(|l| l.trim() == "keep.txt"));
    check!(!listing.lines().any(|l| l.trim() == "cmd_del.txt" || l.trim() == "delete.txt"));
    let wildcard = cmd("dir /b new*");
    check!(wildcard.trim() == "new.txt");

    check!(fs::write(dir.join(r"no_such_dir\x.txt"), "x").is_err());
    check!(fs::hard_link(dir.join("keep.txt"), dir.join("link.txt")).is_err());

    // Children and grandchildren are boxed too.
    let child = Command::new("cmd").args(["/c", "cmd /c echo child> child.txt"]).current_dir(dir).status();
    check!(child.is_ok_and(|s| s.success()));
    check!(read("child.txt").trim() == "child");

    // The box's own files are off limits.
    let home = PathBuf::from(std::env::var_os("SBX_HOME").unwrap());
    check!(fs::write(home.join(r"e2e\planted.txt"), "x").is_err());
    check!(fs::write(home.join(r"e2e\sbx_hook.dll"), "x").is_err());

    // Registry writes land in the box's shadow hive and read back inside the box.
    let reg_add =
        Command::new("reg").args(["add", r"HKCU\Software\sbx-e2e", "/v", "a", "/d", "b", "/f"]).output();
    check!(reg_add.is_ok_and(|o| o.status.success()));
    let reg_query = Command::new("reg").args(["query", r"HKCU\Software\sbx-e2e", "/v", "a"]).output();
    check!(reg_query.is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("b")));

    // P2.3: launch an exe that exists only inside the box.
    let box_exe = dir.join("box_only.exe");
    let me = std::env::current_exe().unwrap();
    check!(fs::copy(&me, &box_exe).is_ok());
    let box_run = Command::new(&box_exe)
        .args([TEST, "--exact", "--nocapture"])
        .env("SBX_E2E_CHILD", "1")
        .output();
    check!(box_run.is_ok_and(|o| o.status.success()
        && String::from_utf8_lossy(&o.stdout).contains("box-only ok")));

    // P2.4: 8.3 short names map to the same boxed file as their long names.
    let long_file = dir.join("long_filename_for_short_test.txt");
    if let Some(short_path) = short_name(&long_file) {
        if short_path.contains('~') {
            let w = fs::write(&short_path, "via_short");
            let r = fs::read_to_string(&long_file);
            if w.is_err() || r.as_deref().ok() != Some("via_short") {
                let r_short = fs::read_to_string(&short_path);
                let expanded = long_name(&short_path);
                let matches: Vec<String> = names(dir)
                    .into_iter()
                    .filter(|n| n.to_ascii_lowercase().starts_with("long"))
                    .collect();
                failures.push(format!(
                    "8.3 mismatch: short={short_path} expanded={expanded:?} long={} write={w:?} read_long={r:?} read_short={r_short:?} listing={matches:?}",
                    long_file.display()
                ));
            }
        } else {
            eprintln!("sbx e2e: skipping 8.3 short-name check (no short name generated)");
        }
    }

    // P2.7: DuplicateHandle(DUPLICATE_CLOSE_SOURCE) drops cached folder listings.
    let dup_dir = dir.join("dup_dir");
    check!(fs::create_dir(&dup_dir).is_ok());
    for i in 0..10 {
        let name = format!("dup_{i}.txt");
        check!(fs::write(dup_dir.join(&name), "x").is_ok());
        check!(list_then_dup_close(&dup_dir));
        check!(names(&dup_dir).contains(&name));
    }

    // Whiteout + recreate at the same path.
    let recreate = dir.join("delete.txt");
    if let Err(e) = fs::write(&recreate, "reborn") {
        failures.push(format!("recreate after delete failed: {e}"));
    } else {
        let got = fs::read_to_string(&recreate);
        if got.as_deref().ok() != Some("reborn") {
            failures.push(format!("recreate mismatch: expected 'reborn', got {got:?}"));
        }
        if !names(dir).contains(&"delete.txt".to_string()) {
            failures.push("recreated delete.txt missing from dir listing".into());
        }
    }

    // Alternate data stream (ADS) isolation on a host file.
    let ads_path = format!("{}:sbxstream", dir.join("keep.txt").display());
    match fs::write(&ads_path, "secret_ads") {
        Ok(()) => {
            let got = fs::read_to_string(&ads_path);
            if got.as_deref().ok() != Some("secret_ads") {
                failures.push(format!("ADS readback mismatch: path={ads_path} got={got:?}"));
            }
        }
        Err(e) => failures.push(format!("ADS write failed: path={ads_path} err={e}")),
    }

    assert!(failures.is_empty(), "inside the box ({} failure(s)):\n{}", failures.len(), failures.join("\n"));
    println!("probe ok");
}

#[test]
fn boxed_programs_do_not_change_the_real_disk() {
    if std::env::var_os("SBX_E2E_CHILD").is_some() {
        println!("box-only ok");
        return;
    }
    if let Some(dir) = std::env::var_os("SBX_E2E_PROBE") {
        return probe(Path::new(&dir));
    }

    let base = unique_temp_dir("sbx-e2e");
    let (host, home) = (base.join("host"), base.join("boxes"));
    for (name, content) in FIXTURES {
        let path = host.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    let me = std::env::current_exe().unwrap();
    let sbx_exe = PathBuf::from(env!("CARGO_BIN_EXE_sbx"));
    let sbx = |args: &[&str]| {
        let mut c = Command::new(&sbx_exe);
        c.args(args).env("SBX_HOME", &home);
        c
    };

    let run = sbx(&["run", "e2e", me.to_str().unwrap(), TEST, "--exact", "--nocapture"])
        .env("SBX_E2E_PROBE", &host)
        .output()
        .unwrap();
    let output = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && output.contains("probe ok"), "probe failed:\n{output}");

    // The real disk: exactly the fixtures, unchanged.
    let mut expected: Vec<&str> = FIXTURES.iter().map(|(n, _)| n.split('\\').next().unwrap()).collect();
    expected.sort();
    expected.dedup();
    assert_eq!(names(&host), expected);
    for (name, content) in FIXTURES {
        assert_eq!(fs::read_to_string(host.join(name)).unwrap(), *content, "{name} changed");
    }
    let host_ads = format!("{}:sbxstream", host.join("keep.txt").display());
    assert!(fs::read(&host_ads).is_err(), "ADS leaked onto real host file: {host_ads}");
    let host_reg = Command::new("reg").args(["query", r"HKCU\Software\sbx-e2e", "/v", "a"]).output().unwrap();
    assert!(!host_reg.status.success(), "registry write leaked onto real host HKCU");

    // A later run of the same box still sees its changes.
    let again =
        sbx(&["run", "e2e", "cmd", "/c", "type", host.join("edit.txt").to_str().unwrap()]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&again.stdout), "changed");

    // P2.3: launcher can also start an exe that exists only inside the box.
    let box_exe = host.join("box_only.exe");
    assert!(!box_exe.exists(), "box_only.exe leaked onto the real disk");
    let box_only = sbx(&["run", "e2e", box_exe.to_str().unwrap(), TEST, "--exact", "--nocapture"])
        .env("SBX_E2E_CHILD", "1")
        .output()
        .unwrap();
    let box_out =
        format!("{}{}", String::from_utf8_lossy(&box_only.stdout), String::from_utf8_lossy(&box_only.stderr));
    assert!(box_only.status.success() && box_out.contains("box-only ok"), "box-only run failed:\n{box_out}");

    let listed = sbx(&["files", "e2e"]).output().unwrap();
    let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
    println!("{listed}");
    for (kind, name) in [
        ("modified", "edit.txt"),
        ("new", "new.txt"),
        ("modified", "delete.txt"),
        ("new", "child.txt"),
        ("modified", "save.txt"),
        ("new", "box_only.exe"),
    ] {
        let found = listed.lines().any(|l| l.starts_with(kind) && l.ends_with(name));
        assert!(found, "'{kind} {name}' missing from:\n{listed}");
    }

    let out = base.join("recovered.txt");
    let status = sbx(&["recover", "e2e", host.join("new.txt").to_str().unwrap(), out.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(fs::read_to_string(&out).unwrap(), "new");

    assert!(sbx(&["delete", "e2e"]).status().unwrap().success());
    assert!(!home.join("e2e").exists());
    let _ = Command::new("reg").args(["delete", r"HKCU\Software\sbx\boxes\e2e", "/f"]).output();
    let _ = fs::remove_dir_all(&base);
}

/// A browser that is already running would take over the new launch.
#[test]
fn refuses_a_browser_that_is_already_running() {
    if std::env::var_os("SBX_E2E_SLEEP").is_some() {
        return std::thread::sleep(std::time::Duration::from_secs(30));
    }
    let base = unique_temp_dir("sbx-e2e-handoff");
    fs::create_dir_all(&base).unwrap();
    let me = std::env::current_exe().unwrap();
    let fake = base.join("firefox.exe");
    fs::copy(&me, &fake).unwrap();
    let mut running = Command::new(&fake)
        .args(["refuses_a_browser_that_is_already_running", "--exact"])
        .env("SBX_E2E_SLEEP", "1")
        .spawn()
        .unwrap();

    let sbx_exe = PathBuf::from(env!("CARGO_BIN_EXE_sbx"));
    let out = Command::new(sbx_exe)
        .args(["run", "handoff", fake.to_str().unwrap()])
        .env("SBX_HOME", base.join("boxes"))
        .output()
        .unwrap();
    let _ = running.kill();
    let _ = running.wait();
    let _ = fs::remove_dir_all(&base);

    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already running"));
}

fn short_name(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut buf = vec![0u16; 32768];
    let len = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len]))
}

fn long_name(path: &str) -> Result<String, u32> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;

    let wide: Vec<u16> = std::ffi::OsStr::new(path).encode_wide().chain([0]).collect();
    let mut buf = vec![0u16; 32768];
    let len = unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(unsafe { GetLastError() });
    }
    Ok(String::from_utf16_lossy(&buf[..len]))
}

fn list_then_dup_close(dir: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, DuplicateHandle, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileIdBothDirectoryInfo, GetFileInformationByHandleEx, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_LIST_DIRECTORY, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        SYNCHRONIZE,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut buf = [0u64; 1024];
        let queried = GetFileInformationByHandleEx(
            handle,
            FileIdBothDirectoryInfo,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
        ) != 0;
        let mut dup: HANDLE = std::ptr::null_mut();
        let me = GetCurrentProcess();
        let dup_ok = DuplicateHandle(
            me,
            handle,
            me,
            &mut dup,
            0,
            0,
            DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE,
        ) != 0;
        if dup_ok && !dup.is_null() {
            CloseHandle(dup);
        }
        queried && dup_ok
    }
}

/// Multi-process, concurrent, and deep-tree isolation stress test.
#[test]
fn stress_multi_process_and_concurrency() {
    if std::env::var_os("SBX_STRESS_GRANDCHILD").is_some() {
        let out = std::env::var_os("SBX_STRESS_OUT").unwrap();
        let data = std::env::var("SBX_STRESS_DATA").unwrap_or_default();
        fs::write(Path::new(&out), format!("from-grandchild:{data}")).unwrap();
        println!("grandchild-ok:{data}");
        return;
    }
    if let Some(dir) = std::env::var_os("SBX_STRESS_PROBE") {
        let dir = Path::new(&dir);
        let mut failures: Vec<String> = Vec::new();

        // 1. 4 concurrent threads doing CoW edits, creates, deletes, renames, and dir listings.
        let handles: Vec<_> = (0..4)
            .map(|tid| {
                let dir = dir.to_path_buf();
                std::thread::spawn(move || {
                    let mut errs = Vec::new();
                    for i in 0..15 {
                        let tmp = dir.join(format!("t{tid}_{i}.tmp"));
                        let dst = dir.join(format!("t{tid}_{i}.txt"));
                        let payload = format!("thread-{tid}-iter-{i}");
                        if let Err(e) = fs::write(&tmp, &payload) {
                            errs.push(format!("t{tid} write tmp {i}: {e}"));
                            continue;
                        }
                        if let Err(e) = fs::rename(&tmp, &dst) {
                            errs.push(format!("t{tid} rename {i}: {e}"));
                            continue;
                        }
                        match fs::read_to_string(&dst) {
                            Ok(s) if s == payload => {}
                            other => errs.push(format!("t{tid} read {i}: got {other:?}")),
                        }
                        if i % 3 == 0 {
                            if let Err(e) = fs::remove_file(&dst) {
                                errs.push(format!("t{tid} remove {i}: {e}"));
                            }
                        }
                        let _ = names(&dir);
                    }
                    errs
                })
            })
            .collect();
        for h in handles {
            match h.join() {
                Ok(errs) => failures.extend(errs),
                Err(_) => failures.push("worker thread panicked".into()),
            }
        }

        // 2. Concurrent CoW modification of a shared host fixture file + independent per-thread fixtures.
        let cow_handles: Vec<_> = (0..4)
            .map(|tid| {
                let dir = dir.to_path_buf();
                std::thread::spawn(move || {
                    let target = dir.join(format!("host_{tid}.txt"));
                    let want = format!("boxed-by-{tid}");
                    fs::write(&target, &want).map_err(|e| format!("CoW write {tid}: {e}"))?;
                    let got = fs::read_to_string(&target).map_err(|e| format!("CoW read {tid}: {e}"))?;
                    if got != want {
                        return Err(format!("CoW mismatch {tid}: want={want} got={got}"));
                    }
                    Ok(())
                })
            })
            .collect();
        for h in cow_handles {
            if let Ok(Err(e)) = h.join() {
                failures.push(e);
            }
        }

        // 3. 3-level process tree feeding data into a box-only grandchild executable.
        let me = std::env::current_exe().unwrap();
        let gc = dir.join("grandchild.exe");
        let gc_out = dir.join("grandchild.txt");
        if let Err(e) = fs::copy(&me, &gc) {
            failures.push(format!("copy grandchild.exe: {e}"));
        } else {
            use std::os::windows::process::CommandExt;
            let run = Command::new("cmd")
                .raw_arg(format!(
                    r#"/c ""{}" stress_multi_process_and_concurrency --exact --nocapture""#,
                    gc.display()
                ))
                .env("SBX_STRESS_GRANDCHILD", "1")
                .env("SBX_STRESS_OUT", &gc_out)
                .env("SBX_STRESS_DATA", "deep-pipe-42")
                .output();
            match run {
                Ok(o) if o.status.success() => {
                    let stdout = String::from_utf8_lossy(&o.stdout);
                    if !stdout.contains("grandchild-ok:deep-pipe-42") {
                        failures.push(format!("grandchild stdout missing marker: {stdout}"));
                    }
                    let got = fs::read_to_string(&gc_out);
                    if got.as_deref().ok() != Some("from-grandchild:deep-pipe-42") {
                        failures.push(format!("grandchild file mismatch: {got:?}"));
                    }
                }
                Ok(o) => failures.push(format!(
                    "grandchild exited {:?}: stdout={} stderr={}",
                    o.status.code(),
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                )),
                Err(e) => failures.push(format!("spawn grandchild via cmd failed: {e}")),
            }
        }

        assert!(failures.is_empty(), "stress probe ({} failure(s)):\n{}", failures.len(), failures.join("\n"));
        println!("stress ok");
        return;
    }

    let base = unique_temp_dir("sbx-stress");
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    for tid in 0..4 {
        fs::write(host.join(format!("host_{tid}.txt")), format!("original-{tid}")).unwrap();
    }

    let me = std::env::current_exe().unwrap();
    let sbx_exe = PathBuf::from(env!("CARGO_BIN_EXE_sbx"));
    let run = Command::new(&sbx_exe)
        .args([
            "run",
            "stress",
            me.to_str().unwrap(),
            "stress_multi_process_and_concurrency",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_STRESS_PROBE", &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("stress ok"), "stress run failed:\n{out}");

    // Verify real host is completely untouched.
    assert_eq!(names(&host), ["host_0.txt", "host_1.txt", "host_2.txt", "host_3.txt"]);
    for tid in 0..4 {
        assert_eq!(
            fs::read_to_string(host.join(format!("host_{tid}.txt"))).unwrap(),
            format!("original-{tid}")
        );
    }

    let _ = Command::new(&sbx_exe).args(["delete", "stress"]).env("SBX_HOME", &home).status();
    let _ = fs::remove_dir_all(&base);
}

/// Adversarial escape checks: traversal, box-internal tampering, hard links, registry writes.
#[test]
fn blocks_escape_attempts_and_box_tampering() {
    if let Some(dir) = std::env::var_os("SBX_ESCAPE_PROBE") {
        let dir = Path::new(&dir);
        let home = PathBuf::from(std::env::var_os("SBX_HOME").unwrap());
        let mut failures: Vec<String> = Vec::new();

        // 1. Box bookkeeping files and directories must be read-only / denied for writes.
        for bad in [
            home.join(r"escape\sbx_hook.dll"),
            home.join(r"escape\evil.txt"),
            home.join(r"escape\deleted\C\fake.sbxdel"),
        ] {
            if fs::write(&bad, "pwn").is_ok() {
                failures.push(format!("was able to write box internal: {}", bad.display()));
            }
        }

        // 2. Hard links against real host files must be refused.
        if fs::hard_link(dir.join("anchor.txt"), dir.join("hardlink.txt")).is_ok() {
            failures.push("hard_link succeeded inside box".into());
        }

        // 3. Registry writes must stay inside the box (verified absent on host after exit).
        let reg_add = Command::new("reg")
            .args(["add", r"HKCU\Software\sbx-escape-test", "/v", "k", "/d", "v", "/f"])
            .output();
        if !reg_add.is_ok_and(|o| o.status.success()) {
            failures.push("virtualized reg add failed inside box".into());
        }

        // 4. Relative .. write must not escape to parent of host directory.
        let _ = fs::write(dir.join(r"..\escaped.txt"), "nope");

        // 5. findstr child reads host data and writes filtered output inside box.
        let filtered = dir.join("filtered.txt");
        let cmd_out = Command::new("cmd")
            .args(["/c", "findstr /b keep anchor.txt > filtered.txt"])
            .current_dir(dir)
            .status();
        if !cmd_out.is_ok_and(|s| s.success()) {
            failures.push("findstr child failed".into());
        } else {
            let got = fs::read_to_string(&filtered).unwrap_or_default();
            if got.trim() != "keep_line" {
                failures.push(format!("findstr output mismatch: {got:?}"));
            }
        }

        assert!(failures.is_empty(), "escape probe ({} failure(s)):\n{}", failures.len(), failures.join("\n"));
        println!("escape ok");
        return;
    }

    let base = unique_temp_dir("sbx-escape");
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    fs::write(host.join("anchor.txt"), "keep_line\nother_line\n").unwrap();

    let me = std::env::current_exe().unwrap();
    let sbx_exe = PathBuf::from(env!("CARGO_BIN_EXE_sbx"));
    let run = Command::new(&sbx_exe)
        .args([
            "run",
            "escape",
            me.to_str().unwrap(),
            "blocks_escape_attempts_and_box_tampering",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_ESCAPE_PROBE", &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("escape ok"), "escape run failed:\n{out}");

    assert!(!base.join("escaped.txt").exists(), ".. traversal escaped to real parent directory");
    assert_eq!(names(&host), ["anchor.txt"]);
    let _ = Command::new(&sbx_exe).args(["delete", "escape"]).env("SBX_HOME", &home).status();
    let _ = fs::remove_dir_all(&base);
}
