//! Comprehensive high-signal gap tests for `sbx`:
//! - Large binary CoW + recover byte-for-byte integrity
//! - Deep directory whiteout propagation & non-resurrection
//! - Mixed real/shadow/whiteout/block/Unicode directory listing merges
//! - Parallel multi-box runs targeting the exact same host file
//! - `sbx config` edge cases, idempotency, and error paths
//! - Case-insensitive box-internal tampering resistance
//! - Cross-module `sbx-core` layout/policy invariants
//! - `sbx list` / `sbx status` / `sbx files` consistency
#![cfg(windows)]

use sbx_core::config::{BoxConfig, FilePolicy};
use sbx_core::{classify, BoxLayout, InBox, NtTarget, VPath};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn sbx_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sbx"))
}

fn unique_temp(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn run_sbx(home: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(sbx_exe()).args(args).env("SBX_HOME", home).output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn dir_names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .map(|it| it.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    v.sort();
    v
}

#[test]
fn large_binary_cow_patch_and_recover_byte_exact() {
    if let Some(path_str) = std::env::var_os("SBX_GAP_BIN_PROBE") {
        let path = PathBuf::from(path_str);
        let mut f = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        f.seek(SeekFrom::Start(1_048_576)).unwrap();
        f.write_all(b"PATCHED_MIDDLE_SLICE_1234567890!").unwrap();
        f.flush().unwrap();
        println!("bin-patch ok");
        return;
    }

    let base = unique_temp("sbx-gap-bin");
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    let file = host.join("blob.bin");

    // 2 MiB deterministic binary payload with every byte value 0x00..=0xFF.
    let original: Vec<u8> = (0..(2 * 1024 * 1024)).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect();
    fs::write(&file, &original).unwrap();

    let me = std::env::current_exe().unwrap();
    let child = Command::new(sbx_exe())
        .args([
            "run",
            "gapbin",
            me.to_str().unwrap(),
            "large_binary_cow_patch_and_recover_byte_exact",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_GAP_BIN_PROBE", &file)
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(child.status.success() && combined.contains("bin-patch ok"), "bin probe failed:\n{combined}");

    // Real host file must be byte-for-byte identical to original.
    assert_eq!(fs::read(&file).unwrap(), original, "real host binary blob was altered");

    // Recovered file must contain exact patched slice and untouched bytes elsewhere.
    let recovered = base.join("recovered.bin");
    let (code, _, err) =
        run_sbx(&home, &["recover", "gapbin", file.to_str().unwrap(), recovered.to_str().unwrap()]);
    assert_eq!(code, Some(0), "recover failed: {err}");
    let mut expected = original;
    let patch = b"PATCHED_MIDDLE_SLICE_1234567890!";
    expected[1_048_576..1_048_576 + patch.len()].copy_from_slice(patch);
    assert_eq!(fs::read(&recovered).unwrap(), expected, "recovered binary mismatch");

    let _ = run_sbx(&home, &["delete", "gapbin"]);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn deep_directory_whiteout_prevents_descendant_resurrection() {
    if let Some(dir_str) = std::env::var_os("SBX_GAP_DEEP_PROBE") {
        let root = Path::new(&dir_str);
        let d2 = root.join("d1").join("d2");
        let deep_leaf = d2.join("d3").join("d4").join("d5").join("leaf.txt");
        assert!(deep_leaf.exists(), "host leaf should be visible initially");
        fs::remove_dir_all(&d2).unwrap();
        assert!(!deep_leaf.exists(), "leaf must disappear after deleting ancestor");
        fs::create_dir_all(&d2).unwrap();
        assert!(!deep_leaf.exists(), "old descendant must not resurrect after recreating d2");
        fs::write(d2.join("fresh.txt"), "brand-new").unwrap();
        assert_eq!(dir_names(&d2), ["fresh.txt"]);
        println!("deep ok");
        return;
    }

    let base = unique_temp("sbx-gap-deep");
    let (host, home) = (base.join("host"), base.join("boxes"));
    let deep_dir = host.join(r"d1\d2\d3\d4\d5");
    fs::create_dir_all(&deep_dir).unwrap();
    fs::write(deep_dir.join("leaf.txt"), "deep-original").unwrap();

    let me = std::env::current_exe().unwrap();
    let child = Command::new(sbx_exe())
        .args([
            "run",
            "gapdeep",
            me.to_str().unwrap(),
            "deep_directory_whiteout_prevents_descendant_resurrection",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_GAP_DEEP_PROBE", &host)
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(child.status.success() && combined.contains("deep ok"), "deep probe failed:\n{combined}");

    assert_eq!(fs::read_to_string(deep_dir.join("leaf.txt")).unwrap(), "deep-original");
    assert!(!host.join(r"d1\d2\fresh.txt").exists());

    let _ = run_sbx(&home, &["delete", "gapdeep"]);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn merged_directory_listing_handles_real_shadow_whiteout_block_and_unicode() {
    if let Some(dir_str) = std::env::var_os("SBX_GAP_MERGE_PROBE") {
        let dir = Path::new(&dir_str);
        fs::remove_file(dir.join("drop_me.txt")).unwrap();
        fs::write(dir.join("edit_me.txt"), "boxed-edit").unwrap();
        fs::write(dir.join("only_box.txt"), "box-only").unwrap();
        fs::write(dir.join("café_box.txt"), "unicode-box").unwrap();
        let got = dir_names(dir);
        let want = vec![
            "café_box.txt",
            "café_host.txt",
            "edit_me.txt",
            "host_only.txt",
            "only_box.txt",
            "space name.txt",
        ];
        assert_eq!(got, want, "unexpected merged listing");
        println!("merge ok");
        return;
    }

    let base = unique_temp("sbx-gap-merge");
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    for name in ["host_only.txt", "edit_me.txt", "drop_me.txt", "secret_hide.txt", "café_host.txt", "space name.txt"] {
        fs::write(host.join(name), "host").unwrap();
    }

    assert_eq!(run_sbx(&home, &["config", "gapmerge", "block", host.join("secret_hide.txt").to_str().unwrap()]).0, Some(0));

    let me = std::env::current_exe().unwrap();
    let child = Command::new(sbx_exe())
        .args([
            "run",
            "gapmerge",
            me.to_str().unwrap(),
            "merged_directory_listing_handles_real_shadow_whiteout_block_and_unicode",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_GAP_MERGE_PROBE", &host)
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(child.status.success() && combined.contains("merge ok"), "merge probe failed:\n{combined}");

    assert_eq!(fs::read_to_string(host.join("edit_me.txt")).unwrap(), "host");
    assert!(host.join("drop_me.txt").exists());
    assert!(!host.join("only_box.txt").exists());

    let _ = run_sbx(&home, &["delete", "gapmerge"]);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn parallel_boxes_writing_same_host_path_stay_isolated() {
    if let (Some(path_str), Some(payload)) =
        (std::env::var_os("SBX_GAP_PAR_FILE"), std::env::var_os("SBX_GAP_PAR_VAL"))
    {
        fs::write(Path::new(&path_str), payload.to_string_lossy().as_bytes()).unwrap();
        assert_eq!(
            fs::read_to_string(Path::new(&path_str)).unwrap(),
            payload.to_string_lossy()
        );
        println!("par-ok");
        return;
    }

    let base = unique_temp("sbx-gap-par");
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    let shared = host.join("shared.txt");
    fs::write(&shared, "host-original").unwrap();

    let me = std::env::current_exe().unwrap();
    let spawn = |box_name: &'static str, val: &'static str| {
        let home = home.clone();
        let me = me.clone();
        let shared = shared.clone();
        std::thread::spawn(move || {
            let out = Command::new(sbx_exe())
                .args([
                    "run",
                    box_name,
                    me.to_str().unwrap(),
                    "parallel_boxes_writing_same_host_path_stay_isolated",
                    "--exact",
                    "--nocapture",
                ])
                .env("SBX_HOME", &home)
                .env("SBX_GAP_PAR_FILE", &shared)
                .env("SBX_GAP_PAR_VAL", val)
                .output()
                .unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success() && text.contains("par-ok"), "{box_name} failed:\n{text}");
        })
    };

    let t1 = spawn("par_a", "from-box-A");
    let t2 = spawn("par_b", "from-box-B");
    t1.join().unwrap();
    t2.join().unwrap();

    assert_eq!(fs::read_to_string(&shared).unwrap(), "host-original");
    let rec_a = base.join("rec_a.txt");
    let rec_b = base.join("rec_b.txt");
    assert_eq!(run_sbx(&home, &["recover", "par_a", shared.to_str().unwrap(), rec_a.to_str().unwrap()]).0, Some(0));
    assert_eq!(run_sbx(&home, &["recover", "par_b", shared.to_str().unwrap(), rec_b.to_str().unwrap()]).0, Some(0));
    assert_eq!(fs::read_to_string(&rec_a).unwrap(), "from-box-A");
    assert_eq!(fs::read_to_string(&rec_b).unwrap(), "from-box-B");

    let _ = run_sbx(&home, &["delete", "par_a"]);
    let _ = run_sbx(&home, &["delete", "par_b"]);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn config_cli_edge_cases_and_idempotency() {
    let base = unique_temp("sbx-gap-cfg");
    let home = base.join("boxes");
    fs::create_dir_all(&home).unwrap();

    // Duplicate rule reports already set without adding a duplicate line.
    assert_eq!(run_sbx(&home, &["config", "cfg", "block", r"C:\Alpha"]).0, Some(0));
    let (code, out, _) = run_sbx(&home, &["config", "cfg", "block", r"c:/alpha/"]);
    assert_eq!(code, Some(0));
    assert!(out.contains("already set"), "expected already set, got: {out}");

    // Removing a missing rule fails cleanly and keeps existing rules.
    assert_ne!(run_sbx(&home, &["config", "cfg", "remove", "block", r"C:\Missing"]).0, Some(0));
    let (_, show, _) = run_sbx(&home, &["config", "cfg"]);
    assert_eq!(show.lines().count(), 1, "duplicate or dropped rule:\n{show}");

    // Invalid network value fails cleanly.
    assert_ne!(run_sbx(&home, &["config", "cfg", "network", "maybe"]).0, Some(0));
    // Removing network rule directs user to `network allow`.
    let (code, _, err) = run_sbx(&home, &["config", "cfg", "remove", "network", "allow"]);
    assert_ne!(code, Some(0));
    assert!(err.contains("network allow"), "unexpected error: {err}");

    // Removing the last rule cleans up sbx.conf.
    assert_eq!(run_sbx(&home, &["config", "cfg", "remove", "block", r"C:\Alpha"]).0, Some(0));
    assert!(!home.join("cfg").join("sbx.conf").exists());

    // Clearing an already-empty config succeeds idempotently.
    assert_eq!(run_sbx(&home, &["config", "cfg", "clear"]).0, Some(0));

    let _ = run_sbx(&home, &["delete", "cfg"]);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn box_internal_files_refuse_mixed_case_tampering() {
    if let Some(box_root) = std::env::var_os("SBX_GAP_TAMPER_BOX") {
        let root = PathBuf::from(box_root);
        let upper_conf = root.join("SBX.CONF");
        let upper_dll = root.join("SBX_HOOK.DLL");
        let upper_del = root.join(r"DELETED\C\fake.sbxdel");
        assert!(fs::write(&upper_conf, "network = allow\n").is_err(), "tampered with SBX.CONF");
        assert!(fs::write(&upper_dll, b"bad").is_err(), "tampered with SBX_HOOK.DLL");
        assert!(fs::write(&upper_del, b"x").is_err(), "tampered with DELETED marker");
        println!("tamper-blocked ok");
        return;
    }

    let base = unique_temp("sbx-gap-tamper");
    let home = base.join("boxes");
    assert_eq!(run_sbx(&home, &["config", "tamp", "network", "block"]).0, Some(0));
    let conf_before = fs::read_to_string(home.join("tamp").join("sbx.conf")).unwrap();

    let me = std::env::current_exe().unwrap();
    let child = Command::new(sbx_exe())
        .args([
            "run",
            "tamp",
            me.to_str().unwrap(),
            "box_internal_files_refuse_mixed_case_tampering",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_GAP_TAMPER_BOX", home.join("tamp"))
        .output()
        .unwrap();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(child.status.success() && combined.contains("tamper-blocked ok"), "tamper test failed:\n{combined}");
    assert_eq!(fs::read_to_string(home.join("tamp").join("sbx.conf")).unwrap(), conf_before);

    let _ = run_sbx(&home, &["delete", "tamp"]);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn core_layout_and_config_round_trip_invariants() {
    let layout = BoxLayout::new(r"C:\Boxes\Inv");
    for rest in [
        "",
        "a.txt",
        r"Users\me\Desktop\doc.pdf",
        r"Program Files (x86)\App\bin\tool.exe",
        r"dir\with spaces\file:Zone.Identifier",
    ] {
        let nt_path = format!(r"\??\C:\{rest}");
        let NtTarget::Drive(v) = classify(&nt_path) else {
            panic!("expected Drive for {nt_path}");
        };
        let shadow = layout.shadow(&v);
        let NtTarget::Drive(mut shadow_v) = classify(&format!(r"\??\{shadow}")) else {
            panic!("shadow did not classify as Drive: {shadow}");
        };
        shadow_v.stream = v.stream.clone();
        assert_eq!(layout.locate(&shadow_v), InBox::Mirrored(v));
    }

    // Block always wins over passthrough regardless of rule order or casing.
    let cfg = BoxConfig::parse("passthrough = c:/data\nBLOCK = C:\\DATA\\SECRETS\n");
    assert_eq!(cfg.policy(&VPath::new('C', r"data\public.txt")), FilePolicy::PassThrough);
    assert_eq!(cfg.policy(&VPath::new('C', r"data\secrets\key.pem")), FilePolicy::Block);
    assert_eq!(cfg.policy(&VPath::new('C', r"other\file.txt")), FilePolicy::Redirect);
}

#[test]
fn list_status_and_files_stay_consistent_after_delete() {
    let base = unique_temp("sbx-gap-list");
    let home = base.join("boxes");
    assert_eq!(run_sbx(&home, &["config", "one", "block", r"C:\A"]).0, Some(0));
    assert_eq!(run_sbx(&home, &["config", "two", "block", r"C:\B"]).0, Some(0));

    let (code, list_out, _) = run_sbx(&home, &["list"]);
    assert_eq!(code, Some(0));
    assert!(list_out.lines().any(|l| l.trim() == "one"));
    assert!(list_out.lines().any(|l| l.trim() == "two"));

    let (code, st_out, _) = run_sbx(&home, &["status", "one"]);
    assert_eq!(code, Some(0));
    assert!(st_out.contains("changes: 0 new, 0 modified, 0 deleted"), "unexpected status:\n{st_out}");
    let (code, files_out, _) = run_sbx(&home, &["files", "one"]);
    assert_eq!(code, Some(0));
    assert!(files_out.contains("no file changes"), "unexpected files:\n{files_out}");

    assert_eq!(run_sbx(&home, &["delete", "one"]).0, Some(0));
    let (_, list_after, _) = run_sbx(&home, &["list"]);
    assert!(!list_after.lines().any(|l| l.trim() == "one"));
    assert!(list_after.lines().any(|l| l.trim() == "two"));

    let _ = run_sbx(&home, &["delete", "two"]);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn gui_xaml_and_script_parse_cleanly() {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(r"..\..\scripts\sbx-gui.ps1");
    assert!(script.exists(), "missing scripts/sbx-gui.ps1");
    let ps = format!(
        "$errors = $null; $tokens = $null; \
         [void][System.Management.Automation.Language.Parser]::ParseFile('{s}', [ref]$tokens, [ref]$errors); \
         if ($errors.Count -gt 0) {{ $errors | ForEach-Object {{ Write-Error $_.ToString() }}; exit 1 }}; \
         $text = Get-Content -Raw -Path '{s}'; \
         if ($text -notmatch '(?s)\\[xml\\]\\$xaml = @''\\r?\\n(.*?)\\r?\\n''@') {{ Write-Error 'XAML block missing'; exit 2 }}; \
         [void][xml]$Matches[1]",
        s = script.to_string_lossy().replace('\'', "''")
    );
    let out = Command::new("powershell").args(["-NoProfile", "-Command", &ps]).output().unwrap();
    assert!(
        out.status.success(),
        "GUI script/XAML check failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
