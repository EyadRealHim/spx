//! P2.2 real-app and installer workflow integration tests.

#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn sbx_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sbx"))
}

fn cleanup_box(name: &str, home: &Path, base: &Path) {
    let _ = Command::new(sbx_exe()).args(["delete", name]).env("SBX_HOME", home).output();
    let _ = fs::remove_dir_all(base);
}

fn find_7z() -> Option<PathBuf> {
    for p in [r"C:\Program Files\7-Zip\7z.exe", r"C:\Program Files (x86)\7-Zip\7z.exe"] {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    Command::new("where")
        .arg("7z.exe")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8_lossy(&o.stdout).lines().next().map(|s| PathBuf::from(s.trim())))
        .filter(|p| p.exists())
}

#[test]
fn windows_tar_archive_extract_round_trip_isolated() {
    let tar = Path::new(r"C:\Windows\System32\tar.exe");
    if !tar.exists() {
        println!("skipping: tar.exe not found");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-p22-tar-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (src, dst, home) = (base.join("src"), base.join("dst"), base.join("boxes"));
    fs::create_dir_all(src.join("nested")).unwrap();
    fs::create_dir_all(&dst).unwrap();
    fs::write(src.join("alpha.txt"), "hello-tar-alpha").unwrap();
    fs::write(src.join(r"nested\beta.txt"), "hello-tar-beta").unwrap();
    let archive = dst.join("bundle.tar");

    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();

    // Create archive inside the box.
    let c = sbx(&[
        "run",
        "p22tar",
        tar.to_str().unwrap(),
        "-cf",
        archive.to_str().unwrap(),
        "-C",
        src.to_str().unwrap(),
        "alpha.txt",
        "nested",
    ]);
    assert!(
        c.status.success(),
        "tar create failed: {}{}",
        String::from_utf8_lossy(&c.stdout),
        String::from_utf8_lossy(&c.stderr)
    );
    assert!(!archive.exists(), "tar archive leaked onto real host disk");

    // Extract archive inside the same box into host dst folder.
    let x = sbx(&[
        "run",
        "p22tar",
        tar.to_str().unwrap(),
        "-xf",
        archive.to_str().unwrap(),
        "-C",
        dst.to_str().unwrap(),
    ]);
    assert!(
        x.status.success(),
        "tar extract failed: {}{}",
        String::from_utf8_lossy(&x.stdout),
        String::from_utf8_lossy(&x.stderr)
    );
    assert!(!dst.join("alpha.txt").exists(), "extracted alpha.txt leaked to host");
    assert!(!dst.join(r"nested\beta.txt").exists(), "extracted nested\\beta.txt leaked to host");

    // Recover extracted file from box and verify exact content.
    let rec = base.join("recovered_beta.txt");
    let r =
        sbx(&["recover", "p22tar", dst.join(r"nested\beta.txt").to_str().unwrap(), rec.to_str().unwrap()]);
    assert!(
        r.status.success(),
        "recover failed: {}{}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
    assert_eq!(fs::read_to_string(&rec).unwrap(), "hello-tar-beta");

    cleanup_box("p22tar", &home, &base);
}

#[test]
fn powershell_script_file_and_registry_workflow_boxed() {
    let base = std::env::temp_dir().join(format!("sbx-p22-ps-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    fs::write(host.join("existing.txt"), "host-original").unwrap();

    let script = format!(
        "$ErrorActionPreference='Stop'; \
         New-Item -ItemType Directory -Force -Path '{d}\\app\\cfg' | Out-Null; \
         Set-Content -Path '{d}\\existing.txt' -Value 'boxed-change' -NoNewline; \
         Set-Content -Path '{d}\\app\\cfg\\settings.ini' -Value 'mode=boxed' -NoNewline; \
         New-Item -Path 'HKCU:\\Software\\sbx-p22-ps' -Force | Out-Null; \
         Set-ItemProperty -Path 'HKCU:\\Software\\sbx-p22-ps' -Name 'Version' -Value '1.2.3'; \
         $v = (Get-ItemProperty -Path 'HKCU:\\Software\\sbx-p22-ps' -Name 'Version').Version; \
         if ($v -ne '1.2.3') {{ throw \"bad reg value: $v\" }}; \
         if ((Get-Content -Raw '{d}\\existing.txt') -ne 'boxed-change') {{ throw 'bad file content' }}; \
         Write-Output 'ps-p22 ok'",
        d = host.to_string_lossy().replace('\'', "''")
    );

    let run = Command::new(sbx_exe())
        .args([
            "run",
            "p22ps",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "-NoProfile",
            "-Command",
            &script,
        ])
        .env("SBX_HOME", &home)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("ps-p22 ok"), "powershell test failed:\n{out}");

    assert_eq!(fs::read_to_string(host.join("existing.txt")).unwrap(), "host-original");
    assert!(!host.join(r"app\cfg\settings.ini").exists());
    let reg_q = Command::new("reg").args(["query", r"HKCU\Software\sbx-p22-ps"]).output().unwrap();
    assert!(!reg_q.status.success(), "PowerShell registry write leaked to real HKCU");

    cleanup_box("p22ps", &home, &base);
}

#[test]
fn simulated_installer_tree_and_uninstall_isolated() {
    if let Some(dir) = std::env::var_os("SBX_P22_INSTALL") {
        let root = Path::new(&dir);
        let app = root.join(r"Program\MyApp");
        fs::create_dir_all(app.join("bin")).unwrap();
        fs::create_dir_all(app.join("temp")).unwrap();
        fs::write(app.join(r"bin\myapp.bin"), vec![0x4Du8, 0x5A, 0x90, 0x00]).unwrap();
        fs::write(app.join("config.json"), r#"{"installed":true}"#).unwrap();
        fs::write(root.join("shared.cfg"), "updated-by-installer").unwrap();
        fs::remove_file(root.join("old_version.marker")).unwrap();
        let _ = fs::remove_dir_all(app.join("temp"));

        let ok = Command::new("reg")
            .args([
                "add",
                r"HKCU\Software\sbx-p22-installer",
                "/v",
                "InstallDir",
                "/t",
                "REG_SZ",
                "/d",
                app.to_str().unwrap(),
                "/f",
            ])
            .status()
            .unwrap();
        assert!(ok.success());
        println!("installer ok");
        return;
    }

    let base = std::env::temp_dir().join(format!("sbx-p22-inst-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    fs::write(host.join("shared.cfg"), "original-cfg").unwrap();
    fs::write(host.join("old_version.marker"), "v0").unwrap();

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args([
            "run",
            "p22inst",
            me.to_str().unwrap(),
            "simulated_installer_tree_and_uninstall_isolated",
            "--exact",
            "--nocapture",
        ])
        .env("SBX_HOME", &home)
        .env("SBX_P22_INSTALL", &host)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("installer ok"), "installer test failed:\n{out}");

    // Real host must remain completely untouched.
    assert_eq!(fs::read_to_string(host.join("shared.cfg")).unwrap(), "original-cfg");
    assert!(host.join("old_version.marker").exists());
    assert!(!host.join(r"Program\MyApp").exists());
    let reg_q = Command::new("reg").args(["query", r"HKCU\Software\sbx-p22-installer"]).output().unwrap();
    assert!(!reg_q.status.success(), "installer registry key leaked to real HKCU");

    // Status should see the registry shadow.
    let st = Command::new(sbx_exe()).args(["status", "p22inst"]).env("SBX_HOME", &home).output().unwrap();
    let st_out = String::from_utf8_lossy(&st.stdout);
    assert!(
        st.status.success() && st_out.contains("registry shadow: present"),
        "unexpected status:\n{st_out}"
    );

    // Delete box ("uninstall") and confirm shadow registry key is cleaned up.
    cleanup_box("p22inst", &home, &base);
    let reg_after = Command::new("reg").args(["query", r"HKCU\Software\sbx\boxes\p22inst"]).output().unwrap();
    assert!(!reg_after.status.success(), "registry shadow survived sbx delete");
}

#[test]
fn seven_zip_if_installed_archives_and_extracts_isolated() {
    let Some(seven_z) = find_7z() else {
        println!("skipping: 7-Zip (7z.exe) is not installed on this machine");
        return;
    };

    let base = std::env::temp_dir().join(format!("sbx-p22-7z-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (src, dst, home) = (base.join("src"), base.join("dst"), base.join("boxes"));
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();
    fs::write(src.join("doc.txt"), "hello-7zip-content").unwrap();
    let archive = dst.join("test.7z");

    let sbx = |args: &[&str]| Command::new(sbx_exe()).args(args).env("SBX_HOME", &home).output().unwrap();

    let a = sbx(&[
        "run",
        "p22_7z",
        seven_z.to_str().unwrap(),
        "a",
        archive.to_str().unwrap(),
        src.join("doc.txt").to_str().unwrap(),
    ]);
    assert!(
        a.status.success(),
        "7z add failed: {}{}",
        String::from_utf8_lossy(&a.stdout),
        String::from_utf8_lossy(&a.stderr)
    );
    assert!(!archive.exists(), "7z archive leaked to real host disk");

    let out_flag = format!("-o{}", dst.display());
    let x =
        sbx(&["run", "p22_7z", seven_z.to_str().unwrap(), "x", "-y", &out_flag, archive.to_str().unwrap()]);
    assert!(
        x.status.success(),
        "7z extract failed: {}{}",
        String::from_utf8_lossy(&x.stdout),
        String::from_utf8_lossy(&x.stderr)
    );
    assert!(!dst.join("doc.txt").exists(), "7z extracted doc.txt leaked to real host disk");

    let rec = base.join("recovered_doc.txt");
    let r = sbx(&["recover", "p22_7z", dst.join("doc.txt").to_str().unwrap(), rec.to_str().unwrap()]);
    assert!(r.status.success());
    assert_eq!(fs::read_to_string(&rec).unwrap(), "hello-7zip-content");

    cleanup_box("p22_7z", &home, &base);
}

#[test]
fn cmd_batch_script_with_pipes_and_redirects_isolated() {
    let base = std::env::temp_dir().join(format!("sbx-p22-cmd-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let (host, home) = (base.join("host"), base.join("boxes"));
    fs::create_dir_all(&host).unwrap();
    fs::write(host.join("src.txt"), "keep-me\n").unwrap();
    fs::write(host.join("remove.txt"), "bye\n").unwrap();

    let bat = base.join("workflow.cmd");
    let script = format!(
        "@echo off\r\n\
         mkdir \"{d}\\sub\"\r\n\
         echo first> \"{d}\\sub\\out.txt\"\r\n\
         echo second>> \"{d}\\sub\\out.txt\"\r\n\
         copy /y \"{d}\\src.txt\" \"{d}\\sub\\copied.txt\" >nul\r\n\
         ren \"{d}\\sub\\copied.txt\" renamed.txt\r\n\
         del /q \"{d}\\remove.txt\"\r\n\
         type \"{d}\\sub\\out.txt\" | findstr /c:\"second\" >nul\r\n\
         if errorlevel 1 exit /b 9\r\n\
         echo cmd-p22 ok\r\n",
        d = host.display()
    );
    fs::write(&bat, script).unwrap();

    let run = Command::new(sbx_exe())
        .args(["run", "p22cmd", r"C:\Windows\System32\cmd.exe", "/c", bat.to_str().unwrap()])
        .env("SBX_HOME", &home)
        .output()
        .unwrap();
    let out = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && out.contains("cmd-p22 ok"), "cmd batch failed:\n{out}");

    assert_eq!(fs::read_to_string(host.join("src.txt")).unwrap(), "keep-me\n");
    assert!(host.join("remove.txt").exists(), "host remove.txt was deleted");
    assert!(!host.join("sub").exists(), "sub dir leaked to host");

    cleanup_box("p22cmd", &home, &base);
}
