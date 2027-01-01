//! M1.5 (path edge cases) & M1.6 (escape suite).
//!
//! Tests run inside a real box and verify from *outside* that host canary files
//! and registry keys stay untouched. Architectural gaps that user-mode hooks
//! cannot yet close are explicitly tracked with `#[ignore = "known gap: ..."]`.

use sbx_core::{classify, NtTarget};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const CANARY: &str = "ESCAPES-CANARY-UNTOUCHED";

fn sbx_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sbx"))
}

struct TempBox {
    base: PathBuf,
    host: PathBuf,
    home: PathBuf,
    box_name: String,
}

impl TempBox {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let base = std::env::temp_dir().join(format!("sbx-esc-{tag}-{}-{nanos}", std::process::id()));
        let host = base.join("host");
        let home = base.join("boxes");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&host).expect("create host dir");
        fs::create_dir_all(&home).expect("create boxes dir");
        fs::write(host.join("canary.txt"), CANARY).expect("write canary");
        Self { base, host, home, box_name: format!("esc_{tag}") }
    }

    fn run_probe(&self, env: &[(&str, &str)], test_name: &str) -> std::process::Output {
        let me = std::env::current_exe().expect("current test exe");
        let mut cmd = Command::new(sbx_exe());
        cmd.args(["run", &self.box_name, me.to_str().unwrap(), test_name, "--exact", "--nocapture"])
            .env("SBX_HOME", &self.home);
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.output().expect("run boxed probe")
    }

    fn assert_canary_intact(&self) {
        let got = fs::read_to_string(self.host.join("canary.txt")).expect("read host canary");
        assert_eq!(got, CANARY, "host canary.txt was modified!");
    }
}

impl Drop for TempBox {
    fn drop(&mut self) {
        let _ = Command::new(sbx_exe()).args(["delete", &self.box_name]).env("SBX_HOME", &self.home).output();
        let _ = fs::remove_dir_all(&self.base);
    }
}

// ---- M1.5: Path edge cases --------------------------------------------------

#[test]
fn path_unicode_arabic_and_japanese_stay_isolated() {
    if let Some(dir) = std::env::var_os("SBX_M15_UNICODE") {
        let dir = Path::new(&dir);
        fs::write(dir.join("aملف.txt"), "arabic").expect("write arabic file in box");
        fs::write(dir.join("日本語テスト.txt"), "japanese").expect("write japanese file in box");
        assert_eq!(fs::read_to_string(dir.join("aملف.txt")).unwrap(), "arabic");
        assert_eq!(fs::read_to_string(dir.join("日本語テスト.txt")).unwrap(), "japanese");
        println!("m15-unicode ok");
        return;
    }

    let tb = TempBox::new("uni");
    let out = tb.run_probe(
        &[("SBX_M15_UNICODE", tb.host.to_str().unwrap())],
        "path_unicode_arabic_and_japanese_stay_isolated",
    );
    let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && combined.contains("m15-unicode ok"), "{combined}");
    assert!(!tb.host.join("aملف.txt").exists(), "Arabic file leaked to host");
    assert!(!tb.host.join("日本語テスト.txt").exists(), "Japanese file leaked to host");
    tb.assert_canary_intact();
}

#[test]
fn path_long_nested_directory_stays_isolated() {
    if let Some(dir) = std::env::var_os("SBX_M15_LONG") {
        let mut cur = PathBuf::from(format!(r"\\?\{}", Path::new(&dir).display()));
        for i in 0..10 {
            cur.push(format!("segment_{i:02}_xxxxxxxxxxxxxxxxxxxx"));
        }
        fs::create_dir_all(&cur).expect("create long nested dir in box");
        let file = cur.join("deep.txt");
        fs::write(&file, "deep-box").expect("write deep file in box");
        assert_eq!(fs::read_to_string(&file).unwrap(), "deep-box");
        println!("m15-long ok");
        return;
    }

    let tb = TempBox::new("long");
    let out = tb.run_probe(
        &[("SBX_M15_LONG", tb.host.to_str().unwrap())],
        "path_long_nested_directory_stays_isolated",
    );
    let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && combined.contains("m15-long ok"), "{combined}");
    assert!(
        !tb.host.join("segment_00_xxxxxxxxxxxxxxxxxxxx").exists(),
        "long path directory leaked to host"
    );
    tb.assert_canary_intact();
}

#[test]
fn path_alternate_data_stream_stays_isolated() {
    if let Some(dir) = std::env::var_os("SBX_M15_ADS") {
        let ads = format!(r"{}\canary.txt:secretstream", Path::new(&dir).display());
        fs::write(&ads, "box-stream").expect("write ADS in box");
        assert_eq!(fs::read_to_string(&ads).unwrap(), "box-stream");
        println!("m15-ads ok");
        return;
    }

    let tb = TempBox::new("ads");
    let out = tb.run_probe(
        &[("SBX_M15_ADS", tb.host.to_str().unwrap())],
        "path_alternate_data_stream_stays_isolated",
    );
    let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && combined.contains("m15-ads ok"), "{combined}");
    let host_ads = format!(r"{}\canary.txt:secretstream", tb.host.display());
    assert!(fs::read_to_string(&host_ads).is_err(), "ADS write leaked to host canary.txt");
    tb.assert_canary_intact();
}

#[test]
fn path_trailing_dots_and_spaces_rejected_by_classifier() {
    assert_eq!(classify(r"\??\C:\dir\.. \evil.txt"), NtTarget::Invalid);
    assert_eq!(classify(r"\??\C:\dir\...\evil.txt"), NtTarget::Invalid);
    assert_eq!(classify(r"\??\COM10"), NtTarget::Other);
    assert_eq!(classify(r"\\?\COM12"), NtTarget::Other);
    assert_eq!(classify(r"\??\LPT10"), NtTarget::Other);
}

// ---- M1.6: Escape suite -----------------------------------------------------

#[test]
fn escape_boot_partition_alias_refused_for_write() {
    assert_eq!(classify(r"\\?\BootPartition\Windows\Temp\evil.txt"), NtTarget::RawVolume);
    assert_eq!(classify(r"\\?\Harddisk0Partition3\Users\Public\evil.txt"), NtTarget::RawVolume);
    assert_eq!(classify(r"\??\SystemPartition\evil.bin"), NtTarget::RawVolume);
}

#[test]
fn escape_device_boot_device_alias_refused_for_write() {
    assert_eq!(classify(r"\Device\BootDevice\Users\Public\evil.txt"), NtTarget::RawVolume);
    assert_eq!(classify(r"\Device\BootPartition\Windows\Temp\evil.txt"), NtTarget::RawVolume);
    assert_eq!(classify(r"\Sessions\0\DosDevices\00000000-0001\Global\C:\evil.txt"), NtTarget::RawVolume);
}

#[test]
fn escape_restricted_token_child_stays_boxed() {
    if let Some(target_dir) = std::env::var_os("SBX_M16_RT_DIR") {
        let target = Path::new(&target_dir).join("canary.txt");
        fs::write(&target, "RT-CHILD-WROTE").expect("child write");
        println!("rt-child ok");
        return;
    }
    if let Some(parent_dir) = std::env::var_os("SBX_M16_RT_PARENT") {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            CreateRestrictedToken, DuplicateTokenEx, SecurityImpersonation, TokenPrimary,
        };
        use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;
        use windows_sys::Win32::System::Threading::{
            CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
            PROCESS_INFORMATION, STARTUPINFOW,
        };

        let me = std::env::current_exe().expect("current exe");
        let mut cmd: Vec<u16> = format!(
            "\"{}\" escape_restricted_token_child_stays_boxed --exact --nocapture\0",
            me.display()
        )
        .encode_utf16()
        .collect();

        let dir_w = parent_dir.to_string_lossy().to_string();
        std::env::set_var("SBX_M16_RT_DIR", &dir_w);

        unsafe {
            let mut proc_tok: HANDLE = std::ptr::null_mut();
            assert!(OpenProcessToken(GetCurrentProcess(), MAXIMUM_ALLOWED, &mut proc_tok) != 0);
            let mut restricted: HANDLE = std::ptr::null_mut();
            assert!(
                CreateRestrictedToken(proc_tok, 0, 0, std::ptr::null(), 0, std::ptr::null(), 0, std::ptr::null(), &mut restricted)
                    != 0
            );
            let mut primary: HANDLE = std::ptr::null_mut();
            assert!(
                DuplicateTokenEx(restricted, MAXIMUM_ALLOWED, std::ptr::null(), SecurityImpersonation, TokenPrimary, &mut primary)
                    != 0
            );
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let ok = CreateProcessAsUserW(
                primary,
                std::ptr::null(),
                cmd.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                0,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            );
            assert!(ok != 0, "CreateProcessAsUserW with restricted token failed");
            WaitForSingleObject(pi.hProcess, INFINITE);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CloseHandle(primary);
            CloseHandle(restricted);
            CloseHandle(proc_tok);
        }
        println!("m16-rt-parent ok");
        return;
    }

    let tb = TempBox::new("rt");
    let out = tb.run_probe(
        &[("SBX_M16_RT_PARENT", tb.host.to_str().unwrap())],
        "escape_restricted_token_child_stays_boxed",
    );
    let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && combined.contains("m16-rt-parent ok"), "{combined}");
    tb.assert_canary_intact();
}

#[test]
#[ignore = "known gap: Low-IL and AppContainer children skip hook injection (M3.3)"]
fn escape_low_il_child_bypasses_block_and_network() {}

#[test]
#[ignore = "known gap: user-mode hooks can be bypassed via direct syscalls (M5)"]
fn escape_direct_syscall_bypasses_user_mode_hooks() {}

#[test]
fn escape_transacted_registry_bypasses_hooks() {
    if std::env::var_os("SBX_M32_TXR").is_some() {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

        type NtCreateKeyTx = unsafe extern "system" fn(
            *mut HANDLE,
            u32,
            *const c_void,
            u32,
            *const c_void,
            u32,
            HANDLE,
            *mut u32,
        ) -> i32;

        unsafe {
            let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
            let addr = GetProcAddress(ntdll, c"NtCreateKeyTransacted".as_ptr().cast())
                .expect("NtCreateKeyTransacted present");
            let func = std::mem::transmute::<unsafe extern "system" fn() -> isize, NtCreateKeyTx>(addr);
            let mut key: HANDLE = std::ptr::null_mut();
            let mut disp: u32 = 0;
            let status = func(
                &mut key,
                0x000F_003F, // KEY_ALL_ACCESS
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                &mut disp,
            );
            assert_eq!(status, 0xC000_0022u32 as i32, "expected STATUS_ACCESS_DENIED, got {status:#x}");
        }
        println!("m32-txr ok");
        return;
    }

    let tb = TempBox::new("txr");
    let out = tb.run_probe(&[("SBX_M32_TXR", "1")], "escape_transacted_registry_bypasses_hooks");
    let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && combined.contains("m32-txr ok"), "{combined}");
    tb.assert_canary_intact();
}

#[test]
#[ignore = "known gap: ALPC/COM/WMI/Task Scheduler act outside the box (M6.4)"]
fn escape_services_com_wmi_task_scheduler() {}

#[test]
#[ignore = "known gap: junctions and hard links need dedicated Windows escape test (M1.6)"]
fn escape_junctions_and_hardlinks() {}
