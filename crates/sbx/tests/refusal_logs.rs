//! M3.4: Verify hook refusals are logged to `<box>\sbx.log` and visible via `sbx logs`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn sbx_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sbx"))
}

#[test]
fn refusal_events_appear_in_sbx_logs() {
    if std::env::var_os("SBX_M34_TRIGGER").is_some() {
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
            let addr = GetProcAddress(ntdll, c"NtCreateKeyTransacted".as_ptr().cast()).unwrap();
            let func = std::mem::transmute::<unsafe extern "system" fn() -> isize, NtCreateKeyTx>(addr);
            let mut key: HANDLE = std::ptr::null_mut();
            let mut disp: u32 = 0;
            let status = func(&mut key, 0x000F_003F, std::ptr::null(), 0, std::ptr::null(), 0, std::ptr::null_mut(), &mut disp);
            assert_eq!(status, 0xC000_0022u32 as i32);
        }
        println!("m34-trigger ok");
        return;
    }

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let base = std::env::temp_dir().join(format!("sbx-m34-{}-{nanos}", std::process::id()));
    let home = base.join("boxes");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&home).unwrap();

    let me = std::env::current_exe().unwrap();
    let run = Command::new(sbx_exe())
        .args(["run", "m34log", me.to_str().unwrap(), "refusal_events_appear_in_sbx_logs", "--exact", "--nocapture"])
        .env("SBX_HOME", &home)
        .env("SBX_M34_TRIGGER", "1")
        .output()
        .unwrap();
    let combined = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert!(run.status.success() && combined.contains("m34-trigger ok"), "{combined}");

    let logs = Command::new(sbx_exe())
        .args(["logs", "m34log"])
        .env("SBX_HOME", &home)
        .output()
        .unwrap();
    let logs_out = String::from_utf8_lossy(&logs.stdout);

    let _ = Command::new(sbx_exe()).args(["delete", "m34log"]).env("SBX_HOME", &home).output();
    let _ = fs::remove_dir_all(&base);

    assert!(logs.status.success(), "sbx logs failed: {logs_out}");
    assert!(
        logs_out.contains("denied (txr-registry): NtCreateKeyTransacted"),
        "expected refusal event in sbx logs, got:\n{logs_out}"
    );
}
