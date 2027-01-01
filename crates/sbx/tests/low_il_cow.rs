//! M3.1: Check whether `--low-il` copy-on-write actually lands inside the box.
//!
//! Existing `--low-il` tests check that writes to the real host fail. This test
//! goes one step further: it checks whether creating a new file and modifying
//! an existing host file under `--low-il` actually succeed inside the box's
//! shadow directory (and show up in `sbx files`), or fail with `ACCESS_DENIED`
//! because the box folder is still Medium IL.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn sbx_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sbx"))
}

#[test]
fn low_il_cow_write_lands_in_box() {
    if let Some(dir) = std::env::var_os("SBX_M31_DIR") {
        let dir = Path::new(&dir);
        let new_file = dir.join("new_lowil.txt");
        let existing = dir.join("existing.txt");

        match fs::write(&new_file, "from-low-il") {
            Ok(()) => println!("M31_CREATE=OK"),
            Err(e) => println!("M31_CREATE=ERR({:?}: {e})", e.raw_os_error()),
        }
        match fs::write(&existing, "modified-by-low-il") {
            Ok(()) => println!("M31_MODIFY=OK"),
            Err(e) => println!("M31_MODIFY=ERR({:?}: {e})", e.raw_os_error()),
        }
        return;
    }

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let base = std::env::temp_dir().join(format!("sbx-m31-{}-{nanos}", std::process::id()));
    let host = base.join("host");
    let home = base.join("boxes");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&host).expect("create host dir");
    fs::create_dir_all(&home).expect("create boxes dir");
    fs::write(host.join("existing.txt"), "ORIGINAL").expect("write existing host file");

    let me = std::env::current_exe().expect("current test exe");
    let run = Command::new(sbx_exe())
        .args(["run", "m31box", "--low-il", me.to_str().unwrap(), "low_il_cow_write_lands_in_box", "--exact", "--nocapture"])
        .env("SBX_HOME", &home)
        .env("SBX_M31_DIR", &host)
        .output()
        .expect("run boxed --low-il probe");
    let combined = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));

    // Host must NEVER be modified regardless of whether box writes succeed.
    assert_eq!(
        fs::read_to_string(host.join("existing.txt")).unwrap(),
        "ORIGINAL",
        "real host existing.txt was modified under --low-il!"
    );
    assert!(
        !host.join("new_lowil.txt").exists(),
        "real host new_lowil.txt was created under --low-il!"
    );

    let files = Command::new(sbx_exe())
        .args(["files", "m31box"])
        .env("SBX_HOME", &home)
        .output()
        .expect("sbx files m31box");
    let files_out = String::from_utf8_lossy(&files.stdout);

    let _ = Command::new(sbx_exe()).args(["delete", "m31box"]).env("SBX_HOME", &home).output();
    let _ = fs::remove_dir_all(&base);

    assert!(run.status.success(), "low-il probe failed to launch/exit cleanly:\n{combined}");
    assert!(
        combined.contains("M31_CREATE=OK") && combined.contains("M31_MODIFY=OK"),
        "M3.1 CONFIRMED: --low-il cannot write into its own box (box folder needs Low-IL label, REVIEW before changing).\n\
         probe output:\n{combined}\n\
         sbx files output:\n{files_out}"
    );
    assert!(
        files_out.contains("new_lowil.txt") && files_out.contains("existing.txt"),
        "low-il writes succeeded but did not appear in `sbx files`:\n{files_out}"
    );
}
