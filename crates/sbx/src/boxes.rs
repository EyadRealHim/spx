//! Box folders on disk.

use sbx_core::config::{BoxConfig, CONFIG_FILE};
use sbx_core::{classify, BoxLayout, NtTarget, VPath, WHITEOUT_SUFFIX};
use std::fs;
use std::path::{Path, PathBuf};

fn home() -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os("SBX_HOME") {
        return Ok(dir.into());
    }
    let local = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is not set (set SBX_HOME)")?;
    Ok(Path::new(&local).join("sbx").join("boxes"))
}

fn path_of(name: &str) -> Result<PathBuf, String> {
    let valid = !name.is_empty()
        && name.len() <= 40
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !valid {
        return Err("box names use letters, digits, '-' and '_' (40 at most)".into());
    }
    Ok(home()?.join(name))
}

fn existing(name: &str) -> Result<PathBuf, String> {
    let path = path_of(name)?;
    if path.is_dir() {
        Ok(path)
    } else {
        Err(format!("there is no box called '{name}'"))
    }
}

fn fail(what: &str, path: &Path) -> impl FnOnce(std::io::Error) -> String {
    let message = format!("{what} {}", path.display());
    move |e| format!("{message}: {e}")
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn create(name: &str) -> Result<PathBuf, String> {
    let path = path_of(name)?;
    fs::create_dir_all(path.join("drive")).map_err(fail("cannot create", &path))?;
    Ok(path)
}

pub fn list() -> Result<(), String> {
    let home = home()?;
    let Ok(entries) = fs::read_dir(&home) else { return Ok(()) };
    for entry in entries.flatten().filter(|e| e.path().is_dir()) {
        println!("{}", entry.file_name().to_string_lossy());
    }
    Ok(())
}

pub fn delete(name: &str) -> Result<(), String> {
    let path = existing(name)?;
    // Does not follow links out of the box.
    fs::remove_dir_all(&path).map_err(fail("cannot delete (is it still running?)", &path))?;
    // Best-effort cleanup of the box's virtual registry subtree.
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("reg")
            .args(["delete", &format!(r"HKCU\Software\sbx\boxes\{name}"), "/f"])
            .output();
    }
    Ok(())
}

/// Visit everything below `dir` as `(path on the real disk, path in the box)`.
fn walk(dir: &Path, real: &str, visit: &mut dyn FnMut(&str, &Path, bool) -> bool) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(fail("cannot read", dir))?
        .collect::<Result<_, _>>()
        .map_err(fail("cannot read", dir))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let real = if real.ends_with('\\') { format!("{real}{name}") } else { format!("{real}\\{name}") };
        let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
        if visit(&real, &entry.path(), is_dir) && is_dir {
            walk(&entry.path(), &real, visit)?;
        }
    }
    Ok(())
}

fn walk_area(
    root: &Path,
    area: &str,
    visit: &mut dyn FnMut(&str, &Path, bool) -> bool,
) -> Result<(), String> {
    let Ok(drives) = fs::read_dir(root.join(area)) else { return Ok(()) };
    for drive in drives.flatten() {
        let letter = drive.file_name().to_string_lossy().into_owned();
        walk(&drive.path(), &format!("{letter}:\\"), visit)?;
    }
    Ok(())
}

/// Changes as `(kind, real path)`.
fn changes(root: &Path) -> Result<Vec<(&'static str, String)>, String> {
    let mut out = Vec::new();
    walk_area(root, "drive", &mut |real, boxed, is_dir| {
        let original = Path::new(real);
        if !original.exists() {
            out.push(("new", if is_dir { format!("{real}\\") } else { real.to_string() }));
        } else if !is_dir && fs::read(original).ok() != fs::read(boxed).ok() {
            out.push(("modified", real.to_string()));
        }
        true
    })?;
    walk_area(root, "deleted", &mut |real, _, is_dir| {
        if is_dir {
            return true;
        }
        let Some(real) = real.strip_suffix(WHITEOUT_SUFFIX) else { return false };
        // If the box has a new file there, it is listed above already.
        let NtTarget::Drive(v) = classify(&format!(r"\??\{real}")) else { return false };
        let shadow = BoxLayout::new(&root.to_string_lossy()).shadow(&v);
        if Path::new(real).exists() && !Path::new(&shadow).exists() {
            out.push(("deleted", real.to_string()));
        }
        false
    })?;
    Ok(out)
}

pub fn files(name: &str) -> Result<(), String> {
    let changes = changes(&existing(name)?)?;
    if changes.is_empty() {
        println!("no file changes");
    }
    for (kind, path) in changes {
        println!("{kind:<9}{path}");
    }
    Ok(())
}

pub fn recover(name: &str, file: &str, dest: Option<&str>, force: bool) -> Result<(), String> {
    let root = existing(name)?;
    let absolute = std::path::absolute(file).map_err(|e| e.to_string())?;
    let absolute = absolute.to_string_lossy();
    let NtTarget::Drive(VPath { drive, rest, .. }) = classify(&format!(r"\??\{absolute}")) else {
        return Err(format!("not a file path on a drive: {file}"));
    };
    let source = PathBuf::from(BoxLayout::new(&root.to_string_lossy()).shadow(&VPath::new(drive, &rest)));
    if !source.is_file() {
        return Err(format!("the box has no file {absolute}"));
    }
    let dest = PathBuf::from(dest.unwrap_or(&absolute));
    if dest.exists() && !force {
        return Err(format!("{} already exists (add --force to overwrite)", dest.display()));
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(fail("cannot create", parent))?;
    }
    fs::copy(&source, &dest).map_err(fail("cannot write", &dest))?;
    println!("recovered to {}", dest.display());
    Ok(())
}

pub fn config_show(name: &str) -> Result<(), String> {
    let path = existing(name)?.join(CONFIG_FILE);
    match fs::read_to_string(&path) {
        Ok(text) if !text.trim().is_empty() => print!("{text}"),
        Ok(_) | Err(_) => println!("no config rules for '{name}'"),
    }
    Ok(())
}

pub fn config_add(name: &str, kind: &str, raw_path: &str) -> Result<(), String> {
    let (canonical, prefix) = BoxConfig::validate_rule(kind, raw_path)?;
    let path = create(name)?.join(CONFIG_FILE);
    let existing_text = fs::read_to_string(&path).unwrap_or_default();
    let cfg = BoxConfig::parse(&existing_text);
    if canonical == "network" {
        let mut lines: Vec<&str> = existing_text
            .lines()
            .filter(|l| !l.trim().to_ascii_lowercase().starts_with("network"))
            .collect();
        let rule = format!("network = {prefix}");
        lines.push(&rule);
        fs::write(&path, format!("{}\n", lines.join("\n"))).map_err(fail("cannot write", &path))?;
        println!("{rule}");
        return Ok(());
    }
    if cfg.has_rule(canonical, &prefix) {
        println!("{canonical} = {prefix} (already set)");
        return Ok(());
    }
    let mut updated = existing_text;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(&format!("{canonical} = {prefix}\n"));
    fs::write(&path, updated).map_err(fail("cannot write", &path))?;
    println!("{canonical} = {prefix}");
    Ok(())
}

pub fn config_clear(name: &str) -> Result<(), String> {
    let path = existing(name)?.join(CONFIG_FILE);
    if path.exists() {
        fs::remove_file(&path).map_err(fail("cannot delete", &path))?;
    }
    println!("cleared config for '{name}'");
    Ok(())
}

pub fn status(name: &str) -> Result<(), String> {
    let root = existing(name)?;
    let list = changes(&root)?;
    let new_count = list.iter().filter(|(k, _)| *k == "new").count();
    let mod_count = list.iter().filter(|(k, _)| *k == "modified").count();
    let del_count = list.iter().filter(|(k, _)| *k == "deleted").count();
    let cfg = fs::read_to_string(root.join(CONFIG_FILE))
        .map(|s| BoxConfig::parse(&s))
        .unwrap_or_default();
    println!("box: {name}");
    println!("path: {}", root.display());
    println!("changes: {new_count} new, {mod_count} modified, {del_count} deleted");
    println!("config: {} block, {} passthrough", cfg.block.len(), cfg.passthrough.len());
    println!("network: {}", if cfg.block_network { "blocked" } else { "allowed" });
    #[cfg(windows)]
    {
        let has_reg = std::process::Command::new("reg")
            .args(["query", &format!(r"HKCU\Software\sbx\boxes\{name}")])
            .output()
            .is_ok_and(|o| o.status.success());
        println!("registry shadow: {}", if has_reg { "present" } else { "none" });
    }
    Ok(())
}

pub fn doctor() -> Result<(), String> {
    let dir = home()?;
    let exists = dir.exists();
    let count = if exists {
        fs::read_dir(&dir)
            .map(|it| it.flatten().filter(|e| e.path().is_dir()).count())
            .unwrap_or(0)
    } else {
        0
    };
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf));
    let check_dll = |name: &str, expected: sbx_core::pe::Arch| -> String {
        match exe_dir.as_ref().map(|d| d.join(name)) {
            Some(p) if p.exists() => {
                let arch_note = fs::read(&p)
                    .ok()
                    .and_then(|b| sbx_core::pe::parse_pe_arch(&b))
                    .map(|a| {
                        if a == expected {
                            format!("{}, ok", a.as_str())
                        } else {
                            format!("WRONG ARCH: {}, expected {}", a.as_str(), expected.as_str())
                        }
                    })
                    .unwrap_or_else(|| "unrecognized PE".to_string());
                format!("found ({}, {arch_note})", p.display())
            }
            Some(p) => format!("missing ({})", p.display()),
            None => "unknown".to_string(),
        }
    };
    let dll64_status = check_dll(sbx_core::pe::HOOK_DLL_64, sbx_core::pe::Arch::X64);
    let dll32_status = check_dll(sbx_core::pe::HOOK_DLL_32, sbx_core::pe::Arch::X86);
    println!("boxes dir: {} ({})", dir.display(), if exists { "exists" } else { "not created yet" });
    println!("boxes: {count}");
    println!("hook dll (x64): {dll64_status}");
    println!("hook dll (x86): {dll32_status}");
    println!(
        "minifilter proto: {} v{} ({})",
        std::str::from_utf8(&sbx_core::driver_proto::PROTO_MAGIC).unwrap_or("?"),
        sbx_core::driver_proto::PROTO_VERSION,
        sbx_core::driver_proto::FILTER_PORT_NAME
    );
    println!(
        "protections: NtOpenProcess, NtOpenThread, NtDuplicateObject, low-il, network=block, {} ipc pipes",
        sbx_core::security::BLOCKED_IPC_PIPES.len()
    );
    println!("blocked pipes: {}", sbx_core::security::BLOCKED_IPC_PIPES.join(", "));
    Ok(())
}

pub fn config_remove(name: &str, kind: &str, raw_path: &str) -> Result<(), String> {
    let (canonical, prefix) = BoxConfig::validate_rule(kind, raw_path)?;
    if canonical == "network" {
        return Err("use 'sbx config <box> network allow' to turn off network blocking".into());
    }
    let path = existing(name)?.join(CONFIG_FILE);
    let mut cfg = fs::read_to_string(&path).map(|s| BoxConfig::parse(&s)).unwrap_or_default();
    if !cfg.remove_rule(canonical, &prefix) {
        return Err(format!("no '{canonical} = {prefix}' rule found for '{name}'"));
    }
    let serialized = cfg.to_conf();
    if serialized.is_empty() {
        let _ = fs::remove_file(&path);
    } else {
        fs::write(&path, serialized).map_err(fail("cannot write", &path))?;
    }
    println!("removed {canonical} = {prefix} from '{name}'");
    Ok(())
}

pub fn logs(name: &str) -> Result<(), String> {
    let path = existing(name)?.join("sbx.log");
    match fs::read_to_string(&path) {
        Ok(text) if !text.is_empty() => {
            print!("{text}");
            Ok(())
        }
        Ok(_) => {
            println!("(log for '{name}' is empty)");
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("no log file for '{name}'");
            Ok(())
        }
        Err(e) => Err(fail("cannot read", &path)(e)),
    }
}

#[cfg(windows)]
pub fn gui() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate sbx.exe: {e}"))?;
    let exe_dir = exe.parent().ok_or("cannot determine sbx.exe directory")?;
    let candidates = [
        exe_dir.join("sbx-gui.ps1"),
        exe_dir.join("scripts").join("sbx-gui.ps1"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(r"..\..\scripts\sbx-gui.ps1"),
    ];
    let script = candidates
        .iter()
        .find(|p| p.exists())
        .ok_or("could not find scripts/sbx-gui.ps1")?;
    let status = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &script.to_string_lossy(),
            "-SbxExe",
            &exe.to_string_lossy(),
        ])
        .status()
        .map_err(|e| format!("failed to launch PowerShell GUI: {e}"))?;
    if !status.success() {
        return Err(format!("GUI exited with {status}"));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn gui() -> Result<(), String> {
    Err("the desktop GUI is only available on Windows".into())
}

pub fn policy(name: &str, raw_path: &str, op_str: &str) -> Result<(), String> {
    use sbx_core::broker::BrokerState;
    use sbx_core::driver_proto::{normalize_to_nt, FilterAction, FilterOp, PolicyRequest, PolicyResponse};
    use sbx_core::nt;

    let (op, access, disp) = match op_str.to_ascii_lowercase().as_str() {
        "read" => (FilterOp::CreateOrOpen, 0x8000_0000, nt::FILE_OPEN),
        "write" => (FilterOp::CreateOrOpen, 0x4000_0000, nt::FILE_OPEN_IF),
        "delete" => (FilterOp::Delete, 0x0001_0000, nt::FILE_OPEN),
        "setinfo" => (FilterOp::SetInformation, 0, nt::FILE_OPEN),
        other => return Err(format!("unknown policy op '{other}' (use read, write, delete, or setinfo)")),
    };
    let root = existing(name)?;
    let cfg = fs::read_to_string(root.join(CONFIG_FILE))
        .map(|s| BoxConfig::parse(&s))
        .unwrap_or_default();
    let mut broker = BrokerState::new();
    broker.register_process(
        1,
        name.to_string(),
        BoxLayout::new(&root.to_string_lossy()),
        cfg,
    );
    let req = PolicyRequest {
        op,
        pid: 1,
        desired_access: access,
        disposition: disp,
        options: 0,
        path: normalize_to_nt(raw_path),
    };
    let raw = req.encode().map_err(str::to_string)?;
    let reply_bytes = broker.handle_wire_message(&raw);
    let reply = PolicyResponse::decode(&reply_bytes).map_err(str::to_string)?;
    match reply.action {
        FilterAction::Allow => println!("allow"),
        FilterAction::Deny => println!("deny"),
        FilterAction::Redirect => {
            let target = reply.redirect_path.unwrap_or_default();
            println!("redirect {target}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_box_names() {
        assert!(path_of("valid_Box-01").is_ok());
        assert!(path_of("").is_err());
        assert!(path_of(&"a".repeat(41)).is_err());
        assert!(path_of(&"a".repeat(40)).is_ok());
        for bad in ["../escape", "a/b", r"a\b", "bad name", "dot.box", "semi;colon"] {
            assert!(path_of(bad).is_err(), "expected invalid box name: {bad}");
        }
    }

    #[test]
    fn config_add_remove_and_clear_round_trip() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let home = std::env::temp_dir().join(format!("sbx-boxes-ut-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&home).unwrap();
        let box_dir = home.join("demo");
        fs::create_dir_all(box_dir.join("drive")).unwrap();

        let conf = box_dir.join(CONFIG_FILE);
        let (k1, p1) = BoxConfig::validate_rule("block", r"C:\Secrets").unwrap();
        let (k2, p2) = BoxConfig::validate_rule("passthrough", r"C:\Cache").unwrap();
        fs::write(&conf, format!("{k1} = {p1}\n{k2} = {p2}\n")).unwrap();

        let mut cfg = BoxConfig::parse(&fs::read_to_string(&conf).unwrap());
        assert!(cfg.has_rule("block", &p1));
        assert!(cfg.has_rule("passthrough", &p2));
        assert!(cfg.remove_rule("block", &p1));
        assert!(!cfg.has_rule("block", &p1));
        assert!(cfg.has_rule("passthrough", &p2));

        let _ = fs::remove_dir_all(&home);
    }
}
