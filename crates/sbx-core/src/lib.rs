//! Platform-independent rules of the sandbox: how paths map into a box,
//! what counts as a write, and how folder listings are merged.

pub mod broker;
pub mod config;
pub mod dirinfo;
pub mod driver_proto;
pub mod pe;
pub mod registry;
pub mod security;
#[cfg(windows)]
pub mod inject;

/// File name suffix of a "this real file is hidden" marker.
pub const WHITEOUT_SUFFIX: &str = ".sbxdel";

/// Browsers give a new launch to a copy of themselves that is already running,
/// which may be outside the box. This says how to prevent that.
#[derive(Debug, PartialEq, Eq)]
pub enum Handoff {
    /// A Chromium browser: one instance per profile folder, so give it its own.
    /// Holds the browser's name.
    OwnProfile(String),
    /// Refuse to start while a process with this name is running.
    MustNotRun(String),
}

pub fn handoff(program: &str, args: &[&str]) -> Option<Handoff> {
    const CHROMIUM: &[&str] = &["brave", "chrome", "chromium", "msedge", "opera", "thorium", "vivaldi"];
    let file = program.rsplit(['\\', '/']).next()?.to_ascii_lowercase();
    let name = file.strip_suffix(".exe").unwrap_or(&file);
    if name == "firefox" {
        return Some(Handoff::MustNotRun("firefox.exe".to_string()));
    }
    // A profile chosen by the person is left alone.
    let chosen = args.iter().any(|a| a.starts_with("--user-data-dir="));
    (CHROMIUM.contains(&name) && !chosen).then(|| Handoff::OwnProfile(name.to_string()))
}

/// Extract the executable token from a Windows command line (quoted or unquoted).
pub fn first_token(command_line: &str) -> &str {
    let s = command_line.trim_start();
    if let Some(rest) = s.strip_prefix('"') {
        rest.split_once('"').map_or(rest, |(head, _)| head)
    } else {
        s.split_once([' ', '\t']).map_or(s, |(head, _)| head)
    }
}

/// Resolve a Win32 path (absolute, or relative to `base_dir`) to the logical
/// `VPath` it names, skipping internal box bookkeeping paths.
pub fn resolve_in_box(layout: &BoxLayout, path: &str, base_dir: Option<&str>) -> Option<VPath> {
    if path.is_empty() {
        return None;
    }
    let abs = if path.as_bytes().get(1) == Some(&b':') && path.as_bytes().get(2) == Some(&b'\\') {
        path.to_string()
    } else if let Some(dir) = base_dir {
        format!("{}\\{path}", dir.trim_end_matches('\\'))
    } else {
        return None;
    };
    let NtTarget::Drive(v) = classify(&format!(r"\??\{abs}")) else { return None };
    match layout.locate(&v) {
        InBox::No => Some(v),
        InBox::Mirrored(m) => Some(m),
        InBox::Internal => None,
    }
}

/// Where an NT object path points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NtTarget {
    /// A file or folder on a lettered drive. This is what a box can redirect.
    Drive(VPath),
    /// A network share. Writes are refused.
    Network,
    /// A volume or disk opened directly, or a name that is not recognised.
    /// Writes are refused.
    RawVolume,
    /// A path with `.` or `..` components, which could escape the box.
    Invalid,
    /// Pipes, consoles, devices: not files, left alone.
    Other,
}

/// A path as the sandboxed program sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VPath {
    pub drive: char,
    /// Components below the drive root, joined with `\`. Empty for the root.
    pub rest: String,
    /// Alternate data stream suffix including the leading `:`, or empty.
    pub stream: String,
}

impl VPath {
    pub fn new(drive: char, rest: &str) -> Self {
        VPath { drive: drive.to_ascii_uppercase(), rest: rest.to_string(), stream: String::new() }
    }

    /// The ordinary Win32 form, e.g. `C:\dir\file`, without any stream.
    pub fn win32(&self) -> String {
        format!("{}:\\{}", self.drive, self.rest)
    }

    pub fn parent(&self) -> Option<VPath> {
        if self.rest.is_empty() {
            return None;
        }
        let rest = self.rest.rsplit_once('\\').map_or("", |(p, _)| p);
        Some(VPath::new(self.drive, rest))
    }

    pub fn child(&self, name: &str) -> VPath {
        let rest = if self.rest.is_empty() { name.to_string() } else { format!("{}\\{name}", self.rest) };
        VPath::new(self.drive, &rest)
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &s[prefix.len()..])
}

fn is_safe_dos_device(s: &str) -> bool {
    let trimmed = s.trim_end_matches(['\\', ' ', '.']);
    if [r"PIPE\", r"Mailslot\"].iter().any(|p| strip_prefix_ci(s, p).is_some()) {
        return true;
    }
    if ["NUL", "CON", "CONIN$", "CONOUT$", "AUX", "PRN"]
        .iter()
        .any(|d| trimmed.eq_ignore_ascii_case(d))
    {
        return true;
    }
    if let Some(rest) = strip_prefix_ci(trimmed, "COM").or_else(|| strip_prefix_ci(trimmed, "LPT")) {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Native device names that cannot lead to a file on a volume. Network devices
/// are listed so that `network = allow` works; blocking them is done elsewhere.
const SAFE_NT_DEVICES: &[&str] = &[
    r"\Device\NamedPipe",
    r"\Device\Mailslot",
    r"\Device\Null",
    r"\Device\ConDrv",
    r"\Device\KsecDD",
    r"\Device\CNG",
    r"\Device\DeviceApi",
    r"\Device\Afd",
    r"\Device\Tcp",
    r"\Device\Tcp6",
    r"\Device\Udp",
    r"\Device\Udp6",
    r"\Device\RawIp",
    r"\Device\RawIp6",
    r"\Device\Nsi",
    r"\Device\Ip",
    r"\Device\Ip6",
    r"\Device\NetBT_Tcpip",
];

fn is_safe_nt_device(path: &str) -> bool {
    SAFE_NT_DEVICES.iter().any(|device| {
        strip_prefix_ci(path, device).is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
    })
}

/// Classify an NT path such as `\??\C:\dir\file`.
pub fn classify(path: &str) -> NtTarget {
    let dos =
        [r"\??\", r"\DosDevices\", r"\\?\", r"\GLOBAL??\"].iter().find_map(|p| strip_prefix_ci(path, p));
    let Some(mut s) = dos else {
        if strip_prefix_ci(path, r"\Device\Mup").is_some()
            || strip_prefix_ci(path, r"\Device\LanmanRedirector").is_some()
        {
            return NtTarget::Network;
        }
        // Outside `\??\` many names lead to a volume (`\Device\BootDevice`,
        // `\SystemRoot`, `\Sessions\...` links), so only known devices pass.
        return if is_safe_nt_device(path) { NtTarget::Other } else { NtTarget::RawVolume };
    };
    while let Some(t) = strip_prefix_ci(s, r"Global\") {
        s = t;
    }
    if strip_prefix_ci(s, r"UNC\").is_some() {
        return NtTarget::Network;
    }
    if ["GLOBALROOT", "Volume{", "PhysicalDrive", "HarddiskVolume"]
        .iter()
        .any(|p| strip_prefix_ci(s, p).is_some())
    {
        return NtTarget::RawVolume;
    }
    // Explicitly allow safe non-filesystem DOS devices (pipes, mailslots, console/null/serial/lpt).
    if is_safe_dos_device(s) {
        return NtTarget::Other;
    }
    let b = s.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        // Any unrecognized alias under \??\, \\?\, \DosDevices\, or \GLOBAL??\
        // (such as BootPartition, Harddisk0Partition3, SystemPartition, etc.)
        // is treated as raw volume so writes are refused.
        return NtTarget::RawVolume;
    }
    let drive = b[0] as char;
    let tail = &s[2..];
    if tail.is_empty() {
        return NtTarget::RawVolume; // `C:` with no backslash is the volume itself
    }
    let Some(tail) = tail.strip_prefix('\\') else { return NtTarget::RawVolume };

    let mut parts: Vec<&str> = tail.split('\\').filter(|p| !p.is_empty() && *p != ".").collect();
    let mut stream = String::new();
    if let Some(last) = parts.last_mut() {
        if let Some(i) = last.find(':') {
            stream = last[i..].to_string();
            *last = &last[..i];
        }
    }
    // Windows ignores trailing dots and spaces, so "a\.. " must be rejected too.
    if parts.iter().any(|p| p.trim_end_matches(['.', ' ']).is_empty() || p.contains([':', '/'])) {
        return NtTarget::Invalid;
    }
    let mut v = VPath::new(drive, &parts.join("\\"));
    v.stream = stream;
    NtTarget::Drive(v)
}

/// Folder layout of one box.
#[derive(Debug, Clone)]
pub struct BoxLayout {
    /// Win32 path of the box folder, without a trailing backslash.
    pub root: String,
}

/// How a drive path relates to the box's own folder.
#[derive(Debug, PartialEq, Eq)]
pub enum InBox {
    No,
    /// Inside `drive\`: stands for this real path.
    Mirrored(VPath),
    /// Box bookkeeping (the DLL, markers). The program must not change it.
    Internal,
}

impl BoxLayout {
    pub fn new(root: &str) -> Self {
        BoxLayout { root: root.trim_end_matches('\\').to_string() }
    }

    fn join(&self, area: &str, v: &VPath) -> String {
        let mut s = format!("{}\\{area}\\{}", self.root, v.drive);
        if !v.rest.is_empty() {
            s.push('\\');
            s.push_str(&v.rest);
        }
        s
    }

    /// Where the box keeps its own version of `v` (without stream).
    pub fn shadow(&self, v: &VPath) -> String {
        self.join("drive", v)
    }

    /// Marker file whose existence hides the real `v` and everything below it.
    pub fn whiteout(&self, v: &VPath) -> String {
        format!("{}{WHITEOUT_SUFFIX}", self.join("deleted", v))
    }

    /// Every marker that would hide `v`: its own and those of its parents.
    pub fn whiteouts_covering(&self, v: &VPath) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = Some(v.clone());
        while let Some(p) = cur {
            if !p.rest.is_empty() {
                out.push(self.whiteout(&p));
            }
            cur = p.parent();
        }
        out
    }

    pub fn locate(&self, v: &VPath) -> InBox {
        let full = v.win32();
        let Some(tail) = strip_prefix_ci(&full, &self.root) else { return InBox::No };
        if !tail.is_empty() && !tail.starts_with('\\') {
            return InBox::No;
        }
        let mut parts = tail.trim_start_matches('\\').splitn(3, '\\');
        match (parts.next(), parts.next()) {
            (Some(area), Some(d)) if area.eq_ignore_ascii_case("drive") && d.len() == 1 => {
                let mut m = VPath::new(d.chars().next().unwrap(), parts.next().unwrap_or(""));
                m.stream = v.stream.clone();
                InBox::Mirrored(m)
            }
            _ => InBox::Internal,
        }
    }
}

pub mod nt {
    //! The few NT constants the rules need.
    pub const FILE_SUPERSEDE: u32 = 0;
    pub const FILE_OPEN: u32 = 1;
    pub const FILE_CREATE: u32 = 2;
    pub const FILE_OPEN_IF: u32 = 3;
    pub const FILE_OVERWRITE: u32 = 4;
    pub const FILE_OVERWRITE_IF: u32 = 5;

    pub const FILE_DELETE_ON_CLOSE: u32 = 0x1000;
    pub const FILE_OPEN_BY_FILE_ID: u32 = 0x2000;

    /// Access bits that can change something.
    pub const WRITE_ACCESS: u32 = 0x0000_0002 // write data / add file
        | 0x0000_0004 // append / add folder
        | 0x0000_0010 // write extended attributes
        | 0x0000_0040 // delete child
        | 0x0000_0100 // write attributes
        | 0x0001_0000 // delete
        | 0x0004_0000 // write DACL
        | 0x0008_0000 // write owner
        | 0x0100_0000 // change the audit list
        | 0x0200_0000 // maximum allowed
        | 0x1000_0000 // generic all
        | 0x4000_0000; // generic write

    /// Can this open change the file system?
    pub fn wants_write(access: u32, disposition: u32, options: u32) -> bool {
        access & WRITE_ACCESS != 0 || disposition != FILE_OPEN || options & FILE_DELETE_ON_CLOSE != 0
    }

    pub fn may_create(disposition: u32) -> bool {
        matches!(disposition, FILE_SUPERSEDE | FILE_CREATE | FILE_OPEN_IF | FILE_OVERWRITE_IF)
    }

    /// Byte offsets inside `FILE_RENAME_INFORMATION` for a given pointer width (4 or 8 bytes).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RenameInfoLayout {
        pub root_offset: usize,
        pub name_length_offset: usize,
        pub name_offset: usize,
    }

    impl RenameInfoLayout {
        pub const fn for_pointer_width(ptr_bytes: usize) -> Self {
            let root_offset = ptr_bytes;
            let name_length_offset = ptr_bytes * 2;
            let name_offset = name_length_offset + 4;
            RenameInfoLayout { root_offset, name_length_offset, name_offset }
        }

        pub const fn current() -> Self {
            Self::for_pointer_width(std::mem::size_of::<usize>())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drive(p: &str) -> VPath {
        match classify(p) {
            NtTarget::Drive(v) => v,
            other => panic!("{p}: {other:?}"),
        }
    }

    #[test]
    fn classifies_paths() {
        assert_eq!(drive(r"\??\c:\a\b.txt"), VPath::new('C', r"a\b.txt"));
        assert_eq!(drive(r"\??\C:\"), VPath::new('C', ""));
        assert_eq!(drive(r"\DosDevices\Global\D:\x\"), VPath::new('D', "x"));
        assert_eq!(drive(r"\??\C:\a:s").stream, ":s");
        assert_eq!(classify(r"\??\UNC\srv\share\f"), NtTarget::Network);
        assert_eq!(classify(r"\Device\HarddiskVolume2\f"), NtTarget::RawVolume);
        assert_eq!(classify(r"\??\GLOBALROOT\Device\x"), NtTarget::RawVolume);
        assert_eq!(classify(r"\??\C:"), NtTarget::RawVolume);
        assert_eq!(classify(r"\SystemRoot\System32\f"), NtTarget::RawVolume);
        assert_eq!(classify(r"\??\pipe\x"), NtTarget::Other);
        assert_eq!(classify(r"\??\NUL"), NtTarget::Other);
    }

    #[test]
    fn refuses_dot_dot() {
        assert_eq!(classify(r"\??\C:\a\..\..\b"), NtTarget::Invalid);
        assert_eq!(classify(r"\??\C:\a\.. \b"), NtTarget::Invalid);
        assert_eq!(classify(r"\??\C:\a\...\b"), NtTarget::Invalid);
        assert_eq!(classify(r"\??\C:\a\.\b"), NtTarget::Drive(VPath::new('C', r"a\b")));
        assert_eq!(classify(r"\??\C:\a\."), NtTarget::Drive(VPath::new('C', r"a")));
    }

    #[test]
    fn maps_into_box_and_back() {
        let b = BoxLayout::new(r"C:\boxes\t");
        let v = VPath::new('C', r"Users\me\f.txt");
        assert_eq!(b.shadow(&v), r"C:\boxes\t\drive\C\Users\me\f.txt");
        assert_eq!(b.locate(&drive(&format!(r"\??\{}", b.shadow(&v)))), InBox::Mirrored(v));
        assert_eq!(b.locate(&drive(r"\??\C:\BOXES\T\sbx_hook.dll")), InBox::Internal);
        assert_eq!(b.locate(&drive(r"\??\C:\boxes\t")), InBox::Internal);
        assert_eq!(b.locate(&drive(r"\??\C:\boxes\tother\f")), InBox::No);
    }

    #[test]
    fn whiteouts_cover_parents() {
        let b = BoxLayout::new(r"C:\b");
        assert_eq!(
            b.whiteouts_covering(&VPath::new('C', r"a\f")),
            vec![r"C:\b\deleted\C\a\f.sbxdel", r"C:\b\deleted\C\a.sbxdel"]
        );
    }

    #[test]
    fn spots_browser_handoff() {
        let own = Some(Handoff::OwnProfile("thorium".to_string()));
        assert_eq!(handoff(r"C:\Apps\Thorium.exe", &[]), own);
        assert_eq!(handoff("thorium", &["https://example.com"]), own);
        assert_eq!(handoff("thorium.exe", &[r"--user-data-dir=C:\p"]), None);
        assert_eq!(handoff("firefox.exe", &[]), Some(Handoff::MustNotRun("firefox.exe".to_string())));
        assert_eq!(handoff("notepad.exe", &[]), None);
    }

    #[test]
    fn extracts_command_line_token() {
        assert_eq!(first_token(r#""C:\My Dir\app.exe" --flag"#), r"C:\My Dir\app.exe");
        assert_eq!(first_token(r"C:\Dir\app.exe --flag"), r"C:\Dir\app.exe");
        assert_eq!(first_token("  tool.exe\targ"), "tool.exe");
        assert_eq!(first_token(""), "");
    }

    #[test]
    fn resolves_paths_for_box_lookup() {
        let b = BoxLayout::new(r"C:\boxes\t");
        assert_eq!(
            resolve_in_box(&b, r"C:\apps\tool.exe", None),
            Some(VPath::new('C', r"apps\tool.exe"))
        );
        assert_eq!(
            resolve_in_box(&b, "tool.exe", Some(r"C:\apps")),
            Some(VPath::new('C', r"apps\tool.exe"))
        );
        assert_eq!(
            resolve_in_box(&b, r"C:\boxes\t\drive\C\a.exe", None),
            Some(VPath::new('C', "a.exe"))
        );
        assert_eq!(resolve_in_box(&b, r"C:\boxes\t\sbx_hook.dll", None), None);
        assert_eq!(resolve_in_box(&b, "tool.exe", None), None);
    }

    #[test]
    fn write_intent() {
        assert!(!nt::wants_write(0x8000_0000, nt::FILE_OPEN, 0));
        assert!(nt::wants_write(0x4000_0000, nt::FILE_OPEN, 0));
        assert!(nt::wants_write(0x0001_0000, nt::FILE_OPEN, 0));
        assert!(nt::wants_write(0x8000_0000, nt::FILE_OVERWRITE_IF, 0));
    }

    #[test]
    fn classifies_extended_edge_cases() {
        assert_eq!(classify(r"\\?\UNC\server\share\file.txt"), NtTarget::Network);
        assert_eq!(classify(r"\Device\LanmanRedirector\server\share"), NtTarget::Network);
        assert_eq!(classify(r"\??\Volume{12345678-1234-1234-1234-1234567890ab}\f"), NtTarget::RawVolume);
        assert_eq!(classify(r"\??\PhysicalDrive0"), NtTarget::RawVolume);
        assert_eq!(classify(r"\??\C:\dir\.. .\b"), NtTarget::Invalid);
        assert_eq!(classify(r"\??\C:\dir/forward.txt"), NtTarget::Invalid);
        let ads = drive(r"\??\C:\dir\file.txt:Zone.Identifier");
        assert_eq!(ads.drive, 'C');
        assert_eq!(ads.rest, r"dir\file.txt");
        assert_eq!(ads.stream, ":Zone.Identifier");
    }

    #[test]
    fn box_layout_preserves_streams_and_isolates_prefixes() {
        let b = BoxLayout::new(r"C:\boxes\alpha\");
        let v = drive(r"\??\C:\boxes\alpha\DRIVE\c\data\note.txt:meta");
        match b.locate(&v) {
            InBox::Mirrored(m) => {
                assert_eq!(m.drive, 'C');
                assert_eq!(m.rest, r"data\note.txt");
                assert_eq!(m.stream, ":meta");
            }
            other => panic!("expected Mirrored, got {other:?}"),
        }
        assert_eq!(b.locate(&drive(r"\??\C:\boxes\alpha2\drive\C\x")), InBox::No);
        assert_eq!(b.locate(&drive(r"\??\C:\boxes\alpha\deleted\C\x.sbxdel")), InBox::Internal);
    }

    #[test]
    fn resolves_relative_and_rejects_bad_paths() {
        let b = BoxLayout::new(r"C:\boxes\t");
        assert_eq!(
            resolve_in_box(&b, "tool.exe", Some(r"C:\apps\")),
            Some(VPath::new('C', r"apps\tool.exe"))
        );
        assert_eq!(resolve_in_box(&b, "", Some(r"C:\apps")), None);
        assert_eq!(resolve_in_box(&b, r"C:\apps/tool.exe", None), None);
        assert_eq!(first_token(r#""C:\a\b.exe""#), r"C:\a\b.exe");
        assert_eq!(first_token("   "), "");
    }

    #[test]
    fn all_dispositions_classify_write_and_create() {
        use nt::*;
        assert!(!wants_write(0x8000_0000, FILE_OPEN, 0));
        assert!(wants_write(0x8000_0000, FILE_OPEN, FILE_DELETE_ON_CLOSE));
        for d in [FILE_SUPERSEDE, FILE_CREATE, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF] {
            assert!(wants_write(0, d, 0), "disposition {d} must count as write");
        }
        for d in [FILE_SUPERSEDE, FILE_CREATE, FILE_OPEN_IF, FILE_OVERWRITE_IF] {
            assert!(may_create(d), "disposition {d} may create");
        }
        assert!(!may_create(FILE_OPEN));
        assert!(!may_create(FILE_OVERWRITE));
    }

    #[test]
    fn blocks_unrecognized_dos_device_aliases() {
        for raw in [
            r"\\?\BootPartition\Windows\Temp\x.txt",
            r"\\?\Harddisk0Partition3\Users\Public\x.txt",
            r"\??\SystemPartition\evil.bin",
            r"\GLOBAL??\HarddiskVolumeShadowCopy1\secret.txt",
            r"\\?\C:relative.txt",
            r"\Device\BootDevice\Users\Public\x.txt",
            r"\Device\BootPartition\Windows\Temp\x.txt",
            r"\Device\SystemPartition\evil.bin",
            r"\Device\Volume{1234}\secret.txt",
            r"\Sessions\0\DosDevices\00000000-0001\Global\C:\x.txt",
            r"\Device\NamedPipeEvil\x",
            r"\UnknownDirectory\x",
            r"\??\COM",
            r"\??\COM1a",
        ] {
            assert_eq!(classify(raw), NtTarget::RawVolume, "expected RawVolume for {raw}");
        }
        // Standard non-filesystem DOS devices stay allowed as `Other`.
        for safe in [
            r"\??\NUL",
            r"\??\CON",
            r"\??\COM1",
            r"\??\COM10",
            r"\\?\COM12",
            r"\??\LPT1",
            r"\??\LPT10",
            r"\??\PIPE\mojo.123",
            r"\??\Mailslot\test",
            r"\Device\NamedPipe\mojo.123",
            r"\Device\Afd\Endpoint",
            r"\device\condrv\Server",
            r"\Device\KsecDD",
        ] {
            assert_eq!(classify(safe), NtTarget::Other, "expected Other for {safe}");
        }
    }

    #[test]
    fn rename_info_layout_matches_x86_and_x64_abi() {
        let x86 = nt::RenameInfoLayout::for_pointer_width(4);
        assert_eq!(x86.root_offset, 4);
        assert_eq!(x86.name_length_offset, 8);
        assert_eq!(x86.name_offset, 12);

        let x64 = nt::RenameInfoLayout::for_pointer_width(8);
        assert_eq!(x64.root_offset, 8);
        assert_eq!(x64.name_length_offset, 16);
        assert_eq!(x64.name_offset, 20);

        let cur = nt::RenameInfoLayout::current();
        assert_eq!(cur.root_offset, std::mem::size_of::<usize>());
    }
}
