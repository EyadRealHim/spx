//! Pure-Rust rules for blocking cross-process escape attempts (P3.2).

/// Win32 process access rights that allow modifying, terminating, or injecting
/// into another process.
pub const PROCESS_TERMINATE: u32 = 0x0001;
pub const PROCESS_CREATE_THREAD: u32 = 0x0002;
pub const PROCESS_VM_OPERATION: u32 = 0x0008;
pub const PROCESS_VM_WRITE: u32 = 0x0020;
pub const PROCESS_DUP_HANDLE: u32 = 0x0040;
pub const PROCESS_CREATE_PROCESS: u32 = 0x0080;
pub const PROCESS_SET_INFORMATION: u32 = 0x0200;
pub const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
pub const WRITE_DAC: u32 = 0x0004_0000;
pub const WRITE_OWNER: u32 = 0x0008_0000;
pub const GENERIC_ALL: u32 = 0x1000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;

pub const DANGEROUS_PROCESS_ACCESS: u32 = PROCESS_TERMINATE
    | PROCESS_CREATE_THREAD
    | PROCESS_VM_OPERATION
    | PROCESS_VM_WRITE
    | PROCESS_DUP_HANDLE
    | PROCESS_CREATE_PROCESS
    | PROCESS_SET_INFORMATION
    | PROCESS_SUSPEND_RESUME
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_ALL
    | GENERIC_WRITE;

/// Does `access` request rights capable of injecting into or disrupting another process?
pub fn is_dangerous_process_access(access: u32) -> bool {
    access & DANGEROUS_PROCESS_ACCESS != 0
}

/// Should `NtOpenProcess` refuse this call?
///
/// Always allows opening the current process (`target_pid == self_pid`) and
/// read-only/wait handles (`SYNCHRONIZE`, `PROCESS_QUERY_LIMITED_INFORMATION`).
pub fn should_block_open_process(self_pid: u32, target_pid: u32, access: u32) -> bool {
    target_pid != 0 && target_pid != self_pid && is_dangerous_process_access(access)
}

/// Win32 thread access rights that allow hijacking, suspending, or terminating
/// another process's thread.
pub const THREAD_TERMINATE: u32 = 0x0001;
pub const THREAD_SUSPEND_RESUME: u32 = 0x0002;
pub const THREAD_SET_CONTEXT: u32 = 0x0010;
pub const THREAD_SET_INFORMATION: u32 = 0x0020;
pub const THREAD_SET_THREAD_TOKEN: u32 = 0x0080;
pub const THREAD_IMPERSONATE: u32 = 0x0100;
pub const THREAD_DIRECT_IMPERSONATION: u32 = 0x0200;

pub const DANGEROUS_THREAD_ACCESS: u32 = THREAD_TERMINATE
    | THREAD_SUSPEND_RESUME
    | THREAD_SET_CONTEXT
    | THREAD_SET_INFORMATION
    | THREAD_SET_THREAD_TOKEN
    | THREAD_IMPERSONATE
    | THREAD_DIRECT_IMPERSONATION
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_ALL
    | GENERIC_WRITE;

pub fn is_dangerous_thread_access(access: u32) -> bool {
    access & DANGEROUS_THREAD_ACCESS != 0
}

pub fn should_block_open_thread(self_pid: u32, target_pid: u32, access: u32) -> bool {
    target_pid != 0 && target_pid != self_pid && is_dangerous_thread_access(access)
}

/// Windows mandatory integrity level RIDs.


/// Privileged Windows RPC/service named pipes that could be used to escape the box.
pub const BLOCKED_IPC_PIPES: &[&str] = &[
    "svcctl",   // Service Control Manager
    "atsvc",    // Task Scheduler
    "samr",     // Security Account Manager
    "lsarpc",   // Local Security Authority
    "eventlog", // Event Log service
    "winreg",   // Remote Registry
    "srvsvc",   // Server service (shares/sessions)
    "wkssvc",   // Workstation service
    "spoolss",  // Print Spooler RPC
    "netlogon", // Netlogon RPC
    "scerpc",   // Security Configuration Editor
    "ntsvcs",   // Legacy Services pipe
];

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &s[prefix.len()..])
}

/// Returns `true` if `path` refers to the AFD socket device (`\Device\Afd`).
pub fn is_afd_device(path: &str) -> bool {
    let Some(rest) = strip_prefix_ci(path, r"\Device\Afd") else {
        return false;
    };
    rest.is_empty() || rest.starts_with('\\')
}


/// NT device prefixes used for socket and raw network I/O.
const NETWORK_DEVICES: &[&str] = &[
    r"\Device\Afd",
    r"\Device\Tcp",
    r"\Device\Tcp6",
    r"\Device\Udp",
    r"\Device\Udp6",
    r"\Device\RawIp",
    r"\Device\RawIp6",
    r"\Device\NSI",
    r"\Device\Ip",
    r"\Device\Ip6",
    r"\Device\NetBT_Tcpip",
];

/// Returns `true` if `path` refers to a Windows socket or network stack device.
pub fn is_network_device(path: &str) -> bool {
    NETWORK_DEVICES.iter().any(|dev| {
        strip_prefix_ci(path, dev).is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
    })
}

/// Returns `true` if `path` targets a privileged Windows service named pipe
/// (under `\Device\NamedPipe\`, `\??\pipe\`, `\DosDevices\pipe\`, or `\\?\pipe\`).
pub fn is_blocked_ipc_pipe(path: &str) -> bool {
    let Some(mut rest) = [
        r"\Device\NamedPipe\",
        r"\??\pipe\",
        r"\DosDevices\pipe\",
        r"\\?\pipe\",
        r"\GLOBAL??\pipe\",
    ]
    .iter()
    .find_map(|p| strip_prefix_ci(path, p))
    else {
        return false;
    };
    while let Some(t) = strip_prefix_ci(rest, r"Global\") {
        rest = t;
    }
    let name = rest.split('\\').next().unwrap_or("");
    BLOCKED_IPC_PIPES.iter().any(|b| name.eq_ignore_ascii_case(b))
}

/// `DUPLICATE_CLOSE_SOURCE` flag passed to `NtDuplicateObject`.
pub const DUPLICATE_CLOSE_SOURCE: u32 = 0x0001;

/// Returns `true` when `NtDuplicateObject` would close a handle owned by another
/// process or steal a handle from another process into the current process.
pub fn should_block_duplicate_object(
    self_pid: u32,
    source_pid: u32,
    target_pid: u32,
    options: u32,
) -> bool {
    if source_pid == 0 || source_pid == self_pid {
        return false;
    }
    (options & DUPLICATE_CLOSE_SOURCE) != 0 || target_pid == self_pid
}

pub const LOW_INTEGRITY_RID: u32 = 0x1000;
pub const MEDIUM_INTEGRITY_RID: u32 = 0x2000;
pub const HIGH_INTEGRITY_RID: u32 = 0x3000;

/// Human-readable label for a mandatory integrity level RID.
pub fn integrity_name(rid: u32) -> &'static str {
    if rid < LOW_INTEGRITY_RID {
        "untrusted"
    } else if rid < MEDIUM_INTEGRITY_RID {
        "low"
    } else if rid < HIGH_INTEGRITY_RID {
        "medium"
    } else {
        "high"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYNCHRONIZE: u32 = 0x0010_0000;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;

    #[test]
    fn allows_self_and_readonly_access() {
        assert!(!should_block_open_process(100, 100, PROCESS_ALL_ACCESS));
        assert!(!should_block_open_process(100, 0, PROCESS_ALL_ACCESS));
        assert!(!should_block_open_process(100, 200, PROCESS_QUERY_LIMITED_INFORMATION));
        assert!(!should_block_open_process(100, 200, SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION));
    }

    #[test]
    fn blocks_dangerous_access_on_other_processes() {
        assert!(should_block_open_process(100, 200, PROCESS_VM_WRITE));
        assert!(should_block_open_process(100, 200, PROCESS_CREATE_THREAD));
        assert!(should_block_open_process(100, 200, PROCESS_VM_OPERATION));
        assert!(should_block_open_process(100, 200, PROCESS_DUP_HANDLE));
        assert!(should_block_open_process(100, 200, PROCESS_TERMINATE));
        assert!(should_block_open_process(100, 200, PROCESS_ALL_ACCESS));
    }

    #[test]
    fn enforces_thread_access_rules() {
        const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
        assert!(!should_block_open_thread(100, 100, THREAD_SET_CONTEXT));
        assert!(!should_block_open_thread(100, 200, THREAD_QUERY_LIMITED_INFORMATION));
        assert!(should_block_open_thread(100, 200, THREAD_SET_CONTEXT));
        assert!(should_block_open_thread(100, 200, THREAD_SUSPEND_RESUME));
        assert!(should_block_open_thread(100, 200, THREAD_TERMINATE));
    }

    #[test]
    fn names_integrity_levels() {
        assert_eq!(integrity_name(0x0000), "untrusted");
        assert_eq!(integrity_name(LOW_INTEGRITY_RID), "low");
        assert_eq!(integrity_name(MEDIUM_INTEGRITY_RID), "medium");
        assert_eq!(integrity_name(HIGH_INTEGRITY_RID), "high");
    }

    #[test]
    fn checks_boundary_rights_and_integrity_thresholds() {
        const SYNCHRONIZE: u32 = 0x0010_0000;
        assert!(should_block_open_process(10, 20, SYNCHRONIZE | PROCESS_VM_WRITE));
        assert!(should_block_open_process(10, 20, WRITE_DAC));
        assert!(should_block_open_process(10, 20, WRITE_OWNER));
        assert!(should_block_open_process(10, 20, GENERIC_WRITE));
        assert!(should_block_open_thread(10, 20, WRITE_DAC));
        assert!(should_block_open_thread(10, 20, GENERIC_ALL));
        assert!(!should_block_open_thread(10, 10, GENERIC_ALL));

        assert_eq!(integrity_name(LOW_INTEGRITY_RID - 1), "untrusted");
        assert_eq!(integrity_name(MEDIUM_INTEGRITY_RID - 1), "low");
        assert_eq!(integrity_name(HIGH_INTEGRITY_RID - 1), "medium");
        assert_eq!(integrity_name(HIGH_INTEGRITY_RID + 0x1000), "high");
    }

    #[test]
    fn blocks_cross_process_duplicate_object() {
        // Same-process duplication and close-source are always allowed.
        assert!(!should_block_duplicate_object(10, 10, 10, DUPLICATE_CLOSE_SOURCE));
        assert!(!should_block_duplicate_object(10, 0, 10, DUPLICATE_CLOSE_SOURCE));
        // Duplicating our own handle into another process (e.g. pipe handoff) is allowed.
        assert!(!should_block_duplicate_object(10, 10, 20, 0));
        // Closing or stealing handles from an external process is blocked.
        assert!(should_block_duplicate_object(10, 20, 0, DUPLICATE_CLOSE_SOURCE));
        assert!(should_block_duplicate_object(10, 20, 20, DUPLICATE_CLOSE_SOURCE));
        assert!(should_block_duplicate_object(10, 20, 10, 0));
        assert!(!should_block_duplicate_object(10, 20, 30, 0));
    }

    #[test]
    fn blocks_privileged_ipc_pipes() {
        assert!(is_blocked_ipc_pipe(r"\Device\NamedPipe\svcctl"));
        assert!(is_blocked_ipc_pipe(r"\Device\NamedPipe\ATSVC"));
        assert!(is_blocked_ipc_pipe(r"\??\pipe\samr"));
        assert!(is_blocked_ipc_pipe(r"\\?\PIPE\lsarpc"));
        assert!(is_blocked_ipc_pipe(r"\DosDevices\pipe\Global\eventlog"));
        assert!(is_blocked_ipc_pipe(r"\Device\NamedPipe\winreg\sub"));

        assert!(!is_blocked_ipc_pipe(r"\Device\NamedPipe\my_app_pipe"));
        assert!(!is_blocked_ipc_pipe(r"\??\pipe\svcctl_custom"));
        assert!(!is_blocked_ipc_pipe(r"\Device\NamedPipe\chrome.sync.123"));
        assert!(!is_blocked_ipc_pipe(r"\??\C:\svcctl"));
    }

    #[test]
    fn detects_afd_device_paths() {
        assert!(is_afd_device(r"\Device\Afd"));
        assert!(is_afd_device(r"\device\afd\Endpoint"));
        assert!(is_afd_device(r"\DEVICE\AFD\AsyncConnectHlp"));
        assert!(!is_afd_device(r"\Device\AfdOther"));
        assert!(!is_afd_device(r"\??\C:\Device\Afd"));
    }

    #[test]
    fn blocks_extended_admin_pipes_and_keeps_epmapper() {
        for name in ["srvsvc", "wkssvc", "spoolss", "netlogon", "scerpc", "ntsvcs"] {
            assert!(is_blocked_ipc_pipe(&format!(r"\Device\NamedPipe\{name}")));
            assert!(is_blocked_ipc_pipe(&format!(r"\??\pipe\{}", name.to_ascii_uppercase())));
        }
        // Standard RPC endpoint mapper and browser IPC pipes remain allowed.
        assert!(!is_blocked_ipc_pipe(r"\Device\NamedPipe\epmapper"));
        assert!(!is_blocked_ipc_pipe(r"\Device\NamedPipe\mojo.1234.5678.90"));
    }

    #[test]
    fn detects_all_network_devices() {
        for dev in [
            r"\Device\Afd",
            r"\Device\Afd\Endpoint",
            r"\Device\Tcp",
            r"\Device\Tcp6\Sub",
            r"\Device\Udp",
            r"\Device\Udp6",
            r"\Device\RawIp",
            r"\Device\RawIp6",
            r"\Device\NSI",
            r"\Device\Ip",
            r"\Device\Ip6",
            r"\Device\NetBT_Tcpip",
        ] {
            assert!(is_network_device(dev), "expected network device: {dev}");
            assert!(is_network_device(&dev.to_ascii_lowercase()));
        }
        assert!(!is_network_device(r"\Device\AfdOther"));
        assert!(!is_network_device(r"\Device\TcpCustom"));
        assert!(!is_network_device(r"\??\C:\Windows\System32\nsi.dll"));
    }

    #[test]
    fn strip_prefix_ci_handles_unicode_safely() {
        // Multi-byte UTF-8 characters sitting right across ASCII prefix boundaries
        // must never panic.
        assert_eq!(strip_prefix_ci(r"C:\aملف.txt", r"\Device\NamedPipe\"), None);
        assert_eq!(strip_prefix_ci(r"\Device\Afd日本語", r"\Device\Afd"), Some("日本語"));
        assert!(!is_blocked_ipc_pipe(r"\??\C:\aملف.txt"));
        assert!(!is_blocked_ipc_pipe(r"\??\C:\日本語テスト.txt"));
        assert!(!is_network_device(r"\??\C:\aملف.txt"));
        assert!(!is_network_device(r"\Device\日本語"));
        assert!(is_network_device(r"\Device\Afd\日本語"));
        assert!(strip_prefix_ci("ا", "ab").is_none());
        assert!(strip_prefix_ci("日", "ab").is_none());
    }
}
