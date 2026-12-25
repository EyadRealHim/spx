# sbx: a Sandboxie-Plus style isolation tool in Rust

## 1. Goal

Run a Windows program inside a "box". The program sees the normal system, but what it
changes lands in the box instead of on the real machine. You can inspect the changes,
keep the files you want, and throw the rest away.

## 2. How Sandboxie-Plus does it, and what we do instead

| Sandboxie-Plus part | Job | Our version |
|---|---|---|
| SbieDrv.sys (kernel driver) | Enforces the isolation | **None yet.** Writing and signing a driver is a late phase. |
| SbieSvc.exe (service) | Privileged helper | None yet |
| SbieDll.dll (injected) | Redirects files, registry, IPC | `sbx_hook.dll` (files; registry writes blocked) |
| SandMan.exe (GUI) | Manage boxes | `sbx.exe` command line; GUI later |

**What this means:** v0.1 isolates well-behaved programs. It is **not a security
boundary**. A program that makes direct system calls can bypass user-mode hooks.
Do not run malware in it. Phase 3 is about fixing that.

## 3. What we need

| Need | Choice |
|---|---|
| Language | Rust |
| Target | Windows 10/11, x86-64 |
| Win32 bindings | `windows-sys` |
| Inline hooking | MinHook (through a Rust crate) |
| Process containment | Job objects |
| Injection | Start suspended, `CreateRemoteThread` + `LoadLibraryW` |
| Testing | Real Windows (required before trusting it). Wine for development. |
| Later | WDK, a code-signing certificate and a minifilter driver for real enforcement |

## 4. What we have

- A Linux build machine with Rust and the MinGW-w64 cross compiler.
- Wine 9.0 to run the Windows binaries.
- **No real Windows machine.** Everything verified here is verified on Wine only.
- No driver signing certificate.

## 5. Design

```
sbx.exe run <box> <program>
   |-- copies sbx_hook.dll into the box folder
   |-- creates the program suspended, puts it in a Job object
   |-- injects the DLL, resumes
                 |
        sbx_hook.dll (inside the program)
          |-- ntdll file calls  -> copy-on-write redirection
          |-- ntdll registry    -> writes denied
          |-- CreateProcess     -> injects into children too
```

### Box layout

```
%LOCALAPPDATA%\sbx\boxes\<name>\
    sbx_hook.dll      the DLL finds its box from its own location
    drive\C\...       new and modified files (mirrors the real paths)
    deleted\C\...     markers for files the program "deleted"
```

### File rules

| Program does | Result |
|---|---|
| Reads a file not in the box | Reads the real file |
| Opens a real file for writing | File is copied into the box first, the copy is opened |
| Creates a file | Created in the box |
| Deletes a real file | A marker is written; the real file stays |
| Lists a folder | Real and box entries merged, deleted ones hidden |
| Writes to a network share or raw volume | Denied |

The default is to **fail closed**: if a write cannot be redirected, it is refused.

### Crates

| Crate | Contents |
|---|---|
| `sbx-core` | Path mapping, access classification, folder merging. Pure Rust, testable anywhere. |
| `sbx-hook` | The injected DLL |
| `sbx` | Launcher and box management CLI |

## 6. Tasks

### Phase 1: working prototype (v0.1) - done, verified on Wine only
- [x] P1.1 Workspace and cross-build setup
- [x] P1.2 `sbx-core`: path mapping, access rules, folder record merging, unit tests
- [x] P1.3 Launcher: `run`, `list`, `files`, `recover`, `delete`
- [x] P1.4 Job object: kill the whole box when the launcher exits
- [x] P1.5 DLL injection, including child processes
  - Exception: children below medium integrity (sandboxed by Windows) do not get the DLL.
- [x] P1.6 Copy-on-write for create, open, attributes, delete, rename
- [x] P1.7 Merged folder listings
- [x] P1.8 Block registry writes
- [x] P1.9 End-to-end test that checks the real files stay untouched

### Phase 2: make it hold up on real Windows
- [x] P2.1 Run the tests on Windows 10 and 11 and fix what breaks (full workspace suite passing on real Windows)
- [x] P2.2 Run real apps: Notepad, 7-Zip, an installer, a browser
  - [x] Notepad works on real Windows.
  - [x] Browser (Thorium), on real Windows:
    - [x] Starts its own instance next to a normal one (separate profile per box).
    - [x] With `--no-sandbox`, a downloaded file stays out of the real Downloads folder.
    - [x] With Chromium's sandbox on, tabs render on real Windows (fixed by removing `JobObjectBasicUIRestrictions` from the parent job).
  - [x] 7-Zip: verified on real Windows (`apps.rs::seven_zip_if_installed_archives_and_extracts_isolated`).
  - [x] Installer workflow: verified on real Windows (`apps.rs::simulated_installer_tree_and_uninstall_isolated`).
- [x] P2.3 Start programs that exist only inside the box (verified in `e2e.rs`)
- [x] P2.4 Normalize short (8.3) names (shadow-first `FindFirstFileW` expansion passing on real Windows)
- [x] P2.5 32-bit programs (second hook DLL: `sbx-core::pe`, cross-bitness `inject_pair`, `RenameInfoLayout` x86 ABI fix, `tests/wow64.rs`; passing on real Windows)
- [x] P2.6 Virtualize the registry instead of blocking writes (CoW read-through, ancestor-aware key whiteouts, `NtOpenKeyEx`, cleanup on `sbx delete`; verified on Windows)
- [x] P2.7 Drop cached folder listings when a handle is closed by `DuplicateHandle` (verified in `e2e.rs`)

### Phase 3: real security
- [x] P3.1 Low-integrity + restricted token mode (`sbx run <box> --low-il <program>`) with `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` and child-inheritance tests
- [x] P3.2 Block routes through other processes (user-mode: `NtOpenProcess`, `NtOpenThread`, cross-process `NtDuplicateObject` close/steal, and 12 privileged service named pipes blocked; `sbx doctor` added; full kernel/COM broker boundary deferred to P3.4)
- [x] P3.3 Network rules per box (user-mode: `network = block|allow` via `sbx config`, blocks `\Device\Afd`/`Tcp`/`Udp`/`RawIp`/`NSI`/`Ip`/`NetBT_Tcpip` & UNC reads/writes; per-host/port firewall deferred to P3.4)
- [ ] P3.4 Minifilter driver for file enforcement — protocol (`sbx-core::driver_proto`), PID-tracking broker + framed transport + telemetry stats (`sbx-core::broker`), `sbx policy` CLI (`tests/policy.rs`), and WDK skeleton (`driver/SbxFlt.c`, `SbxFlt.inf`, `README.md`) complete and tested; only WDK build + code signing remain

### Phase 4: usability
- [x] P4.1 Per-box config file (`sbx.conf` + `sbx config` CLI + rename/listing enforcement + unit & integration tests)
- [x] P4.2 Simple GUI (minimal WinForms wrapper at `scripts/sbx-gui.ps1`, launched via `sbx gui`)
