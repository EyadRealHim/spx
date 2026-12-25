# SbxFlt (P3.4 Minifilter Skeleton)

`SbxFlt.c` is the kernel-mode file-enforcement skeleton for `sbx`. It speaks the
exact binary protocol defined and unit-tested in `crates/sbx-core/src/driver_proto.rs`
over the `\SbxFltPort` filter communication port.

## Prerequisites

- Visual Studio 2022 with **Desktop development with C++**
- Windows Driver Kit (WDK) matching your Windows SDK version
- A dedicated test VM with test-signing enabled (do **not** test unsigned/new drivers on your main machine):

```powershell
bcdedit /set testsigning on
# Reboot the test VM
```

## Build & Load (in a WDK Developer Command Prompt)

1. Compile `SbxFlt.c` as a KMDF/WDM File System Minifilter project linking `fltMgr.lib` (x64 Release).
2. Test-sign `SbxFlt.sys` and generate `SbxFlt.cat` (`Inf2Cat` + `signtool`).
3. Install and start inside the test VM:

```powershell
pnputil /add-driver SbxFlt.inf /install
fltmc load SbxFlt
fltmc filters
```

4. Unload and clean up:

```powershell
fltmc unload SbxFlt
pnputil /delete-driver SbxFlt.inf /uninstall
```

## Before production use

- Track sandboxed PIDs in kernel mode (via `PsSetCreateProcessNotifyRoutineEx`) instead of forwarding all user-mode I/O.
- Switch the `FltSendMessage` timeout/error fallback from fail-open to `STATUS_ACCESS_DENIED` (fail-closed) once the user-mode broker daemon is connected.
- Request an official minifilter altitude from Microsoft to replace the placeholder `370030` in `SbxFlt.inf`.
- Obtain an EV code-signing certificate and pass HLK attestation signing.
