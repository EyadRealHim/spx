# sbx

A Sandboxie-Plus style isolation tool in Rust: run a Windows program in a box, see what it
changed, keep what you want, and throw the rest away.

> **Not yet a full kernel security boundary.** User-mode hooks plus optional `--low-il`
> restricted tokens block common escape paths, and the full workspace suite is verified on
> real Windows, but a program that makes direct syscalls can still bypass user-mode hooks
> until a minifilter driver (`P3.4`) is added.

## Build and test (on Windows)

Install Rust from https://rustup.rs with the default MSVC toolchain, then:

```powershell
cargo build --release --workspace
cargo test --release --workspace -- --nocapture
```

Keep `sbx.exe` and `sbx_hook.dll` (both in `target\release`) in the same folder.

## Commands

```powershell
sbx run <box> [--low-il] <program> [args...]
sbx list
sbx status <box>
sbx files <box>
sbx recover <box> <file> [dest] [--force]
sbx config <box>
sbx config <box> block <path>
sbx config <box> passthrough <path>
sbx config <box> network block|allow
sbx config <box> remove <kind> <path>
sbx config <box> clear
sbx logs <box>
sbx doctor
sbx gui
sbx delete <box>
```

Boxes are kept in `%LOCALAPPDATA%\sbx\boxes` (override with `SBX_HOME`).

## What works

- Copy-on-write file redirection for create, open, append, truncate, delete, and rename
- Merged folder listings with deleted entries and `block`-ruled paths hidden
- Short (8.3) name normalization and box-only executables
- Per-box registry virtualization (copy-on-write under `HKCU\Software\sbx\boxes\<name>`, ancestor-aware key whiteouts, cleanup on `sbx delete`)
- Per-box `sbx.conf` rules (`block`, `passthrough`, `network = block|allow`)
- Optional `--low-il` Low Integrity token mode (with hook DLL still active for config/network/IPC enforcement)
- Cross-process hardening (`NtOpenProcess`, `NtOpenThread`, cross-process `NtDuplicateObject` close/steal, privileged Windows service named pipes)
- Child processes are boxed automatically via Job objects and DLL injection

## Remaining limitations

- 64-bit programs only (`P2.5` 32-bit hook DLL not built yet)
- No kernel minifilter driver yet (`P3.4`), so direct syscalls can bypass user-mode hooks
- Full COM / out-of-process broker isolation requires kernel/broker support
- GUI is a minimal WinForms wrapper (`scripts\sbx-gui.ps1` / `sbx gui`)
- Antivirus software may flag DLL injection
