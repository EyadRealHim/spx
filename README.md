# sbx

A small Sandboxie-Plus style tool in Rust: run a Windows program in a box, see what it
changed, keep what you want, delete the rest.

> **Prototype. Not a security boundary. Do not run malware or anything you don't trust.**
> It has been tested on Wine only, never on real Windows.

## Build (on Windows)

Install Rust from https://rustup.rs with the default MSVC toolchain, then:

```
cargo build --release
cargo test --release
```

Keep `sbx.exe` and `sbx_hook.dll` (both in `target\release`) in the same folder.

## First try

In a test folder that holds nothing important:

```
echo original> note.txt
sbx run test cmd
    echo changed> note.txt
    echo hello> new.txt
    dir
    exit
type note.txt          -> original
sbx files test         -> note.txt modified, new.txt new
sbx recover test new.txt
sbx delete test
```

If `sbx files` does not list a change, **assume it went to the real disk**.

## Browsers

A browser that is already running takes over a new launch, outside the box. To prevent this,
`sbx` starts Chrome, Edge, Brave, Vivaldi, Opera, Chromium and Thorium with a separate
profile kept in the box. It has none of your bookmarks or logins, and `sbx delete` throws it
away. Passing your own `--user-data-dir=` turns this off. Firefox must be closed first.

Child processes that Windows already sandboxes (below medium integrity, such as browser
tabs) do not get the DLL, because it gets in the way of the browser's own sandbox. They
cannot write ordinary files, but can write where Windows lets low-integrity programs write,
such as `AppData\LocalLow`, and that is not redirected. `sbx.log` in the box folder says
what happened to each child process.

## What works

- New, changed, deleted and renamed files stay in the box
- Folder listings show the real and box contents merged
- Child processes are boxed too
- Registry changes are refused (reads work)
- Writes to network shares and raw disks are refused

## What gets out of the box

- Programs that make system calls directly, skipping the hooked functions
- Work done by another process on the program's behalf: admin (UAC) prompts, COM,
  services, scheduled tasks, Store apps such as the Windows 11 Notepad, and apps that
  hand off to an already running copy (browsers often do)
- Code that opens another process and injects into it
- Network access, clipboard, screen and keyboard are not restricted at all

## Other limitations

- 64-bit programs only; 32-bit children are blocked
- Programs that need to write the registry may fail
- An `.exe` created inside the box may not start on real Windows
- Short (8.3) paths like `PROGRA~1` are treated as separate from the long path
- Antivirus software may flag the DLL injection
