# sbx Baseline (M0.2)

Status: **Pending Windows verification** (this file was scaffolded in a Linux environment without `rustc`, `cargo`, or Windows).

## Patches applied (M0.1)

Applied in order:
1. `security-review-fixes.patch` (`a5e085b`)
2. `fix-com-and-device-aliases.patch` (`84b793c`)
3. `close-path-bypasses.patch` (`736503e`) — **not yet compiled on Windows**

## Commands to run on Windows

```powershell
# Toolchain
rustc --version
cargo --version

# Format & lint
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Build x64 + x86
cargo build --release --workspace
cargo build --release -p sbx-hook --target i686-pc-windows-msvc
Copy-Item target\i686-pc-windows-msvc\release\sbx_hook.dll target\release\sbx_hook32.dll -Force

# Test
cargo test --release --workspace -- --nocapture
```

## Results

| Check | Result | Notes |
| --- | --- | --- |
| `cargo fmt --all -- --check` | PENDING | |
| `cargo clippy --workspace --all-targets -- -D warnings` | PENDING | |
| Build x64 (`release`) | PENDING | |
| Build x86 `sbx_hook32.dll` (`release`) | PENDING | |
| Unit tests (`sbx-core`, `sbx`) | PENDING | |
| `tests/advanced.rs` | PENDING | |
| `tests/apps.rs` | PENDING | |
| `tests/e2e.rs` | PENDING | |
| `tests/gaps.rs` | PENDING | |
| `tests/policy.rs` | PENDING | |
| `tests/resilience.rs` | PENDING | |
| `tests/wow64.rs` | PENDING | |
| Chromium smoke check (M0.4: tabs, video, downloads) | PENDING | |
