# sbx roadmap

Goal: a sandbox engine where a program sees the normal system, its changes land
in a box, and enforcement does not depend on the program cooperating.

## M0. Baseline

- [ ] **M0.1 Apply pending patches**, in this order: `security-review-fixes.patch`,
      `fix-com-and-device-aliases.patch`, `close-path-bypasses.patch`.
      The last one has never been compiled. Skip any already applied.
- [ ] **M0.2 Record the starting state.** Build x64 and x86, run all tests on
      Windows, write the results to `docs/baseline.md`.
- [ ] **M0.3 Continuous integration** on a Windows runner: fmt, clippy, build
      x64 and x86, all user-mode tests.
- [ ] **M0.4 Check a real browser** (Chromium): tabs, video, downloads. The
      restricted-token fix may have broken its child processes.

Done when: CI is green and the baseline is written down.

## M1. Test foundation

- [ ] **M1.1 Canary harness.** One helper that creates host files, keys and a
      local listener, runs a probe in a box, and checks the host is unchanged.
- [ ] **M1.2 Unit tests** for every branch of `classify`, `BoxLayout`, config
      parsing, registry layout, access rules and folder merging.
- [ ] **M1.3 Property tests** (proptest). Examples: no input panics; a shadow
      path stays inside the box; `block` always beats `passthrough`.
- [ ] **M1.4 Fuzz targets** (cargo-fuzz) for `classify`, config, PE parsing,
      directory records and `driver_proto` decoding.
- [ ] **M1.5 Path cases:** Arabic and Japanese names, long paths, 8.3 names,
      alternate data streams, trailing dots and spaces, `COM10`.
- [ ] **M1.6 Escape suite**, one test each: restricted-token child; Low Integrity
      and AppContainer children; direct system calls; `\\?\BootPartition`;
      `\Device\BootDevice`; open relative to an object directory; junctions and
      hard links; transacted registry; Task Scheduler, WMI and COM.
- [ ] **M1.7 Coverage report** (cargo-llvm-cov) in CI. Record the number and do
      not let it drop.

Done when: every known gap has a passing test or an ignored test with a reason.

## M2. Engine

- [ ] **M2.1 Crates:** `sbx-core` (pure rules), `sbx-hook` (DLL), `sbx-engine`
      (new), `sbx-cli` (thin), `sbx-broker` (driver side, experimental).
- [ ] **M2.2 API.** REVIEW the signatures before implementing.

      Engine::new(boxes_dir, HookDlls { x64, x86 })
      engine.create(name, Policy) / open(name) / list()
      box.spawn(Command) -> Session
      session.wait() / kill()
      box.changes() / recover(path, dest, overwrite) / delete()

- [ ] **M2.3 Typed errors and events.** No printing, no `process::exit`, no
      configuration from environment variables.
- [ ] **M2.4 DLL paths from the caller.** Check their architecture at startup.
- [ ] **M2.5 Fail closed.** Any failed setup step terminates the suspended
      process. Test each step by making it fail.
- [ ] **M2.6 Handle inheritance.** Pass only handles the caller lists
      (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`).
- [ ] **M2.7 Safe delete.** Refuse while a session is running, including one
      started by another process.
- [ ] **M2.8 Browser handoff protection** stays in the engine, on by default,
      reported as an event. The caller may turn it off explicitly.
- [ ] **M2.9 Move the CLI** onto the public API: run, changes, recover, list,
      config, delete.
- [ ] **M2.10 Remove** the GUI script and `gui`, `policy`, `doctor`,
      `implemenation.md`. Keep `driver/`, `driver_proto.rs` and `broker.rs`.
- [ ] **M2.11 README:** API example, build steps, known gaps.

Keep the `sbx.conf` format and box layout.
Done when: the CLI uses only the public API and no test is lost.

## M3. Harden the hooks

- [ ] **M3.1 `--low-il` copy-on-write.** Test that a write lands in the box. If it
      fails, propose how to label the box. REVIEW, since it widens who can write.
- [ ] **M3.2 Transacted registry calls:** redirect or refuse them.
- [ ] **M3.3 Low Integrity and AppContainer children** skip hooks, so `block`
      and network rules miss them. Propose a fix. REVIEW.
- [ ] **M3.4 Log refusals** as events, so a broken program can be diagnosed.
- [ ] **M3.5 Check the device allow-list** against console, pipe, network and
      browser programs.

Done when: remaining hook gaps are only those that user-mode hooks cannot close.

## M4. Driver design (no kernel code yet)

- [ ] **M4.1 Design document.** The broker registers boxed processes and their
      rules with the driver. The driver decides by itself and asks the broker
      only to copy a file into the box. REVIEW.
- [ ] **M4.2 Protocol v2:** register box, add or remove process, copy request,
      events. Reject unknown versions and bad lengths.
- [ ] **M4.3 Decision logic** written so it also compiles in user mode.
- [ ] **M4.4 Shared test vectors:** one file of path, access, rules and expected
      answer, run against both the Rust and the C logic in CI.

Done when: the design is approved and both implementations pass every vector.

## M5. Driver file guard (VM only)

- [ ] **M5.1 Test VM** with snapshot, scripted build, sign, load and unload, and
      Driver Verifier enabled.
- [ ] **M5.2 Track processes** in the kernel, including children
      (`PsSetCreateProcessNotifyRoutineEx`). Identify each request by the
      requesting process.
- [ ] **M5.3 Ignore unboxed processes.** Test that the machine works normally.
- [ ] **M5.4 Translate `\Device\HarddiskVolume...` paths** before applying rules.
- [ ] **M5.5 Refuse writes** outside the box. Paths of any length.
- [ ] **M5.6 Copy-on-write:** copy first, then redirect. Cover create, append,
      rename, delete and folder listing.
- [ ] **M5.7 Fail closed** for boxed processes on timeout, bad reply or a broker
      crash. Test each.
- [ ] **M5.8 Stress tests:** many processes, load and unload, low memory.

Done when: the direct-system-call file escape test passes with no crash under
Driver Verifier.

## M6. Other routes

- [ ] **M6.1 Registry** (`CmRegisterCallbackEx`).
- [ ] **M6.2 Network** (Windows Filtering Platform).
- [ ] **M6.3 Process and thread handles** (`ObRegisterCallbacks`).
- [ ] **M6.4 Services acting for a program** (Task Scheduler, WMI, COM):
      restrict the process token. A file driver alone does not close this. REVIEW.

Done when: every escape test from M1.6 runs and passes.

## M7. Release (needs a person)

- [ ] **M7.1 Signing plan:** certificate, Microsoft hardware program, official
      filter altitude. Check the current requirements first. REVIEW.
- [ ] **M7.2 Compatibility tests** and certification.
- [ ] **M7.3 Installer, upgrade and uninstall** tests on a clean machine.
- [ ] **M7.4 Independent security review.**

Done when: the signed driver loads on a normal PC and the review findings are
fixed.
