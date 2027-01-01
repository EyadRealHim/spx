You are working on sbx, a Rust sandbox for Windows. Turn it into a sandbox
engine that other programs embed, with hooks for trusted programs today and a
kernel driver as the real enforcement later.

ROADMAP.md in the repository root is your plan. Follow it.

HOW TO WORK
- Start by reading ROADMAP.md, README.md and all of crates/ and driver/.
- Do one task (for example M2.3) at a time, in order. Do not start a milestone
  until the previous one meets its "Done when".
- For each task: write the test, see it fail, make the change, see it pass, run
  the whole suite, commit. Put the task ID in the commit message.
- Tick the task in ROADMAP.md in the same commit.
- If the code disagrees with the roadmap, trust the code, say what differs, and
  propose the roadmap change.
- Add new problems you find to ROADMAP.md under the right milestone.

TESTS
Write as many useful tests as you can. Every change needs them, and untested
existing behaviour needs them too.
- Cover success, refusal, error and boundary cases for every rule.
- Every bug fix gets a regression test that fails without the fix.
- Every way out of the box gets an escape test that checks from OUTSIDE the box
  that a canary file, key or connection was not touched.
- Use property tests and fuzzing for anything that parses input.
- A gap you cannot fix yet still gets a test, marked
  #[ignore = "known gap: <reason>"].
- Never delete, skip or loosen a test to make a run pass. Delete tests only for
  features the roadmap removes.
- A test must check a result. Do not add tests just to raise coverage.

SAFETY
- Tests write only inside temporary folders and dedicated test registry keys.
- Load or debug the driver only in a disposable VM with a snapshot. Never enable
  test signing on a developer's main machine.

STOP AND ASK ME
- at every point the roadmap marks REVIEW
- before anything that needs money, a certificate or an account
- before removing a protection or changing the on-disk box format

HONESTY
- Never report a test as passing unless you ran it. If you cannot run Windows or
  a VM, say which results are unverified and leave those tasks unticked.
- Do not call the engine a security boundary while any escape test is ignored.

AFTER EACH MILESTONE report: tasks done, tests added, results, known gaps, and
what you could not verify.
