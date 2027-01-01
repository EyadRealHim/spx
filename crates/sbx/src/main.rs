//! `sbx`: create boxes, run programs in them, inspect and recover their files.

mod boxes;
#[cfg(windows)]
mod run;

use std::process::ExitCode;

const USAGE: &str = "\
sbx - run programs in a box (prototype: not a security boundary)

  sbx run <box> [--low-il] <program> [args...]
                                        run a program in a box (--low-il: Low Integrity token)
  sbx list                              list boxes
  sbx status <box>                      show box summary (changes, rules, registry)
  sbx doctor                            show environment and active protections
  sbx gui                               launch the minimal desktop GUI (Windows)
  sbx files <box>                       show what a box changed
  sbx recover <box> <file> [dest] [--force]
                                        copy a file out of a box
  sbx config <box>                      show per-box rules (sbx.conf)
  sbx config <box> block <path>         block reads and writes under a path
  sbx config <box> passthrough <path>   bypass the box for a path
  sbx config <box> network block|allow  block or allow sockets/UNC access
  sbx config <box> remove <kind> <path> remove a single block/passthrough rule
  sbx config <box> clear                remove all per-box rules
  sbx policy <box> <path> [op]          dry-run policy check (op: read|write|delete|setinfo)
  sbx logs <box>                        show sbx.log from a box
  sbx delete <box>                      throw a box away

Boxes are kept in %LOCALAPPDATA%\\sbx\\boxes (override with SBX_HOME).";

fn command(args: Vec<String>) -> Result<ExitCode, String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["run", name, "--low-il", program, rest @ ..] => run_program(name, program, rest, true),
        ["run", name, program, rest @ ..] => run_program(name, program, rest, false),
        ["list"] => boxes::list().map(|()| ExitCode::SUCCESS),
        ["status", name] => boxes::status(name).map(|()| ExitCode::SUCCESS),
        ["doctor"] => boxes::doctor().map(|()| ExitCode::SUCCESS),
        ["gui"] => boxes::gui().map(|()| ExitCode::SUCCESS),
        ["files", name] => boxes::files(name).map(|()| ExitCode::SUCCESS),
        ["recover", name, file, rest @ ..] => {
            let force = rest.contains(&"--force");
            let dest: Vec<&str> = rest.iter().copied().filter(|a| *a != "--force").collect();
            if dest.len() > 1 {
                return Err(USAGE.into());
            }
            boxes::recover(name, file, dest.first().copied(), force).map(|()| ExitCode::SUCCESS)
        }
        ["config", name] => boxes::config_show(name).map(|()| ExitCode::SUCCESS),
        ["config", name, "remove", kind, path] => {
            boxes::config_remove(name, kind, path).map(|()| ExitCode::SUCCESS)
        }
        ["config", name, "clear"] => boxes::config_clear(name).map(|()| ExitCode::SUCCESS),
        ["policy", name, path] => boxes::policy(name, path, "read").map(|()| ExitCode::SUCCESS),
        ["policy", name, path, op] => boxes::policy(name, path, op).map(|()| ExitCode::SUCCESS),
        ["logs", name] => boxes::logs(name).map(|()| ExitCode::SUCCESS),
        ["config", name, kind, path] => boxes::config_add(name, kind, path).map(|()| ExitCode::SUCCESS),
        ["delete", name] => boxes::delete(name).map(|()| ExitCode::SUCCESS),
        _ => Err(USAGE.into()),
    }
}

#[cfg(windows)]
fn run_program(name: &str, program: &str, args: &[&str], low_il: bool) -> Result<ExitCode, String> {
    let root = boxes::create(name)?;
    let code = run::run(&root, program, args, low_il)?;
    // Exit codes above 255 (crashes) must not look like success.
    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
}

#[cfg(not(windows))]
fn run_program(_: &str, _: &str, _: &[&str], _: bool) -> Result<ExitCode, String> {
    Err("programs can only be sandboxed on Windows".into())
}

fn main() -> ExitCode {
    command(std::env::args().skip(1).collect()).unwrap_or_else(|e| {
        eprintln!("{e}");
        ExitCode::from(2)
    })
}
