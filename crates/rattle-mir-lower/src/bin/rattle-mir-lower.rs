#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::panic, clippy::unwrap_used, clippy::expect_used)
)]
#![cfg_attr(test, allow(clippy::panic, clippy::unwrap_used, clippy::expect_used))]

//! Standalone CLI for `rattle-mir-lower`: decodes a packed Rattle `MirFile`
//! (or `bodies` export file), lowers it to `.rvm` bytecode, and writes the
//! resulting container bytes to `-o <output.rvm>`.

use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "Usage: rattle-mir-lower <input> -o <output.rvm>\n\
\n\
Decode a packed Rattle MirFile (or bodies export) and lower it to .rvm bytecode.\n\
\n\
Options:\n\
  -o, --output <path>  Write lowered .rvm bytecode to <path>\n\
  -h, --help           Print this help message\n";

enum CliAction {
    Help,
    Lower { input: PathBuf, output: PathBuf },
}

fn parse_args<I>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut iter = args.into_iter().skip(1);
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;

    while let Some(arg) = iter.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(CliAction::Help);
        }
        if arg == "-o" || arg == "--output" {
            let path = iter
                .next()
                .ok_or_else(|| "missing path after -o/--output".to_string())?;
            if output.replace(PathBuf::from(path)).is_some() {
                return Err("duplicate -o/--output option".to_string());
            }
            continue;
        }
        if let Some(s) = arg.to_str() {
            if s.starts_with('-') {
                return Err(format!("unknown option: {s}"));
            }
        }
        if input.replace(PathBuf::from(arg)).is_some() {
            return Err("unexpected extra positional argument".to_string());
        }
    }

    let input = input.ok_or_else(|| "missing <input> path".to_string())?;
    let output = output.ok_or_else(|| "missing required -o <output.rvm>".to_string())?;
    Ok(CliAction::Lower { input, output })
}

fn run() -> Result<(), String> {
    match parse_args(std::env::args_os())? {
        CliAction::Help => {
            print!("{USAGE}");
            Ok(())
        }
        CliAction::Lower { input, output } => {
            let bytes = fs::read(&input)
                .map_err(|err| format!("failed to read {}: {err}", input.display()))?;
            let lowered = rattle_mir_lower::lower_file(&bytes)
                .map_err(|err| format!("failed to lower {}: {err}", input.display()))?;
            let rvm = lowered.encode();
            fs::write(&output, &rvm)
                .map_err(|err| format!("failed to write {}: {err}", output.display()))?;
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}
