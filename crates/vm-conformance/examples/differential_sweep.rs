use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use vm_conformance::differential::{run_seed_sweep, SweepConfig};

fn usage(program: &str) {
    eprintln!("Usage: RATTLE_BIN=/path/to/rattle {program} SOURCE_CRATE [SEED_START [SEED_COUNT]]");
}

fn parse_u64(value: Option<OsString>, name: &str) -> Result<u64, String> {
    match value {
        None => Ok(0),
        Some(value) => value
            .to_string_lossy()
            .parse::<u64>()
            .map_err(|error| format!("{name}: {error}")),
    }
}

fn main() -> ExitCode {
    let mut args = env::args_os();
    let program = args
        .next()
        .unwrap_or_else(|| OsString::from("differential_sweep"))
        .to_string_lossy()
        .into_owned();
    let Some(source_crate) = args.next() else {
        usage(&program);
        return ExitCode::from(2);
    };
    let seed_start = match parse_u64(args.next(), "invalid seed start") {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let seed_count = match args.next() {
        None => 2,
        Some(value) => match value.to_string_lossy().parse::<u64>() {
            Ok(value) if value > 0 => value,
            _ => {
                eprintln!("seed count must be a positive integer");
                return ExitCode::from(2);
            }
        },
    };
    if args.next().is_some() {
        usage(&program);
        return ExitCode::from(2);
    }
    let rattle_bin = match env::var_os("RATTLE_BIN") {
        Some(path) => PathBuf::from(path),
        None => {
            eprintln!("RATTLE_BIN must name the built rattle binary");
            return ExitCode::from(2);
        }
    };
    let config = SweepConfig {
        rattle_bin,
        source_crate: PathBuf::from(source_crate),
        seed_start,
        seed_count,
        max_interpreted_steps: None,
        vm_gas_limit: 5_000_000,
    };
    let report = match run_seed_sweep(&config) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    let mut clean = 0usize;
    for seed in &report.seeds {
        let returned = seed.vm.as_ref().and_then(|vm| vm.returned);
        println!(
            "seed {}: divergences={} oracle={:?} vm_returned={returned:?}",
            seed.seed,
            seed.divergences.len(),
            seed.oracle.fault_class
        );
        for divergence in &seed.divergences {
            println!("  {divergence}");
        }
        if seed.divergences.is_empty() {
            clean += 1;
        }
    }
    println!(
        "{} seeds: {clean} clean, {} divergent",
        report.seeds.len(),
        report.seeds.len() - clean
    );
    if report.is_clean() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
