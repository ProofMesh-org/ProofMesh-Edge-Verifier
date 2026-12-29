#![forbid(unsafe_code)]
//! Relay for the shadow run, see `pmev_server::shadow`.

use pmev_server::shadow::{self, Gate, Report, ShadowConfig};
use serde_json::json;
use std::path::Path;
use std::process::ExitCode;
use tokio::sync::watch;

const USAGE: &str = "usage: pmev-shadow serve | report <state directory> [minimum compared jobs] [--strict] [--min-effective N] [--min-coverage PERCENT] [--json]";

struct ReportArgs {
    directory: String,
    minimum_compared: u64,
    strict: bool,
    minimum_effective: Option<u64>,
    minimum_coverage: Option<u8>,
    json: bool,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    let Some((command, rest)) = args.split_first() else {
        return usage();
    };
    match (*command, rest) {
        ("serve", []) => match serve() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("pmev-shadow: {error}");
                ExitCode::FAILURE
            }
        },
        ("report", rest) => match parse_report_args(rest) {
            Ok(args) => report(args),
            Err(_) => usage(),
        },
        _ => usage(),
    }
}

fn parse_report_args(args: &[&str]) -> Result<ReportArgs, ()> {
    let mut directory = None;
    let mut minimum_compared = None;
    let mut strict = false;
    let mut minimum_effective = None;
    let mut minimum_coverage = None;
    let mut json = false;
    let mut index = 0;
    while index < args.len() {
        match args[index] {
            "--strict" => strict = true,
            "--json" => json = true,
            "--min-effective" => {
                index += 1;
                minimum_effective = Some(args.get(index).ok_or(())?.parse().map_err(|_| ())?);
            }
            "--min-coverage" => {
                index += 1;
                let value: u8 = args.get(index).ok_or(())?.parse().map_err(|_| ())?;
                if value > 100 {
                    return Err(());
                }
                minimum_coverage = Some(value);
            }
            value if value.starts_with('-') => return Err(()),
            value if directory.is_none() => directory = Some(value.to_owned()),
            value if minimum_compared.is_none() => {
                minimum_compared = Some(value.parse().map_err(|_| ())?)
            }
            _ => return Err(()),
        }
        index += 1;
    }
    Ok(ReportArgs {
        directory: directory.ok_or(())?,
        minimum_compared: minimum_compared.unwrap_or(1_000),
        strict,
        minimum_effective,
        minimum_coverage,
        json,
    })
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn serve() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .init();
    let config = ShadowConfig::from_env()?;
    let worker_threads = std::thread::available_parallelism()
        .map_or(2, |n| n.get())
        .clamp(2, 8);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let (stop, shutdown) = watch::channel(false);
        let signal = pmev_server::shutdown_signal()?;
        let server = shadow::start(config, shutdown).await?;
        tokio::spawn(async move {
            signal.await;
            let _ = stop.send(true);
        });
        server.wait().await;
        Ok(())
    })
}

/// Exit code 0 means the selected gate passed. Exit code 1 means a divergence,
/// 3 means too few diagnostic comparisons, 4 means a strict threshold failed,
/// and 2 means that the journal could not be read or arguments were invalid.
fn report(args: ReportArgs) -> ExitCode {
    let report = match Report::read(Path::new(&args.directory)) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("pmev-shadow: cannot read the journal: {error}");
            return ExitCode::from(2);
        }
    };
    let strict_mode = args.strict
        || args.json
        || args.minimum_effective.is_some()
        || args.minimum_coverage.is_some();
    if !strict_mode {
        print_diagnostic(&report);
        return legacy_exit(&report, args.minimum_compared);
    }

    let minimum_effective = args
        .minimum_effective
        .unwrap_or(args.minimum_compared.max(1));
    let minimum_coverage = args.minimum_coverage.unwrap_or(100);
    let summary = report.strict_summary();
    let reason = report.strict_gate(args.minimum_compared, minimum_effective, minimum_coverage);
    let exit_code = reason.exit_code();
    if args.json {
        println!(
            "{}",
            json!({
                "mode": "strict",
                "directory": args.directory,
                "tallies": report.tallies.iter().map(|tally| json!({
                    "scope": tally.scope,
                    "class": tally.class,
                    "kind": tally.kind,
                    "count": tally.count,
                })).collect::<Vec<_>>(),
                "total_compared": summary.total_compared,
                "effective_same_verdicts": summary.effective_same_verdicts,
                "effective_same_passed": summary.effective_same_passed,
                "effective_same_rejected": summary.effective_same_rejected,
                "common_faults": summary.common_faults,
                "single_sided_no_verdict": summary.single_sided_no_verdict,
                "different_faults": summary.different_faults,
                "job_divergences": summary.job_divergences,
                "submission_divergences": summary.submission_divergences,
                "divergences": summary.divergences,
                "classified_compared": summary.classified_compared,
                "missing": summary.missing,
                "incomplete": summary.incomplete,
                "unknown": summary.unknown,
                "coverage": {
                    "numerator": summary.coverage_numerator,
                    "denominator": summary.coverage_denominator,
                    "percent": summary.coverage_percent,
                },
                "gate": {
                    "passed": reason == pmev_server::shadow::StrictGateReason::Passed,
                    "reason": reason.as_str(),
                    "minimum_compared": args.minimum_compared,
                    "minimum_effective": minimum_effective,
                    "minimum_coverage_percent": minimum_coverage,
                    "exit_code": exit_code,
                },
            })
        );
    } else {
        print_diagnostic(&report);
        println!(
            "strict compared {} jobs; effective same verdicts {} (passed {}, rejected {}); classified {}",
            summary.total_compared,
            summary.effective_same_verdicts,
            summary.effective_same_passed,
            summary.effective_same_rejected,
            summary.classified_compared
        );
        println!(
            "strict coverage {}/{} ({:.2}%); missing {}, incomplete {}, unknown {}, common faults {}, single-sided no-verdict {}, different faults {}, job divergences {}, submission divergences {}",
            summary.coverage_numerator,
            summary.coverage_denominator,
            summary.coverage_percent,
            summary.missing,
            summary.incomplete,
            summary.unknown,
            summary.common_faults,
            summary.single_sided_no_verdict,
            summary.different_faults,
            summary.job_divergences,
            summary.submission_divergences
        );
        println!("strict gate: {}", reason.as_str());
    }
    ExitCode::from(exit_code)
}

fn print_diagnostic(report: &Report) {
    for tally in &report.tallies {
        println!(
            "{:<11} {:<13} {:<26} {}",
            tally.scope, tally.class, tally.kind, tally.count
        );
    }
    for found in &report.divergences {
        println!(
            "divergence {} {} {}: previous={} new={}",
            found.lane, found.request_id, found.kind, found.primary, found.candidate
        );
    }
    println!(
        "compared {} jobs; {} without comparison, {} of them never recorded",
        report.compared(),
        report.not_compared(),
        report.lost
    );
}

fn legacy_exit(report: &Report, minimum: u64) -> ExitCode {
    match report.gate(minimum) {
        Gate::Passed => {
            println!("gate: passed");
            ExitCode::SUCCESS
        }
        Gate::Diverged => {
            println!("gate: failed");
            ExitCode::FAILURE
        }
        Gate::Insufficient => {
            println!("gate: fewer than {minimum} jobs compared");
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_options_keep_legacy_positionals_and_parse_strict_thresholds() {
        let args = parse_report_args(&[
            "state",
            "250",
            "--strict",
            "--min-effective",
            "25",
            "--min-coverage",
            "90",
            "--json",
        ])
        .unwrap();
        assert_eq!(args.directory, "state");
        assert_eq!(args.minimum_compared, 250);
        assert!(args.strict && args.json);
        assert_eq!(args.minimum_effective, Some(25));
        assert_eq!(args.minimum_coverage, Some(90));
    }

    #[test]
    fn report_options_reject_invalid_thresholds() {
        assert!(parse_report_args(&["state", "--min-coverage", "101"]).is_err());
        assert!(parse_report_args(&["state", "--min-effective", "nope"]).is_err());
        assert!(parse_report_args(&["state", "--unknown"]).is_err());
    }
}
