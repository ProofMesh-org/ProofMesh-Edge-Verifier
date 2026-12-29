#![forbid(unsafe_code)]
//! Relay for the shadow run, see pmev_server::shadow.

use pmev_server::shadow::{self, Gate, Report, ShadowConfig, StrictGate};
use serde_json::json;
use std::path::Path;
use std::process::ExitCode;
use tokio::sync::watch;

const USAGE: &str = "usage: pmev-shadow serve | report <state directory> [minimum compared jobs] [--json] | report <state directory> --strict [--min-agreements N] [--min-coverage PCT] [--json] (strict defaults: 1000 agreements, 100% coverage)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportMode {
    Legacy {
        minimum_compared: u64,
    },
    Strict {
        minimum_agreements: u64,
        minimum_coverage_bps: u16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReportOptions {
    mode: ReportMode,
    json: bool,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve"] => match serve() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("pmev-shadow: {error}");
                ExitCode::FAILURE
            }
        },
        ["report", dir, ref rest @ ..] => match parse_report_options(rest) {
            Some(options) => report(Path::new(dir), options),
            None => usage(),
        },
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn parse_report_options(args: &[&str]) -> Option<ReportOptions> {
    let mut strict = false;
    let mut json = false;
    let mut positional_minimum = None;
    let mut minimum_agreements = None;
    let mut minimum_coverage_bps = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--strict" if !strict => strict = true,
            "--json" if !json => json = true,
            "--min-agreements" if minimum_agreements.is_none() && i + 1 < args.len() => {
                i += 1;
                let minimum = args[i].parse::<u64>().ok()?;
                if minimum == 0 {
                    return None;
                }
                minimum_agreements = Some(minimum);
            }
            "--min-coverage" if minimum_coverage_bps.is_none() && i + 1 < args.len() => {
                i += 1;
                minimum_coverage_bps = Some(parse_coverage(args[i])?);
            }
            value if !value.starts_with('-') && positional_minimum.is_none() => {
                positional_minimum = Some(value.parse::<u64>().ok()?);
            }
            _ => return None,
        }
        i += 1;
    }

    if strict {
        if positional_minimum.is_some() {
            return None;
        }
        Some(ReportOptions {
            mode: ReportMode::Strict {
                minimum_agreements: minimum_agreements.unwrap_or(1_000),
                minimum_coverage_bps: minimum_coverage_bps.unwrap_or(10_000),
            },
            json,
        })
    } else if minimum_agreements.is_some() || minimum_coverage_bps.is_some() {
        None
    } else {
        Some(ReportOptions {
            mode: ReportMode::Legacy {
                minimum_compared: positional_minimum.unwrap_or(1_000),
            },
            json,
        })
    }
}

fn parse_coverage(value: &str) -> Option<u16> {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if whole.is_empty()
        || fraction.len() > 2
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let whole = whole.parse::<u16>().ok()?;
    if whole > 100 {
        return None;
    }
    let fraction = match fraction.len() {
        0 => 0,
        1 => fraction.parse::<u16>().ok()? * 10,
        2 => fraction.parse::<u16>().ok()?,
        _ => return None,
    };
    if whole == 100 && fraction > 0 {
        return None;
    }
    Some(whole * 100 + fraction)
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

/// Exit code 0: passed; 1: divergence; 3: too few agreements/comparisons;
/// 4: insufficient coverage or a lost observation; 2: invalid arguments or no report.
fn report(dir: &Path, options: ReportOptions) -> ExitCode {
    let report = match Report::read(dir) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("pmev-shadow: cannot read the journal: {error}");
            return ExitCode::from(2);
        }
    };

    if options.json {
        return report_json(&report, options);
    }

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

    match options.mode {
        ReportMode::Legacy { minimum_compared } => {
            println!(
                "compared {} jobs; {} without comparison, {} of them never recorded",
                report.compared(),
                report.not_compared(),
                report.lost
            );
            match report.gate(minimum_compared) {
                Gate::Passed => {
                    println!("gate: passed");
                    ExitCode::SUCCESS
                }
                Gate::Diverged => {
                    println!("gate: failed");
                    ExitCode::FAILURE
                }
                Gate::Insufficient => {
                    println!("gate: fewer than {minimum_compared} jobs compared");
                    ExitCode::from(3)
                }
            }
        }
        ReportMode::Strict {
            minimum_agreements,
            minimum_coverage_bps,
        } => {
            let coverage_bps = report.coverage_basis_points();
            println!(
                "compared {} jobs (legacy); effective coverage: {} / {} jobs ({:.2}%); {} same decisive verdicts; {} common undecided; {} different undecided; {} one-sided undecided; {} pending; {} inconclusive; {} missing verdicts; {} unknown matches; {} unknown-history submissions; {} lost observations",
                report.compared(),
                report.jobs.decisive_pairs,
                report.jobs.total_jobs,
                f64::from(coverage_bps) / 100.0,
                report.jobs.effective_agreements,
                report.jobs.common_undecided_pairs,
                report.jobs.different_undecided_pairs,
                report.jobs.one_sided_undecided_jobs,
                report.jobs.pending_jobs,
                report.jobs.inconclusive_jobs,
                report.jobs.missing_verdict_jobs,
                report.jobs.unknown_match_jobs,
                report.unknown_history_submissions,
                report.lost
            );
            match report.strict_gate(minimum_agreements, minimum_coverage_bps) {
                StrictGate::Passed => {
                    println!(
                        "strict gate: passed (minimum {} same decisive verdicts, coverage at least {:.2}%)",
                        minimum_agreements,
                        f64::from(minimum_coverage_bps) / 100.0
                    );
                    ExitCode::SUCCESS
                }
                StrictGate::Diverged => {
                    println!(
                        "strict gate: failed ({} divergence(s))",
                        report.divergence_count
                    );
                    ExitCode::FAILURE
                }
                StrictGate::InsufficientAgreements => {
                    println!("strict gate: fewer than {minimum_agreements} same decisive verdicts");
                    ExitCode::from(3)
                }
                StrictGate::InsufficientCoverage => {
                    println!(
                        "strict gate: effective coverage is below {:.2}%",
                        f64::from(minimum_coverage_bps) / 100.0
                    );
                    ExitCode::from(4)
                }
                StrictGate::LostObservations => {
                    println!(
                        "strict gate: failed because {} observations were lost",
                        report.lost
                    );
                    ExitCode::from(4)
                }
                StrictGate::UnknownRecords => {
                    println!(
                        "strict gate: failed because {} match record(s) lack a verifiable decisive pair",
                        report.jobs.unknown_match_jobs
                    );
                    ExitCode::from(4)
                }
            }
        }
    }
}

fn report_json(report: &Report, options: ReportOptions) -> ExitCode {
    let (mode, gate, thresholds, exit) = match options.mode {
        ReportMode::Legacy { minimum_compared } => {
            let gate = match report.gate(minimum_compared) {
                Gate::Passed => ("passed", ExitCode::SUCCESS),
                Gate::Diverged => ("diverged", ExitCode::FAILURE),
                Gate::Insufficient => ("insufficient_compared_jobs", ExitCode::from(3)),
            };
            (
                "legacy",
                gate.0,
                json!({ "minimum_compared_jobs": minimum_compared }),
                gate.1,
            )
        }
        ReportMode::Strict {
            minimum_agreements,
            minimum_coverage_bps,
        } => {
            let gate = report.strict_gate(minimum_agreements, minimum_coverage_bps);
            let exit = match gate {
                StrictGate::Passed => ExitCode::SUCCESS,
                StrictGate::Diverged => ExitCode::FAILURE,
                StrictGate::InsufficientAgreements => ExitCode::from(3),
                StrictGate::InsufficientCoverage
                | StrictGate::LostObservations
                | StrictGate::UnknownRecords => ExitCode::from(4),
            };
            (
                "strict",
                gate.as_str(),
                json!({
                    "minimum_effective_agreements": minimum_agreements,
                    "minimum_coverage_basis_points": minimum_coverage_bps,
                    "minimum_coverage_percent": f64::from(minimum_coverage_bps) / 100.0
                }),
                exit,
            )
        }
    };
    let output = json!({
        "mode": mode,
        "gate": gate,
        "thresholds": thresholds,
        "counts": {
            "total_jobs": report.jobs.total_jobs,
            "compared_jobs_legacy": report.compared(),
            "decisive_pairs": report.jobs.decisive_pairs,
            "effective_agreements": report.jobs.effective_agreements,
            "decisive_disagreements": report.jobs.decisive_disagreements,
            "common_undecided_pairs": report.jobs.common_undecided_pairs,
            "different_undecided_pairs": report.jobs.different_undecided_pairs,
            "one_sided_undecided_jobs": report.jobs.one_sided_undecided_jobs,
            "missing_verdict_jobs": report.jobs.missing_verdict_jobs,
            "unknown_verdict_jobs": report.jobs.unknown_verdict_jobs,
            "unknown_match_jobs": report.jobs.unknown_match_jobs,
            "pending_jobs": report.jobs.pending_jobs,
            "inconclusive_jobs": report.jobs.inconclusive_jobs,
            "unknown_history_submissions": report.unknown_history_submissions,
            "divergences": report.divergence_count,
            "not_compared_legacy": report.not_compared(),
            "lost_observations": report.lost
        },
        "coverage": {
            "numerator_decisive_pairs": report.jobs.decisive_pairs,
            "denominator_all_jobs": report.jobs.total_jobs,
            "basis_points": report.coverage_basis_points(),
            "percent": f64::from(report.coverage_basis_points()) / 100.0
        },
        "tallies": report.tallies,
        "job_outcomes": report.job_outcomes,
        "divergences_listed": report.divergences.len(),
        "divergences": report.divergences
    });
    println!("{output}");
    exit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_legacy_and_strict_report_options() {
        assert_eq!(
            parse_report_options(&[]),
            Some(ReportOptions {
                mode: ReportMode::Legacy {
                    minimum_compared: 1_000
                },
                json: false,
            })
        );
        assert_eq!(
            parse_report_options(&["100", "--json"]),
            Some(ReportOptions {
                mode: ReportMode::Legacy {
                    minimum_compared: 100
                },
                json: true,
            })
        );
        assert_eq!(
            parse_report_options(&["--strict"]),
            Some(ReportOptions {
                mode: ReportMode::Strict {
                    minimum_agreements: 1_000,
                    minimum_coverage_bps: 10_000,
                },
                json: false,
            })
        );
        assert_eq!(
            parse_report_options(&[
                "--strict",
                "--min-agreements",
                "12",
                "--min-coverage",
                "99.5",
                "--json",
            ]),
            Some(ReportOptions {
                mode: ReportMode::Strict {
                    minimum_agreements: 12,
                    minimum_coverage_bps: 9_950,
                },
                json: true,
            })
        );
    }

    #[test]
    fn rejects_ambiguous_or_unsafe_thresholds() {
        for args in [
            vec!["--strict", "10"],
            vec!["--strict", "--min-agreements", "0"],
            vec!["--strict", "--min-coverage", "100.01"],
            vec!["--strict", "--min-coverage", "nan"],
            vec!["--strict", "--min-coverage", "1.234"],
        ] {
            assert!(parse_report_options(&args).is_none(), "{args:?}");
        }
    }
}
