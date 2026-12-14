mod calibrate;
mod input;
mod report;
mod scan;
mod source;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use scan::{HostTarget, ScanConfig};

/// How the per-connection timeout is chosen.
enum TimeoutMode {
    /// A fixed value in milliseconds.
    Fixed(u64),
    /// Calibrate from measured RTT before scanning.
    Auto,
}

struct Args {
    hosts: PathBuf,
    subnets: Option<PathBuf>,
    csv: PathBuf,
    json: Option<PathBuf>,
    timeout: TimeoutMode,
    max_timeout: Option<u64>,
    concurrency: usize,
    rate: u32,
    progress: bool,
    randomize: bool,
    retries: u32,
    passes: usize,
    pass_delay: Duration,
    safe: bool,
    benchmark: bool,
    benchmark_samples: usize,
}

const USAGE: &str = "\
segmentor - network segmentation validation scanner (TCP connect)

USAGE:
    segmentor --hosts <hosts.txt> [--subnets <subnets.lst>] [options]

REQUIRED:
    --hosts <FILE>        Targets to scan, one ip:port per line

OPTIONS:
    --subnets <FILE>      Subnets for range attribution (CIDR; newline/comma/space
                          separated). If omitted, no range column is reported.
    --csv <FILE>          CSV report output path       [default: segmentor-report.csv]
    --json [FILE]         Also write a JSON report [default file: segmentor-report.json]
    --timeout <DUR|auto>  First-attempt timeout (e.g. 1000ms, 2s), or 'auto' to
                          calibrate it from the median RTT       [default: auto]
    --max-timeout <DUR>   Backoff cap (e.g. 2000ms, 3s): the longest the final
                          retry waits. Retries escalate from --timeout to this [default: 2000ms]
    --concurrency <N>     Max hosts scanned at once      [default: 50]
    --rate <N>            Max connection attempts/sec per host [default: 200]
    --retries <N>         Re-probe no-response ports, escalating the timeout each
                          time, for reliable results on jittery networks [default: 3]
    --passes <N>          Run the whole scan N times and report ports reachable in
                          ANY pass (stable result for hosts that flap) [default: 1]
    --pass-delay <DUR>    Wait this long between passes (e.g. 30s, 2m) so passes
                          sample the network over time, catching slow flappers [default: 0]
    --safe                In auto mode, a subnet that can't be benchmarked uses the
                          SLOWEST measured subnet's timeout (max completeness)
                          instead of the global average
    --random              Scan each host's ports in random order
    --benchmark           Sample RTT per subnet (balanced), print recommended
                          per-subnet --timeout / --max-timeout, and exit
    --benchmark-samples <N>  Max ip:port pairs to probe when calibrating [default: 600]
    --no-progress         Disable the live progress/ETA line
    -h, --help            Show this help
";

const DEFAULT_JSON: &str = "segmentor-report.json";

/// Parse a duration with a required unit suffix (`ms`, `s`, or `m`) into
/// milliseconds. A bare number is rejected so units are always explicit.
fn parse_duration_ms(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, mult) = if let Some(v) = s.strip_suffix("ms") {
        (v, 1)
    } else if let Some(v) = s.strip_suffix('s') {
        (v, 1000)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60_000)
    } else {
        return Err(format!(
            "'{s}' needs a unit: ms, s, or m (e.g. 1000ms, 2s, 1m)"
        ));
    };
    let n: u64 = num
        .trim()
        .parse()
        .map_err(|_| format!("'{s}' is not a valid duration"))?;
    Ok(n * mult)
}

fn parse_args() -> Result<Args, String> {
    let mut hosts: Option<PathBuf> = None;
    let mut subnets: Option<PathBuf> = None;
    let mut csv = PathBuf::from("segmentor-report.csv");
    let mut json: Option<PathBuf> = None;
    // Auto by default: calibrate the timeout from measured RTT unless the user
    // pins a fixed value.
    let mut timeout = TimeoutMode::Auto;
    let mut max_timeout: Option<u64> = None;
    let mut concurrency: usize = 50;
    let mut rate: u32 = 200;
    // Default: show progress only when stderr is an interactive terminal.
    let mut progress = std::io::stderr().is_terminal();
    let mut randomize = false;
    let mut retries: u32 = 3;
    let mut passes: usize = 1;
    let mut pass_delay_ms: u64 = 0;
    let mut safe = false;
    let mut benchmark = false;
    let mut benchmark_samples: usize = 600;

    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    // Consume the value that must follow a flag.
    let value = |i: &mut usize, name: &str| -> Result<String, String> {
        *i += 1;
        argv.get(*i)
            .cloned()
            .ok_or_else(|| format!("missing value for {name}"))
    };
    while i < argv.len() {
        match argv[i].as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--hosts" => hosts = Some(PathBuf::from(value(&mut i, "--hosts")?)),
            "--subnets" => subnets = Some(PathBuf::from(value(&mut i, "--subnets")?)),
            "--csv" => csv = PathBuf::from(value(&mut i, "--csv")?),
            "--json" => {
                // Optional filename: use the next token only if it isn't another
                // flag; otherwise fall back to the default JSON report name.
                let next = argv.get(i + 1);
                match next {
                    Some(v) if !v.starts_with('-') => {
                        json = Some(PathBuf::from(v));
                        i += 1;
                    }
                    _ => json = Some(PathBuf::from(DEFAULT_JSON)),
                }
            }
            "--random" => randomize = true,
            "--safe" => safe = true,
            "--passes" => {
                passes = value(&mut i, "--passes")?
                    .parse()
                    .map_err(|_| "--passes must be a number".to_string())?;
            }
            "--pass-delay" => {
                let v = value(&mut i, "--pass-delay")?;
                pass_delay_ms = parse_duration_ms(&v).map_err(|e| format!("--pass-delay {e}"))?;
            }
            "--retries" => {
                retries = value(&mut i, "--retries")?
                    .parse()
                    .map_err(|_| "--retries must be a number".to_string())?;
            }
            "--benchmark" => benchmark = true,
            "--benchmark-samples" => {
                benchmark_samples = value(&mut i, "--benchmark-samples")?
                    .parse()
                    .map_err(|_| "--benchmark-samples must be a number".to_string())?;
            }
            "--no-progress" => progress = false,
            "--timeout" => {
                let v = value(&mut i, "--timeout")?;
                timeout = if v.eq_ignore_ascii_case("auto") {
                    TimeoutMode::Auto
                } else {
                    TimeoutMode::Fixed(parse_duration_ms(&v).map_err(|e| format!("--timeout {e}"))?)
                };
            }
            "--max-timeout" => {
                let v = value(&mut i, "--max-timeout")?;
                max_timeout = Some(parse_duration_ms(&v).map_err(|e| format!("--max-timeout {e}"))?);
            }
            "--concurrency" => {
                concurrency = value(&mut i, "--concurrency")?
                    .parse()
                    .map_err(|_| "--concurrency must be a number".to_string())?;
            }
            "--rate" => {
                rate = value(&mut i, "--rate")?
                    .parse()
                    .map_err(|_| "--rate must be a number".to_string())?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    Ok(Args {
        hosts: hosts.ok_or("--hosts is required")?,
        subnets,
        csv,
        json,
        timeout,
        max_timeout,
        concurrency: concurrency.clamp(1, 50),
        rate: rate.clamp(1, 200),
        progress,
        randomize,
        retries: retries.min(10),
        passes: passes.clamp(1, 20),
        pass_delay: Duration::from_millis(pass_delay_ms),
        safe,
        benchmark,
        benchmark_samples,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}\n\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };

    // Subnets are optional; without them, results carry no range attribution.
    let (subnets, subnet_bad) = match &args.subnets {
        Some(path) => match input::parse_subnets(path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: reading {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        },
        None => (Vec::new(), Vec::new()),
    };
    let (targets, host_bad) = match input::parse_hosts(&args.hosts) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: reading {}: {e}", args.hosts.display());
            return ExitCode::FAILURE;
        }
    };

    for b in subnet_bad.iter().chain(host_bad.iter()) {
        eprintln!(
            "warning: {}:{} skipped ({}): {}",
            b.file, b.lineno, b.reason, b.content
        );
    }

    if targets.is_empty() {
        eprintln!("error: no valid targets in {}", args.hosts.display());
        return ExitCode::FAILURE;
    }

    let host_count = targets.len();
    let port_count: usize = targets.values().map(|p| p.len()).sum();

    let cal_opts = calibrate::CalibrationOpts {
        max_samples: args.benchmark_samples,
        ..Default::default()
    };

    // Benchmark mode: calibrate and exit without scanning or writing reports.
    if args.benchmark {
        let plan = calibrate::calibrate_plan(&targets, &subnets, &cal_opts, args.safe).await;
        print_calibration_plan(&plan, &subnets, args.safe);
        return ExitCode::SUCCESS;
    }

    // Resolve per-host timeouts (each host uses its subnet's calibration in auto mode).
    let host_targets: std::collections::HashMap<std::net::IpAddr, HostTarget> = match args.timeout {
        TimeoutMode::Fixed(n) => {
            let cap = args.max_timeout.unwrap_or(2000).max(n);
            eprintln!("timeout: base={n}ms cap={cap}ms (fixed)");
            targets
                .into_iter()
                .map(|(h, ports)| {
                    (
                        h,
                        HostTarget {
                            ports,
                            base_timeout: Duration::from_millis(n),
                            max_timeout: Duration::from_millis(cap),
                        },
                    )
                })
                .collect()
        }
        TimeoutMode::Auto => {
            let plan = calibrate::calibrate_plan(&targets, &subnets, &cal_opts, args.safe).await;
            if subnets.is_empty() {
                eprintln!(
                    "calibrated timeout: base={}ms cap={}ms ({}/{} responsive)",
                    plan.fallback_base_ms,
                    plan.fallback_cap_ms,
                    plan.global.responsive,
                    plan.global.probed
                );
            } else {
                let calibrated = plan.per_subnet.iter().filter(|s| s.conclusive).count();
                let fell_back = plan.per_subnet.len() - calibrated;
                eprintln!(
                    "calibrated {} subnet(s): {calibrated} own timeout, {fell_back} fell back to base={}ms cap={}ms{}",
                    plan.per_subnet.len(),
                    plan.fallback_base_ms,
                    plan.fallback_cap_ms,
                    if args.safe { " (--safe: slowest)" } else { " (global avg)" }
                );
            }
            targets
                .into_iter()
                .map(|(h, ports)| {
                    let (b, c) = plan.timeout_for(h, &subnets);
                    // An explicit --max-timeout still overrides the per-subnet cap.
                    let c = args.max_timeout.unwrap_or(c).max(b);
                    (
                        h,
                        HostTarget {
                            ports,
                            base_timeout: Duration::from_millis(b),
                            max_timeout: Duration::from_millis(c),
                        },
                    )
                })
                .collect()
        }
    };

    // Report the spread of resolved timeouts (they vary per subnet).
    let (min_b, max_b, min_c, max_c) = host_targets.values().fold(
        (u64::MAX, 0u64, u64::MAX, 0u64),
        |(mnb, mxb, mnc, mxc), t| {
            let b = t.base_timeout.as_millis() as u64;
            let c = t.max_timeout.as_millis() as u64;
            (mnb.min(b), mxb.max(b), mnc.min(c), mxc.max(c))
        },
    );
    let passes_label = if args.passes > 1 {
        let delay = if args.pass_delay.is_zero() {
            String::new()
        } else {
            format!(", {:?} apart", args.pass_delay)
        };
        format!(", passes={} (union){delay}", args.passes)
    } else {
        String::new()
    };
    eprintln!(
        "scanning {host_count} host(s), {port_count} port(s); concurrency={}, rate={}/s per host, base={min_b}..{max_b}ms cap={min_c}..{max_c}ms, retries={}{passes_label}",
        args.concurrency, args.rate, args.retries
    );

    let cfg = ScanConfig {
        concurrency: args.concurrency,
        rate_per_host: args.rate,
        progress: args.progress,
        randomize: args.randomize,
        retries: args.retries,
        passes: args.passes,
        pass_delay: args.pass_delay,
    };

    let start = Instant::now();
    let results = scan::scan_all(host_targets, cfg).await;
    let elapsed = start.elapsed();

    report::print_report(&results, &subnets);

    let reachable = results.iter().filter(|r| !r.open_ports.is_empty()).count();
    let open_total: usize = results.iter().map(|r| r.open_ports.len()).sum();

    match report::write_csv(&results, &subnets, &args.csv) {
        Ok(rows) => eprintln!("\nCSV report written to {} ({rows} row(s))", args.csv.display()),
        Err(e) => eprintln!("\nwarning: failed to write CSV {}: {e}", args.csv.display()),
    }

    if let Some(json_path) = &args.json {
        let summary = report::Summary {
            hosts_scanned: host_count,
            reachable,
            open_ports: open_total,
            elapsed_seconds: elapsed.as_secs_f64(),
        };
        match report::write_json(&results, &subnets, &summary, json_path) {
            Ok(n) => eprintln!("JSON report written to {} ({n} host(s))", json_path.display()),
            Err(e) => eprintln!("warning: failed to write JSON {}: {e}", json_path.display()),
        }
    }

    let union_note = if args.passes > 1 {
        format!(" (union of {} passes)", args.passes)
    } else {
        String::new()
    };
    eprintln!(
        "summary: {host_count} host(s) scanned, {reachable} reachable, {open_total} open port(s), {:.2}s{union_note}",
        elapsed.as_secs_f64()
    );

    ExitCode::SUCCESS
}

fn ms_f(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Print the per-subnet RTT calibration plan to stdout (used by `--benchmark`).
fn print_calibration_plan(
    plan: &calibrate::CalibrationPlan,
    subnets: &[ipnet::IpNet],
    safe: bool,
) {
    let g = &plan.global;
    println!("=== RTT Calibration ===");
    println!(
        "total probed:     {}  ({} responsive, {} no-response)",
        g.probed, g.responsive, g.no_response
    );
    if g.conclusive {
        println!(
            "global rtt min/mean:     {:.1} / {:.1} ms",
            ms_f(g.min),
            ms_f(g.mean)
        );
        println!(
            "global rtt p50/p95/max:  {:.1} / {:.1} / {:.1} ms",
            ms_f(g.p50),
            ms_f(g.p95),
            ms_f(g.max)
        );
    }

    if subnets.is_empty() {
        println!(
            "recommended: --timeout {}ms (base)  --max-timeout {}ms (cap)",
            plan.fallback_base_ms, plan.fallback_cap_ms
        );
        return;
    }

    println!(
        "\nper-subnet (fallback = {}):",
        if safe {
            "slowest subnet (--safe)"
        } else {
            "global average"
        }
    );
    println!(
        "  {:<20} {:>6} {:>6}  {:>7} {:>7}   {}",
        "subnet", "probed", "resp", "base", "cap", "source"
    );
    for (i, net) in subnets.iter().enumerate() {
        let s = &plan.per_subnet[i];
        let (base, cap, src) = if s.conclusive {
            (s.base_ms, s.cap_ms, "own")
        } else {
            (plan.fallback_base_ms, plan.fallback_cap_ms, "fallback")
        };
        println!(
            "  {:<20} {:>6} {:>6}  {:>5}ms {:>5}ms   {}",
            net.to_string(),
            s.probed,
            s.responsive,
            base,
            cap,
            src
        );
    }
    println!(
        "\nfallback for un-benchmarked subnets: base={}ms cap={}ms",
        plan.fallback_base_ms, plan.fallback_cap_ms
    );
}
