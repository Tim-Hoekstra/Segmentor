use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use governor::{Quota, RateLimiter};
use rand::seq::SliceRandom;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::source;

/// Outcome for a single scanned host.
pub struct HostResult {
    pub host: IpAddr,
    /// Egress source IP the kernel routes from to reach this host.
    pub source_ip: Option<IpAddr>,
    /// Ports that accepted a TCP connection, sorted ascending.
    pub open_ports: Vec<u16>,
}

/// A host to scan, with the timeouts chosen for it (its subnet's calibration).
pub struct HostTarget {
    pub ports: BTreeSet<u16>,
    /// First-attempt (base) connection timeout.
    pub base_timeout: Duration,
    /// Backoff cap: the longest an attempt (the final retry) will wait.
    pub max_timeout: Duration,
}

pub struct ScanConfig {
    /// Maximum number of hosts scanned concurrently.
    pub concurrency: usize,
    /// Maximum connection attempts per second, per host.
    pub rate_per_host: u32,
    /// Print a live progress/ETA line to stderr as hosts complete.
    pub progress: bool,
    /// Attempt each host's ports in a random order instead of ascending.
    pub randomize: bool,
    /// Extra attempts for ports that get no response (times out). Ports that
    /// answer (open or RST-closed) are never retried.
    pub retries: u32,
    /// Number of full scan passes. Open ports are unioned across passes, so a
    /// port reachable in ANY pass is reported — a stable "reachable at least
    /// once" result for hosts that flap over time.
    pub passes: usize,
    /// Wait this long between passes so they sample the network over time.
    pub pass_delay: Duration,
}

/// Scan every host across all of its requested ports, `cfg.passes` times, and
/// return the union of open ports per host.
///
/// Host concurrency is capped by a shared semaphore; within a host, connection
/// attempts are paced by a per-host rate limiter. Every port on a host is
/// attempted regardless of earlier hits — the scan never skips the remaining
/// ports of a host just because one was found open.
pub async fn scan_all(
    targets: HashMap<IpAddr, HostTarget>,
    cfg: ScanConfig,
) -> Vec<HostResult> {
    let passes = cfg.passes.max(1);
    let host_count = targets.len();
    // Progress/ETA spans every pass, not just one.
    let total_work = host_count * passes;
    let host_sem = Arc::new(Semaphore::new(cfg.concurrency.max(1)));

    // Union of open ports per host, plus the source IP (same every pass).
    let mut open_union: HashMap<IpAddr, BTreeSet<u16>> = HashMap::new();
    let mut source_ips: HashMap<IpAddr, Option<IpAddr>> = HashMap::new();

    let start = Instant::now();
    let mut completed = 0usize;

    for pass in 0..passes {
        let mut hosts: JoinSet<HostResult> = JoinSet::new();
        for (host, target) in &targets {
            let permit_sem = host_sem.clone();
            let host = *host;
            let ports = target.ports.clone();
            let base = target.base_timeout;
            let cap = target.max_timeout;
            let rate = cfg.rate_per_host;
            let randomize = cfg.randomize;
            let retries = cfg.retries;

            hosts.spawn(async move {
                // Holding this permit for the host's lifetime enforces the host cap.
                let _permit = permit_sem.acquire_owned().await.expect("semaphore open");
                scan_host(host, ports, rate, base, cap, randomize, retries).await
            });
        }

        while let Some(joined) = hosts.join_next().await {
            if let Ok(res) = joined {
                let entry = open_union.entry(res.host).or_default();
                entry.extend(res.open_ports.iter().copied());
                source_ips.entry(res.host).or_insert(res.source_ip);
            }
            completed += 1;
            if cfg.progress {
                print_progress(completed, total_work, pass, passes, start.elapsed());
            }
        }

        // Wait between passes (never after the last) so they sample over time.
        if pass + 1 < passes && !cfg.pass_delay.is_zero() {
            if cfg.progress {
                let mut err = std::io::stderr().lock();
                let _ = write!(
                    err,
                    "\rwaiting {:?} before pass {}/{}...                    ",
                    cfg.pass_delay,
                    pass + 2,
                    passes
                );
                let _ = err.flush();
            }
            tokio::time::sleep(cfg.pass_delay).await;
        }
    }
    if cfg.progress {
        // Leave the finished progress line in place and move to a new line.
        eprintln!();
    }

    open_union
        .into_iter()
        .map(|(host, ports)| HostResult {
            host,
            source_ip: source_ips.get(&host).copied().flatten(),
            open_ports: ports.into_iter().collect(),
        })
        .collect()
}

/// Render a carriage-return progress line with a completion-rate ETA that spans
/// all passes.
fn print_progress(done: usize, total: usize, pass: usize, passes: usize, elapsed: Duration) {
    let pct = if total > 0 {
        done as f64 / total as f64 * 100.0
    } else {
        100.0
    };
    let eta = if done > 0 && done < total {
        let per_host = elapsed.as_secs_f64() / done as f64;
        let remaining = (total - done) as f64 * per_host;
        format_secs(remaining)
    } else if done >= total {
        "0s".to_string()
    } else {
        "--".to_string()
    };
    let width = total.to_string().len();
    // Show the pass counter only when running more than one pass.
    let pass_label = if passes > 1 {
        format!("pass {}/{} ", pass + 1, passes)
    } else {
        String::new()
    };
    let mut err = std::io::stderr().lock();
    let _ = write!(
        err,
        "\r{pass_label}[{done:>width$}/{total}] {pct:5.1}% | elapsed {} | eta {eta}    ",
        format_secs(elapsed.as_secs_f64()),
        width = width,
    );
    let _ = err.flush();
}

fn format_secs(s: f64) -> String {
    let total = s.round() as u64;
    if total >= 60 {
        format!("{}m{:02}s", total / 60, total % 60)
    } else {
        format!("{total}s")
    }
}

/// Result of a single connection attempt.
enum Probe {
    /// Handshake completed — the port is open.
    Open,
    /// RST received — the port is definitively closed. Never retried.
    Closed,
    /// No answer within the timeout (filtered/dropped) or an unreachable error.
    /// Ambiguous, so eligible for a retry.
    NoResponse,
}

async fn probe(addr: SocketAddr, timeout: Duration) -> Probe {
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => Probe::Open,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => Probe::Closed,
        _ => Probe::NoResponse,
    }
}

/// Timeout for attempt `k` (0 = first try) given `retries` extra attempts.
///
/// Attempts escalate `base, 2·base, 4·base, …` capped at `cap`, and the final
/// retry always waits the full `cap` so a port that is slow only during a
/// congestion burst is still caught. With `retries == 0` there is a single fast
/// attempt at `base`.
fn attempt_timeout(k: u32, retries: u32, base: Duration, cap: Duration) -> Duration {
    if retries == 0 {
        return base;
    }
    if k >= retries {
        return cap;
    }
    let scaled = base.saturating_mul(1u32 << k.min(20));
    scaled.min(cap)
}

async fn scan_host(
    host: IpAddr,
    ports: BTreeSet<u16>,
    rate_per_host: u32,
    base_timeout: Duration,
    max_timeout: Duration,
    randomize: bool,
    retries: u32,
) -> HostResult {
    let source_ip = source::source_ip_for(host);

    // Ports are sorted (BTreeSet) by default; shuffle to break that ordering
    // when a random probe sequence is requested.
    let mut pending: Vec<u16> = ports.into_iter().collect();
    if randomize {
        pending.shuffle(&mut rand::thread_rng());
    }

    // Per-host limiter: <= rate_per_host connection attempts per second. Retries
    // are connection attempts too, so they pass through the same limiter.
    let quota = Quota::per_second(NonZeroU32::new(rate_per_host.max(1)).unwrap());
    let limiter = Arc::new(RateLimiter::direct(quota));

    let mut open_ports = Vec::new();
    // One initial pass plus `retries` re-probes of only the no-response ports.
    for attempt in 0..=retries {
        if pending.is_empty() {
            break;
        }

        // Each retry waits longer (backoff), so the fast common case stays fast
        // while a congested-but-open port gets a longer window on a later try.
        let timeout = attempt_timeout(attempt, retries, base_timeout, max_timeout);

        // Attempts run concurrently so a slow port blocking on timeout does not
        // serialize the rest. The per-host limiter also runs concurrently
        // (spawned) so its pacing starts happen alongside awaiting an earlier
        // permit; permits are acquired in ascending order because every spawned
        // task requests its permit before reaching its ready/not-ready await.
        let mut probes: JoinSet<(u16, Probe)> = JoinSet::new();
        for port in std::mem::take(&mut pending) {
            let limiter = limiter.clone();
            let addr = SocketAddr::new(host, port);
            probes.spawn(async move {
                limiter.until_ready().await;
                (port, probe(addr, timeout).await)
            });
        }

        while let Some(joined) = probes.join_next().await {
            if let Ok((port, outcome)) = joined {
                match outcome {
                    Probe::Open => open_ports.push(port),
                    Probe::Closed => {}                 // definitive, drop it
                    Probe::NoResponse => pending.push(port), // re-probe next pass
                }
            }
        }
    }
    open_ports.sort_unstable();

    HostResult {
        host,
        source_ip,
        open_ports,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(v: u64) -> Duration {
        Duration::from_millis(v)
    }

    #[test]
    fn no_retries_single_base_attempt() {
        assert_eq!(attempt_timeout(0, 0, ms(200), ms(2000)), ms(200));
    }

    #[test]
    fn escalates_then_final_is_cap() {
        let (base, cap, retries) = (ms(150), ms(2000), 3);
        assert_eq!(attempt_timeout(0, retries, base, cap), ms(150));
        assert_eq!(attempt_timeout(1, retries, base, cap), ms(300));
        assert_eq!(attempt_timeout(2, retries, base, cap), ms(600));
        // Final retry always waits the full cap, even though 8*150=1200 < 2000.
        assert_eq!(attempt_timeout(3, retries, base, cap), ms(2000));
    }

    #[test]
    fn intermediate_attempts_clamp_to_cap() {
        // base*2^k can exceed the cap before the final attempt.
        let (base, cap, retries) = (ms(800), ms(1000), 4);
        assert_eq!(attempt_timeout(1, retries, base, cap), ms(1000)); // 1600 -> cap
        assert_eq!(attempt_timeout(4, retries, base, cap), ms(1000)); // final -> cap
    }
}
