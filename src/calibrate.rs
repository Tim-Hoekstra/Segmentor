use std::collections::{BTreeSet, HashMap};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use rand::seq::{IndexedRandom, SliceRandom};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Multiplier applied to the median (p50) RTT for the base first-attempt
/// timeout. The median is stable even when the tail is chaotic under competing
/// network load, so the base stays consistent run-to-run.
const BASE_K: f64 = 3.0;
/// Base timeout is clamped to this range: small and fast, but never so tight it
/// clips the common case on a slightly-loaded LAN.
const BASE_FLOOR_MS: u64 = 150;
const BASE_CEIL_MS: u64 = 500;
/// Headroom multiplier applied to the slowest sampled RTT for the backoff cap.
const MAX_MARGIN: f64 = 1.5;
/// The backoff cap is never below this (completeness-first: covers a ~2s tail on
/// every run) and never above CAP_CEIL (bounds worst-case wait on very slow links).
const CAP_FLOOR_MS: u64 = 2000;
const CAP_CEIL_MS: u64 = 5000;
/// Minimum responsive samples required to trust the measurement.
const MIN_SAMPLES: usize = 3;

pub struct CalibrationOpts {
    /// Target hosts probed per subnet (round-robin). Enough to clear MIN_SAMPLES
    /// so most subnets calibrate on their own.
    pub per_subnet: usize,
    /// Hard cap on total probes across all subnets.
    pub max_samples: usize,
    /// Per-probe cap; probes exceeding this count as no-response.
    pub probe_timeout: Duration,
    /// Maximum probes in flight at once.
    pub concurrency: usize,
}

impl Default for CalibrationOpts {
    fn default() -> Self {
        Self {
            per_subnet: 4,
            max_samples: 600,
            probe_timeout: Duration::from_millis(CAP_FLOOR_MS),
            concurrency: 50,
        }
    }
}

pub struct Calibration {
    pub probed: usize,
    pub responsive: usize,
    pub no_response: usize,
    pub min: Duration,
    pub mean: Duration,
    pub p50: Duration,
    pub p95: Duration,
    pub max: Duration,
    /// Recommended first-attempt (base) timeout, from the stable median.
    pub base_ms: u64,
    /// Recommended backoff cap (final-retry timeout), from the tail.
    pub cap_ms: u64,
    /// False when too few responsive samples were collected to trust the value.
    pub conclusive: bool,
}

/// Calibrated timeout for a single subnet.
pub struct SubnetTimeout {
    pub base_ms: u64,
    pub cap_ms: u64,
    pub probed: usize,
    pub responsive: usize,
    /// False when the subnet had too few responsive samples to calibrate itself.
    pub conclusive: bool,
}

/// Per-subnet calibration result plus the resolved fallback for subnets that
/// could not be calibrated on their own.
pub struct CalibrationPlan {
    /// Parallel to the `subnets` slice passed to `calibrate_plan`.
    pub per_subnet: Vec<SubnetTimeout>,
    /// Aggregate over every sample, regardless of subnet.
    pub global: Calibration,
    pub fallback_base_ms: u64,
    pub fallback_cap_ms: u64,
}

impl CalibrationPlan {
    /// Timeouts to use for `host`: its own subnet's calibration when conclusive,
    /// otherwise the resolved fallback.
    pub fn timeout_for(&self, host: IpAddr, subnets: &[IpNet]) -> (u64, u64) {
        if let Some(i) = containing_subnet(host, subnets) {
            let s = &self.per_subnet[i];
            if s.conclusive {
                return (s.base_ms, s.cap_ms);
            }
        }
        (self.fallback_base_ms, self.fallback_cap_ms)
    }
}

/// Index of the first subnet containing `host` (matches `report::attribute`).
pub fn containing_subnet(host: IpAddr, subnets: &[IpNet]) -> Option<usize> {
    subnets.iter().position(|n| n.contains(&host))
}

/// Probe a subnet-balanced sample and derive a per-subnet calibration plan.
pub async fn calibrate_plan(
    targets: &HashMap<IpAddr, BTreeSet<u16>>,
    subnets: &[IpNet],
    opts: &CalibrationOpts,
    safe: bool,
) -> CalibrationPlan {
    let sample = pick_balanced_sample(targets, subnets, opts.per_subnet, opts.max_samples);

    let sem = Arc::new(Semaphore::new(opts.concurrency.max(1)));
    let probe_timeout = opts.probe_timeout;
    let mut set: JoinSet<(Option<usize>, Option<Duration>)> = JoinSet::new();

    for (subnet_idx, addr) in sample {
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.expect("semaphore open");
            let start = Instant::now();
            let rtt = match tokio::time::timeout(probe_timeout, TcpStream::connect(addr)).await {
                // Open (SYN-ACK) or closed (RST) both answer in ~1 RTT.
                Ok(Ok(_)) => Some(start.elapsed()),
                Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => Some(start.elapsed()),
                // Timed out or unreachable: not a usable RTT sample.
                _ => None,
            };
            (subnet_idx, rtt)
        });
    }

    let mut all_rtts: Vec<Duration> = Vec::new();
    let mut per_rtts: Vec<Vec<Duration>> = vec![Vec::new(); subnets.len()];
    let mut per_probed: Vec<usize> = vec![0; subnets.len()];
    let mut total_probed = 0usize;

    while let Some(joined) = set.join_next().await {
        if let Ok((idx, rtt)) = joined {
            total_probed += 1;
            if let Some(i) = idx {
                per_probed[i] += 1;
            }
            if let Some(d) = rtt {
                all_rtts.push(d);
                if let Some(i) = idx {
                    per_rtts[i].push(d);
                }
            }
        }
    }

    let global = summarize(&all_rtts, total_probed);
    let per_subnet: Vec<SubnetTimeout> = (0..subnets.len())
        .map(|i| {
            let c = summarize(&per_rtts[i], per_probed[i]);
            SubnetTimeout {
                base_ms: c.base_ms,
                cap_ms: c.cap_ms,
                probed: c.probed,
                responsive: c.responsive,
                conclusive: c.conclusive,
            }
        })
        .collect();

    let (fallback_base_ms, fallback_cap_ms) = resolve_fallback(&per_subnet, &global, safe);

    CalibrationPlan {
        per_subnet,
        global,
        fallback_base_ms,
        fallback_cap_ms,
    }
}

/// Fallback timeout for subnets that could not calibrate themselves.
///
/// `safe` biases toward completeness: use the slowest conclusive subnet (max
/// base, max cap). Otherwise use the global aggregate. If nothing is conclusive,
/// use the same safe defaults as an inconclusive `summarize`.
fn resolve_fallback(per_subnet: &[SubnetTimeout], global: &Calibration, safe: bool) -> (u64, u64) {
    if safe {
        let slowest = per_subnet
            .iter()
            .filter(|s| s.conclusive)
            .fold(None, |acc: Option<(u64, u64)>, s| match acc {
                None => Some((s.base_ms, s.cap_ms)),
                Some((b, c)) => Some((b.max(s.base_ms), c.max(s.cap_ms))),
            });
        if let Some(bc) = slowest {
            return bc;
        }
    }
    if global.conclusive {
        (global.base_ms, global.cap_ms)
    } else {
        (BASE_CEIL_MS, CAP_FLOOR_MS)
    }
}

/// Choose a subnet-balanced sample: bucket each host (one random port) by its
/// subnet, shuffle each bucket, then round-robin — 1 host from every subnet, then
/// a 2nd, up to `per_subnet` each — so a subnet with few hosts is represented as
/// well as one with many. Each entry is tagged with its subnet index (`None` =
/// host in no subnet; those feed only the global aggregate).
fn pick_balanced_sample(
    targets: &HashMap<IpAddr, BTreeSet<u16>>,
    subnets: &[IpNet],
    per_subnet: usize,
    max_samples: usize,
) -> Vec<(Option<usize>, SocketAddr)> {
    let mut out = Vec::new();
    if max_samples == 0 {
        return out;
    }
    let mut rng = rand::rng();

    // One bucket per subnet, plus a trailing bucket for unmatched hosts.
    let n = subnets.len();
    let mut buckets: Vec<Vec<SocketAddr>> = vec![Vec::new(); n + 1];
    for (host, ports) in targets {
        let ports_vec: Vec<u16> = ports.iter().copied().collect();
        let Some(&port) = ports_vec.choose(&mut rng) else {
            continue;
        };
        let idx = containing_subnet(*host, subnets).unwrap_or(n);
        buckets[idx].push(SocketAddr::new(*host, port));
    }
    for b in &mut buckets {
        b.shuffle(&mut rng);
    }

    for r in 0..per_subnet.max(1) {
        for (bi, bucket) in buckets.iter().enumerate() {
            if let Some(&addr) = bucket.get(r) {
                let idx = if bi < n { Some(bi) } else { None };
                out.push((idx, addr));
                if out.len() >= max_samples {
                    return out;
                }
            }
        }
    }
    out
}

/// Compute RTT statistics and the clamped timeout recommendation. Pure so it can
/// be unit-tested without any sockets.
fn summarize(rtts: &[Duration], probed: usize) -> Calibration {
    let responsive = rtts.len();
    let no_response = probed.saturating_sub(responsive);

    if responsive < MIN_SAMPLES {
        // Not enough signal: fall back to safe defaults.
        return Calibration {
            probed,
            responsive,
            no_response,
            min: Duration::ZERO,
            mean: Duration::ZERO,
            p50: Duration::ZERO,
            p95: Duration::ZERO,
            max: Duration::ZERO,
            base_ms: BASE_CEIL_MS,
            cap_ms: CAP_FLOOR_MS,
            conclusive: false,
        };
    }

    let mut sorted = rtts.to_vec();
    sorted.sort_unstable();

    let min = sorted[0];
    let max = *sorted.last().unwrap();
    let p50 = percentile(&sorted, 0.50);
    let p95 = percentile(&sorted, 0.95);

    let mean_s = sorted.iter().map(Duration::as_secs_f64).sum::<f64>() / sorted.len() as f64;

    // Base: median-driven (stable under jitter), clamped small and fast.
    let base_ms =
        ((p50.as_secs_f64() * BASE_K * 1000.0).round() as u64).clamp(BASE_FLOOR_MS, BASE_CEIL_MS);
    // Cap: cover the observed tail with headroom, but never below CAP_FLOOR so a
    // ~2s congested response is caught on the final retry every run.
    let cap_ms = ((max.as_secs_f64() * MAX_MARGIN * 1000.0).round() as u64)
        .clamp(CAP_FLOOR_MS, CAP_CEIL_MS);

    Calibration {
        probed,
        responsive,
        no_response,
        min,
        mean: Duration::from_secs_f64(mean_s),
        p50,
        p95,
        max,
        base_ms,
        cap_ms,
        conclusive: true,
    }
}

/// Nearest-rank percentile of a pre-sorted slice (q in [0,1]).
fn percentile(sorted: &[Duration], q: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let rank = (q * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(v: u64) -> Duration {
        Duration::from_millis(v)
    }

    #[test]
    fn loopback_base_clamps_to_floor_cap_to_floor() {
        // Sub-ms RTTs -> base*3 tiny -> base floor; tiny max -> cap floor 2000.
        let rtts: Vec<Duration> = (0..20).map(|_| Duration::from_micros(80)).collect();
        let c = summarize(&rtts, 20);
        assert!(c.conclusive);
        assert_eq!(c.base_ms, BASE_FLOOR_MS);
        assert_eq!(c.cap_ms, CAP_FLOOR_MS);
        assert_eq!(c.no_response, 0);
    }

    #[test]
    fn base_from_stable_median_cap_from_tail() {
        // Median 100ms -> base = 300 (100*3). Slowest 2400ms -> cap = 3600 (2400*1.5).
        let mut rtts: Vec<Duration> = (0..90).map(|_| ms(100)).collect();
        rtts.extend((0..9).map(|_| ms(500)));
        rtts.push(ms(2400));
        let c = summarize(&rtts, 100);
        assert!(c.conclusive);
        assert_eq!(c.p50, ms(100));
        assert_eq!(c.base_ms, 300);
        assert_eq!(c.cap_ms, 3600);
    }

    #[test]
    fn median_stable_even_with_chaotic_tail() {
        // Same stable median, but a wildly different tail: base is unchanged,
        // only the cap moves. This is the jitter-stability property.
        let mut a: Vec<Duration> = (0..99).map(|_| ms(4)).collect();
        a.push(ms(40));
        let mut b: Vec<Duration> = (0..99).map(|_| ms(4)).collect();
        b.push(ms(1900));
        let ca = summarize(&a, 100);
        let cb = summarize(&b, 100);
        assert_eq!(ca.base_ms, cb.base_ms); // base identical despite tail
        assert_eq!(ca.cap_ms, CAP_FLOOR_MS); // small tail -> cap floor
        assert_eq!(cb.cap_ms, 2850); // 1900*1.5
    }

    #[test]
    fn very_slow_link_cap_clamps_to_ceiling() {
        let rtts: Vec<Duration> = (0..10).map(|_| ms(4000)).collect();
        let c = summarize(&rtts, 10);
        assert_eq!(c.cap_ms, CAP_CEIL_MS); // 4000*1.5=6000 -> clamped to 5000
    }

    #[test]
    fn too_few_samples_is_inconclusive() {
        let rtts = vec![ms(5), ms(6)];
        let c = summarize(&rtts, 40);
        assert!(!c.conclusive);
        assert_eq!(c.base_ms, BASE_CEIL_MS);
        assert_eq!(c.cap_ms, CAP_FLOOR_MS);
        assert_eq!(c.no_response, 38);
    }

    fn host(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn containing_subnet_first_match_and_unmatched() {
        let subnets = [net("10.0.0.0/24"), net("10.0.1.0/24")];
        assert_eq!(containing_subnet(host("10.0.1.5"), &subnets), Some(1));
        assert_eq!(containing_subnet(host("10.0.0.9"), &subnets), Some(0));
        assert_eq!(containing_subnet(host("192.168.1.1"), &subnets), None);
    }

    #[test]
    fn balanced_sampler_does_not_over_represent_big_subnet() {
        // Subnet A has 100 hosts, subnet B has 2. With per_subnet=4 each subnet
        // contributes min(4, bucket_size): A -> 4, B -> 2. A is NOT over-sampled.
        let subnets = [net("10.0.0.0/24"), net("10.0.1.0/24")];
        let mut targets: HashMap<IpAddr, BTreeSet<u16>> = HashMap::new();
        for i in 1..=100u8 {
            targets.insert(host(&format!("10.0.0.{i}")), BTreeSet::from([80]));
        }
        targets.insert(host("10.0.1.1"), BTreeSet::from([80]));
        targets.insert(host("10.0.1.2"), BTreeSet::from([80]));

        let sample = pick_balanced_sample(&targets, &subnets, 4, 600);
        let a = sample.iter().filter(|(idx, _)| *idx == Some(0)).count();
        let b = sample.iter().filter(|(idx, _)| *idx == Some(1)).count();
        assert_eq!(a, 4);
        assert_eq!(b, 2);
    }

    fn subnet_cal(base: u64, cap: u64, conclusive: bool) -> SubnetTimeout {
        SubnetTimeout {
            base_ms: base,
            cap_ms: cap,
            probed: 4,
            responsive: if conclusive { 4 } else { 1 },
            conclusive,
        }
    }

    fn global_cal(base: u64, cap: u64, conclusive: bool) -> Calibration {
        let mut c = summarize(&[ms(base / 3), ms(base / 3), ms(base / 3)], 3);
        c.base_ms = base;
        c.cap_ms = cap;
        c.conclusive = conclusive;
        c
    }

    #[test]
    fn fallback_uses_global_by_default_slowest_when_safe() {
        let per = [subnet_cal(150, 2000, true), subnet_cal(500, 3000, true)];
        let global = global_cal(300, 2200, true);
        // Default: global aggregate.
        assert_eq!(resolve_fallback(&per, &global, false), (300, 2200));
        // Safe: slowest conclusive subnet (max base, max cap).
        assert_eq!(resolve_fallback(&per, &global, true), (500, 3000));
    }

    #[test]
    fn fallback_defaults_when_nothing_conclusive() {
        let per = [subnet_cal(150, 2000, false)];
        let global = global_cal(300, 2200, false);
        assert_eq!(resolve_fallback(&per, &global, false), (BASE_CEIL_MS, CAP_FLOOR_MS));
        assert_eq!(resolve_fallback(&per, &global, true), (BASE_CEIL_MS, CAP_FLOOR_MS));
    }
}
