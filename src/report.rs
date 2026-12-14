use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;

use ipnet::IpNet;

use crate::scan::HostResult;

/// Find the range a host should be attributed to: the first subnet in the list
/// that contains it. Hosts matching a provided list but no entry are labelled
/// "unmatched". Returns `None` when no subnet list was provided at all, so the
/// range is omitted from the report entirely.
fn attribute(host: IpAddr, subnets: &[IpNet]) -> Option<String> {
    if subnets.is_empty() {
        return None;
    }
    Some(
        subnets
            .iter()
            .find(|net| net.contains(&host))
            .map(|net| net.to_string())
            .unwrap_or_else(|| "unmatched".to_string()),
    )
}

fn source_of(r: &HostResult) -> String {
    r.source_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

/// Print the human-readable report: source IP -> [subnet range ->] host -> ports.
pub fn print_report(results: &[HostResult], subnets: &[IpNet]) {
    // source_ip -> optional subnet -> host -> ports. `None` groups hosts that
    // have no range attribution (no subnet list was supplied).
    let mut grouped: BTreeMap<String, BTreeMap<Option<String>, BTreeMap<IpAddr, Vec<u16>>>> =
        BTreeMap::new();

    for r in results {
        if r.open_ports.is_empty() {
            continue;
        }
        let subnet = attribute(r.host, subnets);
        grouped
            .entry(source_of(r))
            .or_default()
            .entry(subnet)
            .or_default()
            .insert(r.host, r.open_ports.clone());
    }

    println!("\n=== Segmentation Scan Report ===");
    if grouped.is_empty() {
        println!("No reachable ports found on any target.");
        return;
    }

    for (source_ip, subnets_map) in &grouped {
        println!("\nSource IP: {source_ip}");
        for (subnet, hosts) in subnets_map {
            let host_indent = if subnet.is_some() {
                println!("  Range: {}", subnet.as_deref().unwrap());
                "    "
            } else {
                "  "
            };
            for (host, ports) in hosts {
                let ports_str = ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                println!("{host_indent}Host {host}: {ports_str}");
            }
        }
    }
}

/// Aggregate run statistics included in the JSON report.
pub struct Summary {
    pub hosts_scanned: usize,
    pub reachable: usize,
    pub open_ports: usize,
    pub elapsed_seconds: f64,
}

/// Write a JSON report: a summary object plus one entry per reachable host.
///
/// Values are IPs, CIDRs, and integers, but strings are escaped defensively so
/// the output stays valid JSON regardless of input.
pub fn write_json(
    results: &[HostResult],
    subnets: &[IpNet],
    summary: &Summary,
    path: &Path,
) -> std::io::Result<usize> {
    let mut file = std::fs::File::create(path)?;
    let mut host_entries = 0usize;

    writeln!(file, "{{")?;
    writeln!(file, "  \"summary\": {{")?;
    writeln!(file, "    \"hosts_scanned\": {},", summary.hosts_scanned)?;
    writeln!(file, "    \"reachable\": {},", summary.reachable)?;
    writeln!(file, "    \"open_ports\": {},", summary.open_ports)?;
    writeln!(
        file,
        "    \"elapsed_seconds\": {:.2}",
        summary.elapsed_seconds
    )?;
    writeln!(file, "  }},")?;
    write!(file, "  \"results\": [")?;

    let reachable: Vec<&HostResult> = results.iter().filter(|r| !r.open_ports.is_empty()).collect();
    for (i, r) in reachable.iter().enumerate() {
        host_entries += 1;
        let source_ip = source_of(r);
        let subnet = attribute(r.host, subnets);
        let ports = r
            .open_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        if i == 0 {
            writeln!(file)?;
        }
        writeln!(file, "    {{")?;
        writeln!(file, "      \"source_ip\": \"{}\",", json_escape(&source_ip))?;
        // The subnet field is present only when a subnet list was supplied.
        if let Some(s) = &subnet {
            writeln!(file, "      \"subnet\": \"{}\",", json_escape(s))?;
        }
        writeln!(file, "      \"host\": \"{}\",", json_escape(&r.host.to_string()))?;
        writeln!(file, "      \"open_ports\": [{ports}]")?;
        let comma = if i + 1 < reachable.len() { "," } else { "" };
        writeln!(file, "    }}{comma}")?;
    }
    if host_entries > 0 {
        writeln!(file, "  ]")?;
    } else {
        writeln!(file, "]")?;
    }
    writeln!(file, "}}")?;
    Ok(host_entries)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Write the machine-readable CSV report. The `subnet` column is included only
/// when a subnet list was supplied.
pub fn write_csv(results: &[HostResult], subnets: &[IpNet], path: &Path) -> std::io::Result<usize> {
    let with_subnet = !subnets.is_empty();
    let mut file = std::fs::File::create(path)?;
    if with_subnet {
        writeln!(file, "source_ip,subnet,host,port")?;
    } else {
        writeln!(file, "source_ip,host,port")?;
    }
    let mut count = 0usize;
    for r in results {
        if r.open_ports.is_empty() {
            continue;
        }
        let source_ip = source_of(r);
        let subnet = attribute(r.host, subnets);
        // Values are IPs/ints/CIDRs, none of which contain commas or quotes.
        for &port in &r.open_ports {
            match &subnet {
                Some(s) => writeln!(file, "{source_ip},{s},{},{port}", r.host)?,
                None => writeln!(file, "{source_ip},{},{port}", r.host)?,
            }
            count += 1;
        }
    }
    Ok(count)
}
