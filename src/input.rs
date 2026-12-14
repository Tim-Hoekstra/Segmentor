use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::Path;

use ipnet::IpNet;

/// A parse problem in an input file, surfaced to the user without aborting the run.
pub struct BadLine {
    pub file: String,
    pub lineno: usize,
    pub content: String,
    pub reason: String,
}

/// Parse a subnet list file into CIDRs.
///
/// Entries may be separated by newlines, commas, and/or whitespace (so a whole
/// list can sit on one line). Blank lines and lines beginning with `#` are
/// ignored. A bare address without a prefix length is accepted and treated as a
/// host route (/32 or /128).
pub fn parse_subnets(path: &Path) -> std::io::Result<(Vec<IpNet>, Vec<BadLine>)> {
    let text = std::fs::read_to_string(path)?;
    let fname = path.display().to_string();
    let mut nets = Vec::new();
    let mut bad = Vec::new();

    for (i, raw_line) in text.lines().enumerate() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        // Entries on a line may be separated by commas and/or any whitespace.
        for tok in line.split(|c: char| c == ',' || c.is_whitespace()) {
            if tok.is_empty() {
                continue;
            }
            match parse_net(tok) {
                Some(net) => nets.push(net),
                None => bad.push(BadLine {
                    file: fname.clone(),
                    lineno: i + 1,
                    content: tok.to_string(),
                    reason: "not a valid CIDR or IP address".to_string(),
                }),
            }
        }
    }
    Ok((nets, bad))
}

fn parse_net(tok: &str) -> Option<IpNet> {
    if let Ok(net) = tok.parse::<IpNet>() {
        return Some(net);
    }
    // Bare address (no prefix) -> host route.
    if let Ok(addr) = tok.parse::<IpAddr>() {
        let prefix = if addr.is_ipv4() { 32 } else { 128 };
        return IpNet::new(addr, prefix).ok();
    }
    None
}

/// Parse a hosts file of `ip:port` lines, grouping ports by host IP.
///
/// Every distinct port for a host is preserved (as a sorted set), so a host is
/// scanned across all of its requested ports in a single task.
pub fn parse_hosts(
    path: &Path,
) -> std::io::Result<(HashMap<IpAddr, BTreeSet<u16>>, Vec<BadLine>)> {
    let text = std::fs::read_to_string(path)?;
    let fname = path.display().to_string();
    let mut hosts: HashMap<IpAddr, BTreeSet<u16>> = HashMap::new();
    let mut bad = Vec::new();

    for (i, raw_line) in text.lines().enumerate() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        match parse_host_port(line) {
            Some((ip, port)) => {
                hosts.entry(ip).or_default().insert(port);
            }
            None => bad.push(BadLine {
                file: fname.clone(),
                lineno: i + 1,
                content: line.to_string(),
                reason: "expected ip:port".to_string(),
            }),
        }
    }
    Ok((hosts, bad))
}

fn parse_host_port(line: &str) -> Option<(IpAddr, u16)> {
    // Split on the last ':' so IPv6 literals (e.g. [::1]:80 or ::1:80) still work.
    let (host_part, port_part) = line.rsplit_once(':')?;
    let host_part = host_part.trim().trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = host_part.parse().ok()?;
    let port: u16 = port_part.trim().parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((ip, port))
}

fn strip_comment(line: &str) -> &str {
    match line.find('#') {
        Some(idx) => &line[..idx],
        None => line,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port_ipv4() {
        assert_eq!(
            parse_host_port("192.168.0.5:443"),
            Some(("192.168.0.5".parse().unwrap(), 443))
        );
    }

    #[test]
    fn host_port_rejects_bad() {
        assert!(parse_host_port("192.168.0.5").is_none());
        assert!(parse_host_port("nope:80").is_none());
        assert!(parse_host_port("192.168.0.5:0").is_none());
        assert!(parse_host_port("192.168.0.5:70000").is_none());
    }

    #[test]
    fn net_bare_and_cidr() {
        assert!(parse_net("10.0.0.0/24").is_some());
        assert!(parse_net("10.0.0.1").is_some());
        assert!(parse_net("garbage").is_none());
    }
}
