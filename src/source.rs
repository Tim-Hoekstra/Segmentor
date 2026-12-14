use std::net::{IpAddr, SocketAddr, UdpSocket};

/// Resolve the local egress source IP the kernel would use to reach `target`.
///
/// This "connects" a UDP socket to the target: `connect(2)` on a datagram socket
/// only sets the default peer and picks a route/source address — it sends no
/// packets — so it reveals the source IP even when the target is unreachable and
/// without touching the network. Different targets may resolve to different
/// interfaces, which is exactly what a segmentation report needs to attribute a
/// result to the vantage point it came from.
pub fn source_ip_for(target: IpAddr) -> Option<IpAddr> {
    // Bind to the wildcard of the matching family, then connect to the target.
    let bind_addr: SocketAddr = match target {
        IpAddr::V4(_) => "0.0.0.0:0".parse().ok()?,
        IpAddr::V6(_) => "[::]:0".parse().ok()?,
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    // Port 9 (discard) is arbitrary; no datagram is actually sent.
    sock.connect(SocketAddr::new(target, 9)).ok()?;
    sock.local_addr().ok().map(|a| a.ip())
}
