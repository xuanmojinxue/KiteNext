//! Minimal pure-Rust DNS resolution with RFC 1035 UDP fallback.
//!
//! Statically linked Linux/musl binaries running on Android lack
//! `/etc/resolv.conf`, causing `tokio::net::lookup_host` (libc `getaddrinfo`)
//! to fail with `EAI_AGAIN`. [`resolve_host`] fast-paths IP literals, tries
//! the system resolver first, and falls back to direct UDP queries against
//! public DNS resolvers when the system resolver fails.

use anyhow::{Context, Result, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

/// Public recursive resolvers tried sequentially on fallback (both CN-friendly
/// and global so bootstrap succeeds regardless of current network).
const FALLBACK_DNS_SERVERS: &[SocketAddr] = &[
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 53),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)), 53),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
];

const DNS_QUERY_TIMEOUT: Duration = Duration::from_millis(1500);
const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QCLASS_IN: u16 = 1;

/// Resolve `host:port` to a single [`SocketAddr`].
///
/// IP literals (including bracketed IPv6) return immediately without I/O.
pub async fn resolve_host(host: &str, port: u16) -> Result<SocketAddr> {
    let addrs = resolve_host_all(host, port).await?;
    addrs
        .into_iter()
        .next()
        .with_context(|| format!("no address for {host}:{port}"))
}

/// Resolve `host:port` to one or more [`SocketAddr`] values.
pub async fn resolve_host_all(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let trimmed = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let sys_err = match tokio::net::lookup_host((trimmed, port)).await {
        Ok(iter) => {
            let addrs: Vec<SocketAddr> = iter.collect();
            if !addrs.is_empty() {
                return Ok(addrs);
            }
            anyhow::anyhow!("system resolver returned 0 addresses")
        }
        Err(e) => e.into(),
    };

    let mut last_err = sys_err;
    for qtype in [QTYPE_A, QTYPE_AAAA] {
        for &server in FALLBACK_DNS_SERVERS {
            match udp_resolve_one(trimmed, qtype, server, DNS_QUERY_TIMEOUT).await {
                Ok(ips) if !ips.is_empty() => {
                    return Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect());
                }
                Ok(_) => {}
                Err(e) => last_err = e,
            }
        }
    }

    bail!("resolve {trimmed}:{port} failed (system + UDP DNS fallback): {last_err:#}")
}

async fn udp_resolve_one(
    host: &str,
    qtype: u16,
    server: SocketAddr,
    timeout: Duration,
) -> Result<Vec<IpAddr>> {
    let tx_id: u16 = rand::random();
    let query = encode_dns_query(tx_id, host, qtype)?;
    let bind_addr = if server.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        crate::set_bypass_mark(sock.as_raw_fd());
    }
    sock.send_to(&query, server).await?;
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
        .await
        .with_context(|| format!("DNS query to {server} timed out for {host}"))??;
    parse_dns_response(&buf[..n], tx_id, qtype)
}

/// Encode a minimal RFC 1035 recursion-desired DNS query packet.
pub(crate) fn encode_dns_query(tx_id: u16, host: &str, qtype: u16) -> Result<Vec<u8>> {
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        bail!("invalid DNS hostname length: {host}");
    }
    let mut pkt = Vec::with_capacity(12 + host.len() + 6);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 || bytes.iter().any(|b| b.is_ascii_control()) {
            bail!("invalid DNS label in hostname: {host}");
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Ok(pkt)
}

/// Parse A/AAAA answer records from an RFC 1035 DNS response packet.
pub(crate) fn parse_dns_response(pkt: &[u8], expected_tx_id: u16, wanted_qtype: u16) -> Result<Vec<IpAddr>> {
    if pkt.len() < 12 {
        bail!("DNS response too short ({} bytes)", pkt.len());
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if tx_id != expected_tx_id {
        bail!("DNS transaction ID mismatch");
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        bail!("DNS packet is not a response");
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        bail!("DNS error rcode={rcode}");
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        pos = pos
            .checked_add(4)
            .filter(|&end| end <= pkt.len())
            .context("truncated DNS question section")?;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        let header_end = pos
            .checked_add(10)
            .filter(|&end| end <= pkt.len())
            .context("truncated DNS answer header")?;
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos = header_end;
        let rdata = pkt
            .get(pos..pos.checked_add(rdlen).context("DNS rdlen overflow")?)
            .context("truncated DNS answer rdata")?;
        pos += rdlen;

        if rclass != QCLASS_IN || rtype != wanted_qtype {
            continue;
        }
        match (rtype, rdlen) {
            (QTYPE_A, 4) => {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )));
            }
            (QTYPE_AAAA, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            _ => {}
        }
    }
    Ok(ips)
}

/// Advance `pos` past an RFC 1035 domain name (handling compression pointers safely).
fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<usize> {
    let mut jumps = 0u8;
    loop {
        let len = *pkt.get(pos).context("truncated DNS name")?;
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                bail!("truncated DNS compression pointer");
            }
            jumps += 1;
            if jumps > 16 {
                bail!("DNS compression pointer loop");
            }
            return Ok(pos + 2);
        }
        if (len & 0xc0) != 0 {
            bail!("invalid DNS label prefix 0x{len:02x}");
        }
        pos = pos
            .checked_add(1 + len as usize)
            .filter(|&end| end <= pkt.len())
            .context("truncated DNS label")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_valid_dns_query_and_rejects_bad_hosts() {
        let pkt = encode_dns_query(0x1234, "hy2.example.com.", QTYPE_A).unwrap();
        assert_eq!(&pkt[..2], &[0x12, 0x34]);
        assert_eq!(&pkt[2..4], &[0x01, 0x00]); // RD=1
        assert_eq!(&pkt[4..6], &[0x00, 0x01]); // QDCOUNT=1
        assert_eq!(&pkt[12..], b"\x03hy2\x07example\x03com\x00\x00\x01\x00\x01");

        assert!(encode_dns_query(1, "", QTYPE_A).is_err());
        assert!(encode_dns_query(1, "bad..host", QTYPE_A).is_err());
        assert!(encode_dns_query(1, &format!("{}.com", "a".repeat(64)), QTYPE_A).is_err());
    }

    #[test]
    fn parses_a_and_aaaa_responses_with_compression_pointers() {
        let mut resp = vec![
            0xab, 0xcd, // tx_id
            0x81, 0x80, // QR=1, RD=1, RA=1, RCODE=0
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x02, // ANCOUNT=2
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
        ];
        // Question: example.com A IN
        resp.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        // Answer 1: CNAME (pointer to 0x0c) -> should be skipped when wanting A
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x02, 0xc0, 0x0c]);
        // Answer 2: A (pointer to 0x0c) -> 23.254.220.205
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 23, 254, 220, 205]);

        let ips = parse_dns_response(&resp, 0xabcd, QTYPE_A).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(23, 254, 220, 205))]);
        assert!(parse_dns_response(&resp, 0x9999, QTYPE_A).is_err());

        // AAAA response
        let mut resp6 = vec![
            0x11, 0x22, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        resp6.extend_from_slice(b"\x07example\x03com\x00\x00\x1c\x00\x01");
        resp6.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x10]);
        let v6 = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);
        resp6.extend_from_slice(&v6.octets());
        let ips6 = parse_dns_response(&resp6, 0x1122, QTYPE_AAAA).unwrap();
        assert_eq!(ips6, vec![IpAddr::V6(v6)]);
    }

    #[test]
    fn rejects_nxdomain_and_truncated_packets() {
        let nx = [
            0x01, 0x02, 0x81, 0x83, // RCODE=3 (NXDOMAIN)
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(parse_dns_response(&nx, 0x0102, QTYPE_A).is_err());
        assert!(parse_dns_response(&nx[..6], 0x0102, QTYPE_A).is_err());
    }

    #[tokio::test]
    async fn resolve_host_fast_paths_ip_literals() {
        let v4 = resolve_host("23.254.220.205", 443).await.unwrap();
        assert_eq!(v4, "23.254.220.205:443".parse().unwrap());
        let v6 = resolve_host("[2001:db8::1]", 443).await.unwrap();
        assert_eq!(v6, "[2001:db8::1]:443".parse().unwrap());
    }
}
