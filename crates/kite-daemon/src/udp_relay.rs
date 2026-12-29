//! Bidirectional transparent UDP `TPROXY` relay with built-in Split DNS.
//!
//! - DNS (`orig_dst.port() == 53`):
//!   - Direct domains (`cn_direct.txt` / `direct_cn_defaults` / `MODE_DIRECT`)
//!     go directly to `orig_dst` (fallback `223.5.5.5:53`) with `BYPASS_MARK`.
//!   - Proxy & unmatched domains (`MODE_RULE` / `MODE_GLOBAL`) go via RFC 1035
//!     TCP DNS over the currently selected proxy node (`1.1.1.1:53` / `8.8.8.8:53`),
//!     so DNS works uniformly over both VLESS-Reality and Hysteria2 and always
//!     matches the active proxy exit region without pollution or leakage.
//!   - Parsed A/AAAA answers feed `AttributionCache` (strict anti-taint).
//! - Non-DNS UDP (QUIC, STUN/WebRTC, VoIP, games):
//!   - Routed over the active Hysteria2 node (or the fastest healthy Hy2 node
//!     when the primary TCP node is VLESS-Reality).
//!   - Replies are sent back via `IP_TRANSPARENT` + `BYPASS_MARK` with source
//!     spoofed to the real remote endpoint.

use crate::policy::PolicySnapshot;
use crate::rules::{DomainMatch, DomainRules};
use crate::uds_ctl::{MODE_DIRECT, MODE_GLOBAL, MODE_RULE};
use crate::udp_tproxy::{bind_tproxy_udp, recv_tproxy};
use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use kite_dns::{AttributionCache, DomainClass};
use kite_proto::group::NodeGroup;
use kite_proto::hysteria2::{Hy2UdpMessage, Hysteria2Outbound};
use kite_proto::{Outbound, TargetAddr, set_bypass_mark};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Semaphore};
use tracing::{debug, info, warn};

const MAX_UDP_SESSIONS: usize = 4096;
const UDP_SESSION_TTL: Duration = Duration::from_secs(120);
const MAX_DNS_INFLIGHT: usize = 128;
const DNS_TIMEOUT: Duration = Duration::from_millis(2500);
const MAX_DNS_CACHE_ENTRIES: usize = 1024;
const MIN_DNS_CACHE_TTL: Duration = Duration::from_secs(5);
const MAX_DNS_CACHE_TTL: Duration = Duration::from_secs(120);
const CN_DNS_FALLBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 53);
const PROXY_DNS_UPSTREAMS: [SocketAddr; 2] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
];

#[derive(Debug, Default)]
struct DnsRespCache {
    entries: HashMap<(String, u16, bool, Option<String>), (Vec<u8>, Instant)>,
}

impl DnsRespCache {
    fn get(&self, key: &(String, u16, bool, Option<String>), tx_id: &[u8]) -> Option<Vec<u8>> {
        let (resp, exp) = self.entries.get(key)?;
        if Instant::now() >= *exp || resp.len() < 2 || tx_id.len() != 2 {
            return None;
        }
        let mut out = resp.clone();
        out[0] = tx_id[0];
        out[1] = tx_id[1];
        Some(out)
    }

    fn insert(&mut self, key: (String, u16, bool, Option<String>), resp: Vec<u8>, ttl: Duration) {
        if resp.len() < 12 {
            return;
        }
        let now = Instant::now();
        if self.entries.len() >= MAX_DNS_CACHE_ENTRIES {
            self.entries.retain(|_, (_, exp)| *exp > now);
            if self.entries.len() >= MAX_DNS_CACHE_ENTRIES
                && let Some(k) = self.entries.keys().next().cloned()
            {
                self.entries.remove(&k);
            }
        }
        let clamped = ttl.clamp(MIN_DNS_CACHE_TTL, MAX_DNS_CACHE_TTL);
        self.entries.insert(key, (resp, now + clamped));
    }
}

fn parse_dns_qtype(pkt: &[u8]) -> Option<u16> {
    if pkt.len() < 12 {
        return None;
    }
    let next = skip_dns_name(pkt, 12)?;
    let bytes = pkt.get(next..next.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Context shared by the transparent UDP/DNS TPROXY relay.
#[derive(Clone)]
pub struct UdpRelayContext {
    pub rules: Arc<ArcSwap<DomainRules>>,
    pub policy: Arc<ArcSwap<PolicySnapshot>>,
    pub block_udp_ports: Arc<HashSet<u16>>,
    pub node_group: Option<Arc<NodeGroup>>,
    pub hy2_nodes: Vec<Arc<Hysteria2Outbound>>,
    pub dns_cache: Arc<Mutex<AttributionCache>>,
    pub routing_mode: Arc<AtomicU8>,
}

/// Bidirectional client-address <-> Hysteria2 UDP session ID allocator with TTL & cap.
#[derive(Debug, Default)]
pub struct UdpSessionTable {
    next_id: u32,
    by_client: HashMap<SocketAddr, (u32, Instant)>,
    by_session: HashMap<u32, (SocketAddr, Instant)>,
}

impl UdpSessionTable {
    fn evict_expired(&mut self, now: Instant) {
        self.by_client.retain(|_, (id, last)| {
            let keep = now.duration_since(*last) < UDP_SESSION_TTL;
            if !keep {
                self.by_session.remove(id);
            }
            keep
        });
    }

    pub fn get_or_alloc(&mut self, client: SocketAddr) -> u32 {
        let now = Instant::now();
        if let Some((id, last)) = self.by_client.get_mut(&client) {
            *last = now;
            if let Some((_, slast)) = self.by_session.get_mut(id) {
                *slast = now;
            }
            return *id;
        }
        if self.by_client.len() >= MAX_UDP_SESSIONS {
            self.evict_expired(now);
            if self.by_client.len() >= MAX_UDP_SESSIONS
                && let Some((&oldest_client, &(oldest_id, _))) =
                    self.by_client.iter().min_by_key(|(_, (_, t))| *t)
            {
                self.by_client.remove(&oldest_client);
                self.by_session.remove(&oldest_id);
            }
        }
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let id = self.next_id;
        self.by_client.insert(client, (id, now));
        self.by_session.insert(id, (client, now));
        id
    }

    pub fn client_for_session(&self, session_id: u32) -> Option<SocketAddr> {
        self.by_session.get(&session_id).map(|(addr, _)| *addr)
    }

    #[allow(dead_code)]
    pub fn clear(&mut self) {
        self.by_client.clear();
        self.by_session.clear();
    }
}

/// Bind dual-stack loopback UDP `TPROXY` sockets (`127.0.0.1:<port>` + `[::1]:<port>`).
/// Using `port = 0` allocates an ephemeral high port with zero LAN exposure.
pub fn bind_dual_stack_udp_tproxy(
    port: u16,
) -> Result<(
    tokio::io::unix::AsyncFd<OwnedFd>,
    Option<tokio::io::unix::AsyncFd<OwnedFd>>,
    u16,
)> {
    let v4 = bind_tproxy_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))?;
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockname(
            v4.get_ref().as_raw_fd(),
            (&mut sa as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("getsockname(udp_tproxy_v4)");
    }
    let actual_port = u16::from_be(sa.sin_port);
    let v6 = bind_tproxy_udp(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), actual_port)).ok();
    Ok((v4, v6, actual_port))
}

/// Send a UDP reply back to `client` with source address spoofed to `from`
/// using an `IP_TRANSPARENT` + `BYPASS_MARK` socket so the reply never loops.
fn send_transparent_reply(
    from: SocketAddr,
    client: SocketAddr,
    payload: &[u8],
) -> std::io::Result<()> {
    if from.is_ipv6() != client.is_ipv6() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "UDP reply address family mismatch",
        ));
    }
    let is_v6 = from.is_ipv6();
    let family = if is_v6 { libc::AF_INET6 } else { libc::AF_INET };
    let raw = unsafe { libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    set_bypass_mark(fd.as_raw_fd());
    let one: libc::c_int = 1;
    let level = if is_v6 { libc::SOL_IPV6 } else { libc::SOL_IP };
    let opt = if is_v6 {
        libc::IPV6_TRANSPARENT
    } else {
        libc::IP_TRANSPARENT
    };
    let rc1 = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            opt,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc1 != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let rc2 = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc2 != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let rc = match from {
        SocketAddr::V4(v4) => {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&sa as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let std_sock = std::net::UdpSocket::from(fd);
    std_sock.send_to(payload, client)?;
    Ok(())
}

/// Safely decode the first question domain name (`qname`) from an RFC 1035 DNS packet.
pub fn parse_dns_qname(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut out = String::new();
    let mut total_labels = 0u8;
    loop {
        let len = *pkt.get(pos)? as usize;
        if len == 0 {
            break;
        }
        if (len & 0xc0) != 0 || total_labels > 64 {
            return None;
        }
        let start = pos + 1;
        let end = start.checked_add(len)?;
        let label = pkt.get(start..end)?;
        if !out.is_empty() {
            out.push('.');
        }
        for &b in label {
            out.push((b as char).to_ascii_lowercase());
        }
        pos = end;
        total_labels += 1;
    }
    (!out.is_empty()).then_some(out)
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0u8;
    loop {
        let len = *pkt.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            return Some(pos + 2);
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + len as usize)?;
        if pos > pkt.len() {
            return None;
        }
    }
}

/// Parse A and AAAA answer records `(ip, ttl)` from a raw DNS response packet.
pub fn parse_dns_answer_ips(pkt: &[u8]) -> Vec<(IpAddr, Duration)> {
    let mut out = Vec::new();
    if pkt.len() < 12 {
        return out;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000f) != 0 {
        return out;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return out;
        };
        let Some(end) = next.checked_add(4) else {
            return out;
        };
        if end > pkt.len() {
            return out;
        }
        pos = end;
    }
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return out;
        };
        let Some(hdr_end) = next.checked_add(10) else {
            return out;
        };
        if hdr_end > pkt.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let ttl = u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        pos = hdr_end;
        let Some(end) = pos.checked_add(rdlen) else {
            return out;
        };
        let Some(rdata) = pkt.get(pos..end) else {
            return out;
        };
        pos = end;
        if rclass != 1 {
            continue;
        }
        match (rtype, rdlen) {
            (1, 4) => out.push((
                IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])),
                Duration::from_secs(ttl as u64),
            )),
            (28, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(rdata);
                out.push((IpAddr::V6(Ipv6Addr::from(o)), Duration::from_secs(ttl as u64)));
            }
            _ => {}
        }
    }
    out
}

async fn forward_dns_direct(query: &[u8], upstream: SocketAddr) -> Result<Vec<u8>> {
    let bind_addr = if upstream.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    set_bypass_mark(sock.as_raw_fd());
    sock.send_to(query, upstream).await?;
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(DNS_TIMEOUT, sock.recv_from(&mut buf))
        .await
        .with_context(|| format!("direct DNS timeout to {upstream}"))??;
    buf.truncate(n);
    Ok(buf)
}

fn build_empty_dns_reply(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let qend = skip_dns_name(query, 12)? + 4;
    if qend > query.len() {
        return None;
    }
    let mut out = Vec::with_capacity(qend);
    out.extend_from_slice(&query[..2]); // tx_id
    out.extend_from_slice(&[0x81, 0x80 | (rcode & 0x0f)]); // QR=1, RD=1, RA=1, RCODE
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // QD=1, AN/NS/AR=0
    out.extend_from_slice(&query[12..qend]);
    Some(out)
}

async fn forward_dns_via_proxy(
    query: &[u8],
    group: &NodeGroup,
    pin_node: Option<&str>,
) -> Result<Vec<u8>> {
    let mut candidates = Vec::new();
    if let Some(pin) = pin_node
        && let Some(node) = group.find_by_name(pin)
    {
        candidates.push(node);
    }
    for n in group.ordered_healthy() {
        if !candidates.iter().any(|c| c.name() == n.name()) {
            candidates.push(n);
        }
    }
    let mut last_err = anyhow::anyhow!("no proxy node available for DNS");
    for node in candidates.into_iter().take(2) {
        for &upstream in &PROXY_DNS_UPSTREAMS {
            let res = tokio::time::timeout(DNS_TIMEOUT, async {
                let mut stream = node.connect_tcp(TargetAddr::Socket(upstream)).await?;
                let mut framed = Vec::with_capacity(2 + query.len());
                framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
                framed.extend_from_slice(query);
                stream.write_all(&framed).await?;
                stream.flush().await?;
                let mut len_buf = [0u8; 2];
                stream.read_exact(&mut len_buf).await?;
                let resp_len = u16::from_be_bytes(len_buf) as usize;
                if resp_len == 0 || resp_len > 8192 {
                    anyhow::bail!("invalid TCP DNS response length {resp_len}");
                }
                let mut resp = vec![0u8; resp_len];
                stream.read_exact(&mut resp).await?;
                Ok::<Vec<u8>, anyhow::Error>(resp)
            })
            .await;
            match res {
                Ok(Ok(resp)) => {
                    let rcode = resp.get(3).map(|b| b & 0x0f).unwrap_or(2);
                    if rcode == 0 || rcode == 3 {
                        return Ok(resp);
                    }
                    last_err = anyhow::anyhow!(
                        "proxy DNS rcode={rcode} from {upstream} via {}",
                        node.name()
                    );
                }
                Ok(Err(e)) => last_err = e,
                Err(_) => last_err = anyhow::anyhow!("proxy DNS timeout via {}", node.name()),
            }
        }
    }
    Err(last_err)
}

async fn handle_dns_query(
    query: Vec<u8>,
    client: SocketAddr,
    orig_dst: SocketAddr,
    ctx: UdpRelayContext,
    resp_cache: Arc<Mutex<DnsRespCache>>,
) {
    let qname = parse_dns_qname(&query);
    let qtype = parse_dns_qtype(&query).unwrap_or(1);
    let cur_mode = ctx.routing_mode.load(Ordering::Relaxed);
    let rules_snap = ctx.rules.load();
    if let Some(ref host) = qname
        && rules_snap.is_blocked(host)
    {
        if let Some(nx) = build_empty_dns_reply(&query, 3) {
            let _ = send_transparent_reply(orig_dst, client, &nx);
        }
        debug!(qname = %host, "blocked DNS query (NXDOMAIN)");
        return;
    }
    let pin_node = if cur_mode == MODE_RULE {
        qname
            .as_deref()
            .and_then(|d| rules_snap.match_pin(d).map(str::to_string))
    } else {
        None
    };
    let dm = qname
        .as_deref()
        .map(|d| rules_snap.match_domain(d))
        .unwrap_or(DomainMatch::Unmatched);
    let use_proxy = match cur_mode {
        MODE_DIRECT => false,
        MODE_GLOBAL => true,
        _ => pin_node.is_some() || !matches!(dm, DomainMatch::Direct),
    };
    // Suppress AAAA answers for proxied domains so IPv4-only VPS nodes don't stall
    // or reject connections with `cannot assign requested address` on IPv6 targets.
    if use_proxy && qtype == 28 {
        if let Some(empty) = build_empty_dns_reply(&query, 0) {
            let _ = send_transparent_reply(orig_dst, client, &empty);
        }
        debug!(qname = qname.as_deref().unwrap_or("<unknown>"), "suppressed AAAA for proxied domain");
        return;
    }

    let cache_key = qname
        .as_ref()
        .map(|h| (h.clone(), qtype, use_proxy, pin_node.clone()));
    if let (Some(key), true) = (&cache_key, query.len() >= 2)
        && let Some(cached) = resp_cache.lock().await.get(key, &query[..2])
    {
        let _ = send_transparent_reply(orig_dst, client, &cached);
        return;
    }

    let resp = if use_proxy {
        if let Some(ref group) = ctx.node_group {
            forward_dns_via_proxy(&query, group, pin_node.as_deref()).await
        } else {
            forward_dns_direct(&query, orig_dst).await
        }
    } else {
        match forward_dns_direct(&query, orig_dst).await {
            Ok(r) => Ok(r),
            Err(e) if orig_dst != CN_DNS_FALLBACK => {
                debug!(%orig_dst, error = %e, "direct DNS failed; retrying CN fallback");
                forward_dns_direct(&query, CN_DNS_FALLBACK).await
            }
            Err(e) => Err(e),
        }
    };

    match resp {
        Ok(bytes) => {
            let answers = parse_dns_answer_ips(&bytes);
            if let Some(ref host) = qname {
                let class = if use_proxy {
                    DomainClass::Proxy
                } else {
                    DomainClass::Direct
                };
                if !answers.is_empty() {
                    let mut cache = ctx.dns_cache.lock().await;
                    for (ip, ttl) in &answers {
                        cache.record_answer(host, class, *ip, *ttl);
                    }
                }
            }
            if let Some(key) = cache_key {
                let min_ttl = answers
                    .iter()
                    .map(|(_, t)| *t)
                    .min()
                    .unwrap_or(Duration::from_secs(30));
                if !answers.is_empty() {
                    resp_cache.lock().await.insert(key, bytes.clone(), min_ttl);
                }
            }
            if let Err(e) = send_transparent_reply(orig_dst, client, &bytes) {
                debug!(%orig_dst, %client, error = %e, "DNS transparent reply failed");
            } else {
                debug!(
                    qname = qname.as_deref().unwrap_or("<unknown>"),
                    use_proxy,
                    %orig_dst,
                    bytes = bytes.len(),
                    "DNS transparent reply OK"
                );
            }
        }
        Err(e) => {
            debug!(
                qname = qname.as_deref().unwrap_or("<unknown>"),
                use_proxy,
                error = %format!("{e:#}"),
                "DNS query failed"
            );
        }
    }
}

fn select_hy2_node(ctx: &UdpRelayContext, pin_node: Option<&str>) -> Option<Arc<Hysteria2Outbound>> {
    if ctx.hy2_nodes.is_empty() {
        return None;
    }
    if let Some(ref group) = ctx.node_group {
        // Pinned domain/CIDR node takes top priority (e.g. Meta -> SG).
        if let Some(pin) = pin_node
            && let Some(pinned) = group.find_by_name(pin)
        {
            if let Some(h) = ctx.hy2_nodes.iter().find(|h| h.name() == pinned.name()) {
                return Some(Arc::clone(h));
            }
            if let Some(host) = pinned.server_host()
                && let Some(h) = ctx
                    .hy2_nodes
                    .iter()
                    .find(|h| h.server_host() == Some(host))
            {
                return Some(Arc::clone(h));
            }
        }
        // Next priority: match the active TCP node's exact server IP/host so
        // TCP, DNS, and UDP/STUN/WebRTC always share the SAME exit IP & country.
        if let Some(active) = group.select_best() {
            if let Some(h) = ctx.hy2_nodes.iter().find(|h| h.name() == active.name()) {
                return Some(Arc::clone(h));
            }
            if let Some(host) = active.server_host()
                && let Some(h) = ctx
                    .hy2_nodes
                    .iter()
                    .find(|h| h.server_host() == Some(host))
            {
                return Some(Arc::clone(h));
            }
        }
        // Fallback: fastest healthy Hy2 node.
        for candidate in group.ordered_healthy() {
            if let Some(h) = ctx.hy2_nodes.iter().find(|h| h.name() == candidate.name()) {
                return Some(Arc::clone(h));
            }
        }
    }
    ctx.hy2_nodes.first().cloned()
}

/// Spawn dual-stack loopback UDP/DNS `TPROXY` relay tasks.
pub fn spawn_udp_tproxy_relay_with_sockets(
    v4: tokio::io::unix::AsyncFd<OwnedFd>,
    v6: Option<tokio::io::unix::AsyncFd<OwnedFd>>,
    ctx: UdpRelayContext,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();
    let sessions = Arc::new(Mutex::new(UdpSessionTable::default()));
    let dns_sem = Arc::new(Semaphore::new(MAX_DNS_INFLIGHT));
    let resp_cache = Arc::new(Mutex::new(DnsRespCache::default()));

    let sockets: Vec<tokio::io::unix::AsyncFd<OwnedFd>> = std::iter::once(v4).chain(v6).collect();
    for sock in sockets {
        let ctx = ctx.clone();
        let sessions = Arc::clone(&sessions);
        let dns_sem = Arc::clone(&dns_sem);
        let resp_cache = Arc::clone(&resp_cache);
        handles.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            let mut pkt_id: u16 = 0;
            loop {
                match recv_tproxy(&sock, &mut buf).await {
                    Ok(dg) => {
                        let Some(orig_dst) = dg.orig_dst else {
                            continue;
                        };
                        if orig_dst.port() == 53 {
                            let Ok(permit) = Arc::clone(&dns_sem).try_acquire_owned() else {
                                continue;
                            };
                            let query = buf[..dg.len].to_vec();
                            let c = ctx.clone();
                            let rc = Arc::clone(&resp_cache);
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_dns_query(query, dg.src, orig_dst, c, rc).await;
                            });
                            continue;
                        }

                        // Drop blocked UDP ports (e.g. WebRTC STUN 19302/3478/5349/10000/5350).
                        if ctx.block_udp_ports.contains(&orig_dst.port()) {
                            debug!(%orig_dst, "dropped UDP packet on blocked port");
                            continue;
                        }
                        let cached_domain = ctx
                            .dns_cache
                            .lock()
                            .await
                            .lookup_domain(orig_dst.ip())
                            .map(|(d, _)| d.to_string());
                        let rules_snap = ctx.rules.load();
                        if let Some(ref host) = cached_domain {
                            if rules_snap.is_blocked(host) {
                                debug!(%orig_dst, domain = %host, "dropped UDP packet for blocked domain");
                                continue;
                            }
                            if orig_dst.port() == 443 && rules_snap.is_quic_blocked(host) {
                                debug!(%orig_dst, domain = %host, "dropped QUIC UDP/443 packet");
                                continue;
                            }
                        }
                        let pin_node = if ctx.routing_mode.load(Ordering::Relaxed) == MODE_RULE {
                            cached_domain
                                .as_deref()
                                .and_then(|d| rules_snap.match_pin(d).map(str::to_string))
                                .or_else(|| {
                                    ctx.policy
                                        .load()
                                        .match_cidr_pin(orig_dst.ip())
                                        .map(str::to_string)
                                })
                        } else {
                            None
                        };

                        // Non-DNS UDP (QUIC, STUN/WebRTC, VoIP, games) via Hy2 datagrams.
                        let Some(hy2) = select_hy2_node(&ctx, pin_node.as_deref()) else {
                            debug!(%orig_dst, "no Hysteria2 node available for UDP forward");
                            continue;
                        };
                        let session_id = sessions.lock().await.get_or_alloc(dg.src);
                        pkt_id = pkt_id.wrapping_add(1);
                        let msg = Hy2UdpMessage {
                            session_id,
                            packet_id: pkt_id,
                            frag_id: 0,
                            frag_count: 1,
                            addr: orig_dst.to_string(),
                            payload: buf[..dg.len].to_vec(),
                        };
                        if let Err(e) = hy2.send_udp(&msg).await {
                            debug!(%orig_dst, node = %hy2.name(), error = %e, "Hy2 UDP forward failed");
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "UDP TPROXY recv error");
                    }
                }
            }
        }));
    }

    // Downlink: recv_udp from every Hy2 node -> IP_TRANSPARENT spoofed reply.
    for hy2_rx in &ctx.hy2_nodes {
        let hy2_rx = Arc::clone(hy2_rx);
        let sessions_rx = Arc::clone(&sessions);
        handles.push(tokio::spawn(async move {
            loop {
                match hy2_rx.recv_udp().await {
                    Ok(msg) => {
                        let Some(client) =
                            sessions_rx.lock().await.client_for_session(msg.session_id)
                        else {
                            continue;
                        };
                        let Ok(from) = msg.addr.parse::<SocketAddr>() else {
                            continue;
                        };
                        if let Err(e) = send_transparent_reply(from, client, &msg.payload) {
                            debug!(%from, %client, error = %e, "UDP transparent reply failed");
                        }
                    }
                    Err(e) => {
                        debug!(node = %hy2_rx.name(), error = %e, "Hy2 UDP recv paused");
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    }
                }
            }
        }));
    }

    info!(hy2_nodes = ctx.hy2_nodes.len(), "transparent UDP + Split DNS TPROXY relay active");
    handles
}

/// Legacy single-Hy2 entry point kept for compatibility with existing callers.
#[allow(dead_code)]
pub fn spawn_udp_tproxy_relay(
    port: u16,
    hy2: Arc<Hysteria2Outbound>,
) -> Result<Vec<tokio::task::JoinHandle<()>>> {
    let (v4, v6, _actual) = bind_dual_stack_udp_tproxy(port)?;
    Ok(spawn_udp_tproxy_relay_with_sockets(
        v4,
        v6,
        UdpRelayContext {
            rules: Arc::new(ArcSwap::from_pointee(DomainRules::default())),
            policy: Arc::new(ArcSwap::from_pointee(PolicySnapshot::build(
                1,
                &crate::config::PolicyConfig::default(),
            ))),
            block_udp_ports: Arc::new(HashSet::new()),
            node_group: None,
            hy2_nodes: vec![hy2],
            dns_cache: Arc::new(Mutex::new(AttributionCache::new(1))),
            routing_mode: Arc::new(AtomicU8::new(MODE_RULE)),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_and_reverses_udp_session_ids() {
        let mut table = UdpSessionTable::default();
        let c1: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let c2: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let id1 = table.get_or_alloc(c1);
        let id2 = table.get_or_alloc(c2);
        assert_ne!(id1, id2);
        assert_eq!(table.get_or_alloc(c1), id1);
        assert_eq!(table.client_for_session(id1), Some(c1));
        assert_eq!(table.client_for_session(id2), Some(c2));
        table.clear();
        assert_eq!(table.client_for_session(id1), None);
    }

    #[test]
    fn parses_dns_qname_and_answer_ips_safely() {
        let mut pkt = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(b"\x03www\x06Google\x03com\x00\x00\x01\x00\x01");
        pkt.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 142, 250, 74,
            100,
        ]);
        assert_eq!(parse_dns_qname(&pkt).as_deref(), Some("www.google.com"));
        let ans = parse_dns_answer_ips(&pkt);
        assert_eq!(
            ans,
            vec![(
                IpAddr::V4(Ipv4Addr::new(142, 250, 74, 100)),
                Duration::from_secs(120)
            )]
        );
        assert_eq!(parse_dns_qname(&pkt[..5]), None);
        assert!(parse_dns_answer_ips(&pkt[..5]).is_empty());
    }
}
