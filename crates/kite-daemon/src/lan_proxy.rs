//! Pure-Rust LAN Mixed Proxy (HTTP CONNECT + SOCKS5 on :7890) and
//! Hotspot Transparent TCP REDIRECT listener (`SO_ORIGINAL_DST` on :12348).
//!
//! Both listeners share the daemon's `DomainRules`, `NodeGroup`, `routing_mode`,
//! and `RuntimeStats` (`tx/rx` live byte counters + recent connections ring),
//! and can be enabled/disabled live via UDS without restarting the daemon.

use crate::rules::{DomainMatch, DomainRules};
use crate::sniffer::sniff_domain;
use crate::uds_ctl::{
    ConnRecord, MODE_DIRECT, MODE_GLOBAL, RuntimeStats, SwitchEpoch, is_switch_triggered,
    wait_for_switch,
};
use anyhow::Result;
use arc_swap::ArcSwap;
use kite_proto::{DirectOutbound, Outbound, TargetAddr, group::NodeGroup};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::AsRawFd;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::task::{Context as TaskCtx, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};
use tracing::{debug, info, warn};

pub const DEFAULT_LAN_PORT: u16 = 7890;
pub const DEFAULT_HOTSPOT_PORT: u16 = 12348;
const SO_ORIGINAL_DST: libc::c_int = 80;
const MAX_SHARE_CONNS: usize = 256;
const SHARE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub struct ShareContext {
    pub rules: Arc<ArcSwap<DomainRules>>,
    pub node_group: Option<Arc<NodeGroup>>,
    pub routing_mode: Arc<AtomicU8>,
    pub stats: Arc<RuntimeStats>,
    pub lan_enabled: Arc<AtomicBool>,
    pub hotspot_enabled: Arc<AtomicBool>,
    pub share_notify: Arc<Notify>,
    pub switch_tx: Arc<tokio::sync::watch::Sender<SwitchEpoch>>,
}

fn is_allowed_lan_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback() || v4.is_private() || v4.is_link_local()
            } else {
                v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local()
            }
        }
    }
}

/// Block loopback, unspecified, link-local, RFC1918 private, and IPv6 ULA
/// destinations for LAN/hotspot proxy clients (matches `KITENEXT_AP` firewall).
fn is_forbidden_direct_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_unspecified() || v4.is_private() || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback() || v4.is_unspecified() || v4.is_private() || v4.is_link_local()
            } else {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
            }
        }
    }
}

fn is_loopback_target(target: &TargetAddr) -> bool {
    match target {
        TargetAddr::Socket(sa) => is_forbidden_direct_ip(sa.ip()),
        TargetAddr::Domain(host, _) => {
            let h = host.trim().to_ascii_lowercase();
            if h == "localhost" || h.ends_with(".localhost") {
                return true;
            }
            if let Ok(ip) = h.parse::<IpAddr>() {
                return is_forbidden_direct_ip(ip);
            }
            false
        }
    }
}

struct ShareCounting<S> {
    inner: S,
    stats: Arc<RuntimeStats>,
}

impl<S: AsyncRead + Unpin> AsyncRead for ShareCounting<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before) as u64;
            if delta > 0 {
                self.stats.rx_bytes.fetch_add(delta, Ordering::Relaxed);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShareCounting<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res
            && *n > 0
        {
            self.stats.tx_bytes.fetch_add(*n as u64, Ordering::Relaxed);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Manage the LAN Mixed HTTP/SOCKS5 listener (`0.0.0.0:7890`) and Hotspot
/// transparent `SO_ORIGINAL_DST` listener (`0.0.0.0:12348`) on demand:
/// sockets are ONLY bound while their toggle is enabled, and closed immediately
/// when disabled via UDS.
pub async fn spawn_share_listeners(ctx: ShareContext) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();
    let lan_sem = Arc::new(Semaphore::new(MAX_SHARE_CONNS));
    let ap_sem = Arc::new(Semaphore::new(MAX_SHARE_CONNS));

    {
        let ctx = ctx.clone();
        handles.push(tokio::spawn(async move {
            loop {
                while !ctx.lan_enabled.load(Ordering::Relaxed) {
                    ctx.share_notify.notified().await;
                }
                let listener = match TcpListener::bind(("0.0.0.0", DEFAULT_LAN_PORT)).await {
                    Ok(l) => l,
                    Err(e) => {
                        warn!(port = DEFAULT_LAN_PORT, error = %e, "LAN proxy bind failed");
                        ctx.lan_enabled.store(false, Ordering::Relaxed);
                        continue;
                    }
                };
                info!(port = DEFAULT_LAN_PORT, "LAN mixed HTTP/SOCKS5 proxy opened");
                loop {
                    tokio::select! {
                        _ = ctx.share_notify.notified() => {
                            if !ctx.lan_enabled.load(Ordering::Relaxed) {
                                info!(port = DEFAULT_LAN_PORT, "LAN proxy closed");
                                break;
                            }
                        }
                        res = listener.accept() => match res {
                            Ok((stream, peer)) => {
                                if !is_allowed_lan_peer(peer.ip()) {
                                    warn!(%peer, "rejected non-LAN client on mixed proxy");
                                    drop(stream);
                                    continue;
                                }
                                let Ok(permit) = Arc::clone(&lan_sem).try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                let c = ctx.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = handle_mixed_client(stream, peer, c).await {
                                        debug!(%peer, error = %e, "LAN proxy client ended");
                                    }
                                });
                            }
                            Err(e) => warn!(error = %e, "LAN proxy accept error"),
                        }
                    }
                }
            }
        }));
    }

    {
        handles.push(tokio::spawn(async move {
            loop {
                while !ctx.hotspot_enabled.load(Ordering::Relaxed) {
                    ctx.share_notify.notified().await;
                }
                let listener = match TcpListener::bind(("0.0.0.0", DEFAULT_HOTSPOT_PORT)).await {
                    Ok(l) => l,
                    Err(e) => {
                        warn!(port = DEFAULT_HOTSPOT_PORT, error = %e, "Hotspot bind failed");
                        ctx.hotspot_enabled.store(false, Ordering::Relaxed);
                        continue;
                    }
                };
                info!(port = DEFAULT_HOTSPOT_PORT, "Hotspot transparent REDIRECT listener opened");
                loop {
                    tokio::select! {
                        _ = ctx.share_notify.notified() => {
                            if !ctx.hotspot_enabled.load(Ordering::Relaxed) {
                                info!(port = DEFAULT_HOTSPOT_PORT, "Hotspot listener closed");
                                break;
                            }
                        }
                        res = listener.accept() => match res {
                            Ok((stream, peer)) => {
                                if !is_allowed_lan_peer(peer.ip()) {
                                    drop(stream);
                                    continue;
                                }
                                let Ok(permit) = Arc::clone(&ap_sem).try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                let c = ctx.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = handle_hotspot_client(stream, peer, c).await {
                                        debug!(%peer, error = %e, "Hotspot client ended");
                                    }
                                });
                            }
                            Err(e) => warn!(error = %e, "Hotspot accept error"),
                        }
                    }
                }
            }
        }));
    }

    handles
}

async fn dial_and_relay(
    mut client: TcpStream,
    target: TargetAddr,
    source_tag: &str,
    ctx: &ShareContext,
    initial_payload: Option<&[u8]>,
) -> Result<()> {
    if is_loopback_target(&target) {
        anyhow::bail!("blocked loopback SSRF target {target}");
    }
    let domain = match &target {
        TargetAddr::Domain(h, _) => Some(h.as_str()),
        TargetAddr::Socket(_) => None,
    };
    let rules_snap = ctx.rules.load();
    let dm = domain
        .map(|d| rules_snap.match_domain(d))
        .unwrap_or(DomainMatch::Unmatched);
    let mode = ctx.routing_mode.load(Ordering::Relaxed);
    let use_proxy = match mode {
        MODE_DIRECT => false,
        MODE_GLOBAL => true,
        _ => dm != DomainMatch::Direct,
    };
    let mut switch_rx = ctx.switch_tx.subscribe();
    let start_epoch = *switch_rx.borrow_and_update();
    let selected = if use_proxy {
        ctx.node_group.as_ref().and_then(|g| g.select_best())
    } else {
        None
    };
    let node_label = selected
        .as_ref()
        .map(|n| n.name().to_string())
        .unwrap_or_else(|| "direct".to_string());
    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    ctx.stats.push_conn(ConnRecord {
        pkg: source_tag.to_string(),
        domain: domain.unwrap_or("").to_string(),
        target: target.to_string(),
        route: if use_proxy { "proxy".into() } else { "direct".into() },
        node: node_label,
        ts: now_sec,
    });

    let mut outbound = if let Some(ob) = selected {
        ob.connect_tcp(target).await?
    } else {
        // Resolve locally before direct connect to block DNS-rebinding SSRF to loopback.
        let safe_target = match target {
            TargetAddr::Socket(sa) => {
                if is_forbidden_direct_ip(sa.ip()) {
                    anyhow::bail!("blocked direct loopback target {sa}");
                }
                TargetAddr::Socket(sa)
            }
            TargetAddr::Domain(host, port) => {
                let mut chosen: Option<SocketAddr> = None;
                let addrs = tokio::time::timeout(
                    SHARE_HANDSHAKE_TIMEOUT,
                    tokio::net::lookup_host((host.as_str(), port)),
                )
                .await??;
                for sa in addrs {
                    if is_forbidden_direct_ip(sa.ip()) {
                        anyhow::bail!("blocked DNS-rebound loopback target {host} -> {sa}");
                    }
                    if chosen.is_none() {
                        chosen = Some(sa);
                    }
                }
                let sa = chosen.ok_or_else(|| anyhow::anyhow!("cannot resolve {host}:{port}"))?;
                TargetAddr::Socket(sa)
            }
        };
        DirectOutbound::default().connect_tcp(safe_target).await?
    };
    if let Some(data) = initial_payload {
        outbound.write_all(data).await?;
    }
    if is_switch_triggered(start_epoch, *switch_rx.borrow_and_update(), use_proxy) {
        debug!(%source_tag, "dropped newly dialed share relay due to node/mode switch");
        return Ok(());
    }
    ctx.stats.active_conns.fetch_add(1, Ordering::Relaxed);
    let mut counted = ShareCounting {
        inner: outbound,
        stats: Arc::clone(&ctx.stats),
    };
    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut client, &mut counted) => {}
        _ = wait_for_switch(&mut switch_rx, start_epoch, use_proxy) => {
            debug!(%source_tag, "closed active share relay due to node/mode switch");
        }
    }
    ctx.stats.active_conns.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

async fn handle_mixed_client(stream: TcpStream, peer: SocketAddr, ctx: ShareContext) -> Result<()> {
    let mut peek = [0u8; 1];
    tokio::time::timeout(SHARE_HANDSHAKE_TIMEOUT, stream.peek(&mut peek)).await??;
    let tag = format!("lan:{}", peer.ip());
    if peek[0] == 0x05 {
        handle_socks5(stream, &tag, &ctx).await
    } else {
        handle_http_proxy(stream, &tag, &ctx).await
    }
}

async fn handle_socks5(mut s: TcpStream, tag: &str, ctx: &ShareContext) -> Result<()> {
    let target = tokio::time::timeout(SHARE_HANDSHAKE_TIMEOUT, async {
        let mut hdr = [0u8; 2];
        s.read_exact(&mut hdr).await?;
        let nmethods = hdr[1] as usize;
        let mut methods = vec![0u8; nmethods];
        s.read_exact(&mut methods).await?;
        s.write_all(&[0x05, 0x00]).await?; // NO AUTH

        let mut req = [0u8; 4];
        s.read_exact(&mut req).await?;
        if req[1] != 0x01 {
            // CONNECT only
            s.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            anyhow::bail!("unsupported SOCKS5 cmd {}", req[1]);
        }
        let target = match req[3] {
            0x01 => {
                let mut b = [0u8; 6];
                s.read_exact(&mut b).await?;
                let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                let port = u16::from_be_bytes([b[4], b[5]]);
                TargetAddr::Socket(SocketAddr::from((ip, port)))
            }
            0x03 => {
                let mut lb = [0u8; 1];
                s.read_exact(&mut lb).await?;
                let mut db = vec![0u8; lb[0] as usize + 2];
                s.read_exact(&mut db).await?;
                let port = u16::from_be_bytes([db[db.len() - 2], db[db.len() - 1]]);
                let host = String::from_utf8_lossy(&db[..db.len() - 2]).into_owned();
                TargetAddr::Domain(host, port)
            }
            0x04 => {
                let mut b = [0u8; 18];
                s.read_exact(&mut b).await?;
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&b[..16]);
                let port = u16::from_be_bytes([b[16], b[17]]);
                TargetAddr::Socket(SocketAddr::from((Ipv6Addr::from(oct), port)))
            }
            other => anyhow::bail!("unsupported SOCKS5 atyp {other}"),
        };
        if is_loopback_target(&target) {
            s.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            anyhow::bail!("blocked loopback SSRF target {target}");
        }
        s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        Ok::<_, anyhow::Error>(target)
    })
    .await??;
    dial_and_relay(s, target, tag, ctx, None).await
}

async fn handle_http_proxy(mut s: TcpStream, tag: &str, ctx: &ShareContext) -> Result<()> {
    let buf = tokio::time::timeout(SHARE_HANDSHAKE_TIMEOUT, async {
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 2048];
        loop {
            let n = s.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            if buf.len() >= MAX_HTTP_HEADER_BYTES {
                anyhow::bail!("HTTP proxy header too large");
            }
        }
        Ok::<_, anyhow::Error>(buf)
    })
    .await??;
    if buf.is_empty() {
        return Ok(());
    }
    let req_str = String::from_utf8_lossy(&buf);
    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(uri, 443)?;
        let target = TargetAddr::Domain(host, port);
        if is_loopback_target(&target) {
            s.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await?;
            anyhow::bail!("blocked loopback SSRF target {target}");
        }
        s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
        dial_and_relay(s, target, tag, ctx, None).await
    } else {
        let host_hdr = req_str
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("host").then(|| v.trim())
            })
            .or_else(|| uri.strip_prefix("http://").and_then(|u| u.split('/').next()))
            .ok_or_else(|| anyhow::anyhow!("missing HTTP Host"))?;
        let (host, port) = parse_host_port(host_hdr, 80)?;
        dial_and_relay(s, TargetAddr::Domain(host, port), tag, ctx, Some(&buf)).await
    }
}

fn parse_host_port(s: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[')
        && let Some((h, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Ok((h.to_string(), port));
    }
    if let Some((h, p)) = s.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Ok((h.to_string(), port));
    }
    Ok((s.to_string(), default_port))
}

fn get_original_dst_v4(stream: &TcpStream) -> Result<SocketAddr> {
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut sa as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
    let port = u16::from_be(sa.sin_port);
    Ok(SocketAddr::from((ip, port)))
}

async fn handle_hotspot_client(stream: TcpStream, peer: SocketAddr, ctx: ShareContext) -> Result<()> {
    let orig = get_original_dst_v4(&stream)?;
    let mut peek_buf = [0u8; 1024];
    let sniffed = match tokio::time::timeout(
        std::time::Duration::from_millis(30),
        stream.peek(&mut peek_buf),
    )
    .await
    {
        Ok(Ok(n)) if n > 0 => sniff_domain(&peek_buf[..n]),
        _ => None,
    };
    let target = match sniffed {
        Some(host) => TargetAddr::Domain(host, orig.port()),
        None => TargetAddr::Socket(orig),
    };
    let tag = format!("hotspot:{}", peer.ip());
    dial_and_relay(stream, target, &tag, &ctx, None).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_connect_host_and_port() {
        assert_eq!(parse_host_port("example.com:443", 443).unwrap(), ("example.com".into(), 443));
        assert_eq!(parse_host_port("example.com", 80).unwrap(), ("example.com".into(), 80));
        assert_eq!(parse_host_port("[::1]:8443", 443).unwrap(), ("::1".into(), 8443));
    }

    #[test]
    fn blocks_public_peers_and_loopback_targets() {
        assert!(is_allowed_lan_peer("127.0.0.1".parse().unwrap()));
        assert!(is_allowed_lan_peer("192.168.1.50".parse().unwrap()));
        assert!(is_allowed_lan_peer("10.0.0.8".parse().unwrap()));
        assert!(!is_allowed_lan_peer("8.8.8.8".parse().unwrap()));
        assert!(is_loopback_target(&TargetAddr::Domain("localhost".into(), 80)));
        assert!(is_loopback_target(&TargetAddr::Socket("127.0.0.1:8080".parse().unwrap())));
        assert!(is_loopback_target(&TargetAddr::Socket("192.168.1.1:80".parse().unwrap())));
        assert!(is_loopback_target(&TargetAddr::Socket("10.0.0.1:80".parse().unwrap())));
        assert!(is_loopback_target(&TargetAddr::Socket("169.254.1.1:80".parse().unwrap())));
        assert!(is_loopback_target(&TargetAddr::Socket("[fd00::1]:80".parse().unwrap())));
        assert!(is_loopback_target(&TargetAddr::Socket("[fe80::1]:80".parse().unwrap())));
        assert!(is_loopback_target(&TargetAddr::Socket("[::ffff:192.168.1.1]:80".parse().unwrap())));
        assert!(!is_loopback_target(&TargetAddr::Socket("1.1.1.1:443".parse().unwrap())));
        assert!(!is_loopback_target(&TargetAddr::Domain("example.com".into(), 443)));
    }
}
