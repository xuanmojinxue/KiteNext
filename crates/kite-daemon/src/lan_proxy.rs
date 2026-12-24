//! Pure-Rust LAN Mixed Proxy (HTTP CONNECT + SOCKS5 on :7890) and
//! Hotspot Transparent TCP REDIRECT listener (`SO_ORIGINAL_DST` on :12348).
//!
//! Both listeners share the daemon's `DomainRules`, `NodeGroup`, `routing_mode`,
//! and `RuntimeStats` (`tx/rx` live byte counters + recent connections ring),
//! and can be enabled/disabled live via UDS without restarting the daemon.

use crate::rules::{DomainMatch, DomainRules};
use crate::sniffer::sniff_domain;
use crate::uds_ctl::{ConnRecord, MODE_DIRECT, MODE_GLOBAL, RuntimeStats};
use anyhow::Result;
use arc_swap::ArcSwap;
use kite_proto::{DirectOutbound, Outbound, TargetAddr, group::NodeGroup};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::AsRawFd;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::task::{Context as TaskCtx, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

pub const DEFAULT_LAN_PORT: u16 = 7890;
pub const DEFAULT_HOTSPOT_PORT: u16 = 12348;
const SO_ORIGINAL_DST: libc::c_int = 80;

#[derive(Clone)]
pub struct ShareContext {
    pub rules: Arc<ArcSwap<DomainRules>>,
    pub node_group: Option<Arc<NodeGroup>>,
    pub routing_mode: Arc<AtomicU8>,
    pub stats: Arc<RuntimeStats>,
    pub lan_enabled: Arc<AtomicBool>,
    pub hotspot_enabled: Arc<AtomicBool>,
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

/// Spawn the LAN Mixed HTTP/SOCKS5 listener (`0.0.0.0:7890`) and Hotspot
/// transparent `SO_ORIGINAL_DST` listener (`0.0.0.0:12348`).
pub async fn spawn_share_listeners(ctx: ShareContext) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();

    match TcpListener::bind(("0.0.0.0", DEFAULT_LAN_PORT)).await {
        Ok(listener) => {
            info!(port = DEFAULT_LAN_PORT, "LAN mixed HTTP/SOCKS5 proxy bound");
            let ctx = ctx.clone();
            handles.push(tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, peer)) => {
                            if !ctx.lan_enabled.load(Ordering::Relaxed) {
                                drop(stream);
                                continue;
                            }
                            let c = ctx.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle_mixed_client(stream, peer, c).await {
                                    debug!(%peer, error = %e, "LAN proxy client ended");
                                }
                            });
                        }
                        Err(e) => warn!(error = %e, "LAN proxy accept error"),
                    }
                }
            }));
        }
        Err(e) => warn!(port = DEFAULT_LAN_PORT, error = %e, "LAN proxy bind skipped"),
    }

    match TcpListener::bind(("0.0.0.0", DEFAULT_HOTSPOT_PORT)).await {
        Ok(listener) => {
            info!(port = DEFAULT_HOTSPOT_PORT, "Hotspot transparent REDIRECT listener bound");
            handles.push(tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, peer)) => {
                            if !ctx.hotspot_enabled.load(Ordering::Relaxed) {
                                drop(stream);
                                continue;
                            }
                            let c = ctx.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle_hotspot_client(stream, peer, c).await {
                                    debug!(%peer, error = %e, "Hotspot client ended");
                                }
                            });
                        }
                        Err(e) => warn!(error = %e, "Hotspot accept error"),
                    }
                }
            }));
        }
        Err(e) => warn!(port = DEFAULT_HOTSPOT_PORT, error = %e, "Hotspot bind skipped"),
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
        DirectOutbound::default().connect_tcp(target).await?
    };
    if let Some(data) = initial_payload {
        outbound.write_all(data).await?;
    }
    ctx.stats.active_conns.fetch_add(1, Ordering::Relaxed);
    let mut counted = ShareCounting {
        inner: outbound,
        stats: Arc::clone(&ctx.stats),
    };
    let _ = tokio::io::copy_bidirectional(&mut client, &mut counted).await;
    ctx.stats.active_conns.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

async fn handle_mixed_client(mut stream: TcpStream, peer: SocketAddr, ctx: ShareContext) -> Result<()> {
    let mut peek = [0u8; 1];
    stream.peek(&mut peek).await?;
    let tag = format!("lan:{}", peer.ip());
    if peek[0] == 0x05 {
        handle_socks5(stream, &tag, &ctx).await
    } else {
        handle_http_proxy(stream, &tag, &ctx).await
    }
}

async fn handle_socks5(mut s: TcpStream, tag: &str, ctx: &ShareContext) -> Result<()> {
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
    s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
    dial_and_relay(s, target, tag, ctx, None).await
}

async fn handle_http_proxy(mut s: TcpStream, tag: &str, ctx: &ShareContext) -> Result<()> {
    let mut buf = vec![0u8; 8192];
    let n = s.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req_str = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(uri, 443)?;
        s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
        dial_and_relay(s, TargetAddr::Domain(host, port), tag, ctx, None).await
    } else {
        // Plain HTTP proxy request: extract Host header or URL authority.
        let host_hdr = req_str
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("host").then(|| v.trim())
            })
            .or_else(|| uri.strip_prefix("http://").and_then(|u| u.split('/').next()))
            .ok_or_else(|| anyhow::anyhow!("missing HTTP Host"))?;
        let (host, port) = parse_host_port(host_hdr, 80)?;
        dial_and_relay(s, TargetAddr::Domain(host, port), tag, ctx, Some(&buf[..n])).await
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
}
