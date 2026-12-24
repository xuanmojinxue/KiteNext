//! Bidirectional UDP `TPROXY` relay bridging `udp_tproxy` datagrams to
//! Hysteria2 QUIC datagrams (`send_udp` / `recv_udp`).

use crate::udp_tproxy::{bind_tproxy_udp, recv_tproxy};
use anyhow::Result;
use kite_proto::hysteria2::{Hy2UdpMessage, Hysteria2Outbound};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

const MAX_UDP_SESSIONS: usize = 4096;
const UDP_SESSION_TTL: Duration = Duration::from_secs(120);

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

/// Send a UDP reply back to `client` with source address spoofed to `from`
/// using an `IP_TRANSPARENT` socket (so the App sees the real remote endpoint).
fn send_transparent_reply(from: SocketAddr, client: SocketAddr, payload: &[u8]) -> std::io::Result<()> {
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

/// Spawn dual-stack UDP `TPROXY` listeners + reverse `recv_udp` reply loop.
pub fn spawn_udp_tproxy_relay(
    port: u16,
    hy2: Arc<Hysteria2Outbound>,
) -> Result<Vec<tokio::task::JoinHandle<()>>> {
    let mut handles = Vec::new();
    let sessions = Arc::new(Mutex::new(UdpSessionTable::default()));

    // Uplink: TPROXY recv -> Hy2 send_udp.
    for bind_addr in [
        SocketAddr::from(([0, 0, 0, 0], port)),
        SocketAddr::from(([0u16; 8], port)),
    ] {
        let sock = match bind_tproxy_udp(bind_addr) {
            Ok(s) => s,
            Err(e) => {
                warn!(%bind_addr, error = %e, "UDP TPROXY bind skipped");
                continue;
            }
        };
        info!(%bind_addr, "UDP TPROXY relay listening");
        let hy2 = Arc::clone(&hy2);
        let sessions = Arc::clone(&sessions);
        handles.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            let mut pkt_id: u16 = 0;
            loop {
                match recv_tproxy(&sock, &mut buf).await {
                    Ok(dg) => {
                        let Some(orig_dst) = dg.orig_dst else {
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
                            debug!(%orig_dst, error = %e, "Hy2 UDP forward failed");
                        }
                    }
                    Err(e) => {
                        warn!(%bind_addr, error = %e, "UDP TPROXY recv error");
                    }
                }
            }
        }));
    }

    // Downlink: Hy2 recv_udp -> IP_TRANSPARENT spoofed reply to client.
    let hy2_rx = Arc::clone(&hy2);
    let sessions_rx = Arc::clone(&sessions);
    handles.push(tokio::spawn(async move {
        loop {
            match hy2_rx.recv_udp().await {
                Ok(msg) => {
                    let Some(client) = sessions_rx.lock().await.client_for_session(msg.session_id)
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
                    debug!(error = %e, "Hy2 UDP recv paused");
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
    }));

    Ok(handles)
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
}
