//! UDP `TPROXY` relay session manager bridging `udp_tproxy` datagrams to
//! Hysteria2 QUIC datagrams (`send_udp` / `recv_udp`).

use crate::udp_tproxy::{bind_tproxy_udp, recv_tproxy};
use anyhow::Result;
use kite_proto::hysteria2::{Hy2UdpMessage, Hysteria2Outbound};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

/// Stable client-address -> Hysteria2 UDP session ID allocator.
#[derive(Debug, Default)]
pub struct UdpSessionTable {
    next_id: u32,
    by_client: HashMap<SocketAddr, u32>,
}

impl UdpSessionTable {
    pub fn get_or_alloc(&mut self, client: SocketAddr) -> u32 {
        if let Some(&id) = self.by_client.get(&client) {
            return id;
        }
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let id = self.next_id;
        self.by_client.insert(client, id);
        id
    }

    #[allow(dead_code)]
    pub fn clear(&mut self) {
        self.by_client.clear();
    }
}

/// Spawn dual-stack UDP `TPROXY` listeners forwarding datagrams to `hy2`.
pub fn spawn_udp_tproxy_relay(
    port: u16,
    hy2: Arc<Hysteria2Outbound>,
) -> Result<Vec<tokio::task::JoinHandle<()>>> {
    let mut handles = Vec::new();
    let sessions = Arc::new(Mutex::new(UdpSessionTable::default()));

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
    Ok(handles)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_stable_udp_session_ids_per_client() {
        let mut table = UdpSessionTable::default();
        let c1: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let c2: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let id1 = table.get_or_alloc(c1);
        let id2 = table.get_or_alloc(c2);
        assert_ne!(id1, id2);
        assert_eq!(table.get_or_alloc(c1), id1);
        table.clear();
        assert_ne!(table.get_or_alloc(c1), 0);
    }
}
