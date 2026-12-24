//! Event-driven Netlink egress watcher (`NetworkEpoch`).
//!
//! Tracks `(default_iface, v4_ip, v6_/64_prefix)`. Ignores IPv6 privacy-address
//! suffix rotation and noisy neighbor/keepalive netlink events so active
//! connections are only drained when the real uplink actually changes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::os::unix::io::{FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::unix::AsyncFd;
use tokio::sync::watch;
use tracing::{info, warn};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EgressSignature {
    pub v4_ip: Option<Ipv4Addr>,
    pub v6_prefix: Option<[u8; 8]>,
}

impl EgressSignature {
    /// Probe the kernel's current preferred source IPv4 and IPv6 /64 prefix
    /// using unconnected UDP `connect()` (sends zero packets on the wire).
    pub fn probe() -> Self {
        let v4_ip = UdpSocket::bind("0.0.0.0:0")
            .and_then(|s| {
                s.connect("223.5.5.5:53")?;
                s.local_addr()
            })
            .ok()
            .and_then(|a| match a.ip() {
                IpAddr::V4(ip) if !ip.is_unspecified() && !ip.is_loopback() => Some(ip),
                _ => None,
            });
        let v6_prefix = UdpSocket::bind("[::]:0")
            .and_then(|s| {
                s.connect("[2400:3200::1]:53")?;
                s.local_addr()
            })
            .ok()
            .and_then(|a| match a.ip() {
                IpAddr::V6(ip) if !ip.is_unspecified() && !ip.is_loopback() => {
                    Some(v6_slash64_prefix(ip))
                }
                _ => None,
            });
        Self { v4_ip, v6_prefix }
    }

    pub fn is_connected(&self) -> bool {
        self.v4_ip.is_some() || self.v6_prefix.is_some()
    }
}

pub fn v6_slash64_prefix(ip: Ipv6Addr) -> [u8; 8] {
    let o = ip.octets();
    [o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkEvent {
    pub epoch: u64,
    pub signature: EgressSignature,
}

#[derive(Clone)]
pub struct NetworkBus {
    epoch: Arc<AtomicU64>,
    tx: watch::Sender<NetworkEvent>,
}

impl NetworkBus {
    pub fn new() -> (Self, watch::Receiver<NetworkEvent>) {
        let initial = NetworkEvent {
            epoch: 1,
            signature: EgressSignature::probe(),
        };
        let (tx, rx) = watch::channel(initial);
        (
            Self {
                epoch: Arc::new(AtomicU64::new(1)),
                tx,
            },
            rx,
        )
    }

    #[allow(dead_code)]
    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Compare a newly observed signature against the previous one; bump the
    /// epoch and broadcast ONLY if the real uplink changed.
    pub fn notify_if_changed(&self, last: &mut EgressSignature, current: EgressSignature) -> bool {
        if current != *last && current.is_connected() {
            let next_epoch = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
            info!(
                epoch = next_epoch,
                v4 = ?current.v4_ip,
                v6_prefix = ?current.v6_prefix,
                "egress changed; bumped NetworkEpoch"
            );
            *last = current.clone();
            let _ = self.tx.send(NetworkEvent {
                epoch: next_epoch,
                signature: current,
            });
            return true;
        }
        false
    }

    /// Spawn the zero-polling `AF_NETLINK` watcher task.
    pub fn spawn_netlink_watcher(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    libc::NETLINK_ROUTE,
                )
            };
            if fd < 0 {
                warn!("netlink watcher disabled: socket() failed");
                return;
            }
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            // RTMGRP_LINK (1) | IPV4_IFADDR (0x10) | IPV4_ROUTE (0x40) | IPV6_IFADDR (0x100) | IPV6_ROUTE (0x400)
            addr.nl_groups = 1 | 0x10 | 0x40 | 0x100 | 0x400;
            let rc = unsafe {
                libc::bind(
                    fd,
                    (&addr as *const libc::sockaddr_nl).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                warn!("netlink watcher disabled: bind() failed");
                return;
            }
            let Ok(async_fd) = AsyncFd::new(owned) else {
                warn!("netlink watcher disabled: AsyncFd::new() failed");
                return;
            };

            let mut last = EgressSignature::probe();
            let mut buf = [0u8; 4096];
            loop {
                let Ok(mut guard) = async_fd.readable().await else {
                    break;
                };
                let drained = guard.try_io(|inner| {
                    use std::os::unix::io::AsRawFd;
                    let raw = inner.get_ref().as_raw_fd();
                    let n = unsafe { libc::recv(raw, buf.as_mut_ptr().cast(), buf.len(), 0) };
                    if n < 0 {
                        Err(std::io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                });
                if matches!(drained, Ok(Ok(n)) if n > 0) {
                    let cur = EgressSignature::probe();
                    self.notify_if_changed(&mut last, cur);
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_ipv6_privacy_suffix_rotation() {
        let (bus, mut rx) = NetworkBus::new();
        let a = EgressSignature {
            v4_ip: Some("192.168.1.10".parse().unwrap()),
            v6_prefix: Some(v6_slash64_prefix("240e:1234:5678:1::aaaa".parse().unwrap())),
        };
        let b_rotated = EgressSignature {
            v4_ip: Some("192.168.1.10".parse().unwrap()),
            v6_prefix: Some(v6_slash64_prefix("240e:1234:5678:1::bbbb".parse().unwrap())),
        };
        let c_handoff = EgressSignature {
            v4_ip: Some("10.0.0.5".parse().unwrap()),
            v6_prefix: Some(v6_slash64_prefix("240e:9999:0000:2::1".parse().unwrap())),
        };

        let mut last = a.clone();
        assert!(!bus.notify_if_changed(&mut last, b_rotated));
        assert_eq!(bus.current_epoch(), 1);

        assert!(bus.notify_if_changed(&mut last, c_handoff.clone()));
        assert_eq!(bus.current_epoch(), 2);
        let ev = rx.borrow_and_update().clone();
        assert_eq!(ev.epoch, 2);
        assert_eq!(ev.signature, c_handoff);
    }
}
