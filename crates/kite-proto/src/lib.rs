//! Pure-Rust outbound protocol abstraction for KiteNext.
//!
//! Default builds have zero C/C++ dependencies (no `boring-sys`, no `cmake`,
//! no `libclang`). Protocol implementations (VLESS/Reality, Hysteria2, Trojan)
//! and optional `utls-boring` fingerprints plug into [`Outbound`].

pub mod dns;
pub mod group;
pub mod hysteria2;
pub mod reality;
pub mod reality_tls;
pub mod vless;
pub mod x25519;

use anyhow::{Context, Result};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Default routing mark applied to KiteNext's own outbound sockets so eBPF
/// skips re-intercepting them (matches `kite_ebpf_abi::DEFAULT_BYPASS_MARK`).
pub const DEFAULT_BYPASS_MARK: u32 = 0x1000_0000;

/// Best-effort `setsockopt(SOL_SOCKET, SO_MARK, DEFAULT_BYPASS_MARK)` so proxy
/// and direct outbound sockets are unconditionally exempted from eBPF TPROXY
/// interception (even if the daemon is running alongside other root processes).
#[cfg(target_os = "linux")]
pub fn set_bypass_mark(fd: std::os::unix::io::RawFd) {
    let mark: libc::c_uint = DEFAULT_BYPASS_MARK;
    let _ = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const libc::c_uint).cast(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
}

#[cfg(not(target_os = "linux"))]
pub fn set_bypass_mark(_fd: i32) {}

/// Boxed bidirectional async byte stream.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Destination address for outbound dialing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Socket(SocketAddr),
    Domain(String, u16),
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Socket(addr) => write!(f, "{addr}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Unified TCP outbound contract.
pub trait Outbound: Send + Sync {
    fn name(&self) -> &str;
    /// Optional server host/IP string for matching paired TCP/UDP transports
    /// on the same exit server (e.g. VLESS-Reality + Hysteria2 on one VPS).
    fn server_host(&self) -> Option<&str> {
        None
    }
    fn connect_tcp(&self, target: TargetAddr) -> BoxFuture<'_, Result<Box<dyn AsyncStream>>>;
    /// Drop cached transport sessions (e.g. when `NetworkEpoch` changes).
    fn reset_session(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Direct outbound with optional `SO_BINDTODEVICE` (for Dual-WAN selection).
#[derive(Debug, Clone, Default)]
pub struct DirectOutbound {
    pub bind_device: Option<String>,
}

impl DirectOutbound {
    pub fn new(bind_device: Option<String>) -> Self {
        Self { bind_device }
    }
}

impl Outbound for DirectOutbound {
    fn name(&self) -> &str {
        "direct"
    }

    fn connect_tcp(&self, target: TargetAddr) -> BoxFuture<'_, Result<Box<dyn AsyncStream>>> {
        let dev = self.bind_device.clone();
        Box::pin(async move {
            let stream = match target {
                TargetAddr::Socket(addr) => dial_tcp_with_device(addr, dev.as_deref()).await?,
                TargetAddr::Domain(host, port) => {
                    if let Some(ref iface) = dev {
                        let resolved = tokio::net::lookup_host((host.as_str(), port))
                            .await
                            .with_context(|| format!("resolve {host}:{port}"))?
                            .next()
                            .with_context(|| format!("no address for {host}:{port}"))?;
                        dial_tcp_with_device(resolved, Some(iface.as_str())).await?
                    } else {
                        let resolved = tokio::net::lookup_host((host.as_str(), port))
                            .await
                            .with_context(|| format!("resolve {host}:{port}"))?
                            .next()
                            .with_context(|| format!("no address for {host}:{port}"))?;
                        dial_tcp_with_device(resolved, None).await?
                    }
                }
            };
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as Box<dyn AsyncStream>)
        })
    }
}

async fn dial_tcp_with_device(addr: SocketAddr, device: Option<&str>) -> Result<TcpStream> {
    let sock = if addr.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    if let Some(dev) = device {
        sock.bind_device(Some(dev.as_bytes()))
            .with_context(|| format!("SO_BINDTODEVICE({dev})"))?;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        set_bypass_mark(sock.as_raw_fd());
    }
    sock.connect(addr)
        .await
        .with_context(|| format!("connect {addr}"))
}

/// Immediate rejection outbound (e.g. adblock / background guard).
#[derive(Debug, Clone, Copy, Default)]
pub struct BlockOutbound;

impl Outbound for BlockOutbound {
    fn name(&self) -> &str {
        "block"
    }

    fn connect_tcp(&self, target: TargetAddr) -> BoxFuture<'_, Result<Box<dyn AsyncStream>>> {
        Box::pin(async move { anyhow::bail!("blocked outbound to {target}") })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn direct_and_block_outbounds_work_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });

        let direct = DirectOutbound::default();
        let mut client = direct
            .connect_tcp(TargetAddr::Socket(addr))
            .await
            .unwrap();
        client.write_all(b"kite").await.unwrap();
        let mut echo = [0u8; 4];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"kite");
        server.await.unwrap();

        let block = BlockOutbound;
        assert!(block.connect_tcp(TargetAddr::Socket(addr)).await.is_err());
    }
}
