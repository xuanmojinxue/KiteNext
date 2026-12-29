//! Pure-Rust Hysteria2 TCP outbound (`quinn` + `h3` + `rustls/ring` +
//! Salamander UDP obfuscation). Zero C/C++ / `boring-sys` dependencies.

use crate::{AsyncStream, BoxFuture, Outbound, TargetAddr};
use anyhow::{Context, Result};
use blake2::{Blake2b, Digest, digest::consts::U32};
use bytes::Bytes;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, ClientConfig as QuinnClientConfig, Connection, Endpoint, EndpointConfig,
    TokioRuntime, TransportConfig, UdpPoller, crypto::rustls::QuicClientConfig,
};
use rand::RngCore;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{ClientConfig as RustlsClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};

type Blake2b256 = Blake2b<U32>;

pub const HY2_TCP_FRAME_TYPE: u64 = 0x401;
pub const HY2_AUTH_STATUS: u16 = 233;
pub const SALAMANDER_SALT_LEN: usize = 8;
const HY2_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HY2_STREAM_TIMEOUT: Duration = Duration::from_secs(10);
const HY2_KEEP_ALIVE: Duration = Duration::from_secs(10);
const HY2_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Salamander obfuscator: `salt[8] || (payload[i] ^ blake2b_256(key || salt)[i % 32])`.
#[derive(Clone)]
pub struct Salamander {
    password: Arc<[u8]>,
}

impl Salamander {
    pub fn new(password: impl AsRef<[u8]>) -> Self {
        Self {
            password: Arc::from(password.as_ref()),
        }
    }

    fn keystream(&self, salt: &[u8]) -> [u8; 32] {
        let mut h = Blake2b256::new();
        h.update(&self.password);
        h.update(salt);
        let out = h.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&out);
        key
    }

    pub fn obfs(&self, payload: &[u8]) -> Vec<u8> {
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        rand::rng().fill_bytes(&mut salt);
        self.obfs_with_salt(payload, salt)
    }

    pub fn obfs_with_salt(&self, payload: &[u8], salt: [u8; SALAMANDER_SALT_LEN]) -> Vec<u8> {
        let key = self.keystream(&salt);
        let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + payload.len());
        out.extend_from_slice(&salt);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ key[i & 31]);
        }
        out
    }

    pub fn deobfs_in_place(&self, pkt: &mut [u8]) -> Option<usize> {
        if pkt.len() < SALAMANDER_SALT_LEN {
            return None;
        }
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        salt.copy_from_slice(&pkt[..SALAMANDER_SALT_LEN]);
        let key = self.keystream(&salt);
        let body_len = pkt.len() - SALAMANDER_SALT_LEN;
        for i in 0..body_len {
            pkt[i] = pkt[SALAMANDER_SALT_LEN + i] ^ key[i & 31];
        }
        Some(body_len)
    }
}

/// QUIC varint encoder (RFC 9000 section 16).
pub fn encode_varint(v: u64, out: &mut Vec<u8>) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

/// Read one QUIC varint from an async stream.
async fn read_varint<S: AsyncReadExt + Unpin>(s: &mut S) -> Result<u64> {
    let first = s.read_u8().await?;
    let len = 1usize << (first >> 6);
    let mut val = (first & 0x3f) as u64;
    for _ in 1..len {
        let b = s.read_u8().await?;
        val = (val << 8) | (b as u64);
    }
    Ok(val)
}

/// Encode a Hysteria2 TCP request frame (`0x401 | addr_len | host:port | pad_len=0`).
pub fn encode_tcp_request(target: &TargetAddr) -> Vec<u8> {
    let addr_str = target.to_string();
    let mut out = Vec::with_capacity(16 + addr_str.len());
    encode_varint(HY2_TCP_FRAME_TYPE, &mut out);
    encode_varint(addr_str.len() as u64, &mut out);
    out.extend_from_slice(addr_str.as_bytes());
    encode_varint(0, &mut out); // padding len = 0
    out
}

/// Read and validate the Hysteria2 TCP response frame.
pub async fn read_tcp_response<S: AsyncReadExt + Unpin>(s: &mut S) -> Result<()> {
    let status = s.read_u8().await.context("read Hy2 TCP status")?;
    let msg_len = read_varint(s).await.context("read Hy2 msg len")? as usize;
    anyhow::ensure!(msg_len <= 4096, "Hy2 response message too large: {msg_len}");
    let mut msg = vec![0u8; msg_len];
    if msg_len > 0 {
        s.read_exact(&mut msg).await.context("read Hy2 msg")?;
    }
    let pad_len = read_varint(s).await.context("read Hy2 pad len")? as usize;
    anyhow::ensure!(pad_len <= 8192, "Hy2 response padding too large: {pad_len}");
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        s.read_exact(&mut pad).await.context("read Hy2 padding")?;
    }
    if status != 0 {
        anyhow::bail!(
            "Hy2 TCP rejected (status={status}): {}",
            String::from_utf8_lossy(&msg)
        );
    }
    Ok(())
}

/// Decoded Hysteria2 UDP datagram message (QUIC DATAGRAM frame payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hy2UdpMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub payload: Vec<u8>,
}

fn read_varint_slice(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

/// Encode a single Hysteria2 UDP datagram (`session|pkt_id|frag_id|frag_cnt|addr_len|addr|data`).
pub fn encode_udp_message(msg: &Hy2UdpMessage) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + msg.addr.len() + msg.payload.len());
    out.extend_from_slice(&msg.session_id.to_be_bytes());
    out.extend_from_slice(&msg.packet_id.to_be_bytes());
    out.push(msg.frag_id);
    out.push(msg.frag_count);
    encode_varint(msg.addr.len() as u64, &mut out);
    out.extend_from_slice(msg.addr.as_bytes());
    out.extend_from_slice(&msg.payload);
    out
}

/// Decode a single Hysteria2 UDP datagram.
pub fn decode_udp_message(buf: &[u8]) -> Option<Hy2UdpMessage> {
    if buf.len() < 9 {
        return None;
    }
    let session_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let packet_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_id = buf[6];
    let frag_count = buf[7];
    let (addr_len, used) = read_varint_slice(&buf[8..])?;
    let addr_start = 8 + used;
    let addr_end = addr_start.checked_add(addr_len as usize)?;
    if addr_end > buf.len() {
        return None;
    }
    let addr = std::str::from_utf8(&buf[addr_start..addr_end]).ok()?.to_string();
    let payload = buf[addr_end..].to_vec();
    Some(Hy2UdpMessage {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        addr,
        payload,
    })
}

/// `AsyncUdpSocket` wrapper applying optional Salamander obfuscation to QUIC packets.
struct ObfsUdpSocket {
    inner: Arc<tokio::net::UdpSocket>,
    salamander: Option<Salamander>,
}

impl fmt::Debug for ObfsUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObfsUdpSocket")
            .field("local_addr", &self.inner.local_addr())
            .field("obfs", &self.salamander.is_some())
            .finish()
    }
}

#[derive(Debug)]
struct ObfsPoller(Arc<tokio::net::UdpSocket>);

impl UdpPoller for ObfsPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for ObfsUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ObfsPoller(Arc::clone(&self.inner)))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if let Some(ref s) = self.salamander {
            let obfs = s.obfs(transmit.contents);
            self.inner.try_send_to(&obfs, transmit.destination)?;
        } else {
            self.inner
                .try_send_to(transmit.contents, transmit.destination)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let mut rbuf = ReadBuf::new(&mut bufs[0]);
            match self.inner.poll_recv_from(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(addr)) => {
                    let filled_len = rbuf.filled().len();
                    let final_len = if let Some(ref s) = self.salamander {
                        match s.deobfs_in_place(&mut bufs[0][..filled_len]) {
                            Some(n) => n,
                            None => continue, // drop short/malformed packet
                        }
                    } else {
                        filled_len
                    };
                    meta[0] = RecvMeta {
                        addr,
                        len: final_len,
                        stride: final_len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Optional skip-cert-verify verifier (for `insecure=1` Hysteria2 servers).
#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
        ]
    }
}

/// Combined bidirectional QUIC stream implementing [`AsyncRead`] + [`AsyncWrite`].
struct QuicBiStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.send).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Pure-Rust Hysteria2 TCP outbound with cached QUIC/H3 connection reuse.
pub struct Hysteria2Outbound {
    name: String,
    server_host: String,
    server_port: u16,
    sni: String,
    password: String,
    obfs_password: Option<String>,
    insecure: bool,
    conn: Mutex<Option<(Endpoint, Connection, h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>)>>,
}

impl Hysteria2Outbound {
    pub fn new(
        name: impl Into<String>,
        server_host: impl Into<String>,
        server_port: u16,
        sni: impl Into<String>,
        password: impl Into<String>,
        obfs_password: Option<String>,
        insecure: bool,
    ) -> Self {
        Self {
            name: name.into(),
            server_host: server_host.into(),
            server_port,
            sni: sni.into(),
            password: password.into(),
            obfs_password,
            insecure,
            conn: Mutex::new(None),
        }
    }

    async fn evict_connection(&self, dead: &Connection, reason: &[u8]) {
        let mut guard = self.conn.lock().await;
        if let Some((_, ref current, _)) = *guard
            && current.stable_id() == dead.stable_id()
            && let Some((_, old, _)) = guard.take()
        {
            old.close(0u32.into(), reason);
        }
    }

    async fn get_or_connect(&self) -> Result<(Connection, bool)> {
        let mut guard = self.conn.lock().await;
        if let Some((_, ref c, _)) = *guard
            && c.close_reason().is_none()
        {
            return Ok((c.clone(), true));
        }
        if let Some((_, old, _)) = guard.take() {
            old.close(0u32.into(), b"replacing closed session");
        }

        let resolved = tokio::time::timeout(
            HY2_CONNECT_TIMEOUT,
            crate::dns::resolve_host(&self.server_host, self.server_port),
        )
        .await
        .with_context(|| format!("resolve Hy2 server {}:{} timed out", self.server_host, self.server_port))?
        .with_context(|| format!("resolve Hy2 server {}:{}", self.server_host, self.server_port))?;

        let bind_addr: SocketAddr = if resolved.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let udp = tokio::net::UdpSocket::bind(bind_addr).await?;
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            crate::set_bypass_mark(udp.as_raw_fd());
        }
        let wrapped = Arc::new(ObfsUdpSocket {
            inner: Arc::new(udp),
            salamander: self.obfs_password.as_deref().map(Salamander::new),
        });

        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let mut tls_cfg = if self.insecure {
            RustlsClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify))
                .with_no_client_auth()
        } else {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            RustlsClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

        let quic_tls = QuicClientConfig::try_from(tls_cfg)
            .context("build quinn rustls config")?;
        let mut transport = TransportConfig::default();
        transport.keep_alive_interval(Some(HY2_KEEP_ALIVE));
        if let Ok(idle) = HY2_IDLE_TIMEOUT.try_into() {
            transport.max_idle_timeout(Some(idle));
        }
        let mut client_cfg = QuinnClientConfig::new(Arc::new(quic_tls));
        client_cfg.transport_config(Arc::new(transport));

        let mut endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            wrapped,
            Arc::new(TokioRuntime),
        )?;
        endpoint.set_default_client_config(client_cfg);

        let conn = tokio::time::timeout(
            HY2_CONNECT_TIMEOUT,
            endpoint
                .connect(resolved, &self.sni)
                .context("start QUIC connect")?,
        )
        .await
        .with_context(|| format!("QUIC handshake to {}:{} timed out", self.server_host, self.server_port))?
        .context("QUIC handshake failed")?;

        // Authenticate over HTTP/3: POST https://hysteria/auth -> expects status 233.
        let auth_res: Result<_> = tokio::time::timeout(HY2_CONNECT_TIMEOUT, async {
            let h3_conn = h3_quinn::Connection::new(conn.clone());
            let (mut driver, mut send_req) = h3::client::new(h3_conn)
                .await
                .context("init H3 client")?;
            tokio::spawn(async move {
                let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            let req = http::Request::builder()
                .method("POST")
                .uri("https://hysteria/auth")
                .header("Hysteria-Auth", self.password.as_str())
                .header("Hysteria-CC-RX", "0")
                .header("Hysteria-Padding", "kitenext")
                .body(())
                .context("build Hy2 auth request")?;
            let mut stream = send_req.send_request(req).await.context("send Hy2 auth")?;
            stream.finish().await.context("finish Hy2 auth body")?;
            let resp = stream.recv_response().await.context("recv Hy2 auth resp")?;
            anyhow::ensure!(
                resp.status().as_u16() == HY2_AUTH_STATUS,
                "Hy2 auth failed with HTTP status {}",
                resp.status()
            );
            // Drain optional body bytes cleanly.
            let _: Option<Bytes> = stream.recv_data().await.ok().flatten().map(|_| Bytes::new());
            Ok(send_req)
        })
        .await
        .context("Hy2 H3 auth timed out")?;
        let send_req = match auth_res {
            Ok(s) => s,
            Err(e) => {
                conn.close(0u32.into(), b"auth failed");
                return Err(e);
            }
        };

        *guard = Some((endpoint, conn.clone(), send_req));
        Ok((conn, false))
    }

    async fn open_tcp_stream(conn: &Connection, target: &TargetAddr) -> Result<QuicBiStream> {
        let req = encode_tcp_request(target);
        tokio::time::timeout(HY2_STREAM_TIMEOUT, async {
            let (send, recv) = conn.open_bi().await.context("open Hy2 TCP bi-stream")?;
            let mut bi = QuicBiStream { send, recv };
            tokio::io::AsyncWriteExt::write_all(&mut bi, &req)
                .await
                .context("write Hy2 TCP request")?;
            tokio::io::AsyncWriteExt::flush(&mut bi)
                .await
                .context("flush Hy2 TCP request")?;
            read_tcp_response(&mut bi).await?;
            Ok(bi)
        })
        .await
        .with_context(|| format!("Hy2 TCP stream to {target} timed out"))?
    }

    /// Send a single Hysteria2 UDP datagram over the active QUIC session.
    pub async fn send_udp(&self, msg: &Hy2UdpMessage) -> Result<()> {
        let (conn, _) = self.get_or_connect().await?;
        let raw = encode_udp_message(msg);
        if let Err(e) = conn.send_datagram(Bytes::from(raw)) {
            self.evict_connection(&conn, b"udp send failed").await;
            return Err(e).context("send Hy2 QUIC datagram");
        }
        Ok(())
    }

    /// Receive one Hysteria2 UDP datagram from the active QUIC session.
    pub async fn recv_udp(&self) -> Result<Hy2UdpMessage> {
        let (conn, _) = self.get_or_connect().await?;
        let raw = match conn.read_datagram().await {
            Ok(raw) => raw,
            Err(e) => {
                self.evict_connection(&conn, b"udp recv failed").await;
                return Err(e).context("read Hy2 QUIC datagram");
            }
        };
        decode_udp_message(&raw).context("malformed Hy2 UDP datagram")
    }
}

impl Outbound for Hysteria2Outbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn server_host(&self) -> Option<&str> {
        Some(&self.server_host)
    }

    fn reset_session(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let mut guard = self.conn.lock().await;
            if let Some((_, conn, _)) = guard.take() {
                conn.close(0u32.into(), b"network changed");
            }
        })
    }

    fn connect_tcp(&self, target: TargetAddr) -> BoxFuture<'_, Result<Box<dyn AsyncStream>>> {
        Box::pin(async move {
            let (conn, reused) = self.get_or_connect().await?;
            match Self::open_tcp_stream(&conn, &target).await {
                Ok(bi) => Ok(Box::new(bi) as Box<dyn AsyncStream>),
                Err(first_err) => {
                    // Only evict and retry once on a stale cached connection;
                    // a remote target rejection (status != 0) means the tunnel itself is healthy.
                    let is_remote_reject = first_err.to_string().contains("Hy2 TCP rejected");
                    if is_remote_reject {
                        return Err(first_err);
                    }
                    self.evict_connection(&conn, b"stale session").await;
                    if !reused {
                        return Err(first_err);
                    }
                    let (fresh_conn, _) = self.get_or_connect().await?;
                    match Self::open_tcp_stream(&fresh_conn, &target).await {
                        Ok(bi) => Ok(Box::new(bi) as Box<dyn AsyncStream>),
                        Err(e) => {
                            if !e.to_string().contains("Hy2 TCP rejected") {
                                self.evict_connection(&fresh_conn, b"stale retry").await;
                            }
                            Err(e)
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salamander_roundtrip_is_exact() {
        let s = Salamander::new("my-obfs-pw");
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let payload = b"hello hysteria2 quic packet!";
        let mut pkt = s.obfs_with_salt(payload, salt);
        assert_eq!(pkt.len(), SALAMANDER_SALT_LEN + payload.len());
        assert_ne!(&pkt[SALAMANDER_SALT_LEN..], payload);
        let n = s.deobfs_in_place(&mut pkt).unwrap();
        assert_eq!(&pkt[..n], payload);
    }

    #[tokio::test]
    async fn encodes_and_decodes_hy2_tcp_frames() {
        let req = encode_tcp_request(&TargetAddr::Domain("example.com".into(), 443));
        // 0x401 encoded as 2-byte QUIC varint = 0x44, 0x01
        assert_eq!(&req[..2], &[0x44, 0x01]);
        assert_eq!(req[2], 15); // "example.com:443".len()
        assert_eq!(&req[3..18], b"example.com:443");
        assert_eq!(req[18], 0); // pad_len = 0

        let ok_resp = b"\x00\x02OK\x01x";
        let mut c = std::io::Cursor::new(&ok_resp[..]);
        assert!(read_tcp_response(&mut c).await.is_ok());

        let err_resp = b"\x01\x04nope\x00";
        let mut c = std::io::Cursor::new(&err_resp[..]);
        assert!(read_tcp_response(&mut c).await.is_err());
    }

    #[test]
    fn hy2_udp_message_roundtrip_is_exact() {
        let orig = Hy2UdpMessage {
            session_id: 0x1234_5678,
            packet_id: 42,
            frag_id: 0,
            frag_count: 1,
            addr: "1.1.1.1:53".into(),
            payload: b"\xaa\xbb\xcc\xdd".to_vec(),
        };
        let encoded = encode_udp_message(&orig);
        let decoded = decode_udp_message(&encoded).unwrap();
        assert_eq!(decoded, orig);
    }
}
