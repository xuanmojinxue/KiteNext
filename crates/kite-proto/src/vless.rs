//! Pure-Rust VLESS TCP client (request encoding, response header stripping,
//! and TLS outbound via `rustls` + `ring`).

use crate::{AsyncStream, BoxFuture, Outbound, TargetAddr};
use anyhow::{Context, Result};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::RootCertStore;
use tokio_rustls::rustls::pki_types::ServerName;

pub const VLESS_VERSION: u8 = 0x00;
pub const VLESS_CMD_TCP: u8 = 0x01;

/// Parse a canonical 36-char UUID string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`)
/// or 32-char hex string into 16 raw bytes.
pub fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    anyhow::ensure!(hex.len() == 32, "invalid UUID length: {}", s.len());
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .with_context(|| format!("invalid hex byte in UUID at offset {}", i * 2))?;
    }
    Ok(out)
}

/// Encode a VLESS v0 TCP CONNECT request header.
pub fn encode_request_header(uuid: &[u8; 16], target: &TargetAddr) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(64);
    buf.push(VLESS_VERSION);
    buf.extend_from_slice(uuid);
    buf.push(0x00); // addons length = 0
    buf.push(VLESS_CMD_TCP);

    match target {
        TargetAddr::Socket(addr) => {
            buf.extend_from_slice(&addr.port().to_be_bytes());
            match addr.ip() {
                std::net::IpAddr::V4(v4) => {
                    buf.push(0x01); // IPv4
                    buf.extend_from_slice(&v4.octets());
                }
                std::net::IpAddr::V6(v6) => {
                    buf.push(0x03); // IPv6
                    buf.extend_from_slice(&v6.octets());
                }
            }
        }
        TargetAddr::Domain(host, port) => {
            anyhow::ensure!(
                !host.is_empty() && host.len() <= u8::MAX as usize,
                "invalid VLESS domain length: {}",
                host.len()
            );
            buf.extend_from_slice(&port.to_be_bytes());
            buf.push(0x02); // Domain
            buf.push(host.len() as u8);
            buf.extend_from_slice(host.as_bytes());
        }
    }
    Ok(buf)
}

/// Stream wrapper that consumes the VLESS response header (`ver` + `addons_len`
/// + `addons`) on the first read before exposing application payload bytes.
pub struct VlessStream<S> {
    inner: S,
    header_done: bool,
    hdr_buf: [u8; 2],
    hdr_pos: usize,
    skip_addons: usize,
}

impl<S> VlessStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            header_done: false,
            hdr_buf: [0u8; 2],
            hdr_pos: 0,
            skip_addons: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while !self.header_done {
            if self.hdr_pos < 2 {
                let mut tmp = [0u8; 2];
                let need = 2 - self.hdr_pos;
                let mut rbuf = ReadBuf::new(&mut tmp[..need]);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let got = rbuf.filled().len();
                        if got == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF while reading VLESS response header",
                            )));
                        }
                        let start = self.hdr_pos;
                        self.hdr_buf[start..start + got].copy_from_slice(rbuf.filled());
                        self.hdr_pos += got;
                        if self.hdr_pos == 2 {
                            if self.hdr_buf[0] != VLESS_VERSION {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("unexpected VLESS response version {}", self.hdr_buf[0]),
                                )));
                            }
                            self.skip_addons = self.hdr_buf[1] as usize;
                            if self.skip_addons == 0 {
                                self.header_done = true;
                            }
                        }
                    }
                }
            } else {
                let mut discard = [0u8; 256];
                let need = self.skip_addons.min(discard.len());
                let mut rbuf = ReadBuf::new(&mut discard[..need]);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let got = rbuf.filled().len();
                        if got == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF while skipping VLESS response addons",
                            )));
                        }
                        self.skip_addons -= got;
                        if self.skip_addons == 0 {
                            self.header_done = true;
                        }
                    }
                }
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Pure-Rust VLESS-over-TLS outbound (`rustls` + `ring` backend).
pub struct VlessTlsOutbound {
    name: String,
    server_host: String,
    server_port: u16,
    sni: String,
    uuid: [u8; 16],
    tls: TlsConnector,
}

impl VlessTlsOutbound {
    pub fn new(
        name: impl Into<String>,
        server_host: impl Into<String>,
        server_port: u16,
        sni: impl Into<String>,
        uuid_str: &str,
    ) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .context("rustls protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Self {
            name: name.into(),
            server_host: server_host.into(),
            server_port,
            sni: sni.into(),
            uuid: parse_uuid(uuid_str)?,
            tls: TlsConnector::from(Arc::new(cfg)),
        })
    }
}

impl Outbound for VlessTlsOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn connect_tcp(&self, target: TargetAddr) -> BoxFuture<'_, Result<Box<dyn AsyncStream>>> {
        let host = self.server_host.clone();
        let port = self.server_port;
        let sni = self.sni.clone();
        let uuid = self.uuid;
        let tls = self.tls.clone();
        Box::pin(async move {
            let tcp = TcpStream::connect((host.as_str(), port))
                .await
                .with_context(|| format!("connect VLESS server {host}:{port}"))?;
            let _ = tcp.set_nodelay(true);
            let server_name = ServerName::try_from(sni.clone())
                .map_err(|_| anyhow::anyhow!("invalid VLESS SNI: {sni}"))?;
            let mut tls_stream = tls
                .connect(server_name, tcp)
                .await
                .with_context(|| format!("TLS handshake with {sni}"))?;
            let req = encode_request_header(&uuid, &target)?;
            tls_stream
                .write_all(&req)
                .await
                .context("write VLESS request header")?;
            Ok(Box::new(VlessStream::new(tls_stream)) as Box<dyn AsyncStream>)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn encodes_vless_uuid_and_domain_request() {
        let uuid = parse_uuid("01020304-0506-0708-090a-0b0c0d0e0f10").unwrap();
        let hdr =
            encode_request_header(&uuid, &TargetAddr::Domain("example.com".into(), 443)).unwrap();
        assert_eq!(hdr[0], 0x00);
        assert_eq!(&hdr[1..17], &uuid);
        assert_eq!(hdr[17], 0x00); // addons len
        assert_eq!(hdr[18], 0x01); // TCP
        assert_eq!(&hdr[19..21], &443u16.to_be_bytes());
        assert_eq!(hdr[21], 0x02); // domain
        assert_eq!(hdr[22], 11);
        assert_eq!(&hdr[23..34], b"example.com");
    }

    #[tokio::test]
    async fn strips_vless_response_header_with_addons() {
        let payload = b"\x00\x03abcHELLO";
        let mut reader = VlessStream::new(std::io::Cursor::new(&payload[..]));
        let mut out = String::new();
        reader.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "HELLO");
    }
}
