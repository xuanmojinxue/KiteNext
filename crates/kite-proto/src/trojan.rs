//! Pure-Rust Trojan wire protocol encoder (TCP CONNECT).
//!
//! Format: `<sha224_hex(password)>\r\n<CMD=0x01><ATYP><DST><PORT>\r\n`
//! Transport-agnostic so either `rustls` (default fast build) or optional
//! `utls-boring` (release fingerprint build) wraps the carrier stream.

use crate::TargetAddr;
use anyhow::{Context, Result};
use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

pub const TROJAN_CMD_CONNECT: u8 = 0x01;

/// Compute the lowercase 56-byte ASCII hex SHA-224 digest of a Trojan password.
pub fn trojan_password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 56];
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

/// Encode a Trojan TCP CONNECT header for `target`.
pub fn encode_connect_header(password_hash: &[u8; 56], target: &TargetAddr) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(password_hash);
    buf.extend_from_slice(b"\r\n");
    buf.push(TROJAN_CMD_CONNECT);
    match target {
        TargetAddr::Socket(addr) => match addr.ip() {
            std::net::IpAddr::V4(v4) => {
                buf.push(0x01); // ATYP IPv4
                buf.extend_from_slice(&v4.octets());
                buf.extend_from_slice(&addr.port().to_be_bytes());
            }
            std::net::IpAddr::V6(v6) => {
                buf.push(0x04); // ATYP IPv6
                buf.extend_from_slice(&v6.octets());
                buf.extend_from_slice(&addr.port().to_be_bytes());
            }
        },
        TargetAddr::Domain(host, port) => {
            anyhow::ensure!(
                !host.is_empty() && host.len() <= u8::MAX as usize,
                "invalid Trojan domain length: {}",
                host.len()
            );
            buf.push(0x03); // ATYP domain
            buf.push(host.len() as u8);
            buf.extend_from_slice(host.as_bytes());
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    buf.extend_from_slice(b"\r\n");
    Ok(buf)
}

/// Send the Trojan CONNECT header onto an already-encrypted carrier stream.
pub async fn write_connect_header<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    password_hash: &[u8; 56],
    target: &TargetAddr,
) -> Result<()> {
    let header = encode_connect_header(password_hash, target)?;
    stream
        .write_all(&header)
        .await
        .context("write Trojan CONNECT header")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_trojan_hash_and_domain_header() {
        let hash = trojan_password_hash("secret");
        assert_eq!(hash.len(), 56);
        // Verified via `printf "secret" | sha224sum`
        assert_eq!(
            &hash,
            b"95c7fbca92ac5083afda62a564a3d014fc3b72c9140e3cb99ea6bf12"
        );

        let hdr = encode_connect_header(&hash, &TargetAddr::Domain("example.com".into(), 443))
            .unwrap();
        assert_eq!(&hdr[..56], &hash);
        assert_eq!(&hdr[56..59], b"\r\n\x01");
        assert_eq!(hdr[59], 0x03);
        assert_eq!(hdr[60], 11);
        assert_eq!(&hdr[61..72], b"example.com");
        assert_eq!(&hdr[72..74], &443u16.to_be_bytes());
        assert_eq!(&hdr[74..76], b"\r\n");
    }
}
