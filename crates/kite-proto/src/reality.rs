//! Pure-Rust REALITY client crypto & authentication primitives (zero C/C++).
//!
//! Matches Xray-core `transport/internet/reality/reality.go`:
//! - `authKey = HKDF-SHA256(X25519_shared, salt = client_random[..20], "REALITY")`
//! - `session_id = AES-256-GCM(authKey, nonce = client_random[20..32]).Seal(
//!       version[3] | 0x00 | timestamp_be32 | short_id[8], aad = client_hello_zeroed)`
//! - Server certificate authentication replaces PKI with
//!   `HMAC-SHA512(authKey, ed25519_raw_public_key) == cert_signature`.

use anyhow::Result;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::agreement;
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::hmac;

pub const HKDF_INFO: &[u8] = b"REALITY";
pub const SESSION_ID_LEN: usize = 32;
pub const REALITY_PLAINTEXT_LEN: usize = 16;

/// Parsed REALITY handshake parameters for a single VLESS+REALITY node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityParams {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub server_name: String,
    pub flow: Option<String>,
    pub fingerprint: Option<String>,
}

/// Output key type for 32-byte HKDF expansion.
struct Len32;
impl KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// Decode a base64url (or standard base64, padded or unpadded) 32-byte X25519 public key.
pub fn decode_public_key_b64url(encoded: &str) -> Option<[u8; 32]> {
    let clean: Vec<u8> = encoded
        .trim()
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' | b'+' => Some(62),
            b'_' | b'/' => Some(63),
            b'=' => Some(255),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(32);
    for chunk in clean.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if a == 255 || b == 255 {
            return None;
        }
        out.push((a << 2) | (b >> 4));
        if chunk.len() > 2 {
            let c = val(chunk[2])?;
            if c != 255 {
                out.push(((b & 0x0f) << 4) | (c >> 2));
                if chunk.len() > 3 {
                    let d = val(chunk[3])?;
                    if d != 255 {
                        out.push(((c & 0x03) << 6) | d);
                    }
                }
            }
        }
    }
    out.try_into().ok()
}

/// Parse an even-length hex `short_id` (0..=8 bytes), right-zero-padded to 8 bytes.
pub fn parse_short_id_hex(hex: &str) -> Option<[u8; 8]> {
    let s = hex.trim();
    if s.len() > 16 || s.len() % 2 != 0 {
        return None;
    }
    let mut out = [0u8; 8];
    let bytes = s.as_bytes();
    for i in 0..(bytes.len() / 2) {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Compute X25519 shared secret with the server's `public_key` using `ring`.
pub fn x25519_shared_secret(
    priv_key: agreement::EphemeralPrivateKey,
    peer_pub: &[u8; 32],
) -> Result<[u8; 32]> {
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, peer_pub);
    agreement::agree_ephemeral(priv_key, &peer, |material| {
        let mut out = [0u8; 32];
        out.copy_from_slice(material);
        out
    })
    .map_err(|_| anyhow::anyhow!("X25519 key agreement failed"))
}

/// Derive the 32-byte REALITY `authKey`:
/// `HKDF-SHA256(ikm = shared_secret, salt = client_random[..20], info = "REALITY")`.
pub fn derive_auth_key(shared_secret: &[u8; 32], client_random: &[u8; 32]) -> Result<[u8; 32]> {
    let salt = Salt::new(HKDF_SHA256, &client_random[..20]);
    let prk = salt.extract(shared_secret);
    let okm = prk
        .expand(&[HKDF_INFO], Len32)
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;
    let mut key = [0u8; 32];
    okm.fill(&mut key)
        .map_err(|_| anyhow::anyhow!("HKDF fill failed"))?;
    Ok(key)
}

/// Seal the 16-byte REALITY payload into the 32-byte TLS 1.3 `session_id` slot.
pub fn seal_session_id(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    short_id: &[u8; 8],
    client_hello_zeroed: &[u8],
    version: [u8; 3],
    timestamp_secs: u32,
) -> Result<[u8; SESSION_ID_LEN]> {
    let mut in_out = Vec::with_capacity(SESSION_ID_LEN);
    in_out.extend_from_slice(&version);
    in_out.push(0);
    in_out.extend_from_slice(&timestamp_secs.to_be_bytes());
    in_out.extend_from_slice(short_id);
    debug_assert_eq!(in_out.len(), REALITY_PLAINTEXT_LEN);

    let unbound = UnboundKey::new(&AES_256_GCM, auth_key)
        .map_err(|_| anyhow::anyhow!("invalid AES-256-GCM key"))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(&client_random[20..32])
        .map_err(|_| anyhow::anyhow!("invalid REALITY GCM nonce"))?;
    key.seal_in_place_append_tag(nonce, Aad::from(client_hello_zeroed), &mut in_out)
        .map_err(|_| anyhow::anyhow!("REALITY session_id AES-GCM seal failed"))?;
    in_out
        .try_into()
        .map_err(|_| anyhow::anyhow!("unexpected sealed session_id length"))
}

/// Verify that a server's Ed25519 certificate signature matches
/// `HMAC-SHA512(auth_key, ed25519_raw_public_key)` in constant time.
pub fn verify_server_ed25519_sig(
    auth_key: &[u8; 32],
    ed25519_raw_pub: &[u8],
    cert_sig: &[u8],
) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    hmac::verify(&key, ed25519_raw_pub, cert_sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    #[test]
    fn parses_base64url_pbk_and_short_id_hex() {
        let raw = [0x42u8; 32];
        let b64 = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI";
        assert_eq!(decode_public_key_b64url(b64), Some(raw));
        assert_eq!(decode_public_key_b64url("too-short"), None);

        assert_eq!(
            parse_short_id_hex("01ab"),
            Some([0x01, 0xab, 0, 0, 0, 0, 0, 0])
        );
        assert_eq!(parse_short_id_hex(""), Some([0; 8]));
        assert_eq!(parse_short_id_hex("abc"), None); // odd length
        assert_eq!(parse_short_id_hex("001122334455667788"), None); // > 8 bytes
    }

    #[test]
    fn session_id_roundtrip_and_server_hmac_verification() {
        let rng = SystemRandom::new();
        let client_priv =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).unwrap();
        let server_priv =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng).unwrap();
        let server_pub: [u8; 32] = server_priv
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let client_pub: [u8; 32] = client_priv
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();

        let c_shared = x25519_shared_secret(client_priv, &server_pub).unwrap();
        let s_shared = x25519_shared_secret(server_priv, &client_pub).unwrap();
        assert_eq!(c_shared, s_shared);

        let client_random = [0x11u8; 32];
        let short_id = [0xaa, 0xbb, 0, 0, 0, 0, 0, 0];
        let aad = b"synthetic-client-hello-with-zeroed-session-id";
        let auth_key = derive_auth_key(&c_shared, &client_random).unwrap();

        let sealed = seal_session_id(&auth_key, &client_random, &short_id, aad, [1, 8, 24], 1_700_000_000)
            .unwrap();
        // Server opens with identical authKey/nonce/AAD.
        let unbound = UnboundKey::new(&AES_256_GCM, &auth_key).unwrap();
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::try_assume_unique_for_key(&client_random[20..32]).unwrap();
        let mut buf = sealed.to_vec();
        let pt = key.open_in_place(nonce, Aad::from(aad), &mut buf).unwrap();
        assert_eq!(&pt[0..3], &[1, 8, 24]);
        assert_eq!(&pt[4..8], &1_700_000_000u32.to_be_bytes());
        assert_eq!(&pt[8..16], &short_id);

        // Server ed25519 HMAC authenticates real server and rejects mask cert.
        let fake_ed_pub = [0x77u8; 32];
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA512, &auth_key);
        let tag = hmac::sign(&hmac_key, &fake_ed_pub);
        assert!(verify_server_ed25519_sig(&auth_key, &fake_ed_pub, tag.as_ref()));
        assert!(!verify_server_ed25519_sig(&auth_key, &fake_ed_pub, &[0u8; 64]));
    }
}
