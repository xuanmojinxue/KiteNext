//! Pure-Rust TLS 1.3 1-RTT client handshake & record stream for Xray REALITY.
//!
//! Zero C/C++ dependencies (`ring` + pure-Rust RFC 7748 `x25519`). Supports:
//! - `TLS_AES_128_GCM_SHA256` (`0x1301`)
//! - `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`)
//! - `TLS_AES_256_GCM_SHA384` (`0x1302`)
//!
//! Authenticates the server strictly via REALITY's Ed25519 certificate HMAC
//! (`HMAC-SHA512(authKey, ed25519_pub) == cert_sig`). Any mask-target or MITM
//! certificate fails closed immediately.

use crate::reality::{
    derive_auth_key, seal_session_id, verify_server_ed25519_sig, RealityParams, SESSION_ID_LEN,
};
use crate::x25519::{x25519, x25519_public};
use anyhow::{bail, Context, Result};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use ring::digest::{self, Context as DigestCtx};
use ring::hkdf::{self, Algorithm as HkdfAlg, KeyType, Salt, HKDF_SHA256, HKDF_SHA384};
use ring::hmac::{self, Algorithm as HmacAlg};
use ring::rand::{SecureRandom, SystemRandom};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context as TaskCtx, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

const REC_CCS: u8 = 20;
const REC_ALERT: u8 = 21;
const REC_HANDSHAKE: u8 = 22;
const REC_APPDATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERT_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;

const CS_AES_128_GCM_SHA256: u16 = 0x1301;
const CS_AES_256_GCM_SHA384: u16 = 0x1302;
const CS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const SESSION_ID_OFFSET_IN_CH: usize = 39;

#[derive(Clone, Copy)]
struct CipherSpec {
    aead: &'static ring::aead::Algorithm,
    hkdf: HkdfAlg,
    hmac: HmacAlg,
    digest: &'static digest::Algorithm,
    key_len: usize,
    hash_len: usize,
}

impl CipherSpec {
    fn from_suite(suite: u16) -> Result<Self> {
        match suite {
            CS_AES_128_GCM_SHA256 => Ok(Self {
                aead: &AES_128_GCM,
                hkdf: HKDF_SHA256,
                hmac: hmac::HMAC_SHA256,
                digest: &digest::SHA256,
                key_len: 16,
                hash_len: 32,
            }),
            CS_CHACHA20_POLY1305_SHA256 => Ok(Self {
                aead: &CHACHA20_POLY1305,
                hkdf: HKDF_SHA256,
                hmac: hmac::HMAC_SHA256,
                digest: &digest::SHA256,
                key_len: 32,
                hash_len: 32,
            }),
            CS_AES_256_GCM_SHA384 => Ok(Self {
                aead: &AES_256_GCM,
                hkdf: HKDF_SHA384,
                hmac: hmac::HMAC_SHA384,
                digest: &digest::SHA384,
                key_len: 32,
                hash_len: 48,
            }),
            other => bail!("unsupported TLS 1.3 cipher suite 0x{other:04x}"),
        }
    }
}

struct DynLen(usize);
impl KeyType for DynLen {
    fn len(&self) -> usize {
        self.0
    }
}

struct TrafficKeys {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKeys {
    fn from_secret(spec: CipherSpec, secret: &[u8]) -> Result<Self> {
        let key_bytes = hkdf_expand_label(spec.hkdf, secret, b"key", &[], spec.key_len)?;
        let iv_bytes = hkdf_expand_label(spec.hkdf, secret, b"iv", &[], 12)?;
        let unbound = UnboundKey::new(spec.aead, &key_bytes)
            .map_err(|_| anyhow::anyhow!("invalid TLS 1.3 traffic key"))?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_bytes);
        Ok(Self {
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
        })
    }

    fn next_nonce(&mut self) -> Nonce {
        let mut n = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= seq_bytes[i];
        }
        self.seq = self.seq.wrapping_add(1);
        Nonce::assume_unique_for_key(n)
    }

    fn encrypt_record(&mut self, content_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut inner = Vec::with_capacity(plaintext.len() + 1 + 16);
        inner.extend_from_slice(plaintext);
        inner.push(content_type);
        let cipher_len = inner.len() + 16;
        let hdr = [REC_APPDATA, 0x03, 0x03, (cipher_len >> 8) as u8, cipher_len as u8];
        let nonce = self.next_nonce();
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(hdr), &mut inner)
            .map_err(|_| anyhow::anyhow!("TLS 1.3 record encrypt failed"))?;
        let mut out = Vec::with_capacity(5 + inner.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&inner);
        Ok(out)
    }

    fn decrypt_record<'a>(&mut self, hdr: [u8; 5], body: &'a mut Vec<u8>) -> Result<(u8, &'a [u8])> {
        let nonce = self.next_nonce();
        let pt = self
            .key
            .open_in_place(nonce, Aad::from(hdr), body)
            .map_err(|_| anyhow::anyhow!("TLS 1.3 record decrypt failed"))?;
        let pos = pt
            .iter()
            .rposition(|&b| b != 0)
            .ok_or_else(|| anyhow::anyhow!("empty TLS 1.3 inner plaintext"))?;
        Ok((pt[pos], &pt[..pos]))
    }
}

fn hkdf_extract_bytes(alg: HkdfAlg, salt: &[u8], ikm: &[u8], out_len: usize) -> Result<Vec<u8>> {
    let prk = Salt::new(alg, salt).extract(ikm);
    // Extract raw PRK via empty-info expand? No: use ring HKDF? Actually
    // HMAC(key=salt, msg=ikm) IS HKDF-Extract by RFC 5869 Section 2.2!
    let _ = (prk, out_len);
    let hmac_alg = if alg == HKDF_SHA384 {
        hmac::HMAC_SHA384
    } else {
        hmac::HMAC_SHA256
    };
    let key = hmac::Key::new(hmac_alg, salt);
    Ok(hmac::sign(&key, ikm).as_ref().to_vec())
}

fn hkdf_expand_label(
    alg: HkdfAlg,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<Vec<u8>> {
    let prk = hkdf::Prk::new_less_safe(alg, secret);
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let info_slices = [info.as_slice()];
    let okm = prk
        .expand(&info_slices, DynLen(out_len))
        .map_err(|_| anyhow::anyhow!("TLS 1.3 HKDF-Expand-Label failed"))?;
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out)
        .map_err(|_| anyhow::anyhow!("TLS 1.3 HKDF fill failed"))?;
    Ok(out)
}

fn derive_secret(spec: CipherSpec, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Result<Vec<u8>> {
    hkdf_expand_label(spec.hkdf, secret, label, transcript_hash, spec.hash_len)
}

fn compute_finished_verify(spec: CipherSpec, base_key: &[u8], transcript_hash: &[u8]) -> Result<Vec<u8>> {
    let fk = hkdf_expand_label(spec.hkdf, base_key, b"finished", &[], spec.hash_len)?;
    let key = hmac::Key::new(spec.hmac, &fk);
    Ok(hmac::sign(&key, transcript_hash).as_ref().to_vec())
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_ext(out: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    push_u16(out, ext_type);
    push_u16(out, body.len() as u16);
    out.extend_from_slice(body);
}

fn build_client_hello(sni: &str, client_random: &[u8; 32], client_x25519_pub: &[u8; 32]) -> Vec<u8> {
    let mut exts = Vec::with_capacity(256);

    let mut sni_body = Vec::with_capacity(sni.len() + 5);
    push_u16(&mut sni_body, (sni.len() + 3) as u16);
    sni_body.push(0);
    push_u16(&mut sni_body, sni.len() as u16);
    sni_body.extend_from_slice(sni.as_bytes());
    push_ext(&mut exts, 0x0000, &sni_body);

    push_ext(&mut exts, 0x0017, &[]);
    push_ext(&mut exts, 0xff01, &[0x00]);
    push_ext(&mut exts, 0x000a, &[0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]);
    push_ext(&mut exts, 0x0023, &[]);
    push_ext(
        &mut exts,
        0x0010,
        &[0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'],
    );
    push_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);
    push_ext(
        &mut exts,
        0x000d,
        &[
            0x00, 0x10,
            0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
            0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x08, 0x07,
        ],
    );
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);
    push_ext(&mut exts, 0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03]);
    let mut ks = Vec::with_capacity(38);
    push_u16(&mut ks, 36);
    push_u16(&mut ks, 0x001d);
    push_u16(&mut ks, 32);
    ks.extend_from_slice(client_x25519_pub);
    push_ext(&mut exts, 0x0033, &ks);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(client_random);
    body.push(SESSION_ID_LEN as u8);
    body.extend_from_slice(&[0u8; SESSION_ID_LEN]);
    let suites: &[u16] = &[
        0x1301, 0x1302, 0x1303,
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
    ];
    push_u16(&mut body, (suites.len() * 2) as u16);
    for &cs in suites {
        push_u16(&mut body, cs);
    }
    body.extend_from_slice(&[0x01, 0x00]);
    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    let mut ch = Vec::with_capacity(4 + body.len());
    ch.push(HS_CLIENT_HELLO);
    ch.push(((body.len() >> 16) & 0xff) as u8);
    ch.push(((body.len() >> 8) & 0xff) as u8);
    ch.push((body.len() & 0xff) as u8);
    ch.extend_from_slice(&body);
    ch
}

fn parse_server_hello(sh: &[u8]) -> Result<(u16, [u8; 32])> {
    if sh.len() < 39 || sh[0] != HS_SERVER_HELLO {
        bail!("invalid TLS ServerHello");
    }
    let body = &sh[4..];
    if body.len() < 35 {
        bail!("truncated ServerHello body");
    }
    let sid_len = body[34] as usize;
    let pos = 35usize
        .checked_add(sid_len)
        .ok_or_else(|| anyhow::anyhow!("ServerHello sid_len overflow"))?;
    let mut pos = pos;
    if pos + 3 > body.len() {
        bail!("truncated ServerHello");
    }
    let suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 3;
    if pos + 2 > body.len() {
        bail!("missing ServerHello extensions");
    }
    let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let end = pos
        .checked_add(ext_len)
        .ok_or_else(|| anyhow::anyhow!("ServerHello ext_len overflow"))?;
    if end > body.len() {
        bail!("truncated ServerHello extensions");
    }
    let mut server_pub: Option<[u8; 32]> = None;
    let mut is_tls13 = false;
    while pos + 4 <= end {
        let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let el = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + el > end {
            break;
        }
        let ed = &body[pos..pos + el];
        pos += el;
        if et == 0x002b && ed == [0x03, 0x04] {
            is_tls13 = true;
        } else if et == 0x0033 && ed.len() >= 4 {
            let group = u16::from_be_bytes([ed[0], ed[1]]);
            let klen = u16::from_be_bytes([ed[2], ed[3]]) as usize;
            if group == 0x001d && klen == 32 && ed.len() >= 4 + 32 {
                let mut k = [0u8; 32];
                k.copy_from_slice(&ed[4..36]);
                server_pub = Some(k);
            }
        }
    }
    if !is_tls13 {
        bail!("server did not negotiate TLS 1.3 (possible mask target or downgrade)");
    }
    let pub_key = server_pub.ok_or_else(|| anyhow::anyhow!("missing X25519 key_share in ServerHello"))?;
    Ok((suite, pub_key))
}

fn extract_leaf_cert_der(cert_msg_body: &[u8]) -> Result<&[u8]> {
    // Certificate ::= context_len(1) + context + cert_list_len(3) + [cert_len(3) + der + ext_len(2) + ext]...
    if cert_msg_body.len() < 7 {
        bail!("truncated TLS 1.3 Certificate message");
    }
    let ctx_len = cert_msg_body[0] as usize;
    let p = 1 + ctx_len;
    if p + 6 > cert_msg_body.len() {
        bail!("truncated Certificate list");
    }
    let leaf_len = ((cert_msg_body[p + 3] as usize) << 16)
        | ((cert_msg_body[p + 4] as usize) << 8)
        | (cert_msg_body[p + 5] as usize);
    let start = p + 6;
    cert_msg_body
        .get(start..start + leaf_len)
        .ok_or_else(|| anyhow::anyhow!("truncated leaf certificate DER"))
}

fn extract_ed25519_pub_and_sig(cert_der: &[u8]) -> Option<(&[u8], &[u8])> {
    const ED25519_SPKI_PREFIX: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    let spki_pos = cert_der
        .windows(ED25519_SPKI_PREFIX.len())
        .position(|w| w == ED25519_SPKI_PREFIX)?;
    let pub_start = spki_pos + ED25519_SPKI_PREFIX.len();
    let pub_key = cert_der.get(pub_start..pub_start + 32)?;
    if cert_der.len() < 67 {
        return None;
    }
    let sig_hdr = &cert_der[cert_der.len() - 67..cert_der.len() - 64];
    if sig_hdr == [0x03, 0x41, 0x00] {
        return Some((pub_key, &cert_der[cert_der.len() - 64..]));
    }
    None
}

async fn read_tls_record(tcp: &mut TcpStream) -> Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    tcp.read_exact(&mut hdr).await.context("read TLS record header")?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > 18432 {
        bail!("TLS record too large: {len}");
    }
    let mut body = vec![0u8; len];
    tcp.read_exact(&mut body).await.context("read TLS record body")?;
    Ok((hdr, body))
}

/// Authenticated pure-Rust TLS 1.3 REALITY stream.
pub struct RealityTlsStream {
    tcp: TcpStream,
    tx: TrafficKeys,
    rx: TrafficKeys,
    rx_hdr: [u8; 5],
    rx_hdr_pos: usize,
    rx_body: Vec<u8>,
    rx_body_pos: usize,
    rx_plain: Vec<u8>,
    rx_plain_pos: usize,
    tx_wire: Vec<u8>,
    tx_wire_pos: usize,
    rx_direct: Arc<AtomicBool>,
    eof: bool,
}

impl RealityTlsStream {
    pub async fn connect(mut tcp: TcpStream, params: &RealityParams) -> Result<Self> {
        let _ = tcp.set_nodelay(true);
        let rng = SystemRandom::new();
        let mut client_random = [0u8; 32];
        let mut client_priv = [0u8; 32];
        rng.fill(&mut client_random)
            .map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;
        rng.fill(&mut client_priv)
            .map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;
        let client_pub = x25519_public(&client_priv);

        // REALITY authKey from static server pbk + SAME client ephemeral scalar!
        let shared_auth = x25519(&client_priv, &params.public_key);
        if shared_auth.iter().all(|&b| b == 0) {
            bail!("invalid low-order REALITY server public key");
        }
        let auth_key = derive_auth_key(&shared_auth, &client_random)?;

        let mut ch = build_client_hello(&params.server_name, &client_random, &client_pub);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let sealed_sid = seal_session_id(
            &auth_key,
            &client_random,
            &params.short_id,
            &ch,
            [1, 8, 24],
            now_secs,
        )?;
        ch[SESSION_ID_OFFSET_IN_CH..SESSION_ID_OFFSET_IN_CH + SESSION_ID_LEN]
            .copy_from_slice(&sealed_sid);

        let mut ch_rec = Vec::with_capacity(5 + ch.len());
        ch_rec.extend_from_slice(&[REC_HANDSHAKE, 0x03, 0x01, (ch.len() >> 8) as u8, ch.len() as u8]);
        ch_rec.extend_from_slice(&ch);
        tcp.write_all(&ch_rec).await.context("send REALITY ClientHello")?;

        let sh = loop {
            let (hdr, body) = read_tls_record(&mut tcp).await?;
            if hdr[0] == REC_CCS {
                continue;
            }
            if hdr[0] == REC_ALERT {
                bail!("TLS alert during ServerHello: {:?}", body);
            }
            if hdr[0] != REC_HANDSHAKE {
                bail!("unexpected record type {} waiting for ServerHello", hdr[0]);
            }
            break body;
        };
        let (suite, server_pub) = parse_server_hello(&sh)?;
        let spec = CipherSpec::from_suite(suite)?;

        let mut transcript = DigestCtx::new(spec.digest);
        transcript.update(&ch);
        transcript.update(&sh);
        let ch_sh_hash = transcript.clone().finish();

        // Derive TLS 1.3 Handshake Secrets from SAME client_priv + ServerHello key_share!
        let tls_shared = x25519(&client_priv, &server_pub);
        if tls_shared.iter().all(|&b| b == 0) {
            bail!("invalid low-order ServerHello X25519 public key");
        }
        let zeros = vec![0u8; spec.hash_len];
        let early_secret = hkdf_extract_bytes(spec.hkdf, &zeros, &zeros, spec.hash_len)?;
        let empty_hash = digest::digest(spec.digest, &[]);
        let derived_early = derive_secret(spec, &early_secret, b"derived", empty_hash.as_ref())?;
        let hs_secret = hkdf_extract_bytes(spec.hkdf, &derived_early, &tls_shared, spec.hash_len)?;
        let c_hs_traffic = derive_secret(spec, &hs_secret, b"c hs traffic", ch_sh_hash.as_ref())?;
        let s_hs_traffic = derive_secret(spec, &hs_secret, b"s hs traffic", ch_sh_hash.as_ref())?;

        let mut c_hs_keys = TrafficKeys::from_secret(spec, &c_hs_traffic)?;
        let mut s_hs_keys = TrafficKeys::from_secret(spec, &s_hs_traffic)?;

        // Decrypt and parse server's encrypted handshake flight.
        let mut hs_buf = Vec::with_capacity(4096);
        let mut reality_authed = false;
        let mut server_finished_ok = false;

        while !server_finished_ok {
            let (hdr, mut body) = read_tls_record(&mut tcp).await?;
            if hdr[0] == REC_CCS {
                continue;
            }
            if hdr[0] != REC_APPDATA {
                bail!("unexpected record type {} during encrypted handshake", hdr[0]);
            }
            let (ct, pt) = s_hs_keys.decrypt_record(hdr, &mut body)?;
            if ct == REC_ALERT {
                bail!("TLS alert during encrypted handshake: {:?}", pt);
            }
            if ct != REC_HANDSHAKE {
                continue;
            }
            hs_buf.extend_from_slice(pt);
            if hs_buf.len() > 64 * 1024 {
                bail!("TLS 1.3 encrypted handshake buffer exceeded 64 KiB");
            }
            while hs_buf.len() >= 4 {
                let mtype = hs_buf[0];
                let mlen = ((hs_buf[1] as usize) << 16)
                    | ((hs_buf[2] as usize) << 8)
                    | (hs_buf[3] as usize);
                if mlen > 64 * 1024 {
                    bail!("TLS 1.3 handshake message too large: {mlen}");
                }
                if hs_buf.len() < 4 + mlen {
                    break;
                }
                let msg: Vec<u8> = hs_buf.drain(..4 + mlen).collect();
                let mbody = &msg[4..];
                match mtype {
                    HS_ENCRYPTED_EXTENSIONS | HS_CERT_VERIFY => {
                        transcript.update(&msg);
                    }
                    HS_CERTIFICATE => {
                        let leaf = extract_leaf_cert_der(mbody)?;
                        let Some((ed_pub, sig)) = extract_ed25519_pub_and_sig(leaf) else {
                            bail!("REALITY server presented non-Ed25519 mask certificate");
                        };
                        if !verify_server_ed25519_sig(&auth_key, ed_pub, sig) {
                            bail!("REALITY server HMAC verification failed (mask target or MITM)");
                        }
                        reality_authed = true;
                        transcript.update(&msg);
                    }
                    HS_FINISHED => {
                        let pre_hash = transcript.clone().finish();
                        let expected = compute_finished_verify(spec, &s_hs_traffic, pre_hash.as_ref())?;
                        if expected.as_slice() != mbody {
                            bail!("TLS 1.3 server Finished verification failed");
                        }
                        transcript.update(&msg);
                        server_finished_ok = true;
                        break;
                    }
                    _ => {
                        transcript.update(&msg);
                    }
                }
            }
        }
        if !reality_authed {
            bail!("REALITY server did not present a Certificate message");
        }

        // Derive TLS 1.3 application traffic secrets.
        let sf_hash = transcript.clone().finish();
        let derived_hs = derive_secret(spec, &hs_secret, b"derived", empty_hash.as_ref())?;
        let master_secret = hkdf_extract_bytes(spec.hkdf, &derived_hs, &zeros, spec.hash_len)?;
        let c_ap_traffic = derive_secret(spec, &master_secret, b"c ap traffic", sf_hash.as_ref())?;
        let s_ap_traffic = derive_secret(spec, &master_secret, b"s ap traffic", sf_hash.as_ref())?;

        // Send client ChangeCipherSpec + encrypted Finished.
        let c_fin_verify = compute_finished_verify(spec, &c_hs_traffic, sf_hash.as_ref())?;
        let mut c_fin = Vec::with_capacity(4 + c_fin_verify.len());
        c_fin.push(HS_FINISHED);
        c_fin.push(0);
        c_fin.push((c_fin_verify.len() >> 8) as u8);
        c_fin.push(c_fin_verify.len() as u8);
        c_fin.extend_from_slice(&c_fin_verify);
        let c_fin_rec = c_hs_keys.encrypt_record(REC_HANDSHAKE, &c_fin)?;

        let mut flight = Vec::with_capacity(6 + c_fin_rec.len());
        flight.extend_from_slice(&[REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x01]);
        flight.extend_from_slice(&c_fin_rec);
        tcp.write_all(&flight).await.context("send client Finished")?;

        let tx = TrafficKeys::from_secret(spec, &c_ap_traffic)?;
        let rx = TrafficKeys::from_secret(spec, &s_ap_traffic)?;
        Ok(Self {
            tcp,
            tx,
            rx,
            rx_hdr: [0u8; 5],
            rx_hdr_pos: 0,
            rx_body: Vec::new(),
            rx_body_pos: 0,
            rx_plain: Vec::new(),
            rx_plain_pos: 0,
            tx_wire: Vec::new(),
            tx_wire_pos: 0,
            rx_direct: Arc::new(AtomicBool::new(false)),
            eof: false,
        })
    }

    /// Returns a shared flag that switches incoming reads from outer TLS 1.3
    /// decryption to raw TCP passthrough (used by Vision `CommandPaddingDirect`).
    pub fn rx_direct_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.rx_direct)
    }
}

impl AsyncRead for RealityTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.rx_plain_pos < this.rx_plain.len() {
                let n = (this.rx_plain.len() - this.rx_plain_pos).min(buf.remaining());
                buf.put_slice(&this.rx_plain[this.rx_plain_pos..this.rx_plain_pos + n]);
                this.rx_plain_pos += n;
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.rx_direct.load(Ordering::Acquire) {
                if this.rx_hdr_pos > 0 {
                    let n = this.rx_hdr_pos.min(buf.remaining());
                    buf.put_slice(&this.rx_hdr[..n]);
                    this.rx_hdr.copy_within(n..this.rx_hdr_pos, 0);
                    this.rx_hdr_pos -= n;
                    return Poll::Ready(Ok(()));
                }
                if this.rx_body_pos > 0 {
                    let n = this.rx_body_pos.min(buf.remaining());
                    buf.put_slice(&this.rx_body[..n]);
                    this.rx_body.drain(..n);
                    this.rx_body_pos -= n;
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.tcp).poll_read(cx, buf);
            }
            while this.rx_hdr_pos < 5 {
                let mut rbuf = ReadBuf::new(&mut this.rx_hdr[this.rx_hdr_pos..]);
                match Pin::new(&mut this.tcp).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let got = rbuf.filled().len();
                        if got == 0 {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        this.rx_hdr_pos += got;
                    }
                }
            }
            let rlen = u16::from_be_bytes([this.rx_hdr[3], this.rx_hdr[4]]) as usize;
            if rlen > 18432 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 1.3 record too large",
                )));
            }
            if this.rx_body.len() != rlen {
                this.rx_body.resize(rlen, 0);
                this.rx_body_pos = 0;
            }
            while this.rx_body_pos < rlen {
                let mut rbuf = ReadBuf::new(&mut this.rx_body[this.rx_body_pos..]);
                match Pin::new(&mut this.tcp).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let got = rbuf.filled().len();
                        if got == 0 {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        this.rx_body_pos += got;
                    }
                }
            }
            let hdr = this.rx_hdr;
            this.rx_hdr_pos = 0;
            this.rx_body_pos = 0;
            if hdr[0] == REC_CCS {
                continue;
            }
            if hdr[0] != REC_APPDATA {
                this.eof = true;
                return Poll::Ready(Ok(()));
            }
            match this.rx.decrypt_record(hdr, &mut this.rx_body) {
                Ok((REC_APPDATA, pt)) if !pt.is_empty() => {
                    this.rx_plain.clear();
                    this.rx_plain.extend_from_slice(pt);
                    this.rx_plain_pos = 0;
                }
                Ok((REC_HANDSHAKE, pt)) if pt.first() == Some(&HS_NEW_SESSION_TICKET) => continue,
                Ok((REC_ALERT, _)) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Ok(_) => continue,
                Err(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e))),
            }
        }
    }
}

impl AsyncWrite for RealityTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.tx_wire_pos < this.tx_wire.len() {
            match Pin::new(&mut this.tcp).poll_write(cx, &this.tx_wire[this.tx_wire_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero to Reality TLS socket",
                    )))
                }
                Poll::Ready(Ok(n)) => this.tx_wire_pos += n,
            }
        }
        let chunk = &buf[..buf.len().min(16384)];
        match this.tx.encrypt_record(REC_APPDATA, chunk) {
            Ok(rec) => {
                this.tx_wire = rec;
                this.tx_wire_pos = 0;
            }
            Err(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e))),
        }
        // Best-effort immediate flush of the freshly encrypted record.
        while this.tx_wire_pos < this.tx_wire.len() {
            match Pin::new(&mut this.tcp).poll_write(cx, &this.tx_wire[this.tx_wire_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero to Reality TLS socket",
                    )))
                }
                Poll::Ready(Ok(n)) => this.tx_wire_pos += n,
            }
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_wire_pos < this.tx_wire.len() {
            match Pin::new(&mut this.tcp).poll_write(cx, &this.tx_wire[this.tx_wire_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing Reality TLS socket",
                    )))
                }
                Poll::Ready(Ok(n)) => this.tx_wire_pos += n,
            }
        }
        Pin::new(&mut this.tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_inner(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.tcp).poll_shutdown(cx)
    }
}

impl RealityTlsStream {
    fn poll_flush_inner(&mut self, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        while self.tx_wire_pos < self.tx_wire.len() {
            match Pin::new(&mut self.tcp).poll_write(cx, &self.tx_wire[self.tx_wire_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing Reality TLS socket",
                    )))
                }
                Poll::Ready(Ok(n)) => self.tx_wire_pos += n,
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Encode a VLESS request header with optional `addons` protobuf (`flow = "xtls-rprx-vision"`).
pub fn encode_vless_reality_header(
    uuid: &[u8; 16],
    target: &crate::TargetAddr,
    flow: Option<&str>,
) -> Result<Vec<u8>> {
    let mut hdr = crate::vless::encode_request_header(uuid, target)?;
    if let Some(f) = flow.filter(|s| !s.is_empty()) {
        // VLESS addons protobuf: field 1 (string) = flow.
        let fbytes = f.as_bytes();
        anyhow::ensure!(fbytes.len() <= 127, "VLESS flow name too long: {}", fbytes.len());
        let mut addons = Vec::with_capacity(2 + fbytes.len());
        addons.push(0x0a); // field 1, wire type 2 (length-delimited)
        addons.push(fbytes.len() as u8);
        addons.extend_from_slice(fbytes);
        anyhow::ensure!(addons.len() <= 255, "VLESS addons too long: {}", addons.len());
        // Replace the trailing 0x00 addons_len byte from encode_request_header.
        let mut out = Vec::with_capacity(hdr.len() + addons.len());
        out.extend_from_slice(&hdr[..17]);
        out.push(addons.len() as u8);
        out.extend_from_slice(&addons);
        out.extend_from_slice(&hdr[18..]);
        hdr = out;
    }
    Ok(hdr)
}

/// Pure-Rust VLESS + REALITY outbound (`Outbound` trait).
pub struct VlessRealityOutbound {
    name: String,
    server: String,
    port: u16,
    uuid: [u8; 16],
    params: RealityParams,
}

impl VlessRealityOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        server: impl Into<String>,
        port: u16,
        uuid_str: &str,
        params: RealityParams,
    ) -> Result<Self> {
        let uuid = crate::vless::parse_uuid(uuid_str)?;
        Ok(Self {
            name: name.into(),
            server: server.into(),
            port,
            uuid,
            params,
        })
    }
}

impl crate::Outbound for VlessRealityOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn server_host(&self) -> Option<&str> {
        Some(&self.server)
    }

    fn connect_tcp(
        &self,
        target: crate::TargetAddr,
    ) -> crate::BoxFuture<'_, Result<Box<dyn crate::AsyncStream>>> {
        let server = self.server.clone();
        let port = self.port;
        let uuid = self.uuid;
        let params = self.params.clone();
        Box::pin(async move {
            let resolved = crate::dns::resolve_host(&server, port)
                .await
                .with_context(|| format!("resolve VLESS Reality {server}:{port}"))?;
            let sock = if resolved.is_ipv6() {
                tokio::net::TcpSocket::new_v6()?
            } else {
                tokio::net::TcpSocket::new_v4()?
            };
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::io::AsRawFd;
                crate::set_bypass_mark(sock.as_raw_fd());
            }
            let tcp = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                sock.connect(resolved),
            )
            .await
            .with_context(|| format!("connect VLESS Reality {server}:{port} timed out"))?
            .with_context(|| format!("connect VLESS Reality {server}:{port}"))?;
            let mut tls = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                RealityTlsStream::connect(tcp, &params),
            )
            .await
            .with_context(|| format!("REALITY handshake {server}:{port} timed out"))??;
            let hdr = encode_vless_reality_header(&uuid, &target, params.flow.as_deref())?;
            tls.write_all(&hdr).await.context("send VLESS Reality header")?;
            tls.flush().await.context("flush VLESS Reality header")?;
            let rx_direct_flag = tls.rx_direct_flag();
            let vless = crate::vless::VlessStream::new(tls);
            let use_vision = params
                .flow
                .as_deref()
                .is_some_and(|f| f.starts_with("xtls-rprx-vision"));
            if use_vision {
                Ok(Box::new(VisionStream::new_with_rx_direct(
                    vless,
                    uuid,
                    rx_direct_flag,
                )) as Box<dyn crate::AsyncStream>)
            } else {
                Ok(Box::new(vless) as Box<dyn crate::AsyncStream>)
            }
        })
    }
}

const VISION_CMD_CONTINUE: u8 = 0x00;
const VISION_CMD_END: u8 = 0x01;
const VISION_CMD_DIRECT: u8 = 0x02;

/// Minimal pure-Rust `xtls-rprx-vision` stream wrapper (safe padded framing).
pub struct VisionStream<S> {
    inner: S,
    uuid: [u8; 16],
    tx_started: bool,
    rx_started: bool,
    rx_direct: bool,
    rx_raw: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_plain_pos: usize,
    rx_content_left: usize,
    rx_pad_left: usize,
    rx_expect_end_after: bool,
    rx_expect_raw_after: bool,
    rx_direct_flag: Option<Arc<AtomicBool>>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl<S> VisionStream<S> {
    pub fn new(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            uuid,
            tx_started: false,
            rx_started: false,
            rx_direct: false,
            rx_raw: Vec::with_capacity(4096),
            rx_plain: Vec::with_capacity(4096),
            rx_plain_pos: 0,
            rx_content_left: 0,
            rx_pad_left: 0,
            rx_expect_end_after: false,
            rx_expect_raw_after: false,
            rx_direct_flag: None,
            tx_buf: Vec::new(),
            tx_pos: 0,
        }
    }

    pub fn new_with_rx_direct(inner: S, uuid: [u8; 16], rx_direct_flag: Arc<AtomicBool>) -> Self {
        let mut s = Self::new(inner, uuid);
        s.rx_direct_flag = Some(rx_direct_flag);
        s
    }

    fn finish_pending_vision_transition(&mut self) {
        if self.rx_expect_end_after || self.rx_expect_raw_after {
            self.rx_direct = true;
            if self.rx_expect_raw_after
                && let Some(ref flag) = self.rx_direct_flag
            {
                flag.store(true, Ordering::Release);
            }
            self.rx_expect_end_after = false;
            self.rx_expect_raw_after = false;
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.rx_plain_pos < this.rx_plain.len() {
                let n = (this.rx_plain.len() - this.rx_plain_pos).min(buf.remaining());
                buf.put_slice(&this.rx_plain[this.rx_plain_pos..this.rx_plain_pos + n]);
                this.rx_plain_pos += n;
                return Poll::Ready(Ok(()));
            }
            if this.rx_direct && this.rx_raw.is_empty() {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            // Drain buffered rx_raw bytes through Vision state machine.
            if !this.rx_raw.is_empty() {
                if this.rx_direct {
                    let n = this.rx_raw.len().min(buf.remaining());
                    buf.put_slice(&this.rx_raw[..n]);
                    this.rx_raw.drain(..n);
                    return Poll::Ready(Ok(()));
                }
                if this.rx_content_left > 0 {
                    let n = this.rx_raw.len().min(this.rx_content_left);
                    this.rx_plain.clear();
                    this.rx_plain.extend_from_slice(&this.rx_raw[..n]);
                    this.rx_plain_pos = 0;
                    this.rx_raw.drain(..n);
                    this.rx_content_left -= n;
                    if this.rx_content_left == 0 && this.rx_pad_left == 0 {
                        this.finish_pending_vision_transition();
                    }
                    continue;
                }
                if this.rx_pad_left > 0 {
                    let n = this.rx_raw.len().min(this.rx_pad_left);
                    this.rx_raw.drain(..n);
                    this.rx_pad_left -= n;
                    if this.rx_pad_left == 0 {
                        this.finish_pending_vision_transition();
                    }
                    continue;
                }
                if !this.rx_started {
                    if this.rx_raw.len() < 16 {
                        // need more bytes for initial UUID prefix
                    } else {
                        if this.rx_raw[..16] == this.uuid {
                            this.rx_raw.drain(..16);
                        }
                        this.rx_started = true;
                        continue;
                    }
                } else if this.rx_raw.len() >= 5 {
                    let cmd = this.rx_raw[0];
                    let content_len = u16::from_be_bytes([this.rx_raw[1], this.rx_raw[2]]) as usize;
                    let pad_len = u16::from_be_bytes([this.rx_raw[3], this.rx_raw[4]]) as usize;
                    this.rx_raw.drain(..5);
                    this.rx_content_left = content_len;
                    this.rx_pad_left = pad_len;
                    this.rx_expect_end_after = cmd == VISION_CMD_END;
                    this.rx_expect_raw_after = cmd == VISION_CMD_DIRECT;
                    if content_len == 0 && pad_len == 0 {
                        this.finish_pending_vision_transition();
                    }
                    continue;
                }
            }
            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let got = rbuf.filled().len();
                    if got == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_raw.extend_from_slice(&tmp[..got]);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "vision write zero")))
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        let chunk = &buf[..buf.len().min(8192)];
        this.tx_buf.clear();
        let pad_len: usize = if !this.tx_started {
            this.tx_buf.extend_from_slice(&this.uuid);
            this.tx_started = true;
            // First uplink packet: add randomized Vision padding (24..88 bytes) to mask ClientHello size.
            let mut r = [0u8; 1];
            let _ = SystemRandom::new().fill(&mut r);
            24 + (r[0] as usize % 64)
        } else {
            0
        };
        this.tx_buf.push(VISION_CMD_CONTINUE);
        this.tx_buf.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        this.tx_buf.extend_from_slice(&(pad_len as u16).to_be_bytes());
        this.tx_buf.extend_from_slice(chunk);
        if pad_len > 0 {
            let start = this.tx_buf.len();
            this.tx_buf.resize(start + pad_len, 0);
            let _ = SystemRandom::new().fill(&mut this.tx_buf[start..]);
        }
        this.tx_pos = 0;

        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "vision write zero")))
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision write zero on flush",
                    )))
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision write zero on shutdown",
                    )))
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_server_hello_rejects_short_frames_without_panic() {
        let mut sh = [0u8; 38];
        sh[0] = HS_SERVER_HELLO;
        assert!(parse_server_hello(&sh).is_err());
        let mut sh2 = [0u8; 39];
        sh2[0] = HS_SERVER_HELLO;
        sh2[38] = 100; // sid_len exceeds buffer
        assert!(parse_server_hello(&sh2).is_err());
    }

    #[test]
    fn encode_vless_reality_header_rejects_oversized_flow() {
        let uuid = [0u8; 16];
        let target = crate::TargetAddr::Domain("example.com".into(), 443);
        let long_flow = "a".repeat(200);
        assert!(encode_vless_reality_header(&uuid, &target, Some(&long_flow)).is_err());
    }

    #[tokio::test]
    async fn vision_cmd_direct_sets_rx_direct_flag_after_content_and_pad() {
        use tokio::io::AsyncReadExt;

        let uuid = [0xabu8; 16];
        let mut wire = Vec::new();
        wire.extend_from_slice(&uuid);
        wire.push(VISION_CMD_DIRECT);
        wire.extend_from_slice(&5u16.to_be_bytes());
        wire.extend_from_slice(&3u16.to_be_bytes());
        wire.extend_from_slice(b"HELLO");
        wire.extend_from_slice(&[0x11, 0x22, 0x33]);
        wire.extend_from_slice(b"RAW");

        let flag = Arc::new(AtomicBool::new(false));
        let mut s = VisionStream::new_with_rx_direct(std::io::Cursor::new(wire), uuid, Arc::clone(&flag));

        let mut first = [0u8; 5];
        s.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"HELLO");
        assert!(!flag.load(Ordering::Acquire), "flag must wait until padding is drained");

        let mut tail = [0u8; 3];
        s.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"RAW");
        assert!(flag.load(Ordering::Acquire), "flag must flip true after cmd=DIRECT pad completes");
    }

    #[tokio::test]
    async fn vision_cmd_end_keeps_outer_tls_decryption_enabled() {
        use tokio::io::AsyncReadExt;

        let uuid = [0xcdu8; 16];
        let mut wire = Vec::new();
        wire.extend_from_slice(&uuid);
        wire.push(VISION_CMD_END);
        wire.extend_from_slice(&2u16.to_be_bytes());
        wire.extend_from_slice(&2u16.to_be_bytes());
        wire.extend_from_slice(b"OK");
        wire.extend_from_slice(&[0xaa, 0xbb]);
        wire.extend_from_slice(b"TAIL");

        let flag = Arc::new(AtomicBool::new(false));
        let mut s = VisionStream::new_with_rx_direct(std::io::Cursor::new(wire), uuid, Arc::clone(&flag));
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "OKTAIL");
        assert!(!flag.load(Ordering::Acquire), "cmd=END must not disable outer TLS decryption");
    }
}
