//! Zero-allocation TLS ClientHello SNI and HTTP `Host` header sniffer.
//!
//! Used on `SafeSlowPath` flows to recover domain attribution cleanly without
//! modifying packets or touching kernel `skb` buffers.

/// Attempt to extract either a TLS SNI hostname or an HTTP/1.x `Host`.
#[allow(dead_code)]
pub fn sniff_domain(buf: &[u8]) -> Option<String> {
    sniff_tls_sni(buf)
        .or_else(|| sniff_http_host(buf))
        .map(|s| s.to_ascii_lowercase())
}

/// Extract the `server_name` (SNI) extension from a TLS ClientHello record.
pub fn sniff_tls_sni(buf: &[u8]) -> Option<&str> {
    // TLS record header: type=0x16 (Handshake), version (2B), length (2B)
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let body = buf.get(5..buf.len().min(5 + rec_len))?;
    // Handshake header: msg_type=0x01 (ClientHello), length (3B)
    if body.len() < 4 || body[0] != 0x01 {
        return None;
    }
    let mut pos = 4;
    // client_version (2) + random (32)
    pos += 34;
    if pos >= body.len() {
        return None;
    }
    // session_id
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
    // cipher_suites
    let cs_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    // compression_methods
    let comp_len = *body.get(pos)? as usize;
    pos += 1 + comp_len;
    // extensions
    let ext_total = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = body.len().min(pos + ext_total);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        let ext_data = body.get(pos..pos.checked_add(ext_len)?)?;
        if ext_type == 0x0000 {
            // server_name_list length (2B), name_type (1B = 0), name_len (2B)
            if ext_data.len() < 5 || ext_data[2] != 0 {
                return None;
            }
            let name_len = u16::from_be_bytes([ext_data[3], ext_data[4]]) as usize;
            let name_bytes = ext_data.get(5..5 + name_len)?;
            return std::str::from_utf8(name_bytes).ok();
        }
        pos += ext_len;
    }
    None
}

/// Extract the `Host:` header value (without port) from an HTTP/1.x request.
pub fn sniff_http_host(buf: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(buf).ok()?;
    let mut lines = text.split("\r\n");
    // Require a plausible HTTP request line.
    let first = lines.next()?;
    if !first.contains(" HTTP/1.") {
        return None;
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.len() >= 5 && line[..5].eq_ignore_ascii_case("host:") {
            let val = line[5..].trim();
            if val.is_empty() {
                return None;
            }
            // Strip `:port` for IPv4/hostnames (preserve bracketed IPv6).
            if let Some(rest) = val.strip_prefix('[') {
                return rest.split(']').next();
            }
            return Some(val.split(':').next().unwrap_or(val));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_http_host_header_and_strips_port() {
        let req = b"GET /generate_204 HTTP/1.1\r\nHost: Connect.Rom.Miui.com:80\r\nUser-Agent: curl\r\n\r\n";
        assert_eq!(sniff_http_host(req), Some("Connect.Rom.Miui.com"));
        assert_eq!(sniff_domain(req).as_deref(), Some("connect.rom.miui.com"));
    }

    #[test]
    fn sniffs_tls_client_hello_sni() {
        let sni = b"example.org";
        let mut ext = Vec::new();
        // list_len (2) + name_type (1) + name_len (2) + name
        ext.extend_from_slice(&((1 + 2 + sni.len()) as u16).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ext);

        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy
        hello.extend_from_slice(&[0u8; 32]); // random
        hello.push(0); // session_id len
        hello.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        hello.extend_from_slice(&[0x13, 0x01]);
        hello.push(1); // compression len
        hello.push(0);
        hello.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hello.extend_from_slice(&exts);

        let mut hs = vec![0x01];
        let hs_len = hello.len() as u32;
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&hello);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(sniff_tls_sni(&rec), Some("example.org"));
        assert_eq!(sniff_domain(&rec).as_deref(), Some("example.org"));
    }

    #[test]
    fn sniffs_large_post_quantum_client_hello_sni_past_1024_bytes() {
        let sni = b"c.tile.openstreetmap.org";
        let mut exts = Vec::new();
        // Simulate a 1216-byte ML-KEM key_share extension placed before SNI.
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&1216u16.to_be_bytes());
        exts.extend(std::iter::repeat_n(0x42u8, 1216));

        let mut ext = Vec::new();
        ext.extend_from_slice(&((1 + 2 + sni.len()) as u16).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni);
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ext);

        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]);
        hello.extend_from_slice(&[0u8; 32]);
        hello.push(32); // session_id len
        hello.extend_from_slice(&[0xaa; 32]);
        hello.extend_from_slice(&2u16.to_be_bytes());
        hello.extend_from_slice(&[0x13, 0x01]);
        hello.push(1);
        hello.push(0);
        hello.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hello.extend_from_slice(&exts);

        let mut hs = vec![0x01];
        let hs_len = hello.len() as u32;
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&hello);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert!(rec.len() > 1024, "simulated PQ ClientHello must exceed 1 KiB");
        assert_eq!(sniff_tls_sni(&rec[..1024]), None, "1 KiB peek truncates SNI");
        assert_eq!(sniff_tls_sni(&rec), Some("c.tile.openstreetmap.org"));
    }
}
