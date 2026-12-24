//! Pure-Rust subscription & share-link parser for `hysteria2://` / `hy2://`.
//!
//! Decodes raw newline-delimited URIs or standard base64-encoded subscription
//! bodies into typed [`Hysteria2Config`] entries without echoing credentials.

use crate::config::{Hysteria2Config, VlessRealityConfig};
use anyhow::Result;

/// Decode a base64 string (standard alphabet, with or without padding) into UTF-8.
fn try_decode_base64(input: &str) -> Option<String> {
    let clean: Vec<u8> = input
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
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            b'=' => Some(255),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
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
    String::from_utf8(out).ok()
}

/// Minimal percent-decoder (`%XX` -> byte).
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse a single `hysteria2://` or `hy2://` share link into [`Hysteria2Config`].
pub fn parse_hysteria2_uri(uri: &str) -> Option<Hysteria2Config> {
    let rest = uri
        .trim()
        .strip_prefix("hysteria2://")
        .or_else(|| uri.trim().strip_prefix("hy2://"))?;
    let (before_frag, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(percent_decode(f))),
        None => (rest, None),
    };
    let (authority, query) = match before_frag.split_once('?') {
        Some((a, q)) => (a, q),
        None => (before_frag, ""),
    };
    let authority = authority.split('/').next().unwrap_or(authority);
    let (user_raw, hostport) = authority.rsplit_once('@')?;
    let password = percent_decode(user_raw);

    let (server, port) = if let Some(v6_rest) = hostport.strip_prefix('[') {
        let (addr, after) = v6_rest.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(443);
        (addr.to_string(), port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().ok().unwrap_or(443))
    } else {
        (hostport.to_string(), 443)
    };
    if server.is_empty() || password.is_empty() || port == 0 {
        return None;
    }

    let mut sni = None;
    let mut obfs = None;
    let mut obfs_password = None;
    let mut insecure = false;

    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = percent_decode(v);
        match k {
            "sni" if !val.is_empty() => sni = Some(val),
            "obfs" if !val.is_empty() => obfs = Some(val.to_ascii_lowercase()),
            "obfs-password" if !val.is_empty() => obfs_password = Some(val),
            "insecure" => insecure = val == "1" || val.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    let final_obfs_pw = if obfs.as_deref() == Some("salamander") {
        obfs_password
    } else {
        None
    };

    Some(Hysteria2Config {
        name: frag.filter(|s| !s.is_empty()),
        server,
        port,
        password,
        sni,
        obfs_password: final_obfs_pw,
        insecure,
    })
}

/// Parse a single `vless://` share link with `security=reality` into [`VlessRealityConfig`].
pub fn parse_vless_reality_uri(uri: &str) -> Option<VlessRealityConfig> {
    let rest = uri.trim().strip_prefix("vless://")?;
    let (before_frag, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(percent_decode(f))),
        None => (rest, None),
    };
    let (authority, query) = match before_frag.split_once('?') {
        Some((a, q)) => (a, q),
        None => (before_frag, ""),
    };
    let authority = authority.split('/').next().unwrap_or(authority);
    let (user_raw, hostport) = authority.rsplit_once('@')?;
    let uuid = percent_decode(user_raw);

    let (server, port) = if let Some(v6_rest) = hostport.strip_prefix('[') {
        let (addr, after) = v6_rest.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(443);
        (addr.to_string(), port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().ok().unwrap_or(443))
    } else {
        (hostport.to_string(), 443)
    };
    if server.is_empty() || uuid.is_empty() || port == 0 {
        return None;
    }

    let mut security = String::new();
    let mut sni = None;
    let mut pbk = None;
    let mut sid = String::new();
    let mut flow = None;
    let mut fp = None;

    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = percent_decode(v);
        match k {
            "security" => security = val.to_ascii_lowercase(),
            "sni" | "servername" if !val.is_empty() && sni.is_none() => sni = Some(val),
            "pbk" if !val.is_empty() => pbk = Some(val),
            "sid" => sid = val,
            "flow" if !val.is_empty() => flow = Some(val),
            "fp" if !val.is_empty() => fp = Some(val),
            _ => {}
        }
    }
    if security != "reality" {
        return None;
    }
    let pbk = pbk?;
    let sni = sni.unwrap_or_else(|| server.clone());
    Some(VlessRealityConfig {
        name: frag.filter(|s| !s.is_empty()),
        server,
        port,
        uuid,
        sni,
        pbk,
        sid,
        flow,
        fp,
    })
}

/// Parse all `vless://` (`security=reality`) nodes from a raw or base64 subscription body.
pub fn parse_subscription_vless_reality(body: &str) -> Result<Vec<VlessRealityConfig>> {
    let trimmed = body.trim();
    let decoded = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        try_decode_base64(trimmed).unwrap_or_else(|| trimmed.to_string())
    };
    Ok(decoded
        .lines()
        .filter_map(parse_vless_reality_uri)
        .collect())
}

/// Parse all `hysteria2://` / `hy2://` nodes from a raw or base64 subscription body.
#[allow(dead_code)]
pub fn parse_subscription_hysteria2(body: &str) -> Result<Vec<Hysteria2Config>> {
    let trimmed = body.trim();
    let decoded = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        try_decode_base64(trimmed).unwrap_or_else(|| trimmed.to_string())
    };
    Ok(decoded
        .lines()
        .filter_map(parse_hysteria2_uri)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hysteria2_uri_with_salamander_and_insecure() {
        let uri = "hysteria2://p%40ss@203.0.113.10:56726?insecure=1&obfs=salamander&obfs-password=obfspw&sni=example.com#Node-A";
        let cfg = parse_hysteria2_uri(uri).unwrap();
        assert_eq!(cfg.name.as_deref(), Some("Node-A"));
        assert_eq!(cfg.server, "203.0.113.10");
        assert_eq!(cfg.port, 56726);
        assert_eq!(cfg.password, "p@ss");
        assert_eq!(cfg.sni.as_deref(), Some("example.com"));
        assert_eq!(cfg.obfs_password.as_deref(), Some("obfspw"));
        assert!(cfg.insecure);
    }

    #[test]
    fn parses_base64_subscription_body() {
        // base64("hy2://pw1@198.51.100.1:443?insecure=1#One\n")
        let b64 = "aHkyOi8vcHcxQDE5OC41MS4xMDAuMTo0NDM/aW5zZWN1cmU9MSNPbmUK";
        let nodes = parse_subscription_hysteria2(b64).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name.as_deref(), Some("One"));
        assert_eq!(nodes[0].server, "198.51.100.1");
        assert_eq!(nodes[0].insecure, true);
    }

    #[test]
    fn rejects_zero_port_nodes() {
        assert!(parse_hysteria2_uri("hysteria2://pw@203.0.113.10:0#Bad").is_none());
        assert!(parse_vless_reality_uri("vless://uuid@203.0.113.10:0?security=reality&pbk=abc#Bad").is_none());
    }
}
