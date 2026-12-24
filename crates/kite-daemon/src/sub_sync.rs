//! Zero-polling subscription refresh scheduler (`sleep_until` only) and
//! pure-Rust HTTPS subscription sync (`tokio` + `tokio-rustls`, zero `reqwest`).

use crate::config::KiteConfig;
use crate::sub::{parse_subscription_hysteria2, parse_subscription_vless_reality};
use anyhow::{Context, Result};
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

/// Compute the next wakeup deadline for subscription refresh.
/// Returns `None` when auto-refresh is disabled (`interval == 0`).
#[allow(dead_code)]
pub fn next_refresh_deadline(now: Instant, interval: Duration) -> Option<Instant> {
    if interval.is_zero() {
        return None;
    }
    now.checked_add(interval)
}

/// Sleep until `deadline`, or park forever if `None` (zero standby wakeup).
#[allow(dead_code)]
pub async fn sleep_until_refresh(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending::<()>().await,
    }
}

/// Parse an `https://host[:port]/path` URL into `(host, port, path)`.
pub fn parse_https_url(url: &str) -> Result<(String, u16, String)> {
    let rest = url
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| anyhow::anyhow!("only https:// subscription URLs are supported"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("invalid IPv6 host in URL"))?;
        let p = after
            .strip_prefix(':')
            .map(|s| s.parse::<u16>())
            .transpose()?
            .unwrap_or(443);
        (h.to_string(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>()?)
    } else {
        (authority.to_string(), 443)
    };
    anyhow::ensure!(
        !host.is_empty()
            && !host.bytes().any(|b| b.is_ascii_control())
            && !path.bytes().any(|b| b.is_ascii_control()),
        "invalid control character or empty host in subscription URL"
    );
    Ok((host, port, path))
}

const MAX_SUB_BYTES: usize = 2 * 1024 * 1024;

/// Fetch a subscription body over HTTPS (pure-Rust `rustls` + `ring`).
pub async fn fetch_https_body(url: &str) -> Result<String> {
    let (host, port, path) = parse_https_url(url)?;
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    .context("subscription TCP connect timed out")?
    .with_context(|| format!("connect subscription server {host}:{port}"))?;

    let sni = ServerName::try_from(host.clone())
        .map_err(|_| anyhow::anyhow!("invalid SNI host: {host}"))?;
    let mut tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp))
        .await
        .context("subscription TLS handshake timed out")?
        .context("subscription TLS handshake failed")?;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: KiteNext/0.1\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await?;
    let mut raw = Vec::with_capacity(16 * 1024);
    tokio::time::timeout(
        Duration::from_secs(15),
        (&mut tls).take((MAX_SUB_BYTES + 1) as u64).read_to_end(&mut raw),
    )
    .await
    .context("subscription read timed out")??;
    anyhow::ensure!(
        raw.len() <= MAX_SUB_BYTES,
        "subscription response exceeds {} bytes limit",
        MAX_SUB_BYTES
    );

    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response"))?;
    let status_line = head.lines().next().unwrap_or("");
    anyhow::ensure!(
        status_line.split_whitespace().nth(1) == Some("200"),
        "subscription HTTP failed: {status_line}"
    );
    let is_chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    if is_chunked {
        Ok(decode_chunked(body))
    } else {
        Ok(body.to_string())
    }
}

fn decode_chunked(body: &str) -> String {
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body.as_bytes();
    loop {
        let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&rest[..pos])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let Ok(len) = usize::from_str_radix(size_line, 16) else {
            break;
        };
        rest = &rest[pos + 2..];
        if len == 0 || rest.len() < len {
            break;
        }
        out.extend_from_slice(&rest[..len]);
        rest = rest.get(len + 2..).unwrap_or(&[]);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Pull a subscription over HTTPS, preserve existing `[listen]`/`[policy]`/`[control]`,
/// and atomically write the updated `TOML` config (mode `0600`).
pub async fn sync_subscription_to_file(url: &str, out_path: &Path) -> Result<usize> {
    let body = fetch_https_body(url).await?;
    sync_subscription_body_to_file(&body, out_path)
}

/// Parse an already-fetched subscription body (e.g. downloaded by Android Java
/// `HttpURLConnection` using native `netd` DNS) and atomically update `out_path` (`0600`).
pub fn sync_subscription_body_to_file(body: &str, out_path: &Path) -> Result<usize> {
    let nodes = parse_subscription_hysteria2(body)?;
    let reality_nodes = parse_subscription_vless_reality(body)?;
    anyhow::ensure!(
        !nodes.is_empty() || !reality_nodes.is_empty(),
        "subscription contained 0 Hysteria2 / VLESS Reality nodes"
    );

    let mut cfg = if out_path.exists() {
        KiteConfig::load(out_path)?
    } else {
        KiteConfig::default()
    };
    cfg.proxy.hysteria2 = None;
    cfg.proxy.hysteria2_nodes = nodes;
    cfg.proxy.vless_reality_nodes = reality_nodes;
    let count = cfg.proxy.hysteria2_nodes.len() + cfg.proxy.vless_reality_nodes.len();

    let rendered = toml::to_string_pretty(&cfg).context("serialize updated TOML config")?;
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = out_path.with_extension("toml.tmp");
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        fs::set_permissions(&tmp, Permissions::from_mode(0o600))?;
        f.write_all(rendered.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, out_path)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_http_chunked_body() {
        let chunked = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(chunked), "hello world");
    }

    #[test]
    fn zero_interval_parks_without_deadline() {
        let now = Instant::now();
        assert!(next_refresh_deadline(now, Duration::ZERO).is_none());
        let next = next_refresh_deadline(now, Duration::from_secs(3600)).unwrap();
        assert!(next > now);
    }

    #[test]
    fn parses_https_subscription_urls_and_rejects_http() {
        let (h, p, path) = parse_https_url("https://example.com/sub?token=abc").unwrap();
        assert_eq!(h, "example.com");
        assert_eq!(p, 443);
        assert_eq!(path, "/sub?token=abc");

        let (h, p, path) = parse_https_url("https://sub.example.com:8443/feed").unwrap();
        assert_eq!(h, "sub.example.com");
        assert_eq!(p, 8443);
        assert_eq!(path, "/feed");

        assert!(parse_https_url("http://insecure.example.com/sub").is_err());
        assert!(parse_https_url("https://example.com/sub\r\nX-Evil: 1").is_err());
    }
}
