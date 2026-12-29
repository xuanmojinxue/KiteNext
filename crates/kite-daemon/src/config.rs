//! Structured TOML configuration for KiteNext.
//!
//! Replaces the legacy 10k-line `.dae` DSL with a typed, serde-validated
//! schema. Errors point directly to the offending field and line.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct KiteConfig {
    pub listen: ListenConfig,
    pub policy: PolicyConfig,
    pub control: ControlConfig,
    pub proxy: ProxyConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProxyConfig {
    pub hysteria2: Option<Hysteria2Config>,
    pub hysteria2_nodes: Vec<Hysteria2Config>,
    pub vless_reality_nodes: Vec<VlessRealityConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlessRealityConfig {
    #[serde(default)]
    pub name: Option<String>,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub sni: String,
    pub pbk: String,
    #[serde(default)]
    pub sid: String,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub fp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hysteria2Config {
    #[serde(default)]
    pub name: Option<String>,
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub obfs_password: Option<String>,
    #[serde(default)]
    pub insecure: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ListenConfig {
    /// Loopback TCP handover / TPROXY listener port (0 = ephemeral).
    pub tcp_port: u16,
    /// Optional dual-stack UDP TPROXY port (0 = ephemeral when `udp_tproxy` is enabled).
    pub udp_port: u16,
    /// Enable transparent UDP + Split DNS TPROXY in `tproxy` mode (defaults to `true`).
    pub udp_tproxy: Option<bool>,
    /// Optional cgroup2 root override (auto-detected if None).
    pub cgroup: Option<String>,
    /// TCP interception backend: `"tproxy"` (true transparent, keeps real
    /// `getpeername()`), `"redirect"` (legacy rewrite to `127.0.0.1`), or
    /// `"auto"` (use `"tproxy"` on Linux >= 5.8, else `"redirect"`).
    pub mode: Option<String>,
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self {
            tcp_port: 0,
            udp_port: 0,
            udp_tproxy: Some(true),
            cgroup: None,
            mode: Some("auto".to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PolicyConfig {
    /// Raw UIDs forced direct (bypassed in kernel `UID_POLICY`).
    pub skip_uids: Vec<u32>,
    /// Full Android package names forced direct (resolved via `packages.list`).
    pub direct_packages: Vec<String>,
    /// Full Android package names forced through proxy (never enter `DirectMap`).
    pub proxy_packages: Vec<String>,
    /// Package -> pinned node name (exact match, no 15-byte truncation).
    pub app_pins: BTreeMap<String, String>,
    /// Restricted background packages (blocked when `uid != foreground_uid`).
    pub background_block_packages: Vec<String>,
    /// Additional unambiguous static IPv4/IPv6 CIDRs allowed in `DirectMap`.
    pub direct_cidrs: Vec<String>,
    /// Optional path to a newline-delimited CIDR list (`cn_cidrs.txt`) loaded into kernel `DIRECT_V4/V6`.
    pub direct_cidrs_file: Option<String>,
    /// Domestic domain suffixes routed directly (never overrides `proxy_domains`).
    pub direct_domains: Vec<String>,
    /// Domain suffixes forced through proxy (beats `direct_domains`).
    pub proxy_domains: Vec<String>,
    /// Include compact built-in CN direct suffixes (`.cn`, `.qq.com`, `.baidu.com`, ...).
    pub direct_cn_defaults: bool,
    /// Optional path to a newline-delimited domestic suffix list file.
    pub direct_domains_file: Option<String>,
    /// Optional path to a newline-delimited proxy suffix list file.
    pub proxy_domains_file: Option<String>,
    /// Linux process `comm` names forced direct in kernel `DIRECT_COMM`
    /// (matched on first 15 bytes like `TASK_COMM_LEN - 1`, e.g. `wechat`,
    /// `qq`, `linuxqq`, `baidunetdisk`, `systemd-resolved`).
    pub direct_processes: Vec<String>,
    /// Domain suffix -> pinned node name (beats `proxy_domains` / `direct_domains`).
    pub domain_pins: BTreeMap<String, String>,
    /// Suffix list file path -> pinned node name (e.g. `meta_domains.txt` -> SG node).
    pub domain_pin_files: BTreeMap<String, String>,
    /// CIDR list file path -> pinned node name (e.g. `meta_cidrs.txt` -> SG node).
    pub cidr_pin_files: BTreeMap<String, String>,
    /// Inline domain suffixes blocked at DNS/TCP/UDP layer (ads / telemetry).
    pub block_domains: Vec<String>,
    /// Optional path to a newline-delimited blocked suffix list file.
    pub block_domains_file: Option<String>,
    /// Inline domain suffixes whose QUIC (UDP/443) traffic is dropped.
    pub block_quic_domains: Vec<String>,
    /// Optional path to a newline-delimited QUIC-blocked suffix list file.
    pub block_quic_domains_file: Option<String>,
    /// UDP destination ports dropped in TPROXY relay (e.g. WebRTC STUN ports).
    pub block_udp_ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlConfig {
    /// Unix Domain Socket path for local control plane (`SO_PEERCRED` auth).
    pub uds_path: String,
    /// Optional Linux abstract namespace socket name. Set to `""` to disable
    /// abstract socket exposure in `/proc/net/unix`.
    pub abstract_name: Option<String>,
    /// Allowed client UIDs (root=0 is always allowed).
    pub allowed_uids: Vec<u32>,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            uds_path: "/data/adb/kite-next/run/ctl.sock".to_string(),
            // Default off so `/proc/net/unix` never exposes `@kitenext_ctl`.
            abstract_name: Some(String::new()),
            allowed_uids: Vec::new(),
        }
    }
}

impl KiteConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("read config {}", path.display()))?;
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(raw).context("parse TOML config")?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_and_full_toml_configs() {
        let cfg = KiteConfig::parse("").unwrap();
        assert_eq!(cfg.listen.tcp_port, 0);
        assert_eq!(cfg.control.uds_path, "/data/adb/kite-next/run/ctl.sock");

        let full = r#"
[listen]
tcp_port = 12399
udp_port = 12347

[policy]
skip_uids = [10218]
direct_packages = ["com.tencent.mm"]
proxy_packages = ["org.telegram.messenger"]
background_block_packages = ["com.example.noisy"]
direct_cidrs = ["192.168.0.0/16"]

[policy.app_pins]
"com.example.game" = "hk-fast"

[control]
uds_path = "/run/kite-next/ctl.sock"
allowed_uids = [10300]
"#;
        let cfg = KiteConfig::parse(full).unwrap();
        assert_eq!(cfg.listen.tcp_port, 12399);
        assert_eq!(cfg.policy.skip_uids, vec![10218]);
        assert_eq!(cfg.policy.app_pins.get("com.example.game").map(String::as_str), Some("hk-fast"));
        assert_eq!(cfg.control.allowed_uids, vec![10300]);
    }
}
