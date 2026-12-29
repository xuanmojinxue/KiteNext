//! Lock-free `PolicySnapshot` driven by `ArcSwap`.
//!
//! Enforces Kite v2's core correctness rule:
//!   BackgroundBlock -> AppPin -> ForceProxy -> ForceDirect -> StaticDirectCidr -> Default(SafeSlowPath)
//! Uncertain traffic always falls back to the safe slow path, never wrong-direct.

use crate::config::PolicyConfig;
use crate::pkg_map::PackageMap;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    BlockBackground,
    PinnedNode(String),
    Proxy,
    Direct,
    /// Unknown/uncertain destination: never shortcut into `DirectMap`.
    SafeSlowPath,
}

#[derive(Debug, Clone, Copy)]
enum Cidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl Cidr {
    fn parse(s: &str) -> Option<Self> {
        let (ip_s, prefix_s) = s.trim().split_once('/')?;
        let ip: IpAddr = ip_s.parse().ok()?;
        let prefix: u32 = prefix_s.parse().ok()?;
        match ip {
            IpAddr::V4(v4) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Some(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) if prefix <= 128 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Some(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
            _ => None,
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }
}

#[derive(Debug)]
pub struct PolicySnapshot {
    pub epoch: u32,
    skip_uids: HashSet<u32>,
    direct_packages: HashSet<String>,
    proxy_packages: HashSet<String>,
    background_block_packages: HashSet<String>,
    app_pins: HashMap<String, String>,
    cidr_pins: Vec<(Cidr, String)>,
    direct_cidrs: Vec<Cidr>,
    foreground_uid: AtomicU32,
}

impl PolicySnapshot {
    pub fn build(epoch: u32, cfg: &PolicyConfig) -> Self {
        let direct_cidrs = cfg
            .direct_cidrs
            .iter()
            .filter_map(|s| Cidr::parse(s))
            .collect();
        let mut cidr_pins = Vec::new();
        for (path, node) in &cfg.cidr_pin_files {
            let node_name = node.trim();
            if node_name.is_empty() {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(path) {
                for line in content.lines() {
                    let s = line.split('#').next().unwrap_or("").trim();
                    if let Some(cidr) = Cidr::parse(s) {
                        cidr_pins.push((cidr, node_name.to_string()));
                    }
                }
            }
        }
        Self {
            epoch,
            skip_uids: cfg.skip_uids.iter().copied().collect(),
            direct_packages: cfg.direct_packages.iter().cloned().collect(),
            proxy_packages: cfg.proxy_packages.iter().cloned().collect(),
            background_block_packages: cfg.background_block_packages.iter().cloned().collect(),
            app_pins: cfg
                .app_pins
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            cidr_pins,
            direct_cidrs,
            foreground_uid: AtomicU32::new(u32::MAX),
        }
    }

    pub fn match_cidr_pin(&self, dst: IpAddr) -> Option<&str> {
        self.cidr_pins
            .iter()
            .find_map(|(c, node)| c.contains(dst).then_some(node.as_str()))
    }

    #[allow(dead_code)]
    pub fn set_foreground_uid(&self, uid: u32) {
        self.foreground_uid.store(uid, Ordering::Release);
    }

    pub fn app_pins_snapshot(&self) -> std::collections::BTreeMap<String, String> {
        self.app_pins
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Compute desired kernel `UID_POLICY` override entries (`uid -> flags`),
    /// enforcing `AppPin / ProxyPkg (FORCE_PROXY) > DirectPkg / SkipUid (FORCE_DIRECT)`.
    pub fn kernel_uid_policy_entries(&self, pkgs: &PackageMap) -> Vec<(u32, u32)> {
        let mut out: HashMap<u32, u32> = HashMap::new();
        for &uid in &self.skip_uids {
            out.insert(uid, kite_ebpf_abi::uid_policy::FORCE_DIRECT);
        }
        for (uid, pkg) in pkgs.iter() {
            if self.direct_packages.contains(pkg) {
                out.insert(uid, kite_ebpf_abi::uid_policy::FORCE_DIRECT);
            }
            if self.proxy_packages.contains(pkg) || self.app_pins.contains_key(pkg) {
                out.insert(uid, kite_ebpf_abi::uid_policy::FORCE_PROXY);
            }
        }
        out.into_iter().collect()
    }

    pub fn kernel_uid_flag_for_uid(&self, uid: u32, pkgs: &PackageMap) -> Option<u32> {
        if let Some(pkg) = pkgs.get(uid) {
            if self.app_pins.contains_key(pkg) || self.proxy_packages.contains(pkg) {
                return Some(kite_ebpf_abi::uid_policy::FORCE_PROXY);
            }
            if self.direct_packages.contains(pkg) {
                return Some(kite_ebpf_abi::uid_policy::FORCE_DIRECT);
            }
        }
        if self.skip_uids.contains(&uid) {
            return Some(kite_ebpf_abi::uid_policy::FORCE_DIRECT);
        }
        None
    }

    /// Return a new PolicySnapshot (epoch + 1) with one package pin added/updated or cleared.
    pub fn with_app_pin(&self, next_epoch: u32, pkg: String, node: Option<String>) -> Self {
        let mut pins = self.app_pins.clone();
        match node.filter(|s| !s.is_empty()) {
            Some(n) => {
                pins.insert(pkg, n);
            }
            None => {
                pins.remove(&pkg);
            }
        }
        Self {
            epoch: next_epoch,
            skip_uids: self.skip_uids.clone(),
            direct_packages: self.direct_packages.clone(),
            proxy_packages: self.proxy_packages.clone(),
            background_block_packages: self.background_block_packages.clone(),
            app_pins: pins,
            cidr_pins: self.cidr_pins.clone(),
            direct_cidrs: self.direct_cidrs.clone(),
            foreground_uid: AtomicU32::new(self.foreground_uid.load(Ordering::Acquire)),
        }
    }

    /// Evaluate a single flow with strict correctness precedence.
    pub fn decide(&self, uid: u32, pkg: Option<&str>, dst: IpAddr) -> RouteDecision {
        if let Some(pkg) = pkg {
            // Stage 1: background restriction (skip when foreground uid unknown).
            let fg = self.foreground_uid.load(Ordering::Acquire);
            if fg != u32::MAX && uid != fg && self.background_block_packages.contains(pkg) {
                return RouteDecision::BlockBackground;
            }
            // Stage 2: exact package pin (never truncated to 15 chars).
            if let Some(node) = self.app_pins.get(pkg) {
                return RouteDecision::PinnedNode(node.clone());
            }
            // Stage 3: explicit proxy override ALWAYS beats direct CIDRs.
            if self.proxy_packages.contains(pkg) {
                return RouteDecision::Proxy;
            }
            if self.direct_packages.contains(pkg) {
                return RouteDecision::Direct;
            }
        }
        if self.skip_uids.contains(&uid) {
            return RouteDecision::Direct;
        }
        // Stage 4: static unambiguous CIDRs.
        if matches!(dst, IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST))
            || self.direct_cidrs.iter().any(|c| c.contains(dst))
        {
            return RouteDecision::Direct;
        }
        // Stage 5: uncertain traffic stays on the safe slow path.
        RouteDecision::SafeSlowPath
    }

    /// Resolve package name and compute decision in one call.
    pub fn decide_with_packages<'a>(
        &self,
        pkgs: &'a PackageMap,
        uid: u32,
        dst: IpAddr,
    ) -> (Option<&'a str>, RouteDecision) {
        let pkg = pkgs.get(uid);
        let decision = self.decide(uid, pkg, dst);
        (pkg, decision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_strict_policy_precedence_and_no_leak() {
        let mut cfg = PolicyConfig::default();
        cfg.direct_cidrs.push("10.0.0.0/8".into());
        cfg.proxy_packages.push("org.telegram.messenger".into());
        cfg.direct_packages.push("com.tencent.mm".into());
        cfg.app_pins.insert("com.example.game".into(), "hk-1".into());
        cfg.background_block_packages.push("com.example.noisy".into());

        let snap = PolicySnapshot::build(1, &cfg);
        snap.set_foreground_uid(10100);

        // Proxy package beats static direct CIDR (no leak!).
        assert_eq!(
            snap.decide(10200, Some("org.telegram.messenger"), "10.1.2.3".parse().unwrap()),
            RouteDecision::Proxy
        );
        // Pin wins.
        assert_eq!(
            snap.decide(10300, Some("com.example.game"), "1.1.1.1".parse().unwrap()),
            RouteDecision::PinnedNode("hk-1".into())
        );
        // Background block applies only when uid != foreground_uid.
        assert_eq!(
            snap.decide(10400, Some("com.example.noisy"), "1.1.1.1".parse().unwrap()),
            RouteDecision::BlockBackground
        );
        assert_eq!(
            snap.decide(10100, Some("com.example.noisy"), "1.1.1.1".parse().unwrap()),
            RouteDecision::SafeSlowPath
        );
        // Unknown traffic defaults to SafeSlowPath, never wrong-direct.
        assert_eq!(
            snap.decide(10500, Some("com.example.unknown"), "8.8.8.8".parse().unwrap()),
            RouteDecision::SafeSlowPath
        );
    }
}
