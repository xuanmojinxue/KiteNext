//! Split DNS attribution cache with strict anti-taint guards for `DirectMap`.
//!
//! Core correctness invariant:
//!   NEVER promote a shared CDN / Anycast IP into eBPF `DirectMap`.
//!   - A direct-domain IP is eligible for promotion with TTL capped at 60s and
//!     tagged with the current `policy_epoch` ONLY if no proxy domain maps to it.
//!   - As soon as a proxy domain resolves to an IP, that IP is marked tainted
//!     for the current epoch and `PromoteAction::Revoke(ip)` is returned so the
//!     caller immediately deletes it from `DirectMap`.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

/// Maximum lifetime of any DNS-learned dynamic entry in eBPF `DirectMap`.
pub const MAX_DYNAMIC_DIRECT_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainClass {
    Direct,
    Proxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromoteAction {
    /// Safe to insert/refresh in `DirectMap` with capped TTL and epoch.
    Promote {
        ip: IpAddr,
        ttl: Duration,
        epoch: u32,
    },
    /// Must remove from `DirectMap` immediately (shared/tainted by proxy domain).
    Revoke { ip: IpAddr },
    /// Leave `DirectMap` untouched (already tainted or non-promotable).
    None,
}

#[derive(Debug)]
pub struct AttributionCache {
    epoch: u32,
    /// IPs currently claimed by at least one proxy domain in this epoch.
    tainted_ips: HashSet<IpAddr>,
    /// IPs currently promoted into `DirectMap` by direct domains in this epoch.
    promoted_ips: HashSet<IpAddr>,
    /// Reverse lookup (`IP -> last known domain`) for logging & policy attribution.
    ip_to_domain: HashMap<IpAddr, (String, DomainClass)>,
}

impl AttributionCache {
    pub fn new(epoch: u32) -> Self {
        Self {
            epoch,
            tainted_ips: HashSet::new(),
            promoted_ips: HashSet::new(),
            ip_to_domain: HashMap::new(),
        }
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Advance the policy epoch (e.g. on config reload / pin change) and drop
    /// all dynamic taint/promotion state so stale entries never leak.
    pub fn bump_epoch(&mut self, next_epoch: u32) {
        self.epoch = next_epoch;
        self.tainted_ips.clear();
        self.promoted_ips.clear();
        self.ip_to_domain.clear();
    }

    /// Record a DNS resolution and return the safe `DirectMap` action.
    pub fn record_answer(
        &mut self,
        domain: &str,
        class: DomainClass,
        ip: IpAddr,
        dns_ttl: Duration,
    ) -> PromoteAction {
        let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
        match class {
            DomainClass::Proxy => {
                self.tainted_ips.insert(ip);
                self.ip_to_domain
                    .insert(ip, (normalized, DomainClass::Proxy));
                if self.promoted_ips.remove(&ip) {
                    PromoteAction::Revoke { ip }
                } else {
                    PromoteAction::None
                }
            }
            DomainClass::Direct => {
                if self.tainted_ips.contains(&ip) {
                    // Shared CDN / Anycast IP: keep tainted & never promote.
                    return PromoteAction::None;
                }
                self.ip_to_domain
                    .insert(ip, (normalized, DomainClass::Direct));
                let capped_ttl = dns_ttl.min(MAX_DYNAMIC_DIRECT_TTL);
                if capped_ttl.is_zero() {
                    return PromoteAction::None;
                }
                self.promoted_ips.insert(ip);
                PromoteAction::Promote {
                    ip,
                    ttl: capped_ttl,
                    epoch: self.epoch,
                }
            }
        }
    }

    pub fn lookup_domain(&self, ip: IpAddr) -> Option<(&str, DomainClass)> {
        self.ip_to_domain
            .get(&ip)
            .map(|(d, c)| (d.as_str(), *c))
    }

    pub fn is_tainted(&self, ip: IpAddr) -> bool {
        self.tainted_ips.contains(&ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_ip_promotes_with_capped_ttl_and_revokes_when_tainted() {
        let mut cache = AttributionCache::new(1);
        let shared_ip: IpAddr = "104.21.73.107".parse().unwrap();

        // Direct domain resolves first -> promoted with TTL capped at 60s.
        let act = cache.record_answer(
            "cn.example.com.",
            DomainClass::Direct,
            shared_ip,
            Duration::from_secs(300),
        );
        assert_eq!(
            act,
            PromoteAction::Promote {
                ip: shared_ip,
                ttl: MAX_DYNAMIC_DIRECT_TTL,
                epoch: 1,
            }
        );

        // Proxy domain shares the same CDN IP -> immediate Revoke + taint!
        let act = cache.record_answer(
            "blocked.example.com",
            DomainClass::Proxy,
            shared_ip,
            Duration::from_secs(120),
        );
        assert_eq!(act, PromoteAction::Revoke { ip: shared_ip });
        assert!(cache.is_tainted(shared_ip));

        // Subsequent direct lookup of the tainted IP MUST NOT promote.
        let act = cache.record_answer(
            "cn.example.com",
            DomainClass::Direct,
            shared_ip,
            Duration::from_secs(300),
        );
        assert_eq!(act, PromoteAction::None);
        assert_eq!(
            cache.lookup_domain(shared_ip),
            Some(("blocked.example.com", DomainClass::Proxy))
        );

        // Epoch bump cleanly clears dynamic state.
        cache.bump_epoch(2);
        assert_eq!(cache.epoch(), 2);
        assert!(!cache.is_tainted(shared_ip));
        assert_eq!(cache.lookup_domain(shared_ip), None);
    }
}
