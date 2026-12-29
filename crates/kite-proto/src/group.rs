//! Multi-node outbound group with RTT-based selection and `NetworkEpoch` reset.

use crate::{Outbound, TargetAddr};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
struct NodeHealth {
    rtt: Option<Duration>,
}

pub struct NodeGroup {
    name: String,
    nodes: Vec<Arc<dyn Outbound>>,
    health: RwLock<HashMap<String, NodeHealth>>,
    pinned: RwLock<Option<String>>,
}

impl NodeGroup {
    pub fn new(name: impl Into<String>, nodes: Vec<Arc<dyn Outbound>>) -> Self {
        Self {
            name: name.into(),
            nodes,
            health: RwLock::new(HashMap::new()),
            pinned: RwLock::new(None),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn node_names(&self) -> Vec<String> {
        self.nodes.iter().map(|n| n.name().to_string()).collect()
    }

    pub fn find_by_name(&self, name: &str) -> Option<Arc<dyn Outbound>> {
        self.nodes
            .iter()
            .find(|n| n.name() == name)
            .cloned()
    }

    /// Pin traffic to a specific node name, or pass `None` to return to auto-best RTT.
    /// Returns `false` if `Some(name)` does not match any node in this group.
    pub fn set_pinned(&self, name: Option<String>) -> bool {
        if let Some(ref target) = name {
            if !self.nodes.iter().any(|n| n.name() == target.as_str()) {
                return false;
            }
        }
        if let Ok(mut slot) = self.pinned.write() {
            *slot = name;
            return true;
        }
        false
    }

    pub fn selected_name(&self) -> Option<String> {
        self.select_best().map(|n| n.name().to_string())
    }

    /// Update latency probe result (`None` marks the node unhealthy).
    pub fn record_probe(&self, node_name: &str, rtt: Option<Duration>) {
        if let Ok(mut map) = self.health.write() {
            map.insert(node_name.to_string(), NodeHealth { rtt });
        }
    }

    /// Strictly return the manually pinned node (or the first configured node
    /// if none is pinned yet). Never switches nodes automatically by RTT.
    pub fn select_best(&self) -> Option<Arc<dyn Outbound>> {
        if self.nodes.is_empty() {
            return None;
        }
        if let Ok(slot) = self.pinned.read() {
            if let Some(ref target) = *slot {
                if let Some(found) = self.nodes.iter().find(|n| n.name() == target.as_str()) {
                    return Some(Arc::clone(found));
                }
            }
        }
        self.nodes.first().cloned()
    }

    /// Reset all cached node sessions (e.g. on real uplink change).
    pub async fn drain_all(&self) {
        for node in &self.nodes {
            node.reset_session().await;
        }
    }

    /// Return all healthy nodes sorted fastest-first (plus unprobed fallbacks).
    pub fn ordered_healthy(&self) -> Vec<Arc<dyn Outbound>> {
        let pinned_name = self.pinned.read().ok().and_then(|s| s.clone());
        let map = self.health.read().ok();
        let mut out: Vec<(bool, Duration, Arc<dyn Outbound>)> = self
            .nodes
            .iter()
            .filter_map(|n| {
                let is_pinned = pinned_name.as_deref() == Some(n.name());
                let rtt = match map.as_ref().and_then(|m| m.get(n.name())) {
                    Some(h) => match h.rtt {
                        Some(d) => d,
                        None if !is_pinned => return None,
                        None => Duration::MAX,
                    },
                    None => Duration::from_secs(60),
                };
                Some((!is_pinned, rtt, Arc::clone(n)))
            })
            .collect();
        out.sort_by_key(|(not_pinned, rtt, _)| (*not_pinned, *rtt));
        out.into_iter().map(|(_, _, n)| n).collect()
    }

    /// Concurrently probe all nodes against `target` with `timeout`, updating
    /// health RTTs and returning results sorted fastest-first (failures last).
    pub async fn probe_all(
        &self,
        target: TargetAddr,
        timeout: Duration,
    ) -> Vec<(String, Option<Duration>)> {
        let mut set = tokio::task::JoinSet::new();
        for node in &self.nodes {
            let n = Arc::clone(node);
            let t = target.clone();
            set.spawn(async move {
                let start = Instant::now();
                let res = tokio::time::timeout(timeout, n.connect_tcp(t)).await;
                let rtt = match res {
                    Ok(Ok(_stream)) => Some(start.elapsed()),
                    _ => None,
                };
                (n.name().to_string(), rtt)
            });
        }
        let mut results = Vec::with_capacity(self.nodes.len());
        while let Some(joined) = set.join_next().await {
            if let Ok((name, rtt)) = joined {
                self.record_probe(&name, rtt);
                results.push((name, rtt));
            }
        }
        results.sort_by_key(|(_, rtt)| rtt.unwrap_or(Duration::MAX));
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AsyncStream, BoxFuture, DirectOutbound, TargetAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct NamedDummy {
        name: String,
        resets: Arc<AtomicUsize>,
    }

    impl Outbound for NamedDummy {
        fn name(&self) -> &str {
            &self.name
        }
        fn connect_tcp(&self, target: TargetAddr) -> BoxFuture<'_, anyhow::Result<Box<dyn AsyncStream>>> {
            Box::pin(async move { DirectOutbound::default().connect_tcp(target).await })
        }
        fn reset_session(&self) -> BoxFuture<'_, ()> {
            let resets = Arc::clone(&self.resets);
            Box::pin(async move {
                resets.fetch_add(1, Ordering::Relaxed);
            })
        }
    }

    #[tokio::test]
    async fn selects_lowest_rtt_and_drains_all_sessions() {
        let r1 = Arc::new(AtomicUsize::new(0));
        let r2 = Arc::new(AtomicUsize::new(0));
        let n1: Arc<dyn Outbound> = Arc::new(NamedDummy {
            name: "slow".into(),
            resets: Arc::clone(&r1),
        });
        let n2: Arc<dyn Outbound> = Arc::new(NamedDummy {
            name: "fast".into(),
            resets: Arc::clone(&r2),
        });
        let group = NodeGroup::new("auto", vec![n1, n2]);
        assert_eq!(group.select_best().unwrap().name(), "slow");

        group.record_probe("slow", Some(Duration::from_millis(180)));
        group.record_probe("fast", Some(Duration::from_millis(45)));
        // Automatic RTT switching is disabled: stays on first configured node until pinned.
        assert_eq!(group.select_best().unwrap().name(), "slow");

        group.record_probe("fast", None);
        assert_eq!(group.select_best().unwrap().name(), "slow");

        // Manual pin overrides RTT selection until cleared.
        assert!(!group.set_pinned(Some("missing".into())));
        assert!(group.set_pinned(Some("fast".into())));
        assert_eq!(group.selected_name().as_deref(), Some("fast"));
        assert!(group.set_pinned(None));
        assert_eq!(group.selected_name().as_deref(), Some("slow"));
        assert_eq!(group.node_names(), vec!["slow", "fast"]);

        group.drain_all().await;
        assert_eq!(r1.load(Ordering::Relaxed), 1);
        assert_eq!(r2.load(Ordering::Relaxed), 1);
    }
}
