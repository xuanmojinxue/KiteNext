//! Multi-node outbound group with RTT-based selection and `NetworkEpoch` reset.

use crate::Outbound;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
struct NodeHealth {
    rtt: Option<Duration>,
}

pub struct NodeGroup {
    name: String,
    nodes: Vec<Arc<dyn Outbound>>,
    health: RwLock<HashMap<String, NodeHealth>>,
}

impl NodeGroup {
    pub fn new(name: impl Into<String>, nodes: Vec<Arc<dyn Outbound>>) -> Self {
        Self {
            name: name.into(),
            nodes,
            health: RwLock::new(HashMap::new()),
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

    /// Update latency probe result (`None` marks the node unhealthy).
    pub fn record_probe(&self, node_name: &str, rtt: Option<Duration>) {
        if let Ok(mut map) = self.health.write() {
            map.insert(node_name.to_string(), NodeHealth { rtt });
        }
    }

    /// Pick the lowest-RTT healthy node, falling back to the first node if no
    /// probe data exists yet.
    pub fn select_best(&self) -> Option<Arc<dyn Outbound>> {
        if self.nodes.is_empty() {
            return None;
        }
        let Ok(map) = self.health.read() else {
            return self.nodes.first().cloned();
        };
        let best = self
            .nodes
            .iter()
            .filter_map(|n| {
                let rtt = map.get(n.name())?.rtt?;
                Some((rtt, n))
            })
            .min_by_key(|(rtt, _)| *rtt)
            .map(|(_, n)| Arc::clone(n));
        best.or_else(|| self.nodes.first().cloned())
    }

    /// Reset all cached node sessions (e.g. on real uplink change).
    pub async fn drain_all(&self) {
        for node in &self.nodes {
            node.reset_session().await;
        }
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
        assert_eq!(group.select_best().unwrap().name(), "fast");

        group.record_probe("fast", None);
        assert_eq!(group.select_best().unwrap().name(), "slow");

        group.drain_all().await;
        assert_eq!(r1.load(Ordering::Relaxed), 1);
        assert_eq!(r2.load(Ordering::Relaxed), 1);
    }
}
