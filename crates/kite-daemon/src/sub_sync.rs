//! Zero-polling subscription refresh scheduler (`sleep_until` only).
//!
//! When no refresh interval is configured, the scheduler parks permanently on
//! `std::future::pending()` — zero idle CPU wakeups on mobile standby.

use std::time::Duration;
use tokio::time::Instant;

/// Compute the next wakeup deadline for subscription refresh.
/// Returns `None` when auto-refresh is disabled (`interval == 0`).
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_interval_parks_without_deadline() {
        let now = Instant::now();
        assert!(next_refresh_deadline(now, Duration::ZERO).is_none());
        let next = next_refresh_deadline(now, Duration::from_secs(3600)).unwrap();
        assert!(next > now);
    }
}
