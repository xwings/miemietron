//! Per-proxy delay history tracking.
//!
//! Port of mihomo's delay history from `adapter/adapter.go` and
//! the queue from `common/queue/queue.go`.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::Serialize;

/// mihomo compat: `defaultHistoriesNum = 10` in adapter.go
const MAX_HISTORY: usize = 10;

/// A single delay measurement.
/// Matches mihomo's `constant.DelayHistory`.
#[derive(Clone, Debug, Serialize)]
pub struct DelayHistory {
    pub time: DateTime<Utc>,
    pub delay: u16, // 0 = failed/timeout
}

/// Thread-safe bounded queue for delay measurements.
///
/// Port of mihomo's `common/queue/queue.go` specialized for DelayHistory.
/// mihomo uses Put + manual Len/Pop to enforce the bound; we replicate that
/// exact pattern here.
pub struct DelayQueue {
    inner: RwLock<VecDeque<DelayHistory>>,
}

impl DelayQueue {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(VecDeque::with_capacity(MAX_HISTORY)),
        }
    }

    /// Append an entry. If the queue exceeds MAX_HISTORY, remove the oldest.
    ///
    /// mihomo compat: adapter.go calls `history.Put(record)` then checks
    /// `if history.Len() > defaultHistoriesNum { history.Pop() }`.
    /// We replicate that exact behavior.
    pub fn put(&self, entry: DelayHistory) {
        let mut items = self.inner.write();
        items.push_back(entry);
        if items.len() > MAX_HISTORY {
            items.pop_front(); // O(1) instead of Vec::remove(0) O(n)
        }
    }

    /// Return the most recent entry (last in queue).
    /// Matches mihomo's `Queue.Last()`.
    pub fn last(&self) -> Option<DelayHistory> {
        let items = self.inner.read();
        items.back().cloned()
    }

    /// Return a copy of all entries.
    /// Matches mihomo's `Queue.Copy()`.
    pub fn copy(&self) -> Vec<DelayHistory> {
        let items = self.inner.read();
        items.iter().cloned().collect()
    }
}

impl Default for DelayQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-proxy state for a specific test URL.
/// Matches mihomo's per-URL proxy state in `adapter.go`.
pub struct ProxyState {
    pub alive: AtomicBool,
    pub history: DelayQueue,
}

impl ProxyState {
    pub fn new() -> Self {
        Self {
            alive: AtomicBool::new(true),
            history: DelayQueue::new(),
        }
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    pub fn set_alive(&self, alive: bool) {
        self.alive.store(alive, Ordering::Relaxed);
    }
}

impl Default for ProxyState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_ten_delays_are_kept() {
        let history = DelayQueue::new();
        assert!(history.last().is_none());
        for delay in 0..12 {
            let time = Utc::now();
            history.put(DelayHistory { time, delay });
        }
        let delays: Vec<u16> = history.copy().iter().map(|entry| entry.delay).collect();
        assert_eq!(delays, [2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        assert_eq!(history.last().unwrap().delay, 11);
    }
}
