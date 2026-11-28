//! A bounded queue between the code that produces telemetry and the task that exports it.
//!
//! Producers never wait and never grow it past its capacity: when it is full the oldest item
//! goes, and the loss is counted. A collector that is down therefore costs a fixed amount of
//! memory and no time on the hot path.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Notify;

pub struct BoundedQueue<T> {
    items: Mutex<VecDeque<T>>,
    capacity: usize,
    /// Items thrown away because the queue was full, since start.
    dropped: AtomicU64,
    /// Woken when a full batch is waiting.
    pub ready: Notify,
    wake_at: usize,
}

impl<T> BoundedQueue<T> {
    pub fn new(capacity: usize, wake_at: usize) -> Self {
        BoundedQueue {
            items: Mutex::new(VecDeque::new()),
            capacity: capacity.max(1),
            dropped: AtomicU64::new(0),
            ready: Notify::new(),
            wake_at: wake_at.max(1),
        }
    }

    pub fn push(&self, item: T) {
        let len = {
            // A poisoned lock only means another producer panicked; the queue is still a queue.
            let mut q = self.items.lock().unwrap_or_else(|e| e.into_inner());
            if q.len() >= self.capacity {
                q.pop_front();
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            q.push_back(item);
            q.len()
        };
        if len == self.wake_at {
            self.ready.notify_one();
        }
    }

    /// Up to `n` of the oldest items.
    pub fn take(&self, n: usize) -> Vec<T> {
        let mut q = self.items.lock().unwrap_or_else(|e| e.into_inner());
        let n = n.min(q.len());
        q.drain(..n).collect()
    }

    /// Put a batch that could not be sent back in front of what arrived meanwhile. If that is
    /// more than fits, the oldest, which are these, are lost and counted.
    pub fn requeue_front(&self, batch: Vec<T>) {
        let mut q = self.items.lock().unwrap_or_else(|e| e.into_inner());
        for item in batch.into_iter().rev() {
            q.push_front(item);
        }
        let over = q.len().saturating_sub(self.capacity);
        if over > 0 {
            q.drain(..over);
            self.dropped.fetch_add(over as u64, Ordering::Relaxed);
        }
    }

    /// Count items that were given up on (a permanent refusal).
    pub fn count_dropped(&self, n: usize) {
        self.dropped.fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn len(&self) -> usize {
        self.items.lock().map_or(0, |q| q.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_go_first_and_are_counted() {
        let q = BoundedQueue::new(3, 100);
        for i in 0..5 {
            q.push(i);
        }
        assert_eq!(q.dropped(), 2);
        assert_eq!(q.take(10), vec![2, 3, 4]);
        assert!(q.is_empty());
    }

    #[test]
    fn a_requeued_batch_goes_in_front_and_never_past_the_bound() {
        let q = BoundedQueue::new(4, 100);
        q.push(10);
        q.push(11);
        q.requeue_front(vec![1, 2, 3]);
        assert_eq!(q.len(), 4);
        assert_eq!(q.dropped(), 1);
        assert_eq!(q.take(10), vec![2, 3, 10, 11]);
    }
}
