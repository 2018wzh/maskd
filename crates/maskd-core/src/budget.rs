//! Bounded in-memory byte-budget semaphore with RAII permits and queue deadlines.

use crate::error::{MaskdError, Result};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;
use tokio::time::{timeout, Duration, Instant};

#[derive(Debug)]
struct BudgetInner {
    capacity_bytes: u64,
    used_bytes: AtomicU64,
    peak_bytes: AtomicU64,
    notify: Notify,
}

/// Enforces hard upper bounds on concurrent request/response memory allocations
/// without disk spooling I/O.
#[derive(Clone, Debug)]
pub struct MemoryBudgetSemaphore {
    inner: Arc<BudgetInner>,
}

/// RAII memory reservation automatically returned on drop (including cancellations).
#[derive(Debug)]
pub struct MemoryPermit {
    inner: Arc<BudgetInner>,
    reserved_bytes: u64,
}

impl MemoryBudgetSemaphore {
    pub fn new(capacity_bytes: u64) -> Self {
        Self {
            inner: Arc::new(BudgetInner {
                capacity_bytes: capacity_bytes.max(1),
                used_bytes: AtomicU64::new(0),
                peak_bytes: AtomicU64::new(0),
                notify: Notify::new(),
            }),
        }
    }

    pub fn capacity_bytes(&self) -> u64 {
        self.inner.capacity_bytes
    }

    pub fn used_bytes(&self) -> u64 {
        self.inner.used_bytes.load(Ordering::Relaxed)
    }

    pub fn peak_bytes(&self) -> u64 {
        self.inner.peak_bytes.load(Ordering::Relaxed)
    }

    /// Try to reserve `bytes` immediately without waiting.
    pub fn try_acquire(&self, bytes: u64) -> Result<MemoryPermit> {
        if bytes > self.inner.capacity_bytes {
            return Err(MaskdError::PayloadTooLarge(format!(
                "requested {bytes} bytes exceeds total budget {} bytes",
                self.inner.capacity_bytes
            )));
        }
        let mut cur = self.inner.used_bytes.load(Ordering::Acquire);
        loop {
            if cur.saturating_add(bytes) > self.inner.capacity_bytes {
                return Err(MaskdError::Overloaded {
                    code: "maskd_memory_budget_exhausted",
                    message: "global memory budget exhausted".into(),
                    retry_after_secs: 1,
                });
            }
            match self.inner.used_bytes.compare_exchange_weak(
                cur,
                cur + bytes,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.update_peak(cur + bytes);
                    return Ok(MemoryPermit {
                        inner: Arc::clone(&self.inner),
                        reserved_bytes: bytes,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Acquire `bytes` waiting at most until `deadline`.
    pub async fn acquire_until(&self, bytes: u64, deadline: Instant) -> Result<MemoryPermit> {
        if bytes > self.inner.capacity_bytes {
            return Err(MaskdError::PayloadTooLarge(format!(
                "requested {bytes} bytes exceeds total budget {} bytes",
                self.inner.capacity_bytes
            )));
        }

        loop {
            match self.try_acquire(bytes) {
                Ok(permit) => return Ok(permit),
                Err(MaskdError::Overloaded { .. }) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(MaskdError::Overloaded {
                            code: "maskd_memory_budget_timeout",
                            message: "memory budget wait deadline exceeded".into(),
                            retry_after_secs: 1,
                        });
                    }
                    let notified = self.inner.notify.notified();
                    let remain = deadline.saturating_duration_since(now);
                    if timeout(remain.min(Duration::from_millis(50)), notified)
                        .await
                        .is_err()
                        && Instant::now() >= deadline
                    {
                        return Err(MaskdError::Overloaded {
                            code: "maskd_memory_budget_timeout",
                            message: "memory budget wait deadline exceeded".into(),
                            retry_after_secs: 1,
                        });
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn update_peak(&self, new_val: u64) {
        let mut peak = self.inner.peak_bytes.load(Ordering::Relaxed);
        while new_val > peak {
            match self.inner.peak_bytes.compare_exchange_weak(
                peak,
                new_val,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }
    }
}

impl MemoryPermit {
    pub fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }

    /// Grow an existing permit in place or return an error if budget insufficient.
    pub fn try_grow(&mut self, additional: u64) -> Result<()> {
        if additional == 0 {
            return Ok(());
        }
        let mut cur = self.inner.used_bytes.load(Ordering::Acquire);
        loop {
            if cur.saturating_add(additional) > self.inner.capacity_bytes {
                return Err(MaskdError::Overloaded {
                    code: "maskd_memory_budget_exhausted",
                    message: "unable to expand memory permit".into(),
                    retry_after_secs: 1,
                });
            }
            match self.inner.used_bytes.compare_exchange_weak(
                cur,
                cur + additional,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.reserved_bytes += additional;
                    let mut peak = self.inner.peak_bytes.load(Ordering::Relaxed);
                    let new_val = cur + additional;
                    while new_val > peak {
                        match self.inner.peak_bytes.compare_exchange_weak(
                            peak,
                            new_val,
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => break,
                            Err(actual) => peak = actual,
                        }
                    }
                    return Ok(());
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for MemoryPermit {
    fn drop(&mut self) {
        if self.reserved_bytes > 0 {
            self.inner
                .used_bytes
                .fetch_sub(self.reserved_bytes, Ordering::AcqRel);
            self.inner.notify.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn budget_enforces_limit_and_releases_on_drop() {
        let sem = MemoryBudgetSemaphore::new(1000);
        let p1 = sem.try_acquire(600).unwrap();
        assert_eq!(sem.used_bytes(), 600);
        assert!(sem.try_acquire(500).is_err());
        drop(p1);
        assert_eq!(sem.used_bytes(), 0);
        let p2 = sem.try_acquire(900).unwrap();
        assert_eq!(p2.reserved_bytes(), 900);
    }
}
