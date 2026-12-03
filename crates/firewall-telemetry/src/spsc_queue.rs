//! Неблокирующая bounded-очередь телеметрии (`OBS-01`) со счётчиком `telemetry_dropped_events_total`.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, TryLockError};

/// Кольцевая неблокирующая очередь фиксированной ёмкости (100% safe Rust, без `unsafe`).
/// При заполнении буфера или занятости потребителя продюсер немедленно инкрементирует
/// `dropped_events_total` и возвращается без блокировки data plane.
pub struct BoundedTelemetryQueue<T> {
    capacity: usize,
    inner: Mutex<VecDeque<T>>,
    dropped_total: AtomicU64,
}

impl<T> BoundedTelemetryQueue<T> {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            inner: Mutex::new(VecDeque::with_capacity(cap)),
            dropped_total: AtomicU64::new(0),
        }
    }

    /// Пытается поставить событие в очередь неблокирующим образом. Возвращает `false` при переполнении.
    pub fn try_push(&self, item: T) -> bool {
        let mut guard = match self.inner.try_lock() {
            Ok(g) => g,
            Err(TryLockError::WouldBlock) => {
                self.dropped_total.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
        };
        if guard.len() >= self.capacity {
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        guard.push_back(item);
        true
    }

    pub fn drain_batch(&self, max_items: usize) -> Vec<T> {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let n = guard.len().min(max_items);
        guard.drain(..n).collect()
    }

    #[must_use]
    pub fn dropped_events_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        match self.inner.lock() {
            Ok(g) => g.len(),
            Err(p) => p.into_inner().len(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
