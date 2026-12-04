//! Lock-free неблокирующая bounded-очередь телеметрии (`OBS-01`) со счётчиком `telemetry_dropped_events_total`
//! и дельтой потерь `take_dropped_delta()` для записей цепочки аудита.

use std::sync::atomic::{AtomicU64, Ordering};

use crossbeam_queue::ArrayQueue;

/// Lock-free кольцевая неблокирующая очередь фиксированной ёмкости (100% safe Rust, без `Mutex` и без `unsafe`).
/// При заполнении буфера продюсер немедленно инкрементирует счётчики потерь и возвращается без блокировки data plane.
pub struct BoundedTelemetryQueue<T> {
    inner: ArrayQueue<T>,
    dropped_total: AtomicU64,
    dropped_delta: AtomicU64,
}

impl<T> BoundedTelemetryQueue<T> {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: ArrayQueue::new(cap),
            dropped_total: AtomicU64::new(0),
            dropped_delta: AtomicU64::new(0),
        }
    }

    /// Пытается поставить событие в очередь неблокирующим образом. Возвращает `false` при переполнении.
    pub fn try_push(&self, item: T) -> bool {
        if self.inner.push(item).is_ok() {
            true
        } else {
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
            self.dropped_delta.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Извлекает до `max_items` элементов без блокировки продюсеров.
    pub fn drain_batch(&self, max_items: usize) -> Vec<T> {
        let cap = self.inner.len().min(max_items);
        let mut out = Vec::with_capacity(cap);
        for _ in 0..max_items {
            match self.inner.pop() {
                Some(v) => out.push(v),
                None => break,
            }
        }
        out
    }

    /// Атомарно забирает и обнуляет число событий, отброшенных с момента предыдущего вызова
    /// (для передачи `dropped_delta` в `AuditRing::append_event`).
    #[must_use]
    pub fn take_dropped_delta(&self) -> u64 {
        self.dropped_delta.swap(0, Ordering::AcqRel)
    }

    /// Накопленный с запуска процесса счётчик `telemetry_dropped_events_total`.
    #[must_use]
    pub fn dropped_events_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}
