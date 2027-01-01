//! Bounded, process-lifetime read-path observations. No paths, keys or payloads.
//!
//! Relaxed atomic snapshots are approximate while operations run. Stage timings
//! nest and overlap across threads: they are wall time, never CPU or wire time.
//! No resets, background threads, filesystem access or per-request allocations.

use std::sync::{
    OnceLock,
    atomic::{AtomicU64, Ordering::Relaxed},
};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(in crate::core) mod metadata_scans;
pub use metadata_scans::{
    MetadataScanSnapshot, MetadataTableScans, snapshot as metadata_scan_snapshot,
};

const BOUNDS_US: [u64; 7] = [
    100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 60_000_000,
];

/// One disjoint latency bucket; a null bound is the final unbounded bucket.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct LatencyBucket {
    /// Inclusive upper bound, in microseconds.
    pub upper_bound_us: Option<u64>,
    /// Completed operations in this bucket, including failures.
    pub completed_count: u64,
}

/// Logical work at one boundary, including failed attempts and partial output.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct OperationSnapshot {
    /// Operations still running; not included in completed latency totals.
    pub in_flight_count: u64,
    /// Completed operations, successful or failed.
    pub completed_count: u64,
    /// Completed operations that returned success.
    pub succeeded_count: u64,
    /// Errors or unwinding before a result was returned.
    pub failed_count: u64,
    /// Bytes processed at this boundary; not network traffic or unique content.
    pub processed_length_bytes: u64,
    /// Sum of completed wall-clock durations; may exceed observation uptime.
    pub elapsed_us: u64,
    /// Maximum completed wall-clock duration since observation began.
    pub max_elapsed_us: u64,
    /// Fixed disjoint buckets; not percentiles or cumulative bucket counts.
    pub latency_buckets: [LatencyBucket; 8],
}

/// Fixed-size recorder shared by Core and transport instrumentation.
#[doc(hidden)]
pub struct OperationMetrics {
    active: AtomicU64,
    completed: AtomicU64,
    succeeded: AtomicU64,
    failed: AtomicU64,
    bytes: AtomicU64,
    elapsed: AtomicU64,
    max_elapsed: AtomicU64,
    buckets: [AtomicU64; 8],
}

impl OperationMetrics {
    pub const fn new() -> Self {
        Self {
            active: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            succeeded: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            elapsed: AtomicU64::new(0),
            max_elapsed: AtomicU64::new(0),
            buckets: [const { AtomicU64::new(0) }; 8],
        }
    }

    pub fn begin(&self) -> OperationGuard<'_> {
        observation();
        self.active.fetch_add(1, Relaxed);
        OperationGuard {
            metrics: self,
            started: Instant::now(),
            result: None,
        }
    }

    /// Advance actual accepted I/O bytes while an operation is still running.
    pub fn add_processed_bytes(&self, bytes: u64) {
        self.bytes.fetch_add(bytes, Relaxed);
    }

    pub fn snapshot(&self) -> OperationSnapshot {
        OperationSnapshot {
            in_flight_count: self.active.load(Relaxed),
            completed_count: self.completed.load(Relaxed),
            succeeded_count: self.succeeded.load(Relaxed),
            failed_count: self.failed.load(Relaxed),
            processed_length_bytes: self.bytes.load(Relaxed),
            elapsed_us: self.elapsed.load(Relaxed),
            max_elapsed_us: self.max_elapsed.load(Relaxed),
            latency_buckets: std::array::from_fn(|index| LatencyBucket {
                upper_bound_us: BOUNDS_US.get(index).copied(),
                completed_count: self.buckets[index].load(Relaxed),
            }),
        }
    }
}

impl Default for OperationMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// A dropped unfinished operation records failure, including early returns.
#[doc(hidden)]
pub struct OperationGuard<'a> {
    metrics: &'a OperationMetrics,
    started: Instant,
    result: Option<(bool, u64)>,
}

impl OperationGuard<'_> {
    pub fn finish(mut self, succeeded: bool, processed_length_bytes: u64) {
        self.result = Some((succeeded, processed_length_bytes));
    }
}

impl Drop for OperationGuard<'_> {
    fn drop(&mut self) {
        let elapsed_us = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let (succeeded, bytes) = self.result.unwrap_or((false, 0));
        if bytes != 0 {
            self.metrics.bytes.fetch_add(bytes, Relaxed);
        }
        self.metrics.elapsed.fetch_add(elapsed_us, Relaxed);
        self.metrics.max_elapsed.fetch_max(elapsed_us, Relaxed);
        let bucket = BOUNDS_US.partition_point(|bound| *bound < elapsed_us);
        self.metrics.buckets[bucket].fetch_add(1, Relaxed);
        if succeeded {
            self.metrics.succeeded.fetch_add(1, Relaxed);
        } else {
            self.metrics.failed.fetch_add(1, Relaxed);
        }
        self.metrics.completed.fetch_add(1, Relaxed);
        self.metrics.active.fetch_sub(1, Relaxed);
    }
}

struct Observation {
    started: Instant,
    epoch_ms: u64,
}

fn observation() -> &'static Observation {
    static START: OnceLock<Observation> = OnceLock::new();
    START.get_or_init(|| Observation {
        started: Instant::now(),
        epoch_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| u64::try_from(duration.as_millis()).ok())
            .unwrap_or(0),
    })
}

pub(in crate::core) static READ: OperationMetrics = OperationMetrics::new();
pub(in crate::core) static CONTENT_LOAD: OperationMetrics = OperationMetrics::new();
pub(in crate::core) static DECRYPT: OperationMetrics = OperationMetrics::new();
pub(in crate::core) static PREFETCH: OperationMetrics = OperationMetrics::new();
pub(in crate::core) static PLAINTEXT_CACHE_HITS: AtomicU64 = AtomicU64::new(0);
pub(in crate::core) static PLAINTEXT_CACHE_MISSES: AtomicU64 = AtomicU64::new(0);

/// Count plaintext when the downstream writer accepts it, including during a
/// still-active read. Latency and completion remain recorded at operation end.
pub(in crate::core) struct ReadWriter<W>(pub W);

impl<W: std::io::Write> std::io::Write for ReadWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.0.write(bytes)?;
        READ.bytes.fetch_add(written as u64, Relaxed);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// Process-lifetime read observations across all vaults and frontends.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct PerformanceSnapshot {
    /// Always `process`; never a per-file or per-vault accounting receipt.
    pub scope: &'static str,
    /// Owner process ID; use with observation start to detect restarts.
    pub process_id: u32,
    /// Time of first instrumented operation or snapshot, not OS process start.
    pub observation_started_epoch_ms: u64,
    /// Monotonic time since observation began.
    pub observation_elapsed_ms: u64,
    /// Pinned range reads, including downstream writer backpressure.
    pub read: OperationSnapshot,
    /// Unit ciphertext load and integrity check, from local CAS or a source.
    pub content_load: OperationSnapshot,
    /// Unit authentication/decryption after ciphertext has been obtained.
    pub decrypt: OperationSnapshot,
    /// Batched range-read prefetch calls; bytes are intentionally not inferred.
    pub prefetch: OperationSnapshot,
    /// Range unit cache hits; repeated units may be counted more than once.
    pub plaintext_cache_hit_count: u64,
    /// Range unit cache misses, including failed loads.
    pub plaintext_cache_miss_count: u64,
}

/// Read a bounded atomic snapshot without acquiring any vault or provider lock.
pub fn snapshot() -> PerformanceSnapshot {
    let observation = observation();
    PerformanceSnapshot {
        scope: "process",
        process_id: std::process::id(),
        observation_started_epoch_ms: observation.epoch_ms,
        observation_elapsed_ms: u64::try_from(observation.started.elapsed().as_millis())
            .unwrap_or(u64::MAX),
        read: READ.snapshot(),
        content_load: CONTENT_LOAD.snapshot(),
        decrypt: DECRYPT.snapshot(),
        prefetch: PREFETCH.snapshot(),
        plaintext_cache_hit_count: PLAINTEXT_CACHE_HITS.load(Relaxed),
        plaintext_cache_miss_count: PLAINTEXT_CACHE_MISSES.load(Relaxed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_failed_partial_and_successful_calls_are_distinct() {
        let metrics = OperationMetrics::new();
        let first = metrics.begin();
        let failed = metrics.begin();
        assert_eq!(metrics.snapshot().in_flight_count, 2);
        failed.finish(false, 3);
        first.finish(true, 7);
        drop(metrics.begin());
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.in_flight_count, 0);
        assert_eq!(snapshot.completed_count, 3);
        assert_eq!(snapshot.succeeded_count, 1);
        assert_eq!(snapshot.failed_count, 2);
        assert_eq!(snapshot.processed_length_bytes, 10);
        assert_eq!(
            snapshot
                .latency_buckets
                .iter()
                .map(|b| b.completed_count)
                .sum::<u64>(),
            3
        );
        assert!(snapshot.elapsed_us >= snapshot.max_elapsed_us);
    }

    #[test]
    fn concurrent_calls_and_snapshots_do_not_serialize_work() {
        let metrics = OperationMetrics::new();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let metrics = &metrics;
                scope.spawn(move || {
                    for _ in 0..1_000 {
                        let operation = metrics.begin();
                        let _snapshot = metrics.snapshot();
                        operation.finish(true, 8);
                    }
                });
            }
        });
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.completed_count, 4_000);
        assert_eq!(snapshot.processed_length_bytes, 32_000);
        assert_eq!(snapshot.in_flight_count, 0);
    }
}
