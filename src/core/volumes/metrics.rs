//! Bounded observations of volume transports. No paths, object names or payloads.
use cipherfs::core::{
    StoreId,
    index::VaultId,
    performance::{OperationMetrics, OperationSnapshot},
};
use std::{
    io::{Read, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

const LIMIT: usize = 256;
static VOLUMES: Mutex<Vec<Arc<VolumeMetrics>>> = Mutex::new(Vec::new());
static UNTRACKED: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
pub(crate) enum Stage {
    MetadataRead,
    ContentRead,
    MetadataWrite,
    ContentWrite,
    List,
    Fsync,
}

pub(crate) struct VolumeMetrics {
    vault_id: VaultId,
    store_id: StoreId,
    volume_id: StoreId,
    filesystem_device_id: Option<u64>,
    observation_id: u64,
    operations: [OperationMetrics; 6],
}

impl VolumeMetrics {
    pub(crate) fn operation(&self, stage: Stage) -> &OperationMetrics {
        &self.operations[stage as usize]
    }
}

pub(crate) fn register(
    vault_id: VaultId,
    store_id: StoreId,
    volume_id: StoreId,
    filesystem_device_id: Option<u64>,
) -> Option<Arc<VolumeMetrics>> {
    let mut entries = VOLUMES.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(entry) = entries.iter().find(|entry| {
        entry.vault_id == vault_id
            && entry.store_id == store_id
            && entry.volume_id == volume_id
            && entry.filesystem_device_id == filesystem_device_id
    }) {
        return Some(entry.clone());
    }
    if entries.len() == LIMIT {
        UNTRACKED.fetch_add(1, Relaxed);
        return None;
    }
    let entry = Arc::new(VolumeMetrics {
        vault_id,
        store_id,
        volume_id,
        filesystem_device_id,
        observation_id: entries.len() as u64 + 1,
        operations: std::array::from_fn(|_| OperationMetrics::new()),
    });
    entries.push(entry.clone());
    Some(entry)
}

pub(crate) fn observe<T, E>(
    metrics: &Option<Arc<VolumeMetrics>>,
    stage: Stage,
    job: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let guard = metrics
        .as_ref()
        .map(|metrics| metrics.operation(stage).begin());
    let result = job();
    if let Some(guard) = guard {
        // CountedIo advances bytes at I/O time, including partial failures.
        guard.finish(result.is_ok(), 0);
    }
    result
}

pub(crate) struct CountedIo<'a, T>(pub T, pub Option<&'a OperationMetrics>);
impl<T: Read> Read for CountedIo<'_, T> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let read = self.0.read(bytes)?;
        if let Some(metrics) = self.1 {
            metrics.add_processed_bytes(read as u64);
        }
        Ok(read)
    }

    fn read_to_end(&mut self, bytes: &mut Vec<u8>) -> std::io::Result<usize> {
        // Preserve the underlying File/Take read strategy, including allocation.
        let before = bytes.len();
        let result = self.0.read_to_end(bytes);
        if let Some(metrics) = self.1 {
            metrics.add_processed_bytes((bytes.len() - before) as u64);
        }
        result
    }
}
impl<T: Write> Write for CountedIo<'_, T> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.0.write(bytes)?;
        if let Some(metrics) = self.1 {
            metrics.add_processed_bytes(written as u64);
        }
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// One observed volume and filesystem incarnation; roots/keys never appear.
#[derive(serde::Serialize)]
pub struct VolumePerformance {
    /// Vault owning the observed volume.
    pub vault_id: VaultId,
    /// Logical store containing the observed volume.
    pub store_id: StoreId,
    /// Identity of the observed volume.
    pub volume_id: StoreId,
    /// Process-local identity of this observation.
    pub observation_id: u64,
    /// Filesystem device number when available.
    pub filesystem_device_id: Option<u64>,
    /// Backing block device identity when available.
    pub block_device_id: Option<String>,
    /// Metadata read counters.
    pub metadata_read: OperationSnapshot,
    /// Content read counters.
    pub content_read: OperationSnapshot,
    /// Metadata write counters.
    pub metadata_write: OperationSnapshot,
    /// Content write counters.
    pub content_write: OperationSnapshot,
    /// Object listing counters.
    pub list: OperationSnapshot,
    /// Durability flush counters.
    pub fsync: OperationSnapshot,
}

/// Observed transports only; no filesystem or Core lock is touched by polling.
#[derive(serde::Serialize)]
pub struct VolumePerformanceSnapshot {
    /// Population covered by the counters.
    pub scope: &'static str,
    /// Maximum number of tracked volume registrations.
    pub registration_limit_count: usize,
    /// Number of registration attempts beyond that limit.
    pub untracked_registration_attempts_count: u64,
    /// Counters for the tracked volumes.
    pub volumes: Vec<VolumePerformance>,
}

/// Snapshot fixed-size atomic recorders, including idle, previously observed volumes.
pub fn snapshot() -> VolumePerformanceSnapshot {
    let entries = VOLUMES.lock().unwrap_or_else(|error| error.into_inner());
    VolumePerformanceSnapshot {
        scope: "observed_volume_transports",
        registration_limit_count: LIMIT,
        untracked_registration_attempts_count: UNTRACKED.load(Relaxed),
        volumes: entries
            .iter()
            .map(|entry| {
                #[cfg(target_os = "linux")]
                let block_device_id = entry.filesystem_device_id.map(|device| {
                    format!(
                        "linux:{}:{}",
                        rustix::fs::major(device),
                        rustix::fs::minor(device)
                    )
                });
                #[cfg(not(target_os = "linux"))]
                let block_device_id = None;
                VolumePerformance {
                    vault_id: entry.vault_id,
                    store_id: entry.store_id,
                    volume_id: entry.volume_id,
                    observation_id: entry.observation_id,
                    filesystem_device_id: entry.filesystem_device_id,
                    block_device_id,
                    metadata_read: entry.operation(Stage::MetadataRead).snapshot(),
                    content_read: entry.operation(Stage::ContentRead).snapshot(),
                    metadata_write: entry.operation(Stage::MetadataWrite).snapshot(),
                    content_write: entry.operation(Stage::ContentWrite).snapshot(),
                    list: entry.operation(Stage::List).snapshot(),
                    fsync: entry.operation(Stage::Fsync).snapshot(),
                }
            })
            .collect(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn delegated_whole_reads_keep_partial_error_bytes() {
        struct Partial(bool);
        impl Read for Partial {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                if self.0 {
                    return Err(std::io::Error::other("public fixture error"));
                }
                self.0 = true;
                bytes[..7].fill(3);
                Ok(7)
            }
        }
        let metrics = OperationMetrics::new();
        let mut bytes = vec![1, 2];
        assert!(
            CountedIo(Partial(false), Some(&metrics))
                .read_to_end(&mut bytes)
                .is_err()
        );
        assert_eq!(bytes.len(), 9);
        assert_eq!(metrics.snapshot().processed_length_bytes, 7);
    }
    #[test]
    fn capacity_and_filesystem_identity_cannot_reset_or_break_io() {
        const NAME: &str = concat!(
            "core::volumes::metrics::tests::",
            "capacity_and_filesystem_identity_cannot_reset_or_break_io"
        );
        if std::env::var("CIPHERFS_VOLUME_METRICS_CHILD").as_deref() != Ok(NAME) {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env("CIPHERFS_VOLUME_METRICS_CHILD", NAME)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            return;
        }
        let vault = VaultId::random();
        let store = StoreId::random();
        let volume = StoreId::random();
        let first = register(vault, store, volume, Some(1)).unwrap();
        assert!(Arc::ptr_eq(
            &first,
            &register(vault, store, volume, Some(1)).unwrap()
        ));
        let moved = register(vault, store, volume, Some(2)).unwrap();
        assert_ne!(first.observation_id, moved.observation_id);
        for _ in 2..LIMIT {
            assert!(register(vault, store, StoreId::random(), Some(1)).is_some());
        }
        let untracked = register(vault, store, StoreId::random(), Some(1));
        assert!(untracked.is_none());
        let result: Result<_, ()> = observe(&untracked, Stage::MetadataWrite, || Ok(42));
        assert_eq!(result, Ok(42));
        assert_eq!(snapshot().volumes.len(), LIMIT);
        assert_eq!(snapshot().untracked_registration_attempts_count, 1);
    }
}
