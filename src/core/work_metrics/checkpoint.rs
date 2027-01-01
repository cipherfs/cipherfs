//! Optional checkpoint object events for isolated work measurements.
use crate::core::index::ObjectName;
use std::sync::OnceLock;

/// One authenticated object operation. No plaintext or vault keys are included.
pub struct Event {
    /// Digest of the encrypted object.
    pub hash: [u8; 32],
    /// Wire size from the name.
    pub len: u64,
    /// Logical operation.
    pub action: &'static str,
    /// Known only inside the encoder or decoder.
    pub class: &'static str,
    /// Plaintext bytes for a successful seal.
    pub plain: usize,
    /// Entries checked during this visit, including repeated visits.
    pub rows: usize,
}

static OBSERVE: OnceLock<fn(Event)> = OnceLock::new();

/// Install one process-wide sink before starting any work.
pub fn install(sink: fn(Event)) -> bool {
    OBSERVE.set(sink).is_ok()
}

pub(crate) fn record(
    name: ObjectName,
    action: &'static str,
    class: &'static str,
    plain: usize,
    rows: usize,
) {
    if let ObjectName::CheckpointData { hash, len } = name
        && let Some(sink) = OBSERVE.get()
    {
        sink(Event {
            hash,
            len,
            action,
            class,
            plain,
            rows,
        });
    }
}

pub(crate) fn shard(wire: &[u8], action: &'static str, plain: usize, rows: usize) {
    if OBSERVE.get().is_some()
        && let Ok(name) = ObjectName::checkpoint_data(wire)
    {
        record(name, action, "shard", plain, rows);
    }
}

/// Counts and ordered digests of locally installed anchor witnesses.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct Installed {
    /// Number of locally installed manifest page memberships.
    pub pages: u64,
    /// Number of compacted versions.
    pub compacted: u64,
    /// BLAKE3 over compacted version identities in index order.
    pub compacted_hash: String,
}
