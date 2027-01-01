//! Bounded merging of identical successful best-effort mount callbacks.
//!
//! A merged summary is one completion event naming the same actor, operation
//! and captured targets as each callback, with summed byte/item counts and the
//! number of callbacks. Failures, denials, commits and required-mode callbacks
//! never reach this module; they keep their own attempt events.
use super::{AuditCountAccuracy, AuditEvent, AuditId, hub::AuditHub};
use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

/// Longest time an observation waits for identical callbacks before it is recorded.
pub const AUDIT_COALESCE_WINDOW: Duration = Duration::from_secs(5);
/// Most distinct pending summaries per adapter; reaching it records them all.
pub const AUDIT_COALESCE_MAX_ENTRIES: usize = 1024;

struct Entry {
    handle: u64,
    event: AuditEvent,
    hub: Weak<AuditHub>,
    first: Instant,
    last: Instant,
    callbacks: u64,
}

#[derive(Default)]
struct Pending {
    entries: HashMap<Vec<u8>, Entry>,
    closed: bool,
}

pub(in crate::core) struct Shared {
    pending: Mutex<Pending>,
    wake: Condvar,
    window: Duration,
}

/// Per-mount summary buffer. Cloning shares it; the last drop records everything.
#[derive(Clone)]
pub struct AuditCoalescer {
    shared: Arc<Shared>,
    _owner: Arc<Owner>,
}
impl std::fmt::Debug for AuditCoalescer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditCoalescer(<private>)")
    }
}

struct Owner(Arc<Shared>);
impl Drop for Owner {
    fn drop(&mut self) {
        self.0.lock().closed = true;
        self.0.wake.notify_all();
        self.0.flush(|_| true);
    }
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(|p| p.into_inner())
    }
    /// Remove matching entries under the lock and record them outside it.
    fn flush(&self, mut select: impl FnMut(&Entry) -> bool) {
        let taken: Vec<Entry> = {
            let mut pending = self.lock();
            let keys: Vec<Vec<u8>> = pending
                .entries
                .iter()
                .filter(|(_, entry)| select(entry))
                .map(|(key, _)| key.clone())
                .collect();
            keys.iter()
                .filter_map(|key| pending.entries.remove(key))
                .collect()
        };
        let mut taken = taken;
        taken.sort_by_key(|entry| entry.first);
        for entry in taken {
            record(entry);
        }
    }
    /// Remove every summary owned by one audit writer, oldest first, without
    /// needing a strong reference to it (its last owner may be dropping it).
    pub(in crate::core) fn take_for(&self, hub: *const AuditHub) -> Vec<AuditEvent> {
        let mut taken: Vec<Entry> = {
            let mut pending = self.lock();
            let keys: Vec<Vec<u8>> = pending
                .entries
                .iter()
                .filter(|(_, entry)| std::ptr::eq(entry.hub.as_ptr(), hub))
                .map(|(key, _)| key.clone())
                .collect();
            keys.iter()
                .filter_map(|key| pending.entries.remove(key))
                .collect()
        };
        taken.sort_by_key(|entry| entry.first);
        taken.into_iter().filter_map(summary).collect()
    }
    fn flush_expired(&self) {
        let now = Instant::now();
        let window = self.window;
        self.flush(|entry| now.saturating_duration_since(entry.first) >= window);
    }
}

fn record(entry: Entry) {
    // A writer that is gone has already drained (or counted) its summaries.
    let Some(hub) = entry.hub.upgrade() else {
        return;
    };
    match summary(entry) {
        Some(event) => hub.coalesced(event),
        None => hub.note_loss(),
    }
}

/// The completion event for one merged entry; `None` only if no fresh id exists.
fn summary(entry: Entry) -> Option<AuditEvent> {
    let mut event = entry.event;
    event.event_id = AuditId::random().ok()?;
    event.recorded_at_epoch_ms = event.started_at_epoch_ms.saturating_add(
        u64::try_from(
            Instant::now()
                .saturating_duration_since(entry.first)
                .as_millis(),
        )
        .unwrap_or(u64::MAX),
    );
    event.duration_ms = u64::try_from(
        entry
            .last
            .saturating_duration_since(entry.first)
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
    .max(event.duration_ms);
    if entry.callbacks > 1 {
        event.callback_count = Some(entry.callbacks);
        // Several requests have no single range.
        event.requested_offset_bytes = None;
        event.requested_length_bytes = None;
    }
    Some(event)
}

/// Fields that must be identical for two callbacks to share one summary.
fn key(handle: u64, event: &AuditEvent) -> Vec<u8> {
    use prost::Message;
    let mut identity = event.clone();
    identity.sequence = 0;
    identity.event_id = AuditId([0; 16]);
    identity.operation_id = AuditId([0; 16]);
    identity.started_at_epoch_ms = 0;
    identity.recorded_at_epoch_ms = 0;
    identity.duration_ms = 0;
    identity.requested_offset_bytes = None;
    identity.requested_length_bytes = None;
    identity.input_bytes = None;
    identity.output_bytes = None;
    identity.version_size_bytes = None;
    identity.result_count = None;
    identity.count_accuracy = AuditCountAccuracy::Unknown;
    identity.callback_count = None;
    let mut bytes = handle.to_be_bytes().to_vec();
    bytes.extend(identity.to_proto().encode_to_vec());
    bytes
}

fn add_count(total: &mut Option<u64>, value: Option<u64>) {
    if let Some(value) = value {
        *total = Some(total.unwrap_or(0).saturating_add(value));
    }
}

impl AuditCoalescer {
    /// Start an adapter-owned buffer with the documented window and entry bound.
    pub fn new() -> Self {
        Self::with_window(AUDIT_COALESCE_WINDOW)
    }
    /// A buffer that records an observation no later than `window` after it began.
    pub fn with_window(window: Duration) -> Self {
        let shared = Arc::new(Shared {
            pending: Mutex::new(Pending::default()),
            wake: Condvar::new(),
            window,
        });
        let timer: Weak<Shared> = Arc::downgrade(&shared);
        let tick = (window / 2).max(Duration::from_millis(10));
        // The timer stops once the last adapter handle closes the buffer. A spawn
        // failure leaves time-based recording to later callbacks and the final drop.
        let _ = std::thread::Builder::new()
            .name("cipherfs-audit-coalesce".into())
            .spawn(move || {
                loop {
                    let Some(shared) = timer.upgrade() else {
                        return;
                    };
                    {
                        let pending = shared.lock();
                        if pending.closed {
                            return;
                        }
                        let (pending, _) = shared
                            .wake
                            .wait_timeout(pending, tick)
                            .unwrap_or_else(|p| p.into_inner());
                        if pending.closed {
                            return;
                        }
                    }
                    shared.flush_expired();
                }
            });
        Self {
            _owner: Arc::new(Owner(shared.clone())),
            shared,
        }
    }
    /// Record every observation buffered for one adapter handle.
    pub fn flush_handle(&self, handle: u64) {
        self.shared.flush(|entry| entry.handle == handle);
    }
    /// Record every buffered observation.
    pub fn flush(&self) {
        self.shared.flush(|_| true);
    }
    pub(in crate::core) fn add(
        &self,
        handle: u64,
        hub: Weak<AuditHub>,
        event: AuditEvent,
        began: Instant,
    ) {
        // A sealing or revoked writer never buffers: record (or count) at once.
        if let Some(writer) = hub.upgrade().filter(|writer| !writer.accepts_summaries()) {
            record(Entry {
                handle,
                event,
                hub: Arc::downgrade(&writer),
                first: began,
                last: Instant::now(),
                callbacks: 1,
            });
            return;
        }
        let key = key(handle, &event);
        let now = Instant::now();
        let full = {
            let mut pending = self.shared.lock();
            if let Some(entry) = pending.entries.get_mut(&key) {
                let total = &mut entry.event;
                add_count(&mut total.input_bytes, event.input_bytes);
                add_count(&mut total.output_bytes, event.output_bytes);
                add_count(&mut total.result_count, event.result_count);
                if total.count_accuracy != event.count_accuracy {
                    total.count_accuracy = AuditCountAccuracy::LowerBound;
                }
                // The latest observed version length describes the summary's end.
                if event.version_size_bytes.is_some() {
                    total.version_size_bytes = event.version_size_bytes;
                }
                entry.callbacks = entry.callbacks.saturating_add(1);
                entry.last = now;
            } else {
                // The writer drains this buffer before it seals or is dropped.
                if let Some(writer) = hub.upgrade() {
                    writer.register_coalescer(&self.shared);
                }
                pending.entries.insert(
                    key,
                    Entry {
                        handle,
                        event,
                        hub,
                        first: began,
                        last: now,
                        callbacks: 1,
                    },
                );
            }
            pending.entries.len() >= AUDIT_COALESCE_MAX_ENTRIES
        };
        if full {
            self.flush();
        } else {
            self.shared.flush_expired();
        }
    }
}
impl Default for AuditCoalescer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coalescer_is_shared_across_adapter_threads() {
        fn shared<T: Send + Sync>() {}
        shared::<AuditCoalescer>();
    }
}
