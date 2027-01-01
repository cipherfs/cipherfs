//! Bound duplicate pending requests without retaining ciphertext or a vault lease.
use super::{ObjectStoreError, ObjectStoreResult};
use crate::sync::ObjectName;
use cipherfs::core::performance::{OperationMetrics, OperationSnapshot};
use std::collections::BTreeSet;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

static REQUEST_WAIT: OperationMetrics = OperationMetrics::new();

pub(super) fn request_wait_snapshot() -> OperationSnapshot {
    REQUEST_WAIT.snapshot()
}

const MAX_PENDING_REQUESTS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::sync) enum ReadRequest {
    Whole(ObjectName),
    Range(ObjectName, u64, u64),
    Stream(ObjectName),
    #[cfg(any(target_os = "macos", test))]
    Prefetch(ObjectName),
}

impl ReadRequest {
    fn operation(self) -> &'static str {
        match self {
            Self::Whole(_) => "whole",
            Self::Range(..) => "range",
            Self::Stream(_) => "stream",
            #[cfg(any(target_os = "macos", test))]
            Self::Prefetch(_) => "prefetch",
        }
    }
}

#[derive(Default)]
pub(in crate::sync) struct ReadGate {
    pending: Mutex<BTreeSet<ReadRequest>>,
    changed: Condvar,
}

impl ReadGate {
    pub(in crate::sync) fn acquire(
        self: &Arc<Self>,
        request: ReadRequest,
        deadline: Instant,
    ) -> ObjectStoreResult<PendingRead> {
        let performance = REQUEST_WAIT.begin();
        let started = Instant::now();
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| ObjectStoreError::ContentUnavailable)?;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                tracing::warn!(
                    error_code = "cloud_read_request_wait_timeout",
                    read_operation = request.operation(),
                    pending_requests_count = pending.len(),
                    duplicate_pending = pending.contains(&request),
                    waited_ms = started.elapsed().as_millis() as u64,
                    "Cloud request remained pending until the caller deadline"
                );
                return Err(ObjectStoreError::ContentUnavailable);
            }
            if pending.len() < MAX_PENDING_REQUESTS && pending.insert(request) {
                performance.finish(true, 0);
                return Ok(PendingRead {
                    gate: Arc::clone(self),
                    request,
                });
            }
            pending = self
                .changed
                .wait_timeout(pending, remaining)
                .map_err(|_| ObjectStoreError::ContentUnavailable)?
                .0;
        }
    }

    #[cfg(any(target_os = "macos", test))]
    pub(in crate::sync) fn try_acquire(
        self: &Arc<Self>,
        request: ReadRequest,
    ) -> Option<PendingRead> {
        let mut pending = self.pending.try_lock().ok()?;
        if pending.len() >= MAX_PENDING_REQUESTS || !pending.insert(request) {
            return None;
        }
        Some(PendingRead {
            gate: Arc::clone(self),
            request,
        })
    }
}

/// Move this into the actual worker, including when its caller times out.
pub(in crate::sync) struct PendingRead {
    gate: Arc<ReadGate>,
    request: ReadRequest,
}

impl Drop for PendingRead {
    fn drop(&mut self) {
        self.gate
            .pending
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&self.request);
        // Different keys and duplicate waiters may be queued together.
        self.gate.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn object() -> ObjectName {
        ObjectName::pack(cipherfs::core::index::DeviceId([19; 32]), 1, b"content").unwrap()
    }

    #[test]
    fn pending_prefetch_is_skipped_but_different_ranges_can_run() {
        let gate = Arc::new(ReadGate::default());
        let prefetch = gate.try_acquire(ReadRequest::Prefetch(object())).unwrap();
        assert!(gate.try_acquire(ReadRequest::Prefetch(object())).is_none());
        let first = gate
            .try_acquire(ReadRequest::Range(object(), 0, 4))
            .unwrap();
        let second = gate
            .try_acquire(ReadRequest::Range(object(), 4, 3))
            .unwrap();
        assert!(
            gate.try_acquire(ReadRequest::Range(object(), 0, 4))
                .is_none()
        );
        drop((prefetch, first, second));
        assert!(gate.pending.lock().unwrap().is_empty());
        assert!(gate.try_acquire(ReadRequest::Prefetch(object())).is_some());
    }

    #[test]
    fn registration_is_bounded_and_expired_callers_leave_no_entry() {
        let gate = Arc::new(ReadGate::default());
        let requests: Vec<_> = (0..MAX_PENDING_REQUESTS)
            .map(|index| {
                gate.try_acquire(ReadRequest::Range(object(), index as u64, 1))
                    .unwrap()
            })
            .collect();
        assert!(gate.try_acquire(ReadRequest::Whole(object())).is_none());
        let until = Instant::now() + Duration::from_millis(20);
        assert!(gate.acquire(ReadRequest::Whole(object()), until).is_err());
        assert_eq!(gate.pending.lock().unwrap().len(), MAX_PENDING_REQUESTS);
        drop(requests);
        assert!(
            gate.acquire(ReadRequest::Whole(object()), Instant::now())
                .is_err()
        );
        assert!(gate.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn worker_release_wakes_duplicate_waiter() {
        let gate = Arc::new(ReadGate::default());
        let request = ReadRequest::Stream(object());
        let pending = gate.try_acquire(request).unwrap();
        let (entered, arrivals) = std::sync::mpsc::channel();
        let other = gate.clone();
        let waiter = std::thread::spawn(move || {
            entered.send(()).unwrap();
            other.acquire(request, Instant::now() + Duration::from_secs(2))
        });
        arrivals.recv_timeout(Duration::from_secs(1)).unwrap();
        drop(pending);
        drop(waiter.join().unwrap().unwrap());
        assert!(gate.pending.lock().unwrap().is_empty());
    }
}
