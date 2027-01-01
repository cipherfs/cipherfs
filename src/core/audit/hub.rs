//! Bounded per-vault audit worker. Business callers never perform spool or store I/O.
use super::persistence::{self, AuditDatabase};
use super::spool::{AuditSigner, AuditSpool};
use super::{AuditCommitReceipt, AuditConfig, AuditEvent, AuditMode};
use crate::core::storage::metadata_store::WriteTx;
use crate::core::{Clock, ObjectName, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

/// Explicit local persistence and asynchronous publication health.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditStatus {
    /// Configured per-entry modes and finite budgets.
    pub config: AuditConfig,
    /// Whether this generation admits new audited attempts.
    pub accepting: bool,
    /// Required entries are not fenced by an unresolved audit completion failure.
    pub required_available: bool,
    /// A persistence or budget failure has been observed and not yet cleared by a flush.
    pub degraded: bool,
    /// Queue bytes, including request bookkeeping.
    pub queued_length_bytes: u64,
    /// Cumulative explicitly observed best-effort loss. Crash-time loss may be larger.
    pub lost_events_count: u64,
    /// Highest event sequence durably assigned on this device.
    pub last_durable_event_sequence: u64,
    /// Highest final immutable segment durable in the spool.
    pub last_spooled_segment_sequence: u64,
    /// Highest contiguous segment acknowledged by all configured stores.
    pub last_published_segment_sequence: u64,
    /// Charged durable events waiting to be sealed.
    pub outbox_length_bytes: u64,
    /// Charged immutable ciphertext awaiting publication.
    pub spool_length_bytes: u64,
    /// Capacity retained for admitted operations' commit/finish records.
    pub reserved_length_bytes: u64,
    /// Operations whose finish is not durably known.
    pub pending_operations_count: u64,
    /// The durable spool has reached its explicit warning threshold.
    pub spool_warning: bool,
}
/// Implementation boundary supplied by the current adapter, independent of its mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCoverageBoundary {
    /// Core logical operations and commit/return boundaries.
    Core,
    /// Core operations plus observed transport delivery.
    CoreAndTransport,
    /// System maintenance, with no application-consumption claim.
    Maintenance,
}
/// Explicit entry scope prevents an enabled mode being mistaken for universal coverage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntryCoverage {
    /// Adapter selecting the trusted context.
    pub entry_point: super::AuditEntryPoint,
    /// Effective persistence mode for that entry.
    pub mode: super::AuditMode,
    /// Boundaries currently supplied by this adapter.
    pub boundary: AuditCoverageBoundary,
}
/// Safe operational view retained after keys are revoked. Missing snapshots are unknown.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditOperationalStatus {
    /// Current unlock bit if it can be observed without blocking.
    pub unlocked: Option<bool>,
    /// Policy is unknown on a cold sealed owner, until it has authenticated once.
    pub config: Option<AuditConfig>,
    /// The live independent writer accepts new audited attempts.
    pub accepting: bool,
    /// A live fault or an unsuccessful shutdown was observed.
    pub degraded: bool,
    /// Known unfinished durable records; absent means no current observation.
    pub audit_pending: Option<bool>,
    /// Last explicitly observed counters; never presented as current after seal.
    pub last_known: Option<AuditStatus>,
    /// Observed loss across this owner lifetime, including failed writer startup.
    pub lost_events_count: u64,
    /// Entry-specific implementation and persistence scope.
    pub coverage: Vec<AuditEntryCoverage>,
}
struct State {
    db: AuditDatabase,
    last_status: Mutex<Option<AuditStatus>>,
    signer: AuditSigner,
    config: RwLock<AuditConfig>,
    accepting: AtomicBool,
    required_blocked: AtomicBool,
    degraded: AtomicBool,
    revoked: AtomicBool,
    queued: Arc<AtomicU64>,
    admission_progress: Arc<AtomicU64>,
    stalled_admission_progress: AtomicU64,
    lost: AtomicU64,
    active: AtomicU64,
    gap: Mutex<Option<GapWindow>>,
    clock: Arc<dyn Clock>,
    // Keep the process lease until the worker releases its database handle.
    _owner: Option<Arc<Mutex<crate::core::owner::OwnerLease>>>,
}
#[derive(Clone, Copy)]
struct GapWindow {
    count: u64,
    first_ms: u64,
    last_ms: u64,
}
impl State {
    fn config(&self) -> AuditConfig {
        self.config
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    #[track_caller]
    fn loss(&self) {
        self.loss_with_operation(None);
    }
    #[track_caller]
    fn loss_with_operation(
        &self,
        operation: Option<(
            super::AuditOperation,
            super::AuditOperationLayer,
            super::AuditPurpose,
        )>,
    ) {
        self.degraded.store(true, Ordering::Release);
        let lost_events_count = self.lost.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        // Preserve the failing boundary without logging event payloads, paths,
        // or acquiring the business database. Exponential sampling keeps an
        // overloaded audit writer from producing another unbounded log stream.
        if lost_events_count.is_power_of_two() {
            let location = std::panic::Location::caller();
            tracing::warn!(
                error_code = "audit_event_loss_observed",
                lost_events_count,
                queued_length_bytes = self.queued.load(Ordering::Relaxed),
                source_file_path = location.file(),
                source_line = location.line(),
                operation = ?operation.map(|value| value.0),
                operation_layer = ?operation.map(|value| value.1),
                purpose = ?operation.map(|value| value.2),
                "Access audit could not retain an observation"
            );
        }
        let now = self.clock.now_ms();
        let mut gap = self.gap.lock().unwrap_or_else(|p| p.into_inner());
        match gap.as_mut() {
            Some(g) => {
                g.count = g.count.saturating_add(1);
                g.last_ms = now;
            }
            None => {
                *gap = Some(GapWindow {
                    count: 1,
                    first_ms: now,
                    last_ms: now,
                })
            }
        }
    }
    fn status(&self) -> Result<AuditStatus> {
        let status = self.db.read(|tx| {
            let c = persistence::cursor(tx)?;
            let config = self.config();
            Ok(AuditStatus {
                spool_warning: c
                    .outbox_length_bytes
                    .saturating_add(c.spool_length_bytes)
                    .saturating_add(c.reserved_length_bytes)
                    >= config.spool_warn_bytes,
                config,
                accepting: self.accepting.load(Ordering::Acquire),
                required_available: !self.required_blocked.load(Ordering::Acquire),
                degraded: self.degraded.load(Ordering::Acquire)
                    || self.required_blocked.load(Ordering::Acquire),
                queued_length_bytes: self.queued.load(Ordering::Relaxed),
                lost_events_count: self.lost.load(Ordering::Relaxed),
                last_durable_event_sequence: c.last_event_sequence,
                last_spooled_segment_sequence: c.last_segment_sequence,
                last_published_segment_sequence: c.last_published_sequence,
                outbox_length_bytes: c.outbox_length_bytes,
                spool_length_bytes: c.spool_length_bytes,
                reserved_length_bytes: c.reserved_length_bytes,
                pending_operations_count: c.pending_operations_count,
            })
        })?;
        *self.last_status.lock().unwrap_or_else(|p| p.into_inner()) = Some(status.clone());
        Ok(status)
    }
}
struct Charge {
    bytes: u64,
    total: Arc<AtomicU64>,
    consumed: Option<Arc<AtomicU64>>,
}
impl Drop for Charge {
    fn drop(&mut self) {
        self.total.fetch_sub(self.bytes, Ordering::AcqRel);
        if let Some(progress) = &self.consumed {
            progress.fetch_add(1, Ordering::Release);
        }
    }
}
struct Envelope {
    request: Request,
    _charge: Charge,
}

fn consumed(state: &State, mut envelope: Envelope) -> Envelope {
    match &mut envelope.request {
        Request::Start(event, _)
        | Request::Finish(event, _, _)
        | Request::SealedDenials(event, _)
        | Request::Delivery(event, _, _)
        | Request::Coalesced(event)
        | Request::FinishVec(event, _, _) => {
            // Event occurrence and durable recording are distinct times. Tail age
            // starts when this writer records an event, including after long idle.
            event.recorded_at_epoch_ms = state.clock.now_ms();
        }
        _ => {}
    }
    envelope._charge.consumed = Some(state.admission_progress.clone());
    envelope
}

// Briefly absorb producer bursts without changing the byte budget or making
// BestEffort wait for durable persistence. Cancellation/drop paths never wait.
const BEST_EFFORT_ADMISSION_WAIT: Duration = Duration::from_millis(20);

fn admission_pause(deadline: Instant) -> bool {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return false;
    }
    std::thread::sleep(remaining.min(Duration::from_micros(200)));
    true
}

type EventReply = Option<mpsc::Sender<Result<AuditEvent>>>;
enum Request {
    Start(AuditEvent, EventReply),
    Finish(AuditEvent, EventReply, bool),
    SealedDenials(AuditEvent, mpsc::Sender<Result<()>>),
    Delivery(AuditEvent, Option<mpsc::Sender<Result<()>>>, bool),
    // A completed best-effort mount summary; it never had a pending start.
    Coalesced(AuditEvent),
    // Boxed so the common single-event envelope stays small in the queue.
    FinishVec(AuditEvent, Box<PendingReturn>, EventReply),
    Flush(mpsc::Sender<Result<()>>),
    PersistBarrier(mpsc::Sender<Result<()>>),
    Status(mpsc::Sender<Result<AuditStatus>>),
    Pending(usize, mpsc::Sender<Result<Vec<(ObjectName, Vec<u8>)>>>),
    QueryObjects(mpsc::Sender<Result<Vec<(ObjectName, Vec<u8>)>>>),
    Shutdown(mpsc::Sender<Result<()>>),
    Acknowledge(
        ObjectName,
        crate::core::StoreId,
        Vec<crate::core::StoreId>,
        mpsc::Sender<Result<()>>,
    ),
}
/// Per-message slot bookkeeping in the channel's block list.
const CHANNEL_SLOT_BYTES: u64 = 16;
/// A waiting caller's private reply channel, allocated before the request is queued.
const REPLY_CHANNEL_BYTES: u64 = 1024;
fn event_heap_bytes(event: &AuditEvent) -> u64 {
    let actor = &event.actor;
    (actor.application_id.as_ref().map_or(0, String::capacity)
        + actor
            .credential_ref
            .as_ref()
            .map_or(0, |r| r.source.capacity() + r.name.capacity())) as u64
}
/// Memory a queued request actually holds: the envelope stored by value in the
/// channel, heap owned by its events, and a waiting caller's reply channel.
/// The configured byte budget bounds this real footprint.
fn request_memory_bytes(request: &Request) -> u64 {
    let reply = |waits: bool| if waits { REPLY_CHANNEL_BYTES } else { 0 };
    let owned = match request {
        Request::Start(event, tx) | Request::Finish(event, tx, _) => {
            event_heap_bytes(event) + reply(tx.is_some())
        }
        Request::Delivery(event, tx, _) => event_heap_bytes(event) + reply(tx.is_some()),
        Request::SealedDenials(event, _) => event_heap_bytes(event) + REPLY_CHANNEL_BYTES,
        Request::Coalesced(event) => event_heap_bytes(event),
        Request::FinishVec(event, pending, tx) => {
            event_heap_bytes(event)
                + std::mem::size_of::<PendingReturn>() as u64
                + event_heap_bytes(&pending.event)
                + reply(tx.is_some())
        }
        Request::Acknowledge(_, _, required, _) => {
            (required.capacity() * std::mem::size_of::<crate::core::StoreId>()) as u64
                + REPLY_CHANNEL_BYTES
        }
        Request::Flush(_)
        | Request::PersistBarrier(_)
        | Request::Status(_)
        | Request::Pending(..)
        | Request::QueryObjects(_)
        | Request::Shutdown(_) => REPLY_CHANNEL_BYTES,
    };
    std::mem::size_of::<Envelope>() as u64 + CHANNEL_SLOT_BYTES + owned
}
const RETURN_PENDING: u8 = 0;
const RETURN_OK: u8 = 1;
const RETURN_FAILED: u8 = 2;
struct PendingReturn {
    event: AuditEvent,
    decision: Arc<AtomicU8>,
    deadline: Instant,
    required: bool,
}
struct ChargedReturn {
    pending: PendingReturn,
    _charge: Charge,
}
fn resolve_returns(state: &State, pending: &mut Vec<ChargedReturn>) {
    pending.retain_mut(|item| {
        let p = &mut item.pending;
        if Instant::now() >= p.deadline {
            let _ = p.decision.compare_exchange(
                RETURN_PENDING,
                RETURN_FAILED,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
        let decision = p.decision.load(Ordering::Acquire);
        if decision == RETURN_PENDING {
            return true;
        }
        let mut event = p.event.clone();
        event.recorded_at_epoch_ms = state.clock.now_ms();
        if decision == RETURN_FAILED {
            event.output_bytes = Some(0);
            event.result = super::AuditResult::Failed;
            event.error_code = Some(super::AuditErrorCode::AuditUnavailable);
            event.delivery_state = super::AuditDeliveryState::Failed;
        }
        match state
            .db
            .transaction(|tx| persistence::returned(tx, &state.config(), event))
        {
            Ok(_) => false,
            Err(_) => {
                state.degraded.store(true, Ordering::Release);
                if p.required {
                    state.required_blocked.store(true, Ordering::Release);
                }
                true
            }
        }
    });
}
/// One independently scheduled writer for the current owner generation.
pub(in crate::core) struct AuditHub {
    state: Arc<State>,
    sender: mpsc::Sender<Envelope>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    // Mount summary buffers holding this generation's deferred completions.
    coalescers: Mutex<Vec<std::sync::Weak<super::coalesce::Shared>>>,
}
impl AuditHub {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::core) fn open(
        path: &Path,
        db: AuditDatabase,
        signer: AuditSigner,
        config: AuditConfig,
        clock: Arc<dyn Clock>,
        owner: Option<Arc<Mutex<crate::core::owner::OwnerLease>>>,
    ) -> Result<Arc<Self>> {
        config.validate()?;
        let spool_path = path.to_path_buf();
        // Every envelope reserves its complete charge before it reaches the
        // channel. The configured byte budget is the sole admission bound.
        let (sender, receiver) = mpsc::channel();
        let state = Arc::new(State {
            db,
            last_status: Mutex::new(None),
            signer,
            config: RwLock::new(config),
            accepting: AtomicBool::new(true),
            required_blocked: AtomicBool::new(false),
            degraded: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
            queued: Arc::new(AtomicU64::new(0)),
            admission_progress: Arc::new(AtomicU64::new(0)),
            stalled_admission_progress: AtomicU64::new(u64::MAX),
            lost: AtomicU64::new(0),
            active: AtomicU64::new(0),
            gap: Mutex::new(None),
            clock,
            _owner: owner,
        });
        let (ready_tx, ready_rx) = mpsc::channel();
        let worker_state = state.clone();
        let worker = std::thread::Builder::new()
            .name("cipherfs-audit".into())
            .spawn(move || match AuditSpool::open(&spool_path) {
                Ok(spool) => run(worker_state, spool, receiver, ready_tx),
                Err(error) => {
                    worker_state.signer.revoke();
                    worker_state.db.revoke();
                    let _ = ready_tx.send(Err(error));
                }
            })
            .map_err(|_| persistence::unavailable(None, None))?;
        let hub = Arc::new(Self {
            state,
            sender,
            worker: Mutex::new(Some(worker)),
            coalescers: Mutex::new(Vec::new()),
        });
        if ready_rx
            .recv_timeout(Duration::from_millis(hub.state.config().flush_timeout_ms))
            .map_err(|_| persistence::unavailable(None, None))?
            .is_err()
        {
            hub.revoke();
            return Err(persistence::unavailable(None, None));
        }
        Ok(hub)
    }
    fn observation_wait(&self, timeout_ms: u64) -> Duration {
        // A permanently blocked writer must not charge every subsequent
        // BestEffort operation another wait. Retry only after real consumer
        // progress; rejected producer envelopes do not count as progress.
        if self
            .state
            .stalled_admission_progress
            .load(Ordering::Acquire)
            == self.state.admission_progress.load(Ordering::Acquire)
        {
            return Duration::ZERO;
        }
        BEST_EFFORT_ADMISSION_WAIT.min(Duration::from_millis(timeout_ms))
    }
    fn admission_stalled(&self, wait: Duration) {
        if !wait.is_zero() {
            self.state.stalled_admission_progress.store(
                self.state.admission_progress.load(Ordering::Acquire),
                Ordering::Release,
            );
        }
    }
    fn enqueue_with_wait(
        &self,
        request: Request,
        bytes: u64,
        continuation: bool,
        wait: Duration,
    ) -> Result<()> {
        let deadline = Instant::now() + wait;
        // Charge what the queued request really occupies; a caller may reserve more.
        let bytes = bytes.max(request_memory_bytes(&request));
        let stopped = || {
            self.state.revoked.load(Ordering::Acquire)
                || (!continuation && !self.state.accepting.load(Ordering::Acquire))
        };
        let max = self.state.config().queue_max_bytes;
        if bytes > max {
            return Err(persistence::unavailable(None, None));
        }
        let total = self.state.queued.clone();
        loop {
            if stopped() {
                return Err(persistence::unavailable(None, None));
            }
            if total
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    n.checked_add(bytes).filter(|v| *v <= max)
                })
                .is_ok()
            {
                break;
            }
            if !admission_pause(deadline) {
                self.admission_stalled(wait);
                return Err(persistence::unavailable(None, None));
            }
        }
        let charge = Charge {
            bytes,
            total,
            consumed: None,
        };
        if stopped() {
            return Err(persistence::unavailable(None, None));
        }
        self.sender
            .send(Envelope {
                request,
                _charge: charge,
            })
            .map_err(|_| persistence::unavailable(None, None))
    }

    pub(in crate::core) fn start(&self, event: AuditEvent, mode: AuditMode) -> Result<()> {
        let operation_id = event.operation_id;
        let loss_context = (event.operation, event.operation_layer, event.purpose);
        // Seal drains its own lifecycle records before the worker can be revoked.
        let wait_for_commit =
            mode == AuditMode::Required || event.operation == super::AuditOperation::Seal;
        self.state.active.fetch_add(1, Ordering::AcqRel);
        let result = (|| {
            if !self.state.accepting.load(Ordering::Acquire)
                || (mode == AuditMode::Required
                    && self.state.required_blocked.load(Ordering::Acquire))
            {
                return Err(persistence::unavailable(Some(event.operation_id), None));
            }
            let operation = event.operation_id;
            let bytes = 0;
            let (tx, rx) = mpsc::channel();
            let admitted = self.enqueue_with_wait(
                Request::Start(event, if wait_for_commit { Some(tx) } else { None }),
                bytes,
                false,
                if wait_for_commit {
                    Duration::ZERO
                } else {
                    self.observation_wait(self.state.config().flush_timeout_ms)
                },
            );
            if wait_for_commit {
                admitted?;
                rx.recv_timeout(Duration::from_millis(self.state.config().flush_timeout_ms))
                    .map_err(|_| persistence::unavailable(Some(operation), None))??;
            } else if admitted.is_err() {
                self.state.loss_with_operation(Some(loss_context));
            }
            Ok(())
        })();
        if result.is_err() {
            self.state.active.fetch_sub(1, Ordering::AcqRel);
            self.state.degraded.store(true, Ordering::Release);
        }
        result.map_err(|_| persistence::unavailable(Some(operation_id), None))
    }
    #[cfg(test)]
    pub(in crate::core) fn finish(
        &self,
        event: AuditEvent,
        mode: AuditMode,
        committed: Option<AuditCommitReceipt>,
    ) -> Result<()> {
        self.finish_with_timeout(event, mode, committed, self.state.config().flush_timeout_ms)
    }
    pub(in crate::core) fn finish_with_timeout(
        &self,
        event: AuditEvent,
        mode: AuditMode,
        committed: Option<AuditCommitReceipt>,
        timeout_ms: u64,
    ) -> Result<()> {
        self.finish_inner(event, mode, committed, timeout_ms, false)
    }
    pub(in crate::core) fn cancel(
        &self,
        event: AuditEvent,
        mode: AuditMode,
        committed: Option<AuditCommitReceipt>,
    ) {
        let _ = self.finish_inner(event, mode, committed, 0, true);
    }
    fn finish_inner(
        &self,
        event: AuditEvent,
        mode: AuditMode,
        committed: Option<AuditCommitReceipt>,
        timeout_ms: u64,
        nonblocking: bool,
    ) -> Result<()> {
        let wait_for_commit = !nonblocking
            && (mode == AuditMode::Required || event.operation == super::AuditOperation::Seal);
        let result = (|| {
            let operation = event.operation_id;
            let bytes = 0;
            let (tx, rx) = mpsc::channel();
            let request = Request::Finish(
                event,
                if wait_for_commit { Some(tx) } else { None },
                mode == AuditMode::Required,
            );
            let result = self.enqueue_with_wait(
                request,
                bytes,
                true,
                if nonblocking || wait_for_commit {
                    Duration::ZERO
                } else {
                    self.observation_wait(timeout_ms)
                },
            );
            if wait_for_commit {
                result.map_err(|_| persistence::unavailable(Some(operation), committed.clone()))?;
                rx.recv_timeout(Duration::from_millis(timeout_ms))
                    .map_err(|_| persistence::unavailable(Some(operation), committed.clone()))?
                    .map_err(|_| persistence::unavailable(Some(operation), committed))?;
            } else if result.is_err() {
                self.state.loss();
                if mode == AuditMode::Required {
                    self.block_required();
                }
            }
            Ok(())
        })();
        self.state.active.fetch_sub(1, Ordering::AcqRel);
        if result.is_err() {
            if mode == AuditMode::Required {
                self.state.degraded.store(true, Ordering::Release);
                self.state.required_blocked.store(true, Ordering::Release);
            } else {
                self.state.loss();
            }
        }
        result
    }
    /// Durable business finish precedes an atomic, final decision to return a Vec.
    /// A late disk completion cannot claim bytes after the API has returned Err.
    pub(in crate::core) fn finish_vec(
        &self,
        mut event: AuditEvent,
        mode: AuditMode,
        timeout_ms: u64,
        length_bytes: u64,
    ) -> Result<()> {
        let operation = event.operation_id;
        let result = (|| {
            let mut returned = event.clone();
            returned.event_id = super::AuditId::random()?;
            returned.event_kind = super::AuditEventKind::OperationProgress;
            returned.output_bytes = Some(length_bytes);
            returned.count_accuracy = super::AuditCountAccuracy::ExactAtBoundary;
            returned.delivery_state = super::AuditDeliveryState::HandedOff;
            event.output_bytes = None;
            event.count_accuracy = super::AuditCountAccuracy::Unknown;
            event.delivery_state = super::AuditDeliveryState::Unknown;
            let bytes = 0;
            let decision = Arc::new(AtomicU8::new(RETURN_PENDING));
            let pending = Box::new(PendingReturn {
                event: returned,
                decision: decision.clone(),
                deadline: Instant::now() + Duration::from_millis(timeout_ms),
                required: mode == AuditMode::Required,
            });
            let (tx, rx) = mpsc::channel();
            let queued = self.enqueue_with_wait(
                Request::FinishVec(
                    event,
                    pending,
                    if mode == AuditMode::Required {
                        Some(tx)
                    } else {
                        None
                    },
                ),
                bytes,
                true,
                if mode == AuditMode::Required {
                    Duration::ZERO
                } else {
                    self.observation_wait(timeout_ms)
                },
            );
            if mode == AuditMode::Required {
                let durable = queued.and_then(|()| {
                    rx.recv_timeout(Duration::from_millis(timeout_ms))
                        .map_err(|_| persistence::unavailable(Some(operation), None))?
                        .map(|_| ())
                });
                if durable.is_err() {
                    let _ = decision.compare_exchange(
                        RETURN_PENDING,
                        RETURN_FAILED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                    return Err(persistence::unavailable(Some(operation), None));
                }
            } else if queued.is_err() {
                self.state.loss();
                return Ok(());
            }
            // No fallible work may follow this decision before handing the Vec back.
            decision
                .compare_exchange(
                    RETURN_PENDING,
                    RETURN_OK,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .map_err(|_| persistence::unavailable(Some(operation), None))?;
            Ok(())
        })();
        self.state.active.fetch_sub(1, Ordering::AcqRel);
        if result.is_err() && mode == AuditMode::Required {
            self.state.degraded.store(true, Ordering::Release);
            self.state.required_blocked.store(true, Ordering::Release);
        }
        result
    }
    pub(in crate::core) fn delivery(
        &self,
        event: AuditEvent,
        mode: AuditMode,
        receipt: Option<AuditCommitReceipt>,
        timeout_ms: u64,
        required_entry: bool,
    ) -> Result<()> {
        let operation = event.operation_id;
        let bytes = 0;
        let (tx, rx) = mpsc::channel();
        let queued = self.enqueue_with_wait(
            Request::Delivery(
                event,
                (mode == AuditMode::Required).then_some(tx),
                required_entry,
            ),
            bytes,
            true,
            if mode == AuditMode::Required {
                Duration::ZERO
            } else {
                self.observation_wait(timeout_ms)
            },
        );
        let result = if mode == AuditMode::Required {
            queued
                .and_then(|()| {
                    rx.recv_timeout(Duration::from_millis(timeout_ms))
                        .map_err(|_| persistence::unavailable(Some(operation), receipt.clone()))?
                })
                .map_err(|_| persistence::unavailable(Some(operation), receipt))
        } else {
            if queued.is_err() {
                self.state.loss();
                if required_entry {
                    self.state.required_blocked.store(true, Ordering::Release);
                }
            }
            Ok(())
        };
        if result.is_err() {
            self.state.degraded.store(true, Ordering::Release);
            self.state.required_blocked.store(true, Ordering::Release);
        }
        result
    }
    /// Queue a completed best-effort mount summary without blocking on persistence.
    pub(in crate::core) fn coalesced(&self, event: AuditEvent) {
        let wait = self.observation_wait(self.state.config().flush_timeout_ms);
        if self
            .enqueue_with_wait(Request::Coalesced(event), 0, true, wait)
            .is_err()
        {
            self.state.loss();
        }
    }
    /// Rebalance an admission whose deferred start could not be queued.
    pub(in crate::core) fn readmit_attempt(&self) {
        self.state.active.fetch_add(1, Ordering::AcqRel);
    }
    pub(in crate::core) fn summary_async(
        &self,
        event: AuditEvent,
    ) -> Result<mpsc::Receiver<Result<()>>> {
        let bytes = 0;
        let (tx, rx) = mpsc::channel();
        self.enqueue_with_wait(
            Request::SealedDenials(event, tx),
            bytes,
            true,
            self.observation_wait(self.state.config().flush_timeout_ms),
        )?;
        Ok(rx)
    }
    pub(in crate::core) fn sealed_denials(&self, event: AuditEvent) -> Result<()> {
        let bytes = 0;
        self.control(bytes, |tx| Request::SealedDenials(event, tx))
    }
    pub(in crate::core) fn status(&self) -> Result<AuditStatus> {
        self.control(256, Request::Status)
    }
    pub(in crate::core) fn flush(&self) -> Result<()> {
        self.control(256, Request::Flush)
    }
    /// All prior queued facts are locally durable without creating export objects.
    pub(in crate::core) fn persist_barrier(&self) -> Result<()> {
        self.control(256, Request::PersistBarrier)
    }
    fn control<T>(
        &self,
        bytes: u64,
        request: impl FnOnce(mpsc::Sender<Result<T>>) -> Request,
    ) -> Result<T> {
        // Control barriers may wait for byte capacity, but admission and the
        // durable response share the original single caller deadline.
        let deadline = Instant::now() + Duration::from_millis(self.state.config().flush_timeout_ms);
        let (tx, rx) = mpsc::channel();
        self.enqueue_with_wait(
            request(tx),
            bytes,
            true,
            deadline.saturating_duration_since(Instant::now()),
        )?;
        rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| persistence::unavailable(None, None))?
    }
    pub(in crate::core) fn pending(&self, limit: usize) -> Result<Vec<(ObjectName, Vec<u8>)>> {
        if !(1..=128).contains(&limit) {
            return Err(crate::core::Error::InvalidConfig(
                "Invalid audit publication page size".into(),
            ));
        }
        self.control(256, |tx| Request::Pending(limit, tx))
    }
    pub(in crate::core) fn query_objects(&self) -> Result<Vec<(ObjectName, Vec<u8>)>> {
        self.control(256, Request::QueryObjects)
    }
    pub(in crate::core) fn acknowledge(
        &self,
        name: ObjectName,
        store: crate::core::StoreId,
        required: Vec<crate::core::StoreId>,
    ) -> Result<()> {
        let bytes = 256 + required.len() as u64 * 16;
        self.control(bytes, |tx| Request::Acknowledge(name, store, required, tx))
    }
    pub(in crate::core) fn update_epoch(
        &self,
        epoch: crate::core::index::KeyEpoch,
        key: &[u8; 32],
    ) -> Result<()> {
        self.state.signer.update_epoch(epoch, key)
    }
    pub(in crate::core) fn lost_count(&self) -> u64 {
        self.state.lost.load(Ordering::Relaxed)
    }
    pub(in crate::core) fn operational_snapshot(&self) -> (bool, bool, Option<AuditStatus>) {
        (
            self.state.accepting.load(Ordering::Acquire) && self.is_live(),
            self.state.degraded.load(Ordering::Acquire)
                || self.state.required_blocked.load(Ordering::Acquire),
            self.state
                .last_status
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
        )
    }
    pub(in crate::core) fn active_attempts(&self) -> u64 {
        self.state.active.load(Ordering::Acquire)
    }
    pub(in crate::core) fn stop_admissions(&self) {
        self.state.accepting.store(false, Ordering::Release);
    }
    pub(in crate::core) fn resume_admissions(&self) {
        if !self.state.revoked.load(Ordering::Acquire) {
            self.state.accepting.store(true, Ordering::Release);
        }
    }
    pub(in crate::core) fn set_config(&self, config: AuditConfig) {
        *self.state.config.write().unwrap_or_else(|p| p.into_inner()) = config;
    }
    pub(in crate::core) fn current_config(&self) -> AuditConfig {
        self.state.config()
    }
    pub(in crate::core) fn now_ms(&self) -> u64 {
        self.state.clock.now_ms()
    }
    pub(in crate::core) fn abandon_attempt(&self, mode: AuditMode) {
        if mode == AuditMode::Required {
            self.state.required_blocked.store(true, Ordering::Release);
        }
        self.state.loss();
        self.state.active.fetch_sub(1, Ordering::AcqRel);
    }
    pub(in crate::core) fn block_required(&self) {
        self.state.required_blocked.store(true, Ordering::Release);
    }
    #[track_caller]
    pub(in crate::core) fn note_loss(&self) {
        self.state.loss();
    }
    pub(in crate::core) fn is_live(&self) -> bool {
        !self.state.revoked.load(Ordering::Acquire)
    }
    pub(in crate::core) fn shutdown(&self) -> Result<()> {
        self.drain_coalescers();
        self.state.accepting.store(false, Ordering::Release);
        let deadline =
            Instant::now() + Duration::from_millis(self.state.config().shutdown_timeout_ms);
        let (tx, rx) = mpsc::channel();
        let submitted = self.enqueue_with_wait(
            Request::Shutdown(tx),
            256,
            true,
            deadline.saturating_duration_since(Instant::now()),
        );
        let mut quiesced = false;
        let result = submitted.and_then(|()| {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(result) => {
                    quiesced = true;
                    result
                }
                Err(_) => Err(persistence::unavailable(None, None)),
            }
        });
        self.revoke();
        // A stuck disk call retains the process lease, but no live key capability.
        if let Some(worker) = self.worker.lock().unwrap_or_else(|p| p.into_inner()).take() {
            if quiesced || worker.is_finished() {
                let _ = worker.join();
            }
        }
        result
    }
    /// Whether new mount summaries may still wait in an adapter buffer.
    pub(in crate::core) fn accepts_summaries(&self) -> bool {
        self.state.accepting.load(Ordering::Acquire) && self.is_live()
    }
    pub(in crate::core) fn register_coalescer(&self, shared: &Arc<super::coalesce::Shared>) {
        let mut list = self.coalescers.lock().unwrap_or_else(|p| p.into_inner());
        list.retain(|weak| weak.strong_count() > 0);
        if !list
            .iter()
            .any(|weak| std::ptr::eq(weak.as_ptr(), Arc::as_ptr(shared)))
        {
            list.push(Arc::downgrade(shared));
        }
    }
    /// Queue every buffered mount summary of this generation before it stops
    /// accepting records. A summary that cannot be queued is counted as lost.
    pub(in crate::core) fn drain_coalescers(&self) {
        let buffers: Vec<_> =
            std::mem::take(&mut *self.coalescers.lock().unwrap_or_else(|p| p.into_inner()))
                .into_iter()
                .filter_map(|weak| weak.upgrade())
                .collect();
        for buffer in buffers {
            for event in buffer.take_for(self) {
                self.coalesced(event);
            }
        }
    }
    pub(in crate::core) fn revoke(&self) {
        self.drain_coalescers();
        self.state.revoked.store(true, Ordering::Release);
        self.state.accepting.store(false, Ordering::Release);
        self.state.signer.revoke();
        self.state.db.revoke();
    }
}
impl Drop for AuditHub {
    fn drop(&mut self) {
        self.revoke();
    }
}

fn persist_with_gap<T>(
    state: &State,
    persist: impl FnOnce(&WriteTx<'_>) -> Result<T>,
) -> Result<T> {
    let snapshot = *state.gap.lock().unwrap_or_else(|p| p.into_inner());
    let value = if let Some(gap) = snapshot {
        let mut event = AuditEvent::started(
            super::AuditActor::local(state.signer.device()),
            super::AuditOperation::AuditControl,
            gap.first_ms,
        )?;
        event.event_kind = super::AuditEventKind::Gap;
        event.recorded_at_epoch_ms = gap.last_ms;
        event.purpose = super::AuditPurpose::AuditManagement;
        event.result = super::AuditResult::InterruptedUnknown;
        event.delivery_state = super::AuditDeliveryState::Unknown;
        event.result_count = Some(gap.count);
        event.count_accuracy = super::AuditCountAccuracy::LowerBound;
        let value = state.db.transaction(|tx| {
            let value = persist(tx)?;
            persistence::standalone(tx, &state.config(), event)?;
            Ok(value)
        })?;
        let mut window = state.gap.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(current) = window.as_mut() {
            current.count = current.count.saturating_sub(gap.count);
            if current.count == 0 {
                *window = None;
            } else {
                current.first_ms = gap.last_ms;
            }
        }
        value
    } else {
        state.db.transaction(persist)?
    };
    Ok(value)
}

fn flush(state: &State, spool: &AuditSpool) -> Result<()> {
    flush_for_reason(
        state,
        spool,
        crate::core::work_metrics::SegmentSealReason::Wait,
    )
}

fn flush_for_reason(
    state: &State,
    spool: &AuditSpool,
    reason: crate::core::work_metrics::SegmentSealReason,
) -> Result<()> {
    let before = state
        .db
        .read(|tx| Ok(persistence::cursor(tx)?.last_segment_sequence))?;
    if state
        .gap
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .is_some()
    {
        persist_with_gap(state, |_| Ok(()))?;
    }
    spool.cleanup_published(&state.db)?;
    if matches!(reason, crate::core::work_metrics::SegmentSealReason::Size) {
        spool.flush_sized(
            &state.db,
            &state.signer,
            &state.config(),
            state.clock.now_ms(),
        )?;
    } else {
        spool.flush(
            &state.db,
            &state.signer,
            &state.config(),
            state.clock.now_ms(),
        )?;
    }
    let after = state
        .db
        .read(|tx| Ok(persistence::cursor(tx)?.last_segment_sequence))?;
    for _ in before..after {
        crate::core::work_metrics::record_segment_seal(true, reason);
    }
    state.degraded.store(false, Ordering::Release);
    Ok(())
}
/// A non-empty open segment closes at its configured age or byte budget,
/// never because a publication round or status read happened to ask.
fn segment_due(state: &State, _last_flush: Instant, check_bytes: bool) -> bool {
    let config = state.config();
    state
        .db
        .read(|tx| {
            let cursor = persistence::cursor(tx)?;
            Ok(cursor.outbox_payload_bytes != 0
                && (cursor.oldest_outbox_event_epoch_ms.is_some_and(|oldest| {
                    state.clock.now_ms().saturating_sub(oldest) >= config.segment_max_age_ms
                }) || check_bytes
                    && cursor.outbox_payload_bytes.saturating_add(512) >= config.segment_max_bytes))
        })
        .unwrap_or(true)
}
fn due_reason(state: &State) -> crate::core::work_metrics::SegmentSealReason {
    let aged = state
        .db
        .read(|tx| {
            Ok(persistence::cursor(tx)?
                .oldest_outbox_event_epoch_ms
                .is_some_and(|oldest| {
                    state.clock.now_ms().saturating_sub(oldest) >= state.config().segment_max_age_ms
                }))
        })
        .unwrap_or(false);
    if aged {
        crate::core::work_metrics::SegmentSealReason::MaxAge
    } else {
        crate::core::work_metrics::SegmentSealReason::Size
    }
}

fn drain_budget(total_ms: u64) -> Duration {
    // Reserve a bounded share for flushing and joining without consuming the
    // whole drain window of a valid short shutdown configuration.
    Duration::from_millis(total_ms.saturating_sub((total_ms / 10).min(100)))
}
fn shutdown_drain_budget(config: &AuditConfig) -> Duration {
    drain_budget(config.shutdown_timeout_ms)
}

fn recover_abandoned_on_flush(state: &State, pending: &[ChargedReturn]) -> Result<()> {
    let since = Instant::now();
    let budget = drain_budget(state.config().flush_timeout_ms);
    // This single writer has already drained requests preceding the barrier.
    // A live caller, queued completion or undecided return still owns its start.
    // Newly admitted starts cannot become durable until this request returns.
    while state.active.load(Ordering::Acquire) == 0
        && state.queued.load(Ordering::Acquire) == 0
        && pending.is_empty()
        && since.elapsed() < budget
    {
        // Commit an orphan and its observed loss together, preserving the
        // short caller budget for the immutable spool durability barrier.
        let recovered = persist_with_gap(state, |tx| {
            persistence::recover(tx, &state.config(), state.clock.now_ms(), 128)
        })?;
        if recovered == 0 {
            break;
        }
    }
    Ok(())
}

fn best_effort_record(request: &Request) -> bool {
    match request {
        Request::Start(event, None) => event.operation != super::AuditOperation::Seal,
        Request::Finish(_, None, false)
        | Request::Delivery(_, None, false)
        | Request::Coalesced(_) => true,
        _ => false,
    }
}

fn write_best_effort_record(
    tx: &crate::core::storage::metadata_store::WriteTx<'_>,
    config: &AuditConfig,
    request: &Request,
) -> Result<()> {
    match request {
        Request::Start(event, None) => persistence::start(tx, config, event.clone()).map(drop),
        Request::Finish(event, None, false) => {
            persistence::finish(tx, config, event.clone()).map(drop)
        }
        Request::Delivery(event, None, false) => {
            persistence::standalone(tx, config, event.clone()).map(drop)
        }
        Request::Coalesced(event) => persistence::coalesced(tx, config, event.clone()),
        _ => Err(crate::core::Error::InvalidConfig(
            "Non-best-effort request in audit batch".into(),
        )),
    }
}

/// Group commit for best-effort records arriving within a bounded window. Every
/// durable commit pays a full fsync, and the queue only shrinks after that
/// commit, so a small cap (formerly 64) made the drain rate commit-bound: a
/// mount-time lookup burst arriving during a writer stall filled the byte
/// budget and dropped observations. The byte budget already bounds how much
/// can wait; this cap only bounds one transaction's size.
const BEST_EFFORT_BATCH_MAX_RECORDS: usize = 8192;

fn persist_best_effort_batch(state: &State, batch: &[Envelope]) {
    if batch.is_empty() {
        return;
    }
    let config = state.config();
    let mut applied = false;
    let result = state.db.transaction(|tx| {
        for envelope in batch {
            write_best_effort_record(tx, &config, &envelope.request)?;
        }
        applied = true;
        Ok(())
    });
    if result.is_ok() {
        return;
    }
    if applied {
        // A commit error may have persisted the transaction. Replaying could
        // duplicate completed operations, so retain the existing loss signal.
        for _ in batch {
            state.loss();
        }
        return;
    }
    // A callback failure rolls the transaction back. Isolate an invalid event
    // without discarding the other events that shared its batch: bisect, so a
    // large group commit needs O(log n) transactions per invalid event rather
    // than one durable commit per event.
    if let [_] = batch {
        state.loss();
        return;
    }
    let (left, right) = batch.split_at(batch.len() / 2);
    persist_best_effort_batch(state, left);
    persist_best_effort_batch(state, right);
}

fn run(
    state: Arc<State>,
    spool: AuditSpool,
    receiver: mpsc::Receiver<Envelope>,
    ready: mpsc::Sender<Result<()>>,
) {
    let recovered = (|| {
        while state.db.transaction(|tx| {
            persistence::recover(tx, &state.config(), state.clock.now_ms(), 128)
        })? > 0
        {}
        flush(&state, &spool)
    })();
    let ok = recovered.is_ok();
    let _ = ready.send(recovered);
    if !ok {
        return;
    }
    let mut last_flush = Instant::now();
    let mut shutdown: Option<(mpsc::Sender<Result<()>>, Instant)> = None;
    let mut pending_returns = Vec::new();
    let mut deferred = None;
    loop {
        resolve_returns(&state, &mut pending_returns);
        let age = state.config().segment_max_age_ms;
        let poll = Duration::from_millis(age.min(100));
        let poll = shutdown.as_ref().map_or(poll, |(_, since)| {
            poll.min(shutdown_drain_budget(&state.config()).saturating_sub(since.elapsed()))
        });
        let received = match deferred.take() {
            Some(envelope) => Ok(envelope),
            None => receiver.recv_timeout(poll),
        }
        .map(|envelope| consumed(&state, envelope));
        let wrote = received.is_ok();
        match received {
            Ok(envelope) if best_effort_record(&envelope.request) => {
                let config = state.config();
                let deadline =
                    Instant::now() + Duration::from_millis(config.segment_max_age_ms.min(100));
                let mut batch_bytes = envelope._charge.bytes;
                let mut batch = vec![envelope];
                while batch.len() < BEST_EFFORT_BATCH_MAX_RECORDS
                    && batch_bytes < config.queue_max_bytes
                {
                    let next = if shutdown.is_some() || !state.accepting.load(Ordering::Acquire) {
                        receiver.try_recv().map_err(|error| match error {
                            mpsc::TryRecvError::Empty => mpsc::RecvTimeoutError::Timeout,
                            mpsc::TryRecvError::Disconnected => {
                                mpsc::RecvTimeoutError::Disconnected
                            }
                        })
                    } else {
                        receiver.recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    };
                    match next.map(|envelope| consumed(&state, envelope)) {
                        Ok(envelope) if best_effort_record(&envelope.request) => {
                            batch_bytes += envelope._charge.bytes;
                            batch.push(envelope);
                        }
                        Ok(envelope) => {
                            deferred = Some(envelope);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                persist_best_effort_batch(&state, &batch);
            }
            Ok(envelope) => {
                let Envelope { request, _charge } = envelope;
                let mut return_charge = Some(_charge);
                if !matches!(&request, Request::FinishVec(..)) {
                    drop(return_charge.take());
                }
                resolve_returns(&state, &mut pending_returns);
                match request {
                    Request::Start(event, reply) => {
                        let result = state
                            .db
                            .transaction(|tx| persistence::start(tx, &state.config(), event));
                        if result.is_err() {
                            state.degraded.store(true, Ordering::Release);
                            if reply.is_none() {
                                state.loss();
                            }
                        }
                        if let Some(reply) = reply {
                            let _ = reply.send(result);
                        }
                    }
                    Request::Finish(event, reply, required_entry) => {
                        let result = state
                            .db
                            .transaction(|tx| persistence::finish(tx, &state.config(), event));
                        if result.is_err() {
                            state.degraded.store(true, Ordering::Release);
                            if required_entry {
                                state.required_blocked.store(true, Ordering::Release);
                            }
                            if reply.is_none() {
                                state.loss();
                            }
                        }
                        if let Some(reply) = reply {
                            let _ = reply.send(result);
                        }
                    }
                    Request::Delivery(event, reply, required_entry) => {
                        let result = state
                            .db
                            .transaction(|tx| persistence::standalone(tx, &state.config(), event));
                        if result.is_err() {
                            state.degraded.store(true, Ordering::Release);
                            if required_entry {
                                state.required_blocked.store(true, Ordering::Release);
                            }
                            if reply.is_none() {
                                state.loss();
                            }
                        }
                        if let Some(reply) = reply {
                            let _ = reply.send(result);
                        }
                    }
                    Request::Coalesced(event) => {
                        if state
                            .db
                            .transaction(|tx| persistence::coalesced(tx, &state.config(), event))
                            .is_err()
                        {
                            state.degraded.store(true, Ordering::Release);
                            state.loss();
                        }
                    }
                    Request::SealedDenials(event, reply) => {
                        let result = state
                            .db
                            .transaction(|tx| persistence::summary(tx, &state.config(), event));
                        if result.is_err() {
                            state.degraded.store(true, Ordering::Release);
                        }
                        let _ = reply.send(result);
                    }
                    Request::FinishVec(event, pending, reply) => {
                        let result = state.db.transaction(|tx| {
                            persistence::finish_pending_return(tx, &state.config(), event)
                        });
                        if result.is_ok() {
                            if let Some(_charge) = return_charge.take() {
                                pending_returns.push(ChargedReturn {
                                    pending: *pending,
                                    _charge,
                                });
                            }
                        } else {
                            state.degraded.store(true, Ordering::Release);
                            if reply.is_none() {
                                state.loss();
                            }
                        }
                        if let Some(reply) = reply {
                            let _ = reply.send(result);
                        }
                    }
                    Request::PersistBarrier(reply) => {
                        let result = recover_abandoned_on_flush(&state, &pending_returns)
                            .and_then(|()| persist_with_gap(&state, |_| Ok(())));
                        if result.is_err() {
                            state.degraded.store(true, Ordering::Release);
                        }
                        let _ = reply.send(result);
                    }
                    Request::Flush(reply) => {
                        let result = recover_abandoned_on_flush(&state, &pending_returns)
                            .and_then(|()| flush(&state, &spool));
                        if result.is_err() {
                            state.degraded.store(true, Ordering::Release);
                        }
                        let _ = reply.send(result);
                        last_flush = Instant::now();
                    }
                    Request::Status(reply) => {
                        let _ = reply.send(state.status());
                    }
                    Request::Pending(limit, reply) => {
                        // Publication pages never close the open segment early:
                        // a store round runs every few seconds, while a segment
                        // closes only at its configured age or byte budget.
                        let closed = if segment_due(&state, last_flush, true) {
                            let reason = due_reason(&state);
                            last_flush = Instant::now();
                            flush_for_reason(&state, &spool, reason)
                        } else {
                            spool.cleanup_published(&state.db)
                        };
                        let result = match closed {
                            Ok(()) => spool.pending(&state.db, limit),
                            Err(error @ crate::core::Error::AuditUnavailable(_)) => {
                                // Quota pressure can prevent recording the loss
                                // summary. Publish existing durable ciphertext
                                // first so confirmed objects can free that quota.
                                // Never hide I/O, corruption or an empty result.
                                state.degraded.store(true, Ordering::Release);
                                match spool.pending(&state.db, limit) {
                                    Ok(objects) if !objects.is_empty() => Ok(objects),
                                    Ok(_) => Err(error),
                                    Err(error) => Err(error),
                                }
                            }
                            Err(error) => Err(error),
                        };
                        let _ = reply.send(result);
                    }
                    Request::QueryObjects(reply) => {
                        let result =
                            flush(&state, &spool).and_then(|()| spool.query_objects(&state.db));
                        let _ = reply.send(result);
                        last_flush = Instant::now();
                    }
                    Request::Acknowledge(name, store, required, reply) => {
                        let _ = reply.send(spool.acknowledge(&state.db, name, store, required));
                    }
                    Request::Shutdown(reply) => {
                        shutdown = Some((reply, Instant::now()));
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if segment_due(&state, last_flush, wrote) {
            let reason = due_reason(&state);
            if flush_for_reason(&state, &spool, reason).is_err() {
                state.degraded.store(true, Ordering::Release);
            }
            last_flush = Instant::now();
        }
        if let Some((reply, since)) = shutdown.as_ref() {
            let timeout = shutdown_drain_budget(&state.config());
            let mut status = state.status();
            // Admission has stopped. Once every caller, queued request and
            // deferred return has drained, pending rows can only be orphaned
            // completions. Preserve their uncertainty, just as at startup.
            while status
                .as_ref()
                .is_ok_and(|s| s.pending_operations_count > 0)
                && state.active.load(Ordering::Acquire) == 0
                && state.queued.load(Ordering::Acquire) == 0
                && pending_returns.is_empty()
                && since.elapsed() < timeout
            {
                if persist_with_gap(&state, |tx| {
                    persistence::recover(tx, &state.config(), state.clock.now_ms(), 128)
                })
                .is_err()
                {
                    state.degraded.store(true, Ordering::Release);
                    break;
                }
                status = state.status();
            }
            let pending = status
                .as_ref()
                .map_or(true, |s| s.pending_operations_count > 0);
            if !pending || since.elapsed() >= timeout {
                let result = flush_for_reason(
                    &state,
                    &spool,
                    crate::core::work_metrics::SegmentSealReason::Shutdown,
                )
                .and_then(|()| {
                    if pending {
                        Err(persistence::unavailable(None, None))
                    } else {
                        Ok(())
                    }
                });
                if result.is_ok() {
                    let _ = state.status();
                }
                let _ = reply.send(result);
                break;
            }
        }
        if state.revoked.load(Ordering::Acquire) && shutdown.is_none() {
            break;
        }
    }
    state.signer.revoke();
    state.db.revoke();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::audit::{
        AuditActor, AuditChain, AuditEventKind, AuditId, AuditOperation, AuditResult, AuditSegment,
    };
    use crate::core::crypto::DeviceKey;
    use crate::core::index::{KeyEpoch, VaultId};
    use crate::core::storage::MetadataStore;
    use crate::core::{Error, SystemClock};

    #[cfg(feature = "work-metrics")]
    #[test]
    fn spaced_best_effort_records_share_one_commit() -> Result<()> {
        let name = "core::audit::hub::tests::spaced_best_effort_records_share_one_commit";
        if std::env::var("CIPHERFS_BATCH_WORK_CHILD").as_deref() != Ok(name) {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", name, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_BATCH_WORK_CHILD", name)
                .output()?;
            println!("{}", String::from_utf8_lossy(&output.stdout));
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let hub = open(tmp.path(), &db, &device, AuditConfig::default())?;
        let measurement = crate::core::work_metrics::WorkMeasurement::begin()?;
        for _ in 0..4 {
            let mut event = AuditEvent::started(
                AuditActor::local(device.device_id()),
                AuditOperation::Lookup,
                42,
            )?;
            hub.start(event.clone(), AuditMode::BestEffort)?;
            std::thread::sleep(Duration::from_millis(3));
            event.event_id = AuditId::random()?;
            event.event_kind = AuditEventKind::OperationFinished;
            event.result = AuditResult::Succeeded;
            hub.finish(event, AuditMode::BestEffort, None)?;
            std::thread::sleep(Duration::from_millis(3));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while hub
            .state
            .db
            .read(|tx| Ok(persistence::cursor(tx)?.last_event_sequence))?
            < 8
        {
            assert!(Instant::now() < deadline, "Batch failed to drain");
            std::thread::sleep(Duration::from_millis(1));
        }
        // The durable cursor becomes visible just before the committing writer
        // publishes its work metric; wait for that observation as well.
        while crate::core::work_metrics::snapshot().audit_commit_count == 0 {
            assert!(Instant::now() < deadline, "Commit metric failed to publish");
            std::thread::sleep(Duration::from_millis(1));
        }
        let work = measurement.finish();
        println!("best_effort_batch: {work:?}");
        assert_eq!(work.audit_commit_count, 1);
        assert_eq!(hub.status()?.lost_events_count, 0);
        hub.shutdown()?;
        Ok(())
    }

    #[test]
    fn status_reads_do_not_wait_for_the_database_writer() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let hub = open(tmp.path(), &db, &device, AuditConfig::default())?;
        let held = db.db.begin_write().map_err(|_| Error::Aborted)?;
        let state = hub.state.clone();
        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _ = tx.send(state.status());
        });
        let observed = rx.recv_timeout(Duration::from_secs(1));
        drop(held);
        worker.join().map_err(|_| Error::Aborted)?;
        assert!(
            observed.is_ok(),
            "reading audit status tried to acquire the database writer"
        );
        observed.map_err(|_| Error::Aborted)??;
        hub.shutdown()?;
        Ok(())
    }

    #[test]
    fn configured_byte_budget_accepts_more_than_1024_observations() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let config = AuditConfig {
            flush_timeout_ms: 30000,
            ..AuditConfig::default()
        };
        let hub = open(tmp.path(), &db, &device, config.clone())?;
        let held = db.db.begin_write().map_err(|_| Error::Aborted)?;
        for _ in 0..1500 {
            let mut event = AuditEvent::started(
                AuditActor::local(device.device_id()),
                AuditOperation::Lookup,
                42,
            )?;
            hub.start(event.clone(), AuditMode::BestEffort)?;
            event.event_id = AuditId::random()?;
            event.event_kind = AuditEventKind::OperationFinished;
            event.result = AuditResult::Succeeded;
            hub.finish(event, AuditMode::BestEffort, None)?;
        }
        let queued = hub.state.queued.load(Ordering::Acquire);
        assert!(queued > 1024 * 1024 && queued <= config.queue_max_bytes);
        assert_eq!(
            hub.lost_count(),
            0,
            "the configured byte budget still had space"
        );
        drop(held);
        hub.flush()?;
        let status = hub.status()?;
        assert_eq!(status.lost_events_count, 0);
        assert_eq!(status.pending_operations_count, 0);
        assert_eq!(status.last_durable_event_sequence, 3000);
        hub.shutdown()?;
        Ok(())
    }

    fn open(
        tmp: &Path,
        db: &MetadataStore,
        device: &DeviceKey,
        config: AuditConfig,
    ) -> Result<Arc<AuditHub>> {
        AuditHub::open(
            tmp,
            AuditDatabase::new(db.db.clone(), &[2; 32])?,
            AuditSigner::new(VaultId([3; 16]), device, KeyEpoch([4; 32]), &[5; 32])?,
            config,
            Arc::new(SystemClock),
            None,
        )
    }
    fn uncharged(request: Request) -> Envelope {
        Envelope {
            request,
            _charge: Charge {
                bytes: 0,
                total: Arc::new(AtomicU64::new(0)),
                consumed: None,
            },
        }
    }

    #[test]
    fn queued_requests_are_charged_their_in_memory_size() -> Result<()> {
        use prost::Message;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let event = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Lookup,
            42,
        )?;
        let envelope = std::mem::size_of::<Envelope>() as u64;
        // A queued best-effort event owns its envelope slot and nothing else.
        let queued = request_memory_bytes(&Request::Start(event.clone(), None));
        assert_eq!(queued, envelope + CHANNEL_SLOT_BYTES);
        assert!(queued < event.to_proto().encoded_len() as u64 + 1024);
        // The rare two-event return keeps its second event out of every envelope.
        assert!(envelope < 2 * std::mem::size_of::<AuditEvent>() as u64);
        let (reply, _) = mpsc::channel();
        assert_eq!(
            request_memory_bytes(&Request::Start(event.clone(), Some(reply))),
            queued + REPLY_CHANNEL_BYTES
        );
        let pending = Box::new(PendingReturn {
            event: event.clone(),
            decision: Arc::new(AtomicU8::new(RETURN_PENDING)),
            deadline: Instant::now(),
            required: false,
        });
        assert_eq!(
            request_memory_bytes(&Request::FinishVec(event, pending, None)),
            queued + std::mem::size_of::<PendingReturn>() as u64
        );
        Ok(())
    }

    #[test]
    fn coalesced_summaries_persist_only_completed_successes_without_a_start() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        db.unlock(&[2; 32], false)?;
        let backend = AuditDatabase::new(db.db.clone(), &[2; 32])?;
        let config = AuditConfig::default();
        let device = DeviceKey::from_seed(&[1; 32])?;
        let mut summary = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Lookup,
            42,
        )?;
        summary.operation_layer = crate::core::audit::AuditOperationLayer::Frontend;
        summary.event_kind = AuditEventKind::OperationFinished;
        summary.result = AuditResult::Succeeded;
        summary.callback_count = Some(7);
        backend.transaction(|tx| persistence::coalesced(tx, &config, summary.clone()))?;
        let mut invalid = summary.clone();
        invalid.result = AuditResult::Failed;
        assert!(
            backend
                .transaction(|tx| persistence::coalesced(tx, &config, invalid))
                .is_err()
        );
        let mut invalid = summary.clone();
        invalid.event_kind = AuditEventKind::OperationStarted;
        assert!(
            backend
                .transaction(|tx| persistence::coalesced(tx, &config, invalid))
                .is_err()
        );
        // One merged callback is spelled by absence, never by a count of one.
        let mut invalid = summary;
        invalid.callback_count = Some(1);
        assert!(
            backend
                .transaction(|tx| persistence::coalesced(tx, &config, invalid))
                .is_err()
        );
        let cursor = backend.read(|tx| persistence::cursor(tx))?;
        assert_eq!(cursor.last_event_sequence, 1);
        assert_eq!(cursor.pending_operations_count, 0);
        assert_eq!(cursor.reserved_length_bytes, 0);
        Ok(())
    }

    #[test]
    fn best_effort_batch_excludes_required_and_seal_boundaries() -> Result<()> {
        let device = DeviceKey::from_seed(&[1; 32])?;
        let mut event = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Lookup,
            42,
        )?;
        assert!(best_effort_record(&Request::Start(event.clone(), None)));
        let (reply, _) = mpsc::channel();
        assert!(!best_effort_record(&Request::Start(
            event.clone(),
            Some(reply)
        )));
        assert!(!best_effort_record(&Request::Finish(
            event.clone(),
            None,
            true
        )));
        assert!(!best_effort_record(&Request::Delivery(
            event.clone(),
            None,
            true
        )));
        event.operation = AuditOperation::Seal;
        assert!(!best_effort_record(&Request::Start(event, None)));
        let (reply, _) = mpsc::channel();
        assert!(!best_effort_record(&Request::Flush(reply)));
        let (reply, _) = mpsc::channel();
        assert!(!best_effort_record(&Request::Shutdown(reply)));
        Ok(())
    }

    #[test]
    #[cfg(feature = "work-metrics")]
    fn best_effort_burst_uses_one_durable_transaction() -> Result<()> {
        const NAME: &str =
            "core::audit::hub::tests::best_effort_burst_uses_one_durable_transaction";
        if std::env::var("CIPHERFS_AUDIT_BATCH_CHILD").as_deref() != Ok(NAME) {
            let result = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--test-threads=1", "--nocapture"])
                .env("CIPHERFS_AUDIT_BATCH_CHILD", NAME)
                .output()?;
            assert!(
                result.status.success(),
                "{}{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            return Ok(());
        }
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let hub = open(
            tmp.path(),
            &db,
            &device,
            AuditConfig {
                segment_max_age_ms: 60000,
                ..Default::default()
            },
        )?;
        let mut batch = Vec::new();
        for _ in 0..32 {
            let mut event = AuditEvent::started(
                AuditActor::local(device.device_id()),
                AuditOperation::Lookup,
                42,
            )?;
            batch.push(uncharged(Request::Start(event.clone(), None)));
            event.event_id = AuditId::random()?;
            event.event_kind = AuditEventKind::OperationFinished;
            event.result = AuditResult::Succeeded;
            batch.push(uncharged(Request::Finish(event, None, false)));
        }
        let measurement = crate::core::work_metrics::WorkMeasurement::begin()?;
        persist_best_effort_batch(&hub.state, &batch);
        let work = measurement.finish();
        assert_eq!(
            work.audit_commit_count, 1,
            "best-effort burst still fsyncs per event"
        );
        assert_eq!(hub.status()?.pending_operations_count, 0);
        assert_eq!(hub.status()?.lost_events_count, 0);
        hub.shutdown()?;
        Ok(())
    }

    #[test]
    #[cfg(feature = "work-metrics")]
    fn queued_best_effort_backlog_drains_in_a_group_commit() -> Result<()> {
        const NAME: &str =
            "core::audit::hub::tests::queued_best_effort_backlog_drains_in_a_group_commit";
        if std::env::var("CIPHERFS_AUDIT_BATCH_CHILD").as_deref() != Ok(NAME) {
            let result = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--test-threads=1", "--nocapture"])
                .env("CIPHERFS_AUDIT_BATCH_CHILD", NAME)
                .output()?;
            assert!(
                result.status.success(),
                "{}{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            return Ok(());
        }
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let config = AuditConfig {
            flush_timeout_ms: 30000,
            segment_max_age_ms: 60000,
            ..AuditConfig::default()
        };
        let hub = open(tmp.path(), &db, &device, config)?;
        // A business write transaction (or a slow fsync) stalls the worker
        // while a mount-time lookup burst keeps admitting observations.
        let held = db.db.begin_write().map_err(|_| Error::Aborted)?;
        for _ in 0..1500 {
            let mut event = AuditEvent::started(
                AuditActor::local(device.device_id()),
                AuditOperation::Lookup,
                42,
            )?;
            hub.start(event.clone(), AuditMode::BestEffort)?;
            event.event_id = AuditId::random()?;
            event.event_kind = AuditEventKind::OperationFinished;
            event.result = AuditResult::Succeeded;
            hub.finish(event, AuditMode::BestEffort, None)?;
        }
        assert_eq!(hub.lost_count(), 0);
        let measurement = crate::core::work_metrics::WorkMeasurement::begin()?;
        drop(held);
        let deadline = Instant::now() + Duration::from_secs(60);
        while hub.state.queued.load(Ordering::Acquire) > 0 {
            assert!(Instant::now() < deadline, "audit backlog never drained");
            std::thread::sleep(Duration::from_millis(1));
        }
        let work = measurement.finish();
        // The worker may already hold the first envelope when the stall
        // begins; everything queued behind it shares one more commit. One
        // fsync per 64 records would need 47 commits here and cap the drain
        // rate below a mount-time lookup burst.
        assert!(
            work.audit_commit_count <= 2,
            "a queued best-effort backlog of 3000 records used {} durable commits",
            work.audit_commit_count
        );
        let status = hub.status()?;
        assert_eq!(status.lost_events_count, 0);
        assert_eq!(status.pending_operations_count, 0);
        assert_eq!(status.last_durable_event_sequence, 3000);
        hub.shutdown()?;
        Ok(())
    }

    #[test]
    fn failed_best_effort_batch_rolls_back_and_isolates_one_bad_event() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let hub = open(
            tmp.path(),
            &db,
            &device,
            AuditConfig {
                segment_max_age_ms: 60000,
                ..Default::default()
            },
        )?;
        let first = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Lookup,
            42,
        )?;
        let second = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Lookup,
            43,
        )?;
        let mut invalid = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Lookup,
            44,
        )?;
        invalid.event_kind = AuditEventKind::OperationFinished;
        invalid.result = AuditResult::Succeeded;
        let batch = vec![
            uncharged(Request::Start(first, None)),
            uncharged(Request::Finish(invalid, None, false)),
            uncharged(Request::Start(second, None)),
        ];
        persist_best_effort_batch(&hub.state, &batch);
        let cursor = hub.state.db.transaction(|tx| persistence::cursor(tx))?;
        assert_eq!(cursor.last_event_sequence, 2);
        assert_eq!(cursor.pending_operations_count, 2);
        assert_eq!(hub.status()?.lost_events_count, 1);
        hub.shutdown()?;
        Ok(())
    }

    fn record_pair(hub: &AuditHub, device: &DeviceKey) -> Result<()> {
        let mut event = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::SyncPublish,
            42,
        )?;
        hub.start(event.clone(), AuditMode::Required)?;
        event.event_id = AuditId::random()?;
        event.event_kind = AuditEventKind::OperationFinished;
        event.result = AuditResult::Succeeded;
        hub.finish(event, AuditMode::Required, None)
    }

    #[test]
    fn byte_bounded_audit_segment_crosses_the_old_8192_event_limit() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let config = AuditConfig::default();
        let hub = open(tmp.path(), &db, &device, config.clone())?;
        hub.state.db.transaction(|tx| {
            for _ in 0..5000 {
                let mut event = persistence::start(
                    tx,
                    &config,
                    AuditEvent::started(
                        AuditActor::local(device.device_id()),
                        AuditOperation::Lookup,
                        hub.now_ms(),
                    )?,
                )?;
                event.event_id = AuditId::random()?;
                event.event_kind = AuditEventKind::OperationFinished;
                event.result = AuditResult::Succeeded;
                persistence::finish(tx, &config, event)?;
            }
            Ok(())
        })?;
        let before = hub.state.db.read(|tx| persistence::cursor(tx))?;
        assert_eq!(before.last_event_sequence, 10000);
        assert!(before.outbox_payload_bytes + 512 < config.segment_max_bytes);
        hub.flush()?;
        assert_eq!(hub.pending(128)?.len(), 1);
        let after = hub.state.db.read(|tx| persistence::cursor(tx))?;
        assert_eq!(after.outbox_length_bytes, 0);
        assert_eq!(after.outbox_payload_bytes, 0);
        assert_eq!(after.oldest_outbox_event_epoch_ms, None);
        hub.shutdown()?;
        Ok(())
    }

    struct TestClock(AtomicU64);

    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn test_clock_idle_hour_is_empty_and_age_starts_at_first_outbox_event() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let clock = Arc::new(TestClock(AtomicU64::new(0)));
        let hub = AuditHub::open(
            tmp.path(),
            AuditDatabase::new(db.db.clone(), &[2; 32])?,
            AuditSigner::new(VaultId([3; 16]), &device, KeyEpoch([4; 32]), &[5; 32])?,
            AuditConfig::default(),
            clock.clone(),
            None,
        )?;
        clock.0.store(3_600_001, Ordering::SeqCst);
        assert!(hub.pending(128)?.is_empty());
        record_pair(&hub, &device)?;
        assert!(hub.pending(128)?.is_empty());
        clock.0.fetch_add(3_599_999, Ordering::SeqCst);
        assert!(hub.pending(128)?.is_empty());
        clock.0.fetch_add(1, Ordering::SeqCst);
        assert_eq!(hub.pending(128)?.len(), 1);
        clock.0.fetch_add(3_600_000, Ordering::SeqCst);
        assert_eq!(hub.pending(128)?.len(), 1);
        assert_eq!(hub.status()?.last_spooled_segment_sequence, 1);
        hub.shutdown()?;
        Ok(())
    }

    #[test]
    fn publication_size_uses_payload_not_local_quota_charge() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let config = AuditConfig {
            event_max_bytes: 1024,
            segment_max_bytes: 64 * 1024,
            ..Default::default()
        };
        let hub = open(tmp.path(), &db, &device, config.clone())?;
        hub.state.db.transaction(|tx| {
            for _ in 0..80 {
                let mut event = persistence::start(
                    tx,
                    &config,
                    AuditEvent::started(
                        AuditActor::local(device.device_id()),
                        AuditOperation::Lookup,
                        hub.now_ms(),
                    )?,
                )?;
                event.event_id = AuditId::random()?;
                event.event_kind = AuditEventKind::OperationFinished;
                event.result = AuditResult::Succeeded;
                persistence::finish(tx, &config, event)?;
            }
            Ok(())
        })?;
        let cursor = hub.state.db.read(|tx| persistence::cursor(tx))?;
        assert!(cursor.outbox_length_bytes > config.segment_max_bytes);
        let payload_bytes = cursor.outbox_length_bytes - 512 * cursor.last_event_sequence;
        assert!(payload_bytes < config.segment_max_bytes);
        assert!(
            hub.pending(128)?.is_empty(),
            "Local row quota must not close a short physical payload"
        );
        hub.flush()?;
        assert_eq!(hub.pending(128)?.len(), 1);
        hub.shutdown()?;
        Ok(())
    }

    #[test]
    fn publication_pages_close_segments_only_by_age_or_size() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let config = AuditConfig {
            event_max_bytes: 1024,
            segment_max_bytes: 8192,
            ..AuditConfig::default()
        };
        config.validate()?;
        let hub = open(tmp.path(), &db, &device, config)?;
        // A store round every few seconds asks for pages; light activity
        // between rounds stays in the one open segment.
        for _ in 0..3 {
            record_pair(&hub, &device)?;
            assert!(hub.pending(128)?.is_empty());
        }
        assert_eq!(hub.status()?.last_published_segment_sequence, 0);
        // The byte budget closes a busy segment without waiting for its age.
        let mut closed = Vec::new();
        for _ in 0..256 {
            record_pair(&hub, &device)?;
            closed = hub.pending(128)?;
            if !closed.is_empty() {
                break;
            }
        }
        assert!(!closed.is_empty());
        let after_size = hub.status()?.last_published_segment_sequence;
        record_pair(&hub, &device)?;
        assert_eq!(hub.pending(128)?.len(), closed.len());
        assert_eq!(hub.status()?.last_published_segment_sequence, after_size);
        // An explicit flush still closes the open segment at once.
        hub.flush()?;
        assert_eq!(hub.pending(128)?.len(), closed.len() + 1);
        hub.shutdown()?;
        Ok(())
    }

    #[test]
    fn publication_pages_close_an_aged_segment() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let config = AuditConfig {
            segment_max_age_ms: 200,
            ..AuditConfig::default()
        };
        let clock = Arc::new(TestClock(AtomicU64::new(1)));
        let hub = AuditHub::open(
            tmp.path(),
            AuditDatabase::new(db.db.clone(), &[2; 32])?,
            AuditSigner::new(VaultId([3; 16]), &device, KeyEpoch([4; 32]), &[5; 32])?,
            config,
            clock.clone(),
            None,
        )?;
        record_pair(&hub, &device)?;
        assert!(hub.pending(128)?.is_empty());
        clock.0.fetch_add(200, Ordering::SeqCst);
        assert_eq!(hub.pending(128)?.len(), 1);
        hub.shutdown()?;
        Ok(())
    }

    #[test]
    fn quota_pressure_can_publish_existing_spool_before_recording_a_gap() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let hub = open(tmp.path(), &db, &device, AuditConfig::default())?;
        for _ in 0..256 {
            let mut event = AuditEvent::started(
                AuditActor::local(device.device_id()),
                AuditOperation::SyncPublish,
                42,
            )?;
            hub.start(event.clone(), AuditMode::Required)?;
            event.event_id = AuditId::random()?;
            event.event_kind = AuditEventKind::OperationFinished;
            event.result = AuditResult::Succeeded;
            hub.finish(event, AuditMode::Required, None)?;
        }
        hub.flush()?;
        assert!(hub.status()?.spool_length_bytes > 10240);
        let config = AuditConfig {
            event_max_bytes: 1024,
            segment_max_bytes: 2048,
            spool_max_bytes: 10240,
            spool_warn_bytes: 8192,
            ..AuditConfig::default()
        };
        config.validate()?;
        *hub.state.config.write().map_err(|_| Error::Aborted)? = config;
        hub.state.loss();
        assert!(hub.flush().is_err());
        // The gap must not block access to already-durable ciphertext needed
        // to publish and positively acknowledge the objects freeing that quota.
        let pending = hub.pending(128)?;
        assert!(!pending.is_empty());
        let store = crate::core::StoreId([7; 16]);
        for (name, bytes) in pending {
            AuditSegment::verify_signature(&bytes)?;
            hub.acknowledge(name, store, vec![store])?;
        }
        hub.flush()?;
        let status = hub.status()?;
        assert!(!status.degraded);
        assert_eq!(status.lost_events_count, 1);
        assert!(status.last_published_segment_sequence > 0);
        hub.shutdown()?;
        Ok(())
    }

    #[test]
    fn best_effort_seal_waits_for_its_start_and_finish_before_shutdown() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let config = AuditConfig {
            event_max_bytes: 1024,
            queue_max_bytes: 2048,
            ..AuditConfig::default()
        };
        let hub = open(tmp.path(), &db, &device, config)?;
        let mut event = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Seal,
            42,
        )?;
        for finishing in [false, true] {
            let held = db
                .db
                .begin_write()
                .map_err(|_| crate::core::Error::Aborted)?;
            let (entered_tx, entered_rx) = mpsc::channel();
            let (done_tx, done_rx) = mpsc::channel();
            let worker_hub = hub.clone();
            let worker_event = event.clone();
            let worker = std::thread::spawn(move || {
                let _ = entered_tx.send(());
                let result = if finishing {
                    worker_hub.finish(worker_event, AuditMode::BestEffort, None)
                } else {
                    worker_hub.start(worker_event, AuditMode::BestEffort)
                };
                let _ = done_tx.send(());
                result
            });
            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| crate::core::Error::Aborted)?;
            let waited = matches!(
                done_rx.recv_timeout(Duration::from_millis(30)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            drop(held);
            worker.join().map_err(|_| crate::core::Error::Aborted)??;
            assert!(
                waited,
                "Seal lifecycle returned while its audit transaction was blocked"
            );
            assert_eq!(
                hub.status()?.pending_operations_count,
                if finishing { 0 } else { 1 }
            );
            event.event_id = AuditId::random()?;
            event.event_kind = AuditEventKind::OperationFinished;
            event.result = AuditResult::Succeeded;
        }
        assert_eq!(hub.status()?.lost_events_count, 0);
        hub.shutdown()?;
        Ok(())
    }

    #[test]
    fn shutdown_recovers_lost_best_effort_finishes_without_claiming_success() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let hub = open(tmp.path(), &db, &device, AuditConfig::default())?;
        let mut operations = std::collections::BTreeSet::new();
        for index in 0..598 {
            let event = AuditEvent::started(
                AuditActor::local(device.device_id()),
                AuditOperation::SyncPublish,
                42,
            )?;
            operations.insert(event.operation_id);
            hub.start(event, AuditMode::BestEffort)?;
            // A best-effort finish can be lost on its bounded queue. No caller
            // remains, but the durable start still needs an honest terminal event.
            hub.abandon_attempt(AuditMode::BestEffort);
            if index % 32 == 31 {
                assert_eq!(hub.status()?.pending_operations_count, index + 1);
            }
        }
        assert_eq!(hub.status()?.pending_operations_count, 598);
        hub.shutdown()?;
        let reader = AuditDatabase::new(db.db.clone(), &[2; 32])?;
        let cursor = reader.transaction(|tx| persistence::cursor(tx))?;
        assert_eq!(cursor.pending_operations_count, 0);
        assert_eq!(cursor.reserved_length_bytes, 0);
        let mut events = Vec::new();
        for entry in std::fs::read_dir(tmp.path().join("audit/spool"))? {
            events.extend(AuditSegment::decode(&std::fs::read(entry?.path())?, &[5; 32])?.events);
        }
        let recovered: Vec<_> = events
            .iter()
            .filter(|item| {
                operations.contains(&item.operation_id)
                    && item.event_kind == AuditEventKind::OperationRecovered
            })
            .collect();
        assert_eq!(recovered.len(), operations.len());
        for event in recovered {
            assert_eq!(event.result, AuditResult::InterruptedUnknown);
            assert_eq!(
                event.delivery_state,
                super::super::AuditDeliveryState::Unknown
            );
        }
        assert!(
            events
                .iter()
                .any(|item| item.event_kind == AuditEventKind::Gap)
        );
        assert!(
            !events
                .iter()
                .any(|item| operations.contains(&item.operation_id)
                    && item.result == AuditResult::Succeeded)
        );
        Ok(())
    }

    #[test]
    fn explicit_flush_recovers_only_abandoned_work_without_hiding_loss() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let hub = open(tmp.path(), &db, &device, AuditConfig::default())?;
        let abandoned = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::SyncPublish,
            42,
        )?;
        let abandoned_id = abandoned.operation_id;
        hub.start(abandoned, AuditMode::BestEffort)?;
        hub.abandon_attempt(AuditMode::BestEffort);
        let mut live = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Read,
            42,
        )?;
        let live_id = live.operation_id;
        hub.start(live.clone(), AuditMode::Required)?;
        hub.flush()?;
        assert_eq!(hub.status()?.pending_operations_count, 2);
        live.event_id = AuditId::random()?;
        live.event_kind = AuditEventKind::OperationFinished;
        live.result = AuditResult::Succeeded;
        hub.finish(live, AuditMode::Required, None)?;
        assert_eq!(hub.status()?.pending_operations_count, 1);
        hub.flush()?;
        let status = hub.status()?;
        assert_eq!(status.pending_operations_count, 0);
        assert!(status.lost_events_count > 0);
        let mut events = Vec::new();
        for entry in std::fs::read_dir(tmp.path().join("audit/spool"))? {
            events.extend(AuditSegment::decode(&std::fs::read(entry?.path())?, &[5; 32])?.events);
        }
        assert!(events.iter().any(|event| event.operation_id == abandoned_id
            && event.event_kind == AuditEventKind::OperationRecovered
            && event.result == AuditResult::InterruptedUnknown));
        assert!(
            !events.iter().any(|event| event.operation_id == abandoned_id
                && event.result == AuditResult::Succeeded)
        );
        assert!(events.iter().any(|event| event.operation_id == live_id
            && event.event_kind == AuditEventKind::OperationFinished
            && event.result == AuditResult::Succeeded));
        assert!(
            events
                .iter()
                .any(|event| event.event_kind == AuditEventKind::Gap)
        );
        hub.shutdown()?;
        Ok(())
    }

    #[test]
    fn short_shutdown_budget_recovers_abandoned_required_work_without_success() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let hub = open(
            tmp.path(),
            &db,
            &device,
            AuditConfig {
                shutdown_timeout_ms: 2000,
                ..AuditConfig::default()
            },
        )?;
        let event = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Write,
            42,
        )?;
        let operation = event.operation_id;
        hub.start(event, AuditMode::Required)?;
        hub.abandon_attempt(AuditMode::Required);
        assert_eq!(hub.status()?.pending_operations_count, 1);
        hub.shutdown()?;
        let reader = AuditDatabase::new(db.db.clone(), &[2; 32])?;
        assert_eq!(
            reader
                .transaction(|tx| persistence::cursor(tx))?
                .pending_operations_count,
            0
        );
        let mut events = Vec::new();
        for entry in std::fs::read_dir(tmp.path().join("audit/spool"))? {
            events.extend(AuditSegment::decode(&std::fs::read(entry?.path())?, &[5; 32])?.events);
        }
        assert!(events.iter().any(|event| event.operation_id == operation
            && event.event_kind == AuditEventKind::OperationRecovered
            && event.result == AuditResult::InterruptedUnknown));
        assert!(
            !events
                .iter()
                .any(|event| event.operation_id == operation
                    && event.result == AuditResult::Succeeded)
        );
        Ok(())
    }

    #[test]
    fn shutdown_does_not_recover_a_still_live_required_attempt() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let hub = open(
            tmp.path(),
            &db,
            &device,
            AuditConfig {
                shutdown_timeout_ms: 200,
                ..AuditConfig::default()
            },
        )?;
        hub.start(
            AuditEvent::started(
                AuditActor::local(device.device_id()),
                AuditOperation::Write,
                42,
            )?,
            AuditMode::Required,
        )?;
        assert!(matches!(hub.shutdown(), Err(Error::AuditUnavailable(_))));
        let reader = AuditDatabase::new(db.db.clone(), &[2; 32])?;
        assert_eq!(
            reader
                .transaction(|tx| persistence::cursor(tx))?
                .pending_operations_count,
            1
        );
        Ok(())
    }

    #[test]
    fn required_barriers_close_spool_and_revoke_the_entire_worker_generation() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let hub = open(tmp.path(), &db, &device, AuditConfig::default())?;
        let mut event = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Read,
            42,
        )?;
        hub.start(event.clone(), AuditMode::Required)?;
        assert_eq!(hub.status()?.pending_operations_count, 1);
        event.event_id = AuditId::random()?;
        event.result = AuditResult::Succeeded;
        event.output_bytes = Some(3);
        hub.finish(event, AuditMode::Required, None)?;
        hub.flush()?;
        let status = hub.status()?;
        assert_eq!(status.last_durable_event_sequence, 2);
        assert_eq!(status.pending_operations_count, 0);
        let objects = hub.pending(1)?;
        let mut chain = AuditChain::new(VaultId([3; 16]), device.device_id(), 8)?;
        assert_eq!(chain.accept(&objects[0].1, &[5; 32])?.events.len(), 2);
        hub.shutdown()?;
        assert!(!hub.is_live());
        assert!(
            hub.start(
                AuditEvent::started(
                    AuditActor::local(device.device_id()),
                    AuditOperation::Read,
                    42
                )?,
                AuditMode::Required
            )
            .is_err()
        );
        Ok(())
    }
    #[test]
    fn timed_out_vec_return_never_claims_late_plaintext_handoff() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let hub = open(tmp.path(), &db, &device, AuditConfig::default())?;
        let mut event = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Read,
            42,
        )?;
        hub.start(event.clone(), AuditMode::Required)?;
        event.event_id = AuditId::random()?;
        event.event_kind = AuditEventKind::OperationFinished;
        event.result = AuditResult::Succeeded;
        event.output_bytes = Some(27);
        let held = db
            .db
            .begin_write()
            .map_err(|_| crate::core::Error::Aborted)?;
        assert!(matches!(
            hub.finish_vec(event, AuditMode::Required, 30, 27),
            Err(crate::core::Error::AuditUnavailable(_))
        ));
        drop(held);
        hub.flush()?;
        let objects = hub.pending(128)?;
        let mut chain = AuditChain::new(VaultId([3; 16]), device.device_id(), 20)?;
        let mut events = Vec::new();
        for (_, bytes) in objects {
            events.extend(chain.accept(&bytes, &[5; 32])?.events);
        }
        assert_eq!(events.len(), 3);
        assert_eq!(events[1].event_kind, AuditEventKind::OperationFinished);
        assert_eq!(events[1].output_bytes, None);
        assert_eq!(
            events[1].delivery_state,
            super::super::AuditDeliveryState::Unknown
        );
        assert_eq!(events[2].event_kind, AuditEventKind::OperationProgress);
        assert_eq!(events[2].output_bytes, Some(0));
        assert_eq!(events[2].result, AuditResult::Failed);
        assert!(events.iter().all(|e| e.output_bytes.is_none_or(|n| n == 0)));
        assert_eq!(hub.status()?.pending_operations_count, 0);
        assert_eq!(hub.status()?.queued_length_bytes, 0);
        hub.shutdown()?;
        Ok(())
    }
    #[test]
    fn a_failed_required_completion_does_not_stop_best_effort_admissions() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let hub = open(tmp.path(), &db, &device, AuditConfig::default())?;
        let mut first = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Read,
            42,
        )?;
        hub.start(first.clone(), AuditMode::Required)?;
        first.event_id = AuditId::random()?;
        let held = db
            .db
            .begin_write()
            .map_err(|_| crate::core::Error::Aborted)?;
        assert!(
            hub.finish_with_timeout(first, AuditMode::Required, None, 20)
                .is_err()
        );
        let mut next = AuditEvent::started(
            AuditActor::local(device.device_id()),
            AuditOperation::Read,
            42,
        )?;
        let began = Instant::now();
        hub.start(next.clone(), AuditMode::BestEffort)?;
        next.event_id = AuditId::random()?;
        hub.finish(next, AuditMode::BestEffort, None)?;
        assert!(began.elapsed() < Duration::from_millis(100));
        assert!(
            hub.start(
                AuditEvent::started(
                    AuditActor::local(device.device_id()),
                    AuditOperation::Read,
                    42
                )?,
                AuditMode::Required
            )
            .is_err()
        );
        drop(held);
        hub.flush()?;
        assert!(!hub.status()?.required_available);
        assert!(hub.status()?.accepting);
        hub.shutdown()?;
        Ok(())
    }
    #[test]
    fn bounded_queue_reports_best_effort_gap_and_required_timeout_has_no_business_access()
    -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let config = AuditConfig {
            queue_max_bytes: 16384,
            flush_timeout_ms: 100,
            ..AuditConfig::default()
        };
        let context = |stage: &str, error: crate::core::Error| {
            crate::core::Error::Corrupted(format!("Queue fixture {stage}: {error}"))
        };
        let hub = open(
            tmp.path(),
            &db,
            &device,
            AuditConfig {
                flush_timeout_ms: AuditConfig::default().flush_timeout_ms,
                ..config.clone()
            },
        )
        .map_err(|error| context("startup", error))?;
        hub.set_config(config.clone());
        let held = db
            .db
            .begin_write()
            .map_err(|_| crate::core::Error::Aborted)?;
        let template = || {
            AuditEvent::started(
                AuditActor::local(device.device_id()),
                AuditOperation::Read,
                42,
            )
        };
        let before = Instant::now();
        assert!(hub.start(template()?, AuditMode::Required).is_err());
        for _ in 0..100 {
            hub.start(template()?, AuditMode::BestEffort)?;
        }
        assert!(before.elapsed() < Duration::from_secs(1));
        assert!(hub.state.queued.load(Ordering::Relaxed) <= config.queue_max_bytes);
        assert!(hub.state.lost.load(Ordering::Relaxed) > 0);
        // These starts have no caller left to submit a completion. Check the
        // queue loss first, since abandoning an attempt also records a loss.
        for _ in 0..100 {
            hub.abandon_attempt(AuditMode::BestEffort);
        }
        drop(held);
        // A timed-out start may persist later, but has never admitted business work.
        // Order a barrier after the queued requests, then recover unfinished attempts.
        let (reply, drained) = mpsc::channel();
        hub.enqueue_with_wait(Request::Flush(reply), 256, true, Duration::from_secs(5))?;
        drained
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| crate::core::Error::Aborted)??;
        hub.shutdown()
            .map_err(|error| context("shutdown before reopen", error))?;
        drop(hub);
        let reopened = open(tmp.path(), &db, &device, AuditConfig::default())
            .map_err(|error| context("reopen", error))?;
        let objects = reopened
            .pending(128)
            .map_err(|error| context("pending", error))?;
        let mut chain = AuditChain::new(VaultId([3; 16]), device.device_id(), 10000)?;
        let mut gaps = 0;
        let mut recovered = 0;
        for (_, bytes) in objects {
            for event in chain.accept(&bytes, &[5; 32])?.events {
                if event.event_kind == AuditEventKind::Gap {
                    gaps += 1;
                }
                if event.event_kind == AuditEventKind::OperationRecovered {
                    recovered += 1;
                    assert_eq!(event.output_bytes, None);
                }
            }
        }
        assert!(gaps > 0);
        assert!(recovered > 0);
        reopened
            .shutdown()
            .map_err(|error| context("shutdown", error))?;
        Ok(())
    }
    #[test]
    fn one_core_owner_still_fences_independent_audit_workers_until_shutdown() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let first = open(tmp.path(), &db, &device, AuditConfig::default())?;
        let before = Instant::now();
        assert!(open(tmp.path(), &db, &device, AuditConfig::default()).is_err());
        assert!(before.elapsed() < Duration::from_secs(1));
        first.shutdown()?;
        drop(first);
        let second = open(tmp.path(), &db, &device, AuditConfig::default())?;
        second.shutdown()?;
        Ok(())
    }
    #[test]
    fn startup_timeout_revokes_keys_and_old_worker_lease_prevents_a_second_writer() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let db = MetadataStore::create(tmp.path().join("metadata.redb"))?;
        let device = DeviceKey::from_seed(&[1; 32])?;
        let held = db
            .db
            .begin_write()
            .map_err(|_| crate::core::Error::Aborted)?;
        let config = AuditConfig {
            flush_timeout_ms: 100,
            ..AuditConfig::default()
        };
        let before = Instant::now();
        assert!(open(tmp.path(), &db, &device, config.clone()).is_err());
        assert!(before.elapsed() < Duration::from_secs(1));
        assert!(open(tmp.path(), &db, &device, config).is_err());
        drop(held);
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            match open(tmp.path(), &db, &device, AuditConfig::default()) {
                Ok(hub) => {
                    hub.shutdown()?;
                    break;
                }
                Err(_) if Instant::now() < until => std::thread::sleep(Duration::from_millis(1)),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}
