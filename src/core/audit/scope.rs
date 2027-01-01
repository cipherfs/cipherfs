//! Logical operations, exact observations and transaction hooks. No path resolution here.
use super::{
    AuditCommitReceipt, AuditCommitState, AuditConfig, AuditCountAccuracy, AuditDeliveryState,
    AuditErrorCode, AuditEvent, AuditEventKind, AuditId, AuditMode, AuditOperation,
    AuditOperationLayer, AuditPurpose, AuditResult, context, hub::AuditHub, persistence,
};
use crate::core::storage::metadata_store::{Table, TxRead, WriteTx};
use crate::core::wire::metadata_generated as pb;
use crate::core::{Error, FileId, Result, VersionId};
use std::{
    cell::{Cell, RefCell},
    marker::PhantomData,
    rc::Rc,
    sync::{Arc, Mutex, Weak},
    time::Instant,
};

#[derive(Clone, Copy)]
pub(in crate::core) struct AuditFact {
    pub(in crate::core) file: Option<FileId>,
    pub(in crate::core) version: Option<VersionId>,
    pub(in crate::core) size: Option<u64>,
    pub(in crate::core) local_only: Option<bool>,
    pub(in crate::core) content: bool,
}
type MoveParents = (Option<FileId>, Option<FileId>);
pub(in crate::core) struct SpanState {
    pub(in crate::core) hub: Weak<AuditHub>,
    pub(in crate::core) database_identity: usize,
    config: AuditConfig,
    mode: AuditMode,
    parent: Option<Weak<SpanState>>,
    event: Mutex<AuditEvent>,
    receipt: Mutex<Option<AuditCommitReceipt>>,
    move_scopes: Mutex<std::collections::BTreeMap<FileId, MoveParents>>,
    move_scopes_overflow: std::sync::atomic::AtomicBool,
    commit_facts_incomplete: std::sync::atomic::AtomicBool,
    commit_attempt_unknown: std::sync::atomic::AtomicBool,
    began: Instant,
    // A mount callback is one user-visible operation: its Core calls record
    // their observations and commit facts on it instead of their own events.
    absorbs_core: bool,
    // Best-effort intent not yet handed to the writer. A commit fact, failure
    // or ordinary finish starts it; a plain success may become a summary.
    deferred: std::sync::atomic::AtomicBool,
    // Absorbed Core mutations currently running under this attempt.
    absorbed_mutations: std::sync::atomic::AtomicU32,
}
/// Admission choices for one attempt, chosen by a trusted adapter.
#[derive(Clone, Copy, Default)]
pub(in crate::core) struct ScopeOptions {
    /// Nested Core calls record on this attempt rather than as child operations.
    pub(in crate::core) absorbs_core: bool,
    /// In best-effort mode, emit nothing before a commit, failure or explicit finish.
    pub(in crate::core) deferred: bool,
}
impl SpanState {
    fn hub(&self) -> Result<Arc<AuditHub>> {
        self.hub.upgrade().ok_or(Error::Sealed)
    }
    fn event(&self) -> AuditEvent {
        self.event.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
    fn receipt(&self) -> Option<AuditCommitReceipt> {
        self.receipt
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}
thread_local! {static SPANS:RefCell<Vec<Arc<SpanState>>>=const{RefCell::new(Vec::new())};}
thread_local! { static LOST: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) }; }
pub(in crate::core) fn captured_loss() -> Option<usize> {
    LOST.with(|s| s.borrow().last().copied())
}
pub(in crate::core) fn with_loss_snapshot<T>(
    database: Option<usize>,
    work: impl FnOnce() -> T,
) -> T {
    struct Saved(Vec<usize>);
    impl Drop for Saved {
        fn drop(&mut self) {
            LOST.with(|s| *s.borrow_mut() = std::mem::take(&mut self.0));
        }
    }
    let saved = Saved(LOST.with(|s| std::mem::take(&mut *s.borrow_mut())));
    if let Some(id) = database {
        LOST.with(|s| s.borrow_mut().push(id));
    }
    let result = work();
    drop(saved);
    result
}
thread_local! {static CALLBACK:Cell<bool>=const{Cell::new(false)};}
pub(in crate::core) fn callback() -> bool {
    CALLBACK.with(Cell::get)
}
struct CallbackFlag(bool);
impl Drop for CallbackFlag {
    fn drop(&mut self) {
        CALLBACK.with(|c| c.set(self.0));
    }
}
pub(in crate::core) fn with_callback_flag<T>(value: bool, work: impl FnOnce() -> T) -> T {
    let old = CallbackFlag(CALLBACK.with(|c| c.replace(value)));
    let result = work();
    drop(old);
    result
}
/// Treat caller callbacks as independent operations while preserving the parent attempt.
pub(in crate::core) fn reentrant<T>(work: impl FnOnce() -> T) -> T {
    with_callback_flag(true, work)
}

pub(in crate::core) fn captured() -> Option<Arc<SpanState>> {
    SPANS.with(|s| s.borrow().last().cloned())
}
struct Entered {
    _not_send: PhantomData<Rc<()>>,
}
impl Drop for Entered {
    fn drop(&mut self) {
        SPANS.with(|s| {
            s.borrow_mut().pop();
        });
    }
}
pub(in crate::core) fn with_captured<T>(
    span: Option<Arc<SpanState>>,
    work: impl FnOnce() -> T,
) -> T {
    if let Some(span) = span {
        SPANS.with(|s| s.borrow_mut().push(span));
        let guard = Entered {
            _not_send: PhantomData,
        };
        let result = work();
        drop(guard);
        result
    } else {
        work()
    }
}
/// Restore an exact worker snapshot, including absence of an ambient operation.
pub(in crate::core) fn with_snapshot<T>(
    span: Option<Arc<SpanState>>,
    work: impl FnOnce() -> T,
) -> T {
    struct Saved(Vec<Arc<SpanState>>);
    impl Drop for Saved {
        fn drop(&mut self) {
            SPANS.with(|s| *s.borrow_mut() = std::mem::take(&mut self.0));
        }
    }
    let saved = Saved(SPANS.with(|s| std::mem::take(&mut *s.borrow_mut())));
    let result = with_captured(span, work);
    drop(saved);
    result
}
pub(in crate::core) fn active_for(database_identity: usize) -> Option<Arc<SpanState>> {
    captured().filter(|s| s.database_identity == database_identity)
}
/// Transaction facts consume a finite observation budget before serialization.
pub(in crate::core) fn collect_fact(
    database_identity: usize,
    facts: &mut Vec<AuditFact>,
    fact: AuditFact,
) -> Result<()> {
    let Some(state) = active_for(database_identity) else {
        return Ok(());
    };
    if summarizes_commits(&state) {
        // A maintenance attempt keeps only enough facts to tell one target from
        // a mixed-file summary; its volume never consumes the observation budget.
        if facts.is_empty() || (facts.len() == 1 && facts[0].file != fact.file) {
            facts.push(fact);
        }
        return Ok(());
    }
    let maximum = (state.config.queue_max_bytes / 256).clamp(1, 4096) as usize;
    if facts.len() < maximum {
        facts.push(fact);
    } else if state.mode == AuditMode::Required {
        return Err(persistence::unavailable(
            Some(state.event().operation_id),
            state.receipt(),
        ));
    } else {
        state
            .commit_facts_incomplete
            .store(true, std::sync::atomic::Ordering::Release);
        clear_targets();
        if let Ok(hub) = state.hub() {
            hub.note_loss();
        }
    }
    Ok(())
}
/// One attempt, with a unique finish. Drop preserves cancellation intent.
pub(in crate::core) struct AuditScope {
    state: Option<Arc<SpanState>>,
    finished: bool,
    off_database: Option<usize>,
    startup_lost: bool,
    // An absorbed mutating Core call marks its callback attempt while it runs.
    absorbed: Option<Arc<SpanState>>,
}
/// The live mount-callback attempt that absorbs a Core call on this thread.
pub(in crate::core) fn absorbing_parent(database_identity: usize) -> Option<Arc<SpanState>> {
    if callback() {
        return None;
    }
    captured().filter(|s| s.absorbs_core && s.database_identity == database_identity)
}
impl AuditScope {
    pub(in crate::core) fn is_enabled(&self) -> bool {
        self.state.is_some()
    }
    pub(in crate::core) fn disabled() -> Self {
        Self {
            state: None,
            finished: true,
            off_database: None,
            startup_lost: false,
            absorbed: None,
        }
    }
    /// A Core call inside a mount callback; the callback attempt records it.
    pub(in crate::core) fn absorbed(parent: Arc<SpanState>, operation: AuditOperation) -> Self {
        Self {
            state: None,
            finished: true,
            off_database: None,
            startup_lost: false,
            absorbed: mutating(operation).then_some(parent),
        }
    }
    pub(in crate::core) fn off(database_identity: usize) -> Self {
        Self {
            state: None,
            finished: true,
            off_database: Some(database_identity),
            startup_lost: false,
            absorbed: None,
        }
    }
    pub(in crate::core) fn startup_lost(database_identity: usize) -> Self {
        Self {
            state: None,
            finished: true,
            off_database: Some(database_identity),
            startup_lost: true,
            absorbed: None,
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(in crate::core) fn begin(
        hub: Arc<AuditHub>,
        database_identity: usize,
        device: crate::core::DeviceId,
        config: AuditConfig,
        mode: AuditMode,
        operation: AuditOperation,
        layer: AuditOperationLayer,
        now_ms: u64,
    ) -> Result<Self> {
        Self::begin_with(
            hub,
            database_identity,
            device,
            config,
            mode,
            operation,
            layer,
            now_ms,
            ScopeOptions::default(),
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub(in crate::core) fn begin_with(
        hub: Arc<AuditHub>,
        database_identity: usize,
        device: crate::core::DeviceId,
        config: AuditConfig,
        mode: AuditMode,
        operation: AuditOperation,
        layer: AuditOperationLayer,
        now_ms: u64,
        options: ScopeOptions,
    ) -> Result<Self> {
        let began = Instant::now();
        // Forced management operations retain their own durable barriers even
        // when invoked inside an absorbing frontend attempt.
        if layer == AuditOperationLayer::Core
            && !matches!(
                operation,
                AuditOperation::AuditControl | AuditOperation::AuditQuery
            )
        {
            if let Some(parent) = absorbing_parent(database_identity) {
                return Ok(Self::absorbed(parent, operation));
            }
        }
        let parent = captured().filter(|s| {
            s.database_identity == database_identity && s.hub.upgrade().is_some_and(|h| h.is_live())
        });
        if !callback()
            && parent.as_ref().is_some_and(|s| {
                matches!(
                    s.event().operation_layer,
                    AuditOperationLayer::Core | AuditOperationLayer::Maintenance
                ) && layer == AuditOperationLayer::Core
            })
        {
            return Ok(Self::disabled());
        }
        let ctx = context::current();
        let mut event = AuditEvent::started(ctx.actor(device), operation, now_ms)?;
        event.operation_layer = layer;
        event.purpose = match operation {
            AuditOperation::AuditQuery
            | AuditOperation::AuditControl
            | AuditOperation::AuditCleanup => AuditPurpose::AuditManagement,
            AuditOperation::Prefetch => AuditPurpose::CacheFill,
            AuditOperation::SyncImport | AuditOperation::SyncPublish => AuditPurpose::Replication,
            _ => AuditPurpose::Application,
        };
        event.parent_operation_id = parent.as_ref().map(|s| s.event().operation_id);
        if matches!(
            ctx.entry,
            super::AuditEntryPoint::Background | super::AuditEntryPoint::DaemonBackground
        ) {
            event.purpose = match operation {
                AuditOperation::Prefetch => AuditPurpose::CacheFill,
                AuditOperation::SyncImport | AuditOperation::SyncPublish => {
                    AuditPurpose::Replication
                }
                _ => AuditPurpose::Maintenance,
            };
            event.operation_layer = AuditOperationLayer::Maintenance;
        }
        // Required intent is always durable before access; Seal drains its own records.
        let deferred =
            options.deferred && mode == AuditMode::BestEffort && operation != AuditOperation::Seal;
        if !deferred {
            #[cfg(test)]
            if operation == AuditOperation::Write {
                super::fault::stop("before_start");
            }
            hub.start(event.clone(), mode)?;
            #[cfg(test)]
            if operation == AuditOperation::Write {
                super::fault::stop("after_start");
            }
        }
        Ok(Self {
            state: Some(Arc::new(SpanState {
                hub: Arc::downgrade(&hub),
                database_identity,
                config,
                mode,
                event: Mutex::new(event),
                receipt: Mutex::new(None),
                move_scopes: Mutex::new(std::collections::BTreeMap::new()),
                move_scopes_overflow: std::sync::atomic::AtomicBool::new(false),
                commit_facts_incomplete: std::sync::atomic::AtomicBool::new(false),
                commit_attempt_unknown: std::sync::atomic::AtomicBool::new(false),
                began,
                parent: parent.map(|p| Arc::downgrade(&p)),
                absorbs_core: options.absorbs_core,
                deferred: std::sync::atomic::AtomicBool::new(deferred),
                absorbed_mutations: std::sync::atomic::AtomicU32::new(0),
            })),
            finished: false,
            off_database: None,
            startup_lost: false,
            absorbed: None,
        })
    }
    pub(in crate::core) fn control_boundary(&self) -> (u64, u64) {
        use prost::Message;
        let mut current = self.state.clone();
        let mut count = 0u64;
        let mut budget = 256u64;
        while let Some(state) = current {
            if count > 0 && state.event().operation_layer != AuditOperationLayer::Frontend {
                return (0, budget);
            }
            count += 1;
            budget = budget.max(state.event().to_proto().encoded_len() as u64 + 256);
            current = state.parent.as_ref().and_then(Weak::upgrade);
        }
        (count, budget)
    }
    pub(in crate::core) fn boundary(&self, completion: &super::AuditCompletion) {
        if let Some(state) = &self.state {
            let mut event = state.event.lock().unwrap_or_else(|p| p.into_inner());
            event.input_bytes = completion.input_bytes;
            event.output_bytes = completion.output_bytes;
            event.result_count = completion.result_count;
            event.count_accuracy = completion.count_accuracy;
        }
    }
    pub(in crate::core) fn begin_delivery(
        &mut self,
        mut completion: super::AuditCompletion,
    ) -> Result<AuditDelivery> {
        completion.output_bytes = None;
        completion.result_count = None;
        completion.count_accuracy = AuditCountAccuracy::Unknown;
        completion.delivery_state = AuditDeliveryState::Unknown;
        self.finish_boundary(completion)?;
        Ok(AuditDelivery {
            state: self.state.clone(),
            completion,
            finished: false,
        })
    }
    pub(in crate::core) fn finish_boundary(
        &mut self,
        completion: super::AuditCompletion,
    ) -> Result<()> {
        self.boundary(&completion);
        self.finished = true;
        let Some(state) = self.state.as_ref() else {
            return Ok(());
        };
        let hub = state.hub().map_err(|_| {
            persistence::unavailable(Some(state.event().operation_id), state.receipt())
        })?;
        ensure_started(state, &hub);
        let mut event = self.finished_event(&Ok(())).map_err(|error| {
            hub.abandon_attempt(state.mode);
            error
        })?;
        event.result = completion.result;
        event.error_code = completion.error_code;
        event.delivery_state = completion.delivery_state;
        if completion.result == AuditResult::Cancelled {
            event.commit_state = AuditCommitState::Unknown;
        }
        hub.finish_with_timeout(
            event,
            state.mode,
            state.receipt(),
            state.config.flush_timeout_ms,
        )
    }
    /// A successful best-effort attempt that never started and committed nothing
    /// becomes a completed observation for an adapter summary; nothing is emitted.
    pub(in crate::core) fn park(
        &mut self,
        completion: &super::AuditCompletion,
    ) -> Option<(AuditEvent, Weak<AuditHub>, Instant)> {
        let state = self.state.as_ref()?;
        if completion.result != AuditResult::Succeeded
            || state.receipt().is_some()
            || state
                .commit_attempt_unknown
                .load(std::sync::atomic::Ordering::Acquire)
            || !state
                .deferred
                .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            return None;
        }
        self.boundary(completion);
        self.finished = true;
        let mut event = state.event();
        event.event_kind = AuditEventKind::OperationFinished;
        event.result = AuditResult::Succeeded;
        event.error_code = None;
        event.commit_state = AuditCommitState::None;
        event.delivery_state = completion.delivery_state;
        Some((event, state.hub.clone(), state.began))
    }
    pub(in crate::core) fn cancel_unpublished(&mut self) {
        self.cancel(true);
    }
    fn cancel(&mut self, unpublished: bool) {
        if self.finished {
            return;
        }
        self.finished = true;
        let Some(state) = self.state.as_ref() else {
            return;
        };
        let Ok(hub) = state.hub() else {
            return;
        };
        ensure_started(state, &hub);
        let mut event = state.event();
        receipt_target(state, &mut event);
        let Ok(id) = AuditId::random() else {
            hub.abandon_attempt(state.mode);
            return;
        };
        event.event_id = id;
        event.event_kind = AuditEventKind::OperationFinished;
        event.result = AuditResult::Cancelled;
        event.error_code = Some(AuditErrorCode::Cancelled);
        event.delivery_state = AuditDeliveryState::Unknown;
        event.recorded_at_epoch_ms = hub.now_ms();
        event.duration_ms = u64::try_from(state.began.elapsed().as_millis()).unwrap_or(u64::MAX);
        let receipt = state.receipt();
        event.commit_state = if state
            .commit_attempt_unknown
            .load(std::sync::atomic::Ordering::Acquire)
        {
            AuditCommitState::Unknown
        } else if receipt.is_some() {
            AuditCommitState::Committed
        } else if unpublished {
            AuditCommitState::None
        } else {
            AuditCommitState::Unknown
        };
        hub.cancel(event, state.mode, receipt);
    }
    pub(in crate::core) fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        struct Mutation<'a>(&'a SpanState);
        impl Drop for Mutation<'_> {
            fn drop(&mut self) {
                self.0
                    .absorbed_mutations
                    .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            }
        }
        let _mutation = self.absorbed.as_deref().map(|parent| {
            parent
                .absorbed_mutations
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            Mutation(parent)
        });
        let suppress = self
            .off_database
            .is_some_and(|id| captured().is_some_and(|s| s.database_identity != id) || callback());
        let run = || {
            with_callback_flag(false, || {
                if suppress {
                    with_snapshot(None, work)
                } else {
                    with_captured(self.state.clone(), work)
                }
            })
        };
        if self.startup_lost {
            with_loss_snapshot(self.off_database, run)
        } else {
            run()
        }
    }
    pub(in crate::core) fn finish_vec(&mut self, result: &Result<Vec<u8>>) -> Result<()> {
        let Ok(bytes) = result else {
            return self.finish(result);
        };
        let Some(state) = self.state.as_ref() else {
            self.finished = true;
            return Ok(());
        };
        if let Ok(hub) = state.hub() {
            ensure_started(state, &hub);
        }
        // Build the ordinary finish without publishing it through the single-phase path.
        let event = self.finished_event(result)?;
        self.finished = true;
        let hub = state
            .hub()
            .map_err(|_| persistence::unavailable(Some(event.operation_id), None))?;
        hub.finish_vec(
            event,
            state.mode,
            state.config.flush_timeout_ms,
            bytes.len() as u64,
        )
    }
    fn finished_event<T>(&self, result: &Result<T>) -> Result<AuditEvent> {
        let state = self.state.as_ref().ok_or(Error::Aborted)?;
        let hub = state.hub().map_err(|_| {
            persistence::unavailable(Some(state.event().operation_id), state.receipt())
        })?;
        let mut event = state.event();
        event.event_id = AuditId::random()
            .map_err(|_| persistence::unavailable(Some(event.operation_id), state.receipt()))?;
        event.event_kind = AuditEventKind::OperationFinished;
        event.recorded_at_epoch_ms = hub.now_ms();
        event.duration_ms = u64::try_from(state.began.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (outcome, error) = match result {
            Ok(_) => (AuditResult::Succeeded, None),
            Err(error) => classify(error),
        };
        event.result = outcome;
        event.error_code = error;
        receipt_target(state, &mut event);
        event.commit_state = if state
            .commit_attempt_unknown
            .load(std::sync::atomic::Ordering::Acquire)
        {
            AuditCommitState::Unknown
        } else if state.receipt().is_some() {
            AuditCommitState::Committed
        } else {
            AuditCommitState::None
        };
        event.delivery_state = if result.is_ok() {
            AuditDeliveryState::Completed
        } else if event.output_bytes.is_some_and(|n| n > 0) {
            AuditDeliveryState::Failed
        } else {
            AuditDeliveryState::NotStarted
        };
        Ok(event)
    }
    pub(in crate::core) fn finish<T>(&mut self, result: &Result<T>) -> Result<()> {
        self.finished = true;
        let Some(state) = self.state.as_ref() else {
            return Ok(());
        };
        let hub = state.hub().map_err(|_| {
            persistence::unavailable(Some(state.event().operation_id), state.receipt())
        })?;
        ensure_started(state, &hub);
        let event = self.finished_event(result).map_err(|error| {
            hub.abandon_attempt(state.mode);
            error
        })?;
        propagate_receipt(state);
        let receipt = state.receipt();
        hub.finish_with_timeout(event, state.mode, receipt, state.config.flush_timeout_ms)
    }
}
impl Drop for AuditScope {
    fn drop(&mut self) {
        self.cancel(false);
    }
}

/// A bounded delivery observation after the durable response-header boundary.
/// It owns no pending business operation, database lease, transport permit or key.
/// Seal may leave its already durable completion explicitly delivery-unknown.
pub struct AuditDelivery {
    state: Option<Arc<SpanState>>,
    completion: super::AuditCompletion,
    finished: bool,
}
impl AuditDelivery {
    /// Retain actual handoff prefixes for a nonblocking cancellation record on Drop.
    pub fn observe(&mut self, completion: super::AuditCompletion) {
        self.completion = completion;
    }
    /// Persist the final observed handoff on a blocking worker, independently of Core facts.
    pub fn finish(mut self, completion: super::AuditCompletion) -> Result<()> {
        self.completion = completion;
        self.finished = true;
        self.publish(false, false)
    }
    /// Record an already-final decision to hand data to a synchronous transport.
    /// No persistence wait follows that decision; failure remains visible as an
    /// unknown delivery plus loss/degraded status and fences required entries.
    pub fn handed_off(mut self, completion: super::AuditCompletion) {
        self.completion = completion;
        self.finished = true;
        let _ = self.publish(false, true);
    }
    fn publish(&self, cancel: bool, nonblocking: bool) -> Result<()> {
        let Some(state) = &self.state else {
            return Ok(());
        };
        let Ok(hub) = state.hub() else {
            return Ok(());
        };
        // The header boundary was durably marked unknown before seal. A revoked
        // generation cannot append a fabricated later completion.
        if !hub.is_live() {
            return Ok(());
        }
        let mut event = state.event();
        event.event_id = AuditId::random().map_err(|_| {
            hub.note_loss();
            if state.mode == AuditMode::Required {
                hub.block_required();
            }
            persistence::unavailable(Some(event.operation_id), state.receipt())
        })?;
        event.event_kind = AuditEventKind::OperationProgress;
        receipt_target(state, &mut event);
        event.recorded_at_epoch_ms = hub.now_ms();
        event.duration_ms = u64::try_from(state.began.elapsed().as_millis()).unwrap_or(u64::MAX);
        let c = self.completion;
        event.result = if cancel {
            AuditResult::Cancelled
        } else {
            c.result
        };
        event.error_code = if cancel {
            Some(AuditErrorCode::Cancelled)
        } else {
            c.error_code
        };
        event.delivery_state = if cancel {
            AuditDeliveryState::Unknown
        } else {
            c.delivery_state
        };
        event.input_bytes = c.input_bytes;
        event.output_bytes = c.output_bytes;
        event.result_count = c.result_count;
        event.count_accuracy = c.count_accuracy;
        event.commit_state = if state.receipt().is_some() {
            AuditCommitState::Committed
        } else if cancel {
            AuditCommitState::Unknown
        } else {
            AuditCommitState::None
        };
        hub.delivery(
            event,
            if cancel || nonblocking {
                AuditMode::BestEffort
            } else {
                state.mode
            },
            state.receipt(),
            state.config.flush_timeout_ms,
            state.mode == AuditMode::Required,
        )
    }
}
impl Drop for AuditDelivery {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.publish(true, true);
        }
    }
}
/// Hand a deferred best-effort intent to the writer before its first durable fact.
/// The writer's start is idempotent with a start written in a business transaction.
fn ensure_started(state: &SpanState, hub: &AuditHub) {
    if state
        .deferred
        .swap(false, std::sync::atomic::Ordering::AcqRel)
        && hub.start(state.event(), state.mode).is_err()
    {
        // The loss is counted; keep the later finish balanced with admission.
        hub.readmit_attempt();
    }
}
/// The captured attempt found work: record its deferred intent before that work.
/// An attempt that already started, or runs another operation, is unchanged.
pub(in crate::core) fn work_found(operation: AuditOperation) {
    if let Some(state) = captured().filter(|s| s.event().operation == operation)
        && let Ok(hub) = state.hub()
    {
        ensure_started(&state, &hub);
    }
}
fn receipt_target(state: &SpanState, event: &mut AuditEvent) {
    if multiple_move_targets(state)
        || state
            .commit_facts_incomplete
            .load(std::sync::atomic::Ordering::Acquire)
    {
        event.file_id = None;
        event.version_id = None;
        event.version_size_bytes = None;
        return;
    }
    if event.operation_layer == AuditOperationLayer::Frontend {
        if let Some(receipt) = state.receipt() {
            if event.file_id != receipt.file_id || event.version_id != receipt.version_id {
                event.version_size_bytes = None;
            }
            event.file_id = receipt.file_id;
            event.version_id = receipt.version_id;
        }
    }
}
fn propagate_receipt(state: &SpanState) {
    let Some(receipt) = state.receipt() else {
        return;
    };
    let mut parent = state.parent.as_ref().and_then(Weak::upgrade);
    while let Some(p) = parent {
        if p.event().operation_layer == AuditOperationLayer::Frontend {
            let mut known = p.receipt.lock().unwrap_or_else(|v| v.into_inner());
            let mut next = receipt.clone();
            next.commit_count = next
                .commit_count
                .saturating_add(known.as_ref().map_or(0, |r| r.commit_count));
            if known.as_ref().is_some_and(|r| r.file_id != next.file_id) {
                next.file_id = None;
                next.version_id = None;
                next.local_only = None;
            }
            *known = Some(next);
        }
        parent = p.parent.as_ref().and_then(Weak::upgrade);
    }
}
fn classify(error: &Error) -> (AuditResult, Option<AuditErrorCode>) {
    use AuditErrorCode as C;
    let code = match error {
        Error::InvalidPassword | Error::PermissionDenied(_) => C::Unauthorized,
        Error::Sealed | Error::Locked(_) => C::Sealed,
        Error::NotFound(_) | Error::VersionNotFound(_) => C::NotFound,
        Error::InvalidConfig(_)
        | Error::InvalidPath(_)
        | Error::IsDirectory
        | Error::NotDirectory
        | Error::DirectoryNotEmpty
        | Error::Unsupported(_)
        | Error::UnsupportedFormat { .. } => C::InvalidInput,
        Error::Corrupted(_) | Error::ChecksumMismatch { .. } | Error::DecryptionError(_) => {
            C::Integrity
        }
        Error::AlreadyExists(_) | Error::ConflictError(_) => C::Conflict,
        Error::Aborted => C::Cancelled,
        Error::ContentUnavailable
        | Error::NetworkError(_)
        | Error::Timeout(_)
        | Error::Owned(_) => C::Unavailable,
        Error::Io(_) | Error::DatabaseError(_) | Error::StorageFull => C::Io,
        Error::AuditUnavailable(_) => C::AuditUnavailable,
        _ => C::Internal,
    };
    (
        match code {
            C::Unauthorized | C::Sealed => AuditResult::Denied,
            C::Cancelled => AuditResult::Cancelled,
            _ => AuditResult::Failed,
        },
        Some(code),
    )
}
/// Capture immutable identities at the actual lookup/read snapshot, never after completion.
pub(in crate::core) fn observe(
    file: Option<FileId>,
    version: Option<VersionId>,
    scope: Option<FileId>,
    size: Option<u64>,
) {
    if let Some(state) = captured() {
        let mut event = state.event.lock().unwrap_or_else(|p| p.into_inner());
        event.file_id = file;
        event.version_id = version;
        event.scope_file_id = scope;
        event.version_size_bytes = size;
        drop(event);
        let mut parent = state.parent.as_ref().and_then(Weak::upgrade);
        while let Some(p) = parent {
            let mut event = p.event.lock().unwrap_or_else(|v| v.into_inner());
            if event.operation_layer == AuditOperationLayer::Frontend
                && (file.is_some() || scope.is_some())
            {
                event.file_id = file;
                event.version_id = version;
                event.scope_file_id = scope;
                event.version_size_bytes = size;
            }
            drop(event);
            parent = p.parent.as_ref().and_then(Weak::upgrade);
        }
    }
}
pub(in crate::core) fn observes_move() -> bool {
    captured().is_some_and(|s| s.event().operation == AuditOperation::Move)
}
/// Per-file move observations are bounded and never placed in one event array.
pub(in crate::core) fn move_target(
    file: FileId,
    source: Option<FileId>,
    destination: Option<FileId>,
) -> Result<()> {
    let mut current = captured();
    let mut first = true;
    while let Some(state) = current {
        if first || state.event().operation_layer == AuditOperationLayer::Frontend {
            let mut scopes = state.move_scopes.lock().unwrap_or_else(|p| p.into_inner());
            let maximum = (state.config.queue_max_bytes / 256).clamp(1, 4096) as usize;
            if !scopes.contains_key(&file) && scopes.len() >= maximum {
                if state.mode == AuditMode::Required {
                    return Err(persistence::unavailable(
                        Some(state.event().operation_id),
                        state.receipt(),
                    ));
                }
                state
                    .move_scopes_overflow
                    .store(true, std::sync::atomic::Ordering::Release);
                if let Ok(hub) = state.hub() {
                    hub.note_loss();
                }
            } else {
                scopes.insert(file, (source, destination));
            }
            let common = scopes
                .values()
                .next()
                .copied()
                .filter(|first| scopes.values().all(|pair| pair == first));
            let mut event = state.event.lock().unwrap_or_else(|p| p.into_inner());
            let pair = if state
                .move_scopes_overflow
                .load(std::sync::atomic::Ordering::Acquire)
            {
                None
            } else {
                common
            };
            (event.source_scope_file_id, event.destination_scope_file_id) =
                pair.unwrap_or((None, None));
        }
        current = state.parent.as_ref().and_then(Weak::upgrade);
        first = false;
    }
    Ok(())
}
/// Daemon and embedded maintenance attempts (store exchanges, prefetch, recovery
/// claims) record one commit summary per attempt, not one event per business
/// transaction or file, so a round touching thousands of units stays bounded.
fn summarizes_commits(state: &SpanState) -> bool {
    state.event().operation_layer == AuditOperationLayer::Maintenance
}
fn multiple_move_targets(state: &SpanState) -> bool {
    state
        .move_scopes_overflow
        .load(std::sync::atomic::Ordering::Acquire)
        || state
            .move_scopes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
            > 1
}
/// Aggregate controls deliberately have no single file target, even after validation lookups.
pub(in crate::core) fn clear_targets() {
    let mut current = captured();
    let mut first = true;
    while let Some(state) = current {
        {
            let mut event = state.event.lock().unwrap_or_else(|p| p.into_inner());
            if first || event.operation_layer == AuditOperationLayer::Frontend {
                event.file_id = None;
                event.version_id = None;
                event.scope_file_id = None;
                event.version_size_bytes = None;
            }
        }
        current = state.parent.as_ref().and_then(Weak::upgrade);
        first = false;
    }
}
pub(in crate::core) fn scope(id: Option<FileId>) {
    if let Some(state) = captured() {
        state
            .event
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .scope_file_id = id;
    }
}
pub(in crate::core) fn handle(id: AuditId) {
    if let Some(state) = captured() {
        state
            .event
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .handle_id = Some(id);
    }
}
pub(in crate::core) fn output(bytes: u64, accuracy: AuditCountAccuracy) {
    // A mount callback reports the counts at its own reply boundary.
    if let Some(state) = captured().filter(|s| !s.absorbs_core) {
        let mut e = state.event.lock().unwrap_or_else(|p| p.into_inner());
        if matches!(e.operation, AuditOperation::Read | AuditOperation::Export) {
            e.output_bytes = Some(if e.operation == AuditOperation::Export {
                e.output_bytes.unwrap_or(0).saturating_add(bytes)
            } else {
                bytes
            });
            e.count_accuracy = accuracy;
        }
    }
}
pub(in crate::core) fn input(bytes: u64) {
    // A mount callback reports the counts at its own reply boundary.
    if let Some(state) = captured().filter(|s| !s.absorbs_core) {
        let mut e = state.event.lock().unwrap_or_else(|p| p.into_inner());
        if matches!(
            e.operation,
            AuditOperation::Write
                | AuditOperation::Append
                | AuditOperation::Truncate
                | AuditOperation::Open
        ) {
            e.input_bytes = Some(bytes);
            e.count_accuracy = AuditCountAccuracy::ExactAtBoundary;
        }
    }
}
pub(in crate::core) fn range(offset: u64, length: u64) {
    if let Some(state) = captured() {
        let mut e = state.event.lock().unwrap_or_else(|p| p.into_inner());
        e.requested_offset_bytes = Some(offset);
        e.requested_length_bytes = Some(length);
    }
}
pub(in crate::core) fn results(count: u64) {
    // A mount callback reports the counts at its own reply boundary.
    if let Some(state) = captured().filter(|s| !s.absorbs_core) {
        let mut e = state.event.lock().unwrap_or_else(|p| p.into_inner());
        e.result_count = Some(count);
        e.count_accuracy = AuditCountAccuracy::ExactAtBoundary;
    }
}
pub(in crate::core) fn mutating(operation: AuditOperation) -> bool {
    matches!(
        operation,
        AuditOperation::Open
            | AuditOperation::Write
            | AuditOperation::Append
            | AuditOperation::Truncate
            | AuditOperation::Attributes
            | AuditOperation::CreateDirectory
            | AuditOperation::Copy
            | AuditOperation::Move
            | AuditOperation::Delete
            | AuditOperation::Restore
            | AuditOperation::ResolveConflict
            | AuditOperation::Device
            | AuditOperation::Policy
            | AuditOperation::SyncImport
            | AuditOperation::SyncPublish
            | AuditOperation::Prefetch
            | AuditOperation::Retire
            | AuditOperation::Gc
            | AuditOperation::AuditControl
            | AuditOperation::AuditCleanup
    )
}
pub(in crate::core) struct CommitObservation {
    pub(in crate::core) state: Arc<SpanState>,
    receipt: AuditCommitReceipt,
    size: Option<u64>,
}
fn receipt_for(state: &SpanState, facts: &[AuditFact]) -> (AuditCommitReceipt, Option<u64>) {
    let previous = state.receipt();
    let event = state.event();
    let content = facts.iter().rev().find(|f| f.content);
    let created = facts
        .iter()
        .rev()
        .find(|f| f.local_only == Some(false) && f.version.is_some());
    let chosen = content.or(created);
    let mut receipt = if let Some(fact) = chosen {
        AuditCommitReceipt {
            file_id: fact.file,
            version_id: fact.version,
            local_only: fact.local_only,
            commit_count: 0,
        }
    } else if let Some(old) = previous.clone() {
        old
    } else {
        let last = facts.last();
        AuditCommitReceipt {
            file_id: last.and_then(|f| f.file).or(event.file_id),
            version_id: None,
            local_only: last.and_then(|f| f.local_only),
            commit_count: 0,
        }
    };
    let mut size = chosen.and_then(|f| f.size).or_else(|| {
        if previous.is_some() {
            event.version_size_bytes
        } else {
            None
        }
    });
    if multiple_move_targets(state)
        || state
            .commit_facts_incomplete
            .load(std::sync::atomic::Ordering::Acquire)
    {
        receipt.file_id = None;
        receipt.version_id = None;
        receipt.local_only = None;
        size = None;
    }
    receipt.commit_count = previous
        .as_ref()
        .map_or(0, |r| r.commit_count)
        .saturating_add(1);
    (receipt, size)
}
/// Stage the exact commit fact in the business transaction. Required failures roll it back.
pub(in crate::core) fn before_commit(
    tx: &WriteTx<'_>,
    database_identity: usize,
    dirty: bool,
    facts: &[AuditFact],
) -> Result<Option<CommitObservation>> {
    let Some(state) = active_for(database_identity).filter(|s| {
        dirty
            && (mutating(s.event().operation)
                || s.absorbed_mutations
                    .load(std::sync::atomic::Ordering::Acquire)
                    > 0)
    }) else {
        return Ok(None);
    };
    let hub = state.hub()?;
    if !hub.is_live() {
        return Err(Error::Sealed);
    }
    ensure_started(&state, &hub);
    let config = hub.current_config();
    let event = state.event();
    let (mut receipt, mut size) = receipt_for(&state, facts);
    let summary = summarizes_commits(&state);
    let previous = state.receipt();
    if summary
        && (facts.len() > 1
            || previous
                .as_ref()
                .is_some_and(|r| r.file_id != receipt.file_id))
    {
        receipt.file_id = None;
        receipt.version_id = None;
        receipt.local_only = None;
        size = None;
    }
    let persist: Result<()> = (|| {
        if summary && previous.is_some() {
            // The attempt's commit summary is already durable; this transaction
            // only advances the attempt's receipt (commit count and target).
            return persistence::set_receipt(tx, event.operation_id, &receipt, size);
        }
        if tx
            .get_sealed::<pb::LocalAuditPending>(
                Table::AuditCursor,
                &persistence::pending_key(event.operation_id),
            )?
            .is_none()
        {
            persistence::start(tx, &config, event.clone())?;
        }
        let facts = if summary {
            vec![AuditFact {
                file: receipt.file_id,
                version: receipt.version_id,
                size,
                local_only: receipt.local_only,
                content: false,
            }]
        } else if facts.is_empty() {
            vec![AuditFact {
                file: event.file_id,
                version: event.version_id,
                size: event.version_size_bytes,
                local_only: None,
                content: false,
            }]
        } else {
            facts.to_vec()
        };
        for (index, fact) in facts.into_iter().enumerate() {
            let mut event = event.clone();
            event.event_id = AuditId::random()?;
            event.file_id = fact.file;
            event.version_id = fact.version;
            event.version_size_bytes = fact.size;
            if let Some((source, destination)) = fact.file.and_then(|file| {
                state
                    .move_scopes
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(&file)
                    .copied()
            }) {
                event.source_scope_file_id = source;
                event.destination_scope_file_id = destination;
            }
            event.recorded_at_epoch_ms = hub.now_ms();
            event.duration_ms =
                u64::try_from(state.began.elapsed().as_millis()).unwrap_or(u64::MAX);
            if index == 0 {
                persistence::committed(tx, &config, event)?;
            } else {
                persistence::additional_committed(tx, &config, event)?;
            }
        }
        persistence::set_receipt(tx, event.operation_id, &receipt, size)?;
        Ok(())
    })();
    if persist.is_err() {
        if state.mode == AuditMode::BestEffort {
            hub.note_loss();
        } else {
            return Err(persistence::unavailable(
                Some(event.operation_id),
                state.receipt(),
            ));
        }
    }
    Ok(Some(CommitObservation {
        state,
        receipt,
        size,
    }))
}
pub(in crate::core) fn after_commit(observation: &CommitObservation) {
    let state = &observation.state;
    let event = state.event();
    *state.receipt.lock().unwrap_or_else(|p| p.into_inner()) = Some(observation.receipt.clone());
    observe(
        observation.receipt.file_id,
        observation.receipt.version_id,
        event.scope_file_id,
        observation.size,
    );
}
#[cfg(test)]
pub(in crate::core) fn fault_write(state: &Arc<SpanState>, stage: &str) {
    if state.event().operation == AuditOperation::Write {
        super::fault::stop(stage);
    }
}
pub(in crate::core) fn uncertain_commit(state: &Arc<SpanState>) {
    state
        .commit_attempt_unknown
        .store(true, std::sync::atomic::Ordering::Release);
}

/// Counts the prefix actually accepted by a writer, including short writes before Err.
pub(in crate::core) struct CountingWriter<W> {
    inner: W,
    written: u64,
}
impl<W> CountingWriter<W> {
    pub(in crate::core) fn new(inner: W) -> Self {
        Self { inner, written: 0 }
    }
    pub(in crate::core) fn written(&self) -> u64 {
        self.written
    }
}
impl<W: std::io::Write> std::io::Write for CountingWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let count = reentrant(|| self.inner.write(bytes))?;
        self.written = self.written.saturating_add(count as u64);
        Ok(count)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        reentrant(|| self.inner.flush())
    }
}
/// Reads measure accepted plaintext once, including content-analysis lookahead.
pub(in crate::core) struct CountingReader<R> {
    inner: R,
    read: u64,
}
impl<R> CountingReader<R> {
    pub(in crate::core) fn new(inner: R) -> Self {
        Self { inner, read: 0 }
    }
}
impl<R: std::io::Read> std::io::Read for CountingReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let count = reentrant(|| self.inner.read(bytes))?;
        self.read = self.read.saturating_add(count as u64);
        input(self.read);
        Ok(count)
    }
}
