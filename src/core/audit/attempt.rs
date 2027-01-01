//! Trusted adapters report their own boundary without copying file-access rules.
use super::{scope::AuditScope, *};
/// Finite delivery observations, independent of a Core child's business commitment.
#[derive(Clone, Copy)]
pub struct AuditCompletion {
    /// Observed adapter outcome.
    pub result: AuditResult,
    /// Fixed failure category, with no provider text.
    pub error_code: Option<AuditErrorCode>,
    /// Actual delivery boundary, never proof of consumption.
    pub delivery_state: AuditDeliveryState,
    /// Plaintext accepted by this layer when observable.
    pub input_bytes: Option<u64>,
    /// Plaintext handed off by this layer when observable.
    pub output_bytes: Option<u64>,
    /// Items handed off by this layer when observable.
    pub result_count: Option<u64>,
    /// Precision of reported byte/item counts.
    pub count_accuracy: AuditCountAccuracy,
}
/// One admitted frontend attempt. Drop records cancellation without blocking.
/// It retains no metadata database handle and cannot revive a sealed generation.
pub struct AuditAttempt {
    scope: AuditScope,
    context: CapturedAuditContext,
    coalesce: Option<(super::AuditCoalescer, u64)>,
    maintenance_poll: bool,
}
impl AuditAttempt {
    pub(in crate::core) fn new(scope: AuditScope) -> Self {
        let context = scope.run(CapturedAuditContext::capture);
        Self {
            scope,
            context,
            coalesce: None,
            maintenance_poll: false,
        }
    }
    pub(in crate::core) fn coalesced(
        mut self,
        coalescer: super::AuditCoalescer,
        handle: u64,
    ) -> Self {
        self.coalesce = Some((coalescer, handle));
        self
    }
    pub(in crate::core) fn maintenance_poll(mut self) -> Self {
        self.maintenance_poll = true;
        self
    }
    /// A successful idle best-effort poll has no operation to export. Required
    /// attempts, failures and committed work retain their normal durable facts.
    pub fn finish_maintenance_poll(
        mut self,
        completion: AuditCompletion,
        idle: bool,
    ) -> crate::core::Result<()> {
        if self.maintenance_poll && idle && self.scope.park(&completion).is_some() {
            return Ok(());
        }
        self.scope.finish_boundary(completion)
    }
    /// Whether this entry's effective policy records this attempt.
    pub fn is_enabled(&self) -> bool {
        self.scope.is_enabled()
    }
    /// Explicit parent snapshot for blocking workers or async polls.
    pub fn context(&self) -> CapturedAuditContext {
        self.context.clone()
    }
    /// Finish on a blocking worker. Required mode waits for its durable barrier.
    pub fn finish(mut self, completion: AuditCompletion) -> crate::core::Result<()> {
        self.scope.finish_boundary(completion)
    }
    /// Persist application completion before returning response headers. The returned
    /// token records actual body delivery later without retaining lifecycle admission.
    pub fn begin_delivery(
        mut self,
        completion: AuditCompletion,
    ) -> crate::core::Result<super::AuditDelivery> {
        self.scope.begin_delivery(completion)
    }
    /// Finish one transport callback whose reply carries no receipt. Required mode
    /// waits for the durable completion; a best-effort success that committed
    /// nothing joins its adapter summary. Earlier summaries for the same handle
    /// are recorded before an individually recorded completion.
    pub fn finish_callback(mut self, completion: AuditCompletion) -> crate::core::Result<()> {
        if let Some((coalescer, handle)) = self.coalesce.take() {
            if let Some((event, hub, began)) = self.scope.park(&completion) {
                coalescer.add(handle, hub, event, began);
                return Ok(());
            }
            if handle != 0 {
                coalescer.flush_handle(handle);
            }
        }
        self.scope.finish_boundary(completion)
    }
    /// Retain observed prefixes before cancellation; Drop never waits for persistence.
    pub fn observe(&self, completion: &AuditCompletion) {
        self.scope.boundary(completion);
    }
}
