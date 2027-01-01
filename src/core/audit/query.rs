//! Bounded query snapshots; encrypted local cache is discardable and never an index frontier.
use super::{AuditEvent, AuditId, AuditResult};
use crate::core::{DeviceId, FileId};
use serde::{Deserialize, Serialize};

/// Finite verification budgets shared by Core and store adapters.
pub const AUDIT_QUERY_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum immutable objects admitted to a query snapshot.
pub const AUDIT_QUERY_MAX_SEGMENTS: usize = 4096;
/// Maximum events examined by one query snapshot, before filtering.
pub const AUDIT_QUERY_MAX_EVENTS: usize = 100_000;
/// Largest encrypted local query cache, independent of unpublished audit records.
pub const AUDIT_QUERY_CACHE_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Query snapshots expire after five minutes and are never authoritative history.
pub const AUDIT_QUERY_CACHE_TTL_MS: u64 = 300_000;

/// A file view or device view, with optional wall-time and outcome filters.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditQuery {
    /// Stable file identity, never a filename or path.
    pub file_id: Option<FileId>,
    /// Verified stream author, including historical revoked devices.
    pub device_id: Option<DeviceId>,
    /// Inclusive start wall time; sequences remain authoritative for ordering.
    pub from_epoch_ms: Option<u64>,
    /// Inclusive end wall time.
    pub through_epoch_ms: Option<u64>,
    /// Optional finite outcome.
    pub result: Option<AuditResult>,
    /// Results per page, from one to one thousand.
    pub limit_count: usize,
}
impl AuditQuery {
    /// Require an explicit file or device view before any transport work.
    pub fn validate(&self) -> crate::core::Result<()> {
        if (self.file_id.is_none() && self.device_id.is_none())
            || !(1..=1000).contains(&self.limit_count)
            || matches!((self.from_epoch_ms,self.through_epoch_ms),(Some(a),Some(b)) if a>b)
        {
            return Err(crate::core::Error::InvalidConfig(
                "Invalid audit query view or page size".into(),
            ));
        }
        Ok(())
    }
    pub(in crate::core) fn matches(&self, event: &AuditEvent) -> bool {
        self.file_id.is_none_or(|id| {
            event.file_id == Some(id)
                || event.scope_file_id == Some(id)
                || event.source_scope_file_id == Some(id)
                || event.destination_scope_file_id == Some(id)
        }) && self.device_id.is_none_or(|id| event.actor.device == id)
            && self
                .from_epoch_ms
                .is_none_or(|t| event.recorded_at_epoch_ms >= t)
            && self
                .through_epoch_ms
                .is_none_or(|t| event.recorded_at_epoch_ms <= t)
            && self.result.is_none_or(|r| event.result == r)
    }
}
/// A page offset into a previously verified, encrypted, short-lived local snapshot.
/// Changing this offset never creates a trusted stream checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditQueryCursor {
    /// Random identity of a locally sealed snapshot.
    pub snapshot_id: AuditId,
    /// Number of verified filtered events skipped in this snapshot.
    pub offset_count: usize,
}
/// What this snapshot actually verified. A remote store can omit an unknown tail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditQueryCoverage {
    /// Verified stream author.
    pub device_id: DeviceId,
    /// First available verified segment sequence.
    pub first_segment_sequence: u64,
    /// Last available verified segment sequence.
    pub last_segment_sequence: u64,
    /// First event sequence in this verified stream.
    pub first_event_sequence: u64,
    /// Last event sequence in this verified stream.
    pub last_event_sequence: u64,
    /// Earlier segments are missing and have no trusted local anchor.
    pub missing_prefix: bool,
    /// False: listing cannot prove that no remote tail was withheld.
    pub remote_tail_confirmed: bool,
}
/// A bounded page, ordered by author and authoritative device event sequence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditQueryPage {
    /// Verified matching events on this page.
    pub events: Vec<AuditEvent>,
    /// Independent coverage for each included device stream.
    pub coverage: Vec<AuditQueryCoverage>,
    /// Continuation into this finite encrypted snapshot, when more results exist.
    pub next: Option<AuditQueryCursor>,
}
