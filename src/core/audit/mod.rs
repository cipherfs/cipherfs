//! Typed, encrypted per-device access audit, separate from index history.
mod config;
mod types;
pub use config::{AuditConfig, AuditEntryPoint, AuditMode};
pub use types::*;
mod segment;
mod wire;
pub use segment::{
    AUDIT_HEADER_BYTES, AUDIT_MAGIC, AuditChain, AuditSegment, AuditSegmentHeader,
    MAX_AUDIT_SEGMENT_BYTES, VerifiedAuditSegment, audit_key,
};
pub(in crate::core) mod context;
pub(in crate::core) mod persistence;
pub(in crate::core) mod spool;
pub use context::{AuditContext, AuditFuture, CapturedAuditContext, CapturedAuditFuture};
pub(in crate::core) mod hub;
pub use hub::{AuditCoverageBoundary, AuditEntryCoverage, AuditOperationalStatus, AuditStatus};
pub(in crate::core) mod manager;
pub(in crate::core) mod scope;

#[cfg(test)]
pub(in crate::core) mod fault;

mod query;
pub use query::*;

mod attempt;
pub use attempt::{AuditAttempt, AuditCompletion};

mod coalesce;
pub use coalesce::{AUDIT_COALESCE_MAX_ENTRIES, AUDIT_COALESCE_WINDOW, AuditCoalescer};

pub use scope::AuditDelivery;
