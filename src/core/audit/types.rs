//! Whitelisted audit values contain identities and counts, never arbitrary text.
use crate::core::{DeviceId, Error, FileId, Result, VersionId};
use serde::{Deserialize, Serialize};
use std::fmt;

/// A random, non-authenticating identifier for an event, operation or handle.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuditId(#[serde(with = "crate::core::crypto::text::random16")] pub [u8; 16]);
impl AuditId {
    /// Generate once and retain it across outbox replay.
    pub fn random() -> Result<Self> {
        let mut bytes = [0; 16];
        crate::core::crypto::fill_random(&mut bytes)?;
        Ok(Self(bytes))
    }
}
impl std::str::FromStr for AuditId {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        let bytes = crate::core::crypto::decode_id_text(value, 16)?;
        Ok(Self(crate::core::helpers::try_bytes_into(&bytes)?))
    }
}
impl fmt::Display for AuditId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::core::crypto::encode_id_text(&self.0))
    }
}
impl fmt::Debug for AuditId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuditId(<opaque>)")
    }
}

/// Persistence fact represented by one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    /// Durable intent before business access.
    OperationStarted,
    /// Bounded progress at an observed boundary.
    OperationProgress,
    /// Commit fact written in the business transaction.
    OperationCommitted,
    /// Unique normal end of an attempt.
    OperationFinished,
    /// Explicit recovery of an interrupted attempt.
    OperationRecovered,
    /// Visible loss in best-effort mode.
    Gap,
    /// Aggregated refusals while keys were unavailable.
    SealedDenials,
}

/// How a trusted adapter obtained an actor identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditIdentitySource {
    /// Verified session, represented only by a non-authenticating public subject.
    HttpSession,
    /// Verified registered S3 application.
    SigV4,
    /// Verified private owner endpoint token, never retained as an actor field.
    LocalEndpoint,
    /// Actual OS-observed callback credentials.
    OsCallback,
    /// The embedded local process.
    LocalProcess,
    /// An owned synchronization or maintenance task.
    SystemTask,
    /// Explicitly unverified caller label.
    Claimed,
    /// No verified identity was available.
    Unknown,
}

/// Assurance of an identity, separate from its operation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditIdentityAssurance {
    /// Validated by the entry adapter.
    Authenticated,
    /// Observed by an OS API, not an executable trust claim.
    OsObserved,
    /// Code running in the local process.
    LocalProcess,
    /// Unverified caller information.
    Claimed,
    /// No assurance.
    Unknown,
}

/// Boundary at which bytes and results were observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOperationLayer {
    /// HTTP/S3/local transport or mount callback.
    Frontend,
    /// One logical Core operation, with nested helpers suppressed.
    Core,
    /// System work, independent of application reads.
    Maintenance,
}

/// Finite operation vocabulary shared by every entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOperation {
    /// Lookup, stat or head metadata.
    Lookup,
    /// List a directory or prefix page.
    List,
    /// History, conflicts or trash query.
    History,
    /// Open a file handle.
    Open,
    /// Close a file handle.
    Close,
    /// Read current, historical or conflict content.
    Read,
    /// Create or replace content.
    Write,
    /// Append content.
    Append,
    /// Truncate content.
    Truncate,
    /// Read or modify entry attributes.
    Attributes,
    /// Create an explicit directory.
    CreateDirectory,
    /// Copy content references.
    Copy,
    /// Move an entry without changing its identity.
    Move,
    /// Delete an entry.
    Delete,
    /// Restore history or trash.
    Restore,
    /// Resolve or rename concurrent heads.
    ResolveConflict,
    /// Export a captured selection.
    Export,
    /// Unlock or unseal this owner.
    Unlock,
    /// Seal or close this owner.
    Seal,
    /// Enroll, revoke or recover a member.
    Device,
    /// Read or modify policy or local configuration.
    Policy,
    /// Import authenticated remote state.
    SyncImport,
    /// Publish local ciphertext or positions.
    SyncPublish,
    /// Fill cache without claiming application consumption.
    Prefetch,
    /// Propose, cancel or apply retirement.
    Retire,
    /// Reclaim content under the existing safety rules.
    Gc,
    /// Read audit views without recursive file events.
    AuditQuery,
    /// Change audit modes, budgets or retention.
    AuditControl,
    /// Clean only eligible audit objects.
    AuditCleanup,
}

/// Reason for the operation, independent of adapter identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditPurpose {
    /// Application-requested access.
    Application,
    /// Populate a cache; no application consumption claim.
    CacheFill,
    /// Exchange ciphertext or authenticated state.
    Replication,
    /// Retirement, recovery or garbage collection.
    Maintenance,
    /// Audit query, configuration or retention.
    AuditManagement,
}

/// Outcome observed at the represented boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditResult {
    /// Attempt has started.
    Pending,
    /// Boundary completed successfully.
    Succeeded,
    /// Boundary failed.
    Failed,
    /// Admission was refused.
    Denied,
    /// Caller or owner cancelled the attempt.
    Cancelled,
    /// Recovery cannot prove how the attempt ended.
    InterruptedUnknown,
}

/// Fixed error categories; provider messages and arbitrary text are excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditErrorCode {
    /// Authentication or authorization failed.
    Unauthorized,
    /// The request was invalid.
    InvalidInput,
    /// No eligible target existed.
    NotFound,
    /// Keys were unavailable.
    Sealed,
    /// Required content or transport was unavailable.
    Unavailable,
    /// Authentication or integrity verification failed.
    Integrity,
    /// Concurrent state prevented completion.
    Conflict,
    /// Local persistence or I/O failed.
    Io,
    /// Operation was cancelled.
    Cancelled,
    /// The audit persistence guarantee could not be met.
    AuditUnavailable,
    /// An internal invariant or worker failed.
    Internal,
}

/// Whether actual business commitment is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCommitState {
    /// No business commit was attempted.
    None,
    /// The exact commit fact is durable.
    Committed,
    /// A multi-transaction operation committed a proper subset.
    PartiallyCommitted,
    /// A commit attempt cannot be classified with certainty.
    Unknown,
}

/// Delivery at this layer; never proof that a user consumed plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDeliveryState {
    /// No output was handed off.
    NotStarted,
    /// Some output was accepted by the next layer.
    HandedOff,
    /// This entry completed its delivery boundary.
    Completed,
    /// Delivery failed at the observed boundary.
    Failed,
    /// Delivery completion was not observable.
    Unknown,
}

/// How byte/item counts should be interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCountAccuracy {
    /// Exact accepted count at this boundary.
    ExactAtBoundary,
    /// At least this many bytes/items were accepted.
    LowerBound,
    /// The count was not observable.
    Unknown,
}

/// Validated identity metadata. Adapter constructors must never copy auth tokens here.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditActor {
    /// Actual writing device, assigned by the Core audit hub.
    pub device: DeviceId,
    /// Registered application or a non-authenticating opaque session subject.
    pub application_id: Option<String>,
    /// Public source/name reference, never a resolved credential.
    pub credential_ref: Option<crate::core::storage::CredentialReference>,
    /// Trusted origin of the identity observation.
    pub identity_source: AuditIdentitySource,
    /// The assurance actually provided by that origin.
    pub identity_assurance: AuditIdentityAssurance,
    /// Observed UID, or absent when the OS did not supply it.
    pub uid: Option<u32>,
    /// Observed GID, or absent when the OS did not supply it.
    pub gid: Option<u32>,
    /// Observed PID, not an assertion of executable trust.
    pub pid: Option<u32>,
}
impl fmt::Debug for AuditActor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuditActor(<private>)")
    }
}
impl AuditActor {
    /// Validate a finite identity projection before serialization.
    pub fn validate(&self) -> Result<()> {
        let assurance = match self.identity_source {
            AuditIdentitySource::HttpSession
            | AuditIdentitySource::SigV4
            | AuditIdentitySource::LocalEndpoint => AuditIdentityAssurance::Authenticated,
            AuditIdentitySource::OsCallback => AuditIdentityAssurance::OsObserved,
            AuditIdentitySource::LocalProcess | AuditIdentitySource::SystemTask => {
                AuditIdentityAssurance::LocalProcess
            }
            AuditIdentitySource::Claimed => AuditIdentityAssurance::Claimed,
            AuditIdentitySource::Unknown => AuditIdentityAssurance::Unknown,
        };
        if self.identity_assurance != assurance
            || self.application_id.as_ref().is_some_and(|id| {
                id.is_empty()
                    || id.len() > 128
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            })
        {
            return Err(Error::InvalidConfig(
                "Invalid audit actor projection".into(),
            ));
        }
        if self.identity_source == AuditIdentitySource::Unknown
            && (self.application_id.is_some()
                || self.credential_ref.is_some()
                || self.uid.is_some()
                || self.gid.is_some()
                || self.pid.is_some())
        {
            return Err(Error::InvalidConfig(
                "Unknown audit actor contains a claimed identity".into(),
            ));
        }
        if let Some(reference) = &self.credential_ref {
            reference.validate()?;
        }
        if self.identity_source == AuditIdentitySource::SigV4
            && (self.application_id.is_none() || self.credential_ref.is_none())
        {
            return Err(Error::InvalidConfig(
                "S3 audit actor lacks registered identity".into(),
            ));
        }
        if self.identity_source == AuditIdentitySource::OsCallback
            && self.uid.is_none()
            && self.gid.is_none()
            && self.pid.is_none()
        {
            return Err(Error::InvalidConfig(
                "OS audit actor lacks an observed identity".into(),
            ));
        }
        Ok(())
    }
}

/// Schema-one event whitelist. No path, body, token, URL, error text or `extra` map.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    /// Payload schema, exactly one.
    pub audit_schema_version: u32,
    /// Persistence fact represented by this event.
    pub event_kind: AuditEventKind,
    /// Monotonic per-device event sequence, assigned once in its transaction.
    pub sequence: u64,
    /// Unique identity retained across replay.
    pub event_id: AuditId,
    /// Identity of this attempt.
    pub operation_id: AuditId,
    /// Parent attempt at another layer, if present.
    pub parent_operation_id: Option<AuditId>,
    /// Boundary at which counts are measured.
    pub operation_layer: AuditOperationLayer,
    /// Associated open handle, if observed.
    pub handle_id: Option<AuditId>,
    /// Wall time when the attempt began.
    pub started_at_epoch_ms: u64,
    /// Wall time when this fact was recorded.
    pub recorded_at_epoch_ms: u64,
    /// Monotonic elapsed duration; not a wall-clock subtraction.
    pub duration_ms: u64,
    /// Trusted actor projection.
    pub actor: AuditActor,
    /// Actual file captured by the operation, if known.
    pub file_id: Option<FileId>,
    /// Actual immutable version read or committed, if known.
    pub version_id: Option<VersionId>,
    /// Directory/list scope, or parent scope of an unknown lookup.
    pub scope_file_id: Option<FileId>,
    /// Source parent identity from the move transaction; implicit directories may have no ID.
    pub source_scope_file_id: Option<FileId>,
    /// Destination parent identity from the same move transaction.
    pub destination_scope_file_id: Option<FileId>,
    /// Finite operation category.
    pub operation: AuditOperation,
    /// Application, cache, replication or maintenance purpose.
    pub purpose: AuditPurpose,
    /// Observed result, never guessed from an HTTP status.
    pub result: AuditResult,
    /// Fixed failure category without arbitrary error text.
    pub error_code: Option<AuditErrorCode>,
    /// Observed business commit state.
    pub commit_state: AuditCommitState,
    /// Delivery at this layer, not consumption by a person.
    pub delivery_state: AuditDeliveryState,
    /// Requested range offset when observed.
    pub requested_offset_bytes: Option<u64>,
    /// Requested range length when observed.
    pub requested_length_bytes: Option<u64>,
    /// Plaintext accepted at this boundary; absent differs from zero.
    pub input_bytes: Option<u64>,
    /// Plaintext handed off at this boundary.
    pub output_bytes: Option<u64>,
    /// Full version length, independent of input/output counts.
    pub version_size_bytes: Option<u64>,
    /// Returned entries or aggregated gap/denial count.
    pub result_count: Option<u64>,
    /// Accuracy of observed byte and item counts.
    pub count_accuracy: AuditCountAccuracy,
    /// Identical successful mount callbacks one completion summarizes; absent means one.
    pub callback_count: Option<u64>,
}
impl fmt::Debug for AuditEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditEvent")
            .field("kind", &self.event_kind)
            .field("operation", &self.operation)
            .field("result", &self.result)
            .finish_non_exhaustive()
    }
}
impl AuditEvent {
    /// Validate schema and trusted identity projection without rewriting invalid attempts.
    pub fn validate(&self) -> Result<()> {
        if self.audit_schema_version != 1
            || self.sequence == 0
            || self.callback_count.is_some_and(|count| count < 2)
        {
            return Err(Error::Corrupted(
                "Unsupported or unsequenced audit event".into(),
            ));
        }
        self.actor.validate()?;
        Ok(())
    }
}

/// Exact limited commitment projection retained even if a later audit barrier fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCommitReceipt {
    /// Actual identity committed in the business transaction.
    pub file_id: Option<FileId>,
    /// Actual immutable version committed, if this mutation creates one.
    pub version_id: Option<VersionId>,
    /// Number of proven business commits in this logical operation.
    pub commit_count: u64,
    /// Exact device-local-only flag for a created file state, when known.
    pub local_only: Option<bool>,
}
/// Structured failure without path, credential, provider error or arbitrary text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFailure {
    /// Attempt identity when durable intent exists.
    pub operation_id: Option<AuditId>,
    /// Known commitment survives a failed finish barrier.
    pub committed: Option<AuditCommitReceipt>,
}
impl std::fmt::Display for AuditFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Access audit persistence unavailable")
    }
}

impl AuditActor {
    /// Default identity of code running in the owning local process.
    pub fn local(device: DeviceId) -> Self {
        Self {
            device,
            application_id: None,
            credential_ref: None,
            identity_source: AuditIdentitySource::LocalProcess,
            identity_assurance: AuditIdentityAssurance::LocalProcess,
            uid: None,
            gid: None,
            pid: None,
        }
    }
}
impl AuditEvent {
    pub(in crate::core) fn started(
        actor: AuditActor,
        operation: AuditOperation,
        now_ms: u64,
    ) -> Result<Self> {
        Ok(Self {
            audit_schema_version: 1,
            event_kind: AuditEventKind::OperationStarted,
            sequence: 0,
            event_id: AuditId::random()?,
            operation_id: AuditId::random()?,
            parent_operation_id: None,
            operation_layer: AuditOperationLayer::Core,
            handle_id: None,
            started_at_epoch_ms: now_ms,
            recorded_at_epoch_ms: now_ms,
            duration_ms: 0,
            actor,
            file_id: None,
            version_id: None,
            scope_file_id: None,
            source_scope_file_id: None,
            destination_scope_file_id: None,
            operation,
            purpose: AuditPurpose::Application,
            result: AuditResult::Pending,
            error_code: None,
            commit_state: AuditCommitState::None,
            delivery_state: AuditDeliveryState::NotStarted,
            requested_offset_bytes: None,
            requested_length_bytes: None,
            input_bytes: None,
            output_bytes: None,
            version_size_bytes: None,
            result_count: None,
            count_accuracy: AuditCountAccuracy::Unknown,
            callback_count: None,
        })
    }
}
