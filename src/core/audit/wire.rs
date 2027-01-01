//! Strict protobuf projections for the audit whitelist.
use super::types::*;
use crate::core::wire::{WireValue, audit_generated as pb};
use crate::core::{Error, FileId, Result, VersionId};
use prost::Message;
impl AuditEventKind {
    fn to_wire(self) -> i32 {
        match self {
            Self::OperationStarted => 1,
            Self::OperationProgress => 2,
            Self::OperationCommitted => 3,
            Self::OperationFinished => 4,
            Self::OperationRecovered => 5,
            Self::Gap => 6,
            Self::SealedDenials => 7,
        }
    }
    fn from_wire(value: i32) -> Result<Self> {
        match value {
            1 => Ok(Self::OperationStarted),
            2 => Ok(Self::OperationProgress),
            3 => Ok(Self::OperationCommitted),
            4 => Ok(Self::OperationFinished),
            5 => Ok(Self::OperationRecovered),
            6 => Ok(Self::Gap),
            7 => Ok(Self::SealedDenials),
            _ => Err(Error::Corrupted("Unknown audit enum value".into())),
        }
    }
}
impl AuditIdentitySource {
    fn to_wire(self) -> i32 {
        match self {
            Self::HttpSession => 1,
            Self::SigV4 => 2,
            Self::LocalEndpoint => 3,
            Self::OsCallback => 4,
            Self::LocalProcess => 5,
            Self::SystemTask => 6,
            Self::Claimed => 7,
            Self::Unknown => 8,
        }
    }
    fn from_wire(value: i32) -> Result<Self> {
        match value {
            1 => Ok(Self::HttpSession),
            2 => Ok(Self::SigV4),
            3 => Ok(Self::LocalEndpoint),
            4 => Ok(Self::OsCallback),
            5 => Ok(Self::LocalProcess),
            6 => Ok(Self::SystemTask),
            7 => Ok(Self::Claimed),
            8 => Ok(Self::Unknown),
            _ => Err(Error::Corrupted("Unknown audit enum value".into())),
        }
    }
}
impl AuditIdentityAssurance {
    fn to_wire(self) -> i32 {
        match self {
            Self::Authenticated => 1,
            Self::OsObserved => 2,
            Self::LocalProcess => 3,
            Self::Claimed => 4,
            Self::Unknown => 5,
        }
    }
    fn from_wire(value: i32) -> Result<Self> {
        match value {
            1 => Ok(Self::Authenticated),
            2 => Ok(Self::OsObserved),
            3 => Ok(Self::LocalProcess),
            4 => Ok(Self::Claimed),
            5 => Ok(Self::Unknown),
            _ => Err(Error::Corrupted("Unknown audit enum value".into())),
        }
    }
}
impl AuditOperationLayer {
    fn to_wire(self) -> i32 {
        match self {
            Self::Frontend => 1,
            Self::Core => 2,
            Self::Maintenance => 3,
        }
    }
    fn from_wire(value: i32) -> Result<Self> {
        match value {
            1 => Ok(Self::Frontend),
            2 => Ok(Self::Core),
            3 => Ok(Self::Maintenance),
            _ => Err(Error::Corrupted("Unknown audit enum value".into())),
        }
    }
}
impl AuditOperation {
    fn to_wire(self) -> i32 {
        match self {
            Self::Lookup => 1,
            Self::List => 2,
            Self::History => 3,
            Self::Open => 4,
            Self::Close => 5,
            Self::Read => 6,
            Self::Write => 7,
            Self::Append => 8,
            Self::Truncate => 9,
            Self::Attributes => 10,
            Self::CreateDirectory => 11,
            Self::Copy => 12,
            Self::Move => 13,
            Self::Delete => 14,
            Self::Restore => 15,
            Self::ResolveConflict => 16,
            Self::Export => 17,
            Self::Unlock => 18,
            Self::Seal => 19,
            Self::Device => 20,
            Self::Policy => 21,
            Self::SyncImport => 22,
            Self::SyncPublish => 23,
            Self::Prefetch => 24,
            Self::Retire => 25,
            Self::Gc => 26,
            Self::AuditQuery => 27,
            Self::AuditControl => 28,
            Self::AuditCleanup => 29,
        }
    }
    fn from_wire(value: i32) -> Result<Self> {
        match value {
            1 => Ok(Self::Lookup),
            2 => Ok(Self::List),
            3 => Ok(Self::History),
            4 => Ok(Self::Open),
            5 => Ok(Self::Close),
            6 => Ok(Self::Read),
            7 => Ok(Self::Write),
            8 => Ok(Self::Append),
            9 => Ok(Self::Truncate),
            10 => Ok(Self::Attributes),
            11 => Ok(Self::CreateDirectory),
            12 => Ok(Self::Copy),
            13 => Ok(Self::Move),
            14 => Ok(Self::Delete),
            15 => Ok(Self::Restore),
            16 => Ok(Self::ResolveConflict),
            17 => Ok(Self::Export),
            18 => Ok(Self::Unlock),
            19 => Ok(Self::Seal),
            20 => Ok(Self::Device),
            21 => Ok(Self::Policy),
            22 => Ok(Self::SyncImport),
            23 => Ok(Self::SyncPublish),
            24 => Ok(Self::Prefetch),
            25 => Ok(Self::Retire),
            26 => Ok(Self::Gc),
            27 => Ok(Self::AuditQuery),
            28 => Ok(Self::AuditControl),
            29 => Ok(Self::AuditCleanup),
            _ => Err(Error::Corrupted("Unknown audit enum value".into())),
        }
    }
}
impl AuditPurpose {
    fn to_wire(self) -> i32 {
        match self {
            Self::Application => 1,
            Self::CacheFill => 2,
            Self::Replication => 3,
            Self::Maintenance => 4,
            Self::AuditManagement => 5,
        }
    }
    fn from_wire(value: i32) -> Result<Self> {
        match value {
            1 => Ok(Self::Application),
            2 => Ok(Self::CacheFill),
            3 => Ok(Self::Replication),
            4 => Ok(Self::Maintenance),
            5 => Ok(Self::AuditManagement),
            _ => Err(Error::Corrupted("Unknown audit enum value".into())),
        }
    }
}
impl AuditResult {
    fn to_wire(self) -> i32 {
        match self {
            Self::Pending => 1,
            Self::Succeeded => 2,
            Self::Failed => 3,
            Self::Denied => 4,
            Self::Cancelled => 5,
            Self::InterruptedUnknown => 6,
        }
    }
    fn from_wire(value: i32) -> Result<Self> {
        match value {
            1 => Ok(Self::Pending),
            2 => Ok(Self::Succeeded),
            3 => Ok(Self::Failed),
            4 => Ok(Self::Denied),
            5 => Ok(Self::Cancelled),
            6 => Ok(Self::InterruptedUnknown),
            _ => Err(Error::Corrupted("Unknown audit enum value".into())),
        }
    }
}
impl AuditErrorCode {
    fn to_wire(self) -> i32 {
        match self {
            Self::Unauthorized => 1,
            Self::InvalidInput => 2,
            Self::NotFound => 3,
            Self::Sealed => 4,
            Self::Unavailable => 5,
            Self::Integrity => 6,
            Self::Conflict => 7,
            Self::Io => 8,
            Self::Cancelled => 9,
            Self::AuditUnavailable => 10,
            Self::Internal => 11,
        }
    }
    fn from_wire(value: i32) -> Result<Self> {
        match value {
            1 => Ok(Self::Unauthorized),
            2 => Ok(Self::InvalidInput),
            3 => Ok(Self::NotFound),
            4 => Ok(Self::Sealed),
            5 => Ok(Self::Unavailable),
            6 => Ok(Self::Integrity),
            7 => Ok(Self::Conflict),
            8 => Ok(Self::Io),
            9 => Ok(Self::Cancelled),
            10 => Ok(Self::AuditUnavailable),
            11 => Ok(Self::Internal),
            _ => Err(Error::Corrupted("Unknown audit enum value".into())),
        }
    }
}
impl AuditCommitState {
    fn to_wire(self) -> i32 {
        match self {
            Self::None => 1,
            Self::Committed => 2,
            Self::PartiallyCommitted => 3,
            Self::Unknown => 4,
        }
    }
    fn from_wire(value: i32) -> Result<Self> {
        match value {
            1 => Ok(Self::None),
            2 => Ok(Self::Committed),
            3 => Ok(Self::PartiallyCommitted),
            4 => Ok(Self::Unknown),
            _ => Err(Error::Corrupted("Unknown audit enum value".into())),
        }
    }
}
impl AuditDeliveryState {
    fn to_wire(self) -> i32 {
        match self {
            Self::NotStarted => 1,
            Self::HandedOff => 2,
            Self::Completed => 3,
            Self::Failed => 4,
            Self::Unknown => 5,
        }
    }
    fn from_wire(value: i32) -> Result<Self> {
        match value {
            1 => Ok(Self::NotStarted),
            2 => Ok(Self::HandedOff),
            3 => Ok(Self::Completed),
            4 => Ok(Self::Failed),
            5 => Ok(Self::Unknown),
            _ => Err(Error::Corrupted("Unknown audit enum value".into())),
        }
    }
}
impl AuditCountAccuracy {
    fn to_wire(self) -> i32 {
        match self {
            Self::ExactAtBoundary => 1,
            Self::LowerBound => 2,
            Self::Unknown => 3,
        }
    }
    fn from_wire(value: i32) -> Result<Self> {
        match value {
            1 => Ok(Self::ExactAtBoundary),
            2 => Ok(Self::LowerBound),
            3 => Ok(Self::Unknown),
            _ => Err(Error::Corrupted("Unknown audit enum value".into())),
        }
    }
}
impl AuditActor {
    fn to_proto(&self) -> pb::AuditActor {
        pb::AuditActor {
            device_id: self.device.0.to_vec(),
            application_id: self.application_id.clone(),
            credential_source: self.credential_ref.as_ref().map(|r| r.source.clone()),
            credential_name: self.credential_ref.as_ref().map(|r| r.name.clone()),
            identity_source: self.identity_source.to_wire(),
            identity_assurance: self.identity_assurance.to_wire(),
            uid: self.uid,
            gid: self.gid,
            pid: self.pid,
        }
    }
    fn from_proto(p: pb::AuditActor) -> Result<Self> {
        let credential_ref = match (p.credential_source, p.credential_name) {
            (None, None) => None,
            (Some(source), Some(name)) => {
                Some(crate::core::storage::CredentialReference { source, name })
            }
            _ => {
                return Err(Error::Corrupted(
                    "Incomplete audit credential reference".into(),
                ));
            }
        };
        let actor = Self {
            device: crate::core::wire::index::device_from_bytes(&p.device_id)?,
            application_id: p.application_id,
            credential_ref,
            identity_source: AuditIdentitySource::from_wire(p.identity_source)?,
            identity_assurance: AuditIdentityAssurance::from_wire(p.identity_assurance)?,
            uid: p.uid,
            gid: p.gid,
            pid: p.pid,
        };
        actor.validate()?;
        Ok(actor)
    }
}
impl AuditEvent {
    pub(in crate::core) fn to_proto(&self) -> pb::AuditEvent {
        pb::AuditEvent {
            audit_schema_version: self.audit_schema_version,
            event_kind: self.event_kind.to_wire(),
            sequence: self.sequence,
            event_id: self.event_id.0.to_vec(),
            operation_id: self.operation_id.0.to_vec(),
            parent_operation_id: self.parent_operation_id.map(|v| v.0.to_vec()),
            operation_layer: self.operation_layer.to_wire(),
            handle_id: self.handle_id.map(|v| v.0.to_vec()),
            started_epoch_ms: self.started_at_epoch_ms,
            recorded_epoch_ms: self.recorded_at_epoch_ms,
            duration_ms: self.duration_ms,
            actor: Some(self.actor.to_proto()),
            file_id: self.file_id.map(|v| v.0.to_vec()),
            version_id: self
                .version_id
                .map(|v| crate::core::wire::index::digest_to_proto(&v.0)),
            scope_file_id: self.scope_file_id.map(|v| v.0.to_vec()),
            source_scope_file_id: self.source_scope_file_id.map(|v| v.0.to_vec()),
            destination_scope_file_id: self.destination_scope_file_id.map(|v| v.0.to_vec()),
            operation: self.operation.to_wire(),
            purpose: self.purpose.to_wire(),
            result: self.result.to_wire(),
            error_code: self.error_code.map(|v| v.to_wire()),
            commit_state: self.commit_state.to_wire(),
            delivery_state: self.delivery_state.to_wire(),
            requested_offset_bytes: self.requested_offset_bytes,
            requested_length_bytes: self.requested_length_bytes,
            input_bytes: self.input_bytes,
            output_bytes: self.output_bytes,
            version_size_bytes: self.version_size_bytes,
            result_count: self.result_count,
            count_accuracy: self.count_accuracy.to_wire(),
            callback_count: self.callback_count,
        }
    }
    pub(in crate::core) fn from_proto(p: pb::AuditEvent) -> Result<Self> {
        let event = Self {
            audit_schema_version: p.audit_schema_version,
            event_kind: AuditEventKind::from_wire(p.event_kind)?,
            sequence: p.sequence,
            event_id: AuditId(crate::core::helpers::try_bytes_into(&p.event_id)?),
            operation_id: AuditId(crate::core::helpers::try_bytes_into(&p.operation_id)?),
            parent_operation_id: p
                .parent_operation_id
                .as_ref()
                .map(|v| crate::core::helpers::try_bytes_into(v).map(AuditId))
                .transpose()?,
            operation_layer: AuditOperationLayer::from_wire(p.operation_layer)?,
            handle_id: p
                .handle_id
                .as_ref()
                .map(|v| crate::core::helpers::try_bytes_into(v).map(AuditId))
                .transpose()?,
            started_at_epoch_ms: p.started_epoch_ms,
            recorded_at_epoch_ms: p.recorded_epoch_ms,
            duration_ms: p.duration_ms,
            actor: AuditActor::from_proto(
                p.actor
                    .ok_or_else(|| Error::Corrupted("Missing audit actor".into()))?,
            )?,
            file_id: p
                .file_id
                .as_ref()
                .map(|v| crate::core::helpers::try_bytes_into(v).map(FileId))
                .transpose()?,
            version_id: p
                .version_id
                .as_ref()
                .map(|v| crate::core::wire::index::digest_from_proto(v).map(VersionId))
                .transpose()?,
            scope_file_id: p
                .scope_file_id
                .as_ref()
                .map(|v| crate::core::helpers::try_bytes_into(v).map(FileId))
                .transpose()?,
            source_scope_file_id: p
                .source_scope_file_id
                .as_ref()
                .map(|v| crate::core::helpers::try_bytes_into(v).map(FileId))
                .transpose()?,
            destination_scope_file_id: p
                .destination_scope_file_id
                .as_ref()
                .map(|v| crate::core::helpers::try_bytes_into(v).map(FileId))
                .transpose()?,
            operation: AuditOperation::from_wire(p.operation)?,
            purpose: AuditPurpose::from_wire(p.purpose)?,
            result: AuditResult::from_wire(p.result)?,
            error_code: p.error_code.map(AuditErrorCode::from_wire).transpose()?,
            commit_state: AuditCommitState::from_wire(p.commit_state)?,
            delivery_state: AuditDeliveryState::from_wire(p.delivery_state)?,
            requested_offset_bytes: p.requested_offset_bytes,
            requested_length_bytes: p.requested_length_bytes,
            input_bytes: p.input_bytes,
            output_bytes: p.output_bytes,
            version_size_bytes: p.version_size_bytes,
            result_count: p.result_count,
            count_accuracy: AuditCountAccuracy::from_wire(p.count_accuracy)?,
            callback_count: p.callback_count,
        };
        event.validate()?;
        Ok(event)
    }
}
impl WireValue for AuditEvent {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = self.to_proto().encode_to_vec();
        if bytes.len() > 8192 {
            return Err(Error::Unsupported(
                "Audit event exceeds the size limit".into(),
            ));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 8192 {
            return Err(Error::Corrupted("Oversized audit event".into()));
        }
        let p: pb::AuditEvent = crate::core::wire::decode_message(bytes)?;
        if p.encode_to_vec() != bytes {
            return Err(Error::Corrupted("Noncanonical audit event".into()));
        }
        Self::from_proto(p)
    }
}
