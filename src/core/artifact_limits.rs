//! Local aggregate budgets, distinct from immutable record/content/transport limits.
//! No limit is selected from a remote header, protobuf field or transport root.

use crate::core::{Error, Result};
use prost::{
    Message,
    encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field},
};

/// Largest selectable local aggregate artifact budget, in bytes.
/// Individual records, segments and physical objects keep their own limits.
pub const MAX_LOGICAL_ARTIFACT_SIZE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Validated local byte and repeated-entry budgets for logical artifacts.
/// These immutable budgets are chosen locally, never granted by a remote header.
pub struct LogicalArtifactLimits {
    max_wire_size_bytes: usize,
    max_entries_count: usize,
}

/// The budget used when an application selects none: the 32 MiB single-segment
/// size and one repeated entry per 32 bytes.
impl Default for LogicalArtifactLimits {
    fn default() -> Self {
        Self {
            max_wire_size_bytes: crate::core::index::segment::MAX_SEGMENT_BYTES,
            max_entries_count: crate::core::index::segment::MAX_SEGMENT_BYTES / 32,
        }
    }
}

impl LogicalArtifactLimits {
    /// Bounded local policy. This changes no single record, segment,
    /// content unit or physical ObjectStore ceiling.
    pub fn new(max_wire_size_bytes: u64) -> Result<Self> {
        if max_wire_size_bytes == 0 || max_wire_size_bytes > MAX_LOGICAL_ARTIFACT_SIZE_BYTES {
            return Err(Error::InvalidConfig(
                "Invalid logical artifact budget".into(),
            ));
        }
        let max_wire_size_bytes = usize::try_from(max_wire_size_bytes).map_err(|_| {
            Error::InvalidConfig("Logical artifact budget is not addressable".into())
        })?;
        Ok(Self {
            max_wire_size_bytes,
            max_entries_count: (max_wire_size_bytes / 32).max(1),
        })
    }
    /// Select a positive repeated-entry budget no larger than half the byte budget.
    /// This validates the local policy without changing any physical record limit.
    pub fn with_max_entries_count(mut self, max_entries_count: u32) -> Result<Self> {
        let count = usize::try_from(max_entries_count)
            .map_err(|_| Error::InvalidConfig("Invalid logical artifact entry budget".into()))?;
        if count == 0 || count > self.max_wire_size_bytes / 2 {
            return Err(Error::InvalidConfig(
                "Invalid logical artifact entry budget".into(),
            ));
        }
        self.max_entries_count = count;
        Ok(self)
    }
    /// Maximum aggregate encoded artifact length permitted by this local policy.
    pub fn max_wire_size_bytes(self) -> usize {
        self.max_wire_size_bytes
    }
    /// Maximum repeated-entry count permitted by local artifact preflight checks.
    pub fn max_entries_count(self) -> usize {
        self.max_entries_count
    }
    pub(in crate::core) fn check_size(self, size_bytes: usize) -> Result<()> {
        if size_bytes > self.max_wire_size_bytes {
            return Err(Error::BudgetExceeded(
                "Logical artifact exceeds the local byte budget".into(),
            ));
        }
        Ok(())
    }
    pub(in crate::core) fn check_entries(self, count: usize) -> Result<()> {
        if count > self.max_entries_count {
            return Err(Error::BudgetExceeded(
                "Logical artifact exceeds the local entry budget".into(),
            ));
        }
        Ok(())
    }
    pub(in crate::core) fn check_proof(self, proof: &[Vec<u8>]) -> Result<()> {
        self.check_entries(proof.len())?;
        let mut total_size_bytes = 0usize;
        for bytes in proof {
            if bytes.len() > crate::core::index::segment::MAX_SEGMENT_BYTES {
                return Err(Error::Corrupted(
                    "Authority segment exceeds its unchanged size limit".into(),
                ));
            }
            total_size_bytes = total_size_bytes
                .checked_add(bytes.len())
                .ok_or_else(|| Error::Corrupted("Authority proof length overflow".into()))?;
            self.check_size(total_size_bytes)?;
        }
        Ok(())
    }
    /// Local/remote unions can contain two independently bounded copies.
    /// This is an internal bounded working budget, never a remotely accepted cap.
    pub(in crate::core) fn union_working_limits(self) -> Result<Self> {
        Ok(Self {
            max_wire_size_bytes: self
                .max_wire_size_bytes
                .checked_mul(2)
                .ok_or_else(|| Error::Corrupted("Authority working budget overflow".into()))?,
            max_entries_count: self.max_entries_count.checked_mul(2).ok_or_else(|| {
                Error::Corrupted("Authority working entry budget overflow".into())
            })?,
        })
    }
    pub(in crate::core) fn copy_bytes(self, bytes: &[u8]) -> Result<Vec<u8>> {
        self.check_size(bytes.len())?;
        let mut output = Vec::new();
        output
            .try_reserve_exact(bytes.len())
            .map_err(|_| allocation())?;
        output.extend_from_slice(bytes);
        Ok(output)
    }
    pub(in crate::core) fn append_proof(
        self,
        output: &mut Vec<Vec<u8>>,
        proof: &[Vec<u8>],
    ) -> Result<()> {
        self.check_proof(output)?;
        self.check_proof(proof)?;
        self.check_entries(
            output
                .len()
                .checked_add(proof.len())
                .ok_or_else(malformed)?,
        )?;
        let existing = output.iter().try_fold(0usize, |sum, bytes| {
            sum.checked_add(bytes.len()).ok_or_else(malformed)
        })?;
        let added = proof.iter().try_fold(0usize, |sum, bytes| {
            sum.checked_add(bytes.len()).ok_or_else(malformed)
        })?;
        self.check_size(existing.checked_add(added).ok_or_else(malformed)?)?;
        output
            .try_reserve_exact(proof.len())
            .map_err(|_| allocation())?;
        for bytes in proof {
            output.push(self.copy_bytes(bytes)?);
        }
        Ok(())
    }
    pub(in crate::core) fn encode(self, value: &impl Message) -> Result<Vec<u8>> {
        let size_bytes = value.encoded_len();
        self.check_size(size_bytes)?;
        let mut output = Vec::new();
        output
            .try_reserve_exact(size_bytes)
            .map_err(|_| allocation())?;
        value.encode(&mut output).map_err(|_| malformed())?;
        if output.len() != size_bytes {
            return Err(malformed());
        }
        Ok(output)
    }
    pub(in crate::core) fn decode<T: Message + Default>(
        self,
        bytes: &[u8],
        schema: ArtifactSchema,
    ) -> Result<T> {
        preflight(bytes, schema, self)?;
        let profile = match schema {
            #[cfg(test)]
            ArtifactSchema::RecoveryPayload => Some("RecoveryPayload"),
            ArtifactSchema::EnrollmentBundle => Some("EnrollmentBundle"),
            _ => None,
        };
        if let Some(profile) = profile {
            crate::core::wire::validate_message_profile(profile, bytes)?;
        }
        T::decode(bytes).map_err(|_| malformed())
    }
}

fn allocation() -> Error {
    Error::Unsupported("Cannot reserve logical artifact memory".into())
}
fn malformed() -> Error {
    Error::Corrupted("Invalid logical artifact protobuf".into())
}

#[derive(Clone, Copy)]
pub(in crate::core) enum ArtifactSchema {
    CheckpointAttestationProof,
    AuthorityProof,
    IndexRecord,
    #[cfg(test)]
    RecoveryPayload,
    EnrollmentBundle,
    SingleMessage,
}

/// Allocation-free schema-directed preflight. Ordinary unknown fields are
/// validated/skipped, preserving their original authenticated bytes. Known
/// aggregate carriers recurse; each signed record/version/segment stays <=32MiB.
pub(in crate::core) fn preflight(
    bytes: &[u8],
    schema: ArtifactSchema,
    limits: LogicalArtifactLimits,
) -> Result<()> {
    limits.check_size(bytes.len())?;
    let mut rows = 0usize;
    let mut singular_fields = 0u16;
    visit_fields(bytes, limits, |tag, kind, payload| {
        use ArtifactSchema::*;
        #[cfg(test)]
        let singular = matches!(
            (schema, tag),
            (EnrollmentBundle, 1..=3 | 5) | (RecoveryPayload, 1..=4)
        );
        #[cfg(not(test))]
        let singular = matches!((schema, tag), (EnrollmentBundle, 1..=3 | 5));
        if singular {
            let field = 1u16 << (tag - 1);
            if singular_fields & field != 0 {
                return Err(malformed());
            }
            singular_fields |= field;
        }
        let nested = match (schema, tag) {
            (CheckpointAttestationProof, 1 | 2 | 5) => {
                require_bytes(kind)?;
                if payload.len() > crate::core::index::segment::MAX_SEGMENT_BYTES {
                    return Err(malformed());
                }
                if tag != 1 {
                    rows = rows.checked_add(1).ok_or_else(malformed)?;
                    limits.check_entries(rows)?;
                }
                return Ok(());
            }
            (CheckpointAttestationProof, 3) => Some(SingleMessage),
            (AuthorityProof, 1) => {
                require_bytes(kind)?;
                if payload.len() > crate::core::index::segment::MAX_SEGMENT_BYTES {
                    return Err(malformed());
                }
                rows = rows.checked_add(1).ok_or_else(malformed)?;
                limits.check_entries(rows)?;
                return Ok(());
            }
            (EnrollmentBundle, 3) => Some(AuthorityProof),
            (EnrollmentBundle, 2) => Some(IndexRecord),
            (EnrollmentBundle, 1 | 5) => Some(SingleMessage),
            #[cfg(test)]
            (RecoveryPayload, 1..=4) => Some(SingleMessage),
            (IndexRecord, 1) => {
                require_bytes(kind)?;
                if payload.len() > crate::core::index::segment::MAX_SEGMENT_BYTES {
                    return Err(malformed());
                }
                return Ok(());
            }
            _ => None,
        };
        if let Some(nested) = nested {
            require_bytes(kind)?;
            if matches!(nested, SingleMessage)
                && payload.len() > crate::core::index::segment::MAX_SEGMENT_BYTES
            {
                return Err(malformed());
            }
            preflight(payload, nested, limits)?;
        }
        Ok(())
    })
}

fn require_bytes(kind: WireType) -> Result<()> {
    if kind != WireType::LengthDelimited {
        return Err(malformed());
    }
    Ok(())
}

pub(in crate::core) fn visit_fields(
    bytes: &[u8],
    limits: LogicalArtifactLimits,
    mut visit: impl FnMut(u32, WireType, &[u8]) -> Result<()>,
) -> Result<()> {
    limits.check_size(bytes.len())?;
    let mut cursor = bytes;
    while !cursor.is_empty() {
        let (tag, kind) = decode_key(&mut cursor).map_err(|_| malformed())?;
        if kind == WireType::LengthDelimited {
            let len = usize::try_from(decode_varint(&mut cursor).map_err(|_| malformed())?)
                .map_err(|_| malformed())?;
            let payload = cursor.get(..len).ok_or_else(malformed)?;
            cursor = &cursor[len..];
            visit(tag, kind, payload)?;
        } else {
            skip_field(kind, tag, &mut cursor, DecodeContext::default())
                .map_err(|_| malformed())?;
            visit(tag, kind, &[])?;
        }
    }
    Ok(())
}

/// Immutable application-local selection. No serialization or peer metadata
/// can construct this policy; all numeric validation lives in Core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalArtifactOptions {
    logical: LogicalArtifactLimits,
}
impl LocalArtifactOptions {
    /// Validate local byte and entry selections for an application owner.
    /// An absent selection uses the corresponding default budget.
    pub fn new(max_wire_size_bytes: Option<u64>, max_entries_count: Option<u32>) -> Result<Self> {
        let mut logical = match max_wire_size_bytes {
            Some(size_bytes) => LogicalArtifactLimits::new(size_bytes)?,
            None => LogicalArtifactLimits::default(),
        };
        if let Some(count) = max_entries_count {
            logical = logical.with_max_entries_count(count)?;
        }
        Ok(Self::with_limits(logical))
    }
    /// Select already validated logical budgets without consulting peer metadata.
    pub fn with_limits(logical: LogicalArtifactLimits) -> Self {
        Self { logical }
    }
    /// Return the selected logical budgets.
    pub fn logical_limits(self) -> LogicalArtifactLimits {
        self.logical
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::wire::{generated as pb, pairing_generated as ppb};

    #[test]
    fn format_polish_enrollment_decode_rejects_duplicate_nested_anchor_identity() -> Result<()> {
        let anchor = [0x0a, 0x01, 0x01, 0x0a, 0x01, 0x02];
        let init_info = [0x0a, anchor.len() as u8]
            .into_iter()
            .chain(anchor)
            .collect::<Vec<_>>();
        let enrollment = [0x0a, init_info.len() as u8]
            .into_iter()
            .chain(init_info)
            .collect::<Vec<_>>();
        let limits = LogicalArtifactLimits::new(4096)?;
        assert!(preflight(&enrollment, ArtifactSchema::EnrollmentBundle, limits).is_ok());
        assert!(
            limits
                .decode::<ppb::EnrollmentBundle>(&enrollment, ArtifactSchema::EnrollmentBundle)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn format_polish_recovery_payload_uses_its_actual_profile() -> Result<()> {
        let anchor = [0x0a, 0x01, 0x01, 0x0a, 0x01, 0x02];
        let body = [0x0a, anchor.len() as u8]
            .into_iter()
            .chain(anchor)
            .collect::<Vec<_>>();
        let limits = LogicalArtifactLimits::new(4096)?;
        assert!(
            limits
                .decode::<pb::RecoveryPayload>(&body, ArtifactSchema::RecoveryPayload)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn format_polish_logical_artifact_budgets_still_precede_profile_decode() -> Result<()> {
        let limits = LogicalArtifactLimits::new(4096)?;
        let oversized = vec![0; limits.max_wire_size_bytes() + 1];
        assert!(matches!(
            limits.decode::<ppb::EnrollmentBundle>(&oversized, ArtifactSchema::EnrollmentBundle),
            Err(Error::BudgetExceeded(_))
        ));

        let body = ppb::AuthorityProof {
            segments: vec![vec![1], vec![2]],
        }
        .encode_to_vec();
        let entry_limited = limits.with_max_entries_count(1)?;
        assert!(matches!(
            entry_limited.decode::<ppb::AuthorityProof>(&body, ArtifactSchema::AuthorityProof),
            Err(Error::BudgetExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn recovery_payload_preflight_rejects_duplicate_known_fields() -> Result<()> {
        let mut payload = pb::RecoveryPayload {
            sealed_keys: Some(pb::SealedBox::default()),
            ..Default::default()
        }
        .encode_to_vec();
        payload.extend_from_within(..);
        let limits = LogicalArtifactLimits::new(4096)?.with_max_entries_count(1)?;
        assert!(preflight(&payload, ArtifactSchema::RecoveryPayload, limits).is_err());
        Ok(())
    }
}
