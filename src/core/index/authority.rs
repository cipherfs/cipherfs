//! Sparse authenticated permission chains, independent of ordinary log sequence.

use super::{DeviceId, Segment, SegmentRef};
use crate::core::wire::{generated as pb, index as values, required};
use crate::core::{Error, Result};
use std::collections::BTreeMap;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

/// Claimed sparse authority tip. Admission must prove its exact authority map.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuthorityRef {
    /// Original authority author.
    pub device: DeviceId,
    /// Nonzero authority-only sequence.
    pub authority_seq: u64,
    /// Exact ordinary signed segment sequence.
    pub segment_seq: u64,
    /// Hash of the complete original authority segment.
    #[serde(with = "crate::core::crypto::text::blake3")]
    pub hash: [u8; 32],
}
impl AuthorityRef {
    /// Exact ordinary signed carrier, without conflating its two sequence spaces.
    pub fn segment(self) -> SegmentRef {
        SegmentRef {
            device: self.device,
            seq: self.segment_seq,
            hash: self.hash,
        }
    }
    pub(in crate::core) fn to_proto(self) -> Result<pb::AuthorityRef> {
        if self.authority_seq == 0 || self.authority_seq > self.segment_seq {
            return Err(invalid("Invalid checkpoint authority tip position"));
        }
        Ok(pb::AuthorityRef {
            device_id: values::device_to_bytes(self.device),
            authority_sequence: self.authority_seq,
            segment_sequence: self.segment_seq,
            hash: Some(values::digest_to_proto(&self.hash)),
        })
    }
    pub(in crate::core) fn from_proto(p: &pb::AuthorityRef) -> Result<Self> {
        let result = Self {
            device: values::device_from_bytes(&p.device_id)?,
            authority_seq: p.authority_sequence,
            segment_seq: p.segment_sequence,
            hash: values::digest_from_proto(required(p.hash.as_ref(), "authority tip hash")?)?,
        };
        result.to_proto()?;
        Ok(result)
    }
}

/// Signed permission context. Ordinary segments set `carries_authority = false`;
/// `sequence` is derived as `previous.map_or(0, |p| p.authority_seq) + u64::from(carries_authority)`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SegmentAuthority {
    /// Derived own authority counter (`previous.authority_seq + u64(carries_authority)`).
    pub sequence: u64,
    /// Last prior own permission segment, skipping intervening file publications.
    pub previous: Option<AuthorityRef>,
    /// Complete latest known foreign permission tips, in strict author order.
    pub dependencies: Vec<AuthorityRef>,
}

pub(in crate::core) fn carries_authority(source: &Segment) -> bool {
    source
        .records
        .iter()
        .any(super::membership::is_membership_input)
}

impl SegmentAuthority {
    /// Whether this segment advances the author's authority sequence.
    pub fn carries_authority_flag(&self) -> Result<bool> {
        let prev = self.previous.map_or(0, |p| p.authority_seq);
        if self.sequence == prev {
            Ok(false)
        } else if prev.checked_add(1) == Some(self.sequence) {
            Ok(true)
        } else {
            Err(invalid("Authority counter or predecessor is inconsistent"))
        }
    }

    pub(in crate::core) fn to_proto(&self) -> Result<pb::SegmentAuthority> {
        self.validate_refs()?;
        let carries_authority = self.carries_authority_flag()?;
        Ok(pb::SegmentAuthority {
            previous_authority: self.previous.map(AuthorityRef::to_proto).transpose()?,
            dependencies: self
                .dependencies
                .iter()
                .map(|p| p.to_proto())
                .collect::<Result<_>>()?,
            carries_authority,
        })
    }
    pub(in crate::core) fn from_proto(value: &pb::SegmentAuthority) -> Result<Self> {
        let previous = value
            .previous_authority
            .as_ref()
            .map(AuthorityRef::from_proto)
            .transpose()?;
        let sequence = previous
            .map_or(0, |p| p.authority_seq)
            .checked_add(u64::from(value.carries_authority))
            .ok_or_else(|| invalid("Authority counter overflow"))?;
        let result = Self {
            previous,
            dependencies: value
                .dependencies
                .iter()
                .map(AuthorityRef::from_proto)
                .collect::<Result<_>>()?,
            sequence,
        };
        result.validate_refs()?;
        Ok(result)
    }
    fn validate_refs(&self) -> Result<()> {
        if let Some(previous) = self.previous {
            previous.to_proto()?;
        }
        let mut last = None;
        for dependency in &self.dependencies {
            dependency.to_proto()?;
            if last.is_some_and(|author| author >= dependency.device) {
                return Err(invalid(
                    "Authority dependencies are not strictly author ordered",
                ));
            }
            last = Some(dependency.device);
        }
        Ok(())
    }
    pub(in crate::core) fn validate(
        &self,
        device: DeviceId,
        seq: u64,
        carries: bool,
    ) -> Result<()> {
        self.validate_refs()?;
        if self.sequence > seq
            || self.dependencies.iter().any(|p| p.device == device)
            || self
                .previous
                .is_some_and(|p| p.device != device || p.segment_seq >= seq)
            || self
                .previous
                .map_or(0, |p| p.authority_seq)
                .checked_add(u64::from(carries))
                != Some(self.sequence)
        {
            return Err(invalid("Authority counter or predecessor is inconsistent"));
        }
        Ok(())
    }
    pub(in crate::core) fn after(
        &self,
        position: SegmentRef,
        carries: bool,
    ) -> Result<Vec<AuthorityRef>> {
        self.validate(position.device, position.seq, carries)?;
        let own = if carries {
            Some(AuthorityRef {
                device: position.device,
                authority_seq: self.sequence,
                segment_seq: position.seq,
                hash: position.hash,
            })
        } else {
            self.previous
        };
        let mut tips = self.dependencies.clone();
        if let Some(own) = own {
            tips.push(own);
            tips.sort_unstable_by_key(|p| p.device);
        }
        Ok(tips)
    }
}

pub(in crate::core) fn merge(
    tips: &mut BTreeMap<DeviceId, AuthorityRef>,
    value: AuthorityRef,
) -> Result<()> {
    value.to_proto()?;
    if let Some(old) = tips.get(&value.device) {
        if old.authority_seq == value.authority_seq {
            if old != &value {
                return Err(invalid(
                    "Authority counter maps to conflicting signed carriers",
                ));
            }
            return Ok(());
        }
        if (old.authority_seq < value.authority_seq) != (old.segment_seq < value.segment_seq)
            || old.segment_seq == value.segment_seq
        {
            return Err(invalid(
                "Authority counter order disagrees with ordinary positions",
            ));
        }
        if old.authority_seq > value.authority_seq {
            return Ok(());
        }
    }
    tips.insert(value.device, value);
    Ok(())
}

pub(in crate::core) fn from_parent_tips(
    source: &Segment,
    tips: impl IntoIterator<Item = AuthorityRef>,
) -> Result<SegmentAuthority> {
    let mut merged = BTreeMap::new();
    for tip in tips {
        merge(&mut merged, tip)?;
    }
    let previous = merged.remove(&source.device);
    let sequence = previous
        .map_or(0, |p| p.authority_seq)
        .checked_add(u64::from(carries_authority(source)))
        .ok_or_else(|| invalid("Authority counter overflow"))?;
    let result = SegmentAuthority {
        sequence,
        previous,
        dependencies: merged.into_values().collect(),
    };
    result.validate(source.device, source.seq, carries_authority(source))?;
    Ok(result)
}

/// Check the signed context alone: its counter and predecessor, and that each
/// listed foreign tip lies inside the signed author list. A tip past the base
/// anchor's tips is a position past its cut, so the list names its author.
pub(in crate::core) fn validate_signed(source: &Segment) -> Result<()> {
    if let Some(batch) = source.batch
        && (batch.of < 2
            || batch.part == 0
            || batch.part > batch.of
            || u64::from(batch.part) > source.seq
            || source
                .seq
                .checked_add(u64::from(batch.of - batch.part))
                .is_none())
    {
        return Err(invalid("Invalid segment batch"));
    }
    if source.batch.is_some()
        && source.records.iter().any(|record| {
            matches!(
                record,
                super::IndexRecord::RecoveryClaim
                    | super::IndexRecord::RecoveryObjection { .. }
                    | super::IndexRecord::RecoveryClaimActivation { .. }
            )
        })
    {
        return Err(invalid(
            "Recovery claim records must not appear in a multi-segment batch",
        ));
    }
    let context = &source.causality.authority;
    context.validate(source.device, source.seq, carries_authority(source))?;
    for reference in &context.dependencies {
        let listed = source
            .causality
            .listed
            .binary_search_by_key(&reference.device, |p| p.device)
            .ok()
            .map(|index| source.causality.listed[index]);
        if listed.is_none_or(|p| {
            p.seq < reference.segment_seq
                || (p.seq == reference.segment_seq && p.hash != reference.hash)
        }) {
            return Err(invalid(
                "Authority list names a tip outside the signed author list",
            ));
        }
    }
    Ok(())
}

impl SegmentAuthority {
    /// Restore the complete context from the signed one and the base tips.
    pub(in crate::core) fn restore(
        &self,
        device: DeviceId,
        base_tips: &[AuthorityRef],
    ) -> Result<Self> {
        let own = base_tips
            .binary_search_by_key(&device, |tip| tip.device)
            .ok()
            .map(|index| base_tips[index]);
        if let Some(own) = own {
            if self.previous.is_none_or(|previous| {
                previous.authority_seq < own.authority_seq
                    || (previous.authority_seq == own.authority_seq && previous != own)
            }) {
                return Err(invalid(
                    "Base anchor tips place the author past its own permission predecessor",
                ));
            }
        }
        Ok(Self {
            sequence: self.sequence,
            previous: self.previous,
            dependencies: super::causality::restore_tips(
                base_tips,
                &self.dependencies,
                Some(device),
            )?,
        })
    }

    /// The signed context: only foreign tips past the base tips.
    pub(in crate::core) fn listed(
        &self,
        device: DeviceId,
        base_tips: &[AuthorityRef],
    ) -> Result<Self> {
        Ok(Self {
            sequence: self.sequence,
            previous: self.previous,
            dependencies: super::causality::list_tips(&self.dependencies, base_tips, Some(device))?,
        })
    }
}

/// Check a complete context against the complete past.
pub(in crate::core) fn validate_complete(
    source: &Segment,
    context: &SegmentAuthority,
    past: &[SegmentRef],
) -> Result<()> {
    context.validate(source.device, source.seq, carries_authority(source))?;
    validate_frontier(context, past)
}

pub(in crate::core) fn validate_frontier(
    context: &SegmentAuthority,
    frontier: &[SegmentRef],
) -> Result<()> {
    for reference in context.previous.iter().chain(&context.dependencies) {
        let cut = frontier.iter().find(|p| p.device == reference.device);
        if cut.is_none_or(|p| {
            p.seq < reference.segment_seq
                || (p.seq == reference.segment_seq && p.hash != reference.hash)
        }) {
            return Err(invalid(
                "Authority reference lies outside the signed complete causal past",
            ));
        }
    }
    Ok(())
}
