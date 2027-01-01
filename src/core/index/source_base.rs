//! Explicit signed source base context, rooted in independently pinned genesis.

use super::{IndexRecord, Segment, SegmentRef, VaultId, membership::TrustAnchor};
use crate::core::wire::{generated as pb, index as values};
use crate::core::{Error, Result};

/// Exact signed source base. The genesis marker avoids a circular dependency on
/// the hash of its own complete signed segment; it grants no independent trust.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SourceBase {
    /// Explicit absent base_anchor, valid only for the independently pinned genesis.
    #[default]
    Genesis,
    /// Exact preceding authenticated anchor; initially the pinned genesis hash.
    Anchor(#[serde(with = "crate::core::crypto::text::blake3")] [u8; 32]),
}

impl SourceBase {
    pub(in crate::core) fn to_proto(self) -> Option<pb::Digest> {
        match self {
            Self::Genesis => None,
            Self::Anchor(hash) => Some(values::digest_to_proto(&hash)),
        }
    }
    pub(in crate::core) fn from_proto(value: Option<&pb::Digest>) -> Result<Self> {
        let Some(digest) = value else {
            return Ok(Self::Genesis);
        };
        let hash = values::digest_from_proto(digest)?;
        if hash == [0; 32] {
            return Err(Error::Corrupted("Source base anchor is zero".into()));
        }
        Ok(Self::Anchor(hash))
    }
    /// Verify local syntax without confusing a base claim with admitted finality.
    pub(in crate::core) fn validate_source(self, source: &Segment) -> Result<()> {
        let genesis = matches!(source.records.first(), Some(IndexRecord::Genesis));
        if source
            .records
            .iter()
            .filter(|record| matches!(record, IndexRecord::Genesis))
            .count()
            != usize::from(genesis)
        {
            return Err(Error::Corrupted(
                "Genesis must be the unique first source record".into(),
            ));
        }
        if matches!(self, Self::Genesis) != genesis {
            return Err(Error::Corrupted(
                "Source base marker differs from its genesis role".into(),
            ));
        }
        if genesis
            && (source.seq != 1 || source.prev.is_some() || !source.causality.listed.is_empty())
        {
            return Err(Error::Corrupted(
                "Genesis source has a predecessor or foreign past".into(),
            ));
        }
        if genesis {
            let mut self_admissions = source.records.iter().filter_map(|record| match record {
                IndexRecord::Member(member) if member.device == source.device => Some(member),
                _ => None,
            });
            let member = self_admissions.next();
            if self_admissions.next().is_some()
                || !member.is_some_and(|member| {
                    member.added_by == source.device
                        && member.enrollment_epoch == source.epoch
                        && crate::core::wire::keys::admission_bundle_key_count(
                            &member.sealed_epoch_key_bundle,
                        ) == Some(1)
                })
            {
                return Err(Error::Corrupted(
                    "Genesis member must carry exactly one sealed epoch key matching the genesis epoch".into(),
                ));
            }
        }
        Self::from_proto(self.to_proto().as_ref())?;
        Ok(())
    }
    /// Verify against the currently implemented independently pinned base.
    /// Later anchors require real chain admission before they can be accepted.
    pub(in crate::core) fn verify_bootstrap(
        self,
        source: &Segment,
        hash: [u8; 32],
        anchor: &TrustAnchor,
    ) -> Result<()> {
        self.validate_source(source)?;
        self.verify_position(
            source.vault_id,
            SegmentRef {
                device: source.device,
                seq: source.seq,
                hash,
            },
            anchor,
        )
    }
    pub(in crate::core) fn verify_position(
        self,
        vault: VaultId,
        source: SegmentRef,
        anchor: &TrustAnchor,
    ) -> Result<()> {
        if vault != anchor.vault_id || anchor.genesis_hash == [0; 32] {
            return Err(Error::Corrupted(
                "Source base has no independently authenticated vault anchor".into(),
            ));
        }
        match self {
            Self::Genesis
                if source.device == anchor.genesis_device
                    && source.seq == 1
                    && source.hash == anchor.genesis_hash =>
            {
                Ok(())
            }
            Self::Anchor(base)
                if base == anchor.genesis_hash
                    && !(source.device == anchor.genesis_device && source.seq == 1) =>
            {
                Ok(())
            }
            _ => Err(Error::Corrupted(
                "Source base is not an admitted anchor".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_polish_source_bases_require_the_pinned_genesis_position() {
        let vault = VaultId([1; 16]);
        let genesis_device = super::super::DeviceId([2; 32]);
        let other_device = super::super::DeviceId([3; 32]);
        let genesis_hash = [4; 32];
        let anchor = TrustAnchor {
            vault_id: vault,
            genesis_device,
            genesis_hash,
        };
        let genesis = SegmentRef {
            device: genesis_device,
            seq: 1,
            hash: genesis_hash,
        };
        assert!(
            SourceBase::Genesis
                .verify_position(vault, genesis, &anchor)
                .is_ok()
        );
        assert!(
            SourceBase::Genesis
                .verify_position(
                    vault,
                    SegmentRef {
                        hash: [5; 32],
                        ..genesis
                    },
                    &anchor
                )
                .is_err()
        );
        assert!(
            SourceBase::Anchor(genesis_hash)
                .verify_position(vault, genesis, &anchor)
                .is_err()
        );
        assert!(
            SourceBase::Anchor([6; 32])
                .verify_position(
                    vault,
                    SegmentRef {
                        device: other_device,
                        seq: 1,
                        hash: [7; 32]
                    },
                    &anchor
                )
                .is_err()
        );
        assert!(
            SourceBase::Anchor(genesis_hash)
                .verify_position(
                    vault,
                    SegmentRef {
                        device: other_device,
                        seq: 1,
                        hash: [7; 32]
                    },
                    &anchor
                )
                .is_ok()
        );
        assert!(
            SourceBase::Genesis
                .verify_position(
                    vault,
                    SegmentRef {
                        device: other_device,
                        seq: 1,
                        hash: [7; 32]
                    },
                    &anchor
                )
                .is_err()
        );
        assert!(
            SourceBase::Genesis
                .verify_position(VaultId([9; 16]), genesis, &anchor)
                .is_err()
        );
        assert!(
            SourceBase::Genesis
                .verify_position(
                    vault,
                    genesis,
                    &TrustAnchor {
                        genesis_hash: [0; 32],
                        ..anchor
                    }
                )
                .is_err()
        );
    }

    #[test]
    fn format_polish_genesis_round_trips_without_a_future_signer_set() -> Result<()> {
        let creator = crate::core::crypto::DeviceKey::from_seed(&[31; 32])?.device_id();
        let record = IndexRecord::Genesis;
        let body = crate::core::index::encode_record_body(&record, creator)?;
        assert_eq!(
            crate::core::index::decode_record_body(&body, creator)?,
            record
        );
        Ok(())
    }
}
