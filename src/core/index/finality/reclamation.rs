//! Reclamation plan records; a plan lists store objects in sealed pages.
use super::*;
use crate::core::index::StoreId;
use crate::core::index::finality::retained_state::PageList;

/// Exact list of store objects that an anchor may allow to be deleted.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReclamationPlan {
    /// Head anchor against which the plan was built.
    #[serde(with = "crate::core::crypto::text::blake3")]
    pub previous_anchor: [u8; 32],
    /// Store the plan applies to.
    pub store: StoreId,
    /// Dead packs to delete (`PageKind = 64`); empty when absent.
    pub dead_packs: PageList,
    /// Repacked packs with survivor proofs (`PageKind = 65`); empty when absent.
    pub repacked_packs: PageList,
    /// Superseded checkpoint/page/recovery references (`PageKind = 66`); empty when absent.
    pub superseded_objects: PageList,
    /// Number of objects proposed for deletion across all three lists.
    pub delete_count: u64,
    /// Sum of the lengths of those objects.
    pub delete_bytes: u64,
    /// Planner's clock at planning, in Unix epoch milliseconds.
    pub not_before_epoch_ms: u64,
}

impl ReclamationPlan {
    pub(in crate::core) fn validate(&self) -> Result<()> {
        if self.previous_anchor == [0; 32] {
            return Err(invalid("Reclamation plan names no previous anchor"));
        }
        if self.store.0 == [0; 16] {
            return Err(invalid("Reclamation plan names no store"));
        }
        self.dead_packs.to_proto()?;
        self.repacked_packs.to_proto()?;
        self.superseded_objects.to_proto()?;
        if self.dead_packs.is_empty()
            && self.repacked_packs.is_empty()
            && self.superseded_objects.is_empty()
        {
            return Err(invalid("Reclamation plan lists no page lists"));
        }
        if self.delete_count == 0 {
            return Err(invalid("Reclamation plan lists no object"));
        }
        Ok(())
    }

    pub(in crate::core) fn to_proto(&self) -> Result<pb::ReclamationPlan> {
        self.validate()?;
        Ok(pb::ReclamationPlan {
            previous_anchor: Some(values::digest_to_proto(&self.previous_anchor)),
            store_id: self.store.0.to_vec(),
            dead_packs: self.dead_packs.to_proto()?,
            repacked_packs: self.repacked_packs.to_proto()?,
            superseded_objects: self.superseded_objects.to_proto()?,
            delete_count: self.delete_count,
            delete_bytes: self.delete_bytes,
            not_before_epoch_ms: self.not_before_epoch_ms,
        })
    }

    pub(in crate::core) fn from_proto(value: &pb::ReclamationPlan) -> Result<Self> {
        let plan = Self {
            previous_anchor: values::digest_from_proto(required(
                value.previous_anchor.as_ref(),
                "reclamation previous anchor",
            )?)?,
            store: StoreId(crate::core::helpers::try_bytes_into(&value.store_id)?),
            dead_packs: PageList::from_proto(value.dead_packs.as_ref())?,
            repacked_packs: PageList::from_proto(value.repacked_packs.as_ref())?,
            superseded_objects: PageList::from_proto(value.superseded_objects.as_ref())?,
            delete_count: value.delete_count,
            delete_bytes: value.delete_bytes,
            not_before_epoch_ms: value.not_before_epoch_ms,
        };
        plan.validate()?;
        Ok(plan)
    }

    /// Canonical `ReclamationPlan` message bytes (inner message, matching `AnchorCandidate`).
    pub(in crate::core) fn canonical_bytes(&self) -> Result<Vec<u8>> {
        Ok(self.to_proto()?.encode_to_vec())
    }

    /// Plan identity: `derive_key("cipherfs reclamation plan v1", canonical_ReclamationPlan_bytes)`.
    pub(in crate::core) fn identity(&self) -> Result<[u8; 32]> {
        Ok(blake3::derive_key(
            crate::core::format::labels::RECLAMATION_PLAN,
            &self.canonical_bytes()?,
        ))
    }
}

/// An executor's confirmation that an accepted plan's objects are absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReclamationCompleted {
    /// Identity of the completed plan.
    #[serde(with = "crate::core::crypto::text::blake3")]
    pub plan: [u8; 32],
}

impl ReclamationCompleted {
    pub(in crate::core) fn validate(&self) -> Result<()> {
        if self.plan == [0; 32] {
            return Err(invalid("Reclamation completion names no plan"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::IndexRecord;
    use crate::core::wire::records::{decode_record, encode_record};

    fn plan() -> ReclamationPlan {
        ReclamationPlan {
            previous_anchor: [1; 32],
            store: StoreId([2; 16]),
            dead_packs: PageList {
                count: 1,
                depth: 0,
                top: Some(ObjectName::CheckpointData {
                    hash: [3; 32],
                    len: 128,
                }),
            },
            repacked_packs: PageList::default(),
            superseded_objects: PageList::default(),
            delete_count: 5,
            delete_bytes: 6,
            not_before_epoch_ms: 7,
        }
    }

    fn refused(record: IndexRecord) -> bool {
        encode_record(&record, DeviceId([9; 32])).is_err()
    }

    #[test]
    fn plan_and_completion_round_trip() -> Result<()> {
        let author = DeviceId([9; 32]);
        for record in [
            IndexRecord::ReclamationPlan(plan()),
            IndexRecord::ReclamationCompleted(ReclamationCompleted { plan: [8; 32] }),
        ] {
            let body = encode_record(&record, author)?;
            assert_eq!(decode_record(&body, author)?, record);
        }
        Ok(())
    }

    #[test]
    fn plan_identity_hashes_canonical_inner_bytes() -> Result<()> {
        let inner = plan().canonical_bytes()?;
        assert_eq!(
            blake3::derive_key("cipherfs reclamation plan v1", &inner),
            plan().identity()?
        );
        let mut other = plan();
        other.delete_bytes += 1;
        assert_ne!(other.identity()?, plan().identity()?);
        Ok(())
    }

    #[test]
    fn plan_without_store_or_pages_is_refused() {
        let mut no_store = plan();
        no_store.store = StoreId([0; 16]);
        let mut no_pages = plan();
        no_pages.dead_packs = PageList::default();
        let mut wrong_kind = plan();
        wrong_kind.dead_packs.top = Some(ObjectName::Store(StoreId([2; 16])));
        let mut empty = plan();
        empty.delete_count = 0;
        let mut no_anchor = plan();
        no_anchor.previous_anchor = [0; 32];
        for bad in [no_store, no_pages, wrong_kind, empty, no_anchor] {
            assert!(refused(IndexRecord::ReclamationPlan(bad)));
        }
    }

    #[test]
    fn plan_with_an_empty_store_field_does_not_decode() -> Result<()> {
        use crate::core::wire::{generated as pb, index::*};
        use prost::Message;
        let valid = plan();
        let body = pb::IndexRecordBody {
            kind: Some(pb::index_record_body::Kind::ReclamationPlan(
                pb::ReclamationPlan {
                    previous_anchor: Some(digest_to_proto(&valid.previous_anchor)),
                    store_id: Vec::new(),
                    dead_packs: valid.dead_packs.to_proto()?,
                    repacked_packs: None,
                    superseded_objects: None,
                    delete_count: 1,
                    delete_bytes: 1,
                    not_before_epoch_ms: 1,
                },
            )),
        }
        .encode_to_vec();
        assert!(
            decode_record(
                &crate::core::wire::HashedBytes::new(body),
                DeviceId([9; 32])
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn noncanonical_plan_record_does_not_decode() -> Result<()> {
        let canonical = encode_record(&IndexRecord::ReclamationPlan(plan()), DeviceId([9; 32]))?;
        // Append an unknown varint field inside IndexRecordBody.
        let mut with_outer_unknown = canonical.body().to_vec();
        with_outer_unknown.extend_from_slice(&[0xf8, 0x07, 0x01]);
        assert!(
            decode_record(
                &crate::core::wire::HashedBytes::new(with_outer_unknown),
                DeviceId([9; 32])
            )
            .is_err()
        );
        // Append an unknown field inside the inner ReclamationPlan message.
        let mut inner = Vec::new();
        let mut raw = canonical.body();
        let (tag, wire) = prost::encoding::decode_key(&mut raw).map_err(|_| invalid("tag"))?;
        assert_eq!(
            (tag, wire),
            (115, prost::encoding::WireType::LengthDelimited)
        );
        let len = prost::encoding::decode_varint(&mut raw).map_err(|_| invalid("len"))? as usize;
        inner.extend_from_slice(&raw[..len]);
        inner.extend_from_slice(&[0xf8, 0x07, 0x01]);
        let mut with_inner_unknown = Vec::new();
        prost::encoding::encode_key(
            115,
            prost::encoding::WireType::LengthDelimited,
            &mut with_inner_unknown,
        );
        prost::encoding::encode_varint(inner.len() as u64, &mut with_inner_unknown);
        with_inner_unknown.extend_from_slice(&inner);
        assert!(
            decode_record(
                &crate::core::wire::HashedBytes::new(with_inner_unknown),
                DeviceId([9; 32])
            )
            .is_err()
        );
        Ok(())
    }
}
