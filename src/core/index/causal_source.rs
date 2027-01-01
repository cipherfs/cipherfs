//! Original source context for record effects; this is not an admission capability.
use crate::core::index::{DeviceId, KeyEpoch, Segment, SegmentRef};
use crate::core::storage::metadata_store::TxRead;
use crate::core::{Error, Result};
use std::borrow::Cow;

/// The exact original causal facts needed by control records, without inventing
/// a segment body, signature, record list or original dependency encoding.
pub(in crate::core) struct CausalSource<'a> {
    pub(in crate::core) device: DeviceId,
    pub(in crate::core) seq: u64,
    pub(in crate::core) epoch: KeyEpoch,
    pub(in crate::core) frontier: Cow<'a, [SegmentRef]>,
}
impl<'a> CausalSource<'a> {
    /// The ordinary admission caller already authenticated the complete segment
    /// and rebuilt its complete past.
    pub(in crate::core) fn from_segment(source: &Segment, past: &'a [SegmentRef]) -> Self {
        Self {
            device: source.device,
            seq: source.seq,
            epoch: source.epoch,
            frontier: Cow::Borrowed(past),
        }
    }
}
impl CausalSource<'static> {
    /// Read exact immutable native source facts. The materializer must separately
    /// establish original provenance, the complete applied cut and current membership.
    pub(in crate::core) fn read(tx: &impl TxRead, reference: SegmentRef) -> Result<Self> {
        let meta = tx
            .segment_meta(&reference.device, reference.seq)?
            .ok_or_else(|| {
                Error::Corrupted("Original control source metadata is missing".into())
            })?;
        if reference.seq == 0
            || meta.hash != reference.hash
            || tx.segment_hash(&reference.device, reference.seq)? != Some(reference.hash)
        {
            return Err(Error::Corrupted(
                "Original control source differs from its permanent position".into(),
            ));
        }
        let frontier = crate::core::storage::source_clocks::read(tx, reference)?;
        Ok(Self {
            device: reference.device,
            seq: reference.seq,
            epoch: meta.epoch,
            frontier: Cow::Owned(frontier),
        })
    }
}
