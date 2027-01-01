//! A private-generation count before retaining an unknown late parent.
use super::*;
use crate::core::wire::WireValue;
use prost::Message;

pub(in crate::core) const MAX_BYTES: usize = 256;

#[derive(Clone)]
pub(in crate::core) struct Count(pub(in crate::core) pb::LocalCheckpointChildCount);

fn invalid() -> Error {
    Error::Corrupted("Late-parent count or source differs".into())
}
impl WireValue for Count {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        if p.version_id.len() != 32
            || p.source_position.len() != 44
            || p.source_position[32..40] == [0; 8]
            || u32::from_be_bytes(crate::core::helpers::try_bytes_into(
                &p.source_position[40..],
            )?) as usize
                >= crate::core::storage::unpublished::SOURCE_RECORD_MAX_COUNT
            || p.after_child_id.as_ref().is_some_and(|v| v.len() != 32)
            || (p.processed_child_count == 0) != p.after_child_id.is_none()
            || p.after_child_id.as_deref() == Some(p.version_id.as_slice())
        {
            return Err(invalid());
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid());
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid());
        }
        let p = Self(crate::core::wire::decode_message(bytes)?);
        if p.encode_wire()? != bytes {
            return Err(invalid());
        }
        Ok(p)
    }
}
pub(in crate::core) fn fresh(id: VersionId, source_position: Vec<u8>) -> Result<Count> {
    let count = Count(pb::LocalCheckpointChildCount {
        version_id: id.0.to_vec(),
        source_position,
        ..Default::default()
    });
    count.encode_wire()?;
    Ok(count)
}

pub(in crate::core) fn needed(tx: &(impl TxRead + ?Sized), id: &VersionId) -> Result<bool> {
    Ok(entry_store::location(tx, id)?.is_none())
}

/// The caller checks that the parent is absent before starting or restoring the
/// cursor and owns the fenced generation until retention. No original effects
/// run while counting; independent execution replay proves the exact prefix.
pub(in crate::core) fn advance(
    tx: &WriteTx<'_>,
    count: &mut Count,
    maximum_count: u64,
) -> Result<()> {
    count.encode_wire()?;
    let id = VersionId(crate::core::helpers::try_bytes_into(&count.0.version_id)?);
    if count.0.processed_child_count > maximum_count {
        return Err(invalid());
    }
    if count.0.complete {
        return Ok(());
    }
    let mut start = id.0.to_vec();
    if let Some(after) = &count.0.after_child_id {
        start.extend_from_slice(after);
        start.push(0);
    }
    let row = tx.first_raw_bounded(Table::VersionChildren, &start, Some(&end(&id)), 64, 128)?;
    if let Some((key, sealed)) = row {
        let child = child_id(&id, &key)?;
        let _: u64 = tx.open_sealed(Table::VersionChildren, &key, &sealed)?;
        if child == id
            || (count.0.after_child_id.is_some()
                && child.0.as_slice() <= count.0.after_child_id.as_deref().unwrap_or_default())
        {
            return Err(invalid());
        }
        let next = count
            .0
            .processed_child_count
            .checked_add(1)
            .filter(|n| *n <= maximum_count)
            .ok_or_else(invalid)?;
        count.0.processed_child_count = next;
        count.0.after_child_id = Some(child.0.to_vec());
    } else {
        count.0.complete = true;
    }
    Ok(())
}

pub(in crate::core) fn require_source(count: &Count, version: &StoredVersion) -> Result<u64> {
    count.encode_wire()?;
    let mut position =
        super::super::metadata_store::segment_key(&version.device, version.seq).to_vec();
    position.extend_from_slice(&version.ordinal.to_be_bytes());
    if !count.0.complete
        || count.0.version_id != version.record.id.0
        || count.0.source_position != position
    {
        return Err(invalid());
    }
    Ok(count.0.processed_child_count)
}
