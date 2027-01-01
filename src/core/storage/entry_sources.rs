//! Bounded receipts for the authenticated segment identity shared by current entries.

use super::metadata_store::{
    StoredVersion, Table, TxRead, WriteTx, decode_segment_key, segment_key,
};
use crate::core::helpers::try_bytes_into;
use crate::core::index::{KeyEpoch, SegmentRef};
use crate::core::{Error, Result};

pub(super) const HANDLE_BYTES: usize = 16;
const RECEIPT_BYTES: usize = 88;
const SEALED_MAX_BYTES: usize = 144;
pub(super) const MAX_READ_BYTES: usize = SEALED_MAX_BYTES + 32;

type Source = (SegmentRef, KeyEpoch);

fn handle(hash: &[u8; 32]) -> &[u8] {
    &hash[..HANDLE_BYTES]
}

fn receipt(bytes: &[u8], key: &[u8]) -> Result<Source> {
    if bytes.len() != RECEIPT_BYTES || key.len() != HANDLE_BYTES {
        return Err(Error::Corrupted(
            "Invalid current entry source receipt".into(),
        ));
    }
    let (device, seq) = decode_segment_key(&bytes[..40])?;
    let mut hash = [0; 32];
    hash[..HANDLE_BYTES].copy_from_slice(key);
    hash[HANDLE_BYTES..].copy_from_slice(&bytes[40..56]);
    let epoch = KeyEpoch(try_bytes_into(&bytes[56..])?);
    Ok((SegmentRef { device, seq, hash }, epoch))
}

/// Called only after authenticating the signed header or admitting the source descriptor.
pub(in crate::core) fn retain(tx: &WriteTx<'_>, source: SegmentRef, epoch: KeyEpoch) -> Result<()> {
    let key = handle(&source.hash);
    if let Some(((prior, prior_epoch), _)) = read(tx, key)? {
        if prior == source && prior_epoch != epoch {
            return Err(Error::Corrupted(
                "Current entry source epoch changed".into(),
            ));
        }
        // The existing mapping is immutable. A colliding source uses explicit inputs.
        return Ok(());
    }
    let mut bytes = [0; RECEIPT_BYTES];
    bytes[..40].copy_from_slice(&segment_key(&source.device, source.seq));
    bytes[40..56].copy_from_slice(&source.hash[HANDLE_BYTES..]);
    bytes[56..].copy_from_slice(&epoch.0);
    let sealed = tx.crypto().seal(Table::EntrySources.name(), key, &bytes)?;
    tx.put_raw(Table::EntrySources, key, &sealed)
}

pub(super) fn resolve(tx: &impl TxRead, key: &[u8]) -> Result<(Source, usize)> {
    let ((source, epoch), receipt_bytes) = read(tx, key)?
        .ok_or_else(|| Error::Corrupted("Current entry source receipt is missing".into()))?;
    let permanent = tx.get_raw_bounded(
        Table::SegmentHashes,
        &segment_key(&source.device, source.seq),
        32,
    )?;
    if permanent.as_deref() != Some(source.hash.as_slice()) {
        return Err(Error::Corrupted(
            "Current entry source differs from permanent hash".into(),
        ));
    }
    Ok(((source, epoch), receipt_bytes + 32))
}

fn read(tx: &impl TxRead, key: &[u8]) -> Result<Option<(Source, usize)>> {
    tx.get_raw_bounded(Table::EntrySources, key, SEALED_MAX_BYTES)?
        .map(|sealed| {
            let bytes = tx.crypto().open(Table::EntrySources.name(), key, &sealed)?;
            Ok((receipt(&bytes, key)?, sealed.len()))
        })
        .transpose()
}

/// Read the epoch of an exact admitted position through its permanent hash.
pub(super) fn for_position(tx: &impl TxRead, position: &[u8; 40]) -> Result<Option<Source>> {
    let Some(hash) = tx.get_raw_bounded(Table::SegmentHashes, position, 32)? else {
        return Ok(None);
    };
    let hash = try_bytes_into(&hash)?;
    Ok(read(tx, handle(&hash))?
        .map(|(source, _)| source)
        .filter(|(source, _)| {
            source.hash == hash && segment_key(&source.device, source.seq) == *position
        }))
}

pub(super) fn for_input(
    tx: &impl TxRead,
    input: &StoredVersion,
) -> Result<Option<[u8; HANDLE_BYTES]>> {
    let Some(hash) = tx.segment_hash(&input.device, input.seq)? else {
        return Ok(None);
    };
    let key = try_bytes_into(handle(&hash))?;
    let expected = SegmentRef {
        device: input.device,
        seq: input.seq,
        hash,
    };
    match read(tx, &key)? {
        Some(((source, epoch), _)) if source == expected => {
            if epoch != input.epoch {
                return Err(Error::Corrupted(
                    "Current input disagrees with its source epoch".into(),
                ));
            }
            Ok(Some(key))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::DeviceId;
    use crate::core::storage::MetadataStore;

    #[test]
    fn entry_source_checks_its_seal_and_permanent_position() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut db = MetadataStore::create(root.path().join("metadata.redb"))?;
        db.unlock(&[7; 32], false)?;
        let tx = db.write()?;
        let source = SegmentRef {
            device: DeviceId([1; 32]),
            seq: 7,
            hash: [2; 32],
        };
        let epoch = KeyEpoch([3; 32]);
        let position = segment_key(&source.device, source.seq);
        let key = handle(&source.hash);
        tx.put_raw(Table::SegmentHashes, &position, &source.hash)?;
        retain(&tx, source, epoch)?;
        let ((observed, observed_epoch), read_bytes) = resolve(&tx, key)?;
        assert_eq!((observed, observed_epoch), (source, epoch));
        assert!(read_bytes <= MAX_READ_BYTES);
        assert!(retain(&tx, source, KeyEpoch([0; 32])).is_err());
        let mut collision = source;
        collision.hash[HANDLE_BYTES] ^= 1;
        retain(&tx, collision, epoch)?;
        assert_eq!(resolve(&tx, key)?.0, (source, epoch));
        let sealed = tx.get_raw(Table::EntrySources, key)?.unwrap();
        tx.put_raw(Table::EntrySources, &[4; HANDLE_BYTES], &sealed)?;
        assert!(resolve(&tx, &[4; HANDLE_BYTES]).is_err());
        tx.remove_raw(Table::SegmentHashes, &position)?;
        assert!(resolve(&tx, key).is_err());
        Ok(())
    }
}
