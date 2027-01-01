//! Bounded local reverse-location groups with independent member fences.

use super::kv::KvReadableTable;
use super::local_crypto::LocalCrypto;
use super::metadata_store::{Table, TxRead, WriteTx, db_error};
use crate::core::helpers::try_bytes_into;
use crate::core::wire::{WireValue, metadata_generated::LocalVersionLocation};
use crate::core::{Error, Result};

const DOMAIN: &str = "version_locations/group";
pub(super) const MARKER: u8 = 0;
pub(super) const MAX_BYTES: usize = 256;
pub(super) const CAPACITY: usize = 4;
const ID_BYTES: usize = 32;
const OWNER_BYTES: usize = 16;
const STAMP_BYTES: usize = 12;
const MEMBER_BYTES: usize = OWNER_BYTES + STAMP_BYTES;
const TAIL_BYTES: usize = ID_BYTES + MEMBER_BYTES;
const FLAGS: u8 = 0x1f;
const COUNT_KEY: &[u8] = &[];

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Member {
    pub(super) id: [u8; ID_BYTES],
    owner: [u8; OWNER_BYTES],
    stamp: [u8; STAMP_BYTES],
}

impl Member {
    pub(super) fn try_new(id: [u8; ID_BYTES], row: &LocalVersionLocation) -> Result<Option<Self>> {
        if row.children_count != 0
            || row.unpublished_source_count > 1
            || row.retirement_source_count != 0
            || row.shared_release_next_ordinal.is_some()
            || row.comparison_source.is_some()
        {
            return Ok(None);
        }
        let owner = try_bytes_into(&row.file_id)?;
        let mut stamp = [0; STAMP_BYTES];
        crate::core::crypto::fill_random(&mut stamp)?;
        stamp[0] = (stamp[0] & !FLAGS)
            | u8::from(row.active)
            | (u8::from(row.current) << 1)
            | (u8::from(row.has_archived_input) << 2)
            | (u8::from(row.shared_references_held) << 3)
            | ((row.unpublished_source_count as u8) << 4);
        Ok(Some(Self { id, owner, stamp }))
    }

    pub(super) fn row(&self) -> LocalVersionLocation {
        LocalVersionLocation {
            file_id: self.owner.to_vec(),
            active: self.stamp[0] & 1 != 0,
            current: self.stamp[0] & 2 != 0,
            has_archived_input: self.stamp[0] & 4 != 0,
            shared_references_held: self.stamp[0] & 8 != 0,
            unpublished_source_count: u64::from(self.stamp[0] & 16 != 0),
            ..Default::default()
        }
    }

    pub(super) fn fence(&self, crypto: &LocalCrypto) -> [u8; 32] {
        let identity = [self.id.as_slice(), &self.owner, &self.stamp].concat();
        crypto.lookup(
            crate::core::format::labels::VERSION_LOCATION_FENCE,
            &identity,
        )
    }
}

fn invalid() -> Error {
    Error::Corrupted("Invalid version location group".into())
}

fn sorted(members: &[Member]) -> bool {
    members.windows(2).all(|pair| pair[0].id < pair[1].id)
}

pub(super) fn seal(crypto: &LocalCrypto, members: &[Member]) -> Result<Vec<u8>> {
    if members.is_empty() || members.len() > CAPACITY || !sorted(members) {
        return Err(invalid());
    }
    let mut plaintext = zeroize::Zeroizing::new(Vec::with_capacity(
        MEMBER_BYTES + (members.len() - 1) * TAIL_BYTES,
    ));
    for (position, member) in members.iter().enumerate() {
        if position != 0 {
            plaintext.extend_from_slice(&member.id);
        }
        plaintext.extend_from_slice(&member.owner);
        plaintext.extend_from_slice(&member.stamp);
    }
    let sealed = crypto.seal(DOMAIN, &members[0].id, &plaintext)?;
    if sealed.len() >= MAX_BYTES {
        return Err(invalid());
    }
    Ok([&[MARKER], sealed.as_slice()].concat())
}

pub(super) fn open(
    crypto: &LocalCrypto,
    first: [u8; ID_BYTES],
    value: &[u8],
) -> Result<Vec<Member>> {
    if value.len() > MAX_BYTES {
        return Err(invalid());
    }
    let sealed = value.strip_prefix(&[MARKER]).ok_or_else(invalid)?;
    let plain = crypto.open(DOMAIN, &first, sealed)?;
    let (head, tail) = plain.split_at_checked(MEMBER_BYTES).ok_or_else(invalid)?;
    let trailing_bytes = tail.chunks_exact(TAIL_BYTES);
    if !trailing_bytes.remainder().is_empty() || trailing_bytes.len() >= CAPACITY {
        return Err(invalid());
    }

    let member = |id, body: &[u8]| -> Result<Member> {
        let (owner, stamp) = body.split_at(OWNER_BYTES);
        Ok(Member {
            id,
            owner: try_bytes_into(owner)?,
            stamp: try_bytes_into(stamp)?,
        })
    };
    let mut members = Vec::with_capacity(1 + trailing_bytes.len());
    members.push(member(first, head)?);
    for item in trailing_bytes {
        let (id, body) = item.split_at(ID_BYTES);
        members.push(member(try_bytes_into(id)?, body)?);
    }
    if !sorted(&members) {
        return Err(invalid());
    }
    Ok(members)
}

pub(super) type PhysicalRow = ([u8; ID_BYTES], Vec<u8>);

pub(super) fn predecessor(
    table: &impl KvReadableTable,
    id: &[u8; ID_BYTES],
) -> Result<Option<PhysicalRow>> {
    let Some(row) = table
        .range([0; ID_BYTES].as_slice()..=id.as_slice())
        .map_err(db_error)?
        .next_back()
    else {
        return Ok(None);
    };
    let (key, value) = row.map_err(db_error)?;
    let key = try_bytes_into(key.value())?;
    let bytes = value.value();
    if bytes.len() > MAX_BYTES {
        return Err(invalid());
    }
    if &key != id && !is_group(bytes) {
        return Ok(None);
    }
    Ok(Some((key, bytes.to_vec())))
}

pub(super) fn is_group(value: &[u8]) -> bool {
    value.first() == Some(&MARKER)
}

pub(in crate::core) fn count(tx: &impl TxRead) -> Result<u64> {
    Ok(tx
        .get_sealed_bounded(Table::VersionIndex, COUNT_KEY, MAX_BYTES)?
        .unwrap_or(0))
}

fn next_count(tx: &WriteTx<'_>, delta: i64) -> Result<Vec<u8>> {
    let next = count(tx)?.checked_add_signed(delta).ok_or_else(invalid)?;
    tx.crypto()
        .seal(Table::VersionIndex.name(), COUNT_KEY, &next.encode_wire()?)
}

fn write_count(tx: &WriteTx<'_>, sealed: &[u8]) -> Result<()> {
    tx.insert_raw(Table::VersionIndex, COUNT_KEY, sealed)
}

pub(super) fn put(tx: &WriteTx<'_>, key: &[u8], bytes: &[u8]) -> Result<()> {
    let id = try_bytes_into(key)?;
    if tx.version_locations_ungrouped() {
        // LSM-Tree / non-grouped backend: store one exact-key sealed row per VersionId
        // so point lookups hit Bloom filters directly instead of predecessor range scans.
        let existing = tx.get_raw_bounded(Table::VersionIndex, &id, MAX_BYTES)?;
        if let Some(stored) = existing {
            let previous = tx.crypto().open(Table::VersionIndex.name(), &id, &stored)?;
            if previous.as_slice() == bytes {
                return Ok(());
            }
            let standalone = seal_exception(tx.crypto(), &id, bytes)?;
            return tx.insert_raw(Table::VersionIndex, &id, &standalone);
        }
        let next_count = next_count(tx, 1)?;
        let standalone = seal_exception(tx.crypto(), &id, bytes)?;
        tx.insert_raw(Table::VersionIndex, &id, &standalone)?;
        return write_count(tx, &next_count);
    }
    let row = LocalVersionLocation::decode_wire(bytes)?;
    let candidate = Member::try_new(id, &row)?;
    let physical = tx.version_location_predecessor(&id)?;

    if let Some((first, stored)) = physical {
        if is_group(&stored) {
            let mut members = open(tx.crypto(), first, &stored)?;
            let position = members.binary_search_by_key(&id, |member| member.id);
            match (position, candidate.as_ref()) {
                (Ok(position), Some(candidate)) => {
                    if members[position].row() == row {
                        return Ok(());
                    }
                    members[position] = candidate.clone();
                    return replace(tx, first, &[&members]);
                }
                (Err(position), Some(candidate)) => {
                    let next_count = next_count(tx, 1)?;
                    members.insert(position, candidate.clone());
                    if members.len() <= CAPACITY {
                        replace(tx, first, &[&members])?;
                    } else {
                        let split = if position == CAPACITY { CAPACITY } else { 3 };
                        replace(tx, first, &[&members[..split], &members[split..]])?;
                    }
                    return write_count(tx, &next_count);
                }
                (Ok(position), None) => {
                    let exceptional = seal_exception(tx.crypto(), &id, bytes)?;
                    let groups = [&members[..position], &members[position + 1..]];
                    replace(tx, first, &groups)?;
                    return tx.insert_raw(Table::VersionIndex, &id, &exceptional);
                }
                (Err(position), None) if position < members.len() => {
                    let next_count = next_count(tx, 1)?;
                    let exceptional = seal_exception(tx.crypto(), &id, bytes)?;
                    let groups = [&members[..position], &members[position..]];
                    replace(tx, first, &groups)?;
                    tx.insert_raw(Table::VersionIndex, &id, &exceptional)?;
                    return write_count(tx, &next_count);
                }
                (Err(_), None) => (),
            }
        } else if first == id {
            // Keep a standalone address stable while a shadow reset edits flags.
            let previous = tx.crypto().open(Table::VersionIndex.name(), &id, &stored)?;
            if previous.as_slice() == bytes {
                return Ok(());
            }
            let exceptional = seal_exception(tx.crypto(), &id, bytes)?;
            return tx.insert_raw(Table::VersionIndex, &id, &exceptional);
        }
    }
    let next_count = next_count(tx, 1)?;
    let sealed = match candidate {
        Some(candidate) => seal(tx.crypto(), &[candidate])?,
        None => seal_exception(tx.crypto(), &id, bytes)?,
    };
    tx.insert_raw(Table::VersionIndex, &id, &sealed)?;
    write_count(tx, &next_count)
}

fn seal_exception(crypto: &LocalCrypto, id: &[u8; ID_BYTES], bytes: &[u8]) -> Result<Vec<u8>> {
    let sealed = crypto.seal(Table::VersionIndex.name(), id, bytes)?;
    if sealed.len() > MAX_BYTES {
        return Err(invalid());
    }
    Ok(sealed)
}

fn replace(tx: &WriteTx<'_>, first: [u8; ID_BYTES], groups: &[&[Member]]) -> Result<()> {
    let sealed = groups
        .iter()
        .filter(|members| !members.is_empty())
        .map(|members| Ok((members[0].id, seal(tx.crypto(), members)?)))
        .collect::<Result<Vec<_>>>()?;
    if sealed.first().is_none_or(|(key, _)| *key != first) {
        tx.delete_raw(Table::VersionIndex, &first)?;
    }
    for (key, value) in sealed {
        tx.insert_raw(Table::VersionIndex, &key, &value)?;
    }
    Ok(())
}

pub(super) fn remove(tx: &WriteTx<'_>, key: &[u8]) -> Result<()> {
    let id = try_bytes_into(key)?;
    let physical = tx.version_location_predecessor(&id)?;
    let Some((first, value)) = physical else {
        return Ok(());
    };
    if !is_group(&value) {
        return if first == id {
            let next_count = next_count(tx, -1)?;
            tx.delete_raw(Table::VersionIndex, &id)?;
            write_count(tx, &next_count)
        } else {
            Ok(())
        };
    }
    let mut members = open(tx.crypto(), first, &value)?;
    if let Ok(position) = members.binary_search_by_key(&id, |member| member.id) {
        let next_count = next_count(tx, -1)?;
        members.remove(position);
        replace(tx, first, &[&members])?;
        write_count(tx, &next_count)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::VersionId;
    use crate::core::storage::{MetadataStore, entry_store};

    #[test]
    fn version_location_group_caps_physical_reads_and_retains_other_members_fences() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut db = MetadataStore::create(root.path().join("metadata.redb"))?;
        db.unlock(&[7; 32], false)?;
        let tx = db.write()?;
        let row = LocalVersionLocation {
            file_id: vec![9; 16],
            active: true,
            current: true,
            shared_references_held: true,
            ..Default::default()
        };
        for tag in [1, 3, 5, 7] {
            tx.put_sealed(Table::VersionIndex, &[tag; 32], &row)?;
        }
        let id = VersionId([7; 32]);
        let (saved, fence) = entry_store::location_with_fence(&tx, &id)?.ok_or(Error::Aborted)?;
        assert_eq!(saved, row);
        let (anchor, wire) = tx
            .version_location_predecessor(&id.0)?
            .ok_or(Error::Aborted)?;
        assert_eq!(anchor, [1; 32]);
        assert_eq!(wire.len(), MAX_BYTES);
        assert!(open(tx.crypto(), [2; 32], &wire).is_err());
        let mut tampered = wire;
        tampered[100] ^= 1;
        assert!(open(tx.crypto(), anchor, &tampered).is_err());

        tx.put_sealed(Table::VersionIndex, &[4; 32], &row)?;
        let page = entry_store::location_page(&tx, Some(&[3; 32]), 3)?;
        assert_eq!(
            page.iter().map(|(key, _, _)| key[0]).collect::<Vec<_>>(),
            vec![4, 5, 7]
        );
        let mut exception = row.clone();
        exception.shared_references_held = false;
        exception.shared_release_next_ordinal = Some(13);
        tx.put_sealed(Table::VersionIndex, &[5; 32], &exception)?;
        assert_eq!(
            entry_store::location(&tx, &VersionId([5; 32]))?,
            Some(exception)
        );
        let inserted_exception = LocalVersionLocation {
            children_count: 2,
            ..row.clone()
        };
        tx.put_sealed(Table::VersionIndex, &[2; 32], &inserted_exception)?;
        let page = entry_store::location_page(&tx, None, 6)?;
        assert_eq!(
            page.iter().map(|(key, _, _)| key[0]).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 7]
        );
        assert_eq!(page[1].1, inserted_exception);
        tx.remove_raw(Table::VersionIndex, &[1; 32])?;
        assert_eq!(entry_store::location(&tx, &VersionId([1; 32]))?, None);
        assert_eq!(count(&tx)?, 5);
        tx.commit()?;

        let tx = db.read()?;
        assert_eq!(
            entry_store::location_with_fence(&tx, &id)?,
            Some((row, fence))
        );
        Ok(())
    }
    #[cfg(feature = "work-metrics")]
    #[test]
    fn version_location_group_authenticates_the_cold_original_within_one_kib() -> Result<()> {
        use crate::core::index::{
            DeviceId, FileId, IndexRecord, KeyEpoch, VersionBody, VersionRecord,
        };
        use crate::core::storage::metadata_store::StoredVersion;
        use crate::core::work_metrics::WorkMeasurement;

        let root = tempfile::tempdir()?;
        let mut db = MetadataStore::create(root.path().join("metadata.redb"))?;
        db.unlock(&[7; 32], false)?;
        let tx = db.write()?;
        let device = DeviceId([17; 32]);
        let originals = [1, 2, 3, 4].map(|tag| {
            VersionRecord::new(
                FileId([tag; 16]),
                vec![],
                "file".into(),
                VersionBody::FileTombstone,
            )
        });
        let mut originals = originals.into_iter().collect::<Result<Vec<_>>>()?;
        originals.sort_by_key(|record| record.id);
        for (position, record) in originals.iter().enumerate() {
            let original_record_body = crate::core::index::encode_record_body(
                &IndexRecord::Version(record.clone()),
                device,
            )?;
            tx.put_version(&StoredVersion {
                record: record.clone(),
                device,
                seq: position as u64 + 1,
                ordinal: 0,
                epoch: KeyEpoch([0; 32]),
                time_ms: 1,
                original_record_body,
            })?;
        }
        tx.commit()?;

        let expected = &originals[3];
        let reader = db.read()?;
        let observation = std::env::var_os("CIPHERFS_MEASURE_VERSION_LOCATION")
            .map(|_| WorkMeasurement::begin_thread())
            .transpose()?;
        let version = reader.version(&expected.id)?.ok_or(Error::Aborted)?;
        assert_eq!(version.record.id, expected.id);
        assert_eq!(version.record.file, expected.file);
        if let Some(observation) = observation {
            let work = observation.finish();
            assert!(work.metadata_value_read_bytes <= 1024, "{work:?}");
            assert_eq!(work.metadata_max_value_read_bytes, MAX_BYTES as u64);
            println!(
                "Cold reverse lookup read {} metadata value bytes",
                work.metadata_value_read_bytes
            );
        }
        Ok(())
    }
}
