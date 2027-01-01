//! Fixed wrapper metadata and exact body spans from authenticated source pages.
use super::super::local_value_pages::SourceReader;
use super::*;

pub(in crate::core::storage) struct Header {
    pub(in crate::core::storage) source: SegmentRef,
    pub(in crate::core::storage) ordinal: u32,
    pub(in crate::core::storage) epoch: KeyEpoch,
    pub(in crate::core::storage) record: pb::LocalValueSpan,
}

impl Header {
    /// Discover the three mandatory prefix fields without touching the body or
    /// trailing page. The small scalar suffix closes during sequential copying.
    pub(in crate::core::storage) fn read<T: TxRead>(
        reader: &mut SourceReader<'_, T>,
        key: &[u8],
    ) -> Result<Option<Self>> {
        let end = reader.length_bytes();
        if key.len() != 44 || key[32..40] == [0; 8] || end > ORIGINAL_MAX_BYTES as u64 {
            return Err(invalid("Invalid merged original source range"));
        }
        let mut at = 0;
        let mut hash = [0; 32];
        let mut epoch = [0; 32];
        let mut record = pb::LocalValueSpan::default();
        for number in 1..=3 {
            let Some(field) = super::super::original_input_scan::field(reader, at, end)? else {
                return Ok(None);
            };
            if field.number != number
                || field.wire != 2
                || field.span.offset_bytes
                    != at + 1 + prost::encoding::encoded_len_varint(field.span.length_bytes) as u64
                || (number <= 2 && field.span.length_bytes != 32)
                || (number == 3
                    && (field.span.length_bytes == 0
                        || field.span.length_bytes
                            > crate::core::index::segment::MAX_SEGMENT_BYTES as u64))
            {
                return Err(invalid("Noncanonical merged original prefix"));
            }
            if number == 3 {
                record = field.span;
            } else {
                let Some(bytes) = reader.read(field.span.offset_bytes, 32)? else {
                    return Ok(None);
                };
                let identity = crate::core::helpers::try_bytes_into::<32>(&bytes)?;
                if number == 1 {
                    hash = identity;
                } else {
                    epoch = identity;
                }
            }
            at = field.next_bytes;
        }
        // One u64 scalar tag/value and one true boolean tag/value. Explicit
        // defaults, duplicates, unknown fields and nonminimal varints fail the
        // exact canonical suffix comparison after all pages authenticate.
        if end - at > 13 {
            return Err(invalid("Merged original scalar suffix exceeds its bound"));
        }
        Ok(Some(Self {
            source: SegmentRef {
                device: DeviceId(crate::core::helpers::try_bytes_into(&key[..32])?),
                seq: u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?),
                hash,
            },
            ordinal: u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..])?),
            epoch: KeyEpoch(epoch),
            record,
        }))
    }

    pub(in crate::core::storage) fn metadata<T: TxRead>(
        &self,
        reader: &mut SourceReader<'_, T>,
    ) -> Result<Option<(u64, bool)>> {
        let start = self.record.offset_bytes + self.record.length_bytes;
        let length = reader.length_bytes() - start;
        let Some(bytes) = reader.read(start, length as usize)? else {
            return Ok(None);
        };
        Ok(Some(suffix(&bytes)?))
    }
}

fn suffix(bytes: &[u8]) -> Result<(u64, bool)> {
    let metadata: pb::LocalCheckpointMergedOriginal = crate::core::wire::decode_message(bytes)?;
    if !metadata.source_hash.is_empty()
        || !metadata.key_epoch.is_empty()
        || !metadata.record_body.is_empty()
        || !metadata.contribution_body_hash.is_empty()
        || metadata.encode_to_vec() != bytes
    {
        return Err(invalid("Noncanonical merged original scalar suffix"));
    }
    Ok((metadata.committed_epoch_ms, metadata.eligible))
}

fn reference(tx: &impl TxRead, key: &[u8], bytes: &[u8]) -> Result<Original> {
    if key.len() != 44 {
        return Err(invalid("Invalid merged original reference position"));
    }
    if let Some(reference) = current_reference_payload(bytes) {
        let (file, digest) = current_reference_fields(reference)?;
        let input = super::super::entry_store::entry(tx, &file)?
            .ok_or_else(|| invalid("Current projection carrier is missing"))?
            .input;
        let original = current_original(tx, &input)?;
        if original.key() != key || original.encoded_hash() != digest {
            return Err(invalid(
                "Current projection carrier differs from its pooled original",
            ));
        }
        return Ok(original);
    }
    if let Some(flags) = bytes.strip_prefix(super::super::current_entry_ref::MERGED_ADMISSION) {
        let eligible = match flags {
            [0] => false,
            [1] => true,
            _ => return Err(invalid("Invalid merged admission flags")),
        };
        let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..])?);
        let item = super::super::checkpoint_contributions::from_merged_admission(
            tx,
            &crate::core::helpers::try_bytes_into(key)?,
        )?;
        return Original::from_contribution(
            tx,
            &item,
            ordinal,
            eligible,
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        );
    }
    let value: pb::LocalCheckpointMergedOriginal = crate::core::wire::decode_message(bytes)?;
    if key.len() != 44
        || !value.source_hash.is_empty()
        || !value.key_epoch.is_empty()
        || !value.record_body.is_empty()
        || value.committed_epoch_ms != 0
        || value.contribution_body_hash.len() != 32
        || value.encode_to_vec() != bytes
    {
        return Err(invalid("Noncanonical merged original reference"));
    }
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..])?);
    let retained = super::super::checkpoint_contributions::original_at(tx, &key[..40], ordinal)?
        .ok_or_else(|| invalid("Merged original contribution is missing"))?;
    let digest = blake3::hash(retained.contribution.value());
    if digest.as_bytes().as_slice() != value.contribution_body_hash {
        return Err(invalid(
            "Merged original reference differs from its contribution",
        ));
    }
    Original::from_contribution(
        tx,
        &retained,
        ordinal,
        value.eligible,
        tx.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(tx),
    )
}

pub(in crate::core::storage) const CURRENT_REFERENCE: &[u8] = b"\0CFSCREF";
pub(in crate::core::storage) const STANDALONE_CURRENT_REFERENCE: &[u8] = b"\0current-original/v1";
pub(super) const CURRENT_REFERENCE_MAX_BYTES: usize = 192;

fn current_reference_payload(value: &[u8]) -> Option<&[u8]> {
    value
        .strip_prefix(CURRENT_REFERENCE)
        .or_else(|| value.strip_prefix(STANDALONE_CURRENT_REFERENCE))
}

fn current_reference_fields(reference: &[u8]) -> Result<(crate::core::index::FileId, [u8; 32])> {
    if reference.len() != 48 {
        return Err(invalid("Invalid current projection reference"));
    }
    Ok((
        crate::core::index::FileId(crate::core::helpers::try_bytes_into(&reference[..16])?),
        crate::core::helpers::try_bytes_into(&reference[16..])?,
    ))
}

pub(in crate::core::storage) fn current_original(
    tx: &(impl TxRead + ?Sized),
    input: &super::super::metadata_store::StoredVersion,
) -> Result<Original> {
    let hash = tx
        .segment_hash(&input.device, input.seq)?
        .ok_or_else(|| invalid("Current projection source hash is missing"))?;
    Ok(Original {
        source: SegmentRef {
            device: input.device,
            seq: input.seq,
            hash,
        },
        ordinal: input.ordinal,
        epoch: input.epoch,
        time_ms: input.time_ms,
        record_body: input.original_record_body.clone(),
        eligible: true,
    })
}

pub(super) fn current_reference(
    tx: &(impl TxRead + ?Sized),
    key: &[u8],
    sealed: &[u8],
) -> Result<Option<(crate::core::index::FileId, [u8; 32])>> {
    let Some(plain) = inline_reference_candidate(tx, key, sealed)? else {
        return Ok(None);
    };
    current_reference_payload(&plain)
        .map(current_reference_fields)
        .transpose()
}

pub(super) fn inline_reference_candidate(
    tx: &impl TxRead,
    key: &[u8],
    sealed: &[u8],
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
    if (sealed.len() > CURRENT_REFERENCE_MAX_BYTES
        && !sealed.starts_with(super::super::checkpoint_pool_group::SEALED_MEMBER))
        || local_value_pages::is_page_root(sealed)
    {
        return Ok(None);
    }
    tx.crypto()
        .open(Table::CheckpointMergedOriginals.name(), key, sealed)
        .map(Some)
}

pub(in crate::core::storage) fn read(
    tx: &impl TxRead,
    key: &[u8],
    sealed: &[u8],
) -> Result<Original> {
    read_carrier(tx, key, sealed).map(|(original, _)| original)
}

pub(super) fn read_carrier(
    tx: &impl TxRead,
    key: &[u8],
    sealed: &[u8],
) -> Result<(Original, bool)> {
    let mut budget = local_value_pages::ByteBudget::original_copy();
    let mut source = SourceReader::open_borrowed(
        tx,
        Table::CheckpointMergedOriginals,
        key,
        sealed,
        &mut budget,
    )?
    .ok_or_else(|| invalid("Merged original root cannot fit its point reader"))?;
    if source.length_bytes() > ORIGINAL_MAX_BYTES as u64 {
        return Err(invalid("Merged original logical length exceeds its bound"));
    }
    // An inline carrier begins with two fixed 32-byte fields and
    // the record-body tag. A reference fits entirely in its inline root.
    if source.length_bytes() <= 128 {
        let length = source.length_bytes() as usize;
        let bytes = source
            .read(0, length)?
            .ok_or_else(|| invalid("Merged original reference exceeds its read budget"))?;
        if bytes.get(68) != Some(&0x1a) {
            return reference(tx, key, &bytes).map(|original| (original, false));
        }
    }
    let header = Header::read(&mut source, key)?
        .ok_or_else(|| invalid("Merged original metadata cannot fit its point reader"))?;
    let start = header.record.offset_bytes;
    let end = start
        .checked_add(header.record.length_bytes)
        .ok_or_else(|| invalid("Merged original body range overflow"))?;
    let mut body = Vec::new();
    let mut suffix = Vec::new();
    let complete = source.advance_raw(&mut pb::LocalValueScan::default(), |offset, bytes| {
        let first = start.max(offset);
        let last = end.min(offset + bytes.len() as u64);
        if first < last {
            body.extend_from_slice(&bytes[(first - offset) as usize..(last - offset) as usize]);
        }
        let tail = end.max(offset);
        if tail < offset + bytes.len() as u64 {
            suffix.extend_from_slice(&bytes[(tail - offset) as usize..]);
        }
        Ok(())
    })?;
    if !complete || body.len() as u64 != header.record.length_bytes {
        return Err(invalid("Merged original body copy is incomplete"));
    }
    let (time_ms, eligible) = self::suffix(&suffix)?;
    let item = Original {
        source: header.source,
        ordinal: header.ordinal,
        epoch: header.epoch,
        time_ms,
        eligible,
        record_body: HashedBytes::new(body),
    };
    item.record(
        tx.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(tx),
    )?;
    Ok((item, true))
}

#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_pool_backs_exact_unpublished_version() -> Result<()> {
        exercise_unpublished_pool(PoolSource::Admitted)
    }

    #[test]
    fn checkpoint_pool_backs_new_applied_unpublished_version() -> Result<()> {
        exercise_unpublished_pool(PoolSource::Applied)
    }

    #[test]
    fn checkpoint_pool_backs_held_unpublished_version_after_batch_activation() -> Result<()> {
        exercise_unpublished_pool(PoolSource::Held)
    }

    #[test]
    fn checkpoint_pool_backs_historical_projection_after_acknowledgement() -> Result<()> {
        exercise_unpublished_pool(PoolSource::History)
    }

    #[test]
    fn checkpoint_pool_backs_a_demoted_head_without_copying_its_body() -> Result<()> {
        exercise_unpublished_pool(PoolSource::Demoted)
    }

    #[test]
    fn checkpoint_pool_backs_a_paged_current_projection() -> Result<()> {
        exercise_unpublished_pool(PoolSource::PagedCurrent)
    }

    #[test]
    fn checkpoint_pool_derives_confirmed_native_version_occurrences() -> Result<()> {
        exercise_unpublished_pool(PoolSource::ManyConfirmed)
    }

    #[test]
    fn checkpoint_pool_backs_unprotected_occurrence_without_changing_history() -> Result<()> {
        exercise_unpublished_pool(PoolSource::UnprotectedHistory)
    }

    #[test]
    fn checkpoint_pool_backs_shared_admitted_heads_and_restores_exact_baseline() -> Result<()> {
        use crate::core::index::checkpoint_inputs::OriginalContributions;
        use crate::core::index::{FileId, VersionBody, VersionRecord, encode_record_body};
        use crate::core::storage::checkpoint_contributions::{
            projection_fixture, projection_fixture_length,
        };
        use crate::core::storage::{
            checkpoint_contributions as pool, checkpoint_pool_group as group, entry_sources,
            metadata_store::{FileState, Identity, SegmentMeta},
            source_index,
        };
        use crate::core::work_metrics::WorkMeasurement;

        let root = tempfile::tempdir()?;
        let mut store =
            super::super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let tx = store.write()?;
        let mut segment = projection_fixture()?;
        segment.records = (1..=3)
            .map(|n| {
                VersionRecord::new(
                    FileId([n; 16]),
                    vec![],
                    format!("admitted-{n}"),
                    VersionBody::FileTombstone,
                )
                .map(IndexRecord::Version)
            })
            .collect::<Result<_>>()?;
        segment.record_bodies.clear();
        segment.record_commits.clear();
        segment.causality.authority = Default::default();
        segment.prepare_record_bodies()?;
        let source = SegmentRef {
            device: segment.device,
            seq: segment.seq,
            hash: [8; 32],
        };
        let source_key = segment_key(&source.device, source.seq);
        tx.put_identity(&Identity {
            vault_id: segment.vault_id,
            genesis_key_epoch: segment.epoch,
            trust_anchor: crate::core::index::membership::TrustAnchor {
                vault_id: segment.vault_id,
                genesis_device: source.device,
                genesis_hash: [7; 32],
            },
            device_seed: [0x6a; 32],
            device_name: "admitted heads".into(),
        })?;
        tx.put_plain(
            Table::SegmentMeta,
            &source_key,
            &SegmentMeta {
                format: segment.format,
                epoch: segment.epoch,
                hash: source.hash,
                prev: segment.prev,
                len: 1024,
                time_ms: segment.time_ms,
                deps: segment.causality.listed.clone(),
                batch: segment.batch,
            },
        )?;
        entry_sources::retain(&tx, source, segment.epoch)?;
        let length = projection_fixture_length(&segment)?;
        for item in OriginalContributions::new(&segment, source.hash, length) {
            pool::insert(&tx, &item?, &mut Default::default())?;
        }

        let mut admitted = Vec::new();
        for (ordinal, record) in segment.records.iter().enumerate() {
            let IndexRecord::Version(record) = record else {
                return Err(invalid("Expected a version fixture"));
            };
            let ordinal = ordinal as u32;
            let version = super::super::super::metadata_store::StoredVersion {
                device: source.device,
                seq: source.seq,
                epoch: segment.epoch,
                ordinal,
                time_ms: segment.record_commit(ordinal as usize)?.commit_time_ms,
                record: record.clone(),
                original_record_body: segment.record_body(ordinal as usize)?.clone(),
            };
            let state = FileState {
                namespace_kind: record.identity.namespace_kind,
                heads: vec![record.id],
                current: record.id,
                path: record.path.clone(),
                deleted: true,
                time_ms: version.time_ms,
                directory: false,
            };
            tx.put_version(&version)?;
            tx.put_file_state(&record.file, &state)?;
            let original = current_original(&tx, &version)?;
            let merged = original.key();
            local_value_pages::write(
                &tx,
                Table::CheckpointMergedOriginals,
                &merged,
                &original.encode()?,
            )?;
            let input = pool::original_at(&tx, &source_key, ordinal)?.unwrap();
            let admission = pool::key(input.kind, input.contribution.key())?;
            let seal = tx
                .get_raw(Table::CheckpointContributions, &admission)?
                .unwrap();
            let plain =
                tx.crypto()
                    .open(Table::CheckpointContributions.name(), &admission, &seal)?;
            admitted.push((version, state, input, admission, merged, plain));
        }

        compact_carriers(&tx, &[], 8)?;
        for (version, _, input, admission, merged, _) in &admitted {
            let envelope = tx
                .get_raw(Table::CheckpointContributions, admission)?
                .unwrap();
            assert!(envelope.starts_with(group::SEALED_MEMBER));
            assert!(pool::shares_pool_body(&tx, input)?);
            assert_eq!(
                pool::original_at(&tx, &source_key, version.ordinal)?.as_ref(),
                Some(input)
            );
            assert_eq!(
                read_position(&tx, merged)?.unwrap().record_body,
                version.original_record_body
            );
            let measure = WorkMeasurement::begin_thread()?;
            let witness = source_index::version_witness(
                &tx,
                &source.device,
                source.seq,
                version.ordinal,
                &version.record.file,
                &version.record.id,
            )?
            .unwrap();
            assert!(measure.finish().metadata_value_read_bytes <= 1024);
            assert_eq!(witness.body, version.original_record_body);
        }
        let (_, _, _, first, _, _) = &admitted[0];
        let physical = tx
            .coordinated_transaction()?
            .open_table(ORIGINALS)
            .map_err(db_error)?;
        let physical_key = Table::CheckpointContributions.storage_key(first);
        let original =
            crate::core::storage::kv::KvReadableTable::get(&physical, physical_key.as_ref())
                .map_err(db_error)?
                .unwrap()
                .value()
                .to_vec();
        drop(physical);
        let baseline = pool::baseline_value(&tx, first, &original)?.unwrap();
        let restored = group::open(
            tx.crypto(),
            Table::CheckpointContributions.name(),
            first,
            &baseline,
        )?;
        for (member, (_, _, _, admission, _, plain)) in restored.members().zip(&admitted) {
            let member = member?;
            assert_eq!(member.suffix, &admission[40..]);
            assert_eq!(member.value, plain.as_slice());
        }
        assert_eq!(restored.members().count(), admitted.len());

        let (previous, state, original, _, merged, _) = &admitted[0];
        let file = previous.record.file;
        let next = VersionRecord::new(
            file,
            vec![previous.record.id],
            "new-head".into(),
            VersionBody::FileTombstone,
        )?;
        tx.put_version(&super::super::super::metadata_store::StoredVersion {
            original_record_body: encode_record_body(
                &IndexRecord::Version(next.clone()),
                source.device,
            )?,
            record: next.clone(),
            ordinal: 3,
            ..previous.clone()
        })?;
        tx.put_file_state(
            &file,
            &FileState {
                heads: vec![next.id],
                current: next.id,
                path: next.path,
                ..state.clone()
            },
        )?;
        assert!(!pool::shares_pool_body(&tx, original)?);
        assert_eq!(tx.file_state(&file)?.unwrap().current, next.id);
        assert_eq!(
            pool::original_at(&tx, &source_key, 0)?.as_ref(),
            Some(original)
        );
        assert_eq!(
            read_position(&tx, merged)?.unwrap().record_body,
            previous.original_record_body
        );
        Ok(())
    }

    #[derive(PartialEq)]
    enum PoolSource {
        Admitted,
        Applied,
        Held,
        History,
        Demoted,
        PagedCurrent,
        ManyConfirmed,
        UnprotectedHistory,
    }

    fn exercise_unpublished_pool(pool_source: PoolSource) -> Result<()> {
        use crate::core::index::checkpoint_inputs::OriginalContributions;
        use crate::core::storage::checkpoint_contributions::{
            projection_fixture, projection_fixture_length,
        };
        use crate::core::storage::{
            metadata_store::{FrontierEntry, SegmentMeta},
            own_input, source_clocks, unpublished,
        };

        let root = tempfile::tempdir()?;
        let mut store =
            super::super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let tx = store.write()?;
        let mut segment = projection_fixture()?;
        let many = pool_source == PoolSource::ManyConfirmed;
        if many {
            segment.records = vec![segment.records[0].clone(); 8];
            segment.record_bodies.clear();
            segment.record_commits.clear();
            segment.causality.authority = Default::default();
            segment.prepare_record_bodies()?;
        }
        let paged_current = pool_source == PoolSource::PagedCurrent;
        if paged_current || pool_source == PoolSource::Admitted {
            let IndexRecord::Version(version) = &segment.records[0] else {
                return Err(invalid("Pool fixture has no version wrapper"));
            };
            let mut body_bytes = version.original_body().body().to_vec();
            // The admitted fixture must make a reference smaller than its inline original.
            let extension_bytes = if paged_current { 128 * 1024 } else { 32 };
            prost::encoding::bytes::encode(999, &vec![7; extension_bytes], &mut body_bytes);
            let padded_body = HashedBytes::new(body_bytes);
            let padded_id = crate::core::index::VersionId(blake3::derive_key(
                crate::core::format::labels::VERSION_ID,
                padded_body.body(),
            ));
            let padded_record = crate::core::index::VersionRecord::from_original_with_file(
                padded_id,
                padded_body,
                crate::core::wire::VersionFile::Local(version.file),
                &crate::core::index::manifest::NoPages,
            )?;
            segment.records[0] = IndexRecord::Version(padded_record);
            segment.record_bodies.clear();
            segment.record_commits.clear();
            segment.prepare_record_bodies()?;
        }
        let held = pool_source == PoolSource::Held;
        let reuse_admitted = matches!(
            pool_source,
            PoolSource::Admitted | PoolSource::UnprotectedHistory
        );
        if held {
            segment.batch = Some(crate::core::index::BatchPart { part: 1, of: 2 });
        }
        tx.put_identity(&super::super::super::metadata_store::Identity {
            vault_id: segment.vault_id,
            genesis_key_epoch: segment.epoch,
            trust_anchor: crate::core::index::membership::TrustAnchor {
                vault_id: segment.vault_id,
                genesis_device: crate::core::crypto::DeviceKey::from_seed(&[0x7b; 32])?.device_id(),
                genesis_hash: [7; 32],
            },
            device_seed: [0x6a; 32],
            device_name: "pool fixture".into(),
        })?;
        let IndexRecord::Version(record) = &segment.records[0] else {
            return Err(invalid("Fixture has no first version"));
        };
        let source = SegmentRef {
            device: segment.device,
            seq: segment.seq,
            hash: [8; 32],
        };
        tx.put_plain(
            Table::SegmentMeta,
            &segment_key(&source.device, source.seq),
            &SegmentMeta {
                format: segment.format,
                epoch: segment.epoch,
                prev: segment.prev,
                hash: source.hash,
                len: 1024,
                time_ms: segment.time_ms,
                deps: segment.causality.listed.clone(),
                batch: segment.batch,
            },
        )?;
        source_clocks::record_verified(&tx, &segment, source.hash)?;
        let length = projection_fixture_length(&segment)?;
        let mut frontier = FrontierEntry {
            seq: source.seq,
            hash: source.hash,
            applied_seq: if held { source.seq - 1 } else { source.seq },
            total_bytes: length,
        };
        tx.put_frontier(&source.device, &frontier)?;
        if reuse_admitted {
            let mut cache =
                super::super::super::checkpoint_contributions::DescriptorCache::default();
            for item in OriginalContributions::new(&segment, source.hash, length) {
                super::super::super::checkpoint_contributions::insert(&tx, &item?, &mut cache)?;
            }
        }
        let time_ms = segment.record_commit(0)?.commit_time_ms;
        let original = Original {
            source,
            ordinal: 0,
            epoch: segment.epoch,
            time_ms,
            record_body: segment.record_body(0)?.clone(),
            eligible: true,
        };
        let key = original.key();
        let encoded = original.encode()?;
        if reuse_admitted {
            local_value_pages::write(&tx, Table::CheckpointMergedOriginals, &key, &encoded)?;
        }
        let version = super::super::super::metadata_store::StoredVersion {
            device: source.device,
            seq: source.seq,
            ordinal: 0,
            record: record.clone(),
            epoch: original.epoch,
            time_ms,
            original_record_body: original.record_body,
        };
        tx.put_version(&version)?;
        tx.put_plain(Table::Unpublished, &source.seq.to_be_bytes(), &())?;
        if held {
            unpublished::record_segment(&tx, source.device, &segment)?;
            assert_eq!(
                unpublished::original_address(&tx, &key[32..])?.0,
                Table::UnpublishedVersions
            );
            frontier.applied_seq = source.seq;
            tx.put_frontier(&source.device, &frontier)?;
        }
        tx.put_plain(
            Table::SegVersions,
            &segment_key(&source.device, source.seq),
            &vec![record.id; if many { 8 } else { 1 }],
        )?;
        if held {
            unpublished::activate(&tx, source.device, source.seq)?;
        } else {
            unpublished::record_segment(&tx, source.device, &segment)?;
        }
        if many {
            let position = segment_key(&source.device, source.seq);
            let before = tx.get_raw(Table::SegVersions, &position)?.unwrap();
            unpublished::activate(&tx, source.device, source.seq)?;
            unpublished::acknowledge(&tx, source.device, source.seq)?;
            let after = tx.get_raw(Table::SegVersions, &position)?.unwrap();
            assert!(after.len() < before.len());
            assert!(
                after.strip_prefix(POOLED_SEGMENT_VERSIONS).is_some_and(
                    |reference| reference.starts_with(unpublished::NATIVE_VERSION_REFERENCE)
                )
            );
            assert_eq!(
                tx.seg_versions(&source.device, source.seq)?,
                vec![record.id; 8]
            );
            let last = [position.as_slice(), &7u32.to_be_bytes()].concat();
            tx.remove_raw(Table::CheckpointMergedOriginals, &last)?;
            assert!(matches!(
                tx.seg_versions(&source.device, source.seq),
                Err(Error::Corrupted(_))
            ));
            return Ok(());
        }
        assert_eq!(
            unpublished::original_address(&tx, &key[32..])?,
            (Table::CheckpointMergedOriginals, key.clone())
        );
        assert_eq!(
            unpublished::originals(&tx, source.device)?,
            vec![version.clone()]
        );
        if pool_source == PoolSource::UnprotectedHistory {
            use super::super::super::entry_store;

            let row = entry_store::location(&tx, &record.id)?.unwrap();
            let history_key = entry_store::version_key(&record.file, &record.id);
            let before = tx.get_raw(Table::Versions, &history_key)?;
            assert!(before.is_some());
            assert!(unpublished::acknowledge(&tx, source.device, source.seq)?.is_empty());
            assert_eq!(tx.get_raw(Table::Versions, &history_key)?, before);
            assert_eq!(
                entry_store::read_input_identity(&tx, &record.id, &row, false)?,
                version
            );
            return Ok(());
        }
        unpublished::activate(&tx, source.device, source.seq)?;
        let resealed = if paged_current {
            tx.get_raw(Table::CheckpointMergedOriginals, &key)?.unwrap()
        } else {
            let resealed =
                tx.crypto()
                    .seal(Table::CheckpointMergedOriginals.name(), &key, &encoded)?;
            tx.put_raw(Table::CheckpointMergedOriginals, &key, &resealed)?;
            resealed
        };
        let mut proof = pb::LocalOwnInput::default();
        let mut complete = false;
        for _ in 0..16 {
            let mut budget = local_value_pages::ByteBudget::default();
            if own_input::advance(
                &tx,
                source.device,
                &record.id,
                &key[32..],
                &mut proof,
                &mut 32,
                &mut budget,
            )? {
                complete = true;
                break;
            }
        }
        assert!(complete);
        if reuse_admitted {
            use super::super::super::checkpoint_contributions as pool;

            let carrier_count = tx.row_count(Table::CheckpointMergedOriginals)?;
            let contribution_count = tx.row_count(Table::CheckpointContributions)?;
            assert_eq!(carrier_count, 1);
            assert!(contribution_count > 1);
            let physical = tx
                .coordinated_transaction()?
                .open_table(ORIGINALS)
                .map_err(db_error)?;
            use super::super::super::checkpoint_pool_group as group;
            let mut logical_count = 0u64;
            let mut physical_count = 0u64;
            for (table, range) in [
                (
                    Table::CheckpointContributions,
                    super::super::super::metadata_store::CONTRIBUTION_POOL_RANGE,
                ),
                (
                    Table::CheckpointMergedOriginals,
                    super::super::super::metadata_store::MERGED_POOL_RANGE,
                ),
            ] {
                for row in physical.range(range).map_err(db_error)? {
                    let (key, value) = row.map_err(db_error)?;
                    physical_count += 1;
                    logical_count += if value.value().starts_with(group::SEALED_GROUP) {
                        group::open(
                            tx.crypto(),
                            table.name(),
                            table.logical_key(key.value())?,
                            value.value(),
                        )?
                        .members()
                        .count() as u64
                    } else {
                        1
                    };
                }
            }
            assert_eq!(logical_count, carrier_count + contribution_count);
            let group_count_marker = u64::from(logical_count > physical_count);
            assert_eq!(
                physical.len().map_err(db_error)?,
                physical_count + 1 + group_count_marker
            );
            drop(physical);
            let expected = pool::original_at(&tx, &key[..40], 0)?.unwrap();
            assert!(!pool::shares_pool_body(&tx, &expected)?);
            compact_carriers(&tx, &[], 1)?;
            assert!(pool::shares_pool_body(&tx, &expected)?);
            assert_eq!(
                pool::original_at(&tx, &key[..40], 0)?,
                Some(expected.clone())
            );
            let position = pool::key(expected.kind, expected.contribution.key())?;
            let shared = tx
                .get_raw(Table::CheckpointContributions, &position)?
                .unwrap();
            let materialized = pool::materialized_pool_body(&tx, &position, &shared)?.unwrap();
            pool::detach_pool_body(&tx, &key)?;
            let detached = tx
                .get_raw(Table::CheckpointContributions, &position)?
                .unwrap();
            assert!(shared.len() < detached.len());
            assert_eq!(
                tx.crypto()
                    .open(Table::CheckpointContributions.name(), &position, &detached)?
                    .as_slice(),
                materialized,
            );
            assert_eq!(pool::original_at(&tx, &key[..40], 0)?, Some(expected));
        }
        if matches!(pool_source, PoolSource::Demoted | PoolSource::PagedCurrent) {
            use super::super::super::{entry_store, metadata_store::FileState};
            use crate::core::index::{VersionBody, VersionRecord, encode_record_body};

            let state = FileState {
                namespace_kind: record.identity.namespace_kind,
                heads: vec![record.id],
                current: record.id,
                path: record.path.clone(),
                deleted: record.is_tombstone(),
                time_ms: version.time_ms,
                directory: false,
            };
            tx.put_file_state(&record.file, &state)?;
            let root = tx.get_raw(Table::CheckpointMergedOriginals, &key)?.unwrap();
            let old_cost = local_value_pages::physical_read_cost(
                &tx,
                Table::CheckpointMergedOriginals,
                &key,
                &root,
            )?;
            unpublished::acknowledge(&tx, source.device, source.seq)?;
            let reference = tx.get_raw(Table::CheckpointMergedOriginals, &key)?.unwrap();
            assert!(reference.len() < old_cost);
            assert_eq!(
                current_reference(&tx, &key, &reference)?.unwrap().0,
                record.file
            );
            assert_eq!(
                read(&tx, &key, &reference)?.record_body,
                version.original_record_body
            );
            let current = tx.get_raw(Table::Entries, &record.file.0)?.unwrap();
            assert_eq!(local_value_pages::is_page_root(&current), paged_current);
            if !paged_current {
                tx.remove_raw(Table::Entries, &record.file.0)?;
                assert!(matches!(
                    read(&tx, &key, &reference),
                    Err(Error::Corrupted(_))
                ));
                tx.put_raw(Table::Entries, &record.file.0, &current)?;
            }
            restore_current_bodies(&tx)?;
            let restored = tx.get_raw(Table::CheckpointMergedOriginals, &key)?.unwrap();
            assert!(read_carrier(&tx, &key, &restored)?.1);
            compact_current_body(&tx, &version, &key)?;
            let next = VersionRecord::new_with_identity(
                record.file,
                vec![record.id],
                record.path.clone(),
                VersionBody::FileTombstone,
                record.identity.clone(),
            )?;
            tx.put_version(&super::super::super::metadata_store::StoredVersion {
                original_record_body: encode_record_body(
                    &IndexRecord::Version(next.clone()),
                    source.device,
                )?,
                record: next.clone(),
                ordinal: 1,
                ..version.clone()
            })?;
            tx.put_file_state_with_pool(
                &record.file,
                &FileState {
                    heads: vec![next.id],
                    current: next.id,
                    deleted: true,
                    ..state
                },
                true,
            )?;
            let history_key = entry_store::version_key(&record.file, &record.id);
            assert_eq!(
                entry_store::history_pool_position(&tx, &history_key)?
                    .as_ref()
                    .map(|p| p.as_slice()),
                Some(key.as_slice())
            );
            assert_eq!(tx.version(&record.id)?, Some(version));
            assert_eq!(tx.file_state(&record.file)?.unwrap().current, next.id);
            return Ok(());
        }
        if pool_source == PoolSource::History {
            use super::super::super::{entry_store, original_input_scan, source_index};

            unpublished::acknowledge(&tx, source.device, source.seq)?;
            let carrier = read_position(&tx, &key)?.unwrap();
            assert!(!source_index::has_version_hint(&tx, &carrier)?);
            assert!(matches!(
                source_index::version_witness(
                    &tx,
                    &source.device,
                    source.seq,
                    0,
                    &record.file,
                    &crate::core::index::VersionId([0; 32]),
                ),
                Err(Error::Corrupted(_))
            ));
            let row = entry_store::location(&tx, &record.id)?.unwrap();
            let (table, address) = entry_store::input_address(&tx, &record.id, &row)?;
            assert_eq!(table, Table::CheckpointMergedOriginals);
            assert_eq!(address, key);
            assert_eq!(
                entry_store::read_input_identity(&tx, &record.id, &row, false)?,
                version
            );
            let mut raw = pb::LocalValueScan::default();
            let mut scan = original_input_scan::fresh();
            assert!(original_input_scan::advance_combined(
                &tx,
                table,
                &key,
                &record.id,
                &mut raw,
                &mut scan,
                &mut local_value_pages::ByteBudget::default(),
            )?);
            entry_store::detach_history_pool_reference(&tx, &key)?;
            tx.remove_raw(Table::CheckpointMergedOriginals, &key)?;
            assert_eq!(
                entry_store::input_address(&tx, &record.id, &row)?.0,
                Table::Versions
            );
            assert_eq!(
                entry_store::read_input_identity(&tx, &record.id, &row, false)?,
                version
            );
            return Ok(());
        }
        tx.remove_raw(Table::CheckpointMergedOriginals, &key)?;
        assert!(matches!(
            unpublished::originals(&tx, source.device),
            Err(Error::Corrupted(_))
        ));
        tx.put_raw(Table::CheckpointMergedOriginals, &key, &resealed)?;
        unpublished::detach_pool_reference(&tx, &key)?;
        tx.remove_raw(Table::CheckpointMergedOriginals, &key)?;
        assert_eq!(unpublished::originals(&tx, source.device)?, vec![version]);
        Ok(())
    }

    #[test]
    fn checkpoint_pool_segment_version_range_preserves_occurrences() -> Result<()> {
        use crate::core::index::checkpoint::ContributionKind;
        use crate::core::index::checkpoint_inputs::OriginalContributions;
        use crate::core::storage::checkpoint_contributions as pool;
        use crate::core::storage::checkpoint_contributions::{
            projection_fixture, projection_fixture_length,
        };

        let root = tempfile::tempdir()?;
        let mut store =
            super::super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let tx = store.write()?;
        let mut segment = projection_fixture()?;
        let version = segment
            .records
            .iter()
            .find_map(|record| match record {
                IndexRecord::Version(version) => Some(version.clone()),
                _ => None,
            })
            .ok_or_else(|| invalid("Missing fixture version"))?;
        segment.records = vec![IndexRecord::Version(version.clone()); 8];
        segment.record_bodies.clear();
        segment.record_commits.clear();
        segment.causality.authority = Default::default();
        segment.prepare_record_bodies()?;
        let source = segment_key(&segment.device, segment.seq);
        let hash = [11; 32];
        tx.put_raw(Table::SegmentHashes, &source, &hash)?;
        let length = projection_fixture_length(&segment)?;
        let mut cache = pool::DescriptorCache::default();
        let mut entry_key = None;
        for item in OriginalContributions::new(&segment, hash, length) {
            let item = item?;
            pool::insert(&tx, &item, &mut cache)?;
            if item.kind == ContributionKind::Entries {
                entry_key = Some(pool::key(item.kind, item.contribution.key())?);
            }
        }
        let mut budget = usize::MAX;
        let subset = vec![version.id; 7];
        tx.put_plain(Table::SegVersions, &source, &subset)?;
        compact_segment_versions(&tx, source, &mut budget)?;
        assert!(
            tx.get_raw(Table::SegVersions, &source)?
                .unwrap()
                .starts_with(POOLED_SEGMENT_VERSIONS)
        );
        assert_eq!(tx.seg_versions(&segment.device, segment.seq)?, subset);

        let mut unmatched = subset;
        unmatched.push(crate::core::index::VersionId([0; 32]));
        tx.put_plain(Table::SegVersions, &source, &unmatched)?;
        compact_segment_versions(&tx, source, &mut budget)?;
        assert_eq!(tx.seg_versions(&segment.device, segment.seq)?, unmatched);

        let accepted = vec![version.id; 8];
        tx.put_plain(Table::SegVersions, &source, &accepted)?;
        let original_row = tx.get_raw(Table::SegVersions, &source)?.unwrap();
        let mut tight_budget = original_row.len() + pool::descriptor_read_bytes(&tx, &source)?;
        compact_segment_versions(&tx, source, &mut tight_budget)?;
        assert_eq!(tx.get_raw(Table::SegVersions, &source)?, Some(original_row));
        compact_segment_versions(&tx, source, &mut budget)?;
        assert!(
            tx.get_raw(Table::SegVersions, &source)?
                .unwrap()
                .starts_with(POOLED_SEGMENT_VERSIONS)
        );
        assert_eq!(tx.seg_versions(&segment.device, segment.seq)?, accepted);

        tx.remove_raw(
            Table::CheckpointContributions,
            &entry_key.expect("fixture entry"),
        )?;
        assert!(matches!(
            tx.seg_versions(&segment.device, segment.seq),
            Err(Error::Corrupted(_))
        ));
        Ok(())
    }

    #[test]
    fn checkpoint_active_carriers_resolve_only_the_exact_admitted_body() -> Result<()> {
        use crate::core::index::checkpoint::ContributionKind;
        use crate::core::index::checkpoint_inputs::OriginalContributions;
        use crate::core::storage::checkpoint_contributions as pool;
        use crate::core::storage::checkpoint_contributions::{
            projection_fixture, projection_fixture_length,
        };

        let root = tempfile::tempdir()?;
        let mut store =
            super::super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let tx = store.write()?;
        initialize(&tx)?;
        let segment = projection_fixture()?;
        let source_length = projection_fixture_length(&segment)?;
        let entry_for = |segment: &crate::core::index::Segment| {
            OriginalContributions::new(segment, [11; 32], source_length)
                .find_map(|item| match item {
                    Ok(item) if item.kind != ContributionKind::Entries => None,
                    item => Some(item),
                })
                .transpose()?
                .ok_or_else(|| invalid("Missing fixture entry"))
        };
        let descriptor = OriginalContributions::new(&segment, [11; 32], source_length)
            .find_map(|item| match item {
                Ok(item) if item.kind == ContributionKind::SegmentDescriptors => Some(Ok(item)),
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .transpose()?
            .ok_or_else(|| invalid("Missing fixture descriptor"))?;
        let entry = entry_for(&segment)?;
        pool::insert(&tx, &descriptor, &mut Default::default())?;
        pool::insert(&tx, &entry, &mut Default::default())?;
        let normalized = pool::open_original(
            &tx,
            &entry,
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(&tx),
        )?;
        let position = segment_key(&normalized.source().device, normalized.source().seq);
        tx.put_raw(Table::SegmentHashes, &position, &normalized.source().hash)?;
        let IndexRecord::Version(version) = normalized.record() else {
            return Err(invalid("Missing fixture version"));
        };
        let version = version.clone();
        let source_index = super::super::super::source_index::require_version_position;
        super::super::super::source_index::put_record(
            &tx,
            &normalized.source().device,
            normalized.source().seq,
            normalized.ordinal(),
            normalized.record(),
        )?;
        let original = Original {
            source: normalized.source(),
            ordinal: normalized.ordinal(),
            epoch: normalized.key_epoch(),
            time_ms: normalized.commit().commit_time_ms,
            record_body: normalized.original().clone(),
            eligible: true,
        };
        let key = original.key();
        local_value_pages::write(
            &tx,
            Table::CheckpointMergedOriginals,
            &key,
            &original.encode()?,
        )?;
        assert!(compact_carriers(&tx, &[], 2)?.is_none());
        assert_eq!(tx.row_count(Table::AuthorIndex)?, 0);
        super::super::super::source_index::require_record(
            &tx,
            &original.source.device,
            original.source.seq,
            original.ordinal,
            &IndexRecord::Version(version.clone()),
        )?;
        source_index(
            &tx,
            &original.source.device,
            original.source.seq,
            original.ordinal,
            &version.file,
            &version.id,
        )?;
        let compacted = tx
            .get_raw(Table::CheckpointMergedOriginals, &key)?
            .ok_or_else(|| invalid("Missing fixture carrier"))?;
        let decoded = read(&tx, &key, &compacted)?;
        assert!(decoded.same_original(&original));
        let bytes = tx
            .crypto()
            .open(Table::CheckpointMergedOriginals.name(), &key, &compacted)?;
        let mut stored: pb::LocalCheckpointMergedOriginal =
            crate::core::wire::decode_message(&bytes)?;
        assert_eq!(bytes.len(), 36);
        assert!(stored.source_hash.is_empty());
        assert!(stored.key_epoch.is_empty());
        assert!(stored.record_body.is_empty());
        assert_eq!(stored.committed_epoch_ms, 0);
        assert_eq!(stored.contribution_body_hash.len(), 32);
        stored.contribution_body_hash[0] ^= 1;
        let forged = tx.crypto().seal(
            Table::CheckpointMergedOriginals.name(),
            &key,
            &stored.encode_to_vec(),
        )?;
        assert!(read(&tx, &key, &forged).is_err());
        let entry_key = pool::key(entry.kind, entry.contribution.key())?;
        tx.remove_raw(Table::CheckpointContributions, &entry_key)?;
        assert!(read(&tx, &key, &compacted).is_err());
        assert!(
            source_index(
                &tx,
                &original.source.device,
                original.source.seq,
                original.ordinal,
                &version.file,
                &version.id,
            )
            .is_err()
        );

        let mut changed_segment = segment;
        changed_segment.time_ms += 1;
        let replacement = entry_for(&changed_segment)?;
        assert_eq!(replacement.contribution.key(), entry.contribution.key());
        assert_eq!(
            pool::open_original(
                &tx,
                &replacement,
                tx.crypto().version_file(),
                &crate::core::storage::manifest_pages::TxPages(&tx)
            )?
            .original(),
            &original.record_body
        );
        pool::insert(&tx, &replacement, &mut Default::default())?;
        assert!(matches!(
            read(&tx, &key, &compacted),
            Err(Error::Corrupted(message))
                if message == "Merged original reference differs from its contribution"
        ));
        Ok(())
    }

    #[test]
    fn checkpoint_pool_projection_release_requires_an_exact_witness() -> Result<()> {
        use crate::core::crypto::DeviceKey;
        use crate::core::index::checkpoint::ContributionKind;
        use crate::core::index::checkpoint_inputs::OriginalContributions;
        use crate::core::index::{SourceBase, TrustAnchor};
        use crate::core::storage::checkpoint_contributions::{
            projection_fixture, projection_fixture_length,
        };
        use crate::core::storage::metadata_store::{Identity, SegmentMeta, StoredVersion};

        let root = tempfile::tempdir()?;
        let mut store =
            super::super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let tx = store.write()?;
        initialize(&tx)?;
        let segment = projection_fixture()?;
        let SourceBase::Anchor(genesis_hash) = segment.causality.base else {
            return Err(invalid("Fixture has no source base"));
        };
        tx.put_identity(&Identity {
            vault_id: segment.vault_id,
            genesis_key_epoch: segment.epoch,
            device_seed: [0x6a; 32],
            device_name: "projection fixture".into(),
            trust_anchor: TrustAnchor {
                vault_id: segment.vault_id,
                genesis_device: DeviceKey::from_seed(&[0x55; 32])?.device_id(),
                genesis_hash,
            },
        })?;
        let length = projection_fixture_length(&segment)?;
        let hash = [8; 32];
        let position = segment_key(&segment.device, segment.seq);
        tx.put_raw(Table::SegmentHashes, &position, &hash)?;
        tx.put_plain(
            Table::SegmentMeta,
            &position,
            &SegmentMeta {
                format: segment.format,
                epoch: segment.epoch,
                prev: segment.prev,
                hash,
                len: length,
                time_ms: segment.time_ms,
                deps: segment.causality.listed.clone(),
                batch: segment.batch,
            },
        )?;
        super::super::super::source_clocks::record_verified(&tx, &segment, hash)?;
        let IndexRecord::Version(record) = &segment.records[0] else {
            return Err(invalid("Missing fixture version"));
        };
        let mut version = StoredVersion {
            record: record.clone(),
            device: segment.device,
            seq: segment.seq,
            ordinal: 0,
            epoch: segment.epoch,
            time_ms: segment.record_commit(0)?.commit_time_ms,
            original_record_body: segment.record_body(0)?.clone(),
        };
        assert!(!contains_version_original(&tx, &version)?);
        let descriptor = OriginalContributions::new(&segment, hash, length)
            .find_map(|item| match item {
                Ok(item) if item.kind == ContributionKind::SegmentDescriptors => Some(Ok(item)),
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .transpose()?
            .ok_or_else(|| invalid("Missing fixture descriptor"))?;
        let item = OriginalContributions::new(&segment, hash, length)
            .find_map(|item| match item {
                Ok(item) if item.kind != ContributionKind::Entries => None,
                item => Some(item),
            })
            .transpose()?
            .ok_or_else(|| invalid("Missing fixture contribution"))?;
        super::super::super::checkpoint_contributions::insert(
            &tx,
            &descriptor,
            &mut Default::default(),
        )?;
        super::super::super::checkpoint_contributions::insert(&tx, &item, &mut Default::default())?;
        assert!(contains_version_original(&tx, &version)?);
        version.time_ms += 1;
        assert!(matches!(
            contains_version_original(&tx, &version),
            Err(Error::Corrupted(_))
        ));
        Ok(())
    }

    #[test]
    fn merged_original_wrapper_ranges_preserve_canonical_fields_and_defaults() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store =
            super::super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let version = crate::core::storage::own_input::tests::seed(&store, 1, 0)?;
        let tx = store.write()?;
        let mut original = Original {
            source: SegmentRef {
                device: version.device,
                seq: version.seq,
                hash: [9; 32],
            },
            ordinal: version.ordinal,
            epoch: version.epoch,
            time_ms: 0,
            eligible: false,
            record_body: version.original_record_body,
        };
        let key = original.key();
        for (time_ms, eligible) in [(0, false), (0, true), (17, false), (u64::MAX, true)] {
            original.time_ms = time_ms;
            original.eligible = eligible;
            let bytes = original.encode()?;
            assert_eq!(original.encoded_hash(), *blake3::hash(&bytes).as_bytes());
            let sealed = tx
                .crypto()
                .seal(Table::CheckpointMergedOriginals.name(), &key, &bytes)?;
            let decoded = read(&tx, &key, &sealed)?;
            assert!(decoded.same_original(&original));
            assert_eq!(decoded.eligible, eligible);
        }
        original.time_ms = 0;
        original.eligible = false;
        let canonical = original.encode()?;
        for suffix in [
            vec![0x20, 0],
            vec![0x28, 0],
            vec![0x28, 2],
            vec![0x20, 0x81, 0],
            vec![0x20, 1, 0x20, 2],
            vec![0x28, 1, 0x20, 1],
            vec![0x30, 1],
            vec![0x1a, 0],
        ] {
            let mut bytes = canonical.clone();
            bytes.extend_from_slice(&suffix);
            let sealed = tx
                .crypto()
                .seal(Table::CheckpointMergedOriginals.name(), &key, &bytes)?;
            assert!(read(&tx, &key, &sealed).is_err(), "suffix={suffix:?}");
        }
        let mut malformed: pb::LocalCheckpointMergedOriginal =
            crate::core::wire::decode_message(&canonical)?;
        malformed.source_hash.pop();
        let sealed = tx.crypto().seal(
            Table::CheckpointMergedOriginals.name(),
            &key,
            &malformed.encode_to_vec(),
        )?;
        assert!(read(&tx, &key, &sealed).is_err());
        Ok(())
    }
}
