//! Reopen entries in physical catalogue order, preserving exact source stamps.
use super::*;
mod spool;
use crate::core::index::finality::retained_state::Bitmap;
use crate::core::index::{ObjectIdentityKey, VersionId};
use crate::core::storage::metadata_store::StoredVersion;
use spool::Spool;
use std::borrow::Cow;

#[derive(Default)]
pub(in crate::core::vault::checkpoint_publication) struct Entries {
    inputs: Vec<Contribution>,
    spool: Option<Spool>,
    resident_bytes: usize,
    locators: Vec<(ObjectName, Vec<[u8; 32]>)>,
    pages: crate::core::index::manifest::PageMap,
    descriptors: BTreeMap<Vec<u8>, Contribution>,
    /// Index keys that open a proof carrier's signed segment.
    keys: BTreeMap<KeyEpoch, zeroize::Zeroizing<[u8; 32]>>,
}

fn position(input: &Contribution) -> Result<(DeviceId, u64, u32)> {
    use crate::core::helpers::try_bytes_into;
    let key = input.key();
    if key.len() != 44 {
        return Err(invalid("Invalid bitmap entry position"));
    }
    Ok((
        DeviceId(try_bytes_into(&key[..32])?),
        u64::from_be_bytes(try_bytes_into(&key[32..40])?),
        u32::from_be_bytes(try_bytes_into(&key[40..])?),
    ))
}

impl Entries {
    pub(in crate::core::vault::checkpoint_publication) fn with_keys(
        keys: BTreeMap<KeyEpoch, zeroize::Zeroizing<[u8; 32]>>,
    ) -> Self {
        Self {
            keys,
            ..Self::default()
        }
    }
    pub(super) fn add(&mut self, kind: ContributionKind, input: Contribution) -> Result<()> {
        match kind {
            ContributionKind::Entries => {
                const MAX_RESIDENT_BYTES: usize = 4 * 1024 * 1024;
                let bytes = input.value().len() + input.key().len() + size_of::<Contribution>();
                if self.spool.is_none() && self.resident_bytes + bytes > MAX_RESIDENT_BYTES {
                    self.spool = Some(Spool::new()?);
                }
                if let Some(spool) = self.spool.as_mut() {
                    spool.append(input)?;
                } else {
                    self.resident_bytes += bytes;
                    self.inputs.push(input);
                }
            }
            ContributionKind::Locators => {
                let (author, _, _) = position(&input)?;
                let record = input.record_input()?;
                let body: public::IndexRecordBody =
                    crate::core::wire::decode_message(&record.body)?;
                let Some(public::index_record_body::Kind::PackLocator(locator)) = body.kind else {
                    return Err(invalid(
                        "Checkpoint locator contribution is not a PackLocator",
                    ));
                };
                let parsed = values::locator_from_proto(&locator, author)?;
                let units = parsed.units().iter().map(|(unit, _, _)| *unit).collect();
                self.locators.push((parsed.pack, units));
            }
            ContributionKind::SegmentDescriptors => {
                if self
                    .descriptors
                    .insert(input.key().to_vec(), input)
                    .is_some()
                {
                    return Err(invalid("Duplicate entry descriptor"));
                }
            }
            ContributionKind::ManifestPages => {
                let page = input.page()?;
                self.pages.0.insert(page.digest()?, page);
            }
            _ => (),
        }
        Ok(())
    }
    pub(in crate::core::vault::checkpoint_publication) fn len(&self) -> usize {
        self.inputs.len() + self.spool.as_ref().map_or(0, Spool::len)
    }
    pub(in crate::core::vault::checkpoint_publication) fn locators_len(&self) -> usize {
        self.locators.len()
    }
    pub(in crate::core::vault::checkpoint_publication) fn pages(
        &self,
    ) -> &crate::core::index::manifest::PageMap {
        &self.pages
    }

    fn row(&self, index: usize) -> Result<Cow<'_, Contribution>> {
        if let Some(input) = self.inputs.get(index) {
            return Ok(Cow::Borrowed(input));
        }
        let spool = self.spool.as_ref().ok_or(Error::Aborted)?;
        Ok(Cow::Owned(spool.read(index - self.inputs.len())?))
    }

    fn expanded(&self, row: &Contribution) -> Result<(public::IndexRecord, [u8; 32], KeyEpoch)> {
        position(row)?;
        let record = row.record_input()?;
        let descriptor = self
            .descriptors
            .get(&row.key()[..40])
            .ok_or_else(|| invalid("Checkpoint entry descriptor is missing"))?;
        let expanded = crate::core::index::checkpoint_inputs::expand_segment_input(
            descriptor.key(),
            descriptor.value(),
            &|epoch| self.keys.get(&epoch).cloned(),
        )?;
        let hash =
            values::digest_from_proto(required(expanded.hash.as_ref(), "shown source hash")?)?;
        let epoch =
            values::epoch_from_proto(required(expanded.key_epoch.as_ref(), "shown source epoch")?)?;
        Ok((record, hash, epoch))
    }

    pub(in crate::core::vault::checkpoint_publication) fn retired_bitmap(
        &self,
        compacted: &BTreeSet<VersionId>,
    ) -> Result<Bitmap> {
        self.retired_bitmap_by(|id| Ok(compacted.contains(&id)))
    }

    pub(in crate::core::vault::checkpoint_publication) fn retired_bitmap_by(
        &self,
        mut compacted: impl FnMut(VersionId) -> Result<bool>,
    ) -> Result<Bitmap> {
        let mut bits = Bitmap::new(self.len());
        for i in 0..self.len() {
            let input = self.row(i)?;
            let record = input.record_input()?;
            let body: public::IndexRecordBody = crate::core::wire::decode_message(&record.body)?;
            let Some(public::index_record_body::Kind::Version(version_bytes)) = body.kind else {
                return Err(invalid("Checkpoint entry contribution is not a version"));
            };
            let id = VersionId(blake3::derive_key(
                crate::core::format::labels::VERSION_ID,
                &version_bytes,
            ));
            if compacted(id)? {
                bits.select(i)?;
            }
        }
        Ok(bits)
    }

    pub(in crate::core::vault::checkpoint_publication) fn released_bitmap(
        &self,
        released: &BTreeSet<ObjectName>,
    ) -> Result<Bitmap> {
        let mut bits = Bitmap::new(self.locators.len());
        for (i, (pack, _)) in self.locators.iter().enumerate() {
            if released.contains(pack) {
                bits.select(i)?;
            }
        }
        Ok(bits)
    }

    pub(in crate::core::vault::checkpoint_publication) fn released_pack_objects(
        &self,
        bits: &Bitmap,
    ) -> Result<Vec<ObjectName>> {
        if bits.len() != self.locators.len() {
            return Err(invalid("Released bitmap length differs from locator count"));
        }
        Ok(self
            .locators
            .iter()
            .enumerate()
            .filter_map(|(i, (pack, _))| bits.selected(i).then_some(*pack))
            .collect())
    }

    /// Compute the pure signed-content set of packs in `Locators` that enter
    /// `compacted_packs_pages` at this anchor (`FORMAT.md §7.6`): marked in
    /// `released_bits` AND zero unretired surviving `Entries` (including their
    /// `ManifestPages`) reference any `unit_id` of the pack.
    ///
    /// Also returns all `ManifestPage` digests reached by unretired surviving `Entries`.
    pub(in crate::core::vault::checkpoint_publication) fn live_units_and_compacted_packs(
        &self,
        master: &[u8; 32],
        retired_bits: &Bitmap,
        released_bits: &Bitmap,
    ) -> Result<(BTreeSet<crate::core::index::PackId>, BTreeSet<[u8; 32]>)> {
        if retired_bits.len() != self.len() {
            return Err(invalid("Retired bitmap length differs from entry count"));
        }
        if released_bits.len() != self.locators.len() {
            return Err(invalid("Released bitmap length differs from locator count"));
        }
        let key = ObjectIdentityKey::from_master(master)?;
        let mut live_units = std::collections::HashSet::<[u8; 32]>::new();
        let mut reached_pages = BTreeSet::<[u8; 32]>::new();
        for i in 0..self.len() {
            if retired_bits.selected(i) {
                continue;
            }
            let input = self.row(i)?;
            let (device, _, _) = position(&input)?;
            let record_input = input.record_input()?;
            let body = crate::core::wire::HashedBytes::new(record_input.body);
            let crate::core::index::IndexRecord::Version(version) =
                crate::core::wire::records::decode_record_with_file(
                    &body,
                    device,
                    crate::core::wire::VersionFile::Key(&key),
                    &self.pages,
                )?
            else {
                return Err(invalid("Checkpoint entry contribution is not a version"));
            };
            if let Some(content) = version.content() {
                for unit in &content.units {
                    live_units.insert(unit.id);
                }
                for (digest, _) in
                    crate::core::index::manifest::Manifest::build(&content.units)?.pages
                {
                    reached_pages.insert(digest);
                }
            }
        }
        let mut compacted_packs = BTreeSet::new();
        for (j, (pack_name, pack_units)) in self.locators.iter().enumerate() {
            if !released_bits.selected(j) {
                continue;
            }
            if pack_units.iter().all(|unit| !live_units.contains(unit)) {
                let pack_id = pack_name
                    .pack_id()
                    .ok_or_else(|| invalid("Released locator is not a pack identity"))?;
                compacted_packs.insert(pack_id);
            }
        }
        Ok((compacted_packs, reached_pages))
    }

    pub(in crate::core::vault::checkpoint_publication) fn bitmap(
        &self,
        heads: impl IntoIterator<Item = Result<([u8; 32], StoredVersion)>>,
    ) -> Result<Bitmap> {
        // Store only catalogue offsets. Multiple un-superseded conflict heads
        // per active `FileId` are permitted (`FORMAT.md §7.6`).
        let mut offsets = (0..self.len()).collect::<Vec<_>>();
        for input in &self.inputs {
            position(input)?;
        }
        let key = |i: usize| match &self.spool {
            Some(spool) if i >= self.inputs.len() => spool.key(i - self.inputs.len()),
            _ => self.inputs[i].key(),
        };
        if !offsets.is_sorted_by_key(|&i| key(i)) {
            offsets.sort_unstable_by_key(|&i| (key(i), i));
        }
        let mut bits = Bitmap::new(self.len());
        let mut versions = BTreeSet::new();
        for row in heads {
            let (hash, v) = row?;
            let mut target = [0; 44];
            target[..32].copy_from_slice(&v.device.0);
            target[32..40].copy_from_slice(&v.seq.to_be_bytes());
            target[40..].copy_from_slice(&v.ordinal.to_be_bytes());
            let offset = offsets.partition_point(|&i| key(i) < target.as_slice());
            let Some(&index) = offsets.get(offset).filter(|&&i| key(i) == target) else {
                return Err(invalid("Missing head checkpoint original"));
            };
            if !versions.insert(v.record.id) || bits.selected(index) {
                return Err(invalid("Duplicate head version or position"));
            }
            let input = self.row(index)?;
            let (record, seg_hash, seg_epoch) = self.expanded(&input)?;
            if record.body != v.original_record_body.body()
                || record.committed_epoch_ms != v.time_ms
                || input.commit_time_ms() != v.time_ms
                || seg_hash != hash
                || seg_epoch != v.epoch
            {
                return Err(invalid("Head entry differs from its checkpoint original"));
            }
            bits.select(index)?;
        }
        Ok(bits)
    }

    pub(super) fn visit(
        &self,
        master: &[u8; 32],
        bits: &Bitmap,
        pages: &crate::core::index::manifest::PageMap,
        mut visit: impl FnMut([u8; 32], StoredVersion) -> Result<()>,
    ) -> Result<()> {
        let key = ObjectIdentityKey::from_master(master)?;
        let mut versions = BTreeSet::<VersionId>::new();
        for i in 0..self.len() {
            if !bits.selected(i) {
                continue;
            }
            let input = self.row(i)?;
            let (device, seq, ordinal) = position(&input)?;
            let (entry, hash, epoch) = self.expanded(&input)?;
            if seq == 0 || entry.committed_epoch_ms != input.commit_time_ms() {
                return Err(invalid("Invalid head checkpoint stamp"));
            }
            let original_record_body = crate::core::wire::HashedBytes::new(entry.body);
            let crate::core::index::IndexRecord::Version(record) =
                crate::core::wire::records::decode_record_with_file(
                    &original_record_body,
                    device,
                    crate::core::wire::VersionFile::Key(&key),
                    pages,
                )?
            else {
                return Err(invalid("Bitmap selected a non-version"));
            };
            if !versions.insert(record.id) {
                return Err(invalid("Bitmap repeats a head version"));
            }
            visit(
                hash,
                StoredVersion {
                    record,
                    device,
                    seq,
                    ordinal,
                    epoch,
                    time_ms: input.commit_time_ms(),
                    original_record_body,
                },
            )?;
        }
        Ok(())
    }
}

pub(in crate::core::vault::checkpoint_publication) fn local(
    inner: &VaultInner,
    path: &std::path::Path,
    name: ObjectName,
    manifest_epoch: KeyEpoch,
    manifest: &Manifest,
) -> Result<Entries> {
    let mut rows = Entries::with_keys(
        inner
            .index_keys
            .iter()
            .map(|(epoch, key)| (*epoch, zeroize::Zeroizing::new(**key)))
            .collect(),
    );
    let manifest_key = inner
        .index_keys
        .get(&manifest_epoch)
        .map(|key| **key)
        .ok_or_else(|| Error::not_found("Entry epoch pending"))?;
    let mut walker = CatalogueWalker::new(
        manifest.vault_id,
        manifest.catalog_root.clone(),
        Default::default(),
    )?;
    while let Some(reference) = walker.next(
        &mut |obj| {
            if let Some(bytes) = super::super::bootstrap::read(path, *obj)? {
                return Ok(Some(bytes));
            }
            publication_object(inner, path, manifest, *obj)
        },
        &inner.index_keys,
    )? {
        let kind = reference.kind();
        if !matches!(
            kind,
            ContributionKind::Entries
                | ContributionKind::Locators
                | ContributionKind::SegmentDescriptors
                | ContributionKind::ManifestPages
        ) {
            continue;
        }
        let mut object = super::super::bootstrap::read(path, reference.name())?;
        if object.is_none() {
            object = publication_object(inner, path, manifest, reference.name())?;
        }
        if object.is_none() {
            object = retire::reconstruct_shard_for_local_read(
                inner,
                manifest_epoch,
                name,
                manifest,
                &reference,
                &manifest_key,
            )?;
        }
        #[cfg(feature = "sync")]
        if object.is_none() {
            object = early_reclamation::reconstruct_from_verified_scratch(
                inner,
                path,
                manifest_epoch,
                name,
                manifest,
                &reference,
                &manifest_key,
            )?;
        }
        let wire = object.ok_or_else(|| Error::not_found("Bitmap input shard pending"))?;
        let (_, inputs) = reference.verify_shard(
            manifest.vault_id,
            &inner.index_keys,
            &wire,
            Default::default(),
        )?;
        for input in inputs {
            rows.add(kind, input)?;
        }
    }
    Ok(rows)
}

#[cfg(test)]
#[test]
fn bitmap_preserves_original_entries_across_boundaries() -> Result<()> {
    use crate::core::index::{
        EntryKind, IndexRecord, ObjectIdentity, VersionBody, VersionRecord, encode_record_body,
    };
    use prost::Message;
    let epoch = KeyEpoch([6; 32]);
    let master = [7; 32];
    let key = ObjectIdentityKey::from_master(&master)?;
    let source = [8; 32];
    let mut originals = BTreeMap::new();
    let mut entries = Entries::default();
    let mut shown = Vec::new();
    for index in 0..8192_u64 {
        let mut token = [0; 16];
        token[..8].copy_from_slice(&index.to_be_bytes());
        token[8..].copy_from_slice(&index.to_be_bytes());
        let mut device = DeviceId([9; 32]);
        device.0[..8].copy_from_slice(&index.to_be_bytes());
        let identity = ObjectIdentity::path_from_token(EntryKind::File, token);
        let file = key.file_id(&identity)?;
        let record = VersionRecord::new_with_identity(
            file,
            Vec::new(),
            format!("document-{index:0120}"),
            VersionBody::FileTombstone,
            identity,
        )?;
        let body = encode_record_body(&IndexRecord::Version(record.clone()), device)?;
        originals.insert(file, body.clone());
        let descriptor = public::CheckpointSegmentInput {
            hash: Some(values::digest_to_proto(&source)),
            key_epoch: Some(values::epoch_to_proto(epoch)),
            ..Default::default()
        };
        entries.add(
            ContributionKind::SegmentDescriptors,
            Contribution::new(
                [device.0.as_slice(), &2u64.to_be_bytes()].concat(),
                descriptor.encode_to_vec(),
                4,
            )?,
        )?;
        let input = public::IndexRecord {
            body: body.body().to_vec(),
            committed_epoch_ms: 4,
        };
        let position = [
            device.0.as_slice(),
            &2u64.to_be_bytes(),
            &3u32.to_be_bytes(),
        ]
        .concat();
        entries.add(
            ContributionKind::Entries,
            Contribution::new(position, input.encode_to_vec(), 4)?,
        )?;
        shown.push(Ok((
            source,
            StoredVersion {
                epoch,
                record,
                device,
                seq: 2,
                ordinal: 3,
                time_ms: 4,
                original_record_body: body,
            },
        )));
    }
    assert!(
        entries
            .inputs
            .iter()
            .map(|row| row.value().len())
            .sum::<usize>()
            > 1048576
    );
    let mut mixed = Entries::default();
    mixed.descriptors = entries.descriptors.clone();
    for (i, input) in entries.inputs.iter().enumerate() {
        if i == 17 {
            mixed.spool = Some(Spool::new()?);
        }
        mixed.add(ContributionKind::Entries, input.clone())?;
    }
    assert_eq!(mixed.len(), entries.len());
    let mixed_bits = mixed.bitmap(
        shown
            .iter()
            .rev()
            .map(|item| item.as_ref().cloned().map_err(|_| Error::Aborted)),
    )?;
    let bits = entries.bitmap(shown)?;
    assert_eq!(mixed_bits, bits);
    let mut count = 0;
    mixed.visit(&master, &bits, &Default::default(), |found, version| {
        assert_eq!(found, source);
        assert_eq!(
            originals.get(&version.record.file),
            Some(&version.original_record_body)
        );
        count += 1;
        Ok(())
    })?;
    assert_eq!(count, originals.len());
    entries.visit(&master, &bits, &Default::default(), |found, version| {
        assert_eq!(found, source);
        assert_eq!(
            originals.remove(&version.record.file),
            Some(version.original_record_body)
        );
        assert_eq!((version.seq, version.ordinal, version.time_ms), (2, 3, 4));
        Ok(())
    })?;
    assert!(originals.is_empty());
    let last = entries.inputs.last_mut().ok_or(Error::Aborted)?;
    let mut truncated = last.value().to_vec();
    truncated.pop().ok_or(Error::Aborted)?;
    *last = Contribution::new(last.key().to_vec(), truncated, 4)?;
    assert!(
        entries
            .visit(&master, &bits, &Default::default(), |_, _| Ok(()))
            .is_err()
    );
    Ok(())
}
