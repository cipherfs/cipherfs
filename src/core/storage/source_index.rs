//! Immutable source positions, author contribution hints and sparse authority inputs.
use super::metadata_store::{StoredVersion, Table, TxRead, WriteTx, segment_key};
use crate::core::index::{DeviceId, FileId, IndexRecord, KeyEpoch, VersionId, apply::IndexEvent};
use crate::core::wire::{HashedBytes, WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::core) const AUTHOR_COUNT_PREFIX: &[u8] = b"author-index-count/v1/";
pub(in crate::core) const AUTHORITY_COUNT_KEY: &[u8] = b"authority-input-count/v1";
const NO_ANCHOR_CANDIDATES_KEY: &[u8] = b"anchor-candidate-sources-empty/v1";
// Hint readers are also used by bounded retirement proof steps.
pub(super) const INLINE_VERSION_HINT_MAX_BYTES: usize = 1024;

/// Mark a newly created, empty source index before any originals are installed.
pub(in crate::core) fn initialize_empty_candidate_marker(tx: &WriteTx<'_>) -> Result<()> {
    if tx.row_count(Table::AuthorIndex)? != 0
        || tx.row_count(Table::IndexEvents)? != 0
        || tx.row_count(Table::AuthorityInputs)? != 0
        || tx
            .get_raw(Table::Settings, NO_ANCHOR_CANDIDATES_KEY)?
            .is_some()
    {
        return Err(Error::Corrupted(
            "Candidate marker requires a new empty source index".into(),
        ));
    }
    tx.put_sealed(Table::Settings, NO_ANCHOR_CANDIDATES_KEY, &1u32)
}

/// True only when an authenticated marker proves this index has never held a candidate.
pub(in crate::core) fn no_anchor_candidates(tx: &(impl TxRead + ?Sized)) -> Result<bool> {
    match tx.get_sealed::<u32>(Table::Settings, NO_ANCHOR_CANDIDATES_KEY)? {
        Some(1) => Ok(true),
        Some(0) | None => Ok(false),
        Some(_) => Err(Error::Corrupted("Invalid candidate source marker".into())),
    }
}

#[derive(Default, PartialEq, Eq)]
struct AuthorCount {
    stored: u64,
    derived_units: u64,
}

impl WireValue for AuthorCount {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.stored == 0 || self.stored.checked_add(self.derived_units).is_none() {
            return Err(Error::Corrupted("Invalid author contribution count".into()));
        }
        Ok(pb::LocalAuthorIndexCount {
            count: self.stored,
            derived_unit_count: self.derived_units,
        }
        .encode_to_vec())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if !matches!(bytes.len(), 9 | 18) {
            return Err(Error::Corrupted(
                "Invalid author contribution count width".into(),
            ));
        }
        let value: pb::LocalAuthorIndexCount = crate::core::wire::decode_message(bytes)?;
        let count = Self {
            stored: value.count,
            derived_units: value.derived_unit_count,
        };
        if count.encode_wire()? != bytes {
            return Err(Error::Corrupted(
                "Noncanonical author contribution count".into(),
            ));
        }
        Ok(count)
    }
}

fn count_key(author: &DeviceId) -> Vec<u8> {
    [AUTHOR_COUNT_PREFIX, author.0.as_slice()].concat()
}

fn targets(record: &IndexRecord, author: &DeviceId) -> Vec<(u8, Vec<u8>)> {
    use IndexRecord::*;
    match record {
        Version(v) => vec![(1, [v.file.0.as_slice(), v.id.0.as_slice()].concat())],
        Genesis => vec![(2, vec![])],
        Member(m) => vec![(3, m.device.0.to_vec())],
        MemberUpdate { .. } => vec![(4, author.0.to_vec())],
        SyncPosition(_) => vec![(5, author.0.to_vec())],
        Revoke { device } => vec![(6, device.0.to_vec())],
        EpochKeys { epoch, .. } => vec![(7, epoch.0.to_vec())],
        EpochWrap { epoch, wraps } => wraps
            .iter()
            .map(|(recipient, _)| (8, [epoch.0.as_slice(), recipient.0.as_slice()].concat()))
            .collect(),
        RetentionPolicy(_) => vec![(9, author.0.to_vec())],
        VaultPolicy(_) => vec![(10, vec![])],
        Retire { id, targets, .. } => std::iter::once((11, id.0.to_vec()))
            .chain(targets.iter().map(|id| (12, id.0.to_vec())))
            .collect(),
        CancelRetire { id } => vec![(15, id.0.to_vec())],
        // A decoded page is valid, so it always has a digest.
        Manifest(page) => page
            .digest()
            .map(|digest| vec![(34, digest.to_vec())])
            .unwrap_or_default(),
        PackLocator(locator) => vec![(
            16,
            blake3::hash(locator.pack.to_string().as_bytes())
                .as_bytes()
                .to_vec(),
        )],
        CheckpointAttestation(value) => vec![(25, value.manifest_hash.to_vec())],
        AnchorCandidate(value) => vec![(30, value.previous_anchor.to_vec())],
        AnchorVoteV1(value) => vec![(31, value.candidate_hash.to_vec())],
        MemberDormant(value) => vec![(28, value.device.0.to_vec())],
        ReclamationPlan(value) => vec![(
            32,
            [value.previous_anchor.as_slice(), value.store.0.as_slice()].concat(),
        )],
        ReclamationCompleted(value) => vec![(33, value.plan.to_vec())],
        MemberActive => vec![(29, author.0.to_vec())],
        RecoveryRatification { introduction } => vec![(19, introduction.device.0.to_vec())],
        RecoveryClaim => vec![(20, author.0.to_vec())],
        RecoveryObjection { claim } => vec![(
            21,
            [
                claim.device.0.as_slice(),
                &claim.seq.to_be_bytes(),
                claim.hash.as_slice(),
            ]
            .concat(),
        )],
        RecoveryClaimActivation { claim } => vec![(
            22,
            [
                claim.device.0.as_slice(),
                &claim.seq.to_be_bytes(),
                claim.hash.as_slice(),
            ]
            .concat(),
        )],
    }
}

fn keys(author: &DeviceId, seq: u64, ordinal: u32, record: &IndexRecord) -> BTreeSet<Vec<u8>> {
    let mut position = segment_key(author, seq).to_vec();
    position.extend_from_slice(&ordinal.to_be_bytes());
    targets(record, author)
        .into_iter()
        .map(|(kind, target)| [position.as_slice(), &[kind], target.as_slice()].concat())
        .collect()
}

fn derived_unit_count(record: &IndexRecord) -> u64 {
    match record {
        IndexRecord::PackLocator(locator) => locator
            .unit_ranges()
            .map(|unit| unit.0)
            .collect::<BTreeSet<_>>()
            .len() as u64,
        _ => 0,
    }
}

pub(in crate::core) fn put_record(
    tx: &WriteTx<'_>,
    author: &DeviceId,
    seq: u64,
    ordinal: u32,
    record: &IndexRecord,
) -> Result<()> {
    if seq == 0 {
        return Err(Error::Corrupted("Invalid source sequence".into()));
    }
    if matches!(record, IndexRecord::AnchorCandidate(_))
        && tx.get_sealed::<u32>(Table::Settings, NO_ANCHOR_CANDIDATES_KEY)? == Some(1)
    {
        tx.put_sealed(Table::Settings, NO_ANCHOR_CANDIDATES_KEY, &0u32)?;
    }
    let keys = keys(author, seq, ordinal, record);
    let mut absent = Vec::new();
    let mut existing = false;
    for key in keys {
        match tx.get_raw(Table::AuthorIndex, &key)? {
            Some(value) if value.is_empty() => existing = true,
            Some(_) => {
                return Err(Error::Corrupted(
                    "Malformed author contribution hint".into(),
                ));
            }
            None => absent.push(key),
        }
    }
    let count_key = count_key(author);
    let count = tx.get_sealed::<AuthorCount>(Table::Settings, &count_key)?;
    if existing && count.is_none() {
        return Err(Error::Corrupted("Missing author contribution count".into()));
    }
    if !absent.is_empty() {
        let count = count.unwrap_or_default();
        let overflow = || Error::Corrupted("Author contribution count overflow".into());
        let next = AuthorCount {
            stored: count
                .stored
                .checked_add(absent.len() as u64)
                .ok_or_else(overflow)?,
            derived_units: count
                .derived_units
                .checked_add(derived_unit_count(record))
                .ok_or_else(overflow)?,
        };
        next.stored
            .checked_add(next.derived_units)
            .ok_or_else(overflow)?;
        for key in absent {
            tx.put_raw(Table::AuthorIndex, &key, &[])?;
            if matches!(record, IndexRecord::AnchorCandidate(_)) {
                super::anchor_events::note_candidate_source(tx, &key)?;
            }
        }
        tx.put_sealed(Table::Settings, &count_key, &next)?;
    }
    Ok(())
}

/// Remove author hints of a verified packet that contained only compacted versions.
pub(in crate::core) fn remove_compacted_version_hints(
    tx: &WriteTx<'_>,
    segment: &crate::core::index::Segment,
) -> Result<()> {
    let count_key = count_key(&segment.device);
    let mut removed = 0u64;
    for (ordinal, record) in segment.records.iter().enumerate() {
        let IndexRecord::Version(version) = record else {
            return Err(Error::Corrupted(
                "Compacted version packet contains another record kind".into(),
            ));
        };
        let key = version_hint_key(
            &segment.device,
            segment.seq,
            ordinal as u32,
            &version.file,
            &version.id,
        );
        match tx.get_raw(Table::AuthorIndex, &key)?.as_deref() {
            Some([]) => {
                tx.remove_raw(Table::AuthorIndex, &key)?;
                removed += 1;
            }
            None => {
                let retained = version_witness(
                    tx,
                    &segment.device,
                    segment.seq,
                    ordinal as u32,
                    &version.file,
                    &version.id,
                )?
                .ok_or_else(|| Error::Corrupted("Compacted version hint is missing".into()))?;
                if retained.epoch != segment.epoch
                    || retained.time_ms != segment.record_commit(ordinal)?.commit_time_ms
                    || &retained.body != segment.record_body(ordinal)?
                {
                    return Err(Error::Corrupted(
                        "Compacted version hint differs from its signed original".into(),
                    ));
                }
            }
            Some(_) => {
                return Err(Error::Corrupted(
                    "Compacted author contribution hint is malformed".into(),
                ));
            }
        }
    }
    subtract_author_rows(tx, &count_key, removed)
}

pub(super) fn drop_retained_version_hint(
    tx: &WriteTx<'_>,
    original: &crate::core::index::checkpoint_inputs::CheckpointOriginalRecord,
) -> Result<()> {
    let IndexRecord::Version(version) = original.record() else {
        return Ok(());
    };
    let source = original.source();
    let key = version_hint_key(
        &source.device,
        source.seq,
        original.ordinal(),
        &version.file,
        &version.id,
    );
    match tx.get_raw(Table::AuthorIndex, &key)?.as_deref() {
        Some([]) => {
            if tx.segment_hash(&source.device, source.seq)? != Some(source.hash) {
                return Err(Error::Corrupted(
                    "Retained version hint differs from permanent source".into(),
                ));
            }
            tx.remove_raw(Table::AuthorIndex, &key)?;
            subtract_author_rows(tx, &count_key(&source.device), 1)
        }
        None => Ok(()),
        Some(_) => Err(Error::Corrupted("Malformed retained version hint".into())),
    }
}

fn subtract_author_rows(tx: &WriteTx<'_>, count_key: &[u8], removed: u64) -> Result<()> {
    if removed == 0 {
        return Ok(());
    }
    let mut count = tx
        .get_sealed::<AuthorCount>(Table::Settings, count_key)?
        .ok_or_else(|| Error::Corrupted("Missing author contribution count".into()))?;
    count.stored = count
        .stored
        .checked_sub(removed)
        .ok_or_else(|| Error::Corrupted("Author contribution count underflow".into()))?;
    if count.stored == 0 {
        if count.derived_units != 0 {
            return Err(Error::Corrupted(
                "Derived unit hints have no pack source".into(),
            ));
        }
        tx.remove_raw(Table::Settings, count_key)?;
    } else {
        tx.put_sealed(Table::Settings, count_key, &count)?;
    }
    Ok(())
}

pub(in crate::core) fn require_record(
    tx: &(impl TxRead + ?Sized),
    author: &DeviceId,
    seq: u64,
    ordinal: u32,
    record: &IndexRecord,
) -> Result<()> {
    if let IndexRecord::Version(version) = record {
        return require_version_position(tx, author, seq, ordinal, &version.file, &version.id);
    }
    for key in keys(author, seq, ordinal, record) {
        if tx.get_raw_bounded(Table::AuthorIndex, &key, 0)?.is_none() {
            return Err(Error::Corrupted(format!(
                "Author contribution hint is missing or malformed at {author}:{seq}:{ordinal} for target kind {}",
                key[44]
            )));
        }
    }
    if tx
        .get_sealed::<AuthorCount>(Table::Settings, &count_key(author))?
        .is_none_or(|n| n.stored == 0)
    {
        return Err(Error::Corrupted("Missing author contribution count".into()));
    }
    Ok(())
}

pub(in crate::core) fn require_version(
    tx: &(impl TxRead + ?Sized),
    version: &StoredVersion,
) -> Result<()> {
    require_version_position(
        tx,
        &version.device,
        version.seq,
        version.ordinal,
        &version.record.file,
        &version.record.id,
    )
}

/// Check the exact version contribution from validated original source fields.
/// This hint never substitutes for original authentication or reference closure.
pub(super) fn require_version_position(
    tx: &(impl TxRead + ?Sized),
    author: &DeviceId,
    sequence: u64,
    ordinal: u32,
    file: &FileId,
    version: &VersionId,
) -> Result<()> {
    let key = version_hint_key(author, sequence, ordinal, file, version);
    match tx.get_raw(Table::AuthorIndex, &key)?.as_deref() {
        Some([]) => {}
        None if version_witness(tx, author, sequence, ordinal, file, version)?.is_some() => {
            return Ok(());
        }
        _ => {
            return Err(Error::Corrupted(format!(
                "Author contribution hint is missing or malformed at {author}:{sequence}:{ordinal} for version {version}"
            )));
        }
    }
    if tx
        .get_sealed::<AuthorCount>(Table::Settings, &count_key(author))?
        .is_none_or(|n| n.stored == 0)
    {
        return Err(Error::Corrupted("Missing author contribution count".into()));
    }
    Ok(())
}

pub(in crate::core) fn version_hint_key(
    author: &DeviceId,
    sequence: u64,
    ordinal: u32,
    file: &FileId,
    version: &VersionId,
) -> [u8; 93] {
    let mut key = [0; 93];
    key[..40].copy_from_slice(&segment_key(author, sequence));
    key[40..44].copy_from_slice(&ordinal.to_be_bytes());
    key[44] = 1;
    key[45..61].copy_from_slice(&file.0);
    key[61..].copy_from_slice(&version.0);
    key
}

pub(in crate::core) struct VersionWitness {
    pub(in crate::core) epoch: KeyEpoch,
    pub(in crate::core) time_ms: u64,
    pub(in crate::core) body: HashedBytes,
}

pub(in crate::core) fn version_witness(
    tx: &(impl TxRead + ?Sized),
    author: &DeviceId,
    sequence: u64,
    ordinal: u32,
    file: &FileId,
    version: &VersionId,
) -> Result<Option<VersionWitness>> {
    let source = segment_key(author, sequence);
    let mut remaining = INLINE_VERSION_HINT_MAX_BYTES;
    let original = match super::checkpoint_contributions::version_hint(
        tx,
        &source,
        ordinal,
        &mut remaining,
    )? {
        Some(original) => Some(original),
        None => {
            let key = [source.as_slice(), &ordinal.to_be_bytes()].concat();
            super::checkpoint_merge::version_hint_original(tx, &key, remaining)?
        }
    };
    let Some(original) = original else {
        return Ok(None);
    };
    if !matches!(original.record(tx.crypto().version_file(), &crate::core::storage::manifest_pages::TxPages(tx))?, IndexRecord::Version(record) if record.file == *file && record.id == *version)
    {
        return Err(Error::Corrupted(
            "Pooled author hint names a different version".into(),
        ));
    }
    Ok(Some(VersionWitness {
        epoch: original.epoch,
        time_ms: original.time_ms,
        body: original.record_body,
    }))
}

/// Drop the native hint only while the exact direct carrier can replace it.
pub(super) fn drop_confirmed_version_hint(
    tx: &WriteTx<'_>,
    input: &StoredVersion,
    key: &[u8],
) -> Result<()> {
    let Some(original) =
        super::checkpoint_merge::version_hint_original(tx, key, INLINE_VERSION_HINT_MAX_BYTES)?
    else {
        return Ok(());
    };
    if original.source.device != input.device
        || original.source.seq != input.seq
        || original.ordinal != input.ordinal
        || original.epoch != input.epoch
        || original.time_ms != input.time_ms
        || original.record_body != input.original_record_body
    {
        return Err(Error::Corrupted(
            "Confirmed author hint differs from its exact carrier".into(),
        ));
    }
    let Some(witness) = version_witness(
        tx,
        &input.device,
        input.seq,
        input.ordinal,
        &input.record.file,
        &input.record.id,
    )?
    else {
        return Ok(());
    };
    if witness.epoch != original.epoch
        || witness.time_ms != original.time_ms
        || witness.body != original.record_body
    {
        return Err(Error::Corrupted(
            "Confirmed author hint differs from its bounded witness".into(),
        ));
    }
    let key = version_hint_key(
        &input.device,
        input.seq,
        input.ordinal,
        &input.record.file,
        &input.record.id,
    );
    match tx.get_raw(Table::AuthorIndex, &key)?.as_deref() {
        Some([]) => {
            tx.remove_raw(Table::AuthorIndex, &key)?;
            subtract_author_rows(tx, &count_key(&input.device), 1)
        }
        None => Ok(()),
        Some(_) => Err(Error::Corrupted("Malformed confirmed version hint".into())),
    }
}

pub(super) fn has_version_hint(
    tx: &impl TxRead,
    original: &super::checkpoint_merge::Original,
) -> Result<bool> {
    let IndexRecord::Version(record) = original.record(
        tx.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(tx),
    )?
    else {
        return Ok(true);
    };
    let key = version_hint_key(
        &original.source.device,
        original.source.seq,
        original.ordinal,
        &record.file,
        &record.id,
    );
    match tx.get_raw(Table::AuthorIndex, &key)?.as_deref() {
        Some([]) => Ok(true),
        None => Ok(false),
        Some(_) => Err(Error::Corrupted("Malformed version hint".into())),
    }
}

/// Explicit replay validates completeness against sealed per-author row counts.
/// Hints never establish membership or replace verification of original inputs.
pub(in crate::core) fn validate_counts(tx: &(impl TxRead + ?Sized)) -> Result<()> {
    validate_counts_with(tx, |_| Ok(()))
}

/// Visit well-formed hints during the same scan that checks their sealed counts.
pub(super) fn validate_counts_with(
    tx: &(impl TxRead + ?Sized),
    mut visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut counts = BTreeMap::<DeviceId, AuthorCount>::new();
    tx.visit_raw(Table::AuthorIndex, &[], None, |key, value| {
        let valid_shape = key.get(44).is_some_and(|kind| {
            let target_length = match kind {
                1 | 32 => 48,
                2 | 10 => 0,
                8 => 64,
                21 | 22 => 72,
                3..=7 | 9 | 11 | 12 | 15 | 16 | 19 | 20 | 25 | 28..=31 | 33 | 34 => 32,
                _ => return false,
            };
            key.len() == 45 + target_length
        });
        if !valid_shape || !value.is_empty() {
            return Err(Error::Corrupted("Invalid author contribution key".into()));
        }
        let author = DeviceId(crate::core::helpers::try_bytes_into(&key[..32])?);
        let count = counts.entry(author).or_default();
        let overflow = || Error::Corrupted("Author contribution count overflow".into());
        count.stored = count.stored.checked_add(1).ok_or_else(overflow)?;
        if key[44] == 16 {
            let position = &key[..44];
            let event = tx
                .get_sealed_bounded::<IndexEvent>(
                    Table::IndexEvents,
                    position,
                    super::checkpoint_merge::ORIGINAL_MAX_BYTES,
                )?
                .ok_or_else(|| Error::Corrupted("Pack hint has no original".into()))?;
            if event.key() != position
                || !matches!(event.record, IndexRecord::PackLocator(_))
                || !keys(&author, event.seq, event.ordinal, &event.record).contains(key)
            {
                return Err(Error::Corrupted(
                    "Pack hint differs from its original".into(),
                ));
            }
            count.derived_units = count
                .derived_units
                .checked_add(derived_unit_count(&event.record))
                .ok_or_else(overflow)?;
        }
        visit(key)
    })?;
    visit_author_counts(tx, |author, count| {
        if counts.remove(&author) != Some(count) {
            return Err(Error::Corrupted(
                "Incomplete author contribution index".into(),
            ));
        }
        Ok(())
    })?;
    if !counts.is_empty() {
        return Err(Error::Corrupted(
            "Author contribution count is missing".into(),
        ));
    }
    Ok(())
}

/// Check the authenticated aggregate cardinality without traversing source rows.
pub(super) fn validate_count_total(tx: &impl TxRead) -> Result<()> {
    let mut total = 0u64;
    visit_author_counts(tx, |_, count| {
        total = total
            .checked_add(count.stored)
            .ok_or_else(|| Error::Corrupted("Author contribution count overflow".into()))?;
        Ok(())
    })?;
    if total != tx.row_count(Table::AuthorIndex)? {
        return Err(Error::Corrupted(
            "Incomplete author contribution index".into(),
        ));
    }
    Ok(())
}

fn visit_author_counts(
    tx: &(impl TxRead + ?Sized),
    mut visit: impl FnMut(DeviceId, AuthorCount) -> Result<()>,
) -> Result<()> {
    let mut end = AUTHOR_COUNT_PREFIX.to_vec();
    end.extend_from_slice(&[0xff; 33]);
    tx.visit_sealed::<AuthorCount>(
        Table::Settings,
        AUTHOR_COUNT_PREFIX,
        Some(&end),
        |key, count| {
            if key.len() != AUTHOR_COUNT_PREFIX.len() + 32 {
                return Err(Error::Corrupted(
                    "Invalid author contribution count key".into(),
                ));
            }
            let author = DeviceId(crate::core::helpers::try_bytes_into(
                &key[AUTHOR_COUNT_PREFIX.len()..],
            )?);
            visit(author, count)
        },
    )
}

pub(in crate::core) fn authority_inputs(
    tx: &(impl TxRead + ?Sized),
) -> Result<Vec<(Vec<u8>, IndexEvent)>> {
    let expected = tx
        .get_sealed::<u64>(Table::Settings, AUTHORITY_COUNT_KEY)?
        .unwrap_or(0);
    let rows = tx.all_sealed::<IndexEvent>(Table::AuthorityInputs)?;
    if rows.len() as u64 != expected {
        return Err(Error::Corrupted(
            "Incomplete authority input partition".into(),
        ));
    }
    for (key, event) in &rows {
        event.validate_original()?;
        if event.key() != *key
            || !crate::core::index::membership::is_membership_input(&event.record)
        {
            return Err(Error::Corrupted("Invalid authority input partition".into()));
        }
        require_record(tx, &event.device, event.seq, event.ordinal, &event.record)?;
    }
    Ok(rows)
}

pub(in crate::core) fn events(tx: &(impl TxRead + ?Sized)) -> Result<Vec<(Vec<u8>, IndexEvent)>> {
    let mut events = authority_inputs(tx)?;
    for (key, event) in tx.all_sealed::<IndexEvent>(Table::IndexEvents)? {
        event.validate_original()?;
        if event.key() != key || crate::core::index::membership::is_membership_input(&event.record)
        {
            return Err(Error::Corrupted(
                "Invalid non-authority input partition".into(),
            ));
        }
        require_record(tx, &event.device, event.seq, event.ordinal, &event.record)?;
        events.push((key, event));
    }
    events.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(events)
}

pub(in crate::core) fn put_hash(tx: &WriteTx<'_>, key: &[u8], hash: &[u8; 32]) -> Result<()> {
    super::metadata_store::decode_segment_key(key)?;
    match tx.get_raw(Table::SegmentHashes, key)? {
        Some(previous) if previous.as_slice() == hash => Ok(()),
        Some(_) => Err(Error::Corrupted("Immutable segment hash changed".into())),
        None => tx.put_raw(Table::SegmentHashes, key, hash),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::core::storage::MetadataStore;

    #[test]
    fn empty_candidate_marker_is_transactional_and_fails_closed() -> Result<()> {
        use crate::core::index::{ObjectName, SegmentRef, VaultId, finality::SignedCandidate};
        let root = tempfile::tempdir()?;
        let path = root.path().join("metadata.redb");
        let mut store = MetadataStore::create(&path)?;
        store.unlock(&[9; 32], false)?;
        assert!(!no_anchor_candidates(&store.read()?)?);
        let author = crate::core::crypto::DeviceKey::from_seed(&[7; 32])?.device_id();
        let candidate = IndexRecord::AnchorCandidate(SignedCandidate {
            vault_id: VaultId([1; 16]),
            previous_anchor: [2; 32],
            height: 1,
            checkpoint: ObjectName::Checkpoint {
                publisher: author,
                publication_seq: 1,
                hash: [3; 32],
                len: 4,
            },
            frontier: vec![SegmentRef {
                device: author,
                seq: 1,
                hash: [5; 32],
            }],
            authority_tips: Vec::new(),
            configuration_digest: [6; 32],
            finalized_epoch_ms: 7,
            compacted_versions: Vec::new(),
            head_bitmap_pages: Default::default(),
            retired_bitmap_pages: Default::default(),
            released_bitmap_pages: Default::default(),
            compacted_packs: Vec::new(),
            plans: Vec::new(),
            upgrade_to_format: 0,
        });
        {
            let tx = store.write()?;
            initialize_empty_candidate_marker(&tx)?;
            tx.commit()?;
        }
        assert!(no_anchor_candidates(&store.read()?)?);
        {
            let tx = store.write()?;
            let key = [b"anchor-candidate-event/v1/".as_slice(), &[1; 64]].concat();
            tx.put_raw(Table::Settings, &key, &[])?;
            assert!(super::super::anchor_events::candidates_for_previous(&tx, [2; 32]).is_err());
        }
        {
            let tx = store.write()?;
            put_record(&tx, &author, 2, 0, &candidate)?;
            assert!(!no_anchor_candidates(&tx)?);
        }
        assert!(no_anchor_candidates(&store.read()?)?);
        {
            let tx = store.write()?;
            put_record(&tx, &author, 2, 0, &candidate)?;
            tx.commit()?;
        }
        assert!(!no_anchor_candidates(&store.read()?)?);
        drop(store);
        let mut reopened = MetadataStore::open(&path)?;
        reopened.unlock(&[9; 32], false)?;
        assert!(!no_anchor_candidates(&reopened.read()?)?);
        let tx = reopened.write()?;
        tx.put_sealed(Table::Settings, NO_ANCHOR_CANDIDATES_KEY, &2u32)?;
        assert!(no_anchor_candidates(&tx).is_err());
        Ok(())
    }

    #[test]
    fn author_count_has_fixed_width_and_rejects_old_or_noncanonical_values() -> Result<()> {
        for value in [1, 127, 128, 16_383, 16_384, 1 << 48, u64::MAX] {
            let encoded = AuthorCount {
                stored: value,
                derived_units: 0,
            }
            .encode_wire()?;
            assert_eq!(encoded.len(), 9);
            assert_eq!(AuthorCount::decode_wire(&encoded)?.stored, value);
            assert!(AuthorCount::decode_wire(&value.encode_wire()?).is_err());
        }
        let encoded = AuthorCount {
            stored: 1,
            derived_units: 2,
        }
        .encode_wire()?;
        assert_eq!(encoded.len(), 18);
        let decoded = AuthorCount::decode_wire(&encoded)?;
        assert_eq!((decoded.stored, decoded.derived_units), (1, 2));
        assert!(AuthorCount::default().encode_wire().is_err());
        assert!(
            AuthorCount {
                stored: u64::MAX,
                derived_units: 1
            }
            .encode_wire()
            .is_err()
        );
        assert!(AuthorCount::decode_wire(&[0x09, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        let mut extra = AuthorCount {
            stored: 1,
            derived_units: 0,
        }
        .encode_wire()?;
        extra.extend_from_slice(&[0x10, 1]);
        assert!(AuthorCount::decode_wire(&extra).is_err());
        Ok(())
    }

    fn event(record: IndexRecord) -> IndexEvent {
        let device = crate::core::crypto::DeviceKey::from_seed(&[7; 32])
            .unwrap()
            .device_id();
        let record_body = crate::core::index::encode_record_body(&record, device).unwrap();
        IndexEvent {
            record,
            record_body,
            device,
            seq: 1,
            time_ms: 5,
            ordinal: 0,
        }
    }

    #[test]
    fn authority_omission_and_missing_author_hint_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let input = event(IndexRecord::MemberUpdate {
            name: Some("source".into()),
            role: None,
            max_format: None,
            readable_content_schemes: None,
        });
        let tx = store.write().unwrap();
        tx.put_index_event(&input).unwrap();
        tx.commit().unwrap();
        let sealed = store
            .read()
            .unwrap()
            .get_raw(Table::AuthorityInputs, &input.key())
            .unwrap()
            .unwrap();
        let tx = store.write().unwrap();
        tx.remove_raw(Table::AuthorityInputs, &input.key()).unwrap();
        tx.commit().unwrap();
        assert!(authority_inputs(&store.read().unwrap()).is_err());
        let tx = store.write().unwrap();
        tx.put_raw(Table::AuthorityInputs, &input.key(), &sealed)
            .unwrap();
        tx.commit().unwrap();
        assert_eq!(authority_inputs(&store.read().unwrap()).unwrap().len(), 1);
        let hint = keys(&input.device, input.seq, input.ordinal, &input.record)
            .pop_first()
            .unwrap();
        let tx = store.write().unwrap();
        tx.remove_raw(Table::AuthorIndex, &hint).unwrap();
        tx.commit().unwrap();
        assert!(authority_inputs(&store.read().unwrap()).is_err());
        assert!(validate_counts(&store.read().unwrap()).is_err());
        let tx = store.write().unwrap();
        tx.put_raw(Table::AuthorIndex, &hint, &[]).unwrap();
        tx.commit().unwrap();
        validate_counts(&store.read().unwrap()).unwrap();
        assert_eq!(authority_inputs(&store.read().unwrap()).unwrap().len(), 1);
    }

    #[test]
    fn locator_hint_is_per_pack_and_original_inputs_cannot_be_replaced() {
        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let locator = crate::core::index::PackLocator::single(
            crate::core::index::ObjectName::Pack {
                owner: crate::core::crypto::DeviceKey::from_seed(&[7; 32])
                    .unwrap()
                    .device_id(),
                slot: 1,
                hash: [44; 32],
                len: 4096 * 41,
            },
            crate::core::index::UnitEncryption::TEST,
            (0..4096u64)
                .map(|index| {
                    let mut id = [0u8; 32];
                    id[..8].copy_from_slice(&(index + 1).to_be_bytes());
                    (id, index * 41, 41)
                })
                .collect(),
        );
        let input = event(IndexRecord::PackLocator(locator.clone()));
        let tx = store.write().unwrap();
        tx.put_index_event(&input).unwrap();
        tx.put_index_event(&input).unwrap();
        tx.commit().unwrap();
        assert_eq!(
            store
                .read()
                .unwrap()
                .range_raw(Table::AuthorIndex, &[], None, 10)
                .unwrap()
                .len(),
            1
        );
        let mut different = locator;
        different.groups[0].units[0].0 = [3; 32];
        let changed = event(IndexRecord::PackLocator(different));
        let tx = store.write().unwrap();
        assert!(tx.put_index_event(&changed).is_err());
        tx.commit().unwrap();
        let tx = store.read().unwrap();
        assert_eq!(events(&tx).unwrap()[0].1.record_body, input.record_body);
        assert_eq!(
            tx.get_sealed::<AuthorCount>(Table::Settings, &count_key(&input.device))
                .unwrap()
                .map(|value| value.stored + value.derived_units),
            Some(4097)
        );
        validate_counts(&tx).unwrap();
        validate_count_total(&tx).unwrap();
        #[cfg(feature = "work-metrics")]
        {
            let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread().unwrap();
            require_record(&tx, &input.device, input.seq, input.ordinal, &input.record).unwrap();
            let work = measurement.finish();
            eprintln!(
                "Pack source hint point read: {} B",
                work.metadata_value_read_bytes
            );
            assert!(work.metadata_value_read_bytes <= 1024);
            assert_eq!(work.metadata_point_row_read_count, 2);
        }
        drop(tx);

        // The fast physical check and the full logical check use separate totals.
        let tx = store.write().unwrap();
        tx.put_sealed(
            Table::Settings,
            &count_key(&input.device),
            &AuthorCount {
                stored: 1,
                derived_units: 1,
            },
        )
        .unwrap();
        validate_count_total(&tx).unwrap();
        assert!(validate_counts(&tx).is_err());
    }
}
