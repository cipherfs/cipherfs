//! Compact current inputs and noncurrent retained history in one database.
pub(in crate::core) mod retention;
#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod retention_tests;

use super::metadata_store::{FileState, StoredVersion, Table, TxRead, WriteTx};
use crate::core::index::{DeviceId, FileId, IndexRecord, KeyEpoch, VersionId};
use crate::core::wire::{HashedBytes, WireValue, metadata_generated as pb};
use crate::core::{Error, Result, helpers::try_bytes_into};
use prost::Message;

#[derive(Clone)]
pub(in crate::core) struct VersionInput(pub(in crate::core) StoredVersion);
const HISTORY_POOL_REFERENCE: &[u8] = b"\0history-pool/v1";
const HISTORY_POOL_REFERENCE_MAX_BYTES: usize = 128;

pub(in crate::core) fn history_pool_position(
    tx: &(impl TxRead + ?Sized),
    key: &[u8],
) -> Result<Option<[u8; 44]>> {
    let Some(length) = tx.raw_value_length(
        Table::Versions,
        key,
        super::local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
    )?
    else {
        return Ok(None);
    };
    if length > HISTORY_POOL_REFERENCE_MAX_BYTES {
        return Ok(None);
    }
    let sealed = tx
        .get_raw_bounded(Table::Versions, key, HISTORY_POOL_REFERENCE_MAX_BYTES)?
        .ok_or_else(|| Error::Corrupted("Historical input disappeared".into()))?;
    if super::local_value_pages::is_page_root(&sealed) {
        return Ok(None);
    }
    let plain = tx.crypto().open(Table::Versions.name(), key, &sealed)?;
    plain
        .strip_prefix(HISTORY_POOL_REFERENCE)
        .map(try_bytes_into)
        .transpose()
}

// An empty original_record explicitly selects the already authenticated record
// of the selected input; all other archival source scalars remain original.
pub(super) struct ArchivedInput(pub(super) pb::LocalVersionInput);
impl WireValue for ArchivedInput {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        Ok(Self(crate::core::wire::decode_message(bytes)?))
    }
}

pub(super) fn input_message(version: &StoredVersion) -> Result<pb::LocalVersionInput> {
    version.validate_original()?;
    Ok(pb::LocalVersionInput {
        key_epoch: version.epoch.0.to_vec(),
        author: version.device.0.to_vec(),
        sequence: version.seq,
        time_epoch_ms: version.time_ms,
        original_record: version.original_record_body.body().to_vec(),
        ordinal: version.ordinal,
        units: crate::core::index::manifest::local_version_units(&version.record),
    })
}

pub(super) fn input_from_message(
    value: pb::LocalVersionInput,
    file: crate::core::wire::VersionFile<'_>,
) -> Result<StoredVersion> {
    let device = DeviceId(try_bytes_into(&value.author)?);
    let original_record_body = HashedBytes::new(value.original_record);
    let pages = crate::core::index::manifest::local_pages(&value.units)?;
    let IndexRecord::Version(record) = crate::core::wire::records::decode_record_with_file(
        &original_record_body,
        device,
        file,
        &pages,
    )?
    else {
        return Err(Error::Corrupted("Retained input is not a version".into()));
    };
    let version = StoredVersion {
        epoch: KeyEpoch(try_bytes_into(&value.key_epoch)?),
        record,
        device,
        seq: value.sequence,
        ordinal: value.ordinal,
        time_ms: value.time_epoch_ms,
        original_record_body,
    };
    version.validate_original()?;
    Ok(version)
}

impl WireValue for VersionInput {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(input_message(&self.0)?.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        Self::decode_wire_with_file(bytes, crate::core::wire::VersionFile::Missing)
    }
    fn decode_wire_with_file(
        bytes: &[u8],
        file: crate::core::wire::VersionFile<'_>,
    ) -> Result<Self> {
        Ok(Self(input_from_message(
            crate::core::wire::decode_message(bytes)?,
            file,
        )?))
    }
}

pub(in crate::core) struct CurrentEntry {
    pub(in crate::core) state: FileState,
    pub(in crate::core) input: StoredVersion,
}

impl CurrentEntry {
    fn encode(&self, handle: Option<[u8; super::entry_sources::HANDLE_BYTES]>) -> Result<Vec<u8>> {
        let state = &self.state;
        if state.current != self.input.record.id
            || !state.heads.contains(&state.current)
            || state.namespace_kind != self.input.record.identity.namespace_kind
            || (state.namespace_kind == crate::core::index::NamespaceKind::Object
                && (!state.path.is_empty() || state.directory))
            || state.deleted != self.input.record.is_tombstone()
            || state.time_ms != self.input.time_ms
        {
            return Err(Error::Corrupted("Current entry projection mismatch".into()));
        }
        let mut input = input_message(&self.input)?;
        if let Some(handle) = handle {
            input.author = handle.to_vec();
            input.key_epoch.clear();
            input.sequence = 0;
        }
        Ok(pb::LocalCurrentEntry {
            kind: match state.namespace_kind {
                crate::core::index::NamespaceKind::Object => {
                    pb::LocalCurrentEntryKind::Object as i32
                }
                crate::core::index::NamespaceKind::Path if state.directory => {
                    pb::LocalCurrentEntryKind::PathDirectory as i32
                }
                crate::core::index::NamespaceKind::Path => {
                    pb::LocalCurrentEntryKind::PathFile as i32
                }
            },
            current_input: Some(input),
            other_heads: state
                .heads
                .iter()
                .filter(|id| **id != state.current)
                .map(|id| id.0.to_vec())
                .collect(),
            materialized_path: (state.path != self.input.record.path).then(|| state.path.clone()),
        }
        .encode_to_vec())
    }
    fn from_message(
        value: pb::LocalCurrentEntry,
        file: crate::core::wire::VersionFile<'_>,
    ) -> Result<Self> {
        let input = input_from_message(
            crate::core::wire::required(value.current_input, "current entry input")?,
            file,
        )?;
        if !matches!(
            pb::LocalCurrentEntryKind::try_from(value.kind),
            Ok(pb::LocalCurrentEntryKind::PathFile
                | pb::LocalCurrentEntryKind::PathDirectory
                | pb::LocalCurrentEntryKind::Object)
        ) || ((value.kind == pb::LocalCurrentEntryKind::Object as i32)
            != (input.record.identity.namespace_kind == crate::core::index::NamespaceKind::Object))
            || (input.record.entry_kind() == crate::core::index::EntryKind::Directory)
                != (value.kind == pb::LocalCurrentEntryKind::PathDirectory as i32)
        {
            return Err(Error::Corrupted("Invalid current entry kind".into()));
        }
        let mut heads = Vec::with_capacity(value.other_heads.len() + 1);
        for bytes in value.other_heads {
            let id = VersionId(try_bytes_into(&bytes)?);
            if id == input.record.id || heads.last().is_some_and(|previous| *previous >= id) {
                return Err(Error::Corrupted("Invalid current entry heads".into()));
            }
            heads.push(id);
        }
        heads.push(input.record.id);
        heads.sort();
        let path = value
            .materialized_path
            .unwrap_or_else(|| input.record.path.clone());
        if value.kind == pb::LocalCurrentEntryKind::Object as i32 {
            if !path.is_empty() {
                return Err(Error::Corrupted("Object entry has a path".into()));
            }
        } else {
            crate::core::index::validate_path(&path)?;
        }
        let state = FileState {
            namespace_kind: input.record.identity.namespace_kind,
            heads,
            current: input.record.id,
            path,
            deleted: input.record.is_tombstone(),
            time_ms: input.time_ms,
            directory: value.kind == pb::LocalCurrentEntryKind::PathDirectory as i32,
        };
        Ok(Self { state, input })
    }
}

#[cfg(test)]
impl WireValue for CurrentEntry {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.encode(None)
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        Self::decode_wire_with_file(bytes, crate::core::wire::VersionFile::Missing)
    }

    fn decode_wire_with_file(
        bytes: &[u8],
        file: crate::core::wire::VersionFile<'_>,
    ) -> Result<Self> {
        Self::from_message(crate::core::wire::decode_message(bytes)?, file)
    }
}

/// The compact input uses the author field as a segment handle and omits the
/// epoch and sequence. The full-width form remains necessary before admission.
pub(super) fn open_entry(
    tx: &impl TxRead,
    file: &FileId,
    sealed: &[u8],
    budget: usize,
) -> Result<Option<CurrentEntry>> {
    let remaining = if budget == usize::MAX {
        budget
    } else {
        let cost =
            super::local_value_pages::physical_read_cost(tx, Table::Entries, &file.0, sealed)?;
        let Some(remaining) = budget.checked_sub(cost) else {
            return Ok(None);
        };
        remaining
    };
    let bytes = super::local_value_pages::read(tx, Table::Entries, &file.0, sealed)?;
    let mut value: pb::LocalCurrentEntry = crate::core::wire::decode_message(&bytes)?;
    if let Some(input) = &mut value.current_input
        && input.author.len() == super::entry_sources::HANDLE_BYTES
    {
        if !input.key_epoch.is_empty() || input.sequence != 0 {
            return Err(Error::Corrupted(
                "Mixed current entry source encodings".into(),
            ));
        }
        if remaining < super::entry_sources::MAX_READ_BYTES {
            return Ok(None);
        }
        let ((source, epoch), _) = super::entry_sources::resolve(tx, &input.author)?;
        input.author = source.device.0.to_vec();
        input.sequence = source.seq;
        input.key_epoch = epoch.0.to_vec();
    }
    let entry = CurrentEntry::from_message(value, tx.crypto().version_file())?;
    if entry.input.record.file != *file {
        return Err(Error::Corrupted("Entry identity mismatch".into()));
    }
    Ok(Some(entry))
}

pub(super) fn visit(
    tx: &impl TxRead,
    mut visitor: impl FnMut(&[u8], CurrentEntry) -> Result<()>,
) -> Result<()> {
    tx.visit_raw(Table::Entries, &[], None, |key, sealed| {
        let file = FileId(try_bytes_into(key)?);
        let entry = open_entry(tx, &file, sealed, usize::MAX)?
            .ok_or_else(|| Error::Corrupted("Current entry exceeds its read allowance".into()))?;
        visitor(key, entry)
    })
}

pub(in crate::core) fn version_key(file: &FileId, version: &VersionId) -> [u8; 48] {
    let mut key = [0; 48];
    key[..16].copy_from_slice(&file.0);
    key[16..].copy_from_slice(&version.0);
    key
}

pub(super) fn archived_key(file: &FileId, version: &VersionId) -> [u8; 49] {
    let mut key = [0; 49];
    key[..48].copy_from_slice(&version_key(file, version));
    key[48] = 1;
    key
}

pub(in crate::core) fn location<T: TxRead + ?Sized>(
    tx: &T,
    id: &VersionId,
) -> Result<Option<pb::LocalVersionLocation>> {
    Ok(location_with_fence(tx, id)?.map(|(row, _)| row))
}

pub(in crate::core) fn location_with_fence<T: TxRead + ?Sized>(
    tx: &T,
    id: &VersionId,
) -> Result<Option<(pb::LocalVersionLocation, [u8; 32])>> {
    let Some((first, sealed)) = tx.version_location_predecessor(&id.0)? else {
        return Ok(None);
    };
    if first != id.0 && !super::version_location_group::is_group(&sealed) {
        return Ok(None);
    }
    Ok(open_locations(tx, &first, &sealed)?
        .into_iter()
        .find(|(key, _, _)| *key == id.0)
        .map(|(_, row, fence)| (row, fence)))
}

type Location = ([u8; 32], pb::LocalVersionLocation, [u8; 32]);

fn open_locations<T: TxRead + ?Sized>(
    tx: &T,
    first: &[u8],
    sealed: &[u8],
) -> Result<Vec<Location>> {
    use super::version_location_group as group;
    let first = try_bytes_into(first)?;
    if sealed.len() > group::MAX_BYTES {
        return Err(Error::Corrupted(
            "Version location exceeds its physical limit".into(),
        ));
    }
    if group::is_group(sealed) {
        return Ok(group::open(tx.crypto(), first, sealed)?
            .into_iter()
            .map(|member| (member.id, member.row(), member.fence(tx.crypto())))
            .collect());
    }
    let fence =
        super::local_value_pages::source_fingerprint(tx, Table::VersionIndex, &first, sealed);
    let bytes = tx
        .crypto()
        .open(Table::VersionIndex.name(), &first, sealed)?;
    Ok(vec![(
        first,
        pb::LocalVersionLocation::decode_wire(&bytes)?,
        fence,
    )])
}

pub(in crate::core) fn visit_locations<T: TxRead + ?Sized>(
    tx: &T,
    mut visit: impl FnMut(&[u8], &[u8; 32], pb::LocalVersionLocation, [u8; 32]) -> Result<()>,
) -> Result<()> {
    let mut prior = None;
    tx.visit_raw(Table::VersionIndex, &[], None, |first, sealed| {
        if first.is_empty() {
            return Ok(());
        }
        for (id, row, fence) in open_locations(tx, first, sealed)? {
            if prior.is_some_and(|prior| id <= prior) {
                return Err(Error::Corrupted("Version location groups overlap".into()));
            }
            prior = Some(id);
            visit(first, &id, row, fence)?;
        }
        Ok(())
    })
}

pub(in crate::core) fn location_page<T: TxRead + ?Sized>(
    tx: &T,
    after: Option<&[u8]>,
    limit: usize,
) -> Result<Vec<Location>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let first = match after {
        Some(after) => {
            let mut id = [0; 32];
            let prefix = &after[..after.len().min(id.len())];
            id[..prefix.len()].copy_from_slice(prefix);
            tx.version_location_predecessor(&id)?
                .map(|(first, _)| first)
        }
        None => None,
    };
    let start = first
        .as_ref()
        .map_or(after.unwrap_or(&[]), |key| key.as_slice());
    let mut page = Vec::new();
    let mut prior = None;
    tx.visit_raw_while(Table::VersionIndex, start, None, |first, sealed| {
        if first.is_empty() {
            return Ok(true);
        }
        for (id, row, fence) in open_locations(tx, first, sealed)? {
            if prior.is_some_and(|prior| id <= prior) {
                return Err(Error::Corrupted("Version location groups overlap".into()));
            }
            prior = Some(id);
            if after.is_some_and(|after| id.as_slice() <= after) {
                continue;
            }
            if page.len() == limit {
                return Ok(false);
            }
            page.push((id, row, fence));
        }
        Ok(page.len() < limit)
    })?;
    Ok(page)
}

#[cfg(all(test, feature = "work-metrics"))]
pub(in crate::core) fn unpack_location_groups_for_work_test(tx: &WriteTx<'_>) -> Result<()> {
    let mut locations = Vec::new();
    tx.visit_raw(Table::VersionIndex, &[], None, |first, sealed| {
        if !first.is_empty() && super::version_location_group::is_group(sealed) {
            locations.extend(open_locations(tx, first, sealed)?);
        }
        Ok(())
    })?;
    for (id, row, _) in locations {
        let sealed = tx
            .crypto()
            .seal(Table::VersionIndex.name(), &id, &row.encode_wire()?)?;
        tx.put_raw(Table::VersionIndex, &id, &sealed)?;
    }
    Ok(())
}

impl WireValue for pb::LocalVersionLocation {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: Self = crate::core::wire::decode_message(bytes)?;
        if let Some(source) = &value.comparison_source {
            super::version_order::validate(source)?;
        }
        Ok(value)
    }
}

impl WireValue for pb::LocalUnitReference {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(self.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        crate::core::wire::decode_message(bytes)
    }
}

pub(in crate::core) fn entry<T: TxRead + ?Sized>(
    tx: &T,
    file: &FileId,
) -> Result<Option<CurrentEntry>> {
    let Some(sealed) = tx.get_raw_bounded(
        Table::Entries,
        &file.0,
        super::local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
    )?
    else {
        return Ok(None);
    };
    open_entry(tx, file, &sealed, usize::MAX)
}

pub(super) fn read_input_identity<T: TxRead + ?Sized>(
    tx: &T,
    id: &VersionId,
    row: &pb::LocalVersionLocation,
    archived: bool,
) -> Result<StoredVersion> {
    let file = FileId(try_bytes_into(&row.file_id)?);
    if row.current && !row.active {
        return Err(Error::Corrupted("Inactive current input".into()));
    }
    let mut input = if row.current {
        entry(tx, &file)?
            .ok_or_else(|| Error::Corrupted("Current entry is missing".into()))?
            .input
    } else if let Some(position) = history_pool_position(tx, &version_key(&file, id))? {
        super::checkpoint_merge::history_version(tx, &position)?
    } else {
        tx.get_sealed::<VersionInput>(Table::Versions, &version_key(&file, id))?
            .ok_or_else(|| Error::Corrupted("Retained version input is missing".into()))?
            .0
    };
    if input.record.id != *id || input.record.file != file {
        return Err(Error::Corrupted(
            "Version location identity mismatch".into(),
        ));
    }
    if archived {
        if row.has_archived_input {
            let mut source = tx
                .get_sealed::<ArchivedInput>(Table::Versions, &archived_key(&file, id))?
                .ok_or_else(|| Error::Corrupted("Archived input slot is missing".into()))?
                .0;
            if source.original_record.is_empty() {
                source.original_record = input.original_record_body.body().to_vec();
            }
            input = input_from_message(source, tx.crypto().version_file())?;
            if input.record.id != *id || input.record.file != file {
                return Err(Error::Corrupted("Archived input identity mismatch".into()));
            }
        }
    }
    super::source_index::require_version(tx, &input)?;
    if row.shared_release_next_ordinal.is_some() && tx.retired(id)?.is_none() {
        return Err(Error::Corrupted(
            "Pending suffix has no retired view".into(),
        ));
    }

    Ok(input)
}

pub(super) fn input_address(
    tx: &impl TxRead,
    id: &VersionId,
    row: &pb::LocalVersionLocation,
) -> Result<(Table, Vec<u8>)> {
    let file = FileId(try_bytes_into(&row.file_id)?);
    if row.current {
        if !row.active {
            return Err(Error::Corrupted("Inactive current input".into()));
        }
        Ok((Table::Entries, file.0.to_vec()))
    } else {
        let key = version_key(&file, id);
        if let Some(position) = history_pool_position(tx, &key)? {
            return Ok((Table::CheckpointMergedOriginals, position.to_vec()));
        }
        Ok((Table::Versions, key.to_vec()))
    }
}

pub(super) fn compact_acknowledged_body(
    tx: &WriteTx<'_>,
    version: &StoredVersion,
    position: &[u8],
) -> Result<()> {
    let id = version.record.id;
    let Some(row) = location(tx, &id)? else {
        return Ok(());
    };
    if row.current {
        return if row.unpublished_source_count == 0 {
            super::checkpoint_merge::compact_current_body(tx, version, position)
        } else {
            Ok(())
        };
    }
    let key = version_key(&version.record.file, &id);
    if history_pool_position(tx, &key)?.is_some()
        || read_input_identity(tx, &id, &row, false)? != *version
    {
        return Ok(());
    }
    put_history_reference(tx, &key, position)
}

fn put_history_reference(tx: &WriteTx<'_>, key: &[u8], position: &[u8]) -> Result<()> {
    let marker = tx.crypto().seal(
        Table::Versions.name(),
        key,
        &[HISTORY_POOL_REFERENCE, position].concat(),
    )?;
    if marker.len() > HISTORY_POOL_REFERENCE_MAX_BYTES {
        return Err(Error::Corrupted(
            "Historical pool reference exceeds its bound".into(),
        ));
    }
    tx.put_raw(Table::Versions, key, &marker)
}

pub(super) fn history_references_pool(
    tx: &impl TxRead,
    original: &super::checkpoint_merge::Original,
    position: &[u8],
) -> Result<bool> {
    let IndexRecord::Version(record) = original.record(
        tx.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(tx),
    )?
    else {
        return Ok(false);
    };
    Ok(
        history_pool_position(tx, &version_key(&record.file, &record.id))?
            .is_some_and(|target| target == position),
    )
}

pub(in crate::core) fn detach_history_pool_reference(
    tx: &WriteTx<'_>,
    position: &[u8],
) -> Result<()> {
    let Some(original) = super::checkpoint_merge::read_position(tx, position)? else {
        return Err(Error::Corrupted(
            "Historical pool carrier is missing".into(),
        ));
    };
    if !history_references_pool(tx, &original, position)? {
        return Ok(());
    }
    let version = super::checkpoint_merge::history_version(tx, &try_bytes_into(position)?)?;
    register_retained_input(tx, &version)?;
    tx.put_sealed(
        Table::Versions,
        &version_key(&version.record.file, &version.record.id),
        &VersionInput(version),
    )
}

pub(in crate::core) fn read_input<T: TxRead + ?Sized>(
    tx: &T,
    id: &VersionId,
    row: &pb::LocalVersionLocation,
    archived: bool,
) -> Result<StoredVersion> {
    let input = read_input_identity(tx, id, row, archived)?;
    super::version_children::require(tx, &input)?;
    if let Some(body) = input.record.content() {
        if row.shared_references_held && !row.active {
            return Err(Error::Corrupted(
                "Inactive version owns shared units".into(),
            ));
        }
        super::reference_store::require_shared(tx, id, &body.units, row)?;
    } else if row.shared_references_held || row.shared_release_next_ordinal.is_some() {
        return Err(Error::Corrupted(
            "Non-content version owns shared units".into(),
        ));
    }
    Ok(input)
}

/// The first parent/unit is a bounded per-input fast path. Additional references
/// share the due pass budget; completed cursors never skip ordinal validation.
pub(in crate::core) fn version<T: TxRead + ?Sized>(
    tx: &T,
    id: &VersionId,
    archived: bool,
) -> Result<Option<StoredVersion>> {
    let Some(row) = location(tx, id)? else {
        return Ok(None);
    };
    if !archived && !row.active {
        return Ok(None);
    }
    read_input(tx, id, &row, archived).map(Some)
}

/// Every version record, archived ones included, read without checking the
/// derived shared reference rows, which a reference reset or a time deadline
/// may have dropped while the record stays.
pub(in crate::core) fn visit_version_records<T: TxRead + ?Sized>(
    tx: &T,
    mut visitor: impl FnMut(&[u8], StoredVersion) -> Result<()>,
) -> Result<()> {
    visit_locations(tx, |_, key, row, _| {
        let id = VersionId(*key);
        let input = read_input_identity(tx, &id, &row, true)?;
        super::version_children::require(tx, &input)?;
        visitor(key, input)
    })
}

pub(in crate::core) fn visit_versions<T: TxRead + ?Sized>(
    tx: &T,
    archived: bool,
    mut visitor: impl FnMut(&[u8], StoredVersion) -> Result<()>,
) -> Result<()> {
    visit_locations(tx, |_, key, row, _| {
        if archived || row.active {
            let id = VersionId(*key);
            visitor(key, read_input(tx, &id, &row, archived)?)?;
        }
        Ok(())
    })
}

/// One bounded page of active version rows strictly after `after`, in key order.
/// The returned cursor is the last visited key, or `None` when the index ended.
pub(in crate::core) fn version_page<T: TxRead + ?Sized>(
    tx: &T,
    after: Option<&[u8]>,
    limit: usize,
) -> Result<(Vec<StoredVersion>, Option<Vec<u8>>)> {
    let rows = location_page(tx, after, limit)?;
    let cursor = (rows.len() == limit)
        .then(|| rows.last().map(|(key, _, _)| key.to_vec()))
        .flatten();
    let mut versions = Vec::new();
    for (key, row, _) in rows {
        if row.active {
            versions.push(read_input(tx, &VersionId(key), &row, false)?);
        }
    }
    Ok((versions, cursor))
}

/// Original inputs of one identity, including inactive inputs and inline current.
pub(in crate::core) fn file_inputs(tx: &impl TxRead, file: &FileId) -> Result<Vec<StoredVersion>> {
    let mut ids = std::collections::BTreeSet::new();
    if let Some(current) = entry(tx, file)? {
        ids.insert(current.input.record.id);
    }
    let mut end = file.0.to_vec();
    end.extend_from_slice(&[0xff; 33]);
    for (key, _) in tx.range_raw(Table::Versions, &file.0, Some(&end), usize::MAX)? {
        if !matches!(key.len(), 48 | 49) || key[..16] != file.0 {
            return Err(Error::Corrupted("Invalid identity version key".into()));
        }
        ids.insert(VersionId(try_bytes_into(&key[16..48])?));
    }
    ids.into_iter()
        .map(|id| {
            version(tx, &id, true)?
                .ok_or_else(|| Error::Corrupted("Identity original input is missing".into()))
        })
        .collect()
}

pub(in crate::core) fn retain_input_validated(
    tx: &WriteTx<'_>,
    version: &StoredVersion,
    active: bool,
) -> Result<()> {
    retain_input_inner(tx, version, active, true)
}

fn retain_input_inner(
    tx: &WriteTx<'_>,
    version: &StoredVersion,
    active: bool,
    original_validated: bool,
) -> Result<()> {
    if !original_validated {
        version.validate_original()?;
    }
    // A retained version's pages are held with it, so its original resolves
    // wherever it is read: streamed scans, reference walks and checkpoints.
    for page in version.record.manifest_pages()?.0.values() {
        super::manifest_pages::put(tx, page)?;
    }
    let children = super::version_children::prepare(tx, version)?;
    let mut row = match location(tx, &version.record.id)? {
        Some(row) => row,
        None => pb::LocalVersionLocation {
            file_id: version.record.file.0.to_vec(),
            active: false,
            current: false,
            has_archived_input: false,
            children_count: super::version_children::count(tx, &version.record.id)?,
            unpublished_source_count: 0,
            shared_references_held: false,
            retirement_source_count: super::retirement_work::target_count(tx, &version.record.id)?,
            shared_release_next_ordinal: None,
            comparison_source: None,
        },
    };
    if row.file_id != version.record.file.0 {
        return Err(Error::Corrupted("Version owner changed".into()));
    }
    super::reference_store::validate_shared_state(
        &row,
        version.record.content().map_or(0, |b| b.units.len()),
    )?;
    if row.shared_release_next_ordinal.is_some() && tx.retired(&version.record.id)?.is_none() {
        return Err(Error::Corrupted(
            "Pending suffix has no retired view".into(),
        ));
    }
    // Validate ownership before publishing any source, child edge or input.
    let shared = if active {
        version
            .record
            .content()
            .map(|body| {
                super::reference_store::prepare_shared(
                    tx,
                    &version.record.id,
                    &body.units,
                    Some((row.shared_references_held, row.shared_release_next_ordinal)),
                    true,
                )
            })
            .transpose()?
    } else {
        None
    };
    store_retained_input(tx, version, active, &mut row, false)?;
    if let Some(plan) = shared {
        super::reference_store::apply_shared(tx, plan)?;
        row.shared_references_held = true;
        row.shared_release_next_ordinal = None;
    }
    tx.put_sealed(Table::VersionIndex, &version.record.id.0, &row)?;
    super::version_children::apply(tx, children)?;
    Ok(())
}

struct InputChange {
    table: Table,
    key: Vec<u8>,
    value: Option<Vec<u8>>,
}
struct InputPlan {
    changes: Vec<InputChange>,
    has_archived_input: bool,
}
fn input_plan(
    tx: &WriteTx<'_>,
    version: &StoredVersion,
    active: bool,
    row: &pb::LocalVersionLocation,
    references_validated: bool,
) -> Result<InputPlan> {
    let mut changes = Vec::new();
    let has_archived_input;
    if !active && row.active {
        let selected = if references_validated {
            read_input_identity(tx, &version.record.id, row, false)?
        } else {
            read_input(tx, &version.record.id, row, false)?
        };
        let mut archive = None;
        if selected != *version {
            let mut input = input_message(version)?;
            if selected.original_record_body == version.original_record_body {
                input.original_record.clear();
            }
            archive = Some(ArchivedInput(input).encode_wire()?);
        }
        has_archived_input = archive.is_some();
        if has_archived_input || row.has_archived_input {
            changes.push(InputChange {
                table: Table::Versions,
                key: archived_key(&version.record.file, &version.record.id).to_vec(),
                value: archive,
            });
        }
    } else {
        if row.current {
            let mut entry = entry(tx, &version.record.file)?
                .ok_or_else(|| Error::Corrupted("Current entry missing".into()))?;
            if entry.input != *version {
                super::checkpoint_merge::restore_current_body(tx, &entry.input)?;
            }
            entry.input = version.clone();
            entry.state.time_ms = version.time_ms;
            changes.push(InputChange {
                table: Table::Entries,
                key: version.record.file.0.to_vec(),
                value: Some(entry.encode(super::entry_sources::for_input(tx, version)?)?),
            });
        } else {
            changes.push(InputChange {
                table: Table::Versions,
                key: version_key(&version.record.file, &version.record.id).to_vec(),
                value: Some(VersionInput(version.clone()).encode_wire()?),
            });
        }
        if row.has_archived_input {
            changes.push(InputChange {
                table: Table::Versions,
                key: archived_key(&version.record.file, &version.record.id).to_vec(),
                value: None,
            });
        }
        has_archived_input = false;
    }
    Ok(InputPlan {
        changes,
        has_archived_input,
    })
}
fn register_retained_input(tx: &WriteTx<'_>, version: &StoredVersion) -> Result<()> {
    super::source_index::put_record(
        tx,
        &version.device,
        version.seq,
        version.ordinal,
        &IndexRecord::Version(version.record.clone()),
    )
}
fn store_retained_input(
    tx: &WriteTx<'_>,
    version: &StoredVersion,
    active: bool,
    row: &mut pb::LocalVersionLocation,
    references_validated: bool,
) -> Result<()> {
    if row.has_archived_input {
        super::local_value_pages::owned_pages(
            tx,
            Table::Versions,
            &archived_key(&version.record.file, &version.record.id),
        )?;
    }
    register_retained_input(tx, version)?;
    let plan = input_plan(tx, version, active, row, references_validated)?;
    for change in plan.changes {
        if let Some(value) = change.value {
            super::local_value_pages::write(tx, change.table, &change.key, &value)?;
        } else {
            tx.remove_raw(change.table, &change.key)?;
        }
    }
    row.active |= active;
    row.has_archived_input = plan.has_archived_input;
    Ok(())
}

/// Release a materialized version after its references have been transferred.
pub(in crate::core) fn drop_compacted_projection(
    tx: &WriteTx<'_>,
    id: VersionId,
    own: DeviceId,
    now_epoch_ms: u64,
    signed_original: impl FnOnce(&[u8]) -> Result<crate::core::index::Segment>,
) -> Result<()> {
    let Some(row) = location(tx, &id)? else {
        return Ok(());
    };
    if row.current
        || row.has_archived_input
        || row.unpublished_source_count != 0
        || row.shared_references_held
        || row.shared_release_next_ordinal.is_some()
    {
        return Ok(());
    }
    // Bounded retirement evaluation may still need this exact input and
    // source count after the final reference was dropped in a prior round.
    if tx.get_raw(Table::RetireEvaluation, &id.0)?.is_some() {
        return Ok(());
    }
    let Some(deadlines) = tx.retired(&id)? else {
        return Ok(());
    };
    if now_epoch_ms < deadlines.local_drop_epoch_ms
        || !super::retirement_work::may_release_body(
            tx,
            own,
            &id,
            now_epoch_ms,
            deadlines.local_drop_epoch_ms,
        )?
    {
        return Ok(());
    }
    let version = read_input_identity(tx, &id, &row, true)?;
    let source_key = super::metadata_store::segment_key(&version.device, version.seq);
    // Authority replay still needs this original until it can start from the
    // anchored projection. Keep its signed local carrier in the meantime.
    if version.device == own
        && tx
            .get_raw(Table::Unpublished, &version.seq.to_be_bytes())?
            .is_some()
    {
        return Ok(());
    }
    if !super::checkpoint_merge::contains_version_original(tx, &version)? {
        let Some(source) = tx.get_raw(Table::Segments, &source_key)? else {
            return Ok(());
        };
        let hash = crate::core::index::segment::segment_hash(&source);
        if tx.segment_hash(&version.device, version.seq)? != Some(hash) {
            return Err(Error::Corrupted(
                "Compacted replay source differs from its accepted hash".into(),
            ));
        }
        let signed = signed_original(&source)?;
        let ordinal = version.ordinal as usize;
        if signed.device != version.device
            || signed.seq != version.seq
            || signed.epoch != version.epoch
            || signed.record_commit(ordinal)?.commit_time_ms != version.time_ms
            || signed.record_body(ordinal)? != &version.original_record_body
        {
            return Err(Error::Corrupted(
                "Compacted projection differs from its signed source record".into(),
            ));
        }
    }
    super::version_children::remove_parents(tx, &version)?;
    super::policy_candidates::forget_version(tx, &version)?;
    tx.remove_raw(Table::Versions, &version_key(&version.record.file, &id))?;
    tx.remove_raw(Table::VersionIndex, &id.0)?;
    for parent in &version.record.parents {
        super::retirement_work::refresh_target(tx, own, *parent, now_epoch_ms)?;
        if let Some(parent_version) = tx.version(parent)? {
            for grandparent in &parent_version.record.parents {
                tx.remove_raw(Table::RetireEvaluation, &grandparent.0)?;
            }
        }
    }
    Ok(())
}

/// Fast path for inserting a brand-new single-head active version directly as
/// the file's current entry, avoiding the transient `Table::Versions` insert +
/// read-back + delete and the duplicate `Table::VersionIndex` rewrite.
pub(super) fn put_new_current(
    tx: &WriteTx<'_>,
    version: &StoredVersion,
    state: &FileState,
    original_validated: bool,
) -> Result<()> {
    if !original_validated {
        version.validate_original()?;
    }
    for page in version.record.manifest_pages()?.0.values() {
        super::manifest_pages::put(tx, page)?;
    }
    let children = super::version_children::prepare(tx, version)?;
    let existed = location(tx, &version.record.id)?;
    let had_existing_row = existed.is_some();
    let mut row = match existed {
        Some(row) => row,
        None => pb::LocalVersionLocation {
            file_id: version.record.file.0.to_vec(),
            active: false,
            current: false,
            has_archived_input: false,
            children_count: super::version_children::count(tx, &version.record.id)?,
            unpublished_source_count: 0,
            shared_references_held: false,
            retirement_source_count: super::retirement_work::target_count(tx, &version.record.id)?,
            shared_release_next_ordinal: None,
            comparison_source: None,
        },
    };
    if row.file_id != version.record.file.0 {
        return Err(Error::Corrupted("Version owner changed".into()));
    }
    super::reference_store::validate_shared_state(
        &row,
        version.record.content().map_or(0, |b| b.units.len()),
    )?;
    if row.shared_release_next_ordinal.is_some() && tx.retired(&version.record.id)?.is_none() {
        return Err(Error::Corrupted(
            "Pending suffix has no retired view".into(),
        ));
    }
    let shared = version
        .record
        .content()
        .map(|body| {
            super::reference_store::prepare_shared(
                tx,
                &version.record.id,
                &body.units,
                Some((row.shared_references_held, row.shared_release_next_ordinal)),
                true,
            )
        })
        .transpose()?;
    if row.has_archived_input {
        let archived = archived_key(&version.record.file, &version.record.id);
        super::local_value_pages::owned_pages(tx, Table::Versions, &archived)?;
        tx.remove_raw(Table::Versions, &archived)?;
        row.has_archived_input = false;
    }
    if had_existing_row {
        tx.remove_raw(
            Table::Versions,
            &version_key(&version.record.file, &version.record.id),
        )?;
    }
    register_retained_input(tx, version)?;
    if let Some(plan) = shared {
        super::reference_store::apply_shared(tx, plan)?;
        row.shared_references_held = true;
        row.shared_release_next_ordinal = None;
    }
    row.active = true;
    row.current = true;
    tx.put_sealed(Table::VersionIndex, &version.record.id.0, &row)?;
    super::version_children::apply(tx, children)?;
    let handle = super::entry_sources::for_input(tx, version)?;
    write_current(
        tx,
        &version.record.file,
        &CurrentEntry {
            state: state.clone(),
            input: version.clone(),
        },
        handle,
    )
}

pub(super) fn put_state(
    tx: &WriteTx<'_>,
    file: &FileId,
    state: &FileState,
    reuse_pool: bool,
) -> Result<()> {
    let current = version(tx, &state.current, false)?
        .ok_or_else(|| Error::Corrupted("Selected version is missing".into()))?;
    if current.record.file != *file {
        return Err(Error::Corrupted(
            "Selected version belongs to another file".into(),
        ));
    }
    if let Some(previous) = entry(tx, file)? {
        if previous.input != current {
            super::checkpoint_merge::restore_current_body(tx, &previous.input)?;
        }
        if previous.input.record.id != state.current {
            let mut previous_location = location(tx, &previous.input.record.id)?
                .ok_or_else(|| Error::Corrupted("Previous version index missing".into()))?;
            previous_location.current = false;
            let key = version_key(file, &previous.input.record.id);
            let position = [
                super::metadata_store::segment_key(&previous.input.device, previous.input.seq)
                    .as_slice(),
                &previous.input.ordinal.to_be_bytes(),
            ]
            .concat();
            if reuse_pool
                && super::checkpoint_merge::exact_inline_version(tx, &position, &previous.input)?
                    .is_some()
            {
                put_history_reference(tx, &key, &position)?;
            } else {
                tx.put_sealed(Table::Versions, &key, &VersionInput(previous.input))?;
            }
            tx.put_sealed(
                Table::VersionIndex,
                &previous.state.current.0,
                &previous_location,
            )?;
        }
    }
    let handle = super::entry_sources::for_input(tx, &current)?;
    write_current(
        tx,
        file,
        &CurrentEntry {
            state: state.clone(),
            input: current,
        },
        handle,
    )?;
    tx.remove_raw(Table::Versions, &version_key(file, &state.current))?;
    let mut row = location(tx, &state.current)?
        .ok_or_else(|| Error::Corrupted("Current version index missing".into()))?;
    row.current = true;
    tx.put_sealed(Table::VersionIndex, &state.current.0, &row)
}

fn write_current(
    tx: &WriteTx<'_>,
    file: &FileId,
    entry: &CurrentEntry,
    handle: Option<[u8; super::entry_sources::HANDLE_BYTES]>,
) -> Result<()> {
    super::local_value_pages::write(tx, Table::Entries, &file.0, &entry.encode(handle)?)
}

/// A pending current input can already be projected when its segment is signed.
pub(in crate::core) fn compact_signed_current(
    tx: &WriteTx<'_>,
    signed: &StoredVersion,
) -> Result<()> {
    let file = signed.record.file;
    if let Some(entry) = entry(tx, &file)?
        && entry.input == *signed
        && let Some(handle) = super::entry_sources::for_input(tx, signed)?
    {
        write_current(tx, &file, &entry, Some(handle))?;
    }
    Ok(())
}

/// Preserve the selected original while a rewind still needs the current projection.
pub(in crate::core) fn detach_abandoned_sources(
    tx: &WriteTx<'_>,
    device: DeviceId,
    through: u64,
) -> Result<()> {
    let mut affected = Vec::new();
    visit(tx, |_, entry| {
        if entry.input.device == device && entry.input.seq > through {
            affected.push(entry.input.record.file);
        }
        Ok(())
    })?;
    for file in affected {
        let entry = entry(tx, &file)?
            .ok_or_else(|| Error::Corrupted("Abandoned current entry is missing".into()))?;
        super::checkpoint_merge::restore_current_body(tx, &entry.input)?;
        write_current(tx, &file, &entry, None)?;
    }
    Ok(())
}

#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod byte_budget_tests {
    use super::*;
    use crate::core::index::{
        ContentBody, RetireReason, RetirementId, SubtreeId, VersionBody, VersionRecord,
    };
    use crate::core::storage::metadata_store::MetadataStore;

    #[test]
    fn version_location_rejects_another_version_of_the_same_file() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let tx = store.write()?;
        let device = DeviceId([9; 32]);
        let file = FileId([8; 16]);
        let mut ids = Vec::new();
        for (seq, path) in [(1, "first"), (2, "second")] {
            let record = VersionRecord::new(file, vec![], path.into(), VersionBody::FileTombstone)?;
            ids.push(record.id);
            let original_record_body = crate::core::index::encode_record_body(
                &IndexRecord::Version(record.clone()),
                device,
            )?;
            tx.put_version(&StoredVersion {
                record,
                device,
                seq,
                ordinal: 0,
                epoch: KeyEpoch([0; 32]),
                time_ms: seq,
                original_record_body,
            })?;
        }
        let first = version(&tx, &ids[0], false)?.expect("first version");
        let second = version(&tx, &ids[1], false)?.expect("second version");
        assert_eq!(first.record.file, second.record.file);
        assert_ne!(first.record.id, second.record.id);
        tx.put_sealed(
            Table::Versions,
            &version_key(&file, &first.record.id),
            &VersionInput(second),
        )?;
        assert!(matches!(
            version(&tx, &first.record.id, false),
            Err(Error::Corrupted(message)) if message == "Version location identity mismatch"
        ));
        Ok(())
    }

    #[test]
    fn entry_source_compacts_an_exact_pending_head_and_reads_within_one_kib() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut db = MetadataStore::create(root.path().join("metadata.redb"))?;
        db.unlock(&[7; 32], false)?;
        let tx = db.write()?;
        let device = DeviceId([9; 32]);
        let file = FileId([8; 16]);
        let record =
            VersionRecord::new(file, vec![], "pending".into(), VersionBody::FileTombstone)?;
        let original_record_body =
            crate::core::index::encode_record_body(&IndexRecord::Version(record.clone()), device)?;
        let state = FileState {
            namespace_kind: record.identity.namespace_kind,
            heads: vec![record.id],
            current: record.id,
            path: record.path.clone(),
            deleted: true,
            time_ms: 23,
            directory: false,
        };
        let input = StoredVersion {
            record,
            device,
            seq: 7,
            ordinal: 9,
            epoch: KeyEpoch([11; 32]),
            time_ms: 23,
            original_record_body,
        };
        write_current(
            &tx,
            &file,
            &CurrentEntry {
                state,
                input: input.clone(),
            },
            None,
        )?;
        let before = tx.get_raw(Table::Entries, &file.0)?.unwrap().len();
        let source = crate::core::index::SegmentRef {
            device,
            seq: input.seq,
            hash: [5; 32],
        };
        let position = super::super::metadata_store::segment_key(&device, input.seq);
        tx.put_raw(Table::SegmentHashes, &position, &source.hash)?;
        super::super::entry_sources::retain(&tx, source, input.epoch)?;
        let mut other = input.clone();
        other.time_ms += 1;
        compact_signed_current(&tx, &other)?;
        assert_eq!(tx.get_raw(Table::Entries, &file.0)?.unwrap().len(), before);
        compact_signed_current(&tx, &input)?;
        let after = tx.get_raw(Table::Entries, &file.0)?.unwrap().len();
        assert!(before - after >= 50);
        tx.commit()?;

        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        assert_eq!(entry(&db.read()?, &file)?.unwrap().input, input);
        let work = measurement.finish();
        assert!(
            work.metadata_value_read_bytes as usize
                <= after + super::super::entry_sources::MAX_READ_BYTES
        );
        assert!(work.metadata_value_read_bytes <= 1024);
        println!(
            "Current entry cold read returned {} bytes",
            work.metadata_value_read_bytes
        );

        {
            let tx = db.read()?;
            let mut budget = super::super::local_value_pages::ByteBudget::default();
            let mut source = super::super::local_value_pages::SourceReader::open_scan(
                &tx,
                Table::Entries,
                &file.0,
                &[],
                &mut budget,
            )?
            .unwrap();
            let mut scan = super::super::original_input_scan::fresh();
            assert_eq!(
                super::super::original_input_scan::peek_current_identity(&mut source, &mut scan)?,
                Some(input.record.id),
            );
        }

        let tx = db.write()?;
        detach_abandoned_sources(&tx, device, input.seq - 1)?;
        tx.remove_raw(Table::SegmentHashes, &position)?;
        assert_eq!(entry(&tx, &file)?.unwrap().input, input);
        Ok(())
    }

    fn varint(mut value: usize, out: &mut Vec<u8>) {
        while value >= 128 {
            out.push((value as u8 & 127) | 128);
            value >>= 7;
        }
        out.push(value as u8);
    }

    fn fixture(
        store: &MetadataStore,
        current: bool,
        padding_bytes: usize,
    ) -> Result<(DeviceId, VersionId)> {
        let own = crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id();
        let record = VersionRecord::new(
            FileId([4; 16]),
            vec![],
            "large-original".into(),
            VersionBody::Content(ContentBody {
                size: 0,
                mtime_ns: 0,
                executable: false,
                is_symlink: false,
                subtree: SubtreeId::ROOT,
                units: vec![],
                content_type: "application/octet-stream".into(),
                attributes: vec![],
            }),
        )?;
        let mut bytes = record.original_body().body().to_vec();
        varint((101 << 3) | 2, &mut bytes);
        varint(padding_bytes, &mut bytes);
        bytes.resize(bytes.len() + padding_bytes, 11);
        let original = HashedBytes::new(bytes);
        let id = VersionId(blake3::derive_key(
            crate::core::format::labels::VERSION_ID,
            original.body(),
        ));
        let record = VersionRecord::from_original_with_file(
            id,
            original,
            crate::core::wire::VersionFile::Missing,
            &crate::core::index::manifest::NoPages,
        )?;
        let input = StoredVersion {
            original_record_body: crate::core::index::encode_record_body(
                &IndexRecord::Version(record.clone()),
                own,
            )?,
            record,
            device: own,
            seq: 1,
            ordinal: 0,
            epoch: KeyEpoch([0; 32]),
            time_ms: 0,
        };
        let tx = store.write()?;
        tx.put_version(&input)?;
        if current {
            tx.put_file_state(
                &input.record.file,
                &FileState {
                    namespace_kind: crate::core::index::NamespaceKind::Path,
                    heads: vec![id],
                    current: id,
                    path: input.record.path.clone(),
                    deleted: false,
                    time_ms: 0,
                    directory: false,
                },
            )?;
        }
        let proposal = crate::core::index::retirement::Retirement {
            id: RetirementId([8; 32]),
            targets: vec![id],
            reason: RetireReason::Explicit,
            pending_since_ms: 0,
            grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
            local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
            store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
            device: own,
            seq: 2,
            time_ms: 0,
        };
        super::super::retirement_work::register(&tx, &proposal)?;
        tx.put_sealed(Table::Retirements, &proposal.id.0, &proposal)?;
        tx.commit()?;
        Ok((own, id))
    }

    #[test]
    fn local_large_originals_use_bounded_physical_rows_without_losing_unknown_bytes() {
        if std::env::var_os("CIPHERFS_LARGE_LOCAL_ROWS_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "core::storage::entry_store::byte_budget_tests::local_large_originals_use_bounded_physical_rows_without_losing_unknown_bytes", "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_LARGE_LOCAL_ROWS_CHILD", "1").output().unwrap();
            println!("{}", String::from_utf8_lossy(&output.stdout));
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let mut observations = Vec::new();
        for current in [false, true] {
            for padding_bytes in [9 * 1024 * 1024, 17 * 1024 * 1024] {
                let root = tempfile::tempdir().unwrap();
                let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
                store.unlock(&[7; 32], false).unwrap();
                let (own, id) = fixture(&store, current, padding_bytes).unwrap();
                let measurement =
                    crate::core::work_metrics::WorkMeasurement::begin_thread().unwrap();
                let input = store.read().unwrap().version(&id).unwrap().unwrap();
                let read_work = measurement.finish();
                assert_eq!(input.record.id, id);
                assert_eq!(
                    input
                        .record
                        .original_body()
                        .body()
                        .iter()
                        .rev()
                        .take(padding_bytes)
                        .filter(|byte| **byte == 11)
                        .count(),
                    padding_bytes
                );
                let measurement =
                    crate::core::work_metrics::WorkMeasurement::begin_thread().unwrap();
                let tx = store.write().unwrap();
                super::super::retirement_work::process_due(
                    &tx,
                    own,
                    2 * crate::core::index::retirement::DAY_MS,
                )
                .unwrap();
                tx.commit().unwrap();
                let due_work = measurement.finish();
                observations.push(serde_json::json!({"current":current,"padding_bytes":padding_bytes,"read_work":read_work,"due_work":due_work}));
            }
        }
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{"code":"large_original_local_rows_observed","measurement_scope":"canonical retained original with authenticated unknown bytes; complete typed read and separate due writer; setup excluded; aggregate due byte budget remains a separate requirement","observations":observations},"trace":{}})
        );
        for value in observations {
            assert!(
                value["read_work"]["metadata_max_value_read_bytes"]
                    .as_u64()
                    .unwrap()
                    <= 8 * 1024 * 1024,
                "A legal large original must not require an oversized physical metadata row"
            );
            assert!(
                value["due_work"]["metadata_max_value_read_bytes"]
                    .as_u64()
                    .unwrap()
                    <= 8 * 1024 * 1024,
                "Due work must also read bounded physical metadata rows"
            );
        }
    }

    #[test]
    fn retirement_original_byte_cursor_blocks_late_missing_page_and_source_change_discards_it()
    -> Result<()> {
        for source_change in [false, true] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("metadata.redb");
            let mut store = MetadataStore::create(&path)?;
            store.unlock(&[7; 32], false)?;
            let (own, target) = fixture(&store, false, 9 * 1024 * 1024)?;
            let now = 2 * crate::core::index::retirement::DAY_MS;
            let tx = store.write()?;
            super::super::retirement_work::process_due(&tx, own, now)?;
            let first: pb::LocalRetirementEvaluation =
                tx.get_sealed(Table::RetireEvaluation, &target.0)?.unwrap();
            assert_eq!(first.input_bytes.as_ref().unwrap().next_page, 3);
            assert!(!first.input_bytes.as_ref().unwrap().complete);
            assert!(first.protection.is_none());
            assert_eq!(first.processed_source_count, 0);
            assert!(first.candidate_retirement.is_none());
            assert!(!first.input_scan.as_ref().unwrap().complete);
            assert!(tx.retired(&target)?.is_none());
            for fault in [
                "protection",
                "candidate",
                "sources",
                "references",
                "deadline",
                "missing",
            ] {
                let mut invalid = first.clone();
                match fault {
                    "protection" => {
                        invalid.protection = Some(pb::LocalRetirementProtection {
                            phase: pb::LocalRetirementProtectionPhase::Complete as i32,
                            protected: true,
                            ..Default::default()
                        })
                    }
                    "candidate" => invalid.candidate_retirement = Some(Vec::new()),
                    "sources" => invalid.sources_complete = true,
                    "references" => invalid.input_scan.as_mut().unwrap().parent_ordinal = 1,
                    "deadline" => invalid.work_key[..8].copy_from_slice(&(now + 1).to_be_bytes()),
                    "missing" => invalid.input_bytes = None,
                    _ => unreachable!(),
                }
                assert!(invalid.encode_wire().is_err(), "fault={fault}");
                assert!(
                    pb::LocalRetirementEvaluation::decode_wire(&invalid.encode_to_vec()).is_err(),
                    "fault={fault}"
                );
            }
            tx.commit()?;
            drop(store);
            let mut store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
            if source_change {
                let tx = store.write()?;
                let mut proposal: crate::core::index::retirement::Retirement =
                    tx.get_sealed(Table::Retirements, &[8; 32])?.unwrap();
                // Registration invalidates the old source fence in the same writer.
                // This is the same invalidation path used when a source changes.
                proposal.id = RetirementId([9; 32]);
                proposal.seq += 1;
                super::super::retirement_work::register(&tx, &proposal)?;
                tx.put_sealed(Table::Retirements, &proposal.id.0, &proposal)?;
                assert!(tx.get_raw(Table::RetireEvaluation, &target.0)?.is_none());
                tx.commit()?;
                let tx = store.write()?;
                super::super::retirement_work::process_due(&tx, own, now)?;
                let restarted: pb::LocalRetirementEvaluation =
                    tx.get_sealed(Table::RetireEvaluation, &target.0)?.unwrap();
                assert_eq!(restarted.input_bytes.as_ref().unwrap().next_page, 3);
                assert!(!restarted.input_bytes.as_ref().unwrap().complete);
                assert!(tx.retired(&target)?.is_none());
                tx.commit()?;
                continue;
            }
            let tx = store.write()?;
            let (key, saved) = tx
                .range_raw(Table::LocalValuePages, &[], None, 32)?
                .pop()
                .unwrap();
            tx.remove_raw(Table::LocalValuePages, &key)?;
            tx.commit()?;
            let mut fault_seen = false;
            for _ in 0..8 {
                let tx = store.write()?;
                let before: pb::LocalRetirementEvaluation =
                    tx.get_sealed(Table::RetireEvaluation, &target.0)?.unwrap();
                let result = super::super::retirement_work::process_due(&tx, own, now);
                assert!(tx.retired(&target)?.is_none());
                if result.is_err() {
                    let after: pb::LocalRetirementEvaluation =
                        tx.get_sealed(Table::RetireEvaluation, &target.0)?.unwrap();
                    assert_eq!(before, after);
                    tx.commit()?;
                    fault_seen = true;
                    break;
                }
                tx.commit()?;
            }
            assert!(
                fault_seen,
                "Missing later original page must block activation"
            );
            let tx = store.write()?;
            tx.put_raw(Table::LocalValuePages, &key, &saved)?;
            tx.commit()?;
            let tx = store.write()?;
            super::super::retirement_work::process_due(&tx, own, now)?;
            assert!(tx.retired(&target)?.is_some());
            tx.commit()?;
        }
        Ok(())
    }

    #[test]
    fn retirement_due_scheduling_reads_bounded_headers_for_large_proposal_owners() -> Result<()> {
        const NAME: &str = "core::storage::entry_store::byte_budget_tests::retirement_due_scheduling_reads_bounded_headers_for_large_proposal_owners";
        if std::env::var_os("CIPHERFS_DUE_SCHEDULING_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_DUE_SCHEDULING_CHILD", "1")
                .output()?;
            println!("{}", String::from_utf8_lossy(&output.stdout));
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
            return Ok(());
        }
        use crate::core::index::retirement::{DAY_MS, Retirement};
        let mut observations = Vec::new();
        for mode in ["queued", "proposal_owner", "evaluation_owner"] {
            let root = tempfile::tempdir()?;
            let path = root.path().join("metadata.redb");
            let mut store = MetadataStore::create(&path)?;
            store.unlock(&[7; 32], false)?;
            let (own, target) = fixture(&store, false, 9 * 1024 * 1024)?;
            let tx = store.write()?;
            // Replace the small setup proposal with an actual canonical, large
            // target list. The authenticated work cursor represents a completed
            // prefix whose absent originals have no derived retired views.
            for (key, _) in tx.range_raw(Table::RetireWork, &[], None, 4)? {
                tx.remove_raw(Table::RetireWork, &key)?;
            }
            let mut old_edge = target.0.to_vec();
            old_edge.extend_from_slice(&[8; 32]);
            tx.remove_raw(Table::RetireTargets, &old_edge)?;
            tx.remove_raw(Table::Retirements, &[8; 32])?;
            let mut row = location(&tx, &target)?
                .ok_or_else(|| Error::Corrupted("Missing proposal target fixture".into()))?;
            row.retirement_source_count = 0;
            tx.put_sealed(Table::VersionIndex, &target.0, &row)?;
            let mut targets = Vec::with_capacity(131073);
            for ordinal in 0..131072u64 {
                let mut identity = [0; 32];
                identity[24..].copy_from_slice(&ordinal.to_be_bytes());
                targets.push(VersionId(identity));
            }
            assert!(targets.last().is_some_and(|id| *id < target));
            targets.push(target);
            let preimage = crate::core::wire::records::retirement_preimage(
                own,
                0,
                &targets,
                RetireReason::Explicit,
            );
            let id = RetirementId(blake3::derive_key(
                crate::core::format::labels::RETIREMENT_ID,
                preimage.body(),
            ));
            let proposal = Retirement {
                id,
                targets,
                reason: RetireReason::Explicit,
                pending_since_ms: 0,
                grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
                local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
                store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
                device: own,
                seq: 3,
                time_ms: 0,
            };
            super::super::retirement_work::register(&tx, &proposal)?;
            tx.put_sealed(Table::Retirements, &id.0, &proposal)?;
            let mut due = 0u64.to_be_bytes().to_vec();
            due.extend_from_slice(&id.0);
            tx.put_sealed(Table::RetireDue, &due, &())?;
            // Earlier targets have no retained original, so the native evaluator
            // completes them without publishing a retired view.
            assert!(tx.retired(&proposal.targets[0])?.is_none());
            assert!(
                tx.retired(&proposal.targets[proposal.targets.len() - 2])?
                    .is_none()
            );
            let jobs = tx.range_raw(Table::RetireWork, &[], None, 4)?;
            assert_eq!(jobs.len(), 2);
            for (key, _) in &jobs {
                tx.put_sealed(
                    Table::RetireWork,
                    key,
                    &((proposal.targets.len() - 1) as u64),
                )?;
            }
            let native: Retirement = tx.get_sealed(Table::Retirements, &id.0)?.unwrap();
            assert_eq!(native.targets.len(), 131073);
            assert_eq!(native.targets.last(), Some(&target));
            assert!(proposal.encode_wire()?.len() > 4 * 1024 * 1024);
            assert!(tx.retired(&target)?.is_none());
            tx.commit()?;

            if mode == "proposal_owner" {
                let tx = store.write()?;
                super::super::retirement_work::process_due(&tx, own, 2 * DAY_MS)?;
                assert!(
                    tx.get_sealed::<Vec<u8>>(Table::Settings, b"retirement-proposal-owner/v1")?
                        .is_some()
                );
                assert!(
                    tx.range_raw(Table::RetireEvaluation, &[], None, 1)?
                        .is_empty()
                );
                tx.commit()?;
            } else if mode == "evaluation_owner" {
                let mut pending = false;
                for _ in 0..32 {
                    let tx = store.write()?;
                    super::super::retirement_work::process_due(&tx, own, 2 * DAY_MS)?;
                    pending = tx
                        .get_sealed::<pb::LocalRetirementEvaluation>(
                            Table::RetireEvaluation,
                            &target.0,
                        )?
                        .is_some();
                    assert!(tx.retired(&target)?.is_none());
                    tx.commit()?;
                    if pending {
                        break;
                    }
                    drop(store);
                    store = MetadataStore::open(&path)?;
                    store.unlock(&[7; 32], false)?;
                }
                assert!(
                    pending,
                    "Genuine target evaluation must yield before the large original completes"
                );
            }
            drop(store);
            store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
            let before = {
                let tx = store.read()?;
                (
                    tx.range_raw(Table::RetireWork, &[], None, 4)?,
                    tx.get_raw(Table::Settings, b"retirement-proposal-owner/v1")?,
                    tx.get_raw(Table::RetireEvaluation, &target.0)?,
                )
            };
            let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
            let tx = store.read()?;
            let due = super::super::retirement_work::has_due(&tx, 2 * DAY_MS)?;
            drop(tx);
            let work = measurement.finish();
            let tx = store.read()?;
            let after = (
                tx.range_raw(Table::RetireWork, &[], None, 4)?,
                tx.get_raw(Table::Settings, b"retirement-proposal-owner/v1")?,
                tx.get_raw(Table::RetireEvaluation, &target.0)?,
            );
            assert_eq!(
                before, after,
                "Scheduling must not change authority, work or checkpoints"
            );
            observations.push(serde_json::json!({"mode":mode,"due":due,"work":work}));
        }
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{
            "code":"retirement_due_scheduling_work_observed","maximum_bytes":65536,
            "target_count":131073,"observations":observations},"trace":{}})
        );
        for observation in observations {
            assert_eq!(observation["due"], true);
            let work = &observation["work"];
            assert!(
                work["metadata_value_read_bytes"].as_u64().unwrap() <= 65536,
                "Scheduling must read bounded work headers independently of original proposal size"
            );
            assert!(
                work["metadata_decrypted_bytes"].as_u64().unwrap() <= 65536,
                "Scheduling must decrypt bounded work headers independently of original proposal size"
            );
            assert!(work["metadata_scan_row_read_count"].as_u64().unwrap() <= 2);
            assert_eq!(work["metadata_commit_count"], 0);
            assert_eq!(work["metadata_write_transaction_count"], 0);
        }
        Ok(())
    }

    #[test]
    fn retirement_control_list_byte_budget_bounds_late_cancels_and_rejected_prefix() -> Result<()> {
        const NAME: &str = "core::storage::entry_store::byte_budget_tests::retirement_control_list_byte_budget_bounds_late_cancels_and_rejected_prefix";
        if std::env::var_os("CIPHERFS_CONTROL_LIST_BYTES_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_CONTROL_LIST_BYTES_CHILD", "1")
                .output()?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            println!("{stdout}");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(stdout.contains("1 passed; 0 failed"));
            return Ok(());
        }
        use crate::core::index::retirement::{Cancellation, DAY_MS, Retirement};
        let mut observations = Vec::new();
        for mode in ["late_cancellations", "rejected_prefix"] {
            let root = tempfile::tempdir()?;
            let path = root.path().join("metadata.redb");
            let mut store = MetadataStore::create(&path)?;
            store.unlock(&[7; 32], false)?;
            let (own, target) = fixture(&store, false, 0)?;
            let tx = store.write()?;
            let (id, control_count) = if mode == "late_cancellations" {
                let cancellations: Vec<_> = (0..131073u64)
                    .map(|ordinal| Cancellation {
                        device: own,
                        seq: ordinal + 3,
                        time_ms: 0,
                    })
                    .collect();
                assert!(cancellations.encode_wire()?.len() > 4 * 1024 * 1024);
                tx.put_sealed(Table::RetirementCancels, &[8; 32], &cancellations)?;
                // Every authenticated cancellation cancels, whatever its
                // timestamp; none is late.
                assert!(crate::core::index::retirement::cancelled_at(
                    &tx,
                    &RetirementId([8; 32]),
                    0
                )?);
                (RetirementId([8; 32]), cancellations.len())
            } else {
                for (key, _) in tx.range_raw(Table::RetireWork, &[], None, 4)? {
                    tx.remove_raw(Table::RetireWork, &key)?;
                }
                let mut old_edge = target.0.to_vec();
                old_edge.extend_from_slice(&[8; 32]);
                tx.remove_raw(Table::RetireTargets, &old_edge)?;
                tx.remove_raw(Table::Retirements, &[8; 32])?;
                let mut row = location(&tx, &target)?
                    .ok_or_else(|| Error::Corrupted("Missing control target fixture".into()))?;
                row.retirement_source_count = 0;
                tx.put_sealed(Table::VersionIndex, &target.0, &row)?;
                let mut targets = Vec::with_capacity(131073);
                for ordinal in 0..131072u64 {
                    let mut identity = [0; 32];
                    identity[24..].copy_from_slice(&ordinal.to_be_bytes());
                    targets.push(VersionId(identity));
                }
                assert!(targets.last().is_some_and(|id| *id < target));
                let rejected: std::collections::BTreeSet<_> = targets.iter().copied().collect();
                assert!(rejected.encode_wire()?.len() > 4 * 1024 * 1024);
                targets.push(target);
                let original = crate::core::wire::records::retirement_preimage(
                    own,
                    0,
                    &targets,
                    RetireReason::Explicit,
                );
                let id = RetirementId(blake3::derive_key(
                    crate::core::format::labels::RETIREMENT_ID,
                    original.body(),
                ));
                let proposal = Retirement {
                    id,
                    targets,
                    reason: RetireReason::Explicit,
                    pending_since_ms: 0,
                    grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
                    local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
                    store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
                    device: own,
                    seq: 3,
                    time_ms: 0,
                };
                assert!(
                    rejected
                        .iter()
                        .all(|id| proposal.targets.binary_search(id).is_ok())
                );
                assert!(!rejected.contains(&target));
                super::super::retirement_work::register(&tx, &proposal)?;
                tx.put_sealed(Table::Retirements, &id.0, &proposal)?;
                let mut due = 0u64.to_be_bytes().to_vec();
                due.extend_from_slice(&id.0);
                tx.put_sealed(Table::RetireDue, &due, &())?;
                tx.put_sealed(Table::RetirementRejected, &id.0, &rejected)?;
                // The processed prefix has no retained originals or retired views.
                assert!(tx.retired(&proposal.targets[0])?.is_none());
                for (key, _) in tx.range_raw(Table::RetireWork, &[], None, 4)? {
                    tx.put_sealed(
                        Table::RetireWork,
                        &key,
                        &((proposal.targets.len() - 1) as u64),
                    )?;
                }
                (id, rejected.len())
            };
            let jobs = tx.range_raw(Table::RetireWork, &[], None, 4)?;
            assert_eq!(jobs.len(), 2);
            assert_eq!(
                tx.get_sealed::<Retirement>(Table::Retirements, &id.0)?
                    .unwrap()
                    .id,
                id
            );
            tx.commit()?;
            let mut passes = Vec::new();
            for ordinal in 0..64 {
                let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
                let tx = store.write()?;
                super::super::retirement_work::process_due(&tx, own, 2 * DAY_MS)?;
                tx.commit()?;
                let work = measurement.finish();
                let tx = store.read()?;
                let complete = jobs
                    .iter()
                    .all(|(key, _)| tx.get_raw(Table::RetireWork, key).unwrap().is_none());
                let retired = tx.retired(&target)?.is_some();
                passes.push(serde_json::json!({"ordinal":ordinal,"work":work,"complete":complete,"retired":retired}));
                if complete
                    || work.metadata_value_read_bytes > 8 * 1024 * 1024
                    || work.metadata_decrypted_bytes > 8 * 1024 * 1024
                {
                    break;
                }
                drop(tx);
                drop(store);
                store = MetadataStore::open(&path)?;
                store.unlock(&[7; 32], false)?;
            }
            observations.push(
                serde_json::json!({"mode":mode,"control_count":control_count,"passes":passes}),
            );
        }
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{
            "code":"retirement_control_list_byte_budget_observed","maximum_bytes":8388608,
            "observations":observations},"trace":{}})
        );
        for observation in observations {
            for pass in observation["passes"].as_array().unwrap() {
                assert!(
                    pass["work"]["metadata_value_read_bytes"].as_u64().unwrap() <= 8 * 1024 * 1024,
                    "Cancellation/outcome reads must share the due writer byte budget"
                );
                assert!(
                    pass["work"]["metadata_decrypted_bytes"].as_u64().unwrap() <= 8 * 1024 * 1024,
                    "Cancellation/outcome decrypts must share the due writer byte budget"
                );
            }
            assert_eq!(
                observation["passes"].as_array().unwrap().last().unwrap()["complete"],
                true,
                "Authentic late cancellations or rejected other targets must not starve work"
            );
            // The cancelled proposal retires nothing; the one whose other
            // targets were rejected retires its unprotected target.
            assert_eq!(
                observation["passes"].as_array().unwrap().last().unwrap()["retired"],
                observation["mode"] == "rejected_prefix",
                "Complete control validation decides the target: {}",
                observation["mode"]
            );
        }
        Ok(())
    }

    #[test]
    fn retirement_proposal_byte_budget_bounds_real_target_list_on_resumed_work() -> Result<()> {
        const NAME: &str = "core::storage::entry_store::byte_budget_tests::retirement_proposal_byte_budget_bounds_real_target_list_on_resumed_work";
        if std::env::var_os("CIPHERFS_PROPOSAL_BYTES_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_PROPOSAL_BYTES_CHILD", "1")
                .output()?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            println!("{stdout}");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(stdout.contains("1 passed; 0 failed"));
            return Ok(());
        }
        use crate::core::index::retirement::{DAY_MS, Retirement};
        let root = tempfile::tempdir()?;
        let path = root.path().join("metadata.redb");
        let mut store = MetadataStore::create(&path)?;
        store.unlock(&[7; 32], false)?;
        let (own, target) = fixture(&store, false, 0)?;
        let tx = store.write()?;
        // Replace the small setup proposal with an actual canonical, large
        // target list. The authenticated work cursor represents a completed
        // prefix whose absent originals have no derived retired views.
        for (key, _) in tx.range_raw(Table::RetireWork, &[], None, 4)? {
            tx.remove_raw(Table::RetireWork, &key)?;
        }
        let mut old_edge = target.0.to_vec();
        old_edge.extend_from_slice(&[8; 32]);
        tx.remove_raw(Table::RetireTargets, &old_edge)?;
        tx.remove_raw(Table::Retirements, &[8; 32])?;
        let mut row = location(&tx, &target)?
            .ok_or_else(|| Error::Corrupted("Missing proposal target fixture".into()))?;
        row.retirement_source_count = 0;
        tx.put_sealed(Table::VersionIndex, &target.0, &row)?;
        let mut targets = Vec::with_capacity(131073);
        for ordinal in 0..131072u64 {
            let mut identity = [0; 32];
            identity[24..].copy_from_slice(&ordinal.to_be_bytes());
            targets.push(VersionId(identity));
        }
        assert!(targets.last().is_some_and(|id| *id < target));
        targets.push(target);
        let preimage = crate::core::wire::records::retirement_preimage(
            own,
            0,
            &targets,
            RetireReason::Explicit,
        );
        let id = RetirementId(blake3::derive_key(
            crate::core::format::labels::RETIREMENT_ID,
            preimage.body(),
        ));
        let proposal = Retirement {
            id,
            targets,
            reason: RetireReason::Explicit,
            pending_since_ms: 0,
            grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
            local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
            store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
            device: own,
            seq: 3,
            time_ms: 0,
        };
        super::super::retirement_work::register(&tx, &proposal)?;
        tx.put_sealed(Table::Retirements, &id.0, &proposal)?;
        let mut due = 0u64.to_be_bytes().to_vec();
        due.extend_from_slice(&id.0);
        tx.put_sealed(Table::RetireDue, &due, &())?;
        // Earlier targets have no retained original, so the native evaluator
        // completes them without publishing a retired view.
        assert!(tx.retired(&proposal.targets[0])?.is_none());
        assert!(
            tx.retired(&proposal.targets[proposal.targets.len() - 2])?
                .is_none()
        );
        let jobs = tx.range_raw(Table::RetireWork, &[], None, 4)?;
        assert_eq!(jobs.len(), 2);
        for (key, _) in &jobs {
            tx.put_sealed(
                Table::RetireWork,
                key,
                &((proposal.targets.len() - 1) as u64),
            )?;
        }
        let native: Retirement = tx.get_sealed(Table::Retirements, &id.0)?.unwrap();
        assert_eq!(native.targets.len(), 131073);
        assert_eq!(native.targets.last(), Some(&target));
        assert!(proposal.encode_wire()?.len() > 4 * 1024 * 1024);
        assert!(tx.retired(&target)?.is_none());
        tx.commit()?;
        let mut passes = Vec::new();
        for ordinal in 0..64 {
            let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
            let tx = store.write()?;
            super::super::retirement_work::process_due(&tx, own, 2 * DAY_MS)?;
            tx.commit()?;
            let work = measurement.finish();
            let tx = store.read()?;
            let complete = jobs
                .iter()
                .all(|(key, _)| tx.get_raw(Table::RetireWork, key).unwrap().is_none());
            let retired = tx.retired(&target)?.is_some();
            passes.push(serde_json::json!({"ordinal":ordinal,"work":work,"complete":complete,"retired":retired}));
            if complete
                || work.metadata_value_read_bytes > 8 * 1024 * 1024
                || work.metadata_decrypted_bytes > 8 * 1024 * 1024
            {
                break;
            }
            drop(tx);
            drop(store);
            store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
        }
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{
            "code":"retirement_proposal_target_byte_budget_observed","maximum_bytes":8388608,
            "target_count":131073,"observations":passes},"trace":{}})
        );
        for pass in &passes {
            assert!(
                pass["work"]["metadata_value_read_bytes"].as_u64().unwrap() <= 8 * 1024 * 1024,
                "Proposal target lists must share the due writer byte budget"
            );
            assert!(
                pass["work"]["metadata_decrypted_bytes"].as_u64().unwrap() <= 8 * 1024 * 1024,
                "Proposal target lists must share the due writer decrypt budget"
            );
        }
        assert_eq!(
            passes.last().unwrap()["complete"],
            true,
            "The authentic resumed proposal must finish"
        );
        assert_eq!(
            passes.last().unwrap()["retired"],
            true,
            "The remaining unprotected target must retire"
        );
        Ok(())
    }

    #[test]
    fn retirement_own_original_byte_budget_bounds_target_and_child_sources() -> Result<()> {
        const NAME: &str = "core::storage::entry_store::byte_budget_tests::retirement_own_original_byte_budget_bounds_target_and_child_sources";
        if std::env::var_os("CIPHERFS_OWN_ORIGINAL_BYTES_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_OWN_ORIGINAL_BYTES_CHILD", "1")
                .output()?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            println!("{stdout}");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(stdout.contains("1 passed; 0 failed"));
            return Ok(());
        }
        let mut observations = Vec::new();
        for child in [false, true] {
            let root = tempfile::tempdir()?;
            let path = root.path().join("metadata.redb");
            let mut store = MetadataStore::create(&path)?;
            store.unlock(&[7; 32], false)?;
            let (own, target) = fixture(&store, false, if child { 0 } else { 9 * 1024 * 1024 })?;
            let tx = store.write()?;
            let selected = if child {
                let record = VersionRecord::new(
                    FileId([8; 16]),
                    vec![target],
                    "own-child".into(),
                    VersionBody::Content(ContentBody {
                        size: 1,
                        mtime_ns: 0,
                        executable: false,
                        is_symlink: false,
                        subtree: SubtreeId::ROOT,
                        units: vec![crate::core::index::UnitRef {
                            id: [7; 32],
                            plain_len: 1,
                        }],
                        content_type: "application/octet-stream".into(),
                        attributes: vec![],
                    }),
                )?;
                let mut body_bytes = record.original_body().body().to_vec();
                varint((101 << 3) | 2, &mut body_bytes);
                varint(9 * 1024 * 1024, &mut body_bytes);
                body_bytes.resize(body_bytes.len() + 9 * 1024 * 1024, 11);
                let padded_body = HashedBytes::new(body_bytes);
                let padded_id = VersionId(blake3::derive_key(
                    crate::core::format::labels::VERSION_ID,
                    padded_body.body(),
                ));
                let record = VersionRecord::from_original_with_file(
                    padded_id,
                    padded_body,
                    crate::core::wire::VersionFile::Local(record.file),
                    &record.manifest_pages()?,
                )?;
                StoredVersion {
                    original_record_body: crate::core::index::encode_record_body(
                        &IndexRecord::Version(record.clone()),
                        own,
                    )?,
                    record,
                    device: own,
                    seq: 3,
                    ordinal: 0,
                    epoch: KeyEpoch([0; 32]),
                    time_ms: 0,
                }
            } else {
                tx.version(&target)?
                    .ok_or_else(|| Error::Corrupted("Missing own target fixture".into()))?
            };
            let alias = StoredVersion {
                seq: 4,
                ..selected.clone()
            };
            // Register both genuine source positions. Own protection must
            // authenticate its separate source under the writer byte budget.
            tx.put_version(&alias)?;
            tx.put_version(&selected)?;
            tx.put_plain(Table::Unpublished, &4u64.to_be_bytes(), &())?;
            tx.put_plain(
                Table::SegVersions,
                &crate::core::storage::metadata_store::segment_key(&own, 4),
                &vec![alias.record.id],
            )?;
            let segment = crate::core::index::Segment {
                causality: Default::default(),
                format: crate::core::wire::LOCAL_MAX_FORMAT,
                vault_id: crate::core::index::VaultId([3; 16]),
                device: own,
                seq: 4,
                prev: None,
                epoch: KeyEpoch([0; 32]),
                time_ms: 0,
                batch: None,
                records: vec![IndexRecord::Version(alias.record.clone())],
                record_commits: Vec::new(),
                record_bodies: vec![alias.original_record_body.clone()],
            };
            super::super::unpublished::record_segment(&tx, own, &segment)?;
            super::super::unpublished::activate(&tx, own, 4)?;
            assert!(super::super::unpublished::protects(
                &tx,
                own,
                &alias.record.id,
                1
            )?);
            let first_key = tx
                .range_raw(Table::RetireWork, &[], None, 4)?
                .into_iter()
                .find(|(key, _)| key.len() == 41 && key[40] == 0)
                .ok_or_else(|| Error::Corrupted("Missing initial own-source work".into()))?
                .0;
            tx.commit()?;
            let mut passes = Vec::new();
            for ordinal in 0..64 {
                let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
                let tx = store.write()?;
                super::super::retirement_work::process_due(
                    &tx,
                    own,
                    2 * crate::core::index::retirement::DAY_MS,
                )?;
                tx.commit()?;
                let work = measurement.finish();
                let tx = store.read()?;
                assert!(tx.retired(&target)?.is_none());
                let complete = tx.get_raw(Table::RetireWork, &first_key)?.is_none();
                if complete {
                    assert!(
                        tx.range_raw(Table::RetireWork, &[], None, 32)?
                            .iter()
                            .any(|(key, _)| key.len() == 73
                                && key[40] == 2
                                && key[41..] == target.0)
                    );
                }
                passes.push(serde_json::json!({"ordinal":ordinal,"work":work,"complete":complete}));
                if complete
                    || work.metadata_value_read_bytes > 8 * 1024 * 1024
                    || work.metadata_decrypted_bytes > 8 * 1024 * 1024
                {
                    break;
                }
                drop(tx);
                drop(store);
                store = MetadataStore::open(&path)?;
                store.unlock(&[7; 32], false)?;
            }
            observations.push(serde_json::json!({"child":child,"passes":passes}));
        }
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{
            "code":"retirement_own_original_byte_budget_observed","maximum_bytes":8388608,
            "observations":observations},"trace":{}})
        );
        for observation in observations {
            for pass in observation["passes"].as_array().unwrap() {
                assert!(
                    pass["work"]["metadata_value_read_bytes"].as_u64().unwrap() <= 8 * 1024 * 1024,
                    "Own original reads must share the due writer byte budget"
                );
                assert!(
                    pass["work"]["metadata_decrypted_bytes"].as_u64().unwrap() <= 8 * 1024 * 1024,
                    "Own original decrypts must share the due writer byte budget"
                );
            }
            assert_eq!(
                observation["passes"].as_array().unwrap().last().unwrap()["complete"],
                true,
                "An authenticated own source must finish initial protection evaluation"
            );
        }
        Ok(())
    }

    #[test]
    fn retirement_child_original_byte_budget_bounds_selected_archived_and_fallback_sources()
    -> Result<()> {
        const NAME: &str = "core::storage::entry_store::byte_budget_tests::retirement_child_original_byte_budget_bounds_selected_archived_and_fallback_sources";
        if std::env::var_os("CIPHERFS_CHILD_ORIGINAL_BYTES_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_CHILD_ORIGINAL_BYTES_CHILD", "1")
                .output()?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            println!("{stdout}");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(stdout.contains("1 passed; 0 failed"));
            return Ok(());
        }
        let mut observations = Vec::new();
        for mode in [
            "selected_envelope",
            "archived_envelope",
            "archived_fallback",
        ] {
            let root = tempfile::tempdir()?;
            let path = root.path().join("metadata.redb");
            let mut store = MetadataStore::create(&path)?;
            store.unlock(&[7; 32], false)?;
            let (own, target) = fixture(&store, false, 0)?;
            let record = VersionRecord::new(
                FileId([8; 16]),
                vec![target],
                "child".into(),
                VersionBody::Content(ContentBody {
                    size: 1,
                    mtime_ns: 0,
                    executable: false,
                    is_symlink: false,
                    subtree: SubtreeId::ROOT,
                    units: vec![crate::core::index::UnitRef {
                        id: [7; 32],
                        plain_len: 1,
                    }],
                    content_type: "application/octet-stream".into(),
                    attributes: vec![],
                }),
            )?;
            let mut body_bytes = record.original_body().body().to_vec();
            varint((101 << 3) | 2, &mut body_bytes);
            varint(9 * 1024 * 1024, &mut body_bytes);
            body_bytes.resize(body_bytes.len() + 9 * 1024 * 1024, 11);
            let padded_body = HashedBytes::new(body_bytes);
            let padded_id = VersionId(blake3::derive_key(
                crate::core::format::labels::VERSION_ID,
                padded_body.body(),
            ));
            let record = VersionRecord::from_original_with_file(
                padded_id,
                padded_body,
                crate::core::wire::VersionFile::Local(record.file),
                &record.manifest_pages()?,
            )?;
            let large =
                crate::core::index::encode_record_body(&IndexRecord::Version(record.clone()), own)?;
            let selected = StoredVersion {
                original_record_body: large.clone(),
                record: record.clone(),
                device: own,
                seq: 3,
                ordinal: 0,
                epoch: KeyEpoch([0; 32]),
                time_ms: 0,
            };
            let tx = store.write()?;
            tx.put_version(&selected)?;
            if mode != "selected_envelope" {
                let archived = StoredVersion {
                    original_record_body: large,
                    seq: 4,
                    ..selected.clone()
                };
                tx.retain_version_input(&archived)?;
                if mode == "archived_envelope" {
                    let full = input_message(&archived)?;
                    tx.put_sealed(
                        Table::Versions,
                        &archived_key(&record.file, &record.id),
                        &ArchivedInput(full),
                    )?;
                }
            }
            let row = location(&tx, &record.id)?.unwrap();
            let native = read_input_identity(&tx, &record.id, &row, true)?;
            assert_eq!(native.record.id, record.id);
            assert_eq!(native.seq, if mode == "selected_envelope" { 3 } else { 4 });
            assert!(native.original_record_body.body().len() > 9 * 1024 * 1024);
            tx.commit()?;
            let mut passes = Vec::new();
            for ordinal in 0..64 {
                let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
                let tx = store.write()?;
                super::super::retirement_work::process_due(
                    &tx,
                    own,
                    2 * crate::core::index::retirement::DAY_MS,
                )?;
                tx.commit()?;
                let work = measurement.finish();
                let tx = store.read()?;
                let retired = tx.retired(&target)?.is_some();
                passes.push(serde_json::json!({"ordinal":ordinal,"work":work,"retired":retired}));
                if retired
                    || work.metadata_value_read_bytes > 8 * 1024 * 1024
                    || work.metadata_decrypted_bytes > 8 * 1024 * 1024
                {
                    break;
                }
                drop(tx);
                drop(store);
                store = MetadataStore::open(&path)?;
                store.unlock(&[7; 32], false)?;
            }
            observations.push(serde_json::json!({"mode":mode,"passes":passes}));
        }
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{"code":"retirement_child_original_byte_budget_observed","maximum_bytes":8388608,"observations":observations},"trace":{}})
        );
        for observation in observations {
            for pass in observation["passes"].as_array().unwrap() {
                assert!(
                    pass["work"]["metadata_value_read_bytes"].as_u64().unwrap() <= 8 * 1024 * 1024,
                    "Child original reads must share the due writer byte budget"
                );
                assert!(
                    pass["work"]["metadata_decrypted_bytes"].as_u64().unwrap() <= 8 * 1024 * 1024,
                    "Child original decrypts must share the due writer byte budget"
                );
            }
            assert_eq!(
                observation["passes"].as_array().unwrap().last().unwrap()["retired"],
                true,
                "A legal unprotected child source must eventually finish"
            );
        }
        Ok(())
    }

    #[test]
    fn retirement_related_current_stream_finishes_protection_and_restarts_changed_source()
    -> Result<()> {
        const NAME: &str = "core::storage::entry_store::byte_budget_tests::retirement_related_current_stream_finishes_protection_and_restarts_changed_source";
        if std::env::var_os("CIPHERFS_RELATED_RESTART_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_RELATED_RESTART_CHILD", "1")
                .output()?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            println!("{stdout}");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(stdout.contains("1 passed; 0 failed"));
            return Ok(());
        }
        fn current(
            store: &MetadataStore,
            target: VersionId,
            member: bool,
            sequence: u64,
        ) -> Result<()> {
            let own = crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id();
            let record = VersionRecord::new(
                FileId([4; 16]),
                vec![],
                format!("current-{sequence}"),
                VersionBody::Content(ContentBody {
                    size: 0,
                    mtime_ns: 0,
                    executable: false,
                    is_symlink: false,
                    subtree: SubtreeId::ROOT,
                    units: vec![],
                    content_type: "application/octet-stream".into(),
                    attributes: vec![],
                }),
            )?;
            let mut body = record.original_body().body().to_vec();
            varint((101 << 3) | 2, &mut body);
            varint(9 * 1024 * 1024, &mut body);
            body.resize(body.len() + 9 * 1024 * 1024, 11);
            let id = VersionId(blake3::derive_key(
                crate::core::format::labels::VERSION_ID,
                &body,
            ));
            let record = VersionRecord::from_original_with_file(
                id,
                HashedBytes::new(body),
                crate::core::wire::VersionFile::Missing,
                &crate::core::index::manifest::NoPages,
            )?;
            let input = StoredVersion {
                original_record_body: crate::core::index::encode_record_body(
                    &IndexRecord::Version(record.clone()),
                    own,
                )?,
                record,
                device: own,
                seq: sequence,
                ordinal: 0,
                epoch: KeyEpoch([0; 32]),
                time_ms: 0,
            };
            let mut heads = vec![id];
            if member {
                heads.push(target);
            }
            heads.sort();
            let tx = store.write()?;
            tx.put_version(&input)?;
            tx.put_file_state(
                &input.record.file,
                &FileState {
                    namespace_kind: crate::core::index::NamespaceKind::Path,
                    heads,
                    current: id,
                    path: input.record.path.clone(),
                    deleted: false,
                    time_ms: 0,
                    directory: false,
                },
            )?;
            tx.commit()
        }
        let mut observations = Vec::new();
        for changed in [false, true] {
            let root = tempfile::tempdir()?;
            let path = root.path().join("metadata.redb");
            let mut store = MetadataStore::create(&path)?;
            store.unlock(&[7; 32], false)?;
            let (own, target) = fixture(&store, false, 0)?;
            current(&store, target, true, 3)?;
            let now = 2 * crate::core::index::retirement::DAY_MS;
            let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
            let tx = store.write()?;
            super::super::retirement_work::process_due(&tx, own, now)?;
            tx.commit()?;
            let work = measurement.finish();
            assert!(work.metadata_value_read_bytes <= 8 * 1024 * 1024);
            assert!(work.metadata_decrypted_bytes <= 8 * 1024 * 1024);
            observations.push(serde_json::json!({"changed":changed,"pass":0,"work":work}));
            let first: pb::LocalRetirementEvaluation = store
                .read()?
                .get_sealed(Table::RetireEvaluation, &target.0)?
                .unwrap();
            assert!(first.protection.is_none());
            assert!(first.candidate_retirement.is_none());
            assert_eq!(
                first.related_current.as_ref().unwrap().phase,
                pb::LocalRelatedCurrentPhase::ValidationInProgress as i32
            );
            let first_key = first.work_key.clone();
            if changed {
                current(&store, target, false, 4)?;
                let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
                let tx = store.write()?;
                super::super::retirement_work::process_due(&tx, own, now)?;
                let restarted: pb::LocalRetirementEvaluation =
                    tx.get_sealed(Table::RetireEvaluation, &target.0)?.unwrap();
                assert_ne!(
                    restarted
                        .related_current
                        .as_ref()
                        .unwrap()
                        .source_fingerprint,
                    first.related_current.as_ref().unwrap().source_fingerprint
                );
                assert_eq!(
                    restarted
                        .related_current
                        .as_ref()
                        .unwrap()
                        .discovery
                        .as_ref()
                        .unwrap()
                        .phase,
                    pb::LocalVersionScanPhase::Fresh as i32
                );
                assert!(!restarted.input_scan.as_ref().unwrap().complete);
                assert!(restarted.protection.is_none());
                assert_eq!(restarted.processed_source_count, 0);
                assert!(restarted.candidate_retirement.is_none());
                assert!(!restarted.sources_complete);
                assert!(!restarted.protected);
                assert!(tx.retired(&target)?.is_none());
                tx.commit()?;
                let work = measurement.finish();
                assert!(work.metadata_value_read_bytes <= 8 * 1024 * 1024);
                assert!(work.metadata_decrypted_bytes <= 8 * 1024 * 1024);
                observations.push(serde_json::json!({"changed":true,"restarted":true,"work":work}));
            }
            let mut complete = false;
            for pass in 1..64 {
                drop(store);
                store = MetadataStore::open(&path)?;
                store.unlock(&[7; 32], false)?;
                let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
                let tx = store.write()?;
                super::super::retirement_work::process_due(&tx, own, now)?;
                tx.commit()?;
                let work = measurement.finish();
                assert!(work.metadata_value_read_bytes <= 8 * 1024 * 1024);
                assert!(work.metadata_decrypted_bytes <= 8 * 1024 * 1024);
                observations.push(serde_json::json!({"changed":changed,"pass":pass,"work":work}));
                let tx = store.read()?;
                if changed {
                    if tx.retired(&target)?.is_some() {
                        complete = true;
                        break;
                    }
                } else {
                    assert!(tx.retired(&target)?.is_none());
                    if tx.get_raw(Table::RetireWork, &first_key)?.is_none() {
                        assert!(tx.range_raw(Table::RetireWork, &[], None, 32)?.iter().any(
                            |(key, _)| key.len() == 73 && key[40] == 2 && key[41..] == target.0
                        ));
                        complete = true;
                        break;
                    }
                }
            }
            assert!(
                complete,
                "The initial protection/source evaluation must finish"
            );
        }
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{"code":"retirement_related_source_restart_observed","maximum_bytes":8388608,"observations":observations},"trace":{}})
        );
        Ok(())
    }

    #[test]
    fn retirement_related_current_byte_budget_bounds_before_target_effects() -> Result<()> {
        const NAME: &str = "core::storage::entry_store::byte_budget_tests::retirement_related_current_byte_budget_bounds_before_target_effects";
        if std::env::var_os("CIPHERFS_RELATED_CURRENT_BYTES_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_RELATED_CURRENT_BYTES_CHILD", "1")
                .output()?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            println!("{stdout}");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(stdout.contains("1 passed; 0 failed"));
            return Ok(());
        }
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let (own, target) = fixture(&store, false, 0)?;
        let record = VersionRecord::new(
            FileId([4; 16]),
            vec![],
            "related-current".into(),
            VersionBody::Content(ContentBody {
                size: 0,
                mtime_ns: 0,
                executable: false,
                is_symlink: false,
                subtree: SubtreeId::ROOT,
                units: vec![],
                content_type: "application/octet-stream".into(),
                attributes: vec![],
            }),
        )?;
        let mut body = record.original_body().body().to_vec();
        varint((101 << 3) | 2, &mut body);
        varint(9 * 1024 * 1024, &mut body);
        body.resize(body.len() + 9 * 1024 * 1024, 11);
        let current_id = VersionId(blake3::derive_key(
            crate::core::format::labels::VERSION_ID,
            &body,
        ));
        let record = VersionRecord::from_original_with_file(
            current_id,
            HashedBytes::new(body),
            crate::core::wire::VersionFile::Missing,
            &crate::core::index::manifest::NoPages,
        )?;
        let input = StoredVersion {
            original_record_body: crate::core::index::encode_record_body(
                &IndexRecord::Version(record.clone()),
                own,
            )?,
            record,
            device: own,
            seq: 3,
            ordinal: 0,
            epoch: KeyEpoch([0; 32]),
            time_ms: 0,
        };
        let tx = store.write()?;
        tx.put_version(&input)?;
        let mut heads = vec![target, current_id];
        heads.sort();
        tx.put_file_state(
            &input.record.file,
            &FileState {
                namespace_kind: crate::core::index::NamespaceKind::Path,
                heads,
                current: current_id,
                path: input.record.path.clone(),
                deleted: false,
                time_ms: 0,
                directory: false,
            },
        )?;
        tx.commit()?;
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = store.write()?;
        super::super::retirement_work::process_due(
            &tx,
            own,
            2 * crate::core::index::retirement::DAY_MS,
        )?;
        assert!(
            tx.retired(&target)?.is_none(),
            "The historical current head must remain protected"
        );
        tx.commit()?;
        let work = measurement.finish();
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{"code":"retirement_related_current_byte_budget_observed","maximum_bytes":8388608,"work":work},"trace":{}})
        );
        assert!(
            work.metadata_value_read_bytes <= 8 * 1024 * 1024,
            "Related current originals must share the due writer byte budget"
        );
        assert!(
            work.metadata_decrypted_bytes <= 8 * 1024 * 1024,
            "Related current decryption must share the due writer byte budget"
        );
        Ok(())
    }

    #[test]
    fn retirement_original_byte_budget_bounds_every_due_resume_before_effects() {
        if std::env::var_os("CIPHERFS_RETIREMENT_ORIGINAL_BYTES_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "core::storage::entry_store::byte_budget_tests::retirement_original_byte_budget_bounds_every_due_resume_before_effects", "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_RETIREMENT_ORIGINAL_BYTES_CHILD", "1").output().unwrap();
            println!("{}", String::from_utf8_lossy(&output.stdout));
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let maximum_bytes = 8 * 1024 * 1024;
        let mut observations = Vec::new();
        for current in [false, true] {
            for padding_bytes in [9 * 1024 * 1024, 17 * 1024 * 1024] {
                let root = tempfile::tempdir().unwrap();
                let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
                store.unlock(&[7; 32], false).unwrap();
                let (own, target) = fixture(&store, current, padding_bytes).unwrap();
                let mut passes = Vec::new();
                for ordinal in 0..32 {
                    let measurement =
                        crate::core::work_metrics::WorkMeasurement::begin_thread().unwrap();
                    let tx = store.write().unwrap();
                    super::super::retirement_work::process_due(
                        &tx,
                        own,
                        2 * crate::core::index::retirement::DAY_MS,
                    )
                    .unwrap();
                    tx.commit().unwrap();
                    let work = measurement.finish();
                    let read = store.read().unwrap();
                    let retired = read.retired(&target).unwrap().is_some();
                    let pending = read
                        .get_raw(Table::RetireEvaluation, &target.0)
                        .unwrap()
                        .is_some();
                    passes.push(serde_json::json!({"ordinal":ordinal,"work":work,"retired":retired,"pending":pending}));
                    if retired
                        || !pending
                        || work.metadata_value_read_bytes > maximum_bytes
                        || work.metadata_decrypted_bytes > maximum_bytes
                    {
                        break;
                    }
                }
                observations.push(serde_json::json!({"current":current,"padding_bytes":padding_bytes,"passes":passes}));
            }
        }
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{"code":"retirement_original_byte_budget_observed","maximum_bytes":maximum_bytes,"measurement_scope":"every due writer/resume over 9/17 MiB canonical original fields, current and historical; setup and verification reads excluded","observations":observations},"trace":{}})
        );
        for observation in observations {
            let passes = observation["passes"].as_array().unwrap();
            for pass in passes {
                assert!(
                    pass["work"]["metadata_value_read_bytes"].as_u64().unwrap() <= maximum_bytes,
                    "Every due resume must bound actual returned original bytes"
                );
                assert!(
                    pass["work"]["metadata_decrypted_bytes"].as_u64().unwrap() <= maximum_bytes,
                    "Every due resume must bound actual original decryption bytes"
                );
                if observation["current"] == true {
                    assert_eq!(pass["retired"], false);
                }
            }
            if observation["current"] == false {
                assert_eq!(
                    passes.last().unwrap()["retired"],
                    true,
                    "A legal large historical original must eventually retire"
                );
            }
        }
    }
}
