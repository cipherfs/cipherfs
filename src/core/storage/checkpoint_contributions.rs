//! Complete immutable checkpoint input union, independent of selected views.
use super::current_entry_ref::{ADMITTED_REFERENCE, AdmittedReference, ENTRY_READ_MAX_BYTES};
use super::local_crypto::LocalCrypto;
use super::metadata_store::{Table, TxRead, WeakReader, WriteTx, segment_key};
use crate::core::index::checkpoint::{Contribution, ContributionKind, SHARD_MAX_BYTES};
use crate::core::index::checkpoint_inputs::{CheckpointOriginalRecord, ClassifiedContribution};
use crate::core::index::{DeviceId, SegmentRef};
use crate::core::wire::{HashedBytes, VersionFile, generated as shared};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) const MAX_BYTES: usize = SHARD_MAX_BYTES + 4096;
pub(super) const POOL_BODY_REFERENCE: &[u8] = b"\0retained-body/v1";
const COMPACTED_MANIFEST_ORIGINAL: &[u8] = b"\0compacted-manifest-original/v1";
pub(in crate::core) const ADMITTED_DESCRIPTOR: &[u8] = b"\0descriptor-admission/v1";

fn decode_descriptor_admission(
    bytes: &[u8],
) -> Result<crate::core::wire::metadata_generated::LocalCheckpointStagedSource> {
    let admission: crate::core::wire::metadata_generated::LocalCheckpointStagedSource =
        crate::core::wire::decode_message(bytes)?;
    if admission.admission_revision == 0
        || !matches!(
            crate::core::index::ObjectName::parse_checked(&admission.manifest_object_name)?,
            crate::core::index::ObjectName::Checkpoint { .. }
        )
        || admission.encode_to_vec() != bytes
    {
        return Err(invalid("Invalid retained descriptor admission"));
    }
    Ok(admission)
}

pub(in crate::core) fn descriptor_admission(
    tx: &impl TxRead,
    source: &[u8],
) -> Result<
    Option<(
        crate::core::wire::metadata_generated::LocalCheckpointStagedSource,
        Contribution,
    )>,
> {
    let position = descriptor_position(source);
    let Some(sealed) = tx.get_raw_bounded(Table::CheckpointContributions, &position, MAX_BYTES)?
    else {
        return Ok(None);
    };
    let plain = tx
        .crypto()
        .open(Table::CheckpointContributions.name(), &position, &sealed)?;
    let Some(wrapper) = plain.strip_prefix(ADMITTED_DESCRIPTOR) else {
        return Ok(None);
    };
    let admission = decode_descriptor_admission(wrapper)?;
    let (key, time, bytes) = retained_payload(
        ContributionKind::SegmentDescriptors,
        &position,
        &admission.contribution,
        false,
        tx.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(tx),
        |_| Ok(None),
    )?;
    Ok(Some((admission, Contribution::new(key, bytes, time)?)))
}

/// Embed captured admission facts alongside the only stored descriptor body.
pub(super) fn attach_descriptor_admission(
    tx: &WriteTx<'_>,
    input: &Contribution,
    mut admission: crate::core::wire::metadata_generated::LocalCheckpointStagedSource,
) -> Result<bool> {
    let position = descriptor_position(input.key());
    let Some(sealed) = tx.get_raw_bounded(Table::CheckpointContributions, &position, MAX_BYTES)?
    else {
        return Ok(false);
    };
    let item = open(tx, &position, &sealed)?;
    if item.contribution != *input {
        return Err(invalid(
            "Retained admission differs from its pooled descriptor",
        ));
    }
    let (_, _, body) = retained_payload_with_keys(
        ContributionKind::SegmentDescriptors,
        &position,
        input.value(),
        true,
        tx.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(tx),
        |_| Ok(None),
        &|epoch| tx.proof_index_key(epoch),
    )?;
    admission.contribution = body;
    let marker = [ADMITTED_DESCRIPTOR, &admission.encode_to_vec()].concat();
    if marker.len() + 128 > MAX_BYTES {
        return Err(invalid("Retained descriptor admission exceeds its bound"));
    }
    let sealed = tx
        .crypto()
        .seal(Table::CheckpointContributions.name(), &position, &marker)?;
    tx.put_raw(Table::CheckpointContributions, &position, &sealed)?;
    Ok(true)
}

fn pool_position(position: &[u8]) -> Result<[u8; 44]> {
    if position.len() != 45 || position[40] != ContributionKind::Entries as u8 {
        return Err(invalid("Invalid retained version reference position"));
    }
    let mut key = [0; 44];
    key[..40].copy_from_slice(&position[..40]);
    key[40..].copy_from_slice(&position[41..]);
    Ok(key)
}

pub(super) fn current_body_read_bound(tx: &impl TxRead) -> Result<usize> {
    let identity = tx
        .raw_value_length(Table::Identity, b"device", MAX_BYTES)?
        .unwrap_or(0);
    Ok(ENTRY_READ_MAX_BYTES + identity)
}

fn resolve_body(
    tx: &(impl TxRead + ?Sized),
    position: &[u8],
    reference: &[u8],
    remaining: &mut usize,
) -> Result<Vec<u8>> {
    if reference.starts_with(ADMITTED_REFERENCE) {
        *remaining = remaining
            .checked_sub(current_body_read_bound(tx)?)
            .ok_or_else(|| invalid("Current admitted original exceeds its read allowance"))?;
        return Ok(AdmittedReference::open(reference)?
            .materialize(tx, &pool_position(position)?)?
            .encode_to_vec());
    }
    let reference = reference
        .strip_prefix(POOL_BODY_REFERENCE)
        .ok_or_else(|| invalid("Unknown retained body reference"))?;
    let (digest, payload) = reference
        .split_at_checked(32)
        .ok_or_else(|| invalid("Truncated retained version reference"))?;
    let key = pool_position(position)?;
    let (body, charged) = super::checkpoint_merge::inline_history_body(tx, &key, *remaining)?;
    *remaining -= charged;
    if digest != blake3::hash(&body).as_bytes() {
        return Err(invalid("Retained version reference body differs"));
    }
    let mut input: shared::IndexRecord = crate::core::wire::decode_message(payload)?;
    if !input.body.is_empty() || input.encode_to_vec() != payload {
        return Err(invalid("Noncanonical retained version reference"));
    }
    input.body = body;
    Ok(input.encode_to_vec())
}

/// A pinned merged carrier already holds the exact opaque bytes.
pub(super) fn share_pinned_body(tx: &WriteTx<'_>, item: &ClassifiedContribution) -> Result<()> {
    if item.kind != ContributionKind::Entries {
        return Ok(());
    }
    let position = key(item.kind, item.contribution.key())?;
    let Some(sealed) = tx.get_raw_bounded(Table::CheckpointContributions, &position, MAX_BYTES)?
    else {
        return Err(invalid("Retained version disappeared before deduplication"));
    };
    let plain = tx
        .crypto()
        .open(Table::CheckpointContributions.name(), &position, &sealed)?;
    if is_body_reference(&plain) {
        return Ok(());
    }
    let mut input: shared::IndexRecord = crate::core::wire::decode_message(&plain)?;
    let digest = blake3::hash(&input.body);
    input.body.clear();
    let marker = [
        POOL_BODY_REFERENCE,
        digest.as_bytes(),
        &input.encode_to_vec(),
    ]
    .concat();
    if marker.len() < plain.len() {
        let sealed = tx
            .crypto()
            .seal(Table::CheckpointContributions.name(), &position, &marker)?;
        let budget = body_read_budget(tx, &position, sealed.len())?;
        if super::checkpoint_merge::inline_history_cost(tx, &pool_position(&position)?)? > budget {
            return Ok(());
        }
        tx.put_raw(Table::CheckpointContributions, &position, &sealed)?;
    }
    Ok(())
}

fn body_read_budget(tx: &impl TxRead, position: &[u8], sealed_bytes: usize) -> Result<usize> {
    Ok(super::source_index::INLINE_VERSION_HINT_MAX_BYTES
        .saturating_sub(sealed_bytes)
        .saturating_sub(descriptor_read_bytes(tx, &position[..40])?))
}

pub(super) fn shared_body_read_budget(tx: &impl TxRead, carrier: &[u8]) -> Result<Option<usize>> {
    let source = crate::core::helpers::try_bytes_into(&carrier[..40])?;
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&carrier[40..])?);
    let position = original_position(ContributionKind::Entries, &source, ordinal);
    let Some(sealed) = tx.get_raw_bounded(Table::CheckpointContributions, &position, MAX_BYTES)?
    else {
        return Ok(None);
    };
    let plain = tx
        .crypto()
        .open(Table::CheckpointContributions.name(), &position, &sealed)?;
    if !plain.starts_with(POOL_BODY_REFERENCE) {
        return Ok(None);
    }
    body_read_budget(tx, &position, sealed.len()).map(Some)
}

pub(super) fn shares_pool_body(tx: &impl TxRead, item: &ClassifiedContribution) -> Result<bool> {
    if item.kind != ContributionKind::Entries {
        return Ok(false);
    }
    let position = key(item.kind, item.contribution.key())?;
    let sealed = tx
        .get_raw_bounded(Table::CheckpointContributions, &position, MAX_BYTES)?
        .ok_or_else(|| invalid("Retained version disappeared"))?;
    let plain = tx
        .crypto()
        .open(Table::CheckpointContributions.name(), &position, &sealed)?;
    Ok(is_body_reference(&plain))
}

/// Preserve the admitted witness before its merged carrier is withdrawn.
pub(in crate::core) fn detach_pool_body(tx: &WriteTx<'_>, carrier: &[u8]) -> Result<()> {
    let source = crate::core::helpers::try_bytes_into(
        carrier
            .get(..40)
            .ok_or_else(|| invalid("Invalid withdrawn position"))?,
    )?;
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&carrier[40..])?);
    let position = original_position(ContributionKind::Entries, &source, ordinal);
    let Some(sealed) = tx.get_raw_bounded(Table::CheckpointContributions, &position, MAX_BYTES)?
    else {
        return Ok(());
    };
    if let Some(body) = materialized_pool_body(tx, &position, &sealed)? {
        let sealed = tx
            .crypto()
            .seal(Table::CheckpointContributions.name(), &position, &body)?;
        tx.put_raw(Table::CheckpointContributions, &position, &sealed)?;
    }
    Ok(())
}

fn verify_materialized_binding(
    tx: &impl TxRead,
    position: &[u8],
    reference: &[u8],
    body: &[u8],
) -> Result<()> {
    // Before dropping the binding, verify that the descriptor reconstructs
    // the same authenticated hash and epoch as the entry we just read.
    open_plain_with(
        tx.crypto(),
        position,
        reference,
        &super::manifest_pages::TxPages(tx),
        |source| descriptor_at(tx, source),
        |_| Ok(body.to_vec()),
    )?;
    Ok(())
}

fn restore_body(tx: &impl TxRead, position: &[u8], reference: &[u8]) -> Result<Vec<u8>> {
    let body = resolve_body(tx, position, reference, &mut { usize::MAX })?;
    if reference.starts_with(ADMITTED_REFERENCE) {
        verify_materialized_binding(tx, position, reference, &body)?;
    }
    Ok(body)
}

/// A new generation initially copies the admission table without its merged carriers.
pub(in crate::core) fn materialized_pool_body(
    tx: &impl TxRead,
    position: &[u8],
    sealed: &[u8],
) -> Result<Option<Vec<u8>>> {
    if sealed.starts_with(super::checkpoint_pool_group::SEALED_GROUP) {
        return Ok(None);
    }
    if position.len() != 45 || position[40] != ContributionKind::Entries as u8 {
        return Ok(None);
    }
    let plain = tx
        .crypto()
        .open(Table::CheckpointContributions.name(), position, sealed)?;
    if is_body_reference(&plain) {
        return restore_body(tx, position, &plain).map(Some);
    }
    Ok(None)
}
fn restore_baseline_group(
    tx: &impl TxRead,
    first: &[u8],
    sealed: &[u8],
) -> Result<Option<super::checkpoint_pool_group::Group>> {
    use super::checkpoint_pool_group as group;
    if !sealed.starts_with(group::SEALED_GROUP) {
        return Ok(None);
    }
    let original = group::open(
        tx.crypto(),
        Table::CheckpointContributions.name(),
        first,
        sealed,
    )?;
    let Some(member) = original.members().next().transpose()? else {
        return Err(invalid("Empty baseline pool group"));
    };
    if !member.value.starts_with(ADMITTED_REFERENCE) {
        return Ok(None);
    }
    let mut restored = group::Group::new(group::MAX_PLAINTEXT_BYTES);
    for member in original.members() {
        let member = member?;
        let position = [&first[..40], member.suffix].concat();
        let body = restore_body(tx, &position, member.value)?;
        if !restored.try_push(first, &position, &body)? {
            return Err(invalid(
                "Restored admission group exceeds its baseline extent",
            ));
        }
    }
    Ok(Some(restored))
}

/// Preserve the physical position and logical membership while restoring
/// admitted originals that depend on views the next generation will clear.
pub(in crate::core) fn baseline_value(
    tx: &impl TxRead,
    position: &[u8],
    sealed: &[u8],
) -> Result<Option<Vec<u8>>> {
    let table = Table::CheckpointContributions.name();
    if let Some(group) = restore_baseline_group(tx, position, sealed)? {
        return super::checkpoint_pool_group::seal(tx.crypto(), table, position, &group).map(Some);
    }
    materialized_pool_body(tx, position, sealed)?
        .map(|body| tx.crypto().seal(table, position, &body))
        .transpose()
}

pub(in crate::core) fn baseline_value_matches(
    source: &impl TxRead,
    target: &impl TxRead,
    position: &[u8],
    original: &[u8],
    observed: &[u8],
) -> Result<bool> {
    use super::checkpoint_pool_group as group;
    let table = Table::CheckpointContributions.name();
    if let Some(expected) = restore_baseline_group(source, position, original)? {
        return Ok(
            group::open(target.crypto(), table, position, observed)?.plaintext()
                == expected.plaintext(),
        );
    }
    if let Some(expected) = materialized_pool_body(source, position, original)? {
        return Ok(target.crypto().open(table, position, observed)?.as_slice() == expected);
    }
    Ok(false)
}

fn is_body_reference(plain: &[u8]) -> bool {
    plain.starts_with(POOL_BODY_REFERENCE) || plain.starts_with(ADMITTED_REFERENCE)
}

/// Install a compact binding only after both witnesses match the selected bytes.
pub(super) fn share_current_body(
    tx: &WriteTx<'_>,
    item: &ClassifiedContribution,
    original: &super::checkpoint_merge::Original,
) -> Result<bool> {
    use crate::core::index::IndexRecord;
    if item.kind != ContributionKind::Entries {
        return Ok(false);
    }
    let position = key(item.kind, item.contribution.key())?;
    let descriptor = descriptor_position(&position[..40]);
    if tx
        .get_raw_prefix(Table::CheckpointContributions, &descriptor, 0)?
        .is_none()
    {
        return Ok(false);
    }
    let IndexRecord::Version(version) = original.record(
        tx.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(tx),
    )?
    else {
        return Ok(false);
    };
    let Some(mut selected) =
        super::current_entry_ref::selected(tx, &version.file, ENTRY_READ_MAX_BYTES)?
    else {
        return Ok(false);
    };
    if !selected.same_original(original) {
        return Ok(false);
    }
    // A three-member group must be able to restore its original local values
    // in place before the next checkpoint clears the entry roots.
    if selected.record_body.body().len() > 245 {
        return Ok(false);
    }
    let _admitted: shared::IndexRecord =
        crate::core::wire::decode_message(item.contribution.value())?;
    selected.eligible = false;
    let reference = AdmittedReference {
        file: version.file,
        digest: selected.encoded_hash(),
    };
    let restored = reference
        .materialize(tx, &pool_position(&position)?)?
        .encode_to_vec();
    let (logical_key, time, restored) = retained_payload(
        ContributionKind::Entries,
        &position,
        &restored,
        false,
        tx.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(tx),
        |source| descriptor_at(tx, source),
    )?;
    if logical_key != item.contribution.key()
        || time != item.contribution.commit_time_ms()
        || restored != item.contribution.value()
    {
        return Err(invalid(
            "Current binding changed the canonical admitted input",
        ));
    }
    let sealed = tx.crypto().seal(
        Table::CheckpointContributions.name(),
        &position,
        &reference.encode(),
    )?;
    // Append the new encoding to the previous compact group when possible.
    tx.remove_raw(Table::CheckpointContributions, &position)?;
    tx.put_raw(Table::CheckpointContributions, &position, &sealed)?;
    Ok(true)
}

pub(super) fn detach_current_body(
    tx: &WriteTx<'_>,
    position: &[u8; 44],
    input: &super::metadata_store::StoredVersion,
) -> Result<()> {
    let source = crate::core::helpers::try_bytes_into(&position[..40])?;
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&position[40..])?);
    let key = original_position(ContributionKind::Entries, &source, ordinal);
    let Some(sealed) = tx.get_raw_bounded(Table::CheckpointContributions, &key, MAX_BYTES)? else {
        return Ok(());
    };
    let plain = tx
        .crypto()
        .open(Table::CheckpointContributions.name(), &key, &sealed)?;
    if plain.starts_with(ADMITTED_REFERENCE) {
        let restored = AdmittedReference::open(&plain)?
            .materialize_selected(tx, position, input)?
            .encode_to_vec();
        verify_materialized_binding(tx, &key, &plain, &restored)?;
        let sealed = tx
            .crypto()
            .seal(Table::CheckpointContributions.name(), &key, &restored)?;
        tx.put_raw(Table::CheckpointContributions, &key, &sealed)?;
    }
    Ok(())
}

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
pub(in crate::core) fn key(kind: ContributionKind, input: &[u8]) -> Result<Vec<u8>> {
    if kind == ContributionKind::SegmentDescriptors {
        return logical_key(kind, input);
    }
    if kind == ContributionKind::ManifestPages {
        if input.len() != 32 {
            return Err(invalid("Invalid retained manifest page key"));
        }
        return Ok([&[0u8; 40][..], &[kind as u8], input].concat());
    }
    if input.len() != 44 {
        return Err(invalid("Invalid retained original position"));
    }
    let source = crate::core::helpers::try_bytes_into(&input[..40])?;
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&input[40..44])?);
    Ok(original_position(kind, &source, ordinal).to_vec())
}

/// Cursor shared with the admitted input stream.
pub(in crate::core) fn logical_key(kind: ContributionKind, input: &[u8]) -> Result<Vec<u8>> {
    if kind == ContributionKind::ManifestPages {
        if input.len() != 32 {
            return Err(invalid("Invalid retained manifest page key"));
        }
        return Ok([&[0u8; 40][..], &[kind as u8], input].concat());
    }
    if !(40..=44).contains(&input.len()) {
        return Err(invalid("Invalid retained contribution key"));
    }
    Ok([&input[..40], &[kind as u8], &input[40..]].concat())
}
fn retained_payload(
    kind: ContributionKind,
    position: &[u8],
    value: &[u8],
    storing: bool,
    file: VersionFile<'_>,
    pages: &dyn crate::core::index::manifest::PageSource,
    descriptor_at: impl FnOnce(&[u8]) -> Result<Option<shared::CheckpointSegmentInput>>,
) -> Result<(Vec<u8>, u64, Vec<u8>)> {
    retained_payload_with_keys(
        kind,
        position,
        value,
        storing,
        file,
        pages,
        descriptor_at,
        &|_| None,
    )
}

/// The pool keeps a proof carrier's descriptor in its expanded local form,
/// with the context derived from the signed segment; the shared form holds
/// only that segment. Storing one therefore needs the segment epoch's key.
#[allow(clippy::too_many_arguments)]
fn retained_payload_with_keys(
    kind: ContributionKind,
    position: &[u8],
    value: &[u8],
    storing: bool,
    file: VersionFile<'_>,
    pages: &dyn crate::core::index::manifest::PageSource,
    descriptor_at: impl FnOnce(&[u8]) -> Result<Option<shared::CheckpointSegmentInput>>,
    keys: crate::core::index::checkpoint_inputs::EpochIndexKey<'_>,
) -> Result<(Vec<u8>, u64, Vec<u8>)> {
    if position.len() < 41 {
        return Err(invalid("Invalid retained contribution position"));
    }
    if kind == ContributionKind::ManifestPages {
        if position.len() != 73 || position[..40] != [0u8; 40] {
            return Err(invalid("Invalid retained manifest page position"));
        }
        return Ok((position[41..].to_vec(), 0, value.to_vec()));
    }
    let author = DeviceId(crate::core::helpers::try_bytes_into(&position[..32])?);
    if kind == ContributionKind::SegmentDescriptors {
        if position.len() != 41 {
            return Err(invalid("Invalid retained descriptor position"));
        }
        let mut descriptor: shared::CheckpointSegmentInput =
            crate::core::wire::decode_message(value)?;
        if descriptor.encode_to_vec() != value {
            return Err(invalid("Noncanonical retained descriptor"));
        }
        if storing && !descriptor.proof_source.is_empty() {
            descriptor = crate::core::index::checkpoint_inputs::expand_segment_input(
                &position[..40],
                value,
                keys,
            )?;
        }
        let context: shared::SegmentContext =
            crate::core::wire::decode_message(&descriptor.context)?;
        let time = context.sealed_epoch_ms;
        let bytes = if !storing && !descriptor.proof_source.is_empty() {
            shared::CheckpointSegmentInput {
                proof_source: descriptor.proof_source,
                ..Default::default()
            }
            .encode_to_vec()
        } else {
            descriptor.encode_to_vec()
        };
        return Ok((position[..40].to_vec(), time, bytes));
    }
    if position.len() != 45 {
        return Err(invalid("Invalid retained original position"));
    }
    let original: shared::IndexRecord = crate::core::wire::decode_message(value)?;
    if original.encode_to_vec() != value {
        return Err(invalid("Noncanonical retained original payload"));
    }
    if descriptor_at(&position[..40])?.is_none() {
        return Err(invalid(
            "Retained original has no backing segment descriptor",
        ));
    }
    let time_ms = original.committed_epoch_ms;
    let body = HashedBytes::new(original.body.clone());
    let _record = crate::core::wire::records::decode_record_with_file(&body, author, file, pages)?;
    let key = [&position[..40], &position[41..]].concat();
    Ok((key, time_ms, original.encode_to_vec()))
}

fn descriptor_from_seal(
    crypto: &LocalCrypto,
    position: &[u8],
    sealed: &[u8],
) -> Result<shared::CheckpointSegmentInput> {
    let _item = open_with(
        crypto,
        position,
        sealed,
        &crate::core::index::manifest::NoPages,
        |_| Ok(None),
        |_| Err(invalid("Descriptor cannot reference a record body")),
    )?;
    // A proof carrier's shared descriptor holds only its signed segment; the
    // pool keeps the derived context beside it.
    let plain = crypto.open(Table::CheckpointContributions.name(), position, sealed)?;
    let local = match plain.strip_prefix(ADMITTED_DESCRIPTOR) {
        Some(wrapper) => decode_descriptor_admission(wrapper)?.contribution,
        None => plain.to_vec(),
    };
    let mut descriptor: shared::CheckpointSegmentInput = crate::core::wire::decode_message(&local)?;
    // The signed proof carrier is not needed when reading record metadata.
    descriptor.proof_source.clear();
    Ok(descriptor)
}

pub(super) fn descriptor_position(source: &[u8]) -> Vec<u8> {
    [source, &[ContributionKind::SegmentDescriptors as u8]].concat()
}

/// Read the exact version originals of one segment in source ordinal order.
pub(super) fn segment_version_ids(
    tx: &impl TxRead,
    source: &[u8; 40],
) -> Result<Vec<crate::core::index::VersionId>> {
    let mut remaining = usize::MAX;
    segment_version_ids_bounded(tx, source, &mut remaining)?
        .ok_or_else(|| invalid("Retained segment version range exceeds its bound"))
}

pub(super) fn segment_version_ids_bounded(
    tx: &impl TxRead,
    source: &[u8; 40],
    remaining: &mut usize,
) -> Result<Option<Vec<crate::core::index::VersionId>>> {
    let prefix = [&source[..], &[ContributionKind::Entries as u8]].concat();
    let end = crate::core::helpers::prefix_end(&prefix);
    let descriptor_bytes = descriptor_read_bytes(tx, source)?;
    if descriptor_bytes > *remaining {
        return Ok(None);
    }
    *remaining -= descriptor_bytes;
    let descriptor = descriptor_at(tx, source)?;
    let (device, sequence) = super::metadata_store::decode_segment_key(source)?;
    let permanent = tx.segment_hash(&device, sequence)?;
    let mut ids = Vec::new();
    let mut complete = true;
    tx.visit_raw_while(
        Table::CheckpointContributions,
        &prefix,
        Some(&end),
        |key, sealed| {
            let cost = key.len().saturating_add(sealed.len());
            if cost > *remaining {
                complete = false;
                return Ok(false);
            }
            *remaining -= cost;
            let plain = tx
                .crypto()
                .open(Table::CheckpointContributions.name(), key, sealed)?;
            if (plain.starts_with(POOL_BODY_REFERENCE)
                && super::checkpoint_merge::inline_history_cost(tx, &pool_position(key)?)?
                    > *remaining)
                || (plain.starts_with(ADMITTED_REFERENCE)
                    && current_body_read_bound(tx)? > *remaining)
            {
                complete = false;
                return Ok(false);
            }
            if ids.len() >= super::unpublished::SOURCE_RECORD_MAX_COUNT {
                return Err(invalid("Retained segment has too many versions"));
            }
            let item = open_with(
                tx.crypto(),
                key,
                sealed,
                &super::manifest_pages::TxPages(tx),
                |_| Ok(descriptor.clone()),
                |reference| resolve_body(tx, key, reference, remaining),
            )?;
            if plain.starts_with(COMPACTED_MANIFEST_ORIGINAL) {
                let Some((id, _)) = item.contribution.manifest_version()? else {
                    return Err(invalid("Compacted entry has no manifest version"));
                };
                if permanent.is_none() {
                    return Err(invalid("Compacted version has no permanent segment hash"));
                }
                ids.push(id);
                return Ok(true);
            }
            let original = open_original(
                tx,
                &item,
                tx.crypto().version_file(),
                &crate::core::storage::manifest_pages::TxPages(tx),
            )?;
            let crate::core::index::IndexRecord::Version(version) = original.record() else {
                return Err(invalid("Retained entry has no version"));
            };
            if permanent != Some(original.source().hash) {
                return Err(invalid(
                    "Retained version differs from its permanent segment",
                ));
            }
            ids.push(version.id);
            Ok(true)
        },
    )?;
    Ok(complete.then_some(ids))
}

fn descriptor_at(
    tx: &(impl TxRead + ?Sized),
    source: &[u8],
) -> Result<Option<shared::CheckpointSegmentInput>> {
    descriptor_at_bounded(tx, source, MAX_BYTES)
}

fn descriptor_at_bounded(
    tx: &(impl TxRead + ?Sized),
    source: &[u8],
    maximum_bytes: usize,
) -> Result<Option<shared::CheckpointSegmentInput>> {
    let position = descriptor_position(source);
    tx.get_raw_bounded(Table::CheckpointContributions, &position, maximum_bytes)?
        .map(|sealed| descriptor_from_seal(tx.crypto(), &position, &sealed))
        .transpose()
}

pub(super) fn descriptor_read_bytes(tx: &impl TxRead, source: &[u8]) -> Result<usize> {
    Ok(tx
        .raw_value_length(
            Table::CheckpointContributions,
            &descriptor_position(source),
            MAX_BYTES,
        )?
        .unwrap_or(0))
}

/// Reuse an authenticated descriptor while visiting the same segment in one transaction.
#[derive(Default)]
pub(in crate::core) struct DescriptorCache(Option<([u8; 40], shared::CheckpointSegmentInput)>);

impl DescriptorCache {
    fn load(
        &mut self,
        tx: &impl TxRead,
        source: &[u8],
    ) -> Result<Option<shared::CheckpointSegmentInput>> {
        let position = crate::core::helpers::try_bytes_into(source)?;
        if let Some((previous, descriptor)) = &self.0
            && *previous == position
        {
            return Ok(Some(descriptor.clone()));
        }
        let descriptor = descriptor_at(tx, source)?;
        self.0 = descriptor.clone().map(|descriptor| (position, descriptor));
        Ok(descriptor)
    }

    pub(in crate::core) fn open(
        &mut self,
        tx: &impl TxRead,
        position: &[u8],
        sealed: &[u8],
    ) -> Result<ClassifiedContribution> {
        open_with(
            tx.crypto(),
            position,
            sealed,
            &super::manifest_pages::TxPages(tx),
            |source| self.load(tx, source),
            |reference| resolve_body(tx, position, reference, &mut { usize::MAX }),
        )
    }
}

/// A logical contribution may be read from an authenticated pool group.
pub(in crate::core) fn is_grouped_member(sealed: &[u8]) -> bool {
    sealed.starts_with(super::checkpoint_pool_group::SEALED_MEMBER)
}

pub(in crate::core) fn open(
    tx: &(impl TxRead + ?Sized),
    position: &[u8],
    sealed: &[u8],
) -> Result<ClassifiedContribution> {
    open_with(
        tx.crypto(),
        position,
        sealed,
        &super::manifest_pages::TxPages(tx),
        |source| descriptor_at(tx, source),
        |reference| resolve_body(tx, position, reference, &mut { usize::MAX }),
    )
}

fn open_with(
    crypto: &LocalCrypto,
    position: &[u8],
    sealed: &[u8],
    pages: &dyn crate::core::index::manifest::PageSource,
    descriptor_at: impl FnMut(&[u8]) -> Result<Option<shared::CheckpointSegmentInput>>,
    body_at: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<ClassifiedContribution> {
    if sealed.len() > MAX_BYTES || !(41..=161).contains(&position.len()) {
        return Err(invalid("Retained contribution exceeds its bound"));
    }
    let bytes = crypto.open(Table::CheckpointContributions.name(), position, sealed)?;
    open_plain_with(crypto, position, &bytes, pages, descriptor_at, body_at)
}

fn open_plain_with(
    crypto: &LocalCrypto,
    position: &[u8],
    bytes: &[u8],
    pages: &dyn crate::core::index::manifest::PageSource,
    mut descriptor_at: impl FnMut(&[u8]) -> Result<Option<shared::CheckpointSegmentInput>>,
    body_at: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<ClassifiedContribution> {
    let kind = ContributionKind::try_from(u32::from(position[40]))?;
    if let Some(payload) = bytes.strip_prefix(COMPACTED_MANIFEST_ORIGINAL) {
        return compacted_manifest_input(kind, position, payload);
    }
    let restored;
    let payload = if let Some(wrapper) = bytes.strip_prefix(ADMITTED_DESCRIPTOR) {
        if kind != ContributionKind::SegmentDescriptors {
            return Err(invalid("Descriptor admission found at a record position"));
        }
        restored = decode_descriptor_admission(wrapper)?.contribution;
        restored.as_slice()
    } else if is_body_reference(bytes) {
        if kind != ContributionKind::Entries {
            return Err(invalid("Body reference is outside an admitted entry"));
        }
        restored = body_at(bytes)?;
        restored.as_slice()
    } else {
        bytes
    };
    let descriptor_copy = if bytes.starts_with(ADMITTED_REFERENCE) {
        descriptor_at(&position[..40])?
    } else {
        None
    };
    let (logical_key, commit_time_ms, payload) = retained_payload(
        kind,
        position,
        payload,
        false,
        crypto.version_file(),
        pages,
        |source| {
            if bytes.starts_with(ADMITTED_REFERENCE) {
                Ok(descriptor_copy.clone())
            } else {
                descriptor_at(source)
            }
        },
    )?;
    let item = ClassifiedContribution {
        kind,
        contribution: Contribution::new(logical_key, payload, commit_time_ms)?,
    };
    if bytes.starts_with(ADMITTED_REFERENCE) {
        let reference = AdmittedReference::open(bytes)?;
        let position = pool_position(position)?;
        let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&position[40..])?);
        let descriptor = descriptor_copy
            .ok_or_else(|| invalid("Retained original has no backing segment descriptor"))?;
        let retained = CheckpointOriginalRecord::from_record_and_descriptor(
            item.kind,
            &item.contribution,
            &descriptor,
            crypto.version_file(),
            pages,
        )?;
        let expanded = super::checkpoint_merge::Original {
            source: retained.source(),
            ordinal,
            epoch: retained.key_epoch(),
            time_ms: retained.commit().commit_time_ms,
            record_body: retained.original().clone(),
            eligible: false,
        };
        if expanded.key() != position || expanded.encoded_hash() != reference.digest {
            return Err(invalid(
                "Retained descriptor differs from the current original binding",
            ));
        }
    }
    Ok(item)
}

fn compacted_manifest_input(
    kind: ContributionKind,
    position: &[u8],
    payload: &[u8],
) -> Result<ClassifiedContribution> {
    if kind != ContributionKind::Entries || position.len() != 45 {
        return Err(invalid(
            "Compacted manifest original has an invalid position",
        ));
    }
    let input: shared::IndexRecord = crate::core::wire::decode_message(payload)?;
    if input.encode_to_vec() != payload {
        return Err(invalid("Noncanonical compacted manifest original"));
    }
    let logical_key = [&position[..40], &position[41..]].concat();
    let contribution = Contribution::new(logical_key, payload.to_vec(), input.committed_epoch_ms)?;
    if contribution.manifest_version()?.is_none() {
        return Err(invalid("Compacted original has no manifest root"));
    }
    Ok(ClassifiedContribution { kind, contribution })
}

/// Preserve the complete contribution after admission verified its base
/// compaction proof. Its source stamp is kept even without a live descriptor.
pub(in crate::core) fn insert_compacted_manifest_original(
    tx: &WriteTx<'_>,
    item: &ClassifiedContribution,
    cache: &mut DescriptorCache,
) -> Result<()> {
    let position = key(item.kind, item.contribution.key())?;
    if compacted_manifest_input(item.kind, &position, item.contribution.value())? != *item {
        return Err(invalid(
            "Compacted manifest original differs from its proof",
        ));
    }
    if let Some(old) = tx.get_raw_bounded(Table::CheckpointContributions, &position, MAX_BYTES)? {
        if cache.open(tx, &position, &old)? != *item {
            return Err(invalid("Immutable retained contribution conflicts"));
        }
        return Ok(());
    }
    let bytes = [COMPACTED_MANIFEST_ORIGINAL, item.contribution.value()].concat();
    if bytes.len() + 128 > MAX_BYTES {
        return Err(invalid("Compacted manifest contribution is too large"));
    }
    let sealed = tx
        .crypto()
        .seal(Table::CheckpointContributions.name(), &position, &bytes)?;
    tx.put_raw(Table::CheckpointContributions, &position, &sealed)
}

pub(in crate::core) fn insert(
    tx: &WriteTx<'_>,
    item: &ClassifiedContribution,
    cache: &mut DescriptorCache,
) -> Result<()> {
    let position = key(item.kind, item.contribution.key())?;
    if let Some(old) = tx.get_raw_bounded(Table::CheckpointContributions, &position, MAX_BYTES)? {
        if cache.open(tx, &position, &old)? != *item {
            return Err(invalid("Immutable retained contribution conflicts"));
        }
        if item.kind == ContributionKind::SegmentDescriptors {
            super::checkpoint_sources::compact(tx, &item.contribution)?;
        }
        return Ok(());
    }
    let (logical_key, commit_time_ms, value) = retained_payload_with_keys(
        item.kind,
        &position,
        item.contribution.value(),
        true,
        tx.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(tx),
        |source| cache.load(tx, source),
        &|epoch| tx.proof_index_key(epoch),
    )?;
    if item.contribution.key() != logical_key
        || item.contribution.commit_time_ms() != commit_time_ms
    {
        return Err(invalid("Retained contribution differs from its record"));
    }
    if value.len() + 128 > MAX_BYTES {
        return Err(invalid("Retained contribution is too large"));
    }
    let sealed = tx
        .crypto()
        .seal(Table::CheckpointContributions.name(), &position, &value)?;
    tx.put_raw(Table::CheckpointContributions, &position, &sealed)?;
    if item.kind == ContributionKind::SegmentDescriptors {
        super::checkpoint_sources::compact(tx, &item.contribution)?;
    }
    Ok(())
}
pub(in crate::core) fn get(
    tx: &impl TxRead,
    kind: ContributionKind,
    input: &[u8],
) -> Result<ClassifiedContribution> {
    DescriptorCache::default().get(tx, kind, input)
}

impl DescriptorCache {
    pub(in crate::core) fn get(
        &mut self,
        tx: &impl TxRead,
        kind: ContributionKind,
        input: &[u8],
    ) -> Result<ClassifiedContribution> {
        let item = self.get_at(tx, &key(kind, input)?)?;
        if item.contribution.key() != input {
            return Err(Error::not_found("Retained contribution key differs"));
        }
        Ok(item)
    }

    pub(in crate::core) fn get_at(
        &mut self,
        tx: &impl TxRead,
        position: &[u8],
    ) -> Result<ClassifiedContribution> {
        let sealed = tx
            .get_raw_bounded(Table::CheckpointContributions, position, MAX_BYTES)?
            .ok_or_else(|| Error::not_found("Retained checkpoint input is unavailable"))?;
        self.open(tx, position, &sealed)
    }
}

pub(in crate::core) fn read(
    reader: &WeakReader,
    kind: ContributionKind,
    input: &[u8],
) -> Result<ClassifiedContribution> {
    reader.with_read_tx(|tx| get(tx, kind, input))
}
fn original_position(kind: ContributionKind, source: &[u8; 40], ordinal: u32) -> [u8; 45] {
    let mut position = [0; 45];
    position[..40].copy_from_slice(source);
    position[40] = kind as u8;
    position[41..].copy_from_slice(&ordinal.to_be_bytes());
    position
}

pub(super) fn original_read_bytes(
    tx: &(impl TxRead + ?Sized),
    item: &ClassifiedContribution,
) -> Result<Option<usize>> {
    let position = key(item.kind, item.contribution.key())?;
    tx.raw_value_length(Table::CheckpointContributions, &position, MAX_BYTES)
}

fn original_prefixes(source: [u8; 40], ordinal: u32) -> impl Iterator<Item = [u8; 45]> {
    [
        ContributionKind::Entries,
        ContributionKind::Locators,
        ContributionKind::Positions,
        ContributionKind::Retirements,
    ]
    .into_iter()
    .map(move |kind| original_position(kind, &source, ordinal))
}

/// Read an original when the caller already knows its contribution kind.
pub(super) fn original_of_kind_at(
    tx: &(impl TxRead + ?Sized),
    kind: ContributionKind,
    source: &[u8; 40],
    ordinal: u32,
    maximum_bytes: usize,
) -> Result<Option<ClassifiedContribution>> {
    let position = original_position(kind, source, ordinal);
    tx.get_raw_bounded(Table::CheckpointContributions, &position, maximum_bytes)?
        .map(|sealed| {
            let descriptor_bytes = if maximum_bytes == MAX_BYTES {
                MAX_BYTES
            } else {
                maximum_bytes - sealed.len()
            };
            open_with(
                tx.crypto(),
                &position,
                &sealed,
                &super::manifest_pages::TxPages(tx),
                |source| descriptor_at_bounded(tx, source, descriptor_bytes),
                |reference| {
                    let mut remaining = if maximum_bytes == MAX_BYTES {
                        usize::MAX
                    } else {
                        descriptor_bytes.saturating_sub(descriptor_read_bytes(tx, source)?)
                    };
                    resolve_body(tx, &position, reference, &mut remaining)
                },
            )
        })
        .transpose()
}

/// Resolve an admission without following a reference back into the merged scope.
pub(super) fn from_merged_admission(
    tx: &impl TxRead,
    position: &[u8; 44],
) -> Result<ClassifiedContribution> {
    let source = crate::core::helpers::try_bytes_into(&position[..40])?;
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&position[40..])?);
    let key = original_position(ContributionKind::Entries, &source, ordinal);
    let sealed = tx
        .get_raw_bounded(
            Table::CheckpointContributions,
            &key,
            super::checkpoint_pool_group::MAX_PHYSICAL_BYTES + 16,
        )?
        .ok_or_else(|| invalid("Merged admission witness is missing"))?;
    open_with(
        tx.crypto(),
        &key,
        &sealed,
        &super::manifest_pages::TxPages(tx),
        |source| descriptor_at(tx, source),
        |reference| {
            if !reference.starts_with(ADMITTED_REFERENCE) {
                return Err(invalid("Merged admission forms a body reference cycle"));
            }
            resolve_body(tx, &key, reference, &mut { usize::MAX })
        },
    )
}

/// The short version hint resolves the exact selected body and signed source.
pub(super) fn version_hint(
    tx: &impl TxRead,
    source: &[u8; 40],
    ordinal: u32,
    remaining: &mut usize,
) -> Result<Option<super::checkpoint_merge::Original>> {
    let position = original_position(ContributionKind::Entries, source, ordinal);
    let Some(sealed) =
        tx.get_raw_budgeted(Table::CheckpointContributions, &position, *remaining)?
    else {
        return Ok(None);
    };
    *remaining -= sealed.len();
    let plain = tx
        .crypto()
        .open(Table::CheckpointContributions.name(), &position, &sealed)?;
    if plain.starts_with(ADMITTED_REFERENCE) {
        let original =
            AdmittedReference::open(&plain)?.resolve(tx, &pool_position(&position)?, *remaining)?;
        return original
            .map(Some)
            .ok_or_else(|| invalid("Admitted version hint cannot resolve its current body"));
    }
    // This legacy binding points to the direct merged carrier. Read that
    // carrier once through the fallback after reserving the bytes read here.
    if plain.starts_with(POOL_BODY_REFERENCE) || plain.starts_with(COMPACTED_MANIFEST_ORIGINAL) {
        return Ok(None);
    }
    // A later checkpoint can expand the descriptor with captured admission
    // facts. A version hint only needs the authenticated source hash and epoch
    // from that descriptor, both of which the bounded receipt also binds.
    let receipt_descriptor = if descriptor_read_bytes(tx, source)?.saturating_add(32) > *remaining {
        if super::entry_sources::MAX_READ_BYTES > *remaining {
            return Ok(None);
        }
        *remaining -= super::entry_sources::MAX_READ_BYTES;
        let Some((reference, epoch)) = super::entry_sources::for_position(tx, source)? else {
            return Ok(None);
        };
        Some((
            shared::CheckpointSegmentInput {
                hash: Some(crate::core::wire::index::digest_to_proto(&reference.hash)),
                key_epoch: Some(crate::core::wire::index::epoch_to_proto(epoch)),
                ..Default::default()
            },
            (reference.hash, epoch),
        ))
    } else {
        None
    };
    let receipt_source = receipt_descriptor.as_ref().map(|(_, source)| *source);
    let item = open_plain_with(
        tx.crypto(),
        &position,
        &plain,
        &super::manifest_pages::TxPages(tx),
        |source| match receipt_descriptor.as_ref() {
            Some((descriptor, _)) => Ok(Some(descriptor.clone())),
            None => descriptor_at_bounded(tx, source, *remaining - 32),
        },
        |_| Err(invalid("Unexpected admitted version hint reference")),
    )?;
    let original = match receipt_descriptor {
        Some((descriptor, _)) => {
            let retained = CheckpointOriginalRecord::from_record_and_descriptor(
                item.kind,
                &item.contribution,
                &descriptor,
                tx.crypto().version_file(),
                &crate::core::storage::manifest_pages::TxPages(tx),
            )?;
            super::checkpoint_merge::Original {
                source: retained.source(),
                ordinal,
                epoch: retained.key_epoch(),
                time_ms: retained.commit().commit_time_ms,
                record_body: retained.original().clone(),
                eligible: false,
            }
        }
        None => super::checkpoint_merge::Original::from_contribution(
            tx,
            &item,
            ordinal,
            false,
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        )?,
    };
    let source_matches = match receipt_source {
        Some((hash, epoch)) => hash == original.source.hash && epoch == original.epoch,
        None => {
            tx.segment_hash(&original.source.device, original.source.seq)?
                == Some(original.source.hash)
        }
    };
    if !source_matches {
        return Err(invalid(
            "Retained version hint differs from the permanent source",
        ));
    }
    Ok(Some(original))
}

/// Find the unique admitted original for a source position. Derived rows
/// are reconstructed separately and cannot satisfy this lookup.
pub(in crate::core) fn original_at(
    tx: &impl TxRead,
    source: &[u8],
    ordinal: u32,
) -> Result<Option<ClassifiedContribution>> {
    original_at_with_encoding(tx, source, ordinal, false).map(|item| item.map(|(item, _)| item))
}

fn original_at_with_encoding(
    tx: &impl TxRead,
    source: &[u8],
    ordinal: u32,
    inspect_compaction: bool,
) -> Result<Option<(ClassifiedContribution, bool)>> {
    for prefix in original_prefixes(crate::core::helpers::try_bytes_into(source)?, ordinal) {
        if let Some(value) =
            tx.get_raw_bounded(Table::CheckpointContributions, &prefix, MAX_BYTES)?
        {
            let compacted = inspect_compaction
                && prefix[40] == ContributionKind::Entries as u8
                && tx
                    .crypto()
                    .open(Table::CheckpointContributions.name(), &prefix, &value)?
                    .starts_with(COMPACTED_MANIFEST_ORIGINAL);
            return Ok(Some((open(tx, &prefix, &value)?, compacted)));
        }
    }
    Ok(None)
}

pub(super) fn open_original(
    tx: &(impl TxRead + ?Sized),
    item: &ClassifiedContribution,
    file: VersionFile<'_>,
    pages: &dyn crate::core::index::manifest::PageSource,
) -> Result<CheckpointOriginalRecord> {
    let source = item
        .contribution
        .key()
        .get(..40)
        .ok_or_else(|| invalid("Retained original key is truncated"))?;
    let descriptor = descriptor_at(tx, source)?
        .ok_or_else(|| invalid("Retained original has no backing segment descriptor"))?;
    CheckpointOriginalRecord::from_record_and_descriptor(
        item.kind,
        &item.contribution,
        &descriptor,
        file,
        pages,
    )
}

pub(in crate::core) fn original(
    tx: &impl TxRead,
    source: SegmentRef,
    ordinal: u32,
) -> Result<ClassifiedContribution> {
    original_with_compaction(tx, source, ordinal).map(|(item, _)| item)
}

pub(in crate::core) fn original_with_compaction(
    tx: &impl TxRead,
    source: SegmentRef,
    ordinal: u32,
) -> Result<(ClassifiedContribution, bool)> {
    let position = segment_key(&source.device, source.seq);
    if let Some((item, compacted)) = original_at_with_encoding(tx, &position, ordinal, true)? {
        let hash = if compacted {
            tx.segment_hash(&source.device, source.seq)?
                .ok_or_else(|| invalid("Retained original has no permanent source hash"))?
        } else {
            open_original(
                tx,
                &item,
                tx.crypto().version_file(),
                &crate::core::storage::manifest_pages::TxPages(tx),
            )?
            .source()
            .hash
        };
        if hash != source.hash {
            return Err(invalid(
                "Retained original differs from its requested source",
            ));
        }
        return Ok((item, compacted));
    }
    Err(Error::not_found(
        "Complete retained original is unavailable",
    ))
}

/// Find the first proof-only entry preceding the next materialized original.
pub(in crate::core) fn next_compacted_manifest_original(
    tx: &impl TxRead,
    source: SegmentRef,
    ordinal: u32,
    before: Option<u32>,
) -> Result<Option<(ClassifiedContribution, u32)>> {
    if before.is_some_and(|end| ordinal >= end) {
        return Ok(None);
    }
    let source_position = segment_key(&source.device, source.seq);
    let kind = ContributionKind::Entries;
    let start = original_position(kind, &source_position, ordinal);
    let end = before.map_or_else(
        || crate::core::helpers::prefix_end(&start[..41]),
        |ordinal| original_position(kind, &source_position, ordinal).to_vec(),
    );
    let mut found = None;
    tx.visit_raw_while(
        Table::CheckpointContributions,
        &start,
        Some(&end),
        |position, sealed| {
            let opened =
                tx.crypto()
                    .open(Table::CheckpointContributions.name(), position, sealed)?;
            let Some(payload) = opened.strip_prefix(COMPACTED_MANIFEST_ORIGINAL) else {
                return Ok(true);
            };
            let item = compacted_manifest_input(kind, position, payload)?;
            if tx.segment_hash(&source.device, source.seq)? != Some(source.hash) {
                return Err(invalid(
                    "Compacted manifest original differs from its source",
                ));
            }
            let ordinal =
                u32::from_be_bytes(crate::core::helpers::try_bytes_into(&position[41..])?);
            found = Some((item, ordinal));
            Ok(false)
        },
    )?;
    Ok(found)
}

#[cfg(test)]
pub(in crate::core) fn projection_fixture() -> Result<crate::core::index::Segment> {
    use crate::core::index::{
        ContentScheme, FileId, IndexRecord, KeyEpoch, ObjectName, PackLocator, PositionList,
        RetireReason, RetirementId, Segment, SegmentCausality, SourceBase, SubtreeId, SyncPosition,
        UnitEncryption, VaultId, VersionBody, VersionRecord,
    };
    let signer = crate::core::crypto::DeviceKey::from_seed(&[0x6a; 32])?;
    let device = signer.device_id();
    let epoch = KeyEpoch::for_key(&[11; 32]);
    let time_ms = 1_700_000_000_000;
    let version = VersionRecord::new(
        FileId([4; 16]),
        vec![],
        "checkpoint/file.txt".into(),
        VersionBody::FileTombstone,
    )?;
    let pack = ObjectName::Pack {
        owner: device,
        slot: 1,
        hash: [9; 32],
        len: 80,
    };
    let locator = PackLocator::single(
        pack,
        UnitEncryption {
            scheme: ContentScheme::V1,
            epoch,
            subtree: SubtreeId::ROOT,
        },
        vec![([3; 32], 0, 80)],
    );
    let sync_position = SyncPosition {
        content: PositionList {
            rest_at_base: false,
            entries: vec![(device, 1)],
        },
        stores: Vec::new(),
    };
    let data = crate::core::wire::records::retirement_preimage(
        device,
        time_ms,
        &[version.id],
        RetireReason::Explicit,
    );
    let retire_id = RetirementId(crate::core::helpers::try_bytes_into(
        data.derive_blake3(crate::core::format::labels::RETIREMENT_ID)?
            .as_bytes(),
    )?);
    let mut segment = Segment {
        format: crate::core::wire::LOCAL_MAX_FORMAT,
        vault_id: VaultId([1; 16]),
        device,
        seq: 2,
        prev: Some([2; 32]),
        epoch,
        time_ms,
        causality: SegmentCausality {
            base: SourceBase::Anchor([7; 32]),
            ..Default::default()
        },
        batch: None,
        records: vec![
            IndexRecord::Version(version.clone()),
            IndexRecord::PackLocator(locator),
            IndexRecord::SyncPosition(sync_position),
            IndexRecord::Retire {
                id: retire_id,
                targets: vec![version.id],
                reason: RetireReason::Explicit,
                pending_since_ms: time_ms,
                data,
            },
            IndexRecord::CancelRetire { id: retire_id },
        ],
        record_bodies: Vec::new(),
        record_commits: Vec::new(),
    };
    segment.prepare_record_bodies()?;
    Ok(segment)
}

/// The proof segment that follows `projection_fixture`, whose hash the caller sets as
/// `prev`: a proof record shares no segment with the other kinds.
#[cfg(test)]
fn projection_proof_fixture() -> Result<crate::core::index::Segment> {
    let mut segment = projection_fixture()?;
    segment.seq += 1;
    segment.records = vec![crate::core::index::IndexRecord::ReclamationCompleted(
        crate::core::index::finality::ReclamationCompleted { plan: [0x55; 32] },
    )];
    segment.record_bodies.clear();
    segment.record_commits.clear();
    segment.prepare_record_bodies()?;
    Ok(segment)
}

#[cfg(test)]
pub(in crate::core) fn projection_fixture_length(
    segment: &crate::core::index::Segment,
) -> Result<u64> {
    let signer = crate::core::crypto::DeviceKey::from_seed(&[0x6a; 32])?;
    let index = crate::core::index::segment::index_key(&[11; 32]);
    let signed = crate::core::index::segment::encode(segment, &index, &signer)?;
    Ok(signed.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::IndexRecord;
    use crate::core::index::checkpoint_inputs::OriginalContributions;

    #[test]
    fn checkpoint_pool_matches_signed_author_commitment_for_each_kind() -> Result<()> {
        use crate::core::index::checkpoint_inputs::{AuthorCommitment, CONTRIBUTION_KINDS};
        use std::collections::BTreeMap;

        let root = tempfile::tempdir()?;
        let path = root.path().join("metadata.redb");
        let mut store = super::super::MetadataStore::create(&path)?;
        store.unlock(&[7; 32], false)?;
        let segment = projection_fixture()?;
        let signer = crate::core::crypto::DeviceKey::from_seed(&[0x6a; 32])?;
        // The proof carrier's descriptor opens under its stored epoch key.
        let epoch_key = [11; 32];
        let index = crate::core::index::segment::index_key(&epoch_key);
        let signed = crate::core::index::segment::encode(&segment, &index, &signer)?;
        let segment = crate::core::index::segment::decode(&signed, &index)?;
        let source_hash = crate::core::index::segment::segment_hash(&signed);
        let mut proof = projection_proof_fixture()?;
        proof.prev = Some(source_hash);
        let proof_signed = crate::core::index::segment::encode(&proof, &index, &signer)?;
        let proof = crate::core::index::segment::decode(&proof_signed, &index)?;
        let proof_hash = crate::core::index::segment::segment_hash(&proof_signed);
        let mut oracle = AuthorCommitment::empty(segment.vault_id, [7; 32], segment.device)?;
        let mut observed = oracle.clone();
        let mut expected = BTreeMap::new();
        let mut cache = DescriptorCache::default();
        let tx = store.write()?;
        tx.put_epoch_key(segment.epoch, &epoch_key)?;
        for item in OriginalContributions::new(&segment, source_hash, signed.len() as u64)
            .with_original_source(&signed)
            .chain(
                OriginalContributions::new(&proof, proof_hash, proof_signed.len() as u64)
                    .with_original_source(&proof_signed),
            )
        {
            let item = item?;
            oracle.insert(item.kind, &item.contribution)?;
            insert(&tx, &item, &mut cache)?;
            assert!(
                expected
                    .insert(
                        (item.kind, item.contribution.key().to_vec()),
                        item.contribution
                    )
                    .is_none()
            );
        }
        tx.commit()?;
        // One row for each ordinary record and one descriptor for each segment.
        assert_eq!(expected.len(), 7);
        let mut proof_count = 0;
        drop(store);
        let mut store = super::super::MetadataStore::open(&path)?;
        store.unlock(&[7; 32], false)?;
        let entry_key = expected
            .keys()
            .find(|(kind, _)| *kind == ContributionKind::Entries)
            .expect("fixture entry")
            .1
            .clone();
        let reader = store.weak_reader()?;
        for ((kind, key), input) in &expected {
            let item = read(&reader, *kind, key)?;
            assert_eq!(item.kind, *kind);
            assert_eq!(&item.contribution, input);
        }
        let tx = store.read()?;
        assert_eq!(tx.row_count(Table::CheckpointContributions)?, 7);
        tx.visit_raw(
            Table::CheckpointContributions,
            &[],
            None,
            |position, sealed| {
                let item = open(&tx, position, sealed)?;
                let payload =
                    tx.crypto()
                        .open(Table::CheckpointContributions.name(), position, sealed)?;
                if item.kind == ContributionKind::SegmentDescriptors {
                    let descriptor: shared::CheckpointSegmentInput =
                        crate::core::wire::decode_message(&payload)?;
                    let proof = !descriptor.proof_source.is_empty();
                    if proof {
                        proof_count += 1;
                        // The shared form of a proof carrier is its signed
                        // segment alone; the pool keeps the derived context.
                        assert_eq!(
                            item.contribution.value(),
                            shared::CheckpointSegmentInput {
                                proof_source: descriptor.proof_source.clone(),
                                ..Default::default()
                            }
                            .encode_to_vec()
                        );
                    }
                } else {
                    let record: shared::IndexRecord = crate::core::wire::decode_message(&payload)?;
                    assert_eq!(record.encode_to_vec(), item.contribution.value());
                }
                assert_eq!(
                    position.len(),
                    if item.kind == ContributionKind::SegmentDescriptors {
                        41
                    } else {
                        45
                    }
                );
                assert_eq!(
                    expected
                        .remove(&(item.kind, item.contribution.key().to_vec()))
                        .as_ref(),
                    Some(&item.contribution),
                );
                observed.insert(item.kind, &item.contribution)
            },
        )?;
        assert!(expected.is_empty());
        assert_eq!(proof_count, 1);
        for kind in CONTRIBUTION_KINDS {
            assert!(oracle.kind_count(kind) > 0);
            assert_eq!(observed.kind_count(kind), oracle.kind_count(kind));
        }
        assert_eq!(observed.lthash(), oracle.lthash());
        assert_eq!(observed.author_root()?, oracle.author_root()?);
        drop(tx);
        let tx = store.write()?;
        tx.remove_raw(
            Table::CheckpointContributions,
            &descriptor_position(&entry_key[..40]),
        )?;
        assert!(matches!(
            get(&tx, ContributionKind::Entries, &entry_key),
            Err(Error::Corrupted(message))
                if message == "Retained original has no backing segment descriptor"
        ));
        Ok(())
    }

    #[test]
    fn checkpoint_pool_rejects_a_second_version_at_one_position() -> Result<()> {
        use crate::core::index::{VersionBody, VersionRecord, encode_record_body};

        let root = tempfile::tempdir()?;
        let mut store = super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let mut segment = projection_fixture()?;
        let length = projection_fixture_length(&segment)?;
        let entry_for = |segment: &crate::core::index::Segment| {
            OriginalContributions::new(segment, [5; 32], length)
                .find_map(|item| match item {
                    Ok(item) if item.kind != ContributionKind::Entries => None,
                    item => Some(item),
                })
                .transpose()?
                .ok_or_else(|| invalid("Missing fixture version"))
        };
        let first = entry_for(&segment)?;
        let IndexRecord::Version(version) = &segment.records[0] else {
            return Err(invalid("Fixture does not begin with a version"));
        };
        segment.records[0] = IndexRecord::Version(VersionRecord::new(
            version.file,
            vec![],
            "checkpoint/other-version".into(),
            VersionBody::FileTombstone,
        )?);
        segment.record_bodies[0] = encode_record_body(&segment.records[0], segment.device)?;
        let second = entry_for(&segment)?;
        assert_eq!(first.contribution.key(), second.contribution.key());
        assert_ne!(first.contribution.value(), second.contribution.value());
        let position = key(first.kind, first.contribution.key())?;
        assert_eq!(position.len(), 45);
        assert_eq!(position, key(second.kind, second.contribution.key())?);

        let descriptor = OriginalContributions::new(&segment, [5; 32], length)
            .find_map(|item| match item {
                Ok(item) if item.kind == ContributionKind::SegmentDescriptors => Some(Ok(item)),
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .transpose()?
            .ok_or_else(|| invalid("Missing fixture descriptor"))?;
        let tx = store.write()?;
        let mut cache = DescriptorCache::default();
        insert(&tx, &descriptor, &mut cache)?;
        insert(&tx, &first, &mut cache)?;
        assert!(matches!(
            insert(&tx, &second, &mut cache),
            Err(Error::Corrupted(_))
        ));
        assert_eq!(get(&tx, first.kind, first.contribution.key())?, first);
        assert_eq!(tx.row_count(Table::CheckpointContributions)?, 2);
        Ok(())
    }

    #[test]
    fn checkpoint_pool_keeps_distinct_witnesses_of_one_version() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let mut segment = projection_fixture()?;
        let signer = crate::core::crypto::DeviceKey::from_seed(&[0x6a; 32])?;
        let tx = store.write()?;
        let mut cache = DescriptorCache::default();
        let mut witnesses = Vec::new();
        segment.prev = None;
        for seq in 1..=2 {
            segment.seq = seq;
            segment.time_ms += 100;
            let signed = crate::core::index::segment::encode(&segment, &[9; 32], &signer)?;
            let hash = crate::core::index::segment::segment_hash(&signed);
            let decoded = crate::core::index::segment::decode(&signed, &[9; 32])?;
            let descriptor = OriginalContributions::new(&decoded, hash, signed.len() as u64)
                .find_map(|item| match item {
                    Ok(item) if item.kind == ContributionKind::SegmentDescriptors => Some(Ok(item)),
                    Ok(_) => None,
                    Err(error) => Some(Err(error)),
                })
                .transpose()?
                .ok_or_else(|| invalid("Missing fixture descriptor"))?;
            let item = OriginalContributions::new(&decoded, hash, signed.len() as u64)
                .find_map(|item| match item {
                    Ok(item) if item.kind != ContributionKind::Entries => None,
                    item => Some(item),
                })
                .transpose()?
                .ok_or_else(|| invalid("Missing fixture version witness"))?;
            insert(&tx, &descriptor, &mut cache)?;
            insert(&tx, &item, &mut cache)?;
            witnesses.push(item);
            segment.prev = Some(hash);
        }
        for expected in &witnesses {
            let key = expected.contribution.key();
            let actual = original_at(&tx, &key[..40], 0)?
                .ok_or_else(|| invalid("Missing retained version witness"))?;
            assert_eq!(&actual, expected);
        }
        let first = open_original(
            &tx,
            &witnesses[0],
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(&tx),
        )?;
        let second = open_original(
            &tx,
            &witnesses[1],
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(&tx),
        )?;
        assert_eq!(first.original(), second.original());
        assert_ne!(first.source(), second.source());
        assert_ne!(first.commit(), second.commit());
        tx.commit()?;
        let tx = store.read()?;
        assert_eq!(original(&tx, second.source(), 0)?, witnesses[1]);
        let wrong_source = SegmentRef {
            hash: first.source().hash,
            ..second.source()
        };
        assert!(matches!(
            original(&tx, wrong_source, 0),
            Err(Error::Corrupted(_))
        ));
        Ok(())
    }
}
