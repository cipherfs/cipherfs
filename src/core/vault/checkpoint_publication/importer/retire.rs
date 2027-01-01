//! Bounded admission-scratch retirement with unchanged logical input bookmarks.
use super::*;
use crate::core::owner::private::{FileIdentity, PrivateDirectory};
use crate::core::storage::checkpoint_contributions as pool;

const PREFIX: &[u8] = b"checkpoint-input-retirement/v1/";
const AUTHOR_PREFIX: &[u8] = b"checkpoint-input-author/v1/";
const MAX_BYTES: usize = 16 * 1024;

fn key(name: ObjectName) -> Result<Vec<u8>> {
    Ok([PREFIX, &digest(name)?].concat())
}
fn author_key(name: ObjectName, device: DeviceId) -> Result<Vec<u8>> {
    Ok([AUTHOR_PREFIX, &digest(name)?, device.0.as_slice()].concat())
}
pub(super) struct Receipt(pub(super) pb::LocalCheckpointInputRetirement);
impl Receipt {
    pub(super) fn progress(&self) -> Result<&pb::LocalCheckpointImportProgress> {
        required(self.0.final_progress.as_ref(), "retired input progress")
    }
}
impl WireValue for Receipt {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = self.progress()?;
        if !(INPUT_RETIRE_COPYING..=INPUT_RETIRE_SYNCED).contains(&self.0.phase)
            || self.0.generation == 0
            || p.revision == 0
            || p.phase != IMPORT_VERIFIED
            || p.next_sequence != 1
            || !p.catalogue_cursor.is_empty()
            || p.pending_shard.is_some()
            || p.pending_index != 0
            || p.current_source.is_some()
            || !p.projection_cursor.is_empty()
            || p.author_index != 0
            || p.after_key.is_some()
            || self
                .0
                .after_key
                .as_ref()
                .is_some_and(|key| key.is_empty() || key.len() > 162)
            || (self.0.phase != INPUT_RETIRE_COMPARING && self.0.after_key.is_some())
            || self.0.checked_input_count > p.retained_input_count
        {
            return Err(invalid("Invalid checkpoint input retirement receipt"));
        }
        let bytes = self.0.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Input retirement receipt exceeds its bound"));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Input retirement receipt exceeds its bound"));
        }
        let receipt = Self(canonical(bytes)?);
        receipt.encode_wire()?;
        Ok(receipt)
    }
}
pub(super) fn load(tx: &impl TxRead, name: ObjectName) -> Result<Option<Receipt>> {
    tx.get_sealed_bounded(Table::CompactionJournal, &key(name)?, MAX_BYTES)
}
fn saved_author(
    tx: &impl TxRead,
    name: ObjectName,
    device: DeviceId,
) -> Result<pb::LocalCheckpointInputAuthor> {
    let bytes: Vec<u8> = tx
        .get_sealed_bounded(
            Table::CompactionJournal,
            &author_key(name, device)?,
            MAX_BYTES,
        )?
        .ok_or_else(|| invalid("Retired input author receipt is missing"))?;
    let a: pb::LocalCheckpointInputAuthor = canonical(&bytes)?;
    if a.root.len() != 32 {
        return Err(invalid("Retired author root has an invalid length"));
    }
    Ok(a)
}
fn check_author(
    a: &pb::LocalCheckpointImportAuthor,
    manifest: &Manifest,
    tip: SegmentRef,
    domain: [u8; 32],
) -> Result<()> {
    let selected = if a.physical {
        &a.physical_aggregate
    } else {
        &a.reconstructed_aggregate
    };
    let root = AuthorCommitment::from_canonical_bytes_in_domain(selected, domain)?.author_root()?;
    if root.author != tip.device
        || (a.physical
            && root
                != *manifest
                    .author_roots
                    .iter()
                    .find(|r| r.author == tip.device)
                    .ok_or_else(|| invalid("Retired input author root is missing"))?)
        || (!a.physical
            && (!a.complete
                || a.next_sequence
                    != tip
                        .seq
                        .checked_add(1)
                        .ok_or_else(|| invalid("Retired author sequence overflow"))?
                || a.previous_hash.as_deref() != Some(tip.hash.as_slice())))
    {
        return Err(invalid(
            "Retired input author differs from its complete claim",
        ));
    }
    Ok(())
}

fn check_saved(
    a: &pb::LocalCheckpointInputAuthor,
    manifest: &Manifest,
    tip: SegmentRef,
) -> Result<()> {
    if a.physical {
        let root = manifest
            .author_roots
            .iter()
            .find(|r| r.author == tip.device)
            .ok_or_else(|| invalid("Retired input author claim is missing"))?;
        if a.root.as_slice() != root.root || a.contribution_count != root.contribution_count {
            return Err(invalid(
                "Retired author receipt differs from its approved claim",
            ));
        }
    }
    Ok(())
}

// Frozen receipts are inspection state, never a replacement for fresh authority.
pub(super) fn usable(
    inner: &VaultInner,
    path: &std::path::Path,
    name: ObjectName,
    row: &Registration,
    manifest: &Manifest,
    receipt: &Receipt,
) -> Result<()> {
    verify::authority_view(inner, name, manifest)?;
    let tx = inner.db.read()?;
    let scratch = if receipt.0.phase < INPUT_RETIRE_INTENT {
        Some(Scratch::open(
            path,
            name,
            CheckpointImportOptions::decode(required(row.0.options.as_ref(), "import options")?)?,
            false,
        )?)
    } else {
        None
    };
    let write = scratch
        .as_ref()
        .map(|s| s.db.begin_write().map_err(db_error))
        .transpose()?;
    if let (Some(scratch), Some(write)) = (scratch.as_ref(), write.as_ref()) {
        if checked_state(scratch, write, tx.crypto(), name, row)?.revision
            != receipt.progress()?.revision
        {
            return Err(invalid(
                "Frozen admission revision changed during retirement",
            ));
        }
    }
    for tip in &manifest.frontier {
        let physical = if let Some(write) = &write {
            let a = author(
                &write.open_table(META).map_err(db_error)?,
                tx.crypto(),
                name,
                tip.device,
            )?;
            check_author(&a, manifest, *tip, inner.trust_anchor.genesis_hash)?;
            a.physical
        } else {
            let a = saved_author(&tx, name, tip.device)?;
            check_saved(&a, manifest, *tip)?;
            a.physical
        };
        if physical && !verify::approved(inner, name, manifest, tip.device)? {
            return Err(Error::PermissionDenied(
                "Checkpoint approval changed; retired admission cannot be replayed in place".into(),
            ));
        }
    }
    Ok(())
}

fn compact(p: pb::LocalCheckpointImportProgress) -> pb::LocalCheckpointImportProgress {
    pb::LocalCheckpointImportProgress {
        revision: p.revision,
        phase: IMPORT_VERIFIED,
        next_sequence: 1,
        physical_input_count: p.physical_input_count,
        physical_graph_length_bytes: p.physical_graph_length_bytes,
        retained_input_count: p.retained_input_count,
        reconstructed_source_count: p.reconstructed_source_count,
        checked_source_count: p.checked_source_count,
        checked_record_count: p.checked_record_count,
        checked_record_body_length_bytes: p.checked_record_body_length_bytes,
        checked_unit_reference_count: p.checked_unit_reference_count,
        ..Default::default()
    }
}

fn missing(error: &Error) -> bool {
    matches!(error, Error::Io(error) if error.kind() == std::io::ErrorKind::NotFound)
}
fn input_directory(path: &std::path::Path, name: ObjectName) -> Result<Option<PrivateDirectory>> {
    match directory(path, name, false) {
        Ok(scope) => Ok(Some(scope)),
        Err(error) if missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}
fn check_absent(path: &std::path::Path, name: ObjectName) -> Result<()> {
    if let Some(scope) = input_directory(path, name)? {
        match scope.open_file("inputs.redb", false) {
            Ok(_) => return Err(invalid("Retired admission scratch reappeared")),
            Err(error) if missing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
fn remove_database(path: &std::path::Path, name: ObjectName) -> Result<()> {
    // The manifest directory remains the parent of separately retired shadows.
    // Retirement never removes that directory or any other file within it.
    let vault = PrivateDirectory::vault(path)?;
    let imports = match vault.child("checkpoint-imports", false) {
        Ok(scope) => scope,
        Err(error) if missing(&error) => {
            vault.sync()?;
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let scope = match imports.child(&hex::encode(digest(name)?), false) {
        Ok(scope) => scope,
        Err(error) if missing(&error) => {
            imports.sync()?;
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    match scope.open_file("inputs.redb", false) {
        Ok(file) => {
            scope.verify_file("inputs.redb", FileIdentity::of(&file)?)?;
            drop(file);
            scope.remove("inputs.redb")?;
            exit_at("after-input-database-unlinked");
        }
        Err(error) if missing(&error) => {}
        Err(error) => return Err(error),
    }
    scope.sync()
}

impl Vault {
    /// Reclaim published admission scratch through bounded author-copy and exact
    /// main-pool comparison steps, then a durable deletion intent and unlink.
    /// Progress and existing input cursors remain readable from the primary pool.
    pub fn reclaim_checkpoint_import(&self, name: ObjectName) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Gc, || {
            let inner = self.lock_inner()?;
            let row = registration(&inner, name)?;
            let manifest = claim(&inner, name, &row)?;
            let options = CheckpointImportOptions::decode(required(
                row.0.options.as_ref(),
                "import options",
            )?)?;
            let (generation, revision) = shadow::published_admission(&inner, name)?;
            let existing = load(&inner.db.read()?, name)?;
            if let Some(receipt) = &existing {
                if receipt.0.generation != generation || receipt.progress()?.revision != revision {
                    return Err(invalid("Input retirement publication differs"));
                }
                if receipt.0.phase == INPUT_RETIRE_SYNCED {
                    check_absent(&self.path, name)?;
                    super::super::spool_reclamation::finish(&inner, &self.path, name)?;
                    return Ok(true);
                }
            }
            // The ordinary writer enforces all live-generation fences before
            // any receipt mutation or filesystem effect.
            let tx = inner.db.write()?;
            let mut receipt = if let Some(receipt) = existing {
                receipt
            } else {
                let scratch = Scratch::open(&self.path, name, options, false)?;
                let write = scratch.db.begin_write().map_err(db_error)?;
                let p = checked_state(&scratch, &write, tx.crypto(), name, &row)?;
                verify::shape(&write, tx.crypto(), name, &manifest, &p)?;
                if p.phase != IMPORT_VERIFIED || p.revision != revision {
                    return Err(invalid("Published input admission revision differs"));
                }
                Receipt(pb::LocalCheckpointInputRetirement {
                    generation,
                    phase: INPUT_RETIRE_COPYING,
                    final_progress: Some(compact(p)),
                    ..Default::default()
                })
            };
            let previous_phase = receipt.0.phase;
            if receipt.0.phase == INPUT_RETIRE_INTENT {
                remove_database(&self.path, name)?;
                receipt.0.phase = INPUT_RETIRE_SYNCED;
            } else {
                let scratch = Scratch::open(&self.path, name, options, false)?;
                let write = scratch.db.begin_write().map_err(db_error)?;
                let p = checked_state(&scratch, &write, tx.crypto(), name, &row)?;
                if p.phase != IMPORT_VERIFIED || p.revision != revision {
                    return Err(invalid("Input retirement scratch revision changed"));
                }
                copy_step(
                    &tx,
                    &write,
                    name,
                    &manifest,
                    options,
                    inner.trust_anchor.genesis_hash,
                    &mut receipt,
                )?;
                scratch.verify()?;
            }
            tx.put_sealed(Table::CompactionJournal, &key(name)?, &receipt)?;
            let synced = receipt.0.phase == INPUT_RETIRE_SYNCED;
            let reclaim_spool = synced && manifest.publisher == inner.device_id;
            if reclaim_spool {
                super::super::spool_reclamation::schedule(&tx, name)?;
            }
            tx.commit()?;
            exit_at(match receipt.0.phase {
                INPUT_RETIRE_COPYING => "after-input-author-receipt",
                INPUT_RETIRE_COMPARING if previous_phase == INPUT_RETIRE_COPYING => {
                    "after-input-authors-complete"
                }
                INPUT_RETIRE_COMPARING => "after-input-pool-comparison",
                INPUT_RETIRE_INTENT => "after-input-retirement-intent",
                _ => "after-input-retirement-complete",
            });
            if reclaim_spool {
                super::super::spool_reclamation::finish(&inner, &self.path, name)?;
            }
            Ok(synced)
        })
    }
}

fn copy_step(
    tx: &crate::core::storage::metadata_store::WriteTx<'_>,
    write: &redb::WriteTransaction,
    name: ObjectName,
    manifest: &Manifest,
    options: CheckpointImportOptions,
    domain: [u8; 32],
    receipt: &mut Receipt,
) -> Result<()> {
    let pre_base =
        sources::PreBaseFilter::from_frontier(tx, manifest.base_anchor, &manifest.frontier)?;
    let mut size = 0;
    for _ in 0..options.step_max_count {
        if receipt.0.phase == INPUT_RETIRE_COPYING {
            let Some(tip) = manifest
                .frontier
                .get(receipt.0.copied_author_count as usize)
            else {
                receipt.0.phase = INPUT_RETIRE_COMPARING;
                break;
            };
            let a = author(
                &write.open_table(META).map_err(db_error)?,
                tx.crypto(),
                name,
                tip.device,
            )?;
            check_author(&a, manifest, *tip, domain)?;
            let selected = if a.physical {
                &a.physical_aggregate
            } else {
                &a.reconstructed_aggregate
            };
            let root = AuthorCommitment::from_canonical_bytes_in_domain(selected, domain)?
                .author_root()?;
            let bytes = pb::LocalCheckpointInputAuthor {
                physical: a.physical,
                root: root.root.to_vec(),
                contribution_count: root.contribution_count,
            }
            .encode_to_vec();
            let cost = bytes
                .len()
                .checked_add(1024)
                .ok_or_else(|| invalid("Author receipt budget overflow"))?;
            if cost > options.step_max_bytes {
                return Err(invalid("Author receipt cannot fit captured budget"));
            }
            if size + cost > options.step_max_bytes {
                break;
            }
            tx.put_sealed(
                Table::CompactionJournal,
                &author_key(name, tip.device)?,
                &bytes,
            )?;
            receipt.0.copied_author_count += 1;
            size += cost;
        } else {
            let Some(tip) = manifest.frontier.get(receipt.0.author_index as usize) else {
                receipt.0.phase = INPUT_RETIRE_INTENT;
                receipt.0.after_key = None;
                break;
            };
            let a = saved_author(tx, name, tip.device)?;
            let prefix = [&[u8::from(!a.physical)], tip.device.0.as_slice()].concat();
            let Some(key) = next_key(
                write,
                DATA,
                &prefix,
                receipt.0.after_key.as_deref().unwrap_or_default(),
            )?
            else {
                let after = if receipt.0.after_key.is_none() {
                    &[][..]
                } else {
                    &receipt.0.after_key.as_deref().unwrap_or_default()[1..]
                };
                if next_post_base(tx, *tip, &pre_base, after)?.is_some() {
                    return Err(invalid("Permanent input backing has an extra contribution"));
                }
                receipt.0.author_index += 1;
                receipt.0.after_key = None;
                continue;
            };
            let item = complete_input_at(
                write,
                tx.crypto(),
                name,
                manifest.vault_id,
                &key,
                &|epoch| tx.proof_index_key(epoch),
            )?;
            let cost = encode_input(&item.contribution)
                .len()
                .checked_mul(2)
                .and_then(|n| n.checked_add(1024))
                .ok_or_else(|| invalid("Input comparison budget overflow"))?;
            // A contribution at the admission bound, with its local source
            // stamp, can need more than one step's budget; it is compared alone.
            if size != 0 && size + cost > options.step_max_bytes {
                break;
            }
            if !a.physical && item.kind == ContributionKind::SegmentDescriptors {
                let position = item.contribution.key();
                let originals = write.open_table(ORIGINALS).map_err(db_error)?;
                let signed = get(&originals, tx.crypto(), name, ORIGINALS, position)?
                    .ok_or_else(|| invalid("Reconstructed checkpoint original is missing"))?;
                let retained: Option<Vec<u8>> = tx.get_plain(Table::Segments, position)?;
                if retained.as_deref() != Some(signed.as_slice()) {
                    return Err(invalid(
                        "Reconstructed checkpoint original differs from retained signed bytes",
                    ));
                }
            }
            let after = if receipt.0.after_key.is_none() {
                &[][..]
            } else {
                &receipt.0.after_key.as_deref().unwrap_or_default()[1..]
            };
            let bookmark = &key[1..];
            let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(
                bookmark
                    .get(32..40)
                    .ok_or_else(|| invalid("Published input bookmark is truncated"))?,
            )?);
            if pre_base.is_pre_base(tip.device, seq) {
                if !pre_base_backing_matches(tx, bookmark, &item)? {
                    return Err(invalid(
                        "Published input differs from its permanent backing",
                    ));
                }
            } else if next_post_base(tx, *tip, &pre_base, after)? != Some((bookmark.to_vec(), item))
            {
                return Err(invalid(
                    "Published input differs from its permanent backing",
                ));
            }
            receipt.0.after_key = Some(key);
            bump(&mut receipt.0.checked_input_count)?;
            size += cost;
        }
    }
    Ok(())
}

/// Verify that a pre-base contribution present in the imported checkpoint matches
/// its durable row in the permanent pool (allowing `SegmentDescriptors` whose
/// `proof_source` was stripped under `FORMAT.md §6.4` when the pool retains the
/// full carrier from an earlier generation).
fn pre_base_backing_matches(
    tx: &impl TxRead,
    bookmark: &[u8],
    expected: &ClassifiedContribution,
) -> Result<bool> {
    use crate::core::wire::generated as public;
    use prost::Message;
    let Some(sealed) =
        tx.get_raw_bounded(Table::CheckpointContributions, bookmark, pool::MAX_BYTES)?
    else {
        return Ok(false);
    };
    let backed = pool::open(tx, bookmark, &sealed)?;
    if backed == *expected {
        return Ok(true);
    }
    if backed.kind == ContributionKind::SegmentDescriptors
        && expected.kind == ContributionKind::SegmentDescriptors
        && backed.contribution.key() == expected.contribution.key()
        && backed.contribution.commit_time_ms() == expected.contribution.commit_time_ms()
    {
        let expected_raw: public::CheckpointSegmentInput =
            crate::core::wire::decode_message(expected.contribution.value())?;
        if expected_raw.proof_source.is_empty() {
            let mut expanded = crate::core::index::checkpoint_inputs::expand_segment_input(
                backed.contribution.key(),
                backed.contribution.value(),
                &|epoch| tx.proof_index_key(epoch),
            )?;
            expanded.proof_source.clear();
            return Ok(expanded.encode_to_vec() == expected.contribution.value());
        }
    }
    Ok(false)
}

// Read the next post-base permanent row after the exact original import bookmark.
// Pre-base rows in the permanent cumulative pool may belong to earlier checkpoints
// and have been validly pruned under `FORMAT.md §6.4` at `base_anchor`, so they are
// checked directly when present in the imported checkpoint rather than re-filtered.
fn next_post_base(
    tx: &impl TxRead,
    tip: SegmentRef,
    pre_base: &sources::PreBaseFilter,
    after: &[u8],
) -> Result<Option<(Vec<u8>, ClassifiedContribution)>> {
    let mut start = if after.is_empty() {
        tip.device.0.to_vec()
    } else {
        let mut key = after.to_vec();
        key.push(0);
        key
    };
    loop {
        let Some((key, sealed)) = tx.first_raw_bounded(
            Table::CheckpointContributions,
            &start,
            None,
            161,
            pool::MAX_BYTES,
        )?
        else {
            return Ok(None);
        };
        if key.len() < 41 {
            return Err(invalid("Permanent input key is truncated"));
        }
        if !key.starts_with(&tip.device.0) {
            return Ok(None);
        }
        let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?);
        if seq == 0 {
            return Err(invalid("Permanent input sequence is zero"));
        }
        if seq > tip.seq {
            return Ok(None);
        }
        if pre_base.is_pre_base(tip.device, seq) {
            start = key;
            start.push(0);
            continue;
        }
        let item = pool::open(tx, &key, &sealed)?;
        let bookmark = pool::logical_key(item.kind, item.contribution.key())?;
        return Ok(Some((bookmark, item)));
    }
}

// Read one permanent row after the exact original import bookmark, applying
// `FORMAT.md §6.4` pre-base pruning so earlier checkpoints' retained rows in
// the permanent union do not bleed into a successor checkpoint's view.
fn next(
    tx: &impl TxRead,
    tip: SegmentRef,
    pre_base: &sources::PreBaseFilter,
    after: &[u8],
) -> Result<Option<(Vec<u8>, ClassifiedContribution)>> {
    let mut start = if after.is_empty() {
        tip.device.0.to_vec()
    } else {
        let mut key = after.to_vec();
        key.push(0);
        key
    };
    loop {
        let Some((key, sealed)) = tx.first_raw_bounded(
            Table::CheckpointContributions,
            &start,
            None,
            161,
            pool::MAX_BYTES,
        )?
        else {
            return Ok(None);
        };
        if key.len() < 41 {
            return Err(invalid("Permanent input key is truncated"));
        }
        if !key.starts_with(&tip.device.0) {
            return Ok(None);
        }
        let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?);
        if seq == 0 {
            return Err(invalid("Permanent input sequence is zero"));
        }
        if seq > tip.seq {
            return Ok(None);
        }
        let is_pre_base = pre_base.is_pre_base(tip.device, seq);
        let mut item = pool::open(tx, &key, &sealed)?;
        if is_pre_base {
            if item.kind == ContributionKind::SegmentDescriptors {
                if !pool_source_has_retained_records(tx, &key[..40], tip.device, seq, pre_base)?
                    && !pre_base.retain_descriptor_value(tx, item.contribution.value())?
                {
                    start = key;
                    start.push(0);
                    continue;
                }
                item.contribution =
                    pre_base.project_descriptor(tx, tip.device, seq, item.contribution)?;
            } else if !pre_base.retain_record(tx, tip.device, seq, item.kind, &item.contribution)? {
                start = key;
                start.push(0);
                continue;
            }
        }
        let bookmark = pool::logical_key(item.kind, item.contribution.key())?;
        return Ok(Some((bookmark, item)));
    }
}

/// Whether the pool holds at least one retained record contribution of this source position.
fn pool_source_has_retained_records(
    tx: &impl TxRead,
    source: &[u8],
    author: DeviceId,
    seq: u64,
    pre_base: &sources::PreBaseFilter,
) -> Result<bool> {
    let descriptor = [source, &[ContributionKind::SegmentDescriptors as u8]].concat();
    let mut start = source.to_vec();
    loop {
        let Some((key, sealed)) = tx.first_raw_bounded(
            Table::CheckpointContributions,
            &start,
            None,
            161,
            pool::MAX_BYTES,
        )?
        else {
            return Ok(false);
        };
        if !key.starts_with(source) {
            return Ok(false);
        }
        if key != descriptor {
            let item = pool::open(tx, &key, &sealed)?;
            if pre_base.retain_record(tx, author, seq, item.kind, &item.contribution)? {
                return Ok(true);
            }
        }
        start = key;
        start.push(0);
    }
}

/// Recover one exact historical shard from the logical contribution pool,
/// requiring all contributing authors to hold physical reconstructible records.
pub(in crate::core::vault::checkpoint_publication) fn reconstruct_shard(
    inner: &VaultInner,
    epoch: KeyEpoch,
    name: ObjectName,
    manifest: &Manifest,
    reference: &ShardReference,
    key: &[u8; 32],
) -> Result<Option<Vec<u8>>> {
    reconstruct_shard_with_mode(inner, epoch, name, manifest, reference, key, true)
}

/// Recover one exact historical shard from the logical contribution pool for
/// local read/bitmap reconstruction, including reconstructed authors.
pub(in crate::core::vault::checkpoint_publication) fn reconstruct_shard_for_local_read(
    inner: &VaultInner,
    epoch: KeyEpoch,
    name: ObjectName,
    manifest: &Manifest,
    reference: &ShardReference,
    key: &[u8; 32],
) -> Result<Option<Vec<u8>>> {
    reconstruct_shard_with_mode(inner, epoch, name, manifest, reference, key, false)
}

fn reconstruct_shard_with_mode(
    inner: &VaultInner,
    epoch: KeyEpoch,
    name: ObjectName,
    manifest: &Manifest,
    reference: &ShardReference,
    key: &[u8; 32],
    require_physical: bool,
) -> Result<Option<Vec<u8>>> {
    use crate::core::index::checkpoint::SHARD_MAX_BYTES;

    let tx = inner.db.read()?;
    if require_physical && !load(&tx, name)?.is_some_and(|r| r.0.phase >= INPUT_RETIRE_INTENT) {
        return Ok(None);
    }
    let epoch = read_shard_epoch(&tx, reference.name())?.unwrap_or(epoch);
    let nonce = read_shard_nonce(&tx, reference.name())?;
    let pre_base = match sources::PreBaseFilter::from_frontier(
        &tx,
        manifest.base_anchor,
        &manifest.frontier,
    ) {
        Ok(filter) => filter,
        Err(Error::Corrupted(ref message))
            if !require_physical && message == "Anchor predecessor is outside the chain" =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let kind = reference.kind();
    let (first, last) = reference.input_bounds();
    let mut inputs = Vec::new();
    let mut input_bytes = 0;
    if kind == ContributionKind::ManifestPages {
        use crate::core::index::manifest::PageSource;
        if first.len() != 32 || last.len() != 32 || first > last {
            return Ok(None);
        }
        let end = crate::core::helpers::prefix_end(last);
        let source = crate::core::storage::manifest_pages::TxPages(&tx);
        let mut pages = Vec::new();
        tx.visit_raw(Table::ManifestPages, first, Some(&end), |digest, _| {
            if digest.len() == 32 && digest <= last {
                let id: [u8; 32] = crate::core::helpers::try_bytes_into(digest)?;
                if let Some(page) = source.page(&id)? {
                    let item = Contribution::manifest_page(&page)?;
                    input_bytes += item.key().len() + item.value().len();
                    if pages.len() as u64 == reference.count() || input_bytes > SHARD_MAX_BYTES {
                        return Ok(());
                    }
                    pages.push(item);
                }
            }
            Ok(())
        })?;
        return seal_reconstructed_shard(inner, epoch, manifest, reference, key, nonce, &pages);
    }
    for &tip in &manifest.frontier {
        let Some((first_source, last_source)) = first.get(..40).zip(last.get(..40)) else {
            break;
        };
        if tip.device.0.as_slice() < &first_source[..32]
            || tip.device.0.as_slice() > &last_source[..32]
        {
            continue;
        }
        if require_physical {
            let author = saved_author(&tx, name, tip.device)?;
            if !author.physical {
                return Ok(None);
            }
        }
        // A source prefix precedes every kind at that position in the logical
        // stream. Starting there avoids reopening earlier contributions for
        // each shard. The end of the page may cut through a source position.
        let mut cursor = if tip.device.0 == first_source[..32] {
            first_source.to_vec()
        } else {
            Vec::new()
        };
        while let Some((after, item)) = next(&tx, tip, &pre_base, &cursor)? {
            cursor = after;
            let input = item.contribution;
            if &input.key()[..40] > last_source {
                break;
            }
            if item.kind != kind || input.key() < first || input.key() > last {
                continue;
            }
            input_bytes += input.key().len() + input.value().len();
            if inputs.len() as u64 == reference.count() || input_bytes > SHARD_MAX_BYTES {
                return Ok(None);
            }
            inputs.push(input);
        }
    }
    inputs.sort_unstable_by(|a, b| a.key().cmp(b.key()));
    seal_reconstructed_shard(inner, epoch, manifest, reference, key, nonce, &inputs)
}

pub(super) fn seal_reconstructed_shard(
    inner: &VaultInner,
    epoch: KeyEpoch,
    manifest: &Manifest,
    reference: &ShardReference,
    key: &[u8; 32],
    nonce: Option<[u8; 24]>,
    inputs: &[Contribution],
) -> Result<Option<Vec<u8>>> {
    use crate::core::index::checkpoint::{EpochKeys, seal_shard, seal_shard_with_nonce};

    if inputs.len() as u64 != reference.count() {
        return Ok(None);
    }
    let key_for = |e: KeyEpoch| -> Result<[u8; 32]> {
        if let Some(found) = inner.index_keys.get(&e) {
            Ok(**found)
        } else if e == epoch {
            Ok(*key)
        } else {
            Err(Error::not_found(
                "Checkpoint shard epoch key is unavailable",
            ))
        }
    };
    let keys = EpochKeys(&key_for);
    let kind = reference.kind();
    let limits = Default::default();
    let candidate = if let Some(nonce) = nonce {
        seal_shard_with_nonce(manifest.vault_id, kind, epoch, &keys, inputs, limits, nonce)
    } else {
        seal_shard(manifest.vault_id, kind, epoch, &keys, inputs, limits)
    };
    let bytes = match candidate {
        Ok(bytes) => bytes,
        Err(Error::Corrupted(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    match reference.verify_shard(manifest.vault_id, &keys, &bytes, limits) {
        Ok(_) => Ok(Some(bytes)),
        Err(Error::Corrupted(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn page(
    tx: &impl TxRead,
    name: ObjectName,
    manifest: &Manifest,
    options: CheckpointImportOptions,
    receipt: &Receipt,
    cursor: Option<&[u8]>,
    maximum_count: usize,
) -> Result<CheckpointImportInputPage> {
    let mut cursor = if let Some(bytes) = cursor {
        if bytes.len() > 512 {
            return Err(invalid("Checkpoint input continuation exceeds its bound"));
        }
        let c: pb::LocalCheckpointImportCursor = canonical(bytes)?;
        if c.revision != receipt.progress()?.revision {
            return Err(invalid("Checkpoint input continuation revision differs"));
        }
        c
    } else {
        pb::LocalCheckpointImportCursor {
            revision: receipt.progress()?.revision,
            ..Default::default()
        }
    };
    if cursor.author_index as usize > manifest.frontier.len()
        || cursor
            .after_key
            .as_ref()
            .is_some_and(|key| key.is_empty() || key.len() > 162)
    {
        return Err(invalid("Checkpoint input page cursor exceeds its cut"));
    }
    let pre_base =
        sources::PreBaseFilter::from_frontier(tx, manifest.base_anchor, &manifest.frontier)?;
    let mut inputs = Vec::new();
    let mut size = 0;
    while inputs.len() < maximum_count {
        let Some(tip) = manifest.frontier.get(cursor.author_index as usize) else {
            return Ok(CheckpointImportInputPage {
                inputs,
                continuation: None,
            });
        };
        let a = saved_author(tx, name, tip.device)?;
        let prefix = [&[u8::from(!a.physical)], tip.device.0.as_slice()].concat();
        if cursor.after_key.is_some()
            && (cursor.after_key.as_deref().unwrap_or_default().len() < 42
                || !cursor
                    .after_key
                    .as_deref()
                    .unwrap_or_default()
                    .starts_with(&prefix))
        {
            return Err(invalid("Checkpoint continuation namespace differs"));
        }
        let after = if cursor.after_key.is_none() {
            &[][..]
        } else {
            &cursor.after_key.as_deref().unwrap_or_default()[1..]
        };
        let Some((key, item)) = next(tx, *tip, &pre_base, after)? else {
            cursor.author_index += 1;
            cursor.after_key = None;
            continue;
        };
        let bytes = encode_input(&item.contribution).len();
        // An input with its full local source stamp can exceed the page budget
        // at the admission bound; such an input forms its own page.
        if !inputs.is_empty() && size + bytes > options.step_max_bytes {
            break;
        }
        size += bytes;
        inputs.push(item);
        cursor.after_key = Some([&[u8::from(!a.physical)], key.as_slice()].concat());
    }
    Ok(CheckpointImportInputPage {
        inputs,
        continuation: Some(cursor.encode_to_vec()),
    })
}

fn reconstructed_root(
    inner: &VaultInner,
    tx: &impl TxRead,
    manifest: &Manifest,
    tip: SegmentRef,
) -> Result<crate::core::index::checkpoint_manifest::AuthorRoot> {
    use crate::core::index::segment::segment_hash;
    use crate::core::storage::metadata_store::segment_key;

    let pre_base =
        sources::PreBaseFilter::from_frontier(tx, manifest.base_anchor, &manifest.frontier)?;
    let mut previous = None;
    let mut aggregate = AuthorCommitment::empty_in_domain(
        inner.vault_id,
        manifest.base_anchor,
        inner.trust_anchor.genesis_hash,
        tip.device,
    )?;
    for sequence in 1..=tip.seq {
        let position = segment_key(&tip.device, sequence);
        let bytes: Vec<u8> = match tx.get_plain(Table::Segments, &position)? {
            Some(bytes) => bytes,
            None => inner
                .archived_original_at(tx, tip.device, sequence)?
                .ok_or_else(|| invalid("Retired checkpoint is missing a signed original"))?,
        };
        let decoded = super::super::approval::source(inner, &bytes)?;
        let hash = segment_hash(&bytes);
        if decoded.device != tip.device
            || decoded.seq != sequence
            || decoded.prev != previous
            || tx.segment_hash(&tip.device, sequence)? != Some(hash)
        {
            return Err(invalid("Retired checkpoint signed author chain differs"));
        }
        previous = Some(hash);
        let source = CheckpointSource::from_verified_original(bytes, decoded);
        let keep_descriptor = pre_base.retain_descriptor(tx, &source)?;
        for item in source.contributions() {
            let mut item = item?;
            if item.kind == ContributionKind::SegmentDescriptors {
                if !keep_descriptor {
                    continue;
                }
                item.contribution =
                    pre_base.project_descriptor(tx, tip.device, sequence, item.contribution)?;
            } else if !pre_base.retain_record(
                tx,
                tip.device,
                sequence,
                item.kind,
                &item.contribution,
            )? {
                continue;
            }
            aggregate.insert(item.kind, &item.contribution)?;
        }
    }
    if previous != Some(tip.hash) {
        return Err(invalid("Retired checkpoint author tip differs"));
    }
    aggregate.author_root()
}

pub(super) fn check_finality_backing(
    inner: &VaultInner,
    tx: &impl TxRead,
    path: &std::path::Path,
    name: ObjectName,
    manifest: &Manifest,
    receipt: &Receipt,
) -> Result<()> {
    check(inner, tx, path, name, manifest, receipt, true)?;
    for tip in &manifest.frontier {
        if saved_author(tx, name, tip.device)?.physical
            && !verify::approved(inner, name, manifest, tip.device)?
        {
            return Err(Error::PermissionDenied(
                "Finality checkpoint approval was withdrawn".into(),
            ));
        }
    }
    Ok(())
}

pub(super) fn check(
    inner: &VaultInner,
    tx: &impl TxRead,
    path: &std::path::Path,
    name: ObjectName,
    manifest: &Manifest,
    receipt: &Receipt,
    data: bool,
) -> Result<()> {
    let (generation, revision) = shadow::published_admission(inner, name)?;
    if receipt.0.generation != generation
        || receipt.progress()?.revision != revision
        || receipt.0.copied_author_count as usize > manifest.frontier.len()
        || receipt.0.author_index as usize > manifest.frontier.len()
        || (receipt.0.phase >= INPUT_RETIRE_COMPARING
            && receipt.0.copied_author_count as usize != manifest.frontier.len())
        || (receipt.0.phase >= INPUT_RETIRE_INTENT
            && receipt.0.author_index as usize != manifest.frontier.len())
        || (receipt.0.phase == INPUT_RETIRE_COPYING
            && (receipt.0.author_index != 0 || receipt.0.checked_input_count != 0))
    {
        return Err(invalid("Input retirement checkpoint shape differs"));
    }
    if receipt.0.phase == INPUT_RETIRE_SYNCED {
        check_absent(path, name)?;
    }
    let prefix = [AUTHOR_PREFIX, &digest(name)?].concat();
    let mut count = 0u64;
    let end = [prefix.as_slice(), &[255; 33]].concat();
    tx.visit_raw(Table::CompactionJournal, &prefix, Some(&end), |key, _| {
        if key.starts_with(&prefix) {
            bump(&mut count)?;
        }
        Ok(())
    })?;
    if count != u64::from(receipt.0.copied_author_count) {
        return Err(invalid("Retired author receipt count differs"));
    }
    let pre_base = if data && receipt.0.phase >= INPUT_RETIRE_INTENT {
        Some(sources::PreBaseFilter::from_frontier(
            tx,
            manifest.base_anchor,
            &manifest.frontier,
        )?)
    } else {
        None
    };
    let mut checked = 0u64;
    let mut selected_count = 0u64;
    for tip in manifest
        .frontier
        .iter()
        .take(receipt.0.copied_author_count as usize)
    {
        let a = saved_author(tx, name, tip.device)?;
        check_saved(&a, manifest, *tip)?;
        selected_count = selected_count
            .checked_add(a.contribution_count)
            .ok_or_else(|| invalid("Retired selected input count overflow"))?;
        if let Some(pre_base) = pre_base.as_ref() {
            if !a.physical {
                let root = reconstructed_root(inner, tx, manifest, *tip)?;
                if root.root.as_slice() != a.root || root.contribution_count != a.contribution_count
                {
                    return Err(invalid("Retired checkpoint signed reconstruction differs"));
                }
            }
            let mut aggregate = AuthorCommitment::empty_in_domain(
                inner.vault_id,
                manifest.base_anchor,
                inner.trust_anchor.genesis_hash,
                tip.device,
            )?;
            let mut after = Vec::new();
            while let Some((key, item)) = next(tx, *tip, pre_base, &after)? {
                aggregate.insert(item.kind, &item.contribution)?;
                after = key;
                bump(&mut checked)?;
            }
            let root = aggregate.author_root()?;
            if root.root.as_slice() != a.root || root.contribution_count != a.contribution_count {
                return Err(invalid("Retired input backing aggregate differs"));
            }
        }
    }
    if receipt.0.phase >= INPUT_RETIRE_INTENT
        && (selected_count != receipt.0.checked_input_count
            || (data && checked != receipt.0.checked_input_count))
    {
        return Err(invalid("Retired input backing cardinality differs"));
    }
    Ok(())
}
