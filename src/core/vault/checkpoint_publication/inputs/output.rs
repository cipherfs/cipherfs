//! Bounded native shard emission with durable preparation/catalogue handoffs.

use super::*;
use crate::core::index::checkpoint::ShardWriter;
use std::ops::Bound::{Excluded, Unbounded};

/// Committed physical shard progress under the captured input cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointShardBuildProgress {
    /// Exact references committed to the native catalogue.
    pub shard_count: u64,
    /// Inputs covered by those references.
    pub contribution_count: u64,
    /// Immutable physical catalogue root after its final path is durable.
    pub root: Option<CatalogueReference>,
}

fn limits(p: &pb::LocalCheckpointInputOutput) -> Result<(ShardLimits, CatalogueLimits)> {
    Ok((
        ShardLimits {
            shard_max_bytes: usize::try_from(p.shard_max_bytes)
                .map_err(|_| invalid("Shard budget overflow"))?,
            ..ShardLimits::default()
        },
        CatalogueLimits {
            page_max_bytes: usize::try_from(p.catalogue_page_max_bytes)
                .map_err(|_| invalid("Catalogue budget overflow"))?,
            fanout_max_count: p.catalogue_fanout_max_count as usize,
            depth_max_count: p.catalogue_depth_max_count,
        },
    ))
}
pub(super) fn root(p: &pb::LocalCheckpointInputOutput) -> Result<Option<CatalogueReference>> {
    p.completed_root
        .as_deref()
        .map(CatalogueReference::from_canonical_bytes)
        .transpose()
}
fn progress(p: &pb::LocalCheckpointInputOutput) -> Result<CheckpointShardBuildProgress> {
    Ok(CheckpointShardBuildProgress {
        shard_count: p.shard_count,
        contribution_count: p.contribution_count,
        root: root(p)?,
    })
}
pub(super) fn load(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    crypto: &LocalCrypto,
    ctx: &[u8],
) -> Result<Option<pb::LocalCheckpointInputOutput>> {
    let Some(bytes) = read_value(table, crypto, META_DOMAIN, ctx, b"output")? else {
        return Ok(None);
    };
    if bytes.len() > 64 * 1024 {
        return Err(invalid("Checkpoint output state exceeds its bound"));
    }
    let p: pb::LocalCheckpointInputOutput = crate::core::wire::decode_message(&bytes)?;
    if p.encode_to_vec() != *bytes {
        return Err(invalid("Noncanonical checkpoint output state"));
    }
    Ok(Some(p))
}
fn save(
    db: &InputDatabase,
    inner: &VaultInner,
    ctx: &[u8],
    p: &pb::LocalCheckpointInputOutput,
) -> Result<()> {
    let main = inner.db.read()?;
    let write = db.database.begin_write().map_err(db_error)?;
    {
        let mut meta = write.open_table(META).map_err(db_error)?;
        put_value(
            &mut meta,
            main.crypto(),
            META_DOMAIN,
            ctx,
            b"output",
            &p.encode_to_vec(),
        )?;
    }
    write.commit().map_err(db_error)
}
fn next_partition(
    parts: &impl ReadableTable<&'static [u8], &'static [u8]>,
    after: Option<&[u8]>,
) -> Result<Option<Vec<u8>>> {
    let mut rows = parts
        .range((after.map_or(Unbounded, Excluded), Unbounded))
        .map_err(db_error)?;
    rows.next()
        .transpose()
        .map_err(db_error)
        .map(|v| v.map(|(key, _)| key.value().to_vec()))
}
fn partition(
    parts: &impl ReadableTable<&'static [u8], &'static [u8]>,
    crypto: &LocalCrypto,
    ctx: &[u8],
    key: &[u8],
    options: CheckpointInputBuildOptions,
) -> Result<CheckpointInputPartition> {
    let bytes = read_value(parts, crypto, PART_DOMAIN, ctx, key)?
        .ok_or_else(|| invalid("Output partition is missing"))?;
    partition_summary(key, &bytes, options)
}

// A primary catalogue may be exactly one pending append ahead after process
// exit. The scratch pending reference is durable before that append can occur.
pub(super) fn check(
    inner: &VaultInner,
    publication: CheckpointPublicationReservation,
    db: &InputDatabase,
    main: &impl TxRead,
    options: CheckpointInputBuildOptions,
) -> Result<()> {
    let ctx = context(publication);
    let read = db.database.begin_read().map_err(db_error)?;
    let meta = read.open_table(META).map_err(db_error)?;
    let Some(p) = load(&meta, main.crypto(), &ctx)? else {
        return Ok(());
    };
    let input = state(&meta, main.crypto(), &ctx)?;
    if !input.complete
        || p.contribution_count
            > input
                .contribution_count
                .saturating_add(input.manifest_page_count)
        || p.shard_count > p.contribution_count
        || (p.shard_count == 0) != p.last_shard.is_none()
        || (p.pending_final && p.pending_shard.is_none())
        || p.after_input
            .as_ref()
            .is_some_and(|v| v.is_empty() || v.len() > KEY_MAX_BYTES)
        || (p.partition.is_none()
            && (p.after_input.is_some() || p.page != 0 || p.pending_shard.is_some()))
    {
        return Err(invalid("Checkpoint output progress is inconsistent"));
    }
    let (sl, cl) = limits(&p)?;
    sl.validate()?;
    let catalogue = build::progress_in(inner, publication)?;
    // Verify captured limits without mutating the primary catalogue.
    if build::limits_in(inner, publication)? != cl {
        return Err(invalid("Output catalogue limits differ"));
    }
    let parts = read.open_table(PARTS).map_err(db_error)?;
    if let Some(pk) = &p.partition {
        let part = partition(&parts, main.crypto(), &ctx, pk, options)?;
        if (p.after_input.is_some()
            && p.after_input
                .as_ref()
                .is_some_and(|v| v < &part.first_key || v >= &part.last_key))
            || (p.page == 0) != p.after_input.is_none()
        {
            return Err(invalid("Output partition cursor is invalid"));
        }
        if let Some(bytes) = &p.pending_shard {
            let reference = ShardReference::from_canonical_bytes(bytes)?;
            if !matches!(reference.name(), ObjectName::CheckpointData { len, .. } if len <= sl.shard_max_bytes as u64)
            {
                return Err(invalid("Output shard exceeds captured limits"));
            }
            let (first, last) = reference.input_bounds();
            if reference.kind() != part.kind
                || first < part.first_key.as_slice()
                || last > part.last_key.as_slice()
                || (p.after_input.is_some() && p.after_input.as_deref().is_some_and(|v| first <= v))
                || p.pending_final != (last == part.last_key.as_slice())
            {
                return Err(invalid("Pending output shard differs from its partition"));
            }
            let prepared = main
                .get_sealed::<PreparedObject>(
                    Table::Settings,
                    &publication.prepared_key(reference.name())?,
                )?
                .ok_or_else(|| invalid("Pending output shard is not durable"))?;
            if prepared.0.kind != 1 || prepared.0.reference != *bytes {
                return Err(invalid("Pending output preparation differs"));
            }
        }
    }
    let last = p
        .last_shard
        .as_deref()
        .map(ShardReference::from_canonical_bytes)
        .transpose()?;
    let pending = p
        .pending_shard
        .as_deref()
        .map(ShardReference::from_canonical_bytes)
        .transpose()?;
    if catalogue.processed_leaf_count == p.shard_count {
        if catalogue.last_shard != last {
            return Err(invalid("Output catalogue prefix differs"));
        }
    } else if p.shard_count.checked_add(1) == Some(catalogue.processed_leaf_count) {
        if pending.is_none() || catalogue.last_shard != pending {
            return Err(invalid("Output catalogue handoff differs"));
        }
    } else {
        return Err(invalid("Output catalogue count differs"));
    }
    if let Some(r) = root(&p)? {
        if p.partition.is_some()
            || p.pending_shard.is_some()
            || p.contribution_count
                != input
                    .contribution_count
                    .saturating_add(input.manifest_page_count)
            || catalogue.root != Some(r)
        {
            return Err(invalid("Completed output root differs"));
        }
    } else if catalogue.root.is_some()
        && (p.partition.is_some()
            || p.contribution_count
                != input
                    .contribution_count
                    .saturating_add(input.manifest_page_count))
    {
        return Err(invalid("Catalogue completed before output inputs"));
    }
    Ok(())
}

impl CheckpointInputBuildSession {
    /// Emit or deliver one bounded physical shard, or complete its native directory.
    /// Captured limits cannot change across retries. Completion grants no admission.
    pub fn build_shards_step(
        &self,
        shard_limits: ShardLimits,
        catalogue_limits: CatalogueLimits,
    ) -> Result<CheckpointShardBuildProgress> {
        self.vault
            .audited(crate::core::audit::AuditOperation::SyncPublish, || {
                self.build_shards_step_body(shard_limits, catalogue_limits)
            })
    }
    fn build_shards_step_body(
        &self,
        shard_limits: ShardLimits,
        catalogue_limits: CatalogueLimits,
    ) -> Result<CheckpointShardBuildProgress> {
        shard_limits.validate()?;
        let inner = self.vault.lock_inner()?;
        require_publisher(&inner)?;
        let main = inner.db.read()?;
        let db = self.database(&main)?;
        let ctx = context(self.publication);
        let read = db.database.begin_read().map_err(db_error)?;
        let meta = read.open_table(META).map_err(db_error)?;
        let inputs = state(&meta, main.crypto(), &ctx)?;
        if !inputs.complete {
            return Err(Error::InvalidConfig(
                "Checkpoint inputs are incomplete".into(),
            ));
        }
        let parts = read.open_table(PARTS).map_err(db_error)?;
        let existing = load(&meta, main.crypto(), &ctx)?;
        let is_new = existing.is_none();
        let mut output = existing.unwrap_or(pb::LocalCheckpointInputOutput {
            shard_max_bytes: shard_limits.shard_max_bytes as u64,
            context_max_bytes: 0,
            catalogue_page_max_bytes: catalogue_limits.page_max_bytes as u64,
            catalogue_fanout_max_count: u32::try_from(catalogue_limits.fanout_max_count)
                .map_err(|_| invalid("Output catalogue fanout overflow"))?,
            catalogue_depth_max_count: catalogue_limits.depth_max_count,
            partition: next_partition(&parts, None)?,
            ..Default::default()
        });
        if limits(&output)? != (shard_limits, catalogue_limits) {
            return Err(Error::InvalidConfig(
                "Checkpoint output limits cannot change during resume".into(),
            ));
        }
        let owner = registration_key(self.publication);
        drop(meta);
        drop(main);
        if output.completed_root.is_some() {
            check(
                &inner,
                self.publication,
                &db,
                &inner.db.read()?,
                self.options,
            )?;
            return progress(&output);
        }
        build::claim_in(&inner, self.publication, catalogue_limits, &owner)?;
        // Persist identity and the first partition before emitting any data.
        if is_new {
            save(&db, &inner, &ctx, &output)?;
        }
        check(
            &inner,
            self.publication,
            &db,
            &inner.db.read()?,
            self.options,
        )?;
        if let Some(bytes) = &output.pending_shard {
            let reference = ShardReference::from_canonical_bytes(bytes)?;
            let status = build::append_in(
                &inner,
                &self.vault.path,
                self.publication,
                reference.clone(),
                Some(&owner),
            )?;
            if status.processed_leaf_count
                != output
                    .shard_count
                    .checked_add(1)
                    .ok_or_else(|| invalid("Output shard count overflow"))?
                || status.last_shard != Some(reference.clone())
            {
                return Err(invalid("Checkpoint output append advanced unexpectedly"));
            }
            exit_at("after-catalogue-append");
            output.shard_count = status.processed_leaf_count;
            output.contribution_count = output
                .contribution_count
                .checked_add(reference.count())
                .ok_or_else(|| invalid("Output input total overflow"))?;
            output.after_input = Some(reference.input_bounds().1.to_vec());
            output.page = output
                .page
                .checked_add(1)
                .ok_or_else(|| invalid("Output page overflow"))?;
            output.last_shard = Some(bytes.clone());
            output.pending_shard = None;
            if output.pending_final {
                output.partition = next_partition(&parts, output.partition.as_deref())?;
                output.after_input = None;
                output.page = 0;
                output.pending_final = false;
            }
            save(&db, &inner, &ctx, &output)?;
            return progress(&output);
        }
        let Some(pk) = &output.partition else {
            let status = build::progress_in(&inner, self.publication)?;
            if output.contribution_count
                != inputs
                    .contribution_count
                    .saturating_add(inputs.manifest_page_count)
                || output.shard_count != status.processed_leaf_count
            {
                return Err(invalid("Output does not cover every captured input"));
            }
            let r = build::finish_in(&inner, &self.vault.path, self.publication, Some(&owner))?;
            exit_at("after-catalogue-root");
            output.completed_root = Some(r.canonical_bytes()?);
            save(&db, &inner, &ctx, &output)?;
            return progress(&output);
        };
        let main = inner.db.read()?;
        let part = partition(&parts, main.crypto(), &ctx, pk, self.options)?;
        inner
            .index_keys
            .get(&self.publication.epoch)
            .ok_or_else(|| invalid("Output key is unavailable"))?;
        let mut writer = ShardWriter::new(
            inner.vault_id,
            part.kind,
            self.publication.epoch,
            &inner.index_keys,
            shard_limits,
        )?;
        let data = read.open_table(DATA).map_err(db_error)?;
        let lower = [
            pk.as_slice(),
            output.after_input.as_deref().unwrap_or_default(),
        ]
        .concat();
        let mut shard = None;
        for row in data
            .range((Excluded(lower.as_slice()), Unbounded))
            .map_err(db_error)?
        {
            let (input_key, sealed) = row.map_err(db_error)?;
            if !input_key.value().starts_with(pk) {
                break;
            }
            let (_, input) = decode_input(
                input_key.value(),
                sealed.value(),
                main.crypto(),
                &ctx,
                self.options,
            )?;
            let emitted = writer.push(input)?;
            if let Some(page) = emitted.into_iter().next() {
                shard = Some(page);
                break;
            }
        }
        let shard = match shard {
            Some(s) => s,
            None => writer
                .finish()?
                .ok_or_else(|| invalid("Output partition unexpectedly empty"))?,
        };
        let reference = ShardReference::from_shard(
            inner.vault_id,
            shard.kind,
            &inner.index_keys,
            &shard.bytes,
            shard_limits,
        )?;
        output.pending_final = reference.input_bounds().1 == part.last_key;
        output.pending_shard = Some(reference.canonical_bytes()?);
        drop(main);
        prepare_data(
            &inner,
            &self.vault.path,
            self.publication,
            &CheckpointDataPreparation::Shard {
                base_anchor: self.cut.base_anchor,
                reference: Box::new(reference),
                limits: shard_limits,
            },
            &shard.bytes,
        )?;
        exit_at("after-shard-preparation");
        save(&db, &inner, &ctx, &output)?;
        exit_at("after-pending-shard");
        progress(&output)
    }
}

fn exit_at(phase: &str) {
    #[cfg(test)]
    if std::env::var("CIPHERFS_CHECKPOINT_OUTPUT_EXIT_PHASE").as_deref() == Ok(phase) {
        std::process::exit(71);
    }
    #[cfg(not(test))]
    let _ = phase;
}
