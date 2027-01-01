//! Release downloaded publisher shards once admitted inputs reproduce the ciphertext.
use super::*;
use crate::core::index::checkpoint::SHARD_MAX_BYTES;
use std::path::Path;

fn publisher_shard(manifest: &Manifest, reference: &ShardReference) -> bool {
    let (first, last) = reference.input_bounds();
    first.starts_with(&manifest.publisher.0) && last.starts_with(&manifest.publisher.0)
}

fn reconstruct(
    inner: &VaultInner,
    tx: &impl TxRead,
    write: &redb::WriteTransaction,
    epoch: KeyEpoch,
    name: ObjectName,
    manifest: &Manifest,
    reference: &ShardReference,
    key: &[u8; 32],
) -> Result<Option<Vec<u8>>> {
    let kind = reference.kind();
    let (first, last) = reference.input_bounds();
    let start = input_key(0, kind, first)?;
    let end = input_key(0, kind, last)?;
    let table = write.open_table(DATA).map_err(db_error)?;
    let mut inputs = Vec::new();
    let mut bytes = 0;
    for row in table
        .range(start.as_slice()..=end.as_slice())
        .map_err(db_error)?
    {
        let (row_key, _) = row.map_err(db_error)?;
        let row_key = row_key.value();
        if row_key.get(41) != Some(&(kind as u8)) {
            continue;
        }
        let raw = get(&table, tx.crypto(), name, DATA, row_key)?
            .ok_or_else(|| invalid("Checkpoint reconstruction input is missing"))?;
        let input = decode_input(row_key, &raw)?.contribution;
        if input.key() < first || input.key() > last {
            continue;
        }
        bytes += input.key().len() + input.value().len();
        if bytes > SHARD_MAX_BYTES || inputs.len() as u64 == reference.count() {
            return Ok(None);
        }
        inputs.push(input);
    }
    let epoch = read_shard_epoch(tx, reference.name())?.unwrap_or(epoch);
    let nonce = read_shard_nonce(tx, reference.name())?;
    retire::seal_reconstructed_shard(inner, epoch, manifest, reference, key, nonce, &inputs)
}

pub(super) fn reconstruct_from_verified_scratch(
    inner: &VaultInner,
    path: &Path,
    epoch: KeyEpoch,
    name: ObjectName,
    manifest: &Manifest,
    reference: &ShardReference,
    key: &[u8; 32],
) -> Result<Option<Vec<u8>>> {
    if !publisher_shard(manifest, reference) {
        return Ok(None);
    }
    let row = match registration(inner, name) {
        Ok(row) if row.0.ready => row,
        Ok(_) | Err(Error::NotFound(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let tx = inner.db.read()?;
    if retire::load(&tx, name)?.is_some_and(|receipt| receipt.0.phase >= INPUT_RETIRE_INTENT) {
        // The active pool is the exact replacement once scratch deletion is authorized.
        return Ok(None);
    }
    let options =
        CheckpointImportOptions::decode(required(row.0.options.as_ref(), "import options")?)?;
    let scratch = Scratch::open(path, name, options, false)?;
    let write = scratch.db.begin_write().map_err(db_error)?;
    let p = checked_state(&scratch, &write, tx.crypto(), name, &row)?;
    // Physical publisher rows survive rechecking a withdrawn approval for another author.
    if p.phase < IMPORT_RECONSTRUCTING {
        return Ok(None);
    }
    reconstruct(inner, &tx, &write, epoch, name, manifest, reference, key)
}

impl Vault {
    pub(crate) fn reclaim_verified_bootstrap_shards(&self, name: ObjectName) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        if retire::load(&tx, name)?.is_some() {
            return Ok(());
        }
        let row = registration(&inner, name)?;
        let manifest = claim(&inner, name, &row)?;
        let options =
            CheckpointImportOptions::decode(required(row.0.options.as_ref(), "import options")?)?;
        let scratch = Scratch::open(&self.path, name, options, false)?;
        let write = scratch.db.begin_write().map_err(db_error)?;
        let p = checked_state(&scratch, &write, tx.crypto(), name, &row)?;
        verify::shape(&write, tx.crypto(), name, &manifest, &p)?;
        if p.phase != IMPORT_VERIFIED {
            return Ok(());
        }
        let mut walker = CatalogueWalker::new(
            manifest.vault_id,
            manifest.catalog_root.clone(),
            Default::default(),
        )?;
        while let Some(reference) = walker.next(
            &mut |object| super::super::bootstrap::read(&self.path, *object),
            &inner.index_keys,
        )? {
            if !publisher_shard(&manifest, &reference) {
                continue;
            }
            let object = reference.name();
            let Some(cached) = super::super::bootstrap::read(&self.path, object)? else {
                continue;
            };
            let epoch = crate::core::format::page_frame::peek_header(&cached)?.key_epoch;
            let key = inner
                .index_keys
                .get(&epoch)
                .map(|key| **key)
                .ok_or_else(|| Error::not_found("Checkpoint shard epoch unavailable"))?;
            if reconstruct(
                &inner, &tx, &write, epoch, name, &manifest, &reference, &key,
            )?
            .as_deref()
                == Some(cached.as_slice())
            {
                exit_at("before-early-bootstrap-shard-unlink");
                super::super::bootstrap::remove(&self.path, object)?;
                exit_at("after-early-bootstrap-shard-unlink");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_bootstrap_reclaims_exact_shards_before_root_switch() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = Vault::create(root.path().join("source"), "pw")?;
        let pending = crate::core::vault::PendingDevice::new("early shard test")?;
        let enrollment = source.enroll_device(&pending.request()?)?;
        let path = root.path().join("receiver");
        let vault = pending.complete(&path, "pw", &enrollment, Default::default())?;
        source.write_file("checkpoint", b"approved source")?;
        let (publication, prepared) =
            crate::core::vault::checkpoint_publication::attestation::tests::prepare(&source)?;
        let name = prepared.name();
        vault.receive_checkpoint_authority_proof(
            &source.checkpoint_authority_proof()?,
            Default::default(),
        )?;
        vault.start_checkpoint_import(name, prepared.bytes(), Default::default())?;
        for round in 0..4096 {
            if vault
                .checkpoint_import_step(
                    name,
                    &mut |object| {
                        source
                            .prepared_checkpoint_data(publication, *object)
                            .map(Some)
                    },
                    &mut |_, _| Err(invalid("Publisher input unexpectedly requires an original")),
                )?
                .verified
            {
                break;
            }
            assert!(round < 4095);
        }
        vault.start_checkpoint_shadow(name, Default::default())?;
        vault.close()?;
        for phase in [
            "before-early-bootstrap-shard-unlink",
            "after-early-bootstrap-shard-unlink",
        ] {
            let status = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "core::vault::checkpoint_publication::importer::shadow::tests::checkpoint_shadow_process_exit_child",
                    "--nocapture",
                ])
                .env("CIPHERFS_TEST_SHADOW_PATH", &path)
                .env("CIPHERFS_TEST_SHADOW_NAME", name.to_string())
                .env("CIPHERFS_CHECKPOINT_IMPORT_EXIT_PHASE", phase)
                .status()?;
            assert_eq!(status.code(), Some(71), "{phase}");
        }
        let vault = Vault::open(&path, "pw")?;
        assert!(!vault.checkpoint_shadow_progress(name)?.published);
        assert!(vault.checkpoint_import_progress(name)?.verified);
        vault.reclaim_verified_bootstrap_shards(name)?;
        vault.reclaim_verified_bootstrap_shards(name)?;
        let inner = vault.lock_inner()?;
        let manifest = claim(&inner, name, &registration(&inner, name)?)?;
        let mut walker = CatalogueWalker::new(
            manifest.vault_id,
            manifest.catalog_root.clone(),
            Default::default(),
        )?;
        let mut count = 0;
        while let Some(reference) = walker.next(
            &mut |object| super::super::super::bootstrap::read(&path, *object),
            &inner.index_keys,
        )? {
            assert!(!super::super::super::bootstrap::has(
                &path,
                reference.name()
            )?);
            let expected = source.prepared_checkpoint_data(publication, reference.name())?;
            let epoch = crate::core::format::page_frame::peek_header(&expected)?.key_epoch;
            let key = inner
                .index_keys
                .get(&epoch)
                .map(|key| **key)
                .ok_or_else(|| invalid("Fixture checkpoint key missing"))?;
            assert_eq!(
                reconstruct_from_verified_scratch(
                    &inner, &path, epoch, name, &manifest, &reference, &key
                )?,
                Some(expected),
            );
            count += 1;
        }
        assert!(count > 0);
        Ok(())
    }
}
