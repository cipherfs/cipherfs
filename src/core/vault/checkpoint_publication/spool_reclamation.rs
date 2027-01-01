//! Durable proofs for discarding exactly reproducible publication objects.

use super::*;
use crate::core::index::checkpoint_catalogue::CatalogueWalker;
use crate::core::index::checkpoint_manifest::Manifest;
use crate::core::owner::private::FileIdentity;
use crate::core::storage::metadata_store::WriteTx;
use std::path::Path;

const PENDING_PREFIX: &[u8] = b"checkpoint-spool-reclamation/v1/";

fn pending_key(name: ObjectName) -> Vec<u8> {
    [PENDING_PREFIX, name.to_string().as_bytes()].concat()
}

pub(super) fn schedule(tx: &WriteTx<'_>, name: ObjectName) -> Result<()> {
    tx.put_sealed(
        Table::CompactionJournal,
        &pending_key(name),
        &name.to_string(),
    )
}

pub(super) fn finish(inner: &VaultInner, path: &Path, name: ObjectName) -> Result<()> {
    let key = pending_key(name);
    let pending: Option<String> =
        inner
            .db
            .read()?
            .get_sealed_bounded(Table::CompactionJournal, &key, 512)?;
    let Some(pending) = pending else {
        return Ok(());
    };
    if pending != name.to_string() {
        return Err(Error::Corrupted(
            "Checkpoint spool reclamation key differs".into(),
        ));
    }
    reclaim(inner, path, name)?;
    let tx = inner.db.write()?;
    tx.remove_raw(Table::CompactionJournal, &key)?;
    tx.commit()
}

pub(super) fn resume(inner: &VaultInner, path: &Path) -> Result<()> {
    let tx = inner.db.read()?;
    let mut pending = Vec::new();
    tx.visit_raw(
        Table::CompactionJournal,
        PENDING_PREFIX,
        Some(&crate::core::helpers::prefix_end(PENDING_PREFIX)),
        |key, sealed| {
            let text: String = tx.open_sealed(Table::CompactionJournal, key, sealed)?;
            let name = ObjectName::parse_checked(&text)?;
            if key != pending_key(name) {
                return Err(Error::Corrupted(
                    "Checkpoint spool reclamation key differs".into(),
                ));
            }
            pending.push(name);
            Ok(())
        },
    )?;
    drop(tx);
    for name in pending {
        finish(inner, path, name)?;
    }
    Ok(())
}

pub(super) fn proof_key(p: CheckpointPublicationReservation, object: ObjectName) -> Vec<u8> {
    format!(
        "checkpoint-spool-proof/v1/{}/{}/{object}",
        hex::encode(p.publisher.0),
        p.sequence
    )
    .into_bytes()
}

pub(super) fn missing(error: &Error) -> bool {
    matches!(error, Error::Io(error) if error.kind() == std::io::ErrorKind::NotFound)
}

pub(super) fn remove(directory: &PrivateDirectory, filename: &str) -> Result<()> {
    match directory.open_file(filename, false) {
        Ok(file) => {
            directory.verify_file(filename, FileIdentity::of(&file)?)?;
            drop(file);
            directory.remove(filename)?;
        }
        Err(error) if missing(&error) => {}
        Err(error) => return Err(error),
    }
    directory.sync()
}

fn reconstruct(
    inner: &VaultInner,
    epoch: KeyEpoch,
    name: ObjectName,
    manifest: &Manifest,
    reference: &ShardReference,
) -> Result<Option<Vec<u8>>> {
    let key = inner.index_keys.get(&epoch).ok_or_else(|| {
        Error::not_found(format!(
            "Checkpoint spool object {} requires its index epoch key",
            reference.name()
        ))
    })?;
    importer::retire::reconstruct_shard(inner, epoch, name, manifest, reference, key)
}

pub(super) fn read_prepared(
    inner: &VaultInner,
    tx: &impl TxRead,
    path: &Path,
    p: CheckpointPublicationReservation,
    row: &PreparedObject,
    object: ObjectName,
) -> Result<Vec<u8>> {
    match spool(path, p, false).and_then(|directory| read_file(&directory, object)) {
        Ok(bytes) => return Ok(bytes),
        Err(error) if missing(&error) => {}
        Err(error) => return Err(error),
    }
    let proof: Option<String> =
        tx.get_sealed_bounded(Table::Settings, &proof_key(p, object), 512)?;
    let (
        Some(proof),
        CheckpointDataPreparation::Shard {
            reference,
            base_anchor,
            ..
        },
    ) = (proof, row.preparation()?)
    else {
        return Err(Error::not_found(format!(
            "Checkpoint spool object {object} requires its prepared ciphertext"
        )));
    };
    let opened = manifest::ready_claim(inner, tx, p).map_err(|error| match error {
        Error::NotFound(_) => Error::not_found(format!(
            "Checkpoint spool object {object} requires its ready manifest intent"
        )),
        _ => error,
    })?;
    if proof != opened.name.to_string()
        || opened.manifest.base_anchor != base_anchor
        || reference.name() != object
    {
        return Err(Error::Corrupted(format!(
            "Checkpoint spool proof differs for {object}"
        )));
    }
    reconstruct(inner, p.epoch, opened.name, &opened.manifest, &reference)?.ok_or_else(|| {
        Error::Corrupted(format!(
            "Checkpoint spool object {object} cannot be reproduced from the retired admission, historical contribution pool and shard nonce"
        ))
    })
}

fn reclaim(inner: &VaultInner, path: &Path, name: ObjectName) -> Result<()> {
    let ObjectName::Checkpoint {
        publisher,
        publication_seq,
        ..
    } = name
    else {
        return Err(Error::Corrupted(
            "Expected a checkpoint publication name".into(),
        ));
    };
    if publisher != inner.device_id {
        return Ok(());
    }
    let p = match reservation(inner, publication_seq) {
        Ok(p) => p,
        Err(Error::NotFound(_)) => return Ok(()),
        Err(error) => return Err(error),
    };
    let claim = match manifest::ready_claim(inner, &inner.db.read()?, p) {
        Ok(opened) if opened.name == name => opened.manifest,
        Ok(_) | Err(Error::NotFound(_)) => return Ok(()),
        Err(error) => return Err(error),
    };
    let directory = spool(path, p, false)?;
    let manifest_name = name.to_string();
    let mut walker = CatalogueWalker::new(
        inner.vault_id,
        claim.catalog_root.clone(),
        build::limits_in(inner, p)?,
    )?;
    while let Some(reference) = walker.next(
        &mut |object| read_file(&directory, *object).map(Some),
        &inner.index_keys,
    )? {
        let object = reference.name();
        let tx = inner.db.read()?;
        let Some(row) =
            tx.get_sealed::<PreparedObject>(Table::Settings, &p.prepared_key(object)?)?
        else {
            continue;
        };
        if row.0
            != (CheckpointDataPreparation::Shard {
                base_anchor: claim.base_anchor,
                reference: Box::new(reference.clone()),
                limits: Default::default(),
            })
            .row()?
            .0
        {
            return Err(Error::Corrupted(format!(
                "Checkpoint catalogue differs from spool preparation for {object}"
            )));
        }
        let marker = proof_key(p, object);
        let proof: Option<String> = tx.get_sealed_bounded(Table::Settings, &marker, 512)?;
        drop(tx);
        if proof.as_ref().is_some_and(|proof| *proof != manifest_name) {
            return Err(Error::Corrupted(format!(
                "Checkpoint spool proof differs for {object}"
            )));
        }
        let (filename, _) = spool_name(object)?;
        match read_file(&directory, object) {
            Ok(original) => {
                let bytes = match reconstruct(inner, p.epoch, name, &claim, &reference) {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) | Err(Error::NotFound(_)) => continue,
                    Err(error) => return Err(error),
                };
                if original != bytes || !object.matches_payload(&bytes) {
                    continue;
                }
                if proof.is_none() {
                    let tx = inner.db.write()?;
                    tx.put_sealed(Table::Settings, &marker, &manifest_name)?;
                    tx.commit()?;
                }
                importer::exit_at("after-spool-shard-proof");
                remove(&directory, &filename)?;
                importer::exit_at("after-spool-shard-unlink");
            }
            Err(error) if missing(&error) && proof.is_some() => directory.sync()?,
            Err(error) => return Err(error),
        }
    }
    manifest::reclaim_file(inner, path, p, name)
}
