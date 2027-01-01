//! Streaming local export journal/receipt checks; no remote availability claim.
use super::*;

fn owner(
    inner: &VaultInner,
    tx: &impl TxRead,
    key: &[u8],
    prefix: &[u8],
    suffix_bytes: usize,
) -> Result<(CheckpointPublicationReservation, StoreId)> {
    let p = publication_for_row(inner, tx, key, prefix, 16 + suffix_bytes)?;
    let at = prefix.len() + 40;
    Ok((
        p,
        StoreId(crate::core::helpers::try_bytes_into(&key[at..at + 16])?),
    ))
}
fn prepared(
    inner: &VaultInner,
    tx: &impl TxRead,
    path: &std::path::Path,
    p: CheckpointPublicationReservation,
    claim: &crate::core::index::checkpoint_manifest::Manifest,
    object: ObjectName,
) -> Result<()> {
    let Some(row) = tx.get_sealed::<PreparedObject>(Table::Settings, &p.prepared_key(object)?)?
    else {
        return prepared_archive_page(inner, path, claim, object).map(drop);
    };
    if row.object()? != object {
        return Err(invalid("Export preparation identity differs"));
    }
    Ok(())
}

pub(in crate::core::vault::checkpoint_publication) fn check(
    inner: &VaultInner,
    tx: &impl TxRead,
    path: &std::path::Path,
) -> Result<()> {
    tx.visit_raw(
        Table::Settings,
        JOB_PREFIX,
        Some(&crate::core::helpers::prefix_end(JOB_PREFIX)),
        |row, _| {
            let (p, store) = owner(inner, tx, row, JOB_PREFIX, 0)?;
            let job = load(inner, tx, p, store)?;
            let claim = opened(inner, path, p)?;
            let cursor = job.cursor()?;
            if claim.name != name(&job.0.manifest_object_name)?
                || cursor.root != claim.manifest.catalog_root.canonical_bytes()?
                || limits(&cursor)? != build::limits_in(inner, p)?
            {
                return Err(invalid(
                    "Export cursor differs from its original manifest/layout",
                ));
            }
            let mut fetch =
                |object: &ObjectName| prepared_data(inner, tx, path, p, *object).map(Some);
            let walker = CatalogueWalker::resume(
                inner.vault_id,
                claim.manifest.catalog_root.clone(),
                limits(&cursor)?,
                &job.0.catalogue_cursor,
                &mut fetch,
                &inner.index_keys,
            )?;
            if walker.processed_leaf_count()
                > job.0.next_delivery_sequence - 1
                    + u64::from(!job.0.pending_object_names.is_empty())
            {
                return Err(invalid(
                    "Export cursor is ahead of its receipt/delivery prefix",
                ));
            }
            for (index, text) in job.0.pending_object_names.iter().enumerate() {
                let object = name(text)?;
                if matches!(object, ObjectName::CheckpointData { .. }) {
                    prepared(inner, tx, path, p, &claim.manifest, object)?;
                }
                if confirmed(tx, p, store, object, job.0.next_delivery_sequence)?
                    != (index < job.0.pending_index as usize)
                {
                    return Err(invalid(
                        "Export pending index differs from its positive receipts",
                    ));
                }
            }
            let prefix = key(RECEIPT_PREFIX, p, store);
            let end = inputs::prefix_end(&prefix)?;
            let mut sequence = 1u64;
            let mut bytes = 0u64;
            let mut last = None;
            tx.visit_raw(Table::Settings, &prefix, Some(&end), |row, sealed| {
                if row.len() != prefix.len() + 8 || row[prefix.len()..] != sequence.to_be_bytes() {
                    return Err(invalid("Export positive receipt sequence has a gap"));
                }
                let receipt: Receipt = tx.open_sealed(Table::Settings, row, sealed)?;
                if !confirmed(tx, p, store, receipt.0, job.0.next_delivery_sequence)? {
                    return Err(invalid("Export ordered receipt has no exact point index"));
                }
                match receipt.0 {
                    ObjectName::CheckpointData { .. } => {
                        prepared(inner, tx, path, p, &claim.manifest, receipt.0)?
                    }
                    ObjectName::Checkpoint { .. }
                        if job.0.complete
                            && receipt.0 == claim.name
                            && sequence.checked_add(1) == Some(job.0.next_delivery_sequence) =>
                    {
                        ()
                    }
                    _ => {
                        return Err(invalid(
                            "Export manifest receipt is not the exact final delivery",
                        ));
                    }
                }
                bytes = bytes
                    .checked_add(object_len(receipt.0)?)
                    .ok_or_else(|| invalid("Export byte count overflow"))?;
                sequence = sequence
                    .checked_add(1)
                    .ok_or_else(|| invalid("Export sequence overflow"))?;
                last = Some(receipt.0.to_string());
                Ok(())
            })?;
            if sequence != job.0.next_delivery_sequence
                || bytes != job.0.confirmed_bytes
                || last != job.0.last_acknowledged_object_name
            {
                return Err(invalid(
                    "Export progress differs from its exact ordered receipts",
                ));
            }
            let prefix = key(CONFIRM_PREFIX, p, store);
            let end = inputs::prefix_end(&prefix)?;
            let mut confirmations = 0u64;
            tx.visit_raw(Table::Settings, &prefix, Some(&end), |row, sealed| {
                if row.len() != prefix.len() + 41 {
                    return Err(invalid("Export confirmation key shape differs"));
                }
                let confirmation: Confirmation = tx.open_sealed(Table::Settings, row, sealed)?;
                let receipt = tx
                    .get_sealed::<Receipt>(Table::Settings, &receipt_key(p, store, confirmation.0))?
                    .ok_or_else(|| invalid("Export confirmation lost its ordered receipt"))?;
                if confirmation.0 >= job.0.next_delivery_sequence
                    || confirmation_key(p, store, receipt.0)? != row
                {
                    return Err(invalid("Export confirmation index differs"));
                }
                confirmations = confirmations
                    .checked_add(1)
                    .ok_or_else(|| invalid("Export confirmation count overflow"))?;
                Ok(())
            })?;
            if confirmations != sequence - 1 {
                return Err(invalid("Export receipt indexes differ in cardinality"));
            }
            Ok(())
        },
    )?;
    // Catch orphan receipt/index families without collecting job identities.
    for (prefix, end, suffix_bytes) in [
        (
            RECEIPT_PREFIX,
            crate::core::helpers::prefix_end(RECEIPT_PREFIX),
            8,
        ),
        (
            CONFIRM_PREFIX,
            crate::core::helpers::prefix_end(CONFIRM_PREFIX),
            41,
        ),
    ] {
        tx.visit_raw(Table::Settings, prefix, Some(&end), |row, _| {
            let (p, store) = owner(inner, tx, row, prefix, suffix_bytes)?;
            load(inner, tx, p, store)?;
            Ok(())
        })?;
    }
    Ok(())
}
