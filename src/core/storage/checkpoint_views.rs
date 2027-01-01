//! Bounded obsolete shared projection rows; original/local/physical roots survive.
use super::local_value_pages as pages;
use super::metadata_store::{ReadTx, Table, TxRead, WriteTx, db_error};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;
mod page_set;

pub(in crate::core) const KEY: &[u8] = b"checkpoint-view-clear/v1";
pub(in crate::core) const MAX_BYTES: usize = 16 * 1024;
const CONTROL_BYTES: usize = 32 * 1024;
pub(in crate::core) const TABLES: [Table; 19] = [
    Table::Entries,
    Table::Namespace,
    Table::Dirs,
    Table::Versions,
    Table::VersionIndex,
    Table::DirectoryPaths,
    Table::Trash,
    Table::Members,
    Table::SyncPositions,
    Table::SegVersions,
    Table::Retirements,
    Table::RetireDue,
    Table::RetireTargets,
    Table::RetireWork,
    Table::RetireEvaluation,
    Table::RetirementCancels,
    Table::RetirementRejected,
    Table::RetiredVersions,
    Table::ContentMarks,
];
fn invalid(s: &str) -> Error {
    Error::Corrupted(s.into())
}
fn bump(n: &mut u64) -> Result<()> {
    *n = n
        .checked_add(1)
        .ok_or_else(|| invalid("Shared projection clear count overflow"))?;
    Ok(())
}
fn layout() -> [u8; 32] {
    let mut hash =
        blake3::Hasher::new_derive_key(crate::core::format::labels::LOCAL_CHECKPOINT_SHADOW_LAYOUT);
    hash.update(b"checkpoint view clear registry/v1\0");
    for table in TABLES {
        hash.update(&(table.name().len() as u32).to_be_bytes());
        hash.update(table.name().as_bytes());
    }
    *hash.finalize().as_bytes()
}
pub(in crate::core) struct Progress(pub(in crate::core) pb::LocalCheckpointViewClear);
impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        let index = p.table_index as usize;
        if p.layout_hash != layout()
            || index > TABLES.len()
            || p.source_row_counts.len() != TABLES.len()
            || p.cleared_row_counts.len() != TABLES.len()
            || p.after_key.as_ref().is_some_and(|k| k.len() > 4096)
            || p.pending_key.as_ref().is_some_and(|k| k.len() > 4096)
            || p.pending_key.is_some() != p.pending.is_some()
            || (index == TABLES.len() && (p.after_key.is_some() || p.pending_key.is_some()))
            || p.after_key
                .as_ref()
                .zip(p.pending_key.as_ref())
                .is_some_and(|(a, b)| a >= b)
        {
            return Err(invalid("Invalid shared projection clearing cursor"));
        }
        let mut total = 0u64;
        for (i, (&source, &cleared)) in p
            .source_row_counts
            .iter()
            .zip(&p.cleared_row_counts)
            .enumerate()
        {
            if cleared > source || (i < index && cleared != source) || (i > index && cleared != 0) {
                return Err(invalid("Shared projection clearing coverage differs"));
            }
            total = total
                .checked_add(cleared)
                .ok_or_else(|| invalid("Shared projection clear count overflow"))?;
        }
        if total != p.cleared_row_count {
            return Err(invalid("Shared projection row total differs"));
        }
        if let Some(cursor) = &p.pending {
            pages::validate_delete_cursor(cursor)?;
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid(
                "Shared projection clear progress exceeds its bound",
            ));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid(
                "Shared projection clear progress exceeds its bound",
            ));
        }
        let p = Self(crate::core::wire::decode_message(bytes)?);
        if p.encode_wire()? != bytes {
            return Err(invalid("Noncanonical shared projection clear progress"));
        }
        Ok(p)
    }
}
impl Progress {
    pub(in crate::core) fn fresh(tx: &WriteTx<'_>) -> Result<Self> {
        Ok(Self(pb::LocalCheckpointViewClear {
            layout_hash: layout().to_vec(),
            source_row_counts: TABLES
                .iter()
                .map(|t| tx.row_count(*t))
                .collect::<Result<_>>()?,
            cleared_row_counts: vec![0; TABLES.len()],
            ..Default::default()
        }))
    }
    pub(in crate::core) fn complete(&self) -> bool {
        self.0.table_index as usize == TABLES.len()
    }
    pub(in crate::core) fn row_cleared(&self, table: Table, key: &[u8]) -> bool {
        let Some(index) = TABLES.iter().position(|t| *t == table) else {
            return false;
        };
        index < self.0.table_index as usize
            || (index == self.0.table_index as usize
                && self
                    .0
                    .after_key
                    .as_deref()
                    .is_some_and(|after| key <= after))
    }
}
/// Caller persists this cursor with outer shadow progress in the same writer.
pub(in crate::core) fn step(
    tx: &WriteTx<'_>,
    p: &mut Progress,
    count: usize,
    byte_limit: usize,
) -> Result<()> {
    p.encode_wire()?;
    if !(1..=4096).contains(&count) || byte_limit < 64 * 1024 {
        return Err(invalid("Invalid shared projection clear bounds"));
    }
    let maximum = byte_limit - CONTROL_BYTES;
    let mut remaining = maximum;
    for _ in 0..count {
        if p.complete() {
            break;
        }
        let index = p.0.table_index as usize;
        let table = TABLES[index];
        if p.0.pending_key.is_none() {
            let opened = tx
                .coordinated_transaction()?
                .open_table(table.definition())
                .map_err(db_error)?;
            let first = opened.first().map_err(db_error)?;
            let Some((key, _)) = first else {
                if p.0.cleared_row_counts[index] != p.0.source_row_counts[index] {
                    return Err(invalid(
                        "Shared projection row disappeared outside the clear cursor",
                    ));
                }
                p.0.table_index += 1;
                p.0.after_key = None;
                continue;
            };
            if key.value().len() > 4096
                || p.0
                    .after_key
                    .as_deref()
                    .is_some_and(|after| key.value() <= after)
            {
                return Err(invalid("Shared projection clear key regressed"));
            }
            p.0.pending_key = Some(key.value().to_vec());
            p.0.pending = Some(Default::default());
        }
        let key =
            p.0.pending_key
                .as_ref()
                .ok_or_else(|| invalid("Missing projection clear key"))?;
        let result = pages::delete_one(
            tx,
            table,
            key,
            p.0.pending
                .as_mut()
                .ok_or_else(|| invalid("Missing projection deletion cursor"))?,
            &mut remaining,
            maximum,
        )?;
        let Some(result) = result else {
            break;
        };
        if result.page_removed {
            bump(&mut p.0.cleared_page_count)?;
        }
        if result.root_removed {
            bump(&mut p.0.cleared_row_count)?;
            bump(&mut p.0.cleared_row_counts[index])?;
            p.0.after_key = p.0.pending_key.take();
            p.0.pending = None;
        }
    }
    p.encode_wire()?;
    Ok(())
}
#[cfg(test)]
pub(in crate::core) fn check(tx: &ReadTx<'_>, p: &Progress) -> Result<()> {
    check_with_members(tx, p, None)
}
pub(in crate::core) fn check_with_members(
    tx: &ReadTx<'_>,
    p: &Progress,
    members: Option<&super::checkpoint_members::Progress>,
) -> Result<()> {
    p.encode_wire()?;
    if members.is_some() && !p.complete() {
        return Err(invalid(
            "Member projection precedes completed projection clearing",
        ));
    }
    for (i, table) in TABLES.iter().enumerate() {
        let expected = if *table == Table::Members {
            members.map(|m| m.0.installed_member_count)
        } else {
            None
        }
        .unwrap_or(p.0.source_row_counts[i] - p.0.cleared_row_counts[i]);
        if tx.row_count(*table)? != expected {
            return Err(invalid("Shared projection clear native count differs"));
        }
    }
    if let Some(key) = &p.0.pending_key {
        if tx
            .get_raw_prefix(TABLES[p.0.table_index as usize], key, 1)?
            .is_none()
        {
            return Err(invalid("Pending shared projection root is missing"));
        }
    }
    Ok(())
}

/// The frozen primary, rather than a temporary incomplete view, supplies page ownership.
pub(in crate::core) fn check_data_with_members(
    primary: &ReadTx<'_>,
    target: &ReadTx<'_>,
    p: &Progress,
    members: Option<&super::checkpoint_members::Progress>,
) -> Result<()> {
    check_with_members(target, p, members)?;
    // The caller independently checks every restored member's complete plaintext.
    // Recreated page identities may equal deleted identities when content is equal.
    let mut expected_pages = page_set::Builder::new()?;
    let mut restored_page_count = 0u64;
    if members.is_some() {
        target.visit_raw(Table::Members, &[], None, |key, value| {
            for page in pages::deletion_page_keys(target, Table::Members, key, value)? {
                expected_pages.insert(&page, 1)?;
                bump(&mut restored_page_count)?;
            }
            Ok(())
        })?;
    }
    let source_pages = primary
        .native()
        .open_table(Table::LocalValuePages.definition())
        .map_err(db_error)?;
    let target_pages = target
        .native()
        .open_table(Table::LocalValuePages.definition())
        .map_err(db_error)?;
    // Merge adds authenticated original pages before projection clearing.
    // Existing baseline page frames must still remain byte-identical; only
    // exact new page identities reachable from this independently checked
    // optional union may extend the frozen page inventory.
    let mut merged_page_count = 0u64;
    if target.table_exists(Table::CheckpointMergedOriginals)? {
        target.visit_raw(Table::CheckpointMergedOriginals, &[], None, |key, value| {
            pages::read_bounded(
                target,
                Table::CheckpointMergedOriginals,
                key,
                value,
                super::checkpoint_merge::ORIGINAL_MAX_BYTES,
            )?;
            for page in
                pages::deletion_page_keys(target, Table::CheckpointMergedOriginals, key, value)?
            {
                if source_pages
                    .get(page.as_slice())
                    .map_err(db_error)?
                    .is_none()
                {
                    expected_pages.insert(&page, 2)?;
                    bump(&mut merged_page_count)?;
                }
            }
            Ok(())
        })?;
    }
    let expected_pages = expected_pages.finish()?;
    let mut removed_pages = 0u64;
    for (index, table) in TABLES.iter().enumerate() {
        let source = primary
            .native()
            .open_table(table.definition())
            .map_err(db_error)?;
        let destination = target
            .native()
            .open_table(table.definition())
            .map_err(db_error)?;
        if source.len().map_err(db_error)? != p.0.source_row_counts[index] {
            return Err(invalid("Frozen projection source count changed"));
        }
        let mut removed = 0u64;
        for entry in source.iter().map_err(db_error)? {
            let (key, value) = entry.map_err(db_error)?;
            let key = key.value();
            let cleared = p.row_cleared(*table, key);
            let copy = destination.get(key).map_err(db_error)?;
            if cleared {
                removed += 1;
                if copy.is_some() && !(*table == Table::Members && members.is_some()) {
                    return Err(invalid("Cleared projection root remains present"));
                }
            } else if copy
                .as_ref()
                .is_none_or(|copy| *table != Table::VersionIndex && copy.value() != value.value())
            {
                return Err(invalid(
                    "Uncleared projection root differs from the frozen source",
                ));
            }
            let pending =
                index == p.0.table_index as usize && p.0.pending_key.as_deref() == Some(key);
            let cursor = if pending { p.0.pending.as_ref() } else { None };
            let keys = pages::deletion_page_keys(primary, *table, key, value.value())?;
            if let Some(c) = cursor.filter(|c| !c.source_fingerprint.is_empty()) {
                if c.page_count != keys.len() as u64
                    || c.source_fingerprint
                        != pages::source_fingerprint(primary, *table, key, value.value())
                {
                    return Err(invalid(
                        "Pending projection page ownership differs from the frozen source",
                    ));
                }
            }
            for (ordinal, page_key) in keys.iter().enumerate() {
                let source = source_pages
                    .get(page_key.as_slice())
                    .map_err(db_error)?
                    .ok_or_else(|| invalid("Frozen projection page is missing"))?;
                let target = target_pages.get(page_key.as_slice()).map_err(db_error)?;
                let deleted = cleared || cursor.is_some_and(|c| (ordinal as u64) < c.next_page);
                if deleted {
                    removed_pages += 1;
                    if target.is_some() && expected_pages.kind(page_key)? != Some(1) {
                        return Err(invalid("Cleared projection page remains present"));
                    }
                } else if target.as_ref().is_none_or(|p| p.value() != source.value()) {
                    return Err(invalid("Uncleared projection page differs"));
                }
            }
        }
        if removed != p.0.cleared_row_counts[index] {
            return Err(invalid("Projection deleted-prefix coverage differs"));
        }
    }
    if removed_pages != p.0.cleared_page_count
        || source_pages
            .len()
            .map_err(db_error)?
            .checked_sub(removed_pages)
            .and_then(|n| n.checked_add(restored_page_count))
            .and_then(|n| n.checked_add(merged_page_count))
            != Some(target_pages.len().map_err(db_error)?)
    {
        return Err(invalid("Projection page deletion coverage differs"));
    }
    // No page outside the exact restored/merged sets may be introduced or changed.
    for entry in target_pages.iter().map_err(db_error)? {
        let (key, value) = entry.map_err(db_error)?;
        let page = crate::core::helpers::try_bytes_into::<68>(key.value())?;
        if expected_pages.kind(&page)?.is_some() {
            continue;
        }
        if source_pages
            .get(key.value())
            .map_err(db_error)?
            .is_none_or(|source| source.value() != value.value())
        {
            return Err(invalid(
                "Projection clear changed an unrelated/local metadata page",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_projection_clear_accounts_exact_new_merged_pages_and_rejects_unowned_pages()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut primary = super::super::MetadataStore::create(root.path().join("primary.redb"))?;
        primary.unlock(&[17; 32], false)?;
        let mut target = super::super::MetadataStore::create(root.path().join("target.redb"))?;
        target.unlock(&[17; 32], false)?;
        let tx = primary.write()?;
        tx.put_sealed(Table::Entries, &[7; 16], &vec![9u8; 2 * 1024 * 1024 + 33])?;
        tx.put_sealed(Table::Settings, b"unrelated", &vec![17u8; 1024 * 1024 + 17])?;
        tx.commit()?;
        let source = primary.read()?;
        let unrelated = pages::deletion_page_keys(
            &source,
            Table::Settings,
            b"unrelated",
            &source.get_raw(Table::Settings, b"unrelated")?.unwrap(),
        )?;
        assert_eq!(unrelated.len(), 2);
        let tx = target.write()?;
        for table in Table::ALL {
            source.visit_raw(table, &[], None, |key, value| {
                tx.insert_raw(table, key, value)
            })?;
        }
        super::super::checkpoint_merge::initialize(&tx)?;
        pages::write(
            &tx,
            Table::CheckpointMergedOriginals,
            &[8; 44],
            &vec![11; 1024 * 1024 + 17],
        )?;
        let mut p = Progress::fresh(&tx)?;
        tx.commit()?;
        check_data_with_members(&source, &target.read()?, &p, None)?;
        for round in 0..128 {
            let tx = target.write()?;
            step(&tx, &mut p, 1, 40 * 1024 * 1024)?;
            tx.commit()?;
            check_data_with_members(&source, &target.read()?, &p, None)?;
            if p.complete() {
                break;
            }
            assert!(round < 127);
        }
        assert!(p.complete());
        assert_eq!(p.0.cleared_page_count, 3);
        assert_eq!(target.read()?.row_count(Table::LocalValuePages)?, 4);
        let tx = target.write()?;
        let extra = [99; 68];
        let sealed = tx
            .crypto()
            .seal(Table::LocalValuePages.name(), &extra, b"unowned")?;
        tx.insert_raw(Table::LocalValuePages, &extra, &sealed)?;
        tx.commit()?;
        assert!(check_data_with_members(&source, &target.read()?, &p, None).is_err());
        let tx = target.write()?;
        tx.delete_raw(Table::LocalValuePages, &unrelated[0])?;
        tx.commit()?;
        assert_eq!(target.read()?.row_count(Table::LocalValuePages)?, 4);
        assert!(check_data_with_members(&source, &target.read()?, &p, None).is_err());
        let tx = target.write()?;
        tx.delete_raw(Table::LocalValuePages, &extra)?;
        tx.insert_raw(
            Table::LocalValuePages,
            &unrelated[0],
            &source
                .get_raw(Table::LocalValuePages, &unrelated[0])?
                .unwrap(),
        )?;
        tx.commit()?;
        check_data_with_members(&source, &target.read()?, &p, None)?;
        Ok(())
    }
    #[test]
    fn shared_projection_clear_preserves_present_empty_key_cursor_across_transactions() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let mut db = super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
        db.unlock(&[11; 32], false)?;
        let tx = db.write()?;
        tx.put_plain(Table::ContentMarks, b"", &vec![1u8])?;
        tx.put_plain(Table::ContentMarks, b"next", &vec![2u8])?;
        let mut p = Progress::fresh(&tx)?;
        tx.commit()?;
        let mut empty = false;
        for round in 0..128 {
            let before = p.0.cleared_row_count + p.0.cleared_page_count;
            let tx = db.write()?;
            step(&tx, &mut p, 1, 64 * 1024)?;
            p = Progress::decode_wire(&p.encode_wire()?)?;
            assert!(p.0.cleared_row_count + p.0.cleared_page_count - before <= 1);
            tx.commit()?;
            check(&db.read()?, &p)?;
            if p.0.cleared_row_count == 1 {
                assert_eq!(p.0.after_key.as_deref(), Some(&[][..]));
                assert!(db.read()?.get_raw(Table::ContentMarks, b"")?.is_none());
                assert!(db.read()?.get_raw(Table::ContentMarks, b"next")?.is_some());
                empty = true;
            }
            if p.complete() {
                assert!(empty);
                assert_eq!(p.0.cleared_row_count, 2);
                return Ok(());
            }
            assert!(round < 127);
        }
        unreachable!()
    }
    #[test]
    fn shared_projection_clear_keeps_same_key_same_content_unrelated_pages() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut db = super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
        db.unlock(&[17; 32], false)?;
        let key = [7; 16];
        let body = vec![9u8; 2 * 1024 * 1024 + 33];
        let tx = db.write()?;
        tx.put_sealed(Table::Settings, &key, &body)?;
        tx.put_sealed(Table::Entries, &key, &body)?;
        let keep = pages::deletion_page_keys(
            &tx,
            Table::Settings,
            &key,
            &tx.get_raw(Table::Settings, &key)?.unwrap(),
        )?;
        assert_eq!(keep.len(), 3);
        let expected = keep
            .iter()
            .map(|key| Ok((*key, tx.get_raw(Table::LocalValuePages, key)?.unwrap())))
            .collect::<Result<Vec<_>>>()?;
        let mut p = Progress::fresh(&tx)?;
        tx.commit()?;
        let mut partial = false;
        for round in 0..128 {
            let previous = p.0.cleared_row_count + p.0.cleared_page_count;
            let tx = db.write()?;
            step(&tx, &mut p, 1, 40 * 1024 * 1024)?;
            p = Progress::decode_wire(&p.encode_wire()?)?;
            tx.commit()?;
            assert!(p.0.cleared_row_count + p.0.cleared_page_count - previous <= 1);
            if p.0.cleared_page_count > 0 && p.0.cleared_row_count == 0 {
                assert!(
                    db.read()?
                        .get_raw_prefix(Table::Entries, &key, 8)?
                        .is_some()
                );
                partial = true;
            }
            for (key, value) in &expected {
                assert_eq!(
                    db.read()?.get_raw(Table::LocalValuePages, key)?.as_ref(),
                    Some(value)
                );
            }
            if p.complete() {
                assert!(partial);
                assert_eq!(p.0.cleared_page_count, 3);
                assert_eq!(p.0.cleared_row_count, 1);
                assert_eq!(db.read()?.row_count(Table::LocalValuePages)?, 3);
                assert_eq!(
                    db.read()?.get_sealed::<Vec<u8>>(Table::Settings, &key)?,
                    Some(body)
                );
                return Ok(());
            }
            assert!(round < 127);
        }
        unreachable!()
    }
    #[test]
    fn shared_projection_clear_bounds_two_maximum_keys_and_a_pending_page() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut db = super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
        db.unlock(&[23; 32], false)?;
        let first = vec![0; 4096];
        let second = vec![1; 4096];
        let tx = db.write()?;
        tx.put_sealed(Table::Entries, &first, &vec![1u8])?;
        tx.put_sealed(Table::Entries, &second, &vec![2u8; 128 * 1024])?;
        let mut p = Progress::fresh(&tx)?;
        tx.commit()?;
        let mut both = false;
        for round in 0..128 {
            let tx = db.write()?;
            step(&tx, &mut p, 1, 40 * 1024 * 1024)?;
            let encoded = p.encode_wire()?;
            if p.0.pending_key.is_some() && p.0.after_key.is_some() {
                assert!(encoded.len() > 8192);
                both = true;
            }
            assert!(encoded.len() <= MAX_BYTES);
            p = Progress::decode_wire(&encoded)?;
            tx.commit()?;
            if p.complete() {
                assert!(both);
                assert_eq!(p.0.cleared_row_count, 2);
                return Ok(());
            }
            assert!(round < 127);
        }
        unreachable!()
    }
}
