//! Individual retained parent edges and point-scoped retirement protections.
use super::entry_store;
use super::metadata_store::{StoredVersion, Table, TxRead, WriteTx};
use crate::core::index::{DeviceId, VersionId};
use crate::core::wire::metadata_generated as pb;
use crate::core::{Error, Result};
use std::collections::BTreeSet;

pub(in crate::core) mod counting;

const CHILD_EDGE_PAGE_ENTRY_COUNT: usize = 512;

fn key(parent: &VersionId, child: &VersionId) -> [u8; 64] {
    let mut key = [0; 64];
    key[..32].copy_from_slice(&parent.0);
    key[32..].copy_from_slice(&child.0);
    key
}

fn end(parent: &VersionId) -> Vec<u8> {
    let mut end = parent.0.to_vec();
    end.extend_from_slice(&[0xff; 33]);
    end
}

fn child_id(parent: &VersionId, key: &[u8]) -> Result<VersionId> {
    if key.len() != 64 || key[..32] != parent.0 {
        return Err(Error::Corrupted("Invalid retained child edge".into()));
    }
    Ok(VersionId(crate::core::helpers::try_bytes_into(&key[32..])?))
}

/// A parent may first arrive after a child with an unknown parent. Rebuild its
/// count from those already retained, sealed edges when creating its location.
pub(super) fn count(tx: &impl TxRead, parent: &VersionId) -> Result<u64> {
    let mut count = 0u64;
    tx.visit_sealed::<u64>(
        Table::VersionChildren,
        &parent.0,
        Some(&end(parent)),
        |key, _ordinal| {
            child_id(parent, key)?;
            count = count
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Child count overflow".into()))?;
            Ok(())
        },
    )?;
    Ok(count)
}

type Addition = (
    [u8; 64],
    VersionId,
    Option<crate::core::wire::metadata_generated::LocalVersionLocation>,
    u64,
);
pub(super) struct Plan(Vec<Addition>);

fn prepare_parent(
    tx: &WriteTx<'_>,
    id: &VersionId,
    parent: &VersionId,
    ordinal: u64,
) -> Result<Option<Addition>> {
    if parent == id {
        return Err(Error::Corrupted("Self parent is not permitted".into()));
    }
    let key = key(parent, id);
    if let Some(known) = tx.get_sealed::<u64>(Table::VersionChildren, &key)? {
        if known != ordinal {
            return Err(Error::Corrupted("Retained parent ordinal changed".into()));
        }
        return Ok(None);
    }
    let mut row = entry_store::location(tx, parent)?;
    if let Some(row) = &mut row {
        row.children_count = row
            .children_count
            .checked_add(1)
            .ok_or_else(|| Error::Corrupted("Child count overflow".into()))?;
    }
    Ok(Some((key, *parent, row, ordinal)))
}

pub(super) fn retain_parent(
    tx: &WriteTx<'_>,
    id: &VersionId,
    parent: &VersionId,
    ordinal: u64,
) -> Result<()> {
    let additions = prepare_parent(tx, id, parent, ordinal)?
        .into_iter()
        .collect();
    apply(tx, Plan(additions))
}

pub(super) fn prepare(tx: &WriteTx<'_>, version: &StoredVersion) -> Result<Plan> {
    let mut additions = Vec::new();
    let mut seen = BTreeSet::new();
    for (ordinal, parent) in version.record.parents.iter().enumerate() {
        if !seen.insert(*parent) {
            return Err(Error::Corrupted("Duplicate original parent".into()));
        }
        if let Some(addition) = prepare_parent(tx, &version.record.id, parent, ordinal as u64)? {
            additions.push(addition);
        }
    }
    Ok(Plan(additions))
}

/// All increments were validated before the original input or any index changed.
pub(super) fn apply(tx: &WriteTx<'_>, Plan(additions): Plan) -> Result<()> {
    for (key, parent, row, ordinal) in additions {
        tx.put_sealed(Table::VersionChildren, &key, &ordinal)?;
        if let Some(row) = row {
            tx.put_sealed(Table::VersionIndex, &parent.0, &row)?;
        }
    }
    Ok(())
}

pub(super) fn remove_parents(tx: &WriteTx<'_>, version: &StoredVersion) -> Result<()> {
    for (ordinal, parent) in version.record.parents.iter().enumerate() {
        require_parent(tx, &version.record.id, parent, ordinal as u64)?;
        if let Some(mut row) = entry_store::location(tx, parent)? {
            row.children_count = row
                .children_count
                .checked_sub(1)
                .ok_or_else(|| Error::Corrupted("Child count underflow".into()))?;
            tx.put_sealed(Table::VersionIndex, &parent.0, &row)?;
        }
        tx.remove_raw(Table::VersionChildren, &key(parent, &version.record.id))?;
    }
    Ok(())
}

pub(super) fn require(tx: &(impl TxRead + ?Sized), version: &StoredVersion) -> Result<()> {
    for (ordinal, parent) in version.record.parents.iter().enumerate() {
        require_parent(tx, &version.record.id, parent, ordinal as u64)?;
    }
    Ok(())
}

pub(super) fn require_parent(
    tx: &(impl TxRead + ?Sized),
    id: &VersionId,
    parent: &VersionId,
    ordinal: u64,
) -> Result<()> {
    if tx.get_sealed::<u64>(Table::VersionChildren, &key(parent, id))? != Some(ordinal)
        || parent == id
    {
        return Err(Error::Corrupted(
            "Retained parent edge or ordinal disagrees".into(),
        ));
    }
    Ok(())
}

/// Only the target file and its individual retained child edges are relevant.
/// Inactive originals keep edges for replay but cannot protect unpublished work.
pub(in crate::core) fn is_protected(
    tx: &impl TxRead,
    own: DeviceId,
    id: &VersionId,
) -> Result<bool> {
    let row = entry_store::location(tx, id)?;
    if let Some(row) = row.as_ref().filter(|row| row.active) {
        let version = entry_store::read_input(tx, id, row, false)?;
        if tx
            .file_state(&version.record.file)?
            .is_some_and(|file| file.current == *id || file.heads.contains(id))
            || super::unpublished::protects(tx, own, id, row.unpublished_source_count)?
        {
            return Ok(true);
        }
    }
    let mut observed = 0u64;
    let mut protected = false;
    let mut start = id.0.to_vec();
    loop {
        // Release the cursor before validating a child input: validation also
        // reads this table, and a redb write transaction permits only one handle.
        let page = tx.range_raw(
            Table::VersionChildren,
            &start,
            Some(&end(id)),
            CHILD_EDGE_PAGE_ENTRY_COUNT,
        )?;
        if page.is_empty() {
            break;
        }
        for (key, sealed) in &page {
            let ordinal = tx.open_sealed::<u64>(Table::VersionChildren, key, sealed)?;
            let child = child_id(id, key)?;
            let child_row = entry_store::location(tx, &child)?
                .ok_or_else(|| Error::Corrupted("Child edge has no retained input".into()))?;
            let version = entry_store::read_input(tx, &child, &child_row, true)?;
            if usize::try_from(ordinal)
                .ok()
                .and_then(|ordinal| version.record.parents.get(ordinal))
                != Some(id)
            {
                return Err(Error::Corrupted(
                    "Child edge disagrees with original parents".into(),
                ));
            }
            observed = observed
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Child count overflow".into()))?;
            if child_row.active
                && super::unpublished::protects(
                    tx,
                    own,
                    &child,
                    child_row.unpublished_source_count,
                )?
            {
                protected = true;
            }
        }
        start = page
            .last()
            .ok_or_else(|| Error::Corrupted("Missing child page end".into()))?
            .0
            .clone();
        start.push(0);
        if page.len() < CHILD_EDGE_PAGE_ENTRY_COUNT {
            break;
        }
    }
    if row.is_some_and(|row| row.children_count != observed) {
        return Err(Error::Corrupted(
            "Retained child edges are incomplete".into(),
        ));
    }
    Ok(protected)
}

pub(super) fn validate_protection(value: &pb::LocalRetirementProtection) -> Result<()> {
    if !(1..=3).contains(&value.phase)
        || value
            .children_count
            .is_some_and(|n| value.processed_child_count > n)
        || (value.processed_child_count == 0) != value.last_child.is_empty()
        || (!value.last_child.is_empty() && value.last_child.len() != 32)
        || (!value.current_child.is_empty() && value.current_child.len() != 32)
        || (value.phase == 1
            && (value.unpublished_scan.is_none()
                || !value.current_child.is_empty()
                || value.child_input_scan.is_some()
                || value.child_original.is_some()
                || value.processed_child_count != 0
                || value.protected))
        || (value.phase == 2
            && ((value.current_child.is_empty() != value.child_input_scan.is_none())
                || (value.current_child.is_empty() != value.child_original.is_none())))
        || (value.phase == 2 && value.current_child.is_empty() && value.unpublished_scan.is_some())
        || (value.phase == 3
            && (!value.current_child.is_empty()
                || value.unpublished_scan.is_some()
                || value.child_input_scan.is_some()
                || value.child_original.is_some()))
        || (!value.current_child.is_empty()
            && (value
                .children_count
                .is_some_and(|n| value.processed_child_count >= n)
                || (!value.last_child.is_empty() && value.current_child <= value.last_child)))
        || (value.phase == 3
            && !value.protected
            && value
                .children_count
                .is_some_and(|n| value.processed_child_count != n))
        || (value.phase == 2
            && value.child_input_scan.as_ref().is_some_and(|scan| {
                value
                    .child_original
                    .as_ref()
                    .is_some_and(|original| original.phase == super::child_input::CHILD_COMPLETE)
                    != value.unpublished_scan.is_some()
                    || (value.unpublished_scan.is_some() && !scan.complete)
            }))
    {
        return Err(Error::Corrupted(
            "Invalid retirement protection cursor".into(),
        ));
    }
    if let Some(original) = &value.child_original {
        super::child_input::validate(original)?;
    }
    if let Some(scan) = &value.unpublished_scan {
        super::unpublished::validate_scan(scan)?;
    }
    Ok(())
}

#[cfg(test)]
fn start_protection(tx: &impl TxRead, id: &VersionId) -> Result<pb::LocalRetirementProtection> {
    let row = entry_store::location(tx, id)?;
    let protected = if let Some(row) = row.as_ref().filter(|r| r.active) {
        let version = entry_store::read_input_identity(tx, id, row, false)?;
        tx.file_state(&version.record.file)?
            .is_some_and(|f| f.current == *id || f.heads.contains(id))
    } else {
        false
    };
    Ok(start_protection_for_input(row.as_ref(), protected))
}

/// Current/head protection is supplied only after complete original validation.
pub(super) fn start_protection_for_input(
    row: Option<&pb::LocalVersionLocation>,
    current_protected: bool,
) -> pb::LocalRetirementProtection {
    let mut value = pb::LocalRetirementProtection {
        phase: 2,
        children_count: row.map(|r| r.children_count),
        ..Default::default()
    };
    if let Some(row) = row.filter(|r| r.active) {
        if current_protected {
            value.phase = 3;
            value.protected = true;
        } else {
            value.phase = 1;
            value.unpublished_scan = Some(pb::LocalRetirementUnpublishedScan {
                source_count: row.unpublished_source_count,
                ..Default::default()
            });
        }
    }
    value
}

/// Children and their original own sources share the caller's row budget.
fn finish_child(
    tx: &impl TxRead,
    own: DeviceId,
    id: &VersionId,
    value: &mut pb::LocalRetirementProtection,
    remaining: &mut usize,
    input_remaining: &mut usize,
    bytes: &mut super::local_value_pages::ByteBudget,
) -> Result<bool> {
    let child = VersionId(crate::core::helpers::try_bytes_into(&value.current_child)?);
    let ordinal = tx
        .get_sealed::<u64>(Table::VersionChildren, &key(id, &child))?
        .ok_or_else(|| Error::Corrupted("Retirement current child edge is missing".into()))?;
    let (row, fence) = entry_store::location_with_fence(tx, &child)?
        .ok_or_else(|| Error::Corrupted("Child edge has no retained input".into()))?;
    let scan = value
        .child_input_scan
        .as_mut()
        .ok_or_else(|| Error::Corrupted("Missing child input cursor".into()))?;
    let original = value
        .child_original
        .get_or_insert_with(super::child_input::fresh);
    if !super::child_input::advance(
        tx,
        &child,
        id,
        ordinal,
        &row,
        &fence,
        original,
        scan,
        input_remaining,
        bytes,
    )? {
        return Ok(false);
    }
    if row.active {
        let scan =
            value
                .unpublished_scan
                .get_or_insert_with(|| pb::LocalRetirementUnpublishedScan {
                    source_count: row.unpublished_source_count,
                    ..Default::default()
                });
        if scan.source_count != row.unpublished_source_count {
            return Err(Error::Corrupted(
                "Retirement child protection sources changed".into(),
            ));
        }
        if !super::unpublished::advance_protection_bounded(
            tx,
            own,
            &child,
            scan,
            remaining,
            input_remaining,
            bytes,
        )? {
            return Ok(false);
        }
        value.protected |= scan.processed_source_count > 0;
    } else if value.unpublished_scan.is_some() {
        return Err(Error::Corrupted("Retirement child activity changed".into()));
    }
    value.last_child = std::mem::take(&mut value.current_child);
    value.unpublished_scan = None;
    value.child_input_scan = None;
    value.child_original = None;
    value.processed_child_count = value
        .processed_child_count
        .checked_add(1)
        .ok_or_else(|| Error::Corrupted("Child count overflow".into()))?;
    if value
        .children_count
        .is_some_and(|n| value.processed_child_count > n)
    {
        return Err(Error::Corrupted(
            "Retained child edges are incomplete".into(),
        ));
    }
    Ok(true)
}

#[cfg(test)]
fn advance_protection(
    tx: &impl TxRead,
    own: DeviceId,
    id: &VersionId,
    value: &mut pb::LocalRetirementProtection,
    remaining: &mut usize,
    input_remaining: &mut usize,
) -> Result<bool> {
    advance_protection_bounded(
        tx,
        own,
        id,
        value,
        remaining,
        input_remaining,
        &mut Default::default(),
    )
}

pub(super) fn advance_protection_bounded(
    tx: &impl TxRead,
    own: DeviceId,
    id: &VersionId,
    value: &mut pb::LocalRetirementProtection,
    remaining: &mut usize,
    input_remaining: &mut usize,
    bytes: &mut super::local_value_pages::ByteBudget,
) -> Result<bool> {
    validate_protection(value)?;
    let row = entry_store::location(tx, id)?;
    if value.children_count != row.as_ref().map(|r| r.children_count) {
        return Err(Error::Corrupted(
            "Retirement protection child sources changed".into(),
        ));
    }
    if value.phase == 3 {
        return Ok(true);
    }
    if value.phase == 1 {
        let scan = value
            .unpublished_scan
            .as_mut()
            .ok_or_else(|| Error::Corrupted("Missing target protection cursor".into()))?;
        if row
            .as_ref()
            .is_none_or(|r| !r.active || r.unpublished_source_count != scan.source_count)
        {
            return Err(Error::Corrupted(
                "Retirement own protection sources changed".into(),
            ));
        }
        if !super::unpublished::advance_protection_bounded(
            tx,
            own,
            id,
            scan,
            remaining,
            input_remaining,
            bytes,
        )? {
            return Ok(false);
        }
        let protected = scan.processed_source_count > 0;
        value.unpublished_scan = None;
        if protected {
            value.protected = true;
            value.phase = 3;
            return Ok(true);
        }
        value.phase = 2;
    }
    if !value.last_child.is_empty() {
        let child = VersionId(crate::core::helpers::try_bytes_into(&value.last_child)?);
        if tx
            .get_sealed::<u64>(Table::VersionChildren, &key(id, &child))?
            .is_none()
        {
            return Err(Error::Corrupted(
                "Retirement protection cursor child is missing".into(),
            ));
        }
    }
    loop {
        if !value.current_child.is_empty()
            && !finish_child(tx, own, id, value, remaining, input_remaining, bytes)?
        {
            return Ok(false);
        }
        let mut start = id.0.to_vec();
        if !value.last_child.is_empty() {
            start.extend_from_slice(&value.last_child);
            start.push(0);
        }
        if value.children_count == Some(value.processed_child_count) {
            if !tx
                .range_raw(Table::VersionChildren, &start, Some(&end(id)), 1)?
                .is_empty()
            {
                return Err(Error::Corrupted(
                    "Retained child edges are incomplete".into(),
                ));
            }
            value.phase = 3;
            return Ok(true);
        }
        if *remaining == 0 {
            return Ok(false);
        }
        let limit = CHILD_EDGE_PAGE_ENTRY_COUNT.min(*remaining);
        let page = tx.range_raw(Table::VersionChildren, &start, Some(&end(id)), limit)?;
        *remaining -= page.len();
        for (key, sealed) in &page {
            tx.open_sealed::<u64>(Table::VersionChildren, key, sealed)?;
            let child = child_id(id, key)?;
            value.current_child = child.0.to_vec();
            value.child_input_scan = Some(Default::default());
            value.child_original = Some(super::child_input::fresh());
            if !finish_child(tx, own, id, value, remaining, input_remaining, bytes)? {
                return Ok(false);
            }
        }
        if page.len() < limit {
            if value
                .children_count
                .is_some_and(|n| n != value.processed_child_count)
            {
                return Err(Error::Corrupted(
                    "Retained child edges are incomplete".into(),
                ));
            }
            value.phase = 3;
            return Ok(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::{FileId, IndexRecord, KeyEpoch, VersionBody, VersionRecord};
    use crate::core::storage::metadata_store::MetadataStore;

    // Storage fixtures retain canonical original bodies. Shared admission is
    // exercised separately by the real signed vault regressions.
    fn input(seq: u64, parents: Vec<VersionId>) -> Result<StoredVersion> {
        let record = VersionRecord::new(
            FileId([4; 16]),
            parents,
            format!("versions/{seq}"),
            VersionBody::FileTombstone,
        )?;
        let device = crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id();
        let original_record_body =
            crate::core::index::encode_record_body(&IndexRecord::Version(record.clone()), device)?;
        Ok(StoredVersion {
            record,
            device,
            seq,
            ordinal: 0,
            epoch: KeyEpoch([0; 32]),
            time_ms: 1,
            original_record_body,
        })
    }

    fn unpublished_source(tx: &WriteTx<'_>, version: &StoredVersion) -> Result<()> {
        let segment = crate::core::index::Segment {
            causality: Default::default(),
            format: crate::core::wire::LOCAL_MAX_FORMAT,
            vault_id: crate::core::index::VaultId([9; 16]),
            device: version.device,
            seq: version.seq,
            prev: None,
            batch: None,
            epoch: version.epoch,
            time_ms: version.time_ms,
            records: vec![IndexRecord::Version(version.record.clone())],
            record_commits: Vec::new(),
            record_bodies: vec![version.original_record_body.clone()],
        };
        tx.put_plain(Table::Unpublished, &version.seq.to_be_bytes(), &())?;
        tx.put_plain(
            Table::SegVersions,
            &crate::core::storage::metadata_store::segment_key(&version.device, version.seq),
            &vec![version.record.id],
        )?;
        super::super::unpublished::record_segment(tx, version.device, &segment)?;
        super::super::unpublished::activate(tx, version.device, version.seq)
    }

    #[test]
    #[cfg(feature = "work-metrics")]
    fn late_parent_count_has_bounded_work_before_retention() -> Result<()> {
        const NAME: &str = "core::storage::version_children::tests::late_parent_count_has_bounded_work_before_retention";
        if std::env::var("CIPHERFS_LATE_PARENT_COUNT_CHILD").as_deref() != Ok(NAME) {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_LATE_PARENT_COUNT_CHILD", NAME)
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
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("count.redb"))?;
        store.unlock(&[7; 32], false)?;
        let parent = input(1, vec![])?;
        let tx = store.write()?;
        for seq in 2..=1026 {
            tx.put_version(&input(seq, vec![parent.record.id])?)?;
        }
        tx.commit()?;
        let mut position =
            crate::core::storage::metadata_store::segment_key(&parent.device, parent.seq).to_vec();
        position.extend_from_slice(&parent.ordinal.to_be_bytes());
        let mut cursor = counting::fresh(parent.record.id, position)?;
        let mut reopened = false;
        let mut rolled_back = false;
        for pass in 0..2048 {
            let before = cursor.clone();
            assert!(entry_store::location(&store.read()?, &parent.record.id)?.is_none());
            let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
            let tx = store.write()?;
            counting::advance(&tx, &mut cursor, 1025)?;
            if pass == 17 {
                drop(tx);
                cursor = before;
                rolled_back = true;
            } else {
                tx.put_sealed(Table::Settings, b"late-parent-test", &cursor)?;
                tx.commit()?;
            }
            let work = measure.finish();
            assert!(work.metadata_scan_row_read_count <= 1, "{work:?}");
            assert!(work.metadata_value_read_bytes <= 128, "{work:?}");
            assert!(work.metadata_decrypted_bytes <= 128, "{work:?}");
            if pass == 33 {
                drop(store);
                store = MetadataStore::open(directory.path().join("count.redb"))?;
                store.unlock(&[7; 32], false)?;
                let saved = store
                    .read()?
                    .get_sealed_bounded::<counting::Count>(
                        Table::Settings,
                        b"late-parent-test",
                        counting::MAX_BYTES + 128,
                    )?
                    .unwrap();
                assert_eq!(saved.0, cursor.0);
                cursor = saved;
                reopened = true;
            }
            if cursor.0.complete {
                break;
            }
            assert!(pass < 2047);
        }
        assert!(reopened && rolled_back && cursor.0.complete);
        assert_eq!(cursor.0.processed_child_count, 1025);
        let measure = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let tx = store.write()?;
        let mut retained = entry_store::retention::fresh(&tx, &parent, false, Some(&cursor))?;
        while retained.0.phase != super::entry_store::retention::RETAIN_READY {
            entry_store::retention::advance(&tx, &parent, &mut retained, 1025)?;
        }
        entry_store::retention::finish(&tx, parent.clone(), &retained)?;
        tx.put_version(&parent)?;
        assert_eq!(
            entry_store::location(&tx, &parent.record.id)?
                .unwrap()
                .children_count,
            1025
        );
        tx.commit()?;
        assert_eq!(measure.finish().metadata_scan_row_read_count, 0);
        assert_eq!(count(&store.read()?, &parent.record.id)?, 1025);
        Ok(())
    }

    #[test]
    fn late_parent_counts_all_pages_and_inactive_children_do_not_protect() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("children.redb"))?;
        store.unlock(&[7; 32], false)?;
        let parent = input(1, vec![])?;
        let tx = store.write()?;
        let mut last = parent.clone();
        for seq in 2..=514 {
            last = input(seq, vec![parent.record.id])?;
            tx.put_version(&last)?;
        }
        tx.put_version(&parent)?;
        tx.put_version(&last)?; // Duplicate retention cannot add another edge/count.
        let parent_row = entry_store::location(&tx, &parent.record.id)?
            .ok_or_else(|| Error::Corrupted("Fixture parent is missing".into()))?;
        assert_eq!(parent_row.children_count, 513);
        unpublished_source(&tx, &last)?;
        assert!(is_protected(&tx, parent.device, &parent.record.id)?);
        let mut child_row = entry_store::location(&tx, &last.record.id)?
            .ok_or_else(|| Error::Corrupted("Fixture child is missing".into()))?;
        child_row.active = false;
        tx.put_sealed(Table::VersionIndex, &last.record.id.0, &child_row)?;
        assert!(!is_protected(&tx, parent.device, &parent.record.id)?);
        child_row.active = true;
        tx.put_sealed(Table::VersionIndex, &last.record.id.0, &child_row)?;
        assert!(is_protected(&tx, parent.device, &parent.record.id)?);
        tx.remove_raw(
            Table::VersionChildren,
            &key(&parent.record.id, &last.record.id),
        )?;
        assert!(is_protected(&tx, parent.device, &parent.record.id).is_err());
        Ok(())
    }

    #[test]
    fn forged_edges_and_overflow_fail_before_changing_original_inputs() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("children.redb"))?;
        store.unlock(&[8; 32], false)?;
        let tx = store.write()?;
        let parent = input(1, vec![])?;
        let child = input(2, vec![parent.record.id])?;
        let unrelated = input(3, vec![])?;
        for version in [&parent, &child, &unrelated] {
            tx.put_version(version)?;
        }
        unpublished_source(&tx, &child)?;
        let mut row = entry_store::location(&tx, &parent.record.id)?
            .ok_or_else(|| Error::Corrupted("Fixture parent is missing".into()))?;
        row.children_count = 2;
        tx.put_sealed(Table::VersionIndex, &parent.record.id.0, &row)?;
        tx.put_sealed(
            Table::VersionChildren,
            &key(&parent.record.id, &unrelated.record.id),
            &(),
        )?;
        assert!(is_protected(&tx, parent.device, &parent.record.id).is_err());
        tx.remove_raw(
            Table::VersionChildren,
            &key(&parent.record.id, &unrelated.record.id),
        )?;
        row.children_count = u64::MAX;
        tx.put_sealed(Table::VersionIndex, &parent.record.id.0, &row)?;
        let next = input(4, vec![parent.record.id])?;
        let mut counter = b"author-index-count/v1/".to_vec();
        counter.extend_from_slice(&parent.device.0);
        let before = tx.get_raw(Table::Settings, &counter)?;
        assert!(tx.put_version(&next).is_err());
        assert_eq!(tx.get_raw(Table::Settings, &counter)?, before);
        assert!(entry_store::location(&tx, &next.record.id)?.is_none());
        assert!(
            tx.get_raw(
                Table::VersionChildren,
                &key(&parent.record.id, &next.record.id)
            )?
            .is_none()
        );
        row.children_count = 1;
        tx.put_sealed(Table::VersionIndex, &parent.record.id.0, &row)?;
        tx.commit()?; // Deliberately commit the handled overflow error.
        assert!(store.read()?.retained_version(&next.record.id)?.is_none());
        Ok(())
    }

    #[test]
    fn retained_parent_edges_authenticate_original_ordinal_before_handled_commit() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("parents.redb"))?;
        store.unlock(&[7; 32], false)?;
        let child = input(3, vec![VersionId([9; 32]), VersionId([1; 32])])?;
        let tx = store.write()?;
        tx.put_version(&child)?;
        tx.commit()?;
        let tx = store.write()?;
        assert_eq!(
            tx.version(&child.record.id)?.unwrap().record.parents,
            child.record.parents
        );
        let edge = key(&child.record.parents[1], &child.record.id);
        tx.put_sealed(Table::VersionChildren, &edge, &0u64)?;
        assert!(
            tx.version(&child.record.id).is_err(),
            "A parent edge must bind its original authored ordinal"
        );
        tx.commit()?;
        assert!(store.read()?.version(&child.record.id).is_err());
        let tx = store.write()?;
        tx.put_sealed(Table::VersionChildren, &edge, &1u64)?;
        tx.commit()?;
        assert_eq!(
            store
                .read()?
                .version(&child.record.id)?
                .unwrap()
                .record
                .parents,
            child.record.parents
        );
        Ok(())
    }

    #[test]
    fn retained_parent_protection_preserves_descending_authored_parent_order() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("parents.redb"))?;
        store.unlock(&[7; 32], false)?;
        let first = input(1, vec![])?;
        let second = input(2, vec![])?;
        let (higher, lower) = if first.record.id > second.record.id {
            (&first, &second)
        } else {
            (&second, &first)
        };
        let child = input(3, vec![higher.record.id, lower.record.id])?;
        let tx = store.write()?;
        tx.put_version(&first)?;
        tx.put_version(&second)?;
        tx.put_version(&child)?;
        unpublished_source(&tx, &child)?;
        assert!(is_protected(&tx, higher.device, &higher.record.id)?);
        let mut protection = start_protection(&tx, &higher.record.id)?;
        assert!(advance_protection(
            &tx,
            higher.device,
            &higher.record.id,
            &mut protection,
            &mut 1024,
            &mut 1023
        )?);
        assert_eq!(protection.phase, 3);
        assert!(protection.protected);
        assert_eq!(
            tx.version(&child.record.id)?.unwrap().record.parents,
            vec![higher.record.id, lower.record.id]
        );
        tx.commit()?;
        Ok(())
    }
}
