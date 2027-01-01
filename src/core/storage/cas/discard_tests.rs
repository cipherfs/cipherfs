use super::*;
use crate::core::storage::metadata_store::MetadataStore;

fn setup() -> Result<(tempfile::TempDir, MetadataStore, ContentAddressedStorage)> {
    let directory = tempfile::tempdir()?;
    let mut db = MetadataStore::create(directory.path().join("metadata.redb"))?;
    db.unlock(&[9; 32], false)?;
    let cas = ContentAddressedStorage::unlocated_fixture(directory.path().join("storage"), &db)?;
    Ok((directory, db, cas))
}

pub(in crate::core) fn queued_in_writer(tx: &WriteTx<'_>, hash: &[u8; 32]) -> Result<bool> {
    let table = tx
        .coordinated_transaction()?
        .open_table(CACHE_DISCARD_TABLE)
        .map_err(|error| Error::database(error.to_string()))?;
    let queued = table.get(hash.as_slice())?.is_some();
    Ok(queued)
}

pub(in crate::core) fn forge_zero_reference_discard_task(
    db: &MetadataStore,
    hash: &[u8; 32],
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let tx = db.write()?;
    let raw = tx.coordinated_transaction()?;
    let mut unit = unit_index::read(&tx, hash)?;
    unit.reference_count = 0;
    {
        let mut counts = raw.open_table(REF_COUNTS_TABLE)?;
        if unit.is_empty() {
            counts.remove(hash.as_slice())?;
        } else {
            counts.insert(hash.as_slice(), unit.encode_wire()?.as_slice())?;
        }
    }
    raw.open_table(RETIRED_UNITS_TABLE)?
        .insert(hash.as_slice(), &[][..])?;
    raw.open_table(CACHE_DISCARD_TABLE)?
        .insert(hash.as_slice(), &[][..])?;
    tx.commit()?;
    Ok(())
}

fn release_and_queue(
    db: &MetadataStore,
    hashes: &[[u8; 32]],
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let tx = db.write()?;
    let delta = hashes.iter().map(|hash| (*hash, -1)).collect();
    let counts = prepare_shared_reference_counts(&tx, &delta)?;
    apply_shared_reference_counts(&tx, counts)?;
    // This worker fixture seeds explicit pending rows independently of the
    // version-release producer, which has a separate genuine signed regression.
    {
        let mut table = tx
            .coordinated_transaction()?
            .open_table(CACHE_DISCARD_TABLE)?;
        for hash in hashes {
            table.insert(hash.as_slice(), &[][..])?;
        }
    }
    tx.commit()?;
    Ok(())
}

#[test]
fn cache_discard_rotation_advances_past_a_full_page_of_runtime_pins()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let (_directory, db, cas) = setup()?;
    let mut hashes = Vec::new();
    for n in 0u64..513 {
        hashes.push(crate::core::helpers::try_bytes_into::<32>(
            &cas.put_chunk(&n.to_be_bytes())?,
        )?);
    }
    hashes.sort();
    cas.pin_runtime_chunks(&hashes[..512])?;
    release_and_queue(&db, &hashes)?;
    assert_eq!(cas.resume_cache_discards()?.completed_count, 0);
    assert_eq!(
        cas.resume_cache_discards()?.completed_count,
        1,
        "Pinned first-page tasks must not starve a later unowned address"
    );
    assert!(cas.get_cached_chunk(&hashes[512])?.is_none());
    for hash in &hashes[..512] {
        assert!(cas.get_cached_chunk(hash)?.is_some());
    }
    cas.unpin_runtime_chunks(&hashes[..512])?;
    let mut completed = 0;
    for _ in 0..3 {
        completed += cas.resume_cache_discards()?.completed_count;
    }
    assert_eq!(completed, 512);
    assert_eq!(cas.resume_cache_discards()?.completed_count, 0);
    for hash in hashes {
        assert!(cas.get_cached_chunk(&hash)?.is_none());
    }
    Ok(())
}

#[test]
fn cache_discard_late_invalid_count_cannot_unlink_an_earlier_selected_file()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let (_directory, db, cas) = setup()?;
    let mut hashes = Vec::new();
    for value in [7, 8] {
        hashes.push(crate::core::helpers::try_bytes_into::<32>(
            &cas.put_chunk(&vec![value; 100_000])?,
        )?);
    }
    hashes.sort();
    release_and_queue(&db, &hashes)?;
    let tx = db.write()?;
    tx.coordinated_transaction()?
        .open_table(REF_COUNTS_TABLE)?
        .insert(hashes[1].as_slice(), &[0x08][..])?;
    tx.commit()?;
    assert!(cas.resume_cache_discards().is_err());
    for hash in &hashes {
        assert!(
            cas.get_cached_chunk(hash)?.is_some(),
            "A later invalid selected count must fail before any physical unlink"
        );
    }
    assert_eq!(
        db.db.begin_read()?.open_table(CACHE_DISCARD_TABLE)?.len()?,
        2
    );
    Ok(())
}

#[test]
fn cache_discard_cursor_and_late_projection_faults_preserve_selected_files()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    for fault in ["cursor", "protection", "fence", "task"] {
        let (_directory, db, cas) = setup()?;
        let mut hashes = Vec::new();
        for value in [9, 10] {
            hashes.push(crate::core::helpers::try_bytes_into::<32>(
                &cas.put_chunk(&vec![value; 100_000])?,
            )?);
        }
        hashes.sort();
        release_and_queue(&db, &hashes)?;
        let tx = db.write()?;
        let raw = tx.coordinated_transaction()?;
        match fault {
            "cursor" => {
                raw.open_table(SETTINGS_TABLE)?
                    .insert(CACHE_DISCARD_CURSOR_KEY, vec![0; 1_048_576].as_slice())?;
            }
            "protection" => {
                raw.open_table(PROTECT_COUNTS_TABLE)?.insert(
                    hashes[1].as_slice(),
                    ProtectionCount(1).encode_wire()?.as_slice(),
                )?;
            }
            "fence" => {
                raw.open_table(RETIRED_UNITS_TABLE)?
                    .insert(hashes[1].as_slice(), &[1][..])?;
            }
            "task" => {
                raw.open_table(CACHE_DISCARD_TABLE)?
                    .insert(hashes[1].as_slice(), vec![0; 1_048_576].as_slice())?;
            }
            _ => unreachable!(),
        }
        tx.commit()?;
        assert!(cas.resume_cache_discards().is_err(), "{fault}");
        for hash in &hashes {
            assert!(cas.standalone_unit_path(hash).is_file(), "{fault}");
        }
        assert_eq!(
            db.db.begin_read()?.open_table(CACHE_DISCARD_TABLE)?.len()?,
            2
        );
    }
    Ok(())
}

#[test]
fn cache_discard_rotation_is_persisted_and_task_pages_resume_after_restart()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let (directory, db, cas) = setup()?;
    let mut hashes = Vec::new();
    for n in 0u64..513 {
        hashes.push(crate::core::helpers::try_bytes_into::<32>(
            &cas.put_chunk(&n.to_be_bytes())?,
        )?);
    }
    hashes.sort();
    cas.pin_runtime_chunks(&hashes[..512])?;
    release_and_queue(&db, &hashes)?;
    assert_eq!(cas.resume_cache_discards()?.completed_count, 0);
    {
        let read = db.db.begin_read()?;
        let settings = read.open_table(SETTINGS_TABLE)?;
        assert_eq!(
            settings
                .get(CACHE_DISCARD_CURSOR_KEY)?
                .map(|row| row.value().to_vec()),
            Some(hashes[511].to_vec())
        );
    }
    drop(cas);
    drop(db);
    let mut db = MetadataStore::open(directory.path().join("metadata.redb"))?;
    db.unlock(&[9; 32], false)?;
    let cas = ContentAddressedStorage::unlocated_fixture(directory.path().join("storage"), &db)?;
    assert_eq!(cas.resume_cache_discards()?.completed_count, 512);
    assert!(cas.get_cached_chunk(&hashes[512])?.is_none());
    assert!(cas.get_cached_chunk(&hashes[511])?.is_some());
    assert_eq!(cas.resume_cache_discards()?.completed_count, 1);
    assert_eq!(cas.resume_cache_discards()?.completed_count, 0);
    for hash in hashes {
        assert!(cas.get_cached_chunk(&hash)?.is_none());
    }
    Ok(())
}
