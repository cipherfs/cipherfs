use super::*;
use crate::core::index::DeviceId;

#[test]
fn checkpoint_pack_catalogue_hash_resumes_chunks_and_matches_canonical_order() -> Result<()> {
    for count in [1u64, 19, 20, 63, 600, 4097] {
        let identity = PackId::new(DeviceId([7; 32]), 9, [11; 32], count * 17)?;
        let mut expected = Vec::new();
        for index in 0..count {
            expected.push((
                *blake3::hash(&index.to_be_bytes()).as_bytes(),
                index * 17,
                17,
            ));
        }
        let encryption = crate::core::index::UnitEncryption::TEST;
        let root = hash::from_locator(
            identity,
            &crate::core::index::PackLocator::from_units(
                crate::core::index::ObjectName::pack_slot(identity),
                expected
                    .iter()
                    .map(|(unit, offset, length)| (*unit, *offset, *length, encryption)),
            ),
        )?;
        expected.sort_unstable();
        let mut h = hash::fresh(identity, count)?;
        for (unit_hash, offset_bytes, length_bytes) in expected {
            hash::unit(
                &mut h,
                count,
                &Unit(pb::LocalCheckpointPackUnit {
                    unit_hash: unit_hash.to_vec(),
                    offset_bytes,
                    length_bytes: u32::try_from(length_bytes).map_err(db_error)?,
                    source_position: vec![1; 44],
                    encryption: Some(crate::core::storage::pack_slots::encryption_to_row(
                        encryption,
                    )),
                }),
            )?;
            h = crate::core::wire::decode_message(&h.encode_to_vec())?;
            assert!(h.pending_input.len() < 1024);
            assert!(h.encode_to_vec().len() < 4096);
        }
        assert_eq!(hash::finish(&h, count)?, root);
    }
    Ok(())
}

#[test]
fn checkpoint_pack_preflight_requires_exact_ranges_and_commitment_before_certificate() -> Result<()>
{
    for (second_offset, second_length, bad_root) in [(11, 9, false), (9, 11, false), (10, 10, true)]
    {
        let root = tempfile::tempdir()?;
        let mut db = super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
        db.unlock(&[13; 32], false)?;
        let identity = PackId::new(DeviceId([7; 32]), 1, [9; 32], 20)?;
        let expected = hash::from_locator(
            identity,
            &crate::core::index::PackLocator::from_units(
                crate::core::index::ObjectName::pack_slot(identity),
                [([1; 32], 0, 10), ([2; 32], 10, 10)].map(|(unit, offset, length)| {
                    (
                        unit,
                        offset,
                        length,
                        crate::core::index::UnitEncryption::TEST,
                    )
                }),
            ),
        )?;
        let tx = db.write()?;
        initialize(&tx)?;
        // Local ordering primitives only; the separate Vault regression supplies
        // actual signed originals, source groups and verified final authority.
        put(
            &tx,
            PUBLICATIONS,
            &identity.to_bytes(),
            &Publication(pb::LocalCheckpointPackPublication {
                source_position: vec![1; 44],
                source_hash: vec![1; 32],
                group_first_sequence: 1,
                units_root: if bad_root {
                    vec![3; 32]
                } else {
                    expected.to_vec()
                },
                unit_count: 2,
                ..Default::default()
            }),
        )?;
        for (unit_hash, offset_bytes, length_bytes) in
            [([1; 32], 0, 10), ([2; 32], second_offset, second_length)]
        {
            let unit = Unit(pb::LocalCheckpointPackUnit {
                unit_hash: unit_hash.to_vec(),
                offset_bytes,
                length_bytes,
                source_position: vec![1; 44],
                encryption: Some(crate::core::storage::pack_slots::encryption_to_row(
                    crate::core::index::UnitEncryption::TEST,
                )),
            });
            put(&tx, HASHES, &hash_key(identity, &unit_hash), &unit)?;
            put(&tx, RANGES, &range_key(identity, offset_bytes), &unit)?;
        }
        tx.commit()?;
        let mut p = Progress(pb::LocalCheckpointPackPreflight {
            layout_hash: layout().to_vec(),
            authority_fingerprint: vec![5; 32],
            phase: PREFLIGHT_RANGES,
            publication_count: 1,
            unit_count: 2,
            ..Default::default()
        });
        let mut failed = false;
        for _ in 0..32 {
            let tx = db.write()?;
            if order_step(&tx, &mut p).is_err() {
                failed = true;
                break;
            }
            tx.commit()?;
        }
        assert!(failed);
        assert_eq!(p.0.verified_catalogue_count, 0);
        let read = db.read()?;
        let table = read.native().open_table(PUBLICATIONS).map_err(db_error)?;
        let value = table
            .get(identity.to_bytes().as_slice())
            .map_err(db_error)?
            .unwrap();
        let publication: Publication =
            open(&read, PUBLICATIONS, &identity.to_bytes(), value.value())?;
        assert!(!publication.0.verified);
    }
    Ok(())
}

#[test]
fn checkpoint_pack_provenance_budget_bounds_inline_and_paged_physical_reads() -> Result<()> {
    use super::super::local_value_pages as pages;
    let root = tempfile::tempdir()?;
    let mut db = super::super::MetadataStore::create(root.path().join("metadata.redb"))?;
    db.unlock(&[21; 32], false)?;
    for (table, length) in [
        (Table::Settings, 13),
        (Table::Settings, 2 * 1024 * 1024 + 17),
        (Table::Entries, 64 * 1024 + 1),
    ] {
        let tx = db.write()?;
        let key = b"provenance-bound";
        tx.put_sealed(table, key, &vec![7u8; length])?;
        let root = tx.get_raw(table, key)?.unwrap();
        let mut actual = root.len();
        for key in pages::deletion_page_keys(&tx, table, key, &root)? {
            actual += tx.get_raw(Table::LocalValuePages, &key)?.unwrap().len();
        }
        assert!(pages::full_read_cost_bound(&tx, table, key)? >= actual);
        tx.commit()?;
    }
    Ok(())
}
