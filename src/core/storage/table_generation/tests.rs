use super::*;
use crate::core::storage::kv::TableDef;
use crate::core::storage::metadata_store::{MetadataStore, Table, TxRead, db_error};
use crate::core::{Error, Result};

const ACTIVE: TableDef<'static> = TableDef::new("generation_test_active");
const STAGED: TableDef<'static> = TableDef::new("generation_test_staged");
const RETIRED: TableDef<'static> = TableDef::new("generation_test_retired");
const ACTIVE_SECOND: TableDef<'static> = TableDef::new("generation_test_active_second");
const STAGED_SECOND: TableDef<'static> = TableDef::new("generation_test_staged_second");
const RETIRED_SECOND: TableDef<'static> = TableDef::new("generation_test_retired_second");
const SET: TableSet = TableSet {
    journal_key: b"test-table-generation",
    replacements: &[
        Replacement {
            active: ACTIVE,
            staged: STAGED,
            retired: RETIRED,
        },
        Replacement {
            active: ACTIVE_SECOND,
            staged: STAGED_SECOND,
            retired: RETIRED_SECOND,
        },
    ],
};

fn fixture(path: &std::path::Path, count: u64) -> Result<MetadataStore> {
    let mut db = MetadataStore::create(path)?;
    db.unlock(&[71; 32], false)?;
    let tx = db.write()?;
    let native = tx.coordinated_transaction()?;
    for pair in SET.replacements {
        let mut active = native.open_table(pair.active).map_err(db_error)?;
        for value in 0..count {
            active
                .insert(value.to_be_bytes().as_slice(), b"old".as_slice())
                .map_err(db_error)?;
        }
        native
            .open_table(pair.staged)
            .map_err(db_error)?
            .insert(b"new".as_slice(), b"new value".as_slice())
            .map_err(db_error)?;
        drop(native.open_table(pair.retired).map_err(db_error)?);
    }
    tx.commit()?;
    Ok(db)
}

#[test]
fn atomic_table_generation_retains_old_readers_and_reclaims_after_reopen() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("metadata.redb");
    let db = fixture(&path, 21)?;
    let before = db.db.begin_read().map_err(db_error)?;
    let tx = db.write()?;
    SET.publish(&tx)?;
    // An aborted native switch cannot publish either table or its journal.
    drop(tx);
    assert_eq!(
        db.db
            .begin_read()
            .map_err(db_error)?
            .open_table(ACTIVE)
            .map_err(db_error)?
            .len()
            .map_err(db_error)?,
        21
    );
    let tx = db.write()?;
    SET.publish(&tx)?;
    tx.commit()?;
    for pair in SET.replacements {
        assert_eq!(
            before
                .open_table(pair.active)
                .map_err(db_error)?
                .len()
                .map_err(db_error)?,
            21
        );
        let fresh = db.db.begin_read().map_err(db_error)?;
        assert_eq!(
            fresh
                .open_table(pair.active)
                .map_err(db_error)?
                .get(b"new".as_slice())
                .map_err(db_error)?
                .unwrap()
                .value(),
            b"new value"
        );
        assert_eq!(
            fresh
                .open_table(pair.retired)
                .map_err(db_error)?
                .len()
                .map_err(db_error)?,
            21
        );
    }
    let tx = db.write()?;
    assert!(SET.publish(&tx).is_err());
    drop(tx);
    let tx = db.write()?;
    assert_eq!(SET.reclaim(&tx, 3)?.step_row_count, 3);
    tx.commit()?;
    // Cleanup of the renamed tree cannot invalidate an older reader's root.
    for pair in SET.replacements {
        assert_eq!(
            before
                .open_table(pair.active)
                .map_err(db_error)?
                .len()
                .map_err(db_error)?,
            21
        );
    }
    drop(before);
    drop(db);
    let mut removed = 3;
    for _ in 0..20 {
        let mut db = MetadataStore::open(&path)?;
        db.unlock(&[71; 32], false)?;
        let tx = db.write()?;
        let report = SET.reclaim(&tx, 3)?;
        assert!(report.step_row_count <= 3);
        removed += report.step_row_count;
        tx.commit()?;
        if !report.pending {
            assert_eq!(removed, 42);
            let tx = db.write()?;
            assert_eq!(SET.reclaim(&tx, 3)?.step_row_count, 0);
            assert!(!SET.pending(&tx)?);
            return Ok(());
        }
    }
    Err(Error::Corrupted("Table reclamation did not finish".into()))
}

#[test]
fn table_generation_discard_and_switch_keep_distinct_projections() -> Result<()> {
    let root = tempfile::tempdir()?;
    let db = fixture(&root.path().join("metadata.redb"), 7)?;
    let tx = db.write()?;
    SET.discard(&tx)?;
    tx.commit()?;
    assert_eq!(
        db.db
            .begin_read()
            .map_err(db_error)?
            .open_table(ACTIVE)
            .map_err(db_error)?
            .len()
            .map_err(db_error)?,
        7
    );
    let tx = db.write()?;
    assert_eq!(SET.reclaim(&tx, 1)?.step_row_count, 1);
    tx.commit()?;
    let tx = db.write()?;
    let last = SET.reclaim(&tx, 1)?;
    assert!(!last.pending);
    assert_eq!(last.step_row_count, 1);
    SET.publish(&tx)?;
    tx.commit()?;
    assert_eq!(
        db.db
            .begin_read()
            .map_err(db_error)?
            .open_table(ACTIVE)
            .map_err(db_error)?
            .len()
            .map_err(db_error)?,
        0
    );
    Ok(())
}

#[test]
fn table_generation_refuses_changed_layout_and_missing_staging() -> Result<()> {
    let root = tempfile::tempdir()?;
    let db = fixture(&root.path().join("metadata.redb"), 1)?;
    let tx = db.write()?;
    tx.coordinated_transaction()?
        .delete_table(STAGED_SECOND)
        .map_err(db_error)?;
    tx.commit()?;
    let tx = db.write()?;
    assert!(SET.publish(&tx).is_err());
    drop(tx);
    assert_eq!(
        db.db
            .begin_read()
            .map_err(db_error)?
            .open_table(ACTIVE)
            .map_err(db_error)?
            .len()
            .map_err(db_error)?,
        1
    );
    let tx = db.write()?;
    drop(
        tx.coordinated_transaction()?
            .open_table(STAGED_SECOND)
            .map_err(db_error)?,
    );
    SET.publish(&tx)?;
    tx.commit()?;
    let wrong = TableSet {
        journal_key: SET.journal_key,
        replacements: &SET.replacements[..1],
    };
    let tx = db.write()?;
    assert!(wrong.reclaim(&tx, 10).is_err());
    assert!(SET.reclaim(&tx, 0).is_err());
    assert!(SET.reclaim(&tx, 4097).is_err());
    // A missing sealed journal cannot legitimize occupied retired tables.
    tx.remove_raw(Table::CompactionJournal, SET.journal_key)?;
    tx.commit()?;
    let tx = db.write()?;
    assert!(SET.reclaim(&tx, 10).is_err());
    Ok(())
}

#[test]
fn table_generation_keeps_authenticated_values_in_their_active_context() -> Result<()> {
    use crate::core::storage::reference_repair::Generation;
    let root = tempfile::tempdir()?;
    let mut db = MetadataStore::create(root.path().join("metadata.redb"))?;
    db.unlock(&[71; 32], false)?;
    let set = TableSet {
        journal_key: b"sealed-generation-test",
        replacements: &[Replacement {
            active: Table::Entries.definition(),
            staged: STAGED,
            retired: RETIRED,
        }],
    };
    let tx = db.write()?;
    tx.put_sealed(Table::Entries, b"entry", &Generation(7))?;
    let new = tx.get_raw(Table::Entries, b"entry")?.unwrap();
    tx.put_sealed(Table::Entries, b"entry", &Generation(3))?;
    tx.coordinated_transaction()?
        .open_table(STAGED)
        .map_err(db_error)?
        .insert(b"entry".as_slice(), new.as_slice())
        .map_err(db_error)?;
    tx.commit()?;
    let before = db.read()?;
    let tx = db.write()?;
    set.publish(&tx)?;
    tx.commit()?;
    assert_eq!(
        before
            .get_sealed::<Generation>(Table::Entries, b"entry")?
            .unwrap()
            .0,
        3
    );
    assert_eq!(
        db.read()?
            .get_sealed::<Generation>(Table::Entries, b"entry")?
            .unwrap()
            .0,
        7
    );
    set.check_read(&before)?;
    set.check_read(&db.read()?)?;
    Ok(())
}

#[test]
fn table_generation_process_child() -> Result<()> {
    let Some(path) = std::env::var_os("CIPHERFS_TABLE_GENERATION_CHILD_PATH") else {
        return Ok(());
    };
    let boundary = std::env::var("CIPHERFS_TABLE_GENERATION_CHILD_BOUNDARY").unwrap();
    let mut db = MetadataStore::open(path)?;
    db.unlock(&[71; 32], false)?;
    let tx = db.write()?;
    match boundary.as_str() {
        "before-switch-commit" | "after-switch-commit" => SET.publish(&tx)?,
        "before-cleanup-commit" | "after-cleanup-commit" => {
            assert_eq!(SET.reclaim(&tx, 3)?.step_row_count, 3);
        }
        "after-discard-commit" => SET.discard(&tx)?,
        _ => panic!("Unknown table generation crash boundary"),
    }
    if boundary.starts_with("after-") {
        tx.commit()?;
    }
    std::process::exit(71);
}

#[test]
fn table_generation_process_exits_preserve_atomic_switch_and_cleanup() -> Result<()> {
    for boundary in [
        "before-switch-commit",
        "after-switch-commit",
        "before-cleanup-commit",
        "after-cleanup-commit",
        "after-discard-commit",
    ] {
        let root = tempfile::tempdir()?;
        let path = root.path().join("metadata.redb");
        let db = fixture(&path, 7)?;
        if boundary.contains("cleanup") {
            let tx = db.write()?;
            SET.publish(&tx)?;
            tx.commit()?;
        }
        drop(db);
        let result = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "core::storage::table_generation::tests::table_generation_process_child",
                "--nocapture",
            ])
            .env("CIPHERFS_TABLE_GENERATION_CHILD_PATH", &path)
            .env("CIPHERFS_TABLE_GENERATION_CHILD_BOUNDARY", boundary)
            .status()?;
        assert_eq!(result.code(), Some(71), "{boundary}");
        let mut db = MetadataStore::open(&path)?;
        db.unlock(&[71; 32], false)?;
        SET.check_read(&db.read()?)?;
        let native = db.db.begin_read().map_err(db_error)?;
        let switched = boundary.contains("cleanup") || boundary == "after-switch-commit";
        for pair in SET.replacements {
            assert_eq!(
                native
                    .open_table(pair.active)
                    .map_err(db_error)?
                    .len()
                    .map_err(db_error)?,
                if switched { 1 } else { 7 },
                "{boundary}"
            );
        }
        drop(native);
        let expected = match boundary {
            "before-switch-commit" => 0,
            "after-cleanup-commit" => 11,
            "after-discard-commit" => 2,
            _ => 14,
        };
        let mut removed = 0;
        loop {
            let tx = db.write()?;
            let progress = SET.reclaim(&tx, 3)?;
            removed += progress.step_row_count;
            tx.commit()?;
            if !progress.pending {
                break;
            }
        }
        assert_eq!(removed, expected, "{boundary}");
        SET.check_read(&db.read()?)?;
    }
    Ok(())
}
