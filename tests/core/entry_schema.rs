//! Real current/history transitions require populated compact tables, not shadow indices.

use cipherfs::core::Vault;
use redb::{ReadableDatabase, ReadableTableMetadata, TableHandle};
use std::{collections::BTreeMap, path::Path};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn table_counts(path: &Path) -> TestResult<BTreeMap<String, u64>> {
    let database = redb::Database::open(path.join("metadata.redb"))?;
    let transaction = database.begin_read()?;
    let mut counts = BTreeMap::new();
    for handle in transaction.list_tables()? {
        let name = handle.name();
        let table = transaction.open_table(redb::TableDefinition::<&[u8], &[u8]>::new(name))?;
        counts.insert(name.to_owned(), table.len()?);
        if name == "unit_index" {
            use prost::Message;
            use redb::ReadableTable;

            #[derive(Message)]
            struct UnitOwner {
                #[prost(bytes, tag = "5")]
                first_shared_reference: Vec<u8>,
            }
            let mut inline = 0;
            for row in table.iter()? {
                let (_, value) = row?;
                let owner = UnitOwner::decode(value.value())?;
                if !owner.first_shared_reference.is_empty() {
                    assert_eq!(owner.first_shared_reference.len(), 36);
                    inline += 1;
                }
            }
            counts.insert("inline_unit_refs".to_owned(), inline);
        }
    }
    Ok(counts)
}

#[test]
fn current_versions_are_inline_and_history_contains_only_noncurrent_inputs() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("vault");
    let vault = Vault::create(&path, "compact-entry-schema-password")?;
    vault.write_file("alpha", &[37; 32])?;
    assert_eq!(vault.read_file("alpha")?, [37; 32]);
    vault.close()?;

    let counts = table_counts(&path)?;
    assert_eq!(
        counts.get("entries"),
        Some(&1),
        "The current input must be stored in its entry"
    );
    assert_eq!(
        counts.get("versions"),
        Some(&0),
        "The sole current input must not be duplicated in history"
    );
    assert_eq!(counts.get("namespace"), Some(&1));
    assert_eq!(counts.get("inline_unit_refs"), Some(&1));
    assert_eq!(counts.get("unit_refs"), Some(&0));
    for obsolete in [
        "files",
        "paths",
        "children",
        "replay_versions",
        "access_times",
        "ref_counts",
    ] {
        assert!(
            !counts.contains_key(obsolete),
            "Obsolete table remains: {obsolete}"
        );
    }

    let vault = Vault::open(&path, "compact-entry-schema-password")?;
    assert_eq!(vault.read_file("alpha")?, [37; 32]);
    vault.write_file("alpha", &[41; 32])?;
    vault.write_file("beta", &[53; 32])?;
    vault.close()?;
    let counts = table_counts(&path)?;
    assert_eq!(counts.get("entries"), Some(&2));
    assert_eq!(counts.get("versions"), Some(&1));
    assert_eq!(counts.get("namespace"), Some(&2));
    assert_eq!(counts.get("inline_unit_refs"), Some(&3));
    assert_eq!(counts.get("unit_refs"), Some(&0));

    let vault = Vault::open(&path, "compact-entry-schema-password")?;
    assert_eq!(vault.read_file("alpha")?, [41; 32]);
    assert_eq!(vault.read_file("beta")?, [53; 32]);
    vault.delete_file("beta")?;
    vault.close()?;
    let counts = table_counts(&path)?;
    assert_eq!(counts.get("entries"), Some(&2));
    assert_eq!(counts.get("versions"), Some(&2));
    assert_eq!(counts.get("namespace"), Some(&1));
    assert_eq!(counts.get("inline_unit_refs"), Some(&3));
    assert_eq!(counts.get("unit_refs"), Some(&0));
    let vault = Vault::open(&path, "compact-entry-schema-password")?;
    assert_eq!(vault.read_file("alpha")?, [41; 32]);
    assert!(vault.read_file("beta").is_err());
    vault.close()?;
    Ok(())
}
