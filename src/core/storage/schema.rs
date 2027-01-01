//! The public schema row of each local database. A database is opened only at
//! the schema this build writes. Schema 1 is the first released schema, so no
//! migration exists yet; a later schema converts a schema-1 database in place.

use super::kv::{KvDatabase, KvWriteTx, TableDef};
use crate::core::wire::{decode_message, metadata_generated::DatabaseSchema};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) type SchemaTable = TableDef<'static>;
pub(in crate::core) const CURRENT_SCHEMA: u32 = 1;
pub(in crate::core) const SCHEMA_KEY: &[u8] = b"schema";

fn corruption(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn db_error(error: impl std::fmt::Display) -> Error {
    Error::DatabaseError(error.to_string())
}

fn decode_schema(bytes: &[u8]) -> Result<u32> {
    let schema = decode_message::<DatabaseSchema>(bytes)?
        .schema
        .ok_or_else(|| corruption("Database schema field is missing"))?;
    if schema == 0 {
        return Err(corruption("Database schema must be at least 1"));
    }
    Ok(schema)
}

/// Called exclusively inside the initialization transaction of a create_new file.
pub(in crate::core) fn initialize(
    tx: &KvWriteTx,
    settings: SchemaTable,
    version: u32,
) -> Result<()> {
    let mut table = tx.open_table(settings).map_err(db_error)?;
    if table
        .get(SCHEMA_KEY)
        .inspect(|row| {
            crate::core::work_metrics::record(
                crate::core::work_metrics::Counter::SchemaPointLookup,
                1,
            );
            if row.is_some() {
                crate::core::work_metrics::record(crate::core::work_metrics::Counter::SchemaRow, 1);
            }
        })
        .map_err(db_error)?
        .is_some()
    {
        return Err(corruption("New database already contains a schema"));
    }
    let bytes = DatabaseSchema {
        schema: Some(version),
    }
    .encode_to_vec();
    table
        .insert(SCHEMA_KEY, bytes.as_slice())
        .map_err(db_error)?;
    Ok(())
}

/// Require the schema row of an existing database to be exactly `expected`.
pub(in crate::core) fn require(
    db: &KvDatabase,
    settings: SchemaTable,
    expected: u32,
) -> Result<()> {
    let tx = db
        .begin_read()
        .inspect(|_| {
            crate::core::work_metrics::record(
                crate::core::work_metrics::Counter::SchemaReadTransaction,
                1,
            )
        })
        .map_err(db_error)?;
    let table = tx
        .open_table(settings)
        .map_err(|_| corruption("Database schema table is missing"))?;
    let row = table
        .get(SCHEMA_KEY)
        .inspect(|row| {
            crate::core::work_metrics::record(
                crate::core::work_metrics::Counter::SchemaPointLookup,
                1,
            );
            if row.is_some() {
                crate::core::work_metrics::record(crate::core::work_metrics::Counter::SchemaRow, 1);
            }
        })
        .map_err(db_error)?
        .ok_or_else(|| corruption("Existing database schema is missing"))?;
    let current = decode_schema(row.value())?;
    if current != expected {
        return Err(Error::Unsupported(format!(
            "Database schema {current} is not the supported schema {expected}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const SETTINGS: SchemaTable = TableDef::new("test_settings");

    #[test]
    fn only_the_exact_schema_opens() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(directory.path().join("schema.redb"))?;
        let db = KvDatabase::create_redb_file(file)?;
        let tx = db.begin_write()?;
        initialize(&tx, SETTINGS, 1)?;
        assert!(initialize(&tx, SETTINGS, 1).is_err());
        tx.commit()?;
        require(&db, SETTINGS, 1)?;
        assert!(matches!(
            require(&db, SETTINGS, 2),
            Err(Error::Unsupported(_))
        ));
        let tx = db.begin_write()?;
        tx.open_table(SETTINGS)
            .map_err(db_error)?
            .insert(SCHEMA_KEY, [0x08, 0x02].as_slice())?;
        tx.commit()?;
        assert!(matches!(
            require(&db, SETTINGS, 1),
            Err(Error::Unsupported(_))
        ));
        Ok(())
    }
}
