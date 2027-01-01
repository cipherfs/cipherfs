//! One exact pending native store bootstrap, kept independently of discovery pages.
use super::*;
use crate::core::StoreId;
const PREFIX: &[u8] = b"store-checkpoint-bootstrap/v1/";
const ROW_MAX_BYTES: usize = 1024;

struct Pending(pb::LocalStoreCheckpointBootstrap);
impl Pending {
    fn name(&self) -> Result<ObjectName> {
        let name = ObjectName::parse_checked(&self.0.manifest_object_name)?;
        if name.to_string() != self.0.manifest_object_name
            || !matches!(name, ObjectName::Checkpoint { publication_seq, len, .. }
                if publication_seq > 0 && len > 0
                    && len <= crate::core::index::checkpoint_manifest::MANIFEST_MAX_BYTES as u64)
        {
            return Err(Error::Corrupted(
                "Invalid store checkpoint bootstrap candidate".into(),
            ));
        }
        Ok(name)
    }
    fn unavailable_count(&self) -> u32 {
        self.0.unavailable_round_count
    }
}
impl WireValue for Pending {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.name()?;
        let bytes = self.0.encode_to_vec();
        if bytes.len() > ROW_MAX_BYTES {
            return Err(Error::Corrupted(
                "Store bootstrap row exceeds its bound".into(),
            ));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value = Self(crate::core::wire::decode_message(bytes)?);
        if value.encode_wire()? != bytes {
            return Err(Error::Corrupted("Noncanonical store bootstrap row".into()));
        }
        Ok(value)
    }
}
fn key(store: StoreId) -> Vec<u8> {
    [PREFIX, store.0.as_slice()].concat()
}
pub(super) fn reserve(
    tx: &crate::core::storage::metadata_store::WriteTx<'_>,
    store: StoreId,
    name: ObjectName,
) -> Result<()> {
    if let Some(old) =
        tx.get_sealed_bounded::<Pending>(Table::Settings, &key(store), ROW_MAX_BYTES)?
    {
        if old.name()? != name {
            return Err(Error::InvalidConfig(
                "Another store checkpoint bootstrap is pending".into(),
            ));
        }
        return Ok(());
    }
    let row = Pending(pb::LocalStoreCheckpointBootstrap {
        manifest_object_name: name.to_string(),
        ..Default::default()
    });
    tx.put_sealed(Table::Settings, &key(store), &row)
}

impl Vault {
    #[cfg(test)]
    pub(in crate::core) fn store_checkpoint_bootstrap_format_vector(
        name: ObjectName,
    ) -> Result<Vec<u8>> {
        Pending(pb::LocalStoreCheckpointBootstrap {
            manifest_object_name: name.to_string(),
            ..Default::default()
        })
        .encode_wire()
    }

    /// Exact local continuation only; it grants no input, member or GC authority.
    pub fn store_checkpoint_bootstrap(&self, store: StoreId) -> Result<Option<ObjectName>> {
        let inner = self.lock_inner()?;
        inner
            .db
            .read()?
            .get_sealed_bounded::<Pending>(Table::Settings, &key(store), ROW_MAX_BYTES)?
            .map(|row| row.name())
            .transpose()
    }
    /// Reserve one retained candidate before any import/shadow transaction.
    pub fn start_store_checkpoint_bootstrap(&self, store: StoreId, name: ObjectName) -> Result<()> {
        self.checkpoint_manifest_candidate(name)?
            .ok_or(Error::ContentUnavailable)?;
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        reserve(&tx, store, name)?;
        tx.commit()
    }
    /// Clear this exact completed or rejected job; stale callers cannot clear another.
    pub fn finish_store_checkpoint_bootstrap(
        &self,
        store: StoreId,
        name: ObjectName,
    ) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        let Some(old) =
            tx.get_sealed_bounded::<Pending>(Table::Settings, &key(store), ROW_MAX_BYTES)?
        else {
            return Ok(());
        };
        if old.name()? != name {
            return Err(Error::InvalidConfig(
                "Store bootstrap candidate changed".into(),
            ));
        }
        tx.remove_raw(Table::Settings, &key(store))?;
        tx.commit()
    }

    /// Record one retry where a valid manifest still lacks checkpoint data.
    pub fn note_store_checkpoint_unavailable(
        &self,
        store: StoreId,
        name: ObjectName,
    ) -> Result<bool> {
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        let Some(mut row) =
            tx.get_sealed_bounded::<Pending>(Table::Settings, &key(store), ROW_MAX_BYTES)?
        else {
            return Ok(false);
        };
        if row.name()? != name {
            return Err(Error::InvalidConfig(
                "Store checkpoint candidate changed".into(),
            ));
        }
        row.0.unavailable_round_count = row.unavailable_count().saturating_add(1);
        let abandon = row.unavailable_count() >= 2;
        tx.put_sealed(Table::Settings, &key(store), &row)?;
        tx.commit()?;
        Ok(abandon)
    }
}
