//! Mutable own protection never rewrites the authenticated original body.
use super::*;

pub(in crate::core) const PREFIX: &[u8] = b"own-source-state/v1/";

pub(in crate::core) struct SourceState {
    pub(in crate::core) version_id: VersionId,
    pub(in crate::core) protected: bool,
    pub(in crate::core::storage) fingerprint: [u8; 32],
}

impl WireValue for SourceState {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(pb::LocalUnpublishedSourceState {
            version_id: self.version_id.0.to_vec(),
            protected: self.protected,
            source_fingerprint: self.fingerprint.to_vec(),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 256 {
            return Err(invalid());
        }
        let value: pb::LocalUnpublishedSourceState = crate::core::wire::decode_message(bytes)?;
        Ok(Self {
            version_id: VersionId(crate::core::helpers::try_bytes_into(&value.version_id)?),
            protected: value.protected,
            fingerprint: crate::core::helpers::try_bytes_into(&value.source_fingerprint)?,
        })
    }
}

fn invalid() -> Error {
    Error::Corrupted("Own source state is missing or differs from its immutable original".into())
}

fn key(position: &[u8]) -> Result<Vec<u8>> {
    if position.len() != 12
        || u64::from_be_bytes(crate::core::helpers::try_bytes_into(&position[..8])?) == 0
        || u32::from_be_bytes(crate::core::helpers::try_bytes_into(&position[8..])?) as usize
            >= SOURCE_RECORD_MAX_COUNT
    {
        return Err(invalid());
    }
    let mut key = PREFIX.to_vec();
    key.extend_from_slice(position);
    Ok(key)
}

fn fingerprint(tx: &impl TxRead, position: &[u8]) -> Result<[u8; 32]> {
    let (table, key) = original_address(tx, position)?;
    let root = tx
        .get_raw_bounded(
            table,
            &key,
            super::super::local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
        )?
        .ok_or_else(invalid)?;
    if table == Table::CheckpointMergedOriginals {
        return super::super::local_value_pages::canonical_source_fingerprint(
            tx, table, &key, &root,
        );
    }
    Ok(super::super::local_value_pages::source_fingerprint(
        tx, table, &key, &root,
    ))
}

pub(in crate::core) fn read_bound(
    tx: &impl TxRead,
    position: &[u8],
    fingerprint: &[u8; 32],
) -> Result<SourceState> {
    let state: SourceState = tx
        .get_sealed_bounded(Table::Settings, &key(position)?, 384)?
        .ok_or_else(invalid)?;
    if state.fingerprint != *fingerprint {
        return Err(invalid());
    }
    Ok(state)
}

pub(in crate::core) fn read_source_state(tx: &impl TxRead, position: &[u8]) -> Result<SourceState> {
    read_bound(tx, position, &fingerprint(tx, position)?)
}

// This small row only selects a candidate. Its fingerprint must still be
// authenticated against the actual immutable root before any protection effect.
pub(in crate::core::storage) fn hint(tx: &impl TxRead, position: &[u8]) -> Result<SourceState> {
    tx.get_sealed_bounded(Table::Settings, &key(position)?, 384)?
        .ok_or_else(invalid)
}

pub(super) fn set_bound(
    tx: &WriteTx<'_>,
    position: &[u8],
    id: VersionId,
    fingerprint: &[u8; 32],
    protected: bool,
) -> Result<()> {
    let mut state = read_bound(tx, position, fingerprint)?;
    if state.version_id != id {
        return Err(invalid());
    }
    state.protected = protected;
    tx.put_sealed(Table::Settings, &key(position)?, &state)
}

pub(super) fn create(tx: &WriteTx<'_>, original: &StoredVersion) -> Result<()> {
    let position = source_key(original.seq, original.ordinal);
    let key = key(&position)?;
    if tx.get_raw(Table::Settings, &key)?.is_some() {
        return Err(invalid());
    }
    tx.put_sealed(
        Table::Settings,
        &key,
        &SourceState {
            version_id: original.record.id,
            protected: false,
            fingerprint: fingerprint(tx, &position)?,
        },
    )
}

pub(super) fn rebind(tx: &WriteTx<'_>, position: &[u8], mut state: SourceState) -> Result<()> {
    state.fingerprint = fingerprint(tx, position)?;
    tx.put_sealed(Table::Settings, &key(position)?, &state)
}

pub(super) fn set(tx: &WriteTx<'_>, position: &[u8], id: VersionId, protected: bool) -> Result<()> {
    let mut state = read_source_state(tx, position)?;
    if state.version_id != id {
        return Err(invalid());
    }
    state.protected = protected;
    tx.put_sealed(Table::Settings, &key(position)?, &state)
}

pub(super) fn remove(tx: &WriteTx<'_>, position: &[u8]) -> Result<()> {
    tx.remove_raw(Table::Settings, &key(position)?)
}

/// Used only after shared locations have been discarded by reconstruction.
/// The immutable source and every physical body page remain unchanged.
pub(in crate::core) fn deactivate_original(tx: &WriteTx<'_>, position: &[u8]) -> Result<bool> {
    let state = read_source_state(tx, position)?;
    let mut reverse = state.version_id.0.to_vec();
    reverse.extend_from_slice(position);
    let marker = tx
        .get_sealed::<()>(Table::UnpublishedProtection, &reverse)?
        .is_some();
    if marker != state.protected {
        return Err(invalid());
    }
    if state.protected {
        set(tx, position, state.version_id, false)?;
        tx.remove_raw(Table::UnpublishedProtection, &reverse)?;
    }
    Ok(state.protected)
}

/// Rebind after the shadow has verified and copied the exact original body.
pub(in crate::core) fn rebind_replayed_source(
    source: &impl TxRead,
    target: &WriteTx<'_>,
    position: &[u8],
) -> Result<()> {
    let (table, key) = original_address(source, position)?;
    if table != Table::CheckpointMergedOriginals {
        return Ok(());
    }
    if original_address(target, position)? != (table, key) {
        return Err(invalid());
    }
    rebind(target, position, read_source_state(source, position)?)
}

pub(in crate::core) fn check_reset(
    source: &impl TxRead,
    target: &impl TxRead,
    position: &[u8],
    processed: bool,
) -> Result<()> {
    let a = read_source_state(source, position)?;
    let b = read_source_state(target, position)?;
    if a.version_id != b.version_id || b.protected != (a.protected && !processed) {
        return Err(invalid());
    }
    if a.fingerprint != b.fingerprint {
        let (table, key) = original_address(source, position)?;
        if table != Table::CheckpointMergedOriginals
            || original_address(target, position)? != (table, key.clone())
        {
            return Err(invalid());
        }
        let replayed = target
            .get_raw_bounded(
                table,
                &key,
                super::super::local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
            )?
            .ok_or_else(invalid)?;
        super::super::checkpoint_merge::verify_replay_carrier(source, target, &key, &replayed)?;
    }
    Ok(())
}

#[cfg(all(test, feature = "work-metrics"))]
pub(in crate::core) fn refresh_state_for_test(
    tx: &WriteTx<'_>,
    position: &[u8],
    id: VersionId,
    protected: bool,
) -> Result<()> {
    tx.put_sealed(
        Table::Settings,
        &key(position)?,
        &SourceState {
            version_id: id,
            protected,
            fingerprint: fingerprint(tx, position)?,
        },
    )
}
