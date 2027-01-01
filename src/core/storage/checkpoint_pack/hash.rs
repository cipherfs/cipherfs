//! Persist only chunk chaining values and one short catalogue input tail.
use super::*;
const CHUNK_BYTES: usize = 1024;
const LOCAL_PACK_CATALOGUE_LABEL: &str = "cipherfs local pack catalogue v1";
type State = pb::LocalBlake3State;

/// Bytes each unit adds to the catalogue preimage: algorithm, identity,
/// offset, length, scheme, epoch and subtree.
const UNIT_BYTES: u64 = 4 + 32 + 8 + 8 + 4 + 32 + 16;

pub(super) fn length(unit_count: u64) -> Result<u64> {
    unit_count
        .checked_mul(UNIT_BYTES)
        .and_then(|n| n.checked_add(84))
        .ok_or_else(|| invalid("Pack catalogue hash length overflow"))
}
pub(super) fn validate(h: &State, length: u64) -> Result<()> {
    let chunks = length.div_ceil(CHUNK_BYTES as u64).max(1);
    let next = if h.complete {
        chunks
    } else {
        h.consumed_bytes / CHUNK_BYTES as u64
    };
    if h.chunk_count != chunks
        || h.consumed_bytes > length
        || h.next_chunk != next
        || h.pending_input.len() >= CHUNK_BYTES
        || (h.complete && (h.consumed_bytes != length || !h.pending_input.is_empty()))
        || (!h.complete && h.pending_input.len() as u64 != h.consumed_bytes % CHUNK_BYTES as u64)
        || (h.next_chunk == 0 && (!h.pending_hash.is_empty() || !h.hash_stack.is_empty()))
        || (h.next_chunk > 0
            && (h.pending_hash.len() != 32
                || h.hash_stack.len() != (h.next_chunk - 1).count_ones() as usize))
        || h.hash_stack.iter().any(|v| v.len() != 32)
    {
        return Err(invalid("Invalid catalogue hash cursor"));
    }
    Ok(())
}
pub(super) fn fresh(identity: PackId, units: u64) -> Result<State> {
    let length = length(units)?;
    let mut h = State {
        chunk_count: length.div_ceil(CHUNK_BYTES as u64),
        ..Default::default()
    };
    feed(&mut h, length, &identity.to_bytes())?;
    let count = u32::try_from(units).map_err(|_| invalid("Pack catalogue unit count overflow"))?;
    feed(&mut h, length, &count.to_be_bytes())?;
    Ok(h)
}
pub(super) fn unit(h: &mut State, units: u64, value: &Unit) -> Result<()> {
    let encryption = crate::core::storage::pack_slots::encryption_from_row(
        value
            .0
            .encryption
            .as_ref()
            .ok_or_else(|| invalid("Catalogue unit has no encryption"))?,
    )?;
    let mut bytes = Vec::with_capacity(UNIT_BYTES as usize);
    bytes.extend_from_slice(&crate::core::index::UNIT_ID_ALGORITHM.to_be_bytes());
    bytes.extend_from_slice(&value.0.unit_hash);
    bytes.extend_from_slice(&value.0.offset_bytes.to_be_bytes());
    bytes.extend_from_slice(&u64::from(value.0.length_bytes).to_be_bytes());
    bytes.extend_from_slice(&encryption.scheme.code().to_be_bytes());
    bytes.extend_from_slice(&encryption.epoch.0);
    bytes.extend_from_slice(&encryption.subtree.0);
    feed(h, length(units)?, &bytes)
}
pub(in crate::core) fn from_locator(
    identity: PackId,
    locator: &crate::core::index::PackLocator,
) -> Result<[u8; 32]> {
    let mut entries: Vec<_> = locator.located_units().collect();
    entries.sort_by_key(|(unit_hash, _, _, _)| *unit_hash);
    let count = entries.len() as u64;
    let mut h = fresh(identity, count)?;
    for (unit_hash, offset_bytes, length_bytes, encryption) in entries {
        let row = Unit(pb::LocalCheckpointPackUnit {
            unit_hash: unit_hash.to_vec(),
            offset_bytes,
            length_bytes: u32::try_from(length_bytes)
                .map_err(|_| invalid("Pack unit length exceeds uint32"))?,
            source_position: vec![0; 44],
            encryption: Some(crate::core::storage::pack_slots::encryption_to_row(
                encryption,
            )),
        });
        unit(&mut h, count, &row)?;
    }
    finish(&h, count)
}
fn feed(h: &mut State, length: u64, mut bytes: &[u8]) -> Result<()> {
    validate(h, length)?;
    if h.complete {
        return Err(invalid("Catalogue hash already complete"));
    }
    let consumed = h
        .consumed_bytes
        .checked_add(bytes.len() as u64)
        .filter(|n| *n <= length)
        .ok_or_else(|| invalid("Catalogue hash prefix exceeds length"))?;
    let context = blake3::hazmat::hash_derive_key_context(LOCAL_PACK_CATALOGUE_LABEL);
    let mode = blake3::hazmat::Mode::DeriveKeyMaterial(&context);
    if h.chunk_count == 1 {
        h.pending_input.extend_from_slice(bytes);
        if consumed == length {
            h.pending_hash =
                blake3::derive_key(LOCAL_PACK_CATALOGUE_LABEL, &h.pending_input).to_vec();
            h.pending_input.clear();
            h.next_chunk = 1;
            h.complete = true;
        }
    } else {
        while !bytes.is_empty() {
            let n = (CHUNK_BYTES - h.pending_input.len()).min(bytes.len());
            h.pending_input.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            if h.pending_input.len() == CHUNK_BYTES {
                super::super::local_value_pages::scan_subtree_parts(
                    &mut h.next_chunk,
                    &mut h.pending_hash,
                    &mut h.hash_stack,
                    &h.pending_input,
                    CHUNK_BYTES as u64,
                    mode,
                )?;
                h.pending_input.clear();
            }
        }
        if consumed == length {
            if !h.pending_input.is_empty() {
                super::super::local_value_pages::scan_subtree_parts(
                    &mut h.next_chunk,
                    &mut h.pending_hash,
                    &mut h.hash_stack,
                    &h.pending_input,
                    CHUNK_BYTES as u64,
                    mode,
                )?;
                h.pending_input.clear();
            }
            h.complete = true;
        }
    }
    h.consumed_bytes = consumed;
    validate(h, length)
}
pub(super) fn finish(h: &State, units: u64) -> Result<[u8; 32]> {
    validate(h, length(units)?)?;
    if !h.complete {
        return Err(invalid("Incomplete catalogue hash"));
    }
    if h.chunk_count == 1 {
        return crate::core::helpers::try_bytes_into(&h.pending_hash);
    }
    let context = blake3::hazmat::hash_derive_key_context(LOCAL_PACK_CATALOGUE_LABEL);
    Ok(*super::super::local_value_pages::scan_hash_parts(
        &h.pending_hash,
        &h.hash_stack,
        blake3::hazmat::Mode::DeriveKeyMaterial(&context),
    )?
    .as_bytes())
}
