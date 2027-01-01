//! Current policy ordering. Causal segment admission keeps its separate frontier filter.

use super::metadata_store::{Table, TxRead, WriteTx, segment_key};
use crate::core::index::retirement::PolicyPublication;
use crate::core::wire::{
    WireValue,
    metadata_generated::{LocalRetentionPolicyOrder, LocalRetentionPolicyWinner},
};
use crate::core::{Error, Result};
use prost::Message;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

pub(in crate::core) const ORDER_MAX_VALUE_BYTES: usize = 128;
pub(in crate::core) const PUBLICATION_MAX_VALUE_BYTES: usize = 512;
pub(in crate::core) const WINNER_MAX_VALUE_BYTES: usize = 256;
pub(in crate::core) const WINNER_KEY: &[u8] = b"retention-policy-winner/v1";
pub(in crate::core) const WINNER_MAC_DOMAIN: &str =
    crate::core::format::labels::RETENTION_ORDER_WINNER;
pub(in crate::core) const AUTHORITY_MAC_DOMAIN: &str =
    crate::core::format::labels::RETENTION_AUTHORITY_SOURCE;
const ORDER_KEY_BYTES: usize = 48;
const PUBLICATION_KEY_BYTES: usize = 40;

/// Internal writer view; no certificate exists for intermediate publications.
#[derive(Clone, Copy)]
pub(in crate::core) struct Pending {
    count: u64,
    order: Option<[u8; ORDER_KEY_BYTES]>,
    publication_hash: Option<[u8; 32]>,
}

pub(super) struct WriterState {
    view: Pending,
    original_event_count: u64,
    expected: BTreeMap<[u8; PUBLICATION_KEY_BYTES], PolicyPublication>,
    unverified: BTreeSet<[u8; PUBLICATION_KEY_BYTES]>,
}

impl WriteTx<'_> {
    pub(super) fn pending_policy_view(&self) -> Option<Pending> {
        self.policy_state.borrow().as_ref().map(|state| state.view)
    }
}

/// A failed or abandoned admission permanently prevents this writer's commit.
/// Dropping the guard deliberately does not mark a partial operation complete.
pub(in crate::core) struct Admission<'a, 'store> {
    tx: &'a WriteTx<'store>,
}

pub(in crate::core) fn begin_admission<'a, 'store>(
    tx: &'a WriteTx<'store>,
) -> Result<Admission<'a, 'store>> {
    tx.policy_admissions.set(
        tx.policy_admissions
            .get()
            .checked_add(1)
            .ok_or_else(|| error("Policy admission nesting overflow"))?,
    );
    Ok(Admission { tx })
}

impl Admission<'_, '_> {
    pub(in crate::core) fn complete(self) -> Result<()> {
        self.tx.policy_admissions.set(
            self.tx
                .policy_admissions
                .get()
                .checked_sub(1)
                .ok_or_else(|| error("Policy admission scope mismatch"))?,
        );
        Ok(())
    }
}

fn error(message: &str) -> Error {
    Error::Corrupted(message.into())
}

/// Explicit final sequence tie-break matches the native table's ascending source order.
pub(in crate::core) fn key(publication: &PolicyPublication) -> [u8; ORDER_KEY_BYTES] {
    let mut key = [0; ORDER_KEY_BYTES];
    key[..8].copy_from_slice(&publication.time_ms.to_be_bytes());
    key[8..40].copy_from_slice(&publication.device.0);
    key[40..].copy_from_slice(&publication.seq.to_be_bytes());
    for byte in &mut key {
        *byte = !*byte;
    }
    key
}

fn publication_key(order: &[u8]) -> Result<[u8; PUBLICATION_KEY_BYTES]> {
    if order.len() != ORDER_KEY_BYTES {
        return Err(error("Invalid retention policy order key"));
    }
    let mut key = [0; PUBLICATION_KEY_BYTES];
    for (output, input) in key.iter_mut().zip(&order[8..]) {
        *output = !*input;
    }
    Ok(key)
}

fn open_source(
    tx: &impl TxRead,
    key: &[u8],
    sealed: &[u8],
) -> Result<(PolicyPublication, Zeroizing<Vec<u8>>)> {
    if key.len() != PUBLICATION_KEY_BYTES || sealed.len() > PUBLICATION_MAX_VALUE_BYTES {
        return Err(error("Invalid retention policy publication shape"));
    }
    // This fixed scalar source is always inline. A paged-root domain cannot
    // cause a full body reconstruction through this point reader.
    let bytes = tx
        .crypto()
        .open(Table::RetentionPolicies.name(), key, sealed)?;
    let publication = PolicyPublication::decode_wire(&bytes)?;
    publication.policy.validate()?;
    if key != segment_key(&publication.device, publication.seq) {
        return Err(error(
            "Retention policy publication source identity mismatch",
        ));
    }
    Ok((publication, bytes))
}

fn read_source(
    tx: &impl TxRead,
    key: &[u8],
) -> Result<Option<(PolicyPublication, Zeroizing<Vec<u8>>)>> {
    tx.get_raw_bounded(Table::RetentionPolicies, key, PUBLICATION_MAX_VALUE_BYTES)?
        .map(|sealed| open_source(tx, key, &sealed))
        .transpose()
}

fn require_slot(tx: &impl TxRead, order: &[u8], sealed: &[u8], bytes: &[u8]) -> Result<()> {
    if order.len() != ORDER_KEY_BYTES || sealed.len() > ORDER_MAX_VALUE_BYTES {
        return Err(error("Invalid retention policy order slot shape"));
    }
    let payload = tx
        .crypto()
        .open(Table::RetentionPolicyOrder.name(), order, sealed)?;
    let slot: LocalRetentionPolicyOrder = crate::core::wire::decode_message(&payload)?;
    if slot.publication_hash.as_slice() != blake3::hash(bytes).as_bytes() {
        return Err(error(
            "Retention policy order slot publication digest mismatch",
        ));
    }
    Ok(())
}

fn winner_payload(
    count: u64,
    order: &[u8],
    authority: &[u8; 32],
    original_event_count: u64,
    publication_hash: &[u8; 32],
) -> Vec<u8> {
    let mut bytes = count.to_be_bytes().to_vec();
    bytes.extend_from_slice(order);
    bytes.extend_from_slice(authority);
    bytes.extend_from_slice(&original_event_count.to_be_bytes());
    bytes.extend_from_slice(publication_hash);
    bytes
}

fn total_original_event_count(tx: &impl TxRead) -> Result<u64> {
    tx.row_count(Table::IndexEvents)?
        .checked_add(tx.row_count(Table::AuthorityInputs)?)
        .ok_or_else(|| error("Policy original source count overflow"))
}

fn read_winner(tx: &impl TxRead, count: u64) -> Result<Option<LocalRetentionPolicyWinner>> {
    let original_event_count = total_original_event_count(tx)?;
    let raw = tx.get_raw_bounded(Table::Settings, WINNER_KEY, WINNER_MAX_VALUE_BYTES)?;
    if count == 0 && raw.is_none() && (original_event_count == 0 || tx.policy_authority().is_none())
    {
        return Ok(None);
    }
    let bytes = raw.ok_or_else(|| error("Missing retention policy winner certificate"))?;
    let winner: LocalRetentionPolicyWinner = crate::core::wire::decode_message(&bytes)?;
    let authority = tx
        .policy_authority()
        .ok_or_else(|| error("Retention policy authority is not verified"))?;
    if winner.authority_fingerprint.as_slice() != authority {
        return Err(error("Retention policy winner authority sources differ"));
    }
    if winner.publication_count != count
        || winner.original_event_count != original_event_count
        || winner.order_key.len() != if count == 0 { 0 } else { ORDER_KEY_BYTES }
    {
        return Err(error("Retention policy winner count or key differs"));
    }
    Ok(Some(winner))
}

fn verify_winner(
    tx: &impl TxRead,
    winner: &LocalRetentionPolicyWinner,
    publication_hash: &[u8; 32],
) -> Result<()> {
    let authority = tx
        .policy_authority()
        .ok_or_else(|| error("Retention policy authority is not verified"))?;
    let tag = crate::core::helpers::try_bytes_into::<32>(&winner.authentication_tag)?;
    let expected = tx.crypto().lookup(
        WINNER_MAC_DOMAIN,
        &winner_payload(
            winner.publication_count,
            &winner.order_key,
            &authority,
            winner.original_event_count,
            publication_hash,
        ),
    );
    crate::core::work_metrics::record(
        crate::core::work_metrics::Counter::MetadataMacVerification,
        1,
    );
    if blake3::Hash::from(expected) != tag {
        return Err(error("Retention policy winner authentication failed"));
    }
    Ok(())
}

pub(in crate::core) fn current(tx: &impl TxRead) -> Result<Option<PolicyPublication>> {
    Ok(current_with_hash(tx)?.map(|(publication, _)| publication))
}

fn current_with_hash(tx: &impl TxRead) -> Result<Option<(PolicyPublication, [u8; 32])>> {
    let count = tx.row_count(Table::RetentionPolicies)?;
    if tx.row_count(Table::RetentionPolicyOrder)? != count {
        return Err(error("Retention policy order slots are incomplete"));
    }
    let (expected_order, expected_hash, winner) = if let Some(pending) = tx.pending_policy() {
        if pending.count != count
            || pending.order.is_some() != (count != 0)
            || pending.publication_hash.is_some() != (count != 0)
        {
            return Err(error("Pending retention policy source count differs"));
        }
        (
            pending.order.map(|order| order.to_vec()),
            pending.publication_hash,
            None,
        )
    } else {
        let winner = read_winner(tx, count)?;
        (
            winner
                .as_ref()
                .and_then(|winner| (count != 0).then_some(winner.order_key.clone())),
            None,
            winner,
        )
    };
    let Some(expected_order) = expected_order else {
        if let Some(winner) = &winner {
            verify_winner(tx, winner, &[0; 32])?;
        }
        return Ok(None);
    };
    let sealed = tx
        .get_raw_bounded(
            Table::RetentionPolicyOrder,
            &expected_order,
            ORDER_MAX_VALUE_BYTES,
        )?
        .ok_or_else(|| error("Missing current retention policy order slot"))?;
    let order = expected_order;
    let source = publication_key(&order)?;
    let (publication, bytes) = read_source(tx, &source)?
        .ok_or_else(|| error("Current retention policy original is missing"))?;
    if key(&publication).as_slice() != order {
        return Err(error("Retention policy order differs from original stamp"));
    }
    require_slot(tx, &order, &sealed, &bytes)?;
    let hash = *blake3::hash(&bytes).as_bytes();
    if expected_hash.is_some_and(|expected| expected != hash) {
        return Err(error(
            "Pending retention policy differs from its validated publication",
        ));
    }
    if let Some(winner) = &winner {
        verify_winner(tx, winner, &hash)?;
    }
    Ok(Some((publication, hash)))
}

/// Publish the original and its mandatory ordering slot in the admitting writer.
pub(in crate::core) fn put(tx: &WriteTx<'_>, publication: &PolicyPublication) -> Result<()> {
    publication.policy.validate()?;
    if tx.policy_authority().is_none() {
        return Err(error("Retention policy authority is not verified"));
    }
    ensure_writer(tx)?;
    let selected = current_with_hash(tx)?;
    let source = segment_key(&publication.device, publication.seq);
    let order = key(publication);
    let previous = read_source(tx, &source)?;
    let previous_slot =
        tx.get_raw_bounded(Table::RetentionPolicyOrder, &order, ORDER_MAX_VALUE_BYTES)?;
    match (&previous, &previous_slot) {
        (Some((old, bytes)), Some(slot)) if key(old) == order => {
            require_slot(tx, &order, slot, bytes)?;
        }
        (None, None) => {}
        _ => {
            return Err(error(
                "Retention policy source replacement changed its ordering stamp",
            ));
        }
    }
    let bytes = publication.encode_wire()?;
    let publication_hash = *blake3::hash(&bytes).as_bytes();
    let (selected_order, selected_hash) =
        select_winner(tx, selected.as_ref(), publication, order, publication_hash)?;
    let policy_changed = selected
        .as_ref()
        .is_none_or(|(_, hash)| *hash != selected_hash);
    let count = tx
        .row_count(Table::RetentionPolicies)?
        .checked_add(u64::from(previous.is_none()))
        .ok_or_else(|| error("Retention publication count overflow"))?;
    let slot = LocalRetentionPolicyOrder {
        publication_hash: publication_hash.to_vec(),
    };
    // Complete encoding/sealing and all source checks before either table changes.
    let sealed_source = tx
        .crypto()
        .seal(Table::RetentionPolicies.name(), &source, &bytes)?;
    let sealed_slot = tx.crypto().seal(
        Table::RetentionPolicyOrder.name(),
        &order,
        &slot.encode_to_vec(),
    )?;
    if sealed_source.len() > PUBLICATION_MAX_VALUE_BYTES
        || sealed_slot.len() > ORDER_MAX_VALUE_BYTES
    {
        return Err(error(
            "Retention policy source or ordering slot exceeds its bound",
        ));
    }
    tx.put_raw(Table::RetentionPolicies, &source, &sealed_source)?;
    tx.put_raw(Table::RetentionPolicyOrder, &order, &sealed_slot)?;
    let mut state = tx.policy_state.borrow_mut();
    let state = state
        .as_mut()
        .ok_or_else(|| error("Missing policy writer state"))?;
    state.view = Pending {
        count,
        order: Some(selected_order),
        publication_hash: Some(selected_hash),
    };
    if state
        .expected
        .get(&source)
        .is_some_and(|expected| same_publication(expected, publication))
    {
        state.expected.remove(&source);
        state.unverified.remove(&source);
    } else {
        state.unverified.insert(source);
    }
    if policy_changed {
        super::policy_candidates::policy_changed(tx)?;
    }
    Ok(())
}

pub(in crate::core) fn reset(tx: &WriteTx<'_>) -> Result<()> {
    *tx.policy_state.borrow_mut() = Some(WriterState {
        view: Pending {
            count: 0,
            order: None,
            publication_hash: None,
        },
        original_event_count: total_original_event_count(tx)?,
        expected: BTreeMap::new(),
        unverified: BTreeSet::new(),
    });
    tx.remove_raw(Table::Settings, WINNER_KEY)
}

fn policy_rank(publication: &PolicyPublication) -> Result<(u64, [u8; 32])> {
    let body = crate::core::wire::records::encode_record(
        &crate::core::index::IndexRecord::RetentionPolicy(publication.policy.clone()),
        publication.device,
    )?;
    Ok((publication.time_ms, *blake3::hash(body.body()).as_bytes()))
}

fn causal_precedes(
    tx: &impl TxRead,
    earlier: &PolicyPublication,
    later: &PolicyPublication,
) -> Result<Option<bool>> {
    if tx.segment_hash(&earlier.device, earlier.seq)?.is_none()
        || tx.segment_hash(&later.device, later.seq)?.is_none()
    {
        return Ok(None);
    }
    if earlier.device == later.device {
        return Ok(Some(earlier.seq < later.seq));
    }
    let past = crate::core::storage::source_clocks::at(tx, later.device, later.seq)?;
    Ok(Some(past.iter().any(|tip| {
        tip.device == earlier.device && tip.seq >= earlier.seq
    })))
}

fn select_winner(
    tx: &WriteTx<'_>,
    selected: Option<&(PolicyPublication, [u8; 32])>,
    publication: &PolicyPublication,
    order: [u8; ORDER_KEY_BYTES],
    publication_hash: [u8; 32],
) -> Result<([u8; ORDER_KEY_BYTES], [u8; 32])> {
    let Some((old, old_hash)) = selected else {
        return Ok((order, publication_hash));
    };
    if old.device == publication.device && old.seq == publication.seq {
        return Ok((order, publication_hash));
    }
    let old_precedes_new = causal_precedes(tx, old, publication)?;
    let new_precedes_old = causal_precedes(tx, publication, old)?;
    match (old_precedes_new, new_precedes_old) {
        (Some(false), Some(true)) => Ok((key(old), *old_hash)),
        (Some(true), Some(false)) => {
            if policy_rank(publication)? >= policy_rank(old)? {
                Ok((order, publication_hash))
            } else {
                // Backwards clock skew on a causal successor: recompute exact causal maxima.
                recompute_causal_winner(tx, publication, order, publication_hash)
            }
        }
        (Some(false), Some(false)) => {
            if policy_rank(publication)? <= policy_rank(old)? {
                Ok((key(old), *old_hash))
            } else if tx.row_count(Table::RetentionPolicies)? <= 1 {
                Ok((order, publication_hash))
            } else {
                recompute_causal_winner(tx, publication, order, publication_hash)
            }
        }
        _ => {
            // Synthetic unit test without segment clocks: fall back to deterministic order key.
            if key(old) < order {
                Ok((key(old), *old_hash))
            } else {
                Ok((order, publication_hash))
            }
        }
    }
}

fn recompute_causal_winner(
    tx: &WriteTx<'_>,
    publication: &PolicyPublication,
    order: [u8; ORDER_KEY_BYTES],
    publication_hash: [u8; 32],
) -> Result<([u8; ORDER_KEY_BYTES], [u8; 32])> {
    let mut all = crate::core::index::retirement::publications(tx)?;
    if let Some(slot) = all
        .iter_mut()
        .find(|p| p.device == publication.device && p.seq == publication.seq)
    {
        *slot = publication.clone();
    } else {
        all.push(publication.clone());
    }
    let Some(winner) = crate::core::index::retirement::select_causal_policy_publication(tx, &all)?
    else {
        return Ok((order, publication_hash));
    };
    let winner_order = key(&winner);
    let winner_hash = if winner.device == publication.device && winner.seq == publication.seq {
        publication_hash
    } else {
        *blake3::hash(&winner.encode_wire()?).as_bytes()
    };
    Ok((winner_order, winner_hash))
}

fn same_publication(a: &PolicyPublication, b: &PolicyPublication) -> bool {
    a.device == b.device && a.seq == b.seq && a.time_ms == b.time_ms && a.policy == b.policy
}

fn ensure_writer(tx: &WriteTx<'_>) -> Result<()> {
    if tx.policy_state.borrow().is_some() {
        return Ok(());
    }
    let selected = current_with_hash(tx)?;
    *tx.policy_state.borrow_mut() = Some(WriterState {
        view: Pending {
            count: tx.row_count(Table::RetentionPolicies)?,
            order: selected.as_ref().map(|(publication, _)| key(publication)),
            publication_hash: selected.map(|(_, hash)| hash),
        },
        original_event_count: total_original_event_count(tx)?,
        expected: BTreeMap::new(),
        unverified: BTreeSet::new(),
    });
    Ok(())
}

/// Authenticate the old projection before a verified, noninvalidating admission
/// changes its authority context. Commit seals it under the new context.
pub(in crate::core) fn preserve_verified_view(tx: &WriteTx<'_>) -> Result<()> {
    ensure_writer(tx)
}

/// Called only for a new immutable original, before any source table mutation.
pub(in crate::core) fn source_will_insert(
    tx: &WriteTx<'_>,
    event: &crate::core::index::apply::IndexEvent,
) -> Result<()> {
    ensure_writer(tx)?;
    {
        let mut state = tx.policy_state.borrow_mut();
        let state = state
            .as_mut()
            .ok_or_else(|| error("Missing policy source writer"))?;
        state.original_event_count = state
            .original_event_count
            .checked_add(1)
            .ok_or_else(|| error("Policy original source count overflow"))?;
    }
    expect_original(tx, event)
}

/// The replay factory has already validated the retained original and source position.
pub(in crate::core) fn expect_original(
    tx: &WriteTx<'_>,
    event: &crate::core::index::apply::IndexEvent,
) -> Result<()> {
    if let crate::core::index::IndexRecord::RetentionPolicy(policy) = &event.record {
        event.validate_original()?;
        ensure_writer(tx)?;
        let mut state = tx.policy_state.borrow_mut();
        let state = state
            .as_mut()
            .ok_or_else(|| error("Missing policy original writer"))?;
        state.expected.insert(
            segment_key(&event.device, event.seq),
            PolicyPublication {
                policy: policy.clone(),
                device: event.device,
                seq: event.seq,
                time_ms: event.time_ms,
            },
        );
    }
    Ok(())
}

pub(in crate::core) fn reject_original(
    tx: &WriteTx<'_>,
    device: &crate::core::index::DeviceId,
    seq: u64,
) {
    if let Some(state) = tx.policy_state.borrow_mut().as_mut() {
        state.expected.remove(&segment_key(device, seq));
    }
}

/// Seal only the final complete admitted view, never a record/batch prefix.
pub(in crate::core) fn finish_writer(tx: &WriteTx<'_>) -> Result<()> {
    if tx.policy_admissions.get() != 0 {
        return Err(error("Incomplete policy source admission cannot commit"));
    }
    let Some((view, original_event_count, closed)) =
        tx.policy_state.borrow().as_ref().map(|state| {
            (
                state.view,
                state.original_event_count,
                state.expected.is_empty() && state.unverified.is_empty(),
            )
        })
    else {
        return Ok(());
    };
    if total_original_event_count(tx)? != original_event_count {
        return Err(error(
            "Original policy input cardinality changed outside its source factory",
        ));
    }
    // Without verified authority, the metadata codec may archive originals
    // without admitting policy. It never receives a winner certificate.
    if tx.policy_authority().is_none() && view.count == 0 {
        current(tx)?;
        return Ok(());
    }
    if !closed {
        return Err(error(
            "Retention policy publication is not closed over admitted originals",
        ));
    }
    let publication_hash = current_with_hash(tx)?.map_or([0; 32], |(_, hash)| hash);
    let Some(authority) = tx.policy_authority() else {
        if view.count == 0 {
            return Ok(());
        }
        return Err(error("Retention policy authority is not verified"));
    };
    let order = view.order.map_or_else(Vec::new, |order| order.to_vec());
    let winner = LocalRetentionPolicyWinner {
        publication_count: view.count,
        order_key: order.clone(),
        authority_fingerprint: authority.to_vec(),
        original_event_count,
        authentication_tag: tx
            .crypto()
            .lookup(
                WINNER_MAC_DOMAIN,
                &winner_payload(
                    view.count,
                    &order,
                    &authority,
                    original_event_count,
                    &publication_hash,
                ),
            )
            .to_vec(),
    }
    .encode_to_vec();
    if winner.len() > WINNER_MAX_VALUE_BYTES {
        return Err(error("Retention policy winner exceeds its bound"));
    }
    tx.put_raw(Table::Settings, WINNER_KEY, &winner)
}
