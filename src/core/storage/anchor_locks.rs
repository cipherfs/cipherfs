//! Irreplaceable candidate locks and writer fences, sealed in one transaction.
use super::metadata_store::{Table, TxRead, WriteTx};
use crate::core::index::{DeviceId, ObjectName, VaultId, finality::format_vote::FormatVote};
use crate::core::wire::{WireValue, index as values, metadata_generated as pb, required};
use crate::core::{Error, Result};
use prost::Message;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

const HISTORY_PREFIX: &[u8] = b"anchor-vote-history/v1/";
fn history_key(previous: [u8; 32], candidate: [u8; 32]) -> Vec<u8> {
    [HISTORY_PREFIX, previous.as_slice(), candidate.as_slice()].concat()
}

struct Lock {
    candidate: [u8; 32],
    vote: Vec<u8>,
    published: bool,
}
impl WireValue for Lock {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.vote.len() > 1024 {
            return Err(invalid("Anchor lock vote exceeds its bound"));
        }
        Ok(pb::LocalAnchorLock {
            candidate: Some(values::digest_to_proto(&self.candidate)),
            phase: if self.published {
                3
            } else if self.vote.is_empty() {
                1
            } else {
                2
            },
            vote: self.vote.clone(),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 2048 {
            return Err(invalid("Anchor lock exceeds its bound"));
        }
        let p: pb::LocalAnchorLock = crate::core::wire::decode_message(bytes)?;
        if (p.phase == 1 && !p.vote.is_empty())
            || (p.phase >= 2 && p.vote.is_empty())
            || !(1..=3).contains(&p.phase)
        {
            return Err(invalid("Invalid anchor lock phase"));
        }
        let value = Self {
            candidate: values::digest_from_proto(required(
                p.candidate.as_ref(),
                "locked candidate",
            )?)?,
            vote: p.vote,
            published: p.phase == 3,
        };
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical anchor lock"));
        }
        Ok(value)
    }
}

/// Write a lock and all fences inside the same transaction before signing.
/// Different candidates fail closed until the ordered replacement rule is checked.
#[allow(dead_code)]
pub(in crate::core) fn lock_candidate(
    tx: &WriteTx<'_>,
    previous: [u8; 32],
    candidate: [u8; 32],
    objects: &[ObjectName],
) -> Result<()> {
    if previous == [0; 32] {
        return Err(invalid("Invalid anchor lock predecessor"));
    }
    if let Some(old) = tx.get_sealed_bounded::<Lock>(Table::AnchorLocks, &previous, 4096)? {
        if old.candidate != candidate {
            return Err(Error::Locked(
                "A different candidate is already locked".into(),
            ));
        }
    } else {
        tx.put_sealed(
            Table::AnchorLocks,
            &previous,
            &Lock {
                candidate,
                vote: Vec::new(),
                published: false,
            },
        )?;
    }
    put_fences(tx, candidate, objects)
}

/// Record the objects a candidate or an admitted anchor lets go as fenced.
/// Rows are never removed before an executor confirms the object gone.
pub(in crate::core) fn put_fences(
    tx: &WriteTx<'_>,
    candidate: [u8; 32],
    objects: &[ObjectName],
) -> Result<()> {
    let admitted = tx
        .get_raw(Table::Settings, &admitted_key(candidate))?
        .is_some();
    for object in objects {
        let name = object.to_string();
        ObjectName::parse_checked(&name)?;
        let key = [candidate.as_slice(), name.as_bytes()].concat();
        tx.put_sealed(Table::Fences, &key, &Vec::<u8>::new())?;
        if admitted {
            tx.put_sealed(
                Table::Settings,
                &released_key(&name, candidate),
                &Vec::<u8>::new(),
            )?;
            forget_verified(tx, object)?;
        }
    }
    Ok(())
}

const RELEASED_PREFIX: &[u8] = b"released-pack/v1/";
const ADMITTED_FENCE_PREFIX: &[u8] = b"released-anchor/v1/";
pub(super) const CONTENT_EXPIRY_REVISION: &[u8] = b"content-expiry-revision/v1";

pub(super) fn affects_content_expiry(table: Table, key: &[u8]) -> bool {
    matches!(
        table,
        Table::UnitIndex
            | Table::PackSlots
            | Table::Packs
            | Table::PackIds
            | Table::PackEncryptions
            | Table::PackLocators
    ) || (table == Table::Settings
        && (key.starts_with(RELEASED_PREFIX)
            || key.starts_with(super::anchor_archive::COMPACTED_PACK)))
}

#[cfg(test)]
pub(in crate::core) fn content_expiry_revision(tx: &impl TxRead) -> Result<[u8; 16]> {
    tx.get_sealed::<Vec<u8>>(Table::CompactionJournal, CONTENT_EXPIRY_REVISION)?
        .map(|bytes| crate::core::helpers::try_bytes_into(&bytes))
        .transpose()
        .map(|revision| revision.unwrap_or_default())
}

fn admitted_key(anchor: [u8; 32]) -> Vec<u8> {
    [ADMITTED_FENCE_PREFIX, anchor.as_slice()].concat()
}

fn released_prefix(name: &str) -> Vec<u8> {
    [RELEASED_PREFIX, name.as_bytes(), &[0]].concat()
}

fn released_key(name: &str, anchor: [u8; 32]) -> Vec<u8> {
    [released_prefix(name).as_slice(), anchor.as_slice()].concat()
}

/// An anchor is admitted: every object its fence rows name is released from
/// now on, and so is every object a later fence row of this anchor names. The
/// transactions that admit an anchor and that resolve a pending fence keep the
/// rows read by [`is_released`] up to date; no reader visits an anchor.
pub(in crate::core) fn release_admitted(tx: &WriteTx<'_>, anchor: [u8; 32]) -> Result<()> {
    tx.put_sealed(Table::Settings, &admitted_key(anchor), &Vec::<u8>::new())?;
    let end = crate::core::helpers::prefix_end(&anchor);
    for (key, _) in tx.range_raw(Table::Fences, &anchor, Some(&end), usize::MAX)? {
        let name = std::str::from_utf8(&key[32..]).map_err(|_| invalid("Invalid fence key"))?;
        tx.put_sealed(
            Table::Settings,
            &released_key(name, anchor),
            &Vec::<u8>::new(),
        )?;
        forget_verified(tx, &ObjectName::parse_checked(name)?)?;
    }
    Ok(())
}

/// A released pack is no longer a position anyone may rely on.
fn forget_verified(tx: &WriteTx<'_>, object: &ObjectName) -> Result<()> {
    match object.pack_id() {
        Some(pack) => super::verified_positions::forget_pack(tx, pack),
        None => Ok(()),
    }
}

/// An admitted anchor leaves the chain: what only it released is held again.
pub(in crate::core) fn unrelease_admitted(tx: &WriteTx<'_>, anchor: [u8; 32]) -> Result<()> {
    tx.remove_raw(Table::Settings, &admitted_key(anchor))?;
    let end = crate::core::helpers::prefix_end(&anchor);
    for (key, _) in tx.range_raw(Table::Fences, &anchor, Some(&end), usize::MAX)? {
        let name = std::str::from_utf8(&key[32..]).map_err(|_| invalid("Invalid fence key"))?;
        tx.remove_raw(Table::Settings, &released_key(name, anchor))?;
    }
    Ok(())
}

/// Whether an admitted anchor's accepted plan lists this pack: one row read.
pub(in crate::core) fn is_released(tx: &impl TxRead, object: &ObjectName) -> Result<bool> {
    let prefix = released_prefix(&object.to_string());
    let end = crate::core::helpers::prefix_end(&prefix);
    Ok(!tx
        .range_raw(Table::Settings, &prefix, Some(&end), 1)?
        .is_empty())
}

/// Read releases from one predecessor and its ancestors, including equal cuts.
pub(in crate::core) fn released_objects_from(
    tx: &impl TxRead,
    previous: [u8; 32],
) -> Result<std::collections::BTreeSet<ObjectName>> {
    let genesis = tx.identity()?.trust_anchor.genesis_hash;
    let mut result = std::collections::BTreeSet::new();
    if previous == genesis {
        return Ok(result);
    }
    let head =
        super::anchor_archive::head(tx)?.ok_or_else(|| invalid("Anchor predecessor is missing"))?;
    let mut expected = head.proof.candidate.hash()?;
    let mut found = false;
    for height in (1..=head.proof.candidate.height).rev() {
        let row = super::anchor_archive::at_height(tx, height)?
            .ok_or_else(|| invalid("Anchor chain archive is missing"))?;
        let candidate = &row.proof.candidate;
        if candidate.hash()? != expected {
            return Err(invalid("Anchor chain identity differs"));
        }
        found |= expected == previous;
        if found {
            let end = crate::core::helpers::prefix_end(&expected);
            tx.visit_sealed::<Vec<u8>>(Table::Fences, &expected, Some(&end), |key, _| {
                let name = std::str::from_utf8(&key[32..])
                    .map_err(|_| invalid("Invalid anchor fence key"))?;
                result.insert(ObjectName::parse_checked(name)?);
                Ok(())
            })?;
        }
        expected = candidate.previous_anchor;
    }
    if !found || expected != genesis {
        return Err(invalid(
            "Anchor predecessor is outside the authenticated chain",
        ));
    }
    Ok(result)
}

const HANDOFF_KEY: &[u8] = b"open-candidate-handoff/v1";

/// A device that starts writing without having signed (a recovery join or a
/// return) must fence every open candidate of the log before it publishes.
pub(in crate::core) fn begin_handoff(tx: &WriteTx<'_>) -> Result<()> {
    if tx
        .get_sealed::<Vec<u8>>(Table::Settings, HANDOFF_KEY)?
        .is_none()
    {
        tx.put_sealed(Table::Settings, HANDOFF_KEY, &Vec::<u8>::new())?;
    }
    Ok(())
}

/// A recovery from configured stores must finish its log handoff before writing.
pub(in crate::core) fn begin_store_recovery_handoff(tx: &WriteTx<'_>) -> Result<()> {
    tx.put_sealed(Table::Settings, HANDOFF_KEY, &vec![1u8])
}

pub(in crate::core) fn store_recovery_handoff_pending(tx: &impl TxRead) -> Result<bool> {
    Ok(tx
        .get_sealed::<Vec<u8>>(Table::Settings, HANDOFF_KEY)?
        .is_some_and(|value| !value.is_empty()))
}

/// Whether the device still owes that handoff.
pub(in crate::core) fn handoff_pending(tx: &impl TxRead) -> Result<bool> {
    Ok(tx
        .get_sealed::<Vec<u8>>(Table::Settings, HANDOFF_KEY)?
        .is_some())
}

/// The handoff is done.
pub(in crate::core) fn finish_handoff(tx: &WriteTx<'_>) -> Result<()> {
    tx.remove_raw(Table::Settings, HANDOFF_KEY)
}

const PENDING_PREFIX: &[u8] = b"reclamation-pending-fence/v1/";

/// A fence of a plan an open candidate accepts, whose pages this device does
/// not hold yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct PendingFence {
    /// The candidate whose plan it is.
    pub(in crate::core) candidate: [u8; 32],
    /// The anchor the candidate extends.
    pub(in crate::core) previous: [u8; 32],
    /// Identity of the accepted plan.
    pub(in crate::core) plan: [u8; 32],
    /// Top-level pages of the plan's `PageList`s; empty while the plan record
    /// itself is not applied here.
    pub(in crate::core) pages: Vec<ObjectName>,
}

fn pending_key(candidate: [u8; 32], plan: [u8; 32]) -> Vec<u8> {
    [PENDING_PREFIX, candidate.as_slice(), plan.as_slice()].concat()
}

/// Mark a plan's fence pending until its pages are held.
pub(in crate::core) fn put_pending(tx: &WriteTx<'_>, pending: &PendingFence) -> Result<()> {
    let names = pending
        .pages
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    let value = [pending.previous.as_slice(), names.as_bytes()].concat();
    tx.put_sealed(
        Table::Settings,
        &pending_key(pending.candidate, pending.plan),
        &value,
    )
}

/// Every pending fence, ordered by candidate and plan.
pub(in crate::core) fn pending_fences(tx: &impl TxRead) -> Result<Vec<PendingFence>> {
    let end = crate::core::helpers::prefix_end(PENDING_PREFIX);
    tx.range_raw(Table::Settings, PENDING_PREFIX, Some(&end), usize::MAX)?
        .into_iter()
        .map(|(key, sealed)| {
            let value: Vec<u8> = tx.open_sealed(Table::Settings, &key, &sealed)?;
            let ids = key
                .get(PENDING_PREFIX.len()..)
                .filter(|ids| ids.len() == 64)
                .ok_or_else(|| invalid("Invalid pending fence key"))?;
            let names = value
                .get(32..)
                .and_then(|name| std::str::from_utf8(name).ok())
                .ok_or_else(|| invalid("Invalid pending fence value"))?;
            let pages = if names.is_empty() {
                Vec::new()
            } else {
                names
                    .split('\n')
                    .map(ObjectName::parse_checked)
                    .collect::<Result<Vec<_>>>()?
            };
            Ok(PendingFence {
                candidate: crate::core::helpers::try_bytes_into(&ids[..32])?,
                previous: crate::core::helpers::try_bytes_into(&value[..32])?,
                plan: crate::core::helpers::try_bytes_into(&ids[32..])?,
                pages,
            })
        })
        .collect()
}

/// Turn a pending fence into its rows once the pages are held.
pub(in crate::core) fn resolve_pending(
    tx: &WriteTx<'_>,
    pending: &PendingFence,
    objects: &[ObjectName],
) -> Result<()> {
    put_fences(tx, pending.candidate, objects)?;
    tx.remove_raw(
        Table::Settings,
        &pending_key(pending.candidate, pending.plan),
    )
}

/// An admitted anchor ends the pending fences of every candidate that extends
/// its predecessor. Those of its rivals leave no rows, and its own released
/// bitmap names the packs its own fences waited for.
pub(in crate::core) fn end_pending(tx: &WriteTx<'_>, previous: [u8; 32]) -> Result<()> {
    for pending in pending_fences(tx)? {
        if pending.previous == previous {
            tx.remove_raw(
                Table::Settings,
                &pending_key(pending.candidate, pending.plan),
            )?;
        }
    }
    Ok(())
}

/// The candidate or anchor identity of every held fence row.
pub(in crate::core) fn fenced_candidates(
    tx: &impl TxRead,
) -> Result<std::collections::BTreeSet<[u8; 32]>> {
    let mut candidates = std::collections::BTreeSet::new();
    tx.visit_raw(Table::Fences, &[], None, |key, _| {
        let candidate = key.get(..32).ok_or_else(|| invalid("Invalid fence key"))?;
        candidates.insert(crate::core::helpers::try_bytes_into::<32>(candidate)?);
        Ok(())
    })?;
    Ok(candidates)
}

/// Every object a held fence names, whichever candidate or anchor wrote it.
pub(in crate::core) fn fenced_objects(
    tx: &impl TxRead,
) -> Result<std::collections::BTreeSet<ObjectName>> {
    let mut objects = std::collections::BTreeSet::new();
    tx.visit_raw(Table::Fences, &[], None, |key, _| {
        let name = key
            .get(32..)
            .filter(|name| !name.is_empty())
            .and_then(|name| std::str::from_utf8(name).ok())
            .ok_or_else(|| invalid("Invalid fence key"))?;
        objects.insert(ObjectName::parse_checked(name)?);
        Ok(())
    })?;
    Ok(objects)
}

/// The packs of the accepted plans of every admitted anchor, computed by
/// walking the chain and every fence row: the reference [`is_released`] must
/// agree with.
#[cfg(all(test, feature = "sync"))]
pub(in crate::core) fn released_objects_by_scan(
    tx: &impl TxRead,
) -> Result<std::collections::BTreeSet<ObjectName>> {
    // Most vaults hold no fence: nothing is released and no anchor is read.
    if tx.range_raw(Table::Fences, &[], None, 1)?.is_empty() {
        return Ok(std::collections::BTreeSet::new());
    }
    let mut admitted = std::collections::BTreeSet::new();
    if let Some(head) = super::anchor_archive::head(tx)? {
        for height in 1..=head.proof.candidate.height {
            if let Some(row) = super::anchor_archive::at_height(tx, height)? {
                admitted.insert(row.proof.candidate.hash()?);
            }
        }
    }
    let mut objects = std::collections::BTreeSet::new();
    if admitted.is_empty() {
        return Ok(objects);
    }
    tx.visit_raw(Table::Fences, &[], None, |key, _| {
        let (candidate, name) = key
            .split_at_checked(32)
            .ok_or_else(|| invalid("Invalid fence key"))?;
        if admitted.contains(candidate) {
            let name = std::str::from_utf8(name).map_err(|_| invalid("Invalid fence key"))?;
            objects.insert(ObjectName::parse_checked(name)?);
        }
        Ok(())
    })?;
    Ok(objects)
}

/// Whether an admitted anchor let any pack go: without one nothing expires.
pub(in crate::core) fn any_released(tx: &impl TxRead) -> Result<bool> {
    let end = crate::core::helpers::prefix_end(RELEASED_PREFIX);
    Ok(!tx
        .range_raw(Table::Settings, RELEASED_PREFIX, Some(&end), 1)?
        .is_empty())
}

/// Whether the applied index gives `unit` a location in a pack an admitted
/// anchor let go. A unit without one was never expired.
pub(in crate::core) fn has_released_location(tx: &impl TxRead, unit: &[u8; 32]) -> Result<bool> {
    use super::metadata_store::{LocationRule, unit_locations_in};
    for location in unit_locations_in(tx, unit, LocationRule::All)? {
        if is_released(tx, &location.pack)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the applied index gives one of `units` locations only in packs an
/// admitted anchor lets go. A location in a pack the admitted anchor compacted
/// does not count: checkpoints omit its locator, so a device that still holds
/// one judges as a device that started from the checkpoint (`FORMAT.md §7.1`).
/// A unit with no location at all is not expired, and what this device holds
/// locally does not matter.
pub(in crate::core) fn content_expired(
    tx: &impl TxRead,
    units: &[crate::core::index::UnitRef],
) -> Result<bool> {
    use super::metadata_store::{LocationRule, unit_locations_in};
    if !any_released(tx)? {
        return Ok(false);
    }
    let head = super::anchor_archive::head_header(tx)?;
    let mut previous = None;
    for unit in units {
        if previous == Some(unit.id) {
            continue;
        }
        previous = Some(unit.id);
        let locations = unit_locations_in(tx, &unit.id, LocationRule::All)?;
        let expired = unit_expired(locations.iter().map(|location| {
            if let (Some(head), Some(pack)) = (&head, location.pack.pack_id())
                && super::anchor_archive::compacted_pack(tx, head.hash, pack)?
            {
                return Ok(None);
            }
            is_released(tx, &location.pack).map(Some)
        }))?;
        if expired {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether these locations expire their unit: each one says whether its pack is
/// released, or `None` where the pack is compacted and does not count.
pub(in crate::core) fn unit_expired(
    locations: impl IntoIterator<Item = Result<Option<bool>>>,
) -> Result<bool> {
    let mut expired = false;
    for location in locations {
        match location? {
            Some(false) => return Ok(false),
            Some(true) => expired = true,
            None => {}
        }
    }
    Ok(expired)
}

/// Store the original signature under the matching committed lock.
#[allow(dead_code)]
pub(in crate::core) fn store_vote(
    tx: &WriteTx<'_>,
    vault: VaultId,
    author: DeviceId,
    vote: &FormatVote,
) -> Result<()> {
    vote.verify(vault, author)?;
    let mut lock = tx
        .get_sealed_bounded::<Lock>(Table::AnchorLocks, &vote.previous_anchor, 4096)?
        .ok_or_else(|| invalid("Anchor vote has no durable lock"))?;
    if lock.candidate != vote.candidate {
        return Err(invalid("Anchor vote differs from its lock"));
    }
    let bytes = vote.canonical_bytes()?;
    if !lock.vote.is_empty() && lock.vote != bytes {
        return Err(invalid("Anchor lock already has a different vote"));
    }
    lock.vote = bytes;
    tx.put_sealed(Table::AnchorLocks, &vote.previous_anchor, &lock)
}

/// Load a stored vote only after checking its signature and predecessor binding.
pub(in crate::core) fn load_vote(
    tx: &impl TxRead,
    vault: VaultId,
    author: DeviceId,
    previous: [u8; 32],
) -> Result<Option<(FormatVote, bool)>> {
    let Some(lock) = tx.get_sealed_bounded::<Lock>(Table::AnchorLocks, &previous, 4096)? else {
        return Ok(None);
    };
    if lock.vote.is_empty() {
        return Ok(None);
    }
    let vote = FormatVote::from_canonical_bytes(&lock.vote)?;
    if vote.previous_anchor != previous || vote.candidate != lock.candidate {
        return Err(invalid("Stored anchor vote differs from its lock"));
    }
    vote.verify(vault, author)?;
    Ok(Some((vote, lock.published)))
}

/// Mark a local vote published in the same transaction as its signed log record.
pub(in crate::core) fn mark_published(
    tx: &WriteTx<'_>,
    vault: VaultId,
    author: DeviceId,
    vote: &FormatVote,
) -> Result<()> {
    vote.verify(vault, author)?;
    let mut lock = tx
        .get_sealed_bounded::<Lock>(Table::AnchorLocks, &vote.previous_anchor, 4096)?
        .ok_or_else(|| invalid("Own published vote has no durable lock"))?;
    let bytes = vote.canonical_bytes()?;
    if lock.candidate != vote.candidate {
        let history = tx.get_sealed_bounded::<Vec<u8>>(
            Table::Settings,
            &history_key(vote.previous_anchor, vote.candidate),
            2048,
        )?;
        if history.as_deref() == Some(bytes.as_slice()) {
            return Ok(());
        }
        return Err(invalid(
            "Published anchor vote differs from its durable lock history",
        ));
    }
    if lock.vote != bytes {
        return Err(invalid(
            "Published anchor vote differs from its durable lock",
        ));
    }
    lock.published = true;
    tx.put_sealed(Table::AnchorLocks, &vote.previous_anchor, &lock)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto::DeviceKey;
    use crate::core::storage::metadata_store::MetadataStore;

    #[test]
    fn content_expiry_revision_changes_only_with_a_committed_relevant_write() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut db = MetadataStore::create(root.path().join("expiry.redb"))?;
        db.unlock(&[7; 32], false)?;
        let pack = ObjectName::Pack {
            owner: crate::core::index::DeviceId([3; 32]),
            slot: 1,
            hash: [4; 32],
            len: 1000,
        };
        let anchor = [5; 32];
        let baseline = content_expiry_revision(&db.read()?)?;
        {
            let tx = db.write()?;
            put_fences(&tx, anchor, &[pack])?;
            release_admitted(&tx, anchor)?;
            assert_eq!(content_expiry_revision(&db.read()?)?, baseline);
        }
        assert_eq!(content_expiry_revision(&db.read()?)?, baseline);
        {
            let tx = db.write()?;
            put_fences(&tx, anchor, &[pack])?;
            release_admitted(&tx, anchor)?;
            tx.commit()?;
        }
        let committed = content_expiry_revision(&db.read()?)?;
        assert_ne!(committed, baseline);
        let tx = db.write()?;
        tx.put_sealed(Table::Settings, b"expiry-test-unrelated", &())?;
        tx.commit()?;
        assert_eq!(content_expiry_revision(&db.read()?)?, committed);

        let oracle =
            MetadataStore::create_checkpoint_verifier(tempfile::tempfile()?, &db, 1 << 20)?;
        let replay = oracle.write_ephemeral()?;
        put_fences(&replay, anchor, &[pack])?;
        release_admitted(&replay, anchor)?;
        replay.commit()?;
        let read = oracle.read()?;
        assert!(is_released(&read, &pack)?);
        assert_eq!(content_expiry_revision(&read)?, [0; 16]);
        Ok(())
    }

    #[test]
    fn freeze_review_compacted_pack_changes_the_content_expiry_revision() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut db = MetadataStore::create(root.path().join("compacted.redb"))?;
        db.unlock(&[7; 32], false)?;
        let device = crate::core::index::DeviceId([3; 32]);
        let pack = crate::core::index::PackId::new(device, 1, [4; 32], 1000)?;
        let baseline = content_expiry_revision(&db.read()?)?;
        let tx = db.write()?;
        super::super::anchor_archive::record_compacted_pack(&tx, [5; 32], pack)?;
        tx.commit()?;
        assert_ne!(content_expiry_revision(&db.read()?)?, baseline);
        Ok(())
    }

    #[test]
    fn a_released_pack_leaves_the_verified_positions() -> Result<()> {
        use crate::core::storage::verified_positions;
        let root = tempfile::tempdir()?;
        let mut db = MetadataStore::create(root.path().join("verified.redb"))?;
        db.unlock(&[7; 32], false)?;
        let pack = |slot: u64| ObjectName::Pack {
            owner: crate::core::index::DeviceId([3; 32]),
            slot,
            hash: [slot as u8; 32],
            len: 1000,
        };
        let (fenced, late, kept) = (pack(1), pack(2), pack(3));
        let id = |name: &ObjectName| name.pack_id().ok_or(Error::Aborted);
        let tx = db.write()?;
        for name in [&fenced, &late, &kept] {
            verified_positions::record_pack(&tx, id(name)?)?;
        }
        verified_positions::record_range(&tx, id(&kept)?, 0, 10)?;
        // Fenced by a candidate: still held until its anchor is admitted.
        put_fences(&tx, [1; 32], std::slice::from_ref(&fenced))?;
        assert!(verified_positions::holds_pack(&tx, id(&fenced)?)?);
        release_admitted(&tx, [1; 32])?;
        assert!(!verified_positions::holds_pack(&tx, id(&fenced)?)?);
        // A fence row added to an admitted anchor releases at once.
        put_fences(&tx, [1; 32], std::slice::from_ref(&late))?;
        assert!(!verified_positions::holds_pack(&tx, id(&late)?)?);
        assert!(verified_positions::holds(&tx, id(&kept)?, 0, 10)?);
        tx.commit()?;
        Ok(())
    }

    #[test]
    fn an_admitted_anchor_ends_the_pending_fences_beside_it_only() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut db = MetadataStore::create(root.path().join("pending.redb"))?;
        db.unlock(&[7; 32], false)?;
        let page = ObjectName::CheckpointData {
            hash: [5; 32],
            len: 116,
        };
        let fence = |candidate: u8, previous: u8, plan: u8, pages: Vec<ObjectName>| PendingFence {
            candidate: [candidate; 32],
            previous: [previous; 32],
            plan: [plan; 32],
            pages,
        };
        let tx = db.write()?;
        // Two candidates of one predecessor, one of another, one without its
        // plan record yet.
        put_pending(&tx, &fence(1, 10, 20, vec![page]))?;
        put_pending(&tx, &fence(2, 10, 20, vec![page]))?;
        put_pending(&tx, &fence(2, 10, 21, Vec::new()))?;
        put_pending(&tx, &fence(3, 11, 20, vec![page]))?;
        tx.commit()?;
        assert_eq!(pending_fences(&db.read()?)?.len(), 4);
        let tx = db.write()?;
        end_pending(&tx, [10; 32])?;
        tx.commit()?;
        assert_eq!(
            pending_fences(&db.read()?)?,
            vec![fence(3, 11, 20, vec![page])]
        );
        Ok(())
    }

    #[test]
    fn lock_and_fences_commit_atomically_and_vote_replays() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("metadata.redb");
        let mut db = MetadataStore::create(&path)?;
        db.unlock(&[7; 32], false)?;
        let key = DeviceKey::from_seed(&[8; 32])?;
        let vault = VaultId([9; 16]);
        let object = ObjectName::CheckpointData {
            hash: [10; 32],
            len: 116,
        };
        let previous = [11; 32];
        let candidate = [12; 32];
        {
            let tx = db.write()?;
            lock_candidate(&tx, previous, candidate, &[object])?;
        }
        assert!(
            db.read()?
                .get_sealed::<Lock>(Table::AnchorLocks, &previous)?
                .is_none()
        );
        {
            let tx = db.write()?;
            lock_candidate(&tx, previous, candidate, &[object])?;
            tx.commit()?;
        }
        drop(db);
        let mut db = MetadataStore::open(&path)?;
        db.unlock(&[7; 32], false)?;
        assert!(load_vote(&db.read()?, vault, key.device_id(), previous)?.is_none());
        let vote = FormatVote::sign(&key, vault, previous, candidate, false)?;
        drop(db);
        let mut db = MetadataStore::open(&path)?;
        db.unlock(&[7; 32], false)?;
        let retry = FormatVote::sign(&key, vault, previous, candidate, false)?;
        assert_eq!(retry, vote);
        {
            let tx = db.write()?;
            store_vote(&tx, vault, key.device_id(), &vote)?;
            tx.commit()?;
        }
        drop(db);
        let mut db = MetadataStore::open(&path)?;
        db.unlock(&[7; 32], false)?;
        let read = db.read()?;
        let lock = read
            .get_sealed::<Lock>(Table::AnchorLocks, &previous)?
            .ok_or_else(|| invalid("Missing persisted lock"))?;
        assert_eq!(lock.vote, vote.canonical_bytes()?);
        let fence_key = [candidate.as_slice(), object.to_string().as_bytes()].concat();
        assert!(
            read.get_sealed::<Vec<u8>>(Table::Fences, &fence_key)?
                .is_some()
        );
        drop(read);
        let tx = db.write()?;
        // A different candidate is refused until the caller replaces the lock.
        assert!(lock_candidate(&tx, previous, [13; 32], &[]).is_err());
        // A fenced earlier candidate no longer blocks the ordered replacement,
        // and its fences stay.
        replace_candidate(&tx, previous, candidate, [13; 32])?;
        lock_candidate(&tx, previous, [13; 32], &[])?;
        assert_eq!(locked_candidate(&tx, previous)?, Some([13; 32]));
        assert_eq!(
            fenced_objects(&tx)?,
            std::collections::BTreeSet::from([object])
        );
        Ok(())
    }
    #[test]
    fn ordered_replacement_preserves_prior_vote_for_replay() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut db = MetadataStore::create(root.path().join("ordered.redb"))?;
        db.unlock(&[7; 32], false)?;
        let key = DeviceKey::from_seed(&[8; 32])?;
        let vault = VaultId([9; 16]);
        let previous = [10; 32];
        let old = [11; 32];
        let new = [12; 32];
        let old_vote = FormatVote::sign(&key, vault, previous, old, false)?;
        {
            let tx = db.write()?;
            lock_candidate(&tx, previous, old, &[])?;
            tx.commit()?;
        }
        {
            let tx = db.write()?;
            store_vote(&tx, vault, key.device_id(), &old_vote)?;
            mark_published(&tx, vault, key.device_id(), &old_vote)?;
            tx.commit()?;
        }
        let object = ObjectName::CheckpointData {
            hash: [15; 32],
            len: 117,
        };
        {
            let tx = db.write()?;
            lock_candidate(&tx, previous, old, &[object])?;
            tx.commit()?;
        }
        {
            let tx = db.write()?;
            assert!(
                tx.get_raw(Table::Settings, &history_key(previous, old))?
                    .is_none()
            );
            assert_eq!(
                load_vote(&tx, vault, key.device_id(), previous)?,
                Some((old_vote.clone(), true))
            );
        }
        // The earlier candidate has a fence; the ordered replacement still
        // goes through, and the fence stays beside those of the new candidate.
        let later = ObjectName::CheckpointData {
            hash: [16; 32],
            len: 118,
        };
        {
            let tx = db.write()?;
            replace_candidate(&tx, previous, old, new)?;
            lock_candidate(&tx, previous, new, &[later])?;
            tx.commit()?;
        }
        assert_eq!(
            fenced_objects(&db.read()?)?,
            std::collections::BTreeSet::from([object, later])
        );
        let tx = db.write()?;
        mark_published(&tx, vault, key.device_id(), &old_vote)?;
        assert_eq!(locked_candidate(&tx, previous)?, Some(new));
        tx.commit()?;
        Ok(())
    }
}

/// Inspect the candidate identity held for one predecessor.
pub(in crate::core) fn locked_candidate(
    tx: &impl TxRead,
    previous: [u8; 32],
) -> Result<Option<[u8; 32]>> {
    Ok(tx
        .get_sealed_bounded::<Lock>(Table::AnchorLocks, &previous, 4096)?
        .map(|lock| lock.candidate))
}

/// Replace only a known prior lock after the caller has independently checked the ordered exception.
/// Existing fences are never removed: the fences of the earlier candidate stay beside those of the new one.
pub(in crate::core) fn replace_candidate(
    tx: &WriteTx<'_>,
    previous: [u8; 32],
    old: [u8; 32],
    new: [u8; 32],
) -> Result<()> {
    let lock = tx
        .get_sealed_bounded::<Lock>(Table::AnchorLocks, &previous, 4096)?
        .ok_or_else(|| invalid("Anchor lock is missing before ordered replacement"))?;
    if old == new || lock.candidate != old {
        return Err(invalid("Anchor lock changed before ordered replacement"));
    }
    if !lock.vote.is_empty() {
        tx.put_sealed(Table::Settings, &history_key(previous, old), &lock.vote)?;
    }
    tx.put_sealed(
        Table::AnchorLocks,
        &previous,
        &Lock {
            candidate: new,
            vote: Vec::new(),
            published: false,
        },
    )
}

const SUPPRESSION_PREFIX: &[u8] = b"anchor-vote-suppression/v1/";

/// An ordered replacement's durable restriction on counting old votes.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(in crate::core) struct VoteSuppression {
    pub old_candidate: [u8; 32],
    pub new_candidate: [u8; 32],
    pub required_devices: Vec<DeviceId>,
    pub excluded_positions: Vec<crate::core::index::SegmentRef>,
}

impl VoteSuppression {
    pub(in crate::core) fn blocks_vote(&self, author: DeviceId, seq: u64) -> bool {
        self.excluded_positions
            .iter()
            .any(|position| position.device == author && seq > position.seq)
    }
}

fn suppression_key(old: [u8; 32]) -> Vec<u8> {
    [SUPPRESSION_PREFIX, old.as_slice()].concat()
}

fn validate_suppression(value: &VoteSuppression, old: [u8; 32]) -> Result<()> {
    if value.old_candidate != old
        || value.old_candidate == value.new_candidate
        || value.required_devices.is_empty()
        || value
            .required_devices
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        || value.excluded_positions.is_empty()
        || value
            .excluded_positions
            .iter()
            .any(|p| p.seq == 0 || value.required_devices.contains(&p.device))
        || value
            .excluded_positions
            .windows(2)
            .any(|pair| pair[0].device >= pair[1].device)
    {
        return Err(invalid("Invalid dormant replacement vote suppression"));
    }
    Ok(())
}

/// Load the restriction on an old candidate, if it has not been cleared.
pub(in crate::core) fn vote_suppression(
    tx: &impl TxRead,
    old: [u8; 32],
) -> Result<Option<VoteSuppression>> {
    let Some(bytes) = tx.get_sealed::<Vec<u8>>(Table::Settings, &suppression_key(old))? else {
        return Ok(None);
    };
    let value: VoteSuppression = serde_json::from_slice(&bytes)
        .map_err(|_| invalid("Invalid dormant replacement vote suppression"))?;
    validate_suppression(&value, old)?;
    if serde_json::to_vec(&value).map_err(|_| invalid("Cannot encode vote suppression"))? != bytes {
        return Err(invalid("Noncanonical dormant replacement vote suppression"));
    }
    Ok(Some(value))
}

/// Record the restriction in the same transaction as the replacement lock.
pub(in crate::core) fn suppress_old_votes(tx: &WriteTx<'_>, value: &VoteSuppression) -> Result<()> {
    validate_suppression(value, value.old_candidate)?;
    if let Some(existing) = vote_suppression(tx, value.old_candidate)? {
        if existing != *value {
            return Err(Error::Locked(
                "An incompatible vote suppression already exists".into(),
            ));
        }
        return Ok(());
    }
    let bytes = serde_json::to_vec(value).map_err(|_| invalid("Cannot encode vote suppression"))?;
    tx.put_sealed(
        Table::Settings,
        &suppression_key(value.old_candidate),
        &bytes,
    )
}

/// A required signer's authenticated successor proves it admitted the old anchor.
pub(in crate::core) fn observe_successor(
    tx: &WriteTx<'_>,
    event: &crate::core::index::apply::IndexEvent,
) -> Result<()> {
    let previous = match &event.record {
        crate::core::index::IndexRecord::AnchorCandidate(candidate) => candidate.previous_anchor,
        crate::core::index::IndexRecord::AnchorVoteV1(vote) => vote.previous_anchor,
        _ => return Ok(()),
    };
    observe_successor_identity(tx, previous, event.device)
}

pub(in crate::core) fn observe_successor_identity(
    tx: &WriteTx<'_>,
    previous: [u8; 32],
    device: DeviceId,
) -> Result<()> {
    if vote_suppression(tx, previous)?
        .is_some_and(|guard| guard.required_devices.binary_search(&device).is_ok())
    {
        tx.remove_raw(Table::Settings, &suppression_key(previous))?;
    }
    Ok(())
}
