//! Plan pages: sorted lists of a reclamation plan as unified `CFSPAGE\n` `PageList`s
//! (`PageKind::DeadPacks = 64`, `RepackedPacks = 65`, `SupersededObjects = 66`,
//! branched by `PageKind::PageListBranch = 16`, `FORMAT.md §6.4`).

use super::retained_state::PageList;
use super::*;
use crate::core::format::page_frame::{self, PageKind};
use crate::core::index::object_name::SupersededObjectRef;
use crate::core::index::{KeyEpoch, PackId, StoreId};
use std::collections::BTreeSet;

/// Largest physical plan page (8 MiB).
pub(in crate::core) const PAGE_MAX_BYTES: usize = page_frame::PAGE_MAX_BYTES;

const OVERHEAD: usize = page_frame::OVERHEAD_BYTES;
const LEAF_PREFIX_BYTES: usize = 16 + 4; // store_id16 ‖ u32be(count)
const PACK_ID_BYTES: usize = 80;
const HASH_ALG_BLAKE3: u32 = 1;
const SURVIVOR_BYTES: usize = 4 + 32 + PACK_ID_BYTES; // u32be(hash_alg) ‖ unit_id32 ‖ survivor_pack80
const REPACKED_HEADER_BYTES: usize = PACK_ID_BYTES + 4;
const MAX_REPACKED_UNITS: usize = 32_768;

/// Whether one repacked entry fits in a leaf at the format's page limit.
pub(in crate::core) fn repacked_entry_fits(units: usize) -> bool {
    (1..=MAX_REPACKED_UNITS).contains(&units)
        && OVERHEAD + LEAF_PREFIX_BYTES + REPACKED_HEADER_BYTES + units * SURVIVOR_BYTES
            <= PAGE_MAX_BYTES
}

/// One live unit and the survivor pack that keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct Survivor {
    /// Unit identity (BLAKE3, `hash_alg = 1`).
    pub hash: [u8; 32],
    /// Survivor pack identity.
    pub pack: PackId,
}

/// A pack to delete after keeping its listed units in other packs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct RepackedPack {
    pub pack: PackId,
    pub units: Vec<Survivor>,
}

impl RepackedPack {
    fn encoded_len(&self) -> usize {
        REPACKED_HEADER_BYTES.saturating_add(self.units.len().saturating_mul(SURVIVOR_BYTES))
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        if self.units.is_empty()
            || self.units.len() > MAX_REPACKED_UNITS
            || self
                .units
                .windows(2)
                .any(|pair| pair[0].hash >= pair[1].hash)
        {
            return Err(invalid(
                "Repacked pack units are empty, oversized, unsorted or repeated",
            ));
        }
        let count =
            u32::try_from(self.units.len()).map_err(|_| invalid("Too many repacked pack units"))?;
        out.extend_from_slice(&self.pack.to_bytes());
        out.extend_from_slice(&count.to_be_bytes());
        for unit in &self.units {
            out.extend_from_slice(&HASH_ALG_BLAKE3.to_be_bytes());
            out.extend_from_slice(&unit.hash);
            out.extend_from_slice(&unit.pack.to_bytes());
        }
        Ok(())
    }
}

fn parse_repacked_entry(bytes: &[u8]) -> Result<(RepackedPack, &[u8])> {
    use crate::core::helpers::try_bytes_into;
    let (header, rest) = bytes
        .split_first_chunk::<REPACKED_HEADER_BYTES>()
        .ok_or_else(|| invalid("Truncated repacked pack entry"))?;
    let pack = PackId::from_bytes(&header[..PACK_ID_BYTES])?;
    let count = u32::from_be_bytes(try_bytes_into(&header[PACK_ID_BYTES..])?) as usize;
    if count == 0 || count > MAX_REPACKED_UNITS || count > rest.len() / SURVIVOR_BYTES {
        return Err(invalid("Invalid repacked pack unit count"));
    }
    let (units_raw, rest) = rest.split_at(count * SURVIVOR_BYTES);
    let mut units = Vec::with_capacity(count);
    for chunk in units_raw.chunks_exact(SURVIVOR_BYTES) {
        let hash_alg = u32::from_be_bytes(try_bytes_into(&chunk[..4])?);
        match hash_alg {
            0 => return Err(invalid("Zero survivor unit hash algorithm")),
            HASH_ALG_BLAKE3 => {}
            other => {
                return Err(Error::Unsupported(format!(
                    "Unsupported survivor unit hash algorithm {other}"
                )));
            }
        }
        let hash: [u8; 32] = try_bytes_into(&chunk[4..36])?;
        if units
            .last()
            .is_some_and(|prev: &Survivor| prev.hash >= hash)
        {
            return Err(invalid("Repacked pack units are unsorted or repeated"));
        }
        let survivor_pack = PackId::from_bytes(&chunk[36..])?;
        units.push(Survivor {
            hash,
            pack: survivor_pack,
        });
    }
    Ok((RepackedPack { pack, units }, rest))
}

fn encode_dead_packs_leaf(store: StoreId, packs: &[PackId]) -> Result<Vec<u8>> {
    if packs.is_empty() || packs.windows(2).any(|p| p[0] >= p[1]) {
        return Err(invalid("Invalid dead-packs leaf"));
    }
    let count = u32::try_from(packs.len()).map_err(|_| invalid("Dead-packs count overflow"))?;
    let mut out = Vec::with_capacity(LEAF_PREFIX_BYTES + packs.len() * PACK_ID_BYTES);
    out.extend_from_slice(&store.0);
    out.extend_from_slice(&count.to_be_bytes());
    for pack in packs {
        out.extend_from_slice(&pack.to_bytes());
    }
    Ok(out)
}

fn decode_dead_packs_leaf(expected_store: StoreId, bytes: &[u8]) -> Result<Vec<PackId>> {
    let (store_bytes, rest) = bytes
        .split_first_chunk::<16>()
        .ok_or_else(|| invalid("Truncated dead-packs leaf"))?;
    if StoreId(*store_bytes) != expected_store {
        return Err(invalid("Dead-packs leaf belongs to another store"));
    }
    let (count_bytes, rest) = rest
        .split_first_chunk::<4>()
        .ok_or_else(|| invalid("Truncated dead-packs leaf count"))?;
    let count = u32::from_be_bytes(*count_bytes) as usize;
    if count == 0 || rest.len() != count * PACK_ID_BYTES {
        return Err(invalid("Invalid dead-packs leaf count"));
    }
    let mut packs = Vec::with_capacity(count);
    for chunk in rest.chunks_exact(PACK_ID_BYTES) {
        let pack = PackId::from_bytes(chunk)?;
        if packs.last().is_some_and(|prev| *prev >= pack) {
            return Err(invalid("Dead packs are unsorted or repeated"));
        }
        packs.push(pack);
    }
    Ok(packs)
}

fn encode_repacked_leaf(store: StoreId, entries: &[RepackedPack]) -> Result<Vec<u8>> {
    if entries.is_empty() || entries.windows(2).any(|p| p[0].pack >= p[1].pack) {
        return Err(invalid("Invalid repacked-packs leaf"));
    }
    let count = u32::try_from(entries.len()).map_err(|_| invalid("Repacked count overflow"))?;
    let mut out = Vec::with_capacity(LEAF_PREFIX_BYTES);
    out.extend_from_slice(&store.0);
    out.extend_from_slice(&count.to_be_bytes());
    for entry in entries {
        entry.encode(&mut out)?;
    }
    Ok(out)
}

fn decode_repacked_leaf(expected_store: StoreId, bytes: &[u8]) -> Result<Vec<RepackedPack>> {
    let (store_bytes, rest) = bytes
        .split_first_chunk::<16>()
        .ok_or_else(|| invalid("Truncated repacked-packs leaf"))?;
    if StoreId(*store_bytes) != expected_store {
        return Err(invalid("Repacked-packs leaf belongs to another store"));
    }
    let (count_bytes, mut rest) = rest
        .split_first_chunk::<4>()
        .ok_or_else(|| invalid("Truncated repacked-packs leaf count"))?;
    let count = u32::from_be_bytes(*count_bytes) as usize;
    if count == 0 || count > rest.len() / (REPACKED_HEADER_BYTES + SURVIVOR_BYTES) {
        return Err(invalid("Invalid repacked-packs leaf count"));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let (entry, tail) = parse_repacked_entry(rest)?;
        if entries
            .last()
            .is_some_and(|prev: &RepackedPack| prev.pack >= entry.pack)
        {
            return Err(invalid("Repacked packs are unsorted or repeated"));
        }
        entries.push(entry);
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(invalid("Trailing bytes in repacked-packs leaf"));
    }
    Ok(entries)
}

/// Encode a `SupersededObjectRef` to its canonical binary bytes for ordering comparison.
pub(in crate::core) fn superseded_sort_key(name: &ObjectName) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(SupersededObjectRef::MANIFEST_BYTES);
    SupersededObjectRef::from_object_name(name)?.encode(&mut bytes)?;
    Ok(bytes)
}

fn encode_superseded_leaf(store: StoreId, encoded_entries: &[Vec<u8>]) -> Result<Vec<u8>> {
    if encoded_entries.is_empty() || encoded_entries.windows(2).any(|p| p[0] >= p[1]) {
        return Err(invalid("Invalid superseded-objects leaf"));
    }
    let count =
        u32::try_from(encoded_entries.len()).map_err(|_| invalid("Superseded count overflow"))?;
    let total: usize = encoded_entries.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(LEAF_PREFIX_BYTES + total);
    out.extend_from_slice(&store.0);
    out.extend_from_slice(&count.to_be_bytes());
    for entry in encoded_entries {
        out.extend_from_slice(entry);
    }
    Ok(out)
}

fn decode_superseded_leaf(
    expected_store: StoreId,
    bytes: &[u8],
) -> Result<Vec<(Vec<u8>, ObjectName)>> {
    let (store_bytes, rest) = bytes
        .split_first_chunk::<16>()
        .ok_or_else(|| invalid("Truncated superseded-objects leaf"))?;
    if StoreId(*store_bytes) != expected_store {
        return Err(invalid("Superseded-objects leaf belongs to another store"));
    }
    let (count_bytes, mut rest) = rest
        .split_first_chunk::<4>()
        .ok_or_else(|| invalid("Truncated superseded-objects leaf count"))?;
    let count = u32::from_be_bytes(*count_bytes) as usize;
    if count == 0 || count > rest.len() / SupersededObjectRef::PAGE_BYTES {
        return Err(invalid("Invalid superseded-objects leaf count"));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let before = rest;
        let (reference, tail) = SupersededObjectRef::decode_next(rest)?;
        let raw = before[..before.len() - tail.len()].to_vec();
        if entries
            .last()
            .is_some_and(|(prev_raw, _): &(Vec<u8>, ObjectName)| *prev_raw >= raw)
        {
            return Err(invalid(
                "Superseded object references are unsorted or repeated",
            ));
        }
        entries.push((raw, reference.to_object_name()));
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(invalid("Trailing bytes in superseded-objects leaf"));
    }
    Ok(entries)
}

/// The epoch whose index key opens a plan page (`CFSPAGE\n`), read before authentication.
pub(in crate::core) fn epoch_of(bytes: &[u8]) -> Result<KeyEpoch> {
    Ok(page_frame::peek_header(bytes)?.key_epoch)
}

/// A built plan's inline `PageList`s, sealed pages in upload order, and totals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct Tree {
    pub dead_packs: PageList,
    pub repacked_packs: PageList,
    pub superseded_objects: PageList,
    pub pages: Vec<(ObjectName, Vec<u8>)>,
    pub count: u64,
    pub bytes: u64,
}

/// Build the sorted `PageList` trees for a Format-1 `ReclamationPlan`.
#[allow(clippy::too_many_arguments)]
pub(in crate::core) fn build(
    vault: VaultId,
    epoch: KeyEpoch,
    key: &[u8; 32],
    store: StoreId,
    packs: &[PackId],
    repacked: &[RepackedPack],
    page_limit: usize,
) -> Result<Tree> {
    build_with_superseded(vault, epoch, key, store, packs, repacked, &[], page_limit)
}

#[allow(clippy::too_many_arguments)]
pub(in crate::core) fn build_with_superseded(
    vault: VaultId,
    epoch: KeyEpoch,
    key: &[u8; 32],
    store: StoreId,
    packs: &[PackId],
    repacked: &[RepackedPack],
    superseded: &[ObjectName],
    page_limit: usize,
) -> Result<Tree> {
    if packs.is_empty() && repacked.is_empty() && superseded.is_empty() {
        return Err(invalid("Reclamation plan has no targets"));
    }
    if packs.windows(2).any(|pair| pair[0] >= pair[1])
        || repacked.windows(2).any(|pair| pair[0].pack >= pair[1].pack)
    {
        return Err(invalid("Plan packs are unsorted or repeated"));
    }
    if repacked
        .iter()
        .any(|entry| packs.binary_search(&entry.pack).is_ok())
    {
        return Err(invalid("Pack appears in more than one plan section"));
    }
    let encoded_superseded = superseded
        .iter()
        .map(superseded_sort_key)
        .collect::<Result<Vec<_>>>()?;
    if encoded_superseded.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(invalid(
            "Superseded object references are unsorted or repeated",
        ));
    }
    if page_limit > PAGE_MAX_BYTES || page_limit <= OVERHEAD + LEAF_PREFIX_BYTES {
        return Err(invalid("Plan page limit is out of range"));
    }

    let mut pages = Vec::new();
    let seal_leaf = |kind: PageKind, plain: &[u8], pages: &mut Vec<(ObjectName, Vec<u8>)>| {
        let wire = page_frame::seal_kind(vault, epoch, kind, key, plain, None)?;
        if wire.len() > page_limit {
            return Err(invalid("Plan leaf exceeds page limit"));
        }
        let name = ObjectName::checkpoint_data(&wire)?;
        pages.push((name, wire));
        Ok(name)
    };

    let dead_packs = if packs.is_empty() {
        PageList::default()
    } else {
        let capacity = (page_limit - OVERHEAD - LEAF_PREFIX_BYTES) / PACK_ID_BYTES;
        if capacity == 0 {
            return Err(invalid("Plan page limit cannot fit a dead-pack entry"));
        }
        let mut leaves = Vec::new();
        for chunk in packs.chunks(capacity) {
            let plain = encode_dead_packs_leaf(store, chunk)?;
            leaves.push(seal_leaf(PageKind::DeadPacks, &plain, &mut pages)?);
        }
        retained_state::build_page_list(vault, epoch, key, leaves, |name, wire| {
            pages.push((name, wire));
            Ok(())
        })?
    };

    let repacked_packs = if repacked.is_empty() {
        PageList::default()
    } else {
        let mut leaves = Vec::new();
        let mut remaining = repacked;
        while !remaining.is_empty() {
            let mut size = OVERHEAD + LEAF_PREFIX_BYTES;
            let end = remaining
                .iter()
                .take_while(|entry| {
                    size = size.saturating_add(entry.encoded_len());
                    size <= page_limit
                })
                .count();
            if end == 0 {
                return Err(invalid("Repacked pack entry exceeds page limit"));
            }
            let (chunk, tail) = remaining.split_at(end);
            let plain = encode_repacked_leaf(store, chunk)?;
            leaves.push(seal_leaf(PageKind::RepackedPacks, &plain, &mut pages)?);
            remaining = tail;
        }
        retained_state::build_page_list(vault, epoch, key, leaves, |name, wire| {
            pages.push((name, wire));
            Ok(())
        })?
    };

    let superseded_objects = if encoded_superseded.is_empty() {
        PageList::default()
    } else {
        let mut leaves = Vec::new();
        let mut remaining = encoded_superseded.as_slice();
        while !remaining.is_empty() {
            let mut size = OVERHEAD + LEAF_PREFIX_BYTES;
            let end = remaining
                .iter()
                .take_while(|entry| {
                    size = size.saturating_add(entry.len());
                    size <= page_limit
                })
                .count();
            if end == 0 {
                return Err(invalid("Superseded object entry exceeds page limit"));
            }
            let (chunk, tail) = remaining.split_at(end);
            let plain = encode_superseded_leaf(store, chunk)?;
            leaves.push(seal_leaf(PageKind::SupersededObjects, &plain, &mut pages)?);
            remaining = tail;
        }
        retained_state::build_page_list(vault, epoch, key, leaves, |name, wire| {
            pages.push((name, wire));
            Ok(())
        })?
    };

    Ok(Tree {
        dead_packs,
        repacked_packs,
        superseded_objects,
        pages,
        count: (packs.len() + repacked.len() + superseded.len()) as u64,
        bytes: total_target_bytes(
            packs
                .iter()
                .copied()
                .chain(repacked.iter().map(|entry| entry.pack)),
            superseded,
        )?,
    })
}

fn total_pack_bytes(packs: impl Iterator<Item = PackId>) -> Result<u64> {
    packs
        .map(|pack| pack.length_bytes())
        .try_fold(0u64, |total, length| {
            total
                .checked_add(length)
                .ok_or_else(|| invalid("Plan pack byte count overflow"))
        })
}

fn total_target_bytes(
    packs: impl Iterator<Item = PackId>,
    superseded: &[ObjectName],
) -> Result<u64> {
    superseded
        .iter()
        .try_fold(total_pack_bytes(packs)?, |total, name| {
            let (_, length) = name
                .expected_content()
                .ok_or_else(|| invalid("Superseded object is missing its exact length"))?;
            total
                .checked_add(length)
                .ok_or_else(|| invalid("Plan byte count overflow"))
        })
}

/// The verified contents and `k/` page set of a `ReclamationPlan`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct Verified {
    pub packs: Vec<PackId>,
    pub repacked: Vec<RepackedPack>,
    pub superseded: Vec<ObjectName>,
    pub bytes: u64,
    pub pages: BTreeSet<ObjectName>,
}

impl Verified {
    pub fn pack_ids(&self) -> impl Iterator<Item = PackId> + '_ {
        self.packs
            .iter()
            .copied()
            .chain(self.repacked.iter().map(|entry| entry.pack))
    }

    pub fn count(&self) -> u64 {
        (self.packs.len() + self.repacked.len() + self.superseded.len()) as u64
    }
}

/// Fetch and verify all three `PageList`s of a Format-1 `ReclamationPlan`.
///
/// `Error::NotFound` means a page or its key is unavailable, so a signer must not
/// vote; `Error::Corrupted` means the plan's pages are invalid and it is rejected.
pub(in crate::core) fn verify(
    vault: VaultId,
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    plan: &ReclamationPlan,
    fetch: &mut dyn FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<Verified> {
    let verified = verify_pages(vault, keys, plan, fetch)?;
    if verified.count() != plan.delete_count || verified.bytes != plan.delete_bytes {
        return Err(invalid("Plan totals differ from verified pages"));
    }
    Ok(verified)
}

/// Fetch and verify all three `PageList`s of a `ReclamationPlan` without comparing
/// against `plan.delete_count` / `plan.delete_bytes` (used when building the record).
pub(in crate::core) fn verify_pages(
    vault: VaultId,
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    plan: &ReclamationPlan,
    fetch: &mut dyn FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<Verified> {
    plan.validate()?;
    let mut verified = Verified {
        packs: Vec::new(),
        repacked: Vec::new(),
        superseded: Vec::new(),
        bytes: 0,
        pages: BTreeSet::new(),
    };

    // 1. Dead packs (PageKind::DeadPacks = 64)
    let (all_dead, dead_leaves) = retained_state::walk_page_list_with_keys(
        vault,
        keys,
        &plan.dead_packs,
        &mut |name: ObjectName| fetch(&name),
    )?;
    verified.pages.extend(all_dead);
    for leaf in dead_leaves {
        let plain = fetch_and_open_leaf(vault, keys, PageKind::DeadPacks, leaf, fetch)?;
        let entries = decode_dead_packs_leaf(plan.store, &plain)?;
        if let (Some(last), Some(first)) = (verified.packs.last(), entries.first())
            && last >= first
        {
            return Err(invalid("Dead packs are unsorted or repeated across leaves"));
        }
        verified.packs.extend(entries);
    }

    // 2. Repacked packs (PageKind::RepackedPacks = 65)
    let (all_repacked, repacked_leaves) = retained_state::walk_page_list_with_keys(
        vault,
        keys,
        &plan.repacked_packs,
        &mut |name: ObjectName| fetch(&name),
    )?;
    verified.pages.extend(all_repacked);
    for leaf in repacked_leaves {
        let plain = fetch_and_open_leaf(vault, keys, PageKind::RepackedPacks, leaf, fetch)?;
        let entries = decode_repacked_leaf(plan.store, &plain)?;
        if let (Some(last), Some(first)) = (verified.repacked.last(), entries.first())
            && last.pack >= first.pack
        {
            return Err(invalid(
                "Repacked packs are unsorted or repeated across leaves",
            ));
        }
        verified.repacked.extend(entries);
    }

    // 3. Superseded objects (PageKind::SupersededObjects = 66)
    let (all_superseded, superseded_leaves) = retained_state::walk_page_list_with_keys(
        vault,
        keys,
        &plan.superseded_objects,
        &mut |name: ObjectName| fetch(&name),
    )?;
    verified.pages.extend(all_superseded);
    let mut last_superseded_raw: Option<Vec<u8>> = None;
    for leaf in superseded_leaves {
        let plain = fetch_and_open_leaf(vault, keys, PageKind::SupersededObjects, leaf, fetch)?;
        let entries = decode_superseded_leaf(plan.store, &plain)?;
        for (raw, name) in entries {
            if last_superseded_raw
                .as_ref()
                .is_some_and(|prev| *prev >= raw)
            {
                return Err(invalid(
                    "Superseded object references are unsorted or repeated across leaves",
                ));
            }
            last_superseded_raw = Some(raw);
            verified.superseded.push(name);
        }
    }

    if verified
        .repacked
        .iter()
        .any(|entry| verified.packs.binary_search(&entry.pack).is_ok())
    {
        return Err(invalid("Pack appears in more than one plan section"));
    }
    if verified
        .superseded
        .iter()
        .any(|name| verified.pages.contains(name))
    {
        return Err(invalid("Plan supersedes a page of its own proof"));
    }
    verified.bytes = total_target_bytes(verified.pack_ids(), &verified.superseded)?;
    Ok(verified)
}

fn fetch_and_open_leaf(
    vault: VaultId,
    keys: &dyn Fn(KeyEpoch) -> Option<[u8; 32]>,
    kind: PageKind,
    name: ObjectName,
    fetch: &mut dyn FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<Vec<u8>> {
    if !matches!(name, ObjectName::CheckpointData { .. }) {
        return Err(invalid("Plan leaf name is not a page object"));
    }
    let bytes = fetch(&name)?.ok_or_else(|| Error::NotFound("Plan page is unavailable".into()))?;
    if !name.matches_payload(&bytes) {
        return Err(invalid("Plan page differs from its name"));
    }
    let header = page_frame::peek_header(&bytes)?;
    let key = keys(header.key_epoch)
        .ok_or_else(|| Error::NotFound("Plan page index key is unavailable".into()))?;
    let opened = page_frame::open_kind(vault, kind, &bytes, &key)?;
    Ok(opened.plaintext.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::DeviceId;
    use std::collections::BTreeMap;

    const VAULT: VaultId = VaultId([1; 16]);
    const EPOCH: KeyEpoch = KeyEpoch([2; 32]);
    const KEY: [u8; 32] = [3; 32];
    const ANCHOR: [u8; 32] = [4; 32];
    const STORE: StoreId = StoreId([5; 16]);

    fn pack(slot: u64) -> PackId {
        PackId::new(DeviceId([6; 32]), slot, [slot as u8; 32], 100 + slot).unwrap()
    }

    fn packs(count: u64) -> Vec<PackId> {
        (1..=count).map(pack).collect()
    }

    #[test]
    fn plan_pages_round_trip_and_reject_cross_store_leaf() -> Result<()> {
        let dead = packs(5);
        let repacked = vec![RepackedPack {
            pack: pack(10),
            units: vec![
                Survivor {
                    hash: [1; 32],
                    pack: pack(20),
                },
                Survivor {
                    hash: [2; 32],
                    pack: pack(21),
                },
            ],
        }];
        let mut superseded = vec![
            ObjectName::CheckpointData {
                hash: [9; 32],
                len: 256,
            },
            ObjectName::Recovery {
                hash: [8; 32],
                len: 512,
            },
        ];
        superseded.sort_by_key(|n| superseded_sort_key(n).unwrap());

        let tree = build_with_superseded(
            VAULT,
            EPOCH,
            &KEY,
            STORE,
            &dead,
            &repacked,
            &superseded,
            PAGE_MAX_BYTES,
        )?;
        let store: BTreeMap<_, _> = tree.pages.into_iter().collect();
        let plan = ReclamationPlan {
            previous_anchor: ANCHOR,
            store: STORE,
            dead_packs: tree.dead_packs,
            repacked_packs: tree.repacked_packs,
            superseded_objects: tree.superseded_objects,
            delete_count: tree.count,
            delete_bytes: tree.bytes,
            not_before_epoch_ms: 0,
        };
        let verified = verify(VAULT, &|e| (e == EPOCH).then_some(KEY), &plan, &mut |n| {
            Ok(store.get(n).cloned())
        })?;
        assert_eq!(verified.packs, dead);
        assert_eq!(verified.repacked, repacked);
        assert_eq!(verified.superseded, superseded);

        // Cross-store plan page rejection: reusing pages sealed for STORE under another store_id fails.
        let mut wrong_store = plan.clone();
        wrong_store.store = StoreId([99; 16]);
        assert!(
            verify(
                VAULT,
                &|e| (e == EPOCH).then_some(KEY),
                &wrong_store,
                &mut |n| Ok(store.get(n).cloned()),
            )
            .is_err()
        );
        Ok(())
    }
}
