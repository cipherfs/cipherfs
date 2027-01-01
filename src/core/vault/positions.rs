//! Device roles, published synchronization positions and content availability.
//!
//! Every device publishes its own [`SyncPosition`]: how far it has applied
//! each device's log (index frontier), how far it holds all content of those
//! logs (content frontier) and how far each content store holds them. Each
//! entry is normalized to the highest segment at or below it that carries a
//! version, so a position segment never changes anyone's position and two
//! devices cannot keep republishing in response to each other.
//!
//! A full device D holds version v from origin O at seq s when
//! `D.content_frontier[O] >= s`; a store holds it when some device reported
//! `store_frontier[O] >= s`. A catching-up full device therefore holds only
//! what its content frontier covers, like a partial device.

use super::*;
use crate::core::index::{StoreId, SyncPosition};
use crate::core::storage::metadata_store::ReadTx;
use std::collections::{BTreeSet, HashSet};

/// A place that holds a version's content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Holder {
    /// A member device.
    Device(DeviceId),
    /// A content store.
    Store(StoreId),
}

/// A member device as this device knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Device identity.
    pub device: DeviceId,
    /// Member name.
    pub name: String,
    /// Content role.
    pub role: Role,
    /// Whether this is the local device.
    pub is_self: bool,
    /// Revoked devices remain visible for history.
    pub revoked: bool,
    /// Recovery device can read/write; management awaits independent sync approval.
    pub recovery_pending: bool,
    /// Highest accepted historical publication when revoked.
    pub accepted_through_seq: Option<u64>,
    /// Time of its latest published position, Unix epoch milliseconds.
    pub last_sync_ms: Option<u64>,
    /// Per-device applied log positions.
    pub index_frontier: Vec<(DeviceId, u64)>,
    /// Per-device positions whose content it holds completely.
    pub content_frontier: Vec<(DeviceId, u64)>,
    /// A full device whose content lags its index; it counts as partial
    /// for the versions it has not caught up with.
    pub catching_up: bool,
}

/// A value-only local-content cursor bound to its vault.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OnlyLocalContinuation {
    vault_id: VaultId,
    after_version: VersionId,
    after_carrier_device: DeviceId,
    after_segment_seq: u64,
    after_record_ordinal: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct OnlyLocalOccurrence {
    version: VersionId,
    carrier_device: DeviceId,
    segment_seq: u64,
    // Ordinal in the carrier's persisted version list, including duplicates.
    record_ordinal: u64,
}

impl OnlyLocalContinuation {
    fn occurrence(&self) -> OnlyLocalOccurrence {
        OnlyLocalOccurrence {
            version: self.after_version,
            carrier_device: self.after_carrier_device,
            segment_seq: self.after_segment_seq,
            record_ordinal: self.after_record_ordinal,
        }
    }
}

/// A bounded page of version occurrences held only by this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnlyLocalPage {
    /// Total eligible rows in this call's current view, before the cursor.
    pub total_count: u64,
    /// At most the requested limit, ordered by version, carrier, sequence and
    /// occurrence ordinal. Repeated identities remain separate, as in the
    /// complete only_local_versions view.
    pub entries: Vec<VersionId>,
    /// Continue the same vault's current content-holder view.
    pub continuation: Option<OnlyLocalContinuation>,
}

fn as_map(entries: &[(DeviceId, u64)]) -> BTreeMap<DeviceId, u64> {
    entries.iter().copied().collect()
}

fn as_vec(map: BTreeMap<DeviceId, u64>) -> Vec<(DeviceId, u64)> {
    map.into_iter().filter(|(_, seq)| *seq > 0).collect()
}

fn normalized(tx: &impl TxRead, map: BTreeMap<DeviceId, u64>) -> Result<BTreeMap<DeviceId, u64>> {
    map.into_iter()
        .map(|(device, seq)| Ok((device, tx.last_version_seq(&device, seq)?)))
        .collect()
}

/// Applied log position per device, normalized.
pub(in crate::core) fn index_frontier(tx: &impl TxRead) -> Result<BTreeMap<DeviceId, u64>> {
    let raw = tx
        .all_frontiers()?
        .into_iter()
        .map(|(device, entry)| (device, entry.applied_seq))
        .collect();
    normalized(tx, raw)
}

/// Raw content marks per device.
pub(in crate::core) fn content_marks(tx: &impl TxRead) -> Result<BTreeMap<DeviceId, u64>> {
    tx.range_raw(Table::ContentMarks, &[], None, usize::MAX)?
        .into_iter()
        .map(|(key, value)| {
            Ok((
                DeviceId(crate::core::helpers::try_bytes_into(&key)?),
                u64::decode_wire(&value)?,
            ))
        })
        .collect()
}

/// Raw per-store content marks (unfolded).
fn raw_store_marks(tx: &impl TxRead) -> Result<Vec<(StoreId, BTreeMap<DeviceId, u64>)>> {
    let mut output = Vec::new();
    for (key, value) in tx.range_raw(Table::ContentStores, &[], None, usize::MAX)? {
        <()>::decode_wire(&value)?;
        let store = StoreId(crate::core::helpers::try_bytes_into(&key)?);
        let marks = super::sync::read_store_marks(tx, &store, true)?;
        output.push((store, marks));
    }
    Ok(output)
}

/// Per content store, how far it holds each device's log (normalized).
pub(in crate::core) fn store_frontiers(
    tx: &impl TxRead,
) -> Result<Vec<(StoreId, Vec<(DeviceId, u64)>)>> {
    raw_store_marks(tx)?
        .into_iter()
        .map(|(store, marks)| Ok((store, as_vec(normalized(tx, marks)?))))
        .collect()
}

/// Exact base-anchor cut map (`cut[author].seq`) for `SyncPosition` relative
/// encoding and expansion (`FORMAT.md §7.6`). Never folds `base_anchor` to the
/// last version-bearing segment: when `base_anchor == genesis_hash`, the
/// genesis author is `1` and all others are `0`.
pub(in crate::core) fn base_map_for_source_base(
    tx: &impl TxRead,
    base: crate::core::index::SourceBase,
    reference: Option<crate::core::index::SegmentRef>,
) -> Result<BTreeMap<DeviceId, u64>> {
    let trust_anchor = tx.identity()?.trust_anchor;
    match base {
        crate::core::index::SourceBase::Genesis => Ok(BTreeMap::new()),
        crate::core::index::SourceBase::Anchor(anchor) if anchor == trust_anchor.genesis_hash => {
            Ok(BTreeMap::from([(trust_anchor.genesis_device, 1)]))
        }
        crate::core::index::SourceBase::Anchor(anchor) => {
            let cut = match reference {
                Some(source) => crate::core::storage::source_clocks::base_cut(tx, base, source)?,
                None => crate::core::storage::anchor_archive::cut_for_anchor(tx, anchor)?,
            };
            Ok(cut
                .frontier
                .into_iter()
                .map(|tip| (tip.device, tip.seq))
                .collect())
        }
    }
}

/// Current head anchor cut as a map from author to exact cut sequence, for
/// encoding new relative [`PositionList`] values (`FORMAT.md §7.6`).
pub(in crate::core) fn current_base_map(tx: &impl TxRead) -> Result<BTreeMap<DeviceId, u64>> {
    let genesis = tx.identity()?.trust_anchor.genesis_hash;
    let base =
        crate::core::storage::anchor_archive::head_header(tx)?.map_or(genesis, |head| head.hash);
    base_map_for_source_base(tx, crate::core::index::SourceBase::Anchor(base), None)
}

/// Exact base anchor cut of an already-applied segment `(device, seq)`.
fn base_map_at(tx: &impl TxRead, device: DeviceId, seq: u64) -> Result<BTreeMap<DeviceId, u64>> {
    if seq == 0 {
        return current_base_map(tx);
    }
    let Some(hash) = tx.segment_hash(&device, seq)? else {
        return Ok(BTreeMap::new());
    };
    let reference = crate::core::index::SegmentRef { device, seq, hash };
    let base = crate::core::storage::source_clocks::base_context(tx, reference)?;
    base_map_for_source_base(tx, base, Some(reference))
}

/// Anti-ping-pong folding of a held content/store sequence `held_seq` for
/// `device` against `base_seq = base_cut[device]` (`FORMAT.md §7.6`):
/// - `held_seq < base_seq`: fold to last version-bearing segment in `[1, held_seq]` (or `0`).
/// - `held_seq >= base_seq`: fold to last version-bearing segment in `(base_seq, held_seq]`,
///   or directly to `base_seq` if none exists in `(base_seq, held_seq]`.
fn fold_seq(tx: &impl TxRead, device: &DeviceId, held_seq: u64, base_seq: u64) -> Result<u64> {
    if held_seq == 0 {
        return Ok(0);
    }
    if held_seq < base_seq {
        return tx.last_version_seq(device, held_seq);
    }
    let last = tx.last_version_seq(device, held_seq)?;
    Ok(if last > base_seq { last } else { base_seq })
}

fn fold_against_base(
    tx: &impl TxRead,
    marks: BTreeMap<DeviceId, u64>,
    base: &BTreeMap<DeviceId, u64>,
) -> Result<BTreeMap<DeviceId, u64>> {
    let mut folded = BTreeMap::new();
    for (device, held_seq) in marks {
        let base_seq = base.get(&device).copied().unwrap_or(0);
        let seq = fold_seq(tx, &device, held_seq, base_seq)?;
        if seq > 0 {
            folded.insert(device, seq);
        }
    }
    Ok(folded)
}

/// Expanded content and store frontiers of a stored `SyncPosition`.
struct ExpandedPosition {
    content: BTreeMap<DeviceId, u64>,
    stores: Vec<(StoreId, BTreeMap<DeviceId, u64>)>,
}

impl ExpandedPosition {
    fn from_absolute(position: &SyncPosition) -> Self {
        let empty = BTreeMap::new();
        Self {
            content: position.content.expand(&empty),
            stores: position
                .stores
                .iter()
                .map(|(store, list)| (*store, list.expand(&empty)))
                .collect(),
        }
    }

    fn to_absolute(&self) -> SyncPosition {
        SyncPosition {
            content: crate::core::index::PositionList {
                rest_at_base: false,
                entries: as_vec(self.content.clone()),
            },
            stores: self
                .stores
                .iter()
                .map(|(store, map)| {
                    (
                        *store,
                        crate::core::index::PositionList {
                            rest_at_base: false,
                            entries: as_vec(map.clone()),
                        },
                    )
                })
                .collect(),
        }
    }

    fn encode_relative(&self, base: &BTreeMap<DeviceId, u64>) -> SyncPosition {
        SyncPosition {
            content: crate::core::index::PositionList::encode_shortest(&self.content, base),
            stores: self
                .stores
                .iter()
                .map(|(store, map)| {
                    (
                        *store,
                        crate::core::index::PositionList::encode_shortest(map, base),
                    )
                })
                .collect(),
        }
    }
}

/// Expand any relative `PositionList` inside `position` against `base` into
/// absolute form (`rest_at_base = false`) for anchor-independent pending storage.
pub(in crate::core) fn expand_sync_position_to_absolute(
    position: &SyncPosition,
    base: &BTreeMap<DeviceId, u64>,
) -> SyncPosition {
    let expanded = ExpandedPosition {
        content: position.content.expand(base),
        stores: position
            .stores
            .iter()
            .map(|(store, list)| (*store, list.expand(base)))
            .collect(),
    };
    expanded.to_absolute()
}

/// Encode an absolute pending `SyncPosition` (`rest_at_base = false`) against
/// the sealing segment's chosen `base_anchor` cut via `encode_shortest`.
pub(in crate::core) fn encode_sync_position_for_base(
    position: &SyncPosition,
    base: &BTreeMap<DeviceId, u64>,
) -> SyncPosition {
    ExpandedPosition::from_absolute(position).encode_relative(base)
}

fn expand_position(
    tx: &impl TxRead,
    device: DeviceId,
    seq: u64,
    position: &SyncPosition,
) -> Result<ExpandedPosition> {
    let base = base_map_at(tx, device, seq)?;
    let content = position.content.expand(&base);
    let stores = position
        .stores
        .iter()
        .map(|(store, list)| (*store, list.expand(&base)))
        .collect();
    Ok(ExpandedPosition { content, stores })
}

fn current_expanded_position(
    tx: &impl TxRead,
    base: &BTreeMap<DeviceId, u64>,
) -> Result<ExpandedPosition> {
    let content = fold_against_base(tx, content_marks(tx)?, base)?;
    let stores = raw_store_marks(tx)?
        .into_iter()
        .map(|(store, marks)| Ok((store, fold_against_base(tx, marks, base)?)))
        .collect::<Result<Vec<_>>>()?;
    Ok(ExpandedPosition { content, stores })
}

/// This device's position as it would be published now (folded and encoded
/// relative to the current head anchor).
fn current_position(tx: &impl TxRead) -> Result<SyncPosition> {
    let base = current_base_map(tx)?;
    Ok(current_expanded_position(tx, &base)?.encode_relative(&base))
}

fn same_expanded(left: &ExpandedPosition, right: &ExpandedPosition) -> bool {
    left.content == right.content && left.stores == right.stores
}

fn normalized_expanded(tx: &impl TxRead, pos: &ExpandedPosition) -> Result<ExpandedPosition> {
    let content = normalized(tx, pos.content.clone())?;
    let stores = pos
        .stores
        .iter()
        .map(|(store, marks)| Ok((*store, normalized(tx, marks.clone())?)))
        .collect::<Result<Vec<_>>>()?;
    Ok(ExpandedPosition { content, stores })
}

fn units_held(cas: &ContentAddressedStorage, body: &ContentBody) -> Result<bool> {
    for unit in &body.units {
        if !cas.has_cached_chunk(&unit.id)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether every version segment of `device` in `(after, through]` has all
/// its content locally; returns the highest seq up to which it does.
fn complete_through(
    tx: &impl TxRead,
    cas: &ContentAddressedStorage,
    role: Role,
    device: &DeviceId,
    after: u64,
    through: u64,
) -> Result<u64> {
    for seq in tx.version_seqs(device, after, through)? {
        for id in tx.seg_versions(device, seq)? {
            let Some(version) = tx.version(&id)? else {
                continue;
            };
            if tx.retired(&id)?.is_some() {
                continue;
            }
            if let Some(body) = version.record.content() {
                let complete = match role {
                    Role::Full => super::full_storage::contains_body(tx, body)?,
                    Role::Partial => units_held(cas, body)?,
                };
                if !complete {
                    return Ok(seq - 1);
                }
            }
        }
    }
    Ok(through)
}

impl VaultInner {
    /// Advance each device's content mark over segments whose content is
    /// now held locally.
    pub(in crate::core) fn advance_content_marks(&self) -> Result<()> {
        self.update_content_marks(self.own_role(), false)
    }

    /// Recheck the entire applied history after content may have been evicted.
    /// Old marks cannot prove that their content is still cached.
    pub(in crate::core) fn revalidate_content_marks(&self) -> Result<()> {
        self.update_content_marks(self.own_role(), true)
    }

    fn update_content_marks(&self, role: Role, revalidate: bool) -> Result<()> {
        let updates = {
            let tx = self.db.read()?;
            let marks = content_marks(&tx)?;
            let mut updates = Vec::new();
            for (device, entry) in tx.all_frontiers()? {
                let mark = marks.get(&device).copied().unwrap_or(0);
                if !revalidate && entry.applied_seq <= mark {
                    continue;
                }
                let after = if revalidate { 0 } else { mark };
                let next =
                    complete_through(&tx, &self.cas, role, &device, after, entry.applied_seq)?;
                if next != mark {
                    updates.push((device, next));
                }
            }
            updates
        };
        if updates.is_empty() {
            return Ok(());
        }
        let tx = self.db.write()?;
        for (device, mark) in updates {
            tx.put_plain(Table::ContentMarks, &device.0, &mark)?;
        }
        tx.commit()
    }

    /// Publish the live position while the caller holds the vault lock.
    pub(in crate::core) fn publish_sync_position(&mut self) -> Result<bool> {
        self.advance_content_marks()?;
        let (position, unchanged) = {
            let tx = self.db.read()?;
            let base = current_base_map(&tx)?;
            let current_expanded = current_expanded_position(&tx, &base)?;
            let pending_prev = crate::core::storage::pending::load(&tx, self.device_id)?
                .records
                .into_iter()
                .rev()
                .find_map(|record| match record {
                    IndexRecord::SyncPosition(value) => Some(value),
                    _ => None,
                });
            let prev_expanded = if let Some(prev) = pending_prev {
                if !prev.content.rest_at_base && prev.stores.iter().all(|(_, l)| !l.rest_at_base) {
                    Some(ExpandedPosition::from_absolute(&prev))
                } else {
                    Some(expand_position(&tx, self.device_id, 0, &prev)?)
                }
            } else if let Some((seq, prev)) = tx.sync_position(&self.device_id)? {
                Some(expand_position(&tx, self.device_id, seq, &prev)?)
            } else {
                None
            };
            let current_norm = normalized_expanded(&tx, &current_expanded)?;
            let unchanged = match prev_expanded.as_ref() {
                Some(prev) => same_expanded(&normalized_expanded(&tx, prev)?, &current_norm),
                None => false,
            };
            // Queue the expanded (absolute) position so sealing encodes it
            // relative to the actual `SegmentContext.base_anchor` chosen then.
            (current_expanded.to_absolute(), unchanged)
        };
        if unchanged {
            return Ok(false);
        }
        self.commit(vec![IndexRecord::SyncPosition(position)])?;
        Ok(true)
    }

    pub(in crate::core) fn own_role(&self) -> Role {
        self.membership
            .get(&self.device_id)
            .map_or(Role::Full, |member| member.role)
    }

    /// Per origin device, the highest seq some other holder covers.
    fn covered_elsewhere(&self, tx: &ReadTx<'_>) -> Result<BTreeMap<DeviceId, u64>> {
        let mut covered: BTreeMap<DeviceId, u64> = BTreeMap::new();
        let mut raise = |device: DeviceId, seq: u64| {
            let entry = covered.entry(device).or_default();
            *entry = (*entry).max(seq);
        };
        for (_, frontier) in store_frontiers(tx)? {
            for (device, seq) in frontier {
                raise(device, seq);
            }
        }
        for member in self.membership.members() {
            if !self.membership.is_authorized(&member.device, u64::MAX) {
                continue;
            }
            let Some((seq, position)) = tx.sync_position(&member.device)? else {
                continue;
            };
            let expanded = expand_position(tx, member.device, seq, &position)?;
            for (_, frontier) in &expanded.stores {
                for (&device, &pos) in frontier {
                    raise(device, pos);
                }
            }
            if member.device != self.device_id && member.role == Role::Full {
                for (&device, &pos) in &expanded.content {
                    raise(device, pos);
                }
            }
        }
        Ok(covered)
    }

    /// Whether any other authorized Full device has a sync position, the only
    /// source [`Self::peer_confirms_staged_pack`] can answer yes from.
    pub(super) fn has_confirming_peer(&self, tx: &ReadTx<'_>) -> Result<bool> {
        for member in self.membership.members() {
            if member.device != self.device_id
                && member.role == Role::Full
                && self.membership.is_authorized(&member.device, u64::MAX)
                && tx.sync_position(&member.device)?.is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn peer_confirms_staged_pack(
        &self,
        tx: &ReadTx<'_>,
        locator: &crate::core::index::PackLocator,
    ) -> Result<bool> {
        for member in self.membership.members() {
            if member.device == self.device_id
                || member.role != Role::Full
                || !self.membership.is_authorized(&member.device, u64::MAX)
            {
                continue;
            }
            let Some((seq, position)) = tx.sync_position(&member.device)? else {
                continue;
            };
            let expanded = expand_position(tx, member.device, seq, &position)?;
            let mut complete = true;
            for (hash, _, _) in &locator.units() {
                if !crate::core::storage::reference_store::unit_has_shared_version(
                    tx,
                    hash,
                    |id| {
                        Ok(tx.version(&id)?.is_some_and(|version| {
                            expanded
                                .content
                                .get(&version.device)
                                .is_some_and(|&mark| mark >= version.seq)
                        }))
                    },
                )? {
                    complete = false;
                    break;
                }
            }
            if complete {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn visit_only_local(
        &self,
        visitor: impl FnMut(OnlyLocalOccurrence, &ContentBody) -> Result<()>,
    ) -> Result<()> {
        self.visit_uncovered(true, visitor)
    }

    /// Content versions no other device or store holds. With `held`, only
    /// those whose every unit this device holds; without it, presence is not
    /// checked, so the walk opens no unit files.
    fn visit_uncovered(
        &self,
        held: bool,
        mut visitor: impl FnMut(OnlyLocalOccurrence, &ContentBody) -> Result<()>,
    ) -> Result<()> {
        let tx = self.db.read()?;
        let covered = self.covered_elsewhere(&tx)?;
        for (device, entry) in tx.all_frontiers()? {
            let floor = covered.get(&device).copied().unwrap_or(0);
            if entry.applied_seq <= floor {
                continue;
            }
            tx.visit_raw(
                Table::SegVersions,
                &crate::core::storage::metadata_store::segment_key(&device, floor + 1),
                Some(&crate::core::storage::metadata_store::segment_key(
                    &device,
                    entry.applied_seq.saturating_add(1),
                )),
                |key, bytes| {
                    let (carrier_device, segment_seq) =
                        crate::core::storage::metadata_store::decode_segment_key(key)?;
                    for (ordinal, id) in tx
                        .decode_seg_versions(&crate::core::helpers::try_bytes_into(key)?, bytes)?
                        .into_iter()
                        .enumerate()
                    {
                        let Some(version) = tx.version(&id)? else {
                            continue;
                        };
                        if tx.retired(&id)?.is_some() {
                            continue;
                        }
                        let Some(body) = version.record.content() else {
                            continue;
                        };
                        if !body.units.is_empty() && (!held || units_held(&self.cas, body)?) {
                            visitor(
                                OnlyLocalOccurrence {
                                    version: id,
                                    carrier_device,
                                    segment_seq,
                                    record_ordinal: u64::try_from(ordinal).map_err(|_| {
                                        Error::Corrupted(
                                            "Version occurrence ordinal overflow".into(),
                                        )
                                    })?,
                                },
                                body,
                            )?;
                        }
                    }
                    Ok(())
                },
            )?;
        }
        // Pending originals have no accepted carrier yet. They cannot be
        // covered by another holder's signed frontier.
        let pending = crate::core::storage::pending::load(&tx, self.device_id)?;
        for (ordinal, record) in pending.records.iter().enumerate() {
            let IndexRecord::Version(version) = record else {
                continue;
            };
            if tx.version(&version.id)?.is_none() || tx.retired(&version.id)?.is_some() {
                continue;
            }
            if let Some(body) = version.content() {
                if !body.units.is_empty() && (!held || units_held(&self.cas, body)?) {
                    visitor(
                        OnlyLocalOccurrence {
                            version: version.id,
                            carrier_device: self.device_id,
                            segment_seq: pending.state.planned_sequence,
                            record_ordinal: ordinal as u64,
                        },
                        body,
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Units of content versions no other device or store holds and this
    /// device does, with the version ids.
    pub(in crate::core) fn only_local(&self) -> Result<Vec<(VersionId, Vec<[u8; 32]>)>> {
        let mut output = Vec::new();
        self.visit_only_local(|occurrence, body| {
            output.push((
                occurrence.version,
                body.units.iter().map(|unit| unit.id).collect(),
            ));
            Ok(())
        })?;
        Ok(output)
    }
}

/// Units that lie in a fenced pack and in no other.
fn fenced_only_units(tx: &impl TxRead) -> Result<BTreeSet<[u8; 32]>> {
    use crate::core::storage::metadata_store::{LocationRule, unit_locations_in};
    let fenced = crate::core::storage::anchor_locks::fenced_objects(tx)?;
    let mut interns = BTreeSet::new();
    for object in &fenced {
        if let Some(identity) = object.pack_id() {
            if let Some(intern) = crate::core::storage::pack_slots::intern_id(tx, identity)? {
                interns.insert(intern);
            }
        }
    }
    let mut units = BTreeSet::new();
    if interns.is_empty() {
        return Ok(units);
    }
    let mut candidates = BTreeSet::new();
    crate::core::storage::unit_index::visit_all_ranges(tx, |unit, intern, _| {
        if interns.contains(&intern) {
            candidates.insert(unit);
        }
        Ok(())
    })?;
    for unit in candidates {
        if unit_locations_in(tx, &unit, LocationRule::Writer)?.is_empty() {
            units.insert(unit);
        }
    }
    Ok(units)
}

/// Whether a unit has pack locations and every one of them is fenced.
pub(super) fn fenced_only(tx: &impl TxRead, unit: &[u8; 32]) -> Result<bool> {
    use crate::core::storage::metadata_store::{LocationRule, unit_locations_in};
    Ok(!unit_locations_in(tx, unit, LocationRule::All)?.is_empty()
        && unit_locations_in(tx, unit, LocationRule::Writer)?.is_empty())
}

pub(super) fn version_holders(inner: &VaultInner, version: &VersionId) -> Result<Vec<Holder>> {
    let tx = inner.db.read()?;
    let stored = tx
        .version(version)?
        .ok_or_else(|| Error::VersionNotFound(version.to_string()))?;
    if tx.retired(version)?.is_some() {
        return Ok(Vec::new());
    }
    let Some(body) = stored.record.content() else {
        return Ok(Vec::new());
    };
    let (origin, seq) = (stored.device, stored.seq);
    let mut holders = BTreeSet::new();
    if units_held(&inner.cas, body)? {
        holders.insert(Holder::Device(inner.device_id));
    }
    // A fenced pack is not a location: a unit whose only locations are fenced
    // is in no store, whatever the confirmed positions say.
    let mut in_stores = true;
    for unit in &body.units {
        if fenced_only(&tx, &unit.id)? {
            in_stores = false;
            break;
        }
    }
    let covers = |frontier: &[(DeviceId, u64)]| {
        in_stores
            && frontier
                .iter()
                .any(|(device, position)| *device == origin && *position >= seq)
    };
    for (store, frontier) in store_frontiers(&tx)? {
        if covers(&frontier) {
            holders.insert(Holder::Store(store));
        }
    }
    for member in inner.membership.members() {
        if !inner.membership.is_authorized(&member.device, u64::MAX) {
            continue;
        }
        let Some((pos_seq, position)) = tx.sync_position(&member.device)? else {
            continue;
        };
        let expanded = expand_position(&tx, member.device, pos_seq, &position)?;
        for (store, frontier) in &expanded.stores {
            if in_stores && frontier.get(&origin).is_some_and(|&p| p >= seq) {
                holders.insert(Holder::Store(*store));
            }
        }
        if member.device != inner.device_id
            && member.role == Role::Full
            && expanded.content.get(&origin).is_some_and(|&p| p >= seq)
        {
            holders.insert(Holder::Device(member.device));
        }
    }
    Ok(holders.into_iter().collect())
}

impl Vault {
    /// This device's content role.
    pub fn role(&self) -> Result<Role> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            Ok(self.lock_inner()?.own_role())
        })
    }

    /// Change this device's content role by publishing a `MemberUpdate`.
    /// A partial device starts evicting read content beyond its budget; a
    /// full device starts fetching every unretired version.
    pub fn set_role(&self, role: Role) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let mut inner = self.lock_inner()?;
            if inner.own_role() == role {
                return Ok(());
            }
            if role == Role::Full {
                inner.update_content_marks(role, true)?;
                let position = current_position(&inner.db.read()?)?;
                // Publish the verified frontier in its own ordinary segment before
                // the authority MemberUpdate so peers never observe a full device
                // with its old content claim while keeping segment classes disjoint.
                inner.commit(vec![IndexRecord::SyncPosition(position)])?;
            }
            inner.commit(vec![IndexRecord::MemberUpdate {
                name: None,
                role: Some(role),
                max_format: None,
                readable_content_schemes: None,
            }])?;
            let activity = inner.content_activity.clone();
            drop(inner);
            activity.notify();
            Ok(())
        })
    }

    /// Record that `store` holds every segment of each device up to its
    /// mark. `carries_content` distinguishes stores, whose frontiers prove
    /// content availability, from peers.
    pub fn set_store_marks_for(
        &self,
        store: &StoreId,
        marks: &BTreeMap<DeviceId, u64>,
        carries_content: bool,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            self.update_store_cursors(
                store,
                marks,
                if carries_content {
                    super::sync::StoreCursorUpdate::Both(marks)
                } else {
                    super::sync::StoreCursorUpdate::Index
                },
            )
        })
    }

    /// Recompute this device's position and publish it when it changed.
    /// Returns whether a `SyncPosition` record was published.
    pub fn publish_sync_position(&self) -> Result<bool> {
        if self.own_dormant()? {
            return Err(Error::Locked(
                "This device is dormant; member return is required".into(),
            ));
        }
        if !self.abandoned_source_writes()?.is_empty() {
            return Err(Error::Locked(
                "Local writes depend on an abandoned member source".into(),
            ));
        }
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            self.lock_inner()?.publish_sync_position()
        })
    }

    /// Devices and stores holding a version's content. A tombstone has none.
    pub fn version_availability(&self, version: &VersionId) -> Result<Vec<Holder>> {
        self.audited(crate::core::audit::AuditOperation::Lookup, || {
            let result: Result<Vec<Holder>> = (|| {
                let inner = self.lock_inner()?;
                version_holders(&inner, version)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Versions whose content only this device holds. When empty, removing
    /// this device loses no content.
    pub fn only_local_versions(&self) -> Result<Vec<VersionId>> {
        self.audited(crate::core::audit::AuditOperation::History, || {
            let result: Result<Vec<VersionId>> = (|| {
                let inner = self.lock_inner()?;
                Ok(inner.only_local()?.into_iter().map(|(id, _)| id).collect())
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// A bounded page using the same coverage, retirement and cached-unit rules
    /// as only_local_versions, without collecting all version ids or unit lists.
    pub fn only_local_versions_page(
        &self,
        limit: usize,
        continuation: Option<&OnlyLocalContinuation>,
    ) -> Result<OnlyLocalPage> {
        self.audited(crate::core::audit::AuditOperation::History, || {
            self.only_local_page_unaudited(limit, continuation)
        })
    }

    /// The same page with each entry's history row, recorded as one History
    /// query for the page instead of a separate Lookup per returned version.
    /// The second vector is aligned with `entries`.
    pub fn only_local_versions_info_page(
        &self,
        limit: usize,
        continuation: Option<&OnlyLocalContinuation>,
    ) -> Result<(OnlyLocalPage, Vec<VersionInfo>)> {
        self.audited(crate::core::audit::AuditOperation::History, || {
            let page = self.only_local_page_unaudited(limit, continuation)?;
            let infos = page
                .entries
                .iter()
                .map(|version| self.version_info_unaudited(version))
                .collect::<Result<Vec<_>>>()?;
            crate::core::audit::scope::results(infos.len() as u64);
            Ok((page, infos))
        })
    }

    fn only_local_page_unaudited(
        &self,
        limit: usize,
        continuation: Option<&OnlyLocalContinuation>,
    ) -> Result<OnlyLocalPage> {
        pages::validate_limit(limit)?;
        let inner = self.lock_inner()?;
        if continuation.is_some_and(|after| after.vault_id != inner.vault_id) {
            return Err(Error::InvalidConfig(
                "Local-content continuation scope mismatch".into(),
            ));
        }
        let mut selected = pages::Selection::new(limit);
        let mut total_count = 0u64;
        inner.visit_only_local(|occurrence, _| {
            total_count = total_count
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Local-content count overflow".into()))?;
            if continuation.is_none_or(|after| occurrence > after.occurrence()) {
                selected.insert(occurrence, occurrence.version);
            }
            Ok(())
        })?;
        let (entries, after) = selected.finish();
        Ok(OnlyLocalPage {
            total_count,
            entries,
            continuation: after.map(|after| OnlyLocalContinuation {
                vault_id: inner.vault_id,
                after_version: after.version,
                after_carrier_device: after.carrier_device,
                after_segment_seq: after.segment_seq,
                after_record_ordinal: after.record_ordinal,
            }),
        })
    }

    /// One version's history entry.
    pub fn version_info(&self, version: &VersionId) -> Result<VersionInfo> {
        self.audited(crate::core::audit::AuditOperation::Lookup, || {
            self.version_info_unaudited(version)
        })
    }

    fn version_info_unaudited(&self, version: &VersionId) -> Result<VersionInfo> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let stored = tx
            .version(version)?
            .ok_or_else(|| Error::VersionNotFound(version.to_string()))?;
        if tx.retired(version)?.is_some() {
            return Err(Error::VersionNotFound(version.to_string()));
        }
        let state = tx.file_state(&stored.record.file)?;
        let content = stored.record.content();
        Ok(VersionInfo {
            epoch: stored.epoch,
            version: *version,
            file: stored.record.file,
            parents: stored.record.parents.clone(),
            path: stored.record.path.clone(),
            origin_device: stored.device,
            origin_name: inner.membership.name(&stored.device).map(str::to_owned),
            time_ms: stored.time_ms,
            is_tombstone: content.is_none(),
            size_bytes: content.map_or(0, |body| body.size),
            mtime_ns: content.map_or(0, |body| body.mtime_ns),
            is_current: state
                .as_ref()
                .is_some_and(|state| state.current == *version),
            is_head: state
                .as_ref()
                .is_some_and(|state| state.heads.contains(version)),
        })
    }

    /// Every member with its role and latest published position. This
    /// device's own entry is computed live.
    pub fn list_devices(&self) -> Result<Vec<DeviceInfo>> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let result: Result<Vec<DeviceInfo>> = (|| {
                let inner = self.lock_inner()?;
                inner.advance_content_marks()?;
                let tx = inner.db.read()?;
                let mut devices = Vec::new();
                for member in inner.membership.members() {
                    let published = tx.sync_position(&member.device)?;
                    let is_self = member.device == inner.device_id;
                    let (index, content, last_sync_ms) = if is_self {
                        (
                            as_vec(index_frontier(&tx)?),
                            as_vec(normalized(&tx, content_marks(&tx)?)?),
                            published.as_ref().and_then(|(seq, _)| {
                                tx.segment_meta(&member.device, *seq)
                                    .ok()
                                    .flatten()
                                    .map(|m| m.time_ms)
                            }),
                        )
                    } else if let Some((seq, position)) = published.as_ref() {
                        let expanded = expand_position(&tx, member.device, *seq, position)?;
                        let mut index_map: BTreeMap<DeviceId, u64> =
                            crate::core::storage::source_clocks::at(&tx, member.device, *seq)?
                                .into_iter()
                                .map(|r| (r.device, r.seq))
                                .collect();
                        index_map.insert(member.device, *seq);
                        let index_vec = as_vec(normalized(&tx, index_map)?);
                        let content_vec = as_vec(normalized(&tx, expanded.content)?);
                        let time_ms = tx
                            .segment_meta(&member.device, *seq)?
                            .map(|meta| meta.time_ms);
                        (index_vec, content_vec, time_ms)
                    } else {
                        (Vec::new(), Vec::new(), None)
                    };
                    let content_map = as_map(&content);
                    let catching_up = member.role == Role::Full
                        && index.iter().any(|(device, seq)| {
                            content_map.get(device).copied().unwrap_or(0) < *seq
                        });
                    devices.push(DeviceInfo {
                        device: member.device,
                        name: member.name.clone(),
                        role: member.role,
                        is_self,
                        revoked: !inner.membership.is_authorized(&member.device, u64::MAX),
                        recovery_pending: member.device == member.added_by
                            && !member.recovery_proof.is_empty()
                            && inner.membership.is_authorized(&member.device, u64::MAX)
                            && !inner.membership.can_manage_devices(&member.device),
                        accepted_through_seq: inner.membership.accepted_through(&member.device),
                        last_sync_ms,
                        index_frontier: index,
                        content_frontier: content,
                        catching_up,
                    });
                }
                Ok(devices)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }
}

impl VaultInner {
    /// Unit hashes that eviction must keep: pinned current content and
    /// content no other holder has, and retired content within the local margin.
    pub(in crate::core) fn protected_units(
        &self,
        policy: &crate::core::storage::LocalContentPolicy,
    ) -> Result<HashSet<[u8; 32]>> {
        // Protecting a unit this device does not hold is harmless, since
        // eviction only removes held units, so presence is not checked here.
        let mut protected: HashSet<[u8; 32]> = HashSet::new();
        self.visit_uncovered(false, |_, body| {
            protected.extend(body.units.iter().map(|unit| unit.id));
            Ok(())
        })?;
        // CAS enforces runtime and persistent local-only protection by unit.
        let tx = self.db.read()?;
        // A fenced pack is not grounds to evict: a unit whose only locations
        // are fenced stays where it is held.
        protected.extend(fenced_only_units(&tx)?);
        if tx.table_exists(Table::ReturnJournal)? {
            for (key, row) in tx
                .all_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                    Table::ReturnJournal,
                )?
            {
                if key.is_empty() || (key.len() == 13 && key[12] == 255 && row.phase == 5) {
                    continue;
                }
                if key.len() != 12 || row.phase != 0 {
                    return Err(Error::Corrupted("Invalid return journal position".into()));
                }
                if !row.replayed_version.is_empty() {
                    continue;
                }
                let body = crate::core::wire::HashedBytes::new(row.original_record);
                if let IndexRecord::Version(version) =
                    crate::core::wire::records::decode_record_with_file(
                        &body,
                        self.device_id,
                        tx.crypto().version_file(),
                        &crate::core::storage::manifest_pages::TxPages(&tx),
                    )?
                {
                    if let Some(content) = version.content() {
                        protected.extend(content.units.iter().map(|unit| unit.id));
                    }
                }
            }
        }
        let pending = crate::core::storage::pending::load(&tx, self.device_id)?;
        for record in pending.records {
            if let IndexRecord::Version(version) = record {
                if let Some(body) = version.content() {
                    protected.extend(body.units.iter().map(|unit| unit.id));
                }
            }
        }
        for (key, retirement) in
            tx.all_sealed::<crate::core::index::retirement::RetiredVersion>(Table::RetiredVersions)?
        {
            let id = VersionId(crate::core::helpers::try_bytes_into(&key)?);
            if !crate::core::storage::retirement_work::may_release_body(
                &tx,
                self.device_id,
                &id,
                self.clock.now_ms(),
                retirement.local_drop_epoch_ms,
            )? {
                if let Some(version) = tx.version(&id)? {
                    if let Some(body) = version.record.content() {
                        protected.extend(body.units.iter().map(|unit| unit.id));
                    }
                }
            }
        }
        for file in &self.db.server_cache_policy()?.pinned_files {
            if let Some(state) = tx
                .file_state(file)?
                .filter(|state| !state.deleted && !state.directory)
            {
                if let Some(version) = tx.version(&state.current)? {
                    if let Some(body) = version.record.content() {
                        protected.extend(body.units.iter().map(|unit| unit.id));
                    }
                }
            }
        }
        for path in pinned_file_paths(&tx, policy)? {
            if let Some(live) = live_file(&tx, &path)? {
                protected.extend(live.body()?.units.iter().map(|unit| unit.id));
            }
        }
        Ok(protected)
    }
}

/// Every file path below a pinned directory.
pub(in crate::core) fn pinned_file_paths(
    tx: &impl TxRead,
    policy: &crate::core::storage::LocalContentPolicy,
) -> Result<BTreeSet<String>> {
    let mut paths = BTreeSet::new();
    for directory in &policy.pinned_directories {
        paths.extend(directories::file_paths_below(tx, directory)?);
    }
    Ok(paths)
}

#[cfg(test)]
#[path = "positions/contract_tests.rs"]
mod contract_tests;

#[cfg(test)]
#[path = "positions/occurrence_tests.rs"]
mod occurrence_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn promotion_to_full_rechecks_persisted_marks_against_cached_content() {
        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "password").unwrap();
        a.write_file("doc", b"content absent from the partial device")
            .unwrap();
        let pending = PendingDevice::new("b").unwrap();
        let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
        let b_path = root.path().join("b");
        let b = pending
            .complete(
                &b_path,
                "password",
                &bundle,
                crate::core::LogicalArtifactLimits::default(),
            )
            .unwrap();
        b.set_role(Role::Partial).unwrap();
        for (_, bytes) in a.export_segments_since(&[]).unwrap() {
            b.import_segment(&bytes).unwrap();
        }
        assert!(!b.is_content_cached("doc").unwrap());

        // Model the persisted mark left by an earlier release after eviction.
        let a_device = a.device_id().unwrap();
        {
            let inner = b.lock_inner().unwrap();
            let tx = inner.db.write().unwrap();
            let mark = tx.frontier(&a_device).unwrap().unwrap().applied_seq;
            tx.put_plain(Table::ContentMarks, &a_device.0, &mark)
                .unwrap();
            tx.commit().unwrap();
        }
        b.publish_sync_position().unwrap();
        drop(b);
        let b = Vault::open(&b_path, "password").unwrap();
        b.set_role(Role::Full).unwrap();
        let self_info = b
            .list_devices()
            .unwrap()
            .into_iter()
            .find(|device| device.is_self)
            .unwrap();
        assert!(self_info.content_frontier.is_empty());
        assert!(self_info.catching_up);

        b.add_content_source(a.cached_ciphertext_source().unwrap())
            .unwrap();
        let report = b.fetch_missing_content().unwrap();
        assert_eq!(report.queued_versions, 1);
        assert_eq!(report.fetched_units, 1);
        assert!(report.is_complete());
        assert!(b.is_content_cached("doc").unwrap());
    }
}
