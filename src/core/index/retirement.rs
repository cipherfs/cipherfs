//! Retention candidates and durable retirement state. Version metadata remains
//! available for ancestry and replay after its content leaves shared history.

use super::{DeviceId, IndexRecord, RetentionPolicy, RetireReason, RetirementId, VersionId};
use crate::core::Result;
#[cfg(all(test, feature = "work-metrics"))]
use crate::core::storage::metadata_store::StoredVersion;
use crate::core::storage::metadata_store::{Table, TxRead, WriteTx};
use crate::core::wire::WireValue;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Milliseconds in a retention day.
pub const DAY_MS: u64 = 86_400_000;
/// Local drop margin after the grace deadline.
pub const LOCAL_DROP_MARGIN_MS: u64 = DAY_MS;
/// Store drop margin after local drop.
pub const STORE_GC_DELAY_MS: u64 = 7 * DAY_MS;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(in crate::core) struct PolicyPublication {
    pub(in crate::core) policy: RetentionPolicy,
    pub(in crate::core) device: DeviceId,
    pub(in crate::core) seq: u64,
    pub(in crate::core) time_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(in crate::core) struct Retirement {
    pub(in crate::core) id: RetirementId,
    pub(in crate::core) targets: Vec<VersionId>,
    pub(in crate::core) reason: RetireReason,
    pub(in crate::core) pending_since_ms: u64,
    pub(in crate::core) grace_ms: u64,
    pub(in crate::core) local_drop_margin_ms: u64,
    pub(in crate::core) store_gc_delay_ms: u64,
    pub(in crate::core) device: DeviceId,
    pub(in crate::core) seq: u64,
    pub(in crate::core) time_ms: u64,
}

impl Retirement {
    pub(in crate::core) fn effect_ms(&self) -> u64 {
        self.pending_since_ms.saturating_add(self.grace_ms)
    }
    pub(in crate::core) fn local_drop_margin_ms(&self) -> u64 {
        self.local_drop_margin_ms
    }
    pub(in crate::core) fn store_gc_delay_ms(&self) -> u64 {
        self.store_gc_delay_ms
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(in crate::core) struct Cancellation {
    pub(in crate::core) device: DeviceId,
    pub(in crate::core) seq: u64,
    pub(in crate::core) time_ms: u64,
}

/// Deadlines of a version whose retirement is effective.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetiredVersion {
    /// Grace deadline, Unix epoch milliseconds.
    pub effect_epoch_ms: u64,
    /// Earliest local content drop, Unix epoch milliseconds.
    pub local_drop_epoch_ms: u64,
    /// Earliest store reclamation, Unix epoch milliseconds.
    pub store_gc_epoch_ms: u64,
}

pub(in crate::core) fn publications(tx: &impl TxRead) -> Result<Vec<PolicyPublication>> {
    Ok(tx
        .all_sealed::<PolicyPublication>(Table::RetentionPolicies)?
        .into_iter()
        .map(|(_, p)| p)
        .collect())
}

pub(in crate::core) fn policy(tx: &impl TxRead) -> Result<RetentionPolicy> {
    Ok(crate::core::storage::policy_order::current(tx)?
        .map_or_else(RetentionPolicy::default, |p| p.policy))
}

pub(in crate::core) fn retirements(tx: &impl TxRead) -> Result<Vec<Retirement>> {
    Ok(tx
        .all_sealed::<Retirement>(Table::Retirements)?
        .into_iter()
        .map(|(_, r)| r)
        .collect())
}

fn due_key(retirement: &Retirement) -> [u8; 40] {
    let mut key = [0; 40];
    key[..8].copy_from_slice(&retirement.effect_ms().to_be_bytes());
    key[8..].copy_from_slice(&retirement.id.0);
    key
}

/// Stream elapsed proposal deadlines; future proposals and file inputs are not visited.
/// Each hint is authenticated against its original derived proposal before use.
pub(in crate::core) fn visit_due(
    tx: &impl TxRead,
    now_epoch_ms: u64,
    mut visitor: impl FnMut(Retirement) -> Result<()>,
) -> Result<()> {
    // The extra byte includes all 32-byte identities at exactly now, including MAX.
    let mut end = now_epoch_ms.to_be_bytes().to_vec();
    end.extend_from_slice(&[0xff; 33]);
    tx.visit_sealed::<()>(Table::RetireDue, &[], Some(&end), |key, ()| {
        if key.len() != 40 {
            return Err(crate::core::Error::Corrupted(
                "Invalid retirement deadline key".into(),
            ));
        }
        let retirement = tx
            .get_sealed::<Retirement>(Table::Retirements, &key[8..])?
            .ok_or_else(|| {
                crate::core::Error::Corrupted("Retirement deadline has no proposal".into())
            })?;
        if due_key(&retirement) != key || retirement.effect_ms() > now_epoch_ms {
            return Err(crate::core::Error::Corrupted(
                "Retirement deadline disagrees with proposal".into(),
            ));
        }
        visitor(retirement)
    })
}

pub(in crate::core) fn cancelled(tx: &impl TxRead, retirement: &Retirement) -> Result<bool> {
    cancelled_at(tx, &retirement.id, retirement.effect_ms())
}

pub(in crate::core) fn inactive_for_legacy_work(
    tx: &impl TxRead,
    retirement: &Retirement,
) -> Result<bool> {
    cancelled(tx, retirement)
}

pub(in crate::core) fn cancelled_at(
    tx: &impl TxRead,
    id: &RetirementId,
    _effect_epoch_ms: u64,
) -> Result<bool> {
    if crate::core::storage::anchor_retirements::find(tx, *id)?
        .is_some_and(|selection| selection.cancelled)
    {
        return Ok(true);
    }
    let cancels: Vec<Cancellation> = tx
        .get_sealed(Table::RetirementCancels, &id.0)?
        .unwrap_or_default();
    Ok(!cancels.is_empty())
}

fn resubmitted_key(id: &RetirementId) -> Vec<u8> {
    [b"retirement-resubmitted/v1/".as_slice(), &id.0].concat()
}

/// Whether this device applied a later submission of the identical body, which can
/// be a new proposal (`FORMAT.md §7.5`).
pub(in crate::core) fn resubmitted(tx: &impl TxRead, id: &RetirementId) -> Result<bool> {
    Ok(tx.get_raw(Table::Settings, &resubmitted_key(id))?.is_some())
}

fn includes_source(
    source: &super::causal_source::CausalSource<'_>,
    device: DeviceId,
    seq: u64,
) -> bool {
    (device == source.device && seq <= source.seq)
        || source
            .frontier
            .iter()
            .any(|p| p.device == device && p.seq >= seq)
}

pub(in crate::core) fn apply_at_time(
    tx: &WriteTx<'_>,
    source: &super::causal_source::CausalSource<'_>,
    record: &IndexRecord,
    record_body: &crate::core::wire::HashedBytes,
    commit_time_ms: u64,
) -> Result<()> {
    match record {
        IndexRecord::RetentionPolicy(policy) => {
            policy.validate()?;
            crate::core::storage::policy_order::put(
                tx,
                &PolicyPublication {
                    policy: policy.clone(),
                    device: source.device,
                    seq: source.seq,
                    time_ms: commit_time_ms,
                },
            )
        }
        IndexRecord::Retire {
            id,
            targets,
            reason,
            pending_since_ms,
            ..
        } => {
            let _ = record_body;
            // A proposal cannot backdate its grace or collide with another identity.
            if *pending_since_ms != commit_time_ms {
                return Ok(());
            }
            // The row keeps the earliest submission this device applied.
            if let Some(row) = tx.get_sealed::<Retirement>(Table::Retirements, &id.0)? {
                if row.device == source.device && row.seq != source.seq {
                    tx.put_sealed(Table::Settings, &resubmitted_key(id), &Vec::<u8>::new())?;
                }
                return Ok(());
            }
            let in_past: Vec<_> = publications(tx)?
                .into_iter()
                .filter(|p| {
                    (p.device == source.device && p.seq <= source.seq)
                        || source
                            .frontier
                            .iter()
                            .any(|d| d.device == p.device && d.seq >= p.seq)
                })
                .collect();
            let causal_policy =
                select_causal_policy(tx, &in_past)?.unwrap_or_else(RetentionPolicy::default);
            let targets = targets
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let retirement = Retirement {
                id: *id,
                targets,
                reason: *reason,
                pending_since_ms: *pending_since_ms,
                grace_ms: causal_policy.grace_ms,
                local_drop_margin_ms: causal_policy.local_drop_margin_ms,
                store_gc_delay_ms: causal_policy.store_gc_delay_ms,
                device: source.device,
                seq: source.seq,
                time_ms: commit_time_ms,
            };
            crate::core::storage::retirement_work::register(tx, &retirement)?;
            tx.put_sealed(Table::Retirements, &id.0, &retirement)?;
            tx.put_sealed(Table::RetireDue, &due_key(&retirement), &())
        }
        IndexRecord::CancelRetire { id } => {
            let Some(proposal) = tx.get_sealed::<Retirement>(Table::Retirements, &id.0)? else {
                return Ok(());
            };
            if !includes_source(source, proposal.device, proposal.seq) {
                return Ok(());
            }
            let mut cancels: Vec<Cancellation> = tx
                .get_sealed(Table::RetirementCancels, &id.0)?
                .unwrap_or_default();
            cancels.push(Cancellation {
                device: source.device,
                seq: source.seq,
                time_ms: commit_time_ms,
            });
            tx.put_sealed(Table::RetirementCancels, &id.0, &cancels)?;
            crate::core::storage::retirement_work::cancel_queued(tx, &proposal)?;
            for target in proposal.targets {
                crate::core::storage::policy_candidates::invalidate_version(tx, target)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Unified causal-maxima winner rule for `RetentionPolicy` (`FORMAT.md §7.4`).
pub(in crate::core) fn select_causal_policy_publication(
    tx: &impl TxRead,
    policies: &[PolicyPublication],
) -> Result<Option<PolicyPublication>> {
    if policies.is_empty() {
        return Ok(None);
    }
    let mut pasts = Vec::with_capacity(policies.len());
    for policy in policies {
        pasts.push(crate::core::storage::source_clocks::at(
            tx,
            policy.device,
            policy.seq,
        )?);
    }
    let precedes = |earlier: usize, later: usize| {
        if earlier == later {
            return false;
        }
        let a = &policies[earlier];
        let b = &policies[later];
        if a.device == b.device {
            a.seq < b.seq
        } else {
            pasts[later]
                .iter()
                .any(|tip| tip.device == a.device && tip.seq >= a.seq)
        }
    };
    let mut best: Option<((u64, [u8; 32]), &PolicyPublication)> = None;
    for (index, policy) in policies.iter().enumerate() {
        if (0..policies.len()).any(|other| precedes(index, other)) {
            continue;
        }
        let body_hash = *blake3::hash(
            &crate::core::wire::records::encode_record(
                &IndexRecord::RetentionPolicy(policy.policy.clone()),
                policy.device,
            )?
            .body(),
        )
        .as_bytes();
        let rank = (policy.time_ms, body_hash);
        if best.as_ref().is_none_or(|(prev, _)| rank > *prev) {
            best = Some((rank, policy));
        }
    }
    Ok(best.map(|(_, policy)| policy.clone()))
}

/// Unified causal-maxima winner rule for `RetentionPolicy` (`FORMAT.md §7.4`).
pub(in crate::core) fn select_causal_policy(
    tx: &impl TxRead,
    policies: &[PolicyPublication],
) -> Result<Option<RetentionPolicy>> {
    Ok(select_causal_policy_publication(tx, policies)?.map(|policy| policy.policy))
}

/// Current versions and all heads are retained, including deleted and path
/// contenders. Local unpublished versions and their parents are also retained.
pub(in crate::core) fn protected(tx: &impl TxRead, own: DeviceId) -> Result<BTreeSet<VersionId>> {
    let mut protected = BTreeSet::new();
    for (_, file) in tx.all_file_states()? {
        protected.insert(file.current);
        protected.extend(file.heads);
    }
    for (key, value) in tx.range_raw(Table::Unpublished, &[], None, usize::MAX)? {
        <()>::decode_wire(&value)?;
        let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key)?);
        for id in tx.seg_versions(&own, seq)? {
            protected.insert(id);
            if let Some(version) = tx.version(&id)? {
                protected.extend(version.record.parents);
            }
        }
    }
    Ok(protected)
}

pub(in crate::core) fn rejected(
    tx: &impl TxRead,
    id: &RetirementId,
) -> Result<BTreeSet<VersionId>> {
    let mut rejected: BTreeSet<VersionId> = tx
        .get_sealed(Table::RetirementRejected, &id.0)?
        .unwrap_or_default();
    if let Some(finalized) = crate::core::storage::anchor_retirements::find(tx, *id)? {
        rejected.retain(|target| finalized.targets.binary_search(target).is_err());
    }
    Ok(rejected)
}

pub(in crate::core) fn effective(
    tx: &impl TxRead,
    own: DeviceId,
    now_ms: u64,
) -> Result<BTreeMap<VersionId, RetiredVersion>> {
    let mut retired = super::finality::retention::all_retired(tx)?;
    visit_due(tx, now_ms, |retirement| {
        let effect = retirement.effect_ms();
        if inactive_for_legacy_work(tx, &retirement)? {
            return Ok(());
        }
        let deadlines = RetiredVersion {
            effect_epoch_ms: effect,
            local_drop_epoch_ms: effect.saturating_add(retirement.local_drop_margin_ms()),
            store_gc_epoch_ms: effect
                .saturating_add(retirement.local_drop_margin_ms())
                .saturating_add(retirement.store_gc_delay_ms()),
        };
        let rejected = rejected(tx, &retirement.id)?;
        for id in retirement.targets {
            if retired.contains_key(&id) {
                continue;
            }
            if !rejected.contains(&id)
                && tx.version(&id)?.is_some()
                && !crate::core::storage::version_children::is_protected(tx, own, &id)?
            {
                retired
                    .entry(id)
                    .and_modify(|known: &mut RetiredVersion| {
                        if deadlines.effect_epoch_ms < known.effect_epoch_ms {
                            *known = deadlines;
                        }
                    })
                    .or_insert(deadlines);
            }
        }
        Ok(())
    })?;
    Ok(retired)
}

#[cfg(all(test, feature = "work-metrics"))]
pub(in crate::core) fn candidates(
    tx: &impl TxRead,
    own: DeviceId,
    now_ms: u64,
) -> Result<Vec<VersionId>> {
    let policy = policy(tx)?;
    let protected = protected(tx, own)?;
    let mut already = BTreeSet::new();
    for retirement in retirements(tx)? {
        if !cancelled(tx, &retirement)? {
            let rejected = rejected(tx, &retirement.id)?;
            already.extend(
                retirement
                    .targets
                    .into_iter()
                    .filter(|id| !rejected.contains(id)),
            );
        }
    }
    let files = tx
        .all_file_states()?
        .into_iter()
        .map(|(key, state)| {
            Ok((
                super::FileId(crate::core::helpers::try_bytes_into(&key)?),
                state,
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let mut versions: BTreeMap<super::FileId, Vec<StoredVersion>> = BTreeMap::new();
    for (_, version) in tx.all_versions()? {
        if tx.retired(&version.record.id)?.is_none() {
            versions
                .entry(version.record.file)
                .or_default()
                .push(version);
        }
    }
    let mut candidates = Vec::new();
    for (file, mut versions) in versions {
        versions.sort_by_key(|v| std::cmp::Reverse((v.time_ms, v.record.id)));
        let expired_trash = files.get(&file).is_some_and(|f| {
            f.deleted && now_ms.saturating_sub(f.time_ms) > policy.effective_trash_max_age_ms()
        });
        for (index, version) in versions.into_iter().enumerate() {
            let id = version.record.id;
            if protected.contains(&id) || already.contains(&id) {
                continue;
            }
            if expired_trash
                || (index >= policy.min_versions_per_file as usize
                    && now_ms.saturating_sub(version.time_ms)
                        > policy.effective_version_max_age_ms())
            {
                candidates.push(id);
            }
        }
    }
    Ok(candidates)
}

pub(in crate::core) fn next_time(tx: &impl TxRead, own: DeviceId, now_ms: u64) -> Result<u64> {
    let last = tx
        .frontier(&own)?
        .map(|f| tx.segment_meta(&own, f.seq))
        .transpose()?
        .flatten();
    Ok(now_ms.max(last.map_or(0, |m| m.time_ms)))
}

/// Author one retirement preimage once and retain it with the derived proposal identity.
pub fn retirement_record(
    device: DeviceId,
    time_ms: u64,
    targets: &[VersionId],
    reason: RetireReason,
) -> Result<IndexRecord> {
    if let RetireReason::Unknown(code) = reason
        && (code == 0 || code > i32::MAX as u32)
    {
        return Err(crate::core::Error::Corrupted(
            "Invalid retirement reason".into(),
        ));
    }
    let data = crate::core::wire::records::retirement_preimage(device, time_ms, targets, reason);
    let id = RetirementId(crate::core::helpers::try_bytes_into(
        data.derive_blake3(crate::core::format::labels::RETIREMENT_ID)?
            .as_bytes(),
    )?);
    Ok(IndexRecord::Retire {
        id,
        targets: targets.to_vec(),
        reason,
        pending_since_ms: time_ms,
        data,
    })
}

#[cfg(test)]
mod due_tests {
    use super::*;
    use crate::core::storage::metadata_store::MetadataStore;

    #[test]
    fn deadline_extremes_and_corrupt_hints_cannot_change_proposal_time() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("due.redb"))?;
        store.unlock(&[8; 32], false)?;
        let tx = store.write()?;
        let retirement = Retirement {
            id: RetirementId([0xff; 32]),
            targets: vec![],
            reason: RetireReason::Explicit,
            pending_since_ms: u64::MAX,
            grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
            local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
            store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
            device: DeviceId([3; 32]),
            seq: 1,
            time_ms: u64::MAX,
        };
        tx.put_sealed(Table::Retirements, &retirement.id.0, &retirement)?;
        tx.put_sealed(Table::RetireDue, &due_key(&retirement), &())?;
        let mut seen = Vec::new();
        visit_due(&tx, u64::MAX - 1, |p| {
            seen.push(p.id);
            Ok(())
        })?;
        assert!(seen.is_empty());
        visit_due(&tx, u64::MAX, |p| {
            seen.push(p.id);
            Ok(())
        })?;
        assert_eq!(seen, [retirement.id]);
        for key in [
            [0u64.to_be_bytes().as_slice(), retirement.id.0.as_slice()].concat(),
            vec![0; 40], // A deadline with no proposal.
            vec![0],     // A malformed deadline key.
        ] {
            tx.put_raw(Table::RetireDue, &key, &[])?;
            let mut exposed = false;
            assert!(
                visit_due(&tx, 0, |_| {
                    exposed = true;
                    Ok(())
                })
                .is_err()
            );
            assert!(
                !exposed,
                "Invalid hints must fail before exposing a proposal"
            );
            tx.remove_raw(Table::RetireDue, &key)?;
        }
        Ok(())
    }
}
