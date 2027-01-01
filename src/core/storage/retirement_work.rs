//! Authenticated target edges and consumable local retirement phase work.
use super::metadata_store::{Table, TxRead, WriteTx};
use super::retirement_outcomes::Slot;
use crate::core::index::IndexRecord;
use crate::core::index::{DeviceId, RetirementId, VersionId, retirement as r};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;
use std::collections::{BTreeMap, BTreeSet};

/// A missing local member view is treated as Full until proven otherwise.
pub(in crate::core) fn full_device(tx: &impl TxRead, own: DeviceId) -> Result<bool> {
    let member = tx.get_sealed::<super::metadata_store::MemberState>(Table::Members, &own.0)?;
    if member
        .as_ref()
        .is_some_and(|state| state.member.device != own)
    {
        return Err(Error::Corrupted("Local member identity differs".into()));
    }
    Ok(member.is_none_or(|state| state.member.role == crate::core::index::Role::Full))
}

/// A Full device may release only a version finalized by an admitted anchor.
pub(in crate::core) fn may_release_body(
    tx: &impl TxRead,
    own: DeviceId,
    target: &VersionId,
    now_epoch_ms: u64,
    legacy_deadline_epoch_ms: u64,
) -> Result<bool> {
    if tx.table_exists(Table::ReturnJournal)? {
        let target_units: BTreeSet<_> = tx
            .version(target)?
            .and_then(|version| {
                version
                    .record
                    .content()
                    .map(|content| content.units.iter().map(|unit| unit.id).collect())
            })
            .unwrap_or_default();
        for (key, row) in tx.all_sealed::<pb::LocalReturnJournalEntry>(Table::ReturnJournal)? {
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
                    own,
                    tx.crypto().version_file(),
                    &super::manifest_pages::TxPages(tx),
                )?
            {
                if version.id == *target
                    || version.content().is_some_and(|content| {
                        content
                            .units
                            .iter()
                            .any(|unit| target_units.contains(&unit.id))
                    })
                {
                    return Ok(false);
                }
            }
        }
    }
    if super::anchor_conflicts::halted(tx)? || super::anchor_events::conflict_check_pending(tx)? {
        return Ok(false);
    }
    if !full_device(tx, own)? {
        return Ok(now_epoch_ms >= legacy_deadline_epoch_ms);
    }
    Ok(
        crate::core::index::finality::retention::retired(tx, target)?
            .is_some_and(|finalized| now_epoch_ms >= finalized.local_drop_epoch_ms),
    )
}

pub(in crate::core) const TARGET_PAGE_ENTRY_COUNT: usize = 512;
pub(in crate::core) const MAINTENANCE_BATCH_MAX_COUNT: usize = 1024;
const RELATED_SOURCE_BATCH_MAX_COUNT: usize = 1024;
const RELATED_PROTECTION_BATCH_MAX_COUNT: usize = 1024;
// One direct parent/unit per bounded input is the small-object fast path.
const INPUT_EXTRA_REFERENCE_BATCH_MAX_COUNT: usize = 1023;
const RELEASE_OCCURRENCE_BATCH_MAX_COUNT: usize = 1024;
#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod scheduling_tests;
struct DueBudget<'tx, 'db> {
    rejections: Option<BTreeMap<RetirementId, BTreeSet<VersionId>>>,
    proposal_session: Option<super::proposal_input::Session<'tx, 'db>>,
    control_session: Option<super::retirement_control::Session<'tx, 'db>>,
    targets: usize,
    sources: usize,
    protections: usize,
    input_extra: usize,
    release: usize,
    original_bytes: super::local_value_pages::ByteBudget,
}
impl Default for DueBudget<'_, '_> {
    fn default() -> Self {
        Self {
            rejections: None,
            proposal_session: None,
            control_session: None,
            targets: MAINTENANCE_BATCH_MAX_COUNT,
            sources: RELATED_SOURCE_BATCH_MAX_COUNT,
            protections: RELATED_PROTECTION_BATCH_MAX_COUNT,
            input_extra: INPUT_EXTRA_REFERENCE_BATCH_MAX_COUNT,
            release: RELEASE_OCCURRENCE_BATCH_MAX_COUNT,
            original_bytes: Default::default(),
        }
    }
}
const EFFECT: u8 = 0;
const LOCAL_DROP: u8 = 1;
const REJECTION: u8 = 2;
const OBSERVED_TIME_KEY: &[u8] =
    crate::core::format::labels::RETIREMENT_OBSERVED_SETTING.as_bytes();

/// Completed local work does not become pending after a wall-clock rollback.
/// This observation is not a shared retirement or store-deletion authority.
pub(in crate::core) fn observed_time(tx: &impl TxRead, now_epoch_ms: u64) -> Result<u64> {
    Ok(now_epoch_ms.max(
        tx.get_sealed::<u64>(Table::Settings, OBSERVED_TIME_KEY)?
            .unwrap_or(0),
    ))
}
fn record_observation(tx: &WriteTx<'_>, now_epoch_ms: u64) -> Result<()> {
    if now_epoch_ms
        > tx.get_sealed::<u64>(Table::Settings, OBSERVED_TIME_KEY)?
            .unwrap_or(0)
    {
        tx.put_sealed(Table::Settings, OBSERVED_TIME_KEY, &now_epoch_ms)?;
    }
    Ok(())
}

fn edge(target: VersionId, proposal: RetirementId) -> [u8; 64] {
    let mut key = [0; 64];
    key[..32].copy_from_slice(&target.0);
    key[32..].copy_from_slice(&proposal.0);
    key
}
fn deadline(proposal: &r::Retirement, phase: u8) -> Result<u64> {
    match phase {
        EFFECT => Ok(proposal.effect_ms()),
        LOCAL_DROP => Ok(proposal
            .effect_ms()
            .saturating_add(proposal.local_drop_margin_ms())),
        REJECTION => Ok(0),
        _ => Err(Error::Corrupted("Invalid retirement work phase".into())),
    }
}
fn work_key(proposal: &r::Retirement, phase: u8, target: Option<VersionId>) -> Result<Vec<u8>> {
    let mut key = deadline(proposal, phase)?.to_be_bytes().to_vec();
    key.extend_from_slice(&proposal.id.0);
    key.push(phase);
    if let Some(target) = target {
        key.extend_from_slice(&target.0);
    }
    Ok(key)
}
fn target_end(target: &VersionId) -> Vec<u8> {
    let mut end = target.0.to_vec();
    end.extend_from_slice(&[0xff; 33]);
    end
}

pub(in crate::core) fn target_count(tx: &impl TxRead, target: &VersionId) -> Result<u64> {
    let mut count = 0u64;
    tx.visit_raw(
        Table::RetireTargets,
        &target.0,
        Some(&target_end(target)),
        |key, sealed| {
            super::retirement_outcomes::open_slot(tx, key, sealed)?;
            if key.len() != 64 || key[..32] != target.0 {
                return Err(Error::Corrupted("Invalid retirement target edge".into()));
            }
            count = count
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Retirement source count overflow".into()))?;
            Ok(())
        },
    )?;
    Ok(count)
}

/// Register real work and edges in the same writer as the admitted proposal.
pub(in crate::core) fn register(tx: &WriteTx<'_>, proposal: &r::Retirement) -> Result<()> {
    let mut locations = Vec::new();
    for target in &proposal.targets {
        if super::retirement_outcomes::read_slot(tx, &edge(*target, proposal.id))?.is_some() {
            return Err(Error::Corrupted(
                "Retirement target source already exists".into(),
            ));
        }
        if let Some(mut row) = super::entry_store::location(tx, target)? {
            row.retirement_source_count = row
                .retirement_source_count
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Retirement source count overflow".into()))?;
            locations.push((*target, row));
        }
    }
    for (target, row) in locations {
        tx.put_sealed(Table::VersionIndex, &target.0, &row)?;
    }
    for target in &proposal.targets {
        tx.remove_raw(Table::RetireEvaluation, &target.0)?;
        tx.put_sealed(
            Table::RetireTargets,
            &edge(*target, proposal.id),
            &Slot(false),
        )?;
    }
    if !r::inactive_for_legacy_work(tx, proposal)? && !proposal.targets.is_empty() {
        for phase in [EFFECT, LOCAL_DROP] {
            tx.put_sealed(Table::RetireWork, &work_key(proposal, phase, None)?, &0u64)?;
        }
    }
    Ok(())
}

/// Timely cancellation consumes its future work while preserving original edges.
pub(in crate::core) fn cancel_queued(tx: &WriteTx<'_>, proposal: &r::Retirement) -> Result<()> {
    if r::cancelled(tx, proposal)? {
        discard_work(tx, proposal)?;
    }
    Ok(())
}

fn discard_work(tx: &WriteTx<'_>, proposal: &r::Retirement) -> Result<()> {
    for phase in [EFFECT, LOCAL_DROP] {
        remove_work(tx, &work_key(proposal, phase, None)?)?;
    }
    for target in &proposal.targets {
        tx.remove_raw(Table::RetireEvaluation, &target.0)?;
        remove_work(tx, &work_key(proposal, REJECTION, Some(*target))?)?;
    }
    Ok(())
}

/// Point-scoped completeness checks; source rows cannot authorize a proposal.
pub(in crate::core) fn visit_target(
    tx: &impl TxRead,
    target: &VersionId,
    mut visitor: impl FnMut(r::Retirement) -> Result<()>,
) -> Result<u64> {
    let expected = super::entry_store::location(tx, target)?.map(|row| row.retirement_source_count);
    let end = target_end(target);
    let mut start = target.0.to_vec();
    let mut count = 0u64;
    loop {
        let page = tx.range_raw_bounded(
            Table::RetireTargets,
            &start,
            Some(&end),
            TARGET_PAGE_ENTRY_COUNT,
            64,
            128,
        )?;
        if page.is_empty() {
            break;
        }
        for (key, value) in &page {
            super::retirement_outcomes::open_slot(tx, key, value)?;
            if key.len() != 64 || key[..32] != target.0 {
                return Err(Error::Corrupted("Invalid retirement target edge".into()));
            }
            let id = RetirementId(crate::core::helpers::try_bytes_into(&key[32..])?);
            let proposal = tx
                .get_sealed::<r::Retirement>(Table::Retirements, &id.0)?
                .filter(|p| p.id == id && p.targets.binary_search(target).is_ok())
                .ok_or_else(|| {
                    Error::Corrupted("Retirement edge disagrees with its proposal".into())
                })?;
            count = count
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Retirement source count overflow".into()))?;
            visitor(proposal)?;
        }
        start = page
            .last()
            .ok_or_else(|| Error::Corrupted("Missing retirement edge page end".into()))?
            .0
            .clone();
        start.push(0);
    }
    if expected.is_some_and(|expected| expected != count) {
        return Err(Error::Corrupted(
            "Retirement target sources are incomplete".into(),
        ));
    }
    Ok(count)
}

/// Recompute only this target, retaining all signed proposal/cancel/outcome rules.
pub(in crate::core) fn refresh_target(
    tx: &WriteTx<'_>,
    own: DeviceId,
    target: VersionId,
    now_epoch_ms: u64,
) -> Result<()> {
    // Source-changing business writers still recompute synchronously. Discard
    // any older scratch evaluation in that same writer before publishing it.
    tx.remove_raw(Table::RetireEvaluation, &target.0)?;
    let now_epoch_ms = observed_time(tx, now_epoch_ms)?;
    // Authenticate complete target edges before choosing frozen effects.
    // Unrelated writes do not need the finality history.
    if visit_target(tx, &target, |_| Ok(()))? == 0 {
        return Ok(());
    }
    if let Some(deadlines) = crate::core::index::finality::retention::retired(tx, &target)? {
        if tx
            .version(&target)?
            .is_some_and(|v| v.record.content().is_some())
        {
            super::reference_store::set_shared_held(
                tx,
                &target,
                !may_release_body(
                    tx,
                    own,
                    &target,
                    now_epoch_ms,
                    deadlines.local_drop_epoch_ms,
                )?,
            )?;
        }
        tx.put_sealed(Table::RetiredVersions, &target.0, &deadlines)?;
        super::policy_candidates::invalidate_version(tx, target)?;
        return Ok(());
    }
    let version = tx.version(&target)?;
    let previous = tx.retired(&target)?;
    let protected = super::version_children::is_protected(tx, own, &target)?;
    let mut best: Option<r::RetiredVersion> = None;
    let mut waiting = false;
    visit_target(tx, &target, |proposal| {
        if proposal.effect_ms() > now_epoch_ms
            || r::inactive_for_legacy_work(tx, &proposal)?
            || r::rejected(tx, &proposal.id)?.contains(&target)
        {
            return Ok(());
        }
        if protected {
            waiting = true;
            let key = work_key(&proposal, REJECTION, Some(target))?;
            if tx.get_sealed::<u64>(Table::RetireWork, &key)?.is_none() {
                tx.put_sealed(Table::RetireWork, &key, &0u64)?;
            }
        } else if version.is_some() {
            let effect = proposal.effect_ms();
            let local = effect.saturating_add(proposal.local_drop_margin_ms());
            let deadlines = r::RetiredVersion {
                effect_epoch_ms: effect,
                local_drop_epoch_ms: local,
                store_gc_epoch_ms: local.saturating_add(proposal.store_gc_delay_ms()),
            };
            if best.is_none_or(|known| effect < known.effect_epoch_ms) {
                best = Some(deadlines);
            }
        }
        Ok(())
    })?;
    if let Some(version) = version {
        if version.record.content().is_some() {
            super::reference_store::set_shared_held(
                tx,
                &target,
                match best {
                    Some(d) => {
                        !may_release_body(tx, own, &target, now_epoch_ms, d.local_drop_epoch_ms)?
                    }
                    None => true,
                },
            )?;
        }
    }
    if previous != best {
        if let Some(deadlines) = best {
            tx.put_sealed(Table::RetiredVersions, &target.0, &deadlines)?;
        } else {
            tx.remove_raw(Table::RetiredVersions, &target.0)?;
        }
        super::policy_candidates::invalidate_version(tx, target)?;
    }
    if best.is_some() || waiting {
        record_observation(tx, now_epoch_ms)?;
    }
    Ok(())
}

struct Job {
    proposal: r::Retirement,
    cursor: usize,
    target: Option<VersionId>,
}

fn validate_evaluation(value: &pb::LocalRetirementEvaluation) -> Result<()> {
    if let Some(related) = &value.related_current {
        super::related_current::validate(related)?;
        if matches!(
            related.phase,
            super::related_current::RELATED_FRESH | super::related_current::RELATED_VALIDATING
        ) && (value.protection.is_some()
            || value.processed_source_count != 0
            || value.candidate_retirement.is_some()
            || value.sources_complete
            || value.protected
            || value.release_scan.is_some())
        {
            return Err(Error::Corrupted(
                "Related current validation has later effects".into(),
            ));
        }
    }
    if let Some(release) = &value.release_scan {
        if !value.sources_complete
            || value.protected
            || value.input_scan.as_ref().is_none_or(|i| !i.complete)
            || value.candidate_retirement.is_none()
        {
            return Err(Error::Corrupted(
                "Release precedes complete retirement evaluation".into(),
            ));
        }
        if let Some(original) = &release.original {
            super::original_references::validate(original)?;
        }
    }
    if let Some(original) = value
        .input_scan
        .as_ref()
        .and_then(|input| input.original.as_ref())
    {
        super::original_references::validate(original)?;
    }
    if !matches!(value.work_key.len(), 41 | 73)
        || value.device.len() != 32
        || (value.processed_source_count == 0) != value.last_proposal.is_empty()
        || (!value.last_proposal.is_empty() && value.last_proposal.len() != 32)
        || value
            .source_count
            .is_some_and(|n| value.processed_source_count > n)
    {
        return Err(Error::Corrupted(
            "Invalid retirement source evaluation".into(),
        ));
    }
    if u64::from_be_bytes(crate::core::helpers::try_bytes_into(&value.work_key[..8])?)
        > value.observed_epoch_ms
    {
        return Err(Error::Corrupted(
            "Retirement evaluation precedes its deadline".into(),
        ));
    }
    if let Some(scan) = &value.input_bytes {
        super::local_value_pages::validate_scan(scan)?;
        if !scan.complete
            && (value.related_current.is_some()
                || value.protection.is_some()
                || value.input_scan.as_ref().is_none_or(|input| {
                    input.complete
                        || input.parent_ordinal != 0
                        || input.unit_ordinal != 0
                        || input.original.is_some()
                })
                || value.processed_source_count != 0
                || value.candidate_retirement.is_some()
                || value.sources_complete
                || value.protected)
        {
            return Err(Error::Corrupted(
                "Original byte phase has later effects".into(),
            ));
        }
    }
    if let Some(scan) = &value.input_version {
        super::original_input_scan::validate(scan)?;
        if value.input_bytes.is_none()
            || (scan.phase != super::original_input_scan::SCAN_COMPLETE
                && (value.related_current.is_some()
                    || value.protection.is_some()
                    || value.input_scan.as_ref().is_none_or(|input| {
                        input.complete
                            || input.parent_ordinal != 0
                            || input.unit_ordinal != 0
                            || input.original.is_some()
                    })
                    || value.processed_source_count != 0
                    || value.candidate_retirement.is_some()
                    || value.sources_complete
                    || value.protected))
        {
            return Err(Error::Corrupted(
                "Original discovery phase has later effects".into(),
            ));
        }
    }
    let Some(protection) = value.protection.as_ref() else {
        if (value.related_current.as_ref().is_some_and(|r| {
            matches!(
                r.phase,
                super::related_current::RELATED_FRESH | super::related_current::RELATED_VALIDATING
            )
        }) || value
            .input_scan
            .as_ref()
            .is_some_and(|input| !input.complete))
            && value.input_bytes.as_ref().is_some_and(|raw| raw.complete)
            && value
                .input_version
                .as_ref()
                .is_some_and(|original| original.phase == super::original_input_scan::SCAN_COMPLETE)
            && value.processed_source_count == 0
            && value.candidate_retirement.is_none()
            && !value.sources_complete
            && !value.protected
        {
            return Ok(());
        }
        if value
            .input_bytes
            .as_ref()
            .is_some_and(|scan| !scan.complete)
            || value
                .input_version
                .as_ref()
                .is_some_and(|scan| scan.phase != super::original_input_scan::SCAN_COMPLETE)
        {
            return Ok(());
        }
        return Err(Error::Corrupted(
            "Missing retirement protection state".into(),
        ));
    };
    super::version_children::validate_protection(protection)?;
    if (protection.phase != 3
        && (value.processed_source_count != 0
            || value.candidate_retirement.is_some()
            || value.protected))
        || (protection.phase == 3 && protection.protected != value.protected)
    {
        return Err(Error::Corrupted(
            "Retirement protection phase disagrees with sources".into(),
        ));
    }
    let input = value
        .input_scan
        .as_ref()
        .ok_or_else(|| Error::Corrupted("Missing retirement input cursor".into()))?;
    if (!input.complete
        && (value.processed_source_count != 0
            || value.candidate_retirement.is_some()
            || value.sources_complete))
        || (value.sources_complete && protection.phase != 3)
    {
        return Err(Error::Corrupted(
            "Retirement input/source phase mismatch".into(),
        ));
    }
    if let Some(bytes) = value.candidate_retirement.as_deref() {
        let candidate = r::RetiredVersion::decode_wire(bytes)?;
        if value.protected
            || candidate.effect_epoch_ms > value.observed_epoch_ms
            || candidate.effect_epoch_ms > candidate.local_drop_epoch_ms
            || candidate.local_drop_epoch_ms > candidate.store_gc_epoch_ms
        {
            return Err(Error::Corrupted(
                "Invalid retirement evaluation candidate".into(),
            ));
        }
    }
    Ok(())
}

impl WireValue for pb::LocalRetirementEvaluation {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        validate_evaluation(self)?;
        Ok(self.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value = crate::core::wire::decode_message(bytes)?;
        validate_evaluation(&value)?;
        Ok(value)
    }
}

/// Verify complete inputs/protection/sources before activating a retired view,
/// then consume its held occurrence suffix under the same owning work cursor.
fn refresh_job_target(
    tx: &WriteTx<'_>,
    own: DeviceId,
    target: VersionId,
    job: &DueJob,
    now_epoch_ms: u64,
    budget: &mut DueBudget<'_, '_>,
) -> Result<Option<bool>> {
    let location = super::entry_store::location(tx, &target)?;
    let source_count = location.as_ref().map(|v| v.retirement_source_count);
    if super::retirement_outcomes::read_slot(tx, &edge(target, job.proposal.id))?.is_none() {
        return Err(Error::Corrupted(
            "Retirement work target edge is missing".into(),
        ));
    }
    let mut value = if let Some(value) =
        tx.get_sealed::<pb::LocalRetirementEvaluation>(Table::RetireEvaluation, &target.0)?
    {
        if value.work_key != job.key
            || value.target_ordinal != job.cursor as u64
            || value.device != own.0
            || value.source_count != source_count
            || value.observed_epoch_ms > now_epoch_ms
        {
            return Err(Error::Corrupted(
                "Retirement evaluation source changed".into(),
            ));
        }
        if !value.last_proposal.is_empty() {
            let last = RetirementId(crate::core::helpers::try_bytes_into(&value.last_proposal)?);
            if super::retirement_outcomes::read_slot(tx, &edge(target, last))?.is_none() {
                return Err(Error::Corrupted(
                    "Retirement evaluation cursor edge is missing".into(),
                ));
            }
        }
        value
    } else {
        pb::LocalRetirementEvaluation {
            work_key: job.key.clone(),
            target_ordinal: job.cursor as u64,
            device: own.0.to_vec(),
            observed_epoch_ms: now_epoch_ms,
            source_count,
            processed_source_count: 0,
            last_proposal: Vec::new(),
            protected: false,
            candidate_retirement: None,
            protection: None,
            input_scan: Some(Default::default()),
            sources_complete: false,
            input_bytes: location
                .as_ref()
                .filter(|row| row.active)
                .map(|_| Default::default()),
            input_version: None,
            release_scan: None,
            related_current: None,
        }
    };
    if let Some(row) = location.as_ref().filter(|row| row.active) {
        let (table, key) = super::entry_store::input_address(tx, &target, row)?;
        let scan = value.input_bytes.as_mut().ok_or_else(|| {
            Error::Corrupted("Missing original byte authentication cursor".into())
        })?;
        let version_scan = value
            .input_version
            .get_or_insert_with(super::original_input_scan::fresh);
        if !super::original_input_scan::advance_combined(
            tx,
            table,
            &key,
            &target,
            scan,
            version_scan,
            &mut budget.original_bytes,
        )? {
            tx.put_sealed(Table::RetireEvaluation, &target.0, &value)?;
            return Ok(None);
        }
    } else if value.input_bytes.is_some() {
        return Err(Error::Corrupted(
            "Original byte source lost its active location".into(),
        ));
    }
    let input_scan = value
        .input_scan
        .as_mut()
        .ok_or_else(|| Error::Corrupted("Missing original input cursor".into()))?;
    if let Some(row) = location.as_ref().filter(|row| row.active) {
        let (table, key) = super::entry_store::input_address(tx, &target, row)?;
        if !super::original_references::advance(
            tx,
            table,
            &key,
            &target,
            value
                .input_version
                .as_ref()
                .ok_or_else(|| Error::Corrupted("Missing authenticated original".into()))?,
            row,
            input_scan,
            &mut budget.input_extra,
            &mut budget.original_bytes,
        )? {
            tx.put_sealed(Table::RetireEvaluation, &target.0, &value)?;
            return Ok(None);
        }
    } else {
        input_scan.complete = true;
    }
    let input =
        location
            .as_ref()
            .filter(|row| row.active)
            .map(|row| {
                super::original_view::validated(
                    tx,
                    &target,
                    row,
                    value
                        .input_bytes
                        .as_ref()
                        .ok_or_else(|| Error::Corrupted("Missing original byte closure".into()))?,
                    value.input_version.as_ref().ok_or_else(|| {
                        Error::Corrupted("Missing original identity closure".into())
                    })?,
                    value.input_scan.as_ref().ok_or_else(|| {
                        Error::Corrupted("Missing original reference closure".into())
                    })?,
                )
            })
            .transpose()?;
    let current_protected =
        if let (Some(input), Some(row)) = (&input, location.as_ref().filter(|r| r.active)) {
            if row.current {
                true
            } else {
                match super::related_current::advance(
                    tx,
                    &input.file,
                    &target,
                    value
                        .related_current
                        .get_or_insert_with(super::related_current::fresh),
                    &mut budget.input_extra,
                    &mut budget.original_bytes,
                )? {
                    super::related_current::Progress::Pending => {
                        tx.put_sealed(Table::RetireEvaluation, &target.0, &value)?;
                        return Ok(None);
                    }
                    super::related_current::Progress::Changed => {
                        if row.shared_release_next_ordinal.is_some() {
                            return Err(Error::Corrupted(
                                "Related source changed during retired release".into(),
                            ));
                        }
                        value.protection = None;
                        value.input_scan = Some(Default::default());
                        value.processed_source_count = 0;
                        value.last_proposal.clear();
                        value.candidate_retirement = None;
                        value.sources_complete = false;
                        value.protected = false;
                        value.release_scan = None;
                        value.observed_epoch_ms = now_epoch_ms;
                        tx.put_sealed(Table::RetireEvaluation, &target.0, &value)?;
                        return Ok(None);
                    }
                    super::related_current::Progress::Ready(protected) => protected,
                }
            }
        } else {
            false
        };
    if value.protection.is_none() {
        value.protection = Some(super::version_children::start_protection_for_input(
            location.as_ref(),
            current_protected,
        ));
    }
    if let Some(protection) = value.protection.as_ref() {
        if protection.phase == 3 {
            value.protected = protection.protected;
        }
    }
    let protection = value
        .protection
        .as_mut()
        .ok_or_else(|| Error::Corrupted("Missing retirement protection state".into()))?;
    let frozen = loop {
        if !super::version_children::advance_protection_bounded(
            tx,
            own,
            &target,
            protection,
            &mut budget.protections,
            &mut budget.input_extra,
            &mut budget.original_bytes,
        )? {
            tx.put_sealed(Table::RetireEvaluation, &target.0, &value)?;
            return Ok(None);
        }
        let frozen = crate::core::index::finality::retention::retired(tx, &target)?;
        if frozen.is_none() || !protection.protected {
            break frozen;
        }
        // An admitted retirement takes precedence over a new local carrier.
        // The protected fast path can finish before scanning the children.
        // Complete that scan under the same budget before storing an
        // unprotected cursor, whose child count must be exact.
        protection.protected = false;
        value.protected = false;
        if protection
            .children_count
            .is_none_or(|n| n == protection.processed_child_count)
        {
            break frozen;
        }
        protection.phase = 2;
    };
    value.protected = protection.protected;
    let mut best = frozen.or(value
        .candidate_retirement
        .as_deref()
        .map(r::RetiredVersion::decode_wire)
        .transpose()?);
    let mut complete = value.sources_complete;
    while !value.sources_complete && budget.sources != 0 {
        let mut start = target.0.to_vec();
        if !value.last_proposal.is_empty() {
            start.extend_from_slice(&value.last_proposal);
            start.push(0);
        }
        let limit = TARGET_PAGE_ENTRY_COUNT.min(budget.sources);
        let page = tx.range_raw_bounded(
            Table::RetireTargets,
            &start,
            Some(&target_end(&target)),
            limit,
            64,
            128,
        )?;
        budget.sources -= page.len();
        for (key, sealed) in &page {
            super::retirement_outcomes::open_slot(tx, key, sealed)?;
            if key.len() != 64 || key[..32] != target.0 {
                return Err(Error::Corrupted("Invalid retirement target edge".into()));
            }
            let id = RetirementId(crate::core::helpers::try_bytes_into(&key[32..])?);
            let proposal = if id == job.proposal.id && job.proposal.target == Some(target) {
                job.proposal.clone()
            } else {
                let Some(proposal) =
                    read_proposal(budget, &id, super::proposal_input::Request::Target(target))?
                else {
                    value.candidate_retirement = best.map(|d| d.encode_wire()).transpose()?;
                    tx.put_sealed(Table::RetireEvaluation, &target.0, &value)?;
                    return Ok(None);
                };
                if proposal.target != Some(target) {
                    return Err(Error::Corrupted(
                        "Retirement edge disagrees with its proposal".into(),
                    ));
                }
                proposal
            };
            let eligible = if proposal.effect_ms() <= value.observed_epoch_ms {
                let Some(eligible) = read_eligible(tx, budget, &proposal, target)? else {
                    value.candidate_retirement = best.map(|d| d.encode_wire()).transpose()?;
                    tx.put_sealed(Table::RetireEvaluation, &target.0, &value)?;
                    return Ok(None);
                };
                eligible
            } else {
                false
            };
            value.processed_source_count = value
                .processed_source_count
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Retirement source count overflow".into()))?;
            if source_count.is_some_and(|n| value.processed_source_count > n) {
                return Err(Error::Corrupted(
                    "Retirement target sources are incomplete".into(),
                ));
            }
            if frozen.is_none() && !value.protected && eligible {
                let effect = proposal.effect_ms();
                let local = effect.saturating_add(proposal.local_drop_margin_ms());
                if best.is_none_or(|previous| effect < previous.effect_epoch_ms) {
                    best = Some(r::RetiredVersion {
                        effect_epoch_ms: effect,
                        local_drop_epoch_ms: local,
                        store_gc_epoch_ms: local.saturating_add(proposal.store_gc_delay_ms()),
                    });
                }
            }
            value.last_proposal = key[32..].to_vec();
        }
        if page.len() < limit {
            complete = true;
            break;
        }
    }
    if !complete && source_count == Some(value.processed_source_count) {
        let mut start = edge(
            target,
            RetirementId(crate::core::helpers::try_bytes_into(&value.last_proposal)?),
        )
        .to_vec();
        start.push(0);
        if !tx
            .range_raw_bounded(
                Table::RetireTargets,
                &start,
                Some(&target_end(&target)),
                1,
                64,
                128,
            )?
            .is_empty()
        {
            return Err(Error::Corrupted(
                "Retirement target sources are incomplete".into(),
            ));
        }
        complete = true;
    }
    if !complete {
        value.candidate_retirement = best.map(|d| d.encode_wire()).transpose()?;
        tx.put_sealed(Table::RetireEvaluation, &target.0, &value)?;
        return Ok(None);
    }
    if source_count.is_some_and(|n| value.processed_source_count != n) {
        return Err(Error::Corrupted(
            "Retirement target sources are incomplete".into(),
        ));
    }
    value.sources_complete = true;
    value.candidate_retirement = best.map(|d| d.encode_wire()).transpose()?;
    let rejection = if value.protected && job.proposal.effect_ms() <= value.observed_epoch_ms {
        let Some(eligible) = read_eligible(tx, budget, &job.proposal, target)? else {
            tx.put_sealed(Table::RetireEvaluation, &target.0, &value)?;
            return Ok(None);
        };
        eligible
    } else {
        false
    };
    if location
        .as_ref()
        .is_some_and(|row| row.shared_references_held)
        && input
            .as_ref()
            .and_then(|v| v.content_unit_count)
            .is_some_and(|count| count != 0)
        && best.is_some_and(|d| value.observed_epoch_ms >= d.local_drop_epoch_ms)
    {
        // A handled first-page fault may still be committed by the caller.
        // Publish the complete owner fence before transferring its suffix.
        record_observation(tx, now_epoch_ms)?;
        tx.put_sealed(Table::RetireEvaluation, &target.0, &value)?;
    }
    let version = input;
    if version.is_none() {
        best = None;
    }
    if tx.retired(&target)? != best {
        if let Some(deadlines) = best {
            tx.put_sealed(Table::RetiredVersions, &target.0, &deadlines)?;
        } else {
            tx.remove_raw(Table::RetiredVersions, &target.0)?;
        }
        super::policy_candidates::invalidate_version(tx, target)?;
    }
    if let (Some(version), Some(mut row)) = (version, location) {
        if let Some(unit_count) = version.content_unit_count {
            let held = match best {
                Some(d) => !may_release_body(
                    tx,
                    own,
                    &target,
                    value.observed_epoch_ms,
                    d.local_drop_epoch_ms,
                )?,
                None => true,
            };
            if held {
                if !row.shared_references_held || row.shared_release_next_ordinal.is_some() {
                    return Err(Error::Corrupted(
                        "Ownership restoration requires a source transaction".into(),
                    ));
                }
            } else if row.shared_references_held || row.shared_release_next_ordinal.is_some() {
                if unit_count != 0 && budget.release == 0 {
                    tx.put_sealed(Table::RetireEvaluation, &target.0, &value)?;
                    return Ok(None);
                }
                if row.shared_references_held {
                    row.shared_references_held = false;
                    row.shared_release_next_ordinal = (unit_count != 0).then_some(0);
                    tx.put_sealed(Table::VersionIndex, &target.0, &row)?;
                }
                if row.shared_release_next_ordinal.is_some()
                    && !advance_target_release(tx, &target, &mut value, unit_count, budget)?
                {
                    return Ok(None);
                }
            }
        }
    }
    if rejection {
        let key = view_work_key(&job.proposal, REJECTION, Some(target))?;
        if tx.get_sealed::<u64>(Table::RetireWork, &key)?.is_none() {
            tx.put_sealed(Table::RetireWork, &key, &0u64)?;
        }
        if let Some(selected) = &mut budget.rejections {
            selected.entry(job.proposal.id).or_default().insert(target);
        }
    }
    tx.remove_raw(Table::RetireEvaluation, &target.0)?;
    Ok(Some(value.protected))
}

fn advance_target_release(
    tx: &WriteTx<'_>,
    target: &VersionId,
    value: &mut pb::LocalRetirementEvaluation,
    unit_count: u64,
    budget: &mut DueBudget<'_, '_>,
) -> Result<bool> {
    loop {
        let row = super::entry_store::location(tx, target)?
            .ok_or_else(|| Error::Corrupted("Release owner is missing".into()))?;
        let Some(start) = row.shared_release_next_ordinal else {
            return Ok(true);
        };
        if budget.release == 0 {
            tx.put_sealed(Table::RetireEvaluation, &target.0, value)?;
            return Ok(false);
        }
        let mut cursor = value.release_scan.clone().unwrap_or_default();
        if cursor.unit_ordinal != start {
            return Err(Error::Corrupted(
                "Release position disagrees with held suffix".into(),
            ));
        }
        let (table, key) = super::entry_store::input_address(tx, target, &row)?;
        let units = super::original_references::unit_page(
            tx,
            table,
            &key,
            target,
            value
                .input_version
                .as_ref()
                .ok_or_else(|| Error::Corrupted("Missing release original".into()))?,
            &mut cursor,
            512.min(budget.release),
            &mut budget.original_bytes,
        )?;
        if cursor.unit_ordinal != start + units.len() as u64 || cursor.unit_ordinal > unit_count {
            return Err(Error::Corrupted(
                "Release page cursor disagrees with units".into(),
            ));
        }
        let mut next = value.clone();
        next.release_scan = Some(cursor);
        validate_evaluation(&next)?;
        if !units.is_empty() {
            super::reference_store::release_page(tx, target, &units, start, unit_count)?;
            budget.release -= units.len();
        }
        tx.put_sealed(Table::RetireEvaluation, &target.0, &next)?;
        *value = next;
        if units.is_empty() {
            return Ok(false);
        }
    }
}
fn read_job(tx: &impl TxRead, key: Vec<u8>, sealed: &[u8]) -> Result<Job> {
    if key.len() != 41 && key.len() != 73 {
        return Err(Error::Corrupted("Invalid retirement work key".into()));
    }
    let phase = key[40];
    let target = if key.len() == 73 {
        Some(VersionId(crate::core::helpers::try_bytes_into(&key[41..])?))
    } else {
        None
    };
    let id = RetirementId(crate::core::helpers::try_bytes_into(&key[8..40])?);
    let proposal = tx
        .get_sealed::<r::Retirement>(Table::Retirements, &id.0)?
        .filter(|p| p.id == id)
        .ok_or_else(|| Error::Corrupted("Retirement work has no proposal".into()))?;
    let anchored_deadline = if phase == LOCAL_DROP && target.is_none() {
        match super::anchor_archive::head(tx)? {
            Some(head) => {
                super::anchor_retirements::batches_from(tx, head.proof.candidate.hash()?)?
                    .iter()
                    .any(|batch| {
                        batch.proposal == id
                            && !batch.targets.is_empty()
                            && batch.deadlines.local_drop_epoch_ms.to_be_bytes() == key[..8]
                    })
            }
            None => false,
        }
    } else {
        false
    };
    if (phase == REJECTION) != target.is_some()
        || (work_key(&proposal, phase, target)? != key && !anchored_deadline)
        || target.is_some_and(|target| proposal.targets.binary_search(&target).is_err())
    {
        return Err(Error::Corrupted(
            "Retirement work disagrees with its proposal".into(),
        ));
    }
    let cursor = usize::try_from(tx.open_sealed::<u64>(Table::RetireWork, &key, sealed)?)
        .map_err(|_| Error::Corrupted("Retirement work cursor overflow".into()))?;
    if cursor > proposal.targets.len() || (phase == REJECTION && cursor != 0) {
        return Err(Error::Corrupted("Invalid retirement target cursor".into()));
    }
    Ok(Job {
        proposal,
        cursor,
        target,
    })
}

/// Bind a Full device's release evaluation to its admitted local deadline.
pub(in crate::core) fn require_finalized_release(
    tx: &impl TxRead,
    own: DeviceId,
    target: &VersionId,
    candidate: Option<r::RetiredVersion>,
    observed_epoch_ms: u64,
) -> Result<()> {
    if full_device(tx, own)? {
        let finalized =
            crate::core::index::finality::retention::retired(tx, target)?.ok_or_else(|| {
                Error::Corrupted("Unfinalized retirement cannot release a Full device body".into())
            })?;
        if candidate != Some(finalized) || observed_epoch_ms < finalized.local_drop_epoch_ms {
            return Err(Error::Corrupted(
                "Retirement release differs from the admitted anchor deadline".into(),
            ));
        }
    }
    Ok(())
}

/// A retired suffix is owned by a completed, still-live evaluation, never by
/// an unverified flag. Full repair calls this before counting its occurrences.
pub(in crate::core) fn require_release_owner(
    tx: &impl TxRead,
    target: &VersionId,
    row: &pb::LocalVersionLocation,
) -> Result<super::metadata_store::StoredVersion> {
    let identity = tx.identity()?;
    let own = crate::core::crypto::DeviceKey::from_seed(&identity.device_seed)?.device_id();
    let value = tx
        .get_sealed::<pb::LocalRetirementEvaluation>(Table::RetireEvaluation, &target.0)?
        .ok_or_else(|| Error::Corrupted("Retired suffix evaluation is missing".into()))?;
    let candidate = value
        .candidate_retirement
        .as_deref()
        .map(r::RetiredVersion::decode_wire)
        .transpose()?;
    require_finalized_release(tx, own, target, candidate, value.observed_epoch_ms)?;
    if row.shared_release_next_ordinal.is_none()
        || !value.sources_complete
        || value.protected
        || value.source_count != Some(row.retirement_source_count)
        || value.processed_source_count != row.retirement_source_count
        || candidate.is_none_or(|d| value.observed_epoch_ms < d.local_drop_epoch_ms)
        || tx.retired(target)? != candidate
        || value.observed_epoch_ms > observed_time(tx, 0)?
    {
        return Err(Error::Corrupted(
            "Retired suffix source fence disagrees".into(),
        ));
    }
    let raw = tx
        .get_raw(Table::RetireWork, &value.work_key)?
        .ok_or_else(|| Error::Corrupted("Retired suffix work is missing".into()))?;
    let job = read_job(tx, value.work_key.clone(), &raw)?;
    if job.cursor as u64 != value.target_ordinal
        || job
            .target
            .or_else(|| job.proposal.targets.get(job.cursor).copied())
            != Some(*target)
        || r::inactive_for_legacy_work(tx, &job.proposal)?
        || super::retirement_outcomes::read_slot(tx, &edge(*target, job.proposal.id))?.is_none()
    {
        return Err(Error::Corrupted("Retired suffix work owner changed".into()));
    }
    let input = super::entry_store::read_input(tx, target, row, false)?;
    let scan = value
        .input_scan
        .as_ref()
        .ok_or_else(|| Error::Corrupted("Retired suffix input cursor is missing".into()))?;
    if !scan.complete
        || scan.parent_ordinal != input.record.parents.len() as u64
        || scan.unit_ordinal != input.record.content().map_or(0, |b| b.units.len()) as u64
    {
        return Err(Error::Corrupted(
            "Retired suffix input fence disagrees".into(),
        ));
    }
    Ok(input)
}

/// Scheduling hints choose a writer; only process_due validates effect authority.
pub(in crate::core) fn has_due(tx: &impl TxRead, now_epoch_ms: u64) -> Result<bool> {
    let observation = tx
        .get_raw_bounded(Table::Settings, OBSERVED_TIME_KEY, 256)?
        .map(|sealed| {
            u64::decode_wire(&tx.crypto().open(
                Table::Settings.name(),
                OBSERVED_TIME_KEY,
                &sealed,
            )?)
        })
        .transpose()?
        .unwrap_or(0);
    let now_epoch_ms = now_epoch_ms.max(observation);
    // Table cardinality is only an existence hint. The writer authenticates its
    // evaluation, original sources, time and exact work/target owner before effects.
    if tx.row_count(Table::RetireEvaluation)? != 0 {
        return Ok(true);
    }
    if let Some(key) = proposal_owner(tx)? {
        let raw = tx
            .get_raw_bounded(Table::RetireWork, &key, 256)?
            .ok_or_else(|| Error::Corrupted("Retirement proposal owner is missing".into()))?;
        check_scheduling_header(tx, &key, &raw, now_epoch_ms)?;
        return Ok(true);
    }
    let mut end = now_epoch_ms.to_be_bytes().to_vec();
    end.extend_from_slice(&[0xff; 66]);
    let Some((key, sealed)) = tx.first_raw_bounded(Table::RetireWork, &[], Some(&end), 73, 256)?
    else {
        return Ok(false);
    };
    check_scheduling_header(tx, &key, &sealed, now_epoch_ms)?;
    Ok(true)
}
fn check_scheduling_header(
    tx: &impl TxRead,
    key: &[u8],
    sealed: &[u8],
    now_epoch_ms: u64,
) -> Result<()> {
    if !matches!(key.len(), 41 | 73)
        || !matches!(key[40], EFFECT | LOCAL_DROP | REJECTION)
        || ((key[40] == REJECTION) != (key.len() == 73))
        || u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[..8])?) > now_epoch_ms
    {
        return Err(Error::Corrupted("Invalid retirement scheduling key".into()));
    }
    let cursor = u64::decode_wire(&tx.crypto().open(Table::RetireWork.name(), key, sealed)?)?;
    usize::try_from(cursor)
        .map_err(|_| Error::Corrupted("Retirement work cursor overflow".into()))?;
    if key[40] == REJECTION && cursor != 0 {
        return Err(Error::Corrupted(
            "Invalid rejection scheduling cursor".into(),
        ));
    }
    Ok(())
}

fn read_proposal(
    budget: &mut DueBudget<'_, '_>,
    id: &RetirementId,
    request: super::proposal_input::Request,
) -> Result<Option<super::proposal_input::View>> {
    budget
        .proposal_session
        .as_mut()
        .ok_or_else(|| Error::Corrupted("Missing due proposal session".into()))?
        .read(id, request, &mut budget.original_bytes)
}
fn read_cancelled(
    tx: &WriteTx<'_>,
    budget: &mut DueBudget<'_, '_>,
    proposal: &super::proposal_input::View,
) -> Result<Option<bool>> {
    if crate::core::storage::anchor_retirements::find(tx, proposal.id)?
        .is_some_and(|selection| selection.cancelled)
    {
        return Ok(Some(true));
    }
    budget
        .control_session
        .as_mut()
        .ok_or_else(|| Error::Corrupted("Missing due control session".into()))?
        .cancelled(&proposal.id, &mut budget.original_bytes)
}
fn read_eligible(
    tx: &WriteTx<'_>,
    budget: &mut DueBudget<'_, '_>,
    proposal: &super::proposal_input::View,
    target: VersionId,
) -> Result<Option<bool>> {
    if crate::core::storage::anchor_retirements::find(tx, proposal.id)?
        .is_some_and(|selection| selection.targets.binary_search(&target).is_ok())
    {
        return Ok(Some(true));
    }
    let Some(cancelled) = read_cancelled(tx, budget, proposal)? else {
        return Ok(None);
    };
    if cancelled {
        return Ok(Some(false));
    }
    Ok(budget
        .control_session
        .as_mut()
        .ok_or_else(|| Error::Corrupted("Missing due control session".into()))?
        .rejected(&proposal.id, target, &mut budget.original_bytes)?
        .map(|rejected| !rejected))
}
pub(in crate::core) const PROPOSAL_OWNER_KEY: &[u8] = b"retirement-proposal-owner/v1";
fn proposal_owner(tx: &impl TxRead) -> Result<Option<Vec<u8>>> {
    let Some(sealed) = tx.get_raw_bounded(Table::Settings, PROPOSAL_OWNER_KEY, 256)? else {
        return Ok(None);
    };
    let owner = Vec::<u8>::decode_wire(&tx.crypto().open(
        Table::Settings.name(),
        PROPOSAL_OWNER_KEY,
        &sealed,
    )?)?;
    if !matches!(owner.len(), 41 | 73) {
        return Err(Error::Corrupted("Invalid proposal owner key".into()));
    }
    Ok(Some(owner))
}
pub(in crate::core) fn reset_proposal_inputs(tx: &WriteTx<'_>) -> Result<()> {
    super::proposal_input::reset(tx)?;
    super::retirement_control::reset(tx)?;
    tx.remove_raw(Table::Settings, PROPOSAL_OWNER_KEY)
}
struct DueJob {
    key: Vec<u8>,
    proposal: super::proposal_input::View,
    cursor: usize,
    target: Option<VersionId>,
}
fn view_work_key(
    proposal: &super::proposal_input::View,
    phase: u8,
    target: Option<VersionId>,
) -> Result<Vec<u8>> {
    let deadline = match phase {
        EFFECT => proposal.effect_ms(),
        LOCAL_DROP => proposal
            .effect_ms()
            .saturating_add(proposal.local_drop_margin_ms()),
        REJECTION => 0,
        _ => return Err(Error::Corrupted("Invalid retirement work phase".into())),
    };
    let mut key = deadline.to_be_bytes().to_vec();
    key.extend_from_slice(&proposal.id.0);
    key.push(phase);
    if let Some(target) = target {
        key.extend_from_slice(&target.0);
    }
    Ok(key)
}
pub(super) fn remove_work(tx: &WriteTx<'_>, key: &[u8]) -> Result<()> {
    if proposal_owner(tx)?.as_deref() == Some(key) {
        tx.remove_raw(Table::Settings, PROPOSAL_OWNER_KEY)?;
    }
    tx.remove_raw(Table::RetireWork, key)
}
fn due_job(
    tx: &WriteTx<'_>,
    key: Vec<u8>,
    sealed: &[u8],
    budget: &mut DueBudget<'_, '_>,
) -> Result<Option<DueJob>> {
    if !matches!(key.len(), 41 | 73) {
        return Err(Error::Corrupted("Invalid retirement work key".into()));
    }
    let target = if key.len() == 73 {
        Some(VersionId(crate::core::helpers::try_bytes_into(&key[41..])?))
    } else {
        None
    };
    let id = RetirementId(crate::core::helpers::try_bytes_into(&key[8..40])?);
    let cursor = usize::try_from(tx.open_sealed::<u64>(Table::RetireWork, &key, sealed)?)
        .map_err(|_| Error::Corrupted("Retirement work cursor overflow".into()))?;
    if (key[40] == REJECTION) != target.is_some() || (target.is_some() && cursor != 0) {
        return Err(Error::Corrupted("Invalid retirement work position".into()));
    }
    let request = target.map_or(
        super::proposal_input::Request::Ordinal(cursor as u64),
        super::proposal_input::Request::Target,
    );
    let Some(proposal) = read_proposal(budget, &id, request)? else {
        tx.put_sealed(Table::Settings, PROPOSAL_OWNER_KEY, &key)?;
        return Ok(None);
    };
    let anchored_deadline = if key[40] == LOCAL_DROP && target.is_none() {
        match super::anchor_archive::head(tx)? {
            Some(head) => {
                super::anchor_retirements::batches_from(tx, head.proof.candidate.hash()?)?
                    .iter()
                    .any(|batch| {
                        batch.proposal == id
                            && !batch.targets.is_empty()
                            && batch.deadlines.local_drop_epoch_ms.to_be_bytes() == key[..8]
                    })
            }
            None => false,
        }
    } else {
        false
    };
    if (view_work_key(&proposal, key[40], target)? != key && !anchored_deadline)
        || cursor as u64 > proposal.target_count
        || (target.is_some() && proposal.target != target)
        || (target.is_none()
            && (cursor as u64) < proposal.target_count
            && proposal.target.is_none())
    {
        return Err(Error::Corrupted(
            "Retirement work disagrees with its proposal".into(),
        ));
    }
    Ok(Some(DueJob {
        key,
        proposal,
        cursor,
        target,
    }))
}
fn process_job(
    tx: &WriteTx<'_>,
    own: DeviceId,
    mut job: DueJob,
    now_epoch_ms: u64,
    budget: &mut DueBudget<'_, '_>,
) -> Result<bool> {
    loop {
        if budget.targets == 0 || budget.sources == 0 || budget.protections == 0 {
            return Ok(false);
        }
        if let Some(target) = job.target {
            let Some(protected) = refresh_job_target(tx, own, target, &job, now_epoch_ms, budget)?
            else {
                tx.put_sealed(Table::Settings, PROPOSAL_OWNER_KEY, &job.key)?;
                return Ok(false);
            };
            let eligible = if job.proposal.effect_ms() <= now_epoch_ms && protected {
                let Some(eligible) = read_eligible(tx, budget, &job.proposal, target)? else {
                    tx.put_sealed(Table::Settings, PROPOSAL_OWNER_KEY, &job.key)?;
                    return Ok(false);
                };
                eligible
            } else {
                false
            };
            if !eligible {
                remove_work(tx, &job.key)?;
            } else if proposal_owner(tx)?.as_deref() == Some(job.key.as_slice()) {
                tx.remove_raw(Table::Settings, PROPOSAL_OWNER_KEY)?;
            }
            budget.targets -= 1;
            return Ok(budget.targets > 0);
        }
        let Some(cancelled) = read_cancelled(tx, budget, &job.proposal)? else {
            tx.put_sealed(Table::Settings, PROPOSAL_OWNER_KEY, &job.key)?;
            return Ok(false);
        };
        if cancelled || job.cursor as u64 == job.proposal.target_count {
            remove_work(tx, &job.key)?;
            return Ok(true);
        }
        let target = job
            .proposal
            .target
            .ok_or_else(|| Error::Corrupted("Missing authenticated work target".into()))?;
        if refresh_job_target(tx, own, target, &job, now_epoch_ms, budget)?.is_none() {
            tx.put_sealed(Table::RetireWork, &job.key, &(job.cursor as u64))?;
            tx.put_sealed(Table::Settings, PROPOSAL_OWNER_KEY, &job.key)?;
            return Ok(false);
        }
        job.cursor += 1;
        budget.targets -= 1;
        if job.cursor as u64 == job.proposal.target_count {
            remove_work(tx, &job.key)?;
            return Ok(true);
        }
        tx.put_sealed(Table::RetireWork, &job.key, &(job.cursor as u64))?;
        if budget.targets == 0 || budget.sources == 0 || budget.protections == 0 {
            return Ok(false);
        }
        let raw = tx
            .get_raw(Table::RetireWork, &job.key)?
            .ok_or_else(|| Error::Corrupted("Retirement work disappeared".into()))?;
        let Some(next) = due_job(tx, job.key, &raw, budget)? else {
            return Ok(false);
        };
        job = next;
    }
}

/// Actual due effects consume complete proposal certificates and real target seeks.
pub(in crate::core) fn process_due(
    tx: &WriteTx<'_>,
    own: DeviceId,
    now_epoch_ms: u64,
) -> Result<()> {
    run_due(tx, own, now_epoch_ms, false).map(drop)
}
fn run_due(
    tx: &WriteTx<'_>,
    own: DeviceId,
    now_epoch_ms: u64,
    collect: bool,
) -> Result<BTreeMap<RetirementId, BTreeSet<VersionId>>> {
    if super::anchor_conflicts::halted(tx)? || super::anchor_events::conflict_check_pending(tx)? {
        return Ok(BTreeMap::new());
    }
    let now_epoch_ms = observed_time(tx, now_epoch_ms)?;
    let mut budget = DueBudget {
        rejections: collect.then(BTreeMap::new),
        proposal_session: Some(super::proposal_input::Session::new(tx)),
        control_session: Some(super::retirement_control::Session::new(tx)),
        ..Default::default()
    };
    (|| -> Result<()> {
        let evaluation = tx
            .range_raw(Table::RetireEvaluation, &[], None, 1)?
            .into_iter()
            .next()
            .map(|(key, sealed)| -> Result<_> {
                Ok((
                    VersionId(crate::core::helpers::try_bytes_into(&key)?),
                    tx.open_sealed::<pb::LocalRetirementEvaluation>(
                        Table::RetireEvaluation,
                        &key,
                        &sealed,
                    )?,
                ))
            })
            .transpose()?;
        let pending = proposal_owner(tx)?;
        if let (Some((_, value)), Some(pending)) = (&evaluation, &pending) {
            if value.work_key != *pending {
                return Err(Error::Corrupted(
                    "Retirement proposal owner disagrees".into(),
                ));
            }
        }
        let owner = evaluation
            .as_ref()
            .map(|(_, v)| v.work_key.clone())
            .or(pending);
        if let Some(key) = owner {
            if !matches!(key.len(), 41 | 73)
                || u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[..8])?)
                    > now_epoch_ms
            {
                return Err(Error::Corrupted(
                    "Invalid pending retirement proposal owner".into(),
                ));
            }
            let raw = tx
                .get_raw(Table::RetireWork, &key)?
                .ok_or_else(|| Error::Corrupted("Retirement evaluation owner is missing".into()))?;
            let Some(job) = due_job(tx, key, &raw, &mut budget)? else {
                record_observation(tx, now_epoch_ms)?;
                return Ok(());
            };
            if let Some((target, value)) = &evaluation {
                if value.observed_epoch_ms > now_epoch_ms
                    || value.target_ordinal != job.cursor as u64
                    || job.target.or(job.proposal.target) != Some(*target)
                {
                    return Err(Error::Corrupted(
                        "Retirement evaluation owner changed".into(),
                    ));
                }
                let Some(cancelled) = read_cancelled(tx, &mut budget, &job.proposal)? else {
                    tx.put_sealed(Table::Settings, PROPOSAL_OWNER_KEY, &job.key)?;
                    record_observation(tx, now_epoch_ms)?;
                    return Ok(());
                };
                if cancelled {
                    return Err(Error::Corrupted(
                        "Retirement evaluation owner changed".into(),
                    ));
                }
            }
            let keep = process_job(tx, own, job, now_epoch_ms, &mut budget)?;
            record_observation(tx, now_epoch_ms)?;
            if !keep {
                return Ok(());
            }
        }
        let mut end = now_epoch_ms.to_be_bytes().to_vec();
        end.extend_from_slice(&[0xff; 66]);
        for (key, sealed) in
            tx.range_raw(Table::RetireWork, &[], Some(&end), TARGET_PAGE_ENTRY_COUNT)?
        {
            if budget.targets == 0 || budget.sources == 0 || budget.protections == 0 {
                break;
            }
            let Some(job) = due_job(tx, key, &sealed, &mut budget)? else {
                record_observation(tx, now_epoch_ms)?;
                return Ok(());
            };
            let keep = process_job(tx, own, job, now_epoch_ms, &mut budget)?;
            record_observation(tx, now_epoch_ms)?;
            if !keep {
                break;
            }
        }
        Ok(())
    })()?;
    Ok(budget.rejections.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::{FileId, KeyEpoch, RetireReason, VersionBody, VersionRecord};
    use crate::core::storage::metadata_store::{MetadataStore, StoredVersion};

    // Canonical local index fixtures; real signed admission is covered in vault tests.
    #[test]
    fn late_target_counts_all_source_pages_and_overflow_cannot_register_partial_work() -> Result<()>
    {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("retire-work.redb"))?;
        store.unlock(&[7; 32], false)?;
        let device = crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id();
        let record = VersionRecord::new(
            FileId([4; 16]),
            vec![],
            "target".into(),
            VersionBody::FileTombstone,
        )?;
        let original_record_body =
            crate::core::index::encode_record_body(&IndexRecord::Version(record.clone()), device)?;
        let input = StoredVersion {
            record,
            device,
            seq: 1,
            ordinal: 0,
            epoch: KeyEpoch([0; 32]),
            time_ms: 0,
            original_record_body,
        };
        let tx = store.write()?;
        for seq in 1..=513u64 {
            let mut id = [0; 32];
            id[24..].copy_from_slice(&seq.to_be_bytes());
            let proposal = r::Retirement {
                id: RetirementId(id),
                targets: vec![input.record.id],
                reason: RetireReason::Explicit,
                pending_since_ms: 0,
                grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
                local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
                store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
                device,
                seq,
                time_ms: 0,
            };
            register(&tx, &proposal)?;
            tx.put_sealed(Table::Retirements, &proposal.id.0, &proposal)?;
        }
        tx.put_version(&input)?;
        let mut location = super::super::entry_store::location(&tx, &input.record.id)?
            .ok_or_else(|| Error::Corrupted("Fixture target missing".into()))?;
        assert_eq!(location.retirement_source_count, 513);
        refresh_target(&tx, device, input.record.id, 1)?;
        assert!(tx.retired(&input.record.id)?.is_some());
        let retired = tx.get_raw(Table::RetiredVersions, &input.record.id.0)?;
        let forged = r::Retirement {
            id: RetirementId([8; 32]),
            targets: vec![VersionId([9; 32])],
            reason: RetireReason::Explicit,
            pending_since_ms: 0,
            grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
            local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
            store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
            device,
            seq: 514,
            time_ms: 0,
        };
        tx.put_sealed(Table::Retirements, &forged.id.0, &forged)?;
        let forged_edge = edge(input.record.id, forged.id);
        tx.put_sealed(Table::RetireTargets, &forged_edge, &())?;
        location.retirement_source_count = 514;
        tx.put_sealed(Table::VersionIndex, &input.record.id.0, &location)?;
        assert!(refresh_target(&tx, device, input.record.id, 1).is_err());
        assert_eq!(
            tx.get_raw(Table::RetiredVersions, &input.record.id.0)?,
            retired
        );
        tx.remove_raw(Table::RetireTargets, &forged_edge)?;
        location.retirement_source_count = u64::MAX;
        tx.put_sealed(Table::VersionIndex, &input.record.id.0, &location)?;
        let pending = tx.row_count(Table::RetireWork)?;
        let next = r::Retirement {
            id: RetirementId([6; 32]),
            targets: vec![input.record.id],
            ..forged
        };
        assert!(register(&tx, &next).is_err());
        assert!(
            tx.get_raw(Table::RetireTargets, &edge(input.record.id, next.id))?
                .is_none()
        );
        assert!(tx.get_raw(Table::Retirements, &next.id.0)?.is_none());
        assert_eq!(tx.row_count(Table::RetireWork)?, pending);
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod source_budget_tests {
    use super::*;
    use crate::core::index::{FileId, KeyEpoch, RetireReason, VersionBody, VersionRecord};
    use crate::core::storage::metadata_store::{MetadataStore, StoredVersion};
    use crate::core::work_metrics::WorkMeasurement;

    fn source_fixture(store: &MetadataStore, source_count: u64) -> Result<(DeviceId, VersionId)> {
        let own = crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id();
        let record = VersionRecord::new(
            FileId([4; 16]),
            vec![],
            "source-budget".into(),
            VersionBody::FileTombstone,
        )?;
        let original_record_body =
            crate::core::index::encode_record_body(&IndexRecord::Version(record.clone()), own)?;
        let input = StoredVersion {
            record,
            device: own,
            seq: 1,
            ordinal: 0,
            epoch: KeyEpoch([0; 32]),
            time_ms: 0,
            original_record_body,
        };
        let tx = store.write()?;
        for ordinal in 0..source_count {
            let mut id = [0; 32];
            id[24..].copy_from_slice(&ordinal.to_be_bytes());
            let proposal = r::Retirement {
                id: RetirementId(id),
                targets: vec![input.record.id],
                reason: RetireReason::Explicit,
                pending_since_ms: if ordinal == 0 { 0 } else { 1000 * r::DAY_MS },
                grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
                local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
                store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
                device: own,
                seq: ordinal + 2,
                time_ms: 0,
            };
            register(&tx, &proposal)?;
            tx.put_sealed(Table::Retirements, &proposal.id.0, &proposal)?;
        }
        tx.put_version(&input)?;
        tx.commit()?;
        Ok((own, input.record.id))
    }

    // Canonical sealed storage fixture; signed admission is tested by vault cases.
    #[test]
    fn retirement_source_budget_bounds_one_due_pass_without_partial_target_effects() {
        if std::env::var_os("CIPHERFS_RETIREMENT_SOURCE_BUDGET_CHILD").is_none() {
            let output=std::process::Command::new(std::env::current_exe().unwrap()).args([
                "--exact", "core::storage::retirement_work::source_budget_tests::retirement_source_budget_bounds_one_due_pass_without_partial_target_effects",
                "--nocapture", "--test-threads=1",
            ]).env("CIPHERFS_RETIREMENT_SOURCE_BUDGET_CHILD", "1").output().unwrap();
            println!("{}", String::from_utf8_lossy(&output.stdout));
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let mut observations = Vec::new();
        for source_count in [1025, 4097] {
            let root = tempfile::tempdir().unwrap();
            let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
            store.unlock(&[7; 32], false).unwrap();
            let (own, target) = source_fixture(&store, source_count).unwrap();
            let measurement = WorkMeasurement::begin_thread().unwrap();
            let tx = store.write().unwrap();
            process_due(&tx, own, 2 * r::DAY_MS).unwrap();
            tx.commit().unwrap();
            let work = measurement.finish();
            let target_effect_visible = store.read().unwrap().retired(&target).unwrap().is_some();
            observations.push(serde_json::json!({"source_count":source_count,"target_effect_visible":target_effect_visible,"work":work}));
        }
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{
            "code":"retirement_source_budget_work_observed",
            "measurement_scope":"one due-processing writer with 1025/4097 canonical related sources; setup and verification reads excluded",
            "observations":observations
        },"trace":{}})
        );
        for observation in observations {
            assert!(
                observation["work"]["metadata_scan_row_read_count"]
                    .as_u64()
                    .unwrap()
                    <= (MAINTENANCE_BATCH_MAX_COUNT + TARGET_PAGE_ENTRY_COUNT + 2) as u64,
                "A single due pass must bound related proposal rows as well as target count"
            );
            assert_eq!(
                observation["target_effect_visible"], false,
                "Incomplete source evaluation must not expose target effects"
            );
        }
    }

    #[test]
    fn retirement_source_budget_cursor_aborts_reopens_and_finishes_exactly() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("metadata.redb");
        let mut store = MetadataStore::create(&path)?;
        store.unlock(&[7; 32], false)?;
        let (own, target) = source_fixture(&store, 1025)?;
        {
            let tx = store.write()?;
            process_due(&tx, own, 2 * r::DAY_MS)?;
            assert_eq!(
                tx.get_sealed::<pb::LocalRetirementEvaluation>(Table::RetireEvaluation, &target.0)?
                    .unwrap()
                    .processed_source_count,
                1024
            );
            assert!(tx.retired(&target)?.is_none());
        }
        assert_eq!(store.read()?.row_count(Table::RetireEvaluation)?, 0);
        {
            let tx = store.write()?;
            process_due(&tx, own, 2 * r::DAY_MS)?;
            tx.commit()?;
        }
        drop(store);
        let mut store = MetadataStore::open(&path)?;
        store.unlock(&[7; 32], false)?;
        assert!(store.read()?.retired(&target)?.is_none());
        {
            let tx = store.write()?;
            process_due(&tx, own, 0)?;
            assert!(tx.retired(&target)?.is_some());
            let next = tx
                .get_sealed::<pb::LocalRetirementEvaluation>(Table::RetireEvaluation, &target.0)?
                .unwrap();
            assert_eq!(next.work_key[40], LOCAL_DROP);
            assert_eq!(next.processed_source_count, 1023);
            tx.commit()?;
        }
        {
            let tx = store.write()?;
            process_due(&tx, own, 0)?;
            assert_eq!(tx.row_count(Table::RetireEvaluation)?, 0);
            assert!(!has_due(&tx, 0)?);
            assert!(tx.retired(&target)?.is_some());
            tx.commit()?;
        }
        Ok(())
    }

    #[test]
    fn retirement_source_budget_omitted_tail_and_foreign_cursor_fail_before_effects() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let (own, target) = source_fixture(&store, 1025)?;
        let tx = store.write()?;
        process_due(&tx, own, 2 * r::DAY_MS)?;
        tx.commit()?;
        let before = store
            .read()?
            .get_raw(Table::RetireEvaluation, &target.0)?
            .unwrap();
        let mut id = [0; 32];
        id[24..].copy_from_slice(&1024u64.to_be_bytes());
        let missing = edge(target, RetirementId(id));
        let source = store
            .read()?
            .get_raw(Table::RetireTargets, &missing)?
            .unwrap();
        let tx = store.write()?;
        tx.remove_raw(Table::RetireTargets, &missing)?;
        assert!(process_due(&tx, own, 2 * r::DAY_MS).is_err());
        assert!(tx.retired(&target)?.is_none());
        assert_eq!(
            tx.get_raw(Table::RetireEvaluation, &target.0)?,
            Some(before.clone())
        );
        tx.commit()?;
        let tx = store.write()?;
        tx.put_raw(Table::RetireTargets, &missing, &source)?;
        let mut value = tx
            .get_sealed::<pb::LocalRetirementEvaluation>(Table::RetireEvaluation, &target.0)?
            .unwrap();
        value.target_ordinal = 1;
        tx.put_sealed(Table::RetireEvaluation, &target.0, &value)?;
        assert!(process_due(&tx, own, 2 * r::DAY_MS).is_err());
        assert!(tx.retired(&target)?.is_none());
        tx.commit()?;
        let tx = store.write()?;
        tx.put_raw(Table::RetireEvaluation, &target.0, &before)?;
        process_due(&tx, own, 2 * r::DAY_MS)?;
        assert!(tx.retired(&target)?.is_some());
        Ok(())
    }

    #[test]
    fn retirement_source_budget_source_and_cancel_changes_invalidate_scratch_atomically()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let (own, target) = source_fixture(&store, 1025)?;
        let tx = store.write()?;
        process_due(&tx, own, 2 * r::DAY_MS)?;
        tx.commit()?;
        let mut id = [0; 32];
        id[24..].copy_from_slice(&1025u64.to_be_bytes());
        let added = r::Retirement {
            id: RetirementId(id),
            targets: vec![target],
            reason: RetireReason::Explicit,
            pending_since_ms: 1000 * r::DAY_MS,
            grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
            local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
            store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
            device: own,
            seq: 1030,
            time_ms: 0,
        };
        {
            let tx = store.write()?;
            register(&tx, &added)?;
            assert_eq!(tx.row_count(Table::RetireEvaluation)?, 0);
        }
        assert_eq!(store.read()?.row_count(Table::RetireEvaluation)?, 1);
        let tx = store.write()?;
        register(&tx, &added)?;
        tx.put_sealed(Table::Retirements, &added.id.0, &added)?;
        assert_eq!(tx.row_count(Table::RetireEvaluation)?, 0);
        process_due(&tx, own, 2 * r::DAY_MS)?;
        let value = tx
            .get_sealed::<pb::LocalRetirementEvaluation>(Table::RetireEvaluation, &target.0)?
            .unwrap();
        assert_eq!(value.source_count, Some(1026));
        assert_eq!(value.processed_source_count, 1024);
        tx.commit()?;
        let tx = store.write()?;
        tx.put_sealed(
            Table::RetirementCancels,
            &added.id.0,
            &vec![r::Cancellation {
                device: own,
                seq: 1031,
                time_ms: 0,
            }],
        )?;
        cancel_queued(&tx, &added)?;
        assert_eq!(tx.row_count(Table::RetireEvaluation)?, 0);
        assert_eq!(
            super::super::entry_store::location(&tx, &target)?
                .unwrap()
                .retirement_source_count,
            1026
        );
        assert!(tx.retired(&target)?.is_none());
        tx.commit()?;
        Ok(())
    }

    #[test]
    fn retirement_source_budget_preserves_zero_deadline_candidate_across_pages() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let (own, target) = source_fixture(&store, 1025)?;
        let tx = store.write()?;
        let mut proposal = tx
            .get_sealed::<r::Retirement>(Table::Retirements, &[0; 32])?
            .unwrap();
        tx.remove_raw(Table::RetireWork, &work_key(&proposal, LOCAL_DROP, None)?)?;
        proposal.grace_ms = 0;
        proposal.local_drop_margin_ms = 0;
        proposal.store_gc_delay_ms = 0;
        tx.put_sealed(Table::Retirements, &proposal.id.0, &proposal)?;
        tx.put_sealed(
            Table::RetireWork,
            &work_key(&proposal, LOCAL_DROP, None)?,
            &0u64,
        )?;
        process_due(&tx, own, 2 * r::DAY_MS)?;
        let value = tx
            .get_sealed::<pb::LocalRetirementEvaluation>(Table::RetireEvaluation, &target.0)?
            .unwrap();
        assert_eq!(value.candidate_retirement, Some(Vec::new()));
        assert!(tx.retired(&target)?.is_none());
        tx.commit()?;
        let tx = store.write()?;
        process_due(&tx, own, 0)?;
        assert_eq!(
            tx.retired(&target)?,
            Some(r::RetiredVersion {
                effect_epoch_ms: 0,
                local_drop_epoch_ms: 0,
                store_gc_epoch_ms: 0
            })
        );
        Ok(())
    }

    #[test]
    fn retirement_source_budget_resumes_owner_before_a_new_rejection_overtakes_it() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let (own, target) = source_fixture(&store, 1025)?;
        let tx = store.write()?;
        tx.put_file_state(
            &FileId([4; 16]),
            &crate::core::storage::metadata_store::FileState {
                namespace_kind: crate::core::index::NamespaceKind::Path,
                current: target,
                heads: vec![target],
                path: "source-budget".into(),
                directory: false,
                deleted: true,
                time_ms: 0,
            },
        )?;
        tx.commit()?;
        for _ in 0..3 {
            let tx = store.write()?;
            process_due(&tx, own, 2 * r::DAY_MS)?;
            assert!(tx.retired(&target)?.is_none());
            tx.commit()?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod protection_budget_tests {
    use super::*;
    use crate::core::index::{
        FileId, KeyEpoch, RetireReason, Segment, VaultId, VersionBody, VersionRecord,
    };
    use crate::core::storage::metadata_store::{MetadataStore, StoredVersion, segment_key};
    use crate::core::work_metrics::WorkMeasurement;

    fn fixture(store: &MetadataStore, mode: &str, count: u64) -> Result<(DeviceId, VersionId)> {
        let own = crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id();
        let record = VersionRecord::new(
            FileId([4; 16]),
            vec![],
            "protection-budget".into(),
            VersionBody::FileTombstone,
        )?;
        let input = StoredVersion {
            original_record_body: crate::core::index::encode_record_body(
                &IndexRecord::Version(record.clone()),
                own,
            )?,
            record,
            device: own,
            seq: 1,
            ordinal: 0,
            epoch: KeyEpoch([0; 32]),
            time_ms: 0,
        };
        let tx = store.write()?;
        tx.put_version(&input)?;
        for index in 0..count {
            if mode == "children" {
                let marker = (index + 1).to_be_bytes();
                let mut file = [0; 16];
                file[..8].copy_from_slice(&marker);
                file[8..].copy_from_slice(&marker);
                let record = VersionRecord::new(
                    FileId(file),
                    vec![input.record.id],
                    format!("children/{index}"),
                    VersionBody::FileTombstone,
                )?;
                let child = StoredVersion {
                    original_record_body: crate::core::index::encode_record_body(
                        &IndexRecord::Version(record.clone()),
                        own,
                    )?,
                    record,
                    device: own,
                    seq: index + 2,
                    ordinal: 0,
                    epoch: KeyEpoch([0; 32]),
                    time_ms: 0,
                };
                tx.put_version(&child)?;
            } else {
                let segment = Segment {
                    causality: Default::default(),
                    format: crate::core::wire::LOCAL_MAX_FORMAT,
                    vault_id: VaultId([9; 16]),
                    device: own,
                    seq: index + 2,
                    prev: None,
                    batch: None,
                    epoch: KeyEpoch([0; 32]),
                    time_ms: 0,
                    records: vec![IndexRecord::Version(input.record.clone())],
                    record_commits: Vec::new(),
                    record_bodies: vec![input.original_record_body.clone()],
                };
                tx.put_plain(Table::Unpublished, &segment.seq.to_be_bytes(), &())?;
                tx.put_plain(
                    Table::SegVersions,
                    &segment_key(&own, segment.seq),
                    &vec![input.record.id],
                )?;
                super::super::unpublished::record_segment(&tx, own, &segment)?;
                super::super::unpublished::activate(&tx, own, segment.seq)?;
            }
        }
        let proposal = r::Retirement {
            id: RetirementId([7; 32]),
            targets: vec![input.record.id],
            reason: RetireReason::Explicit,
            pending_since_ms: 0,
            grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
            local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
            store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
            device: own,
            seq: count + 2,
            time_ms: 0,
        };
        register(&tx, &proposal)?;
        tx.put_sealed(Table::Retirements, &proposal.id.0, &proposal)?;
        tx.commit()?;
        Ok((own, input.record.id))
    }

    // Canonical local fixtures; real signed admission remains separately covered.
    #[test]
    fn retirement_protection_budget_bounds_child_and_own_source_work_before_effects() {
        if std::env::var_os("CIPHERFS_RETIREMENT_PROTECTION_BUDGET_CHILD").is_none() {
            let output=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","core::storage::retirement_work::protection_budget_tests::retirement_protection_budget_bounds_child_and_own_source_work_before_effects","--nocapture","--test-threads=1"]).env("CIPHERFS_RETIREMENT_PROTECTION_BUDGET_CHILD","1").output().unwrap();
            println!("{}", String::from_utf8_lossy(&output.stdout));
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let mut observations = Vec::new();
        for mode in ["children", "own_sources"] {
            for related_entry_count in [1025, 4097] {
                let root = tempfile::tempdir().unwrap();
                let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
                store.unlock(&[7; 32], false).unwrap();
                let (own, target) = fixture(&store, mode, related_entry_count).unwrap();
                let measurement = WorkMeasurement::begin_thread().unwrap();
                let tx = store.write().unwrap();
                process_due(&tx, own, 2 * r::DAY_MS).unwrap();
                tx.commit().unwrap();
                let work = measurement.finish();
                let target_effect_visible =
                    store.read().unwrap().retired(&target).unwrap().is_some();
                observations.push(serde_json::json!({"mode":mode,"related_entry_count":related_entry_count,"target_effect_visible":target_effect_visible,"work":work}));
            }
        }
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{"code":"retirement_protection_budget_work_observed","measurement_scope":"one due-processing writer with 1025/4097 child edges or own unpublished sources; setup and verification excluded","observations":observations},"trace":{}})
        );
        for observation in observations {
            assert!(
                observation["work"]["metadata_scan_row_read_count"]
                    .as_u64()
                    .unwrap()
                    <= 1552,
                "One due pass must bound child and unpublished-source protection work"
            );
            assert_eq!(
                observation["target_effect_visible"], false,
                "Incomplete protection validation must not publish target effects"
            );
        }
    }

    #[test]
    fn retirement_protection_budget_aborts_reopens_and_completes_verified_subphases() -> Result<()>
    {
        for mode in ["children", "own_sources"] {
            let root = tempfile::tempdir()?;
            let path = root.path().join("metadata.redb");
            let mut store = MetadataStore::create(&path)?;
            store.unlock(&[7; 32], false)?;
            let (own, target) = fixture(&store, mode, 1025)?;
            {
                let tx = store.write()?;
                process_due(&tx, own, 2 * r::DAY_MS)?;
                let value = tx
                    .get_sealed::<pb::LocalRetirementEvaluation>(
                        Table::RetireEvaluation,
                        &target.0,
                    )?
                    .unwrap();
                assert_eq!(value.processed_source_count, 0);
                let protection = value.protection.unwrap();
                if mode == "children" {
                    assert_eq!(protection.processed_child_count, 1024);
                } else {
                    assert_eq!(
                        protection.unpublished_scan.unwrap().processed_source_count,
                        1024
                    );
                }
                assert!(tx.retired(&target)?.is_none());
            }
            assert_eq!(store.read()?.row_count(Table::RetireEvaluation)?, 0);
            let tx = store.write()?;
            process_due(&tx, own, 2 * r::DAY_MS)?;
            tx.commit()?;
            drop(store);
            let mut store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
            let tx = store.write()?;
            process_due(&tx, own, 0)?;
            assert_eq!(tx.retired(&target)?.is_some(), mode == "children");
            tx.commit()?;
            let tx = store.write()?;
            process_due(&tx, own, 0)?;
            if mode == "children" {
                assert_eq!(tx.row_count(Table::RetireEvaluation)?, 0);
                assert!(!has_due(&tx, 0)?);
            } else {
                assert!(tx.retired(&target)?.is_none());
            }
            tx.commit()?;
        }
        Ok(())
    }

    #[test]
    fn retirement_protection_budget_missing_tail_and_changed_counts_fail_before_effects()
    -> Result<()> {
        for mode in ["children", "own_sources"] {
            let root = tempfile::tempdir()?;
            let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
            store.unlock(&[7; 32], false)?;
            let (own, target) = fixture(&store, mode, 1025)?;
            let tx = store.write()?;
            process_due(&tx, own, 2 * r::DAY_MS)?;
            tx.commit()?;
            let before = store
                .read()?
                .get_raw(Table::RetireEvaluation, &target.0)?
                .unwrap();
            let table = if mode == "children" {
                Table::VersionChildren
            } else {
                Table::UnpublishedProtection
            };
            let tail = store
                .read()?
                .range_raw(table, &[], None, usize::MAX)?
                .pop()
                .unwrap();
            let tx = store.write()?;
            tx.remove_raw(table, &tail.0)?;
            assert!(process_due(&tx, own, 2 * r::DAY_MS).is_err());
            assert!(tx.retired(&target)?.is_none());
            assert_eq!(
                tx.get_raw(Table::RetireEvaluation, &target.0)?,
                Some(before.clone())
            );
            tx.commit()?;
            let tx = store.write()?;
            tx.put_raw(table, &tail.0, &tail.1)?;
            let mut value = tx
                .get_sealed::<pb::LocalRetirementEvaluation>(Table::RetireEvaluation, &target.0)?
                .unwrap();
            let protection = value.protection.as_mut().unwrap();
            if mode == "children" {
                protection.children_count = Some(1026);
            } else {
                protection.unpublished_scan.as_mut().unwrap().source_count = 1026;
            }
            tx.put_sealed(Table::RetireEvaluation, &target.0, &value)?;
            assert!(process_due(&tx, own, 2 * r::DAY_MS).is_err());
            assert!(tx.retired(&target)?.is_none());
            tx.commit()?;
            let tx = store.write()?;
            tx.put_raw(Table::RetireEvaluation, &target.0, &before)?;
            tx.commit()?;
            if mode == "own_sources" {
                let tx = store.write()?;
                let changed = super::super::unpublished::acknowledge(&tx, own, 2)?;
                assert!(changed.contains(&target));
                refresh_target(&tx, own, target, 2 * r::DAY_MS)?;
                assert_eq!(tx.row_count(Table::RetireEvaluation)?, 0);
                drop(tx);
                assert_eq!(
                    store.read()?.get_raw(Table::RetireEvaluation, &target.0)?,
                    Some(before)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn retirement_protection_budget_resumes_a_child_with_many_original_own_carriers() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let (own, target) = fixture(&store, "children", 1)?;
        let tx = store.write()?;
        let edge = tx
            .range_raw(Table::VersionChildren, &target.0, None, 1)?
            .remove(0)
            .0;
        let child = VersionId(crate::core::helpers::try_bytes_into(&edge[32..])?);
        let input = tx.version(&child)?.unwrap();
        for index in 0..1025 {
            let segment = Segment {
                causality: Default::default(),
                format: crate::core::wire::LOCAL_MAX_FORMAT,
                vault_id: VaultId([9; 16]),
                device: own,
                seq: 100 + index,
                prev: None,
                batch: None,
                epoch: KeyEpoch([0; 32]),
                time_ms: 0,
                records: vec![IndexRecord::Version(input.record.clone())],
                record_commits: Vec::new(),
                record_bodies: vec![input.original_record_body.clone()],
            };
            tx.put_plain(Table::Unpublished, &segment.seq.to_be_bytes(), &())?;
            tx.put_plain(
                Table::SegVersions,
                &segment_key(&own, segment.seq),
                &vec![child],
            )?;
            super::super::unpublished::record_segment(&tx, own, &segment)?;
            super::super::unpublished::activate(&tx, own, segment.seq)?;
        }
        tx.commit()?;
        let tx = store.write()?;
        process_due(&tx, own, 2 * r::DAY_MS)?;
        let value = tx
            .get_sealed::<pb::LocalRetirementEvaluation>(Table::RetireEvaluation, &target.0)?
            .unwrap();
        let protection = value.protection.unwrap();
        assert_eq!(protection.current_child, child.0);
        assert_eq!(protection.processed_child_count, 0);
        assert_eq!(
            protection.unpublished_scan.unwrap().processed_source_count,
            1023
        );
        assert!(tx.retired(&target)?.is_none());
        tx.commit()?;
        let tx = store.write()?;
        process_due(&tx, own, 2 * r::DAY_MS)?;
        assert!(tx.retired(&target)?.is_none());
        assert!(
            tx.range_raw(Table::RetireWork, &[], None, 10)?
                .iter()
                .any(|(key, _)| key.len() == 73 && key[40] == REJECTION)
        );
        Ok(())
    }
}

#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod occurrence_budget_tests {
    use super::*;
    use crate::core::index::{
        ContentBody, FileId, KeyEpoch, RetireReason, SubtreeId, UnitRef, VersionBody, VersionRecord,
    };
    use crate::core::storage::metadata_store::{MetadataStore, StoredVersion};
    use crate::core::work_metrics::WorkMeasurement;

    fn install_selection(
        tx: &super::super::metadata_store::WriteTx<'_>,
        proposal: &r::Retirement,
    ) -> Result<()> {
        use crate::core::index::{
            ObjectName, SegmentRef, TrustAnchor, VaultId,
            finality::{
                AnchorCandidate,
                format_anchor::{FormatAnchor, configuration_digest},
                format_vote::FormatVote,
            },
            retirement::RetiredVersion,
            retirement_finalization::FinalizedRetirement,
        };
        use crate::core::storage::{
            anchor_archive::{self, ArchiveRow},
            anchor_retirements,
            metadata_store::Identity,
        };
        let device = crate::core::crypto::DeviceKey::from_seed(&[5; 32])?;
        let own = device.device_id();
        let vault = VaultId([1; 16]);
        let genesis = [2; 32];
        tx.put_identity(&Identity {
            vault_id: vault,
            genesis_key_epoch: KeyEpoch([1; 32]),
            device_seed: [5; 32],
            device_name: "storage fixture".into(),
            trust_anchor: TrustAnchor {
                vault_id: vault,
                genesis_device: own,
                genesis_hash: genesis,
            },
        })?;
        let candidate = AnchorCandidate {
            vault_id: vault,
            previous_anchor: genesis,
            height: 1,
            checkpoint: ObjectName::Checkpoint {
                publisher: own,
                publication_seq: 1,
                hash: [3; 32],
                len: 4,
            },
            frontier: vec![SegmentRef {
                device: own,
                seq: 1,
                hash: [4; 32],
            }],
            authority_tips: vec![],
            configuration_digest: configuration_digest(vault, &[own])?,
            finalized_epoch_ms: 2 * r::DAY_MS,
            compacted_versions: Vec::new(),
            head_bitmap_pages: Default::default(),
            retired_bitmap_pages: Default::default(),
            released_bitmap_pages: Default::default(),
            compacted_packs: Vec::new(),
            plans: vec![],
            upgrade_to_format: 0,
            listed: Default::default(),
        };
        let hash = candidate.hash()?;
        let vote = FormatVote::sign(&device, vault, genesis, hash, false)?;
        let row = ArchiveRow {
            proof: FormatAnchor {
                candidate,
                votes: vec![(own, vote)],
            },
            configuration: vec![own],
        };
        anchor_archive::insert_verified(tx, &row, &[own], 0)?;
        anchor_retirements::insert_verified(
            tx,
            hash,
            &FinalizedRetirement {
                proposal: proposal.id,
                cancelled: false,
                targets: proposal.targets.clone(),
                deadlines: RetiredVersion {
                    effect_epoch_ms: proposal.effect_ms(),
                    local_drop_epoch_ms: proposal
                        .effect_ms()
                        .saturating_add(proposal.local_drop_margin_ms()),
                    store_gc_epoch_ms: proposal
                        .effect_ms()
                        .saturating_add(proposal.local_drop_margin_ms())
                        .saturating_add(proposal.store_gc_delay_ms()),
                },
            },
        )?;
        super::super::anchor_events::mark_conflict_check_complete(tx)?;
        Ok(())
    }

    fn progress(tx: &impl TxRead, target: &VersionId) -> Result<pb::LocalRetirementEvaluation> {
        tx.get_sealed(Table::RetireEvaluation, &target.0)?
            .ok_or_else(|| Error::Corrupted("Expected evaluation in fixture".into()))
    }

    fn shared_count(store: &MetadataStore) -> Result<u32> {
        let tx = store
            .db
            .begin_read()
            .map_err(|e| Error::database(e.to_string()))?;
        let table = tx
            .open_table(super::super::cas::REF_COUNTS_TABLE)
            .map_err(|e| Error::database(e.to_string()))?;
        table
            .get([7; 32].as_slice())
            .map_err(|e| Error::database(e.to_string()))?
            .map(|row| {
                <crate::core::storage::unit_index::UnitRow as crate::core::wire::WireValue>::decode_wire(row.value())
                .map(|v| v.reference_count)
            })
            .transpose()
            .map(|count| count.unwrap_or(0))
    }

    fn due(store: &MetadataStore, own: DeviceId) -> Result<()> {
        let tx = store.write()?;
        process_due(&tx, own, 2 * r::DAY_MS)?;
        tx.commit()
    }

    fn fixture(store: &MetadataStore, mode: &str, count: usize) -> Result<(DeviceId, VersionId)> {
        let own = crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id();
        let mut parents = if mode == "parents" {
            (0..count)
                .map(|n| VersionId(*blake3::hash(&(n as u64).to_be_bytes()).as_bytes()))
                .collect()
        } else {
            Vec::new()
        };
        parents.sort();
        let units = if mode == "units" {
            vec![
                UnitRef {
                    id: [7; 32],
                    plain_len: 1
                };
                count
            ]
        } else {
            Vec::new()
        };
        let body = ContentBody {
            size: units.len() as u64,
            mtime_ns: 0,
            executable: false,
            is_symlink: false,
            subtree: SubtreeId::ROOT,
            units,
            content_type: crate::core::attributes::OCTET_STREAM.into(),
            attributes: vec![],
        };
        let record = VersionRecord::new(
            FileId([4; 16]),
            parents,
            "occurrence-budget".into(),
            VersionBody::Content(body),
        )?;
        let input = StoredVersion {
            original_record_body: crate::core::index::encode_record_body(
                &IndexRecord::Version(record.clone()),
                own,
            )?,
            record,
            device: own,
            seq: 1,
            ordinal: 0,
            epoch: KeyEpoch([0; 32]),
            time_ms: 0,
        };
        let tx = store.write()?;
        tx.put_version(&input)?;
        let proposal = r::Retirement {
            id: RetirementId([8; 32]),
            targets: vec![input.record.id],
            reason: RetireReason::Explicit,
            pending_since_ms: 0,
            grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
            local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
            store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
            device: own,
            seq: 2,
            time_ms: 0,
        };
        register(&tx, &proposal)?;
        tx.put_sealed(Table::Retirements, &proposal.id.0, &proposal)?;
        tx.commit()?;
        Ok((own, input.record.id))
    }

    // This tests release mechanics; anchor admission is covered by directory_sync_finalizes_retirement_and_releases_body.
    #[test]
    fn retirement_streamed_release_bounds_giant_original_and_preserves_faulted_page() -> Result<()>
    {
        const NAME: &str = "core::storage::retirement_work::occurrence_budget_tests::retirement_streamed_release_bounds_giant_original_and_preserves_faulted_page";
        if std::env::var_os("CIPHERFS_STREAMED_RELEASE_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_STREAMED_RELEASE_CHILD", "1")
                .output()?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            println!("{stdout}");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(stdout.contains("1 passed; 0 failed"));
            return Ok(());
        }
        use crate::core::wire::{HashedBytes, generated as shared};
        use prost::Message;
        fn append_bytes(number: u32, value: &[u8], output: &mut Vec<u8>) {
            prost::encoding::encode_varint(u64::from(number << 3 | 2), output);
            prost::encoding::encode_varint(value.len() as u64, output);
            output.extend_from_slice(value);
        }
        let root = tempfile::tempdir()?;
        let path = root.path().join("metadata.redb");
        let mut store = MetadataStore::create(&path)?;
        store.unlock(&[7; 32], false)?;
        let own = crate::core::crypto::DeviceKey::from_seed(&[5; 32])?.device_id();
        // 1,025 units behind a content root, with a large unknown field so the
        // original still spans several local value pages.
        let units = vec![
            crate::core::index::UnitRef {
                id: [7; 32],
                plain_len: 1,
            };
            1025
        ];
        let manifest = crate::core::index::manifest::Manifest::build(&units)?;
        let mut pages = crate::core::index::manifest::PageMap::default();
        pages.extend(&manifest);
        let mut content = shared::ContentBody {
            content: Some(crate::core::index::manifest::content_ref_to_proto(
                &manifest.content,
            )),
            ..Default::default()
        }
        .encode_to_vec();
        append_bytes(101, &vec![11; 3 * 1024 * 1024], &mut content);
        let mut preimage = Vec::new();
        // Format-1 VersionBody: namespace_kind=1 (PATH), object_key=2, path=4, content=16.
        preimage.extend_from_slice(&[0x08, 1]);
        append_bytes(2, &[4; 16], &mut preimage);
        append_bytes(4, b"streamed-release", &mut preimage);
        append_bytes(16, &content, &mut preimage);
        let id = VersionId(blake3::derive_key(
            crate::core::format::labels::VERSION_ID,
            &preimage,
        ));
        let record = VersionRecord::from_original_with_file(
            id,
            HashedBytes::new(preimage),
            crate::core::wire::VersionFile::Missing,
            &pages,
        )?;
        let input = StoredVersion {
            original_record_body: crate::core::index::encode_record_body(
                &crate::core::index::IndexRecord::Version(record.clone()),
                own,
            )?,
            record,
            device: own,
            seq: 1,
            ordinal: 0,
            epoch: KeyEpoch([0; 32]),
            time_ms: 0,
        };
        let proposal = r::Retirement {
            id: RetirementId([8; 32]),
            targets: vec![id],
            reason: RetireReason::Explicit,
            pending_since_ms: 0,
            grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
            local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
            store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
            device: own,
            seq: 2,
            time_ms: 0,
        };
        let tx = store.write()?;
        for (_, page) in &manifest.pages {
            crate::core::storage::manifest_pages::put(&tx, page)?;
        }
        tx.put_version(&input)?;
        register(&tx, &proposal)?;
        tx.put_sealed(Table::Retirements, &proposal.id.0, &proposal)?;
        install_selection(&tx, &proposal)?;
        tx.commit()?;
        let mut pending_ordinal = None;
        let mut observations = Vec::new();
        for pass in 0..64 {
            let measurement = WorkMeasurement::begin_thread()?;
            due(&store, own)?;
            let work = measurement.finish();
            assert!(
                work.metadata_value_read_bytes <= 8 * 1024 * 1024,
                "pass {pass}: {work:?}"
            );
            assert!(
                work.metadata_decrypted_bytes <= 8 * 1024 * 1024,
                "pass {pass}: {work:?}"
            );
            let tx = store.read()?;
            let row = super::super::entry_store::location(&tx, &id)?.unwrap();
            observations.push(serde_json::json!({"pass":pass,"work":work,"next_ordinal":row.shared_release_next_ordinal}));
            if let Some(next) = row.shared_release_next_ordinal.filter(|next| *next > 0) {
                let value = progress(&tx, &id)?;
                assert!(tx.retired(&id)?.is_some());
                assert!(value.sources_complete);
                assert!(next < 1025);
                assert_eq!(value.release_scan.as_ref().unwrap().unit_ordinal, next);
                assert!(value.release_scan.as_ref().unwrap().encode_to_vec().len() < 8192);
                pending_ordinal = Some(next);
                break;
            }
            assert!(tx.get_raw(Table::RetireEvaluation, &id.0)?.is_some());
            drop(tx);
            drop(store);
            store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
        }
        let next = pending_ordinal.expect("Giant original must commit a partial released prefix");
        let remaining_count = 1025 - next as u32;
        assert_eq!(shared_count(&store)?, remaining_count);
        let mut key = [7; 32].to_vec();
        key.push(1);
        key.extend_from_slice(&id.0);
        key.extend_from_slice(&(next as u32).to_be_bytes());
        let tx = store.write()?;
        assert!(crate::core::storage::reference_store::occurrence(&tx, &key)?.is_some());
        crate::core::storage::reference_store::remove_shared_occurrence(&tx, &key)?;
        tx.commit()?;
        let measurement = WorkMeasurement::begin_thread()?;
        let tx = store.write()?;
        let before = progress(&tx, &id)?;
        let row_before = super::super::entry_store::location(&tx, &id)?;
        assert!(process_due(&tx, own, 2 * r::DAY_MS).is_err());
        assert_eq!(progress(&tx, &id)?, before);
        assert_eq!(super::super::entry_store::location(&tx, &id)?, row_before);
        tx.commit()?;
        let work = measurement.finish();
        assert!(work.metadata_value_read_bytes <= 8 * 1024 * 1024);
        assert!(work.metadata_decrypted_bytes <= 8 * 1024 * 1024);
        observations.push(serde_json::json!({"handled_fault":true,"work":work}));
        assert_eq!(shared_count(&store)?, remaining_count);
        let tx = store.write()?;
        crate::core::storage::reference_store::put_shared_occurrence(&tx, &key)?;
        tx.commit()?;
        for _ in 0..8 {
            let measurement = WorkMeasurement::begin_thread()?;
            due(&store, own)?;
            let work = measurement.finish();
            assert!(work.metadata_value_read_bytes <= 8 * 1024 * 1024);
            assert!(work.metadata_decrypted_bytes <= 8 * 1024 * 1024);
            observations.push(serde_json::json!({"restored":true,"work":work}));
            if store
                .read()?
                .get_raw(Table::RetireEvaluation, &id.0)?
                .is_none()
            {
                break;
            }
        }
        assert_eq!(shared_count(&store)?, 0);
        assert!(
            super::super::entry_store::location(&store.read()?, &id)?
                .unwrap()
                .shared_release_next_ordinal
                .is_none()
        );
        assert!(
            store
                .read()?
                .get_raw(Table::RetireEvaluation, &id.0)?
                .is_none()
        );
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{"code":"retirement_streamed_giant_release_observed","initial_unit_count":1025,"fault_ordinal":next,"observations":observations},"trace":{}})
        );
        Ok(())
    }

    #[test]
    fn retirement_occurrence_budget_bounds_input_parents_and_units_before_effects() {
        if std::env::var_os("CIPHERFS_RETIREMENT_OCCURRENCE_BUDGET_CHILD").is_none() {
            let output=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","core::storage::retirement_work::occurrence_budget_tests::retirement_occurrence_budget_bounds_input_parents_and_units_before_effects","--nocapture","--test-threads=1"]).env("CIPHERFS_RETIREMENT_OCCURRENCE_BUDGET_CHILD","1").output().unwrap();
            println!("{}", String::from_utf8_lossy(&output.stdout));
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let mut observations = Vec::new();
        for mode in ["units", "parents"] {
            for related_entry_count in [1025, 4097] {
                let root = tempfile::tempdir().unwrap();
                let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
                store.unlock(&[7; 32], false).unwrap();
                let (own, target) = fixture(&store, mode, related_entry_count).unwrap();
                let measurement = WorkMeasurement::begin_thread().unwrap();
                let tx = store.write().unwrap();
                process_due(&tx, own, 2 * r::DAY_MS).unwrap();
                tx.commit().unwrap();
                let work = measurement.finish();
                let target_effect_visible =
                    store.read().unwrap().retired(&target).unwrap().is_some();
                observations.push(serde_json::json!({"mode":mode,"related_entry_count":related_entry_count,"target_effect_visible":target_effect_visible,"work":work}));
            }
        }
        println!(
            "{}",
            serde_json::json!({"kind":"result","result":{"code":"retirement_occurrence_budget_work_observed","measurement_scope":"one due writer over a single canonical body with 1025/4097 units or original parents; setup and verification excluded","observations":observations},"trace":{}})
        );
        for observation in observations {
            assert!(
                observation["work"]["metadata_point_lookup_count"]
                    .as_u64()
                    .unwrap()
                    <= 2048,
                "An input/occurrence pass must bound parent and unit lookups"
            );
            assert_eq!(
                observation["target_effect_visible"], false,
                "Incomplete input validation must not publish target effects"
            );
        }
    }

    #[test]
    fn retirement_occurrence_budget_input_and_release_cursors_abort_reopen_and_finish() -> Result<()>
    {
        for mode in ["units", "parents"] {
            let root = tempfile::tempdir()?;
            let path = root.path().join("metadata.redb");
            let mut store = MetadataStore::create(&path)?;
            store.unlock(&[7; 32], false)?;
            let (own, target) = fixture(&store, mode, 1025)?;
            {
                let tx = store.write()?;
                let proposal = tx
                    .get_sealed::<r::Retirement>(Table::Retirements, &[8; 32])?
                    .unwrap();
                install_selection(&tx, &proposal)?;
                tx.commit()?;
            }
            {
                let tx = store.write()?;
                process_due(&tx, own, 2 * r::DAY_MS)?;
                let scan = progress(&tx, &target)?.input_scan.unwrap();
                assert_eq!(
                    (scan.parent_ordinal, scan.unit_ordinal),
                    if mode == "units" {
                        (0, 1024)
                    } else {
                        (1024, 0)
                    }
                );
                assert!(!scan.complete);
                assert!(tx.retired(&target)?.is_none());
            }
            assert_eq!(store.read()?.row_count(Table::RetireEvaluation)?, 0);
            due(&store, own)?;
            drop(store);
            let mut store = MetadataStore::open(&path)?;
            store.unlock(&[7; 32], false)?;
            {
                let tx = store.write()?;
                process_due(&tx, own, 0)?;
                assert!(tx.retired(&target)?.is_some());
                if mode == "units" {
                    let row = super::super::entry_store::location(&tx, &target)?.unwrap();
                    assert!(!row.shared_references_held);
                    assert_eq!(row.shared_release_next_ordinal, Some(1024));
                    assert!(progress(&tx, &target)?.sources_complete);
                    assert!(tx.version(&target)?.is_some());
                }
                // Both retirement activation and released occurrences roll back.
            }
            assert!(store.read()?.retired(&target)?.is_none());
            assert_eq!(
                shared_count(&store)?,
                if mode == "units" { 1025 } else { 0 }
            );
            due(&store, own)?;
            if mode == "units" {
                assert_eq!(shared_count(&store)?, 1);
                drop(store);
                let mut reopened = MetadataStore::open(&path)?;
                reopened.unlock(&[7; 32], false)?;
                due(&reopened, own)?;
                let row = super::super::entry_store::location(&reopened.read()?, &target)?.unwrap();
                assert!(!row.shared_references_held);
                assert_eq!(row.shared_release_next_ordinal, None);
                assert_eq!(shared_count(&reopened)?, 0);
                assert!(reopened.read()?.version(&target)?.is_some());
            }
        }
        Ok(())
    }

    #[test]
    fn retirement_occurrence_budget_missing_input_tail_never_activates_even_after_handled_error()
    -> Result<()> {
        for mode in ["units", "parents"] {
            let root = tempfile::tempdir()?;
            let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
            store.unlock(&[7; 32], false)?;
            let (own, target) = fixture(&store, mode, 1025)?;
            due(&store, own)?;
            let before = store
                .read()?
                .get_raw(Table::RetireEvaluation, &target.0)?
                .unwrap();
            let input = store.read()?.version(&target)?.unwrap();
            let (table, key) = if mode == "units" {
                let mut key = vec![7; 32];
                key.push(1);
                key.extend_from_slice(&target.0);
                key.extend_from_slice(&1024u32.to_be_bytes());
                (Table::UnitRefs, key)
            } else {
                let mut key = input.record.parents[1024].0.to_vec();
                key.extend_from_slice(&target.0);
                (Table::VersionChildren, key)
            };
            let tx = store.write()?;
            let original = if table == Table::UnitRefs {
                assert!(crate::core::storage::reference_store::occurrence(&tx, &key)?.is_some());
                crate::core::storage::reference_store::remove_shared_occurrence(&tx, &key)?;
                None
            } else {
                let original = tx.get_raw(table, &key)?.unwrap();
                tx.remove_raw(table, &key)?;
                Some(original)
            };
            assert!(process_due(&tx, own, 2 * r::DAY_MS).is_err());
            assert!(tx.retired(&target)?.is_none());
            assert_eq!(
                tx.get_raw(Table::RetireEvaluation, &target.0)?,
                Some(before)
            );
            tx.commit()?;
            assert_eq!(
                shared_count(&store)?,
                if mode == "units" { 1025 } else { 0 }
            );
            let tx = store.write()?;
            if let Some(original) = original {
                tx.put_raw(table, &key, &original)?;
            } else {
                crate::core::storage::reference_store::put_shared_occurrence(&tx, &key)?;
            }
            tx.commit()?;
            due(&store, own)?;
            assert!(store.read()?.retired(&target)?.is_some());
        }
        Ok(())
    }

    #[test]
    fn retirement_occurrence_budget_pending_suffix_restores_once_and_authority_clear_is_exact()
    -> Result<()> {
        for action in ["protect", "duplicate", "clear"] {
            let root = tempfile::tempdir()?;
            let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
            store.unlock(&[7; 32], false)?;
            let (own, target) = fixture(&store, "units", 1025)?;
            {
                let tx = store.write()?;
                let proposal = tx
                    .get_sealed::<r::Retirement>(Table::Retirements, &[8; 32])?
                    .unwrap();
                install_selection(&tx, &proposal)?;
                tx.commit()?;
            }
            due(&store, own)?;
            due(&store, own)?;
            assert_eq!(shared_count(&store)?, 1);
            let input = store.read()?.version(&target)?.unwrap();
            {
                let tx = store.write()?;
                if action == "clear" {
                    super::super::reference_store::clear_shared(&tx)?;
                } else if action == "duplicate" {
                    tx.put_version(&input)?;
                } else {
                    super::super::reference_store::set_shared_held(&tx, &target, true)?;
                    super::super::reference_store::set_shared_held(&tx, &target, true)?;
                }
                let row = super::super::entry_store::location(&tx, &target)?.unwrap();
                assert_eq!(row.shared_release_next_ordinal, None);
                assert_eq!(row.shared_references_held, action != "clear");
                assert!(tx.version(&target)?.is_some());
                // A source transaction abort restores the old suffix exactly.
            }
            assert_eq!(shared_count(&store)?, 1);
            let tx = store.write()?;
            if action == "clear" {
                super::super::reference_store::clear_shared(&tx)?;
            } else if action == "duplicate" {
                tx.put_version(&input)?;
            } else {
                super::super::reference_store::set_shared_held(&tx, &target, true)?;
                super::super::reference_store::set_shared_held(&tx, &target, true)?;
            }
            tx.commit()?;
            assert_eq!(
                shared_count(&store)?,
                if action == "clear" { 0 } else { 1025 }
            );
        }
        Ok(())
    }

    #[test]
    fn retirement_occurrence_budget_late_release_fault_keeps_committed_page_and_owner_exact()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let (own, target) = fixture(&store, "units", 2049)?;
        {
            let tx = store.write()?;
            let proposal = tx
                .get_sealed::<r::Retirement>(Table::Retirements, &[8; 32])?
                .unwrap();
            install_selection(&tx, &proposal)?;
            tx.commit()?;
        }
        for _ in 0..3 {
            due(&store, own)?;
        }
        let row = super::super::entry_store::location(&store.read()?, &target)?.unwrap();
        assert_eq!(row.shared_release_next_ordinal, Some(1024));
        require_release_owner(&store.read()?, &target, &row)?;
        let mut key = vec![7; 32];
        key.push(1);
        key.extend_from_slice(&target.0);
        key.extend_from_slice(&1536u32.to_be_bytes());
        assert!(crate::core::storage::reference_store::occurrence(&store.read()?, &key)?.is_some());
        let tx = store.write()?;
        crate::core::storage::reference_store::remove_shared_occurrence(&tx, &key)?;
        assert!(process_due(&tx, own, 2 * r::DAY_MS).is_err());
        let row = super::super::entry_store::location(&tx, &target)?.unwrap();
        assert_eq!(row.shared_release_next_ordinal, Some(1536));
        // Even a caller committing a handled fault keeps each successful page's
        // count delta and cursor together. The corrupted next page stays blocked.
        tx.commit()?;
        assert_eq!(shared_count(&store)?, 513);
        assert!(require_release_owner(&store.read()?, &target, &row).is_err());
        let tx = store.write()?;
        crate::core::storage::reference_store::put_shared_occurrence(&tx, &key)?;
        tx.commit()?;
        require_release_owner(&store.read()?, &target, &row)?;
        {
            let tx = store.write()?;
            let eval = tx.get_raw(Table::RetireEvaluation, &target.0)?.unwrap();
            tx.remove_raw(Table::RetireEvaluation, &target.0)?;
            assert!(require_release_owner(&tx, &target, &row).is_err());
            tx.put_raw(Table::RetireEvaluation, &target.0, &eval)?;
            let value = progress(&tx, &target)?;
            tx.remove_raw(Table::RetireWork, &value.work_key)?;
            assert!(require_release_owner(&tx, &target, &row).is_err());
        }
        due(&store, own)?;
        assert_eq!(shared_count(&store)?, 0);
        let row = super::super::entry_store::location(&store.read()?, &target)?.unwrap();
        assert_eq!(row.shared_release_next_ordinal, None);
        Ok(())
    }

    #[test]
    fn retirement_occurrence_budget_large_child_input_suspends_before_own_sources() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let (own, target) = fixture(&store, "parents", 0)?;
        let mut input = store.read()?.version(&target)?.unwrap();
        let mut body = input.record.content().unwrap().clone();
        body.size = 1025;
        body.units = vec![
            UnitRef {
                id: [7; 32],
                plain_len: 1
            };
            1025
        ];
        input.record = VersionRecord::new(
            FileId([6; 16]),
            vec![target],
            "large-child".into(),
            VersionBody::Content(body),
        )?;
        input.seq = 3;
        input.original_record_body = crate::core::index::encode_record_body(
            &IndexRecord::Version(input.record.clone()),
            own,
        )?;
        let child = input.record.id;
        let tx = store.write()?;
        tx.put_version(&input)?;
        tx.commit()?;
        due(&store, own)?;
        let before = store
            .read()?
            .get_raw(Table::RetireEvaluation, &target.0)?
            .unwrap();
        let value = progress(&store.read()?, &target)?;
        assert!(value.input_scan.unwrap().complete);
        let protection = value.protection.unwrap();
        assert_eq!(protection.current_child, child.0);
        assert_eq!(
            protection.child_input_scan.as_ref().unwrap().unit_ordinal,
            1024
        );
        assert!(!protection.child_input_scan.as_ref().unwrap().complete);
        assert!(protection.unpublished_scan.is_none());
        assert!(store.read()?.retired(&target)?.is_none());
        {
            let tx = store.write()?;
            let mut bad = progress(&tx, &target)?;
            bad.protection
                .as_mut()
                .unwrap()
                .child_input_scan
                .as_mut()
                .unwrap()
                .unit_ordinal = 1026;
            tx.put_sealed(Table::RetireEvaluation, &target.0, &bad)?;
            assert!(process_due(&tx, own, 2 * r::DAY_MS).is_err());
            assert!(tx.retired(&target)?.is_none());
            tx.put_raw(Table::RetireEvaluation, &target.0, &before)?;
            tx.commit()?;
        }
        due(&store, own)?;
        assert!(store.read()?.retired(&target)?.is_some());
        assert_eq!(shared_count(&store)?, 1025);
        Ok(())
    }

    #[test]
    fn retirement_occurrence_budget_rejected_work_proposal_can_own_another_eligible_candidate()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let (own, target) = fixture(&store, "units", 1025)?;
        let tx = store.write()?;
        tx.put_sealed(
            Table::RetirementRejected,
            &[8; 32],
            &BTreeSet::from([target]),
        )?;
        let other = r::Retirement {
            id: RetirementId([9; 32]),
            targets: vec![target],
            reason: RetireReason::Explicit,
            pending_since_ms: 0,
            grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
            local_drop_margin_ms: crate::core::index::retirement::LOCAL_DROP_MARGIN_MS,
            store_gc_delay_ms: crate::core::index::retirement::STORE_GC_DELAY_MS,
            device: own,
            seq: 3,
            time_ms: 0,
        };
        register(&tx, &other)?;
        tx.put_sealed(Table::Retirements, &other.id.0, &other)?;
        install_selection(&tx, &other)?;
        tx.commit()?;
        due(&store, own)?;
        due(&store, own)?;
        let tx = store.read()?;
        let value = progress(&tx, &target)?;
        assert_eq!(&value.work_key[8..40], &[8; 32]);
        assert!(value.sources_complete);
        assert_eq!(value.processed_source_count, 2);
        let row = super::super::entry_store::location(&tx, &target)?.unwrap();
        assert_eq!(row.shared_release_next_ordinal, Some(1024));
        assert!(tx.retired(&target)?.is_some());
        // Work identity does not authorize its captured candidate. Both exact
        // proposal edges were verified and only the other proposal is eligible.
        require_release_owner(&tx, &target, &row)?;
        Ok(())
    }

    #[test]
    fn retirement_occurrence_budget_first_release_fault_cannot_orphan_activated_suffix()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let (own, target) = fixture(&store, "units", 1)?;
        {
            let tx = store.write()?;
            let proposal = tx
                .get_sealed::<r::Retirement>(Table::Retirements, &[8; 32])?
                .unwrap();
            install_selection(&tx, &proposal)?;
            tx.commit()?;
        }
        let tx = store.write()?;
        let original = super::super::unit_index::read(&tx, &[7; 32])?;
        {
            let mut counts = tx
                .coordinated_transaction()?
                .open_table(super::super::cas::REF_COUNTS_TABLE)
                .map_err(|e| Error::database(e.to_string()))?;
            let mut damaged = original.clone();
            damaged.reference_count = 0;
            counts
                .insert([7; 32].as_slice(), damaged.encode_wire()?.as_slice())
                .map_err(|e| Error::database(e.to_string()))?;
        }
        assert!(process_due(&tx, own, 2 * r::DAY_MS).is_err());
        // A caller can commit a handled count fault. If activation occurred,
        // its complete captured evaluation and observation must own the suffix.
        let row = super::super::entry_store::location(&tx, &target)?.unwrap();
        assert_eq!(row.shared_release_next_ordinal, Some(0));
        assert!(tx.retired(&target)?.is_some());
        tx.commit()?;
        require_release_owner(&store.read()?, &target, &row)?;
        let tx = store.write()?;
        {
            let mut counts = tx
                .coordinated_transaction()?
                .open_table(super::super::cas::REF_COUNTS_TABLE)
                .map_err(|e| Error::database(e.to_string()))?;
            counts
                .insert([7; 32].as_slice(), original.encode_wire()?.as_slice())
                .map_err(|e| Error::database(e.to_string()))?;
        }
        tx.commit()?;
        due(&store, own)?;
        assert_eq!(shared_count(&store)?, 0);
        assert_eq!(
            super::super::entry_store::location(&store.read()?, &target)?
                .unwrap()
                .shared_release_next_ordinal,
            None
        );
        Ok(())
    }
}
