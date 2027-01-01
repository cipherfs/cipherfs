//! Apply complete original control records through the same ordinary/rebuild path.
use super::*;
use crate::core::index::causal_source::CausalSource;

/// Original retention and semantic effects share one writer. Source facts alone
/// do not authorize effects: the caller supplies the independently verified view.
pub(in crate::core) fn apply_original_control(
    tx: &WriteTx<'_>,
    source: &CausalSource<'_>,
    event: &IndexEvent,
    membership: &mut MembershipView,
    effects: &mut AcceptEffects,
) -> Result<()> {
    let admission = crate::core::storage::policy_order::begin_admission(tx)?;
    event.validate_original()?;
    if event.device != source.device || event.seq != source.seq {
        return Err(Error::Corrupted(
            "Original control and source positions differ".into(),
        ));
    }
    let record = &event.record;
    effects.authority_changed |= super::super::membership::is_authority(record);
    tx.put_index_event(event)?;
    if !tx
        .frontier(&source.device)?
        .is_some_and(|frontier| source.seq <= frontier.applied_seq)
        || !membership.is_authorized(&source.device, source.seq)
        || (record.requires_write() && !membership.can_write_at(&source.device, source.seq))
        || (matches!(record, IndexRecord::RetentionPolicy(_))
            && !membership.admin_at_source(source, event.ordinal))
    {
        if matches!(record, IndexRecord::RetentionPolicy(_)) {
            crate::core::storage::policy_order::reject_original(tx, &source.device, source.seq);
        }
        admission.complete()?;
        return Ok(());
    }
    match record {
        IndexRecord::Version(_) => {
            return Err(Error::Corrupted(
                "Version in original control effects".into(),
            ));
        }
        IndexRecord::Manifest(page) => {
            let digest = crate::core::storage::manifest_pages::put_in_store(tx, page)?;
            crate::core::storage::manifest_pages::note_source(
                tx,
                &digest,
                source.device,
                source.seq,
            )?;
        }
        IndexRecord::CheckpointAttestation(value) => {
            crate::core::storage::checkpoint_attestations::record(
                tx,
                source,
                event.ordinal,
                &event.record_body,
                value,
            )?
        }
        IndexRecord::AnchorCandidate(candidate) => {
            if candidate.vault_id != tx.identity()?.vault_id {
                return Err(Error::Corrupted("Anchor candidate vault differs".into()));
            }
            crate::core::storage::anchor_events::index(tx, event)?;
            crate::core::storage::anchor_locks::observe_successor(tx, event)?;
        }
        IndexRecord::AnchorVoteV1(vote) => {
            if vote.voter != source.device {
                return Err(Error::Corrupted("Anchor vote author differs".into()));
            }
            let identity = tx.identity()?;
            vote.verify(identity.vault_id)?;
            crate::core::storage::anchor_events::index(tx, event)?;
            crate::core::storage::anchor_locks::observe_successor(tx, event)?;
            let own = crate::core::crypto::DeviceKey::from_seed(&identity.device_seed)?.device_id();
            if own == source.device {
                crate::core::storage::anchor_locks::mark_published(
                    tx,
                    identity.vault_id,
                    own,
                    &vote.format_vote(own)?,
                )?;
            }
        }
        IndexRecord::MemberDormant(value) => {
            if let Some(meta) = tx.segment_meta(&value.device, value.last_position.seq)? {
                if meta.hash != value.last_position.hash
                    || meta.time_ms != value.last_position_epoch_ms
                {
                    return Err(Error::Corrupted(
                        "Dormancy position or time differs from its source".into(),
                    ));
                }
            } else {
                let key = crate::core::storage::metadata_store::segment_key(
                    &value.device,
                    value.last_position.seq,
                );
                if let Some(raw) = tx
                    .get_plain::<Vec<u8>>(Table::AuthoritySegments, &key)?
                    .or(tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &key)?)
                {
                    if crate::core::index::segment::segment_hash(&raw) != value.last_position.hash {
                        return Err(Error::Corrupted(
                            "Dormancy position or time differs from its source".into(),
                        ));
                    }
                    let header = crate::core::index::segment::verify_signature(&raw)?;
                    let keys: std::collections::BTreeMap<_, _> =
                        tx.epoch_keys()?.into_iter().collect();
                    let secret = keys.get(&header.epoch).ok_or_else(|| {
                        Error::Corrupted("Dormancy source epoch is unavailable".into())
                    })?;
                    let original = crate::core::index::segment::decode_from_epoch_keys(
                        &raw,
                        &crate::core::index::segment::index_key(secret),
                        Some(tx.identity()?.genesis_key_epoch),
                        &keys,
                        &crate::core::index::manifest::UnresolvedPages,
                    )?;
                    if original.time_ms != value.last_position_epoch_ms {
                        return Err(Error::Corrupted(
                            "Dormancy position or time differs from its source".into(),
                        ));
                    }
                } else {
                    let covered_by_anchor = crate::core::storage::anchor_archive::head(tx)?
                        .is_some_and(|head| {
                            let frontier = &head.proof.candidate.frontier;
                            let carrier_inside = frontier
                                .iter()
                                .any(|tip| tip.device == source.device && source.seq <= tip.seq);
                            !carrier_inside
                                && frontier.iter().any(|tip| {
                                    tip.device == value.device
                                        && (value.last_position.seq < tip.seq
                                            || *tip == value.last_position)
                                })
                        });
                    if !covered_by_anchor {
                        return Err(Error::Corrupted(
                            "Dormancy source metadata is missing".into(),
                        ));
                    }
                }
            }
        }
        IndexRecord::ReclamationPlan(plan) => crate::core::storage::reclamation_plans::put_plan(
            tx,
            source.device,
            source.seq,
            event,
            plan,
        )?,
        IndexRecord::ReclamationCompleted(completed) => {
            crate::core::storage::reclamation_plans::put_completion(
                tx,
                source.device,
                source.seq,
                event,
                completed,
            )?;
        }
        IndexRecord::SyncPosition(position) => {
            tx.put_sync_position(&source.device, source.seq, position)?
        }
        IndexRecord::Member(member) => {
            if membership.admission_body(&member.device) == Some(&event.record_body) {
                tx.put_member(member, &event.record_body)?;
                effects.members_changed = true;
            }
        }
        IndexRecord::MemberUpdate {
            name,
            role,
            max_format,
            readable_content_schemes,
        } => {
            let device = &source.device;
            if membership.update(
                device,
                name.as_deref(),
                *role,
                *max_format,
                readable_content_schemes.as_deref(),
            ) {
                if let Some(member) = membership.get(device) {
                    let original = membership
                        .admission_body(device)
                        .ok_or_else(|| Error::Corrupted("Member admission body missing".into()))?;
                    tx.put_member(member, original)?;
                }
                effects.members_changed = true;
            }
        }
        IndexRecord::PackLocator(locator) => tx.put_pack_locator(locator)?,
        IndexRecord::RetentionPolicy(_)
        | IndexRecord::Retire { .. }
        | IndexRecord::CancelRetire { .. } => {
            super::super::retirement::apply_at_time(
                tx,
                source,
                record,
                &event.record_body,
                event.time_ms,
            )?;
            match record {
                IndexRecord::Retire { targets, .. } => {
                    effects.retirement_targets.extend(targets.iter().copied())
                }
                IndexRecord::CancelRetire { id } => {
                    if let Some(proposal) = tx.get_sealed::<super::super::retirement::Retirement>(
                        Table::Retirements,
                        &id.0,
                    )? {
                        effects.retirement_targets.extend(proposal.targets);
                    }
                }
                _ => {}
            }
        }
        // Authority is independently rebuilt from its complete original proof.
        IndexRecord::Genesis
        | IndexRecord::MemberActive
        | IndexRecord::VaultPolicy(_)
        | IndexRecord::Revoke { .. }
        | IndexRecord::EpochKeys { .. }
        | IndexRecord::EpochWrap { .. }
        | IndexRecord::RecoveryRatification { .. }
        | IndexRecord::RecoveryClaim
        | IndexRecord::RecoveryObjection { .. }
        | IndexRecord::RecoveryClaimActivation { .. } => {}
    }
    admission.complete()?;
    Ok(())
}
