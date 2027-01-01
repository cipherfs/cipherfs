use super::*;
use crate::core::format::labels::EPOCH_RECOVERY_WRAP;
use std::collections::BTreeSet;

pub(crate) struct VerifiedRecoveryLog {
    keys: BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
    signed: BTreeMap<(DeviceId, u64), Vec<u8>>,
    membership: MembershipView,
}

impl VerifiedRecoveryLog {
    #[cfg(feature = "sync")]
    pub(crate) fn needs_archive(error: &Error) -> bool {
        matches!(error, Error::Corrupted(reason) if reason == Self::NEEDS_ARCHIVE)
    }

    const NEEDS_ARCHIVE: &str = "Recovery log needs an admitted archive";

    #[cfg(any(feature = "sync", test))]
    pub(crate) fn read(
        init: &InitInfo,
        recovery: &RecoveryKey,
        envelopes: &[(ObjectName, Vec<u8>)],
        limits: LogicalArtifactLimits,
        scan: impl FnMut(&mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()>,
    ) -> Result<Self> {
        Self::read_with_envelope_origin(init, recovery, envelopes, limits, scan, |_, _| Ok(true))
    }

    #[cfg(any(feature = "sync", test))]
    pub(crate) fn read_with_envelope_origin(
        init: &InitInfo,
        recovery: &RecoveryKey,
        envelopes: &[(ObjectName, Vec<u8>)],
        limits: LogicalArtifactLimits,
        scan: impl FnMut(&mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()>,
        has_opening: impl FnMut(Option<ObjectName>, SegmentRef) -> Result<bool>,
    ) -> Result<Self> {
        Self::read_candidates(
            init,
            recovery,
            envelopes
                .iter()
                .map(|(name, bytes)| (Some(*name), bytes.as_slice())),
            limits,
            scan,
            has_opening,
        )
    }

    pub(super) fn read_candidates<'a>(
        init: &InitInfo,
        recovery: &RecoveryKey,
        envelopes: impl IntoIterator<Item = (Option<ObjectName>, &'a [u8])>,
        limits: LogicalArtifactLimits,
        mut scan: impl FnMut(&mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()>,
        mut has_opening: impl FnMut(Option<ObjectName>, SegmentRef) -> Result<bool>,
    ) -> Result<Self> {
        let anchor = &init.trust_anchor;
        let mut candidates = Vec::new();
        let mut keys = BTreeMap::new();
        let mut unsupported: Option<Error> = None;
        for (name, bytes) in envelopes {
            let opened = RecoveryEnvelope::open_object(name, bytes, anchor, limits)
                .and_then(|envelope| Ok((envelope.facts(), envelope.open_epoch_keys(recovery)?)));
            match opened {
                Ok((facts, candidate_keys)) => {
                    keys.extend(candidate_keys);
                    candidates.push((name, facts));
                }
                Err(error @ (Error::Unsupported(_) | Error::UnsupportedFormat { .. })) => {
                    tracing::warn!(%error, "Recovery envelope requires a newer format or algorithm");
                    unsupported.get_or_insert(error);
                }
                Err(error) => tracing::warn!(%error, "Recovery envelope candidate unavailable"),
            }
        }
        if candidates.is_empty() {
            if let Some(error) = unsupported {
                return Err(error);
            }
            return Err(Error::InvalidPassword);
        }
        let mut genesis_verified = false;
        scan(&mut |bytes| {
            if bytes.starts_with(segment::SEGMENT_MAGIC)
                && let Err(error @ (Error::Unsupported(_) | Error::UnsupportedFormat { .. })) =
                    crate::core::format::signed_header::parse_epoch_header(
                        bytes,
                        crate::core::format::signed_header::SEGMENT_MAGIC,
                    )
            {
                unsupported.get_or_insert(error);
                return Ok(());
            }
            if segment::segment_hash(bytes) == anchor.genesis_hash {
                let genesis = [bytes.to_vec()];
                match super::devices::verify_anchored_genesis(anchor, &genesis, &keys) {
                    Ok(_) => genesis_verified = true,
                    Err(error @ (Error::Unsupported(_) | Error::UnsupportedFormat { .. })) => {
                        unsupported.get_or_insert(error);
                    }
                    Err(_) => {}
                }
            }
            Ok(())
        })?;
        if !genesis_verified {
            if let Some(error) = unsupported {
                return Err(error);
            }
            tracing::warn!("Recovery log has no usable anchored genesis");
            return Err(Error::InvalidPassword);
        }

        let log = StoreLogOriginals::collect(anchor, recovery, &mut keys, limits, &mut scan)?;
        let originals = log.proof.into_values().collect::<Vec<_>>();
        let events = super::devices::sparse_authority_with(
            anchor,
            &originals,
            &keys,
            |source| {
                if matches!(source.causality.base, crate::core::index::SourceBase::Anchor(base)
                    if base != anchor.genesis_hash)
                {
                    return Err(Error::Corrupted(Self::NEEDS_ARCHIVE.into()));
                }
                Ok(Default::default())
            },
            |_| Ok(false),
            |reference| {
                Ok(log
                    .positions
                    .get(&(reference.device, reference.seq))
                    .copied())
            },
        )?;
        let membership = MembershipView::rebuild(anchor, &events)?;
        let epoch = membership
            .current_epoch()
            .ok_or(Error::ContentUnavailable)?;
        let opening = super::recovery_epoch_opening(&membership, epoch, |position| {
            log.positions.get(&position).map(|(hash, _)| *hash)
        })?;
        let mut usable_candidate = false;
        for (name, facts) in candidates {
            if !membership.epochs.contains_key(&facts.epoch) {
                tracing::warn!(epoch = ?facts.epoch, "Recovery envelope epoch has not reached the store log");
            }
            if facts.matches_membership(&membership, epoch) {
                if has_opening(name, opening)? {
                    usable_candidate = true;
                    break;
                }
                tracing::warn!(?epoch, "Recovery envelope epoch has not reached its store");
            }
        }
        if membership.recovery_pk != Some(recovery.public_key())
            || membership.recovery_verify_pk != Some(recovery.verification_key())
            || !keys.contains_key(&epoch)
            || !usable_candidate
        {
            if let Some(error) = unsupported {
                return Err(error);
            }
            return Err(Error::InvalidPassword);
        }
        let allowed_epochs = membership.key_epochs();
        keys.retain(|epoch, _| allowed_epochs.contains(epoch));
        let signed = originals
            .into_iter()
            .map(|bytes| {
                let header = segment::verify_signature(&bytes)?;
                Ok(((header.device, header.seq), bytes))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            keys,
            signed,
            membership,
        })
    }

    #[cfg(any(test, feature = "sync"))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn complete(
        self,
        path: &std::path::Path,
        password: &str,
        name: String,
        init: &InitInfo,
        recovery: &RecoveryKey,
        limits: LogicalArtifactLimits,
        store_recovery: bool,
    ) -> Result<Vault> {
        self.complete_with_clock(
            path,
            password,
            name,
            init,
            recovery,
            limits,
            store_recovery,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn complete_with_clock(
        self,
        path: &std::path::Path,
        password: &str,
        name: String,
        init: &InitInfo,
        recovery: &RecoveryKey,
        limits: LogicalArtifactLimits,
        store_recovery: bool,
        clock: Option<Arc<dyn Clock>>,
    ) -> Result<Vault> {
        let mut pending = PendingDevice::new(name)?;
        pending.store_recovery = store_recovery;
        Vault::complete_recovery_introduction(
            path,
            password,
            pending,
            init,
            recovery,
            self.keys,
            self.signed,
            self.membership,
            Default::default(),
            limits,
            None,
            clock,
        )
    }
}

pub(super) struct StoreLogOriginals {
    pub(super) positions: BTreeMap<(DeviceId, u64), ([u8; 32], u64)>,
    pub(super) proof: BTreeMap<(DeviceId, u64), Vec<u8>>,
}

impl StoreLogOriginals {
    pub(super) fn collect(
        anchor: &TrustAnchor,
        recovery: &RecoveryKey,
        keys: &mut BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
        limits: LogicalArtifactLimits,
        scan: &mut impl FnMut(&mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()>,
    ) -> Result<Self> {
        let mut positions = BTreeMap::new();
        let mut proof = BTreeMap::new();
        let mut groups = BTreeSet::new();
        // The original segment each dormancy observation names travels with
        // the authority, as in an archived authority stream.
        let mut named = BTreeSet::new();
        let mut proof_bytes = 0usize;
        loop {
            let mut discovered = BTreeMap::new();
            let mut new_groups = BTreeSet::new();
            let old_named = named.len();
            scan(&mut |bytes| {
                let authenticated = segment::AuthenticatedSegment::new(bytes)?;
                let header = authenticated.header();
                let Some(key) = keys.get(&header.epoch) else {
                    return Ok(());
                };
                let source = authenticated.recovery_source(&segment::index_key(key))?;
                if source.vault_id != anchor.vault_id {
                    return Err(Error::Corrupted(
                        "Recovery log contains another vault".into(),
                    ));
                }
                let position = (header.device, header.seq);
                let hash = segment::segment_hash(bytes);
                if positions
                    .insert(position, (hash, source.time_ms))
                    .is_some_and(|(old, _)| old != hash)
                {
                    return Err(Error::Corrupted("Recovery log originals fork".into()));
                }
                let group = source
                    .batch
                    .and_then(|batch| header.seq.checked_sub(u64::from(batch.part - 1)))
                    .map(|first_seq| (header.device, first_seq));
                let authority = !source.authority_records.is_empty();
                if authority {
                    new_groups.extend(group);
                }
                for record in &source.authority_records {
                    if let IndexRecord::MemberDormant(value) = record {
                        named.insert((value.device, value.last_position.seq));
                    }
                }
                if (authority
                    || group.is_some_and(|group| groups.contains(&group))
                    || named.contains(&position))
                    && !proof.contains_key(&position)
                {
                    proof_bytes = proof_bytes.saturating_add(bytes.len());
                    if proof_bytes > limits.max_wire_size_bytes()
                        || proof.len() >= limits.max_entries_count()
                    {
                        return Err(Error::BudgetExceeded(
                            "Recovery log authority exceeds local limits".into(),
                        ));
                    }
                    proof.insert(position, bytes.to_vec());
                }
                for record in source.authority_records {
                    let IndexRecord::EpochKeys {
                        epoch,
                        recovery_wrap,
                        parents,
                        historical_key_epochs,
                        prev_key_under_new,
                        ..
                    } = record
                    else {
                        continue;
                    };
                    let newly_opened = if !keys.contains_key(&epoch) && !recovery_wrap.is_empty() {
                        recovery
                            .open_sealed(
                                &recovery_wrap,
                                EPOCH_RECOVERY_WRAP,
                                &super::devices::recovery_wrap_aad(&anchor.vault_id, epoch),
                            )
                            .ok()
                            .and_then(|plaintext| {
                                crate::core::helpers::try_bytes_into(&plaintext).ok()
                            })
                            .filter(|key| validate_epoch_key(epoch, key).is_ok())
                            .map(Zeroizing::new)
                    } else {
                        None
                    };
                    if let Some(key) = keys.get(&epoch).or(newly_opened.as_ref()) {
                        let declared = super::super::devices::verified_epoch_chain(
                            key,
                            &prev_key_under_new,
                            &anchor.vault_id,
                            epoch,
                            &parents,
                            &historical_key_epochs,
                        );
                        discovered.extend(
                            declared
                                .into_iter()
                                .filter(|(id, _)| !keys.contains_key(id)),
                        );
                    }
                    if let Some(key) = newly_opened {
                        discovered.insert(epoch, key);
                    }
                }
                Ok(())
            })?;
            let old_groups = groups.len();
            groups.extend(new_groups);
            if discovered.is_empty() && groups.len() == old_groups && named.len() == old_named {
                break;
            }
            keys.extend(discovered);
        }

        Ok(Self { positions, proof })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::manifest::NoPages;

    #[test]
    fn store_log_requires_genesis_and_rejects_the_previous_recovery_key() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (owner, previous_key) =
            Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
        let init = owner.init_info()?;
        let limits = LogicalArtifactLimits::default();
        let previous_envelope = owner.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
        let next_key = owner.rotate_recovery_key()?;
        owner.flush_pending_records()?;
        let next_envelope = owner.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
        let device = owner.device_id()?;
        let mut history = Vec::new();
        for seq in 1.. {
            let Some((_, bytes)) = owner.segment(&device, seq)? else {
                break;
            };
            history.push(bytes);
        }
        let scan_history = |visit: &mut dyn FnMut(&[u8]) -> Result<()>| {
            for bytes in history.iter().rev() {
                visit(bytes)?;
            }
            Ok(())
        };
        let envelopes = [previous_envelope, next_envelope];
        assert!(
            VerifiedRecoveryLog::read(&init, &previous_key, &envelopes, limits, scan_history)
                .is_err()
        );
        assert!(
            VerifiedRecoveryLog::read(&init, &next_key, &envelopes, limits, |visit| {
                for bytes in history.iter().skip(1) {
                    visit(bytes)?;
                }
                Ok(())
            })
            .is_err()
        );
        assert!(
            VerifiedRecoveryLog::read(&init, &next_key, &envelopes, limits, |visit| {
                let genesis = history.first().ok_or(Error::Aborted)?;
                visit(genesis)
            })
            .is_err()
        );
        let joined = VerifiedRecoveryLog::read(&init, &next_key, &envelopes, limits, scan_history)?
            .complete(
                &root.path().join("joined"),
                "pw",
                "joined".into(),
                &init,
                &next_key,
                limits,
                true,
            )?;
        assert_eq!(joined.vault_id()?, owner.vault_id()?);
        assert_eq!(joined.current_epoch()?, owner.current_epoch()?);
        Ok(())
    }

    #[test]
    fn store_log_rejects_two_signed_originals_at_the_same_position() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (owner, recovery) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
        owner.write_file("original", b"original bytes")?;
        owner.flush_pending_records()?;
        let init = owner.init_info()?;
        let limits = LogicalArtifactLimits::default();
        let candidate = owner.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
        let device = owner.device_id()?;
        let (_, genesis) = owner.segment(&device, 1)?.ok_or(Error::Aborted)?;
        let (_, original) = owner.segment(&device, 2)?.ok_or(Error::Aborted)?;
        let fork = {
            let inner = owner.lock_inner()?;
            let key = inner
                .index_keys
                .get(&inner.genesis_key_epoch)
                .ok_or(Error::Aborted)?;
            let mut segment = segment::decode_from_epoch_keys(
                &original,
                key,
                Some(inner.genesis_key_epoch),
                &inner.epoch_keys,
                &NoPages,
            )?;
            segment.time_ms += 1;
            segment::encode(&segment, key, inner.device()?)?
        };
        let result = VerifiedRecoveryLog::read(&init, &recovery, &[candidate], limits, |visit| {
            visit(&genesis)?;
            visit(&original)?;
            visit(&fork)
        });
        assert!(
            matches!(result, Err(Error::Corrupted(reason)) if reason == "Recovery log originals fork")
        );
        Ok(())
    }

    #[test]
    fn format_two_recovery_envelope_reports_unsupported_not_invalid_password() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (owner, recovery) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
        let init = owner.init_info()?;
        let limits = LogicalArtifactLimits::default();
        let mut future = crate::core::format::signed_header::write_recovery_prefix(
            2,
            owner.vault_id()?,
            &owner.device_id()?,
            1,
        );
        future.extend_from_slice(&[0u8; 64]);
        let name = ObjectName::Recovery {
            hash: *blake3::hash(&future).as_bytes(),
            len: future.len() as u64,
        };
        let result =
            VerifiedRecoveryLog::read(&init, &recovery, &[(name, future)], limits, |_| Ok(()));
        assert!(matches!(
            result,
            Err(Error::Unsupported(_) | Error::UnsupportedFormat { .. })
        ));
        Ok(())
    }
}
