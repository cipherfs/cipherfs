//! Point reads of immutable authenticated inputs for checkpoint construction.

use super::*;
use crate::core::index::SegmentRef;
use crate::core::index::checkpoint::Contribution;
use crate::core::storage::metadata_store::segment_key;

impl Vault {
    /// A competing authority history can be authenticated in the previous
    /// epoch even if its new checkpoint key was withheld from this device.
    #[cfg(feature = "sync")]
    pub(crate) fn check_competing_revocation(
        &self,
        wire: &[u8],
        manifests: &[(DeviceId, KeyEpoch, [u8; 32])],
    ) -> Result<()> {
        use crate::core::index::membership::AuthorityEvent;
        use crate::core::storage::{anchor_archive, anchor_conflicts};
        let header = segment::verify_signature(wire)?;
        let inner = self.lock_inner()?;
        let Some(key) = inner.index_keys.get(&header.epoch) else {
            return Ok(());
        };
        let source = inner.decode_index_segment(wire, key)?;
        if source.vault_id != inner.vault_id || source.batch.is_some() {
            return Ok(());
        }
        let tx = inner.db.read()?;
        let Some(head) = anchor_archive::head(&tx)? else {
            return Ok(());
        };
        let crate::core::index::SourceBase::Anchor(base) = source.causality.base else {
            return Ok(());
        };
        let cutoff = inner
            .membership
            .accepted_through(&source.device)
            .or(anchor_archive::closed_position(&tx, source.device)?.map(|tip| tip.seq));
        if cutoff.is_none_or(|seq| source.seq <= seq) {
            return Ok(());
        }
        let new_epoch = source.records.iter().find_map(|record| match record {
            IndexRecord::EpochKeys { epoch, .. } => Some(*epoch),
            _ => None,
        });
        let Some((target, manifest)) = source.records.iter().find_map(|record| {
            let IndexRecord::Revoke { device } = record else {
                return None;
            };
            let new_epoch = new_epoch?;
            if inner.index_keys.contains_key(&new_epoch) {
                return None;
            }
            manifests.iter().find_map(|(author, epoch, digest)| {
                (*author == source.device && *epoch == new_epoch).then_some((*device, *digest))
            })
        }) else {
            return Ok(());
        };
        // A local successor cannot erase the first divergent signers.
        let mut voted = false;
        let mut shared_base = false;
        for height in (1..=head.proof.candidate.height).rev() {
            let local = anchor_archive::at_height(&tx, height)?.ok_or(Error::Aborted)?;
            voted |= local.proof.votes.iter().any(|(voter, _)| *voter == target);
            if local.proof.candidate.previous_anchor == base {
                shared_base = true;
                break;
            }
        }
        if !voted || !shared_base {
            return Ok(());
        }
        let frontier = anchor_archive::frontier_for_anchor(&tx, base)?;
        let mut events = inner.authority_events()?;
        events.retain(|event| {
            frontier
                .iter()
                .any(|tip| tip.device == event.device && tip.seq >= event.seq)
        });
        let hash = segment::segment_hash(wire);
        let (past, authority) = crate::core::storage::source_clocks::complete(&tx, &source, hash)?;
        events.extend(AuthorityEvent::from_source(
            &source, hash, &past, &authority,
        )?);
        let alternate = crate::core::index::MembershipView::rebuild_finalized(
            &inner.trust_anchor,
            &events,
            &[frontier],
        )?;
        if alternate
            .revokers
            .get(&target)
            .is_some_and(|authors| authors.contains(&source.device))
        {
            drop(tx);
            let write = inner.db.write()?;
            anchor_conflicts::defer_reclamation(
                &write,
                head.proof.candidate.hash()?,
                hash,
                manifest,
            )?;
            write.commit()?;
            return Err(Error::Locked(format!(
                "Reclamation paused: {:?} revoked {:?} and published an encrypted checkpoint. Verify both branches with the recovery key",
                source.device, target
            )));
        }
        Ok(())
    }

    /// Open only the mathematical source envelope under an already held key.
    /// This does not admit its author, source base, permissions, files or frontier.
    pub fn inspect_checkpoint_source_envelope(
        &self,
        name: ObjectName,
        bytes: &[u8],
    ) -> Result<Option<crate::core::index::Segment>> {
        let ObjectName::Segment { device, seq, .. } = name else {
            return Err(Error::InvalidConfig(
                "Expected a signed source object".into(),
            ));
        };
        if !name.matches_payload(bytes) {
            return Err(Error::Corrupted(
                "Checkpoint source physical identity differs".into(),
            ));
        }
        let header = segment::verify_signature(bytes)?;
        if header.device != device || header.seq != seq {
            return Err(Error::Corrupted(
                "Checkpoint source header differs from its name".into(),
            ));
        }
        let inner = self.lock_inner()?;
        let Some(key) = inner.index_keys.get(&header.epoch) else {
            return Ok(None);
        };
        let source = inner.decode_index_segment(bytes, key)?;
        if source.vault_id != inner.vault_id {
            return Err(Error::Corrupted("Checkpoint source vault differs".into()));
        }
        Ok(Some(source))
    }
    /// Point-read the exact signed source base from its sealed immutable clock.
    pub fn checkpoint_source_base(
        &self,
        reference: SegmentRef,
    ) -> Result<crate::core::index::SourceBase> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            crate::core::storage::source_clocks::base_context(&inner.db.read()?, reference)
        })
    }
    /// Build and independently verify a permission-only original proof. This
    /// explicit construction does not admit file state or authorize collection.
    pub fn checkpoint_authority_proof(&self) -> Result<Vec<Vec<u8>>> {
        self.checkpoint_authority_proof_with_limits(crate::core::LogicalArtifactLimits::default())
    }

    /// Capture a caller-selected aggregate proof budget before reading sources.
    /// Originals are streamed; ordinary file bodies are never accumulated.
    pub fn checkpoint_authority_proof_with_limits(
        &self,
        limits: crate::core::LogicalArtifactLimits,
    ) -> Result<Vec<Vec<u8>>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            let mut result = Vec::new();
            let mut size_bytes = 0usize;
            tx.visit_raw(Table::AuthoritySegments, &[], None, |row_key, encoded| {
                let bytes = encoded.to_vec();
                let header = segment::verify_signature(&bytes)?;
                let key = inner.index_keys.get(&header.epoch).ok_or_else(|| {
                    Error::Corrupted("Checkpoint authority epoch is unavailable".into())
                })?;
                let source = inner.decode_index_segment(&bytes, key)?;
                if row_key != segment_key(&source.device, source.seq) {
                    return Err(Error::Corrupted(
                        "Permission archive key differs from its original".into(),
                    ));
                }
                crate::core::storage::authority_archive::check_mapping(&tx, &bytes, &source)?;
                size_bytes = size_bytes.checked_add(bytes.len()).ok_or_else(|| {
                    Error::Corrupted("Checkpoint authority proof size overflow".into())
                })?;
                limits.check_size(size_bytes)?;
                limits.check_entries(result.len() + 1)?;
                result.push(bytes);
                Ok(())
            })?;
            devices::verified_sparse_authority_at(
                &inner.db.read()?,
                &inner.trust_anchor,
                &result,
                &inner.epoch_keys,
            )?;
            Ok(result)
        })
    }
    /// Resolve an exact permission counter to its permanent original signed carrier.
    pub fn checkpoint_authority_segment(
        &self,
        reference: crate::core::index::AuthorityRef,
    ) -> Result<Vec<u8>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            let bytes =
                crate::core::storage::authority_archive::read(&inner.db.read()?, reference)?;
            let header = segment::verify_signature(&bytes)?;
            let key = inner.index_keys.get(&header.epoch).ok_or_else(|| {
                Error::Corrupted("Permission original epoch is unavailable".into())
            })?;
            let source = inner.decode_index_segment(&bytes, key)?;
            if matches!(source.causality.base, crate::core::index::SourceBase::Anchor(base) if base != inner.trust_anchor.genesis_hash) {
                crate::core::storage::finality::validate_active_records(&inner.db.read()?, &source)?;
            } else {
                source.causality.base.verify_bootstrap(&source, segment::segment_hash(&bytes), &inner.trust_anchor)?;
            }
            if source.vault_id != inner.vault_id {
                return Err(Error::Corrupted("Permission original vault differs".into()));
            }
            crate::core::storage::authority_archive::validate_source(&source, reference)?;
            Ok(bytes)
        })
    }

    /// Point-read the original signed permission context of an exact retained source.
    pub fn checkpoint_authority_context(
        &self,
        reference: SegmentRef,
    ) -> Result<crate::core::index::SegmentAuthority> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            crate::core::storage::source_clocks::authority_context(&inner.db.read()?, reference)
        })
    }
    /// Complete exact signed causal past, available after intermediate body collection.
    pub fn checkpoint_author_list(&self, reference: SegmentRef) -> Result<Vec<SegmentRef>> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            crate::core::storage::source_clocks::read(&inner.db.read()?, reference)
        })
    }
    /// Read one original version contribution by its exact signed source.
    /// This reads one bounded segment, never selected current rows or the full
    /// version history. Retained but currently unauthorized inputs stay available
    /// for later deterministic suffix reconstruction; this grants no authority.
    pub fn checkpoint_version_contribution(
        &self,
        reference: SegmentRef,
        ordinal: u32,
    ) -> Result<Contribution> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            if reference.seq == 0
                || tx.segment_hash(&reference.device, reference.seq)? != Some(reference.hash)
            {
                return Err(Error::Corrupted(
                    "Checkpoint source does not match the permanent author hash".into(),
                ));
            }
            let bytes = tx
                .get_plain::<Vec<u8>>(
                    Table::Segments,
                    &segment_key(&reference.device, reference.seq),
                )?
                .or(tx.get_plain::<Vec<u8>>(
                    Table::AuthoritySegments,
                    &segment_key(&reference.device, reference.seq),
                )?);
            let Some(bytes) = bytes else {
                if crate::core::storage::checkpoint_sources::provenance(&tx, reference)?.is_none() {
                    return Err(Error::not_found(
                        "Original checkpoint source segment is unavailable",
                    ));
                }
                let item = super::checkpoint_publication::active_contribution(
                    &inner, &tx, reference, ordinal,
                )?;
                if item.kind != crate::core::index::checkpoint::ContributionKind::Entries {
                    return Err(Error::Corrupted(
                        "Retained checkpoint contribution is not a version".into(),
                    ));
                }
                return Ok(item.contribution);
            };
            if segment::segment_hash(&bytes) != reference.hash {
                return Err(Error::Corrupted(
                    "Original checkpoint source hash differs".into(),
                ));
            }
            let header = segment::verify_signature(&bytes)?;
            if header.device != reference.device || header.seq != reference.seq {
                return Err(Error::Corrupted(
                    "Original checkpoint source position differs".into(),
                ));
            }
            let key = inner.index_keys.get(&header.epoch).ok_or_else(|| {
                Error::not_found("Original checkpoint source epoch is unavailable")
            })?;
            let original = inner.decode_index_segment(&bytes, key)?;
            if matches!(original.causality.base, crate::core::index::SourceBase::Anchor(base) if base != inner.trust_anchor.genesis_hash) {
                crate::core::storage::finality::validate_active_records(&inner.db.read()?, &original)?;
            } else {
                original.causality.base.verify_bootstrap(&original, reference.hash, &inner.trust_anchor)?;
            }
            if original.vault_id != inner.vault_id {
                return Err(Error::Corrupted(
                    "Original checkpoint source vault differs".into(),
                ));
            }
            Contribution::from_version(&original, ordinal)
        })
    }
}

#[cfg(test)]
mod causal_tests {
    use super::*;
    use crate::core::vault::PendingDevice;

    #[cfg(unix)]
    #[test]
    #[ignore = "physical allocation measurement requires an isolated runner"]
    fn frontier_physical_redb_per_file() -> Result<()> {
        use std::os::unix::fs::MetadataExt;

        use crate::core::index::{ImportOutcome, IndexRecord};

        fn exchange(from: &Vault, to: &Vault) -> Result<()> {
            let known: Vec<_> = to
                .local_frontier()?
                .into_iter()
                .map(|position| (position.device, position.seq))
                .collect();
            for (_, bytes) in from.export_segments_since(&known)? {
                let outcome = to.import_segment(&bytes)?;
                assert!(
                    matches!(outcome, ImportOutcome::Imported | ImportOutcome::Duplicate),
                    "{outcome:?}"
                );
            }
            Ok(())
        }

        for files_per_segment in [1, 10] {
            let root = tempfile::tempdir()?;
            let sponsor_path = root.path().join("sponsor");
            let sponsor = Vault::create(&sponsor_path, "pw")?;
            let mut peers = Vec::new();
            for writer in 1..10 {
                let pending = PendingDevice::new(format!("writer-{writer}"))?;
                let bundle = sponsor.enroll_device(&pending.request()?)?;
                let peer = pending.complete(
                    root.path().join(format!("peer-{writer}")),
                    "pw",
                    &bundle,
                    crate::core::LogicalArtifactLimits::default(),
                )?;
                for receiver in &peers {
                    exchange(&sponsor, receiver)?;
                }
                peers.push(peer);
            }

            for (writer, vault) in std::iter::once(&sponsor).chain(&peers).enumerate() {
                vault.write_file(&format!("warmup-{writer}"), b"warmup")?;
                vault.flush_pending_records()?;
                if writer != 0 {
                    exchange(vault, &sponsor)?;
                }
                for receiver in &peers {
                    exchange(&sponsor, receiver)?;
                }
            }
            let before: Vec<_> = sponsor
                .local_frontier()?
                .into_iter()
                .map(|position| (position.device, position.seq))
                .collect();
            assert_eq!(before.len(), 10);
            sponsor.close()?;
            let redb = sponsor_path.join("metadata.redb");
            let warm_bytes = std::fs::metadata(&redb)?.blocks() * 512;
            let sponsor = Vault::open(&sponsor_path, "pw")?;
            for (writer, vault) in std::iter::once(&sponsor).chain(&peers).enumerate() {
                let mut options = vault.write_options()?;
                options.publisher.publish_window_ms =
                    if files_per_segment == 1 { 0 } else { 60_000 };
                vault.set_write_options(options)?;
                for ordinal in 0..10 {
                    let size = if ordinal % 2 == 0 { 100 } else { 1000 };
                    vault.write_file(
                        &format!("measured-{writer}-{ordinal}"),
                        &vec![(writer * 10 + ordinal) as u8; size],
                    )?;
                    if (ordinal + 1) % files_per_segment == 0 {
                        vault.flush_pending_records()?;
                    }
                }
                if writer != 0 {
                    exchange(vault, &sponsor)?;
                }
            }

            assert_eq!(sponsor.list_files()?.len(), 110);
            let originals = sponsor.export_segments_since(&before)?;
            let segments = originals.len();
            assert_eq!(segments, 100 / files_per_segment);
            let mut signed_bytes = 0;
            for (name, bytes) in originals {
                signed_bytes += bytes.len();
                let source = sponsor
                    .inspect_checkpoint_source_envelope(name, &bytes)?
                    .expect("source key");
                let versions = source
                    .records
                    .iter()
                    .filter(|record| matches!(record, IndexRecord::Version(_)))
                    .count();
                assert_eq!(versions, files_per_segment);
                let reference = SegmentRef {
                    device: source.device,
                    seq: source.seq,
                    hash: segment::segment_hash(&bytes),
                };
                assert_eq!(sponsor.checkpoint_author_list(reference)?.len(), 10);
            }
            sponsor.close()?;
            let sponsor = Vault::open(&sponsor_path, "pw")?;
            assert_eq!(sponsor.list_files()?.len(), 110);
            sponsor.close()?;
            let final_bytes = std::fs::metadata(&redb)?.blocks() * 512;
            println!(
                "frontier redb: {files_per_segment} files/segment, {segments} segments, signed {signed_bytes} B, warm {warm_bytes} B, final {final_bytes} B, incremental {:.2} B/file",
                (final_bytes as f64 - warm_bytes as f64) / 100.0,
            );
        }
        Ok(())
    }

    #[test]
    fn signed_source_base_survives_reopen() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        let own = vault.device_id()?;
        let genesis = vault
            .local_frontier()?
            .into_iter()
            .find(|source| source.device == own)
            .unwrap();
        assert_eq!(
            vault.checkpoint_source_base(genesis)?,
            crate::core::index::SourceBase::Genesis
        );
        let anchor = vault.lock_inner()?.trust_anchor;
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 0;
        vault.set_write_options(options)?;
        vault.write_file("bound", b"source bound to authenticated genesis")?;
        let source = vault
            .local_frontier()?
            .into_iter()
            .find(|source| source.device == own)
            .unwrap();
        assert_eq!(
            vault.checkpoint_source_base(source)?,
            crate::core::index::SourceBase::Anchor(anchor.genesis_hash)
        );
        let contribution = vault.checkpoint_version_contribution(source, 0)?;
        let record: crate::core::wire::generated::IndexRecord =
            crate::core::wire::decode_message(contribution.value())?;
        assert!(!record.body.is_empty());
        vault.close()?;
        let reopened = Vault::open(root.path(), "pw")?;
        assert_eq!(
            reopened.checkpoint_source_base(source)?,
            crate::core::index::SourceBase::Anchor(anchor.genesis_hash)
        );
        assert_eq!(
            reopened.checkpoint_version_contribution(source, 0)?,
            contribution
        );
        assert_eq!(
            reopened.read_file("bound")?,
            b"source bound to authenticated genesis"
        );
        let peer_root = tempfile::tempdir()?;
        let pending = PendingDevice::new("source-base peer")?;
        let bundle = reopened.enroll_device(&pending.request()?)?;
        let peer = pending.complete(
            peer_root.path(),
            "pw",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        let mut peer_options = peer.write_options()?;
        peer_options.publisher.publish_window_ms = 0;
        peer.set_write_options(peer_options)?;
        peer.write_file("peer", b"first peer source")?;
        let peer_id = peer.device_id()?;
        let peer_source = peer
            .local_frontier()?
            .into_iter()
            .find(|source| source.device == peer_id)
            .unwrap();
        assert_eq!(
            peer.checkpoint_source_base(peer_source)?,
            crate::core::index::SourceBase::Anchor(anchor.genesis_hash)
        );
        peer.fsck(false)?;
        reopened.fsck(false)?;
        Ok(())
    }

    #[test]
    fn authority_originals_and_counter_map_survive_duplicate_log_body_collection() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 0;
        vault.set_write_options(options)?;
        for number in 0..16 {
            vault.write_file(&format!("file-{number}"), b"ordinary file")?;
        }
        let author = vault.device_id()?;
        let ordinary = vault
            .local_frontier()?
            .into_iter()
            .find(|p| p.device == author)
            .ok_or_else(|| Error::Other("Missing ordinary source".into()))?;
        vault.set_vault_policy(vault.vault_policy()?)?;
        let tip = vault
            .local_frontier()?
            .into_iter()
            .find(|p| p.device == author)
            .ok_or_else(|| Error::Other("Missing permission source".into()))?;
        let reference = crate::core::index::AuthorityRef {
            device: author,
            authority_seq: vault.checkpoint_authority_context(tip)?.sequence,
            segment_seq: tip.seq,
            hash: tip.hash,
        };
        let original = vault.checkpoint_authority_segment(reference)?;
        let proof = vault.checkpoint_authority_proof()?;
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            for bytes in &proof {
                let header = segment::verify_signature(bytes)?;
                tx.remove_raw(Table::Segments, &segment_key(&header.device, header.seq))?;
            }
            tx.commit()?;
        }
        assert_eq!(vault.checkpoint_authority_segment(reference)?, original);
        assert_eq!(vault.checkpoint_authority_proof()?, proof);
        let held = vault
            .segment(&author, reference.segment_seq)?
            .ok_or_else(|| {
                Error::Other("Permanent permission source must remain a held segment".into())
            })?;
        assert_eq!(held.1, original);
        assert_eq!(vault.read_segment(&held.0)?, Some(original.clone()));
        assert!(
            vault
                .export_segments_since(&[])?
                .iter()
                .any(|(_, bytes)| bytes == &original)
        );
        assert!(
            vault
                .export_authority_proof(crate::core::LogicalArtifactLimits::default())?
                .iter()
                .any(|bytes| bytes == &original)
        );
        let invalid = crate::core::index::AuthorityRef {
            segment_seq: ordinary.seq,
            hash: ordinary.hash,
            ..reference
        };
        assert!(vault.checkpoint_authority_segment(invalid).is_err());
        vault.fsck(false)?;
        vault.close()?;
        let reopened = Vault::open(root.path(), "pw")?;
        assert_eq!(reopened.checkpoint_authority_segment(reference)?, original);
        assert_eq!(reopened.checkpoint_authority_proof()?, proof);
        assert_eq!(reopened.read_file("file-15")?, b"ordinary file");
        reopened.fsck(false)?;
        Ok(())
    }

    #[test]
    fn authority_archive_rejects_mixed_class_batches_and_preserves_pure_authority_batches()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        {
            let mut inner = vault.lock_inner()?;
            let mut mixed =
                vec![IndexRecord::SyncPosition(crate::core::index::SyncPosition::default()); 2];
            mixed.push(IndexRecord::VaultPolicy(
                inner.membership.vault_policy.clone(),
            ));
            let time = inner.clock.now_ms();
            assert!(
                inner.commit_with_time(mixed, Some(time)).is_err(),
                "mixing ordinary and authority records in one commit must be rejected"
            );
            let policy = inner.membership.vault_policy.clone();
            let records = vec![IndexRecord::VaultPolicy(policy); 513];
            inner.write_options.publisher.segment_target_bytes =
                crate::core::vault::test_record_payload_bytes(
                    &records[..512],
                    inner.device_id,
                    time,
                )?;
            inner.commit_with_time(records, Some(time))?;
        }
        let proof = vault.checkpoint_authority_proof()?;
        assert_eq!(proof.len(), 3);
        let inner = vault.lock_inner()?;
        let events = devices::verified_sparse_authority_at(
            &inner.db.read()?,
            &inner.trust_anchor,
            &proof,
            &inner.epoch_keys,
        )?;
        assert_eq!(
            MembershipView::rebuild(&inner.trust_anchor, &events)?,
            inner.membership
        );
        drop(inner);
        vault.fsck(false)?;
        vault.close()?;
        Vault::open(root.path(), "pw")?.fsck(false)?;
        Ok(())
    }

    #[test]
    fn cross_segment_mixed_class_and_single_part_batches_are_rejected() -> Result<()> {
        use crate::core::crypto::DeviceKey;
        use crate::core::index::{
            BatchPart, ImportOutcome, Segment, SegmentAuthority, SegmentCausality, SourceBase,
            SyncPosition, segment,
        };

        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("a"), "pw")?;
        let (
            device_key,
            vault_id,
            genesis_hash,
            last_seq,
            last_hash,
            last_auth,
            epoch,
            index_key,
            policy,
            time_ms,
        ) = {
            let inner = vault.lock_inner()?;
            let seed = *inner.device()?.seed_bytes();
            let author = DeviceKey::from_seed(&seed)?.device_id();
            let tx = inner.db.read()?;
            let frontier = tx
                .frontier(&author)?
                .ok_or_else(|| Error::Corrupted("Missing creator frontier".into()))?;
            let last_auth = crate::core::storage::source_clocks::authority_frontier(
                &tx,
                crate::core::index::SegmentRef {
                    device: author,
                    seq: frontier.seq,
                    hash: frontier.hash,
                },
            )?
            .into_iter()
            .find(|tip| tip.device == author)
            .ok_or_else(|| Error::Corrupted("Missing creator authority tip".into()))?;
            let epoch = inner.current_epoch;
            let ik = inner
                .index_keys
                .get(&epoch)
                .ok_or_else(|| Error::Corrupted("Missing index key".into()))?
                .snapshot();
            (
                DeviceKey::from_seed(&seed)?,
                inner.vault_id,
                inner.trust_anchor.genesis_hash,
                frontier.seq,
                frontier.hash,
                last_auth,
                epoch,
                *ik,
                inner.membership.vault_policy.clone(),
                inner.clock.now_ms(),
            )
        };
        let author = device_key.device_id();

        // 1. Single-segment BatchPart { part: 1, of: 1 } is invalid on both encode and decode.
        let mut bad_single = Segment {
            format: 1,
            vault_id,
            device: author,
            seq: last_seq + 1,
            prev: Some(last_hash),
            epoch,
            time_ms,
            causality: SegmentCausality {
                base: SourceBase::Anchor(genesis_hash),
                authority: SegmentAuthority {
                    sequence: last_auth.authority_seq,
                    previous: Some(last_auth),
                    dependencies: Vec::new(),
                },
                listed: Vec::new(),
                raw_context: Vec::new(),
            },
            batch: Some(BatchPart { part: 1, of: 1 }),
            records: vec![IndexRecord::SyncPosition(SyncPosition::default())],
            record_bodies: Vec::new(),
            record_commits: Vec::new(),
        };
        assert!(bad_single.prepare_record_bodies().is_err());

        // 2. Cross-segment BatchPart mixing ordinary part 1 and authority part 2 is rejected.
        let mut part1 = Segment {
            batch: Some(BatchPart { part: 1, of: 2 }),
            record_bodies: Vec::new(),
            ..bad_single
        };
        part1.prepare_record_bodies()?;
        let wire1 = segment::encode(&part1, &index_key, &device_key)?;
        let hash1 = segment::segment_hash(&wire1);

        let mut part2 = Segment {
            format: 1,
            vault_id,
            device: author,
            seq: last_seq + 2,
            prev: Some(hash1),
            epoch,
            time_ms,
            causality: SegmentCausality {
                base: SourceBase::Anchor(genesis_hash),
                authority: SegmentAuthority {
                    sequence: last_auth.authority_seq + 1,
                    previous: Some(last_auth),
                    dependencies: Vec::new(),
                },
                listed: Vec::new(),
                raw_context: Vec::new(),
            },
            batch: Some(BatchPart { part: 2, of: 2 }),
            records: vec![IndexRecord::VaultPolicy(policy)],
            record_bodies: Vec::new(),
            record_commits: Vec::new(),
        };
        part2.prepare_record_bodies()?;
        let wire2 = segment::encode(&part2, &index_key, &device_key)?;

        assert_eq!(vault.import_segment(&wire1)?, ImportOutcome::Imported);
        assert!(matches!(
            vault.import_segment(&wire2)?,
            ImportOutcome::Rejected(_)
        ));
        Ok(())
    }

    #[test]
    fn authority_sparse_chain_counts_permission_segments_and_survives_ordinary_gaps() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let a = Vault::create(root.path().join("a"), "pw")?;
        let pending = PendingDevice::new("authority peer")?;
        let bundle = a.enroll_device(&pending.request()?)?;
        let b = pending.complete(
            root.path().join("b"),
            "pw",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        for vault in [&a, &b] {
            let mut options = vault.write_options()?;
            options.publisher.publish_window_ms = 0;
            vault.set_write_options(options)?;
        }
        b.write_file("before-own-permission", b"explicit zero permission counter")?;
        let b_id = b.device_id()?;
        let first = b
            .local_frontier()?
            .into_iter()
            .find(|p| p.device == b_id)
            .ok_or_else(|| Error::Other("Missing first ordinary peer source".into()))?;
        let first_context = b.checkpoint_authority_context(first)?;
        assert_eq!(first_context.sequence, 0);
        assert_eq!(first_context.previous, None);
        b.set_vault_policy(b.vault_policy()?)?;
        for (_, bytes) in b.export_segments_since(&[])? {
            a.import_segment(&bytes)?;
        }
        for ordinal in 0..16 {
            a.write_file(&format!("ordinary-{ordinal}"), b"no permission event")?;
        }
        let id = a.device_id()?;
        let before = a
            .local_frontier()?
            .into_iter()
            .find(|p| p.device == id)
            .ok_or_else(|| Error::Other("Missing authority author".into()))?;
        let context = a.checkpoint_authority_context(before)?;
        assert_eq!(context.sequence, 2);
        assert_eq!(context.previous.as_ref().map(|p| p.segment_seq), Some(2));
        a.set_vault_policy(a.vault_policy()?)?;
        let after = a
            .local_frontier()?
            .into_iter()
            .find(|p| p.device == id)
            .ok_or_else(|| Error::Other("Missing authority publication".into()))?;
        let context = a.checkpoint_authority_context(after)?;
        assert_eq!(context.sequence, 3);
        assert_eq!(
            context
                .previous
                .as_ref()
                .map(|p| (p.authority_seq, p.segment_seq)),
            Some((2, 2))
        );
        assert!(after.seq > context.sequence);
        assert!(
            a.checkpoint_authority_proof_with_limits(crate::core::LogicalArtifactLimits::new(32)?)
                .is_err()
        );
        assert_eq!(
            a.local_frontier()?.into_iter().find(|p| p.device == id),
            Some(after)
        );
        let sparse = a.checkpoint_authority_proof()?;
        let inner = a.lock_inner()?;
        assert_eq!(sparse.len(), 4);
        let events = devices::verified_sparse_authority_at(
            &inner.db.read()?,
            &inner.trust_anchor,
            &sparse,
            &inner.epoch_keys,
        )?;
        assert_eq!(
            MembershipView::rebuild(&inner.trust_anchor, &events)?,
            inner.membership
        );
        Ok(())
    }

    #[test]
    fn open_requires_current_native_causal_clock_without_repairing_it() -> Result<()> {
        fn rows(path: &std::path::Path) -> Result<Vec<Vec<(Vec<u8>, Vec<u8>)>>> {
            let error = |e: &dyn std::fmt::Display| Error::DatabaseError(e.to_string());
            let db =
                crate::core::storage::kv::KvDatabase::open_redb(path).map_err(|e| error(&e))?;
            let read = db.begin_read().map_err(|e| error(&e))?;
            let mut result = Vec::new();
            for table in Table::ALL {
                let opened = read.open_table(table.definition()).map_err(|e| error(&e))?;
                let mut rows = Vec::new();
                for row in opened.iter().map_err(|e| error(&e))? {
                    let (key, value) = row.map_err(|e| error(&e))?;
                    rows.push((key.value().to_vec(), value.value().to_vec()));
                }
                result.push(rows);
            }
            Ok(result)
        }
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let device = vault.device_id()?;
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            crate::core::storage::source_clocks::reset_fresh_genesis_clock(&tx, device)?;
            tx.commit()?;
        }
        vault.close()?;
        let path = root.path().join("metadata.redb");
        let before = rows(&path)?;
        assert!(matches!(
            Vault::open(root.path(), "password"),
            Err(Error::Corrupted(_))
        ));
        assert!(
            rows(&path)? == before,
            "Failed open must preserve every native metadata row"
        );
        Ok(())
    }

    #[test]
    fn checkpoint_transitive_causality_survives_pruning() -> Result<()> {
        let root = tempfile::tempdir()?;
        let a = Vault::create(root.path().join("a"), "password")?;
        let pending_b = PendingDevice::new("causal B")?;
        let enrollment_b = a.enroll_device(&pending_b.request()?)?;
        let b = pending_b.complete(
            root.path().join("b"),
            "password",
            &enrollment_b,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        let pending_c = PendingDevice::new("causal C")?;
        let enrollment_c = a.enroll_device(&pending_c.request()?)?;
        let c = pending_c.complete(
            root.path().join("c"),
            "password",
            &enrollment_c,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        for vault in [&a, &b, &c] {
            let mut options = vault.write_options()?;
            options.publisher.publish_window_ms = 0;
            vault.set_write_options(options)?;
        }
        for (_, bytes) in a.export_segments_since(&[])? {
            b.import_segment(&bytes)?;
            c.import_segment(&bytes)?;
        }
        b.write_file("from-b", b"causal input")?;
        let b_id = b.device_id()?;
        let b_ref = b
            .local_frontier()?
            .into_iter()
            .find(|r| r.device == b_id)
            .ok_or_else(|| Error::Other("Missing B source".into()))?;
        for (_, bytes) in b.export_segments_since(&[])? {
            a.import_segment(&bytes)?;
        }
        a.write_file("bridge", b"A depends on B")?;
        let a_id = a.device_id()?;
        let a_ref = a
            .local_frontier()?
            .into_iter()
            .find(|r| r.device == a_id)
            .ok_or_else(|| Error::Other("Missing A bridge".into()))?;
        for (_, bytes) in b.export_segments_since(&[])? {
            c.import_segment(&bytes)?;
        }
        for (_, bytes) in a.export_segments_since(&[])? {
            c.import_segment(&bytes)?;
        }
        c.write_file("from-c", b"C directly names only A")?;
        let c_id = c.device_id()?;
        let c_ref = c
            .local_frontier()?
            .into_iter()
            .find(|r| r.device == c_id)
            .ok_or_else(|| Error::Other("Missing C source".into()))?;
        let (_, original) = c
            .segment(&c_id, c_ref.seq)?
            .ok_or(Error::Other("Missing C bytes".into()))?;
        // C's list names every author past its base: A and, through A, B.
        let sparse = original;
        let incomplete = {
            let inner = c.lock_inner()?;
            let header = segment::peek_header(&sparse)?;
            let key = inner
                .index_keys
                .get(&header.epoch)
                .ok_or_else(|| Error::Other("Missing omission fixture key".into()))?;
            let mut original = inner.decode_index_segment(&sparse, key)?;
            assert!(original.causality.listed.contains(&b_ref));
            original
                .causality
                .listed
                .retain(|parent| parent.device != b_id);
            segment::encode(&original, key, inner.device()?)?
        };
        let before = a.local_frontier()?;
        assert!(matches!(
            a.import_segment(&incomplete)?,
            crate::core::index::ImportOutcome::Rejected(_)
        ));
        assert_eq!(a.local_frontier()?, before);
        assert!(!a.exists("from-c")?);
        assert_eq!(
            a.import_segment(&sparse)?,
            crate::core::index::ImportOutcome::Imported
        );
        let sparse_ref = SegmentRef {
            hash: segment::segment_hash(&sparse),
            ..c_ref
        };
        let clock = a.checkpoint_author_list(sparse_ref)?;
        assert!(clock.contains(&b_ref));
        assert!(clock.contains(&a_ref));
        let contribution = a.checkpoint_version_contribution(sparse_ref, 0)?;
        let input: crate::core::wire::generated::IndexRecord =
            crate::core::wire::decode_message(contribution.value())?;
        assert!(!input.body.is_empty());
        assert_eq!(
            clock
                .iter()
                .copied()
                .filter(|reference| reference.device != c_id)
                .collect::<Vec<_>>(),
            vec![a_ref, b_ref]
                .into_iter()
                .filter(|reference| reference.device != c_id)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
        );
        let bridge_clock = a.checkpoint_author_list(a_ref)?;
        assert!(bridge_clock.contains(&b_ref));
        {
            let inner = a.lock_inner()?;
            let tx = inner.db.write()?;
            let key = segment_key(&a_ref.device, a_ref.seq);
            tx.remove_raw(Table::Segments, &key)?;
            tx.remove_raw(Table::SegmentMeta, &key)?;
            tx.commit()?;
        }
        assert_eq!(a.checkpoint_author_list(a_ref)?, bridge_clock);
        assert_eq!(a.checkpoint_author_list(sparse_ref)?, clock);
        a.close()?;
        let a = Vault::open(root.path().join("a"), "password")?;
        assert_eq!(a.checkpoint_author_list(a_ref)?, bridge_clock);
        assert_eq!(a.checkpoint_author_list(sparse_ref)?, clock);
        Ok(())
    }
}
