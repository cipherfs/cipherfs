//! Native discovery, independent permission closure and atomic store bootstrap.
use super::*;
use cipherfs::core::Error;
use cipherfs::core::index::AuthorityRef;

fn invalid(message: &str) -> SyncEngineError {
    Error::Corrupted(message.into()).into()
}
fn transport(error: ObjectStoreError) -> Error {
    Error::Other(error.to_string())
}

/// Options of every bootstrap shadow start, first or resumed, so that a
/// resumed bootstrap cannot be registered with a different page cache.
fn bootstrap_shadow_options() -> crate::core::vault::CheckpointShadowOptions {
    crate::core::vault::CheckpointShadowOptions {
        database_cache_bytes: 64 * 1024 * 1024,
        ..Default::default()
    }
}

fn select_newest_checkpoint(
    candidates: impl IntoIterator<Item = (ObjectName, u64)>,
) -> Option<ObjectName> {
    let mut publishers = BTreeMap::new();
    for (name, generation_time) in candidates {
        let ObjectName::Checkpoint {
            publisher,
            publication_seq,
            ..
        } = name
        else {
            continue;
        };
        let replace = publishers
            .get(&publisher)
            .is_none_or(|(seq, _, _): &(u64, u64, ObjectName)| publication_seq > *seq);
        if replace {
            publishers.insert(publisher, (publication_seq, generation_time, name));
        }
    }
    publishers
        .into_values()
        .max_by_key(|(_, generation_time, _)| *generation_time)
        .map(|(_, _, name)| name)
}

impl VaultSyncEngine<'_> {
    fn newest_checkpoint_candidate(
        &self,
        store: StoreId,
    ) -> Result<Option<ObjectName>, SyncEngineError> {
        // The store marks represent the frontier already covered by this
        // synchronization source. Accepted authority proofs alone do not mean
        // that the store's materialized history has been loaded locally.
        let local: BTreeMap<_, _> = self.vault.store_marks(&store)?;
        let mut candidates = Vec::new();
        let names = self.vault.observed_checkpoint_candidates(store)?;
        for name in names {
            if self.vault.checkpoint_candidate_is_unusable(store, name)? {
                continue;
            }
            let Some(bytes) = self.vault.checkpoint_manifest_candidate(name)? else {
                continue;
            };
            let Some(claim) =
                self.vault
                    .inspect_checkpoint_manifest_claim(name, &bytes, Default::default())?
            else {
                continue;
            };
            if claim
                .manifest
                .frontier
                .iter()
                .all(|tip| local.get(&tip.device).copied().unwrap_or(0) >= tip.seq)
            {
                continue;
            }
            let rank: u64 = claim
                .manifest
                .frontier
                .iter()
                .fold(0u64, |acc, tip| acc.saturating_add(tip.seq));
            candidates.push((name, rank));
        }
        Ok(select_newest_checkpoint(candidates))
    }

    // This lookup never treats listing absence as authority. A missing or
    // ambiguous exact position only defers the independent Core verification.
    fn checkpoint_source_name(
        &self,
        device: DeviceId,
        seq: u64,
        hash: Option<[u8; 32]>,
    ) -> Result<Option<ObjectName>, SyncEngineError> {
        let prefix = ObjectName::segment_position_prefix(&device, seq);
        let page = self.store.list(&prefix, None, self.page_size)?;
        let mut found = None;
        for entry in page.entries {
            if let Some(
                name @ ObjectName::Segment {
                    device: actual,
                    seq: position,
                    hash: digest,
                    ..
                },
            ) = supported_object_name(&entry.name)
            {
                if actual == device && position == seq && hash.is_none_or(|hash| hash == digest) {
                    if found.is_some_and(|old| old != name) {
                        return Ok(None);
                    }
                    found = Some(name);
                }
            }
        }
        Ok(found)
    }
    pub(super) fn checkpoint_original(
        &self,
        device: DeviceId,
        seq: u64,
        hash: Option<[u8; 32]>,
    ) -> Result<Option<Vec<u8>>, SyncEngineError> {
        let local = match self.vault.segment(&device, seq) {
            Ok(value) => value,
            Err(cipherfs::core::Error::Locked(_))
                if self.vault.own_dormant()?
                    || !self.vault.abandoned_source_writes()?.is_empty() =>
            {
                None
            }
            Err(error) => return Err(error.into()),
        };
        if let Some((name, bytes)) = local {
            if hash.is_none_or(
                |hash| matches!(name,ObjectName::Segment { hash: digest,.. } if digest==hash),
            ) {
                return Ok(Some(bytes));
            }
            return Err(invalid("Bootstrap original conflicts with a known source"));
        }
        self.store_checkpoint_original(device, seq, hash)
    }

    pub(in crate::sync::engine) fn store_checkpoint_original(
        &self,
        device: DeviceId,
        seq: u64,
        hash: Option<[u8; 32]>,
    ) -> Result<Option<Vec<u8>>, SyncEngineError> {
        if self.store.index_layout() == crate::sync::object_store::IndexLayout::Containers {
            let Some(bytes) = self.container_original(&device, seq, hash)? else {
                return Ok(None);
            };
            if hash.is_some_and(|hash| cipherfs::core::index::segment::segment_hash(&bytes) != hash)
            {
                return Err(invalid("Bootstrap original payload differs from its name"));
            }
            return Ok(Some(bytes));
        }
        let Some(name) = self.checkpoint_source_name(device, seq, hash)? else {
            return Ok(None);
        };
        match self.store.get(&name)? {
            Fetch::Found(bytes) if name.matches_payload(&bytes) => Ok(Some(bytes)),
            Fetch::Found(_) => Err(invalid("Bootstrap original payload differs from its name")),
            Fetch::NotArrived => Ok(None),
        }
    }
    fn checkpoint_permission_originals(
        &self,
        tips: &[AuthorityRef],
    ) -> Result<Option<Vec<Vec<u8>>>, SyncEngineError> {
        let mut pending: Vec<_> = tips.iter().copied().collect();
        let mut originals = BTreeMap::<(DeviceId, u64), Vec<u8>>::new();
        let mut total = 0usize;
        while let Some(reference) = pending.pop() {
            if let Some(bytes) = originals.get(&(reference.device, reference.segment_seq)) {
                if cipherfs::core::index::segment::segment_hash(bytes) != reference.hash {
                    return Err(invalid("Bootstrap permission graph forks"));
                }
                continue;
            }
            let bytes = self.checkpoint_original(
                reference.device,
                reference.segment_seq,
                Some(reference.hash),
            )?;
            let Some(bytes) = bytes else {
                return Ok(None);
            };
            let name = ObjectName::Segment {
                device: reference.device,
                seq: reference.segment_seq,
                hash: reference.hash,
                len: bytes.len() as u64,
            };
            let Some(source) = self
                .vault
                .inspect_checkpoint_source_envelope(name, &bytes)?
            else {
                return Ok(None);
            };
            let mut group = vec![(source, bytes)];
            if let Some(batch) = group[0].0.batch {
                let first = reference
                    .segment_seq
                    .checked_sub(u64::from(batch.part - 1))
                    .ok_or_else(|| invalid("Bootstrap group sequence underflow"))?;
                for offset in 0..batch.of {
                    let seq = first
                        .checked_add(u64::from(offset))
                        .ok_or_else(|| invalid("Bootstrap group sequence overflow"))?;
                    if seq == reference.segment_seq
                        || originals.contains_key(&(reference.device, seq))
                    {
                        continue;
                    }
                    let Some(bytes) = self.checkpoint_original(reference.device, seq, None)? else {
                        return Ok(None);
                    };
                    let name = ObjectName::Segment {
                        device: reference.device,
                        seq,
                        hash: cipherfs::core::index::segment::segment_hash(&bytes),
                        len: bytes.len() as u64,
                    };
                    let Some(source) = self
                        .vault
                        .inspect_checkpoint_source_envelope(name, &bytes)?
                    else {
                        return Ok(None);
                    };
                    if source
                        .batch
                        .is_none_or(|part| part.of != batch.of || part.part != offset + 1)
                    {
                        return Err(invalid("Bootstrap permission group differs"));
                    }
                    group.push((source, bytes));
                }
            }
            for (source, bytes) in group {
                if originals.contains_key(&(source.device, source.seq)) {
                    continue;
                }
                total = total
                    .checked_add(bytes.len())
                    .ok_or_else(|| invalid("Bootstrap proof size overflow"))?;
                if total > self.logical_limits.max_wire_size_bytes()
                    || originals.len() + 1 > self.logical_limits.max_entries_count()
                {
                    return Err(invalid("Bootstrap permission proof exceeds local budget"));
                }
                pending.extend(source.causality.authority.previous);
                pending.extend(source.causality.authority.dependencies);
                originals.insert((source.device, source.seq), bytes);
            }
        }
        Ok(Some(originals.into_values().collect()))
    }

    fn stage_enrollment_checkpoint(
        &self,
        store: StoreId,
        name: ObjectName,
        wire: &[u8],
        manifest: &cipherfs::core::index::checkpoint_manifest::Manifest,
    ) -> Result<(), SyncEngineError> {
        let Some(head) = self.vault.enrollment_anchor_pending()? else {
            return Ok(());
        };
        if manifest.authority_archive_pages.is_empty()
            || self.vault.checkpoint_archived_anchor_staged(head)?
        {
            return Ok(());
        }
        self.stage_checkpoint_from_store_suffix(store, name, wire, manifest, None)?;
        Ok(())
    }

    fn stage_checkpoint_from_store_suffix(
        &self,
        store: StoreId,
        name: ObjectName,
        wire: &[u8],
        manifest: &cipherfs::core::index::checkpoint_manifest::Manifest,
        mut votes: Option<&mut std::collections::BTreeSet<([u8; 32], cipherfs::core::DeviceId)>>,
    ) -> Result<Option<[u8; 32]>, SyncEngineError> {
        let start = manifest
            .frontier
            .iter()
            .map(|tip| (tip.device, tip.seq))
            .collect();
        let mut cache = IndexCache::default();
        let listed = self.remote_segments_with_alternatives(&store, &start, &mut cache, true)?;
        let mut carriers = BTreeMap::new();
        let mut total = 0usize;
        for (device, segments) in listed {
            for (sequence, source) in segments {
                let sources = match &source {
                    IndexSource::Alternatives(sources) => sources.as_slice(),
                    other => std::slice::from_ref(other),
                };
                for source in sources {
                    let Fetch::Found(bytes) =
                        self.fetch_index_segment(source, &device, sequence, &mut cache)?
                    else {
                        continue;
                    };
                    let hash = cipherfs::core::index::segment::segment_hash(&bytes);
                    if carriers.contains_key(&hash) {
                        continue;
                    }
                    let object = ObjectName::Segment {
                        device,
                        seq: sequence,
                        hash,
                        len: bytes.len() as u64,
                    };
                    let Some(source) = self
                        .vault
                        .inspect_checkpoint_source_envelope(object, &bytes)?
                    else {
                        continue;
                    };
                    if let Some(votes) = votes.as_deref_mut() {
                        crate::core::vault::RecoveryPath::collect_votes(&source, votes);
                    }
                    if !source.records.iter().any(|record| match record {
                        cipherfs::core::index::IndexRecord::AnchorCandidate(candidate) => {
                            candidate.checkpoint == name
                        }
                        cipherfs::core::index::IndexRecord::AnchorVoteV1(vote) => {
                            vote.previous_anchor == manifest.base_anchor
                        }
                        _ => false,
                    }) {
                        continue;
                    }
                    total = total
                        .checked_add(bytes.len())
                        .ok_or_else(|| invalid("Archived suffix proof size overflow"))?;
                    if total > self.logical_limits.max_wire_size_bytes()
                        || carriers.len() >= self.logical_limits.max_entries_count()
                    {
                        return Err(Error::BudgetExceeded(
                            "Archived suffix proof exceeds local budget".into(),
                        )
                        .into());
                    }
                    carriers.insert(hash, bytes);
                }
            }
        }
        Ok(self.vault.stage_checkpoint_from_archived_suffix(
            name,
            wire,
            &carriers.into_values().collect::<Vec<_>>(),
            &mut |object| match self.store.get(object).map_err(transport)? {
                Fetch::Found(bytes) => Ok(Some(bytes)),
                Fetch::NotArrived => Ok(None),
            },
        )?)
    }

    /// Verify that a reader with only genesis trust can find this exact anchor in the store.
    pub(in crate::sync) fn verify_archived_head_in_store(
        &self,
        store: StoreId,
        candidate: &cipherfs::core::index::finality::AnchorCandidate,
    ) -> Result<bool, SyncEngineError> {
        let name = candidate.checkpoint;
        let Fetch::Found(wire) = self.store.get(&name)? else {
            return Ok(false);
        };
        let Some(claim) =
            self.vault
                .inspect_checkpoint_manifest_claim(name, &wire, Default::default())?
        else {
            return Ok(false);
        };
        if claim.manifest.authority_archive_pages.is_empty() {
            return Ok(false);
        }
        let identity = match self.stage_checkpoint_from_store_suffix(
            store,
            name,
            &wire,
            &claim.manifest,
            None,
        ) {
            Ok(identity) => identity,
            Err(SyncEngineError::Core(Error::NotFound(_) | Error::ContentUnavailable)) => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        Ok(identity == Some(candidate.hash()?))
    }

    pub(in crate::sync) fn find_recovery_checkpoint(
        &self,
        store: StoreId,
    ) -> Result<Option<(u64, [u8; 32])>, SyncEngineError> {
        let mut paths = std::collections::BTreeMap::new();
        self.collect_recovery_paths(store, &mut paths)?;
        let choice =
            crate::core::vault::RecoveryPath::choose(paths.values().map(|(_, path)| path), None)?;
        Ok(choice.map(|id| (paths[&id].1.height(), id)))
    }

    pub(in crate::sync) fn collect_recovery_paths(
        &self,
        store: StoreId,
        paths: &mut std::collections::BTreeMap<
            [u8; 32],
            (StoreId, crate::core::vault::RecoveryPath),
        >,
    ) -> Result<(), SyncEngineError> {
        let mut rejected = Vec::new();
        let mut after = None;
        loop {
            let page = self.store.list("c/", after.as_deref(), self.page_size)?;
            for entry in page.entries {
                let Some(name @ ObjectName::Checkpoint { .. }) = supported_object_name(&entry.name)
                else {
                    continue;
                };
                let Fetch::Found(wire) = self.store.get(&name)? else {
                    continue;
                };
                let claim = match self.vault.inspect_checkpoint_manifest_claim(
                    name,
                    &wire,
                    Default::default(),
                ) {
                    Ok(Some(claim)) if !claim.manifest.authority_archive_pages.is_empty() => claim,
                    Ok(_) | Err(Error::Corrupted(_) | Error::Unsupported(_)) => continue,
                    Err(error) => return Err(error.into()),
                };
                let mut votes = std::collections::BTreeSet::new();
                let identity = match self.stage_checkpoint_from_store_suffix(
                    store,
                    name,
                    &wire,
                    &claim.manifest,
                    Some(&mut votes),
                ) {
                    Ok(Some(identity)) => identity,
                    Ok(None)
                    | Err(SyncEngineError::Core(Error::NotFound(_) | Error::ContentUnavailable)) => {
                        rejected.push((name, wire, claim.manifest.base_anchor));
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                if paths.values().any(|(_, path)| path.includes(identity)) {
                    continue;
                }
                let mut path = self.vault.staged_recovery_path(identity)?;
                path.record_votes(&votes);
                paths.retain(|ancestor, _| !path.includes(*ancestor));
                paths.insert(identity, (store, path));
            }
            let Some(next) = page.next_after else { break };
            if after.as_ref().is_some_and(|previous| *previous >= next) {
                return Err(invalid("Recovery checkpoint listing did not advance"));
            }
            after = Some(next);
        }
        for (name, wire, base) in rejected {
            // The usual sealing manifest stops here: its base anchor heads a path.
            if paths.values().any(|(_, path)| path.includes(base))
                || self.vault.finality_anchor_admitted(base)?
            {
                continue;
            }
            self.stop_at_archived_upgrade(name, &wire, paths.keys().copied().collect())?;
        }
        Ok(())
    }

    /// Stop when a manifest that no log suffix certifies still archives a complete
    /// chain ending in an upgrade anchor. An archive that does not verify is ignored,
    /// as is a chain that leaves an adoptable, pending or admitted anchor out.
    fn stop_at_archived_upgrade(
        &self,
        name: ObjectName,
        wire: &[u8],
        mut included: Vec<[u8; 32]>,
    ) -> Result<(), SyncEngineError> {
        let chain = match self.verify_archive_only_chain(name, wire) {
            Ok(Some(chain)) => chain,
            // A failed read decides nothing, so the round must be retried.
            Err(error @ (Error::Other(_) | Error::Io(_))) => return Err(error.into()),
            Ok(None) | Err(_) => return Ok(()),
        };
        included.extend(self.vault.enrollment_anchor_pending()?);
        self.vault
            .stop_at_archived_upgrade(&chain, wire, &included)?;
        Ok(())
    }

    pub(in crate::sync) fn recover_archived_checkpoint(
        &self,
        store: StoreId,
        report: &mut SyncReport,
    ) -> Result<bool, SyncEngineError> {
        let selected = self.vault.selected_recovery_checkpoint_store()?;
        if selected.is_some_and(|selected| selected != store) {
            return Ok(true);
        }
        if selected.is_none() && self.vault.finality_head()?.is_some() {
            return Ok(false);
        }
        let name = if let Some(name) = self.vault.store_checkpoint_bootstrap(store)? {
            name
        } else if let Some(identity) = self.vault.enrollment_anchor_pending()? {
            let candidate = self.vault.staged_checkpoint_archived_candidate(identity)?;
            candidate.checkpoint
        } else {
            let Some((_, identity)) = self.find_recovery_checkpoint(store)? else {
                return Ok(false);
            };
            self.vault
                .select_staged_recovery_checkpoint(identity, store)?
        };
        self.vault.start_store_checkpoint_bootstrap(store, name)?;
        self.resume_native_checkpoint(store, name, report)?;
        Ok(true)
    }

    // Return true only while ordinary replay must wait for the native candidate.
    pub(in crate::sync) fn native_checkpoint_bootstrap(
        &self,
        store: StoreId,
        report: &mut SyncReport,
    ) -> Result<bool, SyncEngineError> {
        let name = if let Some(name) = self.vault.store_checkpoint_bootstrap(store)? {
            name
        } else {
            if !self.store.options.checkpoint_bootstrap_enabled || !self.store.carries_content() {
                return Ok(false);
            }
            let mut complete = false;
            for _ in 0..64 {
                let discovery = self.discover_checkpoints_step(Default::default())?;
                if discovery.idle
                    || (discovery.progress.pending_candidate_count == 0
                        && discovery.progress.next_poll_time_epoch_ms != 0)
                {
                    complete = true;
                    break;
                }
            }
            if !complete {
                report.checkpoint_deferred = true;
                return Ok(true);
            }
            let Some(name) = self.newest_checkpoint_candidate(store)? else {
                return Ok(false);
            };
            self.vault.start_store_checkpoint_bootstrap(store, name)?;
            name
        };
        let result = self.resume_native_checkpoint(store, name, report);
        if matches!(
            &result,
            Err(SyncEngineError::Core(
                Error::Corrupted(_) | Error::PermissionDenied(_)
            ))
        ) && matches!(
            self.vault.checkpoint_shadow_progress(name),
            Err(Error::NotFound(_))
        ) {
            if matches!(&result, Err(SyncEngineError::Core(Error::PermissionDenied(message)))
                if message == "Checkpoint includes a closed member's later source")
            {
                self.vault.mark_checkpoint_candidate_unusable(store, name)?;
            }
            self.vault.finish_store_checkpoint_bootstrap(store, name)?;
            tracing::warn!(
                error_code = "unusable_native_checkpoint",
                "Ignored an independently rejected checkpoint candidate"
            );
            return Ok(false);
        }
        result
    }
    #[cfg(feature = "iroh-p2p")]
    pub(in crate::sync) fn complete_paired_checkpoint(
        &self,
        name: ObjectName,
        enrollment_head: [u8; 32],
    ) -> Result<(), SyncEngineError> {
        let store = self.store_id()?;
        self.vault.start_store_checkpoint_bootstrap(store, name)?;
        let mut report = SyncReport::default();
        self.resume_native_checkpoint(store, name, &mut report)?;
        if self.vault.enrollment_anchor_pending()? == Some(enrollment_head) {
            return Err(Error::ContentUnavailable.into());
        }
        Ok(())
    }

    fn resume_native_checkpoint(
        &self,
        store: StoreId,
        name: ObjectName,
        report: &mut SyncReport,
    ) -> Result<bool, SyncEngineError> {
        let bytes = self
            .vault
            .checkpoint_manifest_candidate(name)?
            .ok_or(Error::ContentUnavailable)?;
        let claim = self
            .vault
            .inspect_checkpoint_manifest_claim(name, &bytes, Default::default())?
            .ok_or(Error::ContentUnavailable)?;
        let shadow = match self.vault.checkpoint_shadow_progress(name) {
            Ok(progress) => Some(progress),
            Err(Error::NotFound(_)) => None,
            // A process can exit after registration/fence and before initialization.
            Err(Error::InvalidConfig(_)) => Some(
                self.vault
                    .start_checkpoint_shadow(name, bootstrap_shadow_options())?,
            ),
            Err(error) => return Err(error.into()),
        };
        if shadow.as_ref().is_some_and(|progress| progress.cancelled) {
            self.vault.finish_store_checkpoint_bootstrap(store, name)?;
            return Ok(false);
        }
        if shadow.is_none() {
            // Archived pairing already checked the destination before staging.
            if !self.vault.enrollment_checkpoint_archive_matches(name)?
                && matches!(
                    self.vault.checkpoint_import_progress(name),
                    Err(Error::NotFound(_))
                )
            {
                crate::sync::index_space::check_join_space(
                    self.vault.local_path(),
                    claim.manifest.index_size_summary,
                )?;
            }
            match self.stage_enrollment_checkpoint(store, name, &bytes, &claim.manifest) {
                Ok(())
                | Err(SyncEngineError::Core(Error::NotFound(_) | Error::BudgetExceeded(_))) => {}
                Err(error) => return Err(error),
            }
            if !self.vault.enrollment_checkpoint_archive_matches(name)? {
                let authority = if claim.manifest.authority_archive_pages.is_empty() {
                    self.checkpoint_permission_originals(&claim.manifest.authority_tips)?
                } else {
                    match self.vault.checkpoint_archived_permission_originals(
                        &claim.manifest,
                        self.logical_limits,
                        &mut |name| match self.store.get(name).map_err(transport)? {
                            Fetch::Found(bytes) => Ok(Some(bytes)),
                            Fetch::NotArrived => Ok(None),
                        },
                    ) {
                        Ok(originals) => Some(originals),
                        Err(Error::NotFound(_)) => None,
                        Err(error) => return Err(error.into()),
                    }
                };
                let Some(authority) = authority else {
                    report.checkpoint_deferred = true;
                    return Ok(true);
                };
                self.vault
                    .receive_checkpoint_authority_proof(&authority, self.logical_limits)?;
            }
            let mut progress =
                match self
                    .vault
                    .start_checkpoint_import(name, &bytes, Default::default())
                {
                    Ok(progress) => progress,
                    Err(Error::Corrupted(ref message))
                        if message == "Anchor predecessor is outside the chain" =>
                    {
                        self.vault.finish_store_checkpoint_bootstrap(store, name)?;
                        report.checkpoint_deferred = true;
                        return Ok(false);
                    }
                    Err(error) => return Err(error.into()),
                };
            while !progress.verified {
                let revision = progress.revision;
                let next = self.vault.checkpoint_import_step(
                    name,
                    &mut |object| {
                        self.store
                            .get(object)
                            .map(|found| match found {
                                Fetch::Found(bytes) => Some(bytes),
                                Fetch::NotArrived => None,
                            })
                            .map_err(transport)
                    },
                    &mut |device, seq| {
                        self.checkpoint_original(device, seq, None)
                            .map_err(|error| Error::Other(error.to_string()))
                    },
                );
                progress = match next {
                    Ok(progress) => progress,
                    Err(Error::NotFound(_)) => {
                        if self.vault.checkpoint_shadow_progress(name).is_ok() {
                            self.vault.abort_checkpoint_shadow(name)?;
                        }
                        self.vault.mark_checkpoint_candidate_unusable(store, name)?;
                        self.vault.finish_store_checkpoint_bootstrap(store, name)?;
                        return Ok(false);
                    }
                    Err(Error::ContentUnavailable) => {
                        if self.vault.note_store_checkpoint_unavailable(store, name)? {
                            if self.vault.checkpoint_shadow_progress(name).is_ok() {
                                self.vault.abort_checkpoint_shadow(name)?;
                            }
                            self.vault.mark_checkpoint_candidate_unusable(store, name)?;
                            self.vault.finish_store_checkpoint_bootstrap(store, name)?;
                            return Ok(false);
                        }
                        report.checkpoint_deferred = true;
                        return Ok(true);
                    }
                    Err(error) => return Err(error.into()),
                };
                if !progress.verified && progress.revision == revision {
                    report.checkpoint_deferred = true;
                    return Ok(true);
                }
            }
            self.vault
                .start_checkpoint_shadow(name, bootstrap_shadow_options())?;
        }
        if !shadow.as_ref().is_some_and(|progress| progress.published) {
            self.vault.reclaim_verified_bootstrap_shards(name)?;
            tracing::debug!(
                event_code = "checkpoint_bootstrap_phase",
                phase = "merge_originals"
            );
            while !self.vault.checkpoint_shadow_step(name)?.originals_merged {}
            tracing::debug!(
                event_code = "checkpoint_bootstrap_phase",
                phase = "schedule_sources"
            );
            while !self
                .vault
                .checkpoint_materialization_step(name)?
                .causal_sources_ready
            {}
            tracing::debug!(
                event_code = "checkpoint_bootstrap_phase",
                phase = "materialize_originals"
            );
            self.vault.start_checkpoint_materialization(name)?;
            while !self
                .vault
                .checkpoint_materialization_step(name)?
                .original_effects_applied
            {}
            tracing::debug!(
                event_code = "checkpoint_bootstrap_phase",
                phase = "activate_generation"
            );
            while !self
                .vault
                .checkpoint_bootstrap_activation_step(name)?
                .published
            {}
            tracing::debug!(
                event_code = "checkpoint_bootstrap_phase",
                phase = "published"
            );
            report.checkpoint_loaded = true;
        }
        self.vault.resume_checkpoint_local_cleanup()?;
        if !crate::sync::cloud_folder::uploads_confirmed(&self.store)? {
            report.checkpoint_deferred = true;
            return Ok(true);
        }
        let marks = claim
            .manifest
            .frontier
            .iter()
            .map(|tip| (tip.device, tip.seq))
            .collect();
        // Independently checked metadata does not prove any content pack is held.
        self.vault.set_store_marks_for(&store, &marks, false)?;
        self.vault.finish_store_checkpoint_bootstrap(store, name)?;
        Ok(false)
    }
}

#[cfg(test)]
mod selection_tests {
    use super::*;

    #[test]
    fn newest_publication_sequence_wins_within_a_publisher() {
        let publisher = DeviceId([1; 32]);
        let older = ObjectName::Checkpoint {
            publisher,
            publication_seq: 1,
            hash: [1; 32],
            len: 1,
        };
        let newer = ObjectName::Checkpoint {
            publisher,
            publication_seq: 2,
            hash: [2; 32],
            len: 1,
        };
        assert_eq!(
            select_newest_checkpoint([(older, 100), (newer, 90)]),
            Some(newer)
        );
    }

    #[test]
    fn generation_time_orders_the_newest_publication_from_each_publisher() {
        let first = DeviceId([1; 32]);
        let second = DeviceId([2; 32]);
        let first_old = ObjectName::Checkpoint {
            publisher: first,
            publication_seq: 1,
            hash: [1; 32],
            len: 1,
        };
        let first_new = ObjectName::Checkpoint {
            publisher: first,
            publication_seq: 2,
            hash: [2; 32],
            len: 1,
        };
        let second_only = ObjectName::Checkpoint {
            publisher: second,
            publication_seq: 1,
            hash: [3; 32],
            len: 1,
        };
        assert_eq!(
            select_newest_checkpoint([(first_old, 100), (first_new, 90), (second_only, 95)]),
            Some(second_only)
        );
    }
}
