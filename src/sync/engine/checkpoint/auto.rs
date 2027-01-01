//! Automatic native checkpoint publication driven by ordinary synchronization.
use super::*;
use cipherfs::core::index::checkpoint::ShardLimits;
use cipherfs::core::index::checkpoint_catalogue::CatalogueLimits;
use cipherfs::core::index::checkpoint_manifest::ManifestLimits;
use cipherfs::core::vault::CheckpointInputBuildOptions;

/// Bounded local steps and uploads one synchronization round may spend.
const STEPS_PER_ROUND_MAX_COUNT: usize = 64;

impl VaultSyncEngine<'_> {
    /// Fetch the reclamation plan pages a candidate lists, level by level, and
    /// keep them for verification. A page that has not arrived is retried on a
    /// later round; a signer without it does not vote.
    pub(in crate::sync) fn fetch_finality_plan_pages(
        &self,
        candidate: &[u8],
    ) -> Result<(), SyncEngineError> {
        self.fetch_wanted_pages(|| self.vault.finality_plan_pages_wanted(candidate))
    }

    /// Read and check the survivors this device must verify before voting,
    /// from this store when it is the one the plan reclaims. A range read
    /// from anywhere else would not show that this store holds those bytes.
    pub(in crate::sync) fn verify_finality_survivors(
        &self,
        store_id: &StoreId,
        candidate: &[u8],
    ) -> Result<(), SyncEngineError> {
        let checks = match self.vault.finality_survivors_to_verify(candidate) {
            Ok(checks) => checks,
            Err(
                cipherfs::core::Error::NotFound(_)
                | cipherfs::core::Error::Locked(_)
                | cipherfs::core::Error::PermissionDenied(_),
            ) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        for check in checks.iter().filter(|check| check.store == *store_id) {
            if let Fetch::Found(bytes) =
                self.store
                    .get_range(&check.pack, check.offset_bytes, check.length_bytes)?
            {
                self.vault.check_survivor(check, &bytes)?;
            }
        }
        Ok(())
    }

    /// Fetch the pages of every accepted plan of an admitted anchor and of every
    /// plan against the head, so that a proposer can give verdicts, names can be
    /// read again and a planner can tell its packs apart.
    pub(in crate::sync) fn fetch_plan_pages(&self) -> Result<(), SyncEngineError> {
        self.fetch_wanted_pages(|| self.vault.plan_pages_wanted())?;
        let store = self.store_id()?;
        let (checkpoint, recovery) = self.vault.head_plan_replacement_evidence(store)?;
        if recovery {
            crate::sync::gc::observe_recovery_reclamation_objects(self.vault, &self.store, store)?;
        }
        // Only a proposer judges a plan before a candidate lists it.
        if checkpoint && self.store.options.checkpoint_publication_enabled {
            self.cache_replaced_checkpoints()?;
            self.fetch_wanted_pages(|| self.vault.plan_pages_wanted())?;
        }
        Ok(())
    }

    /// Cache what tells which objects the head's checkpoint replaced.
    fn cache_replaced_checkpoints(&self) -> Result<(), SyncEngineError> {
        for anchor in self.vault.finality_anchors()?.iter().rev().take(2) {
            crate::sync::gc::cache_reclamation_checkpoint(self.vault, &self.store, anchor)?;
        }
        Ok(())
    }

    fn fetch_wanted_pages(
        &self,
        wanted: impl Fn() -> cipherfs::core::Result<Vec<cipherfs::core::index::ObjectName>>,
    ) -> Result<(), SyncEngineError> {
        loop {
            let mut fetched = false;
            for name in wanted()? {
                match self.store.get(&name)? {
                    Fetch::Found(bytes) => {
                        self.vault.cache_finality_plan_page(name, &bytes)?;
                        fetched = true;
                    }
                    Fetch::NotArrived => {}
                }
            }
            if !fetched {
                return Ok(());
            }
        }
    }

    /// Fetch manifest evidence for the admitted base of a segment waiting on a page.
    pub(in crate::sync) fn fetch_pending_manifest_anchor(
        &self,
        segment: &[u8],
    ) -> Result<bool, SyncEngineError> {
        let Some(candidate) = self.vault.pending_manifest_anchor(segment)? else {
            return Ok(false);
        };
        if self
            .vault
            .checkpoint_manifest_candidate(candidate.checkpoint)?
            .is_none()
        {
            match self.store.get(&candidate.checkpoint)? {
                Fetch::Found(bytes) => {
                    self.vault
                        .cache_finality_retention_page(candidate.checkpoint, &bytes)?;
                }
                Fetch::NotArrived => return Ok(false),
            }
        }
        let mut remaining = STEPS_PER_ROUND_MAX_COUNT;
        loop {
            let pages = match self.vault.retained_manifest_page_names(&candidate) {
                Ok(pages) => pages,
                Err(cipherfs::core::Error::NotFound(_)) => return Ok(false),
                Err(error) => return Err(error.into()),
            };
            let mut fetched = false;
            for name in pages {
                if self.vault.finality_retention_page(name)?.is_some() {
                    continue;
                }
                if remaining == 0 {
                    return Ok(false);
                }
                remaining -= 1;
                match self.store.get(&name)? {
                    Fetch::Found(bytes) => {
                        self.vault.cache_finality_retention_page(name, &bytes)?;
                        fetched = true;
                    }
                    Fetch::NotArrived => return Ok(false),
                }
            }
            if !fetched {
                return Ok(true);
            }
        }
    }

    /// Verify one authorized remote candidate's checkpoint without activating it.
    /// False when no candidate could be advanced.
    pub(in crate::sync) fn auto_verify_remote_finality_checkpoint(
        &self,
    ) -> Result<bool, SyncEngineError> {
        let mut candidates = self.vault.next_historical_candidates_for_verification()?;
        candidates.extend(self.vault.finality_candidates_for_verification()?);
        let next_height = self
            .vault
            .finality_head()?
            .map_or(0, |head| head.height)
            .saturating_add(1);
        for candidate in candidates {
            if candidate.height > next_height {
                continue;
            }
            match self.verify_remote_candidate(&candidate) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(SyncEngineError::Core(error)) => {
                    Vault::pass_over_candidate(candidate.hash()?, error)?
                }
                Err(error) => return Err(error),
            }
        }
        Ok(false)
    }

    /// Advance the import of one candidate's checkpoint. False when there is
    /// nothing to do for it, or an object it needs has not arrived.
    fn verify_remote_candidate(
        &self,
        candidate: &cipherfs::core::index::finality::AnchorCandidate,
    ) -> Result<bool, SyncEngineError> {
        let encoded = candidate.canonical_bytes()?;
        self.fetch_finality_plan_pages(&encoded)?;
        let store = self.store_id()?;
        let (checkpoint, recovery) = self
            .vault
            .finality_plan_replacement_evidence(candidate, Some(store))?;
        if recovery {
            crate::sync::gc::observe_recovery_reclamation_objects(self.vault, &self.store, store)?;
        }
        if checkpoint {
            self.cache_replaced_checkpoints()?;
            crate::sync::gc::cache_reclamation_checkpoint(self.vault, &self.store, candidate)?;
            // The plan pages a plan deletes are known once the replaced checkpoint is.
            self.fetch_finality_plan_pages(&encoded)?;
        }
        // Page-list branches name further pages only once they are
        // cached, so fetch until a pass finds nothing missing.
        loop {
            let pages = match self.vault.finality_retention_page_names(&encoded) {
                Ok(pages) => pages,
                Err(cipherfs::core::Error::NotFound(_)) => return Ok(false),
                Err(error) => return Err(error.into()),
            };
            let mut fetched = false;
            for page in pages {
                if self.vault.finality_retention_page(page)?.is_none() {
                    match self.store.get(&page)? {
                        Fetch::Found(bytes) => {
                            self.vault.cache_finality_retention_page(page, &bytes)?;
                            fetched = true;
                        }
                        Fetch::NotArrived => return Ok(false),
                    }
                }
            }
            if !fetched {
                break;
            }
        }
        let name = candidate.checkpoint;
        let existing = self.vault.checkpoint_import_progress(name);
        if existing.as_ref().is_ok_and(|progress| progress.verified) {
            return Ok(false);
        }
        let bytes = match self.vault.checkpoint_manifest_candidate(name)? {
            Some(bytes) => bytes,
            None => match self.store.get(&name)? {
                Fetch::Found(bytes) if name.matches_payload(&bytes) => bytes,
                Fetch::Found(_) => {
                    return Err(cipherfs::core::Error::Corrupted(
                        "Finality checkpoint object differs from its name".into(),
                    )
                    .into());
                }
                Fetch::NotArrived => return Ok(false),
            },
        };
        let mut progress = match existing {
            Ok(progress) => progress,
            Err(cipherfs::core::Error::NotFound(_)) => {
                self.vault
                    .start_checkpoint_import(name, &bytes, Default::default())?
            }
            Err(error) => return Err(error.into()),
        };
        let initial_revision = progress.revision;
        let mut steps = 0;
        let started = std::time::Instant::now();
        for _ in 0..STEPS_PER_ROUND_MAX_COUNT {
            if progress.verified {
                break;
            }
            steps += 1;
            let revision = progress.revision;
            progress = self.vault.checkpoint_import_step(
                name,
                &mut |object| {
                    self.store
                        .get(object)
                        .map(|result| match result {
                            Fetch::Found(bytes) => Some(bytes),
                            Fetch::NotArrived => None,
                        })
                        .map_err(|error| cipherfs::core::Error::Other(error.to_string()))
                },
                &mut |device, seq| {
                    self.checkpoint_original(device, seq, None)
                        .map_err(|error| cipherfs::core::Error::Other(error.to_string()))
                },
            )?;
            if progress.revision == revision {
                break;
            }
        }
        tracing::debug!(target: "cipherfs_measurement", checkpoint = %name, steps, initial_revision, elapsed_ms = started.elapsed().as_millis(), progress = ?progress, "checkpoint import round");
        Ok(progress.revision != initial_revision)
    }

    /// Independently verify the local publication before proposing finality.
    pub(in crate::sync) fn auto_verify_finality_checkpoint(&self) -> Result<(), SyncEngineError> {
        if !self.vault.finality_proposal_due_with_profile(
            self.store.options.checkpoint_min_new_segments_count,
            self.store.options.finality_application_profile_enabled,
        )? {
            return Ok(());
        }
        let Some(publication) = self.vault.latest_checkpoint_publication()? else {
            return Ok(());
        };
        let manifest = match self.vault.prepared_checkpoint_manifest(publication) {
            Ok(manifest) => manifest,
            Err(cipherfs::core::Error::NotFound(_)) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let name = manifest.name();
        let mut progress = match self.vault.checkpoint_import_progress(name) {
            Ok(progress) => progress,
            Err(cipherfs::core::Error::NotFound(_)) => {
                self.vault
                    .start_checkpoint_import(name, manifest.bytes(), Default::default())?
            }
            Err(error) => return Err(error.into()),
        };
        let initial_revision = progress.revision;
        let mut steps = 0;
        let started = std::time::Instant::now();
        for _ in 0..STEPS_PER_ROUND_MAX_COUNT {
            if progress.verified {
                break;
            }
            steps += 1;
            let revision = progress.revision;
            progress = self.vault.checkpoint_import_step(
                name,
                &mut |object| match self.vault.prepared_checkpoint_data(publication, *object) {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(cipherfs::core::Error::NotFound(_)) => self
                        .store
                        .get(object)
                        .map(|result| match result {
                            Fetch::Found(bytes) => Some(bytes),
                            Fetch::NotArrived => None,
                        })
                        .map_err(|error| cipherfs::core::Error::Other(error.to_string())),
                    Err(error) => Err(error),
                },
                &mut |device, seq| {
                    self.checkpoint_original(device, seq, None)
                        .map_err(|error| cipherfs::core::Error::Other(error.to_string()))
                },
            )?;
            if progress.revision == revision {
                break;
            }
        }
        tracing::debug!(target: "cipherfs_measurement", checkpoint = %name, steps, initial_revision, elapsed_ms = started.elapsed().as_millis(), progress = ?progress, "checkpoint import round");
        Ok(())
    }

    /// Advance at most one publication by a bounded amount. Failures never fail the
    /// ordinary round: the durable journals resume on a later one.
    pub(in crate::sync) fn auto_publish_checkpoint(&self, store: StoreId, report: &mut SyncReport) {
        let started = std::time::Instant::now();
        match self.auto_publish_checkpoint_body(store) {
            Ok(published) => {
                report.checkpoint_published = published;
                if published {
                    tracing::debug!(target: "cipherfs_measurement", elapsed_ms = started.elapsed().as_millis(), "checkpoint publication complete");
                    self.auto_prune_checkpoints(store);
                }
            }
            Err(error) => tracing::warn!(
                error_code = "checkpoint_auto_publication_failed",
                error = %error,
                "Automatic checkpoint publication will retry on a later round"
            ),
        }
    }

    fn auto_prune_checkpoints(&self, store_id: StoreId) {
        let refused = self.backlog(&store_id, |backlog| backlog.checkpoint_cleanup_refused);
        if !matches!(refused, Ok(false)) {
            return;
        }
        let mut deletion_refused = false;
        let result = self
            .vault
            .device_id()
            .map_err(SyncEngineError::from)
            .and_then(|publisher| {
                crate::sync::checkpoint_prune::prune_checkpoints_for_publisher(
                    &self.store,
                    self.vault,
                    true,
                    std::time::Duration::from_millis(self.store.options.checkpoint_prune_grace_ms),
                    publisher,
                    &mut deletion_refused,
                )
                .map_err(SyncEngineError::from)
            });
        if let Err(error) = result {
            if deletion_refused {
                tracing::info!(error_code = "checkpoint_deletion_refused", error = %error,
                    "The store refused automatic checkpoint cleanup; later cleanup is disabled for this owner");
                let _ = self.backlog(&store_id, |backlog| {
                    backlog.checkpoint_cleanup_refused = true;
                });
            } else {
                tracing::warn!(error_code = "checkpoint_cleanup_failed", error = %error,
                    "Automatic checkpoint cleanup will retry on a later publication");
            }
        }
    }

    fn auto_publish_checkpoint_body(&self, store: StoreId) -> Result<bool, SyncEngineError> {
        let options = self.store.options;
        if !options.checkpoint_publication_enabled
            || !self.store.carries_content()
            || self.vault.role()? != cipherfs::core::Role::Full
        {
            return Ok(false);
        }
        let reservation = match self.vault.latest_checkpoint_publication()? {
            Some(latest) if self.is_abandoned(latest)? => {
                self.next_publication_if_due(Some(latest))?
            }
            Some(latest) if self.vault.prepared_checkpoint_manifest(latest).is_err() => {
                Some(latest)
            }
            Some(latest) => {
                if self.vault.start_checkpoint_export(latest, store)?.complete {
                    self.next_publication_if_due(Some(latest))?
                } else {
                    Some(latest)
                }
            }
            None => self.next_publication_if_due(None)?,
        };
        let Some(reservation) = reservation else {
            return Ok(false);
        };
        if self
            .vault
            .prepared_checkpoint_manifest(reservation)
            .is_err()
        {
            if let Err(error) = self.build_checkpoint(reservation) {
                // A reservation made under an earlier key epoch can never be built.
                return Err(error);
            }
            if self
                .vault
                .prepared_checkpoint_manifest(reservation)
                .is_err()
            {
                return Ok(false);
            }
        }
        for _ in 0..STEPS_PER_ROUND_MAX_COUNT {
            let step = self.publish_checkpoint_step(reservation)?;
            if step.progress.complete {
                return Ok(true);
            }
            if step.waiting_for_confirmation || step.waiting_for_previous.is_some() {
                break;
            }
        }
        Ok(false)
    }

    /// An unfinished build made under an older key epoch cannot continue.
    fn is_abandoned(
        &self,
        latest: CheckpointPublicationReservation,
    ) -> Result<bool, SyncEngineError> {
        Ok(latest.key_epoch() != self.vault.current_epoch()?
            && self.vault.prepared_checkpoint_manifest(latest).is_err())
    }

    /// Reserve a new publication once enough new segments and time have accumulated.
    fn next_publication_if_due(
        &self,
        latest: Option<CheckpointPublicationReservation>,
    ) -> Result<Option<CheckpointPublicationReservation>, SyncEngineError> {
        let options = self.store.options;
        let (covered_frontier, last_time_epoch_ms) = match latest {
            Some(latest) => (
                self.vault.checkpoint_publication_covered_frontier(latest)?,
                latest.creation_time_epoch_ms(),
            ),
            None => (Vec::new(), 0),
        };
        let finality_due = if covered_frontier.is_empty()
            || latest
                .map(|p| self.vault.checkpoint_publication_needs_rebase(p))
                .transpose()?
                .unwrap_or(false)
        {
            self.vault.finality_proposal_due_with_profile(
                options.checkpoint_min_new_segments_count,
                options.finality_application_profile_enabled,
            )?
        } else {
            self.vault.finality_membership_change_after_with_profile(
                &covered_frontier,
                options.finality_application_profile_enabled,
            )? || self.vault.finality_checkpoint_change_after_with_profile(
                &covered_frontier,
                options.checkpoint_min_new_segments_count,
                options.finality_application_profile_enabled,
            )? || self.vault.finality_plan_change_after_with_profile(
                &covered_frontier,
                options.finality_application_profile_enabled,
            )?
        };
        let covered = covered_frontier
            .iter()
            .map(|tip| (tip.device, tip.seq))
            .collect::<BTreeMap<_, _>>();
        let new_segments_count: u64 = self
            .vault
            .local_frontier()?
            .iter()
            .map(|tip| {
                tip.seq
                    .saturating_sub(covered.get(&tip.device).copied().unwrap_or(0))
            })
            .sum();
        let now_epoch_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as u64);
        if !finality_due
            && (new_segments_count < options.checkpoint_min_new_segments_count
                || now_epoch_ms.saturating_sub(last_time_epoch_ms)
                    < options.checkpoint_min_interval_ms)
        {
            return Ok(None);
        }
        if !finality_due
            && !covered_frontier.is_empty()
            && self.vault.waiting_for_checkpoint_votes(&covered_frontier)?
        {
            return Ok(None);
        }
        Ok(Some(self.vault.reserve_checkpoint_publication()?))
    }

    /// Consume the captured inputs, build the shards and durably sign the manifest.
    fn build_checkpoint(
        &self,
        reservation: CheckpointPublicationReservation,
    ) -> Result<(), SyncEngineError> {
        let mut session = match self.vault.resume_checkpoint_input_build(reservation) {
            Ok(session) => session,
            Err(cipherfs::core::Error::NotFound(_)) => self.vault.start_checkpoint_input_build(
                reservation,
                CheckpointInputBuildOptions {
                    generation_span_ms: self.store.options.checkpoint_generation_span_ms,
                    ..Default::default()
                },
            )?,
            Err(error) => return Err(error.into()),
        };
        for _ in 0..STEPS_PER_ROUND_MAX_COUNT {
            if session.step()?.complete {
                break;
            }
        }
        if !session.progress()?.complete {
            return Ok(());
        }
        for _ in 0..STEPS_PER_ROUND_MAX_COUNT {
            if session
                .build_shards_step(ShardLimits::default(), CatalogueLimits::default())?
                .root
                .is_some()
            {
                session.prepare_manifest(ManifestLimits::default())?;
                break;
            }
        }
        Ok(())
    }
}
