//! Bounded native checkpoint publication over the existing immutable object store.
use super::*;
mod auto;
mod bootstrap;
use crate::sync::object_store::{UploadState, UploadTarget};
use cipherfs::core::vault::{
    CheckpointAttestationProgress, CheckpointExportNext, CheckpointExportProgress,
    CheckpointPublicationReservation,
};

/// One local journal step and at most one immutable transport submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointPublishReport {
    /// Exact positive per-store receipts committed by Core.
    pub progress: CheckpointExportProgress,
    /// Physical object considered for this bounded step.
    pub object: Option<ObjectName>,
    /// Put was deferred or the provider has not positively confirmed upload.
    pub waiting_for_confirmation: bool,
    /// Earlier signed publication which must complete at this same store first.
    pub waiting_for_previous: Option<ObjectName>,
}

/// Independent own-author verification; this never activates shared checkpoint state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointAttestationReport {
    /// Durable bounded original/physical verification progress.
    pub progress: CheckpointAttestationProgress,
    /// Exact locally committed ordinary signed approval, once verification completes.
    pub signed_source: Option<cipherfs::core::index::SegmentRef>,
}
impl VaultSyncEngine<'_> {
    /// Verify one bounded portion of a discovered claim and sign only after the
    /// complete own contribution set matches. Ordinary synchronization distributes
    /// the signed carrier. Other authors still require independent approvals.
    pub fn attest_checkpoint_step(
        &self,
        name: ObjectName,
    ) -> Result<CheckpointAttestationReport, SyncEngineError> {
        self.require_checkpoint_publication()?;
        let bytes = self
            .vault
            .checkpoint_manifest_candidate(name)?
            .ok_or_else(|| {
                cipherfs::core::Error::not_found("Checkpoint candidate has not been discovered")
            })?;
        self.vault.start_checkpoint_attestation(name, &bytes)?;
        let progress = self
            .vault
            .checkpoint_attestation_step(name, &mut |object| match self
                .store
                .get(object)
                .map_err(|error| cipherfs::core::Error::Other(error.to_string()))?
            {
                Fetch::Found(bytes) => Ok(Some(bytes)),
                Fetch::NotArrived => Ok(None),
            })?;
        let signed_source = if progress.verified {
            Some(self.vault.publish_checkpoint_attestation(name)?)
        } else {
            None
        };
        Ok(CheckpointAttestationReport {
            progress,
            signed_source,
        })
    }
    /// Publish one exact native checkpoint object. Core stages bytes before I/O
    /// and records confirmation afterward, preserving pending work on failure.
    pub fn publish_checkpoint_step(
        &self,
        publication: CheckpointPublicationReservation,
    ) -> Result<CheckpointPublishReport, SyncEngineError> {
        self.require_checkpoint_publication()?;
        let store = self.identify()?;
        let mut progress = self.vault.start_checkpoint_export(publication, store)?;
        match self.vault.checkpoint_export_next(publication, store)? {
            CheckpointExportNext::Complete(progress) | CheckpointExportNext::Advanced(progress) => {
                Ok(CheckpointPublishReport {
                    progress,
                    object: None,
                    waiting_for_confirmation: false,
                    waiting_for_previous: None,
                })
            }
            CheckpointExportNext::WaitingForPrevious(previous) => Ok(CheckpointPublishReport {
                progress,
                object: None,
                waiting_for_confirmation: false,
                waiting_for_previous: Some(previous),
            }),
            CheckpointExportNext::Delivery(delivery) => {
                let result = self
                    .store
                    .put(&delivery.name, &mut delivery.bytes.as_slice())?;
                let positive = result != PutResult::Deferred
                    && (!self.store.requires_upload_confirmation()
                        || self
                            .store
                            .upload_state(UploadTarget::Object(&delivery.name))?
                            == UploadState::Uploaded);
                if positive {
                    progress = self.vault.acknowledge_checkpoint_export(
                        publication,
                        store,
                        delivery.sequence,
                        delivery.name,
                    )?;
                }
                Ok(CheckpointPublishReport {
                    progress,
                    object: Some(delivery.name),
                    waiting_for_confirmation: !positive,
                    waiting_for_previous: None,
                })
            }
        }
    }

    fn require_checkpoint_publication(&self) -> Result<(), SyncEngineError> {
        self.vault.require_enrollment_anchor()?;
        self.store.options.validate()?;
        if !self.store.options.checkpoint_publication_enabled {
            return Err(ObjectStoreError::Unsupported(
                "checkpoint publication is disabled by the production profile",
            )
            .into());
        }
        Ok(())
    }
}

use cipherfs::core::vault::{
    CheckpointCandidateOutcome, CheckpointDiscoveryOptions, CheckpointDiscoveryProgress,
    CheckpointDiscoveryRequest,
};
/// One bounded discovery step. Stored candidates remain unapproved and inactive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointDiscoveryReport {
    /// Committed local page/revision/scheduling progress.
    pub progress: CheckpointDiscoveryProgress,
    /// Candidate examined or already known during this step.
    pub candidate: Option<ObjectName>,
    /// Mathematical envelope examination only, never author approval.
    pub outcome: Option<CheckpointCandidateOutcome>,
    /// Number of raw names in this step's single listing response.
    pub listed_count: usize,
    /// No transport discovery was due at the local cycle deadline.
    pub idle: bool,
}
impl VaultSyncEngine<'_> {
    /// List one bounded c/ page or examine one candidate, with remote I/O outside
    /// the Vault lock. Missing/unknown-epoch objects retry on later full cycles.
    pub fn discover_checkpoints_step(
        &self,
        options: CheckpointDiscoveryOptions,
    ) -> Result<CheckpointDiscoveryReport, SyncEngineError> {
        let store = self.identify()?;
        match self.vault.checkpoint_discovery_next(store, options)? {
            CheckpointDiscoveryRequest::Idle(progress) => Ok(CheckpointDiscoveryReport {
                progress,
                candidate: None,
                outcome: None,
                listed_count: 0,
                idle: true,
            }),
            CheckpointDiscoveryRequest::List {
                revision,
                after,
                page_max_count,
            } => {
                let page = self.store.list("c/", after.as_deref(), page_max_count)?;
                let names: Vec<_> = page.entries.into_iter().map(|v| v.name).collect();
                let progress = self.vault.stage_checkpoint_discovery_page(
                    store,
                    revision,
                    &names,
                    page.next_after.as_deref(),
                )?;
                Ok(CheckpointDiscoveryReport {
                    progress,
                    candidate: None,
                    outcome: None,
                    listed_count: names.len(),
                    idle: false,
                })
            }
            CheckpointDiscoveryRequest::Known { revision, name } => {
                let (outcome, progress) = self
                    .vault
                    .acknowledge_known_checkpoint_candidate(store, revision, name)?;
                Ok(CheckpointDiscoveryReport {
                    progress,
                    candidate: Some(name),
                    outcome: Some(outcome),
                    listed_count: 0,
                    idle: false,
                })
            }
            CheckpointDiscoveryRequest::Fetch { revision, name } => {
                let fetched = if matches!(name, ObjectName::Checkpoint { len, .. } if len > options.manifest.manifest_max_bytes as u64)
                {
                    Fetch::NotArrived
                } else {
                    self.store.get(&name)?
                };
                let bytes = match &fetched {
                    Fetch::Found(bytes) => Some(bytes.as_slice()),
                    Fetch::NotArrived => None,
                };
                let (outcome, progress) = self
                    .vault
                    .examine_checkpoint_discovery_candidate(store, revision, name, bytes)?;
                Ok(CheckpointDiscoveryReport {
                    progress,
                    candidate: Some(name),
                    outcome: Some(outcome),
                    listed_count: 0,
                    idle: false,
                })
            }
        }
    }
}
