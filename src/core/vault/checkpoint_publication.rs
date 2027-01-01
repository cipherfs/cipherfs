//! Native independent checkpoint sequence reservations and encrypted retry spool.

use super::*;
use crate::core::index::checkpoint::{SHARD_MAX_BYTES, ShardLimits};
use crate::core::index::checkpoint_catalogue::{
    CatalogueLimits, CatalogueReference, ShardReference,
};
use crate::core::owner::private::PrivateDirectory;
use crate::core::wire::metadata_generated as pb;
use prost::Message;
use std::io::{Read, Write};

const COUNTER_PREFIX: &[u8] = b"checkpoint-publication-counter/v1/";
const RESERVATION_PREFIX: &[u8] = b"checkpoint-publication/v1/";
const PREPARED_PREFIX: &[u8] = b"checkpoint-data-ready/v1/";

mod approval;
pub(in crate::core::vault) mod bootstrap;
pub(in crate::core::vault) mod finality;
pub(in crate::core::vault) use finality::SIGNING_CLOCK_TOLERANCE_MS;
pub use finality::SurvivorCheck;
pub(in crate::core) mod finality_plans;
pub(in crate::core::vault) mod importer;
pub use importer::{
    CheckpointActivationPhase, CheckpointActivationProgress, CheckpointImportInputPage,
    CheckpointImportOptions, CheckpointImportPhase, CheckpointImportProgress,
    CheckpointMaintenanceProgress, CheckpointShadowAbort, CheckpointShadowOptions,
    CheckpointShadowPhase, CheckpointShadowProgress,
};
pub(in crate::core::vault) use importer::{
    active_contribution, active_source, active_version, verify_active_sources,
};
mod attestation;
pub use approval::VerifiedCheckpointApproval;
mod build;
pub use attestation::CheckpointAttestationProgress;
pub use build::CheckpointCatalogueBuildProgress;
mod discovery;
mod store_bootstrap;
pub use discovery::{
    CheckpointCandidateOutcome, CheckpointDiscoveryOptions, CheckpointDiscoveryProgress,
    CheckpointDiscoveryRequest,
};
mod export;
pub use export::{CheckpointExportDelivery, CheckpointExportNext, CheckpointExportProgress};
mod manifest;
pub use manifest::PreparedCheckpointManifest;
mod sources;
mod spool_reclamation;
pub use sources::{CheckpointContributions, CheckpointSource, CheckpointSourceCut};
pub(super) mod inputs;
pub use inputs::{
    CheckpointInputBuildOptions, CheckpointInputBuildProgress, CheckpointInputBuildSession,
    CheckpointInputPartition, CheckpointShardBuildProgress,
};

/// Durable allocation for building physical checkpoint objects. It is not an
/// admitted checkpoint, source cut, author approval or finality capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointPublicationReservation {
    vault: VaultId,
    publisher: DeviceId,
    sequence: u64,
    epoch: KeyEpoch,
    creation_time_epoch_ms: u64,
}
impl CheckpointPublicationReservation {
    /// Device-local independent checkpoint sequence.
    pub fn sequence(self) -> u64 {
        self.sequence
    }
    /// Publisher which owns this reservation.
    pub fn publisher(self) -> DeviceId {
        self.publisher
    }
    /// Captured index epoch for new build objects. Reused objects keep theirs.
    pub fn key_epoch(self) -> KeyEpoch {
        self.epoch
    }
    /// Captured local build creation time, Unix epoch milliseconds.
    pub fn creation_time_epoch_ms(self) -> u64 {
        self.creation_time_epoch_ms
    }
    fn key(self) -> Vec<u8> {
        [
            RESERVATION_PREFIX,
            self.publisher.0.as_slice(),
            &self.sequence.to_be_bytes(),
        ]
        .concat()
    }
    fn prepared_key(self, object: ObjectName) -> Result<Vec<u8>> {
        let ObjectName::CheckpointData { hash, len } = object else {
            return Err(Error::InvalidConfig(
                "Expected checkpoint data object".into(),
            ));
        };
        Ok([
            PREPARED_PREFIX,
            self.publisher.0.as_slice(),
            &self.sequence.to_be_bytes(),
            &hash,
            &len.to_be_bytes(),
        ]
        .concat())
    }
}
impl WireValue for CheckpointPublicationReservation {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.sequence == 0 {
            return Err(Error::Corrupted(
                "Checkpoint reservation sequence is zero".into(),
            ));
        }
        Ok(pb::LocalCheckpointPublication {
            vault_id: self.vault.0.to_vec(),
            publisher: self.publisher.0.to_vec(),
            publication_sequence: self.sequence,
            key_epoch: self.epoch.0.to_vec(),
            created_epoch_ms: self.creation_time_epoch_ms,
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 256 {
            return Err(Error::Corrupted(
                "Checkpoint reservation exceeds its bound".into(),
            ));
        }
        let value: pb::LocalCheckpointPublication = crate::core::wire::decode_message(bytes)?;
        let result = Self {
            vault: VaultId(crate::core::helpers::try_bytes_into(&value.vault_id)?),
            publisher: DeviceId(crate::core::helpers::try_bytes_into(&value.publisher)?),
            sequence: value.publication_sequence,
            epoch: KeyEpoch(crate::core::helpers::try_bytes_into(&value.key_epoch)?),
            creation_time_epoch_ms: value.created_epoch_ms,
        };
        if result.encode_wire()? != bytes {
            return Err(Error::Corrupted(
                "Noncanonical checkpoint reservation".into(),
            ));
        }
        Ok(result)
    }
}

struct Counter(u64);
impl WireValue for Counter {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(pb::LocalCounter {
            last_allocated: self.0,
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 16 {
            return Err(Error::Corrupted(
                "Checkpoint counter exceeds its bound".into(),
            ));
        }
        let value: pb::LocalCounter = crate::core::wire::decode_message(bytes)?;
        let result = Self(value.last_allocated);
        if result.0 == 0 || result.encode_wire()? != bytes {
            return Err(Error::Corrupted("Invalid checkpoint counter".into()));
        }
        Ok(result)
    }
}

/// Exact context for verifying an encrypted object before durable preparation.
/// The base anchor is a source claim checked by later admission.
#[derive(Clone, Debug)]
pub enum CheckpointDataPreparation {
    /// A shard with complete immutable input bounds and commitment state.
    Shard {
        /// Exact base anchor claimed by the build.
        base_anchor: [u8; 32],
        /// Complete immutable shard reference.
        reference: Box<ShardReference>,
        /// Captured local shard resource budget.
        limits: ShardLimits,
    },
    /// A recursive directory page, with descendants verified by a separate job.
    Catalogue {
        /// Exact immutable directory reference.
        reference: CatalogueReference,
        /// Captured local directory resource budget.
        limits: CatalogueLimits,
    },
}
impl CheckpointDataPreparation {
    fn row(&self) -> Result<PreparedObject> {
        Ok(PreparedObject(match self {
            Self::Shard {
                base_anchor,
                reference,
                ..
            } => pb::LocalCheckpointPreparedObject {
                kind: 1,
                reference: reference.canonical_bytes()?,
                base_anchor: Some(base_anchor.to_vec()),
            },
            Self::Catalogue { reference, .. } => pb::LocalCheckpointPreparedObject {
                kind: 2,
                reference: reference.canonical_bytes()?,
                base_anchor: None,
            },
        }))
    }
    fn verify(
        &self,
        vault: VaultId,
        _genesis: [u8; 32],
        keys: &(impl crate::core::index::checkpoint::IndexKeyring + ?Sized),
        bytes: &[u8],
    ) -> Result<()> {
        match self {
            Self::Shard {
                reference, limits, ..
            } => reference
                .verify_shard(vault, keys, bytes, *limits)
                .map(|_| ()),
            Self::Catalogue { reference, limits } => {
                reference.verify_page(vault, keys, bytes, *limits)
            }
        }
    }
}

struct PreparedObject(pb::LocalCheckpointPreparedObject);
impl PreparedObject {
    fn preparation(&self) -> Result<CheckpointDataPreparation> {
        self.object()?;
        match self.0.kind {
            1 => Ok(CheckpointDataPreparation::Shard {
                base_anchor: crate::core::helpers::try_bytes_into(crate::core::wire::required(
                    self.0.base_anchor.as_deref(),
                    "prepared shard contribution domain",
                )?)?,
                reference: Box::new(ShardReference::from_canonical_bytes(&self.0.reference)?),
                limits: ShardLimits::default(),
            }),
            2 => Ok(CheckpointDataPreparation::Catalogue {
                reference: CatalogueReference::from_canonical_bytes(&self.0.reference)?,
                limits: CatalogueLimits {
                    page_max_bytes: SHARD_MAX_BYTES,
                    fanout_max_count:
                        crate::core::index::checkpoint_catalogue::CATALOGUE_FANOUT_MAX_COUNT,
                    depth_max_count:
                        crate::core::index::checkpoint_catalogue::CATALOGUE_DEPTH_MAX_COUNT,
                },
            }),
            _ => Err(Error::Corrupted(
                "Checkpoint preparation kind differs".into(),
            )),
        }
    }
    fn object(&self) -> Result<ObjectName> {
        match self.0.kind {
            1 if self.0.base_anchor.as_ref().is_some_and(|v| v.len() == 32) => {
                Ok(ShardReference::from_canonical_bytes(&self.0.reference)?.name())
            }
            2 if self.0.base_anchor.is_none() => {
                Ok(CatalogueReference::from_canonical_bytes(&self.0.reference)?.name())
            }
            _ => Err(Error::Corrupted(
                "Checkpoint preparation kind or domain differs".into(),
            )),
        }
    }
}

fn publication_for_row(
    inner: &VaultInner,
    tx: &impl TxRead,
    row_key: &[u8],
    prefix: &[u8],
    suffix_bytes: usize,
) -> Result<CheckpointPublicationReservation> {
    if !row_key.starts_with(prefix) || row_key.len() != prefix.len() + 40 + suffix_bytes {
        return Err(Error::Corrupted(
            "Checkpoint work row key has an invalid shape".into(),
        ));
    }
    let identity = &row_key[prefix.len()..prefix.len() + 40];
    let key = [RESERVATION_PREFIX, identity].concat();
    let publication = tx
        .get_sealed::<CheckpointPublicationReservation>(Table::Settings, &key)?
        .ok_or_else(|| Error::Corrupted("Checkpoint work reservation is missing".into()))?;
    if publication.vault != inner.vault_id
        || publication.publisher != inner.device_id
        || publication.key() != key
    {
        return Err(Error::Corrupted(
            "Checkpoint work reservation identity differs".into(),
        ));
    }
    Ok(publication)
}

pub(super) fn check(
    inner: &VaultInner,
    tx: &impl TxRead,
    path: &std::path::Path,
    verify_data: bool,
) -> Result<()> {
    finality::check(inner, tx)?;
    importer::check(inner, tx, path, verify_data)?;
    if verify_data {
        sources::check_complete_pool(inner, tx)?;
    }
    let counter_key = [COUNTER_PREFIX, inner.device_id.0.as_slice()].concat();
    let high_water = tx
        .get_sealed::<Counter>(Table::Settings, &counter_key)?
        .map_or(0, |counter| counter.0);
    tx.visit_raw(
        Table::Settings,
        RESERVATION_PREFIX,
        Some(&crate::core::helpers::prefix_end(RESERVATION_PREFIX)),
        |key, sealed| {
            let row: CheckpointPublicationReservation =
                tx.open_sealed(Table::Settings, key, sealed)?;
            if row.key() != key
                || row.vault != inner.vault_id
                || row.publisher != inner.device_id
                || row.sequence > high_water
            {
                return Err(Error::Corrupted(
                    "Checkpoint allocation differs from its sealed counter or identity".into(),
                ));
            }
            Ok(())
        },
    )?;
    tx.visit_raw(
        Table::Settings,
        PREPARED_PREFIX,
        Some(&crate::core::helpers::prefix_end(PREPARED_PREFIX)),
        |key, sealed| {
            let row: PreparedObject = tx.open_sealed(Table::Settings, key, sealed)?;
            let publication = publication_for_row(inner, tx, key, PREPARED_PREFIX, 40)?;
            let object = row.object()?;
            if publication.prepared_key(object)? != key {
                return Err(Error::Corrupted(
                    "Checkpoint prepared key differs from its object".into(),
                ));
            }
            let file = spool(path, publication, false).and_then(|directory| {
                let (name, length) = spool_name(object)?;
                if directory.open_file(&name, false)?.metadata()?.len() != length {
                    return Err(Error::Corrupted(
                        "Checkpoint spool length differs from its preparation".into(),
                    ));
                }
                Ok(directory)
            });
            let bytes = match file {
                Ok(directory) if verify_data => read_file(&directory, object)?,
                Ok(_) => return Ok(()),
                Err(error) if spool_reclamation::missing(&error) => {
                    spool_reclamation::read_prepared(inner, tx, path, publication, &row, object)?
                }
                Err(error) => return Err(error),
            };
            let preparation = row.preparation()?;
            let epoch = crate::core::format::page_frame::peek_header(&bytes)?.key_epoch;
            inner.index_keys.get(&epoch).ok_or_else(|| {
                Error::Corrupted("Checkpoint prepared epoch is unavailable".into())
            })?;
            preparation.verify(
                inner.vault_id,
                inner.trust_anchor.genesis_hash,
                &inner.index_keys,
                &bytes,
            )?;
            Ok(())
        },
    )?;
    build::check(inner, tx, path)?;
    sources::check(inner, tx)?;
    inputs::check(inner, tx, path, verify_data)?;
    manifest::check(inner, tx, path)?;
    export::check(inner, tx, path)?;
    discovery::check(inner, tx)?;
    attestation::check(inner, tx)?;
    approval::check(inner, tx)
}
impl WireValue for PreparedObject {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.object()?;
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len()
            > crate::core::index::checkpoint_catalogue::CATALOGUE_REFERENCE_MAX_BYTES + 128
        {
            return Err(Error::Corrupted(
                "Checkpoint preparation exceeds its bound".into(),
            ));
        }
        let result = Self(crate::core::wire::decode_message(bytes)?);
        if result.encode_wire()? != bytes {
            return Err(Error::Corrupted(
                "Noncanonical checkpoint preparation".into(),
            ));
        }
        Ok(result)
    }
}

fn require_publisher(inner: &VaultInner) -> Result<()> {
    if inner
        .membership
        .get(&inner.device_id)
        .is_none_or(|member| member.role != Role::Full)
        || inner
            .membership
            .accepted_through(&inner.device_id)
            .is_some()
    {
        return Err(Error::PermissionDenied(
            "Checkpoint publication requires an active Full member".into(),
        ));
    }
    Ok(())
}
fn reservation(inner: &VaultInner, sequence: u64) -> Result<CheckpointPublicationReservation> {
    let key = [
        RESERVATION_PREFIX,
        inner.device_id.0.as_slice(),
        &sequence.to_be_bytes(),
    ]
    .concat();
    let result = inner
        .db
        .read()?
        .get_sealed::<CheckpointPublicationReservation>(Table::Settings, &key)?
        .ok_or_else(|| Error::not_found("Checkpoint publication reservation is unavailable"))?;
    if result.vault != inner.vault_id
        || result.publisher != inner.device_id
        || result.sequence != sequence
    {
        return Err(Error::Corrupted(
            "Checkpoint reservation identity differs".into(),
        ));
    }
    Ok(result)
}
fn check_reservation(inner: &VaultInner, expected: CheckpointPublicationReservation) -> Result<()> {
    if reservation(inner, expected.sequence)? != expected {
        return Err(Error::Corrupted(
            "Checkpoint build reservation differs".into(),
        ));
    }
    Ok(())
}
fn spool(
    path: &std::path::Path,
    publication: CheckpointPublicationReservation,
    create: bool,
) -> Result<PrivateDirectory> {
    let root = PrivateDirectory::vault(path)?;
    let parent = root.child("checkpoint-publications", create)?;
    if create {
        root.sync()?;
    }
    let directory = parent.child(
        &format!(
            "{}-{:016x}",
            hex::encode(publication.publisher.0),
            publication.sequence
        ),
        create,
    )?;
    if create {
        parent.sync()?;
    }
    Ok(directory)
}
fn spool_name(object: ObjectName) -> Result<(String, u64)> {
    let ObjectName::CheckpointData { hash, len } = object else {
        return Err(Error::InvalidConfig(
            "Expected checkpoint data object".into(),
        ));
    };
    if len == 0 || len > SHARD_MAX_BYTES as u64 {
        return Err(Error::Corrupted(
            "Checkpoint prepared length is out of range".into(),
        ));
    }
    Ok((format!("{}-{len:016x}.k", hex::encode(hash)), len))
}
fn read_file(directory: &PrivateDirectory, object: ObjectName) -> Result<Vec<u8>> {
    let (name, length_bytes) = spool_name(object)?;
    let mut file = directory.open_file(&name, false)?;
    if file.metadata()?.len() != length_bytes {
        return Err(Error::Corrupted("Checkpoint spool length differs".into()));
    }
    let mut bytes = Vec::new();
    (&mut file).take(length_bytes + 1).read_to_end(&mut bytes)?;
    if !object.matches_payload(&bytes) {
        return Err(Error::Corrupted("Checkpoint spool bytes differ".into()));
    }
    Ok(bytes)
}

fn prepare_data(
    inner: &VaultInner,
    path: &std::path::Path,
    publication: CheckpointPublicationReservation,
    preparation: &CheckpointDataPreparation,
    bytes: &[u8],
) -> Result<ObjectName> {
    require_publisher(inner)?;
    check_reservation(inner, publication)?;
    let epoch = crate::core::format::page_frame::peek_header(bytes)?.key_epoch;
    inner
        .index_keys
        .get(&epoch)
        .ok_or_else(|| Error::not_found("Checkpoint object epoch is unavailable"))?;
    preparation.verify(
        inner.vault_id,
        inner.trust_anchor.genesis_hash,
        &inner.index_keys,
        bytes,
    )?;
    let row = preparation.row()?;
    let object = row.object()?;
    let row_key = publication.prepared_key(object)?;
    let existing = inner
        .db
        .read()?
        .get_sealed::<PreparedObject>(Table::Settings, &row_key)?;
    if existing.as_ref().is_some_and(|old| old.0 != row.0) {
        return Err(Error::Corrupted(
            "Checkpoint object preparation context differs".into(),
        ));
    }
    let directory = spool(path, publication, true)?;
    match read_file(&directory, object) {
        Ok(_) => {
            if existing.is_none() {
                // A process may have stopped after rename but before its
                // directory fsync or ready-row commit. Re-establish durability.
                let (name, _) = spool_name(object)?;
                directory.open_file(&name, false)?.sync_all()?;
                directory.sync()?;
            }
        }
        Err(Error::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound && existing.is_none() =>
        {
            let (name, _) = spool_name(object)?;
            let mut nonce = [0; 16];
            crate::core::crypto::fill_random(&mut nonce)?;
            let temporary = format!("{name}-{}.tmp", hex::encode(nonce));
            let mut file = directory.create_file(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            directory.replace(&temporary, &name)?;
            directory.sync()?;
        }
        Err(error) if spool_reclamation::missing(&error) && existing.is_some() => {
            let rebuilt = spool_reclamation::read_prepared(
                inner,
                &inner.db.read()?,
                path,
                publication,
                &row,
                object,
            )?;
            if bytes != rebuilt {
                return Err(Error::Corrupted(format!(
                    "Checkpoint spool retry differs for {object}"
                )));
            }
        }
        Err(error) => return Err(error),
    }
    if existing.is_none() {
        let tx = inner.db.write()?;
        tx.put_sealed(Table::Settings, &row_key, &row)?;
        tx.commit()?;
    }
    Ok(object)
}

impl Vault {
    pub(super) fn resume_checkpoint_input_build_retirement(&self) -> Result<()> {
        let mut inner = self.lock_inner()?;
        spool_reclamation::resume(&inner, &self.path)?;
        inputs::reclaim_retired(&mut inner, &self.path)
    }
}

impl Vault {
    /// Commit an independent build sequence before producing any ciphertext.
    /// Abandoned or interrupted reservations consume their sequence permanently.
    pub fn reserve_checkpoint_publication(&self) -> Result<CheckpointPublicationReservation> {
        let inner = self.lock_inner()?;
        require_publisher(&inner)?;
        let tx = inner.db.write()?;
        let counter_key = [COUNTER_PREFIX, inner.device_id.0.as_slice()].concat();
        let previous = tx
            .get_sealed::<Counter>(Table::Settings, &counter_key)?
            .map_or(0, |v| v.0);
        let sequence = previous
            .checked_add(1)
            .ok_or_else(|| Error::Corrupted("Checkpoint publication sequence overflow".into()))?;
        let result = CheckpointPublicationReservation {
            vault: inner.vault_id,
            publisher: inner.device_id,
            sequence,
            epoch: inner.current_epoch,
            creation_time_epoch_ms: inner.clock.now_ms(),
        };
        if tx
            .get_sealed::<CheckpointPublicationReservation>(Table::Settings, &result.key())?
            .is_some()
        {
            return Err(Error::Corrupted(
                "Checkpoint publication sequence was already allocated".into(),
            ));
        }
        tx.put_sealed(Table::Settings, &counter_key, &Counter(sequence))?;
        tx.put_sealed(Table::Settings, &result.key(), &result)?;
        tx.commit()?;
        Ok(result)
    }
    /// The newest publication reservation this device made, complete or not.
    pub fn latest_checkpoint_publication(
        &self,
    ) -> Result<Option<CheckpointPublicationReservation>> {
        let inner = self.lock_inner()?;
        let counter_key = [COUNTER_PREFIX, inner.device_id.0.as_slice()].concat();
        let Some(Counter(sequence)) = inner
            .db
            .read()?
            .get_sealed::<Counter>(Table::Settings, &counter_key)?
        else {
            return Ok(None);
        };
        reservation(&inner, sequence).map(Some)
    }
    /// Restore a committed build reservation owned by this device.
    pub fn checkpoint_publication_reservation(
        &self,
        sequence: u64,
    ) -> Result<CheckpointPublicationReservation> {
        let inner = self.lock_inner()?;
        reservation(&inner, sequence)
    }
    /// Authenticate and freeze encrypted physical bytes before recording them as
    /// prepared. Exact-name retries reuse the durable file after process exit.
    /// This prepares storage only; no checkpoint or anchor is signed or admitted.
    pub fn prepare_checkpoint_data(
        &self,
        publication: CheckpointPublicationReservation,
        preparation: &CheckpointDataPreparation,
        bytes: &[u8],
    ) -> Result<ObjectName> {
        let inner = self.lock_inner()?;
        prepare_data(&inner, &self.path, publication, preparation, bytes)
    }
    /// Point-read exact encrypted retry bytes from an acknowledged local
    /// preparation, reconstructing a reclaimed shard from its authenticated inputs.
    pub fn prepared_checkpoint_data(
        &self,
        publication: CheckpointPublicationReservation,
        object: ObjectName,
    ) -> Result<Vec<u8>> {
        let inner = self.lock_inner()?;
        check_reservation(&inner, publication)?;
        let row = inner
            .db
            .read()?
            .get_sealed::<PreparedObject>(Table::Settings, &publication.prepared_key(object)?)?;
        let Some(row) = row else {
            let prepared = manifest::read_ready(&inner, &self.path, publication)?;
            let key = inner
                .index_keys
                .get(&publication.epoch)
                .ok_or_else(|| Error::not_found("Checkpoint manifest key is unavailable"))?;
            let claim = crate::core::index::checkpoint_manifest::open_manifest(
                prepared.bytes(),
                key,
                Default::default(),
            )?
            .manifest;
            if manifest::local_archives(&inner, &self.path, &claim, false)?.contains(&object) {
                return bootstrap::read(&self.path, object)?.ok_or_else(|| {
                    Error::Corrupted("Prepared checkpoint archive page is missing".into())
                });
            }
            return Err(Error::not_found(
                "Checkpoint data preparation is unavailable",
            ));
        };
        if row.object()? != object {
            return Err(Error::Corrupted(
                "Checkpoint prepared object identity differs".into(),
            ));
        }
        spool_reclamation::read_prepared(
            &inner,
            &inner.db.read()?,
            &self.path,
            publication,
            &row,
            object,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::checkpoint::{ContributionKind, seal_shard};
    use crate::core::index::checkpoint_catalogue::{
        CatalogueBuilder, CatalogueLimits, CatalogueWalker,
    };

    #[test]
    fn checkpoint_publication_streams_real_version_shards_into_resumable_native_deliveries()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let vault = Vault::create(directory.path(), "pw")?;
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 0;
        vault.set_write_options(options)?;
        let own = vault.device_id()?;
        let mut contributions = Vec::new();
        for number in 0..7 {
            vault.write_file(
                &format!("file-{number}"),
                format!("original-{number}").as_bytes(),
            )?;
            let source = vault
                .local_frontier()?
                .into_iter()
                .find(|r| r.device == own)
                .unwrap();
            contributions.push(vault.checkpoint_version_contribution(source, 0)?);
        }
        let frontier = vault.local_frontier()?;
        let publication = vault.reserve_checkpoint_publication()?;
        let (vault_id, epoch, key, genesis) = {
            let inner = vault.lock_inner()?;
            (
                inner.vault_id,
                inner.current_epoch,
                Zeroizing::new(**inner.index_keys.get(&inner.current_epoch).unwrap()),
                inner.trust_anchor.genesis_hash,
            )
        };
        let limits = CatalogueLimits {
            fanout_max_count: 2,
            ..Default::default()
        };
        let mut builder = CatalogueBuilder::new(vault_id, epoch, &key, limits)?;
        let mut sink = |reference: &CatalogueReference, bytes: &[u8]| {
            vault
                .prepare_checkpoint_data(
                    publication,
                    &CheckpointDataPreparation::Catalogue {
                        reference: reference.clone(),
                        limits,
                    },
                    bytes,
                )
                .map(drop)
        };
        let mut expected = Vec::new();
        for contribution in &contributions {
            let bytes = seal_shard(
                vault_id,
                ContributionKind::Entries,
                epoch,
                &key,
                std::slice::from_ref(contribution),
                ShardLimits::default(),
            )?;
            let reference = ShardReference::from_shard(
                vault_id,
                ContributionKind::Entries,
                &key,
                &bytes,
                ShardLimits::default(),
            )?;
            vault.prepare_checkpoint_data(
                publication,
                &CheckpointDataPreparation::Shard {
                    base_anchor: genesis,
                    reference: Box::new(reference.clone()),
                    limits: ShardLimits::default(),
                },
                &bytes,
            )?;
            builder.push_with_reference(reference.clone(), &mut sink)?;
            expected.push(reference);
        }
        let root = builder.finish_with_reference(&mut sink)?;
        let job = vault.start_checkpoint_catalogue_job(
            root,
            CheckpointCatalogueJobOptions {
                catalogue: limits,
                batch_max_count: 2,
                batch_max_bytes: 32 * 1024,
            },
        )?;
        vault.close()?;
        let mut vault = Vault::open(directory.path(), "pw")?;
        let mut actual = Vec::new();
        while let Some(batch) = vault.checkpoint_catalogue_job_next(job, &mut |name| {
            Ok(Some(vault.prepared_checkpoint_data(publication, *name)?))
        })? {
            for reference in &batch.references {
                let bytes = vault.prepared_checkpoint_data(publication, reference.name())?;
                reference.verify_shard(vault_id, &key, &bytes, ShardLimits::default())?;
            }
            actual.extend(batch.references.clone());
            vault.close()?;
            vault = Vault::open(directory.path(), "pw")?;
            assert_eq!(
                vault.checkpoint_catalogue_job_next(job, &mut |_| panic!(
                    "Pending batch must be durable"
                ))?,
                Some(batch.clone())
            );
            vault.acknowledge_checkpoint_catalogue_batch(job, batch.sequence)?;
        }
        assert_eq!(actual, expected);
        assert_eq!(vault.local_frontier()?, frontier);
        for number in 0..7 {
            assert_eq!(
                vault.read_file(&format!("file-{number}"))?,
                format!("original-{number}").as_bytes()
            );
        }
        vault.fsck(false)?;
        Ok(())
    }

    #[test]
    fn checkpoint_publication_reservation_and_exact_bytes_survive_reopen() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let vault = Vault::create(directory.path(), "pw")?;
        let frontier = vault.local_frontier()?;
        let first = vault.reserve_checkpoint_publication()?;
        assert_eq!(first.sequence(), 1);
        let (vault_id, epoch, key) = {
            let inner = vault.lock_inner()?;
            (
                inner.vault_id,
                inner.current_epoch,
                Zeroizing::new(**inner.index_keys.get(&inner.current_epoch).unwrap()),
            )
        };
        assert_eq!(first.key_epoch(), epoch);
        let mut objects = BTreeMap::new();
        let builder = CatalogueBuilder::new(vault_id, epoch, &key, CatalogueLimits::default())?;
        let root = builder.finish(&mut |name, bytes: &[u8]| {
            objects.insert(name, bytes.to_vec());
            Ok(())
        })?;
        let bytes = objects.get(&root.name()).unwrap();
        let preparation = CheckpointDataPreparation::Catalogue {
            reference: root.clone(),
            limits: CatalogueLimits::default(),
        };
        let object = vault.prepare_checkpoint_data(first, &preparation, bytes)?;
        assert_eq!(object, root.name());
        assert_eq!(
            vault.prepare_checkpoint_data(first, &preparation, bytes)?,
            object
        );
        assert_eq!(vault.local_frontier()?, frontier);
        vault.close()?;
        let reopened = Vault::open(directory.path(), "pw")?;
        let restored = reopened.checkpoint_publication_reservation(1)?;
        assert_eq!(restored, first);
        assert_eq!(reopened.prepared_checkpoint_data(restored, object)?, *bytes);
        assert_eq!(
            reopened.prepare_checkpoint_data(restored, &preparation, bytes)?,
            object
        );
        let mut walker = CatalogueWalker::new(vault_id, root, CatalogueLimits::default())?;
        assert!(
            walker
                .next(
                    &mut |name| Ok(Some(reopened.prepared_checkpoint_data(restored, *name)?)),
                    &key
                )?
                .is_none()
        );
        let second = reopened.reserve_checkpoint_publication()?;
        assert_eq!(second.sequence(), 2);
        assert_eq!(reopened.local_frontier()?, frontier);
        reopened.fsck(false)?;
        Ok(())
    }
}
