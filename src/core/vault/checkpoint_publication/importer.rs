//! Durable checkpoint input admission before unified state materialization.

use super::*;
pub(super) mod entries;
use crate::core::index::checkpoint::{Contribution, ContributionKind};
use crate::core::index::checkpoint_catalogue::{CatalogueLimits, CatalogueWalker, ShardReference};
use crate::core::index::checkpoint_inputs::{
    AuthorCommitment, CheckpointSourceDescriptor, ClassifiedContribution,
};
use crate::core::index::checkpoint_manifest::{Manifest, OpenedManifest, checked_size_sum};
use crate::core::index::{AuthorityRef, SegmentAuthority, SegmentRef, authority};
use crate::core::storage::local_crypto::LocalCrypto;
use crate::core::wire::{generated as public, index as values, required};
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Excluded, Unbounded};

#[derive(Clone, Copy, PartialEq, Eq)]
struct AuthorityStamp {
    revision: u64,
    keys: blake3::Hash,
}

type CachedView<T> = Option<(AuthorityStamp, ObjectName, Manifest, Arc<T>)>;

/// All entries belong to one unseal generation and are bounded to one view
/// per purpose. The manifest, including its cut, must compare exactly.
#[derive(Default)]
pub(in crate::core::vault) struct AuthorityCache {
    archive: Option<(AuthorityStamp, Arc<VerifiedArchivedHead>)>,
    view: CachedView<verify::Authority>,
    execution: CachedView<crate::core::vault::devices::VerifiedAuthorityMembership>,
}

fn authority_stamp(inner: &VaultInner) -> Result<AuthorityStamp> {
    let revision = inner.db.checkpoint_authority_revision()?;
    let mut keys = blake3::Hasher::new();
    for epochs in [&inner.epoch_keys, &inner.index_keys] {
        keys.update(&(epochs.len() as u64).to_le_bytes());
        for (epoch, key) in epochs {
            keys.update(&epoch.0);
            keys.update(&**key);
        }
    }
    Ok(AuthorityStamp {
        revision,
        keys: keys.finalize(),
    })
}

fn ensure_authority_stamp(inner: &VaultInner, stamp: AuthorityStamp) -> Result<()> {
    if inner.db.checkpoint_authority_revision()? != stamp.revision {
        return Err(Error::Locked(
            "Checkpoint authority inputs changed during verification".into(),
        ));
    }
    Ok(())
}

fn cached_authority<T>(
    inner: &VaultInner,
    entry: impl Fn(&mut AuthorityCache) -> &mut CachedView<T>,
    name: ObjectName,
    manifest: &Manifest,
    verify: impl FnOnce() -> Result<T>,
) -> Result<Arc<T>> {
    let stamp = authority_stamp(inner)?;
    if let Some((cached, candidate, claim, value)) =
        entry(&mut inner.checkpoint_authority_cache.borrow_mut())
        && *cached == stamp
        && *candidate == name
        && claim == manifest
    {
        ensure_authority_stamp(inner, stamp)?;
        return Ok(value.clone());
    }
    let value = Arc::new(verify()?);
    ensure_authority_stamp(inner, stamp)?;
    *entry(&mut inner.checkpoint_authority_cache.borrow_mut()) =
        Some((stamp, name, manifest.clone(), value.clone()));
    Ok(value)
}

const IMPORT_PHYSICAL: i32 = pb::LocalCheckpointImportProgressPhase::Physical as i32;
const IMPORT_RECONSTRUCTING: i32 = pb::LocalCheckpointImportProgressPhase::Reconstructing as i32;
const IMPORT_SOURCES: i32 = pb::LocalCheckpointImportProgressPhase::Sources as i32;
const IMPORT_ORIGINALS: i32 = pb::LocalCheckpointImportProgressPhase::Originals as i32;
const IMPORT_VERIFIED: i32 = pb::LocalCheckpointImportProgressPhase::Complete as i32;
const INPUT_RETIRE_COPYING: i32 =
    pb::LocalCheckpointInputRetirementPhase::CopyingAuthorReceipts as i32;
const INPUT_RETIRE_COMPARING: i32 =
    pb::LocalCheckpointInputRetirementPhase::ComparingSelectedInputs as i32;
const INPUT_RETIRE_INTENT: i32 = pb::LocalCheckpointInputRetirementPhase::DeletionIntent as i32;
const INPUT_RETIRE_SYNCED: i32 = pb::LocalCheckpointInputRetirementPhase::Complete as i32;

#[cfg(feature = "sync")]
mod early_reclamation;
mod shadow;
pub(in crate::core::vault) use shadow::activate::{
    active_contribution, active_source, active_version, verify_active_sources,
};
pub(super) mod retire;
mod store;
mod verify;
pub use shadow::activate::{CheckpointActivationPhase, CheckpointActivationProgress};
pub use shadow::{
    CheckpointMaintenanceProgress, CheckpointShadowAbort, CheckpointShadowOptions,
    CheckpointShadowPhase, CheckpointShadowProgress,
};
use store::canonical;
use store::*;

#[derive(Clone, Copy)]
struct Context<'a> {
    inner: &'a VaultInner,
    write: &'a redb::WriteTransaction,
    crypto: &'a LocalCrypto,
    name: ObjectName,
    manifest: &'a Manifest,
    options: CheckpointImportOptions,
}

const PREFIX: &[u8] = b"checkpoint-import/v1/";

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn db_error(error: impl std::fmt::Display) -> Error {
    Error::database(error.to_string())
}

pub(super) fn source_author_claim(
    inner: &VaultInner,
    tx: &impl TxRead,
    source: SegmentRef,
) -> Result<(
    SegmentRef,
    crate::core::index::checkpoint_manifest::AuthorRoot,
)> {
    let (name, _) = crate::core::storage::checkpoint_sources::provenance(tx, source)?
        .ok_or_else(|| invalid("Retained source approval provenance is missing"))?;
    let manifest = claim(inner, name, &registration(inner, name)?)?;
    let tip = *manifest
        .frontier
        .iter()
        .find(|tip| tip.device == source.device)
        .ok_or_else(|| invalid("Retained author is absent from its approved cut"))?;
    if source.seq > tip.seq {
        return Err(invalid("Retained source exceeds its approved cut"));
    }
    let root = manifest
        .author_roots
        .iter()
        .find(|root| root.author == source.device)
        .ok_or_else(|| invalid("Retained author aggregate is missing"))?
        .clone();
    Ok((tip, root))
}

pub(super) fn registered_manifest_bytes(
    inner: &VaultInner,
    name: ObjectName,
) -> Result<Option<Vec<u8>>> {
    match registration(inner, name) {
        Ok(row) if name.matches_payload(&row.0.manifest) => Ok(Some(row.0.manifest)),
        Ok(_) => Err(invalid(
            "Registered checkpoint ciphertext differs from its name",
        )),
        Err(Error::NotFound(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn retained_source_manifest(inner: &VaultInner, name: ObjectName) -> Result<Manifest> {
    claim(inner, name, &registration(inner, name)?)
}

pub(super) fn latest_published_manifest(
    inner: &VaultInner,
    tx: &impl TxRead,
) -> Result<Option<Manifest>> {
    let archive = latest_published_archive_manifest(inner, tx)?;
    if let Some(name) = shadow::latest_published_name(tx)? {
        return retained_source_manifest(inner, name).map(Some);
    }
    Ok(archive)
}

pub(super) fn latest_published_archive_manifest(
    inner: &VaultInner,
    tx: &impl TxRead,
) -> Result<Option<Manifest>> {
    let mut latest = None;
    tx.visit_raw(
        Table::Settings,
        PUBLISHED_ARCHIVE_PREFIX,
        Some(&crate::core::helpers::prefix_end(PUBLISHED_ARCHIVE_PREFIX)),
        |key, sealed| {
            let name = ObjectName::parse_checked(
                std::str::from_utf8(&key[PUBLISHED_ARCHIVE_PREFIX.len()..])
                    .map_err(|_| invalid("Published archive name is invalid"))?,
            )?;
            let value: Vec<u8> = tx.open_sealed(Table::Settings, key, sealed)?;
            let (height, digest) = decode_published_archive(&value)?;
            let row = crate::core::storage::anchor_archive::at_height(tx, height)?
                .ok_or_else(|| invalid("Published archive has no admitted anchor"))?;
            let candidate = row.proof.candidate;
            if candidate.checkpoint != name || candidate.hash()? != digest {
                return Err(invalid(
                    "Published archive marker differs from its admitted anchor",
                ));
            }
            if latest.as_ref().is_none_or(
                |previous: &crate::core::index::finality::AnchorCandidate| previous.height < height,
            ) {
                latest = Some(candidate);
            }
            Ok(())
        },
    )?;
    let Some(candidate) = latest else {
        return Ok(None);
    };
    let name = candidate.checkpoint;
    let manifest = claim(inner, name, &registration(inner, name)?)?;
    if manifest.frontier != candidate.frontier || manifest.base_anchor != candidate.previous_anchor
    {
        return Err(invalid(
            "Published archive manifest differs from the admitted head",
        ));
    }
    Ok(Some(manifest))
}

/// Recheck the complete independently admitted checkpoint before finality use.
#[allow(dead_code)]
pub(super) fn finality_claim(
    inner: &VaultInner,
    path: &std::path::Path,
    name: ObjectName,
) -> Result<(
    Manifest,
    MembershipView,
    Vec<crate::core::index::membership::AuthorityEvent>,
)> {
    let row = registration(inner, name)?;
    if !row.0.ready {
        return Err(invalid("Finality checkpoint import is unfinished"));
    }
    let manifest = claim(inner, name, &row)?;
    let authority = verify::verify_authority_view(inner, name, &manifest)?;
    let tx = inner.db.read()?;
    for tip in &manifest.frontier {
        if (tx.segment_hash(&tip.device, tip.seq)? != Some(tip.hash)
            && !sources::is_omitted_base_tip(&tx, manifest.base_anchor, *tip)?)
            || tx
                .frontier(&tip.device)?
                .is_none_or(|f| f.applied_seq < tip.seq)
        {
            return Err(invalid(
                "Finality signer has not independently applied the complete cut",
            ));
        }
    }
    if let Some(receipt) =
        retire::load(&tx, name)?.filter(|receipt| receipt.0.phase >= INPUT_RETIRE_INTENT)
    {
        retire::check_finality_backing(inner, &tx, path, name, &manifest, &receipt)?;
        return Ok((manifest, authority.at_cut, authority.events));
    }

    let options =
        CheckpointImportOptions::decode(required(row.0.options.as_ref(), "import options")?)?;
    let scratch = Scratch::open(path, name, options, false)?;
    let write = scratch.db.begin_write().map_err(db_error)?;
    let p = checked_state(&scratch, &write, tx.crypto(), name, &row)?;
    verify::shape(&write, tx.crypto(), name, &manifest, &p)?;
    if p.phase != IMPORT_VERIFIED {
        return Err(invalid("Finality checkpoint is not independently verified"));
    }
    let authors = write.open_table(META).map_err(db_error)?;
    for tip in &manifest.frontier {
        let a = author(&authors, tx.crypto(), name, tip.device)?;
        if a.physical && !verify::approved(inner, name, &manifest, tip.device)? {
            return Err(Error::PermissionDenied(
                "Finality checkpoint approval was withdrawn".into(),
            ));
        }
    }
    drop(authors);
    verify::check_data(inner, &write, tx.crypto(), name, &manifest, &p)?;
    scratch.verify()?;
    Ok((manifest, authority.at_cut, authority.events))
}

fn digest(name: ObjectName) -> Result<[u8; 32]> {
    match name {
        ObjectName::Checkpoint { hash, .. } => Ok(hash),
        _ => Err(invalid("Expected checkpoint manifest")),
    }
}
fn registration_key(name: ObjectName) -> Result<Vec<u8>> {
    Ok([PREFIX, &digest(name)?].concat())
}

/// Captured bounds for durable checkpoint input admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointImportOptions {
    /// At most this many inputs or source/hint checks per transaction, 1..4096.
    pub step_max_count: usize,
    /// Encoded input budget per transaction,16 KiB..8 MiB.
    pub step_max_bytes: usize,
    /// Private admission store cache,1..64 MiB.
    pub database_cache_bytes: usize,
}
impl Default for CheckpointImportOptions {
    fn default() -> Self {
        Self {
            step_max_count: 128,
            step_max_bytes: SHARD_MAX_BYTES,
            database_cache_bytes: 16 * 1024 * 1024,
        }
    }
}
impl CheckpointImportOptions {
    fn proto(self) -> Result<pb::LocalCheckpointStepBudget> {
        if !(1..=4096).contains(&self.step_max_count)
            || !(16 * 1024..=SHARD_MAX_BYTES).contains(&self.step_max_bytes)
            || !(1024 * 1024..=64 * 1024 * 1024).contains(&self.database_cache_bytes)
        {
            return Err(Error::InvalidConfig(
                "Checkpoint import bounds are out of range".into(),
            ));
        }
        Ok(pb::LocalCheckpointStepBudget {
            step_max_count: self.step_max_count as u32,
            step_max_bytes: self.step_max_bytes as u64,
            database_cache_bytes: self.database_cache_bytes as u64,
        })
    }
    fn decode(p: &pb::LocalCheckpointStepBudget) -> Result<Self> {
        let value = Self {
            step_max_count: p.step_max_count as usize,
            step_max_bytes: usize::try_from(p.step_max_bytes).map_err(db_error)?,
            database_cache_bytes: usize::try_from(p.database_cache_bytes).map_err(db_error)?,
        };
        value.proto()?;
        Ok(value)
    }
}

/// Persisted admission phase. Verified input is not an active checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointImportPhase {
    /// Reading bounded physical input pages.
    Physical,
    /// Reconstructing unapproved authors from original signed prefixes.
    Reconstructing,
    /// Checking exact source, causal, permission and atomic closure.
    Sources,
    /// Normalizing complete original records.
    Originals,
    /// Complete inputs are checked; active materialization is still separate.
    Verified,
}

/// Durable input-admission progress, never an activation/finality capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointImportProgress {
    /// Exact current compare-and-commit revision.
    pub revision: u64,
    /// Persisted phase of the captured manifest.
    pub phase: CheckpointImportPhase,
    /// Complete physical/reconstructed input closure has been checked.
    pub verified: bool,
    /// Physical inputs examined, including discarded unapproved projections.
    pub physical_input_count: u64,
    /// Retained physical and reconstructed rows, including superseded inputs.
    pub retained_input_count: u64,
    /// Complete independently signed sources reconstructed.
    pub reconstructed_source_count: u64,
    /// Source descriptors whose full contexts have been checked.
    pub checked_source_count: u64,
    /// Complete original records whose exact source positions were checked.
    pub checked_record_count: u64,
}

/// A bounded page of checked logical inputs. Revalidate before any active switch.
pub struct CheckpointImportInputPage {
    /// Actual immutable inputs, never current-file selections.
    pub inputs: Vec<ClassifiedContribution>,
    /// Exact continuation bound to this verified admission revision.
    pub continuation: Option<Vec<u8>>,
}

fn progress(p: &pb::LocalCheckpointImportProgress) -> Result<CheckpointImportProgress> {
    let phase = match p.phase {
        IMPORT_PHYSICAL => CheckpointImportPhase::Physical,
        IMPORT_RECONSTRUCTING => CheckpointImportPhase::Reconstructing,
        IMPORT_SOURCES => CheckpointImportPhase::Sources,
        IMPORT_ORIGINALS => CheckpointImportPhase::Originals,
        IMPORT_VERIFIED => CheckpointImportPhase::Verified,
        _ => return Err(invalid("Invalid checkpoint import phase")),
    };
    Ok(CheckpointImportProgress {
        revision: p.revision,
        phase,
        verified: p.phase == IMPORT_VERIFIED,
        physical_input_count: p.physical_input_count,
        retained_input_count: p.retained_input_count,
        reconstructed_source_count: p.reconstructed_source_count,
        checked_source_count: p.checked_source_count,
        checked_record_count: p.checked_record_count,
    })
}

fn identity(row: &Registration) -> Vec<u8> {
    let mut p = row.0.clone();
    p.ready = false;
    p.encode_to_vec()
}
fn checked_state(
    scratch: &Scratch,
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    row: &Registration,
) -> Result<pb::LocalCheckpointImportProgress> {
    let meta = write.open_table(META).map_err(db_error)?;
    if get(&meta, crypto, name, META, b"identity")?
        .as_deref()
        .map(|b| b.as_slice())
        != Some(identity(row).as_slice())
    {
        return Err(invalid("Checkpoint import scratch identity differs"));
    }
    let p = state(&meta, crypto, name)?;
    drop(meta);
    check_counts(write, &p)?;
    scratch.verify()?;
    Ok(p)
}
fn bump(value: &mut u64) -> Result<()> {
    *value = value
        .checked_add(1)
        .ok_or_else(|| invalid("Checkpoint import counter overflow"))?;
    Ok(())
}
fn reset_scan(p: &mut pb::LocalCheckpointImportProgress, phase: i32) {
    p.phase = phase;
    p.author_index = 0;
    p.next_sequence = 1;
    p.after_key = None;
}
fn reference(bytes: &[u8]) -> Result<SegmentRef> {
    values::segment_ref_from_proto(&canonical::<public::SegmentRef>(bytes)?)
}
fn reference_bytes(p: SegmentRef) -> Vec<u8> {
    values::segment_ref_to_proto(&p).encode_to_vec()
}

impl Vault {
    /// Start or resume durable input admission of this exact signed claim.
    /// Active files, ordinary frontiers, members and keys are not changed.
    pub fn start_checkpoint_import(
        &self,
        name: ObjectName,
        bytes: &[u8],
        options: CheckpointImportOptions,
    ) -> Result<CheckpointImportProgress> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            options.proto()?;
            let inner = self.lock_inner()?;
            let mut row = Registration(pb::LocalCheckpointImportRegistration {
                manifest: bytes.to_vec(),
                manifest_object_name: name.to_string(),
                vault_id: inner.vault_id.0.to_vec(),
                options: Some(options.proto()?),
                ready: false,
            });
            row.encode_wire()?;
            let manifest = claim(&inner, name, &row)?;
            let auth = verify::authority_view(&inner, name, &manifest)?;
            let existing = inner.db.read()?.get_sealed_bounded::<Registration>(
                Table::Settings,
                &registration_key(name)?,
                REGISTRATION_MAX_BYTES,
            )?;
            if let Some(existing) = existing {
                if identity(&existing) != identity(&row) {
                    return Err(invalid("Checkpoint import manifest or bounds changed"));
                }
                row = existing;
            } else {
                let tx = inner.db.write()?;
                tx.put_sealed(Table::Settings, &registration_key(name)?, &row)?;
                tx.commit()?;
                exit_at("after-registration");
            }
            if let Some(receipt) = retire::load(&inner.db.read()?, name)? {
                retire::usable(&inner, &self.path, name, &row, &manifest, &receipt)?;
                return progress(receipt.progress()?);
            }
            let scratch = Scratch::open(&self.path, name, options, !row.0.ready)?;
            let tx = inner.db.read()?;
            let crypto = tx.crypto();
            let write = scratch.db.begin_write().map_err(db_error)?;
            if !row.0.ready {
                initialize(&write)?;
                let has_identity = get(
                    &write.open_table(META).map_err(db_error)?,
                    crypto,
                    name,
                    META,
                    b"identity",
                )?;
                if has_identity.is_none() {
                    for table in [DATA, META, SEEN, CURRENT, VERIFIED, ORIGINALS] {
                        if !write
                            .open_table(table)
                            .map_err(db_error)?
                            .is_empty()
                            .map_err(db_error)?
                        {
                            return Err(invalid("Unregistered import scratch is not empty"));
                        }
                    }
                    let cursor = CatalogueWalker::new(
                        inner.vault_id,
                        manifest.catalog_root.clone(),
                        CatalogueLimits::default(),
                    )?
                    .save_cursor()?;
                    let p = pb::LocalCheckpointImportProgress {
                        revision: 1,
                        phase: IMPORT_PHYSICAL,
                        catalogue_cursor: cursor,
                        next_sequence: 1,
                        ..Default::default()
                    };
                    put(&write, crypto, name, META, b"identity", &identity(&row))?;
                    put(&write, crypto, name, META, b"progress", &p.encode_to_vec())?;
                    put(&write, crypto, name, META, PHYSICAL_RECORD_SIZES, &[0; 24])?;
                    for tip in &manifest.frontier {
                        let empty = AuthorCommitment::empty_in_domain(
                            inner.vault_id,
                            manifest.base_anchor,
                            inner.trust_anchor.genesis_hash,
                            tip.device,
                        )?
                        .canonical_bytes()?;
                        let a = pb::LocalCheckpointImportAuthor {
                            physical: verify::approved(&inner, name, &manifest, tip.device)?,
                            next_sequence: 1,
                            physical_aggregate: empty.clone(),
                            reconstructed_aggregate: empty,
                            ..Default::default()
                        };
                        save_author(&write, crypto, name, tip.device, &a)?;
                    }
                } else {
                    let p = checked_state(&scratch, &write, crypto, name, &row)?;
                    if p.revision != 1
                        || p.phase != IMPORT_PHYSICAL
                        || p.physical_input_count != 0
                        || p.retained_input_count != 0
                    {
                        return Err(invalid(
                            "Unready checkpoint import contains advanced progress",
                        ));
                    }
                }
            }
            let p = checked_state(&scratch, &write, crypto, name, &row)?;
            verify::shape(&write, crypto, name, &manifest, &p)?;
            drop(auth);
            write.commit().map_err(db_error)?;
            scratch.sync()?;
            exit_at("after-initial-scratch");
            if !row.0.ready {
                row.0.ready = true;
                let tx = inner.db.write()?;
                tx.put_sealed(Table::Settings, &registration_key(name)?, &row)?;
                tx.commit()?;
                exit_at("after-ready-registration");
            }
            progress(&p)
        })
    }

    /// Read the persisted task checkpoint. This alone grants no current approval.
    pub fn checkpoint_import_progress(&self, name: ObjectName) -> Result<CheckpointImportProgress> {
        let inner = self.lock_inner()?;
        let row = registration(&inner, name)?;
        if !row.0.ready {
            return Err(invalid("Checkpoint import initialization is unfinished"));
        }
        if let Some(receipt) = retire::load(&inner.db.read()?, name)? {
            return progress(receipt.progress()?);
        }
        let options =
            CheckpointImportOptions::decode(required(row.0.options.as_ref(), "import options")?)?;
        let scratch = Scratch::open(&self.path, name, options, false)?;
        let tx = inner.db.read()?;
        let write = scratch.db.begin_write().map_err(db_error)?;
        progress(&checked_state(&scratch, &write, tx.crypto(), name, &row)?)
    }

    /// Advance one bounded input-admission step. All transport callbacks run
    /// outside the Vault lock; missing objects and stale replies do not advance.
    /// Original callbacks identify author/sequence without trusting shard hashes.
    pub fn checkpoint_import_step(
        &self,
        name: ObjectName,
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
        original: &mut impl FnMut(DeviceId, u64) -> Result<Option<Vec<u8>>>,
    ) -> Result<CheckpointImportProgress> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            let started = std::time::Instant::now();
            let result = self.import_step_body(name, fetch, original);
            tracing::debug!(target: "cipherfs_measurement", checkpoint = %name, elapsed_ms = started.elapsed().as_millis(), progress = ?result, "checkpoint import step");
            result
        })
    }
    fn import_step_body(
        &self,
        name: ObjectName,
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
        original: &mut impl FnMut(DeviceId, u64) -> Result<Option<Vec<u8>>>,
    ) -> Result<CheckpointImportProgress> {
        let (snapshot, manifest, options, request) = {
            let inner = self.lock_inner()?;
            let row = registration(&inner, name)?;
            if !row.0.ready {
                return Err(invalid("Checkpoint import initialization is unfinished"));
            }
            let opened = opened_claim(&inner, name, &row)?;
            let manifest = &opened.manifest;
            let auth_started = std::time::Instant::now();
            let auth = verify::authority_view(&inner, name, &manifest)?;
            tracing::debug!(target: "cipherfs_measurement", elapsed_ms = auth_started.elapsed().as_millis(), "checkpoint authority before step");
            let options = CheckpointImportOptions::decode(required(
                row.0.options.as_ref(),
                "import options",
            )?)?;
            if let Some(receipt) = retire::load(&inner.db.read()?, name)? {
                retire::usable(&inner, &self.path, name, &row, manifest, &receipt)?;
                return progress(receipt.progress()?);
            }
            let scratch = Scratch::open(&self.path, name, options, false)?;
            let tx = inner.db.read()?;
            let crypto = tx.crypto();
            let write = scratch.db.begin_write().map_err(db_error)?;
            let mut p = checked_state(&scratch, &write, crypto, name, &row)?;
            verify::shape(&write, crypto, name, manifest, &p)?;
            let (modes, changed) = verify::refresh(&inner, &write, crypto, name, manifest, &mut p)?;
            if changed {
                save(&write, crypto, name, &mut p)?;
                write.commit().map_err(db_error)?;
                return progress(&p);
            }
            if p.phase == IMPORT_VERIFIED {
                return progress(&p);
            }
            let mut missing_archive = None;
            for object in super::manifest::local_archives(&inner, &self.path, manifest, true)? {
                if !super::bootstrap::has(&self.path, object)? {
                    missing_archive = Some(object);
                    break;
                }
            }
            if let Some(object) = missing_archive {
                (p, opened.manifest, options, Request::Archive(object))
            } else if p.phase == IMPORT_PHYSICAL && p.pending_shard.is_none() {
                (p, opened.manifest, options, Request::Shard)
            } else if p.phase == IMPORT_RECONSTRUCTING && p.current_source.is_none() {
                let mut next = None;
                for tip in &manifest.frontier {
                    let a = author(
                        &write.open_table(META).map_err(db_error)?,
                        crypto,
                        name,
                        tip.device,
                    )?;
                    if !a.physical && !a.complete {
                        next = Some((tip.device, a.next_sequence));
                        break;
                    }
                }
                if let Some((device, seq)) = next {
                    (p, opened.manifest, options, Request::Original(device, seq))
                } else {
                    reset_scan(&mut p, IMPORT_SOURCES);
                    save(&write, crypto, name, &mut p)?;
                    write.commit().map_err(db_error)?;
                    return progress(&p);
                }
            } else {
                let context = Context {
                    inner: &inner,
                    write: &write,
                    crypto,
                    name,
                    manifest,
                    options,
                };
                match p.phase {
                    IMPORT_PHYSICAL => physical_step(&context, &modes, &mut p)?,
                    IMPORT_RECONSTRUCTING => replay_step(&context, &mut p)?,
                    IMPORT_SOURCES => verify::sources_step(&context, &modes, &auth, &mut p)?,
                    IMPORT_ORIGINALS => {
                        verify::records_step(&context, &self.path, &modes, &auth, &mut p)?;
                        if p.phase == IMPORT_VERIFIED {
                            let tx = inner.db.read()?;
                            verify_archive_pages(
                                &inner.trust_anchor,
                                &inner.epoch_keys,
                                &opened,
                                |name| super::bootstrap::read(&self.path, name),
                                |device, sequence| tx.segment_hash(&device, sequence),
                                None,
                            )?;
                        }
                    }
                    _ => return Err(invalid("Invalid checkpoint import transition")),
                }
                check_counts(&write, &p)?;
                save(&write, crypto, name, &mut p)?;
                let result = progress(&p)?;
                write.commit().map_err(db_error)?;
                exit_at("after-input-step");
                return Ok(result);
            }
        };
        // There are no live database handles or vault guards across transport.
        let mut retained_fetch = |object: &ObjectName| {
            let bytes = fetch(object)?;
            if let Some(bytes) = &bytes {
                let _inner = self.lock_inner()?;
                super::bootstrap::retain(&self.path, *object, bytes)?;
            }
            Ok(bytes)
        };
        let request_kind = match &request {
            Request::Archive(_) => "archive_page",
            Request::Shard => "catalogue_or_shard",
            Request::Original(..) => "signed_original",
        };
        let fetch_started = std::time::Instant::now();
        let prepared = match request {
            Request::Archive(object) => {
                retained_fetch(&object)?
                    .ok_or_else(|| Error::not_found("Checkpoint archive page unavailable"))?;
                Prepared::Archive
            }
            Request::Shard => {
                let key_for = |epoch| {
                    let inner = self.lock_inner()?;
                    inner
                        .index_keys
                        .get(&epoch)
                        .map(|key| **key)
                        .ok_or_else(|| Error::not_found("Checkpoint import epoch unavailable"))
                };
                let keyring = crate::core::index::checkpoint::EpochKeys(&key_for);
                let mut walker = CatalogueWalker::resume(
                    manifest.vault_id,
                    manifest.catalog_root.clone(),
                    CatalogueLimits::default(),
                    &snapshot.catalogue_cursor,
                    &mut retained_fetch,
                    &keyring,
                )?;
                let mut graph_length = snapshot.physical_graph_length_bytes;
                // Resuming only reopens the existing path. The authenticated disjoint
                // subtree ranges and strictly ordered leaf keys make the new objects
                // in next() unique across the walk.
                let reference = walker.next(
                    &mut |object| {
                        let bytes = retained_fetch(object)?;
                        if let Some(bytes) = &bytes {
                            graph_length = checked_size_sum(graph_length, bytes.len() as u64)?;
                        }
                        Ok(bytes)
                    },
                    &keyring,
                )?;
                let shard = if let Some(reference) = reference {
                    let object = reference.name();
                    let bytes = fetch(&object)?
                        .ok_or_else(|| Error::not_found("Checkpoint import shard unavailable"))?;
                    let (shard_epoch, inputs) = reference.verify_shard(
                        manifest.vault_id,
                        &keyring,
                        &bytes,
                        Default::default(),
                    )?;
                    let derived = crate::core::index::checkpoint::seal_shard(
                        manifest.vault_id,
                        reference.kind(),
                        shard_epoch,
                        &keyring,
                        &inputs,
                        Default::default(),
                    )?;
                    let nonce = if derived == bytes {
                        None
                    } else {
                        let start = crate::core::format::page_frame::AAD_PREFIX_BYTES;
                        Some(crate::core::helpers::try_bytes_into(
                            &bytes[start..start + 24],
                        )?)
                    };
                    graph_length = checked_size_sum(graph_length, bytes.len() as u64)?;
                    Some(PreparedShard {
                        reference,
                        bytes,
                        epoch: shard_epoch,
                        nonce,
                    })
                } else {
                    let summary = manifest.index_size_summary;
                    let lookup = |epoch| key_for(epoch).ok();
                    if graph_length != summary.catalogue_and_shard_length_bytes
                        || super::manifest::object_lengths(super::manifest::archive_names(
                            &manifest,
                            &lookup,
                            &mut retained_fetch,
                            false,
                        )?)? != summary.archive_length_bytes
                    {
                        return Err(invalid(
                            "Checkpoint object graph differs from the index size summary",
                        ));
                    }
                    None
                };
                Prepared::Shard(walker.save_cursor()?, shard, graph_length)
            }
            Request::Original(device, seq) => Prepared::Original(
                device,
                seq,
                original(device, seq)?.ok_or_else(|| {
                    Error::not_found("Unapproved checkpoint author original unavailable")
                })?,
            ),
        };
        let inner = self.lock_inner()?;
        let row = registration(&inner, name)?;
        if retire::load(&inner.db.read()?, name)?.is_some() {
            return Err(Error::Locked("Checkpoint admission was frozen for retirement while fetching; retry its current receipt".into()));
        }
        tracing::debug!(target: "cipherfs_measurement", request_kind, elapsed_ms = fetch_started.elapsed().as_millis(), "checkpoint fetch");
        let current_manifest = claim(&inner, name, &row)?;
        let auth_started = std::time::Instant::now();
        verify::authority_view(&inner, name, &current_manifest)?;
        tracing::debug!(target: "cipherfs_measurement", elapsed_ms = auth_started.elapsed().as_millis(), "checkpoint authority after fetch");
        let scratch = Scratch::open(&self.path, name, options, false)?;
        let tx = inner.db.read()?;
        let crypto = tx.crypto();
        let write = scratch.db.begin_write().map_err(db_error)?;
        let mut p = checked_state(&scratch, &write, crypto, name, &row)?;
        verify::shape(&write, crypto, name, &manifest, &p)?;
        if p.revision != snapshot.revision {
            return Err(Error::Locked(
                "Checkpoint import response is stale; retry the current step".into(),
            ));
        }
        let (_, changed) = verify::refresh(&inner, &write, crypto, name, &manifest, &mut p)?;
        if changed {
            save(&write, crypto, name, &mut p)?;
            write.commit().map_err(db_error)?;
            return progress(&p);
        }
        match prepared {
            Prepared::Archive => {}
            Prepared::Shard(cursor, shard, graph_length) => {
                p.catalogue_cursor = cursor;
                p.physical_graph_length_bytes = graph_length;
                if let Some(PreparedShard {
                    reference,
                    bytes,
                    epoch: shard_epoch,
                    nonce,
                }) = shard
                {
                    let object = reference.name();
                    let manifest_epoch =
                        crate::core::index::checkpoint_manifest::verify_manifest_signature(
                            &row.0.manifest,
                            Default::default(),
                        )?
                        .key_epoch;
                    if shard_epoch != manifest_epoch {
                        match read_shard_epoch(&tx, object)? {
                            Some(saved) if saved != shard_epoch => {
                                return Err(invalid("Retained checkpoint shard epoch differs"));
                            }
                            Some(_) => {}
                            None => {
                                let epoch_write = inner.db.write()?;
                                epoch_write.put_sealed(
                                    Table::Settings,
                                    shard_epoch_key(object).as_bytes(),
                                    &shard_epoch.0.to_vec(),
                                )?;
                                epoch_write.commit()?;
                            }
                        }
                    }
                    if let Some(nonce) = nonce {
                        match read_shard_nonce(&tx, object)? {
                            Some(saved) if saved != nonce => {
                                return Err(invalid("Retained checkpoint shard nonce differs"));
                            }
                            Some(_) => {}
                            None => {
                                let nonce_write = inner.db.write()?;
                                nonce_write.put_sealed(
                                    Table::Settings,
                                    shard_nonce_key(object).as_bytes(),
                                    &nonce.to_vec(),
                                )?;
                                nonce_write.commit()?;
                            }
                        }
                    }
                    exit_at("after-bootstrap-shard-nonce");
                    if reference.kind() == ContributionKind::ManifestPages
                        || publication_object(&inner, &self.path, &manifest, object)?.is_none()
                    {
                        super::bootstrap::retain(&self.path, object, &bytes)?;
                    }
                    p.pending_shard = Some(reference.canonical_bytes()?);
                    p.pending_index = 0;
                    put(&write, crypto, name, CURRENT, b"shard", &bytes)?;
                } else {
                    let seen = physical_record_sizes(&write, crypto, name)?;
                    let claimed = manifest.index_size_summary;
                    if seen.original_record_count != claimed.original_record_count
                        || seen.original_record_body_length_bytes
                            != claimed.original_record_body_length_bytes
                        || seen.unit_reference_count != claimed.unit_reference_count
                    {
                        return Err(invalid(
                            "Checkpoint physical originals differ from the index size summary",
                        ));
                    }
                    for tip in &manifest.frontier {
                        let a = author(
                            &write.open_table(META).map_err(db_error)?,
                            crypto,
                            name,
                            tip.device,
                        )?;
                        if a.physical
                            && AuthorCommitment::from_canonical_bytes(&a.physical_aggregate)?
                                .author_root()?
                                != manifest
                                    .author_roots
                                    .iter()
                                    .find(|r| r.author == tip.device)
                                    .cloned()
                                    .ok_or_else(|| invalid("Manifest author root absent"))?
                        {
                            return Err(invalid(
                                "Physical checkpoint author set differs from independent approval",
                            ));
                        }
                    }
                    reset_scan(&mut p, IMPORT_RECONSTRUCTING);
                }
            }
            Prepared::Original(device, seq, bytes) => {
                let decoded = super::approval::source(&inner, &bytes)?;
                decoded.validate_record_bodies()?;
                let a = author(
                    &write.open_table(META).map_err(db_error)?,
                    crypto,
                    name,
                    device,
                )?;
                let reference = SegmentRef {
                    device,
                    seq,
                    hash: crate::core::index::segment::segment_hash(&bytes),
                };
                let tip = manifest
                    .frontier
                    .iter()
                    .find(|r| r.device == device)
                    .ok_or_else(|| invalid("Replay author outside cut"))?;
                if a.physical
                    || a.complete
                    || seq != a.next_sequence
                    || decoded.device != device
                    || decoded.seq != seq
                    || decoded.prev.as_ref().map(|b| b.as_slice()) != a.previous_hash.as_deref()
                    || seq > tip.seq
                    || (seq == tip.seq && reference != *tip)
                {
                    return Err(invalid(
                        "Independent original differs from its exact author chain/cut",
                    ));
                }
                let key = crate::core::storage::metadata_store::segment_key(&device, seq);
                if write
                    .open_table(ORIGINALS)
                    .map_err(db_error)?
                    .get(key.as_slice())
                    .map_err(db_error)?
                    .is_some()
                {
                    return Err(invalid("Independent replay original is duplicated"));
                }
                put(&write, crypto, name, ORIGINALS, &key, &bytes)?;
                p.current_source = Some(reference_bytes(reference));
                p.projection_cursor.clear();
            }
        }
        check_counts(&write, &p)?;
        save(&write, crypto, name, &mut p)?;
        let result = progress(&p)?;
        write.commit().map_err(db_error)?;
        exit_at("after-fetched-object");
        Ok(result)
    }

    /// Page checked immutable inputs after all unapproved reconstruction and
    /// closure passes. A later approval loss invalidates reading until replay.
    pub fn checkpoint_import_inputs(
        &self,
        name: ObjectName,
        cursor: Option<&[u8]>,
        maximum_count: usize,
    ) -> Result<CheckpointImportInputPage> {
        if !(1..=4096).contains(&maximum_count) {
            return Err(Error::InvalidConfig(
                "Checkpoint input page count must be1..4096".into(),
            ));
        }
        let inner = self.lock_inner()?;
        let row = registration(&inner, name)?;
        let manifest = claim(&inner, name, &row)?;
        verify::authority_view(&inner, name, &manifest)?;
        let options =
            CheckpointImportOptions::decode(required(row.0.options.as_ref(), "import options")?)?;
        if let Some(receipt) = retire::load(&inner.db.read()?, name)? {
            if receipt.0.phase >= INPUT_RETIRE_INTENT {
                retire::usable(&inner, &self.path, name, &row, &manifest, &receipt)?;
                return retire::page(
                    &inner.db.read()?,
                    name,
                    &manifest,
                    options,
                    &receipt,
                    cursor,
                    maximum_count,
                );
            }
        }
        let scratch = Scratch::open(&self.path, name, options, false)?;
        let tx = inner.db.read()?;
        let crypto = tx.crypto();
        let write = scratch.db.begin_write().map_err(db_error)?;
        let p = checked_state(&scratch, &write, crypto, name, &row)?;
        verify::shape(&write, crypto, name, &manifest, &p)?;
        if p.phase != IMPORT_VERIFIED {
            return Err(Error::InvalidConfig(
                "Checkpoint input admission is not verified".into(),
            ));
        }
        for tip in &manifest.frontier {
            let a = author(
                &write.open_table(META).map_err(db_error)?,
                crypto,
                name,
                tip.device,
            )?;
            if a.physical && !verify::approved(&inner, name, &manifest, tip.device)? {
                return Err(Error::PermissionDenied(
                    "Checkpoint approval was withdrawn; reconstruct before consuming inputs".into(),
                ));
            }
        }
        let mut cursor = if let Some(bytes) = cursor {
            if bytes.len() > 512 {
                return Err(invalid("Checkpoint input continuation exceeds its bound"));
            }
            let c: pb::LocalCheckpointImportCursor = canonical(bytes)?;
            if bytes.len() > 512 || c.revision != p.revision {
                return Err(invalid("Checkpoint input continuation revision differs"));
            }
            c
        } else {
            pb::LocalCheckpointImportCursor {
                revision: p.revision,
                ..Default::default()
            }
        };
        if cursor.author_index as usize > manifest.frontier.len()
            || cursor
                .after_key
                .as_ref()
                .is_some_and(|key| key.is_empty() || key.len() > 164)
        {
            return Err(invalid("Checkpoint input page cursor exceeds its cut"));
        }
        let mut inputs = Vec::new();
        let mut size = 0;
        while inputs.len() < maximum_count {
            let Some(tip) = manifest.frontier.get(cursor.author_index as usize) else {
                return Ok(CheckpointImportInputPage {
                    inputs,
                    continuation: None,
                });
            };
            let a = author(
                &write.open_table(META).map_err(db_error)?,
                crypto,
                name,
                tip.device,
            )?;
            let prefix = [&[origin(&a)], tip.device.0.as_slice()].concat();
            if cursor.after_key.is_some()
                && !cursor
                    .after_key
                    .as_deref()
                    .unwrap_or_default()
                    .starts_with(&prefix)
            {
                return Err(invalid("Checkpoint continuation namespace differs"));
            }
            let Some(key) = next_key(
                &write,
                DATA,
                &prefix,
                cursor.after_key.as_deref().unwrap_or_default(),
            )?
            else {
                cursor.author_index += 1;
                cursor.after_key = None;
                continue;
            };
            let item =
                complete_input_at(&write, crypto, name, manifest.vault_id, &key, &|epoch| {
                    inner
                        .index_keys
                        .get(&epoch)
                        .map(|key| zeroize::Zeroizing::new(**key))
                })?;
            let bytes = encode_input(&item.contribution).len();
            // An input with its full local source stamp can exceed the page
            // budget at the admission bound; such an input forms its own page.
            if !inputs.is_empty() && size + bytes > options.step_max_bytes {
                break;
            }
            size += bytes;
            inputs.push(item);
            cursor.after_key = Some(key);
        }
        Ok(CheckpointImportInputPage {
            inputs,
            continuation: Some(cursor.encode_to_vec()),
        })
    }
}
enum Request {
    Archive(ObjectName),
    Shard,
    Original(DeviceId, u64),
}

/// Check canonical archive framing, signed source positions and proof links.
pub(in crate::core::vault) struct VerifiedArchivedHead {
    pub proof: crate::core::index::finality::format_anchor::FormatAnchor,
    pub chain: crate::core::storage::anchor_archive::ArchivedChain,
    membership: crate::core::index::membership::MembershipView,
    originals: BTreeMap<(DeviceId, u64), ([u8; 32], u64)>,
    authority_originals: Vec<Vec<u8>>,
}

impl VerifiedArchivedHead {
    #[cfg(feature = "sync")]
    pub(in crate::core::vault) fn recovery_path(&self) -> Result<crate::core::vault::RecoveryPath> {
        crate::core::vault::RecoveryPath::verified(&self.chain, self.membership.revokers.clone())
    }

    #[cfg(feature = "sync")]
    pub(in crate::core::vault) fn authority_originals(&self) -> &[Vec<u8>] {
        &self.authority_originals
    }

    #[cfg(feature = "sync")]
    pub(in crate::core::vault) fn genesis_epoch(
        &self,
        anchor: &crate::core::index::membership::TrustAnchor,
    ) -> Result<KeyEpoch> {
        self.authority_originals
            .iter()
            .find_map(|bytes| {
                let header = crate::core::index::segment::verify_signature(bytes).ok()?;
                (header.device == anchor.genesis_device && header.seq == 1).then_some(header.epoch)
            })
            .ok_or_else(|| invalid("Archived authority stream omits genesis"))
    }

    #[cfg(feature = "sync")]
    pub(in crate::core::vault) fn revoked_after(&self, device: DeviceId) -> Option<u64> {
        self.membership.accepted_through(&device)
    }

    pub(in crate::core::vault) fn dormant_tip(&self, device: DeviceId) -> Option<SegmentRef> {
        self.membership
            .accepted_through(&device)
            .is_none()
            .then(|| self.chain.closed_tip(device))
            .flatten()
            .filter(|closed| self.membership.dormant_at(&device, closed.seq))
    }

    fn is_staged_return(&self, tx: &impl TxRead, device: DeviceId) -> Result<bool> {
        if self.dormant_tip(device).is_none() || !tx.table_exists(Table::ReturnJournal)? {
            return Ok(false);
        }
        let identity = self.proof.candidate.hash()?;
        Ok(tx
            .get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                Table::ReturnJournal,
                &[],
            )?
            .is_some_and(|marker| marker.phase == 1 && marker.original_record == identity))
    }

    pub(in crate::core::vault) fn original_position(
        &self,
        reference: SegmentRef,
    ) -> Option<([u8; 32], u64)> {
        self.originals
            .get(&(reference.device, reference.seq))
            .copied()
    }

    pub(in crate::core::vault) fn known_dormancy_position(
        &self,
        carrier: (DeviceId, u64),
        reference: SegmentRef,
    ) -> Option<([u8; 32], Option<u64>)> {
        if let Some((hash, time_ms)) = self.original_position(reference) {
            return Some((hash, Some(time_ms)));
        }
        let carrier_inside_archive = self
            .proof
            .candidate
            .frontier
            .iter()
            .any(|tip| tip.device == carrier.0 && carrier.1 <= tip.seq);
        if !carrier_inside_archive
            && self.proof.candidate.frontier.iter().any(|tip| {
                tip.device == reference.device && (reference.seq < tip.seq || *tip == reference)
            })
        {
            return Some((reference.hash, None));
        }
        None
    }
}

/// Verify candidate and vote carriers without requiring a live vault.
pub(in crate::core::vault) fn verify_archived_suffix(
    anchor: &crate::core::index::membership::TrustAnchor,
    keys: &BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
    opened: &OpenedManifest,
    carriers: &[Vec<u8>],
    expected_head: Option<[u8; 32]>,
    fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<Option<VerifiedArchivedHead>> {
    let mut candidates = BTreeMap::new();
    for bytes in carriers {
        let authenticated = crate::core::index::segment::AuthenticatedSegment::new(bytes)?;
        let header = authenticated.header();
        let Some(key) = keys.get(&header.epoch) else {
            continue;
        };
        let source = authenticated.anchor_source(&crate::core::index::segment::index_key(key))?;
        if source.vault_id != anchor.vault_id
            || source.base != crate::core::index::SourceBase::Anchor(opened.manifest.base_anchor)
        {
            continue;
        }
        for record in source.anchor_records {
            let crate::core::index::IndexRecord::AnchorCandidate(candidate) = record else {
                continue;
            };
            if candidate.checkpoint == opened.name {
                candidates.insert(candidate.hash()?, candidate);
            }
        }
    }

    let mut verified = None;
    for candidate in candidates.into_values() {
        let proof = match verify_archive_pages(
            anchor,
            keys,
            opened,
            |name| fetch(&name),
            |_, _| Ok(None),
            Some((&candidate, carriers, expected_head)),
        ) {
            Ok(Some(verified)) => verified,
            Ok(None) | Err(Error::PermissionDenied(_) | Error::Corrupted(_)) => continue,
            Err(error) => return Err(error),
        };
        if verified.replace(proof).is_some() {
            return Err(invalid(
                "Conflicting portable anchor proofs name the same checkpoint",
            ));
        }
    }
    Ok(verified)
}

#[cfg(feature = "sync")]
pub(in crate::core::vault) fn verify_recovery_archive_roots(
    anchor: &crate::core::index::membership::TrustAnchor,
    keys: &BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
    manifest_epoch: KeyEpoch,
    manifest: &Manifest,
    archive: &VerifiedArchivedHead,
    fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<BTreeMap<(DeviceId, u64), ([u8; 32], u64)>> {
    let (entries, descriptors) = verify_archived_catalogue(
        anchor.genesis_hash,
        keys,
        manifest,
        if manifest.base_anchor == anchor.genesis_hash {
            &[]
        } else {
            archive.chain.proven_frontier(manifest.base_anchor)?
        },
        fetch,
        |_, _| Ok(None),
    )?;
    let genesis_epoch = archive
        .authority_originals
        .iter()
        .find_map(|bytes| {
            let header = crate::core::index::segment::verify_signature(bytes).ok()?;
            (header.device == anchor.genesis_device && header.seq == 1).then_some(header.epoch)
        })
        .ok_or_else(|| invalid("Archived authority stream omits genesis"))?;
    read_archived_compaction(
        archive,
        manifest_epoch,
        manifest,
        genesis_epoch,
        keys,
        fetch,
        &entries,
    )?;
    Ok(descriptors)
}

pub(in crate::core::vault) fn verify_archive_pages<K: std::ops::Deref<Target = [u8; 32]>>(
    anchor: &crate::core::index::membership::TrustAnchor,
    keys: &BTreeMap<KeyEpoch, K>,
    opened: &OpenedManifest,
    fetch: impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    known_hash: impl Fn(DeviceId, u64) -> Result<Option<[u8; 32]>>,
    head: Option<(
        &crate::core::index::finality::SignedCandidate,
        &[Vec<u8>],
        Option<[u8; 32]>,
    )>,
) -> Result<Option<VerifiedArchivedHead>> {
    Ok(verify_archive_pages_with_chain(anchor, keys, opened, fetch, known_hash, head)?.1)
}

/// Verify only a checkpoint manifest's `authority_archive_pages` and
/// `anchor_archive_pages` without reading `catalogue_root`, `i/`, or `p/`
/// (`FORMAT.md §6.5 / §8 / §10` archive-only stop-notice verification).
#[cfg(feature = "sync")]
pub(in crate::core::vault) fn verify_manifest_archives_only<
    K: std::ops::Deref<Target = [u8; 32]>,
>(
    anchor: &crate::core::index::membership::TrustAnchor,
    keys: &BTreeMap<KeyEpoch, K>,
    opened: &OpenedManifest,
    fetch: impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    known_hash: impl Fn(DeviceId, u64) -> Result<Option<[u8; 32]>>,
) -> Result<crate::core::storage::anchor_archive::ArchivedChain> {
    let manifest = &opened.manifest;
    if manifest.authority_archive_pages.is_empty() || manifest.anchor_archive_pages.is_empty() {
        return Err(invalid(
            "Archive-only verification requires non-empty authority and anchor archives",
        ));
    }
    match verify_archive_pages_with_chain(anchor, keys, opened, fetch, known_hash, None)? {
        (Some(chain), _) => Ok(chain),
        (None, Some(verified)) => Ok(verified.chain),
        (None, None) => Err(invalid(
            "Archive-only verification produced no anchor chain",
        )),
    }
}

fn verify_archive_pages_with_chain<K: std::ops::Deref<Target = [u8; 32]>>(
    anchor: &crate::core::index::membership::TrustAnchor,
    keys: &BTreeMap<KeyEpoch, K>,
    opened: &OpenedManifest,
    mut fetch: impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    known_hash: impl Fn(DeviceId, u64) -> Result<Option<[u8; 32]>>,
    head: Option<(
        &crate::core::index::finality::SignedCandidate,
        &[Vec<u8>],
        Option<[u8; 32]>,
    )>,
) -> Result<(
    Option<crate::core::storage::anchor_archive::ArchivedChain>,
    Option<VerifiedArchivedHead>,
)> {
    use crate::core::index::finality::{format_anchor::FormatAnchor, retained_state};
    use retained_state::{ArchiveKind, visit_archive_pages_with_keys};

    let manifest = &opened.manifest;
    // The archive itself supplies the authority events for this cut. Check
    // every epoch used to read it once those events have been verified.
    let page_epochs = std::cell::RefCell::new(BTreeSet::from([opened.key_epoch]));
    let page_key = |epoch: KeyEpoch| -> Option<[u8; 32]> {
        page_epochs.borrow_mut().insert(epoch);
        keys.get(&epoch)
            .map(|key| *crate::core::index::segment::index_key(key))
    };
    if anchor.vault_id != manifest.vault_id {
        return Err(invalid("Checkpoint archive belongs to another vault"));
    }
    let mut archived_tips = BTreeMap::new();
    let mut signed_originals = Vec::new();
    let mut signed_bytes = 0usize;
    let bounds = crate::core::LogicalArtifactLimits::default();
    let mut last_source = None;
    let mut originals = BTreeMap::new();
    let mut observations = Vec::new();
    let mut archive_entries = Vec::new();
    let mut genesis_epoch = None;
    let mut raw_archived = Vec::new();
    visit_archive_pages_with_keys(
        manifest.vault_id,
        Some(opened.key_epoch),
        &page_key,
        ArchiveKind::Authority,
        &manifest.authority_archive_pages,
        &mut fetch,
        |bytes| {
            let header = crate::core::index::segment::verify_signature(bytes)?;
            if header.device == anchor.genesis_device && header.seq == 1 {
                genesis_epoch = Some(header.epoch);
            }
            signed_bytes = signed_bytes
                .checked_add(bytes.len())
                .ok_or_else(|| invalid("Checkpoint authority archive size overflow"))?;
            if signed_bytes > bounds.max_wire_size_bytes()
                || raw_archived.len() >= bounds.max_entries_count()
            {
                return Err(invalid("Checkpoint authority archive exceeds proof budget"));
            }
            raw_archived.push((header, bytes.to_vec()));
            Ok(())
        },
    )?;
    let mut genesis_commit_time_ms: Option<u64> = None;
    for (header, bytes) in raw_archived {
        let source_key =
            crate::core::index::segment::index_key(keys.get(&header.epoch).ok_or_else(|| {
                Error::not_found("Checkpoint authority original epoch is unavailable")
            })?);
        let source = crate::core::index::segment::decode_from_epoch_keys(
            &bytes,
            &source_key,
            genesis_epoch,
            keys,
            &crate::core::index::manifest::UnresolvedPages,
        )?;
        let hash = crate::core::index::segment::segment_hash(&bytes);
        let position = (source.device, source.seq);
        if source.vault_id != manifest.vault_id
            || last_source.is_some_and(|last| last >= position)
            || !manifest.frontier.iter().any(|tip| {
                tip.device == source.device
                    && source.seq <= tip.seq
                    && (source.seq < tip.seq || tip.hash == hash)
            })
        {
            return Err(invalid(
                "Checkpoint authority archive is outside its cut or order",
            ));
        }
        if known_hash(source.device, source.seq)?.is_some_and(|accepted| accepted != hash) {
            return Err(invalid(
                "Checkpoint authority original differs from verified source",
            ));
        }
        let carries_authority = crate::core::index::authority::carries_authority(&source);
        if carries_authority {
            archived_tips.insert(
                source.device,
                crate::core::index::AuthorityRef {
                    device: source.device,
                    authority_seq: source.causality.authority.sequence,
                    segment_seq: source.seq,
                    hash,
                },
            );
        }
        let mut entry_dormant = Vec::new();
        for record in &source.records {
            if let crate::core::index::IndexRecord::MemberDormant(value) = record {
                observations.push((value.last_position, value.last_position_epoch_ms));
                entry_dormant.push((value.last_position.device, value.last_position.seq));
            }
        }
        if position == (anchor.genesis_device, 1) {
            genesis_commit_time_ms = Some(source.record_commit(0)?.commit_time_ms);
        }
        archive_entries.push((position, carries_authority, entry_dormant));
        signed_originals.push((position, bytes));
        originals.insert(position, (hash, source.time_ms));
        last_source = Some(position);
    }
    if !archived_tips
        .into_values()
        .eq(manifest.authority_tips.iter().copied())
    {
        return Err(invalid(
            "Checkpoint authority archive tips differ from the manifest",
        ));
    }
    if observations.iter().any(|(observed, time)| {
        originals.get(&(observed.device, observed.seq)) != Some(&(observed.hash, *time))
    }) {
        return Err(invalid(
            "Checkpoint archive omits an exact dormancy observation",
        ));
    }
    let full_dormant: BTreeSet<_> = observations
        .iter()
        .map(|(observed, _)| (observed.device, observed.seq))
        .collect();
    for &(position, carries, _) in &archive_entries {
        if !carries && !full_dormant.contains(&position) {
            return Err(invalid(
                "Checkpoint authority archive contains an unreferenced ordinary segment",
            ));
        }
    }
    let genesis_time = genesis_commit_time_ms.unwrap_or(0);
    let mut chain = crate::core::storage::anchor_archive::ArchivedChain::new(*anchor, genesis_time);
    let authority_at = |cut: &[SegmentRef],
                        chain: &crate::core::storage::anchor_archive::ArchivedChain|
     -> Result<Vec<crate::core::index::membership::AuthorityEvent>> {
        let covered = |device, sequence| {
            cut.binary_search_by_key(&device, |tip| tip.device)
                .is_ok_and(|index| sequence <= cut[index].seq)
        };
        let mut selected = Vec::new();
        for (&(device, sequence), &(hash, _)) in &originals {
            if let Ok(index) = cut.binary_search_by_key(&device, |tip| tip.device)
                && sequence == cut[index].seq
                && hash != cut[index].hash
            {
                return Err(invalid(
                    "Archived authority conflicts with an anchor frontier tip",
                ));
            }
        }
        let mut cut_dormant = BTreeSet::new();
        for ((device, sequence), _, dormant) in &archive_entries {
            if covered(*device, *sequence) {
                cut_dormant.extend(dormant.iter().copied());
            }
        }
        for (((device, sequence), bytes), (_, carries, _)) in
            signed_originals.iter().zip(&archive_entries)
        {
            if covered(*device, *sequence)
                && (*carries || cut_dormant.contains(&(*device, *sequence)))
            {
                selected.push(bytes.clone());
            }
        }
        super::super::devices::sparse_authority_with(
            anchor,
            &selected,
            keys,
            |source| chain.source_cut(source),
            |position| chain.covers(position),
            |reference| {
                Ok(covered(reference.device, reference.seq)
                    .then(|| originals.get(&(reference.device, reference.seq)).copied())
                    .flatten())
            },
        )
    };
    visit_archive_pages_with_keys(
        manifest.vault_id,
        Some(opened.key_epoch),
        &page_key,
        ArchiveKind::Anchors,
        &manifest.anchor_archive_pages,
        &mut fetch,
        |bytes| {
            let proof = FormatAnchor::from_canonical_bytes(bytes, &chain.head_cut())?;
            let events = authority_at(&proof.candidate.frontier, &chain)?;
            chain.verify_link(&proof, &events)
        },
    )?;
    chain.require_base(manifest.base_anchor, &manifest.frontier)?;
    if !signed_originals.is_empty() || head.is_some() {
        let events = authority_at(&manifest.frontier, &chain)?;
        let cut = chain.rebuild_membership(&events, Some(&manifest.frontier))?;
        if !page_epochs.into_inner().is_subset(&cut.key_epochs()) {
            return Err(invalid("Checkpoint page epoch is outside the cut"));
        }
        if let Some((signed, carriers, enrolled_head)) = head {
            let candidate = &crate::core::index::finality::AnchorCandidate::resolve(
                signed,
                &chain.cut_of(crate::core::index::SourceBase::Anchor(
                    signed.previous_anchor,
                ))?,
            )?;
            if candidate.frontier != manifest.frontier
                || candidate.authority_tips != manifest.authority_tips
                || candidate.previous_anchor != manifest.base_anchor
                || events
                    .iter()
                    .any(|event| event.time_ms > candidate.finalized_epoch_ms)
            {
                return Err(invalid(
                    "Anchor proof does not commit to the checkpoint cut",
                ));
            }
            let votes = collect_archived_anchor_votes(
                &chain,
                candidate,
                &events,
                genesis_epoch,
                keys,
                carriers,
            )?;
            let proof = FormatAnchor {
                candidate: candidate.clone(),
                votes,
            };
            chain.verify_link(&proof, &events)?;
            if enrolled_head.is_some_and(|identity| !chain.contains(identity)) {
                return Err(Error::PermissionDenied(
                    "Portable anchor chain does not contain the enrollment head".into(),
                ));
            }
            return Ok((
                None,
                Some(VerifiedArchivedHead {
                    proof,
                    membership: chain.rebuild_membership(&events, None)?,
                    chain,
                    originals,
                    authority_originals: signed_originals
                        .into_iter()
                        .map(|(_, bytes)| bytes)
                        .collect(),
                }),
            ));
        }
    }
    Ok((Some(chain), None))
}

#[cfg(feature = "sync")]
impl Vault {
    /// Verify a store `CFSCMAN\n` manifest's `authority_archive_pages` and
    /// `anchor_archive_pages` directly without touching `catalogue_root`, `i/`,
    /// or `p/` (`FORMAT.md §6.5 / §10`).
    pub(crate) fn verify_store_archive_only_chain(
        &self,
        manifest_name: ObjectName,
        manifest_bytes: &[u8],
        fetch: &mut dyn FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<Option<crate::core::storage::anchor_archive::ArchivedChain>> {
        let inner = self.lock_inner()?;
        let Some(claim) =
            super::manifest::inspect(&inner, manifest_name, manifest_bytes, Default::default())?
        else {
            return Ok(None);
        };
        if claim.manifest.vault_id != inner.vault_id
            || claim.manifest.authority_archive_pages.is_empty()
            || claim.manifest.anchor_archive_pages.is_empty()
        {
            return Ok(None);
        }
        let tx = inner.db.read()?;
        let chain = verify_manifest_archives_only(
            &inner.trust_anchor,
            &inner.epoch_keys,
            &claim,
            fetch,
            |device, seq| tx.segment_hash(&device, seq),
        )?;
        Ok(Some(chain))
    }

    /// Cold-reader archive-only verification of a 184-byte `CFSSTOP\n` notice
    /// using only `{r/, c/M_seal, k/authority_archive_pages, k/anchor_archive_pages}`
    /// (zero `i/`, `p/`, or `catalogue_root` shards required; `FORMAT.md §6.5 / §8 / §10`).
    pub(crate) fn check_cold_archive_only_stop_notice(
        init: &crate::core::vault::InitInfo,
        recovery: &crate::core::RecoveryKey,
        envelopes: &[(ObjectName, Vec<u8>)],
        manifest: (ObjectName, &[u8]),
        notice_wire: &[u8],
        limits: crate::core::LogicalArtifactLimits,
        fetch: &mut dyn FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<Option<u32>> {
        use crate::core::format::signed_header::{
            SIGNATURE_BYTES_ED25519, STOP_NOTICE_BYTES, parse_stop_notice,
        };
        use crate::core::helpers::try_bytes_into;
        use crate::core::index::checkpoint_manifest::{open_manifest, verify_manifest_signature};

        const SIGNED_LEN: usize = STOP_NOTICE_BYTES - SIGNATURE_BYTES_ED25519;
        let Ok(parsed) = parse_stop_notice(notice_wire) else {
            return Ok(None);
        };
        let required = parsed.required_format;
        if required <= crate::core::wire::LOCAL_MAX_FORMAT
            || parsed.vault_id != init.trust_anchor.vault_id
        {
            return Ok(None);
        }
        let Ok(sig) = try_bytes_into(&notice_wire[SIGNED_LEN..]) else {
            return Ok(None);
        };
        if crate::core::crypto::verify_device_signature(
            &parsed.prefix.signer,
            &notice_wire[..SIGNED_LEN],
            &sig,
        )
        .is_err()
        {
            return Ok(None);
        }
        let keys = super::super::recovery::open_recovery_epoch_keys(
            &init.trust_anchor,
            recovery,
            envelopes,
            limits,
        );
        if keys.is_empty() {
            return Ok(None);
        }
        let Ok(header) = verify_manifest_signature(manifest.1, Default::default()) else {
            return Ok(None);
        };
        let Some(master_key) = keys.get(&header.key_epoch) else {
            return Ok(None);
        };
        let index_key = crate::core::index::segment::index_key(master_key);
        let Ok(opened) = open_manifest(manifest.1, &index_key, Default::default()) else {
            return Ok(None);
        };
        if opened.name != manifest.0 || opened.manifest.vault_id != init.trust_anchor.vault_id {
            return Ok(None);
        }
        let Ok(chain) =
            verify_manifest_archives_only(&init.trust_anchor, &keys, &opened, fetch, |_, _| {
                Ok(None)
            })
        else {
            return Ok(None);
        };
        let Some(proof) = chain.proof_at_height(parsed.prefix.sequence) else {
            return Ok(None);
        };
        if proof.candidate.height == parsed.prefix.sequence
            && proof.candidate.hash()? == parsed.candidate_hash
            && proof.candidate.upgrade_to_format == required
            && proof
                .votes
                .iter()
                .any(|(id, _)| *id == parsed.prefix.signer)
        {
            return Ok(Some(required));
        }
        Ok(None)
    }
}
fn collect_archived_anchor_votes<K: std::ops::Deref<Target = [u8; 32]>>(
    chain: &crate::core::storage::anchor_archive::ArchivedChain,
    candidate: &crate::core::index::finality::AnchorCandidate,
    events: &[crate::core::index::membership::AuthorityEvent],
    genesis_epoch: Option<KeyEpoch>,
    keys: &BTreeMap<KeyEpoch, K>,
    carriers: &[Vec<u8>],
) -> Result<
    Vec<(
        DeviceId,
        crate::core::index::finality::format_vote::FormatVote,
    )>,
> {
    crate::core::LogicalArtifactLimits::default().check_proof(carriers)?;
    let required = chain.required_signers(candidate, events)?;
    let mut votes = BTreeMap::new();
    let mut authorized = false;
    let candidate_hash = candidate.hash()?;
    for bytes in carriers {
        let header = crate::core::index::segment::verify_signature(bytes)?;
        let key = crate::core::index::segment::index_key(
            keys.get(&header.epoch)
                .ok_or_else(|| Error::not_found("Anchor carrier epoch is unavailable"))?,
        );
        let source = crate::core::index::segment::decode_from_epoch_keys(
            bytes,
            &key,
            genesis_epoch,
            keys,
            &crate::core::index::manifest::UnresolvedPages,
        )?;
        if !required.contains(&source.device)
            || source.causality.base
                != crate::core::index::SourceBase::Anchor(candidate.previous_anchor)
            || candidate
                .frontier
                .iter()
                .any(|tip| tip.device == source.device && tip.seq >= source.seq)
        {
            continue;
        }
        authorized |= chain.authorize_candidate_carrier(candidate, events, &source)?;
        for record in &source.records {
            let crate::core::index::IndexRecord::AnchorVoteV1(vote) = record else {
                continue;
            };
            if vote.candidate_hash != candidate_hash
                || vote.previous_anchor != candidate.previous_anchor
            {
                continue;
            }
            chain.validate_source(&source)?;
            let format = vote.format_vote(source.device)?;
            format.verify(candidate.vault_id, source.device)?;
            if let Some(previous) = votes.insert(source.device, format.clone())
                && previous != format
            {
                return Err(invalid(
                    "Archived candidate has conflicting votes by one signer",
                ));
            }
        }
    }
    if !authorized {
        return Err(Error::PermissionDenied(
            "Candidate has no authorized log carrier".into(),
        ));
    }
    if votes.len() != required.len() {
        return Err(Error::PermissionDenied(
            "Anchor proof is missing exact signed vote carriers".into(),
        ));
    }
    Ok(votes.into_iter().collect())
}

fn shard_nonce_key(object: ObjectName) -> String {
    format!("checkpoint-shard-nonce/v1/{object}")
}

fn read_shard_nonce(tx: &impl TxRead, object: ObjectName) -> Result<Option<[u8; 24]>> {
    tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, shard_nonce_key(object).as_bytes(), 64)?
        .map(|bytes| crate::core::helpers::try_bytes_into(&bytes))
        .transpose()
}

fn shard_epoch_key(object: ObjectName) -> String {
    format!("checkpoint-shard-epoch/v1/{object}")
}

fn read_shard_epoch(tx: &impl TxRead, object: ObjectName) -> Result<Option<KeyEpoch>> {
    tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, shard_epoch_key(object).as_bytes(), 64)?
        .map(|bytes| Ok(KeyEpoch(crate::core::helpers::try_bytes_into(&bytes)?)))
        .transpose()
}

fn publication_object(
    inner: &VaultInner,
    path: &std::path::Path,
    manifest: &Manifest,
    object: ObjectName,
) -> Result<Option<Vec<u8>>> {
    if manifest.publisher != inner.device_id {
        return Ok(None);
    }
    let publication = match super::reservation(inner, manifest.publication_seq) {
        Ok(publication) => publication,
        Err(Error::NotFound(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let tx = inner.db.read()?;
    let Some(prepared) =
        tx.get_sealed::<PreparedObject>(Table::Settings, &publication.prepared_key(object)?)?
    else {
        return Ok(None);
    };
    if prepared.object()? != object {
        return Err(invalid("Checkpoint spool preparation differs"));
    }
    match super::spool(path, publication, false).and_then(|dir| super::read_file(&dir, object)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn reclaim_checkpoint_shards(
    inner: &VaultInner,
    path: &std::path::Path,
    name: ObjectName,
) -> Result<()> {
    let row = registration(inner, name)?;
    let manifest_epoch = crate::core::index::checkpoint_manifest::verify_manifest_signature(
        &row.0.manifest,
        Default::default(),
    )?
    .key_epoch;
    let manifest = claim(inner, name, &row)?;
    let mut walker = CatalogueWalker::new(
        manifest.vault_id,
        manifest.catalog_root.clone(),
        Default::default(),
    )?;
    while let Some(reference) = walker.next(
        &mut |object| super::bootstrap::read(path, *object),
        &inner.index_keys,
    )? {
        if reference.kind() == ContributionKind::ManifestPages {
            continue;
        }
        let Some(cached) = super::bootstrap::read(path, reference.name())? else {
            continue;
        };
        let shard_epoch = crate::core::format::page_frame::peek_header(&cached)
            .map(|h| h.key_epoch)
            .unwrap_or(manifest_epoch);
        let key = inner
            .index_keys
            .get(&shard_epoch)
            .map(|key| **key)
            .ok_or_else(|| Error::not_found("Checkpoint shard epoch unavailable"))?;
        if retire::reconstruct_shard(inner, shard_epoch, name, &manifest, &reference, &key)?
            .is_some()
        {
            exit_at("before-bootstrap-shard-unlink");
            super::bootstrap::remove(path, reference.name())?;
            exit_at("after-bootstrap-shard-unlink");
        }
    }
    Ok(())
}

fn verify_archived_catalogue<K: std::ops::Deref<Target = [u8; 32]>>(
    genesis: [u8; 32],
    keys: &BTreeMap<KeyEpoch, K>,
    manifest: &Manifest,
    base: &[SegmentRef],
    fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    mut reconstruct: impl FnMut(&ShardReference, &[u8; 32]) -> Result<Option<Vec<u8>>>,
) -> Result<(entries::Entries, BTreeMap<(DeviceId, u64), ([u8; 32], u64)>)> {
    let mut entries = entries::Entries::with_keys(
        keys.iter()
            .map(|(epoch, key)| (*epoch, crate::core::index::segment::index_key(key)))
            .collect(),
    );
    let key_for = |epoch| {
        keys.get(&epoch)
            .map(|key| *crate::core::index::segment::index_key(key))
            .ok_or_else(|| Error::not_found("Archived checkpoint index key is unavailable"))
    };
    let keyring = crate::core::index::checkpoint::EpochKeys(&key_for);
    let mut walker = CatalogueWalker::new(
        manifest.vault_id,
        manifest.catalog_root.clone(),
        Default::default(),
    )?;
    let mut roots = BTreeMap::new();
    for expected in &manifest.author_roots {
        roots.insert(
            expected.author,
            AuthorCommitment::empty_in_domain(
                manifest.vault_id,
                manifest.base_anchor,
                genesis,
                expected.author,
            )?,
        );
    }
    let pruning_base = if manifest.base_anchor == genesis {
        &[][..]
    } else {
        base
    };
    let mut names = BTreeSet::new();
    let mut record_positions = BTreeSet::new();
    let mut historical = sources::HistoricalDescriptors::default();
    let mut descriptors = BTreeMap::new();
    let mut archived_pages = BTreeSet::new();
    let mut summary = crate::core::index::checkpoint_manifest::IndexSizeSummary::default();
    while let Some(reference) = walker.next(
        &mut |name| {
            names.insert(*name);
            fetch(name)
        },
        &keyring,
    )? {
        names.insert(reference.name());
        let kind = reference.kind();
        let fallback_key = keys
            .values()
            .next()
            .map(|key| *crate::core::index::segment::index_key(key))
            .unwrap_or([0; 32]);
        let bytes = match reconstruct(&reference, &fallback_key)? {
            Some(bytes) => bytes,
            None => fetch(&reference.name())?
                .ok_or_else(|| Error::not_found(format!(
                    "Archived checkpoint shard {} requires its prepared ciphertext or retired historical contribution inputs",
                    reference.name()
                )))?,
        };
        let (_, inputs) =
            reference.verify_shard(manifest.vault_id, &keyring, &bytes, Default::default())?;
        for contribution in inputs {
            if kind == ContributionKind::ManifestPages {
                contribution.page()?;
                if !archived_pages.insert(contribution.key().to_vec()) {
                    return Err(invalid("Archived checkpoint repeats a manifest page"));
                }
                summary.add_original(kind, &contribution)?;
                entries.add(kind, contribution)?;
                continue;
            }
            let (device, sequence) = source_position(&contribution, manifest)?;
            if kind == ContributionKind::SegmentDescriptors {
                let seg: crate::core::wire::generated::CheckpointSegmentInput =
                    crate::core::wire::decode_message(contribution.value())?;
                historical.descriptor_with_proof(
                    pruning_base,
                    device,
                    sequence,
                    !seg.proof_source.is_empty(),
                );
                if let Some(digest) = seg.hash.as_ref()
                    && let Ok(hash) = crate::core::helpers::try_bytes_into::<32>(&digest.value)
                    && let Ok(ctx) = crate::core::wire::decode_message::<
                        crate::core::wire::generated::SegmentContext,
                    >(&seg.context)
                {
                    descriptors.insert((device, sequence), (hash, ctx.sealed_epoch_ms));
                }
            } else {
                historical.record(pruning_base, device, sequence);
                let position: [u8; 44] = crate::core::helpers::try_bytes_into(
                    contribution
                        .key()
                        .get(..44)
                        .ok_or_else(|| invalid("Archived record position is missing"))?,
                )?;
                if !record_positions.insert(position) {
                    return Err(invalid("Archived checkpoint repeats a record position"));
                }
            }
            summary.add_original(kind, &contribution)?;
            roots
                .get_mut(&device)
                .ok_or_else(|| invalid("Archived checkpoint author is outside the cut"))?
                .insert(kind, &contribution)?;
            entries.add(kind, contribution)?;
        }
    }
    for expected in &manifest.author_roots {
        let aggregate = &roots[&expected.author];
        if aggregate.author_root()? != *expected {
            return Err(invalid("Archived checkpoint author root differs"));
        }
        let index = manifest
            .frontier
            .binary_search_by_key(&expected.author, |tip| tip.device)
            .map_err(|_| invalid("Archived checkpoint author is outside the cut"))?;
        let through = manifest.frontier[index].seq;
        if through
            .checked_sub(sources::compacted_descriptor_count(
                pruning_base,
                expected.author,
            ))
            .and_then(|count| count.checked_add(historical.count(expected.author)))
            != Some(aggregate.kind_count(ContributionKind::SegmentDescriptors))
        {
            return Err(invalid("Archived checkpoint descriptor coverage differs"));
        }
    }
    historical.finish()?;
    summary.catalogue_and_shard_length_bytes = super::manifest::object_lengths(names)?;
    let lookup = |epoch: KeyEpoch| key_for(epoch).ok();
    summary.archive_length_bytes = super::manifest::object_lengths(
        super::manifest::archive_names(manifest, &lookup, fetch, false)?,
    )?;
    if summary != manifest.index_size_summary {
        return Err(invalid("Archived checkpoint index size summary differs"));
    }
    Ok((entries, descriptors))
}

const ARCHIVED_BOOTSTRAP_PREFIX: &[u8] = b"checkpoint-archived-bootstrap/v1/";

fn archived_bootstrap_key(identity: [u8; 32], kind: u8) -> Vec<u8> {
    [ARCHIVED_BOOTSTRAP_PREFIX, identity.as_slice(), &[kind]].concat()
}

pub(super) fn read_archived_bootstrap_proof(
    tx: &impl TxRead,
    identity: [u8; 32],
) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let proof = tx
        .get_sealed::<Vec<u8>>(Table::Settings, &archived_bootstrap_key(identity, b'p'))?
        .ok_or_else(|| Error::not_found("Staged checkpoint proof is unavailable"))?;
    let prefix = archived_bootstrap_key(identity, b'c');
    let end = crate::core::helpers::prefix_end(&prefix);
    let mut carriers = Vec::new();
    let mut total = 0usize;
    let limits = crate::core::LogicalArtifactLimits::default();
    tx.visit_raw(Table::Settings, &prefix, Some(&end), |row_key, sealed| {
        let bytes: Vec<u8> = tx.open_sealed(Table::Settings, row_key, sealed)?;
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| invalid("Staged checkpoint carrier budget overflow"))?;
        limits.check_size(total)?;
        limits.check_entries(carriers.len() + 1)?;
        if row_key[prefix.len()..] != crate::core::index::segment::segment_hash(&bytes) {
            return Err(invalid("Staged checkpoint carrier identity differs"));
        }
        carriers.push(bytes);
        Ok(())
    })?;
    Ok((proof, carriers))
}

pub(super) fn staged_enrollment_checkpoint(
    tx: &impl TxRead,
    checkpoint: ObjectName,
) -> Result<bool> {
    let Some(enrollment) = super::super::enrollment_anchor_pending(tx)? else {
        return Ok(false);
    };
    if crate::core::storage::anchor_archive::head_header(tx)?.is_some()
        && tx
            .get_raw(Table::Settings, RECOVERY_CHECKPOINT_STORE_KEY)?
            .is_none()
    {
        return Ok(false);
    }
    let stored =
        tx.get_sealed::<Vec<u8>>(Table::Settings, &archived_bootstrap_key(enrollment, b'm'))?;
    Ok(stored.as_deref() == Some(checkpoint.to_string().as_bytes()))
}

const RECOVERY_CHECKPOINT_STORE_KEY: &[u8] = b"checkpoint-recovery-store/v1";
const PUBLISHED_ARCHIVE_PREFIX: &[u8] = b"checkpoint-archived-publication/v1/";

fn published_archive_key(name: ObjectName) -> Vec<u8> {
    [PUBLISHED_ARCHIVE_PREFIX, name.to_string().as_bytes()].concat()
}

fn mark_published_archive(
    tx: &crate::core::storage::metadata_store::WriteTx<'_>,
    candidate: &crate::core::index::finality::AnchorCandidate,
) -> Result<()> {
    let mut row = candidate.height.to_be_bytes().to_vec();
    row.extend_from_slice(&candidate.hash()?);
    tx.put_sealed(
        Table::Settings,
        &published_archive_key(candidate.checkpoint),
        &row,
    )
}

pub(in crate::core::vault) fn published_archive_matches(
    tx: &impl TxRead,
    name: ObjectName,
) -> Result<bool> {
    use crate::core::storage::anchor_archive;
    let Some(row) =
        tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, &published_archive_key(name), 256)?
    else {
        return Ok(false);
    };
    let (height, digest) = decode_published_archive(&row)?;
    if anchor_archive::head_header(tx)?.is_none_or(|head| head.height < height) {
        return Ok(false);
    }
    anchor_archive::at_height(tx, height)?
        .map(|row| {
            let candidate = row.proof.candidate;
            Ok(candidate.checkpoint == name && candidate.hash()? == digest)
        })
        .transpose()
        .map(|matches| matches.unwrap_or(false))
}

fn decode_published_archive(row: &[u8]) -> Result<(u64, [u8; 32])> {
    let (height, digest) = row
        .split_at_checked(8)
        .ok_or_else(|| invalid("Published archive row is truncated"))?;
    Ok((
        u64::from_be_bytes(crate::core::helpers::try_bytes_into(height)?),
        crate::core::helpers::try_bytes_into(digest)?,
    ))
}

fn enrollment_archive_for_checkpoint(
    inner: &VaultInner,
    tx: &impl TxRead,
    name: ObjectName,
) -> Result<Option<Arc<VerifiedArchivedHead>>> {
    if staged_enrollment_checkpoint(tx, name)? {
        load_enrollment_archived_head(inner)?
            .map(Some)
            .ok_or_else(|| invalid("Verified enrollment archive is missing"))
    } else {
        Ok(None)
    }
}

pub(in crate::core::vault) fn staged_enrollment_candidate(
    tx: &impl TxRead,
) -> Result<Option<crate::core::index::finality::SignedCandidate>> {
    let Some(enrollment) = super::super::enrollment_anchor_pending(tx)? else {
        return Ok(None);
    };
    let Some(identity) =
        tx.get_sealed::<Vec<u8>>(Table::Settings, &archived_bootstrap_key(enrollment, b's'))?
    else {
        return Ok(None);
    };
    let identity = crate::core::helpers::try_bytes_into(&identity)?;
    let (proof, _) = match read_archived_bootstrap_proof(tx, identity) {
        Ok(found) => found,
        Err(Error::NotFound(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let candidate =
        crate::core::index::finality::format_anchor::FormatAnchor::signed_candidate(&proof)?;
    if candidate.hash()? != identity {
        return Err(invalid("Staged enrollment anchor identity differs"));
    }
    Ok(Some(candidate))
}

pub(in crate::core::vault) fn load_enrollment_archived_head(
    inner: &VaultInner,
) -> Result<Option<Arc<VerifiedArchivedHead>>> {
    let stamp = authority_stamp(inner)?;
    if let Some((cached, archive)) = &inner.checkpoint_authority_cache.borrow().archive
        && *cached == stamp
    {
        ensure_authority_stamp(inner, stamp)?;
        return Ok(Some(archive.clone()));
    }
    let tx = inner.db.read()?;
    let Some(enrollment) = super::super::enrollment_anchor_pending(&tx)? else {
        return Ok(None);
    };
    if crate::core::storage::anchor_archive::head_header(&tx)?.is_some()
        && tx
            .get_raw(Table::Settings, RECOVERY_CHECKPOINT_STORE_KEY)?
            .is_none()
    {
        return Ok(None);
    }
    let Some(identity) =
        tx.get_sealed::<Vec<u8>>(Table::Settings, &archived_bootstrap_key(enrollment, b's'))?
    else {
        return Ok(None);
    };
    let identity = crate::core::helpers::try_bytes_into(&identity)?;
    let (proof, carriers) = read_archived_bootstrap_proof(&tx, identity)?;
    let candidate =
        crate::core::index::finality::format_anchor::FormatAnchor::signed_candidate(&proof)?;
    if candidate.hash()? != identity {
        return Err(invalid("Staged enrollment anchor identity differs"));
    }
    let path = inner.owner_lease()?.vault_path().to_path_buf();
    let wire = super::bootstrap::read_manifest(&inner, &path, candidate.checkpoint)?
        .ok_or_else(|| Error::not_found("Staged enrollment manifest is unavailable"))?;
    let opened = super::manifest::inspect(&inner, candidate.checkpoint, &wire, Default::default())?
        .ok_or_else(|| Error::not_found("Staged enrollment manifest key is unavailable"))?;
    let verified = verify_archive_pages(
        &inner.trust_anchor,
        &inner.epoch_keys,
        &opened,
        |name| super::bootstrap::read(&path, name),
        |device, sequence| tx.segment_hash(&device, sequence),
        Some((&candidate, &carriers, Some(enrollment))),
    )?
    .ok_or_else(|| invalid("Staged enrollment anchor proof is unavailable"))?;
    if verified.proof.canonical_bytes()? != proof {
        return Err(invalid("Staged enrollment vote proof differs"));
    }
    ensure_authority_stamp(inner, stamp)?;
    let verified = Arc::new(verified);
    inner.checkpoint_authority_cache.borrow_mut().archive = Some((stamp, verified.clone()));
    Ok(Some(verified))
}

impl Vault {
    /// Whether this exact checkpoint has a verified pending enrollment archive.
    pub fn enrollment_checkpoint_archive_matches(&self, name: ObjectName) -> Result<bool> {
        let inner = self.lock_inner()?;
        staged_enrollment_checkpoint(&inner.db.read()?, name)
    }

    /// Stage the immutable objects of an independently verified anchor checkpoint.
    /// A retry reuses authenticated bytes in the private bootstrap cache.
    pub fn stage_checkpoint_archived_anchor(
        &self,
        proof: &[u8],
        wire: &[u8],
        carriers: &[Vec<u8>],
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<()> {
        let candidate =
            crate::core::index::finality::format_anchor::FormatAnchor::signed_candidate(proof)?;
        let verified =
            self.verified_checkpoint_archived_anchor(proof, wire, carriers, true, &mut |name| {
                if let Some(bytes) = super::bootstrap::read(&self.path, *name)? {
                    return Ok(Some(bytes));
                }
                let Some(bytes) = fetch(name)? else {
                    return Ok(None);
                };
                super::bootstrap::retain(&self.path, *name, &bytes)?;
                Ok(Some(bytes))
            })?;
        let identity = candidate.hash()?;
        let proof_key = archived_bootstrap_key(identity, b'p');
        let carrier_prefix = archived_bootstrap_key(identity, b'c');
        let inner = self.lock_inner()?;
        if registered_manifest_bytes(&inner, candidate.checkpoint)?.is_none() {
            super::bootstrap::retain(&self.path, candidate.checkpoint, wire)?;
        }
        let tx = inner.db.write()?;
        if let Some(existing) = tx.get_sealed::<Vec<u8>>(Table::Settings, &proof_key)? {
            if existing != proof {
                return Err(invalid("Staged checkpoint proof differs"));
            }
        } else {
            for bytes in carriers {
                let digest = crate::core::index::segment::segment_hash(bytes);
                let key = [carrier_prefix.as_slice(), digest.as_slice()].concat();
                tx.put_sealed(Table::Settings, &key, bytes)?;
            }
            tx.put_sealed(Table::Settings, &proof_key, &proof.to_vec())?;
        }
        if let Some(enrollment) = super::super::enrollment_anchor_pending(&tx)? {
            verified.chain.stage_source_bases(&tx)?;
            let key = archived_bootstrap_key(enrollment, b's');
            if tx.get_sealed::<Vec<u8>>(Table::Settings, &key)?.is_none() {
                tx.put_sealed(Table::Settings, &key, &identity.to_vec())?;
                tx.put_sealed(
                    Table::Settings,
                    &archived_bootstrap_key(enrollment, b'm'),
                    &candidate.checkpoint.to_string().into_bytes(),
                )?;
            }
        }
        tx.commit()
    }

    /// Test whether staging completed for this exact candidate identity.
    pub fn checkpoint_archived_anchor_staged(&self, identity: [u8; 32]) -> Result<bool> {
        let inner = self.lock_inner()?;
        Ok(inner
            .db
            .read()?
            .get_raw_prefix(Table::Settings, &archived_bootstrap_key(identity, b'p'), 0)?
            .is_some())
    }

    /// Reverify a staged archived checkpoint using its durable original proof.
    pub fn verify_staged_checkpoint_archived_anchor(&self, identity: [u8; 32]) -> Result<()> {
        self.staged_checkpoint_archived_candidate(identity)
            .map(drop)
    }

    /// Return the independently verified candidate, including its chain height.
    /// Used to compare complete archive checkpoints without admitting any.
    pub fn staged_checkpoint_archived_candidate(
        &self,
        identity: [u8; 32],
    ) -> Result<crate::core::index::finality::AnchorCandidate> {
        Ok(self.verified_staged_checkpoint(identity)?.proof.candidate)
    }

    #[cfg(feature = "sync")]
    pub(crate) fn staged_recovery_path(
        &self,
        identity: [u8; 32],
    ) -> Result<crate::core::vault::RecoveryPath> {
        self.verified_staged_checkpoint(identity)?.recovery_path()
    }

    /// Compare complete archived proofs independently of the live suffix.
    /// Overlapping votes still need the ordinary replacement/order check.
    #[cfg(feature = "sync")]
    pub(crate) fn check_disjoint_archived_fork(&self, identity: [u8; 32]) -> Result<()> {
        use crate::core::storage::{anchor_archive, anchor_conflicts};
        let remote = self.verified_staged_checkpoint(identity)?;
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        for candidate in remote.chain.candidates() {
            let Some(local) = anchor_archive::at_height(&tx, candidate.height)? else {
                break;
            };
            if local.proof.candidate.hash()? == candidate.hash()? {
                continue;
            }
            let other = remote
                .chain
                .proof_at_height(candidate.height)
                .ok_or(Error::Aborted)?;
            let left: Vec<_> = local.proof.votes.iter().map(|(id, _)| *id).collect();
            let right: Vec<_> = other.votes.iter().map(|(id, _)| *id).collect();
            if left.iter().any(|id| right.contains(id)) {
                break;
            }
            anchor_conflicts::record_verified(&tx, &local.proof, other, &left, &right, &[])?;
            tx.commit()?;
            return Err(Error::Locked(
                "Reclamation halted by conflicting anchors".into(),
            ));
        }
        Ok(())
    }

    pub(in crate::core::vault) fn verified_staged_checkpoint(
        &self,
        identity: [u8; 32],
    ) -> Result<VerifiedArchivedHead> {
        let (proof, carriers) = {
            let inner = self.lock_inner()?;
            read_archived_bootstrap_proof(&inner.db.read()?, identity)?
        };
        let candidate =
            crate::core::index::finality::format_anchor::FormatAnchor::signed_candidate(&proof)?;
        if candidate.hash()? != identity {
            return Err(invalid("Staged checkpoint candidate identity differs"));
        }
        let manifest = {
            let inner = self.lock_inner()?;
            super::bootstrap::read_manifest(&inner, &self.path, candidate.checkpoint)?
                .ok_or_else(|| Error::not_found("Staged checkpoint manifest is unavailable"))?
        };
        self.verified_checkpoint_archived_anchor(&proof, &manifest, &carriers, true, &mut |name| {
            super::bootstrap::read(&self.path, *name)
        })
    }

    /// Store selected for the durable recovery checkpoint, when one is pending.
    pub fn selected_recovery_checkpoint_store(
        &self,
    ) -> Result<Option<crate::core::index::StoreId>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        tx.get_sealed_bounded::<Vec<u8>>(Table::Settings, RECOVERY_CHECKPOINT_STORE_KEY, 256)?
            .map(|bytes| {
                crate::core::helpers::try_bytes_into(&bytes).map(crate::core::index::StoreId)
            })
            .transpose()
    }

    /// Bind a verified archive to an unpublished recovery handoff.
    pub fn select_staged_recovery_checkpoint(
        &self,
        identity: [u8; 32],
        store: crate::core::index::StoreId,
    ) -> Result<ObjectName> {
        self.select_staged_store_checkpoint(identity, store, None)?
            .ok_or_else(|| Error::Locked("Archive selection requires cold store recovery".into()))
    }

    /// Select an independently verified successor without changing the admitted head.
    #[cfg(feature = "sync")]
    pub(crate) fn select_staged_catch_up_checkpoint(
        &self,
        identity: [u8; 32],
        store: crate::core::index::StoreId,
        gaps: &[(DeviceId, u64)],
    ) -> Result<Option<ObjectName>> {
        self.select_staged_store_checkpoint(identity, store, Some(gaps))
    }

    fn select_staged_store_checkpoint(
        &self,
        identity: [u8; 32],
        store: crate::core::index::StoreId,
        gaps: Option<&[(DeviceId, u64)]>,
    ) -> Result<Option<ObjectName>> {
        let verified = self.verified_staged_checkpoint(identity)?;
        let mut inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        let returning = if let Some(gaps) = gaps {
            let Some(member) = inner.membership.get(&inner.device_id) else {
                return Ok(None);
            };
            let returning = verified.dormant_tip(inner.device_id);
            if (member.access_role != crate::core::index::AccessRole::ReadOnly
                && returning.is_none())
                || crate::core::storage::anchor_archive::head_header(&tx)?
                    .is_some_and(|head| head.height >= verified.proof.candidate.height)
                || !verified.proof.candidate.frontier.iter().any(|tip| {
                    gaps.iter()
                        .any(|(device, through)| *device == tip.device && *through <= tip.seq)
                })
            {
                return Ok(None);
            }
            verified.chain.local_prefix_height(&tx)?;
            returning
        } else {
            if !crate::core::storage::anchor_locks::store_recovery_handoff_pending(&tx)?
                || crate::core::storage::anchor_archive::head_header(&tx)?.is_some()
            {
                return Ok(None);
            }
            None
        };
        if let Some(pending) = super::super::enrollment_anchor_pending(&tx)?
            && pending != identity
        {
            return Err(Error::Locked(
                "Recovery already selected another anchor".into(),
            ));
        }
        if let Some(closed) = returning {
            if tx.table_exists(Table::ReturnJournal)?
                && tx
                    .get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(
                        Table::ReturnJournal,
                        &[],
                    )?
                    .is_some_and(|marker| {
                        marker.phase != 4
                            && !(marker.phase == 1 && marker.original_record == identity)
                    })
            {
                return Ok(None);
            }
            super::super::policy::stage_return_journal(&inner, &tx, closed, Some(identity))?;
        }
        let checkpoint = verified.proof.candidate.checkpoint;
        super::store_bootstrap::reserve(&tx, store, checkpoint)?;
        verified.chain.stage_source_bases(&tx)?;
        for bytes in &verified.authority_originals {
            let header = crate::core::index::segment::verify_signature(bytes)?;
            let position =
                crate::core::storage::metadata_store::segment_key(&header.device, header.seq);
            if tx
                .get_plain::<Vec<u8>>(Table::BootstrapSources, &position)?
                .is_some_and(|known| known != *bytes)
            {
                return Err(invalid("Recovery archive conflicts with a known original"));
            }
            tx.put_plain(Table::BootstrapSources, &position, bytes)?;
            super::super::devices::record_proof_clock(
                &tx,
                bytes,
                &inner.epoch_keys,
                Some(&verified.chain),
            )?;
        }
        super::super::devices::archive_authority_proof(
            &tx,
            &verified.authority_originals,
            &inner.epoch_keys,
        )?;
        tx.put_sealed(
            Table::Settings,
            super::super::ENROLLMENT_ANCHOR_HEAD_KEY,
            &identity.to_vec(),
        )?;
        tx.put_sealed(
            Table::Settings,
            &archived_bootstrap_key(identity, b's'),
            &identity.to_vec(),
        )?;
        tx.put_sealed(
            Table::Settings,
            &archived_bootstrap_key(identity, b'm'),
            &checkpoint.to_string().into_bytes(),
        )?;
        tx.put_sealed(
            Table::Settings,
            RECOVERY_CHECKPOINT_STORE_KEY,
            &store.0.to_vec(),
        )?;
        tx.commit()?;
        if returning.is_some() {
            inner.refresh_return_pins()?;
        }
        Ok(Some(checkpoint))
    }

    /// Find and stage the authorized anchor for a checkpoint from original suffix segments.
    /// The caller supplies only a signed manifest and the bounded source objects it found.
    pub fn stage_checkpoint_from_archived_suffix(
        &self,
        name: ObjectName,
        wire: &[u8],
        carriers: &[Vec<u8>],
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<Option<[u8; 32]>> {
        crate::core::LogicalArtifactLimits::default().check_proof(carriers)?;
        let (anchor, keys, opened) = self.archived_checkpoint_context(name, wire)?;
        let enrollment_head = self.enrollment_anchor_pending()?;
        let Some(verified) =
            verify_archived_suffix(&anchor, &keys, &opened, carriers, enrollment_head, fetch)?
        else {
            return Ok(None);
        };
        let identity = verified.proof.candidate.hash()?;
        let proof = verified.proof;
        self.stage_checkpoint_archived_anchor(&proof.canonical_bytes()?, wire, carriers, fetch)?;
        Ok(Some(identity))
    }

    /// Assemble the exact required vote proof from authenticated suffix originals.
    /// This verifies the portable chain and grants no local admission authority.
    pub fn assemble_checkpoint_archived_anchor(
        &self,
        candidate: &[u8],
        wire: &[u8],
        carriers: &[Vec<u8>],
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<Vec<u8>> {
        let candidate =
            crate::core::index::finality::SignedCandidate::from_canonical_bytes(candidate)?;
        let (anchor, keys, opened) =
            self.archived_checkpoint_context(candidate.checkpoint, wire)?;
        verify_archive_pages(
            &anchor,
            &keys,
            &opened,
            |name| fetch(&name),
            |_, _| Ok(None),
            Some((&candidate, carriers, self.enrollment_anchor_pending()?)),
        )?
        .ok_or_else(|| invalid("Archived anchor proof is unavailable"))?
        .proof
        .canonical_bytes()
    }

    fn archived_checkpoint_context(
        &self,
        name: ObjectName,
        wire: &[u8],
    ) -> Result<(
        crate::core::index::membership::TrustAnchor,
        BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
        OpenedManifest,
    )> {
        let inner = self.lock_inner()?;
        let opened = super::manifest::inspect(&inner, name, wire, Default::default())?
            .ok_or_else(|| Error::not_found("Checkpoint archive manifest epoch is unavailable"))?;
        let keys = inner
            .epoch_keys
            .iter()
            .map(|(epoch, key)| (*epoch, key.snapshot()))
            .collect::<BTreeMap<_, _>>();
        Ok((inner.trust_anchor, keys, opened))
    }

    /// Verify an anchor's exact checkpoint and portable vote chain against pinned genesis.
    /// The result carries no checkpoint activation or source-admission authority.
    pub fn verify_checkpoint_archived_anchor(
        &self,
        proof: &[u8],
        wire: &[u8],
        carriers: &[Vec<u8>],
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<()> {
        self.verified_checkpoint_archived_anchor(proof, wire, carriers, false, fetch)
            .map(drop)
    }

    fn verified_checkpoint_archived_anchor(
        &self,
        proof: &[u8],
        wire: &[u8],
        carriers: &[Vec<u8>],
        local_shards: bool,
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<VerifiedArchivedHead> {
        let proof_bytes = proof;
        let candidate =
            crate::core::index::finality::format_anchor::FormatAnchor::signed_candidate(proof)?;
        let (anchor, keys, opened) =
            self.archived_checkpoint_context(candidate.checkpoint, wire)?;
        let assembled = verify_archive_pages(
            &anchor,
            &keys,
            &opened,
            |name| fetch(&name),
            |_, _| Ok(None),
            Some((&candidate, carriers, self.enrollment_anchor_pending()?)),
        )?;
        let assembled = assembled.ok_or_else(|| invalid("Archived anchor proof is unavailable"))?;
        if assembled.proof.canonical_bytes()? != proof_bytes {
            return Err(invalid(
                "Anchor proof differs from its signed vote carriers",
            ));
        }
        let manifest_epoch = opened.key_epoch;
        let manifest = opened.manifest;
        let genesis_epoch = self.lock_inner()?.genesis_key_epoch;
        let (entries, _) = verify_archived_catalogue(
            anchor.genesis_hash,
            &keys,
            &manifest,
            if manifest.base_anchor == anchor.genesis_hash {
                &[]
            } else {
                assembled.chain.proven_frontier(manifest.base_anchor)?
            },
            fetch,
            |reference, key| {
                if !local_shards {
                    return Ok(None);
                }
                if let Some(bytes) = super::bootstrap::read(&self.path, reference.name())? {
                    return Ok(Some(bytes));
                }
                let inner = self.lock_inner()?;
                if let Some(bytes) =
                    publication_object(&inner, &self.path, &manifest, reference.name())?
                {
                    return Ok(Some(bytes));
                }
                let retired = retire::reconstruct_shard(
                    &inner,
                    manifest_epoch,
                    candidate.checkpoint,
                    &manifest,
                    reference,
                    key,
                )?;
                #[cfg(feature = "sync")]
                if retired.is_none() {
                    return early_reclamation::reconstruct_from_verified_scratch(
                        &inner,
                        &self.path,
                        manifest_epoch,
                        candidate.checkpoint,
                        &manifest,
                        reference,
                        key,
                    );
                }
                Ok(retired)
            },
        )?;
        read_archived_compaction(
            &assembled,
            manifest_epoch,
            &manifest,
            genesis_epoch,
            &keys,
            fetch,
            &entries,
        )?;
        if local_shards && manifest.base_anchor != anchor.genesis_hash {
            let base = assembled.chain.proven_candidate(manifest.base_anchor)?;
            // A checkpoint that emits all historical pages may be imported
            // without this extra witness. Omitted pages require it later.
            match read_base_compacted_versions(base, &keys, fetch) {
                Ok(_) | Err(Error::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(assembled)
    }
}

fn read_base_compacted_versions<K: std::ops::Deref<Target = [u8; 32]>>(
    base: &crate::core::index::finality::AnchorCandidate,
    keys: &BTreeMap<KeyEpoch, K>,
    fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<BTreeSet<crate::core::index::VersionId>> {
    use crate::core::index::finality::retained_state;
    if base.compacted_versions.is_empty() {
        return Ok(BTreeSet::new());
    }
    let lookup_key = |ep: KeyEpoch| {
        keys.get(&ep)
            .map(|k| *crate::core::index::segment::index_key(k))
    };
    retained_state::compacted_versions_with_keys(
        base.vault_id,
        base.height,
        &base.compacted_versions,
        None,
        &lookup_key,
        &mut |name| fetch(&name),
    )
}

fn read_archived_compaction<K: std::ops::Deref<Target = [u8; 32]>>(
    archive: &VerifiedArchivedHead,
    manifest_epoch: KeyEpoch,
    manifest: &Manifest,
    genesis_epoch: KeyEpoch,
    keys: &BTreeMap<KeyEpoch, K>,
    fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    entries: &entries::Entries,
) -> Result<crate::core::storage::anchor_archive::VerifiedCompaction> {
    use crate::core::format::page_frame::PageKind;
    use crate::core::index::finality::retained_state;
    let key = crate::core::index::segment::index_key(
        keys.get(&manifest_epoch)
            .ok_or_else(|| Error::not_found("Retained-state epoch is unavailable"))?,
    );
    let candidate = &archive.proof.candidate;
    let cut_epochs = archive.membership.key_epochs();
    let lookup_key = |ep: KeyEpoch| {
        keys.get(&ep)
            .filter(|_| cut_epochs.contains(&ep))
            .map(|k| *crate::core::index::segment::index_key(k))
    };
    let mut read = |name: ObjectName| fetch(&name);
    let compacted = retained_state::compacted_version_entries_with_keys(
        candidate.vault_id,
        candidate.height,
        &candidate.compacted_versions,
        Some(manifest_epoch),
        &lookup_key,
        &mut read,
    )?;
    let compacted_ids: BTreeSet<_> = compacted.keys().copied().collect();
    let head_bits = retained_state::Bitmap::read(
        candidate.vault_id,
        manifest_epoch,
        PageKind::HeadBitmap,
        &key,
        &candidate.head_bitmap_pages,
        entries.len(),
        &mut read,
    )?;
    let retired_bits = retained_state::Bitmap::read(
        candidate.vault_id,
        manifest_epoch,
        PageKind::RetiredBitmap,
        &key,
        &candidate.retired_bitmap_pages,
        entries.len(),
        &mut read,
    )?;
    if retired_bits != entries.retired_bitmap(&compacted_ids)? {
        return Err(invalid(
            "Archived retired bitmap differs from compacted set",
        ));
    }
    let released_bits = retained_state::Bitmap::read(
        candidate.vault_id,
        manifest_epoch,
        PageKind::ReleasedBitmap,
        &key,
        &candidate.released_bitmap_pages,
        entries.locators_len(),
        &mut read,
    )?;
    let released_packs = entries.released_pack_objects(&released_bits)?;
    let compacted_packs = retained_state::compacted_packs_with_keys(
        candidate.vault_id,
        candidate.height,
        &candidate.compacted_packs,
        Some(manifest_epoch),
        &lookup_key,
        &mut read,
    )?;
    let master = keys
        .get(&genesis_epoch)
        .ok_or_else(|| Error::not_found("Missing identity key"))?;
    let (newly_compacted_packs, reached) =
        entries.live_units_and_compacted_packs(master, &retired_bits, &released_bits)?;
    if !newly_compacted_packs.is_subset(&compacted_packs)
        || (candidate.height == 1 && compacted_packs != newly_compacted_packs)
    {
        return Err(invalid(
            "Archived compacted_packs_pages differs from released dead locators",
        ));
    }
    let pages = entries.pages();
    let mut heads = Vec::new();
    entries.visit(master, &head_bits, pages, |hash, version| {
        if !manifest.frontier.iter().any(|tip| {
            tip.device == version.device
                && version.seq <= tip.seq
                && (version.seq != tip.seq || tip.hash == hash)
        }) || version.time_ms > candidate.finalized_epoch_ms
        {
            return Err(invalid("Archived head version lies outside the anchor cut"));
        }
        if compacted.contains_key(&version.record.id) {
            return Err(invalid("Archived head version is marked compacted"));
        }
        heads.push((version.record.file, version.record.id));
        Ok(())
    })?;
    let retained_pages =
        reached
            .iter()
            .map(|digest| {
                pages.0.get(digest).cloned().ok_or_else(|| {
                    invalid("Archived manifest page for surviving version is missing")
                })
            })
            .collect::<Result<Vec<_>>>()?;
    Ok(crate::core::storage::anchor_archive::VerifiedCompaction {
        selections: Vec::new(),
        compacted,
        compacted_packs,
        heads,
        pages: retained_pages,
        released_packs,
    })
}

struct PreparedShard {
    reference: ShardReference,
    bytes: Vec<u8>,
    epoch: KeyEpoch,
    nonce: Option<[u8; 24]>,
}

enum Prepared {
    Archive,
    Shard(Vec<u8>, Option<PreparedShard>, u64),
    Original(DeviceId, u64, Vec<u8>),
}

const PHYSICAL_RECORD_SIZES: &[u8] = b"physical-record-sizes";

fn physical_record_sizes(
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
) -> Result<crate::core::index::checkpoint_manifest::IndexSizeSummary> {
    let meta = write.open_table(META).map_err(db_error)?;
    let bytes = get(&meta, crypto, name, META, PHYSICAL_RECORD_SIZES)?
        .ok_or_else(|| invalid("Checkpoint physical record size counters are missing"))?;
    let [a, b, c]: [[u8; 8]; 3] = crate::core::helpers::try_bytes_into::<24>(&bytes)?
        .as_chunks::<8>()
        .0
        .try_into()
        .map_err(|_| invalid("Invalid checkpoint size tuple"))?;
    Ok(crate::core::index::checkpoint_manifest::IndexSizeSummary {
        original_record_body_length_bytes: u64::from_be_bytes(a),
        original_record_count: u64::from_be_bytes(b),
        unit_reference_count: u64::from_be_bytes(c),
        ..Default::default()
    })
}

fn physical_step(
    context: &Context<'_>,
    modes: &BTreeMap<DeviceId, u8>,
    p: &mut pb::LocalCheckpointImportProgress,
) -> Result<()> {
    let Context {
        inner,
        write,
        crypto,
        name,
        manifest: m,
        options,
    } = *context;
    let reference = ShardReference::from_canonical_bytes(
        p.pending_shard
            .as_deref()
            .ok_or_else(|| invalid("Pending import shard absent"))?,
    )?;
    let table = write.open_table(CURRENT).map_err(db_error)?;
    let bytes = get(&table, crypto, name, CURRENT, b"shard")?
        .ok_or_else(|| invalid("Pending checkpoint shard is missing"))?;
    drop(table);
    let (_, inputs) = reference.verify_shard(
        inner.vault_id,
        &inner.index_keys,
        &bytes,
        Default::default(),
    )?;
    let kind = reference.kind();
    if p.pending_index as usize > inputs.len() {
        return Err(invalid("Checkpoint shard cursor exceeds its input count"));
    }
    let mut size = 0;
    let mut record_sizes = physical_record_sizes(write, crypto, name)?;
    for input in inputs
        .iter()
        .skip(p.pending_index as usize)
        .take(options.step_max_count)
    {
        if input.key().len() > 160 {
            return Err(invalid("Physical checkpoint key exceeds its format bound"));
        }
        let bytes = encode_input(input);
        if bytes.len() > options.step_max_bytes {
            return Err(invalid(
                "Checkpoint input exceeds selected admission byte budget",
            ));
        }
        if size + bytes.len() > options.step_max_bytes {
            break;
        }
        if kind == ContributionKind::ManifestPages {
            // A page belongs to no author. It is checked against its digest,
            // must appear once, and is held at once: unreferenced pages are
            // dropped by compaction if this import does not complete.
            let page = input.page()?;
            if write
                .open_table(PAGES)
                .map_err(db_error)?
                .get(input.key())
                .map_err(db_error)?
                .is_some()
            {
                return Err(invalid("Checkpoint manifest page is duplicated"));
            }
            let leaf_units = match &page {
                crate::core::index::manifest::ManifestPage::Leaf(units) => units.len() as u64,
                crate::core::index::manifest::ManifestPage::Root(_) => 0,
            };
            put(
                write,
                crypto,
                name,
                PAGES,
                input.key(),
                &leaf_units.to_be_bytes(),
            )?;
            let held = inner.db.write()?;
            crate::core::storage::manifest_pages::put_from_checkpoint(&held, &page)?;
            held.commit()?;
            record_sizes.add_original(ContributionKind::ManifestPages, input)?;
            p.pending_index += 1;
            size += bytes.len();
            continue;
        }
        let (device, _) = source_position(input, m)?;
        let seen = if kind == ContributionKind::SegmentDescriptors {
            [&[kind as u8], input.key()].concat()
        } else {
            let position = input
                .key()
                .get(..44)
                .ok_or_else(|| invalid("Checkpoint record position is missing"))?;
            record_sizes.add_original(kind, input)?;
            [&[0], position].concat()
        };
        if write
            .open_table(SEEN)
            .map_err(db_error)?
            .get(seen.as_slice())
            .map_err(db_error)?
            .is_some()
        {
            return Err(invalid("Checkpoint physical logical key is duplicated"));
        }
        put(write, crypto, name, SEEN, &seen, &[])?;
        if modes[&device] == 0 {
            let mut a = author(
                &write.open_table(META).map_err(db_error)?,
                crypto,
                name,
                device,
            )?;
            let mut aggregate = AuthorCommitment::from_canonical_bytes_in_domain(
                &a.physical_aggregate,
                inner.trust_anchor.genesis_hash,
            )?;
            aggregate.insert(kind, input)?;
            a.physical_aggregate = aggregate.canonical_bytes()?;
            insert_input(context, kind, input, 0, p)?;
            save_author(write, crypto, name, device, &a)?;
        }
        bump(&mut p.physical_input_count)?;
        p.pending_index += 1;
        size += bytes.len();
    }
    if size != 0 {
        let bytes = [
            record_sizes.original_record_body_length_bytes.to_be_bytes(),
            record_sizes.original_record_count.to_be_bytes(),
            record_sizes.unit_reference_count.to_be_bytes(),
        ]
        .concat();
        put(write, crypto, name, META, PHYSICAL_RECORD_SIZES, &bytes)?;
    }
    if p.pending_index as usize == inputs.len() {
        p.pending_shard = None;
        p.pending_index = 0;
        remove(write, CURRENT, b"shard")?;
    }
    Ok(())
}
/// Drop the reconstructed position that `next` replaces when it lies inside the
/// base cut, with its descriptor if nothing else keeps that one.
fn replace_position(
    context: &Context<'_>,
    tx: &impl TxRead,
    filter: &sources::PreBaseFilter,
    next: SegmentRef,
    aggregate: &mut AuthorCommitment,
    p: &mut pb::LocalCheckpointImportProgress,
) -> Result<()> {
    let Context {
        inner,
        write,
        crypto,
        name,
        ..
    } = *context;
    let author = [&[1], next.device.0.as_slice()].concat();
    let end = [author.as_slice(), &next.seq.to_be_bytes()].concat();
    let mut replaced = None;
    let data = write.open_table(DATA).map_err(db_error)?;
    for row in data
        .range(author.as_slice()..end.as_slice())
        .map_err(db_error)?
        .rev()
    {
        let (key, _) = row.map_err(db_error)?;
        if key.value().get(41) == Some(&(ContributionKind::Positions as u8)) {
            replaced = Some(key.value().to_vec());
            break;
        }
    }
    drop(data);
    let Some(position) = replaced else {
        return Ok(());
    };
    let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&position[33..41])?);
    if !filter.is_pre_base(next.device, seq) {
        return Ok(());
    }
    let logical = &position[1..41];
    let bytes = get(
        &write.open_table(ORIGINALS).map_err(db_error)?,
        crypto,
        name,
        ORIGINALS,
        logical,
    )?
    .ok_or_else(|| invalid("Replay original bytes are missing"))?;
    let original = super::approval::source(inner, &bytes)?;
    let source = CheckpointSource::from_verified_original(bytes.to_vec(), original);
    let descriptor = input_key(1, ContributionKind::SegmentDescriptors, logical)?;
    let mut dropped = vec![position];
    if !filter.retain_descriptor(tx, &source)? {
        dropped.push(descriptor);
    }
    for key in dropped {
        let item = input_at(write, crypto, name, &key)?;
        aggregate.remove(item.kind, &item.contribution)?;
        remove(write, DATA, &key)?;
        p.retained_input_count = p
            .retained_input_count
            .checked_sub(1)
            .ok_or_else(|| invalid("Checkpoint retained count underflow"))?;
    }
    Ok(())
}
fn replay_step(context: &Context<'_>, p: &mut pb::LocalCheckpointImportProgress) -> Result<()> {
    let Context {
        inner,
        write,
        crypto,
        name,
        manifest: m,
        options,
    } = *context;
    let reference = reference(
        p.current_source
            .as_deref()
            .ok_or_else(|| invalid("Replay original reference absent"))?,
    )?;
    let key = crate::core::storage::metadata_store::segment_key(&reference.device, reference.seq);
    let bytes = get(
        &write.open_table(ORIGINALS).map_err(db_error)?,
        crypto,
        name,
        ORIGINALS,
        &key,
    )?
    .ok_or_else(|| invalid("Replay original bytes are missing"))?;
    let source = super::approval::source(inner, &bytes)?;
    source.validate_record_bodies()?;
    if source.device != reference.device
        || source.seq != reference.seq
        || crate::core::index::segment::segment_hash(&bytes) != reference.hash
    {
        return Err(invalid("Replay original identity changed"));
    }
    let source = CheckpointSource::from_verified_original(bytes.to_vec(), source);
    let mut a = author(
        &write.open_table(META).map_err(db_error)?,
        crypto,
        name,
        reference.device,
    )?;
    if a.physical || a.complete || a.next_sequence != reference.seq {
        return Err(invalid("Replay source differs from current author cursor"));
    }
    let mut aggregate = AuthorCommitment::from_canonical_bytes_in_domain(
        &a.reconstructed_aggregate,
        inner.trust_anchor.genesis_hash,
    )?;
    let tx = inner.db.read()?;
    // Originals arrive in author order, so the latest position up to this one
    // replaces the one kept so far. The local log may not reach this cut yet.
    let mut latest = Default::default();
    let moved = source
        .segment()
        .is_some_and(|segment| sources::note_original_positions(&mut latest, segment));
    let filter = sources::PreBaseFilter::with_positions(&tx, m.base_anchor, latest)?;
    if moved && p.projection_cursor.is_empty() {
        replace_position(context, &tx, &filter, reference, &mut aggregate, p)?;
    }
    let mut inputs = if p.projection_cursor.is_empty() {
        source.contributions()
    } else {
        source.resume_contributions(&p.projection_cursor)?
    };
    let mut size = 0;
    for _ in 0..options.step_max_count {
        let before = inputs.save_cursor()?;
        let Some(item) = inputs.next() else {
            a.previous_hash = Some(reference.hash.to_vec());
            a.next_sequence = reference
                .seq
                .checked_add(1)
                .ok_or_else(|| invalid("Replay sequence overflow"))?;
            let tip = m
                .frontier
                .iter()
                .find(|r| r.device == reference.device)
                .ok_or_else(|| invalid("Replay author absent"))?;
            a.complete = reference.seq == tip.seq;
            p.current_source = None;
            p.projection_cursor.clear();
            bump(&mut p.reconstructed_source_count)?;
            break;
        };
        let mut item = item?;
        if filter.is_pre_base(reference.device, reference.seq) {
            let keep = if item.kind == ContributionKind::SegmentDescriptors {
                filter.retain_descriptor(&tx, &source)?
            } else {
                filter.retain_record(
                    &tx,
                    reference.device,
                    reference.seq,
                    item.kind,
                    &item.contribution,
                )?
            };
            if !keep {
                p.projection_cursor = inputs.save_cursor()?;
                continue;
            }
            if item.kind == ContributionKind::SegmentDescriptors {
                item.contribution = filter.project_descriptor(
                    &tx,
                    reference.device,
                    reference.seq,
                    item.contribution,
                )?;
            }
        }
        let bytes = encode_input(&item.contribution).len();
        // A reconstructed input carries its full local source stamp, which can
        // exceed one step's budget at the admission bound; it is taken alone.
        if size != 0 && size + bytes > options.step_max_bytes {
            p.projection_cursor = before;
            break;
        }
        source_position(&item.contribution, m)?;
        insert_input(context, item.kind, &item.contribution, 1, p)?;
        aggregate.insert(item.kind, &item.contribution)?;
        size += bytes;
        p.projection_cursor = inputs.save_cursor()?;
    }
    a.reconstructed_aggregate = aggregate.canonical_bytes()?;
    save_author(write, crypto, name, reference.device, &a)
}
/// Test-only exit phase set inside a child process; the environment variable
/// below is for a phase chosen by the parent before the child starts.
#[cfg(test)]
pub(super) static EXIT_PHASE: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);

pub(super) fn exit_at(phase: &str) {
    #[cfg(test)]
    {
        let chosen = EXIT_PHASE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some_and(|chosen| chosen == phase);
        if chosen || std::env::var("CIPHERFS_CHECKPOINT_IMPORT_EXIT_PHASE").as_deref() == Ok(phase)
        {
            std::process::exit(71);
        }
    }
    #[cfg(not(test))]
    let _ = phase;
}

pub(super) fn check(
    inner: &VaultInner,
    tx: &impl TxRead,
    path: &std::path::Path,
    data: bool,
) -> Result<()> {
    shadow::check(inner, tx, path, data)?;
    tx.visit_raw(
        Table::Settings,
        PREFIX,
        Some(&crate::core::helpers::prefix_end(PREFIX)),
        |key, sealed| {
            let row: Registration = tx.open_sealed(Table::Settings, key, sealed)?;
            let name = ObjectName::parse_checked(&row.0.manifest_object_name)?;
            if registration_key(name)? != key || row.0.vault_id != inner.vault_id.0 {
                return Err(invalid("Checkpoint import registration identity differs"));
            }
            let manifest = claim(inner, name, &row)?;
            if !row.0.ready {
                return Ok(());
            }
            if let Some(receipt) = retire::load(tx, name)? {
                retire::check(inner, tx, path, name, &manifest, &receipt, data)?;
                if receipt.0.phase >= INPUT_RETIRE_INTENT {
                    return Ok(());
                }
            }
            let options = CheckpointImportOptions::decode(required(
                row.0.options.as_ref(),
                "import options",
            )?)?;
            let scratch = Scratch::open(path, name, options, false)?;
            let write = scratch.db.begin_write().map_err(db_error)?;
            let p = checked_state(&scratch, &write, tx.crypto(), name, &row)?;
            verify::shape(&write, tx.crypto(), name, &manifest, &p)?;
            if data {
                verify::check_data(inner, &write, tx.crypto(), name, &manifest, &p)?;
            }
            Ok(())
        },
    )
}

#[cfg(test)]
mod retire_tests;
#[cfg(test)]
mod tests;
