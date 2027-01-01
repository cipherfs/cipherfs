//! The format upgrade of `FORMAT.md §6.5, §8, §10`, walked from ordinary Format-1
//! work to a reclaimed store on one directory store.
//!
//! "Format 2" exists only here: it raises the format number of a signed segment and
//! changes no layout. The members advertise it through a record no production path
//! writes yet.
//!
//! The observers of each stage (a returning signer, a returning read-only member and
//! a new device) work on their own copy of the store and of their vault, so one stage
//! never influences the next. `EvolutionRehearsalTests` in
//! `tools/test_store_recover.py` runs both standalone readers on the same stages when
//! `CIPHERFS_EVOLUTION_REHEARSAL_FIXTURE_PATH` names a directory for them.
use super::*;
use crate::core::index::finality::AnchorCandidate;
use crate::core::storage::reclamation_plans;
use crate::core::vault::CheckpointExportNext;
use crate::core::vault::cross_generation_tests::copy_tree;
use crate::sync::object_store::{ObjectPage, ObjectStoreLimits, ObjectStoreResult};
use crate::sync::{
    DirectoryObjectStore, Fetch, ObjectStore, ObjectStoreError, PutResult, SyncEngineError,
    VaultSyncEngine,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

type Rehearsal<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const HOUR_MS: u64 = 60 * 60 * 1000;
const FIXTURE_PATH: &str = "CIPHERFS_EVOLUTION_REHEARSAL_FIXTURE_PATH";
/// The two signers that stay online.
const PROPOSER: &str = "proposer";
const LAST_VOTER: &str = "last-voter";
/// A signer that votes for the upgrade and goes offline before it is admitted.
const LAGGING_SIGNER: &str = "lagging-signer";
/// A read-only member that goes offline during the ordinary Format-1 work.
const LAGGING_READER: &str = "lagging-reader";

/// Contents every device and reader must agree on before the upgrade.
const FILES: [(&str, &[u8]); 3] = [
    ("first.txt", b"written by the proposer"),
    ("second.txt", b"written by the last voter"),
    ("document", b"the current body"),
];

fn is_upgrade_stop(error: &Error) -> bool {
    matches!(
        error,
        Error::UnsupportedFormat {
            format: 2,
            supported: 1
        }
    )
}

fn assert_stopped<T>(label: &str, result: std::result::Result<T, SyncEngineError>) {
    let error = result.err();
    assert!(
        matches!(&error, Some(SyncEngineError::Core(error)) if is_upgrade_stop(error)),
        "{label}: expected the upgrade stop, got {error:?} (None is success)"
    );
}

/// Every file below `root` with the hash of its bytes, open index tails included.
fn contents(root: &Path) -> Rehearsal<BTreeMap<PathBuf, [u8; 32]>> {
    let mut found = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory)? {
            let path = entry?.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let hash = *blake3::hash(&std::fs::read(&path)?).as_bytes();
                found.insert(path.strip_prefix(root)?.to_path_buf(), hash);
            }
        }
    }
    Ok(found)
}

/// Fails each delete after the first `allowed` ones, as a lost connection does.
struct CutOffDeletes<'a> {
    store: &'a DirectoryObjectStore,
    allowed: std::sync::atomic::AtomicUsize,
}

impl ObjectStore for CutOffDeletes<'_> {
    fn limits(&self) -> ObjectStoreLimits {
        self.store.limits()
    }
    fn put(
        &self,
        name: &ObjectName,
        bytes: &mut dyn std::io::Read,
    ) -> ObjectStoreResult<PutResult> {
        self.store.put(name, bytes)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.store.get(name)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.store.list(prefix, after, limit)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.allowed
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .map_err(|_| ObjectStoreError::Transport("the connection was lost"))?;
        self.store.delete(name)
    }
}

/// The first segment of the test-only Format 2: the next position of `vault`,
/// with the format number raised and signed again, and no other change.
fn write_format_two(vault: &Vault, store: &DirectoryObjectStore) -> Rehearsal<ObjectName> {
    let own = vault.device_id()?;
    let tip = vault.local_frontier()?;
    let seq = tip
        .iter()
        .find(|tip| tip.device == own)
        .ok_or(Error::Aborted)?
        .seq;
    let (_, mut wire) = vault.segment(&own, seq)?.ok_or(Error::Aborted)?;
    wire[8..12].copy_from_slice(&2u32.to_be_bytes());
    wire[64..72].copy_from_slice(&(seq + 1).to_be_bytes());
    let signed = wire.len() - 64;
    let key = crate::core::crypto::DeviceKey::from_seed(&*vault.device_secret_seed()?)?;
    let signature = key.sign(&wire[..signed]);
    wire[signed..].copy_from_slice(&signature);
    assert!(
        crate::core::index::segment::verify_signature(&wire)
            .is_err_and(|error| is_upgrade_stop(&error))
    );
    let mut container = crate::core::index::container::header().to_vec();
    crate::core::index::container::append_entry(&mut container, &wire);
    let name = ObjectName::segment_container(own, seq + 1, seq + 1, &container)?;
    store.put(&name, &mut container.as_slice())?;
    Ok(name)
}

/// The `CFSSTOP` notice of one voter for the admitted upgrade.
fn write_notice(
    voter: &Vault,
    store: &DirectoryObjectStore,
    upgrade: &AnchorCandidate,
) -> Rehearsal<ObjectName> {
    let key = crate::core::crypto::DeviceKey::from_seed(&*voter.device_secret_seed()?)?;
    let mut wire = crate::core::format::signed_header::write_stop_notice_prefix(
        &key.device_id(),
        upgrade.height,
        voter.vault_id()?,
        &upgrade.hash()?,
        2,
    )?
    .to_vec();
    wire.extend_from_slice(&key.sign(&wire));
    let name = ObjectName::format_notice(&wire)?;
    store.put(&name, &mut wire.as_slice())?;
    Ok(name)
}

/// Advertise the test-only Format 2. A production device records the format its
/// program supports when it is enrolled, and has no call that raises it later.
fn advertise_format_two(vault: &Vault) -> Result<()> {
    vault.lock_inner()?.commit(vec![IndexRecord::MemberUpdate {
        name: None,
        role: None,
        max_format: Some(2),
        readable_content_schemes: None,
    }])?;
    vault.flush_pending_records().map(|_| ())
}

/// What a sealing manifest left in the store.
struct Seal {
    name: ObjectName,
    archives: BTreeSet<ObjectName>,
}

struct Walk {
    root: tempfile::TempDir,
    clock: Arc<TestClock>,
    recovery: crate::core::RecoveryKey,
    info: crate::core::vault::InitInfo,
    store: Arc<DirectoryObjectStore>,
    store_id: StoreId,
    devices: BTreeMap<&'static str, Vault>,
    /// Drop and reopen the acting device between steps, and cut long steps off.
    interrupted: bool,
    checks: usize,
}

impl Walk {
    fn new(interrupted: bool) -> Rehearsal<Self> {
        let root = tempfile::tempdir()?;
        let start_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis() as u64;
        let clock = Arc::new(TestClock(AtomicU64::new(start_ms)));
        let (first, recovery) = Vault::create_with_recovery_key(root.path().join(PROPOSER), "pw")?;
        first.set_clock(clock.clone())?;
        first.set_retention_policy(crate::core::index::RetentionPolicy {
            grace_ms: HOUR_MS,
            local_drop_margin_ms: HOUR_MS,
            store_gc_delay_ms: HOUR_MS,
            ..Default::default()
        })?;
        let mut devices = BTreeMap::new();
        for name in [LAST_VOTER, LAGGING_SIGNER, LAGGING_READER] {
            let mut pending = PendingDevice::new(name)?;
            if name == LAGGING_READER {
                pending = pending.with_access_role(crate::core::index::AccessRole::ReadOnly);
            }
            let bundle = first.enroll_device(&pending.request()?)?;
            let vault =
                pending.complete(root.path().join(name), "pw", &bundle, Default::default())?;
            vault.set_clock(clock.clone())?;
            devices.insert(name, vault);
        }
        devices.insert(PROPOSER, first);
        let path = root.path().join("store");
        std::fs::create_dir(&path)?;
        let store = Arc::new(DirectoryObjectStore::open(&path, Default::default())?);
        let mut store_id = None;
        for name in [PROPOSER, LAST_VOTER, LAGGING_SIGNER, LAGGING_READER] {
            let vault = &devices[name];
            store_id = Some(crate::sync::engine::configure_test_store(
                vault,
                store.as_ref(),
                name == PROPOSER,
            )?);
            crate::sync::register_store_content_source(vault, store.clone())?;
        }
        Ok(Self {
            info: devices[PROPOSER].init_info()?,
            root,
            clock,
            recovery,
            store,
            store_id: store_id.ok_or(Error::Aborted)?,
            devices,
            interrupted,
            checks: 0,
        })
    }

    fn device(&self, name: &str) -> &Vault {
        &self.devices[name]
    }

    fn sync(
        &self,
        name: &str,
    ) -> std::result::Result<crate::sync::engine::SyncReport, SyncEngineError> {
        VaultSyncEngine::new(self.device(name), self.store.as_ref())
            .with_publication_barrier(true)
            .synchronize()
    }

    /// In the interrupted variant, lose the process of `name` here.
    fn interrupt(&mut self, name: &'static str) -> Rehearsal<()> {
        if self.interrupted {
            let vault = self.devices.remove(name).ok_or(Error::Aborted)?;
            let path = vault.path.clone();
            drop(vault);
            let vault = Vault::open_with_clock(path, "pw", self.clock.clone())?;
            crate::sync::register_store_content_source(&vault, self.store.clone())?;
            self.devices.insert(name, vault);
        }
        Ok(())
    }

    /// Several Format-1 devices write, publish checkpoints and admit anchors. The
    /// reader leaves early. Ends when the admitted head has a plan that deletes a pack.
    fn ordinary_work(&mut self) -> Rehearsal<()> {
        for name in [PROPOSER, LAST_VOTER, LAGGING_SIGNER, LAGGING_READER] {
            let vault = self.device(name);
            advertise_format_two(vault)?;
        }
        let mut old_body = vec![0; 256 * 1024];
        blake3::Hasher::new()
            .update(b"retired body")
            .finalize_xof()
            .fill(&mut old_body);
        self.device(PROPOSER).write_file("document", &old_body)?;
        self.device(PROPOSER).write_file(FILES[0].0, FILES[0].1)?;
        self.device(LAST_VOTER).write_file(FILES[1].0, FILES[1].1)?;
        for _ in 0..3 {
            for name in [LAGGING_READER, LAST_VOTER, LAGGING_SIGNER, PROPOSER] {
                self.sync(name)?;
            }
            self.clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        }
        for name in [PROPOSER, LAGGING_READER] {
            assert_eq!(self.device(name).read_file("second.txt")?, FILES[1].1);
        }
        self.devices
            .remove(LAGGING_READER)
            .ok_or(Error::Aborted)?
            .close()?;

        let old = self.device(PROPOSER).current_path_version("document")?;
        self.device(PROPOSER).write_file("document", FILES[2].1)?;
        let mut retired = false;
        for _ in 0..192 {
            for name in [PROPOSER, LAST_VOTER, LAGGING_SIGNER] {
                self.sync(name)?;
            }
            if !retired {
                match self.device(PROPOSER).purge_version(&old) {
                    Ok(_) => retired = true,
                    Err(Error::InvalidConfig(_)) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            if !self.planned()?.is_empty() {
                self.interrupt(PROPOSER)?;
                return Ok(());
            }
            self.clock.0.fetch_add(4 * HOUR_MS, Ordering::SeqCst);
        }
        Err(format!("no plan lists a dead pack (retired: {retired})").into())
    }

    /// Names of a plan made at the admitted head, once it lists a pack.
    fn planned(&self) -> Rehearsal<Vec<ObjectName>> {
        let vault = self.device(PROPOSER);
        let Some(head) = vault.finality_head()? else {
            return Ok(Vec::new());
        };
        let head = head.hash()?;
        let plans = {
            let inner = vault.lock_inner()?;
            reclamation_plans::all_plans(&inner.db.read()?)?
        };
        for (identity, stored) in plans {
            if stored.plan.previous_anchor == head {
                let names = vault.reclamation_plan_names(&identity)?;
                if names.iter().any(|name| name.pack_id().is_some()) {
                    return Ok(names);
                }
            }
        }
        Ok(Vec::new())
    }

    /// The proposer and the lagging signer vote through ordinary rounds; the signer
    /// then goes offline with an unsent file. The last voter completes the proof.
    fn vote(&mut self) -> Rehearsal<AnchorCandidate> {
        self.clock.0.fetch_add(2 * DAY_MS, Ordering::SeqCst);
        let proposer = self.device(PROPOSER);
        let (_, claim) = replacement_checkpoint(proposer)?;
        let upgrade =
            proposer.prepare_upgrade_finality_candidate(claim.name(), self.clock.now_ms(), 2)?;
        proposer.publish_upgrade_finality_candidate(claim.name(), upgrade.finalized_epoch_ms, 2)?;
        let identity = upgrade.hash()?;
        self.interrupt(PROPOSER)?;
        self.sync_until_vote(PROPOSER, &upgrade)?;
        self.interrupt(PROPOSER)?;
        self.sync(PROPOSER)?;
        self.sync_until_vote(LAGGING_SIGNER, &upgrade)?;
        self.interrupt(LAGGING_SIGNER)?;
        self.sync(LAGGING_SIGNER)?;
        self.device(LAGGING_SIGNER)
            .write_file("unsent.txt", b"written offline in Format 1")?;
        self.device(LAGGING_SIGNER).flush_pending_records()?;
        assert_ne!(self.head(LAGGING_SIGNER)?, Some(identity));
        self.devices
            .remove(LAGGING_SIGNER)
            .ok_or(Error::Aborted)?
            .close()?;
        self.sync_until_vote(LAST_VOTER, &upgrade)?;
        assert_eq!(self.head(LAST_VOTER)?, Some(identity));
        self.interrupt(LAST_VOTER)?;
        assert_eq!(self.head(LAST_VOTER)?, Some(identity));
        Ok(upgrade)
    }

    fn head(&self, name: &str) -> Rehearsal<Option<[u8; 32]>> {
        Ok(self
            .device(name)
            .finality_head()?
            .map(|head| head.hash())
            .transpose()?)
    }

    fn sync_until_vote(&self, name: &str, upgrade: &AnchorCandidate) -> Rehearsal<()> {
        let candidate = upgrade.hash()?;
        for _ in 0..8 {
            self.sync(name)?;
            let vote = self.device(name).finality_vote(upgrade.previous_anchor)?;
            if vote.is_some_and(|vote| vote.candidate_hash == candidate) {
                return Ok(());
            }
        }
        let vault = self.device(name);
        let mut reasons = Vec::new();
        for open in vault.finality_candidates()? {
            let result = vault.sign_finality_candidate(&open.canonical_bytes()?);
            reasons.push((open.hash()? == candidate, result.map(|_| ())));
        }
        Err(format!("{name} did not vote for the upgrade: {reasons:?}").into())
    }

    /// An online device that admitted the upgrade refuses every kind of publication,
    /// keeps its files readable and leaves the store as it is.
    fn check_online_stop(&mut self, name: &'static str, upgrade: [u8; 32]) -> Rehearsal<()> {
        for _ in 0..2 {
            let before = contents(self.store.root())?;
            let vault = self.device(name);
            assert_eq!(self.head(name)?, Some(upgrade));
            assert!(
                vault
                    .check_publication_format()
                    .is_err_and(|error| is_upgrade_stop(&error))
            );
            let own = vault.device_id()?;
            let frontier = vault.local_frontier()?;
            assert!(
                vault
                    .write_file("late.txt", b"after the upgrade")
                    .and_then(|()| vault.flush_pending_records().map(|_| ()))
                    .is_err_and(|error| is_upgrade_stop(&error))
            );
            assert_stopped(name, self.sync(name));
            assert_eq!(vault.local_frontier()?, frontier, "{own:?} wrote a segment");
            for (path, body) in FILES {
                assert_eq!(vault.read_file(path)?, body, "{name}: {path}");
            }
            assert_eq!(contents(self.store.root())?, before);
            if !self.interrupted {
                break;
            }
            self.interrupt(name)?;
        }
        Ok(())
    }

    /// Seal the upgrade on a Full member. Building the manifest uses the production
    /// calls; the engine never reaches them after the stop.
    fn seal(&mut self, name: &'static str, upgrade: &AnchorCandidate) -> Rehearsal<Seal> {
        let (publication, claim) =
            super::super::super::super::attestation::tests::prepare(self.device(name))?;
        let manifest = self
            .device(name)
            .inspect_checkpoint_manifest_claim(claim.name(), claim.bytes(), Default::default())?
            .ok_or(Error::Aborted)?
            .manifest;
        assert_eq!(manifest.base_anchor, upgrade.hash()?);
        assert_eq!(
            manifest.frontier, upgrade.frontier,
            "M_seal.cut must be A_h.cut"
        );
        let archives = {
            let vault = self.device(name);
            let inner = vault.lock_inner()?;
            super::super::super::super::manifest::local_archives(
                &inner,
                &vault.path,
                &manifest,
                false,
            )?
        };
        if name == PROPOSER {
            self.interrupt(name)?;
            for sequence in 1..=publication.sequence() {
                let earlier = self
                    .device(name)
                    .checkpoint_publication_reservation(sequence)?;
                self.export(name, earlier)?;
            }
            let held = store_names(&self.store)?;
            assert!(held.contains(&claim.name()));
            for page in &archives {
                assert!(held.contains(page), "the store lacks {page}");
            }
        }
        Ok(Seal {
            name: claim.name(),
            archives: archives.into_iter().collect(),
        })
    }

    /// Export one checkpoint. The interrupted variant loses the device after an
    /// object reached the store and before that was recorded.
    fn export(
        &mut self,
        name: &'static str,
        publication: crate::core::vault::CheckpointPublicationReservation,
    ) -> Rehearsal<()> {
        let mut cut_off = self.interrupted;
        self.device(name)
            .start_checkpoint_export(publication, self.store_id)?;
        for _ in 0..1024 {
            match self
                .device(name)
                .checkpoint_export_next(publication, self.store_id)?
            {
                CheckpointExportNext::Delivery(item) => {
                    self.store.put(&item.name, &mut item.bytes.as_slice())?;
                    if std::mem::take(&mut cut_off) {
                        self.interrupt(name)?;
                        self.device(name)
                            .start_checkpoint_export(publication, self.store_id)?;
                        continue;
                    }
                    self.device(name).acknowledge_checkpoint_export(
                        publication,
                        self.store_id,
                        item.sequence,
                        item.name,
                    )?;
                }
                CheckpointExportNext::Advanced(_) => {}
                CheckpointExportNext::Complete(_) => return Ok(()),
                CheckpointExportNext::WaitingForPrevious(_) => {
                    return Err("an earlier checkpoint was not exported".into());
                }
            }
        }
        Err("the checkpoint export did not finish".into())
    }

    /// No native writer publishes a `u/` notice; each online voter signs one here.
    fn publish_notices(&self, upgrade: &AnchorCandidate) -> Rehearsal<Vec<ObjectName>> {
        let mut names = Vec::new();
        for voter in [PROPOSER, LAST_VOTER] {
            names.push(write_notice(self.device(voter), &self.store, upgrade)?);
        }
        Ok(names)
    }

    /// Give the open tails their content names, split at the upgrade cut. A writer
    /// seals a tail when it reaches its target size; this small log never does, and
    /// only sealed containers are collected.
    fn seal_tails(&self, upgrade: &AnchorCandidate) -> Rehearsal<()> {
        for path in contents(self.store.root())?.into_keys() {
            let file = path.file_name().and_then(|name| name.to_str());
            if !file.is_some_and(|name| name.starts_with(".open-")) {
                continue;
            }
            let path = self.store.root().join(path);
            let bytes = std::fs::read(&path)?;
            let mut rest = &bytes[crate::core::index::container::CONTAINER_HEADER_BYTES..];
            let mut parts = [Vec::new(), Vec::new()];
            while !rest.is_empty() {
                let length = u32::from_be_bytes(rest[..4].try_into()?) as usize;
                let segment = &rest[4..4 + length];
                rest = &rest[4 + length..];
                let header = crate::core::index::segment::verify_signature(segment)?;
                let covered = upgrade
                    .frontier
                    .iter()
                    .any(|tip| tip.device == header.device && tip.seq >= header.seq);
                parts[usize::from(!covered)].push((header.device, header.seq, segment));
            }
            for part in parts.iter().filter(|part| !part.is_empty()) {
                let segments = part.iter().map(|entry| entry.2).collect::<Vec<_>>();
                let container = crate::core::index::container::encode(&segments)?;
                let (device, first, _) = part[0];
                let last = part[part.len() - 1].1;
                let name = ObjectName::segment_container(device, first, last, &container)?;
                self.store.put(&name, &mut container.as_slice())?;
            }
            std::fs::remove_file(path)?;
        }
        assert!(self.store.list_index_tails()?.is_empty());
        Ok(())
    }

    fn collect(&self, store: &dyn ObjectStore) -> String {
        let result = crate::sync::collect_store(
            self.device(PROPOSER),
            store,
            self.store_id,
            Default::default(),
        );
        format!("{result:?}")
    }

    /// Run the collector on the live store. The reclamation command stops with the
    /// upgrade before it reaches the collector, which is therefore called directly.
    fn reclaim(
        &mut self,
        upgrade: &AnchorCandidate,
        planned: &[ObjectName],
        guardrail: &BTreeSet<ObjectName>,
    ) -> Rehearsal<()> {
        self.seal_tails(upgrade)?;
        let before = store_names(&self.store)?;
        let covered = |name: &ObjectName| name.sealed_container_covered_by(&upgrade.frontier);
        assert!(before.iter().any(covered));
        assert!(before.iter().any(|name| planned.contains(name)));
        self.clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        self.device(PROPOSER).maintain_retirements()?;
        // The first round finds the plan ready and starts its deletion delay.
        let mut results = Vec::new();
        for round in 0..4 {
            if self.interrupted && round == 1 {
                let store = CutOffDeletes {
                    store: &self.store,
                    allowed: std::sync::atomic::AtomicUsize::new(1),
                };
                results.push(self.collect(&store));
                let left = store_names(&self.store)?;
                assert_eq!(left.len() + 1, before.len(), "{results:?}");
                self.interrupt(PROPOSER)?;
                self.device(PROPOSER).maintain_retirements()?;
            }
            results.push(self.collect(self.store.as_ref()));
            self.clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        }
        let after = store_names(&self.store)?;
        let gone = |name: &&ObjectName| covered(name) || planned.contains(name);
        let kept = before
            .iter()
            .filter(gone)
            .filter(|name| after.contains(name));
        let lost = before
            .iter()
            .filter(|name| !gone(name) && !after.contains(name));
        let (kept, lost) = (
            kept.map(ToString::to_string).collect::<Vec<_>>(),
            lost.map(ToString::to_string).collect::<Vec<_>>(),
        );
        assert!(
            kept.is_empty() && lost.is_empty(),
            "kept although reclaimable: {kept:#?}\nlost: {lost:#?}\nrounds: {results:#?}"
        );
        assert!(guardrail.iter().all(|name| after.contains(name)));
        self.interrupt(PROPOSER)
    }

    /// Leave exactly the upgrade guardrail of `FORMAT.md §10` in the store. The
    /// collector stops short of this: only a later anchor could release the rest, and
    /// none can follow the upgrade in Format 1.
    fn keep_only(&self, guardrail: &BTreeSet<ObjectName>) -> Rehearsal<()> {
        for name in store_names(&self.store)? {
            let kept = guardrail.contains(&name)
                || matches!(name, ObjectName::Store(_) | ObjectName::Recovery { .. });
            if !kept {
                self.store.delete(&name)?;
            }
        }
        Ok(())
    }

    /// Join a new device from `store` alone, with the recovery key.
    fn join(&self, path: PathBuf, store: &Path) -> std::result::Result<Vault, SyncEngineError> {
        let mut info = self.info.clone();
        info.stores = vec![crate::core::storage::StoreConfig::new(
            self.store_id,
            crate::core::storage::StoreLocation::Directory {
                path: store.to_path_buf(),
                cloud_folder: false,
            },
        )];
        crate::sync::stores::join_with_recovery_key_with_clock(
            path,
            "pw",
            "joined",
            &info,
            &self.recovery,
            self.clock.clone(),
        )
    }

    /// A copy of the live store, with or without its `u/` notices.
    fn copy_store(&mut self, label: &str, notices: bool) -> Rehearsal<(PathBuf, PathBuf)> {
        self.checks += 1;
        let scratch = self
            .root
            .path()
            .join(format!("check-{}-{label}", self.checks));
        std::fs::create_dir(&scratch)?;
        let path = scratch.join("store");
        copy_tree(self.store.root(), &path)?;
        if !notices {
            let copy = DirectoryObjectStore::open(&path, Default::default())?;
            for name in store_names(&copy)? {
                if matches!(name, ObjectName::FormatNotice { .. }) {
                    copy.delete(&name)?;
                }
            }
        }
        Ok((scratch, path))
    }

    /// Every observer of one stage, each on its own copy. Failures are collected, so
    /// that one stage reports every observer that does not stop.
    fn check_stage(&mut self, stage: &str, failures: &mut Vec<String>) -> Rehearsal<()> {
        let published = store_names(&self.store)?
            .iter()
            .any(|name| matches!(name, ObjectName::FormatNotice { .. }));
        for notices in [true, false] {
            if notices && !published {
                continue;
            }
            let case = format!("{stage}-{}", if notices { "notices" } else { "no-notices" });
            self.keep_for_readers(&case, notices, false)?;
            for name in [LAGGING_SIGNER, LAGGING_READER] {
                if let Err(error) = self.check_returning(name, &case, notices) {
                    failures.push(format!("{case}: {name}: {error}"));
                }
            }
            if let Err(error) = self.check_cold_join(&case, notices) {
                failures.push(format!("{case}: cold join: {error}"));
            }
        }
        Ok(())
    }

    fn check_returning(&mut self, name: &str, case: &str, notices: bool) -> Rehearsal<()> {
        let (scratch, path) = self.copy_store(&format!("{case}-{name}"), notices)?;
        copy_tree(&self.root.path().join(name), &scratch.join("vault"))?;
        let store = Arc::new(DirectoryObjectStore::open(&path, Default::default())?);
        let mut vault = Vault::open_with_clock(scratch.join("vault"), "pw", self.clock.clone())?;
        crate::sync::register_store_content_source(&vault, store.clone())?;
        let reopen = |vault: Vault| -> Rehearsal<Vault> {
            drop(vault);
            let vault = Vault::open_with_clock(scratch.join("vault"), "pw", self.clock.clone())?;
            crate::sync::register_store_content_source(&vault, store.clone())?;
            Ok(vault)
        };
        vault.check_publication_format()?;
        let before = contents(store.root())?;
        let frontier = vault.local_frontier()?;
        let own = vault.device_id()?;
        // Record names of every own segment past the position the device came back with.
        let position = |tips: &[crate::core::index::SegmentRef]| {
            tips.iter()
                .find(|tip| tip.device == own)
                .map_or(0, |tip| tip.seq)
        };
        let returned_at = position(&frontier);
        let written = |vault: &Vault| -> Rehearsal<Vec<String>> {
            let mut found = Vec::new();
            for seq in returned_at + 1..=position(&vault.local_frontier()?) {
                let (_, wire) = vault.segment(&own, seq)?.ok_or(Error::Aborted)?;
                let header = crate::core::index::segment::verify_signature(&wire)?;
                let inner = vault.lock_inner()?;
                let key = inner.index_keys.get(&header.epoch).ok_or(Error::Aborted)?;
                for record in inner.decode_index_segment(&wire, key)?.records {
                    let text = format!("{record:?}");
                    let end = text.find([' ', '(', '{']).unwrap_or(text.len());
                    found.push(format!("{seq}:{}", &text[..end]));
                }
            }
            Ok(found)
        };
        // Catching up may take several rounds; none of them may publish. The
        // interrupted variant loses the device between any two of them.
        let mut rounds = Vec::new();
        loop {
            let result = VaultSyncEngine::new(&vault, store.as_ref())
                .with_publication_barrier(true)
                .synchronize();
            let after = contents(store.root())?;
            if after != before {
                let changed = after
                    .iter()
                    .filter(|(path, hash)| before.get(*path) != Some(*hash))
                    .map(|(path, _)| path.display().to_string())
                    .collect::<Vec<_>>();
                rounds.push(format!("wrote {changed:?}"));
            }
            match result {
                Err(SyncEngineError::Core(error)) if is_upgrade_stop(&error) => break,
                Err(error) => return Err(format!("{rounds:?}, then {error:?}").into()),
                Ok(_) => rounds.push(format!(
                    "no stop at height {:?}",
                    vault.finality_head()?.map(|head| head.height)
                )),
            }
            if rounds.len() > 12 {
                return Err(format!("never stopped: {rounds:?}").into());
            }
            self.clock.0.fetch_add(HOUR_MS, Ordering::SeqCst);
            if self.interrupted {
                vault = reopen(vault)?;
            }
        }
        if contents(store.root())? != before {
            return Err(format!("stopped only after publishing: {rounds:?}").into());
        }
        let caught_up = written(&vault)?;
        vault = reopen(vault)?;
        if let Err(error) = vault.check_publication_format() {
            assert!(is_upgrade_stop(&error), "{error:?}");
        } else {
            let again = VaultSyncEngine::new(&vault, store.as_ref()).synchronize();
            assert_stopped("the round after a reopen", again);
            if name == LAGGING_SIGNER {
                return Err("the stop was lost with the process".into());
            }
        }
        let refused = vault
            .write_file("late.txt", b"after the upgrade")
            .and_then(|()| vault.flush_pending_records().map(|_| ()));
        if !refused.as_ref().is_err_and(|error| {
            is_upgrade_stop(error)
                || (name == LAGGING_READER && matches!(error, Error::InvalidConfig(_)))
        }) {
            return Err(format!("a late write gave {refused:?}").into());
        }
        // Until the round admits the upgrade, the background publisher may still seal
        // what the device wrote offline into its own log. The store check above shows
        // that it stays there; after the stop the log may not grow either.
        let after_stop = written(&vault)?;
        if after_stop != caught_up {
            return Err(format!("wrote after the stop: {caught_up:?}, then {after_stop:?}").into());
        }
        // Bodies this device never fetched are gone with the last `p/` pack.
        if store_names(&store)?
            .iter()
            .any(|name| name.pack_id().is_some())
        {
            let (path, body) = FILES[1];
            if vault.read_file(path)? != body {
                return Err(format!("{path} changed").into());
            }
        }
        Ok(())
    }

    fn check_cold_join(&mut self, case: &str, notices: bool) -> Rehearsal<()> {
        let (scratch, path) = self.copy_store(&format!("{case}-cold"), notices)?;
        let before = contents(&path)?;
        let joined = scratch.join("vault");
        let result = self.join(joined.clone(), &path);
        if contents(&path)? != before {
            return Err(format!("wrote to the store; the join gave {:?}", result.err()).into());
        }
        match result {
            Err(SyncEngineError::Core(error)) if is_upgrade_stop(&error) => {}
            Err(error) => return Err(format!("the join gave {error:?}").into()),
            Ok(_) => return Err("the join completed".into()),
        }
        if joined.exists() {
            return Err("the refused join left a vault".into());
        }
        Ok(())
    }

    /// Before the upgrade a new device joins and publishes: the later stops come from
    /// the upgrade alone.
    fn check_before_upgrade(&mut self) -> Rehearsal<()> {
        self.keep_for_readers("before", true, true)?;
        let (scratch, path) = self.copy_store("before", true)?;
        let joined = self.join(scratch.join("vault"), &path)?;
        joined.check_publication_format()?;
        for (name, body) in FILES {
            assert_eq!(joined.read_file(name)?, body, "{name}");
        }
        joined.write_file("new.txt", b"still Format 1")?;
        let store = DirectoryObjectStore::open(&path, Default::default())?;
        VaultSyncEngine::new(&joined, &store)
            .with_publication_barrier(true)
            .synchronize()?;
        let own = joined.device_id()?;
        assert!(
            store
                .list_index_tails()?
                .iter()
                .any(|tail| tail.device == own)
        );
        Ok(())
    }

    /// Copy the store for the standalone readers. `readable` cases also get the files
    /// an export must give.
    fn keep_for_readers(&mut self, case: &str, notices: bool, readable: bool) -> Rehearsal<()> {
        let Some(target) = std::env::var_os(FIXTURE_PATH) else {
            return Ok(());
        };
        let variant = if self.interrupted {
            "interrupted"
        } else {
            "walk"
        };
        let target = PathBuf::from(target).join(variant).join(case);
        std::fs::create_dir_all(&target)?;
        let (_, copy) = self.copy_store(&format!("{case}-readers"), notices)?;
        copy_tree(&copy, &target.join("store"))?;
        if readable {
            std::fs::create_dir(target.join("plaintext"))?;
            for (name, body) in FILES {
                std::fs::write(target.join("plaintext").join(name), body)?;
            }
        }
        std::fs::write(
            target.join("recovery-key.txt"),
            self.recovery.to_text().expose_secret(),
        )?;
        std::fs::write(
            target.join("init-info.json"),
            serde_json::to_vec(&serde_json::json!({
                "format": "cipherfs-init-info",
                "version": 1,
                "trust_anchor": self.info.trust_anchor,
                "stores": [],
            }))?,
        )?;
        Ok(())
    }
}

/// The upgrade guardrail of `FORMAT.md §10` forbids removing the notice, so nothing
/// is promised for a store cut down to the guardrail and without it. What native
/// devices do there has its own tests below; the walk expects exactly this.
const OUTSIDE_GUARANTEE: [(&str, &str); 3] = [
    ("guardrail-no-notices: lagging-signer", "never stopped"),
    ("guardrail-no-notices: lagging-reader", "never stopped"),
    ("guardrail-no-notices: cold join", "InvalidPassword"),
];

fn walk(interrupted: bool) -> Rehearsal<()> {
    let mut walk = Walk::new(interrupted)?;
    let mut failures = Vec::new();
    walk.ordinary_work()?;
    walk.check_before_upgrade()?;
    let planned = walk.planned()?;
    let upgrade = walk.vote()?;
    let identity = upgrade.hash()?;
    assert_eq!(upgrade.upgrade_to_format, 2);
    assert!(!upgrade.plans.is_empty() && upgrade.plans.iter().all(|plan| plan.accepted));

    // The last voter stops from its own admission on; the round that admitted the
    // upgrade delivered its vote, so the proposer stops with its next round. Neither
    // needs a notice.
    walk.check_online_stop(LAST_VOTER, identity)?;
    let before = contents(walk.store.root())?;
    assert_stopped(PROPOSER, walk.sync(PROPOSER));
    assert_eq!(contents(walk.store.root())?, before);
    walk.check_online_stop(PROPOSER, identity)?;
    walk.check_stage("admitted", &mut failures)?;

    let seal = walk.seal(PROPOSER, &upgrade)?;
    assert_eq!(
        walk.seal(LAST_VOTER, &upgrade)?.archives,
        seal.archives,
        "every Full member seals the same pages"
    );
    let notices = walk.publish_notices(&upgrade)?;
    walk.interrupt(PROPOSER)?;
    walk.check_online_stop(PROPOSER, identity)?;
    walk.check_online_stop(LAST_VOTER, identity)?;
    walk.check_stage("sealed", &mut failures)?;

    let mut guardrail = seal.archives;
    guardrail.insert(seal.name);
    guardrail.extend(notices);
    walk.reclaim(&upgrade, &planned, &guardrail)?;
    walk.check_stage("reclaimed", &mut failures)?;

    write_format_two(walk.device(LAST_VOTER), &walk.store)?;
    walk.check_stage("format-two", &mut failures)?;
    walk.keep_only(&guardrail)?;
    walk.check_stage("guardrail", &mut failures)?;
    for (observer, text) in OUTSIDE_GUARANTEE {
        let found = failures.len();
        failures.retain(|failure| !(failure.starts_with(observer) && failure.contains(text)));
        assert!(
            failures.len() < found,
            "{observer} now stops: remove its entry"
        );
    }
    assert!(
        failures.is_empty(),
        "observers that differ from FORMAT.md:\n{}",
        failures.join("\n")
    );
    Ok(())
}

#[test]
fn freeze_review_evolution_rehearsal_walk() -> Rehearsal<()> {
    walk(false)
}

/// The same walk where the acting device is lost between steps, during the export of
/// `M_seal` and during the collection.
#[test]
fn freeze_review_evolution_rehearsal_interrupted_walk() -> Rehearsal<()> {
    walk(true)
}

/// Two signers vote for the upgrade through ordinary rounds only. The one that votes
/// last holds the complete proof at once and admits the anchor; its vote still reaches
/// the store, so the other signer admits by synchronization and stops too
/// (`FORMAT.md §6.5`).
#[test]
fn freeze_review_evolution_rehearsal_last_vote_reaches_the_store() -> Rehearsal<()> {
    let root = tempfile::tempdir()?;
    let start_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(start_ms)));
    let (a, _recovery) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
    a.set_clock(clock.clone())?;
    let pending = PendingDevice::new("b")?;
    let bundle = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &bundle, Default::default())?;
    b.set_clock(clock.clone())?;
    let path = root.path().join("store");
    std::fs::create_dir(&path)?;
    let store = Arc::new(DirectoryObjectStore::open(&path, Default::default())?);
    let sync = |vault: &Vault| {
        VaultSyncEngine::new(vault, store.as_ref())
            .with_publication_barrier(true)
            .synchronize()
    };
    for vault in [&a, &b] {
        crate::sync::engine::configure_test_store(vault, store.as_ref(), false)?;
        crate::sync::register_store_content_source(vault, store.clone())?;
        advertise_format_two(vault)?;
    }
    a.write_file("file", b"Format 1")?;
    for vault in [&a, &b, &a, &b, &a] {
        sync(vault)?;
    }
    clock.0.fetch_add(2 * DAY_MS, Ordering::SeqCst);
    let (_, claim) = replacement_checkpoint(&a)?;
    let upgrade = a.prepare_upgrade_finality_candidate(claim.name(), clock.now_ms(), 2)?;
    a.publish_upgrade_finality_candidate(claim.name(), upgrade.finalized_epoch_ms, 2)?;
    let mut last = Vec::new();
    for _ in 0..8 {
        last.clear();
        for vault in [&a, &b] {
            match sync(vault) {
                Ok(_) => last.push("synchronized"),
                Err(SyncEngineError::Core(error)) if is_upgrade_stop(&error) => {
                    last.push("stopped");
                }
                Err(error) => return Err(error.into()),
            }
        }
        clock.0.fetch_add(HOUR_MS, Ordering::SeqCst);
    }
    assert_eq!(b.finality_head()?.as_ref(), Some(&upgrade));
    assert!(
        a.finality_head()?.as_ref() == Some(&upgrade),
        "the proposer never learns that the upgrade was approved; last round of (a, b): {last:?}"
    );
    assert_eq!(last, ["stopped", "stopped"]);
    for vault in [&a, &b] {
        let refused = vault
            .write_file("late", b"written after the approval")
            .and_then(|()| vault.flush_pending_records().map(|_| ()));
        assert!(refused.is_err_and(|error| is_upgrade_stop(&error)));
    }
    Ok(())
}

/// The last voter is lost between admitting the upgrade and uploading its vote. The
/// reopened device delivers its log through the segment with that vote; a file written
/// after the vote stays local. A file ahead of the vote is always delivered already: a
/// signer refuses a candidate whose cut omits a file in its log.
fn interrupted_last_vote(appendable: bool) -> Rehearsal<()> {
    let root = tempfile::tempdir()?;
    let start_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(start_ms)));
    let (a, _recovery) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
    a.set_clock(clock.clone())?;
    let pending = PendingDevice::new("b")?;
    let bundle = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &bundle, Default::default())?;
    b.set_clock(clock.clone())?;
    let path = root.path().join("store");
    std::fs::create_dir(&path)?;
    let store = Arc::new(DirectoryObjectStore::open(&path, Default::default())?);
    // The same directory without tail files: every upload is a sealed container.
    let sealed_only = CutOffDeletes {
        store: &store,
        allowed: std::sync::atomic::AtomicUsize::new(usize::MAX),
    };
    let view: &dyn ObjectStore = if appendable {
        store.as_ref()
    } else {
        &sealed_only
    };
    let sync = |vault: &Vault| {
        VaultSyncEngine::new(vault, view)
            .with_publication_barrier(true)
            .synchronize()
    };
    for vault in [&a, &b] {
        crate::sync::engine::configure_test_store(vault, store.as_ref(), false)?;
        crate::sync::register_store_content_source(vault, store.clone())?;
        advertise_format_two(vault)?;
    }
    a.write_file("file", b"Format 1")?;
    b.write_file("ahead.txt", b"written before the vote")?;
    for vault in [&a, &b, &a, &b, &a] {
        sync(vault)?;
    }
    clock.0.fetch_add(2 * DAY_MS, Ordering::SeqCst);
    let (_, claim) = replacement_checkpoint(&a)?;
    let upgrade = a.prepare_upgrade_finality_candidate(claim.name(), clock.now_ms(), 2)?;
    a.publish_upgrade_finality_candidate(claim.name(), upgrade.finalized_epoch_ms, 2)?;
    let own = b.device_id()?;
    let stored_through = || -> Rehearsal<u64> {
        let mut last = 0;
        for tail in store.list_index_tails()? {
            if tail.device == own
                && let Fetch::Found(bytes) = store.read_index_tail(&tail)?
            {
                for entry in crate::core::index::container::scan(&bytes)?.entries {
                    last = last.max(entry.seq);
                }
            }
        }
        for name in store_names(&store)? {
            if let ObjectName::SegmentContainer {
                device,
                last: sealed,
                ..
            } = name
                && device == own
            {
                last = last.max(sealed);
            }
        }
        Ok(last)
    };

    // `a` uploads the candidate and votes at the end of its round; `b` votes at the end
    // of its own. Neither vote is in the store yet.
    sync(&a)?;
    sync(&b)?;
    let vote = b.finality_vote(upgrade.previous_anchor)?;
    assert_eq!(
        vote.ok_or("b did not vote")?.candidate_hash,
        upgrade.hash()?
    );
    let voted_at = b
        .local_frontier()?
        .iter()
        .find(|tip| tip.device == own)
        .ok_or(Error::Aborted)?
        .seq;
    let uploaded = stored_through()?;
    assert!(uploaded < voted_at);
    b.write_file("behind.txt", b"written after the vote")?;
    b.flush_pending_records()?;

    // The vote of `a` arrives, `b` admits the upgrade in the middle of a round and is
    // lost before anything more is uploaded.
    sync(&a)?;
    assert_stopped("the admitting round", sync(&b));
    assert_eq!(b.finality_head()?.as_ref(), Some(&upgrade));
    assert_eq!(stored_through()?, uploaded);
    drop(b);
    let b = Vault::open_with_clock(root.path().join("b"), "pw", clock.clone())?;
    let refused = b
        .write_file("late.txt", b"written after the admission")
        .and_then(|()| b.flush_pending_records().map(|_| ()));
    assert!(refused.is_err_and(|error| is_upgrade_stop(&error)));

    // Without the barrier an ordinary round would hold a small container back.
    assert_stopped(
        "the delivering round",
        VaultSyncEngine::new(&b, view).synchronize(),
    );
    assert_eq!(stored_through()?, voted_at);
    let delivered = contents(store.root())?;
    assert_stopped("a round after the delivery", sync(&b));
    assert_eq!(contents(store.root())?, delivered);

    assert_stopped("the other signer", sync(&a));
    assert_eq!(a.finality_head()?.as_ref(), Some(&upgrade));
    assert_eq!(a.read_file("ahead.txt")?, b"written before the vote");
    for path in ["behind.txt", "late.txt"] {
        assert!(a.current_path_version(path).is_err(), "{path} was uploaded");
    }
    assert_eq!(contents(store.root())?, delivered);
    Ok(())
}

#[test]
fn freeze_review_evolution_rehearsal_interrupted_last_vote_reaches_the_store() -> Rehearsal<()> {
    interrupted_last_vote(true)?;
    interrupted_last_vote(false)
}

/// One segment of a later format beside a complete guardrail: a Format-1 device cannot
/// know what that format still references, so its collector stops and deletes nothing.
/// Collection by the plans of the new format is what `FORMAT.md §10` describes.
/// `freeze_review_per_store_seal_complete_stores_are_both_reclaimed` is the same case
/// without that segment.
#[test]
fn freeze_review_evolution_rehearsal_collection_stops_beside_a_format_two_segment() -> Rehearsal<()>
{
    let fixture = PerStoreSealFixture::new()?;
    let case = fixture.case("format-two")?;
    write_format_two(&case.vault, &case.stores[0])?;
    let before = contents(case.stores[0].root())?;
    let mut stopped = false;
    for _ in 0..3 {
        match crate::sync::collect_store(
            &case.vault,
            &case.stores[0],
            fixture.ids[0],
            Default::default(),
        ) {
            // The first round finds the plan ready and starts its deletion delay.
            Ok(report) => {
                assert!(!stopped && report.deferred, "{report:?}");
                assert_eq!((report.deleted_segments, report.deleted_packs), (0, 0));
            }
            stop => {
                assert_stopped("the collector", stop);
                stopped = true;
            }
        }
        fixture.clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    assert!(stopped);
    // The guardrail objects are among these.
    assert_eq!(contents(case.stores[0].root())?, before);
    Ok(())
}

fn returning_reader(missed: u64, notice: bool) -> Rehearsal<()> {
    let root = tempfile::tempdir()?;
    let start_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(start_ms)));
    let (owner, _recovery) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
    owner.set_clock(clock.clone())?;
    let pending =
        PendingDevice::new("reader")?.with_access_role(crate::core::index::AccessRole::ReadOnly);
    let bundle = owner.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        root.path().join("reader"),
        "pw",
        &bundle,
        Default::default(),
    )?;
    reader.set_clock(clock.clone())?;
    let path = root.path().join("store");
    std::fs::create_dir(&path)?;
    let store = Arc::new(DirectoryObjectStore::open(&path, Default::default())?);
    let sync = |vault: &Vault| {
        VaultSyncEngine::new(vault, store.as_ref())
            .with_publication_barrier(true)
            .synchronize()
    };
    for vault in [&owner, &reader] {
        crate::sync::engine::configure_test_store(vault, store.as_ref(), false)?;
        crate::sync::register_store_content_source(vault, store.clone())?;
        advertise_format_two(vault)?;
    }
    for vault in [&owner, &reader, &owner] {
        sync(vault)?;
    }
    owner.write_file("file", b"written while the reader is away")?;
    sync(&owner)?;
    for height in 1..=missed {
        clock.0.fetch_add(2 * DAY_MS, Ordering::SeqCst);
        let (_, claim) = replacement_checkpoint(&owner)?;
        owner.publish_finality_candidate_with_checkpoint_threshold(
            claim.name(),
            clock.now_ms(),
            1,
            false,
        )?;
        sync(&owner)?;
        assert_eq!(owner.finality_head()?.map(|head| head.height), Some(height));
        owner.write_file("file", format!("written after anchor {height}").as_bytes())?;
        sync(&owner)?;
    }
    clock.0.fetch_add(2 * DAY_MS, Ordering::SeqCst);
    let (_, claim) = replacement_checkpoint(&owner)?;
    let upgrade = owner.prepare_upgrade_finality_candidate(claim.name(), clock.now_ms(), 2)?;
    owner.publish_upgrade_finality_candidate(claim.name(), upgrade.finalized_epoch_ms, 2)?;
    sync(&owner)?;
    assert_eq!(owner.finality_head()?.as_ref(), Some(&upgrade));

    if notice {
        write_notice(&owner, &store, &upgrade)?;
    }
    let before = contents(store.root())?;
    for round in 1..=12 {
        let result = sync(&reader);
        assert!(
            contents(store.root())? == before,
            "round {round} published a Format-1 segment"
        );
        if result.is_err() {
            assert_stopped("the returning reader", result);
            return Ok(());
        }
    }
    Err("the returning reader never stopped".into())
}

/// A read-only member returns after it missed ordinary anchors and the upgrade.
/// `FORMAT.md §10`: devices "MUST advance and verify the readable Format-1 `i/`/`c/`
/// anchor chain" before "publishing any new local segments".
#[test]
fn freeze_review_evolution_rehearsal_returning_reader_publishes_nothing() -> Rehearsal<()> {
    returning_reader(1, false)
}

#[test]
fn freeze_review_evolution_rehearsal_reader_several_anchors_behind_publishes_nothing()
-> Rehearsal<()> {
    returning_reader(3, false)?;
    returning_reader(3, true)
}

/// A store left with `M_seal`, its archives and `r/`, without `i/` and without a `u/`
/// notice. The collector does not reach this state: it keeps the notice and the
/// segments that certified the anchor.
fn guardrail_without_notice() -> Rehearsal<ArchiveProofFixture> {
    let fixture = ArchiveProofFixture::new(2, true)?;
    for name in store_names(&fixture.store)? {
        if matches!(name, ObjectName::SegmentContainer { .. }) {
            fixture.store.delete(&name)?;
        }
    }
    Ok(fixture)
}

/// The store violates the guardrail, which forbids removing the notice, so
/// `FORMAT.md` promises nothing here. A returning device reads the archives in `c/` only
/// when `i/` shows it a gap in its log; nothing does, and it goes on publishing.
#[test]
fn freeze_review_evolution_rehearsal_violated_guardrail_does_not_stop_a_returning_device()
-> Rehearsal<()> {
    let mut fixture = guardrail_without_notice()?;
    let reader = fixture.reader.take().ok_or(Error::Aborted)?;
    crate::sync::engine::configure_test_store(&reader, &fixture.store, false)?;
    VaultSyncEngine::new(&reader, &fixture.store)
        .with_publication_barrier(true)
        .synchronize()?;
    reader.check_publication_format()?;
    let own = reader.device_id()?;
    let tails = fixture.store.list_index_tails()?;
    assert!(tails.iter().any(|tail| tail.device == own));
    Ok(())
}

/// The same violated guardrail refuses a new device, but as if the recovery key were
/// wrong, and leaves the store as it is.
#[test]
fn freeze_review_evolution_rehearsal_violated_guardrail_refuses_a_cold_join() -> Rehearsal<()> {
    let fixture = guardrail_without_notice()?;
    let before = contents(fixture.store.root())?;
    let error = fixture.join()?.err();
    assert!(
        matches!(error, Some(SyncEngineError::Core(Error::InvalidPassword))),
        "{error:?}"
    );
    assert_eq!(contents(fixture.store.root())?, before);
    Ok(())
}
