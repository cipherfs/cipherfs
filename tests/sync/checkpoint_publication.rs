//! Native checkpoint export preserves exact immutable bytes and durable progress.

use cipherfs::core::index::checkpoint::ShardLimits;
use cipherfs::core::index::checkpoint_catalogue::CatalogueLimits;
use cipherfs::core::index::checkpoint_manifest::ManifestLimits;
use cipherfs::core::vault::{
    CheckpointInputBuildOptions, CheckpointPublicationReservation, PreparedCheckpointManifest,
};
use cipherfs::core::{ObjectName, Vault};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectStore, ObjectStoreLimits, VaultSyncEngine,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn checkpoint_engine<'a>(vault: &'a Vault, store: &'a dyn ObjectStore) -> VaultSyncEngine<'a> {
    VaultSyncEngine::new(vault, store).with_maintenance_options(
        cipherfs::sync::StoreMaintenanceOptions {
            checkpoint_publication_enabled: true,
            checkpoint_bootstrap_enabled: true,
            ..Default::default()
        },
    )
}

#[test]
fn discovered_checkpoint_partial_author_verifies_and_publishes_real_signed_approval() -> TestResult
{
    fn exchange(from: &Vault, to: &Vault) -> TestResult {
        let mut pending: Vec<_> = from
            .export_segments_since(&[])?
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect();
        for _ in 0..32 {
            let mut next = Vec::new();
            for bytes in pending {
                match to.import_segment(&bytes)? {
                    cipherfs::core::ImportOutcome::Deferred { .. } => next.push(bytes),
                    cipherfs::core::ImportOutcome::Rejected(reason) => return Err(reason.into()),
                    _ => {}
                }
            }
            if next.is_empty() {
                return Ok(());
            }
            pending = next;
        }
        Err("Unresolved attestation fixture original".into())
    }
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let pending = cipherfs::core::vault::PendingDevice::new("partial approving author")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let peer_path = root.path().join("peer");
    let mut peer = pending.complete(&peer_path, "pw", &enrollment, Default::default())?;
    peer.set_role(cipherfs::core::Role::Partial)?;
    peer.write_file("own-original", b"exact author's original")?;
    exchange(&peer, &source)?;
    exchange(&source, &peer)?;
    let (p, claim) = prepare(&source)?;
    let store = Probe::open(&root.path().join("store"))?;
    for round in 0..128 {
        if checkpoint_engine(&source, &store)
            .publish_checkpoint_step(p)?
            .progress
            .complete
        {
            break;
        }
        assert!(round < 127);
    }
    let author = peer.device_id()?;
    let before = peer.local_frontier()?;
    for round in 0..32 {
        checkpoint_engine(&peer, &store).discover_checkpoints_step(Default::default())?;
        if peer.checkpoint_manifest_candidate(claim.name())?.is_some() {
            break;
        }
        assert!(round < 31);
    }
    assert!(peer.checkpoint_attestation(claim.name(), author)?.is_none());
    let mut signed = None;
    for round in 0..128 {
        let report = checkpoint_engine(&peer, &store).attest_checkpoint_step(claim.name())?;
        if report.signed_source.is_none() {
            assert_eq!(peer.local_frontier()?, before);
        }
        peer.close()?;
        peer = Vault::open(&peer_path, "pw")?;
        peer.fsck(true)?;
        if report.progress.verified {
            signed = report.signed_source;
            break;
        }
        assert!(round < 127);
    }
    let signed = signed.expect("Complete verification must publish actual ordinary signed carrier");
    assert_eq!(peer.role()?, cipherfs::core::Role::Partial);
    let after = peer.local_frontier()?;
    assert_eq!(
        checkpoint_engine(&peer, &store)
            .attest_checkpoint_step(claim.name())?
            .signed_source,
        Some(signed)
    );
    assert_eq!(peer.local_frontier()?, after);
    exchange(&peer, &source)?;
    assert_eq!(
        source
            .checkpoint_attestation(claim.name(), author)?
            .unwrap()
            .0,
        signed
    );
    Ok(())
}

fn prepare(
    vault: &Vault,
) -> Result<
    (CheckpointPublicationReservation, PreparedCheckpointManifest),
    Box<dyn std::error::Error>,
> {
    let p = vault.reserve_checkpoint_publication()?;
    let mut build =
        vault.start_checkpoint_input_build(p, CheckpointInputBuildOptions::default())?;
    for round in 0..128 {
        if build.step()?.complete {
            break;
        }
        assert!(round < 127);
    }
    for round in 0..128 {
        if build
            .build_shards_step(ShardLimits::default(), CatalogueLimits::default())?
            .root
            .is_some()
        {
            break;
        }
        assert!(round < 127);
    }
    Ok((p, build.prepare_manifest(ManifestLimits::default())?))
}

#[test]
fn checkpoint_export_reopens_each_delivery_and_publishes_manifest_after_complete_data() -> TestResult
{
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let mut vault = Vault::create(&path, "pw")?;
    for number in 0..5 {
        vault.write_file(&format!("file-{number}"), b"original")?;
    }
    let (publication, prepared) = prepare(&vault)?;
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path)?;
    let store = DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default())?;
    let mut completed = false;
    for round in 0..128 {
        let report = checkpoint_engine(&vault, &store).publish_checkpoint_step(publication)?;
        vault.fsck(true)?;
        vault.close()?;
        vault = Vault::open(&path, "pw")?;
        if report.progress.complete {
            completed = true;
            break;
        }
        assert!(round < 127);
    }
    assert!(completed);
    assert_eq!(
        store.get(&prepared.name())?,
        Fetch::Found(prepared.bytes().to_vec())
    );
    let opened = vault
        .inspect_checkpoint_manifest_claim(
            prepared.name(),
            prepared.bytes(),
            ManifestLimits::default(),
        )?
        .unwrap();
    let job =
        vault.start_checkpoint_catalogue_job(opened.manifest.catalog_root, Default::default())?;
    let mut count = 0;
    while let Some(batch) =
        vault.checkpoint_catalogue_job_next(job, &mut |name| match store.get(name).unwrap() {
            Fetch::Found(bytes) => Ok(Some(bytes)),
            Fetch::NotArrived => Ok(None),
        })?
    {
        for reference in batch.references {
            let local = vault.prepared_checkpoint_data(publication, reference.name())?;
            assert_eq!(store.get(&reference.name())?, Fetch::Found(local));
            count += 1;
        }
        vault.acknowledge_checkpoint_catalogue_batch(job, batch.sequence)?;
    }
    assert!(count > 0);
    assert!(
        checkpoint_engine(&vault, &store)
            .publish_checkpoint_step(publication)?
            .progress
            .complete
    );
    assert!(
        store
            .list("k/", None, 1000)?
            .entries
            .iter()
            .all(|v| matches!(
                ObjectName::parse(&v.name),
                Some(ObjectName::CheckpointData { .. })
            ))
    );
    Ok(())
}

use cipherfs::sync::{
    ObjectPage, ObjectStoreError, ObjectStoreResult, PutResult, UploadState, UploadTarget,
};
use std::io::Read;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};
struct Probe {
    inner: DirectoryObjectStore,
    confirmed: AtomicBool,
    deferred: AtomicBool,
    fail_after_put: AtomicBool,
    puts: Mutex<Vec<ObjectName>>,
    hidden: Mutex<Option<ObjectName>>,
    manifest_get_count: std::sync::atomic::AtomicU64,
}
impl Probe {
    fn open(path: &std::path::Path) -> Result<Self, Box<dyn std::error::Error>> {
        std::fs::create_dir(path)?;
        Ok(Self {
            inner: DirectoryObjectStore::open(path, ObjectStoreLimits::default())?,
            confirmed: AtomicBool::new(true),
            deferred: AtomicBool::new(false),
            fail_after_put: AtomicBool::new(false),
            puts: Mutex::new(Vec::new()),
            hidden: Mutex::new(None),
            manifest_get_count: std::sync::atomic::AtomicU64::new(0),
        })
    }
}
impl ObjectStore for Probe {
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.inner.delete(name)
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn requires_upload_confirmation(&self) -> bool {
        true
    }
    fn upload_state(&self, target: UploadTarget<'_>) -> ObjectStoreResult<UploadState> {
        Ok(
            if matches!(
                target,
                UploadTarget::Object(
                    ObjectName::CheckpointData { .. } | ObjectName::Checkpoint { .. }
                )
            ) && !self.confirmed.load(Ordering::SeqCst)
            {
                UploadState::Unknown
            } else {
                UploadState::Uploaded
            },
        )
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        let checkpoint = matches!(
            name,
            ObjectName::CheckpointData { .. } | ObjectName::Checkpoint { .. }
        );
        if checkpoint {
            self.puts
                .lock()
                .map_err(|_| ObjectStoreError::Transport("checkpoint test probe lock failed"))?
                .push(*name);
            if self.deferred.swap(false, Ordering::SeqCst) {
                return Ok(PutResult::Deferred);
            }
        }
        let result = self.inner.put(name, payload)?;
        if checkpoint {
            if std::env::var("CIPHERFS_EXPORT_EXIT_AFTER_PUT").as_deref() == Ok("1") {
                std::process::exit(71);
            }
            if self.fail_after_put.swap(false, Ordering::SeqCst) {
                return Err(ObjectStoreError::Transport(
                    "injected checkpoint response failure",
                ));
            }
        }
        Ok(result)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        if matches!(name, ObjectName::Checkpoint { .. }) {
            self.manifest_get_count.fetch_add(1, Ordering::SeqCst);
        }
        if *self
            .hidden
            .lock()
            .map_err(|_| ObjectStoreError::Transport("checkpoint test probe lock failed"))?
            == Some(*name)
        {
            return Ok(Fetch::NotArrived);
        }
        self.inner.get(name)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.inner.list(prefix, after, limit)
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.inner.read_descriptor()
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        self.inner.create_descriptor(bytes)
    }
}

#[test]
fn checkpoint_export_waits_for_positive_provider_confirmation_and_retries_lost_response()
-> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    vault.write_file("file", b"original")?;
    let (publication, manifest) = prepare(&vault)?;
    let store = Probe::open(&root.path().join("store"))?;
    store.deferred.store(true, Ordering::SeqCst);
    let first = checkpoint_engine(&vault, &store).publish_checkpoint_step(publication)?;
    assert!(first.waiting_for_confirmation);
    assert_eq!(first.progress.confirmed_object_count, 0);
    store.confirmed.store(false, Ordering::SeqCst);
    let second = checkpoint_engine(&vault, &store).publish_checkpoint_step(publication)?;
    assert_eq!(second.object, first.object);
    assert!(second.waiting_for_confirmation);
    assert_eq!(second.progress.confirmed_object_count, 0);
    store.confirmed.store(true, Ordering::SeqCst);
    store.fail_after_put.store(true, Ordering::SeqCst);
    assert!(
        checkpoint_engine(&vault, &store)
            .publish_checkpoint_step(publication)
            .is_err()
    );
    let recovered = checkpoint_engine(&vault, &store).publish_checkpoint_step(publication)?;
    assert_eq!(recovered.object, first.object);
    assert_eq!(recovered.progress.confirmed_object_count, 1);
    for round in 0..128 {
        let p = checkpoint_engine(&vault, &store).publish_checkpoint_step(publication)?;
        if p.progress.complete {
            break;
        }
        assert!(round < 127);
    }
    let names = store.puts.lock().unwrap();
    assert_eq!(names.last(), Some(&manifest.name()));
    assert!(
        names[..names.len() - 1]
            .iter()
            .all(|name| matches!(name, ObjectName::CheckpointData { .. }))
    );
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_export_retains_per_store_predecessor_barriers() -> TestResult {
    // Format 1 removed `CheckpointManifest.previous_manifest`: each checkpoint
    // manifest is self-contained (with its own authority/anchor archives), so
    // exporting a later publication to a fresh store completes independently
    // without blocking on an earlier unexported manifest, while still tracking
    // per-store completion state independently.
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    vault.write_file("first", b"first")?;
    let (first, first_manifest) = prepare(&vault)?;
    vault.write_file("later", b"second")?;
    let (second, second_manifest) = prepare(&vault)?;
    let store = Probe::open(&root.path().join("store"))?;
    let mut completed = false;
    for round in 0..128 {
        let p = checkpoint_engine(&vault, &store).publish_checkpoint_step(second)?;
        assert_eq!(p.waiting_for_previous, None);
        if p.progress.complete {
            completed = true;
            break;
        }
        assert!(round < 127);
    }
    assert!(completed);
    assert!(matches!(
        store.get(&second_manifest.name())?,
        Fetch::Found(_)
    ));
    assert_eq!(store.get(&first_manifest.name())?, Fetch::NotArrived);
    for round in 0..128 {
        if checkpoint_engine(&vault, &store)
            .publish_checkpoint_step(first)?
            .progress
            .complete
        {
            break;
        }
        assert!(round < 127);
    }
    assert!(matches!(
        store.get(&first_manifest.name())?,
        Fetch::Found(_)
    ));
    let other = Probe::open(&root.path().join("other-store"))?;
    let mut other_completed = false;
    for round in 0..128 {
        let p = checkpoint_engine(&vault, &other).publish_checkpoint_step(second)?;
        assert_eq!(p.waiting_for_previous, None);
        if p.progress.complete {
            other_completed = true;
            break;
        }
        assert!(round < 127);
    }
    assert!(other_completed);
    assert!(matches!(
        other.get(&second_manifest.name())?,
        Fetch::Found(_)
    ));
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_export_transport_exit_child() -> TestResult {
    let Some(root) = std::env::var_os("CIPHERFS_EXPORT_EXIT_ROOT") else {
        return Ok(());
    };
    let root = std::path::PathBuf::from(root);
    let vault = Vault::open(root.join("vault"), "pw")?;
    let store = Probe {
        inner: DirectoryObjectStore::open(root.join("store"), ObjectStoreLimits::default())?,
        confirmed: AtomicBool::new(true),
        deferred: AtomicBool::new(false),
        fail_after_put: AtomicBool::new(false),
        puts: Mutex::new(Vec::new()),
        hidden: Mutex::new(None),
        manifest_get_count: std::sync::atomic::AtomicU64::new(0),
    };
    let p = vault.checkpoint_publication_reservation(1)?;
    checkpoint_engine(&vault, &store).publish_checkpoint_step(p)?;
    Err("Checkpoint export child missed its exit boundary".into())
}

#[test]
fn checkpoint_export_process_exit_after_real_put_replays_exact_pending_bytes() -> TestResult {
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, "pw")?;
    vault.write_file("file", b"original")?;
    let (publication, _) = prepare(&vault)?;
    let store = Probe::open(&root.path().join("store"))?;
    let store_id = checkpoint_engine(&vault, &store).store_id()?;
    vault.start_checkpoint_export(publication, store_id)?;
    let expected = match vault.checkpoint_export_next(publication, store_id)? {
        cipherfs::core::vault::CheckpointExportNext::Delivery(value) => value,
        _ => panic!("Expected staged directory"),
    };
    vault.close()?;
    let child = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "checkpoint_export_transport_exit_child",
            "--nocapture",
        ])
        .env("CIPHERFS_EXPORT_EXIT_ROOT", root.path())
        .env("CIPHERFS_EXPORT_EXIT_AFTER_PUT", "1")
        .output()?;
    assert_eq!(
        child.status.code(),
        Some(71),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );
    let vault = Vault::open(&path, "pw")?;
    assert_eq!(
        store.get(&expected.name)?,
        Fetch::Found(expected.bytes.clone())
    );
    assert_eq!(
        vault
            .checkpoint_export_progress(publication, store_id)?
            .confirmed_object_count,
        0
    );
    assert_eq!(
        vault.checkpoint_export_next(publication, store_id)?,
        cipherfs::core::vault::CheckpointExportNext::Delivery(expected.clone())
    );
    let report = checkpoint_engine(&vault, &store).publish_checkpoint_step(publication)?;
    assert_eq!(report.object, Some(expected.name));
    assert_eq!(report.progress.confirmed_object_count, 1);
    assert_eq!(
        vault.acknowledge_checkpoint_export(
            publication,
            store_id,
            expected.sequence,
            expected.name
        )?,
        report.progress
    );
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_discovery_reopens_bounded_pages_and_stores_only_unapproved_claims() -> TestResult {
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let pending = cipherfs::core::vault::PendingDevice::new("discovery-peer")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let peer_path = root.path().join("peer");
    let mut peer = pending.complete(
        &peer_path,
        "pw",
        &enrollment,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?;
    source.write_file("only-in-checkpoint-claim", b"source data")?;
    peer.set_role(cipherfs::core::Role::Partial)?;
    assert_eq!(peer.role()?, cipherfs::core::Role::Partial);
    let (p, prepared) = prepare(&source)?;
    let store = Probe::open(&root.path().join("store"))?;
    for round in 0..128 {
        if checkpoint_engine(&source, &store)
            .publish_checkpoint_step(p)?
            .progress
            .complete
        {
            break;
        }
        assert!(round < 127);
    }
    let mut stored = false;
    let before_discovery = peer.local_frontier()?;
    for round in 0..32 {
        let report =
            checkpoint_engine(&peer, &store).discover_checkpoints_step(Default::default())?;
        stored |= report.candidate == Some(prepared.name());
        peer.fsck(true)?;
        peer.close()?;
        peer = Vault::open(&peer_path, "pw")?;
        if stored {
            break;
        }
        assert!(round < 31);
    }
    assert!(stored);
    assert_eq!(peer.local_frontier()?, before_discovery);
    assert_eq!(
        peer.checkpoint_manifest_candidate(prepared.name())?,
        Some(prepared.bytes().to_vec())
    );
    assert!(!peer.exists("only-in-checkpoint-claim")?);
    assert!(peer.read_file("only-in-checkpoint-claim").is_err());
    assert!(
        checkpoint_engine(&peer, &store)
            .discover_checkpoints_step(Default::default())?
            .idle
    );
    peer.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_discovery_retries_earlier_not_arrived_candidates_and_skips_known_gets() -> TestResult
{
    use cipherfs::core::vault::{CheckpointCandidateOutcome, CheckpointDiscoveryOptions};
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let pending = cipherfs::core::vault::PendingDevice::new("late-discovery-peer")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let peer = pending.complete(
        root.path().join("peer"),
        "pw",
        &enrollment,
        Default::default(),
    )?;
    source.write_file("first", b"first")?;
    let (first, a) = prepare(&source)?;
    source.write_file("later", b"later")?;
    let (second, b) = prepare(&source)?;
    let store = Probe::open(&root.path().join("store"))?;
    for publication in [first, second] {
        for round in 0..128 {
            if checkpoint_engine(&source, &store)
                .publish_checkpoint_step(publication)?
                .progress
                .complete
            {
                break;
            }
            assert!(round < 127);
        }
    }
    *store.hidden.lock().unwrap() = Some(a.name());
    let options = CheckpointDiscoveryOptions {
        page_max_count: 1,
        poll_interval_ms: 1,
        ..Default::default()
    };
    let mut deferred = false;
    for round in 0..32 {
        let report = checkpoint_engine(&peer, &store).discover_checkpoints_step(options)?;
        assert!(report.listed_count <= 1);
        deferred |= report.candidate == Some(a.name())
            && report.outcome == Some(CheckpointCandidateOutcome::Deferred);
        if report.progress.cycle_count == 1 {
            break;
        }
        assert!(round < 31);
    }
    assert!(deferred);
    assert!(peer.checkpoint_manifest_candidate(a.name())?.is_none());
    assert_eq!(
        peer.checkpoint_manifest_candidate(b.name())?,
        Some(b.bytes().to_vec())
    );
    let before = store.manifest_get_count.load(Ordering::SeqCst);
    *store.hidden.lock().unwrap() = None;
    std::thread::sleep(std::time::Duration::from_millis(3));
    for round in 0..32 {
        let report = checkpoint_engine(&peer, &store).discover_checkpoints_step(options)?;
        if report.progress.cycle_count == 2 {
            break;
        }
        assert!(round < 31);
    }
    assert_eq!(
        peer.checkpoint_manifest_candidate(a.name())?,
        Some(a.bytes().to_vec())
    );
    assert_eq!(store.manifest_get_count.load(Ordering::SeqCst), before + 1);
    assert!(!peer.exists("first")?);
    assert!(!peer.exists("later")?);
    peer.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_discovery_rejects_declared_oversize_before_remote_get() -> TestResult {
    use cipherfs::core::vault::{CheckpointCandidateOutcome, CheckpointDiscoveryOptions};
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    vault.write_file("file", b"original")?;
    let (publication, prepared) = prepare(&vault)?;
    let store = Probe::open(&root.path().join("store"))?;
    for round in 0..128 {
        if checkpoint_engine(&vault, &store)
            .publish_checkpoint_step(publication)?
            .progress
            .complete
        {
            break;
        }
        assert!(round < 127);
    }
    let options = CheckpointDiscoveryOptions {
        manifest: ManifestLimits {
            manifest_max_bytes: 256,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(prepared.bytes().len() > 256);
    checkpoint_engine(&vault, &store).discover_checkpoints_step(options)?;
    let report = checkpoint_engine(&vault, &store).discover_checkpoints_step(options)?;
    assert_eq!(report.outcome, Some(CheckpointCandidateOutcome::Rejected));
    assert_eq!(store.manifest_get_count.load(Ordering::SeqCst), 0);
    assert!(
        vault
            .checkpoint_manifest_candidate(prepared.name())?
            .is_none()
    );
    vault.fsck(true)?;
    Ok(())
}

#[test]
fn checkpoint_discovery_exit_child() -> TestResult {
    let Some(root) = std::env::var_os("CIPHERFS_DISCOVERY_EXIT_ROOT") else {
        return Ok(());
    };
    let root = std::path::PathBuf::from(root);
    let peer = Vault::open(root.join("peer"), "pw")?;
    let store = DirectoryObjectStore::open(root.join("store"), ObjectStoreLimits::default())?;
    let report = checkpoint_engine(&peer, &store).discover_checkpoints_step(Default::default())?;
    assert_eq!(
        report.outcome,
        Some(cipherfs::core::vault::CheckpointCandidateOutcome::Stored)
    );
    std::process::exit(71)
}

#[test]
fn checkpoint_discovery_process_exit_preserves_candidate_observation_and_page_advance() -> TestResult
{
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let pending = cipherfs::core::vault::PendingDevice::new("discovery-exit-peer")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let peer_path = root.path().join("peer");
    let peer = pending.complete(&peer_path, "pw", &enrollment, Default::default())?;
    source.write_file("not-admitted", b"original")?;
    let (publication, prepared) = prepare(&source)?;
    let store = Probe::open(&root.path().join("store"))?;
    for round in 0..128 {
        if checkpoint_engine(&source, &store)
            .publish_checkpoint_step(publication)?
            .progress
            .complete
        {
            break;
        }
        assert!(round < 127);
    }
    let first = checkpoint_engine(&peer, &store).discover_checkpoints_step(Default::default())?;
    assert_eq!(first.listed_count, 1);
    assert_eq!(first.progress.pending_candidate_count, 1);
    peer.close()?;
    let child = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "checkpoint_discovery_exit_child", "--nocapture"])
        .env("CIPHERFS_DISCOVERY_EXIT_ROOT", root.path())
        .output()?;
    assert_eq!(
        child.status.code(),
        Some(71),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );
    let peer = Vault::open(&peer_path, "pw")?;
    let next = checkpoint_engine(&peer, &store).discover_checkpoints_step(Default::default())?;
    assert!(next.idle);
    assert_eq!(next.progress.cycle_count, 1);
    assert_eq!(next.progress.pending_candidate_count, 0);
    assert_eq!(
        peer.checkpoint_manifest_candidate(prepared.name())?,
        Some(prepared.bytes().to_vec())
    );
    assert!(!peer.exists("not-admitted")?);
    peer.fsck(true)?;
    Ok(())
}
