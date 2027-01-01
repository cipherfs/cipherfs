//! Cold store bootstrap must use native shards when old business logs are absent.
#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::{ObjectName, Role, Vault, index::segment, vault::PendingDevice};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectPage, ObjectStore, ObjectStoreLimits, ObjectStoreResult,
    PutResult, VaultSyncEngine,
};
use std::{collections::HashSet, io::Read, sync::Mutex};
type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Store {
    inner: DirectoryObjectStore,
    hidden: HashSet<ObjectName>,
    withheld: Mutex<HashSet<ObjectName>>,
    gets: Mutex<Vec<ObjectName>>,
}
impl ObjectStore for Store {
    fn index_container_target_bytes(&self) -> u64 {
        self.inner.index_container_target_bytes()
    }
    fn index_appendable(&self) -> bool {
        self.inner.index_appendable()
    }
    fn append_index(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<cipherfs::sync::IndexAppendReport> {
        self.inner
            .append_index(device, through_seq, return_start, segment)
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<cipherfs::sync::IndexTail>> {
        self.inner.list_index_tails()
    }
    fn read_index_tail(&self, tail: &cipherfs::sync::IndexTail) -> ObjectStoreResult<Fetch> {
        self.inner.read_index_tail(tail)
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.inner.put(name, payload)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.gets
            .lock()
            .map_err(|_| cipherfs::sync::ObjectStoreError::Transport("bootstrap probe lock"))?
            .push(*name);
        if self.hidden.contains(name)
            || self
                .withheld
                .lock()
                .map_err(|_| cipherfs::sync::ObjectStoreError::Transport("bootstrap probe lock"))?
                .contains(name)
        {
            return Ok(Fetch::NotArrived);
        }
        self.inner.get(name)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        let mut page = self.inner.list(prefix, after, size)?;
        let withheld = self
            .withheld
            .lock()
            .map_err(|_| cipherfs::sync::ObjectStoreError::Transport("bootstrap probe lock"))?;
        page.entries.retain(|entry| {
            ObjectName::parse_checked(&entry.name).is_ok_and(|name| {
                !self.hidden.contains(&name)
                    && !(matches!(name, ObjectName::Pack { .. }) && withheld.contains(&name))
            })
        });
        Ok(page)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.inner.delete(name)
    }
}

#[allow(clippy::expect_used)]
fn checkpoint_engine<'a>(vault: &'a Vault, store: &'a dyn ObjectStore) -> VaultSyncEngine<'a> {
    configure_test_store(&vault, store, false).expect("configure store");
    VaultSyncEngine::new(vault, store).with_maintenance_options(
        cipherfs::sync::StoreMaintenanceOptions {
            checkpoint_publication_enabled: true,
            checkpoint_bootstrap_enabled: true,
            ..Default::default()
        },
    )
}

#[test]
fn six_volume_checkpoints_use_two_disks_and_bootstrap_with_one_absent() -> TestResult {
    use cipherfs::core::{ObjectNameEncoding, storage::VolumeConfig};
    use cipherfs::sync::{
        open_store_for_vault,
        volumes::{add_volume_store, set_volume_capacity_for_testing},
    };

    let root = tempfile::tempdir()?;
    let (source, _) = Vault::create_with_recovery_key(root.path().join("source"), "pw")?;
    let pending = PendingDevice::new("cold volume reader")?.with_role(Role::Partial);
    let enrollment = source.enroll_device(&pending.request()?)?;
    let peer = pending.complete(
        root.path().join("peer"),
        "pw",
        &enrollment,
        Default::default(),
    )?;
    let mut volumes = Vec::new();
    for i in 0..6u64 {
        let path = root.path().join(format!("disk-{i}"));
        std::fs::create_dir(&path)?;
        set_volume_capacity_for_testing(&path, Some((i + 1) * 1024 * 1024 * 1024))?;
        volumes.push(VolumeConfig::new(path));
    }
    let config = add_volume_store(&source, volumes.clone(), 2, ObjectNameEncoding::CURRENT)?;
    let store = open_store_for_vault(&source, &config.location)?;
    source.write_file("checkpoint-body", b"available from the surviving volumes")?;
    source.flush_pending_records()?;
    checkpoint_engine(&source, store.as_ref()).synchronize()?;
    let publication = source.reserve_checkpoint_publication()?;
    let mut build = source.start_checkpoint_input_build(publication, Default::default())?;
    for round in 0..256 {
        if build.step()?.complete {
            break;
        }
        assert!(round < 255);
    }
    for round in 0..256 {
        if build
            .build_shards_step(Default::default(), Default::default())?
            .root
            .is_some()
        {
            break;
        }
        assert!(round < 255);
    }
    let manifest = build.prepare_manifest(Default::default())?;
    for round in 0..256 {
        if checkpoint_engine(&source, store.as_ref())
            .publish_checkpoint_step(publication)?
            .progress
            .complete
        {
            break;
        }
        assert!(round < 255);
    }

    store.reconcile_volume_metadata()?;
    let directories = volumes
        .iter()
        .map(|volume| DirectoryObjectStore::open(&volume.path, ObjectStoreLimits::default()))
        .collect::<Result<Vec<_>, _>>()?;
    let tails = store.list_index_tails()?;
    for directory in &directories {
        assert_eq!(directory.list_index_tails()?, tails);
        for tail in &tails {
            let expected = store.read_index_tail(tail)?;
            assert!(matches!(expected, Fetch::Found(_)));
            assert_eq!(directory.read_index_tail(tail)?, expected);
        }
    }
    for prefix in ["i/", "s/", "r/", "c/", "k/"] {
        let page = store.list(prefix, None, 1000)?;
        assert!(
            !page.entries.is_empty() || (prefix == "i/" && !tails.is_empty()),
            "no objects for {prefix}"
        );
        assert!(page.next_after.is_none());
        if matches!(prefix, "i/" | "s/" | "r/") {
            for directory in &directories {
                assert_eq!(directory.list(prefix, None, 1000)?, page);
            }
        }
        for entry in page.entries {
            let name = ObjectName::parse_checked(&entry.name)?;
            let expected = store.get(&name)?;
            assert!(matches!(expected, Fetch::Found(_)));
            for (index, directory) in directories.iter().enumerate() {
                if matches!(prefix, "c/" | "k/") && index < 4 {
                    assert_eq!(directory.get(&name)?, Fetch::NotArrived);
                } else {
                    assert_eq!(directory.get(&name)?, expected);
                }
            }
        }
    }
    std::fs::rename(&volumes[5].path, root.path().join("absent"))?;
    let store = open_store_for_vault(&source, &config.location)?;
    for _ in 0..64 {
        let report = checkpoint_engine(&peer, store.as_ref()).synchronize()?;
        if report.checkpoint_loaded {
            break;
        }
    }
    assert!(peer.checkpoint_shadow_progress(manifest.name())?.published);
    assert!(peer.exists("checkpoint-body")?);
    Ok(())
}

#[test]
fn default_store_bootstrap_activates_native_checkpoint_before_signed_suffix() -> TestResult {
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let pending = PendingDevice::new("cold native store Partial")?.with_role(Role::Partial);
    let enrollment = source.enroll_device(&pending.request()?)?;
    let path = root.path().join("partial");
    let mut peer = pending.complete(&path, "pw", &enrollment, Default::default())?;
    let late_member = PendingDevice::new("enrolled after the cold Partial")?;
    source.enroll_device(&late_member.request()?)?;
    std::fs::create_dir(root.path().join("objects"))?;
    let mut policy = source.vault_policy()?;
    policy.key_epoch_rotation_ms = 91 * cipherfs::core::DAY_MS;
    source.set_vault_policy(policy)?;
    let directory =
        DirectoryObjectStore::open(root.path().join("objects"), ObjectStoreLimits::default())?;
    for index in 0..32 {
        source.write_file(&format!("native/{index:03}"), b"native store body")?;
    }
    source.flush_pending_records()?;
    checkpoint_engine(&source, &directory).synchronize()?;
    let publication = source.reserve_checkpoint_publication()?;
    let mut build = source.start_checkpoint_input_build(publication, Default::default())?;
    for round in 0..256 {
        if build.step()?.complete {
            break;
        }
        assert!(round < 255);
    }
    for round in 0..256 {
        if build
            .build_shards_step(Default::default(), Default::default())?
            .root
            .is_some()
        {
            break;
        }
        assert!(round < 255);
    }
    let manifest = build.prepare_manifest(Default::default())?;
    for round in 0..256 {
        if checkpoint_engine(&source, &directory)
            .publish_checkpoint_step(publication)?
            .progress
            .complete
        {
            break;
        }
        assert!(round < 255);
    }
    source.write_file("signed-suffix", b"after the native store checkpoint")?;
    source.flush_pending_records()?;
    checkpoint_engine(&source, &directory).synchronize()?;
    let next_publication = source.reserve_checkpoint_publication()?;
    let mut next_build =
        source.start_checkpoint_input_build(next_publication, Default::default())?;
    for round in 0..256 {
        if next_build.step()?.complete {
            break;
        }
        assert!(round < 255);
    }
    for round in 0..256 {
        if next_build
            .build_shards_step(Default::default(), Default::default())?
            .root
            .is_some()
        {
            break;
        }
        assert!(round < 255);
    }
    let latest_manifest = next_build.prepare_manifest(Default::default())?;
    let latest_claim = source
        .inspect_checkpoint_manifest_claim(
            latest_manifest.name(),
            latest_manifest.bytes(),
            Default::default(),
        )?
        .ok_or("second prepared checkpoint epoch is unavailable")?;
    let missing_name = latest_claim.manifest.catalog_root.name();
    let latest_cut = latest_claim.manifest.frontier;
    for round in 0..256 {
        if checkpoint_engine(&source, &directory)
            .publish_checkpoint_step(next_publication)?
            .progress
            .complete
        {
            break;
        }
        assert!(round < 255);
    }
    let latest_data_names = source.checkpoint_manifest_data_names(
        latest_manifest.name(),
        latest_manifest.bytes(),
        &mut |name| match directory
            .get(name)
            .map_err(|error| cipherfs::core::Error::Other(error.to_string()))?
        {
            Fetch::Found(bytes) => Ok(Some(bytes)),
            Fetch::NotArrived => Ok(None),
        },
    )?;
    let prune = cipherfs::sync::prune_checkpoints_with_grace(
        &directory,
        &source,
        true,
        std::time::Duration::ZERO,
    )?;
    assert_eq!(prune.deleted_manifests_count, 0);
    assert!(prune.reachable_data_objects_count >= latest_data_names.len() as u64);
    assert_eq!(prune.deleted_data_objects_count, 0);
    for name in &latest_data_names {
        assert!(matches!(directory.get(name)?, Fetch::Found(_)));
    }
    assert!(matches!(directory.get(&manifest.name())?, Fetch::Found(_)));
    assert!(matches!(
        directory.get(&latest_manifest.name())?,
        Fetch::Found(_)
    ));
    let permission_hashes: HashSet<_> = source
        .checkpoint_authority_proof()?
        .iter()
        .map(|bytes| segment::segment_hash(bytes))
        .collect();
    let hidden: HashSet<_> = source
        .export_segments_since(&[])?
        .into_iter()
        .filter_map(|(name, bytes)| {
            let is_latest_frontier_source = latest_cut.iter().any(|tip| {
                matches!(name, ObjectName::Segment { device, seq, hash, .. }
                    if device == tip.device && seq == tip.seq && hash == tip.hash)
            });
            (!permission_hashes.contains(&segment::segment_hash(&bytes))
                && !is_latest_frontier_source)
                .then_some(name)
        })
        .collect();
    assert!(!hidden.is_empty());
    let shards: HashSet<_> = directory
        .list("k/", None, 1000)?
        .entries
        .into_iter()
        .map(|entry| ObjectName::parse_checked(&entry.name))
        .collect::<Result<_, _>>()?;
    assert!(!shards.is_empty());
    let packs: HashSet<_> = directory
        .list("p/", None, 1000)?
        .entries
        .into_iter()
        .map(|entry| ObjectName::parse_checked(&entry.name))
        .collect::<Result<_, _>>()?;
    assert!(!packs.is_empty());
    let store = Store {
        inner: directory,
        hidden,
        withheld: Mutex::new(packs.clone()),
        gets: Mutex::new(Vec::new()),
    };
    assert!(
        store
            .inner
            .list("c/", None, 1000)?
            .entries
            .iter()
            .any(|entry| entry.name == latest_manifest.name().to_string())
    );
    assert!(peer.list_file_entries("")?.is_empty());
    let store_id = checkpoint_engine(&peer, &store).store_id()?;
    checkpoint_engine(&peer, &store).synchronize()?;
    peer.start_store_checkpoint_bootstrap(store_id, latest_manifest.name())?;
    checkpoint_engine(&peer, &store).synchronize()?;
    peer.start_store_checkpoint_bootstrap(store_id, latest_manifest.name())?;
    for _ in 0..64 {
        checkpoint_engine(&peer, &store).synchronize()?;
        if peer.exists("signed-suffix")? {
            break;
        }
    }
    assert!(
        peer.observed_checkpoint_candidates(store_id)?
            .contains(&latest_manifest.name())
    );
    assert!(peer.store_checkpoint_bootstrap(store_id)?.is_none());
    peer.close()?;
    peer = Vault::open(&path, "pw")?;
    store
        .withheld
        .lock()
        .map_err(|_| "probe lock")?
        .retain(|name| !shards.contains(name));
    for _ in 0..64 {
        checkpoint_engine(&peer, &store).synchronize()?;
        if peer.exists("signed-suffix")? {
            break;
        }
    }
    assert!(
        peer.exists("native/000")?,
        "default store sync did not activate the native checkpoint"
    );
    assert!(peer.exists("signed-suffix")?);
    assert_eq!(peer.list_file_entries("")?.len(), 33);
    assert!(
        peer.checkpoint_shadow_progress(latest_manifest.name())?
            .published
    );
    assert_eq!(
        peer.vault_policy()?.key_epoch_rotation_ms,
        91 * cipherfs::core::DAY_MS
    );
    assert_eq!(peer.members()?, source.members()?);
    assert!(peer.store_checkpoint_bootstrap(store_id)?.is_none());
    let metadata = peer.store_marks(&store_id)?;
    let content = peer.store_content_marks(&store_id)?;
    for tip in &latest_cut {
        assert!(metadata.get(&tip.device).copied().unwrap_or(0) >= tip.seq);
        assert!(content.get(&tip.device).copied().unwrap_or(0) < tip.seq);
    }
    for name in &store.hidden {
        let ObjectName::Segment {
            device, seq, hash, ..
        } = *name
        else {
            unreachable!()
        };
        let reference = cipherfs::core::index::SegmentRef { device, seq, hash };
        assert_eq!(
            peer.segment_units(&device, seq)?,
            source.segment_units(&device, seq)?
        );
        assert_eq!(
            peer.segment_delivery_frontier(reference)?,
            source.segment_delivery_frontier(reference)?
        );
    }
    store.withheld.lock().map_err(|_| "probe lock")?.clear();
    checkpoint_engine(&peer, &store).synchronize()?;
    let content = peer.store_content_marks(&store_id)?;
    for tip in &latest_cut {
        assert!(content.get(&tip.device).copied().unwrap_or(0) >= tip.seq);
    }
    assert!(
        !store
            .gets
            .lock()
            .map_err(|_| "probe lock")?
            .iter()
            .any(|name| store.hidden.contains(name))
    );
    peer.add_content_source(source.cached_ciphertext_source()?)?;
    assert_eq!(peer.read_file("native/000")?, b"native store body");
    assert_eq!(
        peer.read_file("signed-suffix")?,
        b"after the native store checkpoint"
    );
    peer.fsck(true)?;
    peer.close()?;
    let peer = Vault::open(&path, "pw")?;
    assert_eq!(
        peer.vault_policy()?.key_epoch_rotation_ms,
        91 * cipherfs::core::DAY_MS
    );
    assert_eq!(peer.members()?, source.members()?);
    assert_eq!(peer.read_file("native/000")?, b"native store body");
    assert_eq!(
        peer.read_file("signed-suffix")?,
        b"after the native store checkpoint"
    );
    peer.fsck(true)?;
    let missing_pending = PendingDevice::new("missing checkpoint data fallback")?;
    let missing_enrollment = source.enroll_device(&missing_pending.request()?)?;
    let fallback = missing_pending.complete(
        root.path().join("fallback"),
        "pw",
        &missing_enrollment,
        Default::default(),
    )?;
    // Older checkpoints retain their own shards. Withhold a required object
    // of the candidate that this fallback is meant to reject.
    assert!(latest_data_names.contains(&missing_name));
    let missing_store = Store {
        inner: DirectoryObjectStore::open(
            root.path().join("objects"),
            ObjectStoreLimits::default(),
        )?,
        hidden: HashSet::new(),
        withheld: Mutex::new(HashSet::from([missing_name])),
        gets: Mutex::new(Vec::new()),
    };
    let missing_store_id = checkpoint_engine(&fallback, &missing_store).store_id()?;
    for _ in 0..16 {
        checkpoint_engine(&fallback, &missing_store).synchronize()?;
        if fallback.checkpoint_candidate_is_unusable(missing_store_id, latest_manifest.name())? {
            break;
        }
    }
    assert!(fallback.checkpoint_candidate_is_unusable(missing_store_id, latest_manifest.name())?);
    assert!(
        fallback
            .store_checkpoint_bootstrap(missing_store_id)?
            .is_none()
    );
    for _ in 0..64 {
        checkpoint_engine(&fallback, &missing_store).synchronize()?;
        if fallback.exists("native/000")? {
            break;
        }
    }
    assert!(fallback.exists("native/000")?);

    Ok(())
}

#[test]
fn ordinary_checkpoint_without_catalogue_replays_complete_logs() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = std::env::var_os("CIPHERFS_LOG_FALLBACK")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temp.path().join("fixture"));
    std::fs::create_dir(&root)?;
    std::fs::create_dir(root.join("store"))?;
    let store = DirectoryObjectStore::open(root.join("store"), Default::default())?;
    let (source, recovery) = Vault::create_with_recovery_key(root.join("source"), "pw")?;
    let pending = PendingDevice::new("log reader")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let peer = pending.complete(root.join("peer"), "pw", &enrollment, Default::default())?;
    for index in 0..32 {
        source.write_file(&format!("before/{index:03}"), b"covered by checkpoint")?;
    }
    source.flush_pending_records()?;
    let engine = checkpoint_engine(&source, &store);
    engine.synchronize()?;
    let publication = source.reserve_checkpoint_publication()?;
    let mut build = source.start_checkpoint_input_build(publication, Default::default())?;
    while !build.step()?.complete {}
    while build
        .build_shards_step(Default::default(), Default::default())?
        .root
        .is_none()
    {}
    let manifest = build.prepare_manifest(Default::default())?;
    drop(build);
    while !engine
        .publish_checkpoint_step(publication)?
        .progress
        .complete
    {}
    let claim = source
        .inspect_checkpoint_manifest_claim(manifest.name(), manifest.bytes(), Default::default())?
        .ok_or("checkpoint unavailable")?;
    source.write_file("after", b"signed suffix")?;
    source.flush_pending_records()?;
    engine.synchronize()?;
    let missing = claim.manifest.catalog_root.name();
    assert!(matches!(store.get(&missing)?, Fetch::Found(_)));
    store.delete(&missing)?;
    assert!(matches!(store.get(&missing)?, Fetch::NotArrived));
    assert!(matches!(store.get(&manifest.name())?, Fetch::Found(_)));
    let reader = checkpoint_engine(&peer, &store);
    for _ in 0..64 {
        reader.synchronize()?;
        if peer.exists("after")? {
            break;
        }
    }
    assert!(peer.finality_head()?.is_none());
    assert!(peer.checkpoint_candidate_is_unusable(reader.store_id()?, manifest.name())?);
    cipherfs::sync::register_store_content_source(&peer, std::sync::Arc::new(store))?;
    for index in 0..32 {
        assert_eq!(
            peer.read_file(&format!("before/{index:03}"))?,
            b"covered by checkpoint"
        );
    }
    assert_eq!(peer.read_file("after")?, b"signed suffix");
    let info = source.init_info()?;
    std::fs::write(
        root.join("recovery-key.txt"),
        recovery.to_text().expose_secret(),
    )?;
    std::fs::write(
        root.join("init-info.json"),
        serde_json::to_vec(&serde_json::json!({
            "format": "cipherfs-init-info", "version": 1,
            "trust_anchor": info.trust_anchor, "stores": info.stores,
        }))?,
    )?;
    Ok(())
}
