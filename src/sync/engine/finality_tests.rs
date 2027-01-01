//! Ordinary directory synchronization drives finality without manual votes.
use super::*;
use crate::sync::{ObjectPage, ObjectStoreLimits};
use cipherfs::core::vault::{Clock, PendingDevice};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Check the names an accepted plan lists: exactly the dead packs, plus the
/// checkpoint objects of the anchor before its base that the base no longer
/// retains. Grace starts at the anchor that confirms a retirement and its
/// successor selects, so the plan of the dead packs is made against that
/// successor and also reclaims what the confirming anchor alone kept.
pub(super) fn assert_plan_lists_dead_packs_and_superseded(
    vault: &Vault,
    accepted_at: &cipherfs::core::index::finality::AnchorCandidate,
    plan: &cipherfs::core::vault::AnchorPlan,
    dead_names: &std::collections::BTreeSet<String>,
    dead_bytes: u64,
) -> Result<Vec<cipherfs::core::ObjectName>, Box<dyn std::error::Error>> {
    let anchors = vault.finality_anchors()?;
    let by_hash = |hash: [u8; 32]| {
        anchors
            .iter()
            .find(|anchor| anchor.hash().is_ok_and(|own| own == hash))
    };
    let base = by_hash(accepted_at.previous_anchor).ok_or("the plan's base anchor is missing")?;
    let confirming = by_hash(base.previous_anchor).ok_or("the base anchor has no predecessor")?;
    let (packs, superseded): (Vec<_>, Vec<_>) = vault
        .reclamation_plan_names(&plan.plan)?
        .into_iter()
        .partition(|name| name.pack_id().is_some());
    assert_eq!(packs.len(), dead_names.len());
    assert_eq!(
        packs
            .iter()
            .map(ToString::to_string)
            .collect::<std::collections::BTreeSet<_>>(),
        *dead_names
    );
    assert!(superseded.contains(&confirming.checkpoint));
    let mut kept = vault.finality_retention_page_names(&base.canonical_bytes()?)?;
    kept.push(base.checkpoint);
    for name in &superseded {
        assert!(
            !kept.contains(name),
            "the plan deletes {name} its base keeps"
        );
    }
    assert_eq!(plan.delete_count, (packs.len() + superseded.len()) as u64);
    let superseded_bytes = superseded
        .iter()
        .map(|name| name.expected_content().map(|(_, length)| length))
        .sum::<Option<u64>>()
        .ok_or("a superseded object has no exact length")?;
    assert_eq!(plan.delete_bytes, dead_bytes + superseded_bytes);
    Ok(superseded)
}

pub(super) fn dead_pack_bytes<'a>(
    packs: impl Iterator<Item = &'a cipherfs::core::ObjectName>,
) -> Result<u64, Box<dyn std::error::Error>> {
    Ok(packs
        .map(|pack| pack.pack_id().map(|id| id.length_bytes()))
        .sum::<Option<u64>>()
        .ok_or("a locator names an object that is not a pack")?)
}

/// NTFS releases a sparse range only in whole 64 KiB units, so the units at
/// either end of a punched body stay allocated while their neighbours remain.
const SPARSE_EDGE_BYTES: u64 = if cfg!(windows) { 2 * 64 * 1024 } else { 0 };

#[test]
fn directory_sync_proposes_after_checkpoint_log_threshold() -> Result<(), Box<dyn std::error::Error>>
{
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store =
        crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    configure_test_store(&vault, &store, false)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    vault.set_clock(clock.clone())?;
    vault.write_file("document", b"threshold")?;
    vault.flush_pending_records()?;
    clock.0.fetch_add(59 * 60 * 1000, Ordering::SeqCst);
    assert!(!vault.finality_proposal_due_with_profile(1, true)?);
    clock.0.fetch_add(2 * 60 * 1000, Ordering::SeqCst);
    assert!(!vault.finality_membership_proposal_due()?);
    assert!(!vault.finality_proposal_due(1)?);
    assert!(vault.finality_proposal_due_with_profile(1, true)?);
    let options = crate::sync::StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        finality_application_profile_enabled: true,
        ..Default::default()
    };
    let engine = VaultSyncEngine::new(&vault, &store).with_maintenance_options(options);
    for round in 0..128 {
        engine
            .synchronize()
            .map_err(|error| format!("proposing threshold anchor in round {round}: {error:?}"))?;
        if let Some(head) = vault.finality_head()? {
            clock.0.fetch_add(25 * 60 * 60 * 1000, Ordering::SeqCst);
            for round in 0..8 {
                engine.synchronize().map_err(|error| {
                    format!("sync after admitting the threshold anchor in round {round}: {error:?}")
                })?;
            }
            assert_eq!(vault.finality_head()?, Some(head));
            return Ok(());
        }
    }
    Err("log threshold did not produce an anchor".into())
}

#[test]
fn directory_sync_automatically_admits_anchor() -> Result<(), Box<dyn std::error::Error>> {
    directory_anchor_fixture(false)
}

#[test]
fn directory_anchor_duplicate_sources() -> Result<(), Box<dyn std::error::Error>> {
    directory_anchor_fixture(true)
}

fn directory_anchor_fixture(duplicates: bool) -> Result<(), Box<dyn std::error::Error>> {
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);
    let root = tempfile::tempdir()?;
    let (a, recovery) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    let pending = PendingDevice::new("dormant signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let c = pending.complete(root.path().join("c"), "pw", &enrollment, Default::default())?;
    c.set_clock(clock.clone())?;
    a.set_vault_policy(cipherfs::core::VaultPolicy {
        offline_member_max_ms: crate::core::DAY_MS,
        ..a.vault_policy()?
    })?;
    let excluded = PendingDevice::new("excluded member")?;
    let request = excluded.request()?;
    a.enroll_device(&request)?;
    a.revoke_device(request.device)?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: 60 * 60 * 1000,
        local_drop_margin_ms: 60 * 60 * 1000,
        store_gc_delay_ms: 60 * 60 * 1000,
        ..Default::default()
    })?;
    a.write_file("document", b"retired original")?;
    let retired = a.current_path_version("document")?;
    if duplicates {
        a.write_file("document", b"protected parent")?;
    }
    a.write_file("document", b"current anchor fixture")?;
    let original = if duplicates {
        a.write_file("repeated", b"restorable")?;
        let original = a.head("repeated")?.version;
        a.write_file("repeated", b"intermediate")?;
        a.write_file("fork", b"before concurrent writes")?;
        Some(original)
    } else {
        None
    };
    let variable = if duplicates {
        "CIPHERFS_DUPLICATE_ANCHOR_FIXTURE_PATH"
    } else {
        "CIPHERFS_ANCHOR_STORE_FIXTURE_PATH"
    };
    let fixture = std::env::var_os(variable)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| root.path().join("fixture"));
    assert!(
        !fixture.exists(),
        "fixture writer requires an absent staging directory"
    );
    std::fs::create_dir_all(fixture.join("store"))?;
    let directory =
        crate::sync::DirectoryObjectStore::open(fixture.join("store"), Default::default())?;
    let store = Arc::new(if duplicates {
        directory.with_index_container_target_bytes(65_536)?
    } else {
        directory
    });
    crate::sync::register_store_content_source(&a, store.clone())?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    crate::sync::register_store_content_source(&c, store.clone())?;
    super::configure_test_store(&a, store.as_ref(), false)?;
    let first = VaultSyncEngine::new(&a, store.as_ref());
    super::configure_test_store(&b, store.as_ref(), false)?;
    let second = VaultSyncEngine::new(&b, store.as_ref());
    super::configure_test_store(&c, store.as_ref(), false)?;
    let third = VaultSyncEngine::new(&c, store.as_ref());
    if let Some(original) = original {
        for _ in 0..4 {
            first.synchronize()?;
            second.synchronize()?;
            third.synchronize()?;
        }
        assert_eq!(a.head("repeated")?.version, b.head("repeated")?.version);
        assert_eq!(a.head("fork")?.version, b.head("fork")?.version);
        clock.0.store(now + 100, Ordering::SeqCst);
        let restored = a.restore_version(&original)?;
        clock.0.store(now + 300, Ordering::SeqCst);
        assert_eq!(restored, b.restore_version(&original)?);
        b.flush_pending_records()?;
        clock.0.store(now + 500, Ordering::SeqCst);
        a.flush_pending_records()?;
        a.write_file("fork", b"left")?;
        clock.0.store(now + 700, Ordering::SeqCst);
        b.write_file("fork", b"right")?;
        assert_ne!(a.head("fork")?.version, b.head("fork")?.version);
        // Seal the covered log container before cutting the anchor.
        for i in 0..512 {
            a.write_file(&format!("padding-{i}"), &i32::to_be_bytes(i))?;
        }
        a.flush_pending_records()?;
    }
    let mut retirement = None;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        third.synchronize()?;
        match a.purge_version(&retired) {
            Ok(id) => {
                retirement = id;
                break;
            }
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let retirement = retirement.ok_or("fixture retirement missing")?;
    for _ in 0..4 {
        first.synchronize()?;
        second.synchronize()?;
        third.synchronize()?;
    }
    clock.0.fetch_add(25 * 60 * 60 * 1000, Ordering::SeqCst);
    for _ in 0..128 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(4 * 60 * 60 * 1000, Ordering::SeqCst);
        if let (Some(left), Some(right)) = (a.finality_head()?, b.finality_head()?) {
            if left != right || left.compacted_versions.is_empty() {
                continue;
            }
            if a.retirement_finalization_targets(&retirement)?.is_none() {
                continue;
            }
            assert_eq!(
                a.retirement_finalization_targets(&retirement)?,
                Some(vec![retired])
            );
            assert_eq!(
                b.retirement_finalization_targets(&retirement)?,
                Some(vec![retired])
            );
            first.synchronize()?;
            second.synchronize()?;
            let closed_on_owner = a
                .closed_member_position(c.device_id()?)?
                .ok_or("owner closure missing")?;
            c.write_file("late", b"written while dormant")
                .expect("The absent writer can stage a late write");
            c.flush_pending_records()?;
            // Simulate the offline writer uploading its segment to the store
            // before pulling the anchor that closed its chain.
            let abandoned_seq = closed_on_owner.seq + 1;
            let abandoned_device = c.device_id()?;
            let (_, abandoned_wire) = c
                .export_segments_since(&[])?
                .into_iter()
                .find(|(name, _)| {
                    matches!(
                        name,
                        ObjectName::Segment { device, seq, .. }
                            if *device == abandoned_device && *seq == abandoned_seq
                    )
                })
                .ok_or("offline writer did not seal the abandoned segment")?;
            let abandoned_container = cipherfs::core::index::container::encode(&[&abandoned_wire])?;
            let abandoned_name = ObjectName::segment_container(
                abandoned_device,
                abandoned_seq,
                abandoned_seq,
                &abandoned_container,
            )?;
            store.put(&abandoned_name, &mut abandoned_container.as_slice())?;
            for _ in 0..4 {
                let _ = third.synchronize();
                first
                    .synchronize()
                    .expect("Owner observes the dormant writer");
                second
                    .synchronize()
                    .expect("Peer observes the dormant writer");
            }
            let closed = c
                .closed_member_position(c.device_id()?)?
                .ok_or("fixture closure missing")?;
            let active = c
                .publish_member_active()
                .expect("Publish the dormant writer's return");
            assert_eq!(active.seq, closed.seq + 1);
            for _ in 0..24 {
                third.synchronize().expect("Returned writer synchronizes");
                first
                    .synchronize()
                    .expect("Owner receives the returned writer");
                second
                    .synchronize()
                    .expect("Peer receives the returned writer");
                clock.0.fetch_add(60 * 1000, Ordering::SeqCst);
            }
            assert_eq!(a.read_file("late")?, b"written while dormant");
            if duplicates {
                super::reclaim_tests::copy_tree(
                    &fixture.join("store"),
                    &fixture.join("before-gc"),
                )?;
                let mut report = crate::sync::gc::StoreGcReport::default();
                assert!(crate::sync::gc::collect_covered_log_containers(
                    &a,
                    store.as_ref(),
                    store.as_ref(),
                    first.store_id()?,
                    Default::default(),
                    &mut std::collections::BTreeMap::new(),
                    &mut report,
                )?);
                assert!(report.deleted_segments > 0);
            }
            std::fs::write(
                fixture.join("recovery-key.txt"),
                recovery.to_text().expose_secret(),
            )?;
            let info = a.init_info()?;
            std::fs::write(
                fixture.join("init-info.json"),
                serde_json::to_vec(&serde_json::json!({
                    "format": "cipherfs-init-info", "version": 1,
                    "trust_anchor": info.trust_anchor, "stores": info.stores,
                }))?,
            )?;
            return Ok(());
        }
    }
    let publication = a.latest_checkpoint_publication()?;
    let manifest = publication.and_then(|value| a.prepared_checkpoint_manifest(value).ok());
    let progress = manifest
        .as_ref()
        .map(|value| a.checkpoint_import_progress(value.name()));
    Err(format!("automatic directory synchronization did not admit an anchor: due={:?} publication={publication:?} import={progress:?} a_candidates={:?} b_candidates={:?} a_head={:?} b_head={:?}",
        a.finality_membership_proposal_due(), a.finality_candidates(), b.finality_candidates(), a.finality_head(), b.finality_head()).into())
}

/// Disk space allocated to each file below `directory`.
fn allocated_file_bytes(
    directory: &std::path::Path,
) -> std::io::Result<std::collections::BTreeMap<std::path::PathBuf, u64>> {
    let mut files = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            files.extend(allocated_file_bytes(&path)?);
        } else {
            let allocated = crate::core::storage::allocated_bytes(&path)?;
            files.insert(path, allocated);
        }
    }
    Ok(files)
}

/// Which signers publish checkpoints and propose anchors.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Proposers {
    Both,
    Owner,
    Peer,
}

/// Acceptance test for slice S1 of the reclamation work order. Do not weaken
/// its assertions; remove the `ignore` attribute once it passes.
#[test]
fn directory_sync_finalizes_retirement_and_releases_body() -> Result<(), Box<dyn std::error::Error>>
{
    retirement_releases_body(Proposers::Both)
}

/// The peer casts the last vote, so the owner admits the anchor while pulling
/// and its own synchronization releases the body.
#[test]
fn directory_sync_releases_body_when_the_peer_admits_first()
-> Result<(), Box<dyn std::error::Error>> {
    retirement_releases_body(Proposers::Owner)
}

/// The owner casts the last vote and admits the anchor at the end of a round.
#[test]
fn directory_sync_releases_body_when_the_owner_admits_first()
-> Result<(), Box<dyn std::error::Error>> {
    retirement_releases_body(Proposers::Peer)
}

fn retirement_releases_body(proposers: Proposers) -> Result<(), Box<dyn std::error::Error>> {
    const HOUR_MS: u64 = 60 * 60 * 1000;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: HOUR_MS,
        ..Default::default()
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    // Incompressible, so the reclaimed allocation is at least the body size.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let old_body = (0..256 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .collect::<Vec<_>>();
    a.write_file("document", &old_body)?;
    let old = a.current_path_version("document")?;
    let old_units = a.content_units("document")?;
    assert!(!old_units.is_empty());
    let held_units = || -> cipherfs::core::Result<usize> {
        let mut held = 0;
        for unit in &old_units {
            held += usize::from(a.get_cached_ciphertext(unit)?.is_some());
        }
        Ok(held)
    };
    a.write_file("document", b"current")?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&b, store.clone())?;
    super::configure_test_store(&a, store.as_ref(), false)?;
    let options = |proposes| crate::sync::StoreMaintenanceOptions {
        checkpoint_publication_enabled: proposes,
        ..Default::default()
    };
    let first = VaultSyncEngine::new(&a, store.as_ref())
        .with_maintenance_options(options(proposers != Proposers::Peer));
    super::configure_test_store(&b, store.as_ref(), false)?;
    let second = VaultSyncEngine::new(&b, store.as_ref())
        .with_maintenance_options(options(proposers != Proposers::Owner));
    let mut retirement = None;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        match a.purge_version(&old) {
            Ok(id) => {
                retirement = id;
                break;
            }
            // Both versions must be published before the older one can retire.
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let retirement = retirement.ok_or("purge did not publish a retirement")?;

    // Grace and every delay have passed, but no anchor finalizes the retirement.
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);
    for _ in 0..2 {
        first.synchronize()?;
        assert_eq!(a.maintain_retirements()?.reclaimed_bytes, 0);
        assert!(a.finality_head()?.is_none());
        assert_eq!(held_units()?, old_units.len());
    }

    // The second signer votes through ordinary synchronization.
    // Synchronization runs retirement maintenance too, and which call releases
    // the body depends on who admits the anchor first. Measure the storage,
    // not the report of one call.
    let storage = root.path().join("a").join("storage");
    let allocated_before = allocated_file_bytes(&storage)?;
    let mut owner_selected_first = None;
    for _ in 0..128 {
        first.synchronize()?;
        let on_owner = a.retirement_finalization_targets(&retirement)?.is_some();
        second.synchronize()?;
        let on_peer = b.retirement_finalization_targets(&retirement)?.is_some();
        if on_owner || on_peer {
            owner_selected_first.get_or_insert(on_owner);
        }
        clock.0.fetch_add(4 * HOUR_MS, Ordering::SeqCst);
        a.maintain_retirements()?;
        b.maintain_retirements()?;
        let (Some(left), Some(right)) = (a.finality_head()?, b.finality_head()?) else {
            continue;
        };
        if left != right || held_units()? != 0 {
            continue;
        }
        // The anchor commits to inline retained-state page lists.
        let retention_pages = a.finality_retention_page_names(&left.canonical_bytes()?)?;
        assert!(!retention_pages.is_empty());
        for page in &retention_pages {
            assert!(page.to_string().starts_with("k/"));
            assert!(store.get(page).is_ok());
        }
        let Fetch::Found(manifest_bytes) = store.get(&left.checkpoint)? else {
            return Err("missing anchored checkpoint manifest".into());
        };
        let manifest = b
            .inspect_checkpoint_manifest_claim(
                left.checkpoint,
                &manifest_bytes,
                Default::default(),
            )?
            .ok_or("unreadable archived checkpoint manifest")?;
        let permissions = b.checkpoint_archived_permission_originals(
            &manifest.manifest,
            Default::default(),
            &mut |name| match store
                .get(name)
                .map_err(|error| cipherfs::core::Error::Other(error.to_string()))?
            {
                Fetch::Found(bytes) => Ok(Some(bytes)),
                Fetch::NotArrived => Ok(None),
            },
        )?;
        assert!(!permissions.is_empty(), "the checkpoint must carry genesis");
        for vault in [&a, &b] {
            assert_eq!(
                vault.retirement_finalization_targets(&retirement)?,
                Some(vec![old])
            );
            assert!(vault.restore_version(&old).is_err());
            assert_eq!(vault.read_file("document")?, b"current");
        }
        match proposers {
            Proposers::Both => {}
            Proposers::Owner => assert_eq!(owner_selected_first, Some(false)),
            Proposers::Peer => assert_eq!(owner_selected_first, Some(true)),
        }
        // Later publications add files; count only what the earlier ones lost.
        let allocated_after = allocated_file_bytes(&storage)?;
        let reclaimed_bytes = allocated_before
            .iter()
            .map(|(path, before)| {
                before.saturating_sub(allocated_after.get(path).copied().unwrap_or(0))
            })
            .sum::<u64>();
        assert!(
            reclaimed_bytes + SPARSE_EDGE_BYTES >= old_body.len() as u64,
            "reclaimed {reclaimed_bytes} bytes of a {} byte body",
            old_body.len()
        );
        a.write_file("post-anchor", b"written against the admitted anchor")?;
        a.flush_pending_records()?;
        let author = a.device_id()?;
        let newest = a
            .local_frontier()?
            .into_iter()
            .find(|tip| tip.device == author)
            .ok_or("missing post-anchor source")?;
        assert_eq!(
            a.checkpoint_source_base(newest)?,
            cipherfs::core::index::SourceBase::Anchor(left.hash()?)
        );
        return Ok(());
    }
    Err(format!(
        "retirement was not finalized and released: a_head={:?} b_head={:?} held_units={}",
        a.finality_head()?,
        b.finality_head()?,
        held_units()?
    )
    .into())
}

#[test]
fn directory_sync_proposes_retained_state_object() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store =
        crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    configure_test_store(&vault, &store, false)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    vault.set_clock(clock.clone())?;
    vault.write_file("document", b"candidate root")?;
    vault.flush_pending_records()?;
    clock.0.fetch_add(2 * 60 * 60 * 1000, Ordering::SeqCst);
    let options = crate::sync::StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        finality_application_profile_enabled: true,
        ..Default::default()
    };
    let engine = VaultSyncEngine::new(&vault, &store).with_maintenance_options(options);
    for round in 0..128 {
        engine.synchronize().map_err(|error| {
            format!("synchronizing retained-state proposal in round {round}: {error:?}")
        })?;
        let candidate = vault
            .finality_candidates()
            .map_err(|error| {
                format!("reading retained-state candidates in round {round}: {error:?}")
            })?
            .into_iter()
            .next()
            .or(vault.finality_head().map_err(|error| {
                format!("reading retained-state anchor in round {round}: {error:?}")
            })?);
        if let Some(candidate) = candidate {
            let pages = vault
                .finality_retention_page_names(&candidate.canonical_bytes()?)
                .map_err(|error| {
                    format!("reading retained-state pages in round {round}: {error:?}")
                })?;
            assert!(!pages.is_empty(), "missing retained-state pages");
            for name in pages {
                let bytes = vault
                    .finality_retention_page(name)
                    .map_err(|error| {
                        format!("reading retained-state page in round {round}: {error:?}")
                    })?
                    .ok_or("missing retained-state page")?;
                assert!(name.matches_payload(&bytes));
                match store.get(&name)? {
                    Fetch::Found(stored) => assert_eq!(stored, bytes),
                    Fetch::NotArrived => return Err("retained-state page not uploaded".into()),
                }
            }
            return Ok(());
        }
    }
    Err("no candidate proposed".into())
}

#[test]
fn directory_sync_vote_waits_for_retained_state() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    let pending = PendingDevice::new("second")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    let store_path = root.path().join("store");
    std::fs::create_dir_all(&store_path)?;
    let store = crate::sync::DirectoryObjectStore::open(&store_path, Default::default())?;
    configure_test_store(&a, &store, false)?;
    configure_test_store(&b, &store, false)?;
    #[cfg(feature = "work-metrics")]
    let store = crate::sync::work_metrics::StoreObserver::<0>::new(Arc::new(store));
    a.write_file("document", b"retained state")?;
    a.flush_pending_records()?;
    clock.0.fetch_add(2 * 60 * 60 * 1000, Ordering::SeqCst);
    let options = crate::sync::StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        finality_application_profile_enabled: true,
        ..Default::default()
    };
    let first = VaultSyncEngine::new(&a, &store).with_maintenance_options(options);
    let second = VaultSyncEngine::new(&b, &store).with_maintenance_options(options);
    let mut candidate = None;
    for round in 0..128 {
        first.synchronize().map_err(|error| {
            format!("building retained-state candidate in round {round}: {error:?}")
        })?;
        if let Some(value) = a.finality_candidates()?.first() {
            candidate = Some(value.clone());
            break;
        }
    }
    let candidate = candidate.ok_or("no candidate")?;
    first
        .synchronize()
        .map_err(|error| format!("publishing the retained-state candidate: {error:?}"))?;
    #[cfg(feature = "work-metrics")]
    {
        store.reset_counters();
        for _ in 0..3 {
            VaultSyncEngine::new(&a, &store)
                .with_maintenance_options(options)
                .synchronize()?;
        }
        assert_eq!(store.counters().put_count, 0);
    }
    let retained_page = candidate
        .head_bitmap_pages
        .top
        .or(candidate
            .compacted_versions
            .first()
            .and_then(|g| g.pages.top))
        .or(candidate.retired_bitmap_pages.top)
        .or(candidate.released_bitmap_pages.top)
        .ok_or("no retained-state page")?;
    let bytes = match store.get(&retained_page)? {
        Fetch::Found(bytes) => bytes,
        Fetch::NotArrived => return Err("no root".into()),
    };
    std::fs::remove_file(store_path.join(retained_page.to_string()))?;
    let mut malformed = bytes.clone();
    *malformed.last_mut().ok_or("empty retained-state object")? ^= 1;
    assert!(
        b.cache_finality_retention_page(retained_page, &malformed)
            .is_err()
    );
    for round in 0..12 {
        second
            .synchronize()
            .map_err(|error| format!("sync without retained state in round {round}: {error:?}"))?;
    }
    assert!(b.finality_vote(candidate.previous_anchor)?.is_none());
    store.put(&retained_page, &mut bytes.as_slice())?;
    for round in 0..128 {
        second.synchronize().map_err(|error| {
            format!("sync after restoring retained state in round {round}: {error:?}")
        })?;
        if b.finality_vote(candidate.previous_anchor)?.is_some() {
            return Ok(());
        }
    }
    Err("second device did not vote after retained-state arrived".into())
}

#[test]
fn directory_sync_release_requires_selection_and_local_deadline()
-> Result<(), Box<dyn std::error::Error>> {
    const HOUR: u64 = 60 * 60 * 1000;
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    vault.set_clock(clock.clone())?;
    vault.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR,
        local_drop_margin_ms: 4 * HOUR,
        store_gc_delay_ms: HOUR,
        ..Default::default()
    })?;
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let body = (0..256 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .collect::<Vec<_>>();
    vault.write_file("document", &body)?;
    let selected = vault.current_path_version("document")?;
    vault.write_file("document", b"unselected history")?;
    let unselected = vault.current_path_version("document")?;
    vault.write_file("document", b"current")?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store =
        crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    super::configure_test_store(&vault, &store, false)?;
    let engine = VaultSyncEngine::new(&vault, &store);
    let mut retirement = None;
    for _ in 0..32 {
        engine.synchronize()?;
        match vault.purge_version(&selected) {
            Ok(id) => {
                retirement = id;
                break;
            }
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let retirement = retirement.ok_or("purge did not produce retirement")?;
    clock.0.fetch_add(25 * HOUR, Ordering::SeqCst);
    assert_eq!(vault.maintain_retirements()?.reclaimed_bytes, 0);
    for _ in 0..128 {
        engine.synchronize()?;
        if vault.finality_head()?.is_some() {
            break;
        }
    }
    // Grace starts at the first anchor that confirms the retirement, so that
    // anchor selects nothing and nothing is released; its successor selects.
    let confirming = vault.finality_head()?.ok_or("missing confirming anchor")?;
    assert_eq!(vault.retirement_finalization_targets(&retirement)?, None);
    assert_eq!(vault.maintain_retirements()?.reclaimed_bytes, 0);
    clock.0.fetch_add(24 * HOUR, Ordering::SeqCst);
    for _ in 0..128 {
        engine.synchronize()?;
        if vault.finality_head()?.as_ref() != Some(&confirming) {
            break;
        }
    }
    let head = vault.finality_head()?.ok_or("missing finalized anchor")?;
    assert_eq!(head.previous_anchor, confirming.hash()?);
    let pages = vault.finality_retention_page_names(&head.canonical_bytes()?)?;
    // The compacted set is one generation: a branch over its generation
    // leaf and one data page that holds the compacted history of the file.
    // The three anchor bitmaps (head, retired, released) need one page each.
    assert_eq!(
        pages.len(),
        4,
        "a compacted generation of one data leaf, plus three anchor bitmaps"
    );
    for page in pages {
        let bytes = vault
            .finality_retention_page(page)?
            .ok_or("missing local page")?;
        match store.get(&page)? {
            Fetch::Found(stored) => assert_eq!(stored, bytes),
            Fetch::NotArrived => return Err("missing uploaded compacted page".into()),
        }
    }
    assert_eq!(
        vault.retirement_finalization_targets(&retirement)?,
        Some(vec![selected])
    );
    assert_eq!(vault.maintain_retirements()?.reclaimed_bytes, 0);
    clock.0.fetch_add(5 * HOUR, Ordering::SeqCst);
    let reclaimed = vault.maintain_retirements()?.reclaimed_bytes;
    assert!(reclaimed > 0);
    let mut body = Vec::new();
    vault.read_version_to_writer(&unselected, &mut body)?;
    assert_eq!(body, b"unselected history");
    assert_eq!(vault.read_file("document")?, b"current");
    Ok(())
}

/// Acceptance test for slice S2 of the reclamation work order. Do not weaken
/// its assertions; remove the `ignore` attribute once it passes.
#[test]
fn directory_sync_dormant_member_stops_blocking_anchors() -> Result<(), Box<dyn std::error::Error>>
{
    const HOUR_MS: u64 = 60 * 60 * 1000;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: HOUR_MS,
        ..Default::default()
    })?;
    a.set_vault_policy(cipherfs::core::VaultPolicy {
        offline_member_max_ms: 2 * crate::core::DAY_MS,
        ..a.vault_policy()?
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    let pending = PendingDevice::new("absent signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let c = pending.complete(root.path().join("c"), "pw", &enrollment, Default::default())?;
    c.set_clock(clock.clone())?;
    let absent = c.device_id()?;
    // Incompressible, so the reclaimed allocation is at least the body size.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let old_body = (0..256 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .collect::<Vec<_>>();
    a.write_file("document", &old_body)?;
    let old = a.current_path_version("document")?;
    let old_units = a.content_units("document")?;
    assert!(!old_units.is_empty());
    let held_units = || -> cipherfs::core::Result<usize> {
        let mut held = 0;
        for unit in &old_units {
            held += usize::from(a.get_cached_ciphertext(unit)?.is_some());
        }
        Ok(held)
    };
    a.write_file("document", b"current")?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&b, store.clone())?;
    crate::sync::register_store_content_source(&c, store.clone())?;
    super::configure_test_store(&a, store.as_ref(), false)?;
    let first = VaultSyncEngine::new(&a, store.as_ref());
    super::configure_test_store(&b, store.as_ref(), false)?;
    let second = VaultSyncEngine::new(&b, store.as_ref());
    super::configure_test_store(&c, store.as_ref(), false)?;
    let third = VaultSyncEngine::new(&c, store.as_ref());
    let mut retirement = None;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        third.synchronize()?;
        match a.purge_version(&old) {
            Ok(id) => {
                retirement = id;
                break;
            }
            // Both versions must be published before the older one can retire.
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let retirement = retirement.ok_or("purge did not publish a retirement")?;
    for _ in 0..4 {
        first.synchronize()?;
        second.synchronize()?;
        third.synchronize()?;
    }

    // The third device is absent from here on. Inside the limit it blocks
    // every anchor and nobody else may declare it dormant.
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);
    for _ in 0..4 {
        first.synchronize()?;
        second.synchronize()?;
        assert_eq!(a.maintain_retirements()?.reclaimed_bytes, 0);
        assert!(a.finality_head()?.is_none());
        assert!(b.finality_head()?.is_none());
        assert_eq!(held_units()?, old_units.len());
    }
    assert!(a.publish_member_dormant(absent).is_err());

    // Past the limit the default proposer declares it dormant by itself and
    // the remaining signers anchor without it.
    // Synchronization runs retirement maintenance too, so measure the storage,
    // not the report of one call.
    let storage = root.path().join("a").join("storage");
    let allocated_before = allocated_file_bytes(&storage)?;
    let mut anchored = false;
    for _ in 0..128 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(4 * HOUR_MS, Ordering::SeqCst);
        a.maintain_retirements()?;
        b.maintain_retirements()?;
        let (Some(left), Some(right)) = (a.finality_head()?, b.finality_head()?) else {
            continue;
        };
        if left != right || held_units()? != 0 {
            continue;
        }
        for vault in [&a, &b] {
            assert_eq!(
                vault.retirement_finalization_targets(&retirement)?,
                Some(vec![old])
            );
            assert_eq!(vault.read_file("document")?, b"current");
        }
        // Later publications add files; count only what the earlier ones lost.
        let allocated_after = allocated_file_bytes(&storage)?;
        let reclaimed_bytes = allocated_before
            .iter()
            .map(|(path, before)| {
                before.saturating_sub(allocated_after.get(path).copied().unwrap_or(0))
            })
            .sum::<u64>();
        assert!(
            reclaimed_bytes + SPARSE_EDGE_BYTES >= old_body.len() as u64,
            "reclaimed {reclaimed_bytes} bytes of a {} byte body",
            old_body.len()
        );
        anchored = true;
        break;
    }
    if !anchored {
        return Err(format!(
            "dormancy did not unblock the anchor: a_head={:?} b_head={:?} held_units={}",
            a.finality_head()?,
            b.finality_head()?,
            held_units()?
        )
        .into());
    }

    // The closed chain: what the dormant device signs above its last position
    // never enters the vault, whether or not its own round succeeds.
    c.write_file("late", b"written while dormant")?;
    for _ in 0..4 {
        let _ = third.synchronize();
        first.synchronize()?;
        second.synchronize()?;
    }
    for vault in [&a, &b] {
        assert!(vault.read_file("late").is_err());
        assert_eq!(vault.read_file("document")?, b"current");
    }
    Ok(())
}

#[test]
fn directory_sync_automatically_declares_overdue_signer() -> Result<(), Box<dyn std::error::Error>>
{
    let root = tempfile::tempdir()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64
        + 10_000;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    let a = Vault::create(root.path().join("a"), "pw")?;
    a.set_clock(clock.clone())?;
    a.set_vault_policy(cipherfs::core::VaultPolicy {
        offline_member_max_ms: crate::core::DAY_MS,
        ..a.vault_policy()?
    })?;
    let pending = PendingDevice::new("offline")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    b.write_file("position", b"present")?;
    b.flush_pending_records()?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store =
        crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    let options = crate::sync::StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    super::configure_test_store(&a, &store, false)?;
    let first = VaultSyncEngine::new(&a, &store).with_maintenance_options(options);
    super::configure_test_store(&b, &store, false)?;
    let second = VaultSyncEngine::new(&b, &store).with_maintenance_options(options);
    for _ in 0..4 {
        second.synchronize()?;
        first.synchronize()?;
    }
    let device = b.device_id()?;
    assert!(
        a.local_frontier()?
            .iter()
            .any(|point| point.device == device)
    );
    clock.0.store(now + 86_400_000 - 1, Ordering::SeqCst);
    assert!(first.synchronize()?.dormant_declared_devices.is_empty());
    clock.0.fetch_add(1, Ordering::SeqCst);
    assert_eq!(first.synchronize()?.dormant_declared_devices, vec![device]);
    assert!(first.synchronize()?.dormant_declared_devices.is_empty());
    Ok(())
}

#[test]
fn directory_sync_automatic_dormancy_requires_management() -> Result<(), Box<dyn std::error::Error>>
{
    let root = tempfile::tempdir()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64
        + 10_000;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    let a = Vault::create(root.path().join("a"), "pw")?;
    a.set_clock(clock.clone())?;
    let recovery = a.set_up_recovery_key()?;
    a.set_vault_policy(cipherfs::core::VaultPolicy {
        offline_member_max_ms: crate::core::DAY_MS,
        ..a.vault_policy()?
    })?;
    let recovered = Vault::join_with_recovery_key(
        root.path().join("recovered"),
        "pw",
        "provisional",
        &a.init_info()?,
        &recovery,
        &a.recovery_join_objects(Default::default())?,
        Default::default(),
    )?;
    recovered.set_clock(clock.clone())?;
    assert!(
        recovered
            .set_vault_policy(recovered.vault_policy()?)
            .is_err()
    );
    recovered.write_file("position", b"present")?;
    recovered.flush_pending_records()?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store =
        crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    let options = crate::sync::StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    super::configure_test_store(&a, &store, false)?;
    let source = VaultSyncEngine::new(&a, &store).with_maintenance_options(options);
    super::configure_test_store(&recovered, &store, false)?;
    let engine = VaultSyncEngine::new(&recovered, &store).with_maintenance_options(options);
    for _ in 0..4 {
        source.synchronize()?;
        engine.synchronize()?;
    }
    clock.0.fetch_add(86_400_000, Ordering::SeqCst);
    assert!(recovered.finality_proposal_due(1)?);
    assert!(engine.synchronize()?.dormant_declared_devices.is_empty());
    Ok(())
}

/// Acceptance test for slice S3 of the reclamation work order. Do not weaken
/// its assertions; remove the `ignore` attribute once it passes.
#[test]
fn directory_sync_dormant_member_returns_and_signs_again() -> Result<(), Box<dyn std::error::Error>>
{
    const HOUR_MS: u64 = 60 * 60 * 1000;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: HOUR_MS,
        ..Default::default()
    })?;
    a.set_vault_policy(cipherfs::core::VaultPolicy {
        offline_member_max_ms: 2 * crate::core::DAY_MS,
        ..a.vault_policy()?
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    let pending = PendingDevice::new("returning signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let c = pending.complete(root.path().join("c"), "pw", &enrollment, Default::default())?;
    c.set_clock(clock.clone())?;
    let returning = c.device_id()?;
    a.write_file("document", b"retired original")?;
    let old = a.current_path_version("document")?;
    a.write_file("document", b"current")?;
    c.write_file("before", b"written before the absence")?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&a, store.clone())?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    crate::sync::register_store_content_source(&c, store.clone())?;
    super::configure_test_store(&a, store.as_ref(), false)?;
    let first = VaultSyncEngine::new(&a, store.as_ref());
    super::configure_test_store(&b, store.as_ref(), false)?;
    let second = VaultSyncEngine::new(&b, store.as_ref());
    super::configure_test_store(&c, store.as_ref(), false)?;
    let third = VaultSyncEngine::new(&c, store.as_ref());
    let mut retirement = None;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        third.synchronize()?;
        match a.purge_version(&old) {
            Ok(id) => {
                retirement = id;
                break;
            }
            // Both versions must be published before the older one can retire.
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let retirement = retirement.ok_or("purge did not publish a retirement")?;
    for _ in 0..4 {
        first.synchronize()?;
        second.synchronize()?;
        third.synchronize()?;
    }
    assert_eq!(a.read_file("before")?, b"written before the absence");

    // The third device goes away. Past the limit the others declare it
    // dormant and admit an anchor that closes its chain.
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);
    let mut dormancy = None;
    for _ in 0..128 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(4 * HOUR_MS, Ordering::SeqCst);
        let (Some(left), Some(right)) = (a.finality_head()?, b.finality_head()?) else {
            continue;
        };
        if left != right {
            continue;
        }
        if let Some(closed) = a.closed_member_position(returning)? {
            assert_eq!(b.closed_member_position(returning)?, Some(closed));
            dormancy = Some((left, closed));
            break;
        }
    }
    let (dormancy_anchor, closed) = dormancy.ok_or("dormancy did not close the absent chain")?;
    let previous = dormancy_anchor.hash()?;

    // While it is away, both sides write.
    c.write_file("offline", b"written while dormant")?;
    a.write_file("shared", b"written while away")?;
    for _ in 0..4 {
        first.synchronize()?;
        second.synchronize()?;
    }

    // Back online, the device verifies the chain to the head and finds itself
    // dormant; nothing it wrote meanwhile enters the vault yet.
    for _ in 0..4 {
        let _ = third.synchronize();
        first.synchronize()?;
        second.synchronize()?;
    }
    assert_eq!(c.finality_head()?, Some(dormancy_anchor.clone()));
    assert_eq!(c.closed_member_position(returning)?, Some(closed));
    for vault in [&a, &b] {
        assert!(vault.read_file("offline").is_err());
    }

    // Return: MemberActive at the next sequence after the closed position,
    // then the journal is replayed as new writes.
    let active = c.publish_member_active()?;
    assert_eq!(active.device, returning);
    assert_eq!(active.seq, closed.seq + 1);
    for _ in 0..16 {
        third.synchronize()?;
        first.synchronize()?;
        second.synchronize()?;
    }
    for vault in [&a, &b, &c] {
        assert_eq!(vault.read_file("offline")?, b"written while dormant");
        assert_eq!(vault.read_file("before")?, b"written before the absence");
        assert_eq!(vault.read_file("shared")?, b"written while away");
        assert_eq!(vault.read_file("document")?, b"current");
        assert_eq!(vault.finality_head()?, Some(dormancy_anchor.clone()));
    }
    // The dormancy anchor is the first to confirm the retirement. Grace
    // starts there, so the returning device agrees that nothing is selected
    // yet; the next anchor selects.
    for vault in [&a, &b, &c] {
        assert_eq!(vault.retirement_finalization_targets(&retirement)?, None);
    }

    // The returning device is a required signer of the next anchor: without
    // it the others cannot admit one.
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);
    for _ in 0..8 {
        first.synchronize()?;
        second.synchronize()?;
        for vault in [&a, &b] {
            assert_eq!(
                vault.finality_head()?.map(|head| head.hash()).transpose()?,
                Some(previous)
            );
        }
    }
    assert!(a.finality_blocking_devices()?.contains(&returning));

    // With it online the next anchor carries its vote and covers its return.
    for _ in 0..64 {
        third.synchronize()?;
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(60 * 1000, Ordering::SeqCst);
        let (Some(left), Some(right), Some(own)) =
            (a.finality_head()?, b.finality_head()?, c.finality_head()?)
        else {
            continue;
        };
        if left.hash()? == previous || left != right || left != own {
            continue;
        }
        assert_eq!(left.previous_anchor, previous);
        let position = left
            .frontier
            .iter()
            .find(|position| position.device == returning)
            .ok_or("the next anchor omits the returning device")?;
        assert!(position.seq >= active.seq);
        assert_eq!(
            c.finality_vote(previous)?.map(|vote| vote.candidate_hash),
            Some(left.hash()?)
        );
        for vault in [&a, &b, &c] {
            assert_eq!(
                vault.retirement_finalization_targets(&retirement)?,
                Some(vec![old])
            );
        }
        return Ok(());
    }
    Err(format!(
        "the next anchor was not admitted with the returning signer: a_head={:?} c_head={:?}",
        a.finality_head()?,
        c.finality_head()?
    )
    .into())
}

/// Acceptance test for slice S4 of the reclamation work order. Do not weaken
/// its assertions; remove the `ignore` attribute once it passes.
#[test]
fn directory_sync_anchor_accepts_plan_of_dead_packs() -> Result<(), Box<dyn std::error::Error>> {
    const HOUR_MS: u64 = 60 * 60 * 1000;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: HOUR_MS,
        ..Default::default()
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&a, store.clone())?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    // Only the first device has reclamation enabled for the store.
    super::configure_test_store(&a, store.as_ref(), true)?;
    let first = VaultSyncEngine::new(&a, store.as_ref()).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    super::configure_test_store(&b, store.as_ref(), false)?;
    let second = VaultSyncEngine::new(&b, store.as_ref());

    // The old body is uploaded before anything else is written, so the packs
    // published now hold nothing but its units. An open pack is closed once
    // it is an hour old.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let old_body = (0..256 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .collect::<Vec<_>>();
    a.write_file("document", &old_body)?;
    let old = a.current_path_version("document")?;
    let mut dead = Vec::new();
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let packs = a
            .known_pack_locators()?
            .into_iter()
            .map(|locator| locator.pack)
            .collect::<Vec<_>>();
        let mut uploaded = !packs.is_empty();
        for pack in &packs {
            uploaded &= matches!(store.get(pack)?, crate::sync::Fetch::Found(_));
        }
        if uploaded {
            dead = packs;
            break;
        }
    }
    assert!(!dead.is_empty(), "the old body was not uploaded");
    let dead_names = dead
        .iter()
        .map(ToString::to_string)
        .collect::<std::collections::BTreeSet<_>>();
    let dead_bytes = dead
        .iter()
        .map(|pack| pack.pack_id().map(|id| id.length_bytes()))
        .sum::<Option<u64>>()
        .ok_or("a locator names an object that is not a pack")?;

    a.write_file("document", b"current")?;
    let mut retirement = None;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        match a.purge_version(&old) {
            Ok(id) => {
                retirement = id;
                break;
            }
            // Both versions must be published before the older one can retire.
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let retirement = retirement.ok_or("purge did not publish a retirement")?;

    // One anchor finalizes the retirement. The planner then plans against
    // that anchor, and a later anchor gives the plan its verdict.
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);
    let mut earlier = None;
    for _ in 0..256 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(4 * HOUR_MS, Ordering::SeqCst);
        let (Some(left), Some(right)) = (a.finality_head()?, b.finality_head()?) else {
            continue;
        };
        if left != right {
            continue;
        }
        if left.plans.is_empty() {
            earlier = Some(left.hash()?);
            continue;
        }
        assert!(
            earlier.is_some(),
            "a plan needs an admitted anchor to refer to"
        );
        assert_eq!(left.plans.len(), 1);
        assert!(left.plans[0].accepted);
        let anchor = left.hash()?;
        let plan = left.plans[0].plan;
        for vault in [&a, &b] {
            assert_eq!(
                vault.retirement_finalization_targets(&retirement)?,
                Some(vec![old])
            );
            let rows = vault.reclamation_plans(&anchor)?;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].plan, plan);
            assert!(rows[0].accepted);
            let root_pages = rows[0].root_pages();
            assert!(!root_pages.is_empty());
            assert!(
                root_pages
                    .iter()
                    .all(|page| page.to_string().starts_with("k/"))
            );
            // Exactly the packs of the retired version, and of everything
            // else only what the anchor chain no longer retains.
            assert_plan_lists_dead_packs_and_superseded(
                vault,
                &left,
                &rows[0],
                &dead_names,
                dead_bytes,
            )?;
        }
        assert_eq!(a.reclamation_plans(&anchor)?, b.reclamation_plans(&anchor)?);
        // Nothing is deleted in this slice.
        for pack in &dead {
            assert!(matches!(store.get(pack)?, crate::sync::Fetch::Found(_)));
        }
        for vault in [&a, &b] {
            assert_eq!(vault.read_file("document")?, b"current");
        }
        return Ok(());
    }
    Err(format!(
        "no anchor listed a reclamation plan: a_height={:?} b_height={:?} finalized={:?}",
        a.finality_head()?.map(|head| head.height),
        b.finality_head()?.map(|head| head.height),
        a.retirement_finalization_targets(&retirement)?
    )
    .into())
}

/// The planner of a device with reclamation enabled: one plan against one
/// anchor, also across a restart, none from a device without it, and no pack
/// of an accepted plan planned again.
#[test]
fn directory_sync_plans_once_per_anchor_and_only_where_enabled()
-> Result<(), Box<dyn std::error::Error>> {
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);
    const HOUR_MS: u64 = 60 * 60 * 1000;
    let root = tempfile::tempdir()?;
    let (a, recovery) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: HOUR_MS,
        ..Default::default()
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    // The store stays behind for the independent reader when a path is given.
    let fixture = std::env::var_os("CIPHERFS_PLAN_STORE_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| root.path().join("fixture"));
    assert!(
        !fixture.exists(),
        "fixture writer requires an absent staging directory"
    );
    std::fs::create_dir_all(fixture.join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        fixture.join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&a, store.clone())?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    let enabled = crate::sync::StoreMaintenanceOptions {
        garbage_collection_enabled: true,
        ..Default::default()
    };
    super::configure_test_store(&a, store.as_ref(), true)?;
    let mut first = VaultSyncEngine::new(&a, store.as_ref()).with_maintenance_options(enabled);
    super::configure_test_store(&b, store.as_ref(), false)?;
    let second = VaultSyncEngine::new(&b, store.as_ref());

    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let old_body = (0..256 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .collect::<Vec<_>>();
    a.write_file("document", &old_body)?;
    let old = a.current_path_version("document")?;
    let mut uploaded = false;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let packs = a
            .known_pack_locators()?
            .into_iter()
            .map(|locator| locator.pack)
            .collect::<Vec<_>>();
        uploaded = !packs.is_empty()
            && packs
                .iter()
                .all(|pack| matches!(store.get(pack), Ok(crate::sync::Fetch::Found(_))));
        if uploaded {
            break;
        }
    }
    assert!(uploaded, "the old body was not uploaded");
    a.write_file("document", b"current")?;
    let mut retired = false;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        match a.purge_version(&old) {
            Ok(id) => {
                retired = id.is_some();
                break;
            }
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    assert!(retired, "purge did not publish a retirement");
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);

    let mut published = Vec::new();
    let mut heads = Vec::new();
    for _ in 0..256 {
        let report = first.synchronize()?;
        if let Some(plan) = report.gc.published_plan {
            published.push((a.finality_head()?.map(|head| head.height), plan));
            assert!(report.gc.planned_packs > 0 && report.gc.planned_bytes > 0);
            // A restart before the anchor lists the plan must not plan again.
            drop(first);
            a.close()?;
            let reopened = Vault::open_with_clock(root.path().join("a"), "pw", clock.clone())?;
            crate::sync::register_store_content_source(&reopened, store.clone())?;
            let engine =
                VaultSyncEngine::new(&reopened, store.as_ref()).with_maintenance_options(enabled);
            for _ in 0..4 {
                assert!(engine.synchronize()?.gc.published_plan.is_none());
            }
            let listing_anchor =
                finish_planner_checks(&clock, &reopened, &b, &store, &published, &engine)?;
            std::fs::write(fixture.join("listing-anchor-id.bin"), listing_anchor)?;
            let packs = reopened
                .reclamation_plan_names(&published[0].1)?
                .into_iter()
                .filter_map(|name| name.pack_id().map(|_| name.to_string()))
                .collect::<Vec<_>>();
            assert!(!packs.is_empty());
            std::fs::write(fixture.join("plan-packs.txt"), packs.join("\n"))?;
            let info = reopened.init_info()?;
            std::fs::write(
                fixture.join("recovery-key.txt"),
                recovery.to_text().expose_secret(),
            )?;
            std::fs::write(
                fixture.join("init-info.json"),
                serde_json::to_vec(&serde_json::json!({
                    "format": "cipherfs-init-info", "version": 1,
                    "trust_anchor": info.trust_anchor, "stores": info.stores}))?,
            )?;
            return Ok(());
        }
        let other = second.synchronize()?;
        assert!(other.gc.published_plan.is_none());
        clock.0.fetch_add(4 * HOUR_MS, Ordering::SeqCst);
        heads.push(a.finality_head()?.map(|head| head.height));
        super::configure_test_store(&a, store.as_ref(), true)?;
        first = VaultSyncEngine::new(&a, store.as_ref()).with_maintenance_options(enabled);
    }
    Err(format!("no plan was published: {published:?} {heads:?}").into())
}

fn finish_planner_checks(
    clock: &Arc<TestClock>,
    a: &Vault,
    b: &Vault,
    store: &Arc<crate::sync::DirectoryObjectStore>,
    published: &[(Option<u64>, [u8; 32])],
    first: &VaultSyncEngine<'_>,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    const HOUR_MS: u64 = 60 * 60 * 1000;
    assert_eq!(published.len(), 1);
    let second = VaultSyncEngine::new(b, store.as_ref());
    let first_height = published[0].0;
    // The plan is listed by the next anchor, and no plan follows for the same packs.
    for _ in 0..256 {
        let report = first.synchronize()?;
        if report.gc.published_plan.is_some() {
            assert_ne!(a.finality_head()?.map(|head| head.height), first_height);
            assert_eq!(report.gc.planned_packs, 0, "a pack was planned again");
        }
        let other = second.synchronize()?;
        assert!(other.gc.published_plan.is_none());
        clock.0.fetch_add(4 * HOUR_MS, Ordering::SeqCst);
        let (Some(left), Some(right)) = (a.finality_head()?, b.finality_head()?) else {
            continue;
        };
        if left != right || Some(left.height) == first_height {
            continue;
        }
        assert_eq!(left.plans.len(), 1);
        assert!(left.plans[0].accepted);
        assert_eq!(left.plans[0].plan, published[0].1);
        for _ in 0..8 {
            assert_eq!(first.synchronize()?.gc.planned_packs, 0);
            second.synchronize()?;
            clock.0.fetch_add(4 * HOUR_MS, Ordering::SeqCst);
        }
        return Ok(left.hash()?);
    }
    Err("the plan was never listed by an anchor".into())
}

/// Acceptance test for slice S5 of the reclamation work order. Do not weaken
/// its assertions.
#[test]
fn directory_sync_fenced_pack_is_not_relied_on_by_a_later_write()
-> Result<(), Box<dyn std::error::Error>> {
    const HOUR_MS: u64 = 60 * 60 * 1000;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: HOUR_MS,
        ..Default::default()
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&a, store.clone())?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    super::configure_test_store(&a, store.as_ref(), true)?;
    let first = VaultSyncEngine::new(&a, store.as_ref()).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    super::configure_test_store(&b, store.as_ref(), false)?;
    let second = VaultSyncEngine::new(&b, store.as_ref());

    // As in the acceptance test of S4: the packs published first hold nothing
    // but the units of the body that is retired afterwards.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let old_body = (0..256 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .collect::<Vec<_>>();
    a.write_file("document", &old_body)?;
    let old = a.current_path_version("document")?;
    let mut dead = Vec::new();
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let locators = a.known_pack_locators()?;
        let mut uploaded = !locators.is_empty();
        for locator in &locators {
            uploaded &= matches!(store.get(&locator.pack)?, crate::sync::Fetch::Found(_));
        }
        if uploaded {
            dead = locators;
            break;
        }
    }
    assert!(!dead.is_empty(), "the old body was not uploaded");
    let dead_names = dead
        .iter()
        .map(|locator| locator.pack.to_string())
        .collect::<std::collections::BTreeSet<_>>();
    let dead_units = dead
        .iter()
        .flat_map(|locator| locator.unit_ranges().map(|unit| unit.0))
        .collect::<std::collections::BTreeSet<_>>();
    a.write_file("document", b"current")?;
    let mut retired = false;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        match a.purge_version(&old) {
            Ok(_) => {
                retired = true;
                break;
            }
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    assert!(retired, "purge did not publish a retirement");
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);
    let mut accepted = false;
    for _ in 0..256 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(4 * HOUR_MS, Ordering::SeqCst);
        let (Some(left), Some(right)) = (a.finality_head()?, b.finality_head()?) else {
            continue;
        };
        if left == right && left.plans.iter().any(|plan| plan.accepted) {
            accepted = true;
            break;
        }
    }
    assert!(accepted, "no anchor accepted a plan of the dead packs");

    // The same bytes are written again after both devices voted. A unit is
    // named by its plaintext, so the write names the units of the packs the
    // anchor lets go; it seals them again, and every one of them reaches the
    // store in a pack outside those.
    a.write_file("revived", &old_body)?;
    let revived_units = a
        .content_units("revived")?
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    assert!(!revived_units.is_empty());
    assert!(
        revived_units.is_subset(&dead_units),
        "the later write names its units by their plaintext"
    );
    let mut survivors = Vec::new();
    let mut covered = std::collections::BTreeSet::new();
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        survivors = b
            .known_pack_locators()?
            .into_iter()
            .filter(|locator| !dead_names.contains(&locator.pack.to_string()))
            .filter(|locator| {
                locator
                    .units()
                    .iter()
                    .any(|unit| revived_units.contains(&unit.0))
            })
            .collect();
        covered = survivors
            .iter()
            .flat_map(|locator| locator.unit_ranges().map(|unit| unit.0))
            .collect();
        if revived_units.is_subset(&covered) && b.exists("revived")? {
            break;
        }
    }
    assert!(
        revived_units.is_subset(&covered),
        "the later write has no location outside the packs the anchor lets go"
    );
    assert!(b.exists("revived")?);
    for locator in &survivors {
        assert!(matches!(
            store.get(&locator.pack)?,
            crate::sync::Fetch::Found(_)
        ));
    }
    // Both devices voted for the anchor, so both fence exactly its packs.
    for vault in [&a, &b] {
        assert_eq!(
            vault
                .reclamation_fenced_packs()?
                .iter()
                .map(ToString::to_string)
                .collect::<std::collections::BTreeSet<_>>(),
            dead_names
        );
    }
    // The test removes the packs by hand, standing in for the executor of a
    // later slice. The revived file stays readable from the new pack.
    for locator in &dead {
        store.delete(&locator.pack)?;
    }
    for vault in [&a, &b] {
        assert_eq!(vault.read_file("revived")?, old_body);
        assert_eq!(vault.read_file("document")?, b"current");
    }
    Ok(())
}

/// Acceptance test for slice S6 of the reclamation work order. Do not weaken
/// its assertions.
#[test]
fn directory_sync_executor_deletes_the_packs_of_an_accepted_plan()
-> Result<(), Box<dyn std::error::Error>> {
    const HOUR_MS: u64 = 60 * 60 * 1000;
    // The executor's own wait after it verified the anchor.
    const STORE_DELAY_MS: u64 = 48 * HOUR_MS;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: STORE_DELAY_MS,
        ..Default::default()
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&a, store.clone())?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    // The first device plans and executes; the second only signs.
    super::configure_test_store(&a, store.as_ref(), true)?;
    let first = VaultSyncEngine::new(&a, store.as_ref()).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    super::configure_test_store(&b, store.as_ref(), false)?;
    let second = VaultSyncEngine::new(&b, store.as_ref());

    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let old_body = (0..256 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .collect::<Vec<_>>();
    a.write_file("document", &old_body)?;
    let old = a.current_path_version("document")?;
    let mut dead = Vec::new();
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let locators = a.known_pack_locators()?;
        let mut uploaded = !locators.is_empty();
        for locator in &locators {
            uploaded &= matches!(store.get(&locator.pack)?, crate::sync::Fetch::Found(_));
        }
        if uploaded {
            dead = locators;
            break;
        }
    }
    assert!(!dead.is_empty(), "the old body was not uploaded");
    let dead_names = dead
        .iter()
        .map(|locator| locator.pack.to_string())
        .collect::<std::collections::BTreeSet<_>>();
    a.write_file("document", b"current")?;
    let mut retired = false;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        match a.purge_version(&old) {
            Ok(_) => {
                retired = true;
                break;
            }
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    assert!(retired, "purge did not publish a retirement");
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);

    // Until both devices admit an anchor that accepts the plan, and for the
    // rounds of the store delay after that, nothing leaves the store. The
    // clock moves two hours a round here, so the delay cannot pass unnoticed.
    let mut deleted_packs = 0;
    let mut deleted_bytes = 0;
    let mut plan = None;
    for _ in 0..512 {
        let report = first.synchronize()?;
        deleted_packs += report.gc.deleted_packs;
        deleted_bytes += report.gc.deleted_bytes;
        assert_eq!(second.synchronize()?.gc.deleted_packs, 0);
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let (Some(left), Some(right)) = (a.finality_head()?, b.finality_head()?) else {
            continue;
        };
        if left != right {
            continue;
        }
        plan = a
            .reclamation_plans(&left.hash()?)?
            .into_iter()
            .find(|plan| plan.accepted);
        if plan.is_some() {
            break;
        }
    }
    let plan = plan.ok_or("no anchor accepted a plan of the dead packs")?;
    let superseded = assert_plan_lists_dead_packs_and_superseded(
        &a,
        &a.finality_head()?.ok_or("missing accepting anchor")?,
        &plan,
        &dead_names,
        dead_pack_bytes(dead.iter().map(|locator| &locator.pack))?,
    )?;
    for _ in 0..4 {
        let report = first.synchronize()?;
        deleted_packs += report.gc.deleted_packs;
        deleted_bytes += report.gc.deleted_bytes;
        assert_eq!(second.synchronize()?.gc.deleted_packs, 0);
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    assert_eq!(
        deleted_packs, 0,
        "a pack was deleted before the store delay"
    );
    for locator in &dead {
        assert!(matches!(
            store.get(&locator.pack)?,
            crate::sync::Fetch::Found(_)
        ));
    }
    assert!(a.reclamation_completion(&plan.plan)?.is_none());

    // Past the delay the executor deletes exactly the names of the plan,
    // confirms that they are gone and publishes the completion.
    // Unrelated packs force confirmation to traverse more than one page.
    for slot in 10_000..11_001 {
        let name = cipherfs::core::ObjectName::pack(a.device_id()?, slot, b"unrelated")?;
        store.put(&name, &mut b"unrelated".as_slice())?;
    }
    clock.0.fetch_add(STORE_DELAY_MS, Ordering::SeqCst);
    let mut completed = false;
    for _ in 0..64 {
        let report = first.synchronize()?;
        deleted_packs += report.gc.deleted_packs;
        deleted_bytes += report.gc.deleted_bytes;
        assert_eq!(second.synchronize()?.gc.deleted_packs, 0);
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        if a.reclamation_completion(&plan.plan)?.is_some()
            && b.reclamation_completion(&plan.plan)?.is_some()
        {
            completed = true;
            break;
        }
    }
    assert!(completed, "no completion reached both devices");
    // The report counts packs; the other names of the plan are superseded
    // checkpoint objects, and the bytes count every name.
    assert_eq!(deleted_packs, dead.len() as u64);
    assert_eq!(deleted_bytes, plan.delete_bytes);
    for locator in &dead {
        assert_eq!(store.get(&locator.pack)?, crate::sync::Fetch::NotArrived);
    }
    for name in &superseded {
        assert_eq!(store.get(name)?, crate::sync::Fetch::NotArrived);
    }
    for vault in [&a, &b] {
        let completion = vault
            .reclamation_completion(&plan.plan)?
            .ok_or("the completion is not known")?;
        assert_eq!(completion.deleted_count, plan.delete_count);
        assert_eq!(completion.deleted_bytes, plan.delete_bytes);
        // The fences outlive the deletion: the packs stay no location.
        assert_eq!(
            vault
                .reclamation_fenced_packs()?
                .iter()
                .map(ToString::to_string)
                .collect::<std::collections::BTreeSet<_>>(),
            dead_names
        );
        assert_eq!(vault.read_file("document")?, b"current");
    }

    // The original packs are not collected twice. Archive-only plans can continue.
    a.write_file("later", &old_body)?;
    for _ in 0..8 {
        let report = first.synchronize()?;
        assert_eq!(report.gc.deleted_packs, 0);
        assert_eq!(report.gc.planned_packs, 0);
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    assert_eq!(b.read_file("later")?, old_body);
    Ok(())
}

#[test]
fn configured_rounds_follow_the_reclaimer_setting() -> Result<(), Box<dyn std::error::Error>> {
    const HOUR_MS: u64 = 60 * 60 * 1000;
    // The executor's own wait after it verified the anchor.
    const STORE_DELAY_MS: u64 = 48 * HOUR_MS;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: STORE_DELAY_MS,
        ..Default::default()
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&a, store.clone())?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    let id = VaultSyncEngine::new(&a, store.as_ref()).store_id()?;
    let config = cipherfs::core::storage::StoreConfig::new(
        id,
        cipherfs::core::storage::StoreLocation::Directory {
            path: root.path().join("store"),
            cloud_folder: false,
        },
    );
    a.add_store(config.clone())?;
    b.add_store(config)?;
    let credentials = crate::sync::credentials::CredentialContext::new(Arc::new(
        crate::sync::credentials::MemoryCredentialProvider::new(),
    ));
    let first_targets =
        crate::sync::configured_background_stores_with_credential_context(&a, credentials.clone())?;
    let second_targets =
        crate::sync::configured_background_stores_with_credential_context(&b, credentials)?;
    let first = VaultSyncEngine::new(&a, first_targets[0].store.as_ref());
    let second = VaultSyncEngine::new(&b, second_targets[0].store.as_ref());

    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let old_body = (0..256 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .collect::<Vec<_>>();
    a.write_file("document", &old_body)?;
    let old = a.current_path_version("document")?;
    let mut dead = Vec::new();
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let locators = a.known_pack_locators()?;
        let mut uploaded = !locators.is_empty();
        for locator in &locators {
            uploaded &= matches!(store.get(&locator.pack)?, crate::sync::Fetch::Found(_));
        }
        if uploaded {
            dead = locators;
            break;
        }
    }
    assert!(!dead.is_empty(), "the old body was not uploaded");
    let dead_names = dead
        .iter()
        .map(|locator| locator.pack.to_string())
        .collect::<std::collections::BTreeSet<_>>();
    a.write_file("document", b"current")?;
    let mut retired = false;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        match a.purge_version(&old) {
            Ok(_) => {
                retired = true;
                break;
            }
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    assert!(retired, "purge did not publish a retirement");
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);

    for _ in 0..8 {
        let report = first.synchronize()?;
        assert!(report.gc.published_plan.is_none());
        assert_eq!(report.gc.deleted_packs, 0);
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    a.set_store_reclaimer(&id, Some(cipherfs::core::vault::StoreReclaimer::SameAccess))?;

    // Until both devices admit an anchor that accepts the plan, and for the
    // rounds of the store delay after that, nothing leaves the store. The
    // clock moves two hours a round here, so the delay cannot pass unnoticed.
    let mut deleted_packs = 0;
    let mut deleted_bytes = 0;
    let mut plan = None;
    for _ in 0..512 {
        let report = first.synchronize()?;
        deleted_packs += report.gc.deleted_packs;
        deleted_bytes += report.gc.deleted_bytes;
        assert_eq!(second.synchronize()?.gc.deleted_packs, 0);
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let (Some(left), Some(right)) = (a.finality_head()?, b.finality_head()?) else {
            continue;
        };
        if left != right {
            continue;
        }
        plan = a
            .reclamation_plans(&left.hash()?)?
            .into_iter()
            .find(|plan| plan.accepted);
        if plan.is_some() {
            break;
        }
    }
    let plan = plan.ok_or("no anchor accepted a plan of the dead packs")?;
    let superseded = assert_plan_lists_dead_packs_and_superseded(
        &a,
        &a.finality_head()?.ok_or("missing accepting anchor")?,
        &plan,
        &dead_names,
        dead_pack_bytes(dead.iter().map(|locator| &locator.pack))?,
    )?;
    for _ in 0..4 {
        let report = first.synchronize()?;
        deleted_packs += report.gc.deleted_packs;
        deleted_bytes += report.gc.deleted_bytes;
        assert_eq!(second.synchronize()?.gc.deleted_packs, 0);
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    assert_eq!(
        deleted_packs, 0,
        "a pack was deleted before the store delay"
    );
    for locator in &dead {
        assert!(matches!(
            store.get(&locator.pack)?,
            crate::sync::Fetch::Found(_)
        ));
    }
    assert!(a.reclamation_completion(&plan.plan)?.is_none());

    // Past the delay the executor deletes exactly the names of the plan,
    // confirms that they are gone and publishes the completion.
    clock.0.fetch_add(STORE_DELAY_MS, Ordering::SeqCst);
    a.set_store_reclaimer(&id, None)?;
    let stopped = first.synchronize()?;
    assert_eq!(stopped.gc.deleted_packs, 0);
    assert!(stopped.gc.published_plan.is_none());
    for locator in &dead {
        assert!(matches!(
            store.get(&locator.pack)?,
            crate::sync::Fetch::Found(_)
        ));
    }
    a.set_store_reclaimer(&id, Some(cipherfs::core::vault::StoreReclaimer::SameAccess))?;
    let mut completed = false;
    let mut last_gc = None;
    for _ in 0..64 {
        let report = first.synchronize()?;
        deleted_packs += report.gc.deleted_packs;
        deleted_bytes += report.gc.deleted_bytes;
        last_gc = Some(report.gc);
        assert_eq!(second.synchronize()?.gc.deleted_packs, 0);
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        if a.reclamation_completion(&plan.plan)?.is_some()
            && b.reclamation_completion(&plan.plan)?.is_some()
        {
            completed = true;
            break;
        }
    }
    assert!(completed, "no completion reached both devices: {last_gc:?}");
    // The report counts packs; the other names of the plan are superseded
    // checkpoint objects, and the bytes count every name.
    assert_eq!(deleted_packs, dead.len() as u64);
    assert_eq!(deleted_bytes, plan.delete_bytes);
    for locator in &dead {
        assert_eq!(store.get(&locator.pack)?, crate::sync::Fetch::NotArrived);
    }
    for name in &superseded {
        assert_eq!(store.get(name)?, crate::sync::Fetch::NotArrived);
    }
    for vault in [&a, &b] {
        let completion = vault
            .reclamation_completion(&plan.plan)?
            .ok_or("the completion is not known")?;
        assert_eq!(completion.deleted_count, plan.delete_count);
        assert_eq!(completion.deleted_bytes, plan.delete_bytes);
        // The fences outlive the deletion: the packs stay no location.
        assert_eq!(
            vault
                .reclamation_fenced_packs()?
                .iter()
                .map(ToString::to_string)
                .collect::<std::collections::BTreeSet<_>>(),
            dead_names
        );
        assert_eq!(vault.read_file("document")?, b"current");
    }

    // Nothing is deleted or planned twice, and the store keeps working.
    a.write_file("later", &old_body)?;
    for _ in 0..8 {
        let report = first.synchronize()?;
        assert_eq!(report.gc.deleted_packs, 0);
        if let Some(identity) = report.gc.published_plan {
            let targets = a.reclamation_plan_names(&identity)?;
            assert!(!targets.is_empty());
            assert!(targets.iter().all(|name| name.pack_id().is_none()));
        }
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    assert_eq!(b.read_file("later")?, old_body);
    Ok(())
}

/// Writer and reclaimer views over the same temporary directory.
struct ReclaimerTestStore {
    inner: Arc<crate::sync::DirectoryObjectStore>,
    /// Names the writer handle was asked to delete; it refuses every one.
    writer_deletes: Arc<std::sync::Mutex<Vec<cipherfs::core::ObjectName>>>,
    reclaimer_lists: Arc<AtomicU64>,
    reclaimer_opens: Arc<AtomicU64>,
    reclaimer: bool,
}
impl ObjectStore for ReclaimerTestStore {
    fn reclaimer_transport(
        &self,
        reference: &cipherfs::core::storage::CredentialReference,
    ) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
        self.reclaimer_opens.fetch_add(1, Ordering::SeqCst);
        if reference.name != "valid" {
            return Err(crate::sync::ObjectStoreError::Credential(
                crate::sync::credentials::CredentialError::Missing,
            ));
        }
        Ok(Arc::new(Self {
            inner: self.inner.clone(),
            writer_deletes: self.writer_deletes.clone(),
            reclaimer_lists: self.reclaimer_lists.clone(),
            reclaimer_opens: self.reclaimer_opens.clone(),
            reclaimer: true,
        }))
    }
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
    ) -> ObjectStoreResult<crate::sync::IndexAppendReport> {
        self.inner
            .append_index(device, through_seq, return_start, segment)
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<crate::sync::IndexTail>> {
        self.inner.list_index_tails()
    }
    fn read_index_tail(&self, tail: &crate::sync::IndexTail) -> ObjectStoreResult<Fetch> {
        self.inner.read_index_tail(tail)
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn put(
        &self,
        name: &cipherfs::core::ObjectName,
        payload: &mut dyn std::io::Read,
    ) -> ObjectStoreResult<PutResult> {
        self.inner.put(name, payload)
    }
    fn get(&self, name: &cipherfs::core::ObjectName) -> ObjectStoreResult<Fetch> {
        self.inner.get(name)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        if self.reclaimer && prefix == "p/" {
            self.reclaimer_lists.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.list(prefix, after, size)
    }
    fn delete(&self, name: &cipherfs::core::ObjectName) -> ObjectStoreResult<()> {
        if !self.reclaimer {
            self.writer_deletes
                .lock()
                .expect("writer deletes")
                .push(*name);
            return Err(crate::sync::ObjectStoreError::Unsupported(
                "writer cannot delete",
            ));
        }
        self.inner.delete(name)
    }
}

#[test]
fn credential_reclaimer_uses_a_separate_handle() -> Result<(), Box<dyn std::error::Error>> {
    const HOUR_MS: u64 = 60 * 60 * 1000;
    // The executor's own wait after it verified the anchor.
    const STORE_DELAY_MS: u64 = 48 * HOUR_MS;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: STORE_DELAY_MS,
        ..Default::default()
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&a, store.clone())?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    let id = VaultSyncEngine::new(&a, store.as_ref()).store_id()?;
    let config = cipherfs::core::storage::StoreConfig::new(
        id,
        cipherfs::core::storage::StoreLocation::S3 {
            bucket: "temporary".into(),
            region: "test".into(),
            endpoint: None,
            prefix: None,
        },
    );
    a.add_store(config.clone())?;
    b.add_store(config)?;
    let writer_deletes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let reclaimer_lists = Arc::new(AtomicU64::new(0));
    let reclaimer_opens = Arc::new(AtomicU64::new(0));
    let writer = ReclaimerTestStore {
        inner: store.clone(),
        writer_deletes: writer_deletes.clone(),
        reclaimer_lists: reclaimer_lists.clone(),
        reclaimer_opens: reclaimer_opens.clone(),
        reclaimer: false,
    };
    let first = VaultSyncEngine::new(&a, &writer);
    let second = VaultSyncEngine::new(&b, store.as_ref());
    let valid = cipherfs::core::vault::StoreReclaimer::Credential(
        cipherfs::core::storage::CredentialReference {
            source: "test".into(),
            name: "valid".into(),
        },
    );
    let missing = cipherfs::core::vault::StoreReclaimer::Credential(
        cipherfs::core::storage::CredentialReference {
            source: "test".into(),
            name: "secret-marker".into(),
        },
    );

    a.set_store_reclaimer(&id, Some(valid.clone()))?;
    first.synchronize()?;
    assert_eq!(reclaimer_opens.load(Ordering::SeqCst), 0);
    a.set_store_reclaimer(&id, None)?;

    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let old_body = (0..256 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .collect::<Vec<_>>();
    a.write_file("document", &old_body)?;
    let old = a.current_path_version("document")?;
    let mut dead = Vec::new();
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let locators = a.known_pack_locators()?;
        let mut uploaded = !locators.is_empty();
        for locator in &locators {
            uploaded &= matches!(store.get(&locator.pack)?, crate::sync::Fetch::Found(_));
        }
        if uploaded {
            dead = locators;
            break;
        }
    }
    assert!(!dead.is_empty(), "the old body was not uploaded");
    let dead_names = dead
        .iter()
        .map(|locator| locator.pack.to_string())
        .collect::<std::collections::BTreeSet<_>>();
    a.write_file("document", b"current")?;
    let mut retired = false;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        match a.purge_version(&old) {
            Ok(_) => {
                retired = true;
                break;
            }
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    assert!(retired, "purge did not publish a retirement");
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);

    for _ in 0..8 {
        let report = first.synchronize()?;
        assert!(report.gc.published_plan.is_none());
        assert_eq!(report.gc.deleted_packs, 0);
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    a.set_store_reclaimer(&id, Some(valid.clone()))?;

    // Until both devices admit an anchor that accepts the plan, and for the
    // rounds of the store delay after that, nothing leaves the store. The
    // clock moves two hours a round here, so the delay cannot pass unnoticed.
    let mut deleted_packs = 0;
    let mut deleted_bytes = 0;
    let mut plan = None;
    for _ in 0..512 {
        let report = first.synchronize()?;
        deleted_packs += report.gc.deleted_packs;
        deleted_bytes += report.gc.deleted_bytes;
        assert_eq!(second.synchronize()?.gc.deleted_packs, 0);
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let (Some(left), Some(right)) = (a.finality_head()?, b.finality_head()?) else {
            continue;
        };
        if left != right {
            continue;
        }
        plan = a
            .reclamation_plans(&left.hash()?)?
            .into_iter()
            .find(|plan| plan.accepted);
        if plan.is_some() {
            break;
        }
    }
    let plan = plan.ok_or("no anchor accepted a plan of the dead packs")?;
    let superseded = assert_plan_lists_dead_packs_and_superseded(
        &a,
        &a.finality_head()?.ok_or("missing accepting anchor")?,
        &plan,
        &dead_names,
        dead_pack_bytes(dead.iter().map(|locator| &locator.pack))?,
    )?;
    for _ in 0..4 {
        let report = first.synchronize()?;
        deleted_packs += report.gc.deleted_packs;
        deleted_bytes += report.gc.deleted_bytes;
        assert_eq!(second.synchronize()?.gc.deleted_packs, 0);
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    assert_eq!(
        deleted_packs, 0,
        "a pack was deleted before the store delay"
    );
    for locator in &dead {
        assert!(matches!(
            store.get(&locator.pack)?,
            crate::sync::Fetch::Found(_)
        ));
    }
    assert!(a.reclamation_completion(&plan.plan)?.is_none());

    // Past the delay the executor deletes exactly the names of the plan,
    // confirms that they are gone and publishes the completion.
    clock.0.fetch_add(STORE_DELAY_MS, Ordering::SeqCst);
    a.set_store_reclaimer(&id, None)?;
    let stopped = first.synchronize()?;
    assert_eq!(stopped.gc.deleted_packs, 0);
    assert!(stopped.gc.published_plan.is_none());
    for locator in &dead {
        assert!(matches!(
            store.get(&locator.pack)?,
            crate::sync::Fetch::Found(_)
        ));
    }
    a.set_store_reclaimer(&id, Some(missing))?;
    let refused = first.synchronize()?;
    assert_eq!(refused.gc.deleted_packs, 0);
    assert_eq!(refused.gc.refused_deletes.len(), 1);
    assert!(!format!("{:?}", refused.gc.refused_deletes).contains("secret-marker"));
    let progress = a.reclaim_tasks(&id, true)?;
    assert!(
        progress
            .tasks
            .iter()
            .any(|task| task.plan == plan.plan && task.cursor == 0)
    );
    a.set_store_reclaimer(&id, Some(valid.clone()))?;
    let mut completed = false;
    let mut last_gc = None;
    for _ in 0..64 {
        let report = first.synchronize()?;
        deleted_packs += report.gc.deleted_packs;
        deleted_bytes += report.gc.deleted_bytes;
        last_gc = Some(report.gc);
        assert_eq!(second.synchronize()?.gc.deleted_packs, 0);
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        if a.reclamation_completion(&plan.plan)?.is_some()
            && b.reclamation_completion(&plan.plan)?.is_some()
        {
            completed = true;
            break;
        }
    }
    assert!(completed, "no completion reached both devices: {last_gc:?}");
    // Every name of the plan leaves through the reclaimer handle. The only
    // delete the writer handle sees is the publisher's own cleanup of an
    // unanchored checkpoint manifest that the anchors have passed; the store
    // refuses it and that cleanup stops for this owner.
    let writer_attempts = writer_deletes.lock().expect("writer deletes").clone();
    let author = a.device_id()?;
    assert!(writer_attempts.len() <= 1, "{writer_attempts:?}");
    for name in &writer_attempts {
        assert!(
            matches!(name, cipherfs::core::ObjectName::Checkpoint { publisher, .. }
                if *publisher == author),
            "the writer handle was asked to delete {name}"
        );
        assert!(!dead_names.contains(&name.to_string()));
        assert!(!superseded.contains(name));
        assert!(
            a.finality_anchors()?
                .iter()
                .all(|anchor| anchor.checkpoint != *name)
        );
    }
    assert!(reclaimer_lists.load(Ordering::SeqCst) > 0);
    // The report counts packs; the other names of the plan are superseded
    // checkpoint objects, and the bytes count every name.
    assert_eq!(deleted_packs, dead.len() as u64);
    assert_eq!(deleted_bytes, plan.delete_bytes);
    for locator in &dead {
        assert_eq!(store.get(&locator.pack)?, crate::sync::Fetch::NotArrived);
    }
    for name in &superseded {
        assert_eq!(store.get(name)?, crate::sync::Fetch::NotArrived);
    }
    for vault in [&a, &b] {
        let completion = vault
            .reclamation_completion(&plan.plan)?
            .ok_or("the completion is not known")?;
        assert_eq!(completion.deleted_count, plan.delete_count);
        assert_eq!(completion.deleted_bytes, plan.delete_bytes);
        // The fences outlive the deletion: the packs stay no location.
        assert_eq!(
            vault
                .reclamation_fenced_packs()?
                .iter()
                .map(ToString::to_string)
                .collect::<std::collections::BTreeSet<_>>(),
            dead_names
        );
        assert_eq!(vault.read_file("document")?, b"current");
    }

    // Nothing is deleted or planned twice, and the store keeps working.
    a.write_file("later", &old_body)?;
    for _ in 0..8 {
        let report = first.synchronize()?;
        assert_eq!(report.gc.deleted_packs, 0);
        if let Some(identity) = report.gc.published_plan {
            let targets = a.reclamation_plan_names(&identity)?;
            assert!(!targets.is_empty());
            assert!(targets.iter().all(|name| name.pack_id().is_none()));
        }
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    assert_eq!(b.read_file("later")?, old_body);
    Ok(())
}

/// A read-only member that keeps synchronizing does not stop the two signers
/// from admitting an anchor.
#[test]
fn directory_sync_read_only_member_does_not_stop_anchors() -> Result<(), Box<dyn std::error::Error>>
{
    const HOUR_MS: u64 = 60 * 60 * 1000;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: HOUR_MS,
        ..Default::default()
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    let pending = PendingDevice::new("read-only member")?
        .with_access_role(cipherfs::core::index::AccessRole::ReadOnly);
    let enrollment = a.enroll_device(&pending.request()?)?;
    let c = pending.complete(root.path().join("c"), "pw", &enrollment, Default::default())?;
    c.set_clock(clock.clone())?;
    a.write_file("document", b"old")?;
    let old = a.current_path_version("document")?;
    a.write_file("document", b"current")?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&b, store.clone())?;
    crate::sync::register_store_content_source(&c, store.clone())?;
    super::configure_test_store(&a, store.as_ref(), false)?;
    let first = VaultSyncEngine::new(&a, store.as_ref());
    super::configure_test_store(&b, store.as_ref(), false)?;
    let second = VaultSyncEngine::new(&b, store.as_ref());
    super::configure_test_store(&c, store.as_ref(), false)?;
    let third = VaultSyncEngine::new(&c, store.as_ref());
    let mut purged = false;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        third.synchronize()?;
        match a.purge_version(&old) {
            Ok(_) => {
                purged = true;
                break;
            }
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    assert!(purged, "purge did not publish a retirement");
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);
    for _ in 0..128 {
        first.synchronize()?;
        second.synchronize()?;
        third.synchronize()?;
        clock.0.fetch_add(4 * HOUR_MS, Ordering::SeqCst);
        if let (Some(left), Some(right)) = (a.finality_head()?, b.finality_head()?) {
            assert_eq!(left, right);
            assert_eq!(c.read_file("document")?, b"current");
            return Ok(());
        }
    }
    Err(format!(
        "the read-only member prevented an anchor: a_blocking={:?} b_blocking={:?}",
        a.finality_blocking_devices(),
        b.finality_blocking_devices()
    )
    .into())
}

/// A store whose segment objects a test can hide from one device, so that the
/// device can only reach that history through a checkpoint.
struct HidingStore {
    inner: Arc<crate::sync::DirectoryObjectStore>,
    hidden: std::sync::Mutex<std::collections::HashSet<cipherfs::core::ObjectName>>,
    /// Reclamation plan pages are not served while this is set.
    hide_plan_pages: std::sync::atomic::AtomicBool,
}

impl ObjectStore for HidingStore {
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
    ) -> ObjectStoreResult<crate::sync::IndexAppendReport> {
        self.inner
            .append_index(device, through_seq, return_start, segment)
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<crate::sync::IndexTail>> {
        self.inner.list_index_tails()
    }
    fn read_index_tail(&self, tail: &crate::sync::IndexTail) -> ObjectStoreResult<Fetch> {
        self.inner.read_index_tail(tail)
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn put(
        &self,
        name: &cipherfs::core::ObjectName,
        payload: &mut dyn std::io::Read,
    ) -> ObjectStoreResult<PutResult> {
        self.inner.put(name, payload)
    }
    fn get(&self, name: &cipherfs::core::ObjectName) -> ObjectStoreResult<Fetch> {
        if self.hidden.lock().expect("hidden names").contains(name) {
            return Ok(Fetch::NotArrived);
        }
        match self.inner.get(name)? {
            Fetch::Found(bytes)
                if self.hide_plan_pages.load(Ordering::SeqCst)
                    && cipherfs::core::format::page_frame::peek_header(&bytes).is_ok_and(|h| {
                        matches!(
                            h.kind,
                            cipherfs::core::format::page_frame::PageKind::DeadPacks
                                | cipherfs::core::format::page_frame::PageKind::RepackedPacks
                                | cipherfs::core::format::page_frame::PageKind::SupersededObjects
                        )
                    }) =>
            {
                Ok(Fetch::NotArrived)
            }
            other => Ok(other),
        }
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        let mut page = self.inner.list(prefix, after, size)?;
        let hidden = self.hidden.lock().expect("hidden names");
        page.entries.retain(|entry| {
            cipherfs::core::ObjectName::parse_checked(&entry.name)
                .is_ok_and(|name| !hidden.contains(&name))
        });
        Ok(page)
    }
    fn delete(&self, name: &cipherfs::core::ObjectName) -> ObjectStoreResult<()> {
        self.inner.delete(name)
    }
}

/// A candidate whose checkpoint is no manifest does not keep the checkpoint of
/// the next candidate from being verified.
#[test]
fn freeze_review_bad_candidate_does_not_hold_up_verification()
-> Result<(), Box<dyn std::error::Error>> {
    const HOUR_MS: u64 = 60 * 60 * 1000;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let directory =
        crate::sync::DirectoryObjectStore::open(root.path().join("store"), Default::default())?;
    super::configure_test_store(&a, &directory, true)?;
    super::configure_test_store(&b, &directory, false)?;
    let first = VaultSyncEngine::new(&a, &directory);
    let second = VaultSyncEngine::new(&b, &directory);
    // A removed member is what makes an anchor due.
    let removed = PendingDevice::new("removed member")?.request()?;
    a.enroll_device(&removed)?;
    a.revoke_device(removed.device)?;
    a.write_file("document", b"in the first checkpoint")?;
    let mut good = None;
    for _ in 0..64 {
        first.synchronize()?;
        clock.0.fetch_add(4 * HOUR_MS, Ordering::SeqCst);
        good = a.finality_candidates()?.pop();
        if good.is_some() {
            break;
        }
    }
    let good = good.ok_or("no candidate was proposed")?;

    let garbage = b"this is no checkpoint manifest";
    let mut bad = good.clone();
    bad.checkpoint = cipherfs::core::ObjectName::checkpoint(a.device_id()?, 99, garbage)?;
    while bad.hash()? >= good.hash()? {
        bad.finalized_epoch_ms -= 1;
    }
    directory.put(&bad.checkpoint, &mut garbage.as_slice())?;
    a.publish_candidate_record(&bad)?;
    let log = a.export_segments_since(&[])?;
    for _ in 0..4 {
        for (_, bytes) in &log {
            b.import_segment(bytes)?;
        }
    }
    let wanted = b.finality_candidates_for_verification()?;
    assert_eq!(wanted, vec![bad, good.clone()]);
    for _ in 0..64 {
        second.auto_verify_remote_finality_checkpoint()?;
        if b.checkpoint_import_progress(good.checkpoint)
            .is_ok_and(|progress| progress.verified)
        {
            return Ok(());
        }
    }
    Err("the good candidate was not verified".into())
}

/// A device that reaches the history of a plan only through a checkpoint
/// applies the plan record carried there, gives the verdict of the device
/// that replayed the log, and votes.
#[test]
fn directory_sync_checkpoint_alone_carries_a_plan_to_a_voter()
-> Result<(), Box<dyn std::error::Error>> {
    const HOUR_MS: u64 = 60 * 60 * 1000;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: HOUR_MS,
        ..Default::default()
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let directory = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    let hiding = Arc::new(HidingStore {
        inner: directory.clone(),
        hidden: Default::default(),
        hide_plan_pages: Default::default(),
    });
    crate::sync::register_store_content_source(&a, directory.clone())?;
    crate::sync::register_store_content_source(&b, directory.clone())?;
    super::configure_test_store(&a, directory.as_ref(), true)?;
    let first = VaultSyncEngine::new(&a, directory.as_ref()).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    super::configure_test_store(&b, directory.as_ref(), false)?;
    let second = VaultSyncEngine::new(&b, directory.as_ref());

    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let old_body = (0..256 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .collect::<Vec<_>>();
    a.write_file("document", &old_body)?;
    let old = a.current_path_version("document")?;
    let mut uploaded = false;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let locators = a.known_pack_locators()?;
        if !locators.is_empty()
            && locators
                .iter()
                .all(|locator| matches!(directory.get(&locator.pack), Ok(Fetch::Found(_))))
        {
            uploaded = true;
            break;
        }
    }
    assert!(uploaded, "the old body was not uploaded");
    a.write_file("document", b"current")?;
    let mut retirement = None;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        match a.purge_version(&old) {
            Ok(id) => {
                retirement = id;
                break;
            }
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let retirement = retirement.ok_or("purge did not publish a retirement")?;

    // One anchor confirms the retirement and starts its grace; the next
    // selects it, and the planner plans against that one.
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);
    let mut confirming = None;
    let mut head = None;
    for _ in 0..256 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(4 * HOUR_MS, Ordering::SeqCst);
        let (Some(left), Some(right)) = (a.finality_head()?, b.finality_head()?) else {
            continue;
        };
        if left != right {
            continue;
        }
        if confirming.is_none() {
            assert_eq!(a.retirement_finalization_targets(&retirement)?, None);
            confirming = Some(left.hash()?);
            continue;
        }
        if confirming != Some(left.hash()?) {
            assert_eq!(Some(left.previous_anchor), confirming);
            assert_eq!(
                a.retirement_finalization_targets(&retirement)?,
                Some(vec![old])
            );
            head = Some(left);
            break;
        }
    }
    let head = head.ok_or("no anchor was admitted")?;
    let anchor = head.hash()?;
    let baseline = a
        .local_frontier()?
        .into_iter()
        .map(|tip| (tip.device, tip.seq))
        .collect::<Vec<_>>();

    // A third signer is enrolled before the planner publishes its plan, so
    // the next anchor's cut holds both and the new signer must vote on it.
    let pending = PendingDevice::new("checkpoint signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let limits = Default::default();
    let classify = pending.enrollment_archive_carrier_filter(
        &enrollment,
        limits,
        head.checkpoint,
        head.previous_anchor,
    )?;
    let mut carriers = Vec::new();
    crate::sync::archive_store::visit_suffix(directory.as_ref(), &head.frontier, &mut |bytes| {
        if classify(bytes)?.is_some() {
            carriers.push(bytes.to_vec());
        }
        Ok(())
    })?;
    let c = pending.complete_from_archive_suffix(
        root.path().join("c"),
        "pw",
        &enrollment,
        limits,
        &carriers,
        &mut |name| crate::sync::archive_store::fetch(directory.as_ref(), name),
    )?;
    c.set_clock(clock.clone())?;
    crate::sync::register_store_content_source(&c, directory.clone())?;
    super::configure_test_store(&c, directory.as_ref(), false)?;
    let third = VaultSyncEngine::new(&c, hiding.as_ref());
    // The head is the second anchor of the chain. As in pairing, the device
    // reserves that archived checkpoint, and its rounds materialize it and
    // install the chain below it; they do not install an archived chain
    // otherwise.
    c.start_store_checkpoint_bootstrap(third.store_id()?, head.checkpoint)?;
    for _ in 0..4 {
        third.synchronize()?;
    }
    assert_eq!(
        c.finality_head()?,
        Some(head.clone()),
        "the late signer does not know the anchor"
    );
    let mut candidate = None;
    for _ in 0..64 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(4 * HOUR_MS, Ordering::SeqCst);
        if let Some(found) = a
            .finality_candidates()?
            .into_iter()
            .find(|found| found.previous_anchor == anchor && !found.plans.is_empty())
        {
            candidate = Some(found);
            break;
        }
    }
    let candidate = candidate.ok_or("no candidate listed the plan")?;
    assert_eq!(candidate.plans.len(), 1);
    assert!(candidate.plans[0].accepted);

    // The third device reads the log up to the anchor, and after that only
    // what the checkpoint of the candidate needs.
    let permission_hashes = a
        .checkpoint_authority_proof()?
        .iter()
        .map(|bytes| cipherfs::core::index::segment::segment_hash(bytes))
        .collect::<std::collections::HashSet<_>>();
    let hidden = a
        .export_segments_since(&baseline)?
        .into_iter()
        .filter_map(|(name, bytes)| {
            let tip = candidate.frontier.iter().any(|tip| {
                matches!(name, cipherfs::core::ObjectName::Segment { device, seq, hash, .. }
                    if device == tip.device && seq == tip.seq && hash == tip.hash)
            });
            (!permission_hashes.contains(&cipherfs::core::index::segment::segment_hash(&bytes))
                && !tip)
                .then_some(name)
        })
        .collect::<std::collections::HashSet<_>>();
    assert!(!hidden.is_empty());
    *hiding.hidden.lock().expect("hidden names") = hidden;

    let store_id = third.store_id()?;
    let mut admitted = None;
    let mut started = false;
    for _ in 0..128 {
        third.synchronize()?;
        if !started
            && c.observed_checkpoint_candidates(store_id)?
                .contains(&candidate.checkpoint)
        {
            c.start_store_checkpoint_bootstrap(store_id, candidate.checkpoint)?;
            started = true;
        }
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(60 * 1000, Ordering::SeqCst);
        let (Some(left), Some(right), Some(own)) =
            (a.finality_head()?, b.finality_head()?, c.finality_head()?)
        else {
            continue;
        };
        if left.hash()? != anchor && left == right && left == own {
            admitted = Some(left);
            break;
        }
    }
    let admitted = admitted.ok_or_else(|| {
        let mut message = String::from("the three signers did not admit one anchor:");
        for (name, vault) in [("a", &a), ("b", &b), ("c", &c)] {
            message += &format!(
                "\n{name} {:?}: head={:?} vote={:?} missing={:?}",
                vault.device_id(),
                vault
                    .finality_head()
                    .map(|head| head.map(|head| head.height)),
                vault
                    .finality_vote(anchor)
                    .map(|vote| vote.map(|vote| hex::encode(vote.candidate_hash))),
                vault.finality_blocking_devices(),
            );
            for found in vault.finality_candidates().unwrap_or_default() {
                let cut = found.frontier.iter().map(|tip| (tip.device, tip.seq));
                message += &format!(
                    "\n  {:?} cut={:?} verdict={:?}",
                    found.hash().map(hex::encode),
                    cut.collect::<Vec<_>>(),
                    found
                        .canonical_bytes()
                        .and_then(|bytes| vault.sign_finality_candidate(&bytes))
                        .map(drop),
                );
            }
        }
        message
    })?;
    assert_eq!(
        c.finality_vote(anchor)?.map(|vote| vote.candidate_hash),
        Some(admitted.hash()?)
    );
    assert_eq!(admitted.plans, candidate.plans);
    let rows = a.reclamation_plans(&admitted.hash()?)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(c.reclamation_plans(&admitted.hash()?)?, rows);
    // It knows the plan and its pages although the log that carried the
    // plan was hidden from it.
    let plan = candidate.plans[0].plan;
    assert_eq!(
        c.reclamation_plan_names(&plan)?,
        a.reclamation_plan_names(&plan)?
    );
    Ok(())
}

const FIXTURE_HOUR_MS: u64 = 60 * 60 * 1000;

/// Two signers and a directory store, reclamation enabled on the first device
/// only. The packs published first hold nothing but the units of a body that
/// is retired afterwards, as in the acceptance tests of S4 and S5.
struct PlanFixture {
    root: tempfile::TempDir,
    a: Vault,
    b: Vault,
    clock: Arc<TestClock>,
    store: Arc<crate::sync::DirectoryObjectStore>,
    dead: Vec<cipherfs::core::index::PackLocator>,
    old_body: Vec<u8>,
}

impl PlanFixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Self::with_second_device_above(false)
    }

    /// The default proposer is the lowest Full signer; `above` makes the first
    /// device that one, so a test can keep the second from proposing.
    fn with_second_device_above(above: bool) -> Result<Self, Box<dyn std::error::Error>> {
        Self::build(above)
    }

    fn build(above: bool) -> Result<Self, Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let a = Vault::create(root.path().join("a"), "pw")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis() as u64;
        let clock = Arc::new(TestClock(AtomicU64::new(now)));
        a.set_clock(clock.clone())?;
        a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
            grace_ms: FIXTURE_HOUR_MS,
            local_drop_margin_ms: FIXTURE_HOUR_MS,
            store_gc_delay_ms: FIXTURE_HOUR_MS,
            ..Default::default()
        })?;
        let pending = loop {
            let pending = PendingDevice::new("second signer")?;
            if (pending.request()?.device > a.device_id()?) == above {
                break pending;
            }
        };
        let enrollment = a.enroll_device(&pending.request()?)?;
        let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
        b.set_clock(clock.clone())?;
        std::fs::create_dir_all(root.path().join("store"))?;
        let store = Arc::new(crate::sync::DirectoryObjectStore::open(
            root.path().join("store"),
            Default::default(),
        )?);
        crate::sync::register_store_content_source(&a, store.clone())?;
        crate::sync::register_store_content_source(&b, store.clone())?;
        let mut fixture = Self {
            root,
            a,
            b,
            clock,
            store,
            dead: Vec::new(),
            old_body: Vec::new(),
        };
        let (first, second) = (fixture.first(), fixture.second());
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let old_body = (0..256 * 1024)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 56) as u8
            })
            .collect::<Vec<_>>();
        fixture.a.write_file("document", &old_body)?;
        let old = fixture.a.current_path_version("document")?;
        let mut dead = Vec::new();
        for _ in 0..32 {
            first.synchronize()?;
            second.synchronize()?;
            fixture
                .clock
                .0
                .fetch_add(2 * FIXTURE_HOUR_MS, Ordering::SeqCst);
            let locators = fixture.a.known_pack_locators()?;
            let mut uploaded = !locators.is_empty();
            for locator in &locators {
                uploaded &= matches!(
                    fixture.store.get(&locator.pack)?,
                    crate::sync::Fetch::Found(_)
                );
            }
            if uploaded {
                dead = locators;
                break;
            }
        }
        assert!(!dead.is_empty(), "the old body was not uploaded");
        fixture.a.write_file("document", b"current")?;
        let mut retired = false;
        for _ in 0..32 {
            first.synchronize()?;
            second.synchronize()?;
            match fixture.a.purge_version(&old) {
                Ok(_) => {
                    retired = true;
                    break;
                }
                Err(cipherfs::core::Error::InvalidConfig(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        assert!(retired, "purge did not publish a retirement");
        fixture
            .clock
            .0
            .fetch_add(25 * FIXTURE_HOUR_MS, Ordering::SeqCst);
        drop((first, second));
        fixture.dead = dead;
        fixture.old_body = old_body;
        Ok(fixture)
    }

    fn first(&self) -> VaultSyncEngine<'_> {
        super::configure_test_store(&self.a, self.store.as_ref(), true).expect("configure store");
        VaultSyncEngine::new(&self.a, self.store.as_ref()).with_maintenance_options(
            crate::sync::StoreMaintenanceOptions {
                garbage_collection_enabled: true,
                ..Default::default()
            },
        )
    }

    fn second(&self) -> VaultSyncEngine<'_> {
        super::configure_test_store(&self.b, self.store.as_ref(), false).expect("configure store");
        VaultSyncEngine::new(&self.b, self.store.as_ref())
    }

    fn dead_names(&self) -> std::collections::BTreeSet<String> {
        self.dead
            .iter()
            .map(|locator| locator.pack.to_string())
            .collect()
    }

    /// Rounds until both devices share a head whose plan list holds an
    /// accepted plan; that head.
    fn until_plan_accepted(
        &self,
        first: &VaultSyncEngine<'_>,
        second: &VaultSyncEngine<'_>,
    ) -> Result<cipherfs::core::index::finality::AnchorCandidate, Box<dyn std::error::Error>> {
        for _ in 0..256 {
            first.synchronize()?;
            second.synchronize()?;
            self.clock
                .0
                .fetch_add(4 * FIXTURE_HOUR_MS, Ordering::SeqCst);
            let (Some(left), Some(right)) = (self.a.finality_head()?, self.b.finality_head()?)
            else {
                continue;
            };
            if left == right && left.plans.iter().any(|plan| plan.accepted) {
                return Ok(left);
            }
        }
        Err("no anchor accepted a plan of the dead packs".into())
    }
}

fn fenced_names(
    vault: &Vault,
) -> Result<std::collections::BTreeSet<String>, cipherfs::core::Error> {
    Ok(vault
        .reclamation_fenced_packs()?
        .iter()
        .map(ToString::to_string)
        .collect())
}

/// A signer fences the packs of the plans it accepted when it locks its vote,
/// and keeps the rows across a restart.
#[test]
fn directory_sync_signers_fence_the_packs_of_a_plan_they_vote_for()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = PlanFixture::new()?;
    {
        let (first, second) = (fixture.first(), fixture.second());
        assert!(fixture.a.reclamation_fenced_packs()?.is_empty());
        assert!(fixture.b.reclamation_fenced_packs()?.is_empty());
        fixture.until_plan_accepted(&first, &second)?;
    }
    let dead_names = fixture.dead_names();
    assert_eq!(fenced_names(&fixture.a)?, dead_names);
    assert_eq!(fenced_names(&fixture.b)?, dead_names);
    let PlanFixture {
        root, a, b, clock, ..
    } = fixture;
    a.close()?;
    b.close()?;
    for name in ["a", "b"] {
        let reopened = Vault::open_with_clock(root.path().join(name), "pw", clock.clone())?;
        assert_eq!(fenced_names(&reopened)?, dead_names);
    }
    Ok(())
}

/// A signer that cannot read the pages of a listed plan writes neither the
/// lock nor the fences and does not vote; once it holds them it writes both.
#[test]
fn directory_sync_signer_without_plan_pages_writes_no_fence_and_no_vote()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = PlanFixture::with_second_device_above(true)?;
    let hiding = Arc::new(HidingStore {
        inner: fixture.store.clone(),
        hidden: Default::default(),
        hide_plan_pages: std::sync::atomic::AtomicBool::new(true),
    });
    let first = fixture.first();
    let second = VaultSyncEngine::new(&fixture.b, hiding.as_ref());
    let dead_names = fixture.dead_names();
    let mut candidate = None;
    for _ in 0..256 {
        first.synchronize()?;
        second.synchronize()?;
        fixture
            .clock
            .0
            .fetch_add(4 * FIXTURE_HOUR_MS, Ordering::SeqCst);
        if let Some(found) = fixture
            .a
            .finality_candidates()?
            .into_iter()
            .find(|found| found.plans.iter().any(|plan| plan.accepted))
        {
            candidate = Some(found);
            break;
        }
    }
    let candidate = candidate.ok_or("no candidate listed an accepted plan")?;
    // The proposer voted and fenced; the other signer has no pages.
    for _ in 0..8 {
        first.synchronize()?;
        second.synchronize()?;
    }
    assert_eq!(fenced_names(&fixture.a)?, dead_names);
    assert!(
        fixture
            .b
            .finality_vote(candidate.previous_anchor)?
            .is_none()
    );
    assert!(fixture.b.reclamation_fenced_packs()?.is_empty());
    assert_eq!(
        fixture
            .a
            .finality_head()?
            .map(|head| head.hash())
            .transpose()?,
        Some(candidate.previous_anchor)
    );

    hiding.hide_plan_pages.store(false, Ordering::SeqCst);
    let mut admitted = false;
    for _ in 0..64 {
        first.synchronize()?;
        second.synchronize()?;
        fixture.clock.0.fetch_add(60 * 1000, Ordering::SeqCst);
        if fixture
            .b
            .finality_vote(candidate.previous_anchor)?
            .is_some()
        {
            admitted = true;
            break;
        }
    }
    assert!(admitted, "the signer did not vote once it held the pages");
    assert_eq!(fenced_names(&fixture.b)?, dead_names);
    Ok(())
}

/// A device enrolled while its sponsor is locked on a candidate with an
/// accepted plan is handed that candidate: it fences the packs of the plan
/// before its first write, and nothing it writes is published until the pages
/// are held and the fence is installed.
#[test]
fn directory_sync_enrolled_writer_fences_the_open_candidate_before_it_publishes()
-> Result<(), Box<dyn std::error::Error>> {
    // The first device proposes, and locks on its own candidate.
    let fixture = PlanFixture::with_second_device_above(true)?;
    let (first, second) = (fixture.first(), fixture.second());
    let dead_names = fixture.dead_names();
    let mut candidate = None;
    for _ in 0..256 {
        first.synchronize()?;
        if let Some(found) = fixture
            .a
            .finality_candidates()?
            .into_iter()
            .find(|found| found.plans.iter().any(|plan| plan.accepted))
        {
            if fixture.a.finality_vote(found.previous_anchor)?.is_some() {
                candidate = Some(found);
                break;
            }
        }
        second.synchronize()?;
        fixture
            .clock
            .0
            .fetch_add(4 * FIXTURE_HOUR_MS, Ordering::SeqCst);
    }
    let candidate = candidate.ok_or("the first device did not lock on a candidate with a plan")?;

    let pending = PendingDevice::new("new writer")?;
    let bundle = fixture.a.enroll_device(&pending.request()?)?;
    assert_eq!(bundle.open_candidates, vec![candidate.canonical_bytes()?]);
    // It survives the transport encoding.
    let limits = Default::default();
    let decoded = cipherfs::core::vault::EnrollmentBundle::decode_protobuf(
        &bundle.encode_protobuf(limits)?,
        limits,
    )?;
    assert_eq!(decoded.open_candidates, bundle.open_candidates);
    let head = fixture
        .a
        .finality_head()?
        .ok_or("sponsor has no admitted anchor")?;
    assert_eq!(decoded.anchor_head, Some(head.hash()?));
    let classify = pending.enrollment_archive_carrier_filter(
        &decoded,
        limits,
        head.checkpoint,
        head.previous_anchor,
    )?;
    let mut carriers = Vec::new();
    for tip in fixture.a.local_frontier()? {
        let covered = head
            .frontier
            .iter()
            .find(|position| position.device == tip.device)
            .map_or(0, |position| position.seq);
        for sequence in (covered + 1)..=tip.seq {
            if let Some((_, bytes)) = fixture.a.segment(&tip.device, sequence)?
                && classify(&bytes)?.is_some()
            {
                carriers.push(bytes);
            }
        }
    }
    let c = pending.complete_from_archive_suffix(
        fixture.root.path().join("c"),
        "pw",
        &decoded,
        limits,
        &carriers,
        &mut |name| match fixture.store.get(name) {
            Ok(Fetch::Found(bytes)) => Ok(Some(bytes)),
            Ok(Fetch::NotArrived) => Ok(None),
            Err(error) => Err(cipherfs::core::Error::Other(error.to_string())),
        },
    )?;
    c.set_clock(fixture.clock.clone())?;
    crate::sync::register_store_content_source(&c, fixture.store.clone())?;
    // The plan record is not applied here yet, so the fence waits for it.
    let waiting = c.pending_reclamation_fences()?;
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].plan, candidate.plans[0].plan);
    assert_eq!(waiting[0].page, None);
    assert!(c.reclamation_fenced_packs()?.is_empty());

    // Admit the sponsor's head before staging a write fenced by the open candidate.
    super::configure_test_store(&c, fixture.store.as_ref(), false)?;
    let catch_up = VaultSyncEngine::new(&c, fixture.store.as_ref());
    // The sponsor's head is the anchor that selected the retirement, the
    // second of the chain since grace starts at the confirming one. As in
    // pairing, the device reserves that archived checkpoint, and its rounds
    // materialize it and install the chain below it; they do not install an
    // archived chain otherwise.
    c.start_store_checkpoint_bootstrap(catch_up.store_id()?, head.checkpoint)?;
    for _ in 0..16 {
        if c.enrollment_anchor_pending()?.is_none() {
            break;
        }
        first.synchronize()?;
        catch_up.synchronize()?;
    }
    assert_eq!(c.enrollment_anchor_pending()?, None);
    let hiding = Arc::new(HidingStore {
        inner: fixture.store.clone(),
        hidden: Default::default(),
        hide_plan_pages: std::sync::atomic::AtomicBool::new(true),
    });
    let third = VaultSyncEngine::new(&c, hiding.as_ref());
    c.write_file("first write", b"written after the candidate was signed")?;
    for _ in 0..8 {
        let report = third.synchronize()?;
        assert_eq!(report.uploaded_segments, 0);
        first.synchronize()?;
        fixture
            .clock
            .0
            .fetch_add(FIXTURE_HOUR_MS / 4, Ordering::SeqCst);
    }
    let waiting = c.pending_reclamation_fences()?;
    assert_eq!(waiting.len(), 1);
    assert!(matches!(
        waiting[0].page,
        Some(cipherfs::core::ObjectName::CheckpointData { .. })
    ));
    assert!(!fixture.a.exists("first write")?);

    hiding.hide_plan_pages.store(false, Ordering::SeqCst);
    for _ in 0..16 {
        third.synchronize()?;
        first.synchronize()?;
        fixture
            .clock
            .0
            .fetch_add(FIXTURE_HOUR_MS / 4, Ordering::SeqCst);
        if fixture.a.exists("first write")? {
            break;
        }
    }
    assert!(c.pending_reclamation_fences()?.is_empty());
    assert_eq!(fenced_names(&c)?, dead_names);
    assert_eq!(
        fixture.a.read_file("first write")?,
        b"written after the candidate was signed"
    );
    Ok(())
}

/// Acceptance test for slice S7 of the reclamation work order. Do not weaken
/// its assertions; remove the `ignore` attribute once it passes.
#[test]
fn directory_sync_only_the_reclaimer_of_a_store_deletes_from_it()
-> Result<(), Box<dyn std::error::Error>> {
    use cipherfs::core::storage::{StoreConfig, StoreLocation};
    use cipherfs::core::vault::{ReclaimPhase, StoreReclaimer};
    const HOUR_MS: u64 = 60 * 60 * 1000;
    const STORE_DELAY_MS: u64 = 48 * HOUR_MS;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: STORE_DELAY_MS,
        ..Default::default()
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&a, store.clone())?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    // Both engines run as the daemon runs them without a reclaimer setting.
    super::configure_test_store(&a, store.as_ref(), false)?;
    let first = VaultSyncEngine::new(&a, store.as_ref());
    super::configure_test_store(&b, store.as_ref(), false)?;
    let second = VaultSyncEngine::new(&b, store.as_ref());

    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let old_body = (0..256 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
        .collect::<Vec<_>>();
    a.write_file("document", &old_body)?;
    let old = a.current_path_version("document")?;
    let mut dead = Vec::new();
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let locators = a.known_pack_locators()?;
        let mut uploaded = !locators.is_empty();
        for locator in &locators {
            uploaded &= matches!(store.get(&locator.pack)?, crate::sync::Fetch::Found(_));
        }
        if uploaded {
            dead = locators;
            break;
        }
    }
    assert!(!dead.is_empty(), "the old body was not uploaded");
    let dead_names = dead
        .iter()
        .map(|locator| locator.pack.to_string())
        .collect::<std::collections::BTreeSet<_>>();
    let store_id = first.store_id()?;
    let config = StoreConfig::new(
        store_id,
        StoreLocation::Directory {
            path: root.path().join("store"),
            cloud_folder: false,
        },
    );
    a.add_store(config.clone())?;
    b.add_store(config.clone())?;
    a.write_file("document", b"current")?;
    let mut retired = false;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        match a.purge_version(&old) {
            Ok(_) => {
                retired = true;
                break;
            }
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    assert!(retired, "purge did not publish a retirement");
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);
    let run = |vault: &Vault, apply: bool| {
        crate::sync::reclaim_store(
            &config,
            crate::sync::CredentialContext::environment_default(),
            vault,
            apply,
        )
    };
    let refused = |result: Result<crate::sync::StoreReclaimReport, SyncEngineError>| {
        matches!(
            result,
            Err(SyncEngineError::Core(
                cipherfs::core::Error::PermissionDenied(_)
            ))
        )
    };

    // No device is a reclaimer: ordinary rounds plan nothing, and a run that
    // would delete is refused before it does anything.
    assert_eq!(a.store_reclaimer(&store_id)?, None);
    assert!(
        refused(run(&a, true)),
        "a device that is no reclaimer ran a reclamation"
    );
    for _ in 0..8 {
        let report = first.synchronize()?;
        assert!(report.gc.published_plan.is_none());
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    if let Some(head) = a.finality_head()? {
        assert!(a.reclamation_plans(&head.hash()?)?.is_empty());
    }

    // The first device becomes the reclaimer of the store; the second never is.
    a.set_store_reclaimer(&store_id, Some(StoreReclaimer::SameAccess))?;
    assert_eq!(
        a.store_reclaimer(&store_id)?,
        Some(StoreReclaimer::SameAccess)
    );
    assert_eq!(b.store_reclaimer(&store_id)?, None);
    let mut deleted_packs = 0;
    let mut deleted_bytes = 0;
    let mut plan = None;
    for _ in 0..512 {
        let report = run(&a, true)?;
        deleted_packs += report.gc.deleted_packs;
        deleted_bytes += report.gc.deleted_bytes;
        assert_eq!(second.synchronize()?.gc.deleted_packs, 0);
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let (Some(left), Some(right)) = (a.finality_head()?, b.finality_head()?) else {
            continue;
        };
        if left != right {
            continue;
        }
        plan = a
            .reclamation_plans(&left.hash()?)?
            .into_iter()
            .find(|plan| plan.accepted);
        if plan.is_some() {
            break;
        }
    }
    let plan = plan.ok_or("no anchor accepted a plan of the dead packs")?;
    let superseded = assert_plan_lists_dead_packs_and_superseded(
        &a,
        &a.finality_head()?.ok_or("missing accepting anchor")?,
        &plan,
        &dead_names,
        dead_pack_bytes(dead.iter().map(|locator| &locator.pack))?,
    )?;
    assert_eq!(
        deleted_packs, 0,
        "a pack was deleted before the store delay"
    );

    // A run without `apply` reports the plan and changes nothing, on the
    // reclaimer and on the other device, also once the delay has passed.
    clock
        .0
        .fetch_add(STORE_DELAY_MS + 4 * HOUR_MS, Ordering::SeqCst);
    assert!(refused(run(&b, true)));
    for vault in [&a, &b] {
        let report = run(vault, false)?;
        assert_eq!(report.gc, crate::sync::StoreGcReport::default());
        let status = report
            .plans
            .iter()
            .find(|status| status.plan == plan.plan)
            .ok_or("the run does not report the accepted plan")?;
        assert_eq!(status.store, store_id);
        assert_eq!(status.delete_count, plan.delete_count);
        assert_eq!(status.cursor, 0);
        assert!(status.completion.is_none());
    }
    for locator in &dead {
        assert!(matches!(
            store.get(&locator.pack)?,
            crate::sync::Fetch::Found(_)
        ));
    }

    // Runs with `apply` delete exactly the names of the plan and complete it.
    let mut completed = false;
    for _ in 0..64 {
        let report = run(&a, true)?;
        deleted_packs += report.gc.deleted_packs;
        deleted_bytes += report.gc.deleted_bytes;
        assert_eq!(second.synchronize()?.gc.deleted_packs, 0);
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        if a.reclamation_completion(&plan.plan)?.is_some()
            && b.reclamation_completion(&plan.plan)?.is_some()
        {
            completed = true;
            break;
        }
    }
    assert!(completed, "no completion reached both devices");
    // The report counts packs; the other names of the plan are superseded
    // checkpoint objects, and the bytes count every name.
    assert_eq!(deleted_packs, dead.len() as u64);
    assert_eq!(deleted_bytes, plan.delete_bytes);
    for locator in &dead {
        assert_eq!(store.get(&locator.pack)?, crate::sync::Fetch::NotArrived);
    }
    for name in &superseded {
        assert_eq!(store.get(name)?, crate::sync::Fetch::NotArrived);
    }
    let report = run(&a, false)?;
    let status = report
        .plans
        .iter()
        .find(|status| status.plan == plan.plan)
        .ok_or("the run does not report the completed plan")?;
    assert_eq!(status.phase, Some(ReclaimPhase::Completed));
    assert_eq!(status.cursor, plan.delete_count);
    assert_eq!(
        status.completion.as_ref().map(|(executor, _)| *executor),
        Some(a.device_id()?)
    );
    for vault in [&a, &b] {
        assert_eq!(vault.read_file("document")?, b"current");
    }

    // The setting ends: the device is refused again and its rounds plan nothing.
    a.set_store_reclaimer(&store_id, None)?;
    assert_eq!(a.store_reclaimer(&store_id)?, None);
    assert!(refused(run(&a, true)));
    Ok(())
}

/// Acceptance test for slice S8 of the reclamation work order. Do not weaken
/// its assertions; remove the `ignore` attribute once it passes.
#[test]
fn directory_sync_partly_dead_pack_is_repacked_and_leaves_the_store()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path)?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        store_path,
        Default::default(),
    )?);
    measure_anchored_reclamation("directory", store)
}

#[cfg(feature = "s3")]
#[test]
#[ignore = "requires the owned S3 credential fixture"]
fn s3_anchored_reclamation_capacity() -> Result<(), Box<dyn std::error::Error>> {
    #[derive(serde::Deserialize)]
    struct Ready {
        endpoint_url: String,
    }
    let readiness = std::env::var_os("CIPHERFS_S3_FIXTURE_READY_PATH")
        .ok_or("owned S3 fixture readiness is required")?;
    let ready: Ready = serde_json::from_slice(&std::fs::read(readiness)?)?;
    let port = ready
        .endpoint_url
        .strip_prefix("http://127.0.0.1:")
        .ok_or("owned S3 fixture must use loopback")?
        .parse::<u16>()?;
    assert_ne!(port, 0);
    let config = crate::sync::S3Config {
        bucket: "test-bucket".into(),
        region: "us-east-1".into(),
        endpoint: Some(ready.endpoint_url),
        access_key: "CIPHERFSTESTACCESS0001".into(),
        secret_key: "cipherfs-fixture-only-secret-0001".into(),
        prefix: Some(format!(
            "vault/reclamation-capacity/{}",
            uuid::Uuid::new_v4()
        )),
        use_tls: false,
        ..Default::default()
    };
    let store = crate::sync::S3ObjectStore::new_with_session_token(
        &config,
        Some("cipherfs-fixture-only-session-0001"),
        ObjectStoreLimits::default(),
    )?;
    measure_anchored_reclamation("s3", Arc::new(store))
}

#[cfg(feature = "webdav")]
#[test]
#[ignore = "requires the owned Apache DAV fixture"]
fn webdav_anchored_reclamation_capacity() -> Result<(), Box<dyn std::error::Error>> {
    #[derive(serde::Deserialize)]
    struct Ready {
        endpoint_url: String,
    }
    let readiness = std::env::var_os("CIPHERFS_WEBDAV_FIXTURE_READY_PATH")
        .ok_or("owned WebDAV fixture readiness is required")?;
    let ready: Ready = serde_json::from_slice(&std::fs::read(readiness)?)?;
    let endpoint = reqwest::Url::parse(&ready.endpoint_url)?;
    assert_eq!(endpoint.scheme(), "http");
    assert_eq!(endpoint.host_str(), Some("127.0.0.1"));
    let location = crate::sync::WebDavLocation::new(format!(
        "{}reclamation-capacity-{}/",
        endpoint,
        uuid::Uuid::new_v4()
    ))?;
    let username_secret = "synthetic-webdav-user";
    let password_secret = "synthetic-webdav-password";
    let runtime = tokio::runtime::Runtime::new()?;
    let method = reqwest::Method::from_bytes(b"MKCOL")?;
    let response = runtime.block_on(async {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(std::time::Duration::from_secs(30))
            .build()?
            .request(method, location.endpoint_url())
            .basic_auth(username_secret, Some(password_secret))
            .send()
            .await
    })?;
    assert_eq!(response.status().as_u16(), 201);
    let context = crate::sync::CredentialContext::environment_default()
        .with_static_webdav_credentials_override(
            crate::sync::WebDavCredentialRequest::new(None, location.clone()),
            crate::sync::WebDavCredentials::from_secret_bytes(
                username_secret.as_bytes(),
                password_secret.as_bytes(),
                None,
            )?,
        )?;
    let store = crate::sync::WebDavObjectStore::new_with_credential_context(
        location,
        None,
        context,
        crate::sync::WebDavTransportLimits::default(),
    )?;
    measure_anchored_reclamation("webdav", Arc::new(store))
}

fn measure_anchored_reclamation(
    backend: &str,
    store: Arc<dyn ObjectStore>,
) -> Result<(), Box<dyn std::error::Error>> {
    const HOUR_MS: u64 = 60 * 60 * 1000;
    const STORE_DELAY_MS: u64 = 48 * HOUR_MS;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: STORE_DELAY_MS,
        ..Default::default()
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    let measure = |phase: &str| -> Result<(), Box<dyn std::error::Error>> {
        let mut cursor = None;
        let mut object_bytes = 0u64;
        let mut pack_bytes = 0u64;
        let mut log_bytes = 0u64;
        loop {
            let page = store.list("", cursor.as_deref(), 1000)?;
            for entry in page.entries {
                object_bytes = object_bytes
                    .checked_add(entry.size_bytes)
                    .ok_or("store size overflow")?;
                if entry.name.starts_with("p/") {
                    pack_bytes += entry.size_bytes;
                }
                if entry.name.starts_with("i/") {
                    log_bytes += entry.size_bytes;
                }
            }
            let Some(next) = page.next_after else { break };
            assert!(cursor.as_ref().is_none_or(|before| &next > before));
            cursor = Some(next);
        }
        eprintln!(
            "{}",
            serde_json::json!({
                "backend": backend,
                "phase": phase,
                "object_bytes": object_bytes,
                "pack_bytes": pack_bytes,
                "log_bytes": log_bytes,
            })
        );
        Ok(())
    };
    crate::sync::register_store_content_source(&a, store.clone())?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    super::configure_any_test_store(&a, store.as_ref(), true)?;
    super::configure_any_test_store(&b, store.as_ref(), false)?;
    let first = VaultSyncEngine::new(&a, store.as_ref())
        .with_publication_barrier(true)
        .with_maintenance_options(crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        });
    let second = VaultSyncEngine::new(&b, store.as_ref()).with_publication_barrier(true);
    let store_id = first.store_id()?;

    // Two bodies written before the first round share a pack: a small one
    // that stays and a large one that is retired, so less than half of the
    // pack stays live.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |len: usize| {
        (0..len)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 56) as u8
            })
            .collect::<Vec<_>>()
    };
    let kept_body = random(64 * 1024);
    let old_body = random(256 * 1024);
    a.write_file("kept", &kept_body)?;
    a.write_file("document", &old_body)?;
    let old = a.current_path_version("document")?;
    let kept_units = a
        .content_units("kept")?
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    let old_units = a
        .content_units("document")?
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    assert!(!kept_units.is_empty() && kept_units.is_disjoint(&old_units));
    let mut first_packs = Vec::new();
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let locators = a.known_pack_locators()?;
        let mut uploaded = !locators.is_empty();
        for locator in &locators {
            uploaded &= matches!(store.get(&locator.pack)?, crate::sync::Fetch::Found(_));
        }
        if uploaded {
            first_packs = locators;
            break;
        }
    }
    // Every pack that holds a unit of the retired body must leave the store.
    let leaving = first_packs
        .iter()
        .filter(|locator| {
            locator
                .units()
                .iter()
                .any(|unit| old_units.contains(&unit.0))
        })
        .collect::<Vec<_>>();
    assert!(!leaving.is_empty(), "the old body was not uploaded");
    let partly_dead = leaving
        .iter()
        .filter(|locator| {
            locator
                .units()
                .iter()
                .any(|unit| kept_units.contains(&unit.0))
        })
        .count() as u64;
    assert!(
        partly_dead > 0,
        "the two bodies were not packed together; the test needs another setup"
    );
    let leaving_names = leaving
        .iter()
        .map(|locator| locator.pack.to_string())
        .collect::<std::collections::BTreeSet<_>>();

    // Every unit of the kept body is in the store, at a location the given
    // device knows, with bytes that open as that unit. `outside` also asks that
    // the location is not one of the packs that leave.
    let in_store = |vault: &Vault, outside: bool| -> Result<bool, Box<dyn std::error::Error>> {
        let mut found = std::collections::BTreeSet::new();
        for locator in vault.known_pack_locators()? {
            if outside && leaving_names.contains(&locator.pack.to_string()) {
                continue;
            }
            let crate::sync::Fetch::Found(bytes) = store.get(&locator.pack)? else {
                continue;
            };
            for (hash, offset, length) in &locator.units() {
                let range = bytes
                    .get(*offset as usize..(*offset + *length) as usize)
                    .ok_or("a locator points outside its pack")?;
                if kept_units.contains(hash) && vault.unit_opens_for_test(hash, range)? {
                    found.insert(*hash);
                }
            }
        }
        Ok(found == kept_units)
    };
    assert!(in_store(&a, false)?);

    a.write_file("document", b"current")?;
    a.flush_pending_records()?;
    let mut retired = false;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        match a.purge_version(&old) {
            Ok(_) => {
                retired = true;
                break;
            }
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    assert!(retired, "purge did not publish a retirement");
    // Appendable stores can hold this small workload in unsealed tails.
    // Publish one exact old signed original as a sealed container so the
    // measured compaction has eligible input on every backend.
    let (source_name, source) = a
        .export_segments_since(&[])?
        .into_iter()
        .find(|(name, _)| matches!(name, ObjectName::Segment { seq: 1, .. }))
        .ok_or("no held original for the compaction measurement")?;
    let ObjectName::Segment { device, seq, .. } = source_name else {
        return Err("held original has an unexpected name".into());
    };
    let bytes = cipherfs::core::index::container::encode(&[&source])?;
    let container = ObjectName::segment_container(device, seq, seq, &bytes)?;
    measure("before_expiry")?;
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);

    // Ordinary rounds repack, plan, anchor, wait and delete. At no moment is
    // a unit of the kept body missing from the store.
    let mut repacked = 0;
    let mut deleted_packs = 0;
    let mut measured_repack = false;
    let mut gone = false;
    for _ in 0..512 {
        let report = first.synchronize()?;
        if report.gc.repacked_packs > 0 && !measured_repack {
            measure("after_repacking")?;
            measured_repack = true;
        }
        repacked += report.gc.repacked_packs;
        deleted_packs += report.gc.deleted_packs;
        assert!(
            in_store(&a, false)?,
            "a unit of the kept body has no location in the store"
        );
        assert_eq!(second.synchronize()?.gc.deleted_packs, 0);
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        gone = true;
        for locator in &leaving {
            gone &= store.get(&locator.pack)? == crate::sync::Fetch::NotArrived;
        }
        if gone {
            break;
        }
    }
    assert!(gone, "a partly dead pack never left the store");
    assert!(repacked >= partly_dead);
    assert_eq!(deleted_packs, leaving.len() as u64);
    measure("after_anchored_deletion")?;
    assert!(measured_repack);

    // Both devices learn the completion and read the kept body from packs
    // outside those that left.
    let mut settled = false;
    let mut reader_progress = SyncReport::default();
    for _ in 0..128 {
        first.synchronize()?;
        reader_progress = second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let complete = |vault: &Vault| -> cipherfs::core::Result<bool> {
            Ok(vault
                .reclamation_status()?
                .iter()
                .any(|status| status.store == store_id && status.completion.is_some()))
        };
        if complete(&a)? && complete(&b)? && in_store(&b, true)? {
            settled = true;
            break;
        }
    }
    assert!(
        settled,
        "retirement did not settle: writer completion={}, reader completion={}, reader survivor={}, writer anchor={:?}, reader anchor={:?}, reader checkpoint deferred={}, pending segments={}, rejected segments={}",
        a.reclamation_status()?
            .iter()
            .any(|status| status.store == store_id && status.completion.is_some()),
        b.reclamation_status()?
            .iter()
            .any(|status| status.store == store_id && status.completion.is_some()),
        in_store(&b, true)?,
        a.finality_head()?.map(|head| head.height),
        b.finality_head()?.map(|head| head.height),
        reader_progress.checkpoint_deferred,
        reader_progress.pending_segments,
        reader_progress.rejected_segments,
    );
    assert!(in_store(&a, true)?);
    for vault in [&a, &b] {
        assert_eq!(vault.read_file("kept")?, kept_body);
        assert_eq!(vault.read_file("document")?, b"current");
    }
    a.maintain_retirements()?;
    store.put(&container, &mut bytes.as_slice())?;
    measure("before_compaction")?;
    let mut compaction = crate::sync::gc::StoreGcReport::default();
    assert!(crate::sync::gc::collect_covered_log_containers(
        &a,
        store.as_ref(),
        store.as_ref(),
        store_id,
        Default::default(),
        &mut std::collections::BTreeMap::new(),
        &mut compaction,
    )?);
    assert!(compaction.deleted_segments > 0);
    assert_eq!(store.get(&container)?, crate::sync::Fetch::NotArrived);
    measure("after_compaction")?;
    Ok(())
}

/// A directory store that counts every read of a whole pack and has no
/// streaming read, as a store kind without one.
struct RangeReadStore {
    inner: Arc<crate::sync::DirectoryObjectStore>,
    whole_pack_reads: AtomicU64,
}
impl ObjectStore for RangeReadStore {
    fn supports_range(&self) -> bool {
        self.inner.supports_range()
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.inner.read_descriptor()
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        self.inner.create_descriptor(bytes)
    }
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
    ) -> ObjectStoreResult<crate::sync::IndexAppendReport> {
        self.inner
            .append_index(device, through_seq, return_start, segment)
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<crate::sync::IndexTail>> {
        self.inner.list_index_tails()
    }
    fn read_index_tail(&self, tail: &crate::sync::IndexTail) -> ObjectStoreResult<Fetch> {
        self.inner.read_index_tail(tail)
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn put(
        &self,
        name: &cipherfs::core::ObjectName,
        payload: &mut dyn std::io::Read,
    ) -> ObjectStoreResult<PutResult> {
        self.inner.put(name, payload)
    }
    fn get(&self, name: &cipherfs::core::ObjectName) -> ObjectStoreResult<Fetch> {
        if name.pack_id().is_some() {
            self.whole_pack_reads.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.get(name)
    }
    fn get_to_writer(
        &self,
        name: &cipherfs::core::ObjectName,
        _output: &mut (dyn std::io::Write + Send),
    ) -> ObjectStoreResult<bool> {
        if name.pack_id().is_some() {
            self.whole_pack_reads.fetch_add(1, Ordering::SeqCst);
        }
        Err(crate::sync::ObjectStoreError::Unsupported(
            "streaming object reads",
        ))
    }
    fn get_range(
        &self,
        name: &cipherfs::core::ObjectName,
        offset_bytes: u64,
        length_bytes: u64,
    ) -> ObjectStoreResult<Fetch> {
        self.inner.get_range(name, offset_bytes, length_bytes)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.inner.list(prefix, after, size)
    }
    fn delete(&self, name: &cipherfs::core::ObjectName) -> ObjectStoreResult<()> {
        self.inner.delete(name)
    }
}

/// Acceptance test for slice S9 of the reclamation work order. Do not weaken
/// its assertions; remove the `ignore` attribute once it passes.
#[test]
fn directory_sync_reclaimer_reads_no_whole_pack_to_repack_or_delete()
-> Result<(), Box<dyn std::error::Error>> {
    use cipherfs::core::storage::{StoreConfig, StoreLocation};
    use cipherfs::core::vault::StoreReclaimer;
    const HOUR_MS: u64 = 60 * 60 * 1000;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: 48 * HOUR_MS,
        ..Default::default()
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&a, store.clone())?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    // The reclaimer reaches the store only through the counting handle.
    let counted = RangeReadStore {
        inner: store.clone(),
        whole_pack_reads: AtomicU64::new(0),
    };
    let first = VaultSyncEngine::new(&a, &counted);
    let second = VaultSyncEngine::new(&b, store.as_ref());
    let store_id = first.store_id()?;
    let config = StoreConfig::new(
        store_id,
        StoreLocation::Directory {
            path: root.path().join("store"),
            cloud_folder: false,
        },
    );
    a.add_store(config.clone())?;
    b.add_store(config)?;
    a.set_store_reclaimer(&store_id, Some(StoreReclaimer::SameAccess))?;

    let mut state = 0x243f_6a88_85a3_08d3_u64;
    let mut random = |len: usize| {
        (0..len)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 56) as u8
            })
            .collect::<Vec<_>>()
    };
    let kept_body = random(64 * 1024);
    let old_body = random(256 * 1024);
    a.write_file("kept", &kept_body)?;
    a.write_file("document", &old_body)?;
    let old = a.current_path_version("document")?;
    let old_units = a
        .content_units("document")?
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    let kept_units = a
        .content_units("kept")?
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    let mut leaving = Vec::new();
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        let locators = a.known_pack_locators()?;
        let mut uploaded = !locators.is_empty();
        for locator in &locators {
            uploaded &= matches!(store.get(&locator.pack)?, crate::sync::Fetch::Found(_));
        }
        if uploaded {
            leaving = locators
                .into_iter()
                .filter(|locator| {
                    locator
                        .units()
                        .iter()
                        .any(|unit| old_units.contains(&unit.0))
                })
                .collect();
            break;
        }
    }
    assert!(
        leaving.iter().any(|locator| locator
            .units()
            .iter()
            .any(|unit| kept_units.contains(&unit.0))),
        "the two bodies were not packed together; the test needs another setup"
    );

    a.write_file("document", b"current")?;
    let mut retired = false;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        match a.purge_version(&old) {
            Ok(_) => {
                retired = true;
                break;
            }
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    assert!(retired, "purge did not publish a retirement");
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);

    let mut gone = false;
    for _ in 0..512 {
        first.synchronize()?;
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        gone = true;
        for locator in &leaving {
            gone &= store.get(&locator.pack)? == crate::sync::Fetch::NotArrived;
        }
        if gone {
            break;
        }
    }
    assert!(
        gone,
        "a partly dead pack never left a store that has no streaming read"
    );
    assert_eq!(
        counted.whole_pack_reads.load(Ordering::SeqCst),
        0,
        "the reclaimer read a whole pack"
    );
    for vault in [&a, &b] {
        assert_eq!(vault.read_file("kept")?, kept_body);
        assert_eq!(vault.read_file("document")?, b"current");
    }
    Ok(())
}

/// Acceptance test for slice S10 of the reclamation work order. Do not weaken
/// its assertions; remove the `ignore` attribute once it passes.
#[cfg(feature = "iroh-p2p")]
#[test]
fn directory_sync_device_enrolled_after_an_anchor_admits_it_and_signs()
-> Result<(), Box<dyn std::error::Error>> {
    const HOUR_MS: u64 = 60 * 60 * 1000;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_vault_policy(cipherfs::core::VaultPolicy {
        offline_member_max_ms: crate::core::DAY_MS,
        ..a.vault_policy()?
    })?;
    let pending = PendingDevice::new("absent signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    b.write_file("before", b"written before the absence")?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&a, store.clone())?;
    // A low checkpoint threshold makes an anchor due in every round.
    let options = crate::sync::StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    super::configure_any_test_store(&a, store.as_ref(), false)?;
    let first = VaultSyncEngine::new(&a, store.as_ref()).with_maintenance_options(options);
    super::configure_any_test_store(&b, store.as_ref(), false)?;
    let second = VaultSyncEngine::new(&b, store.as_ref()).with_maintenance_options(options);
    a.add_store(cipherfs::core::storage::StoreConfig::new(
        first.store_id()?,
        cipherfs::core::storage::StoreLocation::Directory {
            path: root.path().join("store"),
            cloud_folder: false,
        },
    ))?;
    for _ in 0..8 {
        second.synchronize()?;
        first.synchronize()?;
    }
    assert_eq!(a.read_file("before")?, b"written before the absence");

    // The second device goes away; past the limit an anchor closes its chain.
    let absent = b.device_id()?;
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);
    let mut declared = false;
    for _ in 0..32 {
        declared |= first
            .synchronize()?
            .dormant_declared_devices
            .contains(&absent);
        clock.0.fetch_add(HOUR_MS, Ordering::SeqCst);
        if declared && a.finality_head()?.is_some() {
            break;
        }
    }
    let first_anchor = a
        .finality_head()?
        .ok_or("no anchor closed the absent device")?;
    assert!(declared);

    // A third device is enrolled after that anchor.
    let pending = PendingDevice::new("later writer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    first.synchronize()?;
    let c = crate::sync::pairing::complete_enrollment(
        pending,
        root.path().join("c"),
        "pw",
        enrollment,
        Default::default(),
    )?;
    assert_eq!(
        c.finality_head()?.map(|head| head.hash()).transpose()?,
        Some(first_anchor.hash()?),
    );
    c.set_clock(clock.clone())?;
    // The join ran on the real clock, days behind the test clock, so its
    // segments look past the offline limit. A record on the test clock
    // keeps the device's newest position current from its first upload;
    // otherwise a round that uploads only the join gets it declared dormant.
    c.write_file("joined", b"written on the test clock")?;
    crate::sync::register_store_content_source(&c, store.clone())?;
    super::configure_any_test_store(&c, store.as_ref(), false)?;
    let third = VaultSyncEngine::new(&c, store.as_ref()).with_maintenance_options(options);

    // Make the next anchor due, then keep each round inside the offline limit.
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);
    let mut admitted_first = false;
    let mut signed_next = false;
    for _ in 0..40 {
        first.synchronize()?;
        third.synchronize()?;
        clock.0.fetch_add(HOUR_MS, Ordering::SeqCst);
        let (Some(left), Some(right)) = (a.finality_head()?, c.finality_head()?) else {
            continue;
        };
        admitted_first = true;
        if left.height > first_anchor.height && left.hash()? == right.hash()? {
            signed_next = true;
            break;
        }
    }
    assert!(
        admitted_first,
        "the device enrolled after an anchor never admitted it"
    );
    assert!(
        signed_next,
        "no anchor followed the enrollment of the third device"
    );
    c.write_file("mine", b"written by the later device")?;
    for _ in 0..16 {
        third.synchronize()?;
        first.synchronize()?;
        clock.0.fetch_add(HOUR_MS, Ordering::SeqCst);
    }
    assert_eq!(a.read_file("mine")?, b"written by the later device");
    assert_eq!(c.read_file("before")?, b"written before the absence");
    Ok(())
}

#[cfg(feature = "iroh-p2p")]
#[test]
fn directory_sync_fetches_checkpoint_for_anchor_before_enrollment()
-> Result<(), Box<dyn std::error::Error>> {
    const HOUR_MS: u64 = 60 * 60 * 1000;
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_vault_policy(cipherfs::core::VaultPolicy {
        offline_member_max_ms: crate::core::DAY_MS,
        ..a.vault_policy()?
    })?;
    let pending = PendingDevice::new("absent signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    b.write_file("before", b"written before the absence")?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&a, store.clone())?;
    // A low checkpoint threshold makes an anchor due in every round.
    let options = crate::sync::StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    super::configure_any_test_store(&a, store.as_ref(), false)?;
    let first = VaultSyncEngine::new(&a, store.as_ref()).with_maintenance_options(options);
    super::configure_any_test_store(&b, store.as_ref(), false)?;
    let second = VaultSyncEngine::new(&b, store.as_ref()).with_maintenance_options(options);
    a.add_store(cipherfs::core::storage::StoreConfig::new(
        first.store_id()?,
        cipherfs::core::storage::StoreLocation::Directory {
            path: root.path().join("store"),
            cloud_folder: false,
        },
    ))?;

    for _ in 0..8 {
        second.synchronize()?;
        first.synchronize()?;
    }
    assert_eq!(a.read_file("before")?, b"written before the absence");

    // The second device goes away; past the limit an anchor closes its chain.
    let absent = b.device_id()?;
    clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);
    let mut declared = false;
    for _ in 0..32 {
        declared |= first
            .synchronize()?
            .dormant_declared_devices
            .contains(&absent);
        clock.0.fetch_add(HOUR_MS, Ordering::SeqCst);
        if declared && a.finality_head()?.is_some() {
            break;
        }
    }
    let first_anchor = a
        .finality_head()?
        .ok_or("no anchor closed the absent device")?;
    assert!(declared);

    // A third device is enrolled after that anchor.
    let pending = PendingDevice::new("later writer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    first.synchronize()?;
    assert!(matches!(
        store.get(&first_anchor.checkpoint)?,
        Fetch::Found(_)
    ));
    let c = crate::sync::pairing::complete_enrollment(
        pending,
        root.path().join("c"),
        "pw",
        enrollment,
        Default::default(),
    )?;
    assert_eq!(
        c.finality_head()?.map(|head| head.hash()).transpose()?,
        Some(first_anchor.hash()?)
    );
    Ok(())
}

#[cfg(feature = "iroh-p2p")]
#[test]
fn directory_sync_enrollment_anchor_requires_the_exact_admitted_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let sponsor = Vault::create(root.path().join("sponsor"), "pw")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    sponsor.set_clock(clock.clone())?;
    let pending = PendingDevice::new("before any anchor")?;
    let bundle = sponsor.enroll_device(&pending.request()?)?;
    assert_eq!(bundle.anchor_head, None);
    let bundle = cipherfs::core::vault::EnrollmentBundle::decode_protobuf(
        &bundle.encode_protobuf(Default::default())?,
        Default::default(),
    )?;
    let old = pending.complete(root.path().join("old"), "pw", &bundle, Default::default())?;
    old.write_file("before", b"no checkpoint required")?;

    sponsor.set_vault_policy(cipherfs::core::VaultPolicy {
        offline_member_max_ms: crate::core::DAY_MS,
        ..sponsor.vault_policy()?
    })?;
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path)?;
    let store = crate::sync::DirectoryObjectStore::open(&store_path, Default::default())?;
    let options = crate::sync::StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    super::configure_any_test_store(&sponsor, &store, false)?;
    let source = VaultSyncEngine::new(&sponsor, &store).with_maintenance_options(options);
    super::configure_any_test_store(&old, &store, false)?;
    let old_sync = VaultSyncEngine::new(&old, &store).with_maintenance_options(options);
    sponsor.add_store(cipherfs::core::storage::StoreConfig::new(
        source.store_id()?,
        cipherfs::core::storage::StoreLocation::Directory {
            path: store_path,
            cloud_folder: false,
        },
    ))?;

    for _ in 0..4 {
        old_sync.synchronize()?;
        source.synchronize()?;
    }
    clock.0.fetch_add(2 * 24 * 60 * 60 * 1000, Ordering::SeqCst);
    for _ in 0..24 {
        source.synchronize()?;
        if sponsor.finality_head()?.is_some() {
            break;
        }
    }
    let anchor = sponsor.finality_head()?.ok_or("no anchor")?.hash()?;

    let pending = PendingDevice::new("with an anchor")?;
    let bundle = sponsor.enroll_device(&pending.request()?)?;
    assert_eq!(bundle.anchor_head, Some(anchor));
    let bundle = cipherfs::core::vault::EnrollmentBundle::decode_protobuf(
        &bundle.encode_protobuf(Default::default())?,
        Default::default(),
    )?;
    let path = root.path().join("joining");
    source.synchronize()?;
    let joiner = crate::sync::pairing::complete_enrollment(
        pending,
        path.clone(),
        "pw",
        bundle,
        Default::default(),
    )?;
    assert_eq!(
        joiner
            .finality_head()?
            .map(|head| head.hash())
            .transpose()?,
        Some(anchor)
    );
    drop(joiner);
    let joiner = Vault::open(&path, "pw")?;
    assert_eq!(joiner.enrollment_anchor_pending()?, None);
    joiner.write_file("mine", b"after admission")?;

    let off_chain = [7; 32];
    assert_ne!(off_chain, anchor);
    let pending = PendingDevice::new("with an unrelated anchor")?;
    let mut bundle = sponsor.enroll_device(&pending.request()?)?;
    bundle.anchor_head = Some(off_chain);
    let rejected = root.path().join("other");
    source.synchronize()?;
    assert!(
        crate::sync::pairing::complete_enrollment(
            pending,
            rejected.clone(),
            "pw",
            bundle,
            Default::default(),
        )
        .is_err()
    );
    assert!(!rejected.join("metadata.redb").exists());
    Ok(())
}

#[test]
fn directory_store_recovery_join_admits_anchor_chain_before_writing()
-> Result<(), Box<dyn std::error::Error>> {
    directory_store_recovery_join_with_anchor_chain(false)
}

#[test]
fn directory_store_recovery_join_after_key_rotation() -> Result<(), Box<dyn std::error::Error>> {
    directory_store_recovery_join_with_anchor_chain(true)
}

fn directory_store_recovery_join_with_anchor_chain(
    rotate: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .finish();
    let _trace = tracing::subscriber::set_default(subscriber);
    let root = tempfile::tempdir()?;
    let (sponsor, previous_recovery) =
        Vault::create_with_recovery_key(root.path().join("source"), "pw")?;
    sponsor.set_write_options(cipherfs::core::VaultWriteOptions {
        chunking: cipherfs::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 4,
        },
        ..sponsor.write_options()?
    })?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    sponsor.set_clock(clock.clone())?;
    sponsor.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: 100,
        local_drop_margin_ms: 100,
        ..Default::default()
    })?;
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path)?;
    // Keep the normal directory store, with a small tail so the manifest
    // carrier seals before the anchor's covered-log collector runs.
    let store = Arc::new(
        crate::sync::DirectoryObjectStore::open(&store_path, Default::default())?
            .with_index_container_target_bytes(65_536)?,
    );
    crate::sync::register_store_content_source(&sponsor, store.clone())?;
    let options = crate::sync::StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    let source = VaultSyncEngine::new(&sponsor, store.as_ref()).with_maintenance_options(options);
    let store_id = source.store_id()?;
    sponsor.add_store(cipherfs::core::storage::StoreConfig::new(
        store_id,
        cipherfs::core::storage::StoreLocation::Directory {
            path: store_path,
            cloud_folder: false,
        },
    ))?;
    let index_only = VaultSyncEngine::new(&sponsor, store.as_ref()).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            checkpoint_publication_enabled: false,
            ..options
        },
    );
    index_only.synchronize()?;
    let (previous_name, _) = sponsor
        .recovery_envelope(Default::default())?
        .ok_or("missing previous recovery envelope")?;
    let publish_checkpoint = || -> Result<_, Box<dyn std::error::Error>> {
        let publication = sponsor.reserve_checkpoint_publication()?;
        let mut build = sponsor.start_checkpoint_input_build(publication, Default::default())?;
        for round in 0..64 {
            if build.step()?.complete {
                break;
            }
            assert!(round < 63);
        }
        for round in 0..64 {
            if build
                .build_shards_step(Default::default(), Default::default())?
                .root
                .is_some()
            {
                break;
            }
            assert!(round < 63);
        }
        let manifest = build.prepare_manifest(Default::default())?;
        for _ in 0..64 {
            if source
                .publish_checkpoint_step(publication)?
                .progress
                .complete
            {
                return Ok(manifest);
            }
        }
        Err("checkpoint publication did not complete".into())
    };
    let exact_cut = VaultSyncEngine::new(&sponsor, store.as_ref()).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            checkpoint_min_interval_ms: u64::MAX,
            ..options
        },
    );
    let obsolete = publish_checkpoint()?;
    // A single leaf of distinct units is large enough to seal the tail
    // and still travels in the first version's signed source.
    let shared_body = (0..3_000u32).flat_map(u32::to_be_bytes).collect::<Vec<_>>();
    sponsor.write_file("manifest-carrier", &shared_body)?;
    sponsor.flush_pending_records()?;
    let first_manifest_version = sponsor.head("manifest-carrier")?.version;
    let initial = sponsor.local_frontier()?;
    let author = sponsor.device_id()?;
    let first_manifest_position = initial
        .iter()
        .find(|position| position.device == author)
        .copied()
        .ok_or("missing first manifest carrier position")?;
    let (identity, first_manifest_wire) = sponsor
        .segment(&author, first_manifest_position.seq)?
        .ok_or("missing first manifest carrier")?;
    assert!(identity.matches_payload(&first_manifest_wire));
    assert_eq!(
        cipherfs::core::index::segment::segment_hash(&first_manifest_wire),
        first_manifest_position.hash
    );
    let first_source = sponsor
        .inspect_checkpoint_source_envelope(identity, &first_manifest_wire)?
        .ok_or("cannot open the original manifest carrier")?;
    assert!(
        first_source
            .records
            .iter()
            .any(|record| { matches!(record, cipherfs::core::index::IndexRecord::Manifest(_)) })
    );
    assert!(first_source.records.iter().any(|record| {
        matches!(record, cipherfs::core::index::IndexRecord::Version(version)
            if version.id == first_manifest_version)
    }));
    sponsor.copy_file("manifest-carrier", "manifest-copy")?;
    sponsor.flush_pending_records()?;
    let new_version = sponsor.head("manifest-copy")?.version;
    assert_ne!(first_manifest_version, new_version);
    let known = initial
        .iter()
        .map(|position| (position.device, position.seq))
        .collect::<Vec<_>>();
    let mut copied_version = false;
    for (name, wire) in sponsor.export_segments_since(&known)? {
        let segment = sponsor
            .inspect_checkpoint_source_envelope(name, &wire)?
            .ok_or("cannot open the signed copy")?;
        for record in segment.records {
            assert!(!matches!(
                record,
                cipherfs::core::index::IndexRecord::Manifest(_)
            ));
            copied_version |= matches!(record, cipherfs::core::index::IndexRecord::Version(version)
                if version.id == new_version);
        }
    }
    assert!(copied_version);
    assert_eq!(
        sponsor.content_units("manifest-carrier")?,
        sponsor.content_units("manifest-copy")?
    );
    sponsor.write_file("manifest-carrier", b"last")?;
    sponsor.delete_file("manifest-carrier")?;
    sponsor.flush_pending_records()?;
    index_only.synchronize()?;
    let mut uploaded_carrier = false;
    crate::sync::archive_store::visit_suffix(store.as_ref(), &[], &mut |wire| {
        uploaded_carrier |=
            cipherfs::core::index::segment::segment_hash(wire) == first_manifest_position.hash;
        Ok(())
    })?;
    assert!(
        uploaded_carrier,
        "original manifest carrier was not uploaded"
    );
    let index = store.list("i/", None, 1000)?;
    let sealed_carrier = index.entries.iter().any(|entry| {
        matches!(
            cipherfs::core::ObjectName::parse(&entry.name),
            Some(cipherfs::core::ObjectName::SegmentContainer { device, first, last, .. })
                if device == author && (first..=last).contains(&first_manifest_position.seq)
        )
    });
    assert!(sealed_carrier, "original manifest carrier was not sealed");
    let retired_manifest = sponsor
        .purge_version(&first_manifest_version)?
        .ok_or("first manifest version was not selected for retirement")?;
    let mut anchored = Vec::new();
    let mut equal = None;
    let mut recovery = None;
    for height in 1..=5 {
        if rotate && height == 5 {
            recovery = Some(sponsor.rotate_recovery_key()?);
        }
        sponsor.write_file(&format!("before-{height}"), b"anchored")?;
        sponsor.flush_pending_records()?;
        if height == 5 {
            index_only.synchronize()?;
            equal = Some(publish_checkpoint()?);
            // Leave the equal-cut manifest older than another publication.
            publish_checkpoint()?;
        }
        clock.0.fetch_add(25 * 60 * 60 * 1000, Ordering::SeqCst);
        // At the final height both same-cut checkpoints are already on the
        // store. Keep that exact cut while the engine verifies and votes.
        let engine = if height == 5 { &exact_cut } else { &source };
        for _ in 0..32 {
            engine.synchronize()?;
            if sponsor
                .finality_head()?
                .is_some_and(|head| head.height == height)
            {
                break;
            }
        }
        assert_eq!(
            sponsor.finality_head()?.map(|head| head.height),
            Some(height)
        );
        anchored.push(sponsor.finality_head()?.ok_or("no anchor")?);
    }
    source.synchronize()?;
    let head = sponsor.finality_head()?.ok_or("no anchor")?.hash()?;
    let equal = equal.ok_or("no alternate checkpoint")?;
    let head_anchor = anchored.last().ok_or("no head")?;
    assert_eq!(
        sponsor.retirement_finalization_targets(&retired_manifest)?,
        Some(vec![first_manifest_version])
    );
    assert!(head_anchor.frontier.iter().any(|position| {
        position.device == first_manifest_position.device
            && position.seq > first_manifest_position.seq
    }));
    assert!(crate::sync::archive_store::fetch(store.as_ref(), &head_anchor.checkpoint)?.is_some());
    let mut carriers = Vec::new();
    crate::sync::archive_store::visit_suffix(
        store.as_ref(),
        &head_anchor.frontier,
        &mut |bytes| {
            let header = crate::core::index::segment::verify_signature(bytes)?;
            assert!(
                head_anchor
                    .frontier
                    .iter()
                    .all(|tip| tip.device != header.device || tip.seq < header.seq)
            );
            carriers.push(bytes.to_vec());
            Ok(())
        },
    )?;
    assert!(carriers.len() >= 2);
    assert_ne!(equal.name(), head_anchor.checkpoint);
    let claim = sponsor
        .inspect_checkpoint_manifest_claim(equal.name(), equal.bytes(), Default::default())?
        .ok_or("missing alternate checkpoint key")?;
    assert_eq!(claim.manifest.frontier, head_anchor.frontier);
    crate::sync::prune_checkpoints_with_grace(
        store.as_ref(),
        &sponsor,
        true,
        std::time::Duration::ZERO,
    )?;
    assert!(matches!(store.get(&obsolete.name())?, Fetch::NotArrived));
    assert!(matches!(store.get(&equal.name())?, Fetch::Found(_)));
    for anchor in &anchored {
        assert!(matches!(store.get(&anchor.checkpoint)?, Fetch::Found(_)));
        for page in sponsor.finality_retention_page_names(&anchor.canonical_bytes()?)? {
            assert!(matches!(store.get(&page)?, Fetch::Found(_)));
        }
        let manifest_pages = sponsor.retained_manifest_page_names(anchor)?;
        assert!(!manifest_pages.is_empty());
        for page in manifest_pages {
            assert!(matches!(store.get(&page)?, Fetch::Found(_)));
        }
    }
    let mut compacted = crate::sync::gc::StoreGcReport::default();
    assert!(crate::sync::gc::collect_covered_log_containers(
        &sponsor,
        store.as_ref(),
        store.as_ref(),
        store_id,
        Default::default(),
        &mut std::collections::BTreeMap::new(),
        &mut compacted,
    )?);
    assert!(compacted.deleted_segments > 0);
    crate::sync::archive_store::visit_suffix(store.as_ref(), &[], &mut |wire| {
        assert_ne!(
            cipherfs::core::index::segment::segment_hash(wire),
            first_manifest_position.hash,
            "original manifest carrier is still available as ordinary log"
        );
        Ok(())
    })?;
    if !rotate
        && let Some(target) = std::env::var_os("CIPHERFS_RETIRED_MANIFEST_STORE_FIXTURE_PATH")
    {
        let target = std::path::PathBuf::from(target);
        std::fs::create_dir(&target)?;
        super::reclaim_tests::copy_tree(&root.path().join("store"), &target.join("store"))?;
        std::fs::write(target.join("expected-body"), &shared_body)?;
        std::fs::write(
            target.join("recovery-key.txt"),
            previous_recovery.to_text().expose_secret(),
        )?;
        std::fs::write(
            target.join("init-info.json"),
            serde_json::to_vec(&serde_json::json!({
                "format": "cipherfs-init-info",
                "version": 1,
                "trust_anchor": sponsor.init_info()?.trust_anchor,
                "stores": [],
            }))?,
        )?;
    }
    let credentials =
        crate::sync::CredentialContext::new(Arc::new(crate::sync::MemoryCredentialProvider::new()));
    let init = sponsor.init_info()?;
    let join = |path, key, limits| {
        crate::sync::join_with_recovery_key_with_credential_context_and_maintenance(
            path,
            "pw",
            "recovered",
            &init,
            key,
            credentials.clone(),
            limits,
            options,
        )
    };
    let existing = root.path().join("existing-recovery-target");
    std::fs::create_dir(&existing)?;
    std::fs::write(existing.join("keep"), b"unrelated original bytes")?;
    assert!(matches!(
        join(
            existing.clone(),
            recovery.as_ref().unwrap_or(&previous_recovery),
            Default::default()
        ),
        Err(crate::sync::SyncEngineError::Core(
            crate::core::Error::AlreadyExists(_)
        ))
    ));
    assert_eq!(
        std::fs::read(existing.join("keep"))?,
        b"unrelated original bytes"
    );
    assert_eq!(std::fs::read_dir(&existing)?.count(), 1);
    let over_budget = root.path().join("over-budget-recovery");
    let (current_name, envelope) = sponsor
        .recovery_envelope(Default::default())?
        .ok_or("missing recovery envelope")?;
    let current_key = recovery.as_ref().unwrap_or(&previous_recovery);
    let limit = crate::core::LogicalArtifactLimits::new(envelope.len() as u64 - 1)?;
    assert!(join(over_budget.clone(), current_key, limit).is_err());
    assert!(!over_budget.exists());

    if rotate {
        assert_ne!(previous_name, current_name);
        assert!(matches!(store.get(&previous_name)?, Fetch::Found(_)));
        assert!(matches!(store.get(&current_name)?, Fetch::Found(_)));
        let stale = root.path().join("stale-recovery");
        let rejected = join(stale.clone(), &previous_recovery, Default::default()).err();
        assert!(
            matches!(
                rejected,
                Some(crate::sync::SyncEngineError::Core(
                    crate::core::Error::InvalidPassword
                ))
            ),
            "Unexpected stale recovery result: {rejected:?}"
        );
        assert!(!stale.exists());
    }
    let joined = join(root.path().join("joined"), current_key, Default::default())
        .map_err(|error| format!("Current recovery key could not join: {error}"))?;
    assert_eq!(
        joined
            .finality_head()?
            .map(|anchor| anchor.hash())
            .transpose()?,
        Some(head)
    );
    assert_eq!(joined.read_file("before-1")?, b"anchored");
    assert_eq!(joined.head("manifest-copy")?.version, new_version);
    assert_eq!(joined.read_file("manifest-copy")?, shared_body);
    joined.write_file("after", b"written after anchor admission")?;
    let receiver = VaultSyncEngine::new(&joined, store.as_ref()).with_maintenance_options(options);
    for _ in 0..12 {
        receiver.synchronize()?;
        source.synchronize()?;
        if sponsor.read_file("after").is_ok() {
            break;
        }
    }
    assert_eq!(
        sponsor.read_file("after")?,
        b"written after anchor admission"
    );
    #[cfg(feature = "iroh-p2p")]
    {
        let pending =
            PendingDevice::new("cold manifest reader")?.with_role(cipherfs::core::Role::Partial);
        let bundle = sponsor.enroll_device(&pending.request()?)?;
        source.synchronize()?;
        let partial = crate::sync::pairing::complete_enrollment(
            pending,
            root.path().join("cold-manifest-reader"),
            "pw",
            bundle,
            Default::default(),
        )?;
        assert_eq!(partial.role()?, cipherfs::core::Role::Partial);
        assert_eq!(partial.head("manifest-copy")?.version, new_version);
        assert_eq!(partial.read_file("manifest-copy")?, shared_body);
    }
    Ok(())
}

#[test]
fn directory_anchor_shown_after_checkpoint_release() -> Result<(), Box<dyn std::error::Error>> {
    release_checkpoint_fixture(false)
}

#[test]
fn directory_anchor_missing_order_source() -> Result<(), Box<dyn std::error::Error>> {
    release_checkpoint_fixture(true)
}

fn release_checkpoint_fixture(missing_source: bool) -> Result<(), Box<dyn std::error::Error>> {
    let _trace = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_test_writer()
            .finish(),
    );
    let root = tempfile::tempdir()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(
        now.saturating_sub(365 * 24 * 60 * 60 * 1000),
    )));
    let a = Vault::create_with_clock(root.path().join("a"), "pw", clock.clone())?;
    let recovery = a.set_up_recovery_key()?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: 60 * 60 * 1000,
        local_drop_margin_ms: 60 * 60 * 1000,
        store_gc_delay_ms: 60 * 60 * 1000,
        ..Default::default()
    })?;
    let peer = if missing_source {
        let pending = PendingDevice::new("second witness")?;
        let enrollment = a.enroll_device(&pending.request()?)?;
        let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
        b.set_clock(clock.clone())?;
        let pending = PendingDevice::new("page carrier")?;
        let enrollment = a.enroll_device(&pending.request()?)?;
        let c = pending.complete(root.path().join("c"), "pw", &enrollment, Default::default())?;
        c.set_clock(clock.clone())?;
        Some((b, c))
    } else {
        None
    };
    let directory = root.path().join("store");
    std::fs::create_dir(&directory)?;
    let store = Arc::new(
        crate::sync::DirectoryObjectStore::open(&directory, Default::default())?
            .with_index_container_target_bytes(65_536)?,
    );
    crate::sync::register_store_content_source(&a, store.clone())?;
    let id = super::configure_test_store(&a, &store, true)?;
    let make_engine = |execute| {
        VaultSyncEngine::new(&a, store.as_ref()).with_maintenance_options(
            crate::sync::StoreMaintenanceOptions {
                garbage_collection_enabled: execute,
                checkpoint_min_new_segments_count: 1,
                checkpoint_min_interval_ms: 0,
                ..Default::default()
            },
        )
    };
    let engine = make_engine(!missing_source);
    // After H1 any Full signer can become the default proposer.
    let sync_peer = |peer: &Vault| {
        VaultSyncEngine::new(peer, store.as_ref())
            .with_maintenance_options(crate::sync::StoreMaintenanceOptions {
                garbage_collection_enabled: false,
                checkpoint_min_new_segments_count: 1,
                checkpoint_min_interval_ms: 0,
                ..Default::default()
            })
            .synchronize()
    };
    let mut gap = None;
    if let Some((b, c)) = &peer {
        crate::sync::register_store_content_source(b, store.clone())?;
        super::configure_test_store(b, &store, false)?;
        crate::sync::register_store_content_source(c, store.clone())?;
        super::configure_test_store(c, &store, false)?;
        a.write_file("repeated", b"restorable")?;
        let original = a.head("repeated")?.version;
        a.write_file("repeated", b"intermediate")?;
        for _ in 0..4 {
            engine.synchronize()?;
            sync_peer(c)?;
            sync_peer(b)?;
        }
        assert_eq!(a.head("repeated")?.version, b.head("repeated")?.version);
        b.flush_pending_records()?;
        c.flush_pending_records()?;
        let now = clock.now_ms();
        clock.0.store(now + 100, Ordering::SeqCst);
        let restored = a.restore_version(&original)?;
        clock.0.store(now + 800, Ordering::SeqCst);
        // Only the second witness depends on this later-sealed foreign page.
        let page = c.commit_manifest_only_fixture()?;
        clock.0.store(now + 300, Ordering::SeqCst);
        for seq in 1..=page.seq {
            let (_, wire) = c.segment(&page.device, seq)?.ok_or("missing page chain")?;
            eprintln!("page seq={seq} outcome={:?}", b.import_segment(&wire)?);
        }
        assert_eq!(
            b.applied_source_reference(page.device, page.seq)?,
            Some(page)
        );
        gap = Some(page);
        assert_eq!(restored, b.restore_version(&original)?);
        b.flush_pending_records()?;
        clock.0.store(now + 500, Ordering::SeqCst);
        a.flush_pending_records()?;
        for i in 0..512 {
            b.write_file(&format!("other-{i}"), &i32::to_le_bytes(i))?;
            c.write_file(&format!("carrier-{i}"), &i32::to_le_bytes(i))?;
        }
        b.flush_pending_records()?;
        c.flush_pending_records()?;
        for _ in 0..4 {
            sync_peer(c)?;
            sync_peer(b)?;
            engine.synchronize()?;
        }
    }
    engine.synchronize()?;
    a.write_file("survivor", b"before release")?;
    let survivor = a.head("survivor")?.version;
    for i in 0..512 {
        a.write_file(&format!("padding-{i}"), &i32::to_be_bytes(i))?;
    }
    a.flush_pending_records()?;
    let mut first = None;
    let mut removed = false;
    for height in 1..=8 {
        a.write_file(&format!("advance-{height}"), b"next")?;
        a.flush_pending_records()?;
        clock.0.fetch_add(25 * 60 * 60 * 1000, Ordering::SeqCst);
        for _ in 0..32 {
            engine.synchronize()?;
            if let Some((b, c)) = &peer {
                sync_peer(c)?;
                sync_peer(b)?;
            }
            if a.finality_head()?.is_some_and(|h| h.height >= height) {
                break;
            }
        }
        let head = a.finality_head()?.ok_or("missing anchor")?;
        assert_eq!(head.height, height);
        let checkpoint = *first.get_or_insert(head.checkpoint);
        let engine = make_engine(!missing_source || height >= 3);
        for _ in 0..4 {
            clock.0.fetch_add(2 * 60 * 60 * 1000, Ordering::SeqCst);
            engine.synchronize()?;
            if let Some((b, c)) = &peer {
                sync_peer(c)?;
                sync_peer(b)?;
            }
        }
        eprintln!("height={height} plans={}", head.plans.len());
        if height >= 3 && matches!(store.get(&checkpoint)?, Fetch::NotArrived) {
            removed = true;
            break;
        }
    }
    assert!(removed, "H1 checkpoint remained in the store");
    let head = a.finality_head()?.ok_or("no latest anchor")?;
    assert!(head.height >= 3);
    let mut report = crate::sync::gc::StoreGcReport::default();
    assert!(crate::sync::gc::collect_covered_log_containers(
        &a,
        store.as_ref(),
        store.as_ref(),
        id,
        Default::default(),
        &mut std::collections::BTreeMap::new(),
        &mut report,
    )?);
    let init = a.init_info()?;
    let variable = if let Some(gap) = gap {
        crate::sync::archive_store::visit_suffix(store.as_ref(), &[], &mut |wire| {
            assert_ne!(crate::core::index::segment::segment_hash(wire), gap.hash);
            Ok(())
        })?;
        "CIPHERFS_GAP_ANCHOR_FIXTURE_PATH"
    } else {
        "CIPHERFS_RELEASED_ANCHOR_FIXTURE_PATH"
    };
    if let Some(path) = std::env::var_os(variable) {
        let path = std::path::PathBuf::from(path);
        std::fs::create_dir(&path)?;
        if let Some(gap) = gap {
            std::fs::write(
                path.join("missing-source.json"),
                serde_json::to_vec(&serde_json::json!({
                    "author": hex::encode(gap.device.0), "seq": gap.seq,
                }))?,
            )?;
        }
        super::reclaim_tests::copy_tree(&directory, &path.join("store"))?;
        std::fs::write(
            path.join("recovery-key.txt"),
            recovery.to_text().expose_secret(),
        )?;
        std::fs::write(
            path.join("init-info.json"),
            serde_json::to_vec(&serde_json::json!({
                "format": "cipherfs-init-info", "version": 1,
                "trust_anchor": init.trust_anchor, "stores": [],
            }))?,
        )?;
    }
    let cold = crate::sync::stores::join_with_recovery_key(
        root.path().join("cold"),
        "pw",
        "released reader",
        &init,
        &recovery,
    )?;
    assert_eq!(cold.finality_head()?, Some(head));
    if let Some(gap) = gap {
        assert_eq!(cold.applied_source_reference(gap.device, gap.seq)?, None);
        let limit = [(gap.device, gap.seq)].into_iter().collect();
        let confirmed = cold.confirmed_delivery_frontier(&limit)?;
        assert!(confirmed.get(&gap.device).copied().unwrap_or(0) < gap.seq);
        assert!(
            cold.store_content_marks(&id)?
                .get(&gap.device)
                .copied()
                .unwrap_or(0)
                < gap.seq
        );
        assert_eq!(cold.read_file("repeated")?, b"restorable");
    }
    assert_eq!(cold.head("survivor")?.version, survivor);
    assert_eq!(cold.read_file("survivor")?, b"before release");
    Ok(())
}

/// First checkpoint, log collection, successor checkpoints and a cold join from
/// the latest anchor. Multi-unit versions, a foreign source dependency and a
/// retirement record stay as originals below the latest base; each joins its
/// one carried segment descriptor, and the cold readers rebuild them.
#[test]
fn directory_anchor_cross_generation_recovers_historical_originals()
-> Result<(), Box<dyn std::error::Error>> {
    cross_generation(CrossGenerationFill::None)
}

/// The same generations with the visible multi-unit version's record
/// contribution filled by an open field to exactly the admission bound.
#[test]
fn directory_anchor_cross_generation_open_fields_at_the_admission_bound()
-> Result<(), Box<dyn std::error::Error>> {
    cross_generation(CrossGenerationFill::OpenFields)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CrossGenerationFill {
    None,
    OpenFields,
}

fn cross_generation(fill: CrossGenerationFill) -> Result<(), Box<dyn std::error::Error>> {
    use cipherfs::core::index::checkpoint::CONTRIBUTION_ADMISSION_MAX_BYTES as LIMIT;
    let root = tempfile::tempdir()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(
        now.saturating_sub(365 * 24 * 60 * 60 * 1000),
    )));
    let a = Vault::create_with_clock(root.path().join("a"), "pw", clock.clone())?;
    let recovery = a.set_up_recovery_key()?;
    let hour = 60 * 60 * 1000;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: hour,
        local_drop_margin_ms: hour,
        store_gc_delay_ms: hour,
        ..Default::default()
    })?;
    a.set_write_options(cipherfs::core::VaultWriteOptions {
        chunking: cipherfs::core::chunking::ChunkingStrategy::Fixed {
            chunk_size_bytes: 1024,
        },
        ..Default::default()
    })?;
    let pending = PendingDevice::new("source peer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    let directory = root.path().join("store");
    std::fs::create_dir(&directory)?;
    let store = Arc::new(
        crate::sync::DirectoryObjectStore::open(&directory, Default::default())?
            .with_index_container_target_bytes(65_536)?,
    );
    crate::sync::register_store_content_source(&a, store.clone())?;
    let id = super::configure_test_store(&a, &store, true)?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    super::configure_test_store(&b, &store, false)?;
    let options = |collect| crate::sync::StoreMaintenanceOptions {
        garbage_collection_enabled: collect,
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    let round = || -> Result<(), Box<dyn std::error::Error>> {
        VaultSyncEngine::new(&a, store.as_ref())
            .with_maintenance_options(options(true))
            .synchronize()?;
        VaultSyncEngine::new(&b, store.as_ref())
            .with_maintenance_options(options(false))
            .synchronize()?;
        Ok(())
    };

    let multi = (0..8 * 1024 + 17)
        .map(|i| (i * 7 % 251) as u8)
        .collect::<Vec<_>>();
    a.write_file("multi", &multi[..4096])?;
    let superseded = a.head("multi")?.version;
    if fill == CrossGenerationFill::OpenFields {
        crate::core::vault::set_test_version_contribution_bytes(Some((
            LIMIT,
            clock.0.load(Ordering::SeqCst),
        )));
    }
    let written = a.write_file("multi", &multi);
    crate::core::vault::set_test_version_contribution_bytes(None);
    written?;
    assert!(a.content_units("multi")?.len() > 1);
    a.flush_pending_records()?;
    for _ in 0..4 {
        round()?;
    }
    // The peer's segment depends on the owner's sources, and the owner's
    // next segment on the peer's.
    b.write_file("peer", b"depends on the owner")?;
    b.flush_pending_records()?;
    for _ in 0..4 {
        round()?;
    }
    a.write_file("after-peer", b"depends on the peer")?;
    a.flush_pending_records()?;
    clock.0.fetch_add(2 * hour, Ordering::SeqCst);
    for _ in 0..2 {
        round()?;
    }
    assert!(
        a.purge_version(&superseded)?.is_some(),
        "no retirement record"
    );
    assert!(!a.retirements()?.is_empty());
    a.flush_pending_records()?;
    for i in 0..512 {
        a.write_file(&format!("padding-{i}"), &i32::to_be_bytes(i))?;
    }
    a.flush_pending_records()?;

    let mut first = None;
    let mut removed = false;
    for height in 1..=8 {
        a.write_file(&format!("advance-{height}"), b"next")?;
        a.flush_pending_records()?;
        clock.0.fetch_add(25 * hour, Ordering::SeqCst);
        for _ in 0..32 {
            round()?;
            if a.finality_head()?.is_some_and(|h| h.height >= height) {
                break;
            }
        }
        let head = a.finality_head()?.ok_or("missing anchor")?;
        assert_eq!(head.height, height);
        let checkpoint = *first.get_or_insert(head.checkpoint);
        for _ in 0..4 {
            clock.0.fetch_add(2 * hour, Ordering::SeqCst);
            round()?;
        }
        if height >= 3 && matches!(store.get(&checkpoint)?, Fetch::NotArrived) {
            removed = true;
            break;
        }
    }
    assert!(removed, "H1 checkpoint remained in the store");
    let head = a.finality_head()?.ok_or("no latest anchor")?;
    assert!(head.height >= 3);
    let mut report = crate::sync::gc::StoreGcReport::default();
    assert!(crate::sync::gc::collect_covered_log_containers(
        &a,
        store.as_ref(),
        store.as_ref(),
        id,
        Default::default(),
        &mut std::collections::BTreeMap::new(),
        &mut report,
    )?);
    let init = a.init_info()?;
    if let Some(path) = std::env::var_os("CIPHERFS_CROSS_GENERATION_FIXTURE_PATH") {
        let mut path = std::path::PathBuf::from(path);
        match fill {
            CrossGenerationFill::None => {}
            CrossGenerationFill::OpenFields => path.as_mut_os_string().push("-open-fields"),
        }
        std::fs::create_dir(&path)?;
        super::reclaim_tests::copy_tree(&directory, &path.join("store"))?;
        std::fs::write(
            path.join("recovery-key.txt"),
            recovery.to_text().expose_secret(),
        )?;
        std::fs::write(
            path.join("init-info.json"),
            serde_json::to_vec(&serde_json::json!({
                "format": "cipherfs-init-info", "version": 1,
                "trust_anchor": init.trust_anchor, "stores": [],
            }))?,
        )?;
    }
    let cold = crate::sync::stores::join_with_recovery_key(
        root.path().join("cold"),
        "pw",
        "cross-generation reader",
        &init,
        &recovery,
    )?;
    assert_eq!(cold.finality_head()?, Some(head));
    assert_eq!(cold.head("multi")?.version, a.head("multi")?.version);
    assert_eq!(cold.read_file("multi")?, multi);
    assert_eq!(cold.read_file("peer")?, b"depends on the owner");
    assert_eq!(cold.read_file("after-peer")?, b"depends on the peer");
    // Format 1 (`FORMAT.md §6.4`): proposals already judged at or before
    // `base_anchor` with no surviving targets in `Entries` are pruned from
    // checkpoints, while their retired targets remain recorded in `compacted_pages`.
    assert!(
        cold.retirements()?.is_empty(),
        "already-judged pre-base retirement should be pruned from the checkpoint"
    );
    assert!(
        cold.read_version_to_writer(&superseded, std::io::sink())
            .is_err(),
        "compacted target should not remain readable after cold join"
    );
    Ok(())
}

/// A checkpoint omits the descriptor of a segment inside its base cut whose
/// records are all superseded, such as an old `SyncPosition`. A device that
/// adopts it drops the packet once an archive holds it. The delivery cut of that
/// segment and the full check must not need the row.
#[test]
fn compacted_source_without_a_descriptor_keeps_its_delivery_cut()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now)));
    let a = Vault::create_with_clock(root.path().join("a"), "pw", clock.clone())?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    // Checkpoints are adopted per store. Rounds with one store admit an anchor
    // that supersedes the first positions, so a checkpoint found in the other
    // store is ahead of what a device read there and omits their descriptors.
    let mut stores = Vec::new();
    for name in ["first", "second"] {
        let directory = root.path().join(name);
        std::fs::create_dir(&directory)?;
        let store = Arc::new(crate::sync::DirectoryObjectStore::open(
            &directory,
            Default::default(),
        )?);
        for vault in [&a, &b] {
            super::configure_test_store(vault, store.as_ref(), false)?;
            crate::sync::register_store_content_source(vault, store.clone())?;
        }
        stores.push(store);
    }
    let options = crate::sync::StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    let settle = |vaults: [&Vault; 2]| -> Result<(), Box<dyn std::error::Error>> {
        for store in &stores {
            for _ in 0..16 {
                let mut idle = true;
                for vault in vaults {
                    vault.flush_pending_records()?;
                    let report = VaultSyncEngine::new(vault, store.as_ref())
                        .with_maintenance_options(options)
                        .synchronize()?;
                    idle &= report.uploaded_segments == 0
                        && report.applied_segments == 0
                        && report.uploaded_packs == 0
                        && !report.checkpoint_published;
                }
                if idle {
                    break;
                }
            }
        }
        Ok(())
    };
    // Which device adopts the other's checkpoint depends on the device order.
    let mut adopted_by_a = None;
    for step in 0..32 {
        let writer = if step % 2 == 0 { &a } else { &b };
        writer.write_file(&format!("file-{step}"), b"next")?;
        clock.0.fetch_add(2 * FIXTURE_HOUR_MS, Ordering::SeqCst);
        settle([&a, &b])?;
        if !a.compacted_source_facts_for_test()?.is_empty() {
            adopted_by_a = Some(true);
        } else if !b.compacted_source_facts_for_test()?.is_empty() {
            adopted_by_a = Some(false);
        }
        if adopted_by_a.is_some() {
            break;
        }
    }
    let adopter = match adopted_by_a {
        Some(true) => &a,
        Some(false) => &b,
        None => return Err("no adopted checkpoint omitted a descriptor".into()),
    };
    for fact in adopter.compacted_source_facts_for_test()? {
        assert!(adopter.segment_delivery_frontier(fact)?.contains(&fact));
    }
    adopter.fsck(true)?;
    Ok(())
}

/// A peer that adopts the creator's checkpoint before it holds the creator's
/// log keeps the checkpoint's authority originals, so that its own
/// publication can carry them again, the retention-policy carrier included.
#[test]
fn peer_adopting_a_checkpoint_republishes_its_authority_originals()
-> Result<(), Box<dyn std::error::Error>> {
    // The publication failure is a warning of the synchronization round.
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let pending = PendingDevice::new("adopting peer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&a, store.clone())?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    configure_test_store(&a, store.as_ref(), true)?;
    configure_test_store(&b, store.as_ref(), false)?;
    a.set_retention_policy(cipherfs::core::index::RetentionPolicy {
        grace_ms: 60 * 60 * 1000,
        local_drop_margin_ms: 60 * 60 * 1000,
        store_gc_delay_ms: 60 * 60 * 1000,
        ..Default::default()
    })?;
    a.write_file("creator", b"before the peer synchronizes")?;
    a.flush_pending_records()?;
    let options = crate::sync::StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    let first = VaultSyncEngine::new(&a, store.as_ref()).with_maintenance_options(options);
    let second = VaultSyncEngine::new(&b, store.as_ref()).with_maintenance_options(options);
    for _ in 0..4 {
        first.synchronize()?;
    }
    let published = a
        .latest_checkpoint_publication()?
        .ok_or("the creator published no checkpoint")?;
    a.prepared_checkpoint_manifest(published)?;
    b.write_file("peer", b"after the adopted checkpoint")?;
    b.flush_pending_records()?;
    for _ in 0..8 {
        second.synchronize()?;
        if let Some(latest) = b.latest_checkpoint_publication()?
            && b.prepared_checkpoint_manifest(latest).is_ok()
        {
            assert_eq!(b.read_file("creator")?, b"before the peer synchronizes");
            return Ok(());
        }
    }
    Err("the peer could not publish a checkpoint over the creator's authority".into())
}

#[test]
fn sibling_collection_preserves_both_pinned_histories() -> Result<(), Box<dyn std::error::Error>> {
    use crate::core::storage::{StoreConfig, StoreLocation};
    use crate::sync::DirectoryObjectStore;
    use std::fs;
    let Some(fixtures) = std::env::var_os("CIPHERFS_SIBLING_FIXTURES") else {
        return Ok(());
    };
    let root = std::path::PathBuf::from(fixtures).join("collection-long");
    let signer = Vault::open(root.join("before-merge"), "pw")?;
    let path = root.join("collected");
    super::reclaim_tests::copy_tree(&root.join("merged"), &path)?;
    let store = DirectoryObjectStore::open(&path, Default::default())?;
    let id = configure_test_store(&signer, &store, false)?;
    let mut report = crate::sync::gc::StoreGcReport::default();
    assert!(crate::sync::gc::collect_covered_log_containers(
        &signer,
        &store,
        &store,
        id,
        Default::default(),
        &mut std::collections::BTreeMap::new(),
        &mut report,
    )?);
    assert!(report.deleted_segments > 0);
    drop(store);
    let key =
        crate::core::RecoveryKey::parse(fs::read_to_string(root.join("recovery-key.txt"))?.trim())?;
    for name in ["left", "right"] {
        let pin: [u8; 32] = fs::read(root.join(format!("pin-{name}")))?
            .try_into()
            .map_err(|_| "bad anchor pin")?;
        let copy = root.join(format!("collected-store-{name}"));
        super::reclaim_tests::copy_tree(&path, &copy)?;
        let mut init = signer.init_info()?;
        init.stores = vec![StoreConfig::new(
            id,
            StoreLocation::Directory {
                path: copy,
                cloud_folder: false,
            },
        )];
        let vault = crate::sync::stores::join_with_recovery_anchor(
            root.join(format!("collected-reader-{name}")),
            "pw",
            "after collection",
            &init,
            &key,
            crate::sync::CredentialContext::environment_default(),
            Default::default(),
            Default::default(),
            Some(pin),
        )?;
        assert_eq!(
            vault
                .finality_head()?
                .ok_or("missing pinned head")?
                .hash()?,
            pin
        );
        assert_eq!(vault.read_file(name)?, name.as_bytes());
        assert_eq!(vault.read_file("common")?, b"common content");
        assert_eq!(vault.read_file("other")?, b"other content");
        if name == "right" {
            assert_eq!(vault.read_file("after-fork")?, b"right H3");
        } else {
            for index in 0..512 {
                assert_eq!(
                    vault.read_file(&format!("left-page/{index:04}"))?,
                    b"sealed log"
                );
            }
        }
    }
    Ok(())
}
