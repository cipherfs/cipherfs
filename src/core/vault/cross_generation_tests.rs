//! A small vault across generations (format review V1).
//!
//! Generations 1 and 2 read and write through one directory store, with
//! anchors and a compaction between them. The vault holds content stored as
//! is and compressed, also within one file, a unit copy under a content
//! scheme no reader opens, a recovery-key rotation, a directly deleted file
//! whose trash period ran out and whose last version was compacted, and the
//! same content written again, carrying the pages the compaction dropped.
//! Generation 3 recovers from an empty directory with the rotated key.
//!
//! Set `CIPHERFS_SMALL_VAULT_GENERATIONS_FIXTURE_PATH` to an absent directory
//! to keep the store, the rotated recovery key, the trust anchor and the
//! expected files for the independent readers.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::index::{ObjectName, PackId, PackLocator};
use crate::sync::{
    DirectoryObjectStore, Fetch, ObjectStore, StoreMaintenanceOptions, VaultSyncEngine,
};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const HOUR_MS: u64 = 60 * 60 * 1000;
const UNIT_BYTES: usize = 4096;
/// A scheme inside the valid range that no reader of format 1 opens.
const FUTURE_SCHEME: u32 = 99;

struct SharedClock(AtomicU64);

impl Clock for SharedClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Bytes no compressor shortens.
fn incompressible(seed: &str, length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    let mut hasher = blake3::Hasher::new_derive_key("cipherfs small vault generations");
    hasher.update(seed.as_bytes());
    hasher.finalize_xof().fill(&mut bytes);
    bytes
}

/// Repetitive text that compresses well within every unit.
fn compressible(seed: &str, length: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(length + 80);
    let mut line = 0u32;
    while bytes.len() < length {
        bytes.extend_from_slice(
            format!("{seed} line {line:06}: the same words, again and again\n").as_bytes(),
        );
        line += 1;
    }
    bytes.truncate(length);
    bytes
}

struct Generations {
    store: Arc<DirectoryObjectStore>,
    clock: Arc<SharedClock>,
    /// The creator's retention-policy carrier, which every checkpoint
    /// publication must find again.
    policy: std::cell::Cell<Option<crate::core::index::SegmentRef>>,
    /// Pages to trace if an anchor stalls.
    pages: std::cell::RefCell<BTreeSet<[u8; 32]>>,
}

impl Generations {
    fn options(&self) -> StoreMaintenanceOptions {
        StoreMaintenanceOptions {
            checkpoint_min_new_segments_count: 1,
            checkpoint_min_interval_ms: 0,
            ..Default::default()
        }
    }

    fn sync(&self, vault: &Vault) -> TestResult {
        let device = vault.device_id()?;
        let _device = tracing::warn_span!("device", id = %device).entered();
        vault.flush_pending_records()?;
        VaultSyncEngine::new(vault, self.store.as_ref())
            .with_maintenance_options(self.options())
            .synchronize()?;
        Ok(())
    }

    fn rounds(&self, devices: &[&Vault], count: usize) -> TestResult {
        for _ in 0..count {
            for vault in devices {
                self.sync(vault)?;
            }
        }
        Ok(())
    }

    /// Advance the clock past the anchor interval and synchronize every
    /// member until all of them admit the next anchor.
    fn anchor(
        &self,
        devices: &[&Vault],
    ) -> TestResult<crate::core::index::finality::AnchorCandidate> {
        let first = devices[0];
        let height = first.finality_head()?.map_or(0, |head| head.height) + 1;
        self.clock.0.fetch_add(25 * HOUR_MS, Ordering::SeqCst);
        for _ in 0..32 {
            for vault in devices {
                self.sync(vault)?;
            }
            let mut admitted = true;
            for vault in devices {
                admitted &= vault
                    .finality_head()?
                    .is_some_and(|head| head.height >= height);
            }
            if admitted {
                break;
            }
        }
        if first
            .finality_head()?
            .is_none_or(|head| head.height < height)
        {
            self.report_stall(devices, height)?;
        }
        let head = first.finality_head()?.ok_or("missing anchor")?;
        if head.height != height {
            return Err(format!("anchor {height} was not admitted").into());
        }
        for vault in devices {
            assert_eq!(vault.finality_head()?.as_ref(), Some(&head));
        }
        Ok(head)
    }
}

impl Generations {
    fn report_stall(&self, devices: &[&Vault], height: u64) -> TestResult {
        for vault in devices {
            eprintln!(
                "anchor {height} not admitted: device {:?} head={:?} candidates={} \
                 blocking={:?} proposal_due={}",
                vault.device_id()?,
                vault.finality_head()?.map(|head| head.height),
                vault.finality_candidates()?.len(),
                vault.finality_blocking_devices()?,
                vault.finality_proposal_due(1)?,
            );
            let latest = vault.latest_checkpoint_publication()?;
            eprintln!(
                "  publication: latest epoch matches={:?} prepared={:?}",
                latest.map(|latest| Some(latest.key_epoch()) == vault.current_epoch().ok()),
                latest.map(|latest| vault
                    .prepared_checkpoint_manifest(latest)
                    .map(|_| ())
                    .map_err(|error| error.to_string())),
            );
        }
        let creator = devices[0].device_id()?;
        for vault in devices {
            let applied = vault
                .local_frontier()?
                .into_iter()
                .find(|tip| tip.device == creator)
                .map(|tip| tip.seq);
            let cuts = vault
                .finality_candidates()?
                .iter()
                .map(|candidate| {
                    candidate
                        .frontier
                        .iter()
                        .map(|tip| tip.seq)
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            let head = crate::core::storage::anchor_archive::head(&tx)?
                .map(|head| head.proof.candidate.hash())
                .transpose()?;
            let mut pages = Vec::new();
            for digest in self.pages.borrow().iter() {
                pages.push((
                    crate::core::storage::manifest_pages::get(&tx, digest)?.is_some(),
                    head.map(|head| {
                        crate::core::storage::manifest_pages::has_anchor_page(&tx, &head, digest)
                    })
                    .transpose()?,
                ));
            }
            eprintln!(
                "device {:?}: creator applied={applied:?} candidate cuts={cuts:?} \
                 pages (held, in head anchor)={pages:?}",
                inner.device_id
            );
        }
        if let Some(policy) = self.policy.get() {
            let mut in_store = false;
            crate::sync::archive_store::visit_suffix(self.store.as_ref(), &[], &mut |wire| {
                in_store |= segment::segment_hash(wire) == policy.hash;
                Ok(())
            })?;
            for vault in devices {
                eprintln!(
                    "policy carrier {}:{} on device {:?}: held={} in store={in_store}",
                    policy.device,
                    policy.seq,
                    vault.device_id()?,
                    vault.segment(&policy.device, policy.seq)?.is_some(),
                );
            }
        }
        Ok(())
    }
}

/// The own position a device's last write reached.
fn own_position(vault: &Vault) -> TestResult<crate::core::index::SegmentRef> {
    vault.flush_pending_records()?;
    let own = vault.device_id()?;
    Ok(vault
        .local_frontier()?
        .into_iter()
        .find(|tip| tip.device == own)
        .ok_or("no own position")?)
}

/// Digests of the manifest pages one of the vault's own segments carries.
fn carried_pages(vault: &Vault, seq: u64) -> TestResult<BTreeSet<[u8; 32]>> {
    let device = vault.device_id()?;
    let (name, wire) = vault.segment(&device, seq)?.ok_or("missing own segment")?;
    let segment = vault
        .inspect_checkpoint_source_envelope(name, &wire)?
        .ok_or("cannot open own segment")?;
    let mut pages = BTreeSet::new();
    for record in &segment.records {
        if let IndexRecord::Manifest(page) = record {
            pages.insert(page.digest()?);
        }
    }
    Ok(pages)
}

/// The schemes of the copies of each unit of `path` a device can locate.
fn unit_schemes(vault: &Vault, path: &str) -> TestResult<Vec<BTreeSet<u32>>> {
    let index = vault.pack_locator_index()?;
    let mut schemes = Vec::new();
    for unit in vault.content_units(path)? {
        schemes.push(
            index
                .locate(&unit)?
                .iter()
                .map(|location| location.encryption.scheme.code())
                .collect(),
        );
    }
    Ok(schemes)
}

pub(super) fn copy_tree(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    std::fs::set_permissions(to, std::fs::metadata(from)?.permissions())?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

#[test]
fn small_vault_recovers_across_generations() -> TestResult {
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .finish();
    let _trace = tracing::subscriber::set_default(subscriber);
    let root = tempfile::tempdir()?;
    let root_path = root.path().canonicalize()?;
    let directory = root_path.join("store");
    std::fs::create_dir(&directory)?;
    let world = Generations {
        store: Arc::new(
            DirectoryObjectStore::open(&directory, Default::default())?
                .with_index_container_target_bytes(65_536)?,
        ),
        clock: Arc::new(SharedClock(AtomicU64::new(0))),
        policy: std::cell::Cell::new(None),
        pages: Default::default(),
    };
    let store = world.store.clone();
    let write_options = crate::core::VaultWriteOptions {
        chunking: ChunkingStrategy::Fixed {
            chunk_size_bytes: UNIT_BYTES,
        },
        ..Default::default()
    };

    // Generation 1: the creator and an enrolled peer.
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    world
        .clock
        .0
        .store(now_ms.saturating_sub(365 * 24 * HOUR_MS), Ordering::SeqCst);
    let a = Vault::create_with_clock(root_path.join("a"), "pw", world.clock.clone())?;
    let first_recovery = a.set_up_recovery_key()?;
    a.set_write_options(write_options.clone())?;
    let pending = PendingDevice::new("generation one peer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(
        root_path.join("b"),
        "pw",
        &enrollment,
        crate::core::LogicalArtifactLimits::default(),
    )?;
    b.set_clock(world.clock.clone())?;
    b.set_write_options(write_options.clone())?;
    crate::sync::register_store_content_source(&a, store.clone())?;
    let store_id = crate::sync::engine::configure_test_store(&a, &store, true)?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    crate::sync::engine::configure_test_store(&b, &store, false)?;
    a.set_retention_policy(crate::core::index::RetentionPolicy {
        trash_max_age_ms: HOUR_MS,
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: HOUR_MS,
        ..Default::default()
    })?;
    // Kept to report where the policy carrier is if an anchor stalls.
    world.policy.set(Some(own_position(&a)?));

    let mut expected: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    fn write(
        expected: &mut BTreeMap<String, Vec<u8>>,
        vault: &Vault,
        path: &str,
        body: Vec<u8>,
    ) -> TestResult {
        vault.write_file(path, &body)?;
        vault.flush_pending_records()?;
        expected.insert(path.into(), body);
        Ok(())
    }
    // Stored as is, compressed, and both within one file.
    write(
        &mut expected,
        &a,
        "raw.bin",
        incompressible("raw", 4 * UNIT_BYTES),
    )?;
    write(
        &mut expected,
        &a,
        "text.txt",
        compressible("text", 4 * UNIT_BYTES),
    )?;
    let mixed = (0..6)
        .flat_map(|i| {
            if i % 2 == 0 {
                incompressible(&format!("mixed {i}"), UNIT_BYTES)
            } else {
                compressible(&format!("mixed {i}"), UNIT_BYTES)
            }
        })
        .collect::<Vec<_>>();
    write(&mut expected, &b, "mixed.bin", mixed)?;
    // The file generation 2 deletes; its own segment carries its pages.
    let doomed = [
        compressible("doomed", UNIT_BYTES),
        incompressible("doomed", 2 * UNIT_BYTES),
    ]
    .concat();
    a.write_file("doomed.bin", &doomed)?;
    let doomed_carrier = own_position(&a)?;
    let doomed_version = a.head("doomed.bin")?.version;
    let doomed_pages = carried_pages(&a, doomed_carrier.seq)?;
    assert!(!doomed_pages.is_empty(), "the deleted file has no pages");
    world.pages.replace(doomed_pages.clone());
    world.rounds(&[&a, &b], 3)?;

    // A copy of a stored unit under a scheme no reader opens, beside
    // ordinary records of the same author before and after it.
    let future_unit = a.content_units("raw.bin")?[0];
    let readable = b.pack_locator_index()?.locate(&future_unit)?;
    let opened = readable.first().ok_or("the raw unit has no location")?;
    let payload = incompressible("future copy", UNIT_BYTES + 40);
    let reservation = b.reserve_pack_slot()?;
    let identity = PackId::new(
        b.device_id()?,
        reservation.slot(),
        *blake3::hash(&payload).as_bytes(),
        payload.len() as u64,
    )?;
    let future_pack = ObjectName::pack_slot(identity);
    write(
        &mut expected,
        &b,
        "beside-future.txt",
        b"written before the future copy".to_vec(),
    )?;
    store.put(&future_pack, &mut &payload[..])?;
    let locator = PackLocator::single(
        future_pack,
        UnitEncryption {
            scheme: ContentScheme::from_code(FUTURE_SCHEME)?,
            ..opened.encryption
        },
        vec![(future_unit, 0, payload.len() as u64)],
    );
    let prepared = b.prepare_pack_slot(
        reservation,
        identity.hash(),
        identity.length_bytes(),
        crate::core::storage::checkpoint_pack::locator_root(identity, &locator)?,
    )?;
    b.publish_pack_slot(prepared, vec![locator])?;
    write(
        &mut expected,
        &b,
        "after-future.txt",
        b"written after the future copy".to_vec(),
    )?;
    world.rounds(&[&a, &b], 3)?;
    // Both members still read the unit from its readable copy.
    for vault in [&a, &b] {
        assert_eq!(
            vault.read_file("raw.bin")?,
            expected["raw.bin"],
            "a future copy blocked a read"
        );
        assert!(
            vault.exists("after-future.txt")?,
            "sync stopped at the future copy"
        );
    }

    let mut height = 0;
    let advance = |vault: &Vault, height: &mut u64| -> TestResult {
        *height += 1;
        vault.write_file(&format!("advance-{height}"), b"next")?;
        vault.flush_pending_records()?;
        Ok(())
    };
    advance(&a, &mut height)?;
    let first_anchor = world.anchor(&[&a, &b])?;
    expected.insert("advance-1".into(), b"next".to_vec());

    // The recovery key changes between the generations.
    let recovery = a.rotate_recovery_key()?;
    a.confirm_recovery_key_delivered(&recovery)?;
    advance(&a, &mut height)?;
    expected.insert(format!("advance-{height}"), b"next".to_vec());
    let rotation_anchor = world.anchor(&[&a, &b])?;
    assert!(rotation_anchor.height > first_anchor.height);

    // Generation 2: a device joins at the latest anchor with the rotated key.
    let c = crate::sync::stores::join_with_recovery_key_with_clock(
        root_path.join("c"),
        "pw",
        "generation two device",
        &a.init_info()?,
        &recovery,
        world.clock.clone(),
    )?;
    c.set_write_options(write_options.clone())?;
    assert_eq!(c.finality_head()?, Some(rotation_anchor.clone()));
    world.rounds(&[&c, &a, &b], 2)?;
    for (path, body) in &expected {
        assert_eq!(&c.read_file(path)?, body, "generation 2 reads {path}");
    }
    assert_eq!(c.read_file("doomed.bin")?, doomed);
    let devices = [&a, &b, &c];
    write(
        &mut expected,
        &a,
        "gen2-a.txt",
        compressible("second generation a", 2 * UNIT_BYTES),
    )?;
    write(
        &mut expected,
        &b,
        "gen2-b.bin",
        incompressible("second generation b", 3 * UNIT_BYTES),
    )?;
    write(
        &mut expected,
        &c,
        "gen2-c.txt",
        compressible("second generation c", 3 * UNIT_BYTES),
    )?;
    world.rounds(&devices, 2)?;
    for vault in devices {
        assert_eq!(vault.read_file("gen2-c.txt")?, expected["gen2-c.txt"]);
        assert_eq!(vault.read_file("gen2-a.txt")?, expected["gen2-a.txt"]);
    }

    // A direct delete. Its trash period runs out; the retention policy
    // proposes the retirement and an anchor confirms it.
    a.delete_file("doomed.bin")?;
    world.rounds(&devices, 2)?;
    world.clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    world.rounds(&devices, 2)?;
    let confirmed = |vault: &Vault| -> TestResult<bool> {
        Ok(vault.retirements()?.iter().any(|retirement| {
            retirement.targets.contains(&doomed_version)
                && retirement.pending_since_epoch_ms != u64::MAX
        }))
    };
    for _ in 0..4 {
        if confirmed(&a)? {
            break;
        }
        advance(&a, &mut height)?;
        expected.insert(format!("advance-{height}"), b"next".to_vec());
        world.anchor(&devices)?;
    }
    assert!(confirmed(&a)?, "no anchor confirmed the retirement");
    assert!(!c.exists("doomed.bin")?);

    // The next anchor compacts the deleted file's last version. Once every
    // device admitted it, and before any later anchor, the creator writes
    // the same content again. The only segment that carried those pages lies
    // below the admitted anchor's cut, and that anchor keeps none of them,
    // so no reader may resolve them there: the new version carries them
    // itself.
    advance(&a, &mut height)?;
    expected.insert(format!("advance-{height}"), b"next".to_vec());
    let compaction = world.anchor(&devices)?;
    {
        let inner = a.lock_inner()?;
        let tx = inner.db.read()?;
        assert!(
            crate::core::storage::anchor_archive::compacted_version(
                &tx,
                compaction.hash()?,
                doomed_version,
            )?,
            "the expired deleted version was not compacted"
        );
        for digest in &doomed_pages {
            assert!(
                !crate::core::storage::manifest_pages::has_anchor_page(
                    &tx,
                    &compaction.hash()?,
                    digest
                )?,
                "the compacting anchor keeps a page of the deleted version"
            );
        }
    }
    a.write_file("revived.bin", &doomed)?;
    let revived = own_position(&a)?;
    assert_eq!(a.finality_head()?.as_ref(), Some(&compaction));
    expected.insert("revived.bin".into(), doomed.clone());
    let cut = compaction
        .frontier
        .iter()
        .find(|tip| tip.device == revived.device)
        .ok_or("the creator is not in the cut")?;
    assert!(cut.seq < revived.seq, "the new version is inside the cut");
    assert!(
        doomed_pages.is_subset(&carried_pages(&a, revived.seq)?),
        "the new version left out pages only a compacted segment carried"
    );
    world.rounds(&devices, 2)?;
    write(
        &mut expected,
        &c,
        "late-c.txt",
        compressible("after the compaction", UNIT_BYTES),
    )?;
    for _ in 0..4 {
        world.clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        world.rounds(&devices, 1)?;
    }
    for vault in devices {
        assert_eq!(vault.read_file("revived.bin")?, doomed);
        assert_eq!(vault.read_file("late-c.txt")?, expected["late-c.txt"]);
        assert!(!vault.exists("doomed.bin")?);
    }
    let mut report = crate::sync::gc::StoreGcReport::default();
    crate::sync::gc::collect_covered_log_containers(
        &a,
        store.as_ref(),
        store.as_ref(),
        store_id,
        Default::default(),
        &mut std::collections::BTreeMap::new(),
        &mut report,
    )?;
    assert_eq!(a.finality_head()?, Some(compaction.clone()));
    assert!(
        matches!(store.get(&future_pack)?, Fetch::Found(bytes) if bytes == payload),
        "the future copy's pack left the store"
    );

    // The scheme of every unit's copies, the unknown one included.
    let mut schemes = BTreeMap::new();
    for path in ["raw.bin", "text.txt", "mixed.bin"] {
        schemes.insert(path, unit_schemes(&a, path)?);
    }
    assert!(
        schemes["raw.bin"]
            .iter()
            .all(|unit| unit.contains(&1) && !unit.contains(&2))
    );
    assert!(schemes["raw.bin"][0].contains(&FUTURE_SCHEME));
    assert!(
        schemes["text.txt"]
            .iter()
            .all(|unit| unit == &BTreeSet::from([2]))
    );
    for (i, unit) in schemes["mixed.bin"].iter().enumerate() {
        assert_eq!(unit, &BTreeSet::from([if i % 2 == 0 { 1 } else { 2 }]));
    }

    // Generation 3: an empty directory and the rotated recovery key.
    let init = a.init_info()?;
    assert!(
        crate::sync::stores::join_with_recovery_key(
            root_path.join("old-key"),
            "pw",
            "generation three with the replaced key",
            &init,
            &first_recovery,
        )
        .is_err(),
        "the replaced recovery key still joins"
    );
    let cold = crate::sync::stores::join_with_recovery_key(
        root_path.join("cold"),
        "pw",
        "generation three",
        &init,
        &recovery,
    )?;
    assert_eq!(cold.finality_head()?, Some(compaction.clone()));
    let listed = cold
        .list_files()?
        .into_iter()
        .map(|file| (file.path, file.size))
        .collect::<Vec<_>>();
    let wanted = expected
        .iter()
        .map(|(path, body)| (path.clone(), body.len() as u64))
        .collect::<Vec<_>>();
    assert_eq!(listed, wanted);
    for (path, body) in &expected {
        assert_eq!(&cold.read_file(path)?, body, "generation 3 reads {path}");
    }
    assert!(!cold.exists("doomed.bin")?);
    // The anchored checkpoint does not hold the pages; the cold reader took
    // them from a carrier after the anchor's cut, the new version itself.
    {
        let frontier = cold.local_frontier()?;
        let inner = cold.lock_inner()?;
        let tx = inner.db.read()?;
        for digest in &doomed_pages {
            assert!(!crate::core::storage::manifest_pages::has_anchor_page(
                &tx,
                &compaction.hash()?,
                digest
            )?);
            assert!(
                crate::core::storage::manifest_pages::causal_source(
                    &tx,
                    digest,
                    &frontier,
                    &compaction.frontier,
                    |device, seq| device == revived.device && seq >= revived.seq,
                )?,
                "generation 3 did not take the pages after the cut"
            );
        }
    }
    for (path, wanted) in &schemes {
        assert_eq!(
            &unit_schemes(&cold, path)?,
            wanted,
            "{path} copies differ cold"
        );
    }
    eprintln!(
        "generations: anchors={} compaction height={} files={} resent pages={}",
        height,
        cold.finality_head()?.map_or(0, |head| head.height),
        expected.len(),
        doomed_pages.len()
    );

    if let Some(path) = std::env::var_os("CIPHERFS_SMALL_VAULT_GENERATIONS_FIXTURE_PATH") {
        let path = std::path::PathBuf::from(path);
        std::fs::create_dir(&path)?;
        copy_tree(&directory, &path.join("store"))?;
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
        std::fs::create_dir(path.join("expected"))?;
        for (name, body) in &expected {
            std::fs::write(path.join("expected").join(name), body)?;
        }
        let unit_schemes = schemes
            .iter()
            .map(|(path, units)| (path.to_string(), units.clone()))
            .collect::<BTreeMap<_, _>>();
        std::fs::write(
            path.join("expected.json"),
            serde_json::to_vec(&serde_json::json!({
                "deleted": ["doomed.bin"],
                "unit_schemes": unit_schemes,
                "future_scheme": FUTURE_SCHEME,
                "resent_pages": doomed_pages.iter().map(hex::encode).collect::<Vec<_>>(),
            }))?,
        )?;
    }
    drop(root);
    Ok(())
}

/// Both forks have a complete signed H2. Resolve only authority above the
/// common H1, independent of delivery order or branch length.
#[test]
fn sibling_admin_revocation_clock() -> TestResult {
    fn copy_tree(from: &std::path::Path, to: &std::path::Path) -> TestResult {
        std::fs::create_dir(to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            let target = to.join(entry.file_name());
            if entry.file_type()?.is_dir() {
                copy_tree(&entry.path(), &target)?;
            } else {
                std::fs::copy(entry.path(), target)?;
            }
        }
        Ok(())
    }

    let root = tempfile::tempdir()?;
    let dir = root.path().join("store");
    std::fs::create_dir(&dir)?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let clock = Arc::new(SharedClock(AtomicU64::new(a.clock_now_ms()?)));
    a.set_clock(clock.clone())?;
    let enroll = |name: &str| -> TestResult<Vault> {
        let pending = PendingDevice::new(name)?;
        let bundle = a.enroll_device(&pending.request()?)?;
        let peer = pending.complete(root.path().join(name), "pw", &bundle, Default::default())?;
        peer.set_clock(clock.clone())?;
        Ok(peer)
    };
    let b = enroll("b")?;
    let c = enroll("c")?;
    let world = Generations {
        store: Arc::new(DirectoryObjectStore::open(&dir, Default::default())?),
        clock: clock.clone(),
        policy: Default::default(),
        pages: Default::default(),
    };
    for (name, vault) in [("a", &a), ("b", &b), ("c", &c)] {
        crate::sync::engine::configure_test_store(vault, &world.store, false)?;
        vault.write_file(name, name.as_bytes())?;
    }
    world.rounds(&[&a, &b, &c], 6)?;
    let common = world.anchor(&[&a, &b, &c])?;
    world.rounds(&[&a, &b, &c], 3)?;
    let fork = root.path().join("isolated");
    copy_tree(&dir, &fork)?;
    let base = clock.now_ms();
    let [aid, bid, cid] = [a.device_id()?, b.device_id()?, c.device_id()?];
    clock.0.store(base + 4 * HOUR_MS, Ordering::SeqCst);
    a.revoke_device(bid)?;
    world.rounds(&[&a, &c], 3)?;
    let honest = world.anchor(&[&a, &c])?;
    assert_eq!(honest.previous_anchor, common.hash()?);

    let isolated = Generations {
        store: Arc::new(DirectoryObjectStore::open(&fork, Default::default())?),
        clock: clock.clone(),
        policy: Default::default(),
        pages: Default::default(),
    };
    clock.0.store(base + HOUR_MS, Ordering::SeqCst);
    b.revoke_device(aid)?;
    b.revoke_device(cid)?;
    let solo = isolated.anchor(&[&b])?;
    assert_eq!(solo.previous_anchor, common.hash()?);
    // Use both complete admitted proofs before rebuilding any merged suffix.
    let path = |vault: &Vault| -> Result<RecoveryPath> {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        let rows = [common.height, honest.height]
            .map(|height| crate::core::storage::anchor_archive::at_height(&tx, height));
        let rows = rows.into_iter().collect::<Result<Vec<_>>>()?;
        RecoveryPath::from_verified_proofs(
            rows.iter()
                .map(|row| row.as_ref().map(|r| &r.proof).ok_or(Error::Aborted)),
            inner.membership.revokers.clone(),
        )
    };
    let ac = path(&a)?;
    let stolen = path(&b)?;
    for paths in [[&ac, &stolen], [&stolen, &ac]] {
        let decision = RecoveryPath::choose(paths.into_iter(), None);
        assert!(matches!(decision, Err(Error::Locked(ref reason))
            if reason.contains("Recovery fork") && reason.contains(&hex::encode(bid.0))));
        assert_eq!(
            RecoveryPath::choose(paths.into_iter(), Some(honest.hash()?))?,
            Some(honest.hash()?)
        );
    }
    let inner = a.lock_inner()?;
    let mut events = inner.authority_events()?;
    for event in b.lock_inner()?.authority_events()? {
        if !events
            .iter()
            .any(|e| (e.device, e.seq, e.ordinal) == (event.device, event.seq, event.ordinal))
        {
            events.push(event);
        }
    }
    // Keep the original H1-only counterexample: §8.2 by itself lets the
    // backdated device survive, whichever order the originals arrived in.
    for _ in 0..2 {
        let unsafe_merge = crate::core::index::MembershipView::rebuild_finalized(
            &inner.trust_anchor,
            &events,
            std::slice::from_ref(&common.frontier),
        )?;
        assert!(unsafe_merge.accepted_through(&aid).is_some());
        assert!(unsafe_merge.accepted_through(&bid).is_none());
        assert!(unsafe_merge.accepted_through(&cid).is_some());
        events.reverse();
    }
    let boundaries = [common.frontier.clone(), honest.frontier.clone()];
    let mut outcomes = Vec::new();
    for _ in 0..2 {
        let view = crate::core::index::MembershipView::rebuild_finalized(
            &inner.trust_anchor,
            &events,
            &boundaries,
        )?;
        let cuts = [aid, bid, cid].map(|id| view.accepted_through(&id));
        eprintln!("H2 signers AC vs B, effective cutoffs A B C = {cuts:?}");
        outcomes.push(cuts);
        events.reverse();
    }
    assert_eq!(outcomes[0], outcomes[1]);
    let [a_cut, b_cut, c_cut] = outcomes[0];
    assert!(a_cut.is_none() && b_cut.is_some() && c_cut.is_none());
    Ok(())
}
