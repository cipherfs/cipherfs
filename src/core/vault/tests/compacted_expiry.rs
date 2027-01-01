//! A location in a compacted pack does not expire a version (`FORMAT.md §7.1, §5.4`).
//!
//! The engine makes every anchor, plan and deletion here. The window between a
//! version and the locator of its new pack is a native one as well: a peer
//! delivers signed segments directly, and the writer has not sealed its pack yet.
use super::*;
use crate::core::index::PackId;
use crate::core::storage::anchor_archive;
use crate::sync::{
    DirectoryObjectStore, Fetch, ObjectStore, StoreMaintenanceOptions, VaultSyncEngine,
};
use std::sync::atomic::{AtomicU64, Ordering};

mod merged_presentation;

type AnyError = Box<dyn std::error::Error>;
type TestResult = std::result::Result<(), AnyError>;

const HOUR_MS: u64 = 60 * 60 * 1000;
const PATH: &str = "document";
const OTHER_BODY: &[u8] = b"the concurrent readable candidate";

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// What the pack of the retired body held beside it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pack {
    /// Nothing: the pack is compacted once it is released.
    Alone,
    /// A body that stays current: the pack is repacked and released, and never
    /// compacted while that body is live.
    BesideLive,
}

/// Two signers that kept the whole log, after the store deleted the only pack of
/// `body` and a further anchor was built on the one that released it.
struct Reclaimed {
    root: TempDir,
    a: Vault,
    b: Vault,
    clock: Arc<TestClock>,
    store: Arc<DirectoryObjectStore>,
    recovery: crate::core::RecoveryKey,
    body: Vec<u8>,
    units: BTreeSet<[u8; 32]>,
    released: Vec<PackId>,
    released_bytes: Vec<Vec<u8>>,
}

/// Concurrent versions of [`PATH`]: `late` holds the retired bytes again and is the
/// later one, `other` is readable.
struct Race {
    late: VersionId,
    other: VersionId,
}

fn random(state: &mut u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|_| {
            *state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (*state >> 56) as u8
        })
        .collect()
}

/// Deliver one device's log directly, without anything a store holds.
fn deliver(from: &Vault, to: &Vault) -> Result<()> {
    let log = from.export_segments_since(&frontier(to))?;
    // A later pass imports what waited for another author's segment.
    for _ in 0..4 {
        for (_, bytes) in &log {
            to.import_segment(bytes)?;
        }
    }
    Ok(())
}

impl Reclaimed {
    fn new(pack: Pack) -> std::result::Result<Self, AnyError> {
        let fixture = Self::retired(pack)?;
        for _ in 0..512 {
            fixture.round()?;
            if fixture.settled()? {
                fixture.check_reclaimed(pack)?;
                return Ok(fixture);
            }
        }
        Err("no anchor followed the deletion of the old pack".into())
    }

    /// The old version is retired, and no anchor has released its pack.
    fn retired(pack: Pack) -> std::result::Result<Self, AnyError> {
        let root = TempDir::new()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis() as u64;
        let clock = Arc::new(TestClock(AtomicU64::new(now - 365 * 24 * HOUR_MS)));
        let a = Vault::create_with_clock(root.path().join("a"), "pw", clock.clone())?;
        let recovery = a.set_up_recovery_key()?;
        a.set_retention_policy(crate::core::index::RetentionPolicy {
            grace_ms: HOUR_MS,
            local_drop_margin_ms: HOUR_MS,
            store_gc_delay_ms: HOUR_MS,
            ..Default::default()
        })?;
        let pending = PendingDevice::new("second signer")?;
        let enrollment = a.enroll_device(&pending.request()?)?;
        let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
        b.set_clock(clock.clone())?;
        std::fs::create_dir(root.path().join("store"))?;
        let store = Arc::new(DirectoryObjectStore::open(
            root.path().join("store"),
            Default::default(),
        )?);
        for (vault, collects) in [(&a, true), (&b, false)] {
            vault.set_test_staging_capacity(1024 * 1024 * 1024)?;
            crate::sync::register_store_content_source(vault, store.clone())?;
            crate::sync::engine::configure_test_store(vault, &store, collects)?;
        }
        let mut state = 0x9e37_79b9_7f4a_7c15;
        let body = random(&mut state, 256 * 1024);
        if pack == Pack::BesideLive {
            a.write_file("kept", &random(&mut state, 64 * 1024))?;
        }
        a.write_file(PATH, &body)?;
        let old = a.current_path_version(PATH)?;
        let mut fixture = Self {
            units: a.content_units(PATH)?.into_iter().collect(),
            root,
            a,
            b,
            clock,
            store,
            recovery,
            body,
            released: Vec::new(),
            released_bytes: Vec::new(),
        };
        let mut uploaded = false;
        for _ in 0..32 {
            fixture.round()?;
            let packs = fixture.packs_of_units(&fixture.a)?;
            uploaded = !packs.is_empty();
            for pack in &packs {
                uploaded &= fixture.in_store(*pack)?;
            }
            if uploaded {
                for pack in &packs {
                    let name = crate::core::index::ObjectName::pack_slot(*pack);
                    let Fetch::Found(bytes) = fixture.store.get(&name)? else {
                        return Err("the old pack left the store".into());
                    };
                    fixture.released_bytes.push(bytes);
                }
                fixture.released = packs;
                break;
            }
        }
        assert!(uploaded, "the old body was not uploaded");
        fixture.a.write_file(PATH, b"current")?;
        let mut retired = false;
        for _ in 0..32 {
            fixture.round()?;
            match fixture.a.purge_version(&old) {
                Ok(_) => {
                    retired = true;
                    break;
                }
                Err(Error::InvalidConfig(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        assert!(retired, "purge did not publish a retirement");
        Ok(fixture)
    }

    /// Whether an anchor this device admitted released every old pack.
    fn releases(&self, vault: &Vault) -> Result<bool> {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        for pack in &self.released {
            let name = crate::core::index::ObjectName::pack_slot(*pack);
            if !crate::core::storage::anchor_locks::is_released(&tx, &name)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn round(&self) -> TestResult {
        for (vault, collects) in [(&self.a, true), (&self.b, false)] {
            self.synchronize(
                vault,
                StoreMaintenanceOptions {
                    garbage_collection_enabled: collects,
                    ..Default::default()
                },
            )?;
        }
        self.clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
        Ok(())
    }

    fn synchronize(&self, vault: &Vault, options: StoreMaintenanceOptions) -> TestResult {
        VaultSyncEngine::new(vault, self.store.as_ref())
            .with_maintenance_options(options)
            .synchronize()?;
        Ok(())
    }

    fn in_store(&self, pack: PackId) -> std::result::Result<bool, AnyError> {
        let name = crate::core::index::ObjectName::pack_slot(pack);
        Ok(matches!(self.store.get(&name)?, Fetch::Found(_)))
    }

    /// The packs in which the vault's index locates a unit of the retired body.
    fn packs_of_units(&self, vault: &Vault) -> Result<Vec<PackId>> {
        Ok(vault
            .known_pack_locators()?
            .into_iter()
            .filter(|locator| {
                locator
                    .units()
                    .iter()
                    .any(|(unit, _, _)| self.units.contains(unit))
            })
            .filter_map(|locator| locator.pack.pack_id())
            .collect())
    }

    /// The packs are gone, and both devices admitted an anchor whose predecessor
    /// already released them, so a checkpoint based on that predecessor exists.
    fn settled(&self) -> std::result::Result<bool, AnyError> {
        for pack in &self.released {
            if self.in_store(*pack)? {
                return Ok(false);
            }
        }
        let (Some(left), Some(right)) = (self.a.finality_head()?, self.b.finality_head()?) else {
            return Ok(false);
        };
        Ok(left == right
            && self.a.finality_anchors()?.iter().any(|anchor| {
                anchor.height < left.height && anchor.plans.iter().any(|plan| plan.accepted)
            }))
    }

    fn check_reclaimed(&self, pack: Pack) -> Result<()> {
        for vault in [&self.a, &self.b] {
            assert_eq!(self.packs_of_units(vault)?, self.released);
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            let head = anchor_archive::head_header(&tx)?.ok_or(Error::Aborted)?;
            for released in &self.released {
                assert!(crate::core::storage::anchor_locks::is_released(
                    &tx,
                    &crate::core::index::ObjectName::pack_slot(*released)
                )?);
                assert_eq!(
                    anchor_archive::compacted_pack(&tx, head.hash, *released)?,
                    pack == Pack::Alone
                );
            }
        }
        Ok(())
    }

    /// Start a device from the newest checkpoint of a copy of the store.
    fn cold_join(&self, pack: Pack) -> std::result::Result<Vault, AnyError> {
        let copy = self.root.path().join("cold-store");
        let mut pending = vec![(self.store.root().to_path_buf(), copy.clone())];
        while let Some((from, to)) = pending.pop() {
            std::fs::create_dir(&to)?;
            for entry in std::fs::read_dir(from)? {
                let entry = entry?;
                let target = to.join(entry.file_name());
                if entry.file_type()?.is_dir() {
                    pending.push((entry.path(), target));
                } else {
                    std::fs::copy(entry.path(), target)?;
                }
            }
        }
        let mut info = self.a.init_info()?;
        info.stores = vec![crate::core::storage::StoreConfig::new(
            VaultSyncEngine::new(&self.a, self.store.as_ref()).store_id()?,
            crate::core::storage::StoreLocation::Directory {
                path: copy,
                cloud_folder: false,
            },
        )];
        let joined = crate::sync::stores::join_with_recovery_key_with_clock(
            self.root.path().join("joined"),
            "pw",
            "joined",
            &info,
            &self.recovery,
            self.clock.clone(),
        )?;
        crate::sync::register_store_content_source(&joined, self.store.clone())?;
        assert_eq!(joined.finality_head()?, self.a.finality_head()?);
        // The checkpoint omits exactly the locators of compacted packs.
        let expected = match pack {
            Pack::Alone => Vec::new(),
            Pack::BesideLive => self.released.clone(),
        };
        assert_eq!(self.packs_of_units(&joined)?, expected);
        Ok(joined)
    }

    /// `a` writes the readable candidate and uploads it; `b`, which has not seen it,
    /// writes the retired bytes again. Nothing of `b`'s new pack is published.
    fn race(&self, joined: Option<&Vault>) -> std::result::Result<Race, AnyError> {
        let (a, b) = (&self.a, &self.b);
        a.write_file(PATH, OTHER_BODY)?;
        let other = a.current_path_version(PATH)?;
        self.synchronize(a, Default::default())?;
        self.clock.0.fetch_add(HOUR_MS, Ordering::SeqCst);
        b.write_file(PATH, &self.body)?;
        let late = b.current_path_version(PATH)?;
        assert_eq!(
            b.content_units(PATH)?.into_iter().collect::<BTreeSet<_>>(),
            self.units
        );
        deliver(b, a)?;
        if let Some(joined) = joined {
            deliver(a, joined)?;
            deliver(b, joined)?;
        }
        deliver(a, b)?;
        self.forget_local_packs()?;
        // The window is open: nobody knows a location outside the released packs,
        // and only the writer holds the bytes.
        for vault in [Some(a), joined].into_iter().flatten() {
            for pack in self.packs_of_units(vault)? {
                assert!(self.released.contains(&pack));
            }
            for unit in &self.units {
                // A range released beside a live neighbour reads as bytes that
                // do not open, so ask for a copy the vault's keys accept.
                let cas = Arc::clone(&vault.lock_inner()?.cas);
                assert!(!matches!(cas.get_cached_unit(unit), Ok(Some(_))));
            }
            assert_eq!(vault.head(PATH)?.heads.len(), 2);
        }
        Ok(Race { late, other })
    }

    /// `a` keeps its own file of a pack with a live neighbour, with the released
    /// range emptied; reading that range ends in `Corrupted`. Without the file,
    /// `a` is a device that has only the index and the store.
    fn forget_local_packs(&self) -> TestResult {
        for pack in &self.released {
            let name = crate::core::index::ObjectName::pack_slot(*pack).to_string();
            let relative = crate::core::index::store_layout::StoreLayout::default()
                .path_of(&name)
                .ok_or(Error::Aborted)?;
            match std::fs::remove_file(self.a.path.join("storage").join(relative)) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(error.into());
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// `b` seals and uploads its pack; its locator reaches every device.
    fn publish_late_pack(&self, joined: &Vault) -> TestResult {
        for _ in 0..4 {
            self.synchronize(&self.b, Default::default())?;
            self.clock.0.fetch_add(HOUR_MS, Ordering::SeqCst);
        }
        deliver(&self.b, &self.a)?;
        deliver(&self.b, joined)?;
        for vault in [&self.a, joined] {
            assert!(
                self.packs_of_units(vault)?
                    .iter()
                    .any(|pack| !self.released.contains(pack))
            );
        }
        Ok(())
    }
}

fn until(mut done: impl FnMut() -> Result<bool>) -> Result<()> {
    for _ in 0..8192 {
        if done()? {
            return Ok(());
        }
    }
    Err(Error::Aborted)
}

/// The version shown for [`PATH`] and how reading `late` ends.
fn verdict(vault: &Vault, race: &Race) -> Result<(VersionId, &'static str)> {
    let shown = vault.head(PATH)?.version;
    assert_eq!(vault.current_path_version(PATH)?, shown);
    let read = match vault.read_version_to_writer(&race.late, Vec::new()) {
        Ok(_) => "readable",
        Err(Error::ContentExpired) => "expired",
        Err(Error::ContentUnavailable) => "unavailable",
        Err(error) => return Err(error),
    };
    Ok((shown, read))
}

/// The version arrives before the locator of its new pack. A device that kept the
/// old locator and one that started from a checkpoint without it agree.
#[test]
fn freeze_review_compacted_pack_gives_a_late_version_one_verdict_everywhere() -> TestResult {
    let fixture = Reclaimed::new(Pack::Alone)?;
    let joined = fixture.cold_join(Pack::Alone)?;
    let race = fixture.race(Some(&joined))?;
    let expected = (race.late, "unavailable");
    let verdicts = [verdict(&fixture.a, &race)?, verdict(&joined, &race)?];
    assert_eq!(verdicts, [expected, expected], "[kept the log, joined]");
    for vault in [&fixture.a, &joined] {
        assert!(matches!(
            vault.read_file(PATH),
            Err(Error::ContentUnavailable)
        ));
    }

    fixture.publish_late_pack(&joined)?;
    for vault in [&fixture.a, &joined] {
        assert_eq!(verdict(vault, &race)?, (race.late, "readable"));
        assert_eq!(vault.read_file(PATH)?, fixture.body);
    }
    Ok(())
}

/// A lagging store that still holds the compacted pack serves the version to a
/// device that knows its old locator.
#[test]
fn freeze_review_compacted_pack_is_read_while_it_is_present() -> TestResult {
    let fixture = Reclaimed::new(Pack::Alone)?;
    let race = fixture.race(None)?;
    assert_eq!(verdict(&fixture.a, &race)?, (race.late, "unavailable"));
    for (pack, bytes) in fixture.released.iter().zip(&fixture.released_bytes) {
        let name = crate::core::index::ObjectName::pack_slot(*pack);
        fixture.store.put(&name, &mut bytes.as_slice())?;
    }
    assert_eq!(verdict(&fixture.a, &race)?, (race.late, "readable"));
    assert_eq!(fixture.a.read_file(PATH)?, fixture.body);
    Ok(())
}

/// A pack that is released and not compacted still expires the version everywhere.
#[test]
fn freeze_review_compacted_pack_rule_leaves_a_released_pack_expiring() -> TestResult {
    let fixture = Reclaimed::new(Pack::BesideLive)?;
    let joined = fixture.cold_join(Pack::BesideLive)?;
    let race = fixture.race(Some(&joined))?;
    let expected = (race.other, "expired");
    let verdicts = [verdict(&fixture.a, &race)?, verdict(&joined, &race)?];
    assert_eq!(verdicts, [expected, expected], "[kept the log, joined]");
    for vault in [&fixture.a, &joined] {
        assert_eq!(vault.read_file(PATH)?, OTHER_BODY);
    }
    Ok(())
}

/// A device that kept the log does not change its verdict by activating a
/// checkpoint that omits the old locator.
#[test]
fn freeze_review_compacted_pack_verdict_survives_a_checkpoint_import() -> TestResult {
    let fixture = Reclaimed::new(Pack::Alone)?;
    let race = fixture.race(None)?;
    let a = &fixture.a;
    let before = verdict(a, &race)?;
    let earlier = a.latest_checkpoint_publication()?;
    let mut claim = None;
    for _ in 0..8 {
        fixture.synchronize(
            a,
            StoreMaintenanceOptions {
                checkpoint_min_new_segments_count: 1,
                checkpoint_min_interval_ms: 0,
                ..Default::default()
            },
        )?;
        let latest = a.latest_checkpoint_publication()?;
        if let Some(publication) = latest.filter(|_| latest != earlier)
            && let Ok(manifest) = a.prepared_checkpoint_manifest(publication)
        {
            claim = Some((publication, manifest));
            break;
        }
    }
    let (publication, manifest) = claim.ok_or("no checkpoint was published")?;
    let name = manifest.name();
    a.start_checkpoint_import(name, manifest.bytes(), Default::default())?;
    until(|| {
        let progress = a.checkpoint_import_step(
            name,
            &mut |object| a.prepared_checkpoint_data(publication, *object).map(Some),
            &mut |device, seq| Ok(a.segment(&device, seq)?.map(|(_, bytes)| bytes)),
        )?;
        Ok(progress.verified)
    })?;
    a.start_checkpoint_shadow(name, Default::default())?;
    until(|| Ok(a.checkpoint_shadow_step(name)?.originals_merged))?;
    let materialize = || a.checkpoint_materialization_step(name);
    until(|| Ok(materialize()?.causal_sources_ready))?;
    a.start_checkpoint_materialization(name)?;
    until(|| Ok(materialize()?.original_effects_applied))?;
    until(|| Ok(a.checkpoint_activation_step(name)?.published))?;
    let after = verdict(a, &race)?;
    assert_eq!([before, after], [(race.late, "unavailable"); 2]);
    Ok(())
}

/// What a user sees at `path`: whether it exists, whether its directory lists it,
/// and what reading it gives.
type Displayed = (bool, bool, Option<Vec<u8>>);

fn displayed(vault: &Vault, path: &str) -> Result<Displayed> {
    let listed = vault.list("")?.iter().any(|entry| entry.path == path);
    let body = match vault.read_file(path) {
        Ok(body) => Some(body),
        Err(Error::NotFound(_)) => None,
        Err(error) => return Err(error),
    };
    Ok((vault.exists(path)?, listed, body))
}

/// Compare what devices display without printing file contents.
fn assert_displayed(vault: &Vault, expected: &[(&str, Option<&[u8]>)], when: &str) {
    let mut differs = Vec::new();
    for (path, body) in expected {
        match displayed(vault, path) {
            Ok((exists, listed, found))
                if exists == body.is_some()
                    && listed == body.is_some()
                    && found.as_deref() == *body => {}
            Ok((exists, listed, found)) => differs.push(format!(
                "{path}: exists {exists}, listed {listed}, read {:?} bytes",
                found.map(|body| body.len())
            )),
            Err(error) => differs.push(format!("{path}: {error:?}")),
        }
    }
    assert!(differs.is_empty(), "{when}: {differs:?}");
}

/// A third device publishes a new location of the retired units. One device
/// applies the late versions before that locator, another one after it.
#[test]
fn freeze_review_expiry_change_displays_one_state_in_either_arrival_order() -> TestResult {
    let fixture = Reclaimed::new(Pack::BesideLive)?;
    let locator_first = fixture.cold_join(Pack::BesideLive)?;
    locator_first.set_test_staging_capacity(1024 * 1024 * 1024)?;
    let (version_first, writer) = (&fixture.a, &fixture.b);

    version_first.delete_file(PATH)?;
    version_first.move_file("kept", "moved")?;
    version_first.write_file("moved", OTHER_BODY)?;
    fixture.clock.0.fetch_add(HOUR_MS, Ordering::SeqCst);
    writer.write_file(PATH, &fixture.body)?;
    writer.move_file("kept", "moved late")?;
    writer.write_file("moved late", &fixture.body)?;
    deliver(writer, version_first)?;
    fixture.forget_local_packs()?;
    assert_displayed(
        version_first,
        &[
            (PATH, None),
            ("moved", Some(OTHER_BODY)),
            ("moved late", None),
        ],
        "the late versions are expired",
    );

    locator_first.write_file("copy", &fixture.body)?;
    for _ in 0..4 {
        fixture.synchronize(&locator_first, Default::default())?;
    }
    deliver(&locator_first, version_first)?;
    for vault in [version_first, &locator_first] {
        assert!(
            fixture
                .packs_of_units(vault)?
                .iter()
                .any(|pack| !fixture.released.contains(pack))
        );
    }
    deliver(writer, &locator_first)?;
    deliver(version_first, &locator_first)?;

    let body = Some(fixture.body.as_slice());
    let expected = [(PATH, body), ("moved", None), ("moved late", body)];
    assert_displayed(&locator_first, &expected, "locator first");
    assert_displayed(version_first, &expected, "version first");
    Ok(())
}

/// A device that starts from a checkpoint with the expired version displays what
/// the device that published it does.
#[test]
fn freeze_review_expiry_change_reaches_a_device_that_joins_from_a_checkpoint() -> TestResult {
    let fixture = Reclaimed::new(Pack::BesideLive)?;
    let (a, b) = (&fixture.a, &fixture.b);
    let file = a.head(PATH)?.heads[0].file;
    a.delete_file(PATH)?;
    fixture.clock.0.fetch_add(HOUR_MS, Ordering::SeqCst);
    b.write_file(PATH, &fixture.body)?;
    deliver(b, a)?;
    let earlier = a.latest_checkpoint_publication()?;
    for _ in 0..8 {
        fixture.synchronize(
            a,
            StoreMaintenanceOptions {
                checkpoint_min_new_segments_count: 1,
                checkpoint_min_interval_ms: 0,
                ..Default::default()
            },
        )?;
    }
    assert_ne!(a.latest_checkpoint_publication()?, earlier);
    let joined = fixture.cold_join(Pack::BesideLive)?;
    for vault in [a, &joined] {
        let state = vault.lock_inner()?.db.read()?.file_state(&file)?;
        assert_eq!(state.ok_or(Error::Aborted)?.heads.len(), 2);
        assert_displayed(vault, &[(PATH, None)], "the late version is expired");
    }
    Ok(())
}

/// Devices around the anchor that releases the only pack of a version `reader`
/// shows. A signer that voted holds every later segment until the anchor is
/// resolved, so only a read-only device applies the version before it admits it.
struct Releasing {
    fixture: Reclaimed,
    third: Vault,
    reader: Vault,
    /// Position of the signer that admitted the anchor; the next one wrote the
    /// version, the one after it deleted the file.
    last: usize,
}

impl Releasing {
    /// The signers `[last, writer, deleter]`.
    fn signers(&self) -> [&Vault; 3] {
        let all = [&self.fixture.a, &self.fixture.b, &self.third];
        std::array::from_fn(|offset| all[(self.last + offset) % 3])
    }
}

fn synchronize(fixture: &Reclaimed, vault: &Vault) -> TestResult {
    fixture.synchronize(
        vault,
        StoreMaintenanceOptions {
            garbage_collection_enabled: std::ptr::eq(vault, &fixture.a),
            ..Default::default()
        },
    )
}

/// Synchronize `reader` while the store does not show it the pages of any plan
/// the signers hold. Moving the objects aside stands for a store that lists
/// late; gives the number of pages withheld.
fn synchronize_before_plan_pages(
    fixture: &Reclaimed,
    signers: [&Vault; 3],
    reader: &Vault,
) -> std::result::Result<usize, AnyError> {
    let mut names = std::collections::BTreeSet::new();
    for signer in signers {
        let inner = signer.lock_inner()?;
        for (_, stored) in crate::core::storage::reclamation_plans::all_plans(&inner.db.read()?)? {
            let plan = stored.plan;
            names.extend(plan.dead_packs.top);
            names.extend(plan.repacked_packs.top);
            names.extend(plan.superseded_objects.top);
        }
    }
    let hidden = fixture.root.path().join("not-arrived");
    std::fs::create_dir_all(&hidden)?;
    let mut pages = Vec::new();
    for name in names {
        let relative = crate::core::index::store_layout::StoreLayout::default()
            .path_of(&name.to_string())
            .ok_or(Error::Aborted)?;
        let stored = fixture.store.root().join(relative);
        if stored.exists() {
            let aside = hidden.join(pages.len().to_string());
            std::fs::rename(&stored, &aside)?;
            pages.push((stored, aside));
        }
    }
    synchronize(fixture, reader)?;
    for (stored, aside) in &pages {
        std::fs::rename(aside, stored)?;
    }
    Ok(pages.len())
}

fn releasing(plan_pages_arrive: bool) -> std::result::Result<Releasing, AnyError> {
    let fixture = Reclaimed::retired(Pack::BesideLive)?;
    let (a, b) = (&fixture.a, &fixture.b);
    let enroll = |name: &str, role| -> std::result::Result<Vault, AnyError> {
        let pending = PendingDevice::new(name)?.with_access_role(role);
        let enrollment = a.enroll_device(&pending.request()?)?;
        let path = fixture.root.path().join(name);
        let vault = pending.complete(path, "pw", &enrollment, Default::default())?;
        vault.set_clock(fixture.clock.clone())?;
        vault.set_test_staging_capacity(1024 * 1024 * 1024)?;
        crate::sync::register_store_content_source(&vault, fixture.store.clone())?;
        crate::sync::engine::configure_test_store(&vault, &fixture.store, false)?;
        Ok(vault)
    };
    let third = enroll("third", crate::core::index::AccessRole::ReadWrite)?;
    let reader = enroll("reader", crate::core::index::AccessRole::ReadOnly)?;
    // The last voter admits the releasing anchor at once; the other signers
    // voted for it and still write on the anchor before it.
    let mut admitted = None;
    'rounds: for _ in 0..512 {
        for (index, vault) in [a, b, &third].into_iter().enumerate() {
            synchronize(&fixture, vault)?;
            if fixture.releases(vault)? {
                admitted = Some(index);
                break 'rounds;
            }
        }
        if plan_pages_arrive {
            synchronize(&fixture, &reader)?;
        } else {
            synchronize_before_plan_pages(&fixture, [a, b, &third], &reader)?;
        }
        fixture.clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    let devices = Releasing {
        last: admitted.ok_or("no anchor released the old pack")?,
        fixture,
        third,
        reader,
    };
    let [last, writer, deleter] = devices.signers();
    let (fixture, reader) = (&devices.fixture, &devices.reader);
    assert!(!fixture.releases(writer)? && !fixture.releases(deleter)?);
    deleter.delete_file(PATH)?;
    writer.write_file(PATH, &fixture.body)?;
    deliver(deleter, reader)?;
    deliver(writer, reader)?;
    assert!(!fixture.releases(reader)?);
    assert_displayed(
        reader,
        &[(PATH, Some(fixture.body.as_slice()))],
        "before the release",
    );
    // Only `writer` has the bytes. It does not run, so it publishes no pack.
    deliver(last, reader)?;
    Ok(devices)
}

/// The anchor is admitted before the store shows the pages of its plan. Its
/// released bitmap records the release at once, and the pages change nothing.
#[test]
fn freeze_review_expiry_change_follows_a_release_without_the_plan_pages() -> TestResult {
    let devices = releasing(false)?;
    let signers = devices.signers();
    let (fixture, reader) = (&devices.fixture, &devices.reader);
    let head = signers[0].finality_head()?.ok_or(Error::Aborted)?;
    for _ in 0..8 {
        if reader.finality_head()?.as_ref() == Some(&head) {
            break;
        }
        assert_ne!(synchronize_before_plan_pages(fixture, signers, reader)?, 0);
    }
    assert_eq!(reader.finality_head()?.as_ref(), Some(&head));
    assert!(!reader.plan_pages_wanted()?.is_empty());
    assert!(reader.pending_reclamation_fences()?.is_empty());
    assert!(fixture.releases(reader)?);
    assert_displayed(reader, &[(PATH, None)], "the pages did not arrive");

    synchronize(fixture, reader)?;
    assert_eq!(reader.finality_head()?.as_ref(), Some(&head));
    assert!(reader.pending_reclamation_fences()?.is_empty());
    assert!(fixture.releases(reader)?);
    assert_eq!(fixture.packs_of_units(reader)?, fixture.released);
    assert_displayed(reader, &[(PATH, None)], "the pages arrived");
    Ok(())
}

/// A locator recomputes only what a released location made expire. The stored
/// views are made stale by hand here, so that a recomputation is visible.
#[test]
fn freeze_review_expiry_change_ignores_a_further_location_of_a_held_unit() -> TestResult {
    use crate::core::storage::anchor_locks;
    let root = TempDir::new()?;
    let a = Vault::create(root.path().join("a"), "pw")?;
    let pending = PendingDevice::new("second")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    let mut state = 7;
    let bodies = [random(&mut state, 4096), random(&mut state, 4096)];
    let paths = ["held", "released"];
    for path in paths {
        a.write_file(path, b"base")?;
    }
    deliver(&a, &b)?;
    let mut packs = Vec::new();
    for (path, body) in paths.iter().zip(&bodies) {
        a.flush_remote_pack(true)?;
        a.write_file(path, body)?;
        packs.push(a.flush_remote_pack(true)?.ok_or(Error::Aborted)?);
        b.write_file(path, OTHER_BODY)?;
    }
    deliver(&b, &a)?;

    let mut stale = Vec::new();
    {
        let inner = a.lock_inner()?;
        let tx = inner.db.write()?;
        for path in paths {
            let file = tx.path_entry(path)?.ok_or(Error::Aborted)?.files[0];
            let mut state = tx.file_state(&file)?.ok_or(Error::Aborted)?;
            assert_eq!(state.heads.len(), 2);
            let shown = state.current;
            let loser = state.heads.iter().find(|head| **head != shown);
            state.current = *loser.ok_or(Error::Aborted)?;
            state.time_ms = tx.version(&state.current)?.ok_or(Error::Aborted)?.time_ms;
            tx.put_file_state(&file, &state)?;
            stale.push((file, state.current, shown));
        }
        let anchor = [0x37; 32];
        anchor_locks::put_fences(&tx, anchor, &[packs[1].locator.pack])?;
        anchor_locks::release_admitted(&tx, anchor)?;
        tx.commit()?;
    }
    for (index, body) in bodies.iter().enumerate() {
        b.write_file(&format!("copy-{index}"), body)?;
    }
    b.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
    deliver(&b, &a)?;

    let inner = a.lock_inner()?;
    let tx = inner.db.read()?;
    let mut current = Vec::new();
    for ((file, ..), path) in stale.iter().zip(["copy-0", "copy-1"]) {
        let unit = b.content_units(path)?[0];
        let mut locations = 0;
        crate::core::storage::unit_index::visit_ranges(&tx, &unit, |_, _| {
            locations += 1;
            Ok(())
        })?;
        assert_eq!(locations, 2);
        current.push(tx.file_state(file)?.ok_or(Error::Aborted)?.current);
    }
    assert_eq!(current, [stale[0].1, stale[1].2]);
    Ok(())
}

/// An anchor releases the only pack of a version that is shown, and later the
/// version gets a new location. The deletion beside it is shown in between.
#[test]
fn freeze_review_expiry_change_follows_a_release_and_a_new_location() -> TestResult {
    let devices = releasing(true)?;
    let [last, writer, deleter] = devices.signers();
    let (fixture, reader) = (&devices.fixture, &devices.reader);
    let late = [(PATH, Some(fixture.body.as_slice()))];
    for _ in 0..8 {
        if fixture.releases(reader)? {
            break;
        }
        synchronize(fixture, reader)?;
    }
    assert!(fixture.releases(reader)?);
    assert_eq!(fixture.packs_of_units(reader)?, fixture.released);
    deliver(deleter, last)?;
    deliver(writer, last)?;
    assert_displayed(last, &[(PATH, None)], "version after the release");
    assert_displayed(reader, &[(PATH, None)], "version before the release");

    for _ in 0..4 {
        synchronize(fixture, writer)?;
    }
    deliver(writer, last)?;
    deliver(writer, reader)?;
    fixture.forget_local_packs()?;
    for vault in [writer, last, reader] {
        assert_displayed(vault, &late, "at the new location");
    }
    Ok(())
}
