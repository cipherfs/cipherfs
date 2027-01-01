//! The executor of an accepted reclamation plan, on two directory-synchronized devices.
use super::*;
use cipherfs::core::vault::{AnchorPlan, Clock, PendingDevice};
use std::collections::BTreeSet;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

pub(super) const HOUR_MS: u64 = 60 * 60 * 1000;
/// The store delay of the fixture: the executor's own wait after it found a plan ready.
pub(super) const STORE_DELAY_MS: u64 = 48 * HOUR_MS;

pub(super) struct TestClock(pub(super) AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Two signers and a directory store holding the packs of an old version
/// that an anchor has retired and accepted a plan for.
pub(super) struct Accepted {
    pub(super) root: tempfile::TempDir,
    pub(super) a: Vault,
    pub(super) b: Vault,
    pub(super) clock: Arc<TestClock>,
    pub(super) store: Arc<crate::sync::DirectoryObjectStore>,
    /// Exact names of the packs of the plan.
    pub(super) dead: BTreeSet<String>,
    /// Exact names of the other objects of the plan: checkpoint objects of
    /// the anchor before the plan's base that the base no longer retains.
    pub(super) superseded: BTreeSet<String>,
    pub(super) plan: AnchorPlan,
    /// The recovery key of the vault in its text form.
    pub(super) recovery_key: String,
}

impl Accepted {
    pub(super) fn engine<'a>(&'a self, vault: &'a Vault, executes: bool) -> VaultSyncEngine<'a> {
        // The store is configured, so its reclaimer setting decides execution.
        super::configure_test_store(vault, &self.store, executes).expect("configure store");
        VaultSyncEngine::new(vault, self.store.as_ref()).with_maintenance_options(
            crate::sync::StoreMaintenanceOptions {
                garbage_collection_enabled: executes,
                ..Default::default()
            },
        )
    }

    pub(super) fn advance(&self, ms: u64) {
        self.clock.0.fetch_add(ms, Ordering::SeqCst);
    }

    /// Every name of the plan: the dead packs and the superseded objects.
    pub(super) fn plan_names(&self) -> BTreeSet<String> {
        self.dead.union(&self.superseded).cloned().collect()
    }

    /// The names of the plan among `deleted`. The only other delete allowed
    /// is the executor's own cleanup of an unanchored checkpoint manifest it
    /// published, which runs independently of reclamation.
    pub(super) fn plan_deletes(
        &self,
        executor: &Vault,
        deleted: Vec<String>,
    ) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
        let planned = self.plan_names();
        let author = executor.device_id()?;
        let anchors = executor.finality_anchors()?;
        let mut deletes = BTreeSet::new();
        for text in deleted {
            if planned.contains(&text) {
                deletes.insert(text);
                continue;
            }
            let name = cipherfs::core::ObjectName::parse_checked(&text)?;
            assert!(
                matches!(name, cipherfs::core::ObjectName::Checkpoint { publisher, .. }
                    if publisher == author),
                "the store was asked to delete {text}"
            );
            assert!(anchors.iter().all(|anchor| anchor.checkpoint != name));
        }
        Ok(deletes)
    }

    pub(super) fn store_id(&self) -> Result<cipherfs::core::StoreId, Box<dyn std::error::Error>> {
        // Identity only: building `engine` would also change the reclaimer.
        Ok(VaultSyncEngine::new(&self.a, self.store.as_ref()).store_id()?)
    }

    pub(super) fn present(&self, name: &str) -> Result<bool, Box<dyn std::error::Error>> {
        let name = cipherfs::core::ObjectName::parse_checked(name)?;
        Ok(matches!(
            self.store.get(&name)?,
            crate::sync::Fetch::Found(_)
        ))
    }

    fn original_plan_task(
        &self,
    ) -> Result<cipherfs::core::vault::ReclaimTask, Box<dyn std::error::Error>> {
        // A round can publish a new candidate after the executor finishes.
        self.a.maintain_retirements()?;
        Ok(self
            .a
            .reclaim_tasks(&self.store_id()?, true)?
            .tasks
            .into_iter()
            .find(|task| task.plan == self.plan.plan)
            .ok_or("original plan has no task")?)
    }
}

/// Run the device that plans (`a`, executing when `a_executes`) and the other
/// signer until an anchor accepts the plan of the dead packs on both.
pub(super) fn accepted_plan(
    a_executes: bool,
    b_executes: bool,
) -> Result<Accepted, Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(
        now.saturating_sub(365 * 24 * HOUR_MS),
    )));
    let a = Vault::create_with_clock(root.path().join("a"), "pw", clock.clone())?;
    let recovery = a.set_up_recovery_key()?;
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
    // Reclamation tests exercise small staged bodies, independent of host reserve.
    a.set_test_staging_capacity(1024 * 1024 * 1024)?;
    b.set_test_staging_capacity(1024 * 1024 * 1024)?;
    std::fs::create_dir_all(root.path().join("store"))?;
    let store = Arc::new(crate::sync::DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    crate::sync::register_store_content_source(&a, store.clone())?;
    crate::sync::register_store_content_source(&b, store.clone())?;
    super::configure_test_store(&a, &store, false)?;
    super::configure_test_store(&b, &store, false)?;
    let mut fixture = Accepted {
        root,
        a,
        b,
        clock,
        store,
        dead: BTreeSet::new(),
        superseded: BTreeSet::new(),
        plan: AnchorPlan {
            plan: [0; 32],
            store: cipherfs::core::StoreId([0; 16]),
            accepted: false,
            dead_packs: Default::default(),
            repacked_packs: Default::default(),
            superseded_objects: Default::default(),
            delete_count: 0,
            delete_bytes: 0,
            not_before_epoch_ms: 0,
        },
        recovery_key: recovery.to_text().expose_secret().to_owned(),
    };
    let (a, b) = (&fixture.a, &fixture.b);
    let first = fixture.engine(a, a_executes);
    let second = fixture.engine(b, b_executes);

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
    let mut dead = BTreeSet::new();
    let mut dead_bytes = 0;
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        fixture.advance(2 * HOUR_MS);
        let locators = a.known_pack_locators()?;
        let mut uploaded = !locators.is_empty();
        for locator in &locators {
            uploaded &= matches!(
                fixture.store.get(&locator.pack)?,
                crate::sync::Fetch::Found(_)
            );
        }
        if uploaded {
            dead = locators
                .iter()
                .map(|locator| locator.pack.to_string())
                .collect();
            dead_bytes = super::finality_tests::dead_pack_bytes(
                locators.iter().map(|locator| &locator.pack),
            )?;
            break;
        }
    }
    assert!(!dead.is_empty(), "the old body was not uploaded");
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
    fixture.advance(25 * HOUR_MS);
    let mut plan = None;
    for _ in 0..512 {
        first.synchronize()?;
        second.synchronize()?;
        fixture.advance(2 * HOUR_MS);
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
    let plan = match plan {
        Some(plan) => plan,
        None => {
            let a_height = a.finality_head()?.map(|head| head.height);
            let b_height = b.finality_head()?.map(|head| head.height);
            let a_candidates = a.finality_candidates()?.len();
            let b_candidates = b.finality_candidates()?.len();
            return Err(format!(
                "No anchor accepted a plan of the dead packs. Anchor heights {a_height:?}/{b_height:?}, candidates {a_candidates}/{b_candidates}"
            )
            .into());
        }
    };
    // Grace starts at the anchor that confirms the retirement and its
    // successor selects, so the plan is made against that successor and also
    // lists what the confirming anchor alone kept.
    let superseded = super::finality_tests::assert_plan_lists_dead_packs_and_superseded(
        a,
        &a.finality_head()?.ok_or("missing accepting anchor")?,
        &plan,
        &dead,
        dead_bytes,
    )?;
    // Rounds without time passing: the chain is checked for a second successor.
    for _ in 0..3 {
        first.synchronize()?;
        second.synchronize()?;
    }
    drop((first, second));
    fixture.dead = dead;
    fixture.superseded = superseded.iter().map(ToString::to_string).collect();
    fixture.plan = plan;
    Ok(fixture)
}

/// An executor finds the plan ready once, records its own clock then, and
/// may delete only from the later of the planner's time and that time plus
/// the store delay. Nothing leaves the store before.
#[test]
fn the_executor_waits_for_the_lower_bound_from_the_moment_it_found_the_plan_ready()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let store = fixture.store_id()?;
    let plan = &fixture.plan;
    let first = fixture.engine(&fixture.a, true);
    let round = fixture.a.reclaim_tasks(&store, true)?;
    assert!(round.unready.is_empty());
    assert_eq!(round.tasks.len(), 1);
    let task = &round.tasks[0];
    assert_eq!(task.plan, plan.plan);
    assert_eq!(task.delete_count, plan.delete_count);
    assert_eq!(task.cursor, 0);
    assert_eq!(task.phase, cipherfs::core::vault::ReclaimPhase::Waiting);
    // The clock was last read at or after the round that found the plan
    // ready; the bound is relative to that first time and never moves.
    assert!(task.ready_epoch_ms <= fixture.clock.0.load(Ordering::SeqCst));
    assert_eq!(
        task.executable_epoch_ms,
        plan.not_before_epoch_ms
            .max(task.ready_epoch_ms + STORE_DELAY_MS)
    );
    assert!(task.executable_epoch_ms > fixture.clock.0.load(Ordering::SeqCst));
    let ready = task.ready_epoch_ms;
    let executable = task.executable_epoch_ms;
    for _ in 0..4 {
        fixture.advance(2 * HOUR_MS);
        let report = first.synchronize()?;
        assert_eq!(report.gc.deleted_packs, 0);
    }
    for name in &fixture.dead {
        assert!(fixture.present(name)?);
    }
    // The same ready time after a restart and after the clock has moved.
    fixture.a.close()?;
    let reopened =
        Vault::open_with_clock(fixture.root.path().join("a"), "pw", fixture.clock.clone())?;
    let round = reopened.reclaim_tasks(&store, true)?;
    assert_eq!(round.tasks[0].ready_epoch_ms, ready);
    assert_eq!(round.tasks[0].executable_epoch_ms, executable);
    Ok(())
}

/// A plan whose pages are not held is not ready and is reported; once the
/// pages are held again it is ready. A store that does not report its
/// uploads confirmed gets no task either.
#[test]
fn a_plan_whose_pages_are_not_held_or_whose_store_is_unconfirmed_is_not_ready()
-> Result<(), Box<dyn std::error::Error>> {
    use cipherfs::core::vault::UnreadyReason;
    let fixture = accepted_plan(true, false)?;
    let store = fixture.store_id()?;
    let round = fixture.a.reclaim_tasks(&store, false)?;
    assert!(round.tasks.is_empty());
    assert_eq!(round.unready.len(), 1);
    assert_eq!(round.unready[0].plan, fixture.plan.plan);
    assert_eq!(round.unready[0].reason, UnreadyReason::UploadsUnconfirmed);

    let pages = fixture.root.path().join("a").join("checkpoint-bootstrap");
    let hidden = fixture.root.path().join("hidden-pages");
    std::fs::create_dir_all(&hidden)?;
    let mut moved = Vec::new();
    for entry in std::fs::read_dir(&pages)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with("k-") {
            moved.push(entry.path());
        }
    }
    assert!(!moved.is_empty());
    for path in &moved {
        std::fs::rename(path, hidden.join(path.file_name().ok_or("page name")?))?;
    }
    let round = fixture.a.reclaim_tasks(&store, true)?;
    assert!(round.tasks.is_empty());
    assert_eq!(round.unready[0].reason, UnreadyReason::PagesNotHeld);
    for path in &moved {
        std::fs::rename(hidden.join(path.file_name().ok_or("page name")?), path)?;
    }
    let round = fixture.a.reclaim_tasks(&store, true)?;
    assert!(round.unready.is_empty());
    assert_eq!(round.tasks.len(), 1);
    Ok(())
}

/// No plan of a store other than the one asked about gets a task.
#[test]
fn another_store_gets_no_task() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let other = cipherfs::core::StoreId([7; 16]);
    let round = fixture.a.reclaim_tasks(&other, true)?;
    assert!(round.tasks.is_empty() && round.unready.is_empty());
    Ok(())
}

/// A directory store that counts the deletes it is asked for and can be made
/// to refuse them or to stop the process at a chosen call.
pub(super) struct CountingStore {
    pub(super) inner: Arc<crate::sync::DirectoryObjectStore>,
    pub(super) deleted: std::sync::Mutex<Vec<String>>,
    /// Deletes that go through before the store refuses.
    pub(super) allow: AtomicU64,
    uploads_confirmed: std::sync::atomic::AtomicBool,
    /// Panic at the delete with this zero-based index, as a crash would.
    pub(super) crash_at: AtomicU64,
    /// Panic when the pack prefix is listed.
    pub(super) crash_on_list: std::sync::atomic::AtomicBool,
    /// An object put back into the store just before the next listing of the
    /// pack prefix.
    pub(super) reappear: std::sync::Mutex<Option<(cipherfs::core::ObjectName, Vec<u8>)>>,
}

impl CountingStore {
    pub(super) fn new(inner: Arc<crate::sync::DirectoryObjectStore>) -> Self {
        Self {
            inner,
            deleted: Default::default(),
            allow: AtomicU64::new(u64::MAX),
            uploads_confirmed: std::sync::atomic::AtomicBool::new(true),
            crash_at: AtomicU64::new(u64::MAX),
            crash_on_list: Default::default(),
            reappear: Default::default(),
        }
    }

    pub(super) fn deleted(&self) -> Vec<String> {
        self.deleted.lock().expect("deleted names").clone()
    }
}

#[test]
fn unconfirmed_uploads_hold_an_executable_plan_without_attempting_deletion()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let store_id = fixture.store_id()?;
    let task = fixture.original_plan_task()?;
    fixture
        .clock
        .0
        .store(task.executable_epoch_ms, Ordering::SeqCst);
    let store = CountingStore::new(fixture.store.clone());
    store.uploads_confirmed.store(false, Ordering::SeqCst);
    let collect = |store: &dyn ObjectStore| {
        crate::sync::gc::collect_store_with_policies(
            &fixture.a,
            store,
            store_id,
            Default::default(),
            None,
        )
    };
    #[cfg(not(target_os = "macos"))]
    {
        let cloud = (*fixture.store).clone().with_cloud_folder(true);
        assert!(cloud.requires_upload_confirmation());
        assert!(!cloud.uploads_confirmed()?);
        let report = collect(&cloud)?;
        assert_eq!(report.deleted_packs, 0);
        assert_eq!(report.deleted_segments, 0);
    }
    let report = collect(&store)?;
    assert_eq!(report.deleted_packs, 0);
    assert_eq!(report.deleted_segments, 0);
    assert_eq!(report.published_completions, 0);
    assert!(store.deleted().is_empty());
    assert!(report.unready_plans.iter().any(|plan| {
        plan.plan == fixture.plan.plan
            && plan.reason == cipherfs::core::vault::UnreadyReason::UploadsUnconfirmed
    }));
    for name in &fixture.dead {
        assert!(fixture.present(name)?);
    }
    assert_eq!(fixture.original_plan_task()?.cursor, task.cursor);
    // The fixture can hold unrelated checkpoint pages from the second signer.
    // Make every cached shard unavailable while the existing plan is executable.
    let hidden = tempfile::tempdir_in(fixture.root.path())?;
    let mut moved = Vec::new();
    for entry in std::fs::read_dir(fixture.root.path().join("a/checkpoint-bootstrap"))? {
        let entry = entry?;
        let path = entry.path();
        if crate::core::format::page_frame::peek_header(&std::fs::read(&path)?)
            .is_ok_and(|h| h.kind == crate::core::format::page_frame::PageKind::Shard)
        {
            let parked = hidden.path().join(entry.file_name());
            std::fs::rename(&path, &parked)?;
            moved.push((path, parked));
        }
    }
    assert!(
        !moved.is_empty(),
        "Fixture must exercise absent cached shards"
    );
    store.uploads_confirmed.store(true, Ordering::SeqCst);
    let report = collect(&store)?;
    // Check any copy rehydrated as cold input before restoring the fixture.
    // Archived-reader tests separately disallow fetching reconstructable shards.
    for (path, parked) in moved {
        match std::fs::read(&path) {
            Ok(bytes) => assert_eq!(bytes, std::fs::read(parked)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::rename(parked, path)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    assert_eq!(report.deleted_packs, fixture.dead.len() as u64);
    assert_eq!(report.published_completions, 1);
    Ok(())
}

impl ObjectStore for CountingStore {
    fn uploads_confirmed(&self) -> crate::sync::ObjectStoreResult<bool> {
        Ok(self.uploads_confirmed.load(Ordering::SeqCst))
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
        segment: &mut dyn FnMut(u64) -> crate::sync::ObjectStoreResult<Option<Vec<u8>>>,
    ) -> crate::sync::ObjectStoreResult<crate::sync::IndexAppendReport> {
        self.inner
            .append_index(device, through_seq, return_start, segment)
    }
    fn list_index_tails(&self) -> crate::sync::ObjectStoreResult<Vec<crate::sync::IndexTail>> {
        self.inner.list_index_tails()
    }
    fn read_index_tail(
        &self,
        tail: &crate::sync::IndexTail,
    ) -> crate::sync::ObjectStoreResult<Fetch> {
        self.inner.read_index_tail(tail)
    }
    fn limits(&self) -> crate::sync::ObjectStoreLimits {
        self.inner.limits()
    }
    fn put(
        &self,
        name: &cipherfs::core::ObjectName,
        payload: &mut dyn std::io::Read,
    ) -> crate::sync::ObjectStoreResult<crate::sync::PutResult> {
        self.inner.put(name, payload)
    }
    fn get(&self, name: &cipherfs::core::ObjectName) -> crate::sync::ObjectStoreResult<Fetch> {
        self.inner.get(name)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        size: usize,
    ) -> crate::sync::ObjectStoreResult<crate::sync::ObjectPage> {
        if prefix == "p/" {
            if self.crash_on_list.load(Ordering::SeqCst) {
                panic!("simulated stop before the listing");
            }
            if let Some((name, bytes)) = self.reappear.lock().expect("reappear").take() {
                self.inner.put(&name, &mut bytes.as_slice())?;
            }
        }
        self.inner.list(prefix, after, size)
    }
    fn delete(&self, name: &cipherfs::core::ObjectName) -> crate::sync::ObjectStoreResult<()> {
        let index = self.deleted.lock().expect("deleted names").len() as u64;
        if index == self.crash_at.load(Ordering::SeqCst) {
            panic!("simulated stop before delete {index}");
        }
        if index >= self.allow.load(Ordering::SeqCst) {
            return Err(crate::sync::ObjectStoreError::Unsupported(
                "the fixture refuses deletes",
            ));
        }
        self.inner.delete(name)?;
        self.deleted
            .lock()
            .expect("deleted names")
            .push(name.to_string());
        Ok(())
    }
}

/// Every object name below the pack prefix of the store.
pub(super) fn pack_names(
    store: &dyn ObjectStore,
) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let mut names = BTreeSet::new();
    let mut after: Option<String> = None;
    loop {
        let page = store.list("p/", after.as_deref(), 256)?;
        names.extend(page.entries.iter().map(|entry| entry.name.clone()));
        match page.next_after {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    Ok(names)
}

/// Put a pack object that no plan lists and that nothing else refers to.
pub(super) fn put_unknown_pack(
    fixture: &Accepted,
) -> Result<cipherfs::core::ObjectName, Box<dyn std::error::Error>> {
    let body = vec![0x5a_u8; 4096];
    let pack = cipherfs::core::index::PackId::new(
        fixture.a.device_id()?,
        9_999,
        *blake3::hash(&body).as_bytes(),
        body.len() as u64,
    )?;
    let name = cipherfs::core::ObjectName::pack_slot(pack);
    fixture.store.put(&name, &mut body.as_slice())?;
    Ok(name)
}

#[test]
fn recovery_delete_requires_a_verified_survivor_outside_the_plan()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let head = fixture.a.finality_head()?.ok_or("anchor missing")?.hash()?;
    let store_path = fixture.root.path().join("recovery-survivor-store");
    std::fs::create_dir(&store_path)?;
    let store = crate::sync::DirectoryObjectStore::open(store_path, Default::default())?;
    let (old_name, old_wire) = fixture
        .a
        .recovery_envelope(Default::default())?
        .ok_or("old envelope missing")?;
    store.put(&old_name, &mut old_wire.as_slice())?;
    let targets = BTreeSet::from([old_name]);
    let try_delete = || {
        crate::sync::gc::delete_with_recovery_survivor(
            &fixture.a,
            &store,
            head,
            old_name,
            &targets,
            || store.delete(&old_name).map_err(|error| error.to_string()),
        )
    };
    assert!(try_delete().is_err());
    assert!(matches!(
        store.get(&old_name)?,
        crate::sync::Fetch::Found(_)
    ));

    let (other_old_name, other_old_wire) = fixture
        .b
        .recovery_envelope(Default::default())?
        .ok_or("other old envelope missing")?;
    store.put(&other_old_name, &mut other_old_wire.as_slice())?;
    assert!(try_delete().is_err());
    fixture.a.rotate_recovery_key()?;
    let (new_name, new_wire) = fixture
        .a
        .recovery_envelope(Default::default())?
        .ok_or("current envelope missing")?;
    assert!(try_delete().is_err());
    store.put(&new_name, &mut new_wire.as_slice())?;
    try_delete()?;
    assert!(matches!(
        store.get(&old_name)?,
        crate::sync::Fetch::NotArrived
    ));
    assert!(matches!(
        store.get(&new_name)?,
        crate::sync::Fetch::Found(_)
    ));
    Ok(())
}

#[test]
fn directory_recovery_joins_after_anchored_envelope_deletion()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let first = fixture.engine(&fixture.a, true);
    let second = fixture.engine(&fixture.b, false);
    let (old_name, old_wire) = fixture
        .a
        .recovery_envelope(Default::default())?
        .ok_or("old envelope missing")?;
    fixture.store.put(&old_name, &mut old_wire.as_slice())?;
    let recovery = fixture.a.rotate_recovery_key()?;
    let (current_name, current_wire) = fixture
        .a
        .recovery_envelope(Default::default())?
        .ok_or("current envelope missing")?;
    fixture
        .store
        .put(&current_name, &mut current_wire.as_slice())?;

    let old_path = old_name.to_string();
    let mut accepted = None;
    for _ in 0..64 {
        first.synchronize()?;
        second.synchronize()?;
        if let Some(head) = fixture.a.finality_head()?
            && fixture.b.finality_head()?.as_ref() == Some(&head)
        {
            for plan in head.plans.iter().filter(|plan| plan.accepted) {
                let names = fixture.a.reclamation_plan_names(&plan.plan)?;
                if names.contains(&old_name) {
                    assert!(!names.contains(&current_name));
                    accepted = Some((head.hash()?, plan.plan));
                    break;
                }
            }
        }
        if accepted.is_some() {
            break;
        }
        fixture.advance(2 * HOUR_MS);
    }
    let (anchor, plan) = accepted.ok_or("no shared anchor accepted recovery-envelope deletion")?;
    assert!(fixture.present(&old_path)?);
    fixture.advance(STORE_DELAY_MS + 2 * HOUR_MS);
    for _ in 0..32 {
        first.synchronize()?;
        second.synchronize()?;
        if fixture.a.reclamation_completion(&plan)?.is_some() {
            break;
        }
        fixture.advance(2 * HOUR_MS);
    }
    assert!(fixture.a.reclamation_completion(&plan)?.is_some());
    assert!(!fixture.present(&old_path)?);
    assert!(fixture.present(&current_name.to_string())?);

    let mut init = fixture.a.init_info()?;
    init.stores = vec![cipherfs::core::storage::StoreConfig::new(
        fixture.store_id()?,
        cipherfs::core::storage::StoreLocation::Directory {
            path: fixture.root.path().join("store"),
            cloud_folder: false,
        },
    )];
    let cold = crate::sync::stores::join_with_recovery_key(
        fixture.root.path().join("after-envelope-deletion"),
        "pw",
        "recovery after envelope deletion",
        &init,
        &recovery,
    )?;
    assert!(
        cold.finality_anchors()?
            .iter()
            .any(|candidate| candidate.hash().is_ok_and(|hash| hash == anchor))
    );
    assert_eq!(cold.read_file("document")?, b"current");
    Ok(())
}

/// A device joins after a plan was completed and never learns of it. A later plan deletes
/// the pages of the first one. The device fetches what the verdict needs and votes.
#[test]
fn freeze_review_superseded_plan_pages_reach_a_joined_voter()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let pages = fixture.plan.root_pages();
    let second = fixture.engine(&fixture.b, false);
    fixture.advance(STORE_DELAY_MS + 2 * HOUR_MS);
    {
        let first = fixture.engine(&fixture.a, true);
        for _ in 0..32 {
            first.synchronize()?;
            second.synchronize()?;
            if fixture
                .a
                .reclamation_completion(&fixture.plan.plan)?
                .is_some()
            {
                break;
            }
            fixture.advance(2 * HOUR_MS);
        }
    }
    assert!(
        fixture
            .a
            .reclamation_completion(&fixture.plan.plan)?
            .is_some()
    );
    // The pages stay out of sight while the anchors move past the completion, so no
    // planner lists them yet.
    let hidden = fixture.root.path().join("hidden");
    std::fs::create_dir_all(&hidden)?;
    let mut aside = Vec::new();
    for (index, page) in pages.iter().enumerate() {
        let layout = cipherfs::core::index::store_layout::StoreLayout::default();
        let relative = layout.path_of(&page.to_string()).ok_or("no page path")?;
        let (stored, moved) = (
            fixture.store.root().join(relative),
            hidden.join(index.to_string()),
        );
        std::fs::rename(&stored, &moved)?;
        aside.push((stored, moved));
        let cipherfs::core::ObjectName::CheckpointData { hash, .. } = page else {
            return Err("plan page is not a page object".into());
        };
        for device in ["a", "b"] {
            let cache = fixture
                .root
                .path()
                .join(device)
                .join("checkpoint-bootstrap");
            for entry in std::fs::read_dir(cache)? {
                let entry = entry?;
                if entry
                    .file_name()
                    .to_string_lossy()
                    .contains(&hex::encode(hash))
                {
                    std::fs::remove_file(entry.path())?;
                }
            }
        }
    }
    let height = |vault: &Vault| -> Result<u64, Box<dyn std::error::Error>> {
        Ok(vault.finality_head()?.map_or(0, |head| head.height))
    };
    let start = height(&fixture.a)?;
    {
        let first = fixture.engine(&fixture.a, false);
        for _ in 0..256 {
            if height(&fixture.a)?.min(height(&fixture.b)?) >= start + 3 {
                break;
            }
            first.synchronize()?;
            second.synchronize()?;
            fixture.advance(2 * HOUR_MS);
        }
    }
    assert!(height(&fixture.a)? >= start + 3);
    let mut init = fixture.a.init_info()?;
    init.stores = vec![cipherfs::core::storage::StoreConfig::new(
        fixture.store_id()?,
        cipherfs::core::storage::StoreLocation::Directory {
            path: fixture.root.path().join("store"),
            cloud_folder: false,
        },
    )];
    let cold = crate::sync::stores::join_with_recovery_key_with_clock(
        fixture.root.path().join("joined"),
        "pw",
        "joined after the completion",
        &init,
        &cipherfs::core::RecoveryKey::parse(&fixture.recovery_key)?,
        fixture.clock.clone(),
    )?;
    cold.set_test_staging_capacity(1024 * 1024 * 1024)?;
    assert!(cold.reclamation_plan_names(&fixture.plan.plan).is_err());

    // The pages show up again once the joined device is one of the signers.
    let third = fixture.engine(&cold, false);
    let voted = |previous| cold.finality_vote(previous).map(|vote| vote.is_some());
    let mut signs = false;
    {
        let first = fixture.engine(&fixture.a, false);
        for _ in 0..256 {
            first.synchronize()?;
            second.synchronize()?;
            third.synchronize()?;
            let head = fixture.a.finality_head()?.ok_or("missing anchor")?;
            signs = voted(head.previous_anchor)?;
            if signs {
                break;
            }
            fixture.advance(2 * HOUR_MS);
        }
    }
    assert!(signs, "the joined device never voted");
    for (stored, moved) in &aside {
        std::fs::rename(moved, stored)?;
    }
    let first = fixture.engine(&fixture.a, true);
    let mut judged = None;
    for _ in 0..256 {
        first.synchronize()?;
        second.synchronize()?;
        third.synchronize()?;
        for anchor in fixture.a.finality_anchors()? {
            for plan in &anchor.plans {
                let names = fixture
                    .a
                    .reclamation_plan_names(&plan.plan)
                    .unwrap_or_default();
                if pages.iter().all(|page| names.contains(page)) {
                    judged = Some((anchor.clone(), plan.accepted));
                }
            }
        }
        if judged.is_some() {
            break;
        }
        fixture.advance(2 * HOUR_MS);
    }
    let (anchor, accepted) = judged.ok_or_else(|| {
        format!(
            "no anchor judged the pages: heights {:?}/{:?}/{:?}, candidates {}",
            height(&fixture.a),
            height(&fixture.b),
            height(&cold),
            fixture.a.finality_candidates().map_or(0, |open| open.len()),
        )
    })?;
    assert!(accepted);
    assert!(voted(anchor.previous_anchor)?);
    assert!(cold.reclamation_plan_names(&fixture.plan.plan).is_err());
    Ok(())
}

/// Exactly the names of the plan are deleted, in rounds after the lower
/// bound, and a pack object that no plan lists stays.
#[test]
fn the_executor_deletes_exactly_the_names_of_the_plan() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let unknown = put_unknown_pack(&fixture)?;
    let before = pack_names(fixture.store.as_ref())?;
    assert!(before.contains(&unknown.to_string()));
    assert!(fixture.dead.is_subset(&before));
    let counting = CountingStore::new(fixture.store.clone());
    let first = VaultSyncEngine::new(&fixture.a, &counting).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    fixture.advance(STORE_DELAY_MS + 2 * HOUR_MS);
    let mut deleted_packs = 0;
    let mut deleted_bytes = 0;
    for _ in 0..8 {
        let report = first.synchronize()?;
        deleted_packs += report.gc.deleted_packs;
        deleted_bytes += report.gc.deleted_bytes;
        assert!(report.gc.refused_deletes.is_empty());
        fixture.advance(2 * HOUR_MS);
    }
    // The pack count covers the packs; the bytes and the deleted names
    // also cover the superseded checkpoint objects of the plan.
    assert_eq!(deleted_packs, fixture.dead.len() as u64);
    assert_eq!(deleted_bytes, fixture.plan.delete_bytes);
    assert_eq!(
        fixture.plan_deletes(&fixture.a, counting.deleted())?,
        fixture.plan_names()
    );
    let after = pack_names(fixture.store.as_ref())?;
    assert_eq!(
        after,
        before
            .difference(&fixture.dead)
            .cloned()
            .collect::<BTreeSet<_>>()
    );
    assert!(after.contains(&unknown.to_string()));
    Ok(())
}

/// A refused delete leaves the cursor, is reported in the round and kept in
/// the task, and goes through in a later round.
#[test]
fn a_refused_delete_leaves_the_cursor_and_goes_through_later()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let counting = CountingStore::new(fixture.store.clone());
    counting.allow.store(0, Ordering::SeqCst);
    let first = VaultSyncEngine::new(&fixture.a, &counting).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    fixture.advance(STORE_DELAY_MS + 2 * HOUR_MS);
    let report = first.synchronize()?;
    assert_eq!(report.gc.deleted_packs, 0);
    assert_eq!(report.gc.refused_deletes.len(), 1);
    let refused = &report.gc.refused_deletes[0];
    assert_eq!(refused.plan, fixture.plan.plan);
    assert!(fixture.dead.contains(&refused.name));
    assert!(refused.error.contains("refuses deletes"));
    let task = fixture.original_plan_task()?;
    assert_eq!(task.cursor, 0);
    assert!(
        task.last_refusal
            .as_deref()
            .is_some_and(|text| text.contains("refuses deletes"))
    );
    for name in &fixture.dead {
        assert!(fixture.present(name)?);
    }
    // The store accepts deletes again.
    counting.allow.store(u64::MAX, Ordering::SeqCst);
    fixture.advance(2 * HOUR_MS);
    let mut deleted = 0;
    for _ in 0..4 {
        let report = first.synchronize()?;
        deleted += report.gc.deleted_packs;
        assert!(report.gc.refused_deletes.is_empty());
        fixture.advance(2 * HOUR_MS);
    }
    assert_eq!(deleted, fixture.dead.len() as u64);
    let task = fixture.original_plan_task()?;
    assert_eq!(task.cursor, fixture.plan.delete_count);
    assert!(task.last_refusal.is_none());
    for name in &fixture.dead {
        assert!(!fixture.present(name)?);
    }
    Ok(())
}

/// A stop in the middle of the deletes, then a reopened vault, ends with the
/// same store as an uninterrupted run.
#[test]
fn a_stop_between_deletes_and_a_reopened_vault_end_with_the_same_store()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let unknown = put_unknown_pack(&fixture)?;
    let before = pack_names(fixture.store.as_ref())?;
    let count = fixture.plan.delete_count;
    let planned = fixture.plan_names();
    // Stop before the last delete: all but one are gone, the cursor is behind.
    let stop = count.saturating_sub(1);
    let counting = CountingStore::new(fixture.store.clone());
    counting.crash_at.store(stop, Ordering::SeqCst);
    let first = VaultSyncEngine::new(&fixture.a, &counting).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    fixture.advance(STORE_DELAY_MS + 2 * HOUR_MS);
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| first.synchronize()));
    assert!(stopped.is_err(), "the store did not stop the executor");
    assert_eq!(counting.deleted().len() as u64, stop);
    drop(first);
    let clock = fixture.clock.clone();
    // The last deletes run under the vault's lock, which the simulated stop
    // leaves poisoned; a stopped process drops its vault without closing it.
    drop(fixture.a);
    let reopened =
        Vault::open_with_clock(fixture.root.path().join("a"), "pw", fixture.clock.clone())?;
    crate::sync::register_store_content_source(&reopened, fixture.store.clone())?;
    let again = CountingStore::new(fixture.store.clone());
    let engine = VaultSyncEngine::new(&reopened, &again).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    for _ in 0..6 {
        engine.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    let after = pack_names(fixture.store.as_ref())?;
    assert_eq!(
        after,
        before
            .difference(&fixture.dead)
            .cloned()
            .collect::<BTreeSet<_>>()
    );
    assert!(after.contains(&unknown.to_string()));
    for name in &planned {
        let name = cipherfs::core::ObjectName::parse_checked(name)?;
        assert!(!matches!(
            fixture.store.get(&name)?,
            crate::sync::Fetch::Found(_)
        ));
    }
    Ok(())
}

/// A device without the option deletes nothing, and the production profile
/// refuses a delete of a pack that it is asked for.
#[test]
fn a_device_without_the_option_deletes_no_packs() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let counting = CountingStore::new(fixture.store.clone());
    let second = VaultSyncEngine::new(&fixture.b, &counting);
    fixture.advance(2 * STORE_DELAY_MS);
    for _ in 0..4 {
        let report = second.synchronize()?;
        assert_eq!(report.gc.deleted_packs, 0);
        assert!(report.gc.refused_deletes.is_empty());
        fixture.advance(2 * HOUR_MS);
    }
    // Automatic checkpoint pruning is independent of pack reclamation.
    let deleted_packs: Vec<_> = counting
        .deleted()
        .into_iter()
        .filter(|name| name.starts_with("p/"))
        .collect();
    assert!(
        deleted_packs.is_empty(),
        "unexpected pack deletions: {deleted_packs:?}"
    );
    let profiled = crate::sync::maintenance::ProfiledStore::new(&counting);
    let name = cipherfs::core::ObjectName::parse_checked(
        fixture.dead.iter().next().ok_or("no dead pack")?,
    )?;
    assert!(matches!(
        profiled.delete(&name),
        Err(crate::sync::ObjectStoreError::Unsupported(_))
    ));
    for name in &fixture.dead {
        assert!(fixture.present(name)?);
    }
    Ok(())
}

/// A stop between the listing and the publication leaves a task that
/// publishes exactly one completion on the next run.
#[test]
fn a_stop_between_the_listing_and_the_publication_publishes_one_completion()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let counting = CountingStore::new(fixture.store.clone());
    counting
        .crash_on_list
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let first = VaultSyncEngine::new(&fixture.a, &counting).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    fixture.advance(STORE_DELAY_MS + 2 * HOUR_MS);
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| first.synchronize()));
    assert!(stopped.is_err(), "the store did not stop the executor");
    for name in &fixture.dead {
        assert!(!fixture.present(name)?);
    }
    assert!(
        fixture
            .a
            .reclamation_completion(&fixture.plan.plan)?
            .is_none()
    );
    drop(first);
    let clock = fixture.clock.clone();
    let plan = fixture.plan.plan;
    fixture.a.close()?;
    let reopened = Vault::open_with_clock(fixture.root.path().join("a"), "pw", clock.clone())?;
    crate::sync::register_store_content_source(&reopened, fixture.store.clone())?;
    let engine = VaultSyncEngine::new(&reopened, fixture.store.as_ref()).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    let second = VaultSyncEngine::new(&fixture.b, fixture.store.as_ref());
    let mut published = 0;
    for _ in 0..8 {
        published += engine.synchronize()?.gc.published_completions;
        second.synchronize()?;
        clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    assert_eq!(published, 1);
    for vault in [&reopened, &fixture.b] {
        assert_eq!(vault.reclamation_completion_records(&plan)?.len(), 1);
        assert!(vault.reclamation_completion(&plan)?.is_some());
    }
    Ok(())
}

/// A name of the plan that is in the store again when the pack prefix is
/// listed sends the cursor back to the start.
#[test]
fn a_name_that_reappears_before_the_listing_sends_the_cursor_back()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let name = cipherfs::core::ObjectName::parse_checked(
        fixture.dead.iter().next().ok_or("no dead pack")?,
    )?;
    let bytes = match fixture.store.get(&name)? {
        crate::sync::Fetch::Found(bytes) => bytes,
        _ => return Err("the dead pack is not in the store".into()),
    };
    let counting = CountingStore::new(fixture.store.clone());
    *counting.reappear.lock().expect("reappear") = Some((name, bytes));
    let first = VaultSyncEngine::new(&fixture.a, &counting).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    fixture.advance(STORE_DELAY_MS + 2 * HOUR_MS);
    let report = first.synchronize()?;
    assert_eq!(report.gc.reappeared_plans, vec![fixture.plan.plan]);
    assert_eq!(report.gc.published_completions, 0);
    let task = fixture.original_plan_task()?;
    assert_eq!(task.cursor, 0);
    assert_eq!(task.phase, cipherfs::core::vault::ReclaimPhase::Deleting);
    assert!(
        fixture
            .a
            .reclamation_completion(&fixture.plan.plan)?
            .is_none()
    );
    // It is deleted again, and then the plan completes once.
    let mut deleted = 0;
    let mut published = 0;
    for _ in 0..6 {
        fixture.advance(2 * HOUR_MS);
        let report = first.synchronize()?;
        deleted += report.gc.deleted_packs;
        published += report.gc.published_completions;
    }
    assert_eq!(deleted, fixture.dead.len() as u64);
    assert_eq!(published, 1);
    assert!(
        fixture
            .a
            .reclamation_completion(&fixture.plan.plan)?
            .is_some()
    );
    for name in &fixture.dead {
        assert!(!fixture.present(name)?);
    }
    Ok(())
}

/// Both devices forget that the store holds the packs of a completed plan.
#[test]
fn both_devices_forget_the_packs_of_a_completed_plan() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let store = fixture.store_id()?;
    let dead = fixture
        .dead
        .iter()
        .map(|name| cipherfs::core::ObjectName::parse_checked(name))
        .collect::<Result<Vec<_>, _>>()?;
    for name in &dead {
        assert!(fixture.a.store_has_pack(&store, name)?);
    }
    let first = fixture.engine(&fixture.a, true);
    let second = fixture.engine(&fixture.b, false);
    fixture.advance(STORE_DELAY_MS + 2 * HOUR_MS);
    for _ in 0..12 {
        first.synchronize()?;
        second.synchronize()?;
        fixture.advance(2 * HOUR_MS);
    }
    for vault in [&fixture.a, &fixture.b] {
        assert!(vault.reclamation_completion(&fixture.plan.plan)?.is_some());
        for name in &dead {
            assert!(!vault.store_has_pack(&store, name)?);
        }
    }
    Ok(())
}

#[test]
fn a_members_completion_cannot_stop_the_reclaimer_before_its_own_listing()
-> Result<(), Box<dyn std::error::Error>> {
    use cipherfs::core::vault::{ReclaimPhase, ReclaimProgress};

    let fixture = accepted_plan(true, false)?;
    let store_id = fixture.store_id()?;
    let plan = &fixture.plan;
    fixture.b.reclaim_tasks(&store_id, true)?;
    fixture.b.reclaim_progress(
        &plan.plan,
        &store_id,
        &ReclaimProgress {
            cursor: plan.delete_count,
            phase: ReclaimPhase::Confirming,
            last_refusal: None,
        },
    )?;
    assert!(
        fixture
            .b
            .publish_reclamation_completion(&plan.plan, &store_id)?
    );
    fixture.b.flush_pending_records()?;
    fixture.engine(&fixture.b, false).synchronize()?;
    for name in &fixture.dead {
        assert!(fixture.present(name)?);
    }

    let counting = CountingStore::new(fixture.store.clone());
    let executor = VaultSyncEngine::new(&fixture.a, &counting).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    fixture.advance(STORE_DELAY_MS + 2 * HOUR_MS);
    let observed = executor.synchronize()?;
    assert!(observed.gc.reappeared_plans.contains(&plan.plan));
    assert_eq!(observed.gc.deleted_packs, 0);
    assert!(
        fixture
            .plan_deletes(&fixture.a, counting.deleted())?
            .is_empty()
    );
    for _ in 0..8 {
        let report = executor.synchronize()?;
        assert_eq!(report.gc.published_completions, 0);
        if fixture
            .a
            .reclaim_tasks(&store_id, true)?
            .tasks
            .iter()
            .any(|task| task.plan == plan.plan && task.phase == ReclaimPhase::Completed)
        {
            break;
        }
    }
    for name in &fixture.dead {
        assert!(!fixture.present(name)?);
    }
    assert_eq!(
        fixture.a.reclamation_completion_records(&plan.plan)?.len(),
        1
    );
    assert!(
        fixture
            .a
            .reclaim_tasks(&store_id, true)?
            .tasks
            .iter()
            .any(|task| task.plan == plan.plan && task.phase == ReclaimPhase::Completed)
    );
    Ok(())
}

/// With the option on both devices of a store, the one that sees the other's
/// completion first publishes none and deletes nothing.
#[test]
fn the_executor_that_sees_a_completion_first_publishes_none()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, true)?;
    let unknown = put_unknown_pack(&fixture)?;
    let before = pack_names(fixture.store.as_ref())?;
    let counting = CountingStore::new(fixture.store.clone());
    let first = VaultSyncEngine::new(&fixture.a, fixture.store.as_ref()).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    let second = VaultSyncEngine::new(&fixture.b, &counting).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    // Both found the plan ready in the rounds of the fixture; the second
    // device stays quiet until the first has published its completion.
    fixture.advance(STORE_DELAY_MS + 2 * HOUR_MS);
    let mut published = 0;
    for _ in 0..6 {
        published += first.synchronize()?.gc.published_completions;
        fixture.advance(2 * HOUR_MS);
    }
    // The device that plans publishes a plan of its own as well, so the
    // first device completes every accepted plan of the store.
    let plans = fixture
        .a
        .head_reclamation_plans()?
        .into_iter()
        .map(|plan| plan.plan)
        .collect::<Vec<_>>();
    assert_eq!(published, plans.len() as u64);
    let report = second.synchronize()?;
    assert_eq!(report.gc.published_completions, 0);
    assert_eq!(report.gc.deleted_packs, 0);
    // Automatic checkpoint pruning is independent of pack reclamation.
    let deleted_packs: Vec<_> = counting
        .deleted()
        .into_iter()
        .filter(|name| name.starts_with("p/"))
        .collect();
    assert!(
        deleted_packs.is_empty(),
        "unexpected pack deletions: {deleted_packs:?}"
    );
    for _ in 0..2 {
        second.synchronize()?;
        first.synchronize()?;
    }
    for vault in [&fixture.a, &fixture.b] {
        for plan in &plans {
            assert_eq!(vault.reclamation_completion_records(plan)?.len(), 1);
            assert!(vault.reclamation_completion(plan)?.is_some());
        }
    }
    let after = pack_names(fixture.store.as_ref())?;
    assert_eq!(
        after,
        before
            .difference(&fixture.dead)
            .cloned()
            .collect::<BTreeSet<_>>()
    );
    assert!(after.contains(&unknown.to_string()));
    Ok(())
}

/// Two executors that work at the same time end with the same store as one,
/// both completed, and delete no name outside the plan.
#[test]
fn two_executors_end_with_the_store_of_one() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, true)?;
    let plans = fixture.a.head_reclamation_plans()?;
    assert!(!plans.is_empty());
    let unknown = put_unknown_pack(&fixture)?;
    let before = pack_names(fixture.store.as_ref())?;
    let left = CountingStore::new(fixture.store.clone());
    let right = CountingStore::new(fixture.store.clone());
    let options = crate::sync::StoreMaintenanceOptions {
        garbage_collection_enabled: true,
        ..Default::default()
    };
    let first = VaultSyncEngine::new(&fixture.a, &left).with_maintenance_options(options);
    let second = VaultSyncEngine::new(&fixture.b, &right).with_maintenance_options(options);
    fixture.advance(STORE_DELAY_MS + 2 * HOUR_MS);
    for _ in 0..8 {
        first.synchronize()?;
        second.synchronize()?;
        fixture.advance(2 * HOUR_MS);
    }
    for vault in [&fixture.a, &fixture.b] {
        let store = fixture.store_id()?;
        // A round votes after its maintenance, and a vote marks the anchor
        // conflict check pending again; maintenance checks it as the next
        // round would.
        vault.maintain_retirements()?;
        let round = vault.reclaim_tasks(&store, true)?;
        for plan in &plans {
            assert!(vault.reclamation_completion(&plan.plan)?.is_some());
            let task = round
                .tasks
                .iter()
                .find(|task| task.plan == plan.plan)
                .ok_or("original plan has no task")?;
            assert_eq!(task.phase, cipherfs::core::vault::ReclaimPhase::Completed);
        }
    }
    let attempted = left
        .deleted()
        .into_iter()
        .chain(right.deleted())
        .filter(|name| name.starts_with("p/"))
        .collect::<BTreeSet<_>>();
    assert!(
        attempted.is_subset(&fixture.dead),
        "unexpected deletions: {:?}",
        attempted.difference(&fixture.dead).collect::<Vec<_>>()
    );
    let after = pack_names(fixture.store.as_ref())?;
    assert_eq!(
        after,
        before
            .difference(&fixture.dead)
            .cloned()
            .collect::<BTreeSet<_>>()
    );
    assert!(after.contains(&unknown.to_string()));
    Ok(())
}

/// Status shows, per plan, the time the executor deletes from, the cursor and
/// the count, the last refused delete, and the completion with its executor.
#[test]
fn status_shows_the_wait_the_cursor_the_refusal_and_the_completion()
-> Result<(), Box<dyn std::error::Error>> {
    use cipherfs::core::vault::ReclaimPhase;
    let fixture = accepted_plan(true, false)?;
    let plan = fixture.plan.plan;
    let find =
        |vault: &Vault| -> Result<cipherfs::core::vault::PlanStatus, Box<dyn std::error::Error>> {
            vault
                .reclamation_status()?
                .into_iter()
                .find(|status| status.plan == plan)
                .ok_or_else(|| "the plan is not in the status".into())
        };
    // The executor knows when it deletes from; the other device has no task.
    let waiting = find(&fixture.a)?;
    assert_eq!(waiting.phase, Some(ReclaimPhase::Waiting));
    let from = waiting.executable_epoch_ms.ok_or("no executable time")?;
    assert!(from > fixture.clock.0.load(Ordering::SeqCst));
    assert_eq!(waiting.cursor, 0);
    assert_eq!(waiting.delete_count, fixture.plan.delete_count);
    assert!(waiting.completion.is_none());
    let other = find(&fixture.b)?;
    assert_eq!(other.phase, None);
    assert_eq!(other.executable_epoch_ms, None);

    // A refused delete is shown with the cursor it left.
    let counting = CountingStore::new(fixture.store.clone());
    counting.allow.store(0, Ordering::SeqCst);
    let first = VaultSyncEngine::new(&fixture.a, &counting).with_maintenance_options(
        crate::sync::StoreMaintenanceOptions {
            garbage_collection_enabled: true,
            ..Default::default()
        },
    );
    fixture.advance(STORE_DELAY_MS + 2 * HOUR_MS);
    first.synchronize()?;
    let refused = find(&fixture.a)?;
    assert_eq!(refused.phase, Some(ReclaimPhase::Deleting));
    assert_eq!(refused.cursor, 0);
    assert_eq!(refused.executable_epoch_ms, Some(from));
    assert!(
        refused
            .last_refusal
            .as_deref()
            .is_some_and(|text| text.contains("refuses deletes"))
    );

    // Once it completes both devices show the completion and its executor.
    counting.allow.store(u64::MAX, Ordering::SeqCst);
    let second = fixture.engine(&fixture.b, false);
    for _ in 0..8 {
        fixture.advance(2 * HOUR_MS);
        first.synchronize()?;
        second.synchronize()?;
    }
    for vault in [&fixture.a, &fixture.b] {
        let done = find(vault)?;
        let (executor, completion) = done.completion.ok_or("no completion in the status")?;
        assert_eq!(executor, fixture.a.device_id()?);
        assert_eq!(completion.deleted_count, fixture.plan.delete_count);
        assert_eq!(completion.deleted_bytes, fixture.plan.delete_bytes);
    }
    let done = find(&fixture.a)?;
    assert_eq!(done.phase, Some(ReclaimPhase::Completed));
    assert_eq!(done.cursor, fixture.plan.delete_count);
    assert!(done.last_refusal.is_none());
    assert_eq!(
        done.to_json()["completion"]["deleted_count"],
        fixture.plan.delete_count
    );
    Ok(())
}

/// Copy a directory tree.
pub(super) fn copy_tree(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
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

/// After a completed reclamation, an anchored archive keeps the plan proof
/// readable after the executor removes its standalone pages and packs. With
/// `CIPHERFS_RECLAIMED_STORE_FIXTURE_PATH` set to an absent directory the
/// store is kept there for the independent reader, together with the names of
/// the packs that were deleted.
#[test]
fn directory_sync_reclaimed_store_reads_as_the_current_files()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = accepted_plan(true, false)?;
    let first = fixture.engine(&fixture.a, true);
    let second = fixture.engine(&fixture.b, false);
    fixture.advance(STORE_DELAY_MS + 2 * HOUR_MS);
    for _ in 0..12 {
        first.synchronize()?;
        second.synchronize()?;
        fixture.advance(2 * HOUR_MS);
    }
    for vault in [&fixture.a, &fixture.b] {
        assert!(vault.reclamation_completion(&fixture.plan.plan)?.is_some());
    }
    for name in &fixture.dead {
        assert!(!fixture.present(name)?);
    }
    let proof_roots: Vec<String> = fixture
        .plan
        .root_pages()
        .into_iter()
        .map(|page| page.to_string())
        .collect();
    for _ in 0..64 {
        let mut any_present = false;
        for root in &proof_roots {
            if fixture.present(root)? {
                any_present = true;
                break;
            }
        }
        if !any_present {
            break;
        }
        fixture.advance(6 * HOUR_MS);
        first.synchronize()?;
        second.synchronize()?;
    }
    for root in &proof_roots {
        assert!(
            !fixture.present(root)?,
            "the executor did not remove the archived proof root"
        );
    }
    // A file written after the reclamation reaches the other device.
    fixture
        .a
        .write_file("later", b"written after the reclamation")?;
    for _ in 0..6 {
        first.synchronize()?;
        second.synchronize()?;
        fixture.advance(2 * HOUR_MS);
    }
    assert_eq!(
        fixture.b.read_file("later")?,
        b"written after the reclamation"
    );
    assert_eq!(fixture.b.read_file("document")?, b"current");
    if let Some(target) = std::env::var_os("CIPHERFS_RECLAIMED_STORE_FIXTURE_PATH") {
        let target = std::path::PathBuf::from(target);
        assert!(
            !target.exists(),
            "fixture writer requires an absent staging directory"
        );
        copy_tree(&fixture.root.path().join("store"), &target.join("store"))?;
        std::fs::write(target.join("recovery-key.txt"), &fixture.recovery_key)?;
        let info = fixture.a.init_info()?;
        std::fs::write(
            target.join("init-info.json"),
            serde_json::to_vec(&serde_json::json!({
                "format": "cipherfs-init-info", "version": 1,
                "trust_anchor": info.trust_anchor, "stores": info.stores,
            }))?,
        )?;
        let dead = fixture.dead.iter().cloned().collect::<Vec<_>>().join("\n");
        std::fs::write(target.join("dead-packs.txt"), format!("{dead}\n"))?;
        std::fs::write(
            target.join("completed-plan-root.txt"),
            format!("{}\n", proof_roots.join("\n")),
        )?;
    }
    let cold_store = fixture.root.path().join("cold-store");
    copy_tree(&fixture.root.path().join("store"), &cold_store)?;
    let mut init = fixture.a.init_info()?;
    init.stores = vec![cipherfs::core::storage::StoreConfig::new(
        fixture.store_id()?,
        cipherfs::core::storage::StoreLocation::Directory {
            path: cold_store,
            cloud_folder: false,
        },
    )];
    let recovery = cipherfs::core::RecoveryKey::parse(&fixture.recovery_key)?;
    let cold = crate::sync::stores::join_with_recovery_key(
        fixture.root.path().join("cold"),
        "pw",
        "proof archive reader",
        &init,
        &recovery,
    )?;
    assert_eq!(cold.read_file("document")?, b"current");
    assert_eq!(cold.read_file("later")?, b"written after the reclamation");
    // In Format 1 (`FORMAT.md §6.4`), completed reclamation plans and their
    // deleted proof pages are pruned once their completion lies inside
    // `base_anchor`'s cut; a cold reader starts cleanly from the latest anchor.
    assert!(matches!(
        cold.reclamation_plan_names(&fixture.plan.plan),
        Err(cipherfs::core::Error::NotFound(_))
    ));
    Ok(())
}
