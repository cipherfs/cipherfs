//! Seeded histories for the two-reader comparison.
//!
//! Each seed drives three to four directory-synchronized devices through a
//! random sequence of file, directory and object writes, partitions that
//! leave a device writing offline, a long absence and return, a revocation
//! with writes past its cutoff, a late enrollment, purges and the reclamation
//! that follows, and a cold recovery join at the end. Every remaining device
//! and the cold reader must export the same tree.
//!
//! `CIPHERFS_SEEDED_HISTORY_FIXTURE_PATH` names an absent directory that
//! receives one `seed-<n>/` per seed: the store, the recovery key, the trust
//! anchor, the native `plaintext/` and a `summary.json`. The reader lane
//! exports each store with both bundled readers and compares byte for byte.
//! `CIPHERFS_SEEDED_HISTORY_SEEDS` is `FIRST-LAST` (default `1-2`).
use super::reclaim_tests::{HOUR_MS, STORE_DELAY_MS, TestClock, copy_tree};
use super::*;
use cipherfs::core::chunking::ChunkingStrategy;
use cipherfs::core::vault::{ExportOptions, PendingDevice};
use cipherfs::core::{VaultWriteOptions, index::RetentionPolicy};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

const DAY_MS: u64 = 24 * HOUR_MS;

const PATHS: [&str; 10] = [
    "a.txt",
    "docs/b.txt",
    "docs/deep/c.bin",
    "d.bin",
    "e",
    "docs/f",
    "g/h/i.txt",
    "j.txt",
    "k/l.bin",
    "名前/ü.txt",
];
const DIRECTORIES: [&str; 4] = ["empty", "docs/empty", "k/sub", "g/h/j"];
const OBJECT_KEYS: [&[u8]; 4] = [b"raw\0key", b"obj/1", &[0xff; 40], b"\x01"];

/// splitmix64: the same seed gives the same history on every platform.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn pick<'a, T: ?Sized>(&mut self, items: &[&'a T]) -> &'a T {
        items[self.below(items.len() as u64) as usize]
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() >> 56) as u8).collect()
    }
    fn body(&mut self) -> Vec<u8> {
        let len = match self.below(4) {
            0 => self.below(64),
            1 => self.below(4096),
            2 => self.below(48 * 1024),
            _ => 48 * 1024 + self.below(96 * 1024),
        };
        self.bytes(len as usize)
    }
}

struct Device {
    name: String,
    vault: Vault,
    /// Steps left without synchronizing; zero means online.
    offline_steps: u64,
    revoked: bool,
    collects: bool,
}

#[derive(Default, serde::Serialize)]
struct Summary {
    seed: u64,
    steps_count: u64,
    devices_count: u64,
    operations: BTreeMap<&'static str, (u64, u64)>,
    revoked_device: Option<String>,
    writes_after_revocation_count: u64,
    absent_days: u64,
    enrolled_late: bool,
    purges_count: u64,
    deleted_packs_count: u64,
    deleted_pack_bytes: u64,
    anchor_height: Option<u64>,
    files_count: u64,
    empty_directories_count: u64,
}

impl Summary {
    fn count(&mut self, operation: &'static str, ok: bool) {
        let entry = self.operations.entry(operation).or_default();
        if ok {
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
    }
}

struct History {
    root: tempfile::TempDir,
    clock: Arc<TestClock>,
    store: Arc<crate::sync::DirectoryObjectStore>,
    devices: Vec<Device>,
    recovery_key: String,
    summary: Summary,
    /// What happened, in order, for a failure report.
    trace: Vec<String>,
}

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

impl History {
    fn new(seed: u64) -> TestResult<Self> {
        let root = tempfile::tempdir()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis() as u64;
        let clock = Arc::new(TestClock(AtomicU64::new(now.saturating_sub(365 * DAY_MS))));
        std::fs::create_dir_all(root.path().join("store"))?;
        let store = Arc::new(crate::sync::DirectoryObjectStore::open(
            root.path().join("store"),
            Default::default(),
        )?);
        let a = Vault::create_with_clock(root.path().join("a"), "pw", clock.clone())?;
        let recovery = a.set_up_recovery_key()?;
        a.set_retention_policy(RetentionPolicy {
            grace_ms: HOUR_MS,
            local_drop_margin_ms: HOUR_MS,
            store_gc_delay_ms: STORE_DELAY_MS,
            ..Default::default()
        })?;
        // A member away for more than a day is closed and must announce its
        // return, so a long absence exercises dormancy.
        a.set_vault_policy(cipherfs::core::VaultPolicy {
            offline_member_max_ms: DAY_MS,
            ..a.vault_policy()?
        })?;
        let mut history = Self {
            root,
            clock,
            store,
            devices: Vec::new(),
            recovery_key: recovery.to_text().expose_secret().to_owned(),
            summary: Summary {
                seed,
                ..Default::default()
            },
            trace: Vec::new(),
        };
        history.adopt("a", a, true)?;
        Ok(history)
    }

    fn adopt(&mut self, name: &str, vault: Vault, collects: bool) -> TestResult<()> {
        vault.set_clock(self.clock.clone())?;
        vault.set_test_staging_capacity(1024 * 1024 * 1024)?;
        vault.set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 16 * 1024,
            },
            ..VaultWriteOptions::default()
        })?;
        crate::sync::register_store_content_source(&vault, self.store.clone())?;
        super::configure_test_store(&vault, &self.store, collects)?;
        self.note(format!("{name} is {}", vault.device_id()?));
        self.devices.push(Device {
            name: name.to_owned(),
            vault,
            offline_steps: 0,
            revoked: false,
            collects,
        });
        self.summary.devices_count += 1;
        Ok(())
    }

    /// Enroll a new device sponsored by device 0, which is never revoked.
    fn enroll(&mut self, name: &str) -> TestResult<()> {
        // A dormant sponsor cannot export its authority proof; it returns first.
        if !self.devices.is_empty() && self.devices[0].vault.own_dormant()? {
            self.synchronize(0)?;
        }
        let pending = PendingDevice::new(name)?;
        let bundle = self.devices[0].vault.enroll_device(&pending.request()?)?;
        let vault = pending.complete(
            self.root.path().join(name),
            "pw",
            &bundle,
            Default::default(),
        )?;
        self.adopt(name, vault, false)
    }

    fn advance(&self, ms: u64) {
        self.clock.0.fetch_add(ms, Ordering::SeqCst);
    }

    fn note(&mut self, event: String) {
        self.trace.push(event);
    }

    fn synchronize(&mut self, index: usize) -> TestResult<()> {
        let name = self.devices[index].name.clone();
        self.note(format!("{name}: synchronize"));
        if !self.devices[index].revoked {
            // A closed member announces its return before it publishes.
            let vault = &self.devices[index].vault;
            if vault.own_dormant()? {
                let outcome = vault.publish_member_active().map(|_| ());
                self.summary.count("publish_member_active", outcome.is_ok());
                self.note(format!("{name}: publish_member_active {outcome:?}"));
            }
        }
        let device = &self.devices[index];
        let run = || {
            VaultSyncEngine::new(&device.vault, self.store.as_ref())
                .with_maintenance_options(crate::sync::StoreMaintenanceOptions {
                    garbage_collection_enabled: device.collects,
                    ..Default::default()
                })
                .synchronize()
        };
        let mut report = run();
        // A member closed while it was away learns so in this round, as the
        // anchor fixture's dormant writer does; it announces its return and
        // synchronizes again.
        if report.is_err() && !device.revoked && device.vault.own_dormant()? {
            let outcome = device.vault.publish_member_active().map(|_| ());
            self.summary.count("publish_member_active", outcome.is_ok());
            self.trace.push(format!(
                "{name}: closed after {:?}, publish_member_active {outcome:?}",
                report.as_ref().err().map(ToString::to_string)
            ));
            report = run();
        }
        match report {
            Ok(report) => {
                self.summary.deleted_packs_count += report.gc.deleted_packs;
                self.summary.deleted_pack_bytes += report.gc.deleted_bytes;
                self.summary.count("synchronize", true);
                Ok(())
            }
            // A revoked device may learn of its revocation here.
            Err(_) if device.revoked => {
                self.summary.count("synchronize", false);
                Ok(())
            }
            Err(error) => {
                let manifests: Vec<String> = self
                    .store
                    .list("c/", None, 1000)
                    .map(|page| page.entries.into_iter().map(|entry| entry.name).collect())
                    .unwrap_or_default();
                Err(format!(
                    "{} failed to synchronize: {error}\nstore manifests: {manifests:?}",
                    device.name
                )
                .into())
            }
        }
    }

    fn operate(&mut self, rng: &mut Rng, index: usize) {
        let vault = &self.devices[index].vault;
        let path = rng.pick(&PATHS);
        let (operation, ok) = match rng.below(100) {
            0..=29 => ("write", vault.write_file(path, &rng.body()).is_ok()),
            30..=39 => {
                let offset = rng.below(64 * 1024);
                let len = 1 + rng.below(20_000) as usize;
                let data = rng.bytes(len);
                (
                    "write_range",
                    vault.write_range(path, offset, &data).is_ok(),
                )
            }
            40..=44 => (
                "truncate",
                vault.truncate_file(path, rng.below(40_000)).is_ok(),
            ),
            45..=53 => ("move", vault.move_file(path, rng.pick(&PATHS)).is_ok()),
            54..=61 => ("delete", vault.delete_file(path).is_ok()),
            62..=66 => (
                "create_directory",
                vault.create_directory(rng.pick(&DIRECTORIES)).is_ok(),
            ),
            67..=69 => (
                "remove_directory",
                vault.remove_directory(rng.pick(&DIRECTORIES)).is_ok(),
            ),
            70..=79 => {
                let key = rng.pick(&OBJECT_KEYS);
                ("put_object", vault.put_object(key, &rng.body()).is_ok())
            }
            80..=84 => (
                "delete_object",
                vault.delete_object(rng.pick(&OBJECT_KEYS)).is_ok(),
            ),
            85..=87 => {
                let ok = matches!(vault.purge_history(path), Ok(Some(_)));
                self.summary.purges_count += u64::from(ok);
                ("purge_history", ok)
            }
            _ => ("flush", vault.flush_pending_records().is_ok()),
        };
        self.summary.count(operation, ok);
        let name = self.devices[index].name.clone();
        self.note(format!("{name}: {operation} {path} ok={ok}"));
    }

    fn run(&mut self, rng: &mut Rng) -> TestResult<()> {
        self.enroll("b")?;
        if rng.chance(70) {
            self.enroll("c")?;
        }
        let steps = 60 + rng.below(80);
        self.summary.steps_count = steps;
        let revoke_at =
            (self.devices.len() == 3 && rng.chance(80)).then(|| 10 + rng.below(steps - 20));
        let enroll_at = rng.chance(50).then(|| rng.below(steps));
        let absence_at = rng.chance(60).then(|| rng.below(steps));
        for step in 0..steps {
            if Some(step) == enroll_at {
                self.enroll("late")?;
                self.summary.enrolled_late = true;
                self.note("a: enrolled late".into());
            }
            if Some(step) == revoke_at {
                self.revoke(rng, 2)?;
            }
            if Some(step) == absence_at {
                // A device other than the sponsor stays away for weeks while
                // the others continue, then comes back with its offline writes.
                let index = 1 + rng.below(self.devices.len() as u64 - 1) as usize;
                if !self.devices[index].revoked {
                    let days = 8 + rng.below(30);
                    self.devices[index].offline_steps = 6;
                    self.summary.absent_days = days;
                    let name = self.devices[index].name.clone();
                    self.note(format!("{name}: absent {days} days"));
                    self.advance(days * DAY_MS);
                }
            }
            for index in 0..self.devices.len() {
                let device = &mut self.devices[index];
                if device.offline_steps == 0 && !device.revoked && rng.chance(4) {
                    // A partition: this device writes without synchronizing.
                    device.offline_steps = 2 + rng.below(12);
                    let event = format!("{}: offline {} steps", device.name, device.offline_steps);
                    self.note(event);
                }
            }
            self.note(format!("step {step}"));
            let live: Vec<usize> = (0..self.devices.len())
                .filter(|&index| !self.devices[index].revoked)
                .collect();
            let index = live[rng.below(live.len() as u64) as usize];
            for _ in 0..1 + rng.below(3) {
                self.operate(rng, index);
            }
            if self.devices[index].offline_steps == 0 && rng.chance(50) {
                self.synchronize(index)?;
            }
            if rng.chance(25) {
                for other in live {
                    if self.devices[other].offline_steps == 0 {
                        self.synchronize(other)?;
                    }
                }
            }
            for device in &mut self.devices {
                device.offline_steps = device.offline_steps.saturating_sub(1);
            }
            self.advance(rng.below(3 * HOUR_MS));
        }
        self.settle(rng)
    }

    /// Device 0 revokes `index`; the revoked device has written past the
    /// revoker's view and publishes once more before it learns of it.
    fn revoke(&mut self, rng: &mut Rng, index: usize) -> TestResult<()> {
        self.synchronize(index)?;
        self.synchronize(0)?;
        let id = self.devices[index].vault.device_id()?;
        self.devices[0].vault.revoke_device(id)?;
        self.devices[index].revoked = true;
        self.summary.revoked_device = Some(self.devices[index].name.clone());
        let name = self.devices[index].name.clone();
        self.note(format!("a: revoked {name}"));
        for _ in 0..1 + rng.below(4) {
            self.operate(rng, index);
            self.summary.writes_after_revocation_count += 1;
        }
        self.synchronize(index)?;
        self.synchronize(0)
    }

    /// Everyone returns; every path's history is purged once and time passes
    /// until anchors confirm the retirements and reclamation can run.
    fn settle(&mut self, rng: &mut Rng) -> TestResult<()> {
        for device in &mut self.devices {
            device.offline_steps = 0;
        }
        let live: Vec<usize> = (0..self.devices.len())
            .filter(|&index| !self.devices[index].revoked)
            .collect();
        for _ in 0..3 {
            for &index in &live {
                self.synchronize(index)?;
            }
        }
        for path in PATHS {
            let index = live[rng.below(live.len() as u64) as usize];
            if matches!(self.devices[index].vault.purge_history(path), Ok(Some(_))) {
                self.summary.purges_count += 1;
            }
        }
        self.advance(25 * HOUR_MS);
        for _ in 0..128 {
            for &index in &live {
                self.synchronize(index)?;
            }
            self.advance(4 * HOUR_MS);
        }
        for _ in 0..3 {
            for &index in &live {
                self.synchronize(index)?;
            }
        }
        self.summary.anchor_height = self.devices[0]
            .vault
            .finality_head()?
            .map(|head| head.height);
        Ok(())
    }

    /// Every remaining device and a cold recovery join export the same tree.
    fn export(&mut self, target: Option<&Path>) -> TestResult<()> {
        let mut expected: Option<BTreeMap<String, Option<Vec<u8>>>> = None;
        let mut expected_view: Option<(String, Vec<String>)> = None;
        let mut first_export = None;
        for device in self.devices.iter().filter(|device| !device.revoked) {
            let report = device
                .vault
                .fetch_missing_content()
                .map_err(|e| format!("export.fetch({}): {e}", device.name))?;
            if !report.is_complete() {
                return Err(
                    format!("{}: content fetch incomplete: {report:?}", device.name).into(),
                );
            }
            let directory = self.root.path().join(format!("export-{}", device.name));
            let report = device
                .vault
                .export_plaintext(&directory, ExportOptions::default())
                .map_err(|e| format!("export.plaintext({}): {e}", device.name))?;
            if !report.missing_content.is_empty() {
                return Err(format!("{}: export misses content: {report:?}", device.name).into());
            }
            let files = tree(&directory)?;
            let shown = view(&device.vault)?;
            match (&expected, &expected_view) {
                (Some(expected), Some((first, first_view))) => {
                    if expected != &files {
                        let mut diffs = Vec::new();
                        for (k, v) in expected {
                            match files.get(k) {
                                None => diffs.push(format!(
                                    "{first} only: {k} ({:?} B)",
                                    v.as_ref().map(|b| b.len())
                                )),
                                Some(ov) if ov != v => diffs.push(format!(
                                    "diff {k}: {first}={:?}B vs {}={:?}B",
                                    v.as_ref().map(|b| b.len()),
                                    device.name,
                                    ov.as_ref().map(|b| b.len()),
                                )),
                                _ => {}
                            }
                        }
                        for (k, v) in &files {
                            if !expected.contains_key(k) {
                                diffs.push(format!(
                                    "{} only: {k} ({:?} B)",
                                    device.name,
                                    v.as_ref().map(|b| b.len())
                                ));
                            }
                        }
                        let view_diff = compare_views(first, first_view, &device.name, &shown)
                            .err()
                            .map(|e| e.to_string())
                            .unwrap_or_else(|| "views identical".into());
                        let f_first = self.devices[0].vault.local_frontier().ok();
                        let f_cur = device.vault.local_frontier().ok();
                        return Err(format!(
                            "{} exports other files than {first}:\n{}\n{view_diff}\nfrontiers: {first}={f_first:?}\n{}={f_cur:?}",
                            device.name,
                            diffs.join("\n"),
                            device.name,
                        )
                        .into());
                    }
                    compare_views(first, first_view, &device.name, &shown)?;
                }
                _ => {
                    expected = Some(files);
                    expected_view = Some((device.name.clone(), shown));
                    first_export = Some(directory);
                }
            }
        }
        let (Some(expected), Some((first, first_view)), Some(first_export)) =
            (expected, expected_view, first_export)
        else {
            return Err("no device remains".into());
        };
        let cold_store = self.root.path().join("cold-store");
        copy_tree(&self.root.path().join("store"), &cold_store)?;
        let mut init = self.devices[0].vault.init_info()?;
        init.stores = vec![cipherfs::core::storage::StoreConfig::new(
            VaultSyncEngine::new(&self.devices[0].vault, self.store.as_ref()).store_id()?,
            cipherfs::core::storage::StoreLocation::Directory {
                path: cold_store,
                cloud_folder: false,
            },
        )];
        let recovery = cipherfs::core::RecoveryKey::parse(&self.recovery_key)?;
        let cold = crate::sync::stores::join_with_recovery_key(
            self.root.path().join("cold"),
            "pw",
            "cold reader",
            &init,
            &recovery,
        )
        .map_err(|e| format!("cold.join: {e:?}"))?;
        let report = cold
            .fetch_missing_content()
            .map_err(|e| format!("cold.fetch: {e:?}"))?;
        if !report.is_complete() {
            return Err(format!("cold: content fetch incomplete: {report:?}").into());
        }
        let directory = self.root.path().join("export-cold");
        cold.export_plaintext(&directory, ExportOptions::default())
            .map_err(|e| format!("cold.export: {e:?}"))?;
        if expected != tree(&directory)? {
            return Err(format!("the cold recovery join exports other files than {first}").into());
        }
        compare_views(&first, &first_view, "cold", &view(&cold)?)?;
        self.summary.files_count = expected.values().filter(|bytes| bytes.is_some()).count() as u64;
        self.summary.empty_directories_count =
            expected.values().filter(|bytes| bytes.is_none()).count() as u64;
        if let Some(target) = target {
            copy_tree(&self.root.path().join("store"), &target.join("store"))?;
            copy_tree(&first_export, &target.join("plaintext"))?;
            for (path, bytes) in &expected {
                if bytes.is_none() {
                    std::fs::create_dir_all(target.join("plaintext").join(path))?;
                }
            }
            std::fs::write(
                target.join("recovery-key.txt"),
                format!("{}\n", self.recovery_key),
            )?;
            std::fs::write(
                target.join("init-info.json"),
                serde_json::to_vec_pretty(&serde_json::json!({
                    "format": "cipherfs-init-info", "version": 1,
                    "trust_anchor": init.trust_anchor, "stores": [],
                }))?,
            )?;
            std::fs::write(
                target.join("summary.json"),
                serde_json::to_vec_pretty(&self.summary)?,
            )?;
        }
        // Three-way hot/cleaned/cold anchor-state identity check (`todo-format-1-rethink` Step 5):
        // Verify that a cleaned live device (`collects = true`), an uncleaned live
        // device (`collects = false`), and the cold-recovered device (`cold`) derive
        // byte-identical head sets, compacted version sets, compacted pack sets, and
        // `k/` page names when evaluating the same post-head checkpoint cut & epoch.
        if let Some(uncleaned_idx) = self.devices.iter().position(|d| !d.revoked && !d.collects)
            && !self.devices[0].revoked
        {
            cold.set_clock(self.clock.clone())?;
            crate::sync::register_store_content_source(&cold, self.store.clone())?;
            let cleaned = &self.devices[0].vault;
            let uncleaned = &self.devices[uncleaned_idx].vault;
            // Ensure cleaned device actually runs local log cleanup if available.
            let _ = cleaned.drop_checkpoint_covered_segments(usize::MAX);
            for v in [cleaned, uncleaned] {
                if v.own_dormant()? {
                    let _ = v.publish_member_active();
                }
            }
            for _ in 0..16 {
                if !cleaned.own_dormant()?
                    && !cleaned.return_in_progress()?
                    && !uncleaned.own_dormant()?
                    && !uncleaned.return_in_progress()?
                {
                    break;
                }
                let _ = VaultSyncEngine::new(cleaned, self.store.as_ref()).synchronize();
                let _ = VaultSyncEngine::new(uncleaned, self.store.as_ref()).synchronize();
            }
            let wrote = if !cleaned.own_dormant()? && !cleaned.return_in_progress()? {
                cleaned
                    .write_file("three-way-check.txt", b"identical-k-pages")
                    .map_err(|e| format!("three_way.cleaned_write: {e}"))?;
                cleaned
                    .flush_pending_records()
                    .map_err(|e| format!("three_way.cleaned_flush: {e}"))?;
                true
            } else if !uncleaned.own_dormant()? && !uncleaned.return_in_progress()? {
                uncleaned
                    .write_file("three-way-check.txt", b"identical-k-pages")
                    .map_err(|e| format!("three_way.uncleaned_write: {e}"))?;
                uncleaned
                    .flush_pending_records()
                    .map_err(|e| format!("three_way.uncleaned_flush: {e}"))?;
                VaultSyncEngine::new(uncleaned, self.store.as_ref())
                    .synchronize()
                    .map_err(|e| format!("three_way.uncleaned_sync_wrote: {e}"))?;
                true
            } else {
                false
            };
            if wrote {
                self.advance(1_000);
            }
            let sync_opts = |collect| crate::sync::StoreMaintenanceOptions {
                garbage_collection_enabled: collect,
                checkpoint_min_new_segments_count: 1,
                checkpoint_min_interval_ms: 0,
                ..Default::default()
            };
            // Sync cleaned's new write to the store and publish a checkpoint on cleaned,
            // without letting uncleaned vote/admit before all three independently evaluate it.
            let mut next_cp = None;
            let head_before = cleaned.finality_head()?.map(|h| h.checkpoint);
            for _ in 0..32 {
                let r = VaultSyncEngine::new(cleaned, self.store.as_ref())
                    .with_maintenance_options(sync_opts(true))
                    .synchronize()
                    .map_err(|e| format!("three_way.cleaned_sync: {e}"))?;
                if r.checkpoint_published
                    && let Some(pub_res) = cleaned.latest_checkpoint_publication()?
                    && let Ok(prep) = cleaned.prepared_checkpoint_manifest(pub_res)
                {
                    let name = prep.name();
                    if cleaned
                        .checkpoint_import_progress(name)
                        .is_ok_and(|p| p.verified)
                        && head_before != Some(name)
                    {
                        next_cp = Some((name, prep.bytes().to_vec()));
                        break;
                    }
                }
            }
            // Pull the published suffix & checkpoint onto uncleaned and cold without admitting a new anchor.
            let pull_opts = crate::sync::StoreMaintenanceOptions {
                garbage_collection_enabled: false,
                checkpoint_min_new_segments_count: u64::MAX,
                checkpoint_min_interval_ms: u64::MAX,
                ..Default::default()
            };
            VaultSyncEngine::new(uncleaned, self.store.as_ref())
                .with_maintenance_options(pull_opts.clone())
                .synchronize()
                .map_err(|e| format!("three_way.uncleaned_pull: {e}"))?;
            VaultSyncEngine::new(&cold, self.store.as_ref())
                .with_maintenance_options(pull_opts)
                .synchronize()
                .map_err(|e| format!("three_way.cold_pull: {e}"))?;
            if let Some((cp_name, cp_bytes)) = next_cp
                && cleaned.finality_head()?.map(|h| h.checkpoint) == head_before
            {
                let ts = self.clock.0.load(Ordering::SeqCst);
                let fetch_store = |obj: &cipherfs::core::index::ObjectName| {
                    self.store
                        .get(obj)
                        .map(|f| match f {
                            Fetch::Found(b) => Some(b),
                            Fetch::NotArrived => None,
                        })
                        .map_err(|e| cipherfs::core::Error::Other(e.to_string()))
                };
                for (label, v) in [("uncleaned", uncleaned), ("cold", &cold)] {
                    let _ = v.start_checkpoint_import(cp_name, &cp_bytes, Default::default());
                    for _ in 0..512 {
                        let p = v
                            .checkpoint_import_step(
                                cp_name,
                                &mut |o| fetch_store(o),
                                &mut |dev, seq| {
                                    cleaned.segment(&dev, seq).map(|s| s.map(|(_, b)| b))
                                },
                            )
                            .map_err(|e| format!("three_way.import({label}): {e}"))?;
                        if p.verified {
                            break;
                        }
                    }
                    assert!(
                        v.checkpoint_import_progress(cp_name)?.verified,
                        "{label} did not verify shared checkpoint"
                    );
                }
                let c1 = cleaned
                    .compute_finality_candidate_for_test(cp_name, ts)
                    .map_err(|e| format!("three_way.cand(cleaned): {e}"))?;
                let c2 = uncleaned
                    .compute_finality_candidate_for_test(cp_name, ts)
                    .map_err(|e| format!("three_way.cand(uncleaned): {e}"))?;
                let c3 = cold
                    .compute_finality_candidate_for_test(cp_name, ts)
                    .map_err(|e| format!("three_way.cand(cold): {e}"))?;
                assert_eq!(
                    c1.compacted_versions, c2.compacted_versions,
                    "cleaned vs uncleaned compacted_versions"
                );
                assert_eq!(
                    c1.compacted_versions, c3.compacted_versions,
                    "cleaned vs cold compacted_versions"
                );
                assert_eq!(
                    c1.head_bitmap_pages, c2.head_bitmap_pages,
                    "cleaned vs uncleaned head_bitmap_pages"
                );
                assert_eq!(
                    c1.head_bitmap_pages, c3.head_bitmap_pages,
                    "cleaned vs cold head_bitmap_pages"
                );
                assert_eq!(
                    c1.retired_bitmap_pages, c2.retired_bitmap_pages,
                    "cleaned vs uncleaned retired_bitmap_pages"
                );
                assert_eq!(
                    c1.retired_bitmap_pages, c3.retired_bitmap_pages,
                    "cleaned vs cold retired_bitmap_pages"
                );
                assert_eq!(
                    c1.released_bitmap_pages, c2.released_bitmap_pages,
                    "cleaned vs uncleaned released_bitmap_pages"
                );
                assert_eq!(
                    c1.released_bitmap_pages, c3.released_bitmap_pages,
                    "cleaned vs cold released_bitmap_pages"
                );
                assert_eq!(
                    c1.compacted_packs, c2.compacted_packs,
                    "cleaned vs uncleaned compacted_packs"
                );
                assert_eq!(
                    c1.compacted_packs, c3.compacted_packs,
                    "cleaned vs cold compacted_packs"
                );
                assert_eq!(
                    c1.canonical_bytes()?,
                    c2.canonical_bytes()?,
                    "cleaned vs uncleaned candidate bytes"
                );
                assert_eq!(
                    c1.canonical_bytes()?,
                    c3.canonical_bytes()?,
                    "cleaned vs cold candidate bytes"
                );
            }
        }
        Ok(())
    }
}

/// What a device shows beyond file bytes: the identity and version at each
/// path, every conflict group with all of its heads, and the admitted anchor
/// (including all 5 retained-state `k/` page list roots).
fn view(vault: &Vault) -> TestResult<Vec<String>> {
    let mut shown = Vec::new();
    for path in PATHS {
        shown.push(match vault.head(path) {
            Ok(info) => format!("head {path}: {:?} {:?}", info.file, info.version),
            Err(_) => format!("head {path}: none"),
        });
    }
    for conflict in vault.conflicts("")? {
        shown.push(format!("conflict {conflict:?}"));
    }
    let anchor = vault
        .finality_head()?
        .map(|head| {
            head.hash().map(|hash| {
                (
                    head.height,
                    hash,
                    head.compacted_versions,
                    head.head_bitmap_pages,
                    head.retired_bitmap_pages,
                    head.released_bitmap_pages,
                    head.compacted_packs,
                )
            })
        })
        .transpose()?;
    shown.push(format!("anchor {anchor:?}"));
    Ok(shown)
}

fn compare_views(first: &str, expected: &[String], name: &str, shown: &[String]) -> TestResult<()> {
    if expected == shown {
        return Ok(());
    }
    // Lines present on one side only; a positional zip misaligns after the
    // first extra conflict group.
    let differences: Vec<String> = expected
        .iter()
        .filter(|line| !shown.contains(line))
        .map(|line| format!("{first} only: {line}"))
        .chain(
            shown
                .iter()
                .filter(|line| !expected.contains(line))
                .map(|line| format!("{name} only: {line}")),
        )
        .collect();
    Err(format!(
        "{name} shows another state than {first} ({} vs {} lines):\n{}",
        expected.len(),
        shown.len(),
        differences.join("\n")
    )
    .into())
}

/// Relative file paths with their bytes, and explicit empty directories.
fn tree(root: &Path) -> std::io::Result<BTreeMap<String, Option<Vec<u8>>>> {
    fn walk(
        root: &Path,
        directory: &Path,
        out: &mut BTreeMap<String, Option<Vec<u8>>>,
    ) -> std::io::Result<()> {
        let mut entries = std::fs::read_dir(directory)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        entries.sort();
        let relative = |path: &Path| {
            path.strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/")
        };
        if entries.is_empty() && directory != root {
            out.insert(relative(directory), None);
        }
        for path in entries {
            if path.is_dir() {
                walk(root, &path, out)?;
            } else {
                out.insert(relative(&path), Some(std::fs::read(&path)?));
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

fn seeds() -> TestResult<std::ops::RangeInclusive<u64>> {
    let text = std::env::var("CIPHERFS_SEEDED_HISTORY_SEEDS").unwrap_or_else(|_| "1-2".into());
    let (first, last) = text
        .split_once('-')
        .ok_or("CIPHERFS_SEEDED_HISTORY_SEEDS must be FIRST-LAST")?;
    Ok(first.parse()?..=last.parse()?)
}

#[test]
#[ignore = "acceptance run: the reader lane's `seeded` mode; seeds fail natively, see docs/cipherfs/todo-format-elegance-20261223.zh.md"]
fn seeded_histories_export_the_same_tree_everywhere() -> TestResult<()> {
    let target = std::env::var_os("CIPHERFS_SEEDED_HISTORY_FIXTURE_PATH").map(PathBuf::from);
    if let Some(target) = &target {
        assert!(
            !target.exists(),
            "fixture writer requires an absent staging directory"
        );
    }
    let mut failures = Vec::new();
    for seed in seeds()? {
        let mut rng = Rng(seed);
        let mut history = History::new(seed)?;
        let outcome = history.run(&mut rng).and_then(|()| {
            let directory = target
                .as_ref()
                .map(|target| target.join(format!("seed-{seed}")));
            history.export(directory.as_deref())
        });
        match outcome {
            Ok(()) => eprintln!("seed {seed}: {}", serde_json::to_string(&history.summary)?),
            Err(error) => {
                let start = history.trace.len().saturating_sub(40);
                let devices: Vec<_> = history
                    .trace
                    .iter()
                    .filter(|event| event.contains(" is "))
                    .cloned()
                    .collect();
                let report = format!(
                    "seed {seed}: {error}\n{}\nlast events:\n{}",
                    devices.join("\n"),
                    history.trace[start..].join("\n")
                );
                eprintln!("{report}");
                failures.push(report);
            }
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!("{} seeds failed", failures.len()).into())
    }
}

/// Seed 1: a device enrolled by a sponsor that knows another member's later
/// segments writes before its first synchronization. Its first segment
/// depends on those positions, which it has not yet fetched.
#[test]
fn a_device_that_writes_before_its_first_synchronization_joins() -> TestResult<()> {
    let mut history = History::new(0)?;
    history.enroll("c")?;
    for _ in 0..2 {
        history.synchronize(0)?;
        history.synchronize(1)?;
    }
    history.devices[0]
        .vault
        .write_file("before", b"checkpointed")?;
    let mut published = false;
    for _ in 0..64 {
        history.devices[0].vault.flush_pending_records()?;
        published = VaultSyncEngine::new(&history.devices[0].vault, history.store.as_ref())
            .with_maintenance_options(crate::sync::StoreMaintenanceOptions {
                checkpoint_min_new_segments_count: 1,
                checkpoint_min_interval_ms: 0,
                ..Default::default()
            })
            .synchronize()?
            .checkpoint_published;
        if published {
            break;
        }
    }
    assert!(published, "no checkpoint was published");
    history.synchronize(1)?;
    for index in 0..4 {
        history.devices[1]
            .vault
            .write_file(&format!("c/{index}"), b"from c")?;
        history.synchronize(1)?;
    }
    history.synchronize(0)?;
    history.enroll("late")?;
    history.devices[2]
        .vault
        .write_file("late", b"before the first sync")?;
    history.devices[2].vault.flush_pending_records()?;
    history.synchronize(0)?;
    history.synchronize(1)?;
    history.synchronize(2)?;
    history.synchronize(0)?;
    history.synchronize(2)?;
    assert_eq!(history.devices[2].vault.read_file("c/3")?, b"from c");
    assert_eq!(
        history.devices[0].vault.read_file("late")?,
        b"before the first sync"
    );
    Ok(())
}
