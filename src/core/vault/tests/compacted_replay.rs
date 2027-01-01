use super::*;
use crate::core::index::IndexRecord;
use crate::core::index::retirement::DAY_MS;
use crate::core::storage::{anchor_archive, anchor_retirements, entry_store};
use crate::sync::{DirectoryObjectStore, StoreMaintenanceOptions, VaultSyncEngine};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[test]
fn compacted_identity_reappears_before_drop() -> TestResult {
    replay(false, true)
}

#[test]
fn compacted_identity_reappears_after_drop() -> TestResult {
    replay(true, true)
}

#[test]
fn fresh_write_after_drop_without_duplicate() -> TestResult {
    replay(true, false)
}

fn replay(drop_old: bool, duplicate: bool) -> TestResult {
    let root = TempDir::new()?;
    let directory = root.path().join("store");
    std::fs::create_dir(&directory)?;
    let store = DirectoryObjectStore::open(&directory, Default::default())?;
    let clock = Arc::new(TestClock(AtomicU64::new(1_800_000_000_000)));
    let vault = Vault::create_with_clock(root.path().join("vault"), "pw", clock.clone())?;
    crate::sync::engine::configure_test_store(&vault, &store, false)?;
    let advance = || -> std::result::Result<_, Box<dyn std::error::Error>> {
        let before = vault.finality_head()?.map_or(0, |head| head.height);
        clock.0.fetch_add(2 * DAY_MS, Ordering::SeqCst);
        let options = StoreMaintenanceOptions {
            checkpoint_min_new_segments_count: 1,
            checkpoint_min_interval_ms: 0,
            finality_application_profile_enabled: true,
            ..Default::default()
        };
        for _ in 0..32 {
            // Let time pass between rounds as it would. Commits in one
            // millisecond take later stamps, and an anchor cannot be
            // finalized before a commit it includes.
            clock.0.fetch_add(1, Ordering::SeqCst);
            VaultSyncEngine::new(&vault, &store)
                .with_maintenance_options(options)
                .synchronize()?;
            if let Some(head) = vault.finality_head()?
                && head.height > before
            {
                return Ok(head.hash()?);
            }
        }
        Err("no successor anchor".into())
    };
    vault.set_retention_policy(crate::core::index::RetentionPolicy {
        version_max_age_ms: 1,
        min_versions_per_file: 1,
        grace_ms: 100,
        local_drop_margin_ms: 4 * DAY_MS,
        ..Default::default()
    })?;
    let path = "repeated";
    vault.write_file(path, b"original")?;
    let old = vault.head(path)?.version;
    vault.flush_pending_records()?;
    let original = vault
        .lock_inner()?
        .db
        .read()?
        .version(&old)?
        .ok_or(Error::Aborted)?
        .record;
    for body in [b"parent".as_slice(), b"current"] {
        clock.0.fetch_add(1, Ordering::SeqCst);
        vault.write_file(path, body)?;
    }
    let current = vault.head(path)?.version;
    vault.flush_pending_records()?;
    let own = vault.device_id()?;
    let tip = vault
        .local_frontier()?
        .into_iter()
        .find(|tip| tip.device == own)
        .ok_or(Error::Aborted)?;
    vault.mark_published(tip.seq)?;
    let proposal = vault.purge_version(&old)?.ok_or(Error::Aborted)?;
    advance()?;
    let anchor = advance()?;
    let deadline = {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        assert!(anchor_archive::compacted_version(&tx, anchor, old)?);
        anchor_retirements::all_from(&tx, anchor)?
            .get(&proposal)
            .ok_or(Error::Aborted)?
            .deadlines
            .local_drop_epoch_ms
    };
    clock.0.store(deadline, Ordering::SeqCst);
    if drop_old {
        vault.maintain_retirements()?;
    }
    {
        let mut inner = vault.lock_inner()?;
        assert_eq!(
            entry_store::location(&inner.db.read()?, &old)?.is_none(),
            drop_old
        );
        if duplicate {
            inner
                .commit(vec![IndexRecord::Version(original)])
                .map_err(|e| Error::Other(format!("replaying original: {e}")))?;
        }
    }
    vault.flush_pending_records()?;
    assert_eq!(vault.head(path)?.version, current);
    assert_eq!(vault.read_file(path)?, b"current");
    vault.write_file(path, b"original")?;
    vault.flush_pending_records()?;
    let fresh = vault.head(path)?.version;
    assert_ne!(fresh, old);
    assert_ne!(fresh, current);
    assert_eq!(vault.read_file(path)?, b"original");
    let next = advance()?;
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        assert!(anchor_archive::compacted_version(&tx, next, old)?);
        assert!(!anchor_archive::compacted_version(&tx, next, fresh)?);
        assert_eq!(
            tx.version(&fresh)?.ok_or(Error::Aborted)?.record.parents,
            [current]
        );
    }
    assert_eq!(vault.head(path)?.version, fresh);
    vault.close()?;
    let reopened = Vault::open_with_clock(root.path().join("vault"), "pw", clock)?;
    assert_eq!(reopened.head(path)?.version, fresh);
    assert_eq!(reopened.read_file(path)?, b"original");
    Ok(())
}
