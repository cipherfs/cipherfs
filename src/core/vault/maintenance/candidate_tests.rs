use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

struct CandidateClock(AtomicU64);
impl Clock for CandidateClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[test]
fn policy_candidates_publish_bounded_batches_and_resume_file_history_after_reopen() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("candidates");
    let clock = Arc::new(CandidateClock(AtomicU64::new(10)));
    let vault = Vault::create_with_clock(&path, "password", clock.clone())?;
    vault.set_retention_policy(RetentionPolicy {
        min_versions_per_file: 1,
        version_max_age_ms: 0,
        trash_max_age_ms: 0,
        grace_ms: 100_000,
        local_drop_margin_ms: 100_000,
        store_gc_delay_ms: 100_000,
        ..RetentionPolicy::default()
    })?;
    for ordinal in 0..160u64 {
        vault.write_file("history", &ordinal.to_be_bytes())?;
    }
    let own = vault.device_id()?;
    let frontier = vault
        .flush_pending_records()
        .and_then(|_| vault.local_frontier())?
        .into_iter()
        .find(|p| p.device == own)
        .ok_or_else(|| Error::Corrupted("Missing candidate fixture frontier".into()))?;
    vault.mark_published(frontier.seq)?;
    clock.0.store(11, Ordering::Relaxed);
    let expected = {
        let inner = vault.lock_inner()?;
        r::candidates(&inner.db.read()?, own, 11)?
            .into_iter()
            .collect::<BTreeSet<_>>()
    };
    assert!(expected.len() > 64);
    vault.close()?;
    let mut published = BTreeSet::new();
    let mut completed = false;
    for _ in 0..32 {
        let vault = Vault::open_with_clock(&path, "password", clock.clone())?;
        let report = vault.maintain_retirements()?;
        if let Some(id) = report.policy_retirement {
            let inner = vault.lock_inner()?;
            let proposal = r::retirements(&inner.db.read()?)?
                .into_iter()
                .find(|p| p.id == id)
                .ok_or_else(|| Error::Corrupted("Missing published candidate proposal".into()))?;
            assert!(
                proposal.targets.len() <= 64,
                "A candidate pass must publish a bounded target batch"
            );
            published.extend(proposal.targets);
        }
        completed = published == expected;
        vault.close()?;
        if completed {
            break;
        }
    }
    assert!(
        completed,
        "Resumed candidate work must eventually publish every eligible historical version"
    );
    assert_eq!(published, expected);
    Ok(())
}

#[test]
fn policy_candidate_files_take_turns_at_one_clock_instant() -> Result<()> {
    let root = tempfile::tempdir()?;
    let clock = Arc::new(CandidateClock(AtomicU64::new(10)));
    let vault = Vault::create_with_clock(root.path(), "password", clock.clone())?;
    vault.set_retention_policy(RetentionPolicy {
        min_versions_per_file: 1,
        version_max_age_ms: 0,
        trash_max_age_ms: 0,
        grace_ms: 100_000,
        local_drop_margin_ms: 100_000,
        store_gc_delay_ms: 100_000,
        ..RetentionPolicy::default()
    })?;
    for ordinal in 0..160u64 {
        for path in ["first", "second"] {
            vault.write_file(path, &ordinal.to_be_bytes())?;
        }
    }
    let own = vault.device_id()?;
    let frontier = vault
        .flush_pending_records()
        .and_then(|_| vault.local_frontier())?
        .into_iter()
        .find(|p| p.device == own)
        .ok_or_else(|| Error::Corrupted("Missing fair candidate frontier".into()))?;
    vault.mark_published(frontier.seq)?;
    clock.0.store(11, Ordering::Relaxed);
    let mut files = BTreeSet::new();
    for _ in 0..4 {
        if let Some(id) = vault.maintain_retirements()?.policy_retirement {
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            let proposal = r::retirements(&tx)?
                .into_iter()
                .find(|p| p.id == id)
                .ok_or_else(|| Error::Corrupted("Missing fair candidate proposal".into()))?;
            for id in proposal.targets {
                files.insert(
                    tx.version(&id)?
                        .ok_or_else(|| Error::Corrupted("Missing candidate version".into()))?
                        .record
                        .file,
                );
            }
        }
    }
    assert_eq!(
        files.len(),
        2,
        "A long file history must yield to another due file at the same clock instant"
    );
    Ok(())
}

#[test]
fn policy_candidates_requeue_acknowledged_trash_and_cancelled_proposals() -> Result<()> {
    let root = tempfile::tempdir()?;
    let clock = Arc::new(CandidateClock(AtomicU64::new(10)));
    let vault = Vault::create_with_clock(root.path(), "password", clock.clone())?;
    vault.set_retention_policy(RetentionPolicy {
        min_versions_per_file: 3,
        version_max_age_ms: 50,
        trash_max_age_ms: 10,
        grace_ms: 100_000,
        local_drop_margin_ms: 100_000,
        store_gc_delay_ms: 100_000,
        ..RetentionPolicy::default()
    })?;
    for ordinal in 0..8u64 {
        vault.write_file("trash", &ordinal.to_be_bytes())?;
    }
    vault.delete_file("trash")?;
    clock.0.store(21, Ordering::Relaxed);
    for _ in 0..3 {
        assert!(vault.maintain_retirements()?.policy_retirement.is_none());
    }
    let own = vault.device_id()?;
    let frontier = vault
        .flush_pending_records()
        .and_then(|_| vault.local_frontier())?
        .into_iter()
        .find(|p| p.device == own)
        .ok_or_else(|| Error::Corrupted("Missing trash candidate frontier".into()))?;
    vault.mark_published(frontier.seq)?;
    let expected = {
        let inner = vault.lock_inner()?;
        r::candidates(&inner.db.read()?, own, 21)?
            .into_iter()
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(
        expected.len(),
        8,
        "Expired trash overrides the minimum history count"
    );
    let proposal = (0..4)
        .find_map(|_| match vault.maintain_retirements() {
            Ok(report) => report.policy_retirement.map(Ok),
            Err(error) => Some(Err(error)),
        })
        .transpose()?
        .ok_or_else(|| Error::Corrupted("Acknowledged trash was not scheduled".into()))?;
    let targets = vault
        .retirements()?
        .into_iter()
        .find(|p| p.id == proposal)
        .ok_or_else(|| Error::Corrupted("Missing trash proposal".into()))?
        .targets
        .into_iter()
        .collect::<BTreeSet<_>>();
    assert_eq!(targets, expected);
    vault.cancel_retirement(&proposal)?;
    let replacement = (0..4)
        .find_map(|_| match vault.maintain_retirements() {
            Ok(report) => report.policy_retirement.map(Ok),
            Err(error) => Some(Err(error)),
        })
        .transpose()?
        .ok_or_else(|| Error::Corrupted("Cancelled candidates were not scheduled again".into()))?;
    assert_ne!(
        replacement, proposal,
        "A replacement at a fixed wall clock must have a new signed proposal identity"
    );
    let info = vault
        .retirements()?
        .into_iter()
        .find(|p| p.id == replacement)
        .ok_or_else(|| Error::Corrupted("Missing replacement proposal".into()))?;
    assert_eq!(info.targets.into_iter().collect::<BTreeSet<_>>(), expected);
    assert_eq!(info.state, RetirementState::Pending);
    Ok(())
}

#[test]
fn forged_policy_candidate_version_cannot_change_retirement_order() -> Result<()> {
    use crate::core::storage::policy_candidates::{self, VERSION_PREFIX};

    let directory = tempfile::tempdir()?;
    let clock = Arc::new(CandidateClock(AtomicU64::new(10)));
    let mut vault = Vault::create_with_clock(directory.path(), "password", clock)?;
    drop(vault.publisher_owner.take());
    vault.set_retention_policy(RetentionPolicy {
        min_versions_per_file: 1,
        version_max_age_ms: 1,
        ..vault.retention_policy()?
    })?;
    let original = vault.put_object(b"history", b"original")?;
    vault.put_object(b"history", b"second")?;
    let own = vault.device_id()?;
    let inner = vault.lock_inner()?;
    let tx = inner.db.write()?;
    let prefix = [VERSION_PREFIX, original.file.0.as_slice()].concat();
    let end = [prefix.as_slice(), &[255; 41]].concat();
    let real = tx.range_raw(Table::Settings, &prefix, Some(&end), 4)?;
    assert_eq!(real.len(), 2);
    assert!(real.iter().all(|(_, value)| value.is_empty()));
    let flipped = original.version.0.map(|byte| !byte);
    let forged = [prefix.as_slice(), &[0; 8], flipped.as_slice()].concat();
    assert!(real.iter().all(|(key, _)| key != &forged));
    tx.put_raw(Table::Settings, &forged, &[])?;
    assert!(matches!(
        policy_candidates::prepare(&tx, own, u64::MAX),
        Err(Error::Corrupted(message)) if message == "Policy candidate version order differs"
    ));
    assert!(tx.retired(&original.version)?.is_none());
    Ok(())
}

#[test]
fn write_once_objects_only_queue_work_that_can_become_due() -> Result<()> {
    use crate::core::storage::policy_candidates::DUE_PREFIX;

    let root = tempfile::tempdir()?;
    let clock = Arc::new(CandidateClock(AtomicU64::new(10)));
    let mut vault = Vault::create_with_clock(root.path(), "password", clock)?;
    drop(vault.publisher_owner.take());
    let due_files = || -> Result<BTreeSet<FileId>> {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        let end = [DUE_PREFIX, &[u8::MAX; 33]].concat();
        tx.range_raw(Table::Settings, DUE_PREFIX, Some(&end), 4)?
            .into_iter()
            .map(|(key, _)| {
                crate::core::helpers::try_bytes_into(&key[DUE_PREFIX.len() + 16..]).map(FileId)
            })
            .collect()
    };

    vault.put_object(b"untouched", b"only version")?;
    let history = vault.put_object(b"history", b"original")?;
    assert!(due_files()?.is_empty());

    vault.put_object(b"history", b"replacement")?;
    assert_eq!(due_files()?, BTreeSet::from([history.file]));

    vault.set_retention_policy(RetentionPolicy {
        min_versions_per_file: 0,
        ..vault.retention_policy()?
    })?;
    let eligible = vault.put_object(b"after-policy-change", b"only version")?;
    assert_eq!(due_files()?, BTreeSet::from([history.file, eligible.file]));
    Ok(())
}

fn implicit_singleton_becomes_candidate(
    expect_proposal: bool,
    transition: impl FnOnce(&Vault) -> Result<()>,
) -> Result<()> {
    use crate::core::storage::policy_candidates::{FILE_PREFIX, VERSION_PREFIX};

    let root = tempfile::tempdir()?;
    let clock = Arc::new(CandidateClock(AtomicU64::new(10)));
    let mut vault = Vault::create_with_clock(root.path(), "password", clock.clone())?;
    drop(vault.publisher_owner.take());
    vault.set_retention_policy(RetentionPolicy {
        min_versions_per_file: 1,
        version_max_age_ms: 1,
        trash_max_age_ms: 1,
        grace_ms: 100_000,
        local_drop_margin_ms: 100_000,
        store_gc_delay_ms: 100_000,
        ..RetentionPolicy::default()
    })?;
    let original = vault.put_object(b"single", b"original")?;
    vault.flush_pending_records()?;
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        for kind in [FILE_PREFIX, VERSION_PREFIX] {
            let prefix = [kind, original.file.0.as_slice()].concat();
            assert!(
                tx.range_raw(
                    Table::Settings,
                    &prefix,
                    Some(&[prefix.as_slice(), &[255; 41]].concat()),
                    1
                )?
                .is_empty()
            );
        }
    }
    // Distinct source times make retirement order independent of random IDs.
    clock.0.store(11, Ordering::Relaxed);
    transition(&vault)?;
    let own = vault.device_id()?;
    let frontier = vault
        .flush_pending_records()
        .and_then(|_| vault.local_frontier())?
        .into_iter()
        .find(|p| p.device == own)
        .ok_or_else(|| Error::Corrupted("Missing singleton fixture frontier".into()))?;
    vault.mark_published(frontier.seq)?;
    clock.0.store(20, Ordering::Relaxed);
    for _ in 0..8 {
        vault.maintain_retirements()?;
        let proposed = vault
            .retirements()?
            .iter()
            .any(|proposal| proposal.targets.contains(&original.version));
        if expect_proposal && proposed {
            return Ok(());
        }
        if !expect_proposal {
            assert!(!proposed, "The live current version stays protected");
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            let prefix = [VERSION_PREFIX, original.file.0.as_slice()].concat();
            let end = [prefix.as_slice(), &[255; 41]].concat();
            let rows = tx.range_raw(Table::Settings, &prefix, Some(&end), 2)?;
            if let [(key, value)] = rows.as_slice() {
                let id = original.version.0.map(|byte| !byte);
                assert!(key.ends_with(&id));
                assert!(value.is_empty());
                return Ok(());
            }
        }
    }
    Err(Error::Corrupted(
        "Policy did not discover the previously implicit version".into(),
    ))
}

#[test]
fn policy_candidates_find_implicit_singleton_on_overwrite() -> Result<()> {
    implicit_singleton_becomes_candidate(true, |vault| {
        vault.put_object(b"single", b"replacement")?;
        Ok(())
    })
}

#[test]
fn policy_candidates_find_implicit_singleton_in_trash() -> Result<()> {
    implicit_singleton_becomes_candidate(true, |vault| {
        vault.delete_object(b"single")?;
        Ok(())
    })
}

#[test]
fn policy_candidates_find_implicit_singleton_after_zero_minimum() -> Result<()> {
    implicit_singleton_becomes_candidate(false, |vault| {
        vault.set_retention_policy(RetentionPolicy {
            min_versions_per_file: 0,
            ..vault.retention_policy()?
        })?;
        Ok(())
    })
}

#[test]
fn policy_candidates_return_protected_singletons_to_implicit_state() -> Result<()> {
    use crate::core::storage::policy_candidates::{FILE_PREFIX, VERSION_PREFIX};

    let root = tempfile::tempdir()?;
    let clock = Arc::new(CandidateClock(AtomicU64::new(10)));
    let mut vault = Vault::create_with_clock(root.path(), "password", clock)?;
    drop(vault.publisher_owner.take());
    vault.set_retention_policy(RetentionPolicy {
        min_versions_per_file: 0,
        ..vault.retention_policy()?
    })?;
    let original = vault.put_object(b"single", b"original")?;
    let candidate_count = || -> Result<usize> {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        let mut count = 0;
        for kind in [FILE_PREFIX, VERSION_PREFIX] {
            let prefix = [kind, original.file.0.as_slice()].concat();
            let end = [prefix.as_slice(), &[255; 41]].concat();
            count += tx.range_raw(Table::Settings, &prefix, Some(&end), 2)?.len();
        }
        Ok(count)
    };
    assert_eq!(candidate_count()?, 2);
    vault.set_retention_policy(RetentionPolicy {
        min_versions_per_file: 1,
        ..vault.retention_policy()?
    })?;
    vault.flush_pending_records()?;
    vault.maintain_retirements()?;
    assert_eq!(candidate_count()?, 0);
    assert!(vault.retirements()?.is_empty());
    Ok(())
}
