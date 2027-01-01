// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use super::*;
use crate::core::work_metrics::{WorkCounters, WorkMeasurement};

const TEST_NAME: &str = "ordinary_maintenance_bounds_unrelated_live_occurrences_across_reopen";

struct FixedClock;
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        2 * r::DAY_MS
    }
}

fn body(index: u64) -> Vec<u8> {
    let mut bytes = vec![0x35; 256];
    bytes[..8].copy_from_slice(&index.to_be_bytes());
    bytes
}

fn verify_live_content(vault: &Vault, count: u64) -> Result<()> {
    for index in 0..count {
        let path = format!("object-{index}");
        assert_eq!(vault.read_file(&path)?, body(index));
        // Completed reads leave deferred runtime snapshot releases. Exclude
        // draining those process-local pins from the idle maintenance fixture.
        vault.collect_closed_file_handles()?;
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        let file = live_file(&tx, &path)?
            .ok_or_else(|| Error::Corrupted("Missing live fixture file".into()))?;
        let content = file.body()?;
        assert_eq!(content.units.len(), 1);
        assert_eq!(inner.cas.get_ref_count(&content.units[0].id)?, 1);
    }
    Ok(())
}

fn ordinary_round(vault: &Vault) -> Result<WorkCounters> {
    let measurement = WorkMeasurement::begin_thread()?;
    let report = vault.maintain_retirements()?;
    let work = measurement.finish();
    assert_eq!(report, MaintenanceReport::default());
    Ok(work)
}

#[test]
fn ordinary_maintenance_bounds_unrelated_live_occurrences_across_reopen() -> Result<()> {
    if std::env::var("CIPHERFS_INCREMENTAL_MAINTENANCE_CHILD").as_deref() != Ok(TEST_NAME) {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                &format!("core::vault::maintenance::incremental_tests::{TEST_NAME}"),
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_INCREMENTAL_MAINTENANCE_CHILD", TEST_NAME)
            .output()?;
        println!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        return Ok(());
    }
    let root = tempfile::tempdir()?;
    let mut observations = Vec::new();
    let mut ordinary = Vec::new();
    for count in [16u64, 128, 1024] {
        let path = root.path().join(format!("live-{count}"));
        let vault = Vault::create_with_clock(&path, "password", Arc::new(FixedClock))?;
        // Public writes produce accepted, genuinely signed version records and
        // their original content occurrences; no synthetic index rows stand in.
        for index in 0..count {
            vault.write_file(&format!("object-{index}"), &body(index))?;
        }
        let own = vault.device_id()?;
        let frontier = vault
            .flush_pending_records()
            .and_then(|_| vault.local_frontier())?
            .into_iter()
            .find(|position| position.device == own)
            .ok_or_else(|| Error::Corrupted("Missing fixture frontier".into()))?;
        vault.mark_published(frontier.seq)?;
        verify_live_content(&vault, count)?;
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            assert_eq!(crate::core::storage::reference_store::count(&tx)?, count);
            assert_eq!(tx.row_count(Table::Retirements)?, 0);
            assert_eq!(tx.row_count(Table::RetireWork)?, 0);
            assert_eq!(tx.row_count(Table::RetiredVersions)?, 0);
        }
        vault.close()?;
        let vault = Vault::open_with_clock(&path, "password", Arc::new(FixedClock))?;
        let first = ordinary_round(&vault)?;
        verify_live_content(&vault, count)?;
        vault.close()?;
        let vault = Vault::open_with_clock(&path, "password", Arc::new(FixedClock))?;
        let second = ordinary_round(&vault)?;
        verify_live_content(&vault, count)?;
        let selection = {
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            let measurement = WorkMeasurement::begin_thread()?;
            let candidates = r::candidates(&tx, inner.device_id, inner.clock.now_ms())?;
            let work = measurement.finish();
            assert!(candidates.is_empty());
            work
        };
        // This API explicitly requests a complete repair. Its work is recorded
        // separately and is deliberately excluded from the idle-work equality.
        let repair_measurement = WorkMeasurement::begin_thread()?;
        let repair_report = vault.rebuild_content_references()?;
        let repair = repair_measurement.finish();
        assert_eq!(repair_report, MaintenanceReport::default());
        verify_live_content(&vault, count)?;
        vault.close()?;
        let vault = Vault::open_with_clock(&path, "password", Arc::new(FixedClock))?;
        verify_live_content(&vault, count)?;
        vault.close()?;
        observations.push(serde_json::json!({
            "accepted_live_version_count": count,
            "authenticated_occurrence_count": count,
            "ordinary_first": first,
            "ordinary_after_second_reopen": second,
            "policy_selection_component": selection,
            "explicit_complete_repair": repair,
        }));
        ordinary.push((first, second));
    }
    println!(
        "{}",
        serde_json::json!({"kind":"result","result":{
            "code":"ordinary_retirement_maintenance_work_observed",
            "measurement_scope":"public ordinary maintenance on 16/128/1024 signed current single-unit versions; each round follows a real close/reopen; setup, open, content verification and explicit complete repair excluded",
            "observations":observations
        },"trace":{}})
    );
    for (first, second) in &ordinary {
        assert_eq!(
            first, second,
            "Reopening must not restart global maintenance"
        );
        assert_eq!(first.metadata_write_transaction_count, 0);
        assert_eq!(first.cas_write_transaction_count, 0);
        assert_eq!(first.directory_entry_scan_count, 0);
    }
    for pair in ordinary.windows(2) {
        assert_eq!(
            pair[0], pair[1],
            "Unrelated live versions and occurrences must not add ordinary maintenance work"
        );
    }
    Ok(())
}

#[test]
fn shared_retirement_release_queues_cleanup_atomically_and_resumes_after_reopen()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    fn queued(vault: &Vault, hash: &[u8; 32]) -> Result<bool> {
        let inner = vault.lock_inner()?;
        let read = inner.db.db.begin_read()?;
        let table = read
            .open_table(crate::core::storage::cas::CACHE_DISCARD_TABLE)
            .map_err(|error| Error::database(error.to_string()))?;
        let queued = table.get(hash.as_slice())?.is_some();
        Ok(queued)
    }
    fn acknowledge(vault: &Vault) -> Result<()> {
        let own = vault.device_id()?;
        let position = vault
            .flush_pending_records()
            .and_then(|_| vault.local_frontier())?
            .into_iter()
            .find(|position| position.device == own)
            .ok_or_else(|| Error::Corrupted("Missing release fixture frontier".into()))?;
        vault.mark_published(position.seq)
    }
    struct MatureClock;
    impl Clock for MatureClock {
        fn now_ms(&self) -> u64 {
            36 * r::DAY_MS
        }
    }
    for size in [32, 100_000] {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("release");
        let vault = Vault::create_with_clock(&path, "password", Arc::new(FixedClock))?;
        vault.set_retention_policy(RetentionPolicy {
            grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
            ..RetentionPolicy::default()
        })?;
        // Incompressible, so the larger copy frees whole blocks.
        let mut old_bytes = vec![0; size];
        blake3::Hasher::new()
            .update(b"history")
            .finalize_xof()
            .fill(&mut old_bytes);
        vault.write_file("history", &old_bytes)?;
        let old = vault.head("history")?.version;
        let hash = vault.content_units("history")?[0];
        vault.write_file("history", b"retained current content")?;
        acknowledge(&vault)?;
        assert!(vault.purge_version(&old)?.is_some());
        // Genesis is at day 2, and a first anchor waits one interval after it.
        #[cfg(feature = "sync")]
        crate::core::vault::tests::admit_retirement_with_directory_from(
            &vault,
            &directory,
            3 * r::DAY_MS,
        );
        assert!(!queued(&vault, &hash)?);
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            for _ in 0..16 {
                crate::core::storage::retirement_work::process_due(
                    &tx,
                    inner.device_id,
                    36 * r::DAY_MS,
                )?;
            }
            assert_eq!(crate::core::storage::reference_store::count(&tx)?, 1);
            assert!(tx.retired(&old)?.is_some());
            assert!(
                crate::core::storage::cas::discard_tests::queued_in_writer(&tx, &hash)?,
                "The real shared release must stage cleanup in its owning writer"
            );
            // Abort the entire source/held/count/fence/task transition.
        }
        assert!(!queued(&vault, &hash)?);
        assert!(vault.get_cached_ciphertext(&hash)?.is_some());
        {
            let mut inner = vault.lock_inner()?;
            for _ in 0..16 {
                inner.commit_retirement_maintenance(36 * r::DAY_MS)?;
                if inner.db.read()?.row_count(Table::RetireWork)? == 0 {
                    break;
                }
            }
            assert_eq!(inner.db.read()?.row_count(Table::RetireWork)?, 0);
            assert_eq!(inner.cas.get_ref_count(&hash)?, 0);
        }
        assert!(queued(&vault, &hash)?);
        vault.close()?;
        let vault = Vault::open_with_clock(&path, "password", Arc::new(MatureClock))?;
        assert!(queued(&vault, &hash)?, "Opening must preserve cleanup work");
        let report = vault.maintain_retirements()?;
        assert_eq!(report.retired_versions, 1);
        if size == 100_000 {
            assert!(report.reclaimed_bytes > 0);
        }
        assert!(!queued(&vault, &hash)?);
        assert!(vault.get_cached_ciphertext(&hash)?.is_none());
        assert_eq!(vault.read_file("history")?, b"retained current content");
        let inner = vault.lock_inner()?;
        let read = inner.db.db.begin_read()?;
        let fence = read.open_table(crate::core::storage::cas::RETIRED_UNITS_TABLE)?;
        assert!(fence.get(hash.as_slice())?.is_some());
        assert_eq!(
            read.open_table(crate::core::storage::cas::CACHE_DISCARD_TABLE)?
                .len()?,
            0
        );
    }
    Ok(())
}

#[test]
fn cache_discard_zero_count_hint_cannot_override_a_live_authenticated_occurrence()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    for size in [32, 100_000] {
        let directory = tempfile::tempdir()?;
        let vault = Vault::create_with_clock(
            directory.path().join("live-occurrence"),
            "password",
            Arc::new(FixedClock),
        )?;
        vault.write_file("live", &vec![17; size])?;
        let hash = vault.content_units("live")?[0];
        vault.collect_closed_file_handles()?;
        let inner = vault.lock_inner()?;
        assert_eq!(
            crate::core::storage::reference_store::count(&inner.db.read()?)?,
            1
        );
        crate::core::storage::cas::discard_tests::forge_zero_reference_discard_task(
            &inner.db, &hash,
        )?;
        assert_eq!(inner.cas.get_ref_count(&hash)?, 0);
        assert!(
            inner.cas.resume_cache_discards().is_err(),
            "A zero count and queued native hint cannot override an authenticated live occurrence"
        );
        assert!(inner.staging_space.bytes()? > 0);
        let tx = inner.db.write()?;
        assert!(crate::core::storage::cas::discard_tests::queued_in_writer(
            &tx, &hash
        )?);
        assert_eq!(crate::core::storage::reference_store::count(&tx)?, 1);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn full_device_preserves_retired_packs_until_finalized() -> Result<()> {
    struct MatureClock;
    impl Clock for MatureClock {
        fn now_ms(&self) -> u64 {
            4 * r::DAY_MS
        }
    }
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("retirement-pack");
    let vault = Vault::create_with_clock(&path, "password", Arc::new(FixedClock))?;
    vault.set_retention_policy(RetentionPolicy {
        grace_ms: 0,
        ..RetentionPolicy::default()
    })?;
    let survivor_a = vec![0x42; 16 * 1024];
    let survivor_b = vec![0x81; 16 * 1024];
    vault.write_file("survivor-a", &survivor_a)?;
    let mut old_versions = Vec::new();
    let mut old_hashes = Vec::new();
    for value in 1..=4u8 {
        let name = format!("expired-{value}");
        vault.write_file(&name, &vec![value; 60 * 1024])?;
        old_versions.push(vault.head(&name)?.version);
        old_hashes.push(vault.content_units(&name)?[0]);
    }
    vault.write_file("survivor-b", &survivor_b)?;
    let first = vault
        .flush_remote_pack(true)?
        .ok_or(Error::Aborted)?
        .locator
        .pack;
    let first = path.join("storage").join(first.to_string());
    vault.write_file("expired-empty-pack", &vec![0x39; 32 * 1024])?;
    old_versions.push(vault.head("expired-empty-pack")?.version);
    old_hashes.push(vault.content_units("expired-empty-pack")?[0]);
    let second = vault
        .flush_remote_pack(true)?
        .ok_or(Error::Aborted)?
        .locator
        .pack;
    let second = path.join("storage").join(second.to_string());
    vault.flush_full_storage()?;
    use std::os::unix::fs::MetadataExt as _;
    let before = std::fs::metadata(&first)?.blocks() * 512;
    for value in 1..=4u8 {
        vault.write_file(
            &format!("expired-{value}"),
            format!("replacement-{value}").as_bytes(),
        )?;
    }
    vault.write_file("expired-empty-pack", b"replacement-empty-pack")?;
    let own = vault.device_id()?;
    let frontier = vault
        .flush_pending_records()
        .and_then(|_| vault.local_frontier())?
        .into_iter()
        .find(|position| position.device == own)
        .ok_or_else(|| Error::Corrupted("Missing fixture frontier".into()))?;
    vault.mark_published(frontier.seq)?;
    for version in &old_versions {
        assert!(vault.purge_version(version)?.is_some());
    }
    vault.close()?;
    let vault = Vault::open_with_clock(&path, "password", Arc::new(MatureClock))?;
    for _ in 0..64 {
        vault.maintain_retirements()?;
    }
    for hash in &old_hashes {
        assert!(vault.get_cached_ciphertext(hash)?.is_some());
    }
    assert!(
        second.exists(),
        "An unfinalized retirement must keep its pack"
    );
    let after = std::fs::metadata(&first)?.blocks() * 512;
    assert!(
        after >= before,
        "Unfinalized retirement reclaimed pack bytes: {before} -> {after}"
    );
    assert_eq!(vault.read_file("survivor-a")?, survivor_a);
    assert_eq!(vault.read_file("survivor-b")?, survivor_b);
    Ok(())
}
