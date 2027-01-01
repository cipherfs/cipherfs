//! The publication window measures write quiet; sustained writes seal by size or maximum age.
#![cfg(feature = "work-metrics")]

use cipherfs::core::{Clock, Vault, work_metrics::WorkMeasurement};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// Counters are process-wide, so these scopes cannot overlap.
static SERIAL: Mutex<()> = Mutex::new(());

fn vault(
    root: &tempfile::TempDir,
    window_ms: u64,
    max_age_ms: u64,
) -> cipherfs::core::Result<Vault> {
    let vault = Vault::create(root.path(), "publication test password")?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = window_ms;
    options.publisher.publish_max_age_ms = max_age_ms;
    options.publisher.segment_target_bytes = 8 * 1024 * 1024;
    vault.set_write_options(options)?;
    Ok(vault)
}

fn wait_until_published(vault: &Vault) -> cipherfs::core::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while vault.pending_record_count()? != 0 {
        assert!(Instant::now() < deadline, "The tail was not published");
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

#[test]
fn sustained_writes_outlast_the_window_until_size_seals() -> cipherfs::core::Result<()> {
    let _serial = SERIAL.lock().unwrap_or_else(|poison| poison.into_inner());
    let root = tempfile::tempdir()?;
    let vault = vault(&root, 1_200, 300_000)?;
    let before = vault.local_frontier()?;
    let measurement = WorkMeasurement::begin()?;
    let started = Instant::now();
    let mut written = 0;
    while started.elapsed() < Duration::from_millis(2_600) {
        vault.write_file(&format!("sustained-{written}"), b"sustained body")?;
        written += 1;
        std::thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(vault.local_frontier()?, before);
    assert!(vault.pending_record_count()? >= written);
    let mut options = vault.write_options()?;
    options.publisher.segment_target_bytes = 1;
    vault.set_write_options(options)?;
    vault.write_file("sized", b"the record that reaches the target")?;
    wait_until_published(&vault)?;
    let seals = measurement.finish();
    assert_ne!(vault.local_frontier()?, before);
    assert!(seals.segment_seal_size >= 1);
    assert_eq!(seals.segment_seal_idle, 0);
    assert_eq!(seals.segment_seal_max_age, 0);
    Ok(())
}

#[test]
fn quiet_after_the_last_write_seals_as_idle() -> cipherfs::core::Result<()> {
    let _serial = SERIAL.lock().unwrap_or_else(|poison| poison.into_inner());
    let root = tempfile::tempdir()?;
    let vault = vault(&root, 200, 300_000)?;
    let before = vault.local_frontier()?;
    let measurement = WorkMeasurement::begin()?;
    vault.write_file("first", b"first body")?;
    vault.write_file("second", b"second body")?;
    wait_until_published(&vault)?;
    let seals = measurement.finish();
    assert_ne!(vault.local_frontier()?, before);
    assert_eq!(seals.segment_seal_idle, 1);
    assert_eq!(seals.segment_seal_max_age, 0);
    assert_eq!(seals.segment_seal_size, 0);
    Ok(())
}

struct SteppedClock(AtomicU64);
impl Clock for SteppedClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[test]
fn quiet_seals_after_the_wall_clock_steps_backwards() -> cipherfs::core::Result<()> {
    let _serial = SERIAL.lock().unwrap_or_else(|poison| poison.into_inner());
    let root = tempfile::tempdir()?;
    let clock = Arc::new(SteppedClock(AtomicU64::new(1_800_000_000_000)));
    let vault = Vault::create_with_clock(root.path(), "publication test password", clock.clone())?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 200;
    vault.set_write_options(options)?;
    let measurement = WorkMeasurement::begin()?;
    vault.write_file("stepped", b"written before the clock stepped")?;
    clock.0.store(1_799_000_000_000, Ordering::SeqCst);
    wait_until_published(&vault)?;
    let seals = measurement.finish();
    assert_eq!(seals.segment_seal_idle, 1);
    assert_eq!(seals.segment_seal_max_age, 0);
    Ok(())
}

#[test]
fn sustained_writes_seal_at_the_maximum_age() -> cipherfs::core::Result<()> {
    let _serial = SERIAL.lock().unwrap_or_else(|poison| poison.into_inner());
    let root = tempfile::tempdir()?;
    let vault = vault(&root, 1_200, 1_800)?;
    let before = vault.local_frontier()?;
    let measurement = WorkMeasurement::begin()?;
    let started = Instant::now();
    let mut written = 0;
    while vault.local_frontier()? == before {
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "The maximum age did not seal the tail"
        );
        vault.write_file(&format!("aged-{written}"), b"aged body")?;
        written += 1;
        std::thread::sleep(Duration::from_millis(30));
    }
    let elapsed = started.elapsed();
    let seals = measurement.finish();
    assert!(elapsed >= Duration::from_millis(1_800));
    assert!(seals.segment_seal_max_age >= 1);
    assert_eq!(seals.segment_seal_idle, 0);
    assert_eq!(seals.segment_seal_size, 0);
    Ok(())
}
