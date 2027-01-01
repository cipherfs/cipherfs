//! Publication boundaries follow byte budgets and explicit waits.
use cipherfs::core::Vault;

#[test]
fn default_index_freshness_is_thirty_seconds() -> cipherfs::core::Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "publication test password")?;
    let publisher = vault.write_options()?.publisher;
    assert_eq!(publisher.publish_window_ms, 30_000);
    assert_eq!(publisher.publish_max_age_ms, 300_000);
    assert_eq!(publisher.segment_target_bytes, 256 * 1024);
    Ok(())
}

#[test]
fn small_records_do_not_seal_at_record_512() -> cipherfs::core::Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "publication test password")?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 60_000;
    vault.set_write_options(options)?;
    let before = vault.local_frontier()?;
    for index in 0..600 {
        vault.write_file(&format!("small-{index:04}"), b"small publication body")?;
    }
    assert_eq!(vault.pending_record_count()?, 600);
    assert_eq!(vault.local_frontier()?, before);
    vault.flush_pending_records()?;
    assert_eq!(vault.pending_record_count()?, 0);
    assert_eq!(vault.fsck(true)?.version_count, 600);
    Ok(())
}

#[test]
fn pending_tail_seals_at_its_byte_target() -> cipherfs::core::Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "publication test password")?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 60_000;
    options.publisher.segment_target_bytes = 4096;
    vault.set_write_options(options)?;
    let before = vault.local_frontier()?;
    for index in 0..45 {
        vault.write_file(&format!("sized-{index:04}"), b"byte target body")?;
    }
    assert_ne!(vault.local_frontier()?, before);
    assert!(vault.pending_record_count()? < 45);
    vault.flush_pending_records()?;
    assert_eq!(vault.fsck(true)?.version_count, 45);
    Ok(())
}

#[test]
fn orderly_close_seals_the_nonempty_tail() -> cipherfs::core::Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "publication test password")?;
    vault.write_file("closing", b"durable close body")?;
    assert_eq!(vault.pending_record_count()?, 1);
    vault.close()?;
    let vault = Vault::open(root.path(), "publication test password")?;
    assert_eq!(vault.pending_record_count()?, 0);
    assert_eq!(vault.read_file("closing")?, b"durable close body");
    Ok(())
}

#[test]
fn pending_content_budget_seals_before_the_index_byte_target() -> cipherfs::core::Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "publication test password")?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 60_000;
    options.publisher.segment_target_bytes = 8 * 1024 * 1024;
    options.publisher.unsealed_content_budget_bytes = 300_000;
    vault.set_write_options(options)?;
    let before = vault.local_frontier()?;
    vault.write_file("budget-first", &vec![19; 256 * 1024])?;
    assert_eq!(vault.local_frontier()?, before);
    vault.write_file("budget-second", &vec![23; 256 * 1024])?;
    assert_ne!(vault.local_frontier()?, before);
    assert_eq!(vault.pending_record_count()?, 0);
    Ok(())
}

#[test]
fn partial_tail_uses_one_eighth_of_the_cache_budget() -> cipherfs::core::Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "publication test password")?;
    vault.set_role(cipherfs::core::Role::Partial)?;
    let mut policy = vault.local_content_policy()?;
    policy.read_cache_max_bytes = 1024 * 1024;
    vault.set_local_content_policy(&policy)?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 60_000;
    options.publisher.segment_target_bytes = 8 * 1024 * 1024;
    vault.set_write_options(options)?;
    let before = vault.local_frontier()?;
    vault.write_file("partial-budget", &vec![31; 256 * 1024])?;
    assert_ne!(vault.local_frontier()?, before);
    assert_eq!(vault.pending_record_count()?, 0);
    Ok(())
}

#[test]
fn publication_target_can_grow_below_the_container_ceiling() -> cipherfs::core::Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "publication test password")?;
    let mut options = vault.write_options()?;
    options.publisher.segment_target_bytes = 16 * 1024 * 1024;
    vault.set_write_options(options)?;
    Ok(())
}

#[test]
fn cloud_freshness_bound_accepts_one_hour() -> cipherfs::core::Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "publication test password")?;
    let mut options = vault.write_options()?;
    // The maximum age must not be below the window, and its default is now shorter.
    options.publisher.publish_window_ms = 3_600_000;
    options.publisher.publish_max_age_ms = 3_600_000;
    vault.set_write_options(options)?;
    assert_eq!(
        vault.write_options()?.publisher.publish_window_ms,
        3_600_000
    );
    Ok(())
}

#[test]
fn maximum_age_defaults_to_five_minutes_and_bounds_the_window() -> cipherfs::core::Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "publication test password")?;
    let defaults = vault.write_options()?.publisher;
    assert_eq!(defaults.publish_max_age_ms, 300_000);
    let mut options = vault.write_options()?;
    options.publisher.publish_max_age_ms = defaults.publish_window_ms - 1;
    assert!(vault.set_write_options(options).is_err());
    let mut options = vault.write_options()?;
    options.publisher.publish_max_age_ms = 3_600_001;
    assert!(vault.set_write_options(options).is_err());
    let mut options = vault.write_options()?;
    options.publisher.publish_max_age_ms = defaults.publish_window_ms;
    vault.set_write_options(options)?;
    Ok(())
}
