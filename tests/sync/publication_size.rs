//! Routine store exchange must retain a small, recoverable publication tail.
use cipherfs::core::Vault;
use cipherfs::sync::{DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine};

#[test]
fn nonforcing_rounds_leave_the_open_pack_and_pending_log() -> Result<(), Box<dyn std::error::Error>>
{
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "publication password")?;
    let mut options = vault.write_options()?;
    options.publisher.publish_window_ms = 60_000;
    vault.set_write_options(options)?;
    let directory = root.path().join("store");
    std::fs::create_dir(&directory)?;
    let store = DirectoryObjectStore::open(&directory, ObjectStoreLimits::default())?;
    let before = vault.local_frontier()?;
    vault.write_file("small", b"a body awaiting batched metadata")?;
    let mut previous_pending = None;
    for _ in 0..3 {
        VaultSyncEngine::new(&vault, &store)
            .with_remote_pack_barrier(false)
            .synchronize()?;
        assert_eq!(vault.local_frontier()?, before);
        assert!(vault.known_pack_locators()?.is_empty());
        let pending = vault.pending_record_count()?;
        assert!((1..=2).contains(&pending));
        if let Some(previous) = previous_pending {
            assert_eq!(pending, previous);
        }
        previous_pending = Some(pending);
    }
    vault
        .flush_remote_pack(true)?
        .ok_or("missing staged pack")?;
    VaultSyncEngine::new(&vault, &store).synchronize()?;
    assert_eq!(
        vault.read_file("small")?,
        b"a body awaiting batched metadata"
    );
    Ok(())
}

#[test]
fn partial_pack_publication_obeys_the_body_budget() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "publication password")?;
    vault.set_role(cipherfs::core::Role::Partial)?;
    let mut policy = vault.local_content_policy()?;
    policy.read_cache_max_bytes = 1024 * 1024;
    vault.set_local_content_policy(&policy)?;
    vault.write_file("partial", &vec![73; 256 * 1024])?;
    let path = root.path().join("store");
    std::fs::create_dir(&path)?;
    let store = DirectoryObjectStore::open(path, ObjectStoreLimits::default())?;
    VaultSyncEngine::new(&vault, &store).synchronize()?;
    let packs = cipherfs::sync::ObjectStore::list(&store, "p/", None, 1000)?;
    assert_eq!(packs.entries.len(), 1);
    let name =
        cipherfs::sync::ObjectName::parse(&packs.entries[0].name).ok_or("Invalid pack name")?;
    assert!(
        vault
            .pack_slot_publication(name.pack_id().ok_or("Missing pack identity")?)?
            .is_some()
    );
    Ok(())
}
