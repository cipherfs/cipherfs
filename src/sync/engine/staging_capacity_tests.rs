use super::*;
use crate::sync::{DirectoryObjectStore, ObjectStoreLimits};
use std::{
    io::Read,
    sync::{Mutex, mpsc},
    time::Duration,
};

struct ThrottledStore {
    directory: DirectoryObjectStore,
    started: mpsc::Sender<()>,
    allow: Mutex<mpsc::Receiver<()>>,
}

impl ObjectStore for ThrottledStore {
    fn limits(&self) -> ObjectStoreLimits {
        self.directory.limits()
    }

    fn put(&self, name: &ObjectName, bytes: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.started
            .send(())
            .map_err(|_| ObjectStoreError::ContentUnavailable)?;
        self.allow
            .lock()
            .map_err(|_| ObjectStoreError::ContentUnavailable)?
            .recv_timeout(Duration::from_secs(15))
            .map_err(|_| ObjectStoreError::ContentUnavailable)?;
        self.directory.put(name, bytes)
    }

    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.directory.get(name)
    }

    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<crate::sync::ObjectPage> {
        self.directory.list(prefix, after, page_size)
    }

    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.directory.delete(name)
    }
}

#[test]
fn writer_waits_for_a_throttled_store_to_release_staging() -> Result<(), Box<dyn std::error::Error>>
{
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    vault.set_role(Role::Partial)?;
    // Incompressible, so each staged copy keeps its full size.
    let body = |seed: u8| {
        let mut body = vec![0; 8192];
        blake3::Hasher::new()
            .update(&[seed])
            .finalize_xof()
            .fill(&mut body);
        body
    };
    let second = body(2);
    vault.write_file("first", &body(1))?;
    let staged = vault.staged_bytes()?;
    assert!(staged > 8192);
    let capacity = staged + 64;
    vault.set_test_staging_capacity(capacity)?;
    let path = root.path().join("store");
    std::fs::create_dir(&path)?;
    let (started, uploading) = mpsc::channel();
    let (allow, permit) = mpsc::channel();
    let store = ThrottledStore {
        directory: DirectoryObjectStore::open(&path, ObjectStoreLimits::default())?,
        started,
        allow: Mutex::new(permit),
    };

    std::thread::scope(|scope| -> Result<(), Box<dyn std::error::Error>> {
        let sync = scope.spawn(|| {
            VaultSyncEngine::new(&vault, &store)
                .push_with_content(&StoreId([7; 16]), &mut SyncReport::default())
        });
        uploading.recv_timeout(Duration::from_secs(10))?;
        let writer = scope.spawn(|| vault.write_file("second", &second));
        assert!(vault.wait_for_staging_writer()?);
        assert!(!writer.is_finished());
        assert_eq!(vault.staged_bytes()?, staged);
        allow.send(())?;
        assert!(sync.join().map_err(|_| "transfer panicked")??);
        writer.join().map_err(|_| "writer panicked")??;
        Ok(())
    })?;

    assert!(vault.staged_bytes()? <= capacity);
    assert_eq!(vault.read_file("second")?, second);
    Ok(())
}

#[test]
fn writer_reports_storage_full_without_a_holder() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "pw")?;
    vault.set_role(Role::Partial)?;
    vault.set_test_staging_capacity(0)?;
    assert!(matches!(
        vault.write_file("body", b"no staging space"),
        Err(cipherfs::core::Error::StorageFull)
    ));
    assert_eq!(vault.staged_bytes()?, 0);
    assert!(!vault.exists("body")?);
    Ok(())
}

#[test]
fn buffered_write_reports_storage_full_at_the_write_call() -> Result<(), Box<dyn std::error::Error>>
{
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "pw")?;
    vault.set_role(Role::Partial)?;
    vault.create_file("new", true, false)?;
    let handle = vault.open_file_handle("new")?;
    vault.set_test_staging_capacity(0)?;
    // A mount that only reports errors from the write itself must see this one.
    assert!(matches!(
        handle.write_range(0, b"no staging space"),
        Err(cipherfs::core::Error::StorageFull)
    ));
    vault.set_test_staging_capacity(64 * 1024 * 1024)?;
    handle.write_range(0, b"space returned")?;
    handle.flush()?;
    drop(handle);
    assert_eq!(vault.read_file("new")?, b"space returned");
    Ok(())
}

#[test]
fn creating_or_truncating_reports_storage_full_at_open() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "pw")?;
    vault.set_role(Role::Partial)?;
    vault.write_file("kept", b"existing body")?;
    vault.set_test_staging_capacity(0)?;
    assert!(matches!(
        vault.open_file_handle_with_options("new", true, false, false),
        Err(cipherfs::core::Error::StorageFull)
    ));
    assert!(matches!(
        vault.open_file_handle_with_options("kept", true, false, true),
        Err(cipherfs::core::Error::StorageFull)
    ));
    // Reading an existing file needs no staging space.
    let handle = vault.open_file_handle_with_options("kept", true, false, false)?;
    drop(handle);
    assert!(!vault.exists("new")?);
    assert_eq!(vault.read_file("kept")?, b"existing body");
    Ok(())
}
