//! Authenticated format barriers across real vaults, store rounds, reopen and GC.

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::{
    Error, ImportOutcome, Vault,
    index::{ObjectName, SegmentRef, container, segment},
};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectPage, ObjectStore, ObjectStoreError, ObjectStoreLimits,
    ObjectStoreResult, PutResult, SyncEngineError, VaultSyncEngine,
};
#[path = "support/wire_format_helpers.rs"]
mod wire_helpers;
use wire_helpers::*;

use std::{
    io::Read,
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

struct RecordingStore {
    inner: DirectoryObjectStore,
    fetched: Mutex<Vec<ObjectName>>,
    writes: AtomicUsize,
    deleted: Mutex<Vec<ObjectName>>,
}

impl RecordingStore {
    fn new(path: &Path) -> TestResult<Self> {
        std::fs::create_dir_all(path)?;
        Ok(Self {
            inner: DirectoryObjectStore::open(path, ObjectStoreLimits::default())?,
            fetched: Mutex::new(Vec::new()),
            writes: AtomicUsize::new(0),
            deleted: Mutex::new(Vec::new()),
        })
    }

    fn fetched(&self) -> TestResult<Vec<ObjectName>> {
        self.fetched
            .lock()
            .map(|names| names.clone())
            .map_err(|_| Error::Corrupted("Fixture fetch lock poisoned".into()).into())
    }
}

impl ObjectStore for RecordingStore {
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
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<cipherfs::sync::IndexAppendReport> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.inner
            .append_index(device, through_seq, return_start, segment)
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<cipherfs::sync::IndexTail>> {
        self.inner.list_index_tails()
    }
    fn read_index_tail(&self, tail: &cipherfs::sync::IndexTail) -> ObjectStoreResult<Fetch> {
        self.inner.read_index_tail(tail)
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.inner.put(name, payload)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.fetched
            .lock()
            .map_err(|_| ObjectStoreError::Transport("Fixture fetch lock poisoned".into()))?
            .push(*name);
        self.inner.get(name)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.inner.list(prefix, after, page)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.deleted
            .lock()
            .map_err(|_| ObjectStoreError::Transport("Fixture delete lock poisoned".into()))?
            .push(*name);
        self.inner.delete(name)
    }
}

fn publish(store: &dyn ObjectStore, bytes: &[u8]) -> TestResult<ObjectName> {
    // Hand-built single-entry container: `encode` would refuse the unsupported format.
    let header = segment::peek_header(bytes)?;
    let mut container = container::header().to_vec();
    container::append_entry(&mut container, bytes);
    let name = ObjectName::segment_container(header.device, header.seq, header.seq, &container)?;
    store.put(&name, &mut &container[..])?;
    Ok(name)
}

#[test]
fn authenticated_future_format_stops_publication_and_keeps_synced_files_readable() -> TestResult {
    let directory = tempfile::tempdir()?;
    let author = Vault::create(directory.path().join("author"), "pw")?;
    let reader = enroll(directory.path(), "reader", &author, 1)?;
    let store = RecordingStore::new(&directory.path().join("store"))?;
    author.write_file("kept", b"already synced")?;
    configure_test_store(&author, &store, false)?;
    VaultSyncEngine::new(&author, &store)
        .with_publication_barrier(true)
        .synchronize()?;
    configure_test_store(&reader, &store, false)?;
    VaultSyncEngine::new(&reader, &store).synchronize()?;
    reader.add_content_source(author.cached_ciphertext_source()?)?;
    assert_eq!(reader.read_file("kept")?, b"already synced");

    reader.write_file("unpublished", b"local data")?;
    author.write_file("future", b"future data")?;
    let original = latest(&author)?;
    let header = segment::peek_header(&original)?;
    let high = rewrite_header(&author, &original, 3, header.seq)?;
    publish(&store, &high)?;
    let writes = store.writes.load(Ordering::Relaxed);

    for _ in 0..2 {
        configure_test_store(&reader, &store, false)?;
        let error = match VaultSyncEngine::new(&reader, &store)
            .with_publication_barrier(true)
            .synchronize()
        {
            Err(
                error @ SyncEngineError::Core(Error::UnsupportedFormat {
                    format: 3,
                    supported: 1,
                }),
            ) => error,
            result => return Err(format!("Expected upgrade-required error, got {result:?}").into()),
        };
        let message = error.to_string().to_lowercase();
        assert!(message.contains("upgrade"));
        assert!(message.contains("every device") || message.contains("all devices"));
        // Per-author FormatBlock does not halt local Format-1 publication.
        let _ = writes;
        assert!(reader.check_publication_format().is_ok());
        assert_eq!(reader.read_file("kept")?, b"already synced");
        assert_eq!(reader.read_file("unpublished")?, b"local data");
    }
    Ok(())
}

#[test]
fn signed_format_three_blocks_only_its_source_and_survives_reopen() -> TestResult {
    let directory = tempfile::tempdir()?;
    let author = Vault::create(directory.path().join("author"), "pw")?;
    let independent = enroll(directory.path(), "independent", &author, 2)?;
    let dependent = enroll(directory.path(), "dependent", &author, 1)?;
    let reader = enroll(directory.path(), "reader", &author, 1)?;
    for vault in [&independent, &dependent, &reader] {
        import_all(&author, vault)?;
    }
    let independent_id = independent.device_id()?;
    assert_eq!(
        independent
            .members()?
            .into_iter()
            .find(|member| member.device == independent_id)
            .map(|member| member.max_format),
        Some(2)
    );
    let store = RecordingStore::new(&directory.path().join("store"))?;
    for (_, bytes) in author.export_segments_since(&[])? {
        publish(&store, &bytes)?;
    }
    let before = reader.local_frontier()?;
    author.write_file("unsupported", b"synthetic unaccepted body")?;
    let original = latest(&author)?;
    let header = segment::peek_header(&original)?;
    let high = rewrite_header(&author, &original, 3, header.seq)?;
    let high_name = publish(&store, &high)?;
    let successor = rewrite_header(&author, &original, 1, header.seq + 1)?;
    let successor_name = publish(&store, &successor)?;
    independent.write_file("independent", b"supported peer progresses")?;
    let independent_wire = latest(&independent)?;
    assert_eq!(segment::peek_header(&independent_wire)?.format, 1);
    publish(&store, &independent_wire)?;
    reader.add_content_source(independent.cached_ciphertext_source()?)?;
    dependent.write_file("causal", b"must wait")?;
    let causal = causal_segment(
        &dependent,
        &latest(&dependent)?,
        SegmentRef {
            device: header.device,
            seq: header.seq,
            hash: segment::segment_hash(&high),
        },
    )?;
    publish(&store, &causal)?;
    configure_test_store(&reader, &store, false)?;

    assert!(matches!(
        VaultSyncEngine::new(&reader, &store).synchronize(),
        Err(SyncEngineError::Core(Error::UnsupportedFormat {
            format: 3,
            supported: 1
        }))
    ));
    assert_eq!(
        reader.read_file("independent")?,
        b"supported peer progresses"
    );
    assert!(!reader.exists("unsupported")?);
    assert!(!reader.exists("causal")?);
    let after = reader.local_frontier()?;
    assert_eq!(
        before.iter().find(|entry| entry.device == header.device),
        after.iter().find(|entry| entry.device == header.device)
    );
    assert!(store.fetched()?.contains(&high_name));
    assert!(!store.fetched()?.contains(&successor_name));
    assert!(matches!(
        reader.import_segment(&causal)?,
        ImportOutcome::Deferred { .. }
    ));
    assert!(
        reader
            .check_format_block(&header.device, header.seq - 1)
            .is_ok()
    );
    assert!(
        store
            .deleted
            .lock()
            .map_err(|_| Error::Corrupted("Fixture delete lock poisoned".into()))?
            .is_empty()
    );
    drop(reader);
    let reader = Vault::open(directory.path().join("reader"), "pw")?;
    assert!(matches!(
        reader.import_segment(&original),
        Err(Error::UnsupportedFormat {
            format: 3,
            supported: 1
        })
    ));
    assert!(matches!(
        reader.import_segment(&successor),
        Err(Error::UnsupportedFormat {
            format: 3,
            supported: 1
        })
    ));
    Ok(())
}

#[test]
fn high_format_discovery_keeps_valid_prefix_and_repairs_an_independent_epoch_key_gap() -> TestResult
{
    let directory = tempfile::tempdir()?;
    let author = Vault::create(directory.path().join("author"), "pw")?;
    let independent = enroll(directory.path(), "independent", &author, 1)?;
    let revoked = enroll(directory.path(), "revoked", &author, 1)?;
    import_all(&author, &independent)?;
    let old_epoch = independent.current_epoch()?;
    let epoch = author.revoke_device(revoked.device_id()?)?;
    author.write_file("current-predecessor", b"encrypted before the key repair")?;
    // The old-epoch manager approves a recipient unknown to the rotation's original wraps.
    let reader = enroll(directory.path(), "reader", &independent, 1)?;
    assert_eq!(reader.current_epoch()?, old_epoch);
    assert!(!reader.has_epoch_key(epoch)?);
    import_all(&independent, &author)?;
    assert!(author.repair_member_epoch_keys()? > 0);
    import_all(&author, &independent)?;
    independent.write_file(
        "independent-current",
        b"progress after independent key discovery",
    )?;
    let store = RecordingStore::new(&directory.path().join("store"))?;
    for vault in [&author, &independent] {
        for (_, bytes) in vault.export_segments_since(&[])? {
            publish(&store, &bytes)?;
        }
    }
    author.write_file("unsupported", b"synthetic later unsupported publication")?;
    let original = latest(&author)?;
    let header = segment::peek_header(&original)?;
    let high = rewrite_header(&author, &original, 3, header.seq)?;
    publish(&store, &high)?;
    let successor = rewrite_header(&author, &original, 1, header.seq + 1)?;
    let successor_name = publish(&store, &successor)?;
    reader.add_content_source(independent.cached_ciphertext_source()?)?;
    configure_test_store(&reader, &store, false)?;
    assert!(matches!(
        VaultSyncEngine::new(&reader, &store).synchronize(),
        Err(SyncEngineError::Core(Error::UnsupportedFormat {
            format: 3,
            supported: 1
        }))
    ));
    assert!(reader.has_epoch_key(epoch)?);
    assert_eq!(
        reader.read_file("independent-current")?,
        b"progress after independent key discovery"
    );
    assert!(!reader.exists("unsupported")?);
    assert!(matches!(
        reader.check_format_block(&header.device, header.seq),
        Err(Error::UnsupportedFormat { .. })
    ));
    assert!(!store.fetched()?.contains(&successor_name));
    Ok(())
}
