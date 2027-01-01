//! Exercise a persisted old-reader barrier through the real store sync engine.

use crate::core::{
    Error, Vault,
    index::{ObjectName, segment},
};
use crate::sync::{
    DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine, register_store_content_source,
};
use std::sync::Arc;

#[test]
fn reopened_reader_resumes_sync_after_upgrade() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let author = Vault::create(directory.path().join("author"), "pw")?;
    let reader_path = directory.path().join("reader");
    let pending = crate::core::vault::PendingDevice::new("reader")?;
    let bundle = author.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        &reader_path,
        "pw",
        &bundle,
        crate::core::LogicalArtifactLimits::default(),
    )?;
    let store_path = directory.path().join("store");
    std::fs::create_dir(&store_path)?;
    let store = Arc::new(DirectoryObjectStore::open(
        &store_path,
        ObjectStoreLimits::default(),
    )?);
    crate::sync::engine::configure_test_store(&author, store.as_ref(), false)?;
    VaultSyncEngine::new(&author, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()?;
    crate::sync::engine::configure_test_store(&reader, store.as_ref(), false)?;
    VaultSyncEngine::new(&reader, store.as_ref()).synchronize()?;
    let before: Vec<_> = reader
        .local_frontier()?
        .into_iter()
        .map(|position| (position.device, position.seq))
        .collect();

    author.write_file("new-format", b"available after upgrade")?;
    crate::sync::engine::configure_test_store(&author, store.as_ref(), false)?;
    VaultSyncEngine::new(&author, store.as_ref())
        .with_publication_barrier(true)
        .synchronize()?;
    let author_id = author.device_id()?;
    let after = author.local_frontier()?;
    let source = after
        .iter()
        .find(|position| position.device == author_id)
        .expect("author frontier after publication");
    let segment = author
        .export_segments_since(&before)?
        .into_iter()
        .find_map(|(name, bytes)| match name {
            ObjectName::Segment { device, seq, .. } if device == author_id && seq == source.seq => {
                Some(bytes)
            }
            _ => None,
        })
        .expect("published segment");
    let header = segment::authenticated_raw_header(&segment)?;
    assert_eq!(header.format, crate::core::wire::LOCAL_MAX_FORMAT);

    // Persist the state an older reader would leave after authenticating this
    // segment. Format 1 is the only codec implemented by this build.
    reader
        .lock_inner()?
        .record_format_block(&header, segment::segment_hash(&segment))?;
    assert!(matches!(
        reader.check_format_block(&header.device, header.seq),
        Err(Error::UnsupportedFormat { .. })
    ));
    assert!(!reader.exists("new-format")?);
    drop(reader);

    let reader = Vault::open(&reader_path, "pw")?;
    crate::sync::engine::configure_test_store(&reader, store.as_ref(), false)?;
    VaultSyncEngine::new(&reader, store.as_ref()).synchronize()?;
    register_store_content_source(&reader, store.clone())?;
    assert_eq!(reader.read_file("new-format")?, b"available after upgrade");
    assert!(reader.local_frontier()?.contains(source));
    Ok(())
}
