//! Pulling from a store that holds its index in containers and tail files.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::index::container;
use cipherfs::core::index::segment::segment_hash;
use cipherfs::core::{Vault, index::DeviceId};
use cipherfs::sync::{DirectoryObjectStore, ObjectName, ObjectStoreLimits, VaultSyncEngine};
use std::path::Path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Source {
    _root: tempfile::TempDir,
    store_path: std::path::PathBuf,
    owner: Vault,
    joiner_path: std::path::PathBuf,
    pending: Option<cipherfs::core::vault::PendingDevice>,
    bundle: cipherfs::core::vault::EnrollmentBundle,
    segments: Vec<Vec<u8>>,
    device: DeviceId,
}

/// An owner that wrote several files, with its segments read back in order and
/// the one-object-per-segment index removed from the store.
fn source() -> Result<Source, Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let path = root.path().canonicalize()?;
    let owner = Vault::create(path.join("owner"), "pw")?;
    let store_path = path.join("store");
    std::fs::create_dir(&store_path)?;
    let directory = DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default())?;
    let pending = cipherfs::core::vault::PendingDevice::new("joiner")?;
    let bundle = owner.enroll_device(&pending.request()?)?;
    for index in 0..6 {
        owner.write_file(
            &format!("file-{index}"),
            format!("content {index}").as_bytes(),
        )?;
        configure_test_store(&owner, &directory, false)?;
        VaultSyncEngine::new(&owner, &directory)
            .with_publication_barrier(true)
            .synchronize()?;
    }
    let device = owner.device_id()?;
    let top = owner
        .local_frontier()?
        .into_iter()
        .find(|segment| segment.device == device)
        .map(|segment| segment.seq)
        .expect("owner frontier");
    let segments: Vec<Vec<u8>> = (1..=top)
        .map(|seq| owner.segment(&device, seq).unwrap().unwrap().1)
        .collect();
    assert!(segments.len() >= 6);
    std::fs::remove_dir_all(store_path.join("i"))?;
    Ok(Source {
        joiner_path: path.join("joiner"),
        _root: root,
        store_path,
        owner,
        pending: Some(pending),
        bundle,
        segments,
        device,
    })
}

fn place_container(source: &Source, first: u64, last: u64) {
    let slice: Vec<&[u8]> = source.segments[(first - 1) as usize..last as usize]
        .iter()
        .map(Vec::as_slice)
        .collect();
    let bytes = container::encode(&slice).unwrap();
    let name = ObjectName::segment_container(source.device, first, last, &bytes).unwrap();
    let path = source.store_path.join(name.to_string());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

fn place_tail(source: &Source, first: u64, last: u64, torn_half_entry: bool) {
    let mut bytes = container::header().to_vec();
    for seq in first..=last {
        container::append_entry(&mut bytes, &source.segments[(seq - 1) as usize]);
    }
    if torn_half_entry {
        let next = &source.segments[last as usize];
        bytes.extend_from_slice(&(next.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&next[..next.len() / 2]);
    }
    let path = source
        .store_path
        .join(ObjectName::index_tail_path(&source.device, first));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

fn joiner_frontier(source: &Source, joiner: &Vault) -> u64 {
    joiner
        .local_frontier()
        .unwrap()
        .into_iter()
        .find(|segment| segment.device == source.device)
        .map_or(0, |segment| segment.seq)
}

fn pull(
    source: &mut Source,
) -> Result<(Vault, cipherfs::sync::SyncReport), Box<dyn std::error::Error>> {
    let joiner = source
        .pending
        .take()
        .expect("one joiner per source")
        .complete(
            source.joiner_path.clone(),
            "pw",
            &source.bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )?;
    let store = DirectoryObjectStore::open(&source.store_path, ObjectStoreLimits::default())?;
    configure_test_store(&joiner, &store, false)?;
    let report = VaultSyncEngine::new(&joiner, &store).synchronize()?;
    Ok((joiner, report))
}

#[test]
fn a_new_vault_pulls_a_container_and_a_tail() -> TestResult {
    let mut source = source()?;
    let top = source.segments.len() as u64;
    place_container(&source, 1, top - 2);
    place_tail(&source, top - 1, top, false);
    let (joiner, report) = pull(&mut source)?;
    assert_eq!(joiner_frontier(&source, &joiner), top);
    assert_eq!(report.rejected_segments, 0);
    assert_eq!(report.duplicate_segments, 0);
    let held = joiner.segment(&source.device, top)?.unwrap().1;
    assert_eq!(
        segment_hash(&held),
        segment_hash(&source.segments[(top - 1) as usize])
    );
    drop(source.owner);
    Ok(())
}

#[test]
fn a_container_and_an_overlapping_tail_import_each_segment_once() -> TestResult {
    let mut source = source()?;
    let top = source.segments.len() as u64;
    place_container(&source, 1, top - 2);
    place_tail(&source, top - 3, top, false);
    let (joiner, report) = pull(&mut source)?;
    assert_eq!(joiner_frontier(&source, &joiner), top);
    assert_eq!(report.duplicate_segments, 0);
    assert_eq!(report.rejected_segments, 0);
    Ok(())
}

#[test]
fn only_the_complete_entries_of_a_torn_tail_are_imported() -> TestResult {
    let mut source = source()?;
    let top = source.segments.len() as u64;
    place_tail(&source, 1, top - 1, true);
    let (joiner, report) = pull(&mut source)?;
    assert_eq!(joiner_frontier(&source, &joiner), top - 1);
    assert_eq!(report.rejected_segments, 0);
    Ok(())
}

#[test]
fn single_segment_objects_are_ignored_in_the_container_layout() -> TestResult {
    let mut source = source()?;
    let top = source.segments.len() as u64;
    // A stale one-object-per-segment name beside the container.
    let name = ObjectName::Segment {
        device: source.device,
        seq: top,
        hash: segment_hash(&source.segments[(top - 1) as usize]),
        len: source.segments[(top - 1) as usize].len() as u64,
    };
    let path = source.store_path.join(name.to_string());
    std::fs::create_dir_all(Path::new(&path).parent().unwrap())?;
    std::fs::write(path, &source.segments[(top - 1) as usize])?;
    place_container(&source, 1, top - 1);
    let (joiner, _) = pull(&mut source)?;
    assert_eq!(joiner_frontier(&source, &joiner), top - 1);
    Ok(())
}

#[test]
fn an_invalid_container_is_skipped_and_its_sequences_come_from_the_tail() -> TestResult {
    let mut source = source()?;
    let top = source.segments.len() as u64;
    place_container(&source, 1, top - 3);
    place_tail(&source, top - 2, top, false);
    // A well-named object whose bytes are no container, covering the tail's range.
    let garbage = vec![0x5Au8; 400];
    let bad = ObjectName::segment_container(source.device, top - 2, top, &garbage)?;
    let bad_path = source.store_path.join(bad.to_string());
    std::fs::create_dir_all(bad_path.parent().unwrap())?;
    std::fs::write(&bad_path, &garbage)?;
    let (joiner, _) = pull(&mut source)?;
    if joiner_frontier(&source, &joiner) < top {
        let store = DirectoryObjectStore::open(&source.store_path, ObjectStoreLimits::default())?;
        configure_test_store(&joiner, &store, false)?;
        VaultSyncEngine::new(&joiner, &store).synchronize()?;
    }
    assert_eq!(joiner_frontier(&source, &joiner), top);
    assert_eq!(std::fs::read(&bad_path)?, garbage);
    Ok(())
}

#[test]
fn a_container_of_a_later_format_is_skipped_and_its_sequences_come_from_the_tail() -> TestResult {
    let mut source = source()?;
    let top = source.segments.len() as u64;
    place_container(&source, 1, top - 3);
    place_tail(&source, top - 2, top, false);
    // A well-formed container whose header declares container format 2, named
    // by its own (changed) bytes and covering the tail's range.
    let slice: Vec<&[u8]> = source.segments[(top - 3) as usize..top as usize]
        .iter()
        .map(Vec::as_slice)
        .collect();
    let mut later = container::encode(&slice).unwrap();
    later[11] = 2;
    let name = ObjectName::segment_container(source.device, top - 2, top, &later)?;
    let later_path = source.store_path.join(name.to_string());
    std::fs::create_dir_all(later_path.parent().unwrap())?;
    std::fs::write(&later_path, &later)?;
    let (joiner, _) = pull(&mut source)?;
    if joiner_frontier(&source, &joiner) < top {
        let store = DirectoryObjectStore::open(&source.store_path, ObjectStoreLimits::default())?;
        configure_test_store(&joiner, &store, false)?;
        VaultSyncEngine::new(&joiner, &store).synchronize()?;
    }
    assert_eq!(joiner_frontier(&source, &joiner), top);
    assert_eq!(std::fs::read(&later_path)?, later);
    Ok(())
}
