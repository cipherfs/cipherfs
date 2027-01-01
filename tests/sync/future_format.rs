//! What a format-1 build does when it meets data written by a later version.
//! These tests are the frozen contract of FORMAT.md section 11.3: every later
//! version must keep them passing unchanged.
//!
//! The negotiation of the written format (a member advertising a maximum above
//! 1 keeps this device writing 1; revoked members do not count) is covered by
//! `negotiated_format_uses_actual_support_and_excludes_every_revoked_member` in
//! `cipherfs-core/src/index/membership.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

#[path = "support/recovery_originals.rs"]
mod recovery_originals;

use cipherfs::core::crypto::DeviceKey;
use cipherfs::core::format::STORE_DESCRIPTOR_NAME;
use cipherfs::core::vault::{CheckpointCandidateOutcome, InitInfo, PendingDevice};
use cipherfs::core::{
    LogicalArtifactLimits, ObjectName, RecoveryKey, Vault,
    index::{DeviceId, container},
};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectStore, ObjectStoreLimits, StoreDescriptorStatus,
    SyncEngineError, VaultSyncEngine, store_descriptor_status,
};
use std::path::{Path, PathBuf};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn baseline_init_info(path: &Path) -> Result<InitInfo, Box<dyn std::error::Error>> {
    let document: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
    Ok(serde_json::from_value(document)?)
}

/// Genesis and the creator's recovery setup, which follows genesis in its own
/// segment. Recovery starts from only these; synchronization fetches the rest.
fn append_recovery_setup(
    store: &dyn ObjectStore,
    init: &InitInfo,
    envelopes: &mut Vec<Vec<u8>>,
) -> TestResult {
    let mut originals = Vec::new();
    recovery_originals::append(store, &mut originals, None)?;
    // Read the author and sequence from the fixed header offsets: a later
    // format's segment declares algorithms this build cannot name.
    for bytes in originals {
        let device = DeviceId(bytes[32..64].try_into()?);
        let seq = u64::from_be_bytes(bytes[64..72].try_into()?);
        if device == init.trust_anchor.genesis_device && seq <= 2 {
            envelopes.push(bytes);
        }
    }
    Ok(())
}

/// The baseline's other author: the device of the open container that is not `author`'s.
fn baseline_other_author(
    volume: &Path,
    author: &DeviceId,
) -> Result<DeviceId, Box<dyn std::error::Error>> {
    for entry in std::fs::read_dir(volume.join("i"))? {
        let tail = std::fs::read(
            entry?
                .path()
                .join("0000000000000")
                .join(".open-0000000000000001"),
        )?;
        let at = container::header().len() + 4;
        let device = DeviceId(tail[at + 32..at + 64].try_into()?);
        if device != *author {
            return Ok(device);
        }
    }
    Err("baseline has no other author".into())
}
fn copy_tree(source: &Path, destination: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(destination)?;
    std::fs::set_permissions(destination, std::fs::metadata(source)?.permissions())?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target)?;
            std::fs::set_permissions(target, entry.metadata()?.permissions())?;
        }
    }
    Ok(())
}

#[test]
fn frozen_authenticated_future_store_entry_is_visible_to_native_container_reader() -> TestResult {
    let hex = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/sync/fixtures/authenticated-future-segment.hex"),
    )?;
    let segment = hex::decode(hex.trim())?;
    let mut bytes = container::header().to_vec();
    bytes.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&segment);

    let scanned = container::scan(&bytes)?;
    assert_eq!(scanned.residue, container::Residue::None);
    assert_eq!(scanned.entries.len(), 1);
    assert!(scanned.entries[0].unsupported);
    assert_eq!(scanned.entries[0].format, 2);
    assert_eq!(scanned.entries[0].aead_algorithm, 99);
    assert_eq!(scanned.entries[0].epoch_hash_algorithm, 99);
    assert_eq!(scanned.entries[0].seq, 9);
    // The future segment is signed by an author of the baseline store.
    assert!(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/sync/fixtures/authenticated-store-baseline/volume/i")
            .join(scanned.entries[0].device.to_string())
            .is_dir()
    );
    Ok(())
}

#[test]
fn frozen_future_store_barrier_keeps_supported_prefix_and_other_author() -> TestResult {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/sync/fixtures/authenticated-store-baseline");
    let temporary = tempfile::tempdir()?;
    let init = baseline_init_info(&fixture.join("init-info.json"))?;

    let store_path = temporary.path().join("volume");
    copy_tree(&fixture.join("volume"), &store_path)?;
    let hex = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/sync/fixtures/authenticated-future-segment.hex"),
    )?;
    let segment = hex::decode(hex.trim())?;
    let author = DeviceId(segment[32..64].try_into()?);
    let other_author = baseline_other_author(&store_path, &author)?;
    let tail_path = store_path
        .join("i")
        .join(author.to_string())
        .join("0000000000000")
        .join(".open-0000000000000001");
    let mut tail = std::fs::read(&tail_path)?;
    tail.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    tail.extend_from_slice(&segment);
    std::fs::write(&tail_path, tail)?;

    let store = DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default())?;
    let mut envelopes = Vec::new();
    let mut after = None;
    loop {
        let page = store.list("r/", after.as_deref(), 1000)?;
        for entry in page.entries {
            let name = ObjectName::parse_checked(&entry.name)?;
            match store.get(&name)? {
                Fetch::Found(bytes) => envelopes.push(bytes),
                Fetch::NotArrived => return Err("frozen recovery envelope is missing".into()),
            }
        }
        after = page.next_after;
        if after.is_none() {
            break;
        }
    }
    let recovery = RecoveryKey::parse(&std::fs::read_to_string(fixture.join("recovery-key.txt"))?)?;
    append_recovery_setup(&store, &init, &mut envelopes)?;
    let vault = Vault::join_with_recovery_key(
        temporary.path().join("fresh"),
        "pw",
        "future format parity",
        &init,
        &recovery,
        &envelopes,
        LogicalArtifactLimits::default(),
    )?;
    configure_test_store(&vault, &store, false)?;
    let error = VaultSyncEngine::new(&vault, &store)
        .synchronize()
        .unwrap_err();
    assert!(
        matches!(
            &error,
            cipherfs::sync::SyncEngineError::Core(cipherfs::core::Error::UnsupportedFormat {
                format: 2,
                ..
            })
        ),
        "unexpected synchronization result: {error:?}"
    );
    for seq in 1..=8 {
        assert!(
            vault.segment(&author, seq)?.is_some(),
            "missing author prefix {seq}"
        );
    }
    for seq in 1..=4 {
        assert!(
            vault.segment(&other_author, seq)?.is_some(),
            "missing unrelated author segment {seq}"
        );
    }
    Ok(())
}

fn check_malformed_version_store_case(segment_filename: &str) -> TestResult {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/sync/fixtures/authenticated-store-baseline");
    let temporary = tempfile::tempdir()?;
    let init = baseline_init_info(&fixture.join("init-info.json"))?;

    let store_path = temporary.path().join("volume");
    copy_tree(&fixture.join("volume"), &store_path)?;
    let hex = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/sync/fixtures")
            .join(segment_filename),
    )?;
    let segment = hex::decode(hex.trim())?;
    let author = DeviceId(segment[32..64].try_into()?);
    let other_author = baseline_other_author(&store_path, &author)?;
    let tail_path = store_path
        .join("i")
        .join(author.to_string())
        .join("0000000000000")
        .join(".open-0000000000000001");
    let mut tail = std::fs::read(&tail_path)?;
    tail.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    tail.extend_from_slice(&segment);
    std::fs::write(&tail_path, tail)?;

    let store = DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default())?;
    let mut envelopes = Vec::new();
    let mut after = None;
    loop {
        let page = store.list("r/", after.as_deref(), 1000)?;
        for entry in page.entries {
            let name = ObjectName::parse_checked(&entry.name)?;
            match store.get(&name)? {
                Fetch::Found(bytes) => envelopes.push(bytes),
                Fetch::NotArrived => return Err("frozen recovery envelope is missing".into()),
            }
        }
        after = page.next_after;
        if after.is_none() {
            break;
        }
    }
    let recovery = RecoveryKey::parse(&std::fs::read_to_string(fixture.join("recovery-key.txt"))?)?;
    append_recovery_setup(&store, &init, &mut envelopes)?;
    let vault = Vault::join_with_recovery_key(
        temporary.path().join("fresh"),
        "pw",
        "malformed version parity",
        &init,
        &recovery,
        &envelopes,
        LogicalArtifactLimits::default(),
    )?;
    configure_test_store(&vault, &store, false)?;
    let error = VaultSyncEngine::new(&vault, &store)
        .synchronize()
        .unwrap_err();
    assert!(
        matches!(
            &error,
            cipherfs::sync::SyncEngineError::Core(cipherfs::core::Error::Corrupted(_))
        ),
        "unexpected synchronization result: {error:?}"
    );
    for seq in 1..=8 {
        assert!(
            vault.segment(&author, seq)?.is_some(),
            "missing supported prefix {seq}"
        );
    }
    assert!(
        vault.segment(&author, 9)?.is_none(),
        "malformed segment was imported"
    );
    for seq in 1..=4 {
        assert!(
            vault.segment(&other_author, seq)?.is_some(),
            "missing other author segment {seq}"
        );
    }
    let paths = vault
        .list_files()?
        .into_iter()
        .map(|file| file.path)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        paths,
        std::collections::BTreeSet::from(
            ["from-b.txt".to_owned(), "shared/readme.txt".to_owned(),]
        )
    );
    Ok(())
}

#[test]
fn frozen_malformed_version_store_keeps_other_author_namespace_in_native_recovery() -> TestResult {
    check_malformed_version_store_case("authenticated-malformed-version-segment.hex")?;
    check_malformed_version_store_case("authenticated-oversized-namespace-segment.hex")?;
    Ok(())
}

fn store(path: &Path) -> DirectoryObjectStore {
    std::fs::create_dir_all(path).unwrap();
    DirectoryObjectStore::open(path, ObjectStoreLimits::default()).unwrap()
}

/// Every file below `root` except the temporary directory, sorted.
fn files(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path != root.join("tmp") {
                    pending.push(path);
                }
            } else {
                found.push(path.strip_prefix(root).unwrap().to_path_buf());
            }
        }
    }
    found.sort();
    found
}

/// Every file below `root` with its bytes.
fn snapshot(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    files(root)
        .into_iter()
        .map(|file| {
            let bytes = std::fs::read(root.join(&file)).unwrap();
            (file, bytes)
        })
        .collect()
}

/// A vault with one synchronized file and the store it was synchronized to.
fn synchronized(root: &Path) -> (Vault, DirectoryObjectStore, PathBuf) {
    let path = root.join("store");
    let store = store(&path);
    let vault = Vault::create(root.join("vault"), "pw").unwrap();
    vault.write_file("first.txt", b"first").unwrap();
    configure_test_store(&vault, &store, false).expect("configure store");
    VaultSyncEngine::new(&vault, &store).synchronize().unwrap();
    (vault, store, path)
}

#[test]
fn a_descriptor_with_unknown_members_is_used_and_left_untouched() {
    let root = tempfile::tempdir().unwrap();
    let (vault, store, path) = synchronized(root.path());
    let descriptor = path.join(STORE_DESCRIPTOR_NAME);
    let original = String::from_utf8(std::fs::read(&descriptor).unwrap()).unwrap();
    let trimmed = original.trim_end_matches('\n');
    let stem = trimmed.strip_suffix('}').unwrap();
    let rewritten = format!("{stem},\"note\":\"written by a later version\"}}\n");
    std::fs::write(&descriptor, &rewritten).unwrap();
    vault.write_file("second.txt", b"second").unwrap();
    configure_test_store(&vault, &store, false).expect("configure store");
    VaultSyncEngine::new(&vault, &store).synchronize().unwrap();
    assert_eq!(std::fs::read(&descriptor).unwrap(), rewritten.as_bytes());
    assert!(matches!(
        store_descriptor_status(vault.vault_id().unwrap(), &store),
        StoreDescriptorStatus::Valid { .. }
    ));
}

#[test]
fn a_store_that_needs_a_later_format_is_refused_on_the_next_round() {
    let root = tempfile::tempdir().unwrap();
    let (vault, store, path) = synchronized(root.path());
    let descriptor = path.join(STORE_DESCRIPTOR_NAME);
    let original = String::from_utf8(std::fs::read(&descriptor).unwrap()).unwrap();
    let later = original.replace("\"version\":1", "\"version\":2");
    assert_ne!(later, original);
    std::fs::write(&descriptor, later).unwrap();
    let before = snapshot(&path);
    vault.write_file("second.txt", b"second").unwrap();
    let result = VaultSyncEngine::new(&vault, &store).synchronize();
    assert!(
        matches!(
            result,
            Err(SyncEngineError::Core(cipherfs::core::Error::Unsupported(_)))
        ),
        "{result:?}"
    );
    assert_eq!(snapshot(&path), before);
}

#[test]
fn unknown_object_names_are_ignored_and_kept() {
    let root = tempfile::tempdir().unwrap();
    let (vault, store, path) = synchronized(root.path());
    let existing = files(&path.join("i"))
        .into_iter()
        .next()
        .expect("an index file");
    let shard = path
        .join("i")
        .join(existing)
        .parent()
        .unwrap()
        .to_path_buf();
    let placed = [
        (path.join("x/later-object"), b"one".to_vec()),
        (path.join("i/later-index-object"), b"two".to_vec()),
        (shard.join("later-format-object"), b"three".to_vec()),
    ];
    for (file, bytes) in &placed {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, bytes).unwrap();
    }
    vault.write_file("second.txt", b"second").unwrap();
    configure_test_store(&vault, &store, false).expect("configure store");
    VaultSyncEngine::new(&vault, &store).synchronize().unwrap();
    configure_test_store(&vault, &store, false).expect("configure store");
    VaultSyncEngine::new(&vault, &store).synchronize().unwrap();
    for (file, bytes) in &placed {
        assert_eq!(&std::fs::read(file).unwrap(), bytes, "{}", file.display());
    }
}

#[test]
fn a_checkpoint_manifest_of_a_later_format_is_rejected_and_the_log_is_replayed() -> TestResult {
    let root = tempfile::tempdir()?;
    let source = Vault::create(root.path().join("source"), "pw")?;
    let pending = PendingDevice::new("reader")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        root.path().join("reader"),
        "pw",
        &enrollment,
        Default::default(),
    )?;
    std::fs::create_dir(root.path().join("objects"))?;
    let directory =
        DirectoryObjectStore::open(root.path().join("objects"), ObjectStoreLimits::default())?;
    source.write_file("kept.txt", b"replayed from the log")?;
    source.flush_pending_records()?;
    configure_test_store(&source, &directory, false)?;
    VaultSyncEngine::new(&source, &directory).synchronize()?;

    // A real format-1 manifest, prepared but not published.
    let publication = source.reserve_checkpoint_publication()?;
    let mut build = source.start_checkpoint_input_build(publication, Default::default())?;
    for round in 0..256 {
        if build.step()?.complete {
            break;
        }
        assert!(round < 255);
    }
    for round in 0..256 {
        if build
            .build_shards_step(Default::default(), Default::default())?
            .root
            .is_some()
        {
            break;
        }
        assert!(round < 255);
    }
    let manifest = build.prepare_manifest(Default::default())?;
    let ObjectName::Checkpoint {
        publisher,
        publication_seq,
        ..
    } = manifest.name()
    else {
        panic!("Expected a checkpoint manifest name");
    };
    assert!(
        source
            .inspect_checkpoint_manifest_claim(
                manifest.name(),
                manifest.bytes(),
                Default::default()
            )?
            .is_some()
    );

    // The same manifest claiming format 2, correctly signed and named.
    let mut later = manifest.bytes().to_vec();
    later[8..12].copy_from_slice(&2u32.to_be_bytes());
    let signed_len = later.len() - 64;
    let seed = source.device_secret_seed()?;
    let signature = DeviceKey::from_seed(&seed)?.sign(&later[..signed_len]);
    later[signed_len..].copy_from_slice(&signature);
    let name = ObjectName::checkpoint(publisher, publication_seq, &later)?;
    assert!(matches!(
        source.inspect_checkpoint_manifest_claim(name, &later, Default::default()),
        Err(cipherfs::core::Error::UnsupportedFormat { format: 2, .. })
    ));
    directory.put(&name, &mut later.as_slice())?;

    let mut outcome = None;
    for _ in 0..16 {
        configure_test_store(&reader, &directory, false)?;
        let report = VaultSyncEngine::new(&reader, &directory)
            .discover_checkpoints_step(Default::default())?;
        if report.candidate == Some(name) {
            outcome = report.outcome;
            break;
        }
    }
    assert_eq!(outcome, Some(CheckpointCandidateOutcome::Rejected));
    assert!(reader.checkpoint_manifest_candidate(name)?.is_none());

    for _ in 0..16 {
        configure_test_store(&reader, &directory, false)?;
        VaultSyncEngine::new(&reader, &directory).synchronize()?;
        if reader.exists("kept.txt")? {
            break;
        }
    }
    assert!(reader.exists("kept.txt")?);
    let store_id = VaultSyncEngine::new(&reader, &directory).store_id()?;
    assert!(reader.store_checkpoint_bootstrap(store_id)?.is_none());
    assert!(matches!(directory.get(&name)?, Fetch::Found(bytes) if bytes == later));
    Ok(())
}
