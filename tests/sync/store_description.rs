//! A directory store carrying the self-describing files still synchronizes and
//! collects normally; its objects never include those files.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::{Vault, format};
use cipherfs::sync::{
    DirectoryObjectStore, ObjectStore, ObjectStoreLimits, VaultSyncEngine, collect_store,
    describe_directory_store,
};

#[test]
fn described_store_synchronizes_and_keeps_its_description() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("store");
    describe_directory_store(&path).unwrap();
    let store = DirectoryObjectStore::open(&path, ObjectStoreLimits::default()).unwrap();
    let vault = Vault::create(root.path().join("vault"), "password").unwrap();
    vault.write_file("a.txt", b"described store").unwrap();
    configure_test_store(&vault, &store, false).expect("configure store");
    let engine = VaultSyncEngine::new(&vault, &store);
    engine.synchronize().unwrap();
    collect_store(
        &vault,
        &store,
        engine.store_id().unwrap(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .unwrap();
    assert_eq!(
        std::fs::read(path.join(format::SPECIFICATION_FILE)).unwrap(),
        format::SPECIFICATION.as_bytes()
    );
    assert_eq!(
        std::fs::read(path.join(format::DECRYPTOR_FILE)).unwrap(),
        format::REFERENCE_DECRYPTOR.as_bytes()
    );
    assert_eq!(
        std::fs::read(path.join(format::STREAM_DECRYPTOR_FILE)).unwrap(),
        format::STREAM_DECRYPTOR.as_bytes()
    );
    let schemas = [(
        "cipherfs.proto",
        include_bytes!("../../proto/cipherfs.proto").as_slice(),
    )];
    for (name, bytes) in schemas {
        assert_eq!(std::fs::read(path.join(name)).unwrap(), bytes);
    }
    assert!(!path.join("local_metadata.proto").exists());
    assert!(!path.join("pairing.proto").exists());
    assert!(!path.join("audit.proto").exists());
    assert!(!path.join("artifact_transport.proto").exists());
    assert!(!path.join("internal_finality.proto").exists());
    let released_schema = String::from_utf8_lossy(schemas[0].1);
    for shared in [
        "message AnchorCandidate",
        "message AnchorVote",
        "message MemberDormant",
        "message MemberActive",
    ] {
        assert!(released_schema.contains(shared), "{shared}");
    }
    for deferred in ["message FinalityAnchor", "message RetirementFinalization"] {
        assert!(!released_schema.contains(deferred), "{deferred}");
    }
    assert_eq!(
        std::fs::read_dir(path.join(format::VECTORS_DIRECTORY))
            .unwrap()
            .count(),
        format::VECTORS.len()
    );
    let mut after = None;
    loop {
        let page = store.list("", after.as_deref(), 100).unwrap();
        for entry in &page.entries {
            assert!(
                cipherfs::core::ObjectName::parse(&entry.name).is_some()
                    || entry.name == format::SPECIFICATION_FILE
                    || entry.name == format::DECRYPTOR_FILE
                    || entry.name == format::STREAM_DECRYPTOR_FILE
                    || schemas.iter().any(|(name, _)| entry.name == *name)
                    || entry.name.starts_with("format-vectors/"),
                "{}",
                entry.name
            );
        }
        match page.next_after {
            Some(next) => after = Some(next),
            None => break,
        }
    }
}
