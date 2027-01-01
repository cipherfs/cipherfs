//! Configured and directly opened stores share client-directory isolation.

use cipherfs::core::{
    StoreId, Vault,
    storage::{StoreConfig, StoreLocation},
};
use cipherfs::sync::{ObjectStoreError, VaultSyncEngine, configured_stores, open_store_for_vault};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn configured_stores_reject_client_roots_ancestors_and_other_client_subdirectories() -> TestResult {
    let root = tempfile::tempdir()?;
    let a = Vault::create(root.path().join("a"), "password")?;
    let b = Vault::create(root.path().join("b"), "password")?;
    let nested = b.info().path.join("object-directory");
    std::fs::create_dir(&nested)?;
    let sentinel = nested.join("sentinel");
    std::fs::write(&sentinel, b"unchanged local file")?;
    let good = root.path().join("objects");
    std::fs::create_dir(&good)?;
    for (path, overlaps_local_cache) in [
        (a.info().path, true),
        (root.path().to_path_buf(), true),
        (nested, false),
    ] {
        let location = StoreLocation::Directory {
            cloud_folder: false,
            path,
        };
        assert!(matches!(
            open_store_for_vault(&a, &location),
            Err(ObjectStoreError::InvalidConfiguration(_))
        ));
        let saved = a.add_store(StoreConfig {
            creation_layout: None,
            name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
            credential_ref: None,
            id: StoreId::random(),
            location,
        });
        if overlaps_local_cache {
            assert!(matches!(
                saved,
                Err(cipherfs::core::Error::InvalidConfig(_))
            ));
        } else {
            saved?;
        }
    }
    a.add_store(StoreConfig {
        creation_layout: None,
        name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
        credential_ref: None,
        id: StoreId::random(),
        location: StoreLocation::Directory {
            cloud_folder: false,
            path: good,
        },
    })?;
    let (opened, failures) = configured_stores(&a)?;
    assert_eq!(opened.len(), 1);
    assert_eq!(failures.len(), 1);
    assert!(
        failures
            .iter()
            .all(|(_, error)| matches!(error, ObjectStoreError::InvalidConfiguration(_)))
    );
    assert_eq!(std::fs::read(sentinel)?, b"unchanged local file");
    a.write_file("shared", b"store fixture")?;
    let report = VaultSyncEngine::new(&a, opened[0].store.as_ref()).synchronize()?;
    assert!(report.uploaded_segments > 0);
    assert_eq!(a.read_file("shared")?, b"store fixture");
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_link_alias_cannot_turn_a_client_directory_into_a_store() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "password")?;
    let alias = root.path().join("alias");
    std::os::unix::fs::symlink(vault.info().path, &alias)?;
    assert!(matches!(
        open_store_for_vault(
            &vault,
            &StoreLocation::Directory {
                cloud_folder: false,
                path: alias
            }
        ),
        Err(ObjectStoreError::InvalidConfiguration(_))
    ));
    Ok(())
}
