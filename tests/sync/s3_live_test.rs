//! Opt-in tests against a real S3-compatible service. Each run owns a fresh prefix.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(feature = "s3")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cipherfs::core::Vault;
use cipherfs::sync::{
    Fetch, ObjectName, ObjectStore, ObjectStoreLimits, PutResult, S3Config, S3ObjectStore,
    VaultSyncEngine, register_store_content_source,
};
use serde::Deserialize;
use std::{collections::BTreeSet, io::Cursor, sync::Arc};

#[derive(Deserialize)]
struct LiveConfig {
    bucket: String,
    region: String,
    endpoint_url: String,
    access_key_id_secret: String,
    secret_access_key_secret: String,
    session_token_secret: Option<String>,
}

struct Fixture {
    store: Arc<S3ObjectStore>,
    bucket: Box<s3::Bucket>,
    prefix: String,
}

impl Fixture {
    fn open() -> Self {
        let path = std::env::var_os("CIPHERFS_S3_TEST_CONFIG")
            .expect("set CIPHERFS_S3_TEST_CONFIG to a private JSON credential file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
                0,
                "live S3 credentials must be private (chmod 600)"
            );
        }
        let config: LiveConfig = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(config.endpoint_url.starts_with("https://"));
        let prefix = format!("cipherfs-live-test/{}", uuid::Uuid::new_v4());
        let s3_config = S3Config {
            bucket: config.bucket.clone(),
            region: config.region.clone(),
            endpoint: Some(config.endpoint_url.clone()),
            access_key: config.access_key_id_secret.clone(),
            secret_key: config.secret_access_key_secret.clone(),
            prefix: Some(prefix.clone()),
            ..Default::default()
        };
        let store = Arc::new(
            S3ObjectStore::new_with_session_token(
                &s3_config,
                config.session_token_secret.as_deref(),
                ObjectStoreLimits::default(),
            )
            .unwrap(),
        );
        // Only descriptor cleanup needs the raw SDK: descriptors are deliberately
        // outside ObjectName and cannot be deleted through ObjectStore::delete.
        // attohttpc's TLS setup requires a process provider in this test binary.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let credentials = s3::creds::Credentials::new(
            Some(&config.access_key_id_secret),
            Some(&config.secret_access_key_secret),
            None,
            config.session_token_secret.as_deref(),
            None,
        )
        .unwrap();
        let bucket = s3::Bucket::new(
            &config.bucket,
            s3::Region::Custom {
                region: config.region,
                endpoint: config.endpoint_url,
            },
            credentials,
        )
        .unwrap()
        .with_path_style();
        eprintln!("live S3 test prefix: {prefix}");
        Self {
            store,
            bucket,
            prefix,
        }
    }

    fn names(&self, page_size: usize) -> cipherfs::sync::ObjectStoreResult<Vec<String>> {
        let mut names = Vec::new();
        let mut after = None;
        loop {
            let page = self.store.list("", after.as_deref(), page_size)?;
            names.extend(page.entries.into_iter().map(|entry| entry.name));
            after = page.next_after;
            if after.is_none() {
                return Ok(names);
            }
        }
    }

    fn cleanup(&self) -> Result<(), Box<dyn std::error::Error>> {
        for name in self.names(256)? {
            self.store
                .delete(&ObjectName::parse(&name).ok_or("unexpected live-test object name")?)?;
        }
        let response = self
            .bucket
            .delete_object(format!("{}/cipherfs-store.json", self.prefix))?;
        if !matches!(response.status_code(), 200 | 204 | 404) {
            return Err("live S3 descriptor cleanup failed".into());
        }
        Ok(())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // A failed assertion must still attempt to remove this run's objects.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.cleanup()));
        if !matches!(result, Ok(Ok(()))) {
            eprintln!("live S3 cleanup failed; inspect prefix {}", self.prefix);
        }
    }
}

#[test]
#[ignore = "requires a real S3 bucket and CIPHERFS_S3_TEST_CONFIG"]
fn live_s3_objects_and_two_device_sync() {
    let fixture = Fixture::open();
    let store = &fixture.store;
    assert!(fixture.names(2).unwrap().is_empty());
    assert!(store.read_descriptor().unwrap().is_none());
    let mut expected = BTreeSet::new();
    for payload in [b"".as_slice(), b"first live object", b"second live object"] {
        let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, payload).unwrap();
        assert_eq!(store.get(&name).unwrap(), Fetch::NotArrived);
        assert_eq!(
            store.put(&name, &mut Cursor::new(payload)).unwrap(),
            PutResult::Created
        );
        assert!(matches!(
            store.put(&name, &mut Cursor::new(payload)).unwrap(),
            PutResult::Created | PutResult::AlreadyPresent
        ));
        assert_eq!(store.get(&name).unwrap(), Fetch::Found(payload.to_vec()));
        let mut streamed = Vec::new();
        assert!(store.get_to_writer(&name, &mut streamed).unwrap());
        assert_eq!(streamed, payload);
        expected.insert(name.to_string());
    }
    let listed = fixture.names(1).unwrap();
    assert!(listed.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(listed.into_iter().collect::<BTreeSet<_>>(), expected);
    for name in expected {
        let name = ObjectName::parse(&name).unwrap();
        store.delete(&name).unwrap();
        assert_eq!(store.get(&name).unwrap(), Fetch::NotArrived);
    }

    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "live-test-password").unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("live-s3-second-device").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            root.path().join("b"),
            "live-test-password",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    register_store_content_source(&a, store.clone()).unwrap();
    register_store_content_source(&b, store.clone()).unwrap();
    let large: Vec<u8> = (0..12 * 1024 * 1024u32)
        .map(|index| (index.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    for size in [0usize, 4096, 300_000] {
        a.write_file(&format!("data/{size}"), &vec![size as u8; size])
            .unwrap();
    }
    a.write_file("data/large", &large).unwrap();
    assert!(a.content_units("data/large").unwrap().len() > 1);
    let report = VaultSyncEngine::new(&a, store.as_ref())
        .synchronize()
        .unwrap();
    assert!(report.uploaded_packs > 0);
    let report = VaultSyncEngine::new(&b, store.as_ref())
        .synchronize()
        .unwrap();
    assert_eq!(report.pending_segments, 0);
    for size in [0usize, 4096, 300_000] {
        assert_eq!(
            b.read_file(&format!("data/{size}")).unwrap(),
            vec![size as u8; size]
        );
    }
    assert_eq!(
        b.read_range("data/large", 5_000_000, 1000).unwrap(),
        large[5_000_000..5_001_000]
    );
    assert_eq!(b.read_file("data/large").unwrap(), large);
    b.write_file("back", b"from the second device through S3")
        .unwrap();
    for vault in [&b, &a] {
        VaultSyncEngine::new(vault, store.as_ref())
            .synchronize()
            .unwrap();
    }
    assert_eq!(
        a.read_file("back").unwrap(),
        b"from the second device through S3"
    );
    // Content reads move the local content position. Publish those changes
    // before checking that a quiet round uploads no index or content objects.
    for vault in [&a, &b, &a, &b] {
        VaultSyncEngine::new(vault, store.as_ref())
            .synchronize()
            .unwrap();
    }
    for vault in [&a, &b] {
        let report = VaultSyncEngine::new(vault, store.as_ref())
            .synchronize()
            .unwrap();
        assert_eq!(report.uploaded_packs, 0);
        assert_eq!(report.uploaded_segments, 0);
    }
    // Also exercise Range directly, independently of content caching decisions.
    let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, &large).unwrap();
    store.put(&name, &mut Cursor::new(&large)).unwrap();
    assert_eq!(
        store.get_range(&name, 5_000_000, 1000).unwrap(),
        Fetch::Found(large[5_000_000..5_001_000].to_vec())
    );
    fixture.cleanup().unwrap();
    assert!(fixture.names(1).unwrap().is_empty());
    assert!(store.read_descriptor().unwrap().is_none());
}
