//! A physical pack cannot acknowledge missing signed metadata dependencies.

use super::*;
use cipherfs::core::{DeviceId, index::ObjectName};
use cipherfs::sync::{
    Fetch, ObjectPage, ObjectStore, ObjectStoreResult, PutResult, VaultSyncEngine,
};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Clone, Copy)]
enum Missing {
    Locator { owner: DeviceId, after: u64 },
    Index { author: DeviceId, seq: u64 },
    Authority { author: DeviceId },
}

struct GatedStore {
    inner: Arc<DirectoryObjectStore>,
    missing: Missing,
    withheld: AtomicBool,
    body_withheld: AtomicBool,
}

impl ObjectStore for GatedStore {
    fn index_container_target_bytes(&self) -> u64 {
        self.inner.index_container_target_bytes()
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        if self.body_withheld.load(Ordering::SeqCst) && matches!(name, ObjectName::Pack { .. }) {
            return Ok(PutResult::Deferred);
        }
        // The store takes only complete containers; one is missing when it
        // holds the gated segment.
        let missing = match (self.missing, name) {
            (
                Missing::Locator { owner, after },
                ObjectName::SegmentContainer { device, last, .. },
            ) => owner == *device && *last > after,
            (
                Missing::Index { author, seq },
                ObjectName::SegmentContainer {
                    device,
                    first,
                    last,
                    ..
                },
            ) => author == *device && *first <= seq && seq <= *last,
            (Missing::Authority { author }, ObjectName::SegmentContainer { device, first, .. }) => {
                author == *device && *first == 1
            }
            _ => false,
        };
        if self.withheld.load(Ordering::SeqCst) && missing {
            return Ok(PutResult::Deferred);
        }
        self.inner.put(name, payload)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.inner.get(name)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.inner.list(prefix, after, page_size)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.inner.delete(name)
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.inner.read_descriptor()
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        self.inner.create_descriptor(bytes)
    }
}

fn engine<'a>(vault: &'a Vault, store: &'a dyn ObjectStore) -> VaultSyncEngine<'a> {
    // The gated store takes complete containers only; the barrier sends the small one.
    VaultSyncEngine::new(vault, store).with_publication_barrier(true)
}

fn gate(
    path: &std::path::Path,
    missing: Missing,
    body: bool,
) -> Result<GatedStore, Box<dyn std::error::Error>> {
    std::fs::create_dir(path)?;
    Ok(GatedStore {
        inner: Arc::new(DirectoryObjectStore::open(
            path,
            ObjectStoreLimits::default(),
        )?),
        missing,
        withheld: AtomicBool::new(true),
        body_withheld: AtomicBool::new(body),
    })
}

async fn assert_unconfirmed(
    client: &SyncedVault,
    core: &Vault,
    version: cipherfs::core::VersionId,
    missing: &str,
) -> TestResult {
    assert!(
        core.version_durability(&version)?.stores.is_empty(),
        "Missing {missing}"
    );
    match client
        .wait_for_durability(version, DurabilityRequirement::Store, 10)
        .await
    {
        Err(DurabilityWaitError::Timeout {
            version: retained, ..
        }) => assert_eq!(retained, version),
        result => {
            return Err(
                format!("Missing dependency incorrectly completed barrier: {result:?}").into(),
            );
        }
    }
    let mut body = Vec::new();
    core.read_version_to_writer(&version, &mut body)?;
    assert_eq!(body, b"dependency barrier committed body");
    assert_eq!(core.head("key")?.version, version);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_barrier_requires_all_dependencies() -> TestResult {
    let root = tempfile::tempdir()?;
    let core = Vault::create(root.path().join("owner"), "pw")?;
    let owner = core.device_id()?;
    let pending = cipherfs::core::vault::PendingDevice::new("dependent writer")?;
    let bundle = core.enroll_device(&pending.request()?)?;
    let writer = pending.complete(
        root.path().join("writer"),
        "pw",
        &bundle,
        Default::default(),
    )?;
    let author = writer.device_id()?;
    writer.write_file("key", b"dependency barrier committed body")?;
    writer.flush_pending_records()?;
    import(&writer, &core);
    core.add_content_source(writer.cached_ciphertext_source()?)?;
    let version = core.head("key")?.version;
    let version_seq = writer
        .local_frontier()?
        .into_iter()
        .find(|p| p.device == author)
        .ok_or("Missing writer tip")?
        .seq;
    writer.flush_remote_pack(true)?;
    writer.flush_pending_records()?;
    import(&writer, &core);
    let client = SyncedVault::new(core.clone());
    let origin = gate(
        &root.path().join("origin"),
        Missing::Locator {
            owner: author,
            after: version_seq,
        },
        true,
    )?;
    // Both devices configure the store: a Full keeps no preparation for an
    // unconfigured one, and this one offers the writer's packs held before.
    configure_test_store(&writer, &origin, false)?;
    configure_test_store(&core, &origin, false)?;

    engine(&writer, &origin).synchronize()?;
    engine(&core, &origin).synchronize()?;
    assert!(origin.inner.list("p/", None, 100)?.entries.is_empty());
    assert_unconfirmed(&client, &core, version, "body").await?;
    origin.body_withheld.store(false, Ordering::SeqCst);
    engine(&writer, &origin).synchronize()?;
    engine(&core, &origin).synchronize()?;
    let packs = origin.inner.list("p/", None, 100)?.entries;
    assert_eq!(packs.len(), 1);
    assert_unconfirmed(&client, &core, version, "locator").await?;

    let index = gate(
        &root.path().join("index"),
        Missing::Index {
            author,
            seq: version_seq,
        },
        false,
    )?;
    let authority = gate(
        &root.path().join("authority"),
        Missing::Authority { author: owner },
        false,
    )?;
    for (target, missing) in [(&index, "index"), (&authority, "authority")] {
        // Initialize the vault-bound descriptor before introducing immutable
        // objects; configuring the store does that.
        configure_test_store(&core, target, false)?;
        for entry in &packs {
            let name = ObjectName::parse_checked(&entry.name)?;
            let Fetch::Found(bytes) = origin.inner.get(&name)? else {
                return Err("Missing staged pack".into());
            };
            target.inner.put(&name, &mut bytes.as_slice())?;
        }
        engine(&core, target).synchronize()?;
        assert_unconfirmed(&client, &core, version, missing).await?;
    }

    for target in [&origin, &index, &authority] {
        target.withheld.store(false, Ordering::SeqCst);
        engine(&core, target).synchronize()?;
        let id = engine(&core, target).store_id()?;
        assert!(core.version_durability(&version)?.stores.contains(&id));
    }
    let confirmed = client
        .wait_for_durability(version, DurabilityRequirement::Store, 1000)
        .await?;
    assert_eq!(confirmed.version, version);
    assert_eq!(confirmed.stores.len(), 3);
    core.fsck(true)?;
    client.close().await?;
    Ok(())
}
