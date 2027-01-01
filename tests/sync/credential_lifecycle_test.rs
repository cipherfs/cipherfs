//! Real provider, source and owner lifecycle tests. The owning Python
//! fixture runner supplies only the public loopback ready path in the environment.
#![cfg(all(feature = "s3", feature = "iroh-p2p"))]

use cipherfs::core::{
    DurabilityRequirement, Vault,
    index::{Role, StoreId},
    storage::{CiphertextSource, StoreConfig, StoreLocation},
    vault::PendingDevice,
};
use cipherfs::sync::{
    BackgroundSyncErrorKind, BackgroundSyncOptions, Fetch, ObjectName, ObjectPage, ObjectStore,
    ObjectStoreError, ObjectStoreLimits, ObjectStoreResult, PutResult, RelayConfig,
    StoreContentSource, StoreTarget, SyncedVault, SyncedVaultError,
    credentials::{
        CredentialError, CredentialProvider, CredentialRequest, CredentialResult, S3Credentials,
    },
};
use std::{
    future::Future,
    io::{Read, Write},
    path::Path,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::Poll,
};
use tokio::{
    sync::watch,
    time::{Duration, sleep, timeout},
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const PASSWORD: &str = "synthetic-lifecycle-password";
const WAIT: Duration = Duration::from_secs(10);

fn credentials() -> CredentialResult<S3Credentials> {
    S3Credentials::from_secret_bytes(
        b"CIPHERFSTESTACCESS0001",
        b"cipherfs-fixture-only-secret-0001",
        Some(b"cipherfs-fixture-only-session-0001"),
        None,
    )
}

fn configured_store() -> TestResult<StoreConfig> {
    for name in [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    ] {
        assert!(
            std::env::var_os(name).is_none(),
            "AWS credential environment must be absent"
        );
    }
    let path = std::env::var_os("CIPHERFS_S3_FIXTURE_READY_PATH")
        .ok_or("owning signature fixture ready path is required")?;
    let source = std::fs::File::open(path)?;
    assert!(source.metadata()?.len() <= 256, "ready file exceeds bound");
    let mut bytes = Vec::new();
    source.take(257).read_to_end(&mut bytes)?;
    assert!(bytes.len() <= 256, "ready payload exceeds bound");
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Ready {
        endpoint_url: String,
    }
    let ready: Ready = serde_json::from_slice(&bytes)?;
    let port = ready
        .endpoint_url
        .strip_prefix("http://127.0.0.1:")
        .ok_or("fixture endpoint must be loopback")?
        .parse::<u16>()?;
    assert!(port != 0, "fixture endpoint port is absent");
    let id = StoreId::random();
    Ok(StoreConfig {
        creation_layout: None,
        name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
        credential_ref: None,
        id,
        location: StoreLocation::S3 {
            bucket: "test-bucket".into(),
            region: "us-east-1".into(),
            endpoint: Some(ready.endpoint_url),
            prefix: Some(format!("vault/lifecycle/{id}")),
        },
    })
}

struct CountingProvider {
    calls: AtomicUsize,
    wrong_secret: bool,
}

#[cfg(unix)]
#[test]
fn file_reference_provider_signs_real_s3_writes_and_detects_delete_denial_without_environment()
-> TestResult {
    use cipherfs::sync::credential_sources::{
        CredentialReference, ReferencedCredentialProvider, SecretSourceConfig, SecretSourceRegistry,
    };
    use std::{collections::BTreeMap, os::unix::fs::PermissionsExt};
    let root = tempfile::tempdir()?;
    let vault_path = root.path().join("vault");
    let vault = Vault::create(&vault_path, PASSWORD)?;
    let files = root.path().join("credentials");
    std::fs::create_dir(&files)?;
    let secret_path = files.join("s3");
    std::fs::write(
        &secret_path,
        serde_json::to_vec(&serde_json::json!({
            "access_key_secret":"CIPHERFSTESTACCESS0001",
            "secret_key_secret":"cipherfs-fixture-only-secret-0001",
            "session_token_secret":"cipherfs-fixture-only-session-0001"
        }))?,
    )?;
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o400))?;
    let sources = SecretSourceRegistry::from_config(
        &BTreeMap::from([(
            "files".into(),
            SecretSourceConfig::Files {
                directory_path: files,
            },
        )]),
        std::slice::from_ref(&vault_path),
    )?;
    let mut config = configured_store()?;
    if let StoreLocation::S3 { prefix, .. } = &mut config.location {
        *prefix = Some(format!("vault/writer-no-delete/{}", config.id));
    }
    config.credential_ref = Some(CredentialReference {
        source: "files".into(),
        name: "s3".into(),
    });
    vault.add_store(config.clone())?;
    let provider = Arc::new(ReferencedCredentialProvider::new(Arc::new(sources)));
    let context = cipherfs::sync::CredentialContext::new(provider);
    let store = cipherfs::sync::open_store_for_vault_with_credential_context(
        &vault,
        &config.location,
        Some(config.id),
        context.clone(),
    )?;
    let payload = b"writer may publish but cannot delete";
    let name = ObjectName::Segment {
        device: cipherfs::core::DeviceId([9; 32]),
        seq: 1,
        len: payload.len() as u64,
        hash: *blake3::hash(payload).as_bytes(),
    };
    assert!(matches!(
        store.put(&name, &mut &payload[..])?,
        PutResult::Created
    ));
    assert_eq!(store.get(&name)?, Fetch::Found(payload.to_vec()));
    vault.close()?;
    let vault = Vault::open(&vault_path, PASSWORD)?;
    let persisted = vault.stores()?;
    assert_eq!(persisted, vec![config.clone()]);
    let reopened = cipherfs::sync::open_store_for_vault_with_credential_context(
        &vault,
        &persisted[0].location,
        Some(config.id),
        context.clone(),
    )?;
    assert_eq!(reopened.get(&name)?, Fetch::Found(payload.to_vec()));
    assert!(
        cipherfs::sync::check_store_writer_permissions(&config, context.clone())?.delete_denied
    );
    assert!(matches!(
        store.delete(&name),
        Err(ObjectStoreError::HttpStatus { status_code: 403 })
    ));
    assert_eq!(store.get(&name)?, Fetch::Found(payload.to_vec()));
    std::fs::remove_file(secret_path)?;
    assert!(matches!(
        store.get(&name),
        Err(ObjectStoreError::Credential(CredentialError::Missing))
    ));
    context.close();
    Ok(())
}
impl CountingProvider {
    fn valid() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            wrong_secret: false,
        }
    }
}
impl CredentialProvider for CountingProvider {
    fn s3_credentials(&self, _: &CredentialRequest) -> CredentialResult<S3Credentials> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.wrong_secret {
            S3Credentials::from_secret_bytes(
                b"CIPHERFSTESTACCESS0001",
                b"cipherfs-fixture-only-wrong-secret",
                Some(b"cipherfs-fixture-only-session-0001"),
                None,
            )
        } else {
            credentials()
        }
    }
}

fn options(stores: Vec<StoreTarget>) -> BackgroundSyncOptions {
    BackgroundSyncOptions {
        relay: RelayConfig::no_relay(),
        stores,
        poll_interval: Duration::from_millis(50),
        retry_min_interval: Duration::from_millis(50),
        retry_max_interval: Duration::from_millis(250),
        ..BackgroundSyncOptions::default()
    }
}

async fn wait_success(vault: &SyncedVault, after_count: u64) -> TestResult<u64> {
    let result = timeout(WAIT, async {
        loop {
            let status = vault.store_status().await?;
            if let Some(store) = status.first().filter(|store| {
                store.successful_sync_count > after_count && store.last_error.is_none()
            }) {
                return Ok::<_, SyncedVaultError>(store.successful_sync_count);
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    match result {
        Ok(result) => Ok(result?),
        Err(error) => Err(format!(
            "waiting for success after {after_count}: {error}; status: {:?}",
            vault.store_status().await?
        )
        .into()),
    }
}

async fn wait_error(vault: &SyncedVault, expected: BackgroundSyncErrorKind) -> TestResult {
    let result = timeout(WAIT, async {
        loop {
            if vault
                .store_status()
                .await?
                .first()
                .is_some_and(|store| store.last_error == Some(expected))
            {
                return Ok::<_, SyncedVaultError>(());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    match result {
        Ok(result) => result?,
        Err(error) => {
            return Err(format!(
                "waiting for {expected:?}: {error}; status: {:?}",
                vault.store_status().await?
            )
            .into());
        }
    }
    Ok(())
}

fn single_reopen(path: &Path) -> TestResult<Vault> {
    let reopened = Vault::open(path, PASSWORD)?;
    assert!(
        matches!(
            Vault::open(path, PASSWORD),
            Err(cipherfs::core::Error::Owned(_) | cipherfs::core::Error::Locked(_))
        ),
        "the replacement Core owner must remain exclusive"
    );
    Ok(reopened)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrolled_uncached_replica_uses_owner_provider_and_reinjects_after_replacement()
-> TestResult {
    let root = tempfile::tempdir()?;
    let store = configured_store()?;
    let writer_core = Vault::create(root.path().join("writer"), PASSWORD)?;
    writer_core.add_store(store.clone())?;
    // Exercise credential replacement after publishing a small tail within
    // this fixture's deadline; normal producer tails may remain open for 30 s.
    let mut write_options = writer_core.write_options()?;
    write_options.remote_packs.pack_flush_max_age_ms = 100;
    // The write is sealed at once, and its index remainder goes to S3 after
    // 100 ms of quiet, so metadata arrives well within the deadline.
    write_options.publisher.publish_window_ms = 0;
    write_options.remote_packs.index_stub_quiet_ms = 100;
    write_options.remote_packs.index_stub_max_wait_ms = 100;
    writer_core.set_write_options(write_options)?;
    let pending = PendingDevice::new("provider-only-partial-replica")?;
    let bundle = writer_core.enroll_device(&pending.request()?)?;
    let reader_core = pending.complete(
        root.path().join("reader"),
        PASSWORD,
        &bundle,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?;
    reader_core.add_store(store.clone())?;
    reader_core.set_role(Role::Partial)?;
    let writer_provider = Arc::new(CountingProvider::valid());
    let reader_provider = Arc::new(CountingProvider::valid());
    let writer = SyncedVault::new_with_credential_provider(
        writer_core,
        writer_provider.clone(),
        cipherfs::core::LogicalArtifactLimits::default(),
    );
    let reader = SyncedVault::new_with_credential_provider(
        reader_core,
        reader_provider.clone(),
        cipherfs::core::LogicalArtifactLimits::default(),
    );
    let reader_context = reader.credential_context()?;
    let writer_targets = writer.configured_background_stores().await?;
    let reader_targets = reader.configured_background_stores().await?;
    assert!(
        writer_targets.len() == 1 && reader_targets.len() == 1,
        "configured S3 targets missing"
    );
    let held_store = reader_targets[0].store.clone();
    let held_source = {
        let core = reader.core()?;
        Arc::new(StoreContentSource::new(
            held_store.clone(),
            Arc::new(core.pack_locator_index()?),
            "held-owner-fixture-source".into(),
        ))
    };
    writer.enable_sync(options(writer_targets)).await?;
    reader.enable_sync(options(reader_targets)).await?;
    let body = (0..160_000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    writer
        .put("remote", &body, cipherfs::core::ContentType::Detect)
        .await?;
    // A replica can receive the index before the store confirms its pack.
    let version = writer.core()?.head("remote")?.version;
    writer
        .wait_for_durability(version, DurabilityRequirement::Store, 10_000)
        .await?;
    let indexed = timeout(WAIT, async {
        loop {
            if reader
                .list("remote")
                .await?
                .iter()
                .any(|entry| entry.path == "remote")
            {
                return Ok::<_, SyncedVaultError>(());
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    if indexed.is_err() {
        return Err(format!(
            "waiting for remote metadata; writer: {:?}; reader: {:?}",
            writer.store_status().await?,
            reader.store_status().await?
        )
        .into());
    }
    indexed??;
    let located = timeout(WAIT, async {
        loop {
            let located = {
                let core = reader.core()?;
                assert_eq!(
                    core.cached_content_bytes()?,
                    0,
                    "partial replica must start uncached"
                );
                let unit = core
                    .content_units("remote")?
                    .into_iter()
                    .next()
                    .ok_or(cipherfs::core::Error::ContentUnavailable)?;
                core.pack_locator_index()?
                    .locate(&unit)?
                    .into_iter()
                    .next()
                    .map(|location| (unit, location.pack))
            };
            if let Some(located) = located {
                return Ok::<_, SyncedVaultError>(located);
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    if located.is_err() {
        return Err(format!(
            "waiting for pack locator; writer: {:?}; reader: {:?}",
            writer.store_status().await?,
            reader.store_status().await?
        )
        .into());
    }
    let (unit, pack) = located??;
    let received = reader
        .get("remote")
        .await
        .map_err(|error| format!("initial uncached S3 read: {error}"))?;
    assert!(received == body, "actual remote plaintext differs");
    assert!(
        reader.core()?.cached_content_bytes()? > 0,
        "uncached read did not fetch authenticated content"
    );
    assert!(
        writer_provider.calls.load(Ordering::SeqCst) > 0
            && reader_provider.calls.load(Ordering::SeqCst) > 0,
        "custom providers did not reach actual S3 requests"
    );
    let prior = wait_success(&reader, 0).await?;
    let wrong = Arc::new(CountingProvider {
        calls: AtomicUsize::new(0),
        wrong_secret: true,
    });
    reader.set_credential_provider(wrong.clone())?;
    wait_error(&reader, BackgroundSyncErrorKind::Authentication).await?;
    assert!(
        wrong.calls.load(Ordering::SeqCst) > 0,
        "replacement provider was bypassed"
    );
    reader.set_s3_credentials(store.id, credentials()?).await?;
    wait_success(&reader, prior).await?;
    assert!(
        reader.clear_s3_credentials(store.id).await?,
        "reinject overlay missing"
    );
    wait_error(&reader, BackgroundSyncErrorKind::Authentication).await?;
    reader.set_credential_provider(reader_provider.clone())?;
    wait_success(&reader, prior + 1).await?;
    reader.close().await?;
    assert!(
        reader_context.is_closed() && held_source.is_closed(),
        "held source retained live owner credentials"
    );
    let calls = reader_provider.calls.load(Ordering::SeqCst);
    assert!(
        held_source.fetch_ciphertext(&unit).is_err(),
        "closed locator/source allowed a new fetch"
    );
    assert!(
        matches!(
            held_store.get(&pack),
            Err(ObjectStoreError::Credential(CredentialError::Cancelled))
        ),
        "held configured S3 store must reject fresh signing after close"
    );
    assert_eq!(
        reader_provider.calls.load(Ordering::SeqCst),
        calls,
        "closed source invoked application provider"
    );
    let reopened = single_reopen(&root.path().join("reader"))?;
    assert!(
        reopened
            .read_file("remote")
            .map_err(|error| format!("cached read after reopen: {error}"))?
            == body,
        "remote authenticated content did not survive reopen"
    );
    drop(reopened);
    writer.close().await?;
    let reopened = single_reopen(&root.path().join("writer"))?;
    drop(reopened);
    Ok(())
}

struct GatedProvider {
    entered: watch::Sender<bool>,
    released: Mutex<bool>,
    gate: Condvar,
}
impl GatedProvider {
    fn release(&self) {
        let mut released = match self.released.lock() {
            Ok(value) => value,
            Err(error) => error.into_inner(),
        };
        *released = true;
        self.gate.notify_all();
    }
}
impl CredentialProvider for GatedProvider {
    fn s3_credentials(&self, _: &CredentialRequest) -> CredentialResult<S3Credentials> {
        self.entered.send_replace(true);
        let released = self
            .released
            .lock()
            .map_err(|_| CredentialError::Unavailable)?;
        let (released, _) = self
            .gate
            .wait_timeout_while(released, WAIT, |released| !*released)
            .map_err(|_| CredentialError::Unavailable)?;
        if !*released {
            return Err(CredentialError::Unavailable);
        }
        credentials()
    }
}
struct ReleaseOnExit(Arc<GatedProvider>);
impl Drop for ReleaseOnExit {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct ObservedStore {
    inner: Arc<dyn ObjectStore>,
    cancelled: watch::Sender<bool>,
}
impl ObservedStore {
    fn record<T>(&self, result: ObjectStoreResult<T>) -> ObjectStoreResult<T> {
        if matches!(
            &result,
            Err(ObjectStoreError::Credential(CredentialError::Cancelled))
        ) {
            self.cancelled.send_replace(true);
        }
        result
    }
}
impl ObjectStore for ObservedStore {
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn content_available(&self) -> bool {
        self.inner.content_available()
    }
    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
    fn cancel_pending(&self) {
        self.inner.cancel_pending();
    }
    fn scoped_transport(&self) -> Option<Arc<dyn ObjectStore>> {
        self.inner.scoped_transport().map(|inner| {
            Arc::new(Self {
                inner,
                cancelled: self.cancelled.clone(),
            }) as Arc<dyn ObjectStore>
        })
    }
    fn put(&self, name: &ObjectName, input: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.record(self.inner.put(name, input))
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.record(self.inner.get(name))
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        self.record(self.inner.get_to_writer(name, output))
    }
    fn get_range(
        &self,
        name: &ObjectName,
        offset_bytes: u64,
        length_bytes: u64,
    ) -> ObjectStoreResult<Fetch> {
        self.record(self.inner.get_range(name, offset_bytes, length_bytes))
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.record(self.inner.list(prefix, after, limit))
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.record(self.inner.delete(name))
    }
}

async fn changed_true(receiver: &mut watch::Receiver<bool>) -> TestResult {
    timeout(WAIT, async {
        while !*receiver.borrow_and_update() {
            receiver.changed().await?;
        }
        Ok::<_, watch::error::RecvError>(())
    })
    .await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enabled_configured_s3_blocked_provider_close_and_last_clone_drop_drain_before_reopen()
-> TestResult {
    for last_drop in [false, true] {
        let root = tempfile::tempdir()?;
        let path = root.path().join("vault");
        let store = configured_store()?;
        let core = Vault::create(&path, PASSWORD)?;
        core.add_store(store.clone())?;
        core.write_file("local", b"durable synthetic content")?;
        let locator = Arc::new(core.pack_locator_index()?);
        let owner = SyncedVault::new_with_credential_provider(
            core,
            Arc::new(CountingProvider::valid()),
            cipherfs::core::LogicalArtifactLimits::default(),
        );
        let context = owner.credential_context()?;
        let mut targets = owner.configured_background_stores().await?;
        let original = targets
            .first()
            .ok_or("configured target missing")?
            .store
            .clone();
        let held_source =
            StoreContentSource::new(original.clone(), locator, "held-drain-source".into());
        let (cancelled, mut observed_cancelled) = watch::channel(false);
        targets[0].store = Arc::new(ObservedStore {
            inner: original,
            cancelled,
        });
        owner.enable_sync(options(targets)).await?;
        wait_success(&owner, 0).await?;
        let (entered, mut observed_entered) = watch::channel(false);
        let provider = Arc::new(GatedProvider {
            entered,
            released: Mutex::new(false),
            gate: Condvar::new(),
        });
        let _release = ReleaseOnExit(provider.clone());
        owner.set_credential_provider(provider.clone())?;
        changed_true(&mut observed_entered).await?;
        if last_drop {
            let last = owner.clone();
            drop(owner);
            assert!(
                !context.is_closed(),
                "one wrapper drop prematurely revoked its live clone"
            );
            drop(last);
            assert!(
                context.is_closed(),
                "last public clone did not promptly revoke credentials"
            );
            assert!(
                matches!(
                    Vault::open(&path, PASSWORD),
                    Err(cipherfs::core::Error::Owned(_) | cipherfs::core::Error::Locked(_))
                ),
                "Core owner was released while its authenticated worker remained admitted"
            );
            provider.release();
            changed_true(&mut observed_cancelled).await?;
            let reopened = timeout(WAIT, async {
                loop {
                    match Vault::open(&path, PASSWORD) {
                        Ok(vault) => return Ok::<_, cipherfs::core::Error>(vault),
                        Err(cipherfs::core::Error::Owned(_) | cipherfs::core::Error::Locked(_)) => {
                            sleep(Duration::from_millis(20)).await
                        }
                        Err(error) => return Err(error),
                    }
                }
            })
            .await??;
            assert!(
                matches!(
                    Vault::open(&path, PASSWORD),
                    Err(cipherfs::core::Error::Owned(_) | cipherfs::core::Error::Locked(_))
                ),
                "replacement Core owner must remain exclusive"
            );
            assert!(
                reopened.read_file("local")? == b"durable synthetic content",
                "last-drop drain lost local data"
            );
            drop(reopened);
        } else {
            let mut closing = Box::pin(owner.close());
            let first_poll =
                std::future::poll_fn(|cx| Poll::Ready(closing.as_mut().poll(cx))).await;
            assert!(
                matches!(first_poll, Poll::Pending),
                "close acknowledged before provider worker drained"
            );
            assert!(
                context.is_closed(),
                "close did not revoke before awaiting worker drain"
            );
            assert!(
                matches!(
                    Vault::open(&path, PASSWORD),
                    Err(cipherfs::core::Error::Owned(_) | cipherfs::core::Error::Locked(_))
                ),
                "admitted provider worker lost the Core lease before drain"
            );
            provider.release();
            timeout(WAIT, closing).await??;
            changed_true(&mut observed_cancelled).await?;
            assert!(
                matches!(
                    owner
                        .put(
                            "after-close",
                            b"rejected",
                            cipherfs::core::ContentType::Detect
                        )
                        .await,
                    Err(SyncedVaultError::Closed)
                ),
                "closed owner clone resumed business operations"
            );
            let reopened = single_reopen(&path)?;
            assert!(
                reopened.read_file("local")? == b"durable synthetic content",
                "close drain lost local data"
            );
            drop(reopened);
        }
        assert!(
            context.is_closed() && held_source.is_closed(),
            "held source revived after old owner cleanup"
        );
        assert!(
            matches!(
                context.resolve(&request_for(&store)),
                Err(CredentialError::Cancelled)
            ),
            "closed owner context admitted a new request"
        );
    }
    Ok(())
}

fn request_for(store: &StoreConfig) -> CredentialRequest {
    CredentialRequest {
        store_id: Some(store.id),
        location: store.location.clone(),
    }
}
