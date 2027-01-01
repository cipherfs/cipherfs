#![cfg(feature = "webdav")]
//! Requires the owned real Apache DAV fixture; missing readiness is an error.
#[path = "support/configured_store.rs"]
mod configured_store;
use cipherfs::core::{StoreId, Vault};
use cipherfs::sync::{
    CredentialContext, CredentialError, CredentialProvider, CredentialRequest, CredentialResult,
    Fetch, ObjectName, ObjectStore, PutResult, S3Credentials, VaultSyncEngine,
    WebDavCredentialRequest, WebDavCredentials, WebDavLocation, WebDavObjectStore,
    WebDavTransportLimits,
};
use configured_store::configure_test_store;
use serde::Deserialize;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const USERNAME_SECRET: &[u8] = b"synthetic-webdav-user";
const PASSWORD_SECRET: &[u8] = b"synthetic-webdav-password";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    endpoint_url: String,
}
struct Provider {
    location: WebDavLocation,
    calls: AtomicUsize,
}
impl CredentialProvider for Provider {
    fn s3_credentials(&self, _: &CredentialRequest) -> CredentialResult<S3Credentials> {
        Err(CredentialError::Missing)
    }
    fn webdav_credentials(
        &self,
        request: &WebDavCredentialRequest,
    ) -> CredentialResult<WebDavCredentials> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if request.location != self.location {
            return Err(CredentialError::Invalid);
        }
        WebDavCredentials::from_secret_bytes(USERNAME_SECRET, PASSWORD_SECRET, None)
    }
}
fn store(
    path: &str,
) -> TestResult<(
    WebDavObjectStore,
    CredentialContext,
    Arc<Provider>,
    WebDavLocation,
)> {
    let ready_path = std::env::var_os("CIPHERFS_WEBDAV_FIXTURE_READY_PATH")
        .ok_or("real WebDAV fixture readiness is required")?;
    let bytes = std::fs::read(ready_path)?;
    if bytes.len() > 4096 {
        return Err("fixture readiness exceeds bound".into());
    }
    let ready: Ready = serde_json::from_slice(&bytes)?;
    let location = WebDavLocation::new(format!("{}{path}/", ready.endpoint_url))?;
    // Each random boundary scope is owned by this fixture. Apache MKCOL is
    // deliberately nonrecursive: establish the configured endpoint parent
    // before exercising the production namespace creation beneath it.
    let runtime = tokio::runtime::Runtime::new()?;
    let request = reqwest::Client::builder()
        .tls_backend_preconfigured(cipherfs::sync::tls::client_config(None)?)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(std::time::Duration::from_secs(1))
        .timeout(std::time::Duration::from_secs(30))
        .build()?
        .request(
            reqwest::Method::from_bytes(b"MKCOL")?,
            location.endpoint_url(),
        )
        .basic_auth(
            std::str::from_utf8(USERNAME_SECRET)?,
            Some(std::str::from_utf8(PASSWORD_SECRET)?),
        );
    let parent = runtime.block_on(async { request.send().await })?;
    if !matches!(parent.status().as_u16(), 201 | 405) {
        return Err("owned fixture endpoint collection was not prepared".into());
    }
    let provider = Arc::new(Provider {
        location: location.clone(),
        calls: AtomicUsize::new(0),
    });
    let context = CredentialContext::new(provider.clone());
    let store = WebDavObjectStore::new_with_credential_context(
        location.clone(),
        Some(StoreId([7; 16])),
        context.clone(),
        WebDavTransportLimits::default(),
    )?;
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    Ok((store, context, provider, location))
}

#[test]
fn real_dav_reclaimer_credentials_are_separate_from_the_writer() -> TestResult {
    use cipherfs::sync::credential_sources::{
        ReferencedCredentialProvider, SecretSource, SecretSourceError, SecretSourceRegistry,
    };
    struct FixtureSecrets;
    impl SecretSource for FixtureSecrets {
        fn read_secret(
            &self,
            name: &str,
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, SecretSourceError> {
            if name != "reclaimer" {
                return Err(SecretSourceError::Missing);
            }
            Ok(zeroize::Zeroizing::new(
                br#"{"username_secret":"synthetic-webdav-reclaimer","password_secret":"synthetic-reclaimer-password"}"#.to_vec(),
            ))
        }
    }
    let (_, _, _, location) = store("reclaim-contract")?;
    let store_id = Some(StoreId([7; 16]));
    let mut sources = SecretSourceRegistry::default();
    sources.insert("fixture".into(), Arc::new(FixtureSecrets))?;
    let context = CredentialContext::new(Arc::new(ReferencedCredentialProvider::new(Arc::new(
        sources,
    ))))
    .with_static_webdav_credentials_override(
        WebDavCredentialRequest::new(store_id, location.clone()),
        WebDavCredentials::from_secret_bytes(USERNAME_SECRET, PASSWORD_SECRET, None)?,
    )?;
    let writer = WebDavObjectStore::new_with_credential_context(
        location,
        store_id,
        context,
        WebDavTransportLimits::default(),
    )?;
    let payload = b"owned fixture pack";
    let name = ObjectName::pack(cipherfs::core::index::DeviceId([9; 32]), 1, payload)?;
    assert_eq!(
        writer.put(&name, &mut payload.as_slice())?,
        PutResult::Created
    );
    assert!(writer.delete(&name).is_err());
    let reference = |name: &str| cipherfs::core::storage::CredentialReference {
        source: "fixture".into(),
        name: name.into(),
    };
    let missing = writer.reclaimer_transport(&reference("missing"))?;
    assert!(missing.delete(&name).is_err());
    assert!(matches!(writer.get(&name)?, Fetch::Found(_)));
    let reclaimer = writer.reclaimer_transport(&reference("reclaimer"))?;
    reclaimer.delete(&name)?;
    reclaimer.delete(&name)?;
    assert_eq!(writer.get(&name)?, Fetch::NotArrived);
    Ok(())
}

#[test]
fn real_dav_immutable_create_ranges_streaming_and_lexicographic_pages() -> TestResult {
    let (store, context, provider, _) = store("store-contract")?;
    let mut names = Vec::new();
    for index in 0..15u8 {
        let payload = vec![index; 1024 + index as usize];
        let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, &payload)?;
        assert_eq!(
            store.put(&name, &mut payload.as_slice())?,
            PutResult::Created
        );
        assert_eq!(
            store.put(&name, &mut payload.as_slice())?,
            PutResult::AlreadyPresent
        );
        assert!(store.supports_range());
        assert_eq!(store.get(&name)?, Fetch::Found(payload.clone()));
        assert_eq!(
            store.get_range(&name, 17, 31)?,
            Fetch::Found(payload[17..48].to_vec())
        );
        assert_eq!(
            store.get_range(&name, payload.len() as u64, 0)?,
            Fetch::Found(Vec::new())
        );
        assert_eq!(store.get_range(&name, u64::MAX, 1)?, Fetch::NotArrived);
        let mut streamed = Vec::new();
        assert!(store.get_to_writer(&name, &mut streamed)?);
        assert_eq!(streamed, payload);
        names.push(name.to_string());
    }
    names.sort();
    let mut found = Vec::new();
    let mut after = None;
    loop {
        let page = store.list("p/", after.as_deref(), 3)?;
        assert!(page.entries.len() <= 3);
        if let Some(previous) = &after {
            assert!(page.entries.iter().all(|entry| &entry.name > previous));
        }
        found.extend(page.entries.into_iter().map(|entry| entry.name));
        after = page.next_after;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(found, names);
    let calls_before_limit = provider.calls.load(Ordering::SeqCst);
    let mut excess = ExcessInput {
        remaining_bytes: 32 * 1024 * 1024 + 1,
    };
    assert!(matches!(
        store.put(
            &ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, b"x")?,
            &mut excess
        ),
        Err(cipherfs::sync::ObjectStoreError::ObjectTooLarge { .. })
    ));
    assert_eq!(provider.calls.load(Ordering::SeqCst), calls_before_limit);
    // Real DAV service mutation simulates a byzantine store. Our adapter must
    // treat the now-mismatched object as NotArrived, never trusted data.
    let original = vec![0u8; 1024];
    let corrupted_name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, &original)?;
    let logical = corrupted_name.to_string();
    // The object's path below the collection is its canonical name.
    let physical_url = format!("{}{logical}", provider.location.endpoint_url());
    let runtime = tokio::runtime::Runtime::new()?;
    let changed = runtime.block_on(async {
        let response = reqwest::Client::builder()
            .tls_backend_preconfigured(cipherfs::sync::tls::client_config(None)?)
            .build()?
            .put(physical_url)
            .basic_auth(
                std::str::from_utf8(USERNAME_SECRET)?,
                Some(std::str::from_utf8(PASSWORD_SECRET)?),
            )
            .body(vec![0x55; 1024])
            .send()
            .await?;
        Ok::<_, Box<dyn std::error::Error>>(response)
    })?;
    assert_eq!(changed.status().as_u16(), 204);
    assert_eq!(store.get(&corrupted_name)?, Fetch::NotArrived);
    assert!(!store.get_to_writer(&corrupted_name, &mut Vec::new())?);
    let marker = ObjectName::Store(StoreId([2; 16]));
    assert_eq!(
        store.put(&marker, &mut b"original marker".as_slice())?,
        PutResult::Created
    );
    assert!(matches!(
        store.put(&marker, &mut b"different marker".as_slice()),
        Err(cipherfs::sync::ObjectStoreError::Integrity)
    ));
    assert_eq!(
        store.get(&marker)?,
        Fetch::Found(b"original marker".to_vec())
    );
    let first = store.scoped_transport().ok_or("scoped transport missing")?;
    let second = store.scoped_transport().ok_or("scoped transport missing")?;
    let calls = provider.calls.load(Ordering::SeqCst);
    first.cancel_pending();
    assert!(first.get(&marker).is_err());
    assert_eq!(provider.calls.load(Ordering::SeqCst), calls);
    assert!(!context.is_closed());
    assert_eq!(
        second.get(&marker)?,
        Fetch::Found(b"original marker".to_vec())
    );
    assert!(provider.calls.load(Ordering::SeqCst) > calls);
    store.delete(&marker)?;
    store.delete(&marker)?;
    context.close();
    assert!(first.is_closed() && second.is_closed());
    assert!(matches!(
        second.get(&marker),
        Err(cipherfs::sync::ObjectStoreError::Credential(
            CredentialError::Cancelled
        ))
    ));
    Ok(())
}

struct ExcessInput {
    remaining_bytes: usize,
}
impl std::io::Read for ExcessInput {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let count = output.len().min(self.remaining_bytes);
        output[..count].fill(0x5a);
        self.remaining_bytes -= count;
        Ok(count)
    }
}

#[test]
fn actual_signed_core_replica_sync_and_provider_memory_expiry_authentication_errors() -> TestResult
{
    let (store, context, provider, location) = store("sync-contract")?;
    let root = tempfile::tempdir()?;
    let writer = Vault::create(root.path().join("writer"), "pw")?;
    // Pin the store identity the credentials are keyed by: an empty store
    // first receives its descriptor, then the marker.
    assert_eq!(
        store.create_descriptor(
            &cipherfs::core::format::StoreDescriptor::new(writer.vault_id()?, Default::default())
                .to_bytes()
        )?,
        PutResult::Created
    );
    store.put(&ObjectName::Store(StoreId([7; 16])), &mut b"".as_slice())?;
    let pending = cipherfs::core::vault::PendingDevice::new("reader")?;
    let enrollment = writer.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        root.path().join("reader"),
        "pw",
        &enrollment,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?;
    configure_test_store(&writer, &store, false)?;
    writer.write_file("authenticated-file", &vec![0x37; 100 * 1024])?;
    // Publish both pending records and the small immutable index container.
    let report = VaultSyncEngine::new(&writer, &store)
        .with_publication_barrier(true)
        .synchronize()?;
    assert!(report.uploaded_segments > 0);
    let receiving = WebDavObjectStore::new_with_credential_context(
        location.clone(),
        None,
        context.clone(),
        WebDavTransportLimits::default(),
    )?;
    VaultSyncEngine::new(&reader, &receiving).synchronize()?;
    cipherfs::sync::register_store_content_source(&reader, Arc::new(receiving))?;
    assert_eq!(
        reader.read_file("authenticated-file")?,
        vec![0x37; 100 * 1024]
    );
    let before = provider.calls.load(Ordering::SeqCst);
    assert!(matches!(
        WebDavCredentials::from_secret_bytes(USERNAME_SECRET, PASSWORD_SECRET, Some(0)),
        Err(CredentialError::Expired)
    ));
    assert_eq!(provider.calls.load(Ordering::SeqCst), before);
    context.set_webdav_credentials(
        StoreId([7; 16]),
        location.clone(),
        WebDavCredentials::from_secret_bytes(USERNAME_SECRET, b"wrong-synthetic-password", None)?,
    )?;
    assert!(matches!(
        store.list("", None, 3),
        Err(cipherfs::sync::ObjectStoreError::HttpStatus { status_code: 401 })
    ));
    assert_eq!(provider.calls.load(Ordering::SeqCst), before);
    assert!(context.clear_webdav_credentials(StoreId([7; 16]))?);
    assert!(!store.list("", None, 3)?.entries.is_empty());
    assert!(provider.calls.load(Ordering::SeqCst) > before);
    context.set_webdav_credentials(
        StoreId([7; 16]),
        location.clone(),
        WebDavCredentials::from_secret_bytes(USERNAME_SECRET, PASSWORD_SECRET, None)?,
    )?;
    assert_eq!(context.clear_webdav_credentials_all()?, 1);
    assert_eq!(context.clear_webdav_credentials_all()?, 0);
    context.close();
    writer.close()?;
    reader.close()?;
    Ok(())
}

#[test]
fn actual_apache_segment_at_physical_ceiling_fits_lists_and_round_trips() -> TestResult {
    let scope = format!("segment-component-boundary-{}", uuid::Uuid::new_v4());
    let (store, context, _, _) = store(&scope)?;
    let ceiling = cipherfs::core::index::segment::MAX_SEGMENT_BYTES;
    let mut payload = vec![0x39; ceiling];
    // Base32 values have a fixed width, so a segment at the payload ceiling
    // (an eight-digit length) has one name length whatever its digest.
    payload[0] = 0x3a;
    let name = ObjectName::Segment {
        device: cipherfs::core::DeviceId([0xff; 32]),
        seq: u64::MAX,
        hash: *blake3::hash(&payload).as_bytes(),
        len: ceiling as u64,
    };
    let logical = name.to_string();
    assert_eq!(ObjectName::parse_checked(&logical)?, name);
    assert_eq!(logical.len(), 150);
    let components: Vec<&str> = logical.split('/').collect();
    assert_eq!(components.len(), 4);
    assert_eq!(components[2].len(), 13);
    assert_eq!(components[3].len(), 81);
    assert_eq!(
        store.put(&name, &mut payload.as_slice())?,
        PutResult::Created
    );
    assert_eq!(
        store.put(&name, &mut payload.as_slice())?,
        PutResult::AlreadyPresent
    );
    assert_eq!(store.get(&name)?, Fetch::Found(payload.clone()));
    let page = store.list("i/", None, 1)?;
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].name, logical);
    assert_eq!(page.entries[0].size_bytes, u64::try_from(payload.len())?);
    assert_eq!(page.next_after, None);
    store.delete(&name)?;
    assert_eq!(store.get(&name)?, Fetch::NotArrived);
    assert!(store.list("i/", None, 1)?.entries.is_empty());
    context.close();
    Ok(())
}

#[test]
fn actual_apache_listing_ignores_a_casefold_alias_and_keeps_the_object() -> TestResult {
    let scope = format!("component-alias-boundary-{}", uuid::Uuid::new_v4());
    let (store, context, provider, location) = store(&scope)?;
    let payload = b"owned-casefold-probe";
    let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, payload)?;
    assert_eq!(
        store.put(&name, &mut payload.as_slice())?,
        PutResult::Created
    );
    let logical = name.to_string();
    // An upper-case alias of the file next to it; every object path is lower case.
    let (shard, file) = logical.rsplit_once('/').ok_or("pack name has a shard")?;
    let alias = file.to_ascii_uppercase();
    assert_ne!(file, alias);
    let alias_url = format!("{}{shard}/{alias}", location.endpoint_url());
    let runtime = tokio::runtime::Runtime::new()?;
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(cipherfs::sync::tls::client_config(None)?)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()?;
    let request = client
        .put(&alias_url)
        .basic_auth(
            std::str::from_utf8(USERNAME_SECRET)?,
            Some(std::str::from_utf8(PASSWORD_SECRET)?),
        )
        .header("If-None-Match", "*")
        .body(payload.to_vec());
    let created = runtime.block_on(async { request.send().await })?;
    assert_eq!(created.status().as_u16(), 201);
    let listed = store.list("", None, 10);
    // Remove only the exact, owned alias before asserting the observed failure.
    let request = client.delete(&alias_url).basic_auth(
        std::str::from_utf8(USERNAME_SECRET)?,
        Some(std::str::from_utf8(PASSWORD_SECRET)?),
    );
    let deleted = runtime.block_on(async { request.send().await })?;
    assert_eq!(deleted.status().as_u16(), 204);
    let listed: Vec<String> = listed?
        .entries
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert!(listed.contains(&logical), "{listed:?}");
    assert!(!listed.iter().any(|name| name.contains(&alias)));
    assert_eq!(store.get(&name)?, Fetch::Found(payload.to_vec()));
    let page = store.list("p/", None, 1)?;
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].name, logical);
    assert_eq!(page.next_after, None);
    assert!(provider.calls.load(Ordering::SeqCst) > 0);
    store.delete(&name)?;
    context.close();
    Ok(())
}
