#![cfg(feature = "webdav")]
use cipherfs::core::{StoreId, Vault};
use cipherfs::sync::{
    CredentialContext, CredentialError, CredentialProvider, CredentialRequest, CredentialResult,
    S3Credentials, VaultSyncEngine, WebDavCredentialRequest, WebDavCredentials, WebDavLocation,
};
use std::{
    io::Read,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const USER: &[u8] = b"synthetic-webdav-user";
const PASSWORD: &[u8] = b"synthetic-webdav-password";
fn input() -> CredentialResult<WebDavCredentials> {
    WebDavCredentials::from_secret_bytes(USER, PASSWORD, None)
}
fn location(collection: &str) -> TestResult<WebDavLocation> {
    for name in [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    ] {
        assert!(std::env::var_os(name).is_none());
    }
    let path = std::env::var_os("CIPHERFS_WEBDAV_FIXTURE_READY_PATH")
        .ok_or("real WebDAV fixture missing")?;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(4097)
        .read_to_end(&mut bytes)?;
    assert!(bytes.len() <= 4096);
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Ready {
        endpoint_url: String,
    }
    let ready: Ready = serde_json::from_slice(&bytes)?;
    Ok(WebDavLocation::new(format!(
        "{}{collection}/",
        ready.endpoint_url
    ))?)
}
struct Provider {
    location: WebDavLocation,
    calls: AtomicUsize,
    ids: Mutex<Vec<Option<StoreId>>>,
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
        self.ids
            .lock()
            .map_err(|_| CredentialError::Unavailable)?
            .push(request.store_id);
        if request.location != self.location {
            return Err(CredentialError::Invalid);
        }
        input()
    }
}
#[test]
fn configured_registration_recovery_and_content_use_the_same_owner_binding() -> TestResult {
    let location = location("closure-recovery")?;
    let provider = Arc::new(Provider {
        location: location.clone(),
        calls: AtomicUsize::new(0),
        ids: Mutex::new(Vec::new()),
    });
    let owner = CredentialContext::new(provider.clone());
    let root = tempfile::tempdir()?;
    let (writer, recovery) =
        Vault::create_with_recovery_key(root.path().join("writer"), "synthetic-password")?;
    let payload = (0..100 * 1024)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    writer.write_file("proof", &payload)?;
    let id = cipherfs::sync::add_webdav_store_with_credentials(
        &writer,
        owner.clone(),
        location.endpoint_url().into(),
        input()?,
    )?;
    assert_eq!(
        provider.calls.load(Ordering::SeqCst),
        0,
        "explicit bootstrap scope must not fall back"
    );
    assert_eq!(writer.stores()?[0].id, id);
    owner.clear_webdav_credentials(id)?;
    let (targets, failures) =
        cipherfs::sync::configured_stores_with_credential_context(&writer, owner.clone())?;
    assert!(failures.is_empty());
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].name, "webdav");
    let report = VaultSyncEngine::new(&writer, targets[0].store.as_ref())
        .with_publication_barrier(true)
        .synchronize()?;
    assert!(report.uploaded_segments > 0);
    let init_info = writer.init_info()?;
    let joined = cipherfs::sync::join_with_recovery_key_with_credential_context(
        root.path().join("joined"),
        "synthetic-password",
        "recovered",
        &init_info,
        &recovery,
        owner.clone(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )?;
    assert_eq!(joined.read_file("proof")?, payload);
    assert!(cipherfs::sync::register_configured_stores_with_context(&joined, owner.clone())? > 0);
    assert!(provider.calls.load(Ordering::SeqCst) > 0);
    assert!(
        provider
            .ids
            .lock()
            .map_err(|_| "provider bookkeeping failed")?
            .iter()
            .all(|request_id| *request_id == Some(id))
    );
    owner.close();
    assert!(targets[0].store.is_closed());
    assert!(matches!(
        owner.resolve_webdav(&WebDavCredentialRequest::new(Some(id), location)),
        Err(CredentialError::Cancelled)
    ));
    joined.close()?;
    writer.close()?;
    Ok(())
}
#[test]
fn explicit_scope_binding_expiry_and_shared_close_never_fall_back() -> TestResult {
    let location = WebDavLocation::new("https://dav.example.invalid/collection/")?;
    let provider = Arc::new(Provider {
        location: location.clone(),
        calls: AtomicUsize::new(0),
        ids: Mutex::new(Vec::new()),
    });
    let owner = CredentialContext::new(provider.clone());
    let scope = owner.with_static_webdav_credentials_override(
        WebDavCredentialRequest::new(None, location.clone()),
        input()?,
    )?;
    let _guard = scope.resolve_webdav(&WebDavCredentialRequest::new(
        Some(StoreId([1; 16])),
        location.clone(),
    ))?;
    let wrong = WebDavLocation::new("https://dav.example.invalid/other/")?;
    assert!(matches!(
        scope.resolve_webdav(&WebDavCredentialRequest::new(None, wrong)),
        Err(CredentialError::Invalid)
    ));
    assert!(matches!(
        WebDavCredentials::from_secret_bytes(USER, PASSWORD, Some(0)),
        Err(CredentialError::Expired)
    ));
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    assert!(
        owner
            .resolve_webdav(&WebDavCredentialRequest::new(None, location.clone()))
            .is_ok()
    );
    scope.close();
    assert!(owner.is_closed());
    assert!(matches!(
        owner.resolve_webdav(&WebDavCredentialRequest::new(None, location)),
        Err(CredentialError::Cancelled)
    ));
    Ok(())
}

// This task-owned transparent relay forwards the actual request to Apache and
// waits only after the real service has returned its authenticated HTTP status.
// It creates no DAV response, object or authentication verdict of its own.
struct BootstrapRelay {
    owner: CredentialContext,
    release: Arc<(Mutex<bool>, std::sync::Condvar)>,
    relay: Option<std::thread::JoinHandle<()>>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Drop for BootstrapRelay {
    fn drop(&mut self) {
        self.owner.close();
        {
            let (lock, wake) = &*self.release;
            let mut released = lock.lock().unwrap_or_else(|p| p.into_inner());
            *released = true;
            wake.notify_all();
        }
        if let Some(relay) = self.relay.take() {
            let _ = relay.join();
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
fn bounded_headers(stream: &mut std::net::TcpStream) -> TestResult<zeroize::Zeroizing<Vec<u8>>> {
    let mut headers = zeroize::Zeroizing::new(Vec::new());
    while !headers.ends_with(b"\r\n\r\n") {
        if headers.len() >= 65536 {
            return Err("relay header bound exceeded".into());
        }
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte)?;
        headers.push(byte[0]);
    }
    Ok(headers)
}
#[test]
fn actual_authenticated_bootstrap_http_is_cancelled_by_its_owner_before_config_commit() -> TestResult
{
    use std::io::Write;
    let actual = location("closure-cancel")?;
    let remote = reqwest::Url::parse(actual.endpoint_url())?;
    let remote_address =
        std::net::SocketAddr::from(([127, 0, 0, 1], remote.port().ok_or("fixture port absent")?));
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let public_proxy_url = format!(
        "http://127.0.0.1:{}{}",
        listener.local_addr()?.port(),
        remote.path()
    );
    let proxy_location = WebDavLocation::new(public_proxy_url.clone())?;
    let provider = Arc::new(Provider {
        location: proxy_location,
        calls: AtomicUsize::new(0),
        ids: Mutex::new(Vec::new()),
    });
    let owner = CredentialContext::new(provider.clone());
    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let release_worker = release.clone();
    let (entered, arrived) = std::sync::mpsc::channel::<TestResult<()>>();
    let relay = std::thread::spawn(move || {
        let operation = (|| -> TestResult<()> {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            let (mut client, _) = loop {
                match listener.accept() {
                    Ok(pair) => break pair,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            return Err("relay accept deadline expired".into());
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(error) => return Err(error.into()),
                }
            };
            client.set_nonblocking(false)?;
            client.set_read_timeout(Some(std::time::Duration::from_secs(20)))?;
            client.set_write_timeout(Some(std::time::Duration::from_secs(20)))?;
            let mut server = std::net::TcpStream::connect_timeout(
                &remote_address,
                std::time::Duration::from_secs(5),
            )?;
            server.set_read_timeout(Some(std::time::Duration::from_secs(20)))?;
            server.set_write_timeout(Some(std::time::Duration::from_secs(20)))?;
            let headers = bounded_headers(&mut client)?;
            let text = std::str::from_utf8(&headers)?;
            let content_length = text
                .lines()
                .find_map(|line| {
                    line.split_once(':')
                        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            if content_length > 65536 {
                return Err("relay request body bound exceeded".into());
            }
            server.write_all(&headers)?;
            let mut body = zeroize::Zeroizing::new(vec![0u8; content_length]);
            client.read_exact(&mut body)?;
            server.write_all(&body)?;
            let response = bounded_headers(&mut server)?;
            let status = std::str::from_utf8(&response)?
                .split_whitespace()
                .nth(1)
                .ok_or("actual service status absent")?
                .parse::<u16>()?;
            if matches!(status, 401 | 403) || !(200..500).contains(&status) {
                return Err("actual Apache authentication failed".into());
            }
            entered
                .send(Ok(()))
                .map_err(|_| "relay observer disappeared")?;
            let (lock, wake) = &*release_worker;
            let guard = lock.lock().map_err(|_| "relay release poisoned")?;
            let (released, _) = wake
                .wait_timeout_while(guard, std::time::Duration::from_secs(20), |released| {
                    !*released
                })
                .map_err(|_| "relay release poisoned")?;
            if !*released {
                return Err("relay release deadline expired".into());
            }
            // Closing the real sockets discards the held response after owner cut.
            drop(response);
            drop(server);
            drop(client);
            Ok(())
        })();
        if operation.is_err() {
            let _ = entered.send(operation);
        }
    });
    let mut cleanup = BootstrapRelay {
        owner: owner.clone(),
        release,
        relay: Some(relay),
        worker: None,
    };
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "synthetic-password")?;
    let registration = cipherfs::sync::prepare_webdav_store_registration(
        &vault,
        owner.clone(),
        public_proxy_url,
        input()?,
    )?;
    let held = registration.transport();
    let worker_vault = vault.clone();
    let (finished, result) = std::sync::mpsc::channel();
    cleanup.worker = Some(std::thread::spawn(move || {
        let _ = finished.send(registration.commit(&worker_vault));
    }));
    arrived.recv_timeout(std::time::Duration::from_secs(20))??;
    assert_eq!(
        provider.calls.load(Ordering::SeqCst),
        0,
        "bootstrap must keep its explicit same-owner scope"
    );
    owner.close();
    assert!(held.is_closed());
    let outcome = result.recv_timeout(std::time::Duration::from_secs(3))?;
    assert!(
        matches!(
            outcome,
            Err(cipherfs::sync::SyncEngineError::Transport(
                cipherfs::sync::ObjectStoreError::Credential(CredentialError::Cancelled)
            ))
        ),
        "owner revoke must cancel admitted HTTP, not wait for the request timeout"
    );
    assert!(
        vault.stores()?.is_empty(),
        "cancelled bootstrap must not commit public store metadata"
    );
    drop(cleanup);
    vault.close()?;
    Ok(())
}
