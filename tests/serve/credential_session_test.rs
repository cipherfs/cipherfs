//! Owner-bound credentials exercised through real TCP and local HTTP transports.
//! The owning signature-fixture runner supplies a public ready path, never AWS keys.
#![cfg(all(feature = "s3", any(unix, windows)))]

use axum::{extract::State, http::StatusCode};
use cipherfs::core::{
    StoreId, Vault,
    storage::{StoreConfig, StoreLocation},
};
use cipherfs::serve::{AppState, create_router, local_api::LocalClient};
use cipherfs::sync::{
    CredentialError, CredentialProvider, CredentialRequest, CredentialResult, DirectoryObjectStore,
    ObjectStoreLimits, S3Credentials, VaultSyncEngine,
};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::{
    future::Future,
    io::{self, Read},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, watch},
    task::JoinHandle,
    time::timeout,
};
use zeroize::Zeroizing;

type TestResult<T = ()> = anyhow::Result<T>;
const PASSWORD: &str = "synthetic-web-credential-original-password";
const NEW_PASSWORD: &str = "synthetic-web-credential-reset-password";
const ACCESS: &str = "CIPHERFSTESTACCESS0001";
const SECRET: &str = "cipherfs-fixture-only-secret-0001";
const SESSION: &str = "cipherfs-fixture-only-session-0001";
const WAIT: Duration = Duration::from_secs(20);
const METADATA_WAIT: Duration = Duration::from_secs(3);
const MAX_RESPONSE_SIZE_BYTES: usize = 64 * 1024;
const VALID: usize = 0;
const MISSING: usize = 1;
const GATED: usize = 2;
const EXPIRED: usize = 3;

fn synthetic_credentials() -> CredentialResult<S3Credentials> {
    S3Credentials::from_secret_bytes(
        ACCESS.as_bytes(),
        SECRET.as_bytes(),
        Some(SESSION.as_bytes()),
        None,
    )
}

fn fixture_location() -> TestResult<StoreLocation> {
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
        .ok_or_else(|| anyhow::anyhow!("owning signature fixture ready path is required"))?;
    let file = std::fs::File::open(path)?;
    assert!(
        file.metadata()?.len() <= 256,
        "ready file exceeds fixture bound"
    );
    let mut bytes = Vec::new();
    file.take(257).read_to_end(&mut bytes)?;
    assert!(bytes.len() <= 256, "ready document exceeds fixture bound");
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Ready {
        endpoint_url: String,
    }
    let ready: Ready = serde_json::from_slice(&bytes)?;
    let port = ready
        .endpoint_url
        .strip_prefix("http://127.0.0.1:")
        .ok_or_else(|| anyhow::anyhow!("fixture endpoint must be loopback"))?
        .parse::<u16>()?;
    assert_ne!(port, 0);
    Ok(StoreLocation::S3 {
        bucket: "test-bucket".into(),
        region: "us-east-1".into(),
        endpoint: Some(ready.endpoint_url),
        prefix: Some(format!("vault/web-session/{}", StoreId::random())),
    })
}

struct Provider {
    mode: AtomicUsize,
    calls: AtomicUsize,
    requests: Mutex<Vec<Option<StoreId>>>,
    entered: watch::Sender<bool>,
    released: Mutex<bool>,
    gate: Condvar,
}
impl Provider {
    fn new() -> Self {
        Self {
            mode: AtomicUsize::new(VALID),
            calls: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
            entered: watch::channel(false).0,
            released: Mutex::new(false),
            gate: Condvar::new(),
        }
    }
    fn arm(&self) -> watch::Receiver<bool> {
        *self
            .released
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = false;
        self.entered.send_replace(false);
        self.mode.store(GATED, Ordering::SeqCst);
        self.entered.subscribe()
    }
    fn release(&self) {
        *self
            .released
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = true;
        self.gate.notify_all();
    }
}
impl CredentialProvider for Provider {
    fn s3_credentials(&self, request: &CredentialRequest) -> CredentialResult<S3Credentials> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.requests
            .lock()
            .map_err(|_| CredentialError::Unavailable)?
            .push(request.store_id);
        match self.mode.load(Ordering::SeqCst) {
            MISSING => Err(CredentialError::Missing),
            EXPIRED => S3Credentials::from_secret_bytes(
                ACCESS.as_bytes(),
                SECRET.as_bytes(),
                Some(SESSION.as_bytes()),
                Some(0),
            ),
            GATED
                if self
                    .mode
                    .compare_exchange(GATED, VALID, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok() =>
            {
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
                synthetic_credentials()
            }
            _ => synthetic_credentials(),
        }
    }
}

// No Debug on HTTP replies: login/reset responses contain a session credential.
struct Reply {
    status: StatusCode,
    value: Value,
}
fn token(reply: Reply) -> TestResult<Zeroizing<String>> {
    assert_eq!(reply.status, StatusCode::OK);
    Ok(Zeroizing::new(
        reply.value["token_secret"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("authentication did not issue a token"))?
            .to_owned(),
    ))
}

async fn tcp_json(
    address: SocketAddr,
    bearer_secret: Option<&str>,
    method: &str,
    route: &str,
    value: Option<Value>,
) -> TestResult<Reply> {
    timeout(WAIT, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        let mut builder = hyper::Request::builder()
            .method(method)
            .uri(format!("/api/v1{route}"))
            .header("host", "localhost")
            .header("connection", "close")
            .header("content-type", "application/json");
        if let Some(secret) = bearer_secret {
            builder = builder.header("authorization", format!("Bearer {secret}"));
        }
        let bytes = value
            .map(|value| serde_json::to_vec(&value))
            .transpose()?
            .unwrap_or_default();
        let request = builder.body(Full::new(axum::body::Bytes::from(bytes)))?;
        let drive = async {
            connection.await?;
            Ok::<_, anyhow::Error>(())
        };
        let exchange = async {
            let response = sender.send_request(request).await?;
            let status = response.status();
            let mut incoming = response.into_body();
            let mut bytes = Vec::new();
            while let Some(frame) = incoming.frame().await {
                if let Ok(data) = frame?.into_data() {
                    anyhow::ensure!(
                        data.len() <= MAX_RESPONSE_SIZE_BYTES.saturating_sub(bytes.len()),
                        "HTTP response exceeds fixture bound"
                    );
                    bytes.extend_from_slice(&data);
                }
            }
            Ok::<_, anyhow::Error>(Reply {
                status,
                value: serde_json::from_slice(&bytes)?,
            })
        };
        let (_, reply) = tokio::try_join!(drive, exchange)?;
        Ok::<_, anyhow::Error>(reply)
    })
    .await?
}

async fn response_status(stream: &mut TcpStream) -> TestResult<u16> {
    timeout(WAIT, async {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            anyhow::ensure!(bytes.len() < 16 * 1024, "HTTP headers exceed fixture bound");
            let mut byte = [0];
            stream.read_exact(&mut byte).await?;
            bytes.push(byte[0]);
        }
        Ok::<_, anyhow::Error>(
            std::str::from_utf8(&bytes)?
                .split("\r\n")
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .ok_or_else(|| anyhow::anyhow!("missing HTTP status"))?
                .parse()?,
        )
    })
    .await?
}

struct Fixture {
    // All failure paths release a blocked provider before joining request/server work.
    provider: Arc<Provider>,
    jobs: Vec<JoinHandle<()>>,
    unread: Vec<TcpStream>,
    server: Option<JoinHandle<io::Result<()>>>,
    stop_server: Option<oneshot::Sender<()>>,
    state: AppState,
    address: SocketAddr,
    vault_path: PathBuf,
    location: StoreLocation,
    recovery_secret: agent_first_data::secret::SecretString,
    wrong_recovery_secret: agent_first_data::secret::SecretString,
    root: Option<tempfile::TempDir>,
}
impl Fixture {
    async fn new() -> TestResult<Self> {
        let location = fixture_location()?;
        let root = tempfile::tempdir()?;
        let vault_path = root.path().join("vault");
        let (vault, recovery) = Vault::create_with_recovery_key(&vault_path, PASSWORD)?;
        vault.write_file("proof", b"authenticated-provider-only-web-content")?;
        let path = root.path().join("background-objects");
        std::fs::create_dir(&path)?;
        let store = DirectoryObjectStore::open(&path, ObjectStoreLimits::default())?;
        let id = VaultSyncEngine::new(&vault, &store).store_id()?;
        vault.add_store(StoreConfig::new(
            id,
            StoreLocation::Directory {
                cloud_folder: false,
                path,
            },
        ))?;
        let recovery_secret = recovery.to_text();
        vault.close()?;
        let (other, wrong_recovery) =
            Vault::create_with_recovery_key(root.path().join("other"), PASSWORD)?;
        let wrong_recovery_secret = wrong_recovery.to_text();
        other.close()?;
        let provider = Arc::new(Provider::new());
        let state = AppState::new_with_provider(vault_path.clone(), provider.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop_server, stopped) = oneshot::channel();
        let router = create_router(state.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
        });
        Ok(Self {
            provider,
            jobs: Vec::new(),
            unread: Vec::new(),
            server: Some(server),
            stop_server: Some(stop_server),
            state,
            address,
            vault_path,
            location,
            recovery_secret,
            wrong_recovery_secret,
            root: Some(root),
        })
    }
    async fn wait_background(&self) -> TestResult {
        // Login's detached resume must capture its Directory-only target set
        // before these tests add the foreground S3 store.
        timeout(WAIT, async {
            loop {
                if let Some(background) = self.state.sync_state.lock().await.background.as_ref() {
                    assert_eq!(background.store_status().len(), 1);
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await?;
        Ok(())
    }
    async fn login(&self, password_secret: &str) -> TestResult<Reply> {
        tcp_json(
            self.address,
            None,
            "POST",
            "/auth/login",
            Some(json!({"password_secret":password_secret})),
        )
        .await
    }
    fn client(&self) -> TestResult<LocalClient> {
        LocalClient::discover(&self.vault_path)?
            .ok_or_else(|| anyhow::anyhow!("login did not publish local owner"))
    }
    async fn local(&self, route: &str, value: Value) -> TestResult<Value> {
        timeout(WAIT, self.client()?.json("POST", route, Some(value))).await?
    }
    async fn add_store(&self) -> TestResult<StoreId> {
        let reply = self
            .local(
                "/local/command",
                json!({"op":"store_add","location":self.location}),
            )
            .await?;
        Ok(serde_json::from_value(reply["id"].clone())?)
    }
    async fn sync(&self) -> TestResult<Value> {
        self.local(
            "/local/command",
            json!({"op":"sync_store","location":self.location}),
        )
        .await
    }
    async fn set(&self, id: StoreId, expiry: Option<u64>) -> TestResult<Value> {
        self.local(
            "/local/credentials",
            json!({"op":"set_s3","store_id":id,
            "access_key_secret":ACCESS,"secret_key_secret":SECRET,"session_token_secret":SESSION,
            "expires_at_epoch_s":expiry}),
        )
        .await
    }
    fn spawn<T: Send + 'static>(
        &mut self,
        operation: impl Future<Output = TestResult<T>> + Send + 'static,
    ) -> oneshot::Receiver<TestResult<T>> {
        let (send, receive) = oneshot::channel();
        self.jobs.push(tokio::spawn(async move {
            let _ = send.send(operation.await);
        }));
        receive
    }
    async fn pending_json(&mut self, bearer_secret: &str, route: &str) -> TestResult<usize> {
        let mut stream = TcpStream::connect(self.address).await?;
        let request = Zeroizing::new(format!(
            "PUT /api/v1{route} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {bearer_secret}\r\nContent-Type: application/json\r\nContent-Length: 4096\r\nExpect: 100-continue\r\n\r\n"
        ));
        timeout(WAIT, stream.write_all(request.as_bytes())).await??;
        // Hyper emits 100 only when the accepted request actually polls its body.
        assert_eq!(response_status(&mut stream).await?, 100);
        stream.write_all(b"{").await?;
        let index = self.unread.len();
        self.unread.push(stream);
        Ok(index)
    }
    fn lease(&self) -> TestResult<String> {
        Ok(cipherfs::core::read_owner(&self.vault_path)?
            .ok_or_else(|| anyhow::anyhow!("live owner disappeared"))?
            .lease_id)
    }
    async fn cleanup(&mut self) -> TestResult {
        self.provider.release();
        self.unread.clear();
        for job in self.jobs.drain(..) {
            job.abort();
            let _ = job.await;
        }
        let _ = timeout(
            WAIT,
            cipherfs::serve::auth::logout(State(self.state.clone())),
        )
        .await??;
        if let Some(stop) = self.stop_server.take() {
            let _ = stop.send(());
        }
        if let Some(mut server) = self.server.take() {
            match timeout(WAIT, &mut server).await {
                Ok(result) => {
                    result??;
                }
                Err(_) => {
                    server.abort();
                    let _ = server.await;
                    anyhow::bail!("TCP fixture server failed to drain");
                }
            }
        }
        self.root.take();
        Ok(())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.provider.release();
        if self.server.is_some() {
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let _ = tokio::task::block_in_place(|| runtime.block_on(self.cleanup()));
            }
        }
    }
}

async fn received<T>(receive: oneshot::Receiver<TestResult<T>>) -> TestResult<T> {
    timeout(WAIT, receive)
        .await?
        .map_err(|_| anyhow::anyhow!("owned fixture request did not finish"))?
}
fn unauthorized<T>(result: &TestResult<T>) {
    assert!(
        result
            .as_ref()
            .err()
            .is_some_and(|error| error.to_string().starts_with("401")),
        "revoked IPC request must receive HTTP 401, never EOF or synthetic success"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_jwt_cannot_supply_local_credentials_while_ipc_guards_sign_real_s3() -> TestResult {
    let mut fixture = Fixture::new().await?;
    let token_secret = token(fixture.login(PASSWORD).await?)?;
    fixture.wait_background().await?;
    let before = fixture.provider.calls.load(Ordering::SeqCst);
    let mut stream = TcpStream::connect(fixture.address).await?;
    let request = Zeroizing::new(format!(
        "POST /api/v1/local/credentials HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n{{",
        token_secret.as_str()
    ));
    stream.write_all(request.as_bytes()).await?;
    // A complete JSON body is deliberately never sent. Authorization precedes collection.
    assert_eq!(response_status(&mut stream).await?, 403);
    assert_eq!(fixture.provider.calls.load(Ordering::SeqCst), before);
    drop(stream);

    let id = fixture.add_store().await?;
    assert!(fixture.provider.calls.load(Ordering::SeqCst) > before);
    fixture.provider.mode.store(MISSING, Ordering::SeqCst);
    let calls = fixture.provider.calls.load(Ordering::SeqCst);
    assert_eq!(fixture.set(id, None).await?["updated"], true);
    let reply = fixture.sync().await?;
    assert!(
        reply["report"]["uploaded_segments_count"]
            .as_u64()
            .is_some_and(|count| count > 0),
        "actual signed S3 exchange did not publish journal"
    );
    assert_eq!(
        fixture.provider.calls.load(Ordering::SeqCst),
        calls,
        "owned memory must take precedence over application Missing"
    );
    let expired = fixture.set(id, Some(0)).await;
    assert!(
        expired
            .as_ref()
            .err()
            .is_some_and(|error| error.to_string().starts_with("400")),
        "expired guarded setter must reject input with HTTP 400"
    );
    fixture.sync().await?; // Rejected expiry must not destroy the prior valid guarded entry.
    assert_eq!(fixture.provider.calls.load(Ordering::SeqCst), calls);
    let reply = fixture
        .local("/local/credentials", json!({"op":"clear_s3","store_id":id}))
        .await?;
    assert_eq!(reply["removed"], true);
    let missing = fixture.sync().await;
    assert!(
        missing
            .as_ref()
            .err()
            .is_some_and(|error| error.to_string().starts_with("500")),
        "Missing provider must return the fixed store failure without borrowing ENV or an old signer"
    );
    fixture.provider.mode.store(EXPIRED, Ordering::SeqCst);
    let expired = fixture.sync().await;
    assert!(
        expired
            .as_ref()
            .err()
            .is_some_and(|error| error.to_string().starts_with("500")),
        "expired application provider must return the fixed store failure without signing or fallback"
    );
    fixture.provider.mode.store(VALID, Ordering::SeqCst);
    fixture.sync().await?; // Every operation resolves again; a former failure is recoverable.
    fixture.set(id, None).await?;
    let malformed = fixture
        .local("/local/credentials", json!({"op":"clear_all","extra":true}))
        .await;
    assert!(
        malformed
            .as_ref()
            .err()
            .is_some_and(|error| error.to_string().starts_with("422")),
        "closed ClearAll schema must reject unknown input"
    );
    assert_eq!(
        fixture
            .local("/local/credentials", json!({"op":"clear_all"}))
            .await?["removed_count"],
        1
    );
    assert_eq!(
        fixture
            .local("/local/credentials", json!({"op":"clear_all"}))
            .await?["removed_count"],
        0
    );
    let requests = fixture
        .provider
        .requests
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    assert!(
        requests.contains(&None) && requests.contains(&Some(id)),
        "discovery and configured requests must retain identity binding"
    );
    drop(requests);
    fixture.cleanup().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_password_and_valid_foreign_recovery_key_preserve_existing_session_and_memory()
-> TestResult {
    let mut fixture = Fixture::new().await?;
    let token_secret = token(fixture.login(PASSWORD).await?)?;
    fixture.wait_background().await?;
    let id = fixture.add_store().await?;
    fixture.provider.mode.store(MISSING, Ordering::SeqCst);
    fixture.set(id, None).await?;
    let old_session = fixture.state.auth_session.lock().await.clone();
    let lease = fixture.lease()?;
    assert_eq!(
        fixture.login("synthetic-wrong-password").await?.status,
        StatusCode::UNAUTHORIZED
    );
    let wrong = fixture.local("/vault/reset-password", json!({"recovery_key_secret":fixture.wrong_recovery_secret.expose_secret(),"new_password_secret":NEW_PASSWORD})).await;
    unauthorized(&wrong);
    assert!(
        fixture.state.auth_session.lock().await.as_ref() == old_session.as_ref(),
        "failed authority checks must preserve old UUID"
    );
    assert_eq!(fixture.lease()?, lease);
    assert_eq!(
        tcp_json(
            fixture.address,
            Some(token_secret.as_str()),
            "GET",
            "/vault/info",
            None
        )
        .await?
        .status,
        StatusCode::OK
    );
    let calls = fixture.provider.calls.load(Ordering::SeqCst);
    fixture.sync().await?;
    assert_eq!(
        fixture.provider.calls.load(Ordering::SeqCst),
        calls,
        "failed login/reset must preserve current credential memory"
    );
    assert_eq!(
        fixture.local("/vault/lock", json!({})).await?["status"],
        "logged_out"
    );
    assert!(matches!(
        Vault::open(&fixture.vault_path, NEW_PASSWORD),
        Err(cipherfs::core::Error::InvalidPassword)
    ));
    let reopened = Vault::open(&fixture.vault_path, PASSWORD)?;
    assert!(reopened.read_file("proof")? == b"authenticated-provider-only-web-content");
    reopened.close()?;
    fixture.cleanup().await
}

async fn successful_rotation(recovery_reset: bool) -> TestResult {
    let mut fixture = Fixture::new().await?;
    let old_token_secret = token(fixture.login(PASSWORD).await?)?;
    fixture.wait_background().await?;
    fixture.add_store().await?;
    let lease = fixture.lease()?;
    let old_session = fixture.state.auth_session.lock().await.clone();
    let calls = fixture.provider.calls.load(Ordering::SeqCst);
    let mut entered = fixture.provider.arm();
    let client = fixture.client()?;
    let location = fixture.location.clone();
    let old_request = fixture.spawn(async move {
        client
            .json(
                "POST",
                "/local/command",
                Some(json!({"op":"sync_store","location":location})),
            )
            .await
    });
    timeout(WAIT, async {
        while !*entered.borrow_and_update() {
            entered.changed().await?;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    // The synchronous provider is blocked. Core metadata and the async reactor remain usable.
    assert_eq!(
        timeout(
            METADATA_WAIT,
            tcp_json(
                fixture.address,
                Some(old_token_secret.as_str()),
                "GET",
                "/vault/info",
                None
            )
        )
        .await??
        .status,
        StatusCode::OK
    );
    let pending = fixture
        .pending_json(old_token_secret.as_str(), "/settings/device")
        .await?;
    let rotate = if recovery_reset {
        let client = fixture.client()?;
        let recovery_secret = fixture.recovery_secret.clone();
        fixture.spawn(async move {
            let value = client.json("POST", "/vault/reset-password", Some(json!({"recovery_key_secret":recovery_secret.expose_secret(),"new_password_secret":NEW_PASSWORD}))).await?;
            Ok(Reply { status: StatusCode::OK, value })
        })
    } else {
        let address = fixture.address;
        fixture.spawn(async move {
            tcp_json(
                address,
                None,
                "POST",
                "/auth/login",
                Some(json!({"password_secret":PASSWORD})),
            )
            .await
        })
    };
    timeout(WAIT, async {
        loop {
            if fixture.state.auth_session.lock().await.is_none() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert_eq!(
        response_status(&mut fixture.unread[pending]).await?,
        401,
        "admitted incomplete JSON must cancel without waiting for more client bytes"
    );
    assert!(
        rotate.is_empty(),
        "new session ACK must wait for old blocked provider/worker drain"
    );
    assert_eq!(fixture.provider.calls.load(Ordering::SeqCst), calls + 1);
    fixture.provider.release();
    let new_token_secret = token(received(rotate).await?)?;
    unauthorized(&received(old_request).await);
    assert!(
        new_token_secret.as_str() != old_token_secret.as_str(),
        "successful rotation must issue a fresh bearer"
    );
    assert!(
        fixture.state.auth_session.lock().await.as_ref() != old_session.as_ref(),
        "successful rotation must publish a fresh UUID"
    );
    assert_eq!(
        fixture.lease()?,
        lease,
        "rotation must preserve the outer Core lease and IPC owner"
    );
    assert_eq!(
        tcp_json(
            fixture.address,
            Some(old_token_secret.as_str()),
            "GET",
            "/vault/info",
            None
        )
        .await?
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        tcp_json(
            fixture.address,
            Some(new_token_secret.as_str()),
            "GET",
            "/vault/info",
            None
        )
        .await?
        .status,
        StatusCode::OK
    );
    // Login resumes the saved S3 store in the background. A foreground poll can
    // lose the race to apply a discovery page and must retry that request.
    timeout(WAIT, async {
        loop {
            let result = fixture.sync().await;
            if !result.as_ref().is_err_and(|error| {
                error.to_string()
                    == "400: Checkpoint discovery response is stale; retry current request"
            }) {
                return result;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    assert!(
        fixture.provider.calls.load(Ordering::SeqCst) > calls + 1,
        "new session must resolve its own actual signed HTTP operations"
    );
    assert_eq!(
        fixture.local("/vault/lock", json!({})).await?["status"],
        "logged_out"
    );
    let password = if recovery_reset {
        NEW_PASSWORD
    } else {
        PASSWORD
    };
    if recovery_reset {
        assert!(matches!(
            Vault::open(&fixture.vault_path, PASSWORD),
            Err(cipherfs::core::Error::InvalidPassword)
        ));
    }
    let reopened = Vault::open(&fixture.vault_path, password)?;
    assert!(reopened.read_file("proof")? == b"authenticated-provider-only-web-content");
    reopened.close()?;
    fixture.cleanup().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_login_drains_old_provider_and_slow_json_before_fresh_session_ack() -> TestResult {
    successful_rotation(false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_recovery_reset_drains_old_provider_and_slow_json_with_same_owner_lease()
-> TestResult {
    successful_rotation(true).await
}
