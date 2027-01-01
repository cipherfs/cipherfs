#![cfg(all(feature = "webdav", any(unix, windows)))]
//! Actual login, owner transport and real authenticated Apache DAV fixture.
use axum::{extract::State, http::StatusCode};
use cipherfs::core::{
    Vault,
    storage::{StoreConfig, StoreLocation},
};
use cipherfs::serve::{AppState, create_router, local_api::LocalClient};
use cipherfs::sync::{
    CredentialError, CredentialProvider, CredentialRequest, CredentialResult, DirectoryObjectStore,
    ObjectStoreLimits, S3Credentials, VaultSyncEngine, WebDavCredentialRequest, WebDavCredentials,
};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::{
    io::{self, Read},
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
    time::timeout,
};
use zeroize::Zeroizing;
type TestResult<T = ()> = anyhow::Result<T>;
const WAIT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_SIZE_BYTES: usize = 64 * 1024;
const PASSWORD: &str = "synthetic-webdav-owner-password";
const USER: &str = "synthetic-webdav-user";
const BASIC: &str = "synthetic-webdav-password";
struct Missing;
impl CredentialProvider for Missing {
    fn s3_credentials(&self, _: &CredentialRequest) -> CredentialResult<S3Credentials> {
        Err(CredentialError::Missing)
    }
    fn webdav_credentials(
        &self,
        _: &WebDavCredentialRequest,
    ) -> CredentialResult<WebDavCredentials> {
        Err(CredentialError::Missing)
    }
}
struct Reply {
    status: StatusCode,
    value: Value,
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

struct Fixture {
    state: AppState,
    address: SocketAddr,
    vault_path: PathBuf,
    endpoint_url: String,
    server: Option<JoinHandle<io::Result<()>>>,
    stop: Option<oneshot::Sender<()>>,
    root: Option<tempfile::TempDir>,
}
impl Fixture {
    async fn new() -> TestResult<Self> {
        for name in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
        ] {
            assert!(std::env::var_os(name).is_none());
        }
        let ready_path = std::env::var_os("CIPHERFS_WEBDAV_FIXTURE_READY_PATH")
            .ok_or_else(|| anyhow::anyhow!("real DAV fixture missing"))?;
        let mut bytes = Vec::new();
        std::fs::File::open(ready_path)?
            .take(4097)
            .read_to_end(&mut bytes)?;
        assert!(bytes.len() <= 4096);
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Ready {
            endpoint_url: String,
        }
        let ready: Ready = serde_json::from_slice(&bytes)?;
        let endpoint_url = format!("{}closure-web/", ready.endpoint_url);
        let root = tempfile::tempdir()?;
        let vault_path = root.path().join("vault");
        let vault = Vault::create(&vault_path, PASSWORD)?;
        vault.write_file("proof", b"real DAV owner route content")?;
        let background_path = root.path().join("background");
        std::fs::create_dir(&background_path)?;
        let store = DirectoryObjectStore::open(&background_path, ObjectStoreLimits::default())?;
        let id = VaultSyncEngine::new(&vault, &store).store_id()?;
        vault.add_store(StoreConfig {
            creation_layout: None,
            name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
            credential_ref: None,
            id,
            location: StoreLocation::Directory {
                cloud_folder: false,
                path: background_path,
            },
        })?;
        vault.close()?;
        let state = AppState::new_with_provider(vault_path.clone(), Arc::new(Missing));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop, stopped) = oneshot::channel();
        let router = create_router(state.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
        });
        Ok(Self {
            state,
            address,
            vault_path,
            endpoint_url,
            server: Some(server),
            stop: Some(stop),
            root: Some(root),
        })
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
            .ok_or_else(|| anyhow::anyhow!("local owner missing"))
    }
    async fn local(&self, route: &str, body: Value) -> TestResult<Value> {
        timeout(WAIT, self.client()?.json("POST", route, Some(body))).await?
    }
    async fn wait_background(&self) -> TestResult {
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
    async fn cleanup(&mut self) -> TestResult {
        let _ = timeout(
            WAIT,
            cipherfs::serve::auth::logout(State(self.state.clone())),
        )
        .await??;
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(mut server) = self.server.take() {
            match timeout(WAIT, &mut server).await {
                Ok(result) => result??,
                Err(_) => {
                    server.abort();
                    let _ = server.await;
                    anyhow::bail!("owned TCP fixture failed to drain");
                }
            }
        }
        self.root.take();
        Ok(())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if self.server.is_some() {
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let _ = tokio::task::block_in_place(|| runtime.block_on(self.cleanup()));
            }
        }
    }
}
fn token(reply: Reply) -> TestResult<Zeroizing<String>> {
    assert_eq!(reply.status, StatusCode::OK);
    Ok(Zeroizing::new(
        reply.value["token_secret"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("login token missing"))?
            .into(),
    ))
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_basic_bootstrap_set_clear_and_rotation_use_the_matched_owner_context() -> TestResult
{
    let mut fixture = Fixture::new().await?;
    let old = token(fixture.login(PASSWORD).await?)?;
    fixture.wait_background().await?;
    let body = json!({"op":"add_webdav","endpoint_url":fixture.endpoint_url,"username_secret":USER,"password_secret":BASIC,"expires_at_epoch_s":null});
    let forbidden = tcp_json(
        fixture.address,
        Some(&old),
        "POST",
        "/local/credentials",
        Some(body.clone()),
    )
    .await?;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    let added = fixture.local("/local/credentials", body).await?;
    let id = added["id"].clone();
    assert!(id.is_string());
    let public = serde_json::to_string(&added["init_info"])?;
    assert!(!public.contains(USER));
    assert!(!public.contains(BASIC));
    let location = json!({"kind":"webdav","endpoint_url":fixture.endpoint_url});
    let synchronized = fixture
        .local(
            "/local/command",
            json!({"op":"sync_store","location":location}),
        )
        .await?;
    assert!(
        synchronized["report"]["uploaded_segments_count"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("real report missing"))?
            > 0
    );
    assert_eq!(
        fixture
            .local(
                "/local/credentials",
                json!({"op":"clear_webdav","store_id":id})
            )
            .await?["removed"],
        true
    );
    assert!(
        fixture
            .local(
                "/local/command",
                json!({"op":"sync_store","location":location})
            )
            .await
            .is_err()
    );
    let set = json!({"op":"set_webdav","store_id":id,"username_secret":USER,"password_secret":BASIC,"expires_at_epoch_s":null});
    fixture.local("/local/credentials", set.clone()).await?;
    assert_eq!(
        fixture.login("synthetic-wrong-password").await?.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        tcp_json(fixture.address, Some(&old), "GET", "/vault/info", None)
            .await?
            .status,
        StatusCode::OK
    );
    let lease = cipherfs::core::read_owner(&fixture.vault_path)?
        .ok_or_else(|| anyhow::anyhow!("owner missing"))?
        .lease_id;
    let _fresh = token(fixture.login(PASSWORD).await?)?;
    assert_eq!(
        cipherfs::core::read_owner(&fixture.vault_path)?
            .ok_or_else(|| anyhow::anyhow!("owner missing"))?
            .lease_id,
        lease
    );
    assert_eq!(
        tcp_json(fixture.address, Some(&old), "GET", "/vault/info", None)
            .await?
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        fixture
            .local(
                "/local/credentials",
                json!({"op":"clear_webdav","store_id":id})
            )
            .await?["removed"],
        false,
        "old Basic override must not survive a new session"
    );
    fixture.local("/local/credentials", set).await?;
    assert_eq!(
        fixture
            .local("/local/credentials", json!({"op":"clear_webdav_all"}))
            .await?["removed_count"],
        1
    );
    assert!(
        fixture
            .local(
                "/local/credentials",
                json!({"op":"clear_webdav_all","unexpected":"public"})
            )
            .await
            .is_err()
    );
    let _ = cipherfs::serve::auth::logout(State(fixture.state.clone())).await?;
    let reopened = Vault::open(&fixture.vault_path, PASSWORD)?;
    assert!(
        reopened
            .stores()?
            .iter()
            .any(|store| matches!(&store.location, StoreLocation::WebDav { .. }))
    );
    reopened.close()?;
    fixture.cleanup().await?;
    Ok(())
}
