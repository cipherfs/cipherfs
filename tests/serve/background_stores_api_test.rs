//! Saved store configurations resume through the real unlock and session lifecycle.
#![cfg(feature = "sync")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../sync/support/configured_store.rs"]
mod configured_store;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode},
};
use cipherfs::core::{
    Vault,
    index::{Role, StoreId},
    storage::{StoreConfig, StoreLocation},
};
use cipherfs::serve::{AppState, api::sync::InternalSyncState, create_router};
use cipherfs::sync::{DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine};
use configured_store::configure_test_store;
use serde_json::{Value, json};
use std::{path::Path, sync::Arc};
use tokio::{
    sync::Mutex,
    time::{Duration, timeout},
};
use tower::ServiceExt;

fn closed_state(path: &Path) -> AppState {
    AppState {
        vault_path: path.to_owned(),
        vault: Arc::new(Mutex::new(None)),
        auth_session: Default::default(),
        auth_lifecycle: Default::default(),
        local_api: Default::default(),
        uploads: Default::default(),
        jwt_secret: agent_first_data::secret::SecretString::new("fixture-jwt-key"),
        sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
    }
}

async fn request(
    app: &Router,
    method: Method,
    path: &str,
    body: Vec<u8>,
    token: &str,
) -> (StatusCode, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", token)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (
        status,
        to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
}

async fn json_request(
    app: &Router,
    method: Method,
    path: &str,
    body: Value,
    token: &str,
) -> (StatusCode, Value) {
    let (status, bytes) = request(app, method, path, body.to_string().into_bytes(), token).await;
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn unlock(app: &Router) -> String {
    let (status, response) = json_request(
        app,
        Method::POST,
        "/api/v1/vault/unlock",
        json!({"password_secret":"password"}),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    format!("Bearer {}", response["token_secret"].as_str().unwrap())
}

async fn wait_cached(state: &AppState, path: &str) -> bool {
    timeout(Duration::from_secs(8), async {
        loop {
            let cached = {
                let slot = state.vault.lock().await;
                let vault = slot.as_ref().unwrap();
                vault.exists(path).unwrap() && vault.is_content_cached(path).unwrap()
            };
            if cached {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

async fn wait_healthy_status(app: &Router, token: &str) -> Value {
    let mut latest = Value::Null;
    let healthy = timeout(Duration::from_secs(8), async {
        loop {
            let (status, activity) =
                json_request(app, Method::GET, "/api/v1/sync/status", Value::Null, token).await;
            assert_eq!(status, StatusCode::OK);
            latest = activity;
            if latest["last_sync_rfc3339"].is_string()
                && latest["last_error"].is_null()
                && latest["syncing"] == false
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        healthy.is_ok(),
        "background synchronization did not reach healthy completed status: {latest}"
    );
    latest
}

fn save_bad_store(vault: &Vault, path: &Path) {
    std::fs::write(path, b"a regular file cannot be a store directory").unwrap();
    vault
        .add_store(StoreConfig {
            creation_layout: None,
            name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
            credential_ref: None,
            id: StoreId::random(),
            location: StoreLocation::Directory {
                cloud_folder: false,
                path: path.to_owned(),
            },
        })
        .unwrap();
}

fn directory_replica(root: &Path) -> (Vault, std::path::PathBuf, std::path::PathBuf) {
    let source = Vault::create(root.join("source"), "password").unwrap();
    let replica_path = root.join("replica");
    let pending = cipherfs::core::vault::PendingDevice::new("replica").unwrap();
    let bundle = source.enroll_device(&pending.request().unwrap()).unwrap();
    let replica = pending
        .complete(
            &replica_path,
            "password",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    replica.set_role(Role::Full).unwrap();
    source
        .write_file("downloaded", &vec![0x5a; 65_537])
        .unwrap();
    let objects = root.join("objects");
    std::fs::create_dir(&objects).unwrap();
    let store = DirectoryObjectStore::open(&objects, ObjectStoreLimits::default()).unwrap();
    configure_test_store(&source, &store, false).unwrap();
    VaultSyncEngine::new(&source, &store)
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    replica
        .add_store(StoreConfig {
            creation_layout: None,
            name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
            credential_ref: None,
            id: VaultSyncEngine::new(&source, &store).store_id().unwrap(),
            location: StoreLocation::Directory {
                cloud_folder: false,
                path: objects.clone(),
            },
        })
        .unwrap();
    source.close().unwrap();
    (replica, replica_path, objects)
}

/// Background loops of these tests poll only every ten minutes, so a write
/// that reaches the store within this deadline proves that it woke them,
/// however slowly a loaded test machine runs the round.
const WAKE_DEADLINE: Duration = Duration::from_secs(30);

async fn slow_background_polls(state: &AppState) {
    state.sync_state.lock().await.background_poll_interval = Some(Duration::from_secs(600));
}

async fn publish_small_test_tails_promptly(state: &AppState) {
    let slot = state.vault.lock().await;
    let vault = slot.as_ref().unwrap();
    let mut options = vault.write_options().unwrap();
    options.remote_packs.pack_flush_max_age_ms = 100;
    options.remote_packs.index_stub_quiet_ms = 0;
    options.remote_packs.index_stub_max_wait_ms = 0;
    // This fixture measures notification latency after immediate publication.
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saved_directory_restores_full_content_and_restarts_after_logout() {
    let root = tempfile::tempdir().unwrap();
    let (replica, path, objects) = directory_replica(root.path());
    assert!(replica.local_sync_peers().unwrap().is_empty());
    replica.close().unwrap();
    let state = closed_state(&path);
    slow_background_polls(&state).await;
    let app = create_router(state.clone());
    let token = unlock(&app).await;
    assert!(
        wait_cached(&state, "downloaded").await,
        "saved Directory-only configuration did not restore the full index and content after HTTP unlock"
    );
    let (status, bytes) = request(
        &app,
        Method::GET,
        "/api/v1/files/file?path=downloaded",
        Vec::new(),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, vec![0x5a; 65_537]);
    let activity = wait_healthy_status(&app, &token).await;
    assert!(
        activity["last_sync_rfc3339"].is_string(),
        "background success must be observable: {activity}"
    );
    assert!(activity["last_error"].is_null());
    let units = {
        let slot = state.vault.lock().await;
        slot.as_ref().unwrap().content_units("downloaded").unwrap()
    };
    assert!(!units.is_empty());
    let (status, progress) = json_request(
        &app,
        Method::GET,
        "/api/v1/sync/progress",
        Value::Null,
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let stores = progress["stores"].as_array().unwrap();
    assert_eq!(stores.len(), 1);
    assert!(stores[0]["successful_exchanges_count"].as_u64().unwrap() > 0);
    let progress = progress.to_string();
    assert!(!progress.contains("\"unit_id\""));
    for unit in units {
        assert!(!progress.to_ascii_lowercase().contains(&hex::encode(unit)));
        assert!(!progress.contains(&serde_json::to_string(&unit).unwrap()));
    }
    publish_small_test_tails_promptly(&state).await;
    assert_eq!(
        request(
            &app,
            Method::PUT,
            "/api/v1/files/file?path=published",
            b"wake the saved store".to_vec(),
            &token
        )
        .await
        .0,
        StatusCode::OK
    );
    let observer = Vault::open(root.path().join("source"), "password").unwrap();
    let store = DirectoryObjectStore::open(&objects, ObjectStoreLimits::default()).unwrap();
    cipherfs::sync::register_store_content_source(&observer, Arc::new(store.clone())).unwrap();
    assert!(
        timeout(WAKE_DEADLINE, async {
            loop {
                VaultSyncEngine::new(&observer, &store)
                    .with_publication_barrier(true)
                    .synchronize()
                    .unwrap();
                if observer.exists("published").unwrap() {
                    match observer.read_file("published") {
                        Ok(_) => break,
                        Err(cipherfs::core::Error::ContentUnavailable) => {}
                        Err(error) => panic!("Published content read failed: {error}"),
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok(),
        "successful HTTP writes did not promptly wake the saved store"
    );
    assert_eq!(
        observer.read_file("published").unwrap(),
        b"wake the saved store"
    );
    assert_eq!(
        json_request(
            &app,
            Method::POST,
            "/api/v1/auth/logout",
            Value::Null,
            &token
        )
        .await
        .0,
        StatusCode::OK
    );
    let reopened =
        Vault::open(&path, "password").expect("logout retained a background Vault clone");
    reopened.close().unwrap();
    observer
        .write_file("after-logout", b"resume again")
        .unwrap();
    let store = DirectoryObjectStore::open(&objects, ObjectStoreLimits::default()).unwrap();
    VaultSyncEngine::new(&observer, &store)
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    let token = unlock(&app).await;
    assert!(
        wait_cached(&state, "after-logout").await,
        "relogin did not automatically restore saved stores"
    );
    assert_eq!(
        json_request(
            &app,
            Method::POST,
            "/api/v1/vault/lock",
            Value::Null,
            &token
        )
        .await
        .0,
        StatusCode::OK
    );
    Vault::open(&path, "password")
        .expect("lock retained a background Vault clone")
        .close()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saved_store_open_failures_are_visible_without_peers_or_opened_stores() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("vault");
    let vault = Vault::create(&path, "password").unwrap();
    save_bad_store(&vault, &root.path().join("private-provider-path"));
    vault.close().unwrap();
    let app = create_router(closed_state(&path));
    let token = unlock(&app).await;
    // Starting the background service binds a P2P endpoint, which can take
    // seconds; the Windows default-route lookup alone may take five.
    let failure = timeout(Duration::from_secs(20), async {
        loop {
            let (status, activity) = json_request(
                &app,
                Method::GET,
                "/api/v1/sync/status",
                Value::Null,
                &token,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            if activity["last_error"].is_string() {
                return activity;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        failure.is_ok(),
        "a saved store that could not open was silently discarded"
    );
    let failure = failure.unwrap();
    let message = failure["last_error"].as_str().unwrap();
    assert!(
        message.contains('1') && message.contains("store"),
        "failure needs safe count context: {message}"
    );
    assert!(
        !message.contains("private-provider-path")
            && !message.contains(root.path().to_str().unwrap())
    );
    assert!(failure["last_sync_rfc3339"].is_null());
    assert_eq!(
        json_request(
            &app,
            Method::POST,
            "/api/v1/auth/logout",
            Value::Null,
            &token
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn healthy_saved_store_continues_while_another_configuration_cannot_open() {
    let root = tempfile::tempdir().unwrap();
    let (replica, path, _) = directory_replica(root.path());
    save_bad_store(&replica, &root.path().join("private-failed-store"));
    replica.close().unwrap();
    let state = closed_state(&path);
    let app = create_router(state.clone());
    let token = unlock(&app).await;
    assert!(
        wait_cached(&state, "downloaded").await,
        "one failed saved store prevented the healthy store from restoring content"
    );
    let (_, activity) = json_request(
        &app,
        Method::GET,
        "/api/v1/sync/status",
        Value::Null,
        &token,
    )
    .await;
    assert!(activity["last_sync_rfc3339"].is_string());
    let error = activity["last_error"]
        .as_str()
        .expect("healthy store success hid another store's open failure");
    assert!(error.contains('1'));
    assert!(!error.contains("private-failed-store"));
    assert_eq!(
        json_request(
            &app,
            Method::POST,
            "/api/v1/auth/logout",
            Value::Null,
            &token
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_store_runtime_failure_is_visible_and_clears_after_recovery() {
    let root = tempfile::tempdir().unwrap();
    let (replica, path, objects) = directory_replica(root.path());
    replica.close().unwrap();
    let state = closed_state(&path);
    let app = create_router(state.clone());
    let token = unlock(&app).await;
    assert!(wait_cached(&state, "downloaded").await);
    wait_healthy_status(&app, &token).await;
    let backup = root.path().join("backup");
    std::fs::rename(&objects, &backup).unwrap();
    std::fs::write(&objects, b"temporarily unavailable store root").unwrap();
    assert_eq!(
        request(
            &app,
            Method::PUT,
            "/api/v1/files/file?path=retry",
            b"wake failure".to_vec(),
            &token
        )
        .await
        .0,
        StatusCode::OK
    );
    let failure = timeout(Duration::from_secs(3), async {
        loop {
            let (_, activity) = json_request(
                &app,
                Method::GET,
                "/api/v1/sync/status",
                Value::Null,
                &token,
            )
            .await;
            if activity["last_error"]
                .as_str()
                .is_some_and(|error| error.contains("store synchronization failed"))
            {
                return activity;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("background runtime failure was hidden from sync/status");
    assert!(
        failure["last_sync_rfc3339"].is_string(),
        "a failure erased an earlier successful exchange"
    );
    assert!(
        !failure["last_error"]
            .as_str()
            .unwrap()
            .contains(root.path().to_str().unwrap())
    );
    std::fs::remove_file(&objects).unwrap();
    std::fs::rename(&backup, &objects).unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            let (_, activity) = json_request(
                &app,
                Method::GET,
                "/api/v1/sync/status",
                Value::Null,
                &token,
            )
            .await;
            if activity["last_error"].is_null() && activity["syncing"] == false {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("recovered store kept a stale runtime failure");
    assert_eq!(
        json_request(
            &app,
            Method::POST,
            "/api/v1/auth/logout",
            Value::Null,
            &token
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[cfg(feature = "s3")]
async fn s3_fixture(
    axum::extract::State(objects): axum::extract::State<
        Arc<std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>>,
    >,
    method: Method,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    use std::collections::BTreeMap;
    let query = axum::extract::Query::<BTreeMap<String, String>>::try_from_uri(&uri)
        .unwrap()
        .0;
    let key = uri.path().strip_prefix("/test-bucket/").unwrap_or("");
    let mut objects = objects.lock().unwrap();
    if method == Method::GET && query.contains_key("list-type") {
        let prefix = query.get("prefix").unwrap();
        let after = query.get("start-after");
        let page_size: usize = query.get("max-keys").unwrap().parse().unwrap();
        let entries = objects
            .iter()
            .filter(|(key, _)| key.starts_with(prefix) && after.is_none_or(|after| *key > after))
            .take(page_size + 1)
            .collect::<Vec<_>>();
        let truncated = entries.len() > page_size;
        let contents: String = entries.into_iter().take(page_size)
            .map(|(key, bytes)| format!("<Contents><Key>{key}</Key><LastModified>2026-10-11T00:00:00Z</LastModified><Size>{}</Size></Contents>", bytes.len())).collect();
        return format!("<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>test-bucket</Name><Prefix>{prefix}</Prefix><IsTruncated>{truncated}</IsTruncated>{contents}</ListBucketResult>").into_response();
    }
    match method {
        Method::PUT => {
            objects.insert(key.into(), body.to_vec());
            StatusCode::OK.into_response()
        }
        Method::DELETE => {
            objects.remove(key);
            StatusCode::NO_CONTENT.into_response()
        }
        Method::GET => match objects.get(key) {
            None => StatusCode::NOT_FOUND.into_response(),
            Some(bytes) => {
                if let Some(range) = headers.get("range") {
                    let (start, end) = range
                        .to_str()
                        .unwrap()
                        .strip_prefix("bytes=")
                        .unwrap()
                        .split_once('-')
                        .unwrap();
                    let (start, end): (usize, usize) =
                        (start.parse().unwrap(), end.parse().unwrap());
                    if end >= bytes.len() {
                        return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                    }
                    (
                        StatusCode::PARTIAL_CONTENT,
                        [(
                            "content-range",
                            format!("bytes {start}-{end}/{}", bytes.len()),
                        )],
                        bytes[start..=end].to_vec(),
                    )
                        .into_response()
                } else {
                    bytes.clone().into_response()
                }
            }
        },
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

#[cfg(feature = "s3")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saved_s3_only_restores_content_with_process_isolated_credentials() {
    // Only the child reads fixture credentials; no mutation of this test process's
    // environment can race another test or overwrite the operator's credentials.
    if std::env::var_os("CIPHERFS_TEST_S3_ISOLATED").is_none() {
        let child = tokio::task::spawn_blocking(|| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "saved_s3_only_restores_content_with_process_isolated_credentials",
                    "--nocapture",
                ])
                .env("CIPHERFS_TEST_S3_ISOLATED", "1")
                .env("AWS_ACCESS_KEY_ID", "fixture-key")
                .env("AWS_SECRET_ACCESS_KEY", "fixture-secret")
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            child.status.success(),
            "isolated S3 regression failed: {}{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }
    let objects = Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let service = Router::new().fallback(s3_fixture).with_state(objects);
    let server = tokio::spawn(async move {
        axum::serve(listener, service).await.unwrap();
    });
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("replica");
    let worker_path = path.clone();
    let worker_endpoint = endpoint.clone();
    tokio::task::spawn_blocking(move || {
        let source =
            Vault::create(worker_path.parent().unwrap().join("source"), "password").unwrap();
        let pending = cipherfs::core::vault::PendingDevice::new("replica").unwrap();
        let bundle = source.enroll_device(&pending.request().unwrap()).unwrap();
        let replica = pending
            .complete(
                &worker_path,
                "password",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap();
        replica.set_role(Role::Full).unwrap();
        source
            .write_file("downloaded", &vec![0x38; 65_537])
            .unwrap();
        let config = cipherfs::sync::S3Config {
            bucket: "test-bucket".into(),
            region: "us-east-1".into(),
            endpoint: Some(worker_endpoint.clone()),
            prefix: Some("vault".into()),
            access_key: "fixture-key".into(),
            secret_key: "fixture-secret".into(),
            use_tls: false,
            ..Default::default()
        };
        let store =
            cipherfs::sync::S3ObjectStore::new(&config, ObjectStoreLimits::default()).unwrap();
        configure_test_store(&source, &store, false).unwrap();
        VaultSyncEngine::new(&source, &store)
            .with_publication_barrier(true)
            .synchronize()
            .unwrap();
        replica
            .add_store(StoreConfig {
                creation_layout: None,
                name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
                credential_ref: None,
                id: VaultSyncEngine::new(&source, &store).store_id().unwrap(),
                location: StoreLocation::S3 {
                    bucket: config.bucket,
                    region: config.region,
                    endpoint: Some(worker_endpoint),
                    prefix: config.prefix,
                },
            })
            .unwrap();
        replica.close().unwrap();
        source.close().unwrap();
    })
    .await
    .unwrap();
    let state = closed_state(&path);
    slow_background_polls(&state).await;
    let app = create_router(state.clone());
    let token = unlock(&app).await;
    assert!(
        wait_cached(&state, "downloaded").await,
        "saved S3-only configuration did not automatically restore content"
    );
    let (status, bytes) = request(
        &app,
        Method::GET,
        "/api/v1/files/file?path=downloaded",
        Vec::new(),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, vec![0x38; 65_537]);
    let activity = wait_healthy_status(&app, &token).await;
    assert!(activity["last_sync_rfc3339"].is_string());
    assert!(activity["last_error"].is_null());
    publish_small_test_tails_promptly(&state).await;
    assert_eq!(
        request(
            &app,
            Method::PUT,
            "/api/v1/files/file?path=published",
            b"S3 write wake".to_vec(),
            &token
        )
        .await
        .0,
        StatusCode::OK
    );
    let observer_path = root.path().join("source");
    let observer_endpoint = endpoint.clone();
    tokio::task::spawn_blocking(move || {
        let observer = Vault::open(&observer_path, "password").unwrap();
        let store = cipherfs::sync::open_store(&StoreLocation::S3 {
            bucket: "test-bucket".into(),
            region: "us-east-1".into(),
            endpoint: Some(observer_endpoint),
            prefix: Some("vault".into()),
        })
        .unwrap();
        cipherfs::sync::register_store_content_source(&observer, store.clone()).unwrap();
        let deadline = std::time::Instant::now() + WAKE_DEADLINE;
        loop {
            VaultSyncEngine::new(&observer, store.as_ref())
                .with_publication_barrier(true)
                .synchronize()
                .unwrap();
            if observer.exists("published").unwrap() {
                match observer.read_file("published") {
                    Ok(_) => break,
                    Err(cipherfs::core::Error::ContentUnavailable) => {}
                    Err(error) => panic!("Published S3 content read failed: {error}"),
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "HTTP write did not promptly publish to the saved S3 store"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(observer.read_file("published").unwrap(), b"S3 write wake");
        observer.close().unwrap();
    })
    .await
    .unwrap();

    assert_eq!(
        json_request(
            &app,
            Method::POST,
            "/api/v1/auth/logout",
            Value::Null,
            &token
        )
        .await
        .0,
        StatusCode::OK
    );
    Vault::open(&path, "password")
        .expect("S3 background retained the closed database")
        .close()
        .unwrap();

    let observer_path = root.path().join("source");
    tokio::task::spawn_blocking(move || {
        let observer = Vault::open(observer_path, "password").unwrap();
        let store = cipherfs::sync::open_store(&StoreLocation::S3 {
            bucket: "test-bucket".into(),
            region: "us-east-1".into(),
            endpoint: Some(endpoint),
            prefix: Some("vault".into()),
        })
        .unwrap();
        observer
            .write_file("after-logout", b"S3 resumes again")
            .unwrap();
        VaultSyncEngine::new(&observer, store.as_ref())
            .with_publication_barrier(true)
            .synchronize()
            .unwrap();
        observer.close().unwrap();
    })
    .await
    .unwrap();
    let token = unlock(&app).await;
    assert!(
        wait_cached(&state, "after-logout").await,
        "S3-only config did not automatically restart after logout"
    );
    assert_eq!(
        json_request(
            &app,
            Method::POST,
            "/api/v1/vault/lock",
            Value::Null,
            &token
        )
        .await
        .0,
        StatusCode::OK
    );
    Vault::open(&path, "password").unwrap().close().unwrap();
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn directory_store_registration_keeps_cloud_flag_in_format_response() {
    // Windows has no "/tmp"; its temporary directory serves the same purpose.
    let base = if cfg!(unix) {
        std::path::PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let root = tempfile::Builder::new()
        .prefix("cfs-cloud-")
        .tempdir_in(base)
        .unwrap();
    let path = root.path().join("vault");
    drop(Vault::create(&path, "password").unwrap());
    let objects = root.path().join("objects");
    std::fs::create_dir(&objects).unwrap();
    let state = closed_state(&path);
    let app = create_router(state.clone());
    let token = unlock(&app).await;
    let request = json!({"path":objects,"cloud_folder":true});
    let (unauthorized, _) = json_request(
        &app,
        Method::POST,
        "/api/v1/sync/directory-stores",
        request.clone(),
        "",
    )
    .await;
    assert_eq!(unauthorized, StatusCode::UNAUTHORIZED);
    let (status, added) = json_request(
        &app,
        Method::POST,
        "/api/v1/sync/directory-stores",
        request,
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(added["cloud_folder"], true);
    let (status, format) = json_request(
        &app,
        Method::GET,
        "/api/v1/vault/format",
        Value::Null,
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(format["stores"][0]["cloud_folder"], true);
    assert_eq!(format["stores"][0]["id"], added["id"]);
    assert!(
        state.vault.lock().await.as_ref().unwrap().stores().unwrap()[0]
            .location
            .is_cloud_folder()
    );
}
