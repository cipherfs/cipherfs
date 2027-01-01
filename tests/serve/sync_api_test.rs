//! Full Axum router and middleware over real vaults and ciphertext object directories.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(feature = "sync")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode},
};
use cipherfs::core::Vault;
use cipherfs::serve::{AppState, api::sync::InternalSyncState, create_router};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use tokio::{
    sync::Mutex,
    time::{Duration, timeout},
};
use tower::ServiceExt;

fn app_state(path: &Path, vault: Vault) -> AppState {
    AppState {
        vault_path: path.to_owned(),
        vault: Arc::new(Mutex::new(Some(vault))),
        auth_session: Default::default(),
        auth_lifecycle: Default::default(),
        local_api: Default::default(),
        uploads: Default::default(),
        jwt_secret: agent_first_data::secret::SecretString::new("fixture-jwt-key"),
        sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
    }
}

#[derive(Clone)]
struct TestApp {
    router: Router,
    authorization: String,
}

async fn authenticated_app(state: AppState) -> TestApp {
    login_router(create_router(state)).await
}

async fn login_router(router: Router) -> TestApp {
    // Establish credentials through the real lifecycle; router bootstrap can
    // intentionally skip injected state while the publisher holds the Core lock.
    let response = router
        .clone()
        .oneshot(
            Request::post("/api/v1/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"password_secret":"password"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let login: Value = serde_json::from_slice(&body).unwrap();
    let token = login["token_secret"].as_str().unwrap();
    TestApp {
        router,
        authorization: format!("Bearer {token}"),
    }
}

async fn request(app: &TestApp, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("Authorization", &app.authorization)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    if status == StatusCode::UNAUTHORIZED {
        eprintln!(
            "unauthorized fixture response: {}",
            String::from_utf8_lossy(&body)
        );
    }
    (status, serde_json::from_slice(&body).unwrap())
}

/// Segment objects in a directory store.
fn segment_files(store: &Path) -> std::collections::BTreeSet<std::path::PathBuf> {
    let mut found = std::collections::BTreeSet::new();
    let Ok(devices) = std::fs::read_dir(store.join("i")) else {
        return found;
    };
    // `i/<device>/<shard>/<segment>`
    for device in devices {
        for shard in std::fs::read_dir(device.unwrap().path()).unwrap() {
            for segment in std::fs::read_dir(shard.unwrap().path()).unwrap() {
                found.insert(segment.unwrap().path());
            }
        }
    }
    found
}

/// Distinct segments in every index container and tail of a store.
fn stored_segment_count(store: &Path) -> usize {
    let mut segments = std::collections::BTreeSet::new();
    for path in segment_files(store) {
        let bytes = std::fs::read(&path).unwrap();
        for entry in cipherfs::core::index::container::scan(&bytes)
            .unwrap()
            .entries
        {
            segments.insert((entry.device, entry.seq));
        }
    }
    segments.len()
}

async fn synchronize(app: &TestApp, directory: &Path) -> (StatusCode, Value) {
    request(
        app,
        Method::POST,
        "/api/v1/sync/start",
        json!({
            "sync_type": "directory", "store_directory_path": directory,
        }),
    )
    .await
}

#[tokio::test]
async fn explicit_login_syncs_after_router_construction_skips_busy_bootstrap() {
    let temp = tempfile::tempdir().unwrap();
    let vault_path = temp.path().join("vault");
    let object_path = temp.path().join("objects");
    std::fs::create_dir(&object_path).unwrap();
    let vault = Vault::create(&vault_path, "password").unwrap();
    let state = app_state(&vault_path, vault);
    *state.auth_session.lock().await = Some("test-session".into());
    let guard = state.vault.lock().await;
    let router = create_router(state.clone());
    drop(guard);
    let rejected = router
        .clone()
        .oneshot(
            Request::post("/api/v1/sync/start")
                .header("authorization", test_token())
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"sync_type":"directory", "store_directory_path":object_path})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    let rejected_body = to_bytes(rejected.into_body(), 64 * 1024).await.unwrap();
    let rejected_body: Value = serde_json::from_slice(&rejected_body).unwrap();
    assert_eq!(
        rejected_body["error"]["message"],
        "Credential session expired or revoked"
    );
    let app = login_router(router).await;
    let (status, body) = synchronize(&app, &object_path).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn sync_http_returns_committed_counts_and_real_files_then_replays_idempotently() {
    let temp = tempfile::tempdir().unwrap();
    let a_path = temp.path().join("a");
    let b_path = temp.path().join("b");
    let object_path = temp.path().join("objects");
    std::fs::create_dir(&object_path).unwrap();
    let a = Vault::create(&a_path, "password").unwrap();
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    &b_path,
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    for size_bytes in [0, 4095, 4096, 65_536, 65_537] {
        a.write_file(&format!("file-{size_bytes}"), &vec![0x5a; size_bytes])
            .unwrap();
        a.flush_pending_records().unwrap();
    }
    let a_state = app_state(&a_path, a);
    let b_state = app_state(&b_path, b);
    let a_app = authenticated_app(a_state.clone()).await;
    let b_app = authenticated_app(b_state.clone()).await;
    let (status, published) = synchronize(&a_app, &object_path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(published["status"], "sync_completed");
    // Genesis, the paired Member, five sealed writes, locator,
    // and the device's sync position are separate authenticated commits.
    assert_eq!(published["uploaded_segments_count"], 9);
    assert!(object_path.join("p").exists());
    let (status, pulled) = synchronize(&b_app, &object_path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pulled["applied_segments_count"], 9);
    for size_bytes in [0, 4095, 4096, 65_536, 65_537] {
        let vault = b_state.vault.lock().await;
        let vault = vault.as_ref().unwrap();
        let path = format!("file-{size_bytes}");
        assert_eq!(vault.get_file_info(&path).unwrap().size, size_bytes as u64);
        // The store is a content source of the device that synchronized with it.
        assert_eq!(vault.read_file(&path).unwrap(), vec![0x5a; size_bytes]);
    }
    // Reading moved b's content position; the next round publishes it.
    let (status, position) = synchronize(&b_app, &object_path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(position["applied_segments_count"], 0);
    let (status, repeated) = synchronize(&b_app, &object_path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(repeated["uploaded_size_bytes"], 0);
    assert_eq!(repeated["recovery_proof_deferred"], false);
    assert_eq!(repeated["applied_segments_count"], 0);
    assert_eq!(repeated["pending_segments_count"], 0);
    let (status, activity) = request(&b_app, Method::GET, "/api/v1/sync/status", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(activity["syncing"], false);
    assert_eq!(activity["available"], true);
    assert!(activity["last_sync_rfc3339"].is_string());
    assert!(activity["pending_operations_count"].is_null());
    assert_eq!(activity["peers"], json!([]));
    {
        let vault = b_state.vault.lock().await;
        let vault = vault.as_ref().unwrap();
        vault.write_file("file-4095", &vec![0x71; 65_537]).unwrap();
        vault.move_file("file-4096", "renamed").unwrap();
        vault.delete_file("file-65536").unwrap();
    }
    assert_eq!(synchronize(&b_app, &object_path).await.0, StatusCode::OK);
    assert_eq!(synchronize(&a_app, &object_path).await.0, StatusCode::OK);
    let vault = a_state.vault.lock().await;
    let vault = vault.as_ref().unwrap();
    assert!(vault.read_file("file-4095").unwrap() == vec![0x71; 65_537]);
    assert!(vault.read_file("renamed").unwrap() == vec![0x5a; 4096]);
    assert!(!vault.exists("file-4096").unwrap());
    assert!(!vault.exists("file-65536").unwrap());
}

#[tokio::test]
async fn damaged_remote_segment_waits_as_not_arrived_and_preserves_visible_file() {
    let temp = tempfile::tempdir().unwrap();
    let a_path = temp.path().join("a");
    let b_path = temp.path().join("b");
    let object_path = temp.path().join("objects");
    std::fs::create_dir(&object_path).unwrap();
    let a = Vault::create(&a_path, "password").unwrap();
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    &b_path,
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    a.write_file("document", b"previous content").unwrap();
    let a_state = app_state(&a_path, a);
    let b_state = app_state(&b_path, b);
    let a_app = authenticated_app(a_state.clone()).await;
    let b_app = authenticated_app(b_state.clone()).await;
    assert_eq!(synchronize(&a_app, &object_path).await.0, StatusCode::OK);
    assert_eq!(synchronize(&b_app, &object_path).await.0, StatusCode::OK);
    let prior_index;
    {
        let vault = b_state.vault.lock().await;
        let b = vault.as_ref().unwrap();
        assert_eq!(b.read_file("document").unwrap(), b"previous content");
    }
    // Publish the content position the read moved before taking the baseline.
    assert_eq!(synchronize(&b_app, &object_path).await.0, StatusCode::OK);
    prior_index = b_state
        .vault
        .lock()
        .await
        .as_ref()
        .unwrap()
        .local_frontier()
        .unwrap();
    let last_sync = b_state.sync_state.lock().await.last_sync;
    // A store that appends keeps one tail per author, so the write may grow an
    // existing file instead of adding one.
    let previous_sizes: std::collections::BTreeMap<_, _> = segment_files(&object_path)
        .into_iter()
        .map(|path| {
            let size = std::fs::metadata(&path).unwrap().len();
            (path, size)
        })
        .collect();
    a_state
        .vault
        .lock()
        .await
        .as_ref()
        .unwrap()
        .write_file("document", &vec![0x81; 65_537])
        .unwrap();
    assert_eq!(synchronize(&a_app, &object_path).await.0, StatusCode::OK);
    let path = segment_files(&object_path)
        .into_iter()
        .find(|path| previous_sizes.get(path) != Some(&std::fs::metadata(path).unwrap().len()))
        .unwrap();
    let original = std::fs::read(&path).unwrap();
    let mut damaged = original.clone();
    damaged[0] ^= 1;
    std::fs::write(&path, damaged).unwrap();
    // A damaged index file has not arrived yet. This directory appends to one
    // tail per author, and a tail that does not parse is ignored as a whole, so
    // the write, locator and position after it are not even listed as pending.
    let (status, waiting) = synchronize(&b_app, &object_path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(waiting["pending_segments_count"], 0);
    assert_eq!(waiting["applied_segments_count"], 0);
    assert_eq!(
        b_state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .local_frontier()
            .unwrap(),
        prior_index
    );
    assert_eq!(
        b_state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .read_file("document")
            .unwrap(),
        b"previous content"
    );
    let activity = b_state.sync_state.lock().await;
    assert!(!activity.syncing);
    assert!(activity.last_sync.is_some() && last_sync.is_some());
    drop(activity);
    std::fs::write(path, original).unwrap();
    let (status, retried) = synchronize(&b_app, &object_path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(retried["applied_segments_count"], 3);
    assert!(
        b_state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .read_file("document")
            .unwrap()
            == vec![0x81; 65_537]
    );
}

#[tokio::test]
async fn canceled_http_request_does_not_ack_early_or_strand_sync_activity() {
    let temp = tempfile::tempdir().unwrap();
    let vault_path = temp.path().join("vault");
    let object_path = temp.path().join("objects");
    std::fs::create_dir(&object_path).unwrap();
    let vault = Vault::create(&vault_path, "password").unwrap();
    vault
        .write_file("document", b"committed local content")
        .unwrap();
    let state = app_state(&vault_path, vault);
    let app = authenticated_app(state.clone()).await;
    let vault_guard = state.vault.lock().await;
    let request_app = app.clone();
    let request_path = object_path.clone();
    let pending = tokio::spawn(async move { synchronize(&request_app, &request_path).await });
    timeout(Duration::from_secs(5), async {
        while !state.sync_state.lock().await.syncing {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        !pending.is_finished(),
        "HTTP acknowledged before acquiring the vault or committing"
    );
    let (status, activity) = request(&app, Method::GET, "/api/v1/sync/status", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(activity["syncing"], true);
    assert_eq!(
        synchronize(&app, &object_path).await.0,
        StatusCode::CONFLICT
    );
    pending.abort();
    let _ = pending.await;
    drop(vault_guard);
    // The canceled request's exchange still runs to completion; the deadline
    // only bounds "never stranded", so it allows for a loaded host.
    timeout(Duration::from_secs(30), async {
        while state.sync_state.lock().await.syncing {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(state.sync_state.lock().await.last_sync.is_some());
    // Genesis/member, write, locator, and sync position, wherever the store
    // keeps them: a tail of an appending store holds several.
    assert_eq!(stored_segment_count(&object_path), 4);
}

#[tokio::test]
async fn a_store_of_another_vault_is_refused_without_replacing_local_content() {
    let temp = tempfile::tempdir().unwrap();
    let a_path = temp.path().join("a");
    let b_path = temp.path().join("b");
    let object_path = temp.path().join("objects");
    std::fs::create_dir(&object_path).unwrap();
    let a = Vault::create(&a_path, "password").unwrap();
    let b = Vault::create(&b_path, "password").unwrap();
    a.write_file("remote-document", &vec![0x29; 65_537])
        .unwrap();
    b.write_file("local-document", b"unchanged local content")
        .unwrap();
    let a_state = app_state(&a_path, a);
    let b_state = app_state(&b_path, b);
    let a_app = authenticated_app(a_state).await;
    let b_app = authenticated_app(b_state.clone()).await;
    assert_eq!(synchronize(&a_app, &object_path).await.0, StatusCode::OK);
    let (status, failure) = synchronize(&b_app, &object_path).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(failure["error"]["code"], "INVALID_REQUEST");
    assert!(
        failure["error"]["message"]
            .as_str()
            .unwrap()
            .contains("another vault")
    );
    let vault = b_state.vault.lock().await;
    let vault = vault.as_ref().unwrap();
    assert_eq!(
        vault.read_file("local-document").unwrap(),
        b"unchanged local content"
    );
    assert!(!vault.exists("remote-document").unwrap());
    assert!(b_state.sync_state.lock().await.last_sync.is_none());
}

#[tokio::test]
async fn locked_vault_and_nested_object_roots_fail_without_publishing() {
    let temp = tempfile::tempdir().unwrap();
    let vault_path = temp.path().join("vault");
    let object_path = temp.path().join("objects");
    std::fs::create_dir(&object_path).unwrap();
    let vault = Vault::create(&vault_path, "password").unwrap();
    vault.write_file("document", b"local content").unwrap();
    let state = app_state(&vault_path, vault);
    let app = authenticated_app(state.clone()).await;
    assert_eq!(
        synchronize(&app, &vault_path).await.0,
        StatusCode::BAD_REQUEST
    );
    assert!(!vault_path.join("i").exists());
    assert_eq!(
        request(&app, Method::POST, "/api/v1/vault/lock", Value::Null)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        synchronize(&app, &object_path).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert!(!object_path.join("i").exists());
    assert!(state.sync_state.lock().await.last_sync.is_none());
}

#[tokio::test]
#[cfg(not(feature = "iroh-p2p"))]
async fn disabled_p2p_routes_fail_explicitly_and_never_persist_plaintext_peers() {
    let temp = tempfile::tempdir().unwrap();
    let vault = Vault::create(temp.path(), "password").unwrap();
    let state = app_state(temp.path(), vault);
    let app = authenticated_app(state.clone()).await;
    for (method, path, body) in [
        (
            Method::POST,
            "/api/v1/sync/start",
            json!({"sync_type": "p2p", "peer_address": "127.0.0.1:1"}),
        ),
        (Method::GET, "/api/v1/sync/node-addr", Value::Null),
        (
            Method::POST,
            "/api/v1/sync/peer",
            json!({"address": "127.0.0.1:1"}),
        ),
        (Method::GET, "/api/v1/sync/peer/example", Value::Null),
        (Method::DELETE, "/api/v1/sync/peer/example", Value::Null),
    ] {
        let (status, body) = request(&app, method, path, body).await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(body["error"]["code"], "UNSUPPORTED");
    }
    assert!(!temp.path().join("p2p_peers.json").exists());
    assert!(!state.sync_state.lock().await.syncing);
}

#[tokio::test]
async fn s3_configuration_secrets_are_redacted_and_unavailable_backend_never_reports_success() {
    let temp = tempfile::tempdir().unwrap();
    let vault = Vault::create(temp.path(), "password").unwrap();
    let state = app_state(temp.path(), vault);
    let app = authenticated_app(state.clone()).await;
    let config = json!({
        "bucket": "fixture-bucket", "region": "us-east-1",
        "credential_ref": {"source": "owner-source", "name": "writer"},
        "endpoint_url": "http://private-user:private-password@127.0.0.1:1",
    });
    let mut with_secrets = config.clone();
    with_secrets["access_key"] = json!("private-access-value");
    with_secrets["secret_key"] = json!("private-secret-value");
    assert!(
        serde_json::from_value::<cipherfs::serve::api::sync::S3SyncConfig>(with_secrets.clone())
            .is_err()
    );
    let rejected = app
        .router
        .clone()
        .oneshot(
            Request::post("/api/v1/sync/start")
                .header("authorization", &app.authorization)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"sync_type":"s3", "s3_config":with_secrets}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let rejected_body = to_bytes(rejected.into_body(), 64 * 1024).await.unwrap();
    assert!(!String::from_utf8_lossy(&rejected_body).contains("private-"));
    let typed: cipherfs::serve::api::sync::S3SyncConfig =
        serde_json::from_value(config.clone()).unwrap();
    let debug = format!("{typed:?}");
    for secret in [
        "private-access-value",
        "private-secret-value",
        "private-user",
        "private-password",
    ] {
        assert!(!debug.contains(secret));
    }
    let (status, response) = request(
        &app,
        Method::POST,
        "/api/v1/sync/start",
        json!({"sync_type": "s3", "s3_config": config}),
    )
    .await;
    #[cfg(not(feature = "s3"))]
    {
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(response["error"]["code"], "UNSUPPORTED");
    }
    #[cfg(feature = "s3")]
    {
        // Configuration is rejected before HTTP: no userinfo and TLS is required by default.
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert!(state.sync_state.lock().await.last_sync.is_none());
    assert!(!response.to_string().contains("private-"));
}

fn test_token() -> String {
    let token = cipherfs::serve::auth::jwt::encode(
        &cipherfs::serve::auth::jwt::JWTClaims {
            sub: "test-session".into(),
            exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
        },
        "fixture-jwt-key",
    )
    .unwrap();
    format!("Bearer {token}")
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_owner_exchange_returns_after_tail_is_store_recoverable() {
    use cipherfs::sync::{DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine};
    let root = tempfile::tempdir().unwrap();
    let source_path = root.path().join("source");
    let source = Vault::create(&source_path, "password").unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("IPC store reader").unwrap();
    let bundle = source.enroll_device(&pending.request().unwrap()).unwrap();
    let reader = pending
        .complete(
            root.path().join("reader"),
            "password",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    let state = app_state(&source_path, source.clone());
    let app = authenticated_app(state).await;
    let body = b"the local owner publishes a recoverable small tail";
    source.write_file("ipc-tail", body).unwrap();
    assert!(source.pending_record_count().unwrap() > 0);
    let directory = root.path().join("store");
    std::fs::create_dir(&directory).unwrap();
    let owner = cipherfs::serve::local_api::LocalClient::discover(&source_path)
        .unwrap()
        .unwrap();
    owner
        .json(
            "POST",
            "/local/command",
            Some(json!({"op":"sync_store","location":{"kind":"directory","path":directory,"cloud_folder":false}})),
        )
        .await
        .unwrap();
    let store =
        Arc::new(DirectoryObjectStore::open(directory, ObjectStoreLimits::default()).unwrap());
    cipherfs::sync::register_store_content_source(&reader, store.clone()).unwrap();
    VaultSyncEngine::new(&reader, store.as_ref())
        .synchronize()
        .unwrap();
    assert_eq!(reader.read_file("ipc-tail").unwrap(), body);
    assert_eq!(
        request(&app, Method::POST, "/api/v1/auth/logout", Value::Null)
            .await
            .0,
        StatusCode::OK
    );
}
