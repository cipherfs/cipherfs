//! Real local QUIC peers with HTTP metadata sync and range playback.
//! Background peers are saved encrypted on this client and resume after login.
#![cfg(feature = "iroh-p2p")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode},
};
use cipherfs::core::{Vault, VaultWriteOptions, chunking::ChunkingStrategy};
use cipherfs::serve::{AppState, api::sync::InternalSyncState, create_router};
use cipherfs::sync::{P2pSyncNode, RelayConfig};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use tokio::{
    sync::Mutex,
    time::{Duration, timeout},
};
use tower::ServiceExt;

fn state(path: &Path, vault: Vault) -> AppState {
    AppState {
        vault_path: path.to_owned(),
        vault: Arc::new(Mutex::new(Some(vault))),
        auth_session: Arc::new(Mutex::new(Some("test-session".into()))),
        auth_lifecycle: Default::default(),
        local_api: Default::default(),
        uploads: Default::default(),
        jwt_secret: agent_first_data::secret::SecretString::new("fixture-jwt-key"),
        sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
    }
}

fn token() -> String {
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

async fn json_request(
    app: &Router,
    method: Method,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    authorized_request(app, method, path, body, &token()).await
}

async fn authorized_request(
    app: &Router,
    method: Method,
    path: &str,
    body: Value,
    authorization: &str,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", authorization)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2p_http_sync_keeps_content_source_for_range_playback_and_closes_it_on_logout() {
    let temp = tempfile::tempdir().unwrap();
    let source = Arc::new(Vault::create(temp.path().join("source"), "password").unwrap());
    source
        .set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 64 * 1024,
            },
            ..VaultWriteOptions::default()
        })
        .unwrap();
    let video = (0..3 * 64 * 1024)
        .map(|index| (index / 4096) as u8)
        .collect::<Vec<_>>();
    source.write_file("video", &video).unwrap();
    let ids = source.content_units("video").unwrap();
    assert_eq!(ids.len(), 3);
    let replica_path = temp.path().join("replica");
    let replica = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&source).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    &replica_path,
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    // Compare a completed signed exchange before testing range playback.
    let mut publication = replica.write_options().unwrap();
    publication.publisher.publish_window_ms = 0;
    replica.set_write_options(publication).unwrap();
    replica
        .set_role(cipherfs::core::index::Role::Partial)
        .unwrap();
    let replica_clone = replica.clone();
    let state = state(&replica_path, replica);
    let app = create_router(state.clone());
    let peer = timeout(
        Duration::from_secs(30),
        P2pSyncNode::bind(source.clone(), RelayConfig::no_relay()),
    )
    .await
    .unwrap()
    .unwrap();
    let address = peer.node_addr().await.unwrap();
    let (status, result) = timeout(
        Duration::from_secs(90),
        json_request(
            &app,
            Method::POST,
            "/api/v1/sync/start",
            json!({
                "sync_type": "p2p", "peer_address": cipherfs::sync::node_addr_to_json(&address).unwrap(),
            }),
        ),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["status"], "sync_completed");
    assert_eq!(result["sync_type"], "p2p");
    assert_eq!(
        replica_clone.local_frontier().unwrap(),
        source.local_frontier().unwrap()
    );
    assert_eq!(
        replica_clone
            .export_segments_since(&[])
            .unwrap()
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>(),
        source
            .export_segments_since(&[])
            .unwrap()
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
    );
    assert!(replica_clone.exists("video").unwrap());
    for id in &ids {
        assert!(replica_clone.get_cached_ciphertext(id).unwrap().is_none());
    }
    let retained_node = state.sync_state.lock().await.background.clone().unwrap();
    let response = timeout(
        Duration::from_secs(30),
        app.clone().oneshot(
            Request::builder()
                .uri("/api/v1/files/file?path=video")
                .header("authorization", token())
                .header("range", "bytes=65543-65554")
                .body(Body::empty())
                .unwrap(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        to_bytes(response.into_body(), 4096).await.unwrap().as_ref(),
        &video[65543..65555]
    );
    assert!(
        replica_clone
            .get_cached_ciphertext(&ids[0])
            .unwrap()
            .is_none()
    );
    assert!(
        replica_clone
            .get_cached_ciphertext(&ids[1])
            .unwrap()
            .is_some()
    );
    assert!(
        replica_clone
            .get_cached_ciphertext(&ids[2])
            .unwrap()
            .is_none()
    );
    let full_body = timeout(Duration::from_secs(30), async {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/files/file?path=video")
                    .header("authorization", token())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        to_bytes(response.into_body(), video.len()).await.unwrap()
    })
    .await
    .unwrap();
    assert_eq!(full_body.as_ref(), video.as_slice());
    for id in &ids {
        assert!(replica_clone.get_cached_ciphertext(id).unwrap().is_some());
    }
    let (status, address_response) =
        json_request(&app, Method::GET, "/api/v1/sync/node-addr", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert!(address_response["node_address"].is_object());
    let public_address =
        cipherfs::sync::node_addr_from_json(&address_response["node_address"].to_string()).unwrap();
    assert_eq!(public_address.node_id, retained_node.node_id());
    assert_eq!(
        address_response["node_id"],
        cipherfs::sync::node_id_to_text(&public_address.node_id)
    );
    assert_eq!(
        address_response["node_address"]["node_id"],
        address_response["node_id"]
    );
    let (status, _) = timeout(
        Duration::from_secs(30),
        json_request(&app, Method::POST, "/api/v1/vault/lock", Value::Null),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert!(state.sync_state.lock().await.background.is_none());
    assert!(state.vault.lock().await.is_none());
    assert!(!replica_clone.info().unlocked);
    assert!(replica_clone.read_file("video").is_err());
    assert!(retained_node.synchronize(address).await.is_err());
    peer.shutdown().await.unwrap();
}

#[tokio::test]
async fn malformed_peer_address_fails_without_binding_a_runtime_node() {
    let temp = tempfile::tempdir().unwrap();
    let vault = Vault::create(temp.path().join("vault"), "password").unwrap();
    let device = vault.device_id().unwrap();
    let state = state(&temp.path().join("vault"), vault);
    let app = create_router(state.clone());
    let (status, body) = json_request(
        &app,
        Method::POST,
        "/api/v1/sync/start",
        json!({
            "sync_type": "p2p", "peer_address": "127.0.0.1:1",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let activity = state.sync_state.lock().await;
    assert!(!activity.syncing);
    assert!(activity.background.is_none());
    assert!(activity.last_sync.is_none());
    drop(activity);
    let node_id = cipherfs::sync::node_id_from_text(&device.to_string()).unwrap();
    let public: Value = serde_json::from_str(
        &cipherfs::sync::node_addr_to_json(&cipherfs::sync::NodeAddr::new(node_id)).unwrap(),
    )
    .unwrap();
    for invalid in [
        device.to_hex(),
        format!("ed25519-{device}"),
        format!("x-wing-{device}"),
        format!("b3-{device}"),
        "0OIl".into(),
    ] {
        let mut malformed = public.clone();
        malformed["node_id"] = Value::String(invalid.clone());
        let route = malformed.to_string();
        for (path, body) in [
            (
                "/api/v1/sync/start",
                json!({ "sync_type": "p2p", "peer_address": route }),
            ),
            ("/api/v1/sync/peer", json!({ "address": route })),
        ] {
            let (status, body) = json_request(&app, Method::POST, path, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
        let (status, _) = json_request(
            &app,
            Method::DELETE,
            &format!("/api/v1/sync/peer/{invalid}"),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let activity = state.sync_state.lock().await;
        assert!(!activity.syncing);
        assert!(activity.background.is_none());
        assert!(activity.last_sync.is_none());
        drop(activity);
        assert!(
            state
                .vault
                .lock()
                .await
                .as_ref()
                .unwrap()
                .local_sync_peers()
                .unwrap()
                .is_empty()
        );
    }
}

async fn wait_until<F: std::future::Future<Output = bool>>(
    what: &str,
    mut condition: impl FnMut() -> F,
) {
    timeout(Duration::from_secs(60), async {
        while !condition().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn saved_peers_sync_in_background_and_resume_after_login() {
    let temp = tempfile::tempdir().unwrap();
    let source = Arc::new(Vault::create(temp.path().join("source"), "password").unwrap());
    source.write_file("from-source", b"origin").unwrap();
    let replica_path = temp.path().join("replica");
    let replica = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&source).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    &replica_path,
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    let state = state(&replica_path, replica);
    let app = create_router(state.clone());
    let peer = P2pSyncNode::bind(source.clone(), RelayConfig::no_relay())
        .await
        .unwrap();
    let address = cipherfs::sync::node_addr_to_json(&peer.node_addr().await.unwrap()).unwrap();
    let peer_id = cipherfs::sync::node_id_to_text(&peer.node_id());
    assert_eq!(peer_id.len(), 52);
    assert_eq!(
        cipherfs::sync::node_addr_from_json(&address)
            .unwrap()
            .node_id,
        peer.node_id()
    );

    let (status, added) = json_request(
        &app,
        Method::POST,
        "/api/v1/sync/peer",
        json!({ "address": address }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(added["id"], peer_id);

    // Pulled without a manual synchronize call.
    let replica_vault = state.vault.lock().await.clone().unwrap();
    wait_until("the source file", || {
        let replica_vault = replica_vault.clone();
        async move { replica_vault.exists("from-source").unwrap() }
    })
    .await;
    // A web write wakes the peer loop and reaches the source.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/files/file?path=from-web")
                .header("authorization", token())
                .body(Body::from("pushed"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    wait_until("the web file", || {
        let source = source.clone();
        async move { source.exists("from-web").unwrap() }
    })
    .await;
    let (_, status) = json_request(&app, Method::GET, "/api/v1/sync/status", Value::Null).await;
    assert_eq!(status["peers"].as_array().unwrap().len(), 1, "{status}");
    assert_eq!(status["peers"][0]["id"], peer_id);
    assert_eq!(status["peers"][0]["address"], address);

    // This node cannot be its own peer.
    let own = state.sync_state.lock().await.background.clone().unwrap();
    let own_address = cipherfs::sync::node_addr_to_json(&own.node_addr().await.unwrap()).unwrap();
    drop(own);
    let (status, _) = json_request(
        &app,
        Method::POST,
        "/api/v1/sync/peer",
        json!({ "address": own_address }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Locking stops the node; logging in again resumes the saved peer. The
    // database reopens only after every handle to it has been dropped.
    drop(replica_vault);
    let (status, _) = json_request(&app, Method::POST, "/api/v1/vault/lock", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert!(state.sync_state.lock().await.background.is_none());
    let (status, login) = authorized_request(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        json!({ "password_secret": "password" }),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{login}");
    let session = format!("Bearer {}", login["token_secret"].as_str().unwrap());
    wait_until("the resumed peer loop", || {
        let state = state.clone();
        async move {
            let background = state.sync_state.lock().await.background.clone();
            match background {
                Some(background) => background
                    .status()
                    .await
                    .iter()
                    .any(|status| status.successful_sync_count > 0),
                None => false,
            }
        }
    })
    .await;

    let path = format!("/api/v1/sync/peer/{peer_id}");
    // A completed exchange may already have started the next notified round.
    // Observe the successful HTTP state instead of assuming it remains idle.
    let info = timeout(Duration::from_secs(60), async {
        loop {
            let (status, info) =
                authorized_request(&app, Method::GET, &path, Value::Null, &session).await;
            assert_eq!(status, StatusCode::OK, "{info}");
            if info["status"] == "synced" {
                break info;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("The resumed peer must report a completed successful exchange");
    assert_eq!(info["status"], "synced");
    let (status, _) = authorized_request(&app, Method::DELETE, &path, Value::Null, &session).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = authorized_request(&app, Method::DELETE, &path, Value::Null, &session).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, status) = authorized_request(
        &app,
        Method::GET,
        "/api/v1/sync/status",
        Value::Null,
        &session,
    )
    .await;
    assert!(status["peers"].as_array().unwrap().is_empty(), "{status}");

    let (status, _) = authorized_request(
        &app,
        Method::POST,
        "/api/v1/vault/lock",
        Value::Null,
        &session,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    peer.shutdown().await.unwrap();
}
