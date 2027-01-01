//! Devices, safe removal and this device's role and pins over HTTP.
#![allow(clippy::unwrap_used)]

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use cipherfs::core::{Role, Vault};
use cipherfs::serve::{
    AppState,
    api::sync::InternalSyncState,
    auth::jwt::{self, JWTClaims},
    create_router,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::Mutex;
use tower::ServiceExt;

async fn call(
    app: &Router,
    token: &str,
    method: Method,
    uri: &str,
    body: Value,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn devices_safe_removal_and_device_settings() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("vault");
    let vault = Vault::create(&path, "password").unwrap();
    let observer = vault.clone();
    vault.write_file("notes/only-here", b"local").unwrap();
    let secret = "devices-test-secret-with-at-least-thirty-two-bytes";
    let token = jwt::encode(
        &JWTClaims {
            sub: "test-session".into(),
            exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
        },
        secret,
    )
    .unwrap();
    let app = create_router(AppState {
        vault_path: path,
        vault: Arc::new(Mutex::new(Some(vault))),
        jwt_secret: agent_first_data::secret::SecretString::new(secret),
        auth_session: Arc::new(Mutex::new(Some("test-session".into()))),
        auth_lifecycle: Default::default(),
        local_api: Default::default(),
        uploads: Default::default(),
        sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
    });

    let (status, devices) = call(&app, &token, Method::GET, "/api/v1/devices", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let devices = devices.as_array().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["is_self"], true);
    assert_eq!(devices[0]["recovery_pending"], false);
    assert_eq!(devices[0]["role"], "full");

    let (status, safe) = call(
        &app,
        &token,
        Method::GET,
        "/api/v1/safe-to-remove",
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(safe["safe"], false);
    assert_eq!(safe["versions"][0]["path"], "notes/only-here");

    let (status, settings) = call(
        &app,
        &token,
        Method::PUT,
        "/api/v1/settings/device",
        json!({"role": "partial", "pinned_directories": ["/notes/"], "read_cache_max_bytes": 4096}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settings["role"], "partial");
    assert_eq!(settings["pinned_directories"], json!(["notes"]));
    assert_eq!(settings["read_cache_max_bytes"], 4096);
    assert_eq!(observer.role().unwrap(), Role::Partial);
    let (_, settings) = call(
        &app,
        &token,
        Method::GET,
        "/api/v1/settings/device",
        Value::Null,
    )
    .await;
    assert_eq!(settings["role"], "partial");
    assert_eq!(settings["read_cache_max_bytes"], 4096);
    for update in [
        json!({"read_cache_max_bytes": null}),
        json!({"pinned_directories": ["notes"]}),
    ] {
        let (status, settings) =
            call(&app, &token, Method::PUT, "/api/v1/settings/device", update).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            settings["read_cache_max_bytes"], 4096,
            "null and omitted budgets preserve the current value"
        );
    }
    let (status, settings) = call(
        &app,
        &token,
        Method::PUT,
        "/api/v1/settings/device",
        json!({"read_cache_max_bytes": 0}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settings["read_cache_max_bytes"], 0);
    let (_, settings) = call(
        &app,
        &token,
        Method::GET,
        "/api/v1/settings/device",
        Value::Null,
    )
    .await;
    assert_eq!(settings["read_cache_max_bytes"], 0);
    let (status, _) = call(
        &app,
        &token,
        Method::PUT,
        "/api/v1/settings/device",
        json!({"role": "archive"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let pending = cipherfs::core::vault::PendingDevice::new("peer").unwrap();
    let bundle = observer.enroll_device(&pending.request().unwrap()).unwrap();
    let peer = pending
        .complete(
            temp.path().join("peer"),
            "pw",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    let (status, _) = call(
        &app,
        &token,
        Method::POST,
        "/api/v1/devices/revoke",
        json!({"device": observer.device_id().unwrap().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, revoked) = call(
        &app,
        &token,
        Method::POST,
        "/api/v1/devices/revoke",
        json!({"device": peer.device_id().unwrap().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        revoked["notice"]
            .as_str()
            .unwrap()
            .contains("rotate store credentials")
    );
    let (_, devices) = call(&app, &token, Method::GET, "/api/v1/devices", Value::Null).await;
    assert_eq!(
        devices
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["device"] == peer.device_id().unwrap().to_string())
            .unwrap()["revoked"],
        true
    );
}

#[cfg(feature = "iroh-p2p")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_pairing_requires_explicit_sas_consumes_requests_and_cancel_closes_connection() {
    use cipherfs::sync::RelayConfig;
    use cipherfs::sync::pairing::PairingListener;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("vault");
    let vault = Vault::create(&path, "password").unwrap();
    let observer = vault.clone();
    let secret = "pairing-test-secret-with-at-least-thirty-two-bytes";
    let token = jwt::encode(
        &JWTClaims {
            sub: "pair-session".into(),
            exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
        },
        secret,
    )
    .unwrap();
    let app = create_router(AppState {
        vault_path: path,
        vault: Arc::new(Mutex::new(Some(vault))),
        jwt_secret: agent_first_data::secret::SecretString::new(secret),
        auth_session: Arc::new(Mutex::new(Some("pair-session".into()))),
        auth_lifecycle: Default::default(),
        local_api: Default::default(),
        uploads: Default::default(),
        sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
    });
    for case in 0..3 {
        let listener = PairingListener::new(
            format!("peer-{case}"),
            RelayConfig::no_relay(),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
        .unwrap();
        let ticket = listener.ticket_text().unwrap();
        let incoming = tokio::spawn(listener.incoming());
        let (status, started) = call(
            &app,
            &token,
            Method::POST,
            "/api/v1/devices/pairing/start",
            json!({"ticket_secret": ticket.expose_secret(), "direct": true}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let receiver = incoming.await.unwrap().unwrap();
        assert_eq!(started["sas_secret"], receiver.sas());
        assert_eq!(
            observer.members().unwrap().len(),
            if case == 2 { 2 } else { 1 }
        );
        let path = temp.path().join(format!("joined-{case}"));
        let receiving = tokio::spawn(async move { receiver.complete(path, "own password").await });
        let id = started["pairing_id"].as_str().unwrap();
        if case == 2 {
            let (status, cancelled) = call(
                &app,
                &token,
                Method::POST,
                "/api/v1/devices/pairing/cancel",
                json!({"pairing_id": id}),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(cancelled, true);
        } else {
            let sas = if case == 0 {
                if started["sas_secret"] == "000000" {
                    "111111"
                } else {
                    "000000"
                }
            } else {
                started["sas_secret"].as_str().unwrap()
            };
            let (status, _) = call(
                &app,
                &token,
                Method::POST,
                "/api/v1/devices/pairing/confirm",
                json!({"pairing_id": id, "confirmed_sas_secret": sas}),
            )
            .await;
            assert_eq!(
                status,
                if case == 0 {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::OK
                }
            );
        }
        let result = tokio::time::timeout(std::time::Duration::from_secs(3), receiving)
            .await
            .unwrap()
            .unwrap();
        if case == 1 {
            assert!(result.is_ok());
        } else {
            assert!(result.is_err());
        }
        let (status, _) = call(
            &app,
            &token,
            Method::POST,
            "/api/v1/devices/pairing/confirm",
            json!({"pairing_id": id, "confirmed_sas_secret": started["sas_secret"]}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(observer.members().unwrap().len(), 2);
}
