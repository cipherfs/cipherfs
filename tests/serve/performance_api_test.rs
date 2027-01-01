//! Authenticated diagnostics remain bounded, unaudited and independent of Core locks.
#![allow(clippy::unwrap_used)]

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use cipherfs::core::Vault;
use cipherfs::serve::{
    AppState,
    auth::jwt::{self, JWTClaims},
    create_router,
};
use serde_json::Value;
use std::time::Duration;
use tower::ServiceExt;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn statistics_are_authenticated_fast_with_a_busy_vault_and_do_not_grow_audit() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("v");
    let vault = Vault::create(&path, "PRIVATE_PASSWORD_CANARY").unwrap();
    vault
        .write_file("PRIVATE_PATH_CANARY", b"PRIVATE_BODY_CANARY")
        .unwrap();
    vault.flush_audit().unwrap();
    let state = AppState::new(path);
    *state.vault.lock().await = Some(vault.clone());
    *state.auth_session.lock().await = Some("session".into());
    let token = jwt::encode(
        &JWTClaims {
            sub: "session".into(),
            exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
        },
        state.jwt_secret.expose_secret(),
    )
    .unwrap();
    let app = create_router(state.clone());
    let response = app
        .clone()
        .oneshot(
            Request::get("/api/v1/diagnostics/performance")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // Authentication denials remain audited. Only authenticated polling is exempt.
    vault.flush_audit().unwrap();
    let before = vault.audit_status().unwrap().last_durable_event_sequence;
    let _busy_slot = state.vault.lock().await;
    for _ in 0..20 {
        let response = tokio::time::timeout(
            Duration::from_secs(1),
            app.clone().oneshot(
                Request::get("/api/v1/diagnostics/performance")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(!text.contains("CANARY"));
        assert!(!text.contains(&token));
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["core"]["scope"], "process");
        assert!(value["core"]["read"]["completed_count"].is_u64());
        #[cfg(feature = "sync")]
        assert_eq!(value["cloud_reads"]["content"]["worker_limit_count"], 8);
        #[cfg(not(feature = "sync"))]
        assert!(value["cloud_reads"].is_null());
    }
    let response = tokio::time::timeout(
        Duration::from_secs(3),
        app.clone().oneshot(
            Request::get("/api/v1/diagnostics/performance?window_s=1")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    let window: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(window["interval"]["read_rate_bytes_per_s"], 0.0);
    assert!(window["interval"]["elapsed_ms"].as_f64().unwrap() >= 1000.0);
    assert!(window["interval"]["core"]["read"]["mean_elapsed_us"].is_null());
    assert!(window["interval"]["resources"]["read_share_percent"].is_null());
    let invalid = app
        .clone()
        .oneshot(
            Request::get("/api/v1/diagnostics/performance?window_s=0")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    drop(_busy_slot);
    vault.flush_audit().unwrap();
    assert_eq!(
        vault.audit_status().unwrap().last_durable_event_sequence,
        before
    );
    vault.close().unwrap();
}
