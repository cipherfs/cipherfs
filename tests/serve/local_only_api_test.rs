//! Local-only entries through the HTTP API: policy lists, listing flags and forced publication.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use cipherfs::serve::api::sync::InternalSyncState;
use cipherfs::serve::{AppState, create_router};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const SECRET: &str = "local-only-secret-with-at-least-thirty-two-bytes";

fn token() -> String {
    let token = cipherfs::serve::auth::jwt::encode(
        &cipherfs::serve::auth::jwt::JWTClaims {
            sub: "session".into(),
            exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
        },
        SECRET,
    )
    .unwrap();
    format!("Bearer {token}")
}

fn app() -> (axum::Router, cipherfs::core::Vault, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault");
    let vault = cipherfs::core::Vault::create(&path, "pw").unwrap();
    vault.publish_factory_policy().unwrap();
    let observer = vault.clone();
    let router = create_router(AppState {
        vault_path: path,
        vault: Arc::new(tokio::sync::Mutex::new(Some(vault))),
        jwt_secret: agent_first_data::secret::SecretString::new(SECRET),
        auth_session: Arc::new(tokio::sync::Mutex::new(Some("session".into()))),
        auth_lifecycle: Default::default(),
        local_api: Default::default(),
        uploads: Default::default(),
        sync_state: Arc::new(tokio::sync::Mutex::new(InternalSyncState::new())),
    });
    (router, observer, dir)
}

async fn call(
    app: &axum::Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Body,
    json_body: bool,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", token())
        .header(
            "Content-Type",
            if json_body {
                "application/json"
            } else {
                "application/octet-stream"
            },
        );
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn upload(app: &axum::Router, path: &str, headers: &[(&str, &str)]) -> StatusCode {
    call(
        app,
        Method::PUT,
        &format!("/api/v1/files/file?path={path}"),
        headers,
        Body::from("content"),
        false,
    )
    .await
    .0
}

#[tokio::test]
async fn policy_routes_carry_and_preserve_the_local_only_lists() {
    let (app, observer, _dir) = app();
    let get = || {
        call(
            &app,
            Method::GET,
            "/api/v1/policy",
            &[],
            Body::empty(),
            false,
        )
    };
    let (status, policy) = get().await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(policy["local_only_patterns"][0], ".DS_Store");
    assert_eq!(policy["local_only_rule_files"], json!([".cipherfs-local"]));
    // A plain day update keeps the published lists.
    let put = |body: Value| {
        call(
            &app,
            Method::PUT,
            "/api/v1/policy",
            &[],
            Body::from(body.to_string()),
            true,
        )
    };
    let (status, updated) =
        put(json!({"key_epoch_rotation_ms": 2592000000u64, "recovery_notice_ms": 604800000u64}))
            .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        updated["local_only_patterns"],
        policy["local_only_patterns"]
    );
    // Replace the lists; an update without them keeps the new values.
    let (status, updated) = put(json!({
        "key_epoch_rotation_ms": 2592000000u64,
        "recovery_notice_ms": 604800000u64,
        "local_only_patterns": ["*.o", "target/"],
        "local_only_rule_files": [".ignore-here"]
    }))
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["local_only_patterns"], json!(["*.o", "target/"]));
    let (_, kept) =
        put(json!({"key_epoch_rotation_ms": 5184000000u64, "recovery_notice_ms": 604800000u64}))
            .await;
    assert_eq!(kept["local_only_rule_files"], json!([".ignore-here"]));
    assert_eq!(
        observer.vault_policy().unwrap().local_only_patterns,
        ["*.o", "target/"]
    );
    // Invalid patterns fail before publication.
    let (status, _) = put(json!({
        "key_epoch_rotation_ms": 5184000000u64,
        "recovery_notice_ms": 604800000u64,
        "local_only_patterns": ["{unclosed"]
    }))
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        observer.vault_policy().unwrap().local_only_patterns,
        ["*.o", "target/"]
    );
}

#[tokio::test]
async fn listings_flag_local_only_entries_and_forced_publication_bypasses_the_rules() {
    let (app, observer, _dir) = app();
    assert_eq!(upload(&app, ".DS_Store", &[]).await, StatusCode::OK);
    assert_eq!(upload(&app, "kept.txt", &[]).await, StatusCode::OK);
    assert_eq!(
        upload(&app, "._forced", &[("X-CipherFS-Publish", "force")]).await,
        StatusCode::OK
    );
    assert_eq!(
        upload(&app, "._bad", &[("X-CipherFS-Publish", "always")]).await,
        StatusCode::BAD_REQUEST
    );
    let (status, listing) = call(
        &app,
        Method::GET,
        "/api/v1/files?path=/",
        &[],
        Body::empty(),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let flags: Vec<(String, bool)> = listing["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["path"].as_str().unwrap().to_owned(),
                entry["local_only"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        flags,
        [
            (".DS_Store".to_owned(), true),
            ("._forced".to_owned(), false),
            ("kept.txt".to_owned(), false)
        ]
    );
    let (_, info) = call(
        &app,
        Method::GET,
        "/api/v1/files/info?path=.DS_Store",
        &[],
        Body::empty(),
        false,
    )
    .await;
    assert_eq!(info["local_only"], true);
    let (_, info) = call(
        &app,
        Method::GET,
        "/api/v1/files/info?path=kept.txt",
        &[],
        Body::empty(),
        false,
    )
    .await;
    assert_eq!(info["local_only"], false);
    // Directories follow the same rule and header.
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/v1/files/directory",
        &[],
        Body::from(json!({"path": "/", "name": "Thumbs.db"}).to_string()),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &app,
        Method::POST,
        "/api/v1/files/directory",
        &[("X-CipherFS-Publish", "force")],
        Body::from(json!({"path": "/", "name": "desktop.ini"}).to_string()),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(observer.get_entry_info("Thumbs.db").unwrap().local_only);
    assert!(!observer.get_entry_info("desktop.ini").unwrap().local_only);
}
