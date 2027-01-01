//! Authentication is enforced through the complete router, including revocation.
#![allow(clippy::unwrap_used)]

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode},
};
use cipherfs::serve::{AppState, api::sync::InternalSyncState, create_router};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::Mutex;
use tower::ServiceExt;

fn fixture(path: &std::path::Path) -> AppState {
    AppState {
        vault_path: path.to_owned(),
        vault: Arc::new(Mutex::new(None)),
        jwt_secret: agent_first_data::secret::SecretString::new(
            "private-test-key-with-at-least-32-bytes",
        ),
        auth_session: Arc::new(Mutex::new(None)),
        auth_lifecycle: Default::default(),
        local_api: Default::default(),
        uploads: Default::default(),
        sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
    }
}

async fn request(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let data = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, serde_json::from_slice(&data).unwrap())
}

async fn unlock(app: &Router, password: &str) -> String {
    let (status, body) = request(
        app,
        Method::POST,
        "/api/v1/vault/unlock",
        None,
        json!({"password_secret": password}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["token_secret"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn unknown_api_routes_return_json_not_the_successful_spa_fallback() {
    let directory = tempfile::tempdir().unwrap();
    let app = create_router(fixture(&directory.path().join("vault")));
    let (status, body) = request(
        &app,
        Method::GET,
        "/api/v1/unknown-route",
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "NOT_FOUND");
}

#[tokio::test]
async fn anonymous_forged_expired_and_revoked_tokens_never_access_an_unlocked_vault() {
    let directory = tempfile::tempdir().unwrap();
    let vault_path = directory.path().join("vault");
    std::fs::create_dir(&vault_path).unwrap();
    let state = fixture(&vault_path);
    let app = create_router(state.clone());
    let token = unlock(&app, "password").await;
    for path in [
        "/api/v1/files",
        "/api/v1/vault/info",
        "/api/v1/sync/status",
        "/api/v1/settings",
        "/api/v1/storage/pools",
    ] {
        assert_eq!(
            request(&app, Method::GET, path, None, Value::Null).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request(&app, Method::GET, path, Some("forged"), Value::Null)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/api/v1/files",
            Some(&token),
            Value::Null
        )
        .await
        .0,
        StatusCode::OK
    );
    let expired = cipherfs::serve::auth::jwt::encode(
        &cipherfs::serve::auth::jwt::JWTClaims {
            sub: state.auth_session.lock().await.clone().unwrap(),
            exp: (jiff::Timestamp::now().as_second() - 1) as usize,
        },
        state.jwt_secret.expose_secret(),
    )
    .unwrap();
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/api/v1/files",
            Some(&expired),
            Value::Null
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/api/v1/auth/logout",
            Some(&token),
            Value::Null
        )
        .await
        .0,
        StatusCode::OK
    );
    let fresh = unlock(&app, "password").await;
    assert_ne!(fresh, token);
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/api/v1/files",
            Some(&token),
            Value::Null
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/api/v1/files",
            Some(&fresh),
            Value::Null
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/api/v1/vault/lock",
            Some(&fresh),
            Value::Null
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(state.vault.lock().await.is_none());
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/api/v1/files",
            Some(&fresh),
            Value::Null
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn wrong_password_cannot_recreate_existing_vault_or_replace_active_session() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vault");
    let state = fixture(&path);
    let app = create_router(state.clone());
    let token = unlock(&app, "correct").await;
    state
        .vault
        .lock()
        .await
        .as_ref()
        .unwrap()
        .write_file("secret", b"retained")
        .unwrap();
    for endpoint in ["/api/v1/vault/unlock", "/api/v1/auth/login"] {
        assert_eq!(
            request(
                &app,
                Method::POST,
                endpoint,
                None,
                json!({"password_secret":"wrong"})
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/api/v1/files",
            Some(&token),
            Value::Null
        )
        .await
        .0,
        StatusCode::OK
    );
    request(
        &app,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&token),
        Value::Null,
    )
    .await;
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/api/v1/vault/unlock",
            None,
            json!({"password_secret":"wrong"})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert!(state.vault.lock().await.is_none());
    let reopened = cipherfs::core::Vault::open(&path, "correct").unwrap();
    assert_eq!(reopened.read_file("secret").unwrap(), b"retained");
}

#[tokio::test]
async fn password_commit_revokes_session_and_old_password_while_preserving_content() {
    let directory = tempfile::tempdir().unwrap();
    let state = fixture(&directory.path().join("vault"));
    let app = create_router(state.clone());
    let token = unlock(&app, "old-password").await;
    state
        .vault
        .lock()
        .await
        .as_ref()
        .unwrap()
        .write_file("document", b"content")
        .unwrap();
    let body = json!({"old_password_secret":"wrong", "new_password_secret":"new-password"});
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/api/v1/auth/change-password",
            Some(&token),
            body
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/api/v1/files",
            Some(&token),
            Value::Null
        )
        .await
        .0,
        StatusCode::OK
    );
    let body = json!({"old_password_secret":"old-password", "new_password_secret":"new-password"});
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/api/v1/auth/change-password",
            Some(&token),
            body
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/api/v1/files",
            Some(&token),
            Value::Null
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/api/v1/auth/login",
            None,
            json!({"password_secret":"old-password"})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let fresh = unlock(&app, "new-password").await;
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/api/v1/files",
            Some(&fresh),
            Value::Null
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .read_file("document")
            .unwrap(),
        b"content"
    );
}

#[tokio::test]
async fn version_http_lists_shared_history_and_restores_every_storage_size() {
    let directory = tempfile::tempdir().unwrap();
    let state = fixture(&directory.path().join("vault"));
    let app = create_router(state.clone());
    let token = unlock(&app, "password").await;
    for size_bytes in [0, 4095, 4096, 65_536, 65_537] {
        let path = format!("document-{size_bytes}");
        let data: Vec<_> = (0..size_bytes)
            .map(|position| (position % 251) as u8)
            .collect();
        {
            let guard = state.vault.lock().await;
            let vault = guard.as_ref().unwrap();
            vault.write_file(&path, &data).unwrap();
            vault.write_file(&path, b"replacement").unwrap();
        }
        let (status, history) = request(
            &app,
            Method::GET,
            &format!("/api/v1/versions?path={path}"),
            Some(&token),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let history = history.as_array().unwrap().clone();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0]["is_current"], true);
        assert_eq!(history[0]["size_bytes"], 11);
        assert_eq!(history[1]["size_bytes"], size_bytes);
        assert!(
            history[1]["origin_name"]
                .as_str()
                .unwrap()
                .starts_with("device-")
        );
        let version = history[1]["version"].as_str().unwrap().to_owned();
        let (status, _) = request(
            &app,
            Method::POST,
            "/api/v1/versions/restore",
            Some(&token),
            json!({"version":"not-a-version"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, restored) = request(
            &app,
            Method::POST,
            "/api/v1/versions/restore",
            Some(&token),
            json!({"version":version}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{restored}");
        assert_eq!(restored["status"], "restored");
        assert_eq!(
            state
                .vault
                .lock()
                .await
                .as_ref()
                .unwrap()
                .read_file(&path)
                .unwrap(),
            data
        );
        let (_, history) = request(
            &app,
            Method::GET,
            &format!("/api/v1/versions?path={path}"),
            Some(&token),
            Value::Null,
        )
        .await;
        assert_eq!(history.as_array().unwrap().len(), 3);
    }
    let (status, info) = request(
        &app,
        Method::GET,
        "/api/v1/vault/info",
        Some(&token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(info["files_count"], 5);
    assert_eq!(info["size_bytes"], 0 + 4095 + 4096 + 65_536 + 65_537);
}

#[tokio::test]
async fn recovery_key_is_shown_once_and_resets_a_forgotten_password() {
    let directory = tempfile::tempdir().unwrap();
    let state = fixture(&directory.path().join("vault"));
    let app = create_router(state.clone());
    let (status, created) = request(
        &app,
        Method::POST,
        "/api/v1/vault/unlock",
        None,
        json!({"password_secret": "forgotten"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let recovery_key = created["recovery_key_secret"].as_str().unwrap().to_owned();
    let token = created["token_secret"].as_str().unwrap().to_owned();
    assert!(created["expires_at_rfc3339"].is_string());
    let logged = agent_first_data::Redactor::new()
        .value(&created)
        .to_string();
    assert!(!logged.contains(&token));
    assert!(!logged.contains(&recovery_key));
    let (status, body) = request(
        &app,
        Method::POST,
        "/api/v1/vault/recovery-key",
        Some(&token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let reset = json!({"recovery_key_secret": recovery_key, "new_password_secret": "new"});
    // Resetting needs the vault locked first.
    let (status, _) = request(
        &app,
        Method::POST,
        "/api/v1/vault/reset-password",
        None,
        reset.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = request(
        &app,
        Method::POST,
        "/api/v1/vault/lock",
        Some(&token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = request(
        &app,
        Method::POST,
        "/api/v1/vault/reset-password",
        None,
        json!({"recovery_key_secret": "0000", "new_password_secret": "new"}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = request(
        &app,
        Method::POST,
        "/api/v1/vault/reset-password",
        None,
        reset,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("recovery_key_secret").is_none());
    let session = body["token_secret"].as_str().unwrap().to_owned();
    let (status, _) = request(
        &app,
        Method::GET,
        "/api/v1/vault/info",
        Some(&session),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = request(
        &app,
        Method::POST,
        "/api/v1/vault/lock",
        Some(&session),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = request(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        json!({"password_secret": "forgotten"}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = request(
        &app,
        Method::POST,
        "/api/v1/auth/login",
        None,
        json!({"password_secret": "new"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Opening an existing vault never shows the recovery key.
    assert!(body.get("recovery_key_secret").is_none());
}
