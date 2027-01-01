//! Authenticated settings routes report real capabilities and never persist ignored preferences.
#![allow(clippy::unwrap_used)]

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use cipherfs::core::Vault;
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

struct Fixture {
    _temp: tempfile::TempDir,
    state: AppState,
    app: Router,
    token: String,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("vault");
        let vault = Vault::create(&path, "password").unwrap();
        vault.write_file("document", b"stored content").unwrap();
        let secret = "settings-test-secret-with-at-least-thirty-two-bytes";
        let token = jwt::encode(
            &JWTClaims {
                sub: "test-session".into(),
                exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
            },
            secret,
        )
        .unwrap();
        let state = AppState {
            vault_path: path,
            vault: Arc::new(Mutex::new(Some(vault))),
            jwt_secret: agent_first_data::secret::SecretString::new(secret),
            auth_session: Arc::new(Mutex::new(Some("test-session".into()))),
            auth_lifecycle: Default::default(),
            local_api: Default::default(),
            uploads: Default::default(),
            sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
        };
        let app = create_router(state.clone());
        Self {
            _temp: temp,
            state,
            app,
            token,
        }
    }

    async fn call(&self, method: Method, body: Body, authenticated: bool) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri("/api/v1/settings")
            .header(header::CONTENT_TYPE, "application/json");
        if authenticated {
            request = request.header(header::AUTHORIZATION, format!("Bearer {}", self.token));
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }
}

#[tokio::test]
async fn actual_capabilities_are_feature_accurate() {
    let fixture = Fixture::new();
    let (status, result) = fixture.call(Method::GET, Body::empty(), true).await;
    assert_eq!(status, StatusCode::OK);
    let mut backends = Vec::new();
    if cfg!(feature = "sync") {
        backends.push("directory");
    }
    if cfg!(feature = "s3") {
        backends.push("s3");
    }
    if cfg!(feature = "webdav") {
        backends.push("webdav");
    }
    if cfg!(feature = "iroh-p2p") {
        backends.push("p2p");
    }
    assert_eq!(
        result,
        json!({
            "client_encryption": "XChaCha20-Poly1305",
            "password_wrapping": "Argon2id",
            "automatic_storage_optimization": true,
            "version_snapshots_supported": true,
            "sync_backends": backends,
        })
    );
}

#[tokio::test]
async fn capabilities_require_a_live_authenticated_session() {
    let fixture = Fixture::new();
    assert_eq!(
        fixture.call(Method::GET, Body::empty(), false).await.0,
        StatusCode::UNAUTHORIZED
    );
    *fixture.state.auth_session.lock().await = None;
    assert_eq!(
        fixture.call(Method::GET, Body::empty(), true).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn unavailable_storage_pools_never_report_capacity_or_touch_supplied_directories() {
    let fixture = Fixture::new();
    let foreign_directory = fixture._temp.path().join("foreign");
    std::fs::create_dir(&foreign_directory).unwrap();
    let sentinel_path = foreign_directory.join(".cipherfs_test");
    std::fs::write(&sentinel_path, b"must not be replaced by a health probe").unwrap();
    let body = json!({
        "pool_type": "local",
        "path": foreign_directory,
        "priority": 1,
    });
    for (method, path) in [
        (Method::POST, "/api/v1/storage/pools"),
        (Method::GET, "/api/v1/storage/pools"),
        (Method::DELETE, "/api/v1/storage/pools/arbitrary-id"),
    ] {
        for authenticated in [false, true] {
            let mut request = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json");
            if authenticated {
                request =
                    request.header(header::AUTHORIZATION, format!("Bearer {}", fixture.token));
            }
            let response = fixture
                .app
                .clone()
                .oneshot(request.body(Body::from(body.to_string())).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                if authenticated {
                    StatusCode::NOT_IMPLEMENTED
                } else {
                    StatusCode::UNAUTHORIZED
                }
            );
            if authenticated {
                let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
                let error: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(error["error"]["code"], "UNSUPPORTED");
            }
        }
    }
    assert_eq!(
        std::fs::read(sentinel_path).unwrap(),
        b"must not be replaced by a health probe"
    );
    assert_eq!(std::fs::read_dir(foreign_directory).unwrap().count(), 1);
    assert_eq!(
        fixture
            .state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .read_file("document")
            .unwrap(),
        b"stored content"
    );
}
