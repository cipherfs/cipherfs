//! Real authenticated JSON requests preserve Core facts and transport-layer observations.
#![allow(clippy::unwrap_used)]
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use cipherfs::core::{
    Vault,
    audit::{
        AuditDeliveryState, AuditEntryPoint, AuditEvent, AuditEventKind, AuditMode, AuditOperation,
        AuditOperationLayer, AuditResult,
    },
};
use cipherfs::serve::{
    AppState,
    auth::jwt::{self, JWTClaims},
    create_router,
};
use serde_json::{Value, json};
use tower::ServiceExt;
struct Fixture {
    core: Vault,
    app: Router,
    token: String,
    _root: tempfile::TempDir,
}
impl Fixture {
    fn new() -> Self {
        Self::with_http_mode(None)
    }
    fn with_http_mode(mode: Option<AuditMode>) -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("v");
        let mut core = Vault::create(&path, "pw").unwrap();
        core.write_file("PRIVATE_PATH_CANARY", b"PRIVATE_BODY_CANARY")
            .unwrap();
        if let Some(mode) = mode {
            let mut config = core.audit_config().unwrap();
            config.mode_overrides.insert(AuditEntryPoint::Http, mode);
            core.set_audit_config(config).unwrap();
            core.close().unwrap();
            // A fresh manager keeps the cold-writer failure test independent of
            // the writer used to persist its explicit Required policy.
            core = Vault::open(&path, "pw").unwrap();
        }
        let state = AppState::new(path);
        let subject = "PRIVATE_SESSION_CANARY";
        let token = jwt::encode(
            &JWTClaims {
                sub: subject.into(),
                exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
            },
            state.jwt_secret.expose_secret(),
        )
        .unwrap();
        *state.vault.try_lock().unwrap() = Some(core.clone());
        *state.auth_session.try_lock().unwrap() = Some(subject.into());
        Self {
            core,
            app: create_router(state),
            token,
            _root: root,
        }
    }
    async fn request(&self, method: &str, path: &str, body: Value) -> axum::response::Response {
        self.app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", format!("Bearer {}", self.token))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }
    async fn login(&mut self) {
        // The injected canary session exercises identity redaction above. Store
        // access requires credentials installed by the real login lifecycle;
        // router bootstrap may deliberately skip an unavailable Core lock.
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post("/api/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"password_secret":"pw"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let login: Value = serde_json::from_slice(&body).unwrap();
        self.token = login["token_secret"].as_str().unwrap().to_owned();
    }
    fn events(&self) -> Vec<AuditEvent> {
        self.core
            .local_audit_query_objects()
            .unwrap()
            .into_iter()
            .flat_map(|(_, b)| self.core.decode_audit_segment(&b).unwrap().events)
            .collect()
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn json_body_handoff_and_verified_file_query_share_trusted_identity_without_secrets() {
    let mut f = Fixture::new();
    let file = f.core.get_file_info("PRIVATE_PATH_CANARY").unwrap();
    let units = f.core.content_units("PRIVATE_PATH_CANARY").unwrap();
    assert_eq!(units.len(), 1);
    let unit_hex = hex::encode(units[0]);
    let unit_bytes = serde_json::to_string(&units[0]).unwrap();
    let assert_unit_is_private = |text: &str| {
        assert!(!text.to_ascii_lowercase().contains(&unit_hex));
        assert!(!text.contains(&unit_bytes));
        assert!(!text.contains("\"unit_id\""));
    };
    let response = f
        .request(
            "GET",
            "/api/v1/files/file?path=PRIVATE_PATH_CANARY",
            Value::Null,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        &to_bytes(response.into_body(), 1024).await.unwrap()[..],
        b"PRIVATE_BODY_CANARY"
    );
    let events = f.events();
    let parent = events
        .iter()
        .find(|e| {
            e.operation_layer == AuditOperationLayer::Frontend
                && e.operation == AuditOperation::Read
                && e.event_kind == AuditEventKind::OperationFinished
        })
        .unwrap();
    assert_eq!(parent.delivery_state, AuditDeliveryState::Unknown);
    assert_eq!(parent.output_bytes, None);
    let delivery = events
        .iter()
        .find(|e| {
            e.operation_id == parent.operation_id
                && e.event_kind == AuditEventKind::OperationProgress
        })
        .unwrap();
    assert_eq!(delivery.delivery_state, AuditDeliveryState::Completed);
    assert_eq!(delivery.output_bytes, Some(19));
    assert_eq!(delivery.file_id, Some(file.file));
    assert_eq!(delivery.version_id, Some(file.version));
    let start = events
        .iter()
        .find(|e| {
            e.operation_id == parent.operation_id
                && e.event_kind == AuditEventKind::OperationStarted
        })
        .unwrap();
    assert_eq!(start.operation_layer, AuditOperationLayer::Frontend);
    assert_eq!(parent.file_id, Some(file.file));
    assert_eq!(parent.version_id, Some(file.version));
    assert_eq!(delivery.operation_layer, AuditOperationLayer::Frontend);
    assert!(
        !events
            .iter()
            .any(|e| e.operation_layer == AuditOperationLayer::Core
                && e.operation == AuditOperation::Read)
    );
    assert!(
        events
            .iter()
            .all(|e| e.actor.application_id.as_deref() != Some("PRIVATE_SESSION_CANARY"))
    );
    let decoded = serde_json::to_string(&events).unwrap();
    assert!(!decoded.contains("CANARY"));
    assert_unit_is_private(&decoded);
    f.login().await;
    let response = f.request("POST", "/api/v1/audit/query", json!({"op":"query","query":{"file_id":file.file,"device_id":null,"from_epoch_ms":null,"through_epoch_ms":null,"result":null,"limit_count":100}})).await;
    assert_eq!(response.status(), StatusCode::OK);
    let page: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    assert!(
        page["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["operation_layer"] == "frontend")
    );
    assert_eq!(page["coverage"][0]["remote_tail_confirmed"], false);
    let page = page.to_string();
    assert!(!page.contains("CANARY"));
    assert_unit_is_private(&page);
    let progress = f.request("GET", "/api/v1/sync/progress", Value::Null).await;
    assert_eq!(progress.status(), StatusCode::OK);
    let progress = to_bytes(progress.into_body(), 64 * 1024).await.unwrap();
    assert_unit_is_private(std::str::from_utf8(&progress).unwrap());
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_unconsumed_body_records_cancellation_without_retaining_a_seal_permit() {
    let f = Fixture::new();
    let response = f
        .request(
            "GET",
            "/api/v1/files/file?path=PRIVATE_PATH_CANARY",
            Value::Null,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    drop(response);
    let events = f.events();
    let canceled = events
        .iter()
        .find(|e| {
            e.operation_layer == AuditOperationLayer::Frontend
                && e.event_kind == AuditEventKind::OperationProgress
                && e.result == AuditResult::Cancelled
        })
        .unwrap();
    assert_eq!(canceled.output_bytes, Some(0));
    assert_eq!(canceled.delivery_state, AuditDeliveryState::Unknown);
    let response = f.request("POST", "/api/v1/seal", Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(f.core.is_sealed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn required_writer_failure_is_not_ready_and_operational_diagnostics_stay_available() {
    let f = Fixture::with_http_mode(Some(AuditMode::Required));
    std::fs::rename(
        f._root.path().join("v/audit"),
        f._root.path().join("v/audit-saved"),
    )
    .unwrap();
    std::fs::write(f._root.path().join("v/audit"), b"block directory creation").unwrap();
    let response = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let health: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(health["sealed"], false);
    assert_eq!(health["audit_ready"], false);
    let response = f.request("GET", "/api/v1/audit/status", Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    let status: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(status["accepting"], false);
    assert_eq!(status["degraded"], true);
    assert_eq!(status["last_known"], Value::Null);
    let response = f
        .request(
            "GET",
            "/api/v1/files/file?path=PRIVATE_PATH_CANARY",
            Value::Null,
        )
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("CANARY"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_and_absent_http_credentials_are_unknown_denials_without_target_resolution() {
    use cipherfs::core::audit::AuditIdentityAssurance;
    let f = Fixture::new();
    for header in [
        None,
        Some("Bearer PRIVATE_INVALID_TOKEN_CANARY"),
        Some("Bearer "),
    ] {
        let mut request = Request::builder().uri("/api/v1/files/file?path=PRIVATE_PATH_CANARY");
        if let Some(header) = header {
            request = request.header("authorization", header);
        }
        let response = f
            .app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let events = f.events();
    let denied: Vec<_> = events
        .iter()
        .filter(|e| {
            e.operation_layer == AuditOperationLayer::Frontend
                && e.result == AuditResult::Denied
                && e.event_kind == AuditEventKind::OperationFinished
        })
        .collect();
    assert_eq!(denied.len(), 3);
    for event in denied {
        assert_eq!(event.operation, AuditOperation::Read);
        assert_eq!(
            event.actor.identity_assurance,
            AuditIdentityAssurance::Unknown
        );
        assert!(event.actor.application_id.is_none());
        assert!(event.file_id.is_none());
        assert!(event.version_id.is_none());
        assert!(event.output_bytes.is_none());
    }
    assert!(!serde_json::to_string(&events).unwrap().contains("CANARY"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_and_wrong_password_denials_use_the_live_writer_without_exposing_passwords() {
    use cipherfs::core::audit::AuditIdentityAssurance;
    let f = Fixture::new();
    for password in ["", "PRIVATE_WRONG_PASSWORD_CANARY"] {
        let response = f
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"password_secret":password}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let events = f.events();
    let denied: Vec<_> = events
        .iter()
        .filter(|e| {
            e.operation_layer == AuditOperationLayer::Frontend
                && e.operation == AuditOperation::Unlock
                && e.event_kind == AuditEventKind::OperationFinished
                && e.result == AuditResult::Denied
        })
        .collect();
    assert_eq!(denied.len(), 2);
    for event in denied {
        assert_eq!(
            event.actor.identity_assurance,
            AuditIdentityAssurance::Unknown
        );
        assert!(
            event.actor.application_id.is_none()
                && event.file_id.is_none()
                && event.version_id.is_none()
        );
    }
    assert!(!serde_json::to_string(&events).unwrap().contains("CANARY"));
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_and_progress_polling_records_no_events_while_listings_stay_audited() {
    let f = Fixture::new();
    // Each read of the stream records its own management query; count the rest.
    let access = || {
        f.events()
            .into_iter()
            .filter(|e| {
                !matches!(
                    e.operation,
                    AuditOperation::AuditQuery | AuditOperation::AuditControl
                )
            })
            .count()
    };
    let before = access();
    for _ in 0..5 {
        for path in [
            "/api/v1/sync/progress",
            "/api/v1/sync/status",
            "/api/v1/audit/status",
            "/api/v1/vault/status",
        ] {
            let response = f.request("GET", path, Value::Null).await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
        }
    }
    assert_eq!(access(), before);
    let response = f.request("GET", "/api/v1/files", Value::Null).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(access() > before);
}
