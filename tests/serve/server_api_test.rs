//! Application APIs preserve exact commits, identities and session cancellation.
#![cfg(feature = "sync")]
#![allow(clippy::unwrap_used)]
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use cipherfs::core::{Role, Vault};
use cipherfs::serve::{
    AppState,
    auth::jwt::{self, JWTClaims},
    create_router,
};
use serde_json::{Value, json};
use std::time::Duration;
use tower::ServiceExt;
struct Fixture {
    app: Router,
    core: Vault,
    token: String,
    _root: tempfile::TempDir,
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("vault");
        let core = Vault::create(&path, "pw").unwrap();
        core.set_role(Role::Partial).unwrap();
        let state = AppState::new(path);
        let secret = state.jwt_secret.clone();
        let token = jwt::encode(
            &JWTClaims {
                sub: "session".into(),
                exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
            },
            secret.expose_secret(),
        )
        .unwrap();
        *state.vault.try_lock().unwrap() = Some(core.clone());
        *state.auth_session.try_lock().unwrap() = Some("session".into());
        Self {
            app: create_router(state),
            core,
            token,
            _root: root,
        }
    }
}
async fn request(
    app: &Router,
    token: &str,
    method: &str,
    uri: &str,
    bytes: &[u8],
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if !token.is_empty() {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(bytes.to_vec())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, bytes.to_vec())
}
fn value(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_wait_confirms_content_and_full_timeout_returns_the_committed_identity() {
    let f = Fixture::new();
    let store = f._root.path().join("store");
    std::fs::create_dir(&store).unwrap();
    let add = json!({"path":store,"cloud_folder":false});
    let (status, reply) = request(
        &f.app,
        &f.token,
        "POST",
        "/api/v1/sync/directory-stores",
        add.to_string().as_bytes(),
    )
    .await;
    assert!(status.is_success(), "{}", String::from_utf8_lossy(&reply));
    let (status, reply) = request(
        &f.app,
        &f.token,
        "PUT",
        // The wait includes starting the background service and binding its
        // P2P endpoint; the Windows default-route lookup alone may take five
        // seconds.
        "/api/v1/server/file?path=key&level=store&timeout_ms=20000",
        b"confirmed body",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply)
    );
    let receipt = value(&reply);
    assert_eq!(receipt["status"], "confirmed");
    assert!(
        !receipt["confirmation"]["stores"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let (status, reply) = request(
        &f.app,
        &f.token,
        "PUT",
        "/api/v1/server/file?path=key&level=full_devices&full_devices_count=2&timeout_ms=10",
        b"locally committed",
    )
    .await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    let timed_out = value(&reply);
    agent_first_data::validate_protocol_event(&timed_out).unwrap();
    assert_eq!(timed_out["error"]["code"], "DURABILITY_TIMEOUT");
    assert_eq!(f.core.read_file("key").unwrap(), b"locally committed");
    assert_eq!(
        timed_out["error"]["receipt"]["version"],
        f.core.head("key").unwrap().version.to_string()
    );
    let confirm = json!({"version":timed_out["error"]["receipt"]["version"],"requirement":{"level":"store"},"timeout_ms":5000});
    let (status, reply) = request(
        &f.app,
        &f.token,
        "POST",
        "/api/v1/server/durability",
        confirm.to_string().as_bytes(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply)
    );
    let (status, _) = request(
        &f.app,
        &f.token,
        "PUT",
        "/api/v1/server/file?path=bad&level=full_devices&full_devices_count=0",
        b"never committed",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(f.core.head("bad").is_err());
    f.core.set_local_only_patterns(&["local".into()]).unwrap();
    let (status, _) = request(
        &f.app,
        &f.token,
        "PUT",
        "/api/v1/server/file?path=local&level=store",
        b"never published",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(f.core.head("local").is_err());
    assert_eq!(
        request(&f.app, &f.token, "POST", "/api/v1/seal", b"{}")
            .await
            .0,
        StatusCode::OK
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_reads_writes_and_pins_follow_moves_and_preserve_other_files() {
    let f = Fixture::new();
    let (status, reply) = request(
        &f.app,
        &f.token,
        "PUT",
        "/api/v1/server/file?path=original",
        b"selected",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let receipt = value(&reply);
    let file = f.core.head("original").unwrap().file;
    assert_eq!(receipt["receipt"]["file"], file.to_string());
    f.core.move_file_id(&file, "moved").unwrap();
    f.core.write_file("original", b"other file").unwrap();
    let uri = format!("/api/v1/server/file?file_id={file}");
    let (status, reply) = request(&f.app, &f.token, "GET", &uri, b"").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reply, b"selected");
    let (status, _) = request(&f.app, &f.token, "PUT", &uri, b"new selected").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(f.core.read_file("moved").unwrap(), b"new selected");
    assert_eq!(f.core.read_file("original").unwrap(), b"other file");
    let pin_uri = format!("/api/v1/server/pins?file_id={file}");
    let (status, reply) = request(&f.app, &f.token, "PUT", &pin_uri, b"").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value(&reply)["pinned_files"], json!([file.to_string()]));
    let policy = json!({"pinned_files":[file.to_string()],"prefetch_max_files":8,"prefetch_max_bytes":65536,"heat_ttl_ms":1000});
    let (status, reply) = request(
        &f.app,
        &f.token,
        "PUT",
        "/api/v1/server/cache",
        policy.to_string().as_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value(&reply), policy);
    let (status, reply) = request(&f.app, &f.token, "DELETE", &pin_uri, b"").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value(&reply)["pinned_files"], json!([]));
    let (status, _) = request(&f.app, "", "PUT", &uri, b"unauthorized").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = request(
        &f.app,
        &f.token,
        "PUT",
        &format!("{uri}&path=original"),
        b"ambiguous",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        request(&f.app, &f.token, "POST", "/api/v1/seal", b"{}")
            .await
            .0,
        StatusCode::OK
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sealing_cancels_confirmation_without_hiding_the_prior_local_commit() {
    let f = Fixture::new();
    let app = f.app.clone();
    let token = f.token.clone();
    let pending = tokio::spawn(async move {
        request(&app,&token,"PUT","/api/v1/server/file?path=key&level=full_devices&full_devices_count=2&timeout_ms=3600000",b"committed before seal").await
    });
    let version = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(info) = f.core.head("key") {
                break info.version;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let (status, reply) = request(&f.app, &f.token, "POST", "/api/v1/seal", b"{}").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "seal response: {}",
        String::from_utf8_lossy(&reply)
    );
    let (status, reply) = tokio::time::timeout(Duration::from_secs(5), pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        value(&reply)["error"]["receipt"]["version"],
        version.to_string()
    );
}

#[tokio::test]
async fn invalid_server_options_and_local_replication_never_poll_request_bodies() {
    use std::{
        convert::Infallible,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Poll},
    };
    struct Probe(Arc<AtomicBool>);
    impl http_body::Body for Probe {
        type Data = axum::body::Bytes;
        type Error = Infallible;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            self.0.store(true, Ordering::SeqCst);
            Poll::Ready(None)
        }
    }
    let f = Fixture::new();
    f.core.set_local_only_patterns(&["local".into()]).unwrap();
    for (uri, authenticated, expected) in [
        (
            "/api/v1/server/file?path=bad&level=full_devices&full_devices_count=0",
            true,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/v1/server/file?path=local&level=store",
            true,
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/v1/server/file?path=anonymous",
            false,
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let polled = Arc::new(AtomicBool::new(false));
        let mut request = Request::builder().method("PUT").uri(uri);
        if authenticated {
            request = request.header("authorization", format!("Bearer {}", f.token));
        }
        let response = f
            .app
            .clone()
            .oneshot(request.body(Body::new(Probe(polled.clone()))).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        assert!(!polled.load(Ordering::SeqCst));
    }
}
