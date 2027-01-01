//! Real authenticated Axum routes over actual encrypted Vault storage.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    http::{Method, Request, StatusCode, header},
    response::Response,
};
use cipherfs::core::Vault;
use cipherfs::serve::{
    AppState,
    api::sync::InternalSyncState,
    auth::jwt::{self, JWTClaims},
    create_router,
};
use futures_core::Stream;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{
    io::{self, Read, Seek, Write},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    sync::Mutex,
    time::{Duration, timeout},
};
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
        let secret = "file-api-fixture-secret-with-at-least-thirty-two-bytes";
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

    async fn call(
        &self,
        method: Method,
        uri: &str,
        body: Body,
        headers: &[(&str, &str)],
    ) -> Response {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        self.app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn json(&self, method: Method, uri: &str, value: Value) -> (StatusCode, Value) {
        let response = self
            .call(
                method,
                uri,
                Body::from(value.to_string()),
                &[("content-type", "application/json")],
            )
            .await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }
}

#[tokio::test]
async fn replicated_index_serves_only_requested_video_units_and_reports_unavailability() {
    use cipherfs::core::{VaultWriteOptions, chunking::ChunkingStrategy};
    let fixture = Fixture::new();
    let peer = Vault::create(fixture._temp.path().join("peer"), "password").unwrap();
    peer.set_write_options(VaultWriteOptions {
        chunking: ChunkingStrategy::Fixed {
            chunk_size_bytes: 64 * 1024,
        },
        ..VaultWriteOptions::default()
    })
    .unwrap();
    let video: Vec<u8> = (0..3 * 64 * 1024)
        .map(|index| (index / 4096) as u8)
        .collect();
    peer.write_file("video", &video).unwrap();
    let replica = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&peer).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    fixture._temp.path().join("replica"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    for (_, bytes) in peer.export_segments_since(&[]).unwrap() {
        replica.import_segment(&bytes).unwrap();
    }
    let ids = peer.content_units("video").unwrap();
    assert_eq!(ids.len(), 3);
    let cached = replica.clone();
    *fixture.state.vault.lock().await = Some(replica);
    let unavailable = fixture
        .call(
            Method::GET,
            "/api/v1/files/file?path=video",
            Body::empty(),
            &[("range", "bytes=65543-65554")],
        )
        .await;
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    let error: Value =
        serde_json::from_slice(&to_bytes(unavailable.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(error["error"]["code"], "CONTENT_UNAVAILABLE");
    cached
        .add_content_source(peer.cached_ciphertext_source().unwrap())
        .unwrap();
    let response = fixture
        .call(
            Method::GET,
            "/api/v1/files/file?path=video",
            Body::empty(),
            &[("range", "bytes=65543-65554")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        to_bytes(response.into_body(), 4096).await.unwrap().as_ref(),
        &video[65543..65555]
    );
    assert!(cached.get_cached_ciphertext(&ids[0]).unwrap().is_none());
    assert!(cached.get_cached_ciphertext(&ids[1]).unwrap().is_some());
    assert!(cached.get_cached_ciphertext(&ids[2]).unwrap().is_none());
}

#[tokio::test]
async fn waiting_for_remote_video_contents_does_not_block_web_metadata_requests() {
    struct PausedSource {
        local: Arc<dyn cipherfs::core::storage::CiphertextSource>,
        started: std::sync::mpsc::Sender<()>,
        gate: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }
    impl cipherfs::core::storage::CiphertextSource for PausedSource {
        fn fetch_ciphertext(&self, hash_bytes: &[u8]) -> cipherfs::core::Result<Option<Vec<u8>>> {
            self.started.send(()).unwrap();
            let (gate, wake) = &*self.gate;
            let mut released = gate.lock().unwrap();
            while !*released {
                released = wake.wait(released).unwrap();
            }
            self.local.fetch_ciphertext(hash_bytes)
        }
    }
    let fixture = Fixture::new();
    let peer = Vault::create(fixture._temp.path().join("peer"), "password").unwrap();
    peer.write_file("video", b"video bytes").unwrap();
    let replica = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&peer).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    fixture._temp.path().join("replica"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    for (_, bytes) in peer.export_segments_since(&[]).unwrap() {
        replica.import_segment(&bytes).unwrap();
    }
    let (started, wait_for_start) = std::sync::mpsc::channel();
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    replica
        .add_content_source(Arc::new(PausedSource {
            local: peer.cached_ciphertext_source().unwrap(),
            started,
            gate: gate.clone(),
        }))
        .unwrap();
    *fixture.state.vault.lock().await = Some(replica);
    let app = fixture.app.clone();
    let request = Request::builder()
        .uri("/api/v1/files/file?path=video")
        .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
        .body(Body::empty())
        .unwrap();
    let downloading = tokio::spawn(async move { app.oneshot(request).await.unwrap() });
    tokio::task::spawn_blocking(move || {
        wait_for_start.recv_timeout(std::time::Duration::from_secs(5))
    })
    .await
    .unwrap()
    .unwrap();
    let metadata = timeout(
        Duration::from_secs(1),
        fixture.call(
            Method::GET,
            "/api/v1/files/info?path=video",
            Body::empty(),
            &[],
        ),
    )
    .await;
    // Always release the source even if the assertion below fails.
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    assert_eq!(metadata.unwrap().status(), StatusCode::OK);
    let response = downloading.await.unwrap();
    assert_eq!(
        to_bytes(response.into_body(), 4096).await.unwrap().as_ref(),
        b"video bytes"
    );
}

#[tokio::test]
async fn raw_objects_keep_binary_keys_authentication_and_range_semantics() {
    let fixture = Fixture::new();
    // The slash belongs to base64, not to a file path or a second route segment.
    let uri = "/api/v1/objects/%2Fw%3D%3D";
    let response = fixture
        .call(Method::PUT, uri, Body::from("small"), &[])
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let first: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
    let response = fixture
        .call(Method::GET, uri, Body::empty(), &[("range", "bytes=1-2")])
        .await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        to_bytes(response.into_body(), 4096).await.unwrap().as_ref(),
        b"ma"
    );
    assert_eq!(
        fixture
            .call(Method::GET, uri, Body::empty(), &[("range", "bytes=9-")])
            .await
            .status(),
        StatusCode::RANGE_NOT_SATISFIABLE
    );
    let response = fixture.call(Method::HEAD, uri, Body::empty(), &[]).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_LENGTH], "5");
    let response = fixture
        .call(Method::GET, "/api/v1/objects", Body::empty(), &[])
        .await;
    let list: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(list[0]["key_base64"], "/w==");
    assert_eq!(list[0]["version_id"], first["version_id"]);
    assert_eq!(
        fixture
            .call(Method::DELETE, uri, Body::empty(), &[])
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        fixture
            .call(Method::GET, uri, Body::empty(), &[])
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    for key in ["YR%3D%3D", "!!!!", "YQ"] {
        assert_eq!(
            fixture
                .call(
                    Method::PUT,
                    &format!("/api/v1/objects/{key}"),
                    Body::empty(),
                    &[]
                )
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn raw_object_source_error_after_probe_preserves_the_previous_version() {
    let fixture = Fixture::new();
    let uri = "/api/v1/objects/a2V5";
    assert_eq!(
        fixture
            .call(Method::PUT, uri, Body::from("previous"), &[])
            .await
            .status(),
        StatusCode::OK
    );
    let before = fixture
        .state
        .vault
        .lock()
        .await
        .as_ref()
        .unwrap()
        .head_object(b"key")
        .unwrap();
    let response = fixture
        .call(
            Method::PUT,
            uri,
            pattern_body(20 * 1024 * 1024, 0x91, true),
            &[],
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    timeout(Duration::from_secs(30), async {
        loop {
            let guard = fixture.state.vault.lock().await;
            let vault = guard.as_ref().unwrap();
            assert_eq!(vault.head_object(b"key").unwrap(), before);
            assert_eq!(vault.get_object(b"key").unwrap(), b"previous");
            if vault.fsck(true).unwrap().staged_reference_count == 0 {
                break;
            }
            drop(guard);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

struct Pattern {
    remaining_bytes: usize,
    fail_at_end: bool,
    value: u8,
}
impl Stream for Pattern {
    type Item = io::Result<Bytes>;
    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.remaining_bytes == 0 {
            if self.fail_at_end {
                self.fail_at_end = false;
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "fixture disconnect",
                ))));
            }
            return Poll::Ready(None);
        }
        let size_bytes = self.remaining_bytes.min(131_071);
        self.remaining_bytes -= size_bytes;
        Poll::Ready(Some(Ok(Bytes::from(vec![self.value; size_bytes]))))
    }
}
fn pattern_body(size_bytes: usize, value: u8, fail_at_end: bool) -> Body {
    Body::from_stream(Pattern {
        remaining_bytes: size_bytes,
        fail_at_end,
        value,
    })
}

struct StalledUpload {
    first: Option<Bytes>,
    emitted: Arc<AtomicBool>,
}
impl Stream for StalledUpload {
    type Item = io::Result<Bytes>;
    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.first.take() {
            Some(first) => Poll::Ready(Some(Ok(first))),
            _ => {
                self.emitted.store(true, Ordering::Release);
                Poll::Pending
            }
        }
    }
}

#[tokio::test]
async fn cancelled_upload_and_abandoned_download_release_workers_without_partial_commit() {
    let fixture = Fixture::new();
    fixture
        .state
        .vault
        .lock()
        .await
        .as_ref()
        .unwrap()
        .write_file("document", b"previous")
        .unwrap();
    let emitted = Arc::new(AtomicBool::new(false));
    let request = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/files/file?path=document")
        .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
        .body(Body::from_stream(StalledUpload {
            first: Some(Bytes::from(vec![0x5c; 65_537])),
            emitted: emitted.clone(),
        }))
        .unwrap();
    let app = fixture.app.clone();
    let pending = tokio::spawn(async move { app.oneshot(request).await });
    timeout(Duration::from_secs(5), async {
        while !emitted.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());
    {
        let guard = timeout(Duration::from_secs(5), fixture.state.vault.lock())
            .await
            .unwrap();
        let vault = guard.as_ref().unwrap();
        assert_eq!(vault.read_file("document").unwrap(), b"previous");
        vault
            .write_file("download", &vec![0x5d; 1024 * 1024])
            .unwrap();
    }
    let response = fixture
        .call(
            Method::GET,
            "/api/v1/files/file?path=download",
            Body::empty(),
            &[],
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    drop(response);
    let guard = timeout(Duration::from_secs(5), fixture.state.vault.lock())
        .await
        .unwrap();
    let vault = guard.as_ref().unwrap();
    assert_eq!(vault.get_file_info("download").unwrap().size, 1024 * 1024);
    assert_eq!(
        vault.read_range("download", 0, 4096).unwrap(),
        vec![0x5d; 4096]
    );
}

async fn verify_stream(response: Response, size_bytes: usize, value: u8) {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_LENGTH],
        size_bytes.to_string()
    );
    assert_eq!(response.headers()[header::ACCEPT_RANGES], "bytes");
    let mut body = response.into_body();
    let mut count_bytes = 0usize;
    while let Some(frame) = body.frame().await {
        let bytes = frame.unwrap().into_data().unwrap();
        assert!(
            bytes.len() <= 64 * 1024,
            "adapter emitted an oversized plaintext frame"
        );
        assert!(bytes.iter().all(|byte| *byte == value));
        count_bytes += bytes.len();
    }
    assert_eq!(count_bytes, size_bytes);
}

#[tokio::test]
async fn file_routes_require_active_auth_and_an_unlocked_vault_before_reading_bodies() {
    let fixture = Fixture::new();
    let unauthorized = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/files/file?path=document")
                .body(pattern_body(65_537, 0x51, false))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    assert!(
        !fixture
            .state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .exists("document")
            .unwrap()
    );
    let expired = jwt::encode(
        &JWTClaims {
            sub: "test-session".into(),
            exp: 1,
        },
        fixture.state.jwt_secret.expose_secret(),
    )
    .unwrap();
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/files")
                .header(header::AUTHORIZATION, format!("Bearer {expired}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let old = fixture.state.vault.lock().await.take().unwrap();
    old.close().unwrap();
    // An active token alone does not bypass the actual vault lock state.
    let response = timeout(
        Duration::from_secs(5),
        fixture.call(
            Method::PUT,
            "/api/v1/files/file?path=document",
            pattern_body(65_537, 0x51, false),
            &[],
        ),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn streamed_files_cross_storage_thresholds_and_ranges_use_real_metadata() {
    let fixture = Fixture::new();
    let max_size_bytes = cipherfs::core::chunking::ChunkingConfig::default().max_size;
    for size_bytes in [0, 4095, 4096, 65_536, 65_537, max_size_bytes + 19] {
        let uri = format!("/api/v1/files/file?path=file-{size_bytes}");
        let length = size_bytes.to_string();
        let response = fixture
            .call(
                Method::PUT,
                &uri,
                pattern_body(size_bytes, 0x53, false),
                &[("content-length", &length)],
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        verify_stream(
            fixture.call(Method::GET, &uri, Body::empty(), &[]).await,
            size_bytes,
            0x53,
        )
        .await;
        let (status, info) = fixture
            .json(
                Method::GET,
                &format!("/api/v1/files/info?path=file-{size_bytes}"),
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(info["size_bytes"], size_bytes);
        assert!(info["created_at_rfc3339"].is_null());
        let actual = fixture
            .state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .get_file_info(&format!("file-{size_bytes}"))
            .unwrap()
            .mtime_ns;
        let utc = jiff::tz::Offset::UTC
            .to_datetime(jiff::Timestamp::from_nanosecond(i128::from(actual)).unwrap());
        let fraction_digits = if actual % 1_000_000_000 == 0 {
            0
        } else if actual % 1_000_000 == 0 {
            3
        } else if actual % 1_000 == 0 {
            6
        } else {
            9
        };
        assert_eq!(
            info["modified_at_rfc3339"],
            format!("{utc:.fraction_digits$}+00:00")
        );
    }
    for (range, start_bytes, count_bytes) in [
        ("bytes=4090-4106", 4090, 17),
        ("bytes=-7", 65_530, 7),
        ("bytes=65530-", 65_530, 7),
    ] {
        let response = fixture
            .call(
                Method::GET,
                "/api/v1/files/file?path=file-65537",
                Body::empty(),
                &[("range", range)],
            )
            .await;
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response.headers()[header::CONTENT_RANGE],
            format!(
                "bytes {start_bytes}-{}/65537",
                start_bytes + count_bytes - 1
            )
        );
        let bytes = to_bytes(response.into_body(), 100).await.unwrap();
        assert_eq!(bytes.len(), count_bytes);
        assert!(bytes.iter().all(|value| *value == 0x53));
    }
    for range in [
        "bytes=65537-",
        "bytes=-0",
        "bytes=0-1,4-5",
        "bytes=18446744073709551616-",
    ] {
        let response = fixture
            .call(
                Method::GET,
                "/api/v1/files/file?path=file-65537",
                Body::empty(),
                &[("range", range)],
            )
            .await;
        assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes */65537");
    }
    let response = fixture
        .call(
            Method::GET,
            "/api/v1/files/file?path=file-0",
            Body::empty(),
            &[("range", "bytes=0-")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
}

#[tokio::test]
async fn streamed_file_exceeds_old_128_mib_cap_without_aggregating_upload_or_download() {
    let fixture = Fixture::new();
    let size_bytes = 128 * 1024 * 1024 + 17;
    let response = fixture
        .call(
            Method::PUT,
            "/api/v1/files/file?path=large",
            pattern_body(size_bytes, 0x55, false),
            &[],
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    verify_stream(
        fixture
            .call(
                Method::GET,
                "/api/v1/files/file?path=large",
                Body::empty(),
                &[],
            )
            .await,
        size_bytes,
        0x55,
    )
    .await;
}

#[tokio::test]
async fn interrupted_raw_uploads_and_wrong_lengths_preserve_previous_file_after_reopen() {
    let fixture = Fixture::new();
    assert_eq!(
        fixture
            .call(
                Method::PUT,
                "/api/v1/files/file?path=document",
                Body::from("previous"),
                &[]
            )
            .await
            .status(),
        StatusCode::OK
    );
    for (body, headers) in [
        (pattern_body(65_537, 0x61, true), Vec::new()),
        (
            pattern_body(65_537, 0x62, false),
            vec![("content-length", "65538")],
        ),
        (
            pattern_body(65_537, 0x63, false),
            vec![("content-length", "65536")],
        ),
    ] {
        assert_eq!(
            fixture
                .call(
                    Method::PUT,
                    "/api/v1/files/file?path=document",
                    body,
                    &headers
                )
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let vault = fixture.state.vault.lock().await;
        assert_eq!(
            vault.as_ref().unwrap().read_file("document").unwrap(),
            b"previous"
        );
    }
    let old = fixture.state.vault.lock().await.take().unwrap();
    old.close().unwrap();
    let reopened = Vault::open(&fixture.state.vault_path, "password").unwrap();
    assert_eq!(reopened.read_file("document").unwrap(), b"previous");
}

struct Chunks {
    bytes: Bytes,
    size_bytes: usize,
}
impl Stream for Chunks {
    type Item = io::Result<Bytes>;
    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.bytes.is_empty() {
            return Poll::Ready(None);
        }
        let size_bytes = self.bytes.len().min(self.size_bytes);
        Poll::Ready(Some(Ok(self.bytes.split_to(size_bytes))))
    }
}
fn chunked(bytes: Vec<u8>, size_bytes: usize) -> Body {
    Body::from_stream(Chunks {
        bytes: Bytes::from(bytes),
        size_bytes,
    })
}
fn multipart(directory: &str, filename: &str, data: &[u8], ending: &str) -> Vec<u8> {
    let mut bytes = format!(
        "--fixture-boundary\r\nContent-Disposition: form-data; name=\"path\"\r\n\r\n{directory}\r\n--fixture-boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    ).into_bytes();
    bytes.extend_from_slice(data);
    bytes.extend_from_slice(ending.as_bytes());
    bytes
}
const MULTIPART_TYPE: &[(&str, &str)] = &[(
    "content-type",
    "multipart/form-data; boundary=fixture-boundary",
)];

/// Sends a bounded prefix, then waits indefinitely until the test releases it.
struct GatedUpload {
    prefix: Option<Bytes>,
    parked: Option<tokio::sync::oneshot::Sender<()>>,
    release: tokio::sync::oneshot::Receiver<bool>,
    dropped: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Stream for GatedUpload {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(prefix) = self.prefix.take() {
            return Poll::Ready(Some(Ok(prefix)));
        }
        if let Some(parked) = self.parked.take() {
            let _ = parked.send(());
        }
        use std::future::Future;
        match Pin::new(&mut self.release).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(true)) => Poll::Ready(None),
            Poll::Ready(_) => Poll::Ready(Some(Err(io::Error::other("test disconnect")))),
        }
    }
}

impl Drop for GatedUpload {
    fn drop(&mut self) {
        if let Some(dropped) = self.dropped.take() {
            let _ = dropped.send(());
        }
    }
}

fn stalled_upload(
    prefix: Vec<u8>,
) -> (
    Body,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<bool>,
    tokio::sync::oneshot::Receiver<()>,
) {
    let (parked, wait_parked) = tokio::sync::oneshot::channel();
    let (release, wait_release) = tokio::sync::oneshot::channel();
    let (dropped, wait_dropped) = tokio::sync::oneshot::channel();
    (
        Body::from_stream(GatedUpload {
            prefix: Some(Bytes::from(prefix)),
            parked: Some(parked),
            release: wait_release,
            dropped: Some(dropped),
        }),
        wait_parked,
        release,
        wait_dropped,
    )
}

async fn stalled_upload_revocation(multipart_upload: bool, ending: &str) {
    let fixture = Fixture::new();
    fixture
        .state
        .vault
        .lock()
        .await
        .as_ref()
        .unwrap()
        .write_file("document", b"previous")
        .unwrap();
    let prefix = if multipart_upload {
        multipart("/", "document", &vec![0x79; 6 * 64 * 1024], ending)
    } else {
        vec![0x79; 6 * 64 * 1024]
    };
    let (body, parked, release, dropped) = stalled_upload(prefix);
    let upload_request = Request::builder()
        .method(if multipart_upload {
            Method::POST
        } else {
            Method::PUT
        })
        .uri(if multipart_upload {
            "/api/v1/files/upload"
        } else {
            "/api/v1/files/file?path=document"
        })
        .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
        .header(
            header::CONTENT_TYPE,
            if multipart_upload {
                "multipart/form-data; boundary=fixture-boundary"
            } else {
                "application/octet-stream"
            },
        )
        .body(body)
        .unwrap();
    let app = fixture.app.clone();
    let mut uploading = tokio::spawn(async move { app.oneshot(upload_request).await.unwrap() });
    timeout(Duration::from_secs(5), parked)
        .await
        .unwrap()
        .unwrap();
    let endpoint = if multipart_upload {
        "/api/v1/vault/lock"
    } else {
        "/api/v1/auth/logout"
    };
    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(endpoint)
        .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
        .body(Body::empty())
        .unwrap();
    let app = fixture.app.clone();
    let mut revoking = tokio::spawn(async move { app.oneshot(revoke_request).await.unwrap() });
    let revoke_result = timeout(Duration::from_secs(1), &mut revoking).await;
    let revoked_token = timeout(
        Duration::from_secs(1),
        fixture.call(Method::GET, "/api/v1/sync/status", Body::empty(), &[]),
    )
    .await;
    let upload_result = timeout(Duration::from_secs(1), &mut uploading).await;
    let dropped_result = timeout(Duration::from_secs(1), dropped).await;
    let revoked_promptly = revoke_result.is_ok();
    let upload_stopped_promptly = upload_result.is_ok();
    // Cleanup precedes assertions, including on the unchanged buggy implementation.
    let _ = release.send(false);
    let upload_status = match upload_result {
        Ok(result) => result.unwrap().status(),
        Err(_) => timeout(Duration::from_secs(5), uploading)
            .await
            .unwrap()
            .unwrap()
            .status(),
    };
    let revoke_status = match revoke_result {
        Ok(result) => result.unwrap().status(),
        Err(_) => timeout(Duration::from_secs(5), revoking)
            .await
            .unwrap()
            .unwrap()
            .status(),
    };
    assert!(fixture.state.vault.lock().await.is_none());
    let reopened = Vault::open(&fixture.state.vault_path, "password").unwrap();
    assert_eq!(reopened.read_file("document").unwrap(), b"previous");
    reopened.close().unwrap();
    assert!(revoked_promptly, "revocation waited for stalled HTTP EOF");
    assert_eq!(revoke_status, StatusCode::OK);
    assert_eq!(revoked_token.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert!(
        upload_stopped_promptly,
        "upload forwarder did not observe revocation"
    );
    assert_eq!(upload_status, StatusCode::UNAUTHORIZED);
    assert!(
        dropped_result.is_ok(),
        "stalled request body was retained after revocation"
    );
}

#[tokio::test]
async fn stalled_raw_upload_does_not_block_logout_or_token_revocation() {
    stalled_upload_revocation(false, "").await;
}

#[tokio::test]
async fn stalled_multipart_upload_does_not_block_lock_or_token_revocation() {
    stalled_upload_revocation(true, "").await;
}

#[tokio::test]
async fn stalled_multipart_http_tail_is_cancelled_without_publishing_the_completed_part() {
    stalled_upload_revocation(true, "\r\n--fixture-boundary--\r\n").await;
}

#[tokio::test]
async fn upload_eof_cannot_commit_after_its_session_is_replaced() {
    let fixture = Fixture::new();
    fixture
        .state
        .vault
        .lock()
        .await
        .as_ref()
        .unwrap()
        .write_file("document", b"previous")
        .unwrap();
    let (body, parked, release, _) = stalled_upload(vec![0x79; 6 * 64 * 1024]);
    let request = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/files/file?path=document")
        .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
        .body(body)
        .unwrap();
    let app = fixture.app.clone();
    let uploading = tokio::spawn(async move { app.oneshot(request).await.unwrap() });
    timeout(Duration::from_secs(5), parked)
        .await
        .unwrap()
        .unwrap();
    *fixture.state.auth_session.lock().await = Some("replacement-session".into());
    let _ = release.send(true);
    let response = timeout(Duration::from_secs(5), uploading)
        .await
        .unwrap()
        .unwrap();
    let vault = fixture.state.vault.lock().await;
    let contents = vault.as_ref().unwrap().read_file("document").unwrap();
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "stale upload reported success"
    );
    assert_eq!(contents, b"previous", "stale session published an upload");
}

#[tokio::test]
async fn logout_revokes_before_waiting_for_slot_and_survives_a_disconnected_waiter() {
    let fixture = Fixture::new();
    let slot = fixture.state.vault.lock().await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/logout")
        .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
        .body(Body::empty())
        .unwrap();
    let app = fixture.app.clone();
    let revoking = tokio::spawn(async move { app.oneshot(request).await.unwrap() });
    let revoked = timeout(Duration::from_secs(1), async {
        while fixture.state.auth_session.lock().await.is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let token_status = timeout(
        Duration::from_secs(1),
        fixture.call(Method::GET, "/api/v1/sync/status", Body::empty(), &[]),
    )
    .await;
    revoking.abort();
    let _ = revoking.await;
    drop(slot);
    let closed = timeout(Duration::from_secs(5), async {
        loop {
            if fixture.state.vault.lock().await.is_none() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        revoked.is_ok(),
        "session revocation waited for the vault slot"
    );
    assert_eq!(token_status.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert!(closed.is_ok(), "cancelled logout waiter prevented close");
    let reopened = Vault::open(&fixture.state.vault_path, "password").unwrap();
    reopened.close().unwrap();
}

#[tokio::test]
async fn logout_wins_upload_eof_while_commit_is_waiting_for_the_slot() {
    let fixture = Fixture::new();
    fixture
        .state
        .vault
        .lock()
        .await
        .as_ref()
        .unwrap()
        .write_file("document", b"previous")
        .unwrap();
    let (body, parked, release, _) = stalled_upload(vec![0x79; 6 * 64 * 1024]);
    let request = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/files/file?path=document")
        .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
        .body(body)
        .unwrap();
    let app = fixture.app.clone();
    let uploading = tokio::spawn(async move { app.oneshot(request).await.unwrap() });
    timeout(Duration::from_secs(5), parked)
        .await
        .unwrap()
        .unwrap();
    // Stage input is admitted, but publication cannot acquire this slot.
    let slot = timeout(Duration::from_secs(1), fixture.state.vault.lock())
        .await
        .unwrap();
    release.send(true).unwrap();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/logout")
        .header(header::AUTHORIZATION, format!("Bearer {}", fixture.token))
        .body(Body::empty())
        .unwrap();
    let app = fixture.app.clone();
    let revoking = tokio::spawn(async move { app.oneshot(request).await.unwrap() });
    let revoked = timeout(Duration::from_secs(1), async {
        while fixture.state.auth_session.lock().await.is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    drop(slot);
    let uploaded = timeout(Duration::from_secs(5), uploading)
        .await
        .unwrap()
        .unwrap();
    let logged_out = timeout(Duration::from_secs(5), revoking)
        .await
        .unwrap()
        .unwrap();
    let reopened = Vault::open(&fixture.state.vault_path, "password").unwrap();
    assert_eq!(reopened.read_file("document").unwrap(), b"previous");
    reopened.close().unwrap();
    assert!(revoked.is_ok());
    assert_eq!(uploaded.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(logged_out.status(), StatusCode::OK);
}

#[tokio::test]
async fn multipart_streams_split_boundaries_and_rejects_metadata_or_ending_before_commit() {
    let fixture = Fixture::new();
    let oversized_type = format!("multipart/form-data; boundary={}", "a".repeat(2048));
    assert_eq!(
        fixture
            .call(
                Method::POST,
                "/api/v1/files/upload",
                Body::empty(),
                &[("content-type", &oversized_type)]
            )
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    for size_bytes in [0, 4095, 4096, 65_536, 65_537, 2 * 1024 * 1024 + 19] {
        let filename = format!("世界-.hidden-{size_bytes}");
        let bytes = multipart(
            "/folder",
            &filename,
            &vec![0x71; size_bytes],
            "\r\n--fixture-boundary--\r\n",
        );
        let response = fixture
            .call(
                Method::POST,
                "/api/v1/files/upload",
                chunked(bytes, 67),
                MULTIPART_TYPE,
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let path = format!("/folder/{filename}");
        let vault = fixture.state.vault.lock().await;
        assert_eq!(
            vault.as_ref().unwrap().get_file_info(&path).unwrap().size,
            size_bytes as u64
        );
        assert!(vault.as_ref().unwrap().read_file(&path).unwrap() == vec![0x71; size_bytes]);
    }
    assert_eq!(
        fixture
            .call(
                Method::PUT,
                "/api/v1/files/file?path=%2Fdocument",
                Body::from("previous"),
                &[]
            )
            .await
            .status(),
        StatusCode::OK
    );
    let endings = [
        "",
        "\r\n--fixture-boundary--\r",
        "\r\n--fixture-boundary--\r\ntrailing-garbage",
        "\r\n--fixture-boundary\r\nContent-Disposition: form-data; name=\"path\"\r\n\r\n/changed\r\n--fixture-boundary--\r\n",
    ];
    for ending in endings {
        let bytes = multipart("/", "document", &vec![0x72; 65_537], ending);
        assert_eq!(
            fixture
                .call(
                    Method::POST,
                    "/api/v1/files/upload",
                    chunked(bytes, 17),
                    MULTIPART_TYPE
                )
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            fixture
                .state
                .vault
                .lock()
                .await
                .as_ref()
                .unwrap()
                .read_file("/document")
                .unwrap(),
            b"previous"
        );
    }
    let mut huge_header = multipart(
        "/",
        "document",
        b"new-content",
        "\r\n--fixture-boundary\r\nX-Unterminated: ",
    );
    huge_header.extend(std::iter::repeat_n(b'a', 8 * 1024 + 1));
    assert_eq!(
        fixture
            .call(
                Method::POST,
                "/api/v1/files/upload",
                chunked(huge_header, 67),
                MULTIPART_TYPE
            )
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let mut huge_path = multipart(
        &"a".repeat(4097),
        "document",
        b"new-content",
        "\r\n--fixture-boundary--\r\n",
    );
    assert_eq!(
        fixture
            .call(
                Method::POST,
                "/api/v1/files/upload",
                chunked(std::mem::take(&mut huge_path), 67),
                MULTIPART_TYPE
            )
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        fixture
            .state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .read_file("/document")
            .unwrap(),
        b"previous"
    );
}

#[tokio::test]
async fn atomic_copy_move_collision_and_batch_requests_do_not_destroy_sources() {
    let fixture = Fixture::new();
    for (name, body) in [
        ("README", "source-content"),
        ("occupied", "destination-content"),
        (".hidden", "hidden-content"),
    ] {
        assert_eq!(
            fixture
                .call(
                    Method::PUT,
                    &format!("/api/v1/files/file?path={name}"),
                    Body::from(body),
                    &[]
                )
                .await
                .status(),
            StatusCode::OK
        );
    }
    for endpoint in ["copy", "move"] {
        let (status, _) = fixture
            .json(
                Method::POST,
                &format!("/api/v1/files/{endpoint}"),
                json!({"from_path":"README","to_path":"occupied"}),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let vault = fixture.state.vault.lock().await;
        assert_eq!(
            vault.as_ref().unwrap().read_file("README").unwrap(),
            b"source-content"
        );
        assert_eq!(
            vault.as_ref().unwrap().read_file("occupied").unwrap(),
            b"destination-content"
        );
    }
    assert_eq!(
        fixture
            .json(
                Method::POST,
                "/api/v1/files/copy",
                json!({"from_path":"README","to_path":"nested/副本.txt"})
            )
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        fixture
            .json(
                Method::POST,
                "/api/v1/files/move",
                json!({"from_path":"README","to_path":"renamed"})
            )
            .await
            .0,
        StatusCode::OK
    );
    let vault = fixture.state.vault.lock().await;
    assert!(!vault.as_ref().unwrap().exists("README").unwrap());
    assert_eq!(
        vault
            .as_ref()
            .unwrap()
            .read_file("nested/副本.txt")
            .unwrap(),
        b"source-content"
    );
    assert_eq!(
        vault.as_ref().unwrap().read_file("renamed").unwrap(),
        b"source-content"
    );
    drop(vault);
    let (status, _) = fixture
        .json(
            Method::POST,
            "/api/v1/files/batch",
            json!({"paths":["renamed",".hidden"],"operation":"move","destination":"occupied"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        fixture
            .state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .exists("renamed")
            .unwrap()
    );
    let (status, result) = fixture
        .json(
            Method::POST,
            "/api/v1/files/batch",
            json!({"paths":["renamed","missing"],"operation":"delete"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["succeeded"], 1);
    assert_eq!(result["failed"], 1);
}

#[tokio::test]
async fn directories_use_core_operations_without_hidden_marker_files() {
    let fixture = Fixture::new();
    let (status, created) = fixture
        .json(
            Method::POST,
            "/api/v1/files/directory",
            json!({"path":"/","name":"tree"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["path"], "/tree");
    assert_eq!(
        fixture
            .json(
                Method::POST,
                "/api/v1/files/directory",
                json!({"path":"/","name":"tree"})
            )
            .await
            .0,
        StatusCode::CONFLICT
    );
    for size_bytes in [0, 4095, 4096, 65536, 65537] {
        fixture
            .state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .write_file(&format!("/tree/file-{size_bytes}"), &vec![0x47; size_bytes])
            .unwrap();
    }
    assert_eq!(
        fixture
            .call(
                Method::PUT,
                "/api/v1/files/file?path=%2Ftree",
                // Keys allow a file beside a directory of the same name; the
                // directory hides it in listings, as in the mount.
                Body::from(vec![0x5a; 2 * 1024 * 1024]),
                &[]
            )
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        fixture
            .json(
                Method::POST,
                "/api/v1/files/copy",
                json!({"from_path":"/tree","to_path":"/copy"})
            )
            .await
            .0,
        StatusCode::NOT_IMPLEMENTED
    );
    let (status, moved) = fixture
        .json(
            Method::POST,
            "/api/v1/files/move",
            json!({"from_path":"/tree","to_path":"/moved"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    let (status, listed) = fixture
        .json(Method::GET, "/api/v1/files?path=%2Fmoved", Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["entries"].as_array().unwrap().len(), 5);
    for size_bytes in [0, 4095, 4096, 65536, 65537] {
        let guard = fixture.state.vault.lock().await;
        let vault = guard.as_ref().unwrap();
        assert!(!vault.exists(&format!("/tree/file-{size_bytes}")).unwrap());
        assert_eq!(
            vault
                .read_file(&format!("/moved/file-{size_bytes}"))
                .unwrap(),
            vec![0x47; size_bytes]
        );
    }
    assert_eq!(
        fixture
            .json(
                Method::POST,
                "/api/v1/files/directory",
                json!({"path":"/moved","name":"empty"})
            )
            .await
            .0,
        StatusCode::OK
    );
    let path = fixture.state.vault_path.clone();
    let vault = fixture.state.vault.lock().await.take().unwrap();
    drop(vault);
    let reopened = cipherfs::core::Vault::open(&path, "password").unwrap();
    assert_eq!(
        reopened.get_entry_info("/moved/empty").unwrap().kind,
        cipherfs::core::EntryKind::Directory
    );
    assert!(
        !reopened
            .list_files()
            .unwrap()
            .iter()
            .any(|file| file.path.contains("marker") || file.path.ends_with("empty"))
    );
    *fixture.state.vault.lock().await = Some(reopened);
    let (status, listing) = fixture
        .json(Method::GET, "/api/v1/files?path=%2Fmoved", Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        listing["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["path"] == "moved/empty" && entry["is_dir"] == true)
    );
    assert_eq!(
        fixture
            .json(
                Method::DELETE,
                "/api/v1/files/file",
                json!({"path":"/moved/empty"})
            )
            .await
            .0,
        StatusCode::OK
    );
    assert!(
        !fixture
            .state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .exists("/moved/empty")
            .unwrap()
    );
    // Deleting a directory deletes every file below it into the shared trash.
    assert_eq!(
        fixture
            .json(
                Method::DELETE,
                "/api/v1/files/file",
                json!({"path":"/moved"})
            )
            .await
            .0,
        StatusCode::OK
    );
    let guard = fixture.state.vault.lock().await;
    let vault = guard.as_ref().unwrap();
    assert!(vault.list("moved").unwrap().is_empty());
    assert_eq!(vault.list_trash("").unwrap()[0].file_count, 5);
}

#[tokio::test]
async fn metadata_and_listing_are_truthful_with_path_boundaries_and_no_fake_directories() {
    let fixture = Fixture::new();
    for (path, content) in [
        ("README", b"plain-file".as_slice()),
        (".hidden", b"hidden"),
        ("a/nested", b"nested"),
        ("aa/unrelated", b"outside"),
    ] {
        fixture
            .state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .write_file(path, content)
            .unwrap();
    }
    let (status, list) = fixture
        .json(Method::GET, "/api/v1/files", Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    let entries = list["entries"].as_array().unwrap();
    for name in ["README", ".hidden"] {
        let entry = entries.iter().find(|entry| entry["name"] == name).unwrap();
        assert_eq!(entry["is_dir"], false);
        assert!(entry["created_at_rfc3339"].is_null());
        assert!(entry["modified_at_rfc3339"].is_string());
    }
    let directory = entries.iter().find(|entry| entry["name"] == "a").unwrap();
    assert_eq!(directory["is_dir"], true);
    // Directories derive from paths and carry no time of their own.
    assert!(directory["modified_at_rfc3339"].is_null());
    let (status, result) = fixture
        .json(
            Method::POST,
            "/api/v1/files/search",
            json!({"path":"/a","query":""}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["results"], json!(["a/nested"]));
    let (status, _) = fixture
        .json(
            Method::POST,
            "/api/v1/files/directory",
            json!({"path":"/","name":"empty"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        fixture
            .state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .get_entry_info("/empty")
            .unwrap()
            .kind,
        cipherfs::core::EntryKind::Directory
    );
    assert!(
        !fixture
            .state
            .vault
            .lock()
            .await
            .as_ref()
            .unwrap()
            .exists("/empty/.directory_marker")
            .unwrap()
    );
    for path in ["../escape", "/a//b", "/a/../b", "/a\\b", "/"] {
        let request = json!({"from_path":"README","to_path":path});
        assert_eq!(
            fixture
                .json(Method::POST, "/api/v1/files/copy", request)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
}

fn damage_pack_units(path: &std::path::Path, locators: &[cipherfs::core::index::PackLocator]) {
    assert!(
        locators
            .iter()
            .map(|pack| pack.units().len())
            .sum::<usize>()
            > 1
    );
    for locator in locators {
        let slot = locator.pack.pack_id().unwrap().slot();
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.join("staging").join(format!("{slot:016x}.pack")))
            .unwrap();
        for (_, offset, _) in &locator.units() {
            let mut byte = [0; 1];
            file.seek(io::SeekFrom::Start(*offset)).unwrap();
            file.read_exact(&mut byte).unwrap();
            byte[0] ^= 1;
            file.seek(io::SeekFrom::Start(*offset)).unwrap();
            file.write_all(&byte).unwrap();
        }
        file.sync_all().unwrap();
    }
}

#[tokio::test]
async fn content_authentication_failures_reject_first_unit_and_abort_a_later_http_stream() {
    let fixture = Fixture::new();
    fixture
        .state
        .vault
        .lock()
        .await
        .as_ref()
        .unwrap()
        .set_role(cipherfs::core::index::Role::Partial)
        .unwrap();
    let size_bytes = cipherfs::core::chunking::ChunkingConfig::default().max_size + 19;
    assert_eq!(
        fixture
            .call(
                Method::PUT,
                "/api/v1/files/file?path=document",
                pattern_body(size_bytes, 0x79, false),
                &[]
            )
            .await
            .status(),
        StatusCode::OK
    );
    let locators = {
        let guard = fixture.state.vault.lock().await;
        let vault = guard.as_ref().unwrap();
        while vault.flush_remote_pack(true).unwrap().is_some() {}
        vault.known_pack_locators().unwrap()
    };
    let response = fixture
        .call(
            Method::GET,
            "/api/v1/files/file?path=document",
            Body::empty(),
            &[],
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    // First unit was authenticated before headers, and backpressure prevents
    // the worker from reaching the second unit until the response is consumed.
    damage_pack_units(&fixture.state.vault_path, &locators);
    assert!(
        to_bytes(response.into_body(), size_bytes + 1)
            .await
            .is_err()
    );
    let (status, info) = fixture
        .json(Method::GET, "/api/v1/files/info?path=document", Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(info["size_bytes"], size_bytes);
    let response = fixture
        .call(
            Method::GET,
            "/api/v1/files/file?path=document",
            Body::empty(),
            &[],
        )
        .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}
