//! Authenticated conflict listing, file badges and explicit resolution.
#![allow(clippy::unwrap_used)]

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use cipherfs::core::{DeviceId, FileId, ImportOutcome, Vault, VersionId};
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

fn exchange(a: &Vault, b: &Vault) {
    a.add_content_source(b.cached_ciphertext_source().unwrap())
        .unwrap();
    b.add_content_source(a.cached_ciphertext_source().unwrap())
        .unwrap();
    for _ in 0..8 {
        let mut progress = false;
        for (from, to) in [(a, b), (b, a)] {
            let frontier: Vec<_> = to
                .local_frontier()
                .unwrap()
                .into_iter()
                .map(|reference| (reference.device, reference.seq))
                .collect();
            for (_, bytes) in from.export_segments_since(&frontier).unwrap() {
                progress |= to.import_segment(&bytes).unwrap() == ImportOutcome::Imported;
            }
        }
        if !progress {
            return;
        }
    }
}

struct HeadFixture {
    _root: tempfile::TempDir,
    vault_path: std::path::PathBuf,
    a: Vault,
    b: Vault,
    app: Router,
    token: String,
}

impl HeadFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let vault_path = root.path().join("a");
        let a = Vault::create(&vault_path, "password").unwrap();
        let pending = cipherfs::core::vault::PendingDevice::new("head-test-peer").unwrap();
        let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
        let b = pending
            .complete(
                root.path().join("b"),
                "password",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap();
        let secret = "head-test-secret-with-at-least-thirty-two-bytes";
        let token = jwt::encode(
            &JWTClaims {
                sub: "head-session".into(),
                exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
            },
            secret,
        )
        .unwrap();
        let app = create_router(AppState {
            vault_path: vault_path.clone(),
            vault: Arc::new(Mutex::new(Some(a.clone()))),
            jwt_secret: agent_first_data::secret::SecretString::new(secret),
            auth_session: Arc::new(Mutex::new(Some("head-session".into()))),
            auth_lifecycle: Default::default(),
            local_api: Default::default(),
            uploads: Default::default(),
            sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
        });
        Self {
            _root: root,
            vault_path,
            a,
            b,
            app,
            token,
        }
    }

    async fn content(
        &self,
        path: &str,
        version: cipherfs::core::VersionId,
        range: Option<&str>,
        authenticated: bool,
    ) -> axum::response::Response {
        let mut request = Request::builder().uri(format!(
            "/api/v1/files/{path}/versions/{}",
            version.to_string()
        ));
        if authenticated {
            request = request.header(header::AUTHORIZATION, format!("Bearer {}", self.token));
        }
        if let Some(range) = range {
            request = request.header(header::RANGE, range);
        }
        self.app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn rename(
        &self,
        path: &str,
        keep: cipherfs::core::VersionId,
        destination_path: &str,
    ) -> StatusCode {
        call(
            &self.app,
            Some(&self.token),
            Method::POST,
            "/api/v1/conflicts/keep-and-rename",
            json!({"path": path, "keep": keep.to_string(), "destination_path": destination_path}),
        )
        .await
        .0
    }
}

#[tokio::test]
async fn head_content_route_streams_shadowed_and_losing_heads_and_rejects_invalid_selection() {
    let f = HeadFixture::new();
    f.a.write_file("nested/文 ?#%", b"hidden body").unwrap();
    let shadow = f.a.head("nested/文 ?#%").unwrap().version;
    f.a.write_file("nested/文 ?#%/child", b"child").unwrap();
    let encoded = "nested%2F%E6%96%87%20%3F%23%25";
    let response = f.content(encoded, shadow, None, true).await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "chosen head content route must exist"
    );
    assert_eq!(response.headers()[header::CONTENT_LENGTH], "11");
    assert_eq!(
        to_bytes(response.into_body(), 128).await.unwrap(),
        "hidden body"
    );
    let response = f.content(encoded, shadow, Some("bytes=2-5"), true).await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes 2-5/11");
    assert_eq!(to_bytes(response.into_body(), 128).await.unwrap(), "dden");
    assert_eq!(
        f.content(encoded, shadow, None, false).await.status(),
        StatusCode::UNAUTHORIZED
    );
    for range in ["bytes=11-", "bytes=3-1", "bytes=0-1,3-4"] {
        let response = f.content(encoded, shadow, Some(range), true).await;
        assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes */11");
    }
    assert_eq!(
        f.content("unrelated", shadow, None, true).await.status(),
        StatusCode::CONFLICT
    );
    f.a.write_file("empty", b"").unwrap();
    let empty = f.a.head("empty").unwrap().version;
    let response = f.content("empty", empty, None, true).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(to_bytes(response.into_body(), 1).await.unwrap().len(), 0);
    assert_eq!(
        f.content("empty", empty, Some("bytes=0-65535"), true)
            .await
            .headers()[header::CONTENT_RANGE],
        "bytes */0"
    );
    f.a.write_file("same", b"own").unwrap();
    f.b.write_file("same", b"peer").unwrap();
    let own = f.a.head("same").unwrap().version;
    let peer = f.b.head("same").unwrap().version;
    exchange(&f.a, &f.b);
    for (head, bytes) in [(own, "own"), (peer, "peer")] {
        let response = f.content("same", head, None, true).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(to_bytes(response.into_body(), 128).await.unwrap(), bytes);
    }
    f.a.resolve_conflict("same", &own).unwrap();
    assert_eq!(
        f.content("same", own, None, true).await.status(),
        StatusCode::CONFLICT
    );
    f.a.delete_file("same").unwrap();
    let deletion = f.a.file_history("same").unwrap()[0].version;
    assert_eq!(
        f.content("same", deletion, None, true).await.status(),
        StatusCode::BAD_REQUEST
    );
    let (status, _) = call(
        &f.app,
        Some(&f.token),
        Method::GET,
        "/api/v1/files/empty/versions/invalid",
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn keep_and_rename_preserves_shadow_directory_and_rejects_without_mutation() {
    let f = HeadFixture::new();
    f.a.write_file("shadow", b"hidden").unwrap();
    let selected = f.a.head("shadow").unwrap();
    f.a.write_file("shadow/child", b"child").unwrap();
    f.a.write_file("occupied", b"occupied").unwrap();
    let frontier = f.a.local_frontier().unwrap();
    for destination in ["occupied", "shadow", "../invalid", ""] {
        assert!(
            f.rename("shadow", selected.version, destination)
                .await
                .is_client_error()
        );
        assert_eq!(f.a.local_frontier().unwrap(), frontier);
    }
    assert_eq!(
        f.rename("shadow", selected.version, "saved/文 ?#%").await,
        StatusCode::OK,
        "shadowed head needs keep-and-rename action"
    );
    assert_eq!(f.a.head("saved/文 ?#%").unwrap().file, selected.file);
    assert_eq!(f.a.read_file("saved/文 ?#%").unwrap(), b"hidden");
    assert_eq!(f.a.read_file("shadow/child").unwrap(), b"child");
    let info =
        f.a.version_info(&f.a.head("saved/文 ?#%").unwrap().version)
            .unwrap();
    assert_eq!(info.parents, vec![selected.version]);
    let frontier = f.a.local_frontier().unwrap();
    assert!(
        f.rename("shadow", selected.version, "again")
            .await
            .is_client_error()
    );
    assert_eq!(f.a.local_frontier().unwrap(), frontier);
    exchange(&f.a, &f.b);
    assert_eq!(f.b.read_file("shadow/child").unwrap(), b"child");
    assert_eq!(f.b.read_file("saved/文 ?#%").unwrap(), b"hidden");
    drop(f.app);
    f.a.close().unwrap();
    let reopened = Vault::open(&f.vault_path, "password").unwrap();
    assert_eq!(reopened.read_file("saved/文 ?#%").unwrap(), b"hidden");
}

#[tokio::test]
async fn keep_and_rename_chooses_requested_body_without_removing_other_file_ids() {
    let f = HeadFixture::new();
    f.a.write_file("same", b"base").unwrap();
    exchange(&f.a, &f.b);
    f.a.write_file("same", b"edited a").unwrap();
    f.b.write_file("same", b"edited b").unwrap();
    exchange(&f.a, &f.b);
    let presented = f.a.head("same").unwrap();
    let chosen = presented
        .heads
        .iter()
        .find(|head| head.version != presented.version)
        .unwrap();
    let mut expected = Vec::new();
    f.a.read_head_to_writer("same", &chosen.version, &mut expected)
        .unwrap();
    assert_eq!(
        f.rename("same", chosen.version, "renamed").await,
        StatusCode::OK
    );
    assert_eq!(f.a.read_file("renamed").unwrap(), expected);
    assert_eq!(f.a.head("renamed").unwrap().file, chosen.file);
    assert_eq!(
        f.a.version_info(&f.a.head("renamed").unwrap().version)
            .unwrap()
            .parents
            .len(),
        2
    );
    f.a.write_file("contenders", b"own").unwrap();
    f.b.write_file("contenders", b"other").unwrap();
    exchange(&f.a, &f.b);
    let presented = f.a.head("contenders").unwrap();
    let chosen = presented
        .heads
        .iter()
        .find(|head| head.file != presented.file)
        .unwrap();
    assert_eq!(
        f.rename("contenders", chosen.version, "rescued").await,
        StatusCode::OK
    );
    assert_eq!(f.a.head("contenders").unwrap().file, presented.file);
    assert_eq!(f.a.head("rescued").unwrap().file, chosen.file);
    exchange(&f.a, &f.b);
    assert_eq!(f.a.conflicts("").unwrap(), f.b.conflicts("").unwrap());
    assert_eq!(
        f.a.read_file("contenders").unwrap(),
        f.b.read_file("contenders").unwrap()
    );
    assert_eq!(
        f.a.read_file("rescued").unwrap(),
        f.b.read_file("rescued").unwrap()
    );
}

#[tokio::test]
async fn head_route_uses_materialized_path_after_concurrent_move_and_reports_missing_content() {
    let f = HeadFixture::new();
    f.a.write_file("original", b"base").unwrap();
    exchange(&f.a, &f.b);
    f.a.move_file("original", "moved").unwrap();
    f.b.write_file("original", b"concurrent edit").unwrap();
    let edit = f.b.head("original").unwrap().version;
    exchange(&f.a, &f.b);
    assert_eq!(f.a.version_info(&edit).unwrap().path, "original");
    let response = f.content("moved", edit, None, true).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_body(), 128).await.unwrap(),
        "concurrent edit"
    );
    assert_eq!(
        f.content("original", edit, None, true).await.status(),
        StatusCode::CONFLICT
    );

    let isolated = HeadFixture::new();
    isolated
        .b
        .write_file("uncached", b"remote content")
        .unwrap();
    let head = isolated.b.head("uncached").unwrap().version;
    let frontier = isolated
        .a
        .local_frontier()
        .unwrap()
        .into_iter()
        .map(|reference| (reference.device, reference.seq))
        .collect::<Vec<_>>();
    for (_, segment) in isolated.b.export_segments_since(&frontier).unwrap() {
        isolated.a.import_segment(&segment).unwrap();
    }
    let response = isolated.content("uncached", head, None, true).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let error: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(error["error"]["code"], "CONTENT_UNAVAILABLE");
}

async fn call(
    app: &Router,
    token: Option<&str>,
    method: Method,
    uri: &str,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn conflict_routes_show_origins_and_counts_and_only_resolve_valid_heads() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("a");
    let a = Vault::create(&path, "password").unwrap();
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    root.path().join("b"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    a.write_file("notes/file", b"base").unwrap();
    a.write_file("trash/item", b"base").unwrap();
    exchange(&a, &b);
    a.write_file("notes/file", b"edit a").unwrap();
    b.write_file("notes/file", b"edit b").unwrap();
    a.write_file("trash/item", b"edit a").unwrap();
    a.delete_file("trash/item").unwrap();
    b.write_file("trash/item", b"edit b").unwrap();
    b.delete_file("trash/item").unwrap();
    a.write_file("same", b"created a").unwrap();
    b.write_file("same", b"created b").unwrap();
    a.write_file("shadow", b"hidden").unwrap();
    a.write_file("shadow/child", b"child").unwrap();
    exchange(&a, &b);
    a.write_file("trash/item", b"recreated").unwrap();
    let recreated = a.head("trash/item").unwrap().version;
    let observer = a.clone();
    let secret = "conflicts-test-secret-with-at-least-thirty-two-bytes";
    let token = jwt::encode(
        &JWTClaims {
            sub: "session".into(),
            exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
        },
        secret,
    )
    .unwrap();
    let app = create_router(AppState {
        vault_path: path,
        vault: Arc::new(Mutex::new(Some(a))),
        jwt_secret: agent_first_data::secret::SecretString::new(secret),
        auth_session: Arc::new(Mutex::new(Some("session".into()))),
        auth_lifecycle: Default::default(),
        local_api: Default::default(),
        uploads: Default::default(),
        sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
    });
    assert_eq!(
        call(&app, None, Method::GET, "/api/v1/conflicts", Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, conflicts) = call(
        &app,
        Some(&token),
        Method::GET,
        "/api/v1/conflicts",
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(conflicts.as_array().unwrap().len(), 4);
    assert_eq!(conflicts[0]["kind"], "version");
    for head in conflicts[0]["heads"].as_array().unwrap() {
        let file = head["file"].as_str().unwrap();
        assert_eq!(file.parse::<FileId>().unwrap().to_string(), file);
        let version = head["version"].as_str().unwrap();
        assert_eq!(version.parse::<VersionId>().unwrap().to_string(), version);
        let device = head["origin_device"].as_str().unwrap();
        assert_eq!(device.parse::<DeviceId>().unwrap().to_string(), device);
        assert!(head["origin_name"].is_string());
        assert!(head["time_epoch_ms"].as_u64().unwrap() > 0);
    }
    assert_eq!(conflicts[1]["kind"], "path");
    assert_eq!(conflicts[3]["path"], "trash/item");
    assert!(
        conflicts[3]["heads"]
            .as_array()
            .unwrap()
            .iter()
            .all(|head| head["is_tombstone"] == true)
    );
    let (_, filtered) = call(
        &app,
        Some(&token),
        Method::GET,
        "/api/v1/conflicts?prefix=notes",
        Value::Null,
    )
    .await;
    assert_eq!(filtered.as_array().unwrap().len(), 1);
    let (_, files) = call(
        &app,
        Some(&token),
        Method::GET,
        "/api/v1/files?path=notes",
        Value::Null,
    )
    .await;
    assert_eq!(files["entries"][0]["conflict_count"], 1);
    let (_, root_files) = call(
        &app,
        Some(&token),
        Method::GET,
        "/api/v1/files",
        Value::Null,
    )
    .await;
    let shadow = root_files["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "shadow")
        .unwrap();
    assert_eq!(shadow["is_dir"], true);
    assert_eq!(shadow["conflict_count"], 1);
    let frontier = observer.local_frontier().unwrap();
    for (keep, expected) in [
        ("invalid", StatusCode::BAD_REQUEST),
        (&VersionId([0; 32]).to_string(), StatusCode::CONFLICT),
    ] {
        assert_eq!(
            call(
                &app,
                Some(&token),
                Method::POST,
                "/api/v1/conflicts/resolve",
                json!({"path": "same", "keep": keep})
            )
            .await
            .0,
            expected
        );
    }
    assert_eq!(observer.local_frontier().unwrap(), frontier);
    for conflict in &conflicts.as_array().unwrap()[..2] {
        let (status, resolved) = call(
            &app,
            Some(&token),
            Method::POST,
            "/api/v1/conflicts/resolve",
            json!({"path": conflict["path"], "keep": conflict["heads"][1]["version"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(resolved["status"], "resolved");
    }
    let (status, _) = call(
        &app,
        Some(&token),
        Method::POST,
        "/api/v1/conflicts/resolve",
        json!({"path": "trash/item", "keep": conflicts[3]["heads"][1]["version"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(observer.head("trash/item").unwrap().version, recreated);
    exchange(&observer, &b);
    assert_eq!(observer.conflicts("").unwrap(), b.conflicts("").unwrap());
    assert_eq!(b.conflicts("").unwrap().len(), 1);
    assert_eq!(b.head("trash/item").unwrap().version, recreated);
    let (_, files) = call(
        &app,
        Some(&token),
        Method::GET,
        "/api/v1/files?path=notes",
        Value::Null,
    )
    .await;
    assert_eq!(files["entries"][0]["conflict_count"], 0);
}
