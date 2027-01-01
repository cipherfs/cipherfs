//! Content types and attributes through the HTTP API: listings, file info and attribute routes.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use cipherfs::serve::api::sync::InternalSyncState;
use cipherfs::serve::{AppState, create_router};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

const SECRET: &str = "attributes-secret-with-at-least-thirty-two-bytes";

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
        .header("Authorization", token());
    if json_body {
        request = request.header("Content-Type", "application/json");
    }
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

async fn put_bytes(app: &axum::Router, path: &str, bytes: Vec<u8>) {
    put_typed(app, path, bytes, &[], StatusCode::OK).await;
}

async fn put_typed(
    app: &axum::Router,
    path: &str,
    bytes: Vec<u8>,
    headers: &[(&str, &str)],
    expected: StatusCode,
) {
    let (status, _) = call(
        app,
        Method::PUT,
        &format!("/api/v1/files/file?path={path}"),
        headers,
        Body::from(bytes),
        false,
    )
    .await;
    assert_eq!(status, expected);
}

async fn json_call(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Value,
) -> (StatusCode, Value) {
    call(app, method, uri, &[], Body::from(body.to_string()), true).await
}

fn png() -> Vec<u8> {
    let mut file = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13];
    file.extend_from_slice(b"IHDR");
    file.extend_from_slice(&[0, 0, 0, 3, 0, 0, 0, 5, 8, 2, 0, 0, 0, 0, 0, 0, 0]);
    file
}

#[tokio::test]
async fn listings_and_file_info_carry_content_type_and_attributes() {
    let (app, observer, _dir) = app();
    put_bytes(&app, "note.png", b"words, not a picture".to_vec()).await;
    put_bytes(&app, "pixel", png()).await;
    // A declared Content-Type is stored without its parameters; without one
    // the signature decides.
    let declared = [("Content-Type", "Text/Markdown; charset=utf-8")];
    put_typed(
        &app,
        "notes",
        b"# words".to_vec(),
        &declared,
        StatusCode::OK,
    )
    .await;
    let invalid = [("Content-Type", "not a type")];
    put_typed(
        &app,
        "bad",
        b"x".to_vec(),
        &invalid,
        StatusCode::BAD_REQUEST,
    )
    .await;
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
    let entries = listing["entries"].as_array().unwrap();
    let find = |name: &str| entries.iter().find(|entry| entry["name"] == name).unwrap();
    assert_eq!(find("note.png")["content_type"], "application/octet-stream");
    assert_eq!(find("notes")["content_type"], "text/markdown");
    assert!(entries.iter().all(|entry| entry["name"] != "bad"));
    assert_eq!(find("pixel")["content_type"], "image/png");
    assert_eq!(
        find("pixel")["attributes"][0]["key"],
        "cipherfs.image.height"
    );
    assert_eq!(
        find("pixel")["attributes"][1]["key"],
        "cipherfs.image.width"
    );
    assert_eq!(find("pixel")["attributes"][1]["value_base64"], "Mw==");
    assert!(find("pixel")["preview"].is_null());
    let (_, info) = call(
        &app,
        Method::GET,
        "/api/v1/files/info?path=pixel",
        &[],
        Body::empty(),
        false,
    )
    .await;
    assert_eq!(info["content_type"], "image/png");
    assert_eq!(info["attributes"].as_array().unwrap().len(), 2);
    assert_eq!(
        observer.get_file_info("pixel").unwrap().content_type,
        "image/png"
    );
}

#[tokio::test]
async fn attribute_routes_read_set_and_remove() {
    let (app, observer, _dir) = app();
    put_bytes(&app, "file.txt", b"text".to_vec()).await;
    let (status, _) = json_call(
        &app,
        Method::PUT,
        "/api/v1/files/attributes",
        json!({"path": "file.txt", "key": "org.example.note", "value_base64": "AP8="}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        observer.attribute("file.txt", "org.example.note").unwrap(),
        Some(vec![0, 255])
    );
    let (status, body) = call(
        &app,
        Method::GET,
        "/api/v1/files/attributes?path=file.txt",
        &[],
        Body::empty(),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["attributes"],
        json!([{"key": "org.example.note", "value_base64": "AP8="}])
    );
    // Bad requests: reserved namespace, bad key, bad base64, unknown field.
    for request in [
        json!({"path": "file.txt", "key": "cipherfs.image.width", "value_base64": "MQ=="}),
        json!({"path": "file.txt", "key": "nodot", "value_base64": "MQ=="}),
        json!({"path": "file.txt", "key": "org.example.x", "value_base64": "not base64!"}),
        json!({"path": "file.txt", "key": "org.example.x", "value_base64": "MQ==", "extra": 1}),
    ] {
        let (status, _) = json_call(&app, Method::PUT, "/api/v1/files/attributes", request).await;
        assert!(
            status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY,
            "{status}"
        );
    }
    let (status, _) = json_call(
        &app,
        Method::PUT,
        "/api/v1/files/attributes",
        json!({"path": "missing", "key": "org.example.x", "value_base64": "MQ=="}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = json_call(
        &app,
        Method::DELETE,
        "/api/v1/files/attributes",
        json!({"path": "file.txt", "key": "org.example.note"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["removed"], true);
    assert!(observer.attributes("file.txt").unwrap().is_empty());
    // A directory without an explicit entry gets one.
    put_bytes(&app, "dir%2Finner.txt", b"x".to_vec()).await;
    let (status, _) = json_call(
        &app,
        Method::PUT,
        "/api/v1/files/attributes",
        json!({"path": "dir", "key": "org.example.color", "value_base64": "Ymx1ZQ=="}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, listing) = call(
        &app,
        Method::GET,
        "/api/v1/files?path=/",
        &[],
        Body::empty(),
        false,
    )
    .await;
    let dir = listing["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "dir")
        .unwrap()
        .clone();
    assert_eq!(dir["attributes"][0]["value_base64"], "Ymx1ZQ==");
    assert_eq!(dir["content_type"], "");
}
