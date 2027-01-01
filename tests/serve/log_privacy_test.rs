//! Plaintext paths, file keys, credentials and bodies must stay out of tracing.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::body::{Body, to_bytes};
use cipherfs::serve::{AppState, create_router};
use http::{Method, Request, StatusCode};
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::format::FmtSpan;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn path_error_display_omits_private_details() {
    let canary = "/private/vault-path-canary/file-key-canary.txt";
    for (error, expected) in [
        (cipherfs::core::Error::not_found(canary), "File not found"),
        (
            cipherfs::core::Error::already_exists(canary),
            "File already exists",
        ),
        (cipherfs::core::Error::invalid_path(canary), "Invalid path"),
        (
            cipherfs::core::Error::InvalidPath(format!(
                "Plaintext export requires both a file and a directory at {canary:?}"
            )),
            "Invalid path: plaintext export requires both a file and a directory",
        ),
        (
            cipherfs::core::Error::Io(io::Error::other(canary)),
            "IO error",
        ),
    ] {
        assert_eq!(error.to_string(), expected);
        assert!(!error.to_string().contains(canary));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn http_tracing_omits_canaries_at_every_level() {
    let directory = tempfile::tempdir().unwrap();
    let vault_path = directory.path().join("vault-path-canary");
    let vault = cipherfs::core::Vault::create(&vault_path, "password-canary").unwrap();
    vault
        .write_file("file-key-canary.txt", b"body-canary")
        .unwrap();
    let units = vault.content_units("file-key-canary.txt").unwrap();
    assert_eq!(units.len(), 1);
    let unit_hex = hex::encode(units[0]);
    let unit_debug = format!("{:?}", units[0]);
    let state = AppState::new(vault_path);
    *state.vault.lock().await = Some(vault);
    *state.auth_session.lock().await = Some("session-canary".into());
    let token = cipherfs::serve::auth::jwt::encode(
        &cipherfs::serve::auth::jwt::JWTClaims {
            sub: "session-canary".into(),
            exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
        },
        state.jwt_secret.expose_secret(),
    )
    .unwrap();
    let app = create_router(state);

    for level in ["trace", "debug", "info", "warn", "error"] {
        let output = Capture::default();
        let writer = output.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(level)
            .with_span_events(FmtSpan::NEW | FmtSpan::CLOSE)
            .with_ansi(false)
            .without_time()
            .with_writer(move || writer.clone())
            .finish();
        async {
            // Positive controls ensure each configured filter actually captures events.
            tracing::trace!("privacy_trace_control");
            tracing::debug!("privacy_debug_control");
            tracing::info!("privacy_info_control");
            tracing::warn!("privacy_warn_control");
            tracing::error!("privacy_error_control");
            for (method, uri, status, authenticated) in [
                (
                    Method::GET,
                    "/health?path=query-canary",
                    StatusCode::OK,
                    false,
                ),
                (
                    Method::GET,
                    "/api/v1/files/file?path=file-key-canary.txt",
                    StatusCode::OK,
                    true,
                ),
                (
                    Method::GET,
                    "/api/v1/files/file?path=file-key-canary.txt&extra=query-canary",
                    StatusCode::OK,
                    true,
                ),
                (
                    Method::GET,
                    "/api/v1/files/file?path=missing-file-key-canary",
                    StatusCode::NOT_FOUND,
                    true,
                ),
                (
                    Method::GET,
                    "/api/v1/files/file?path=file-key-canary.txt",
                    StatusCode::UNAUTHORIZED,
                    false,
                ),
                (
                    Method::GET,
                    "/api/v1/files/file?path=../invalid-path-canary",
                    StatusCode::BAD_REQUEST,
                    true,
                ),
                (
                    Method::POST,
                    "/api/v1/unmatched-path-canary?key=query-canary",
                    StatusCode::NOT_FOUND,
                    true,
                ),
                (
                    Method::GET,
                    "/unmatched-path-canary?key=query-canary",
                    StatusCode::NOT_FOUND,
                    false,
                ),
                (
                    Method::POST,
                    "/unmatched-path-canary?key=query-canary",
                    StatusCode::NOT_FOUND,
                    false,
                ),
                (
                    Method::POST,
                    "/health?key=query-canary",
                    StatusCode::METHOD_NOT_ALLOWED,
                    false,
                ),
            ] {
                let mut request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("X-Private-Canary", "header-canary");
                if authenticated {
                    request = request.header("Authorization", format!("Bearer {token}"));
                }
                let response = app
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), status, "{level}: {uri}");
                // Poll streaming bodies so body and response tracing callbacks run too.
                to_bytes(response.into_body(), usize::MAX).await.unwrap();
            }
            // Framework rejection diagnostics can echo invalid values and unknown keys.
            for body in [
                serde_json::json!({"key_epoch_rotation_ms": "file-key-canary", "recovery_notice_ms": 604800000u64}),
                serde_json::json!({"key_epoch_rotation_ms": 7776000000u64, "recovery_notice_ms": 604800000u64, "file-key-canary": true}),
            ] {
                let request = Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/policy?private=query-canary")
                    .header("Authorization", format!("Bearer {token}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
                to_bytes(response.into_body(), usize::MAX).await.unwrap();
            }
        }
        .with_subscriber(subscriber)
        .await;

        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains(&format!("privacy_{level}_control")),
            "missing positive control: {level}"
        );
        for canary in [
            "vault-path-canary",
            "file-key-canary",
            "query-canary",
            "invalid-path-canary",
            "unmatched-path-canary",
            "header-canary",
            "password-canary",
            "session-canary",
            "body-canary",
            &token,
        ] {
            assert!(
                !logs.contains(canary),
                "private data in {level} logs: {logs}"
            );
        }
        assert!(!logs.contains("uri="), "HTTP span must omit the URI");
        assert!(!logs.to_ascii_lowercase().contains(&unit_hex));
        assert!(!logs.contains(&unit_debug));
        assert!(!logs.contains("unit_id="));
        if matches!(level, "trace" | "debug") {
            assert!(logs.contains("method=GET"));
            assert!(logs.contains("route=\"/api/v1/files/file\""));
            assert!(logs.contains("route=\"<unmatched>\""));
        }
    }
}

#[cfg(feature = "sync")]
#[test]
fn failing_configured_store_logs_only_a_fixed_error_code() {
    use cipherfs::core::storage::{StoreConfig, StoreLocation};

    let directory = tempfile::tempdir().unwrap();
    let vault = cipherfs::core::Vault::create(directory.path().join("vault"), "password").unwrap();
    vault
        .add_store(StoreConfig {
            creation_layout: None,
            name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
            credential_ref: None,
            id: cipherfs::core::StoreId::random(),
            location: StoreLocation::Directory {
                cloud_folder: false,
                path: directory.path().join("missing-store-path-canary"),
            },
        })
        .unwrap();
    for level in ["trace", "debug", "info", "warn", "error"] {
        let output = Capture::default();
        let writer = output.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(level)
            .with_ansi(false)
            .without_time()
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let (opened, failed) = cipherfs::sync::configured_stores(&vault).unwrap();
            assert!(opened.is_empty());
            assert_eq!(failed.len(), 1);
            assert!(matches!(
                failed[0].1,
                cipherfs::sync::ObjectStoreError::Io(_)
            ));
        });
        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(!logs.contains("missing-store-path-canary"));
        if level == "error" {
            assert!(logs.is_empty());
        } else {
            assert!(logs.contains("error_code=\"store_open_failed\""));
            assert!(!logs.contains("error="));
        }
    }
}
